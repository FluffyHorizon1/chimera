//! The accept loop and connection admission shared by all decoys.

use std::future::Future;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use chimera_event::{EndReason, Endpoint, Event, EventBody, SensorInfo, SessionRejected};
use tokio::io::{AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;
use tokio::task::JoinSet;
use tokio::time::Instant;
use uuid::Uuid;

use crate::admission::{Admission, json_line_len};
use crate::config::LimitsConfig;
use crate::limits::ConnectionLimiter;
use crate::sink::EventSink;

/// State every decoy shares with the accept loop.
pub struct Common {
    /// SIEM tenant written into every event.
    pub tenant: String,
    pub sensor: SensorInfo,
    pub sink: EventSink,
    limiter: ConnectionLimiter,
    admission: Arc<Admission>,
    /// Events this decoy dropped because their source's event budget was exhausted.
    budget_dropped: AtomicU64,
}

impl Common {
    /// Per-decoy limits, with a private sensor-wide [`Admission`] built from the default [`LimitsConfig`]. The sensor
    /// replaces it with its shared one via [`Common::set_admission`].
    pub fn new(
        tenant: String,
        sensor: SensorInfo,
        sink: EventSink,
        max_sessions: usize,
        max_sessions_per_source: usize,
    ) -> Self {
        Self {
            tenant,
            sensor,
            sink,
            limiter: ConnectionLimiter::new(max_sessions, max_sessions_per_source),
            admission: Arc::new(Admission::new(&LimitsConfig::default())),
            budget_dropped: AtomicU64::new(0),
        }
    }

    /// Build one of this decoy's events. `None` (logged) if the envelope is refused, which a validated
    /// configuration rules out: decoy events never carry a `sensor.health` body or the reserved sensor-wide name
    /// (#123, [`Event::check_envelope`]).
    pub fn event(
        &self,
        session_id: Uuid,
        seq: u32,
        src: Endpoint,
        dst: Endpoint,
        body: EventBody,
    ) -> Option<Event> {
        let kind = body.kind();
        Event::new(
            self.tenant.clone(),
            self.sensor.clone(),
            session_id,
            seq,
            src,
            dst,
            body,
        )
        .inspect_err(|e| {
            tracing::error!(error = %e, kind, decoy = %self.sensor.decoy, "decoy event refused; dropped");
        })
        .ok()
    }

    /// Use a (shared) sensor-wide admission controller.
    pub fn set_admission(&mut self, admission: Arc<Admission>) {
        self.admission = admission;
    }

    pub fn admission(&self) -> &Arc<Admission> {
        &self.admission
    }

    /// Queue a session event, charging it to its source's event budget; over-budget events are dropped and counted.
    pub fn emit(&self, event: Event) {
        let bytes = json_line_len(&event);
        if self
            .admission
            .charge_event(event.src.ip, bytes, Instant::now())
        {
            self.sink.emit(event);
        } else {
            self.budget_dropped.fetch_add(1, Ordering::Relaxed);
        }
    }

    /// Events this decoy dropped because of event budgets.
    pub fn budget_dropped(&self) -> u64 {
        self.budget_dropped.load(Ordering::Relaxed)
    }
}

/// A decoy service: something that can run one session on an accepted connection.
pub trait Decoy: Send + Sync + 'static {
    fn common(&self) -> &Common;

    /// Run one session. Must end promptly once `shutdown` becomes `true`.
    fn session(
        self: Arc<Self>,
        stream: TcpStream,
        src: Endpoint,
        dst: Endpoint,
        shutdown: watch::Receiver<bool>,
    ) -> impl Future<Output = ()> + Send;
}

/// Accept connections until `shutdown` becomes `true`, then wait for open sessions to finish.
pub async fn serve<D: Decoy>(
    decoy: Arc<D>,
    listener: TcpListener,
    mut shutdown: watch::Receiver<bool>,
) {
    let name = decoy.common().sensor.decoy.clone();
    let fallback_dst = listener.local_addr().ok().map(Endpoint::from);
    let session_shutdown = shutdown.clone();
    let mut sessions = JoinSet::new();
    loop {
        tokio::select! {
            () = stopped(&mut shutdown) => break,
            accepted = listener.accept() => match accepted {
                Ok((stream, peer)) => {
                    let src = Endpoint::from(peer);
                    let Some(dst) = stream.local_addr().ok().map(Endpoint::from).or(fallback_dst) else {
                        continue;
                    };
                    admit(&decoy, stream, src, dst, &session_shutdown, &mut sessions);
                }
                Err(e) => {
                    // Typically resource exhaustion (EMFILE); back off rather than spin.
                    tracing::warn!(decoy = %name, error = %e, "accept failed");
                    tokio::time::sleep(Duration::from_millis(100)).await;
                }
            },
            Some(_) = sessions.join_next(), if !sessions.is_empty() => {}
        }
    }
    while sessions.join_next().await.is_some() {}
}

fn admit<D: Decoy>(
    decoy: &Arc<D>,
    stream: TcpStream,
    src: Endpoint,
    dst: Endpoint,
    shutdown: &watch::Receiver<bool>,
    sessions: &mut JoinSet<()>,
) {
    let common = decoy.common();
    let now = Instant::now();
    // Sensor-wide per-source checks first (rate, budget, concurrency), then the decoy's own limits. Both guards are
    // held for the session; a rejection drops the connection without reading or writing anything.
    let admitted = common
        .admission
        .admit(src.ip, now)
        .and_then(|sensor_guard| {
            common
                .limiter
                .try_acquire(src.ip)
                .map(|decoy_guard| (sensor_guard, decoy_guard))
                .inspect_err(|_| {
                    common
                        .admission
                        .stats()
                        .rejected_decoy_limit
                        .fetch_add(1, Ordering::Relaxed);
                })
        });
    match admitted {
        Ok(guards) => {
            let decoy = Arc::clone(decoy);
            let shutdown = shutdown.clone();
            sessions.spawn(async move {
                let _guards = guards;
                decoy.session(stream, src, dst, shutdown).await;
            });
        }
        Err(reason) => {
            drop(stream);
            if let Some(report) = common.admission.record_rejection(src.ip, now) {
                tracing::debug!(
                    decoy = %common.sensor.decoy,
                    src = %src.ip,
                    ?reason,
                    suppressed = report.suppressed,
                    events_dropped = report.events_dropped,
                    "connection rejected"
                );
                // Not charged to the source's event budget: these reports are rate-limited separately.
                if let Some(event) = common.event(
                    Uuid::now_v7(),
                    0,
                    src,
                    dst,
                    EventBody::SessionRejected(SessionRejected {
                        reason,
                        suppressed: report.suppressed,
                        events_dropped: report.events_dropped,
                    }),
                ) {
                    common.sink.emit(event);
                }
            }
        }
    }
}

/// How a failed read or write ends a session: a peer that reset or went away counts as the client closing; anything
/// else is an I/O error.
pub(crate) fn io_end_reason(e: &std::io::Error) -> EndReason {
    use std::io::ErrorKind;
    match e.kind() {
        ErrorKind::BrokenPipe
        | ErrorKind::ConnectionReset
        | ErrorKind::ConnectionAborted
        | ErrorKind::NotConnected
        | ErrorKind::UnexpectedEof => EndReason::ClientClosed,
        _ => EndReason::IoError,
    }
}

/// Resolves once shutdown is requested (or the controller has gone away).
pub(crate) async fn stopped(shutdown: &mut watch::Receiver<bool>) {
    // The returned guard is not `Send`; drop it here rather than hold it across an await point.
    let _ = shutdown.wait_for(|stop| *stop).await.map(drop);
}

/// Write all of `bytes` within `idle` and the session `deadline`, ending early at shutdown (#20).
///
/// A peer that stops reading fills the socket buffers and would otherwise block the write forever, holding a session
/// slot and delaying sensor shutdown. A write that cannot finish in time ends the session like a read that times out.
pub(crate) async fn write_bounded<W: AsyncWrite + Unpin>(
    stream: &mut W,
    bytes: &[u8],
    idle: Duration,
    deadline: Instant,
    shutdown: &mut watch::Receiver<bool>,
) -> Result<(), EndReason> {
    let now = Instant::now();
    if now >= deadline {
        return Err(EndReason::SessionTimeout);
    }
    let wait = idle.min(deadline - now);
    tokio::select! {
        () = stopped(shutdown) => Err(EndReason::SensorShutdown),
        written = tokio::time::timeout(wait, stream.write_all(bytes)) => match written {
            Err(_) if Instant::now() >= deadline => Err(EndReason::SessionTimeout),
            Err(_) => Err(EndReason::IdleTimeout),
            Ok(Err(e)) => Err(io_end_reason(&e)),
            Ok(Ok(())) => Ok(()),
        },
    }
}

/// Sleep until `until` (the failed-login delay), ending early at shutdown (#20).
pub(crate) async fn pause_until(
    until: Instant,
    shutdown: &mut watch::Receiver<bool>,
) -> Result<(), EndReason> {
    tokio::select! {
        () = stopped(shutdown) => Err(EndReason::SensorShutdown),
        () = tokio::time::sleep_until(until) => Ok(()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, DuplexStream};

    /// An in-memory pair with a 1 KiB buffer whose reading side is never read, so a larger write stalls the same way
    /// on every platform (loopback TCP buffers differ widely between them).
    fn pair() -> (DuplexStream, DuplexStream) {
        tokio::io::duplex(1024)
    }

    const STALL: usize = 64 * 1024;

    #[tokio::test]
    async fn a_peer_that_never_reads_cannot_stall_a_write_past_the_idle_timeout() {
        let (mut server, _client) = pair();
        let (_stop, mut shutdown) = watch::channel(false);
        let bytes = vec![b'x'; STALL];
        let started = Instant::now();
        let r = write_bounded(
            &mut server,
            &bytes,
            Duration::from_millis(300),
            started + Duration::from_secs(60),
            &mut shutdown,
        )
        .await;
        assert_eq!(r, Err(EndReason::IdleTimeout));
        assert!(started.elapsed() < Duration::from_secs(10));
    }

    #[tokio::test]
    async fn a_stalled_write_ends_at_the_session_deadline() {
        let (mut server, _client) = pair();
        let (_stop, mut shutdown) = watch::channel(false);
        let bytes = vec![b'x'; STALL];
        let started = Instant::now();
        let r = write_bounded(
            &mut server,
            &bytes,
            Duration::from_secs(60),
            started + Duration::from_millis(300),
            &mut shutdown,
        )
        .await;
        assert_eq!(r, Err(EndReason::SessionTimeout));
        let r = write_bounded(
            &mut server,
            b"x",
            Duration::from_secs(60),
            started,
            &mut shutdown,
        )
        .await;
        assert_eq!(r, Err(EndReason::SessionTimeout), "deadline already passed");
    }

    #[tokio::test]
    async fn shutdown_ends_a_stalled_write_and_a_pause() {
        let (mut server, _client) = pair();
        let (stop, mut shutdown) = watch::channel(false);
        let bytes = vec![b'x'; STALL];
        let far = Instant::now() + Duration::from_secs(60);
        let stopper = tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(200)).await;
            stop.send(true).unwrap();
            stop
        });
        let r = write_bounded(
            &mut server,
            &bytes,
            Duration::from_secs(60),
            far,
            &mut shutdown,
        )
        .await;
        assert_eq!(r, Err(EndReason::SensorShutdown));
        let _stop = stopper.await.unwrap();
        assert_eq!(
            pause_until(far, &mut shutdown).await,
            Err(EndReason::SensorShutdown)
        );
    }

    #[tokio::test]
    async fn small_writes_and_pauses_complete() {
        let (mut server, mut client) = pair();
        let (_stop, mut shutdown) = watch::channel(false);
        let deadline = Instant::now() + Duration::from_secs(10);
        write_bounded(
            &mut server,
            b"hello",
            Duration::from_secs(5),
            deadline,
            &mut shutdown,
        )
        .await
        .unwrap();
        let mut buf = [0u8; 5];
        client.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"hello");
        pause_until(Instant::now() + Duration::from_millis(10), &mut shutdown)
            .await
            .unwrap();
    }
}
