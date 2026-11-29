//! The accept loop and connection admission shared by all decoys.

use std::future::Future;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use chimera_event::{EndReason, Endpoint, Event, EventBody, SensorInfo, SessionRejected};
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
                    src = %src.ip,
                    ?reason,
                    suppressed = report.suppressed,
                    events_dropped = report.events_dropped,
                    "connection rejected"
                );
                // Not charged to the source's event budget: these reports are rate-limited separately.
                common.sink.emit(Event::new(
                    common.tenant.clone(),
                    common.sensor.clone(),
                    Uuid::now_v7(),
                    0,
                    src,
                    dst,
                    EventBody::SessionRejected(SessionRejected {
                        reason,
                        suppressed: report.suppressed,
                        events_dropped: report.events_dropped,
                    }),
                ));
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
