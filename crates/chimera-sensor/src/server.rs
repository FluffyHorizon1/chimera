//! The accept loop and connection admission shared by all decoys.

use std::collections::HashMap;
use std::future::Future;
use std::net::IpAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use chimera_event::{EndReason, Endpoint, Event, EventBody, SensorInfo, SessionRejected};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;
use tokio::task::JoinSet;
use tokio::time::Instant;
use uuid::Uuid;

use crate::limits::{ConnectionLimiter, lock};
use crate::sink::EventSink;

/// While a source keeps being rejected, at most one `session.rejected` event per source is emitted per window.
pub const REJECT_WINDOW: Duration = Duration::from_secs(60);
/// Sources tracked for rejection rate limiting; the table is bounded so a wide flood cannot grow memory.
const REJECT_TRACKED: usize = 4096;

/// State every decoy shares with the accept loop.
pub struct Common {
    /// SIEM tenant written into every event.
    pub tenant: String,
    pub sensor: SensorInfo,
    pub sink: EventSink,
    limiter: ConnectionLimiter,
    rejections: RejectionLog,
}

impl Common {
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
            rejections: RejectionLog::default(),
        }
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
    match common.limiter.try_acquire(src.ip) {
        Ok(guard) => {
            let decoy = Arc::clone(decoy);
            let shutdown = shutdown.clone();
            sessions.spawn(async move {
                let _guard = guard;
                decoy.session(stream, src, dst, shutdown).await;
            });
        }
        Err(reason) => {
            drop(stream);
            if let Some(suppressed) = common.rejections.record(src.ip, Instant::now()) {
                tracing::debug!(src = %src.ip, ?reason, suppressed, "connection rejected");
                common.sink.emit(Event::new(
                    common.tenant.clone(),
                    common.sensor.clone(),
                    Uuid::now_v7(),
                    0,
                    src,
                    dst,
                    EventBody::SessionRejected(SessionRejected { reason, suppressed }),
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

/// Rate-limits `session.rejected` events per source address.
#[derive(Default)]
pub struct RejectionLog {
    sources: Mutex<HashMap<IpAddr, (Instant, u64)>>,
}

impl RejectionLog {
    /// Record a rejection. Returns `Some(suppressed)` when an event should be emitted now, where `suppressed` counts
    /// the rejections of this source that were not reported since its previous event.
    pub fn record(&self, ip: IpAddr, now: Instant) -> Option<u64> {
        let mut sources = lock(&self.sources);
        if let Some((last, suppressed)) = sources.get_mut(&ip) {
            if now.duration_since(*last) < REJECT_WINDOW {
                *suppressed += 1;
                return None;
            }
            let reported = std::mem::take(suppressed);
            *last = now;
            return Some(reported);
        }
        if sources.len() >= REJECT_TRACKED {
            sources.retain(|_, (last, _)| now.duration_since(*last) < REJECT_WINDOW);
            if sources.len() >= REJECT_TRACKED {
                sources.clear();
            }
        }
        sources.insert(ip, (now, 0));
        Some(0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    #[test]
    fn rejections_are_reported_once_per_window_with_suppressed_count() {
        let log = RejectionLog::default();
        let ip = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 9));
        let t0 = Instant::now();
        assert_eq!(log.record(ip, t0), Some(0));
        assert_eq!(log.record(ip, t0 + Duration::from_secs(1)), None);
        assert_eq!(log.record(ip, t0 + Duration::from_secs(2)), None);
        assert_eq!(
            log.record(ip, t0 + REJECT_WINDOW + Duration::from_secs(1)),
            Some(2)
        );
        let other = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 10));
        assert_eq!(log.record(other, t0), Some(0));
    }

    #[test]
    fn tracking_table_is_bounded() {
        let log = RejectionLog::default();
        let t0 = Instant::now();
        for i in 0..(REJECT_TRACKED as u32 + 10) {
            log.record(IpAddr::V4(Ipv4Addr::from(0xCB00_7100 + i)), t0);
        }
        assert!(lock(&log.sources).len() <= REJECT_TRACKED);
    }
}
