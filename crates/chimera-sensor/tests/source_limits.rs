//! Per-source admission limits and event budgets (#16), end to end. All traffic is synthetic; sockets bind loopback
//! only, and other source addresses are documentation ranges used in events, never contacted.

// Test helpers outside `#[test]` functions are not covered by clippy's allow-unwrap-in-tests.
#![allow(clippy::unwrap_used)]
// Test code plays the attacker's side and connects to the decoys (#18 forbids that in the sensor itself).
#![allow(clippy::disallowed_methods)]

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use chimera_event::{
    Endpoint, Environment, Event, EventBody, RejectReason, SensorInfo, SessionStart, Transport,
};
use chimera_sensor::admission::Admission;
use chimera_sensor::capture::PasswordPolicy;
use chimera_sensor::config::{LimitsConfig, SpoolConfig, TelnetConfig};
use chimera_sensor::server::Common;
use chimera_sensor::sink::EventSink;
use chimera_sensor::spool::{SpoolStats, run_writer};
use chimera_sensor::telnet::TelnetDecoy;
use tokio::io::AsyncReadExt;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;
use tokio::time::timeout;
use uuid::Uuid;

mod common;
use common::Validator;

const T: Duration = Duration::from_secs(10);

/// Upper bound for the writer to finish a 20 000-event flood (#142). The work is CPU-bound and the assertions are about
/// counts, not latency: a debug build takes about 5 s when idle and much longer on a busy runner, so this only catches a
/// hang.
const FLOOD_T: Duration = Duration::from_secs(120);

fn sensor() -> SensorInfo {
    SensorInfo {
        sensor_id: common::TEST_SENSOR_ID.into(),
        display_name: None,
        deployment_id: "test".into(),
        environment: Environment::Lab,
        decoy: "telnet".into(),
        profile: "generic-router".into(),
        software: "chimera-sensor test".into(),
    }
}

fn start_event(src: &str) -> Event {
    let src: SocketAddr = src.parse().unwrap();
    let dst: SocketAddr = "192.0.2.1:2323".parse().unwrap();
    Event::new(
        "test-tenant".into(),
        sensor(),
        Uuid::now_v7(),
        0,
        Endpoint::from(src),
        Endpoint::from(dst),
        EventBody::SessionStart(SessionStart {
            transport: Transport::Tcp,
        }),
    )
    .unwrap()
}

/// Floods 20 000 events from one source, then sends 50 from another, through the sensor's emit path into a spool with
/// a 1 MiB daily cap. Returns (events of the noisy source written, events of the quiet source written, stats).
async fn flood(limits: LimitsConfig) -> (usize, usize, Arc<SpoolStats>) {
    let dir = tempfile::tempdir().unwrap();
    let spool = SpoolConfig {
        dir: dir.path().join("spool"),
        max_daily_bytes: 1024 * 1024,
        ..SpoolConfig::default()
    };
    let (sink, rx) = EventSink::channel(32_768);
    let stats = Arc::new(SpoolStats::default());
    let writer = tokio::spawn(run_writer(
        spool.clone(),
        rx,
        Arc::clone(&stats),
        common::test_signer(&dir.path().join("state")),
    ));
    let mut common = Common::new("test-tenant".into(), sensor(), sink, 256, 8);
    common.set_admission(Arc::new(Admission::new(&limits)));

    for i in 0..20_000u32 {
        common.emit(start_event(&format!("203.0.113.66:{}", 1024 + i % 60_000)));
    }
    for i in 0..50u32 {
        common.emit(start_event(&format!("198.51.100.7:{}", 2000 + i)));
    }
    drop(common);
    timeout(FLOOD_T, writer).await.unwrap().unwrap().unwrap();

    let mut noisy = 0;
    let mut quiet = 0;
    for entry in std::fs::read_dir(&spool.dir).unwrap() {
        let text = std::fs::read_to_string(entry.unwrap().path()).unwrap();
        for line in text.lines() {
            let e = Event::from_json(line).unwrap();
            match e.src.ip.to_string().as_str() {
                "203.0.113.66" => noisy += 1,
                "198.51.100.7" => quiet += 1,
                other => panic!("unexpected source {other}"),
            }
        }
    }
    (noisy, quiet, stats)
}

#[tokio::test]
async fn load_test_one_source_cannot_exhaust_the_daily_budget_for_others() {
    // Control: with effectively unlimited per-source budgets the noisy source fills the 1 MiB day and the quiet
    // source's events are lost to the daily cap.
    let unlimited = LimitsConfig {
        source_burst_bytes: u64::MAX / 4,
        source_bytes_per_day: 1,
        ..LimitsConfig::default()
    };
    let (_, quiet, stats) = flood(unlimited).await;
    assert_eq!(
        quiet, 0,
        "control: the daily cap was exhausted by one source"
    );
    assert!(stats.dropped_cap.load(std::sync::atomic::Ordering::Relaxed) > 0);

    // With a per-source budget (at most half of the day per source), the quiet source gets every event through.
    let budgeted = LimitsConfig {
        source_burst_bytes: 128 * 1024,
        source_bytes_per_day: 256 * 1024,
        ..LimitsConfig::default()
    };
    let (noisy, quiet, stats) = flood(budgeted).await;
    assert_eq!(quiet, 50, "the other source's events all reach the spool");
    assert!(noisy > 0);
    let one = serde_json::to_vec(&start_event("203.0.113.66:1024"))
        .unwrap()
        .len()
        + 1;
    assert!(
        noisy * one <= 128 * 1024 + 4 * 1024,
        "the noisy source stayed within its burst budget ({noisy} events)"
    );
    assert_eq!(
        stats.dropped_cap.load(std::sync::atomic::Ordering::Relaxed),
        0
    );
}

async fn closed_without_data(addr: SocketAddr) -> bool {
    let mut s = TcpStream::connect(addr).await.unwrap();
    let mut buf = [0u8; 64];
    matches!(timeout(T, s.read(&mut buf)).await.unwrap(), Ok(0) | Err(_))
}

#[tokio::test]
async fn burst_limit_rejects_then_lets_legitimate_sessions_through_after_the_window() {
    let limits = LimitsConfig {
        connect_burst_per_source: 2,
        connect_per_minute_per_source: 60, // one token per second
        reject_report_interval_secs: 60,
        ..LimitsConfig::default()
    };
    let admission = Arc::new(Admission::new(&limits));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (sink, mut events) = EventSink::channel(1024);
    let decoy = Arc::new(
        TelnetDecoy::new(
            TelnetConfig {
                failure_delay_ms: 0,
                ..TelnetConfig::default()
            },
            "test-tenant".into(),
            sensor(),
            PasswordPolicy::LengthOnly,
            4096,
            sink,
        )
        .with_admission(Arc::clone(&admission)),
    );
    let (stop, stop_rx) = watch::channel(false);
    let server = tokio::spawn(decoy.serve(listener, stop_rx));

    // The burst is admitted.
    let mut open = Vec::new();
    for _ in 0..2 {
        open.push(TcpStream::connect(addr).await.unwrap());
        let e = timeout(T, events.recv()).await.unwrap().unwrap();
        assert_eq!(e.kind(), "session.start");
    }
    // The next connections are refused, cheaply and silently; one report, the rest suppressed.
    assert!(closed_without_data(addr).await);
    let rejected = timeout(T, events.recv()).await.unwrap().unwrap();
    match &rejected.body {
        EventBody::SessionRejected(r) => {
            assert_eq!(r.reason, RejectReason::RateLimit);
            assert_eq!(r.suppressed, 0);
        }
        other => panic!("expected session.rejected, got {other:?}"),
    }
    Validator::new().check_all(std::slice::from_ref(&rejected));
    assert!(
        admission
            .stats()
            .rejected_rate_limit
            .load(std::sync::atomic::Ordering::Relaxed)
            >= 1
    );

    // After the window refills, a legitimate session gets through.
    tokio::time::sleep(Duration::from_millis(1500)).await;
    let _late = TcpStream::connect(addr).await.unwrap();
    let e = timeout(T, events.recv()).await.unwrap().unwrap();
    assert_eq!(e.kind(), "session.start");

    drop(open);
    stop.send(true).unwrap();
    timeout(T, server).await.unwrap().unwrap();
}

#[tokio::test]
async fn sensor_wide_limits_are_shared_between_decoys() {
    // One shared admission: a source's sessions on one decoy count towards its cap on the other.
    let limits = LimitsConfig {
        max_sessions_per_source: 1,
        ..LimitsConfig::default()
    };
    let admission = Arc::new(Admission::new(&limits));
    let (sink, mut events) = EventSink::channel(1024);
    let mut servers = Vec::new();
    let mut addrs = Vec::new();
    let (stop, stop_rx) = watch::channel(false);
    for _ in 0..2 {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        addrs.push(listener.local_addr().unwrap());
        let decoy = Arc::new(
            TelnetDecoy::new(
                TelnetConfig::default(),
                "test-tenant".into(),
                sensor(),
                PasswordPolicy::LengthOnly,
                4096,
                sink.clone(),
            )
            .with_admission(Arc::clone(&admission)),
        );
        servers.push(tokio::spawn(decoy.serve(listener, stop_rx.clone())));
    }
    let _first = TcpStream::connect(addrs[0]).await.unwrap();
    assert_eq!(
        timeout(T, events.recv()).await.unwrap().unwrap().kind(),
        "session.start"
    );
    assert!(closed_without_data(addrs[1]).await);
    match timeout(T, events.recv()).await.unwrap().unwrap().body {
        EventBody::SessionRejected(r) => assert_eq!(r.reason, RejectReason::PerSourceLimit),
        other => panic!("expected session.rejected, got {other:?}"),
    }
    stop.send(true).unwrap();
    for s in servers {
        timeout(T, s).await.unwrap().unwrap();
    }
}
