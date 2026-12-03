//! Runtime metrics (#25) and the sensor-wide `sensor.health` (#123) and `sensor.heartbeat` (#27) events, agreed with
//! the SIEM. All traffic here is synthetic and local: the only connections are scrapes of the metrics endpoint on
//! loopback. Heartbeat emission tests drive the writer through [`HeartbeatSettings::interval`], a test hook that is
//! independent of the advertised `interval_secs` (and of `health.heartbeat_secs`, which stays 0 or 300..=86400).

// Test helpers outside `#[test]` functions are not covered by clippy's allow-unwrap-in-tests.
#![allow(clippy::unwrap_used)]
// The test scrapes the endpoint (#18 forbids outbound connections in the sensor itself).
#![allow(clippy::disallowed_methods)]

use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use chimera_event::signing::verify_record_with_key;
use chimera_event::{
    Endpoint, Environment, Event, EventBody, SCHEMA_VERSION, SENSOR_WIDE, SensorInfo, SessionStart,
    Transport,
};
use chimera_sensor::admission::Admission;
use chimera_sensor::config::{Config, LimitsConfig, SpoolConfig};
use chimera_sensor::metrics::SensorMetrics;
use chimera_sensor::signing::EventSigner;
use chimera_sensor::sink::EventSink;
use chimera_sensor::spool::{
    HealthSettings, HeartbeatSettings, SpoolStats, jittered_period, run_writer,
    run_writer_with_health,
};
use tokio::sync::mpsc;
use tokio::time::timeout;
use uuid::Uuid;

mod common;
use common::Validator;

const T: Duration = Duration::from_secs(20);

fn sensor(decoy: &str) -> SensorInfo {
    SensorInfo {
        sensor_id: common::TEST_SENSOR_ID.into(),
        display_name: Some("lab-sensor-01".into()),
        deployment_id: "scs-lab".into(),
        environment: Environment::Production,
        decoy: decoy.into(),
        profile: "generic-router".into(),
        software: format!("chimera-sensor {}", env!("CARGO_PKG_VERSION")),
    }
}

fn start(decoy: &str) -> Event {
    let ep = |s: &str| Endpoint::from(s.parse::<SocketAddr>().unwrap());
    Event::new(
        "scs".into(),
        sensor(decoy),
        Uuid::now_v7(),
        0,
        ep("203.0.113.7:51234"),
        ep("198.51.100.2:2323"),
        EventBody::SessionStart(SessionStart {
            transport: Transport::Tcp,
        }),
    )
    .unwrap()
}

fn counter(c: &Arc<AtomicU64>) -> Arc<dyn Fn() -> u64 + Send + Sync> {
    let c = Arc::clone(c);
    Arc::new(move || c.load(Ordering::Relaxed))
}

fn health(
    interval: Duration,
    queue_full: &Arc<AtomicU64>,
    budget: &Arc<AtomicU64>,
) -> HealthSettings {
    HealthSettings {
        interval,
        tenant: "scs".into(),
        sensor: sensor(""),
        queue_full: counter(queue_full),
        budget: counter(budget),
    }
}

/// Every spool line, in order.
fn lines(spool: &Path) -> Vec<String> {
    let Ok(dir) = std::fs::read_dir(spool) else {
        return Vec::new();
    };
    let mut files: Vec<_> = dir.map(|e| e.unwrap().path()).collect();
    files.sort();
    files
        .iter()
        .flat_map(|f| {
            std::fs::read_to_string(f)
                .unwrap()
                .lines()
                .map(str::to_owned)
                .collect::<Vec<_>>()
        })
        .collect()
}

fn health_lines(spool: &Path) -> Vec<String> {
    lines(spool)
        .into_iter()
        .filter(|l| l.contains("\"kind\":\"sensor.health\""))
        .collect()
}

async fn wait_for_health(spool: &Path, n: usize) -> Vec<String> {
    timeout(T, async {
        loop {
            let h = health_lines(spool);
            if h.len() >= n {
                return h;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .unwrap()
}

/// Parse, verify the signature and validate one `sensor.health` line, returning the event and its data.
fn check(line: &str, signer: &EventSigner, validator: &Validator) -> (Event, serde_json::Value) {
    verify_record_with_key(line, &signer.verifying_key()).unwrap();
    let event = Event::from_json(line).unwrap();
    validator.check_all(std::slice::from_ref(&event));
    let none = Endpoint {
        ip: IpAddr::V4(Ipv4Addr::UNSPECIFIED),
        port: 0,
    };
    assert_eq!((event.src, event.dst), (none, none));
    assert_eq!(event.sensor.decoy, SENSOR_WIDE);
    assert_eq!(event.sensor.profile, SENSOR_WIDE);
    assert_eq!(event.tenant, "scs");
    let data = serde_json::from_str::<serde_json::Value>(line).unwrap()["data"].clone();
    assert!(
        data.as_object()
            .unwrap()
            .values()
            .all(|v| v.as_u64().is_some_and(|n| n >= 1)),
        "counters are positive integers: {data}"
    );
    (event, data)
}

#[tokio::test]
async fn health_reports_lost_events_as_deltas_per_interval_and_at_shutdown() {
    let work = tempfile::tempdir().unwrap();
    let signer = common::test_signer(&work.path().join("state"));
    let spool = work.path().join("spool");
    let config = SpoolConfig {
        dir: spool.clone(),
        ..SpoolConfig::default()
    };
    let stats = Arc::new(SpoolStats::default());
    stats.oversized_unreported.store(2, Ordering::Relaxed);
    let queue_full = Arc::new(AtomicU64::new(3));
    let budget = Arc::new(AtomicU64::new(5));
    let (tx, rx) = mpsc::channel(16);
    let writer = tokio::spawn(run_writer_with_health(
        config,
        rx,
        stats.clone(),
        signer.clone(),
        Some(health(Duration::from_millis(150), &queue_full, &budget)),
        None,
    ));
    tx.send(start("telnet")).await.unwrap();

    let first = wait_for_health(&spool, 1).await;
    // One counter at a time, so that a tick cannot split the change across two reports.
    queue_full.fetch_add(1, Ordering::Relaxed);
    let second = wait_for_health(&spool, 2).await;
    // Nothing more was lost: no report, however many intervals pass.
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert_eq!(health_lines(&spool).len(), 2);
    // Lost after the last tick and before shutdown: reported once more at shutdown.
    stats.dropped_cap.fetch_add(1, Ordering::Relaxed);
    drop(tx);
    timeout(T, writer).await.unwrap().unwrap().unwrap();
    let all = health_lines(&spool);
    assert_eq!(all.len(), 3);
    assert_eq!(all[..2], [first[0].clone(), second[1].clone()]);

    let validator = Validator::new();
    let checked: Vec<_> = all.iter().map(|l| check(l, &signer, &validator)).collect();
    assert_eq!(
        checked[0].1,
        serde_json::json!({
            "events_dropped_queue_full": 3,
            "events_dropped_oversized_unreported": 2,
            "events_dropped_budget": 5,
        })
    );
    assert_eq!(
        checked[1].1,
        serde_json::json!({"events_dropped_queue_full": 1})
    );
    assert_eq!(
        checked[2].1,
        serde_json::json!({"events_dropped_daily_cap": 1})
    );
    // One stream per run: the same session_id, seq from 0 without gaps.
    let seqs: Vec<u32> = checked.iter().map(|(e, _)| e.seq).collect();
    assert_eq!(seqs, [0, 1, 2]);
    assert!(
        checked
            .iter()
            .all(|(e, _)| e.session_id == checked[0].0.session_id)
    );
    let session_start = Event::from_json(&lines(&spool)[0]).unwrap();
    assert_ne!(session_start.session_id, checked[0].0.session_id);
    // Counted like every written event.
    assert!(
        stats
            .written_by()
            .contains(&((SENSOR_WIDE.into(), "sensor.health"), 3))
    );
    assert_eq!(stats.written.load(Ordering::Relaxed), 4);
}

#[tokio::test]
async fn health_counts_saturate_and_the_report_bypasses_the_daily_cap() {
    let work = tempfile::tempdir().unwrap();
    let signer = common::test_signer(&work.path().join("state"));
    let spool = work.path().join("spool");
    let config = SpoolConfig {
        dir: spool.clone(),
        max_daily_bytes: 4096,
        ..SpoolConfig::default()
    };
    let stats = Arc::new(SpoolStats::default());
    let queue_full = Arc::new(AtomicU64::new(u64::from(u32::MAX) + 10));
    let budget = Arc::new(AtomicU64::new(0));
    let (tx, rx) = mpsc::channel(64);
    let writer = tokio::spawn(run_writer_with_health(
        config,
        rx,
        stats.clone(),
        signer.clone(),
        // Only the report at shutdown within this test.
        Some(health(Duration::from_secs(3600), &queue_full, &budget)),
        None,
    ));
    for _ in 0..20 {
        tx.send(start("telnet")).await.unwrap();
    }
    drop(tx);
    timeout(T, writer).await.unwrap().unwrap().unwrap();
    let capped = stats.dropped_cap.load(Ordering::Relaxed);
    assert!(capped > 0);
    let all = lines(&spool);
    let last = all.last().unwrap();
    let (_, data) = check(last, &signer, &Validator::new());
    assert_eq!(
        data,
        serde_json::json!({"events_dropped_queue_full": u32::MAX, "events_dropped_daily_cap": capped})
    );
    let bytes: usize = all.iter().map(|l| l.len() + 1).sum();
    assert!(
        bytes > 4096,
        "the report is written past the cap ({bytes} bytes)"
    );
}

#[tokio::test]
async fn without_health_settings_no_health_event_is_written() {
    let work = tempfile::tempdir().unwrap();
    let signer = common::test_signer(&work.path().join("state"));
    let spool = work.path().join("spool");
    let config = SpoolConfig {
        dir: spool.clone(),
        ..SpoolConfig::default()
    };
    let stats = Arc::new(SpoolStats::default());
    stats.dropped_error.store(7, Ordering::Relaxed);
    let (tx, rx) = mpsc::channel(4);
    let writer = tokio::spawn(run_writer(config, rx, stats.clone(), signer));
    tx.send(start("http")).await.unwrap();
    drop(tx);
    timeout(T, writer).await.unwrap().unwrap().unwrap();
    assert_eq!(lines(&spool).len(), 1);
    assert!(health_lines(&spool).is_empty());
}

fn scrape(addr: SocketAddr) -> String {
    let mut s = std::net::TcpStream::connect(addr).unwrap();
    s.write_all(b"GET /metrics HTTP/1.1\r\nHost: localhost\r\n\r\n")
        .unwrap();
    let mut out = String::new();
    s.read_to_string(&mut out).unwrap();
    assert!(
        out.starts_with("HTTP/1.1 200 OK\r\n"),
        "expected 200 OK from the metrics endpoint"
    );
    out.split_once("\r\n\r\n").unwrap().1.to_owned()
}

fn has(body: &str, line: &str) {
    assert!(
        body.lines().any(|l| l == line),
        "missing `{line}` in the scraped metrics"
    );
}

#[tokio::test]
async fn metrics_endpoint_exposes_the_sensor_counters_over_loopback() {
    let work = tempfile::tempdir().unwrap();
    let signer = common::test_signer(&work.path().join("state"));
    let spool = work.path().join("spool");
    let stats = Arc::new(SpoolStats::default());
    let admission = Arc::new(Admission::new(&LimitsConfig::default()));
    admission
        .stats()
        .rejected_rate_limit
        .fetch_add(4, Ordering::Relaxed);
    admission
        .stats()
        .rejected_decoy_limit
        .fetch_add(1, Ordering::Relaxed);
    admission
        .stats()
        .events_dropped_budget
        .fetch_add(6, Ordering::Relaxed);
    // A queue of 2 with no writer yet: 3 of 5 events are dropped and 2 wait.
    let (sink, rx) = EventSink::channel(2);
    let metrics = SensorMetrics::new(stats.clone(), admission.clone(), sink.probe());
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let m = metrics.clone();
    chimera_event::metrics::serve(listener, move || m.render()).unwrap();
    for decoy in ["telnet", "telnet", "http", "http", "http"] {
        sink.emit(start(decoy));
    }
    let body = tokio::task::spawn_blocking(move || scrape(addr))
        .await
        .unwrap();
    has(&body, "chimera_sensor_queue_depth 2");
    has(&body, "chimera_sensor_queue_capacity 2");
    has(
        &body,
        "chimera_sensor_events_dropped_total{reason=\"queue_full\"} 3",
    );
    has(
        &body,
        "chimera_sensor_events_dropped_total{reason=\"budget\"} 6",
    );
    has(
        &body,
        "chimera_sensor_connections_rejected_total{reason=\"rate_limit\"} 4",
    );
    has(
        &body,
        "chimera_sensor_connections_rejected_total{reason=\"decoy_limit\"} 1",
    );
    has(&body, "# TYPE chimera_sensor_events_written_total counter");

    let config = SpoolConfig {
        dir: spool.clone(),
        ..SpoolConfig::default()
    };
    let writer = tokio::spawn(run_writer(config, rx, stats.clone(), signer));
    drop(sink);
    timeout(T, writer).await.unwrap().unwrap().unwrap();
    let body = tokio::task::spawn_blocking(move || scrape(addr))
        .await
        .unwrap();
    has(&body, "chimera_sensor_queue_depth 0");
    has(
        &body,
        "chimera_sensor_events_written_total{decoy=\"telnet\",kind=\"session.start\"} 2",
    );
    let bytes = std::fs::read_dir(&spool)
        .unwrap()
        .map(|f| f.unwrap().metadata().unwrap().len())
        .sum::<u64>();
    has(
        &body,
        &format!("chimera_sensor_spool_bytes_written_total {bytes}"),
    );
    has(&body, &format!("chimera_sensor_spool_today_bytes {bytes}"));
    // Every family has HELP and TYPE, and no sample carries an address or event content.
    let families = body.lines().filter(|l| l.starts_with("# TYPE ")).count();
    assert_eq!(
        body.lines().filter(|l| l.starts_with("# HELP ")).count(),
        families
    );
    assert!(families >= 18, "{families}");
    assert!(!body.contains("203.0.113.7") && !body.contains("198.51.100.2"));
}

const BASE: &str = "[sensor]\nname = \"lab-sensor-01\"\ndeployment_id = \"scs-lab\"\ntenant = \"scs\"\n\
                    environment = \"lab\"\n[capture]\npassword = \"none\"\n[telnet]\n";

#[test]
fn metrics_are_off_and_health_is_on_by_default() {
    let c = Config::parse(BASE).unwrap();
    assert!(c.metrics.listen.is_none());
    assert!(c.metrics.log_interval().is_none());
    // sensor.health is on by default every 300 s (owner decision, #123).
    assert_eq!(c.health.event_interval(), Some(Duration::from_secs(300)));
}

#[test]
fn metrics_listen_needs_loopback_or_the_expose_opt_in() {
    let ok = [
        "[metrics]\nlisten = \"127.0.0.1:9464\"\n",
        "[metrics]\nlisten = \"[::1]:9464\"\nlog_interval_secs = 60\n",
        "[metrics]\nlisten = \"0.0.0.0:9464\"\nexpose = true\n",
        "[metrics]\nlog_interval_secs = 10\n",
        "[health]\nevent_interval_secs = 60\n",
        "[health]\nevent_interval_secs = 86400\n",
    ];
    for extra in ok {
        Config::parse(&format!("{BASE}{extra}")).unwrap_or_else(|e| panic!("{extra}: {e:#}"));
    }
    let bad = [
        "[metrics]\nlisten = \"0.0.0.0:9464\"\n",
        "[metrics]\nlisten = \"192.0.2.10:9464\"\n",
        "[metrics]\nlisten = \"127.0.0.1:9464\"\nexpose = true\n",
        "[metrics]\nexpose = true\n",
        "[metrics]\nlog_interval_secs = 9\n",
        "[metrics]\nlisten = \"localhost:9464\"\n",
        "[metrics]\nunknown = 1\n",
        // The default Telnet listen address.
        "[metrics]\nlisten = \"127.0.0.1:2323\"\n",
        "[health]\nevent_interval_secs = 59\n",
        "[health]\nevent_interval_secs = 86401\n",
    ];
    for extra in bad {
        assert!(Config::parse(&format!("{BASE}{extra}")).is_err(), "{extra}");
    }
    let err = format!(
        "{:#}",
        Config::parse(&format!("{BASE}[metrics]\nlisten = \"0.0.0.0:9464\"\n")).unwrap_err()
    );
    assert!(err.contains("metrics.expose = true"), "{err}");
}

/// #123 (condition 3): only the writer creates `sensor.health`. One arriving through the decoys' queue, or a decoy
/// event using the reserved sensor-wide name, is dropped and counted as an error, never written.
#[tokio::test]
async fn queued_health_and_reserved_decoy_names_are_never_written() {
    let work = tempfile::tempdir().unwrap();
    let signer = common::test_signer(&work.path().join("state"));
    let spool = work.path().join("spool");
    let config = SpoolConfig {
        dir: spool.clone(),
        ..SpoolConfig::default()
    };
    let stats = Arc::new(SpoolStats::default());
    let (tx, rx) = mpsc::channel(8);
    let writer = tokio::spawn(run_writer(config, rx, stats.clone(), signer));
    let forged = Event::sensor_health(
        "scs".into(),
        sensor("telnet"),
        Uuid::now_v7(),
        0,
        chimera_event::SensorHealth {
            events_dropped_error: std::num::NonZeroU32::new(1),
            ..Default::default()
        },
    )
    .unwrap();
    tx.send(forged).await.unwrap();
    let mut reserved = start("telnet");
    reserved.sensor.profile = SENSOR_WIDE.into();
    tx.send(reserved).await.unwrap();
    tx.send(start("telnet")).await.unwrap();
    drop(tx);
    timeout(T, writer).await.unwrap().unwrap().unwrap();
    let written = lines(&spool);
    assert_eq!(written.len(), 1);
    assert!(written[0].contains("\"kind\":\"session.start\""));
    assert!(!written[0].contains("\"profile\":\"sensor\""));
    assert_eq!(stats.dropped_error.load(Ordering::Relaxed), 2);
}

/// #123 (condition 5): at most one report per interval, however often events are lost, plus one at shutdown.
#[tokio::test]
async fn health_reports_at_most_once_per_interval() {
    let work = tempfile::tempdir().unwrap();
    let signer = common::test_signer(&work.path().join("state"));
    let spool = work.path().join("spool");
    let config = SpoolConfig {
        dir: spool.clone(),
        ..SpoolConfig::default()
    };
    let stats = Arc::new(SpoolStats::default());
    let queue_full = Arc::new(AtomicU64::new(0));
    let budget = Arc::new(AtomicU64::new(0));
    let interval = Duration::from_millis(250);
    let (tx, rx) = mpsc::channel(4);
    let started = std::time::Instant::now();
    let writer = tokio::spawn(run_writer_with_health(
        config,
        rx,
        stats.clone(),
        signer,
        Some(health(interval, &queue_full, &budget)),
        None,
    ));
    // Lose an event every 10 ms for about four intervals.
    for _ in 0..100 {
        budget.fetch_add(1, Ordering::Relaxed);
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    drop(tx);
    timeout(T, writer).await.unwrap().unwrap().unwrap();
    let elapsed = started.elapsed();
    let reports = health_lines(&spool);
    let ticks = usize::try_from(elapsed.as_millis() / interval.as_millis()).unwrap();
    assert!(
        reports.len() <= ticks + 1,
        "{} reports in {elapsed:?} at one per {interval:?} plus shutdown",
        reports.len()
    );
    assert!(
        reports.len() >= 2,
        "periodic reports and the one at shutdown"
    );
    // Every loss is reported exactly once across the reports.
    let total: u64 = reports
        .iter()
        .map(|l| {
            let v: serde_json::Value = serde_json::from_str(l).unwrap();
            v["data"]["events_dropped_budget"].as_u64().unwrap()
        })
        .sum();
    assert_eq!(total, 100);
}

/// #123 (condition 5) and the reserved name: the interval is 0 (off) or at least 60 s, and no decoy profile may
/// be `sensor`.
#[test]
fn health_interval_minimum_and_reserved_profile_are_enforced_by_config() {
    for secs in [1, 30, 59, 86_401] {
        let e =
            Config::parse(&format!("{BASE}[health]\nevent_interval_secs = {secs}\n")).unwrap_err();
        assert!(
            format!("{e:#}").contains("health.event_interval_secs"),
            "{secs}: {e:#}"
        );
    }
    for secs in [0, 60, 300, 86_400] {
        Config::parse(&format!("{BASE}[health]\nevent_interval_secs = {secs}\n")).unwrap();
    }
    // On by default every 300 s (owner decision); 0 turns it off.
    assert_eq!(
        Config::parse(BASE).unwrap().health.event_interval(),
        Some(Duration::from_secs(300))
    );
    assert!(
        Config::parse(&format!("{BASE}[health]\nevent_interval_secs = 0\n"))
            .unwrap()
            .health
            .event_interval()
            .is_none()
    );
    let telnet = format!("{BASE}profile = \"{SENSOR_WIDE}\"\n");
    let e = Config::parse(&telnet).unwrap_err();
    assert!(format!("{e:#}").contains("reserved"), "{e:#}");
    let http = format!("{BASE}[http]\nprofile = \"{SENSOR_WIDE}\"\n");
    let e = Config::parse(&http).unwrap_err();
    assert!(format!("{e:#}").contains("reserved"), "{e:#}");
}

#[test]
fn heartbeat_secs_is_off_or_300_to_86400() {
    // Values a test might use as a short sleep (50..=200 ms is not a config unit) stay rejected, as does 299.
    for secs in [1, 50, 80, 200, 299, 86401, 100_000] {
        let e = Config::parse(&format!("{BASE}[health]\nheartbeat_secs = {secs}\n")).unwrap_err();
        assert!(
            format!("{e:#}").contains("health.heartbeat_secs"),
            "{secs}: {e:#}"
        );
    }
    for secs in [0, 300, 3600, 86400] {
        Config::parse(&format!("{BASE}[health]\nheartbeat_secs = {secs}\n")).unwrap();
    }
    assert_eq!(Config::parse(BASE).unwrap().health.heartbeat_secs, 3600);
}

#[test]
fn jittered_period_stays_within_10_percent() {
    let interval = Duration::from_secs(1000);
    let lo = Duration::from_secs(900);
    let hi = Duration::from_secs(1100);
    for _ in 0..400 {
        let p = jittered_period(interval);
        assert!(p >= lo && p <= hi, "{p:?} outside {lo:?}..={hi:?}");
    }
    assert_eq!(jittered_period(Duration::ZERO), Duration::from_millis(1));
}

fn heartbeat_settings(interval: Duration) -> HeartbeatSettings {
    HeartbeatSettings {
        interval,
        interval_secs: 3600,
        tenant: "scs".into(),
        sensor: sensor(""),
    }
}

fn heartbeat_lines(spool: &Path) -> Vec<String> {
    lines(spool)
        .into_iter()
        .filter(|l| l.contains("\"kind\":\"sensor.heartbeat\""))
        .collect()
}

/// The writer signs `sensor.heartbeat` into the spool; the line verifies and matches the schema.
#[tokio::test]
async fn heartbeat_is_signed_and_schema_valid() {
    let work = tempfile::tempdir().unwrap();
    let signer = common::test_signer(&work.path().join("state"));
    let spool = work.path().join("spool");
    let config = SpoolConfig {
        dir: spool.clone(),
        ..SpoolConfig::default()
    };
    let stats = Arc::new(SpoolStats::default());
    let (tx, rx) = mpsc::channel(16);
    let writer = tokio::spawn(run_writer_with_health(
        config,
        rx,
        stats.clone(),
        signer.clone(),
        None,
        Some(heartbeat_settings(Duration::from_millis(80))),
    ));
    let first = timeout(T, async {
        loop {
            let found = heartbeat_lines(&spool);
            if !found.is_empty() {
                return found;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("a signed sensor.heartbeat in the spool");
    let validator = Validator::new();
    let (event, data) = check(&first[0], &signer, &validator);
    assert_eq!(event.kind(), "sensor.heartbeat");
    assert_eq!(data, serde_json::json!({"interval_secs": 3600}));
    assert_eq!(event.seq, 0);
    drop(tx);
    timeout(T, writer).await.unwrap().unwrap().unwrap();
    assert!(
        stats
            .written_by()
            .contains(&((SENSOR_WIDE.into(), "sensor.heartbeat"), 1))
    );
}

/// Wait until at least `n` `sensor.heartbeat` lines are in the spool.
async fn wait_for_heartbeat(spool: &Path, n: usize) -> Vec<String> {
    timeout(T, async {
        loop {
            let found = heartbeat_lines(spool);
            if found.len() >= n {
                return found;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .unwrap_or_else(|_| panic!("expected at least {n} sensor.heartbeat events in the spool"))
}

/// Verify one heartbeat line: signature, published schema, and the sensor-wide envelope.
fn check_heartbeat(line: &str, signer: &EventSigner, validator: &Validator) -> Event {
    verify_record_with_key(line, &signer.verifying_key()).unwrap();
    let event = Event::from_json(line).unwrap();
    validator.check_all(std::slice::from_ref(&event));
    assert_eq!(event.schema, SCHEMA_VERSION);
    assert_eq!(event.kind(), "sensor.heartbeat");
    assert_eq!(event.sensor.decoy, SENSOR_WIDE);
    assert_eq!(event.sensor.profile, SENSOR_WIDE);
    let none = Endpoint {
        ip: IpAddr::V4(Ipv4Addr::UNSPECIFIED),
        port: 0,
    };
    assert_eq!((event.src, event.dst), (none, none));
    event
}

/// The writer emits at least two signed `sensor.heartbeat` events on a short test interval. The advertised
/// period on the event stays in the configured range; the sleep is the test hook, not a config knob.
#[tokio::test]
async fn heartbeats_are_emitted_signed_and_monotonic() {
    let work = tempfile::tempdir().unwrap();
    let signer = common::test_signer(&work.path().join("state"));
    let spool = work.path().join("spool");
    let config = SpoolConfig {
        dir: spool.clone(),
        ..SpoolConfig::default()
    };
    let stats = Arc::new(SpoolStats::default());
    let (tx, rx) = mpsc::channel(16);
    let writer = tokio::spawn(run_writer_with_health(
        config,
        rx,
        stats.clone(),
        signer.clone(),
        None,
        Some(heartbeat_settings(Duration::from_millis(100))),
    ));
    let found = wait_for_heartbeat(&spool, 2).await;
    drop(tx);
    timeout(T, writer).await.unwrap().unwrap().unwrap();

    let validator = Validator::new();
    let events: Vec<Event> = found
        .iter()
        .map(|l| check_heartbeat(l, &signer, &validator))
        .collect();
    assert!(events.len() >= 2, "{}", events.len());
    let session = events[0].session_id;
    for (i, event) in events.iter().enumerate() {
        assert_eq!(event.seq, u32::try_from(i).unwrap());
        assert_eq!(event.session_id, session);
        match &event.body {
            EventBody::SensorHeartbeat(b) => assert_eq!(b.interval_secs, 3600),
            other => panic!("expected sensor.heartbeat, got {other:?}"),
        }
        if i > 0 {
            assert!(
                event.ts >= events[i - 1].ts,
                "timestamps must be monotonic: {} then {}",
                events[i - 1].ts,
                event.ts
            );
            assert_ne!(event.event_id, events[i - 1].event_id);
        }
    }
}

/// With the heartbeat off (`None`, as when `health.heartbeat_secs` is 0) the writer writes no `sensor.heartbeat`,
/// even if it runs longer than the short interval the emission test uses.
#[tokio::test]
async fn no_heartbeat_is_emitted_when_disabled() {
    assert!(
        Config::parse(&format!("{BASE}[health]\nheartbeat_secs = 0\n"))
            .unwrap()
            .health
            .heartbeat_interval()
            .is_none()
    );
    // The default is on: hourly.
    assert_eq!(
        Config::parse(BASE).unwrap().health.heartbeat_interval(),
        Some(Duration::from_secs(3600))
    );
    let work = tempfile::tempdir().unwrap();
    let signer = common::test_signer(&work.path().join("state"));
    let spool = work.path().join("spool");
    let config = SpoolConfig {
        dir: spool.clone(),
        ..SpoolConfig::default()
    };
    let stats = Arc::new(SpoolStats::default());
    let (tx, rx) = mpsc::channel(16);
    let writer = tokio::spawn(run_writer_with_health(
        config,
        rx,
        stats.clone(),
        signer,
        None,
        None,
    ));
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert!(heartbeat_lines(&spool).is_empty());
    drop(tx);
    timeout(T, writer).await.unwrap().unwrap().unwrap();
    assert!(heartbeat_lines(&spool).is_empty());
    assert_eq!(stats.written.load(Ordering::Relaxed), 0);
}

/// A `sensor.heartbeat` arriving through the decoys' queue is dropped, like `sensor.health`.
#[tokio::test]
async fn heartbeat_from_the_queue_is_dropped() {
    let work = tempfile::tempdir().unwrap();
    let signer = common::test_signer(&work.path().join("state"));
    let spool = work.path().join("spool");
    let config = SpoolConfig {
        dir: spool.clone(),
        ..SpoolConfig::default()
    };
    let stats = Arc::new(SpoolStats::default());
    let (tx, rx) = mpsc::channel(16);
    let writer = tokio::spawn(run_writer_with_health(
        config,
        rx,
        stats.clone(),
        signer,
        None,
        None,
    ));
    let forged =
        Event::sensor_heartbeat("scs".into(), sensor(""), Uuid::now_v7(), 0, 3600).unwrap();
    tx.send(forged).await.unwrap();
    drop(tx);
    timeout(T, writer).await.unwrap().unwrap().unwrap();
    assert!(heartbeat_lines(&spool).is_empty());
    assert_eq!(stats.dropped_error.load(Ordering::Relaxed), 1);
}
