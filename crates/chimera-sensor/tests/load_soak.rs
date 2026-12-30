//! Load and soak test for the session and event limits (#34). Ignored by default so CI stays fast; run it with
//!
//! ```text
//! cargo test --release -p chimera-sensor --test load_soak -- --ignored --nocapture
//! CHIMERA_SOAK_SECS=7200 cargo test --release -p chimera-sensor --test load_soak -- --ignored --nocapture
//! ```
//!
//! See `docs/TESTING.md`. All traffic is synthetic and stays on loopback.

// Test helpers outside `#[test]` functions are not covered by clippy's allow-unwrap-in-tests.
#![allow(clippy::unwrap_used)]
// Test code plays the attacker's side and connects to the decoys (#18 forbids that in the sensor itself).
#![allow(clippy::disallowed_methods)]

use std::collections::HashSet;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use chimera_event::{Environment, Event, SensorInfo};
use chimera_sensor::admission::{Admission, json_line_len};
use chimera_sensor::capture::PasswordPolicy;
use chimera_sensor::config::{LimitsConfig, SpoolConfig, SshConfig, TelnetConfig};
use chimera_sensor::sink::EventSink;
use chimera_sensor::spool::{SpoolStats, run_writer};
use chimera_sensor::ssh::SshDecoy;
use chimera_sensor::telnet::TelnetDecoy;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpSocket, TcpStream};
use tokio::sync::watch;
use tokio::time::timeout;

mod common;

const IO_T: Duration = Duration::from_secs(10);
const DECOY_MAX_SESSIONS: usize = 32;
const DECOY_MAX_PER_SOURCE: usize = 4;
/// Default daily spool cap; `CHIMERA_SOAK_SPOOL_BYTES` overrides it.
const SPOOL_CAP: u64 = 4 * 1024 * 1024;

fn env_u64(name: &str, default: u64) -> u64 {
    std::env::var(name)
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(default)
}

fn sensor() -> SensorInfo {
    SensorInfo {
        sensor_id: common::TEST_SENSOR_ID.into(),
        display_name: None,
        deployment_id: "load".into(),
        environment: Environment::Lab,
        decoy: "telnet".into(),
        profile: "generic-router".into(),
        software: "chimera-sensor load test".into(),
    }
}

/// Resident set size in KiB (Linux only; elsewhere memory is not sampled).
fn rss_kib() -> Option<u64> {
    let status = std::fs::read_to_string("/proc/self/status").ok()?;
    let line = status.lines().find(|l| l.starts_with("VmRSS:"))?;
    line.split_whitespace().nth(1)?.parse().ok()
}

/// (total bytes, largest file, number of files) of the spool directory.
fn dir_bytes(dir: &Path) -> (u64, u64, usize) {
    let (mut total, mut largest, mut files) = (0, 0, 0);
    if let Ok(entries) = std::fs::read_dir(dir) {
        for e in entries {
            let len = e.unwrap().metadata().unwrap().len();
            total += len;
            largest = largest.max(len);
            files += 1;
        }
    }
    (total, largest, files)
}

/// Loopback source addresses: `n` on Linux (the whole 127/8 is local), one elsewhere.
fn sources(n: u64) -> Vec<Ipv4Addr> {
    if cfg!(target_os = "linux") {
        (0..n.clamp(1, 60_000))
            .map(|i| {
                let i = u32::try_from(i).unwrap();
                Ipv4Addr::new(
                    127,
                    0,
                    u8::try_from(i / 250).unwrap(),
                    u8::try_from(i % 250 + 1).unwrap(),
                )
            })
            .collect()
    } else {
        vec![Ipv4Addr::LOCALHOST]
    }
}

async fn read_until(stream: &mut TcpStream, needle: &[u8]) -> bool {
    let mut seen = Vec::new();
    let mut buf = [0u8; 512];
    while !seen.windows(needle.len()).any(|w| w == needle) {
        match timeout(IO_T, stream.read(&mut buf)).await {
            Ok(Ok(n)) if n > 0 => seen.extend_from_slice(&buf[..n]),
            _ => return false,
        }
        if seen.len() > 64 * 1024 {
            return false;
        }
    }
    true
}

#[derive(Default)]
struct Outcomes {
    logins: AtomicU64,
    refused: AtomicU64,
    connect_errors: AtomicU64,
}

/// One synthetic client: connect from `src`, answer the login prompt with one failed attempt, hang up.
async fn one_session(src: Option<Ipv4Addr>, addr: SocketAddr, n: u64, out: &Outcomes) {
    let socket = TcpSocket::new_v4().unwrap();
    if let Some(src) = src
        && socket.bind(SocketAddr::new(IpAddr::V4(src), 0)).is_err()
    {
        out.connect_errors.fetch_add(1, Ordering::Relaxed);
        return;
    }
    let Ok(Ok(mut s)) = timeout(IO_T, socket.connect(addr)).await else {
        out.connect_errors.fetch_add(1, Ordering::Relaxed);
        return;
    };
    if !read_until(&mut s, b"login:").await {
        out.refused.fetch_add(1, Ordering::Relaxed);
        return;
    }
    let user = format!("load{}\r\n", n % 97);
    if s.write_all(user.as_bytes()).await.is_err() || !read_until(&mut s, b"assword:").await {
        out.refused.fetch_add(1, Ordering::Relaxed);
        return;
    }
    let _ = s.write_all(b"not-a-real-password\r\n").await;
    let _ = read_until(&mut s, b"login:").await;
    out.logins.fetch_add(1, Ordering::Relaxed);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "load/soak test: run with --ignored (see docs/TESTING.md)"]
async fn load_and_soak_limits_hold() {
    let secs = env_u64("CHIMERA_SOAK_SECS", 30);
    let clients = env_u64("CHIMERA_LOAD_CLIENTS", 128);
    let spool_cap = env_u64("CHIMERA_SOAK_SPOOL_BYTES", SPOOL_CAP);
    let sample_every = Duration::from_secs(env_u64("CHIMERA_SOAK_SAMPLE_SECS", 5).max(1));

    let dir = tempfile::tempdir().unwrap();
    let spool = SpoolConfig {
        dir: dir.path().join("spool"),
        max_daily_bytes: spool_cap,
        ..SpoolConfig::default()
    };
    let (sink, rx) = EventSink::channel(4096);
    let stats = Arc::new(SpoolStats::default());
    let writer = tokio::spawn(run_writer(
        spool.clone(),
        rx,
        Arc::clone(&stats),
        common::test_signer(&dir.path().join("state")),
    ));
    let limits = LimitsConfig {
        max_sessions: 64,
        max_sessions_per_source: 8,
        connect_burst_per_source: 50,
        connect_per_minute_per_source: 600,
        ..LimitsConfig::default()
    };
    let admission = Arc::new(Admission::new(&limits));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let decoy = Arc::new(
        TelnetDecoy::new(
            TelnetConfig {
                failure_delay_ms: 0,
                max_sessions: DECOY_MAX_SESSIONS,
                max_sessions_per_source: DECOY_MAX_PER_SOURCE,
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
    let server = tokio::spawn(Arc::clone(&decoy).serve(listener, stop_rx));

    let out = Arc::new(Outcomes::default());
    let deadline = Instant::now() + Duration::from_secs(secs);
    let srcs = Arc::new(sources(env_u64("CHIMERA_LOAD_SOURCES", 16)));
    let mut tasks = Vec::new();
    for c in 0..clients {
        let (out, srcs) = (Arc::clone(&out), Arc::clone(&srcs));
        tasks.push(tokio::spawn(async move {
            let mut n = c;
            while Instant::now() < deadline {
                let src = srcs[usize::try_from(n).unwrap() % srcs.len()];
                one_session(Some(src), addr, n, &out).await;
                n += clients;
            }
        }));
    }

    // Sample memory and spool growth while the load runs (CSV on stderr; use --nocapture).
    let started = Instant::now();
    let mut samples: Vec<(u64, Option<u64>)> = Vec::new();
    eprintln!("elapsed_s,rss_kib,spool_bytes,spool_files,written,dropped_cap,logins,refused");
    loop {
        let (bytes, _, files) = dir_bytes(&spool.dir);
        let rss = rss_kib();
        let elapsed = started.elapsed().as_secs();
        eprintln!(
            "{elapsed},{},{bytes},{files},{},{},{},{}",
            rss.map_or_else(|| "-".into(), |r| r.to_string()),
            stats.written.load(Ordering::Relaxed),
            stats.dropped_cap.load(Ordering::Relaxed),
            out.logins.load(Ordering::Relaxed),
            out.refused.load(Ordering::Relaxed),
        );
        samples.push((elapsed, rss));
        let now = Instant::now();
        if now >= deadline {
            break;
        }
        tokio::time::sleep(sample_every.min(deadline - now)).await;
    }
    for t in tasks {
        timeout(Duration::from_secs(60), t).await.unwrap().unwrap();
    }

    // After the load, every session slot came back: the sensor-wide limit admits exactly `max_sessions` again (from
    // fresh documentation-range sources, which are only used as keys here and never contacted), and on Linux a fresh
    // loopback source completes a login. Sources used by the load may have spent their event budget, which is the
    // budget working, not a leak.
    tokio::time::sleep(Duration::from_secs(2)).await;
    let now = tokio::time::Instant::now();
    let mut held = Vec::new();
    for i in 0..limits.max_sessions {
        let ip = IpAddr::V4(Ipv4Addr::new(
            198,
            51,
            100,
            u8::try_from(i / limits.max_sessions_per_source).unwrap(),
        ));
        held.push(admission.admit(ip, now).expect("a slot leaked"));
    }
    assert!(
        admission
            .admit(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 200)), now)
            .is_err()
    );
    drop(held);
    if cfg!(target_os = "linux") {
        // Each try uses a source address the load never used, so no per-source state or busy local port is shared.
        let after = Outcomes::default();
        for i in 1..=30u8 {
            one_session(Some(Ipv4Addr::new(127, 254, 0, i)), addr, 0, &after).await;
            if after.logins.load(Ordering::Relaxed) > 0 {
                break;
            }
            tokio::time::sleep(Duration::from_secs(1)).await;
        }
        assert_eq!(
            after.logins.load(Ordering::Relaxed),
            1,
            "a session is admitted after the load (refused {}, connect errors {}, admission {:?})",
            after.refused.load(Ordering::Relaxed),
            after.connect_errors.load(Ordering::Relaxed),
            admission.stats()
        );
    }

    stop.send(true).unwrap();
    timeout(Duration::from_secs(60), server)
        .await
        .unwrap()
        .unwrap();
    drop(decoy);
    timeout(Duration::from_secs(120), writer)
        .await
        .unwrap()
        .unwrap()
        .unwrap();

    let a = admission.stats();
    let rejected = [
        &a.rejected_rate_limit,
        &a.rejected_per_source,
        &a.rejected_global,
        &a.rejected_decoy_limit,
        &a.rejected_event_budget,
    ]
    .map(|c| c.load(Ordering::Relaxed));
    eprintln!(
        "summary: secs={secs} clients={clients} logins={} refused={} connect_errors={} written={} dropped_cap={} \
         dropped_oversized={} rejected(rate,per_source,global,decoy,budget)={rejected:?} sources_evicted={}",
        out.logins.load(Ordering::Relaxed),
        out.refused.load(Ordering::Relaxed),
        out.connect_errors.load(Ordering::Relaxed),
        stats.written.load(Ordering::Relaxed),
        stats.dropped_cap.load(Ordering::Relaxed),
        stats.dropped_oversized.load(Ordering::Relaxed),
        a.sources_evicted.load(Ordering::Relaxed),
    );

    // The load really exercised the decoy.
    assert!(out.logins.load(Ordering::Relaxed) > 0);
    assert_eq!(stats.dropped_oversized.load(Ordering::Relaxed), 0);
    assert_eq!(stats.dropped_error.load(Ordering::Relaxed), 0);

    // Spool growth is bounded by the daily cap, per file.
    let (_, largest, files) = dir_bytes(&spool.dir);
    assert!(
        largest <= spool_cap,
        "a spool file exceeded the daily cap: {largest}"
    );
    assert!(
        files <= 2 + usize::try_from(secs / 86_400).unwrap(),
        "{files} spool files"
    );

    // Concurrency never exceeded the decoy's cap: replay session starts and ends from the spool, in write order.
    let mut names: Vec<_> = std::fs::read_dir(&spool.dir)
        .unwrap()
        .map(|e| e.unwrap().path())
        .collect();
    names.sort();
    let (mut open, mut peak) = (HashSet::new(), 0usize);
    let (mut budgeted, mut reports, mut starts, mut ends) = (0u64, 0u64, 0u64, 0u64);
    let mut ended = HashSet::new();
    let mut events: Vec<Event> = Vec::new();
    for path in names {
        for line in std::fs::read_to_string(path).unwrap().lines() {
            let mut e = Event::from_json(line).unwrap();
            // The budget is charged on the event as the decoy emits it, before the signature is added.
            e.sig = None;
            if e.kind() == "session.rejected" {
                reports += 1;
            } else {
                budgeted += u64::try_from(json_line_len(&e)).unwrap();
            }
            if e.kind() == "session.end" {
                ended.insert(e.session_id);
                ends += 1;
            }
            if e.kind() == "session.start" {
                starts += 1;
            }
            events.push(e);
        }
    }
    // Replay only sessions that have both a start and an end. A source that has spent its event
    // budget can have its session.end dropped, which would otherwise inflate the concurrent count.
    for e in events {
        match e.kind() {
            "session.start" if ended.contains(&e.session_id) => {
                open.insert(e.session_id);
                peak = peak.max(open.len());
            }
            "session.end" => {
                open.remove(&e.session_id);
            }
            _ => {}
        }
    }
    // The per-source event budget bounds the session events in the spool: each source adds at most its burst plus its
    // daily refill for the time elapsed (exact while no source record was evicted). Rejection reports are capped
    // sensor-wide per minute instead.
    let minutes = started.elapsed().as_secs() / 60 + 1;
    let max_reports = u64::from(limits.max_reject_reports_per_minute) * (minutes + 1);
    eprintln!("session.rejected reports {reports} (cap {max_reports})");
    assert!(reports <= max_reports);
    if a.sources_evicted.load(Ordering::Relaxed) == 0 {
        let elapsed = started.elapsed().as_secs() + 1;
        let per_source = limits.source_burst_bytes + limits.source_bytes_per_day * elapsed / 86_400;
        let bound = (u64::try_from(srcs.len()).unwrap() + 1) * (per_source + 4096);
        eprintln!("budgeted spool bytes {budgeted} (event-budget bound {bound})");
        assert!(
            budgeted <= bound,
            "spool {budgeted} > event-budget bound {bound}"
        );
    }
    let missing_ends = starts.saturating_sub(ends);
    eprintln!(
        "peak concurrent completed sessions in the spool: {peak} (cap {DECOY_MAX_SESSIONS});          session.start={starts} session.end={ends} missing_ends={missing_ends}"
    );
    assert!(
        peak <= DECOY_MAX_SESSIONS,
        "peak {peak} > {DECOY_MAX_SESSIONS}"
    );
    if stats.dropped_cap.load(Ordering::Relaxed) == 0
        && a.events_dropped_budget.load(Ordering::Relaxed) == 0
    {
        assert_eq!(missing_ends, 0, "{missing_ends} sessions never ended");
    }

    // Memory stays bounded: after warm-up (the first quarter), RSS grows by at most 50% plus 32 MiB.
    let rss: Vec<(u64, u64)> = samples
        .iter()
        .filter_map(|(t, r)| r.map(|r| (*t, r)))
        .collect();
    if let (Some(warm), Some(last)) = (rss.iter().find(|(t, _)| *t >= secs / 4), rss.last()) {
        assert!(
            last.1 <= warm.1 + warm.1 / 2 + 32 * 1024,
            "RSS grew from {} KiB to {} KiB",
            warm.1,
            last.1
        );
    }
}

// ---------------------------------------------------------------------------------------------------------------
// SSH decoy
// ---------------------------------------------------------------------------------------------------------------

struct SshClient;

impl russh::client::Handler for SshClient {
    type Error = russh::Error;

    async fn check_server_key(
        &mut self,
        _key: &russh::keys::PublicKeyOrCertificate,
    ) -> Result<bool, Self::Error> {
        Ok(true)
    }
}

/// One synthetic SSH client: connect from `src`, make one failed password attempt, hang up. Returns whether the
/// attempt was answered.
async fn one_ssh_session(src: Ipv4Addr, addr: SocketAddr, n: u64, out: &Outcomes) -> bool {
    let socket = TcpSocket::new_v4().unwrap();
    if socket.bind(SocketAddr::new(IpAddr::V4(src), 0)).is_err() {
        out.connect_errors.fetch_add(1, Ordering::Relaxed);
        return false;
    }
    let Ok(Ok(stream)) = timeout(IO_T, socket.connect(addr)).await else {
        out.connect_errors.fetch_add(1, Ordering::Relaxed);
        return false;
    };
    let config = Arc::new(russh::client::Config::default());
    let Ok(Ok(mut handle)) = timeout(
        IO_T,
        russh::client::connect_stream(config, stream, SshClient),
    )
    .await
    else {
        out.refused.fetch_add(1, Ordering::Relaxed);
        return false;
    };
    let answered = matches!(
        timeout(IO_T, handle.authenticate_password(format!("load{}", n % 97), "not-a-real-password"))
            .await,
        Ok(Ok(r)) if !r.success()
    );
    if answered {
        out.logins.fetch_add(1, Ordering::Relaxed);
    } else {
        out.refused.fetch_add(1, Ordering::Relaxed);
    }
    true
}

/// The SSH decoy under many short sessions from several sources: concurrent sessions never exceed the decoy's
/// limit, every started session ends, memory stays bounded and a session is admitted afterwards. Shorter and
/// smaller than the Telnet run (defaults: 20 s, 24 clients); `CHIMERA_SOAK_SECS` and `CHIMERA_LOAD_CLIENTS`
/// scale it. Loopback only.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "load/soak test: run with --ignored (see docs/TESTING.md)"]
async fn ssh_load_and_soak_limits_hold() {
    const SSH_MAX_SESSIONS: usize = 16;
    let secs = env_u64("CHIMERA_SOAK_SECS", 20);
    let clients = env_u64("CHIMERA_LOAD_CLIENTS", 24);
    let sample_every = Duration::from_secs(env_u64("CHIMERA_SOAK_SAMPLE_SECS", 5).max(1));

    let (sink, mut rx) = EventSink::channel(65_536);
    let limits = LimitsConfig {
        max_sessions: 64,
        max_sessions_per_source: 8,
        connect_burst_per_source: 50,
        connect_per_minute_per_source: 600,
        ..LimitsConfig::default()
    };
    let admission = Arc::new(Admission::new(&limits));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let decoy = Arc::new(
        SshDecoy::new(
            SshConfig {
                failure_delay_ms: 0,
                idle_timeout_secs: 5,
                session_timeout_secs: 20,
                max_sessions: SSH_MAX_SESSIONS,
                max_sessions_per_source: DECOY_MAX_PER_SOURCE,
                // This test loads the sessions, not the key exchange start limits.
                handshake_start_burst: 10_000,
                handshake_starts_per_minute: 60_000,
                handshake_start_burst_per_prefix: 10_000,
                handshake_starts_per_minute_per_prefix: 60_000,
                ..SshConfig::default()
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
    let server = tokio::spawn(Arc::clone(&decoy).serve(listener, stop_rx));

    // Collect the events as they are written, in order (no spool: the limits are what is under test).
    let collector = tokio::spawn(async move {
        let mut events: Vec<(&'static str, uuid::Uuid)> = Vec::new();
        while let Some(e) = rx.recv().await {
            events.push((e.kind(), e.session_id));
        }
        events
    });

    let out = Arc::new(Outcomes::default());
    let deadline = Instant::now() + Duration::from_secs(secs);
    let srcs = Arc::new(sources(env_u64("CHIMERA_LOAD_SOURCES", 8)));
    let mut tasks = Vec::new();
    for c in 0..clients {
        let (out, srcs) = (Arc::clone(&out), Arc::clone(&srcs));
        tasks.push(tokio::spawn(async move {
            let mut n = c;
            while Instant::now() < deadline {
                let src = srcs[usize::try_from(n).unwrap() % srcs.len()];
                one_ssh_session(src, addr, n, &out).await;
                n += clients;
            }
        }));
    }

    let started = Instant::now();
    let mut samples: Vec<(u64, Option<u64>)> = Vec::new();
    eprintln!("elapsed_s,rss_kib,logins,refused,connect_errors");
    loop {
        let rss = rss_kib();
        let elapsed = started.elapsed().as_secs();
        eprintln!(
            "{elapsed},{},{},{},{}",
            rss.map_or_else(|| "-".into(), |r| r.to_string()),
            out.logins.load(Ordering::Relaxed),
            out.refused.load(Ordering::Relaxed),
            out.connect_errors.load(Ordering::Relaxed),
        );
        samples.push((elapsed, rss));
        let now = Instant::now();
        if now >= deadline {
            break;
        }
        tokio::time::sleep(sample_every.min(deadline - now)).await;
    }
    for t in tasks {
        timeout(Duration::from_secs(60), t).await.unwrap().unwrap();
    }

    // Afterwards a fresh source completes a login: no slot leaked.
    if cfg!(target_os = "linux") {
        let after = Outcomes::default();
        for i in 1..=30u8 {
            one_ssh_session(Ipv4Addr::new(127, 254, 0, i), addr, 0, &after).await;
            if after.logins.load(Ordering::Relaxed) > 0 {
                break;
            }
            tokio::time::sleep(Duration::from_secs(1)).await;
        }
        assert_eq!(
            after.logins.load(Ordering::Relaxed),
            1,
            "a session is admitted after the load (admission {:?})",
            admission.stats()
        );
    }

    stop.send(true).unwrap();
    timeout(Duration::from_secs(60), server)
        .await
        .unwrap()
        .unwrap();
    drop(decoy);
    let events = timeout(Duration::from_secs(60), collector)
        .await
        .unwrap()
        .unwrap();

    // Only sessions with both a start and an end count (the per-source event budget may drop either).
    let started_ids: HashSet<_> = events
        .iter()
        .filter(|(k, _)| *k == "session.start")
        .map(|(_, s)| *s)
        .collect();
    let ended_ids: HashSet<_> = events
        .iter()
        .filter(|(k, _)| *k == "session.end")
        .map(|(_, s)| *s)
        .collect();
    let complete: HashSet<_> = started_ids.intersection(&ended_ids).copied().collect();
    let (mut open, mut peak) = (0usize, 0usize);
    for (kind, id) in &events {
        if !complete.contains(id) {
            continue;
        }
        match *kind {
            "session.start" => {
                open += 1;
                peak = peak.max(open);
            }
            "session.end" => open = open.saturating_sub(1),
            _ => {}
        }
    }
    eprintln!(
        "ssh: peak concurrent completed sessions {peak} (cap {SSH_MAX_SESSIONS}); started {} ended {}; logins {}",
        started_ids.len(),
        ended_ids.len(),
        out.logins.load(Ordering::Relaxed)
    );
    assert!(peak <= SSH_MAX_SESSIONS, "peak {peak} > {SSH_MAX_SESSIONS}");
    assert!(
        out.logins.load(Ordering::Relaxed) > 0,
        "no session completed"
    );
    let a = admission.stats();
    if a.events_dropped_budget.load(Ordering::Relaxed) == 0 {
        assert_eq!(started_ids.len(), ended_ids.len(), "sessions never ended");
    }

    // Memory stays bounded: after warm-up (the first quarter), RSS grows by at most 50% plus 32 MiB.
    let rss: Vec<(u64, u64)> = samples
        .iter()
        .filter_map(|(t, r)| r.map(|r| (*t, r)))
        .collect();
    if let (Some(warm), Some(last)) = (rss.iter().find(|(t, _)| *t >= secs / 4), rss.last()) {
        assert!(
            last.1 <= warm.1 + warm.1 / 2 + 32 * 1024,
            "RSS grew from {} KiB to {} KiB",
            warm.1,
            last.1
        );
    }
}
