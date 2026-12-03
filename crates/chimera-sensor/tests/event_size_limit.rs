//! The 64 KiB per-event limit (#71): enforced by the spool writer on the final signed line, and kept out of reach of
//! the decoys' inputs. All traffic here is synthetic and local; addresses in events are documentation ranges.

// Test helpers outside `#[test]` functions are not covered by clippy's allow-unwrap-in-tests.
#![allow(clippy::unwrap_used)]
// Test code plays the attacker's side and connects to the decoys (#18 forbids that in the sensor itself).
#![allow(clippy::disallowed_methods)]

use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

use chimera_event::{
    AuthAttempt, CapturedText, EndReason, Endpoint, Environment, Event, EventBody, HttpRequest,
    MAX_EVENT_BYTES, SensorInfo, SessionEnd, TelnetCommand, TelnetFingerprint, TelnetOption,
};
use chimera_sensor::capture::{self, PasswordPolicy};
use chimera_sensor::config::{HttpConfig, MAX_RAW_INPUT_BYTES, SpoolConfig};
use chimera_sensor::http::HttpDecoy;
use chimera_sensor::signing::EventSigner;
use chimera_sensor::sink::EventSink;
use chimera_sensor::spool::{SpoolStats, run_writer, within_event_limit};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, watch};
use tokio::time::timeout;
use uuid::Uuid;

mod common;
use common::Validator;

/// The largest integer the schema allows (I-JSON).
const MAX_SAFE: u64 = (1 << 53) - 1;
const T: Duration = Duration::from_secs(20);
/// The longest tenant the schema allows.
const LONG_TENANT: &str = "t23456789-123456789-123456789-123456789-123456789-123456789-123";

/// Sensor details at their maximum lengths, so the envelope is as large as a real sensor can make it.
fn big_sensor(decoy: &str) -> SensorInfo {
    SensorInfo {
        sensor_id: common::TEST_SENSOR_ID.into(),
        display_name: Some("D".repeat(64)),
        deployment_id: "d".repeat(128),
        // Production events must carry `sig`; the decoys emit unsigned events and the writer signs them.
        environment: Environment::Lab,
        decoy: decoy.into(),
        profile: "p".repeat(64),
        software: format!("chimera-sensor {}", env!("CARGO_PKG_VERSION")),
    }
}

fn ep(s: &str) -> Endpoint {
    Endpoint::from(s.parse::<SocketAddr>().unwrap())
}

fn event(decoy: &str, body: EventBody) -> Event {
    Event::new(
        LONG_TENANT.into(),
        big_sensor(decoy),
        Uuid::now_v7(),
        u32::MAX,
        ep("[2001:db8:ffff:ffff:ffff:ffff:ffff:ffff]:65535"),
        ep("[2001:db8:ffff:ffff:ffff:ffff:ffff:fffe]:65535"),
        body,
    )
    .unwrap()
}

fn signed_len(signer: &EventSigner, e: &Event) -> usize {
    signer.sign_line(e).unwrap().len()
}

fn attempt(username: &str) -> EventBody {
    EventBody::AuthAttempt(AuthAttempt {
        attempt: 1,
        method: "telnet_login".into(),
        username: CapturedText {
            text: username.into(),
            raw_b64: None,
            truncated: false,
        },
        password: PasswordPolicy::LengthOnly.password(b"secret", 6, false),
        success: false,
    })
}

fn with_username(base: &Event, username: String) -> Event {
    let mut e = base.clone();
    if let EventBody::AuthAttempt(a) = &mut e.body {
        a.username.text = username;
    }
    e
}

#[tokio::test]
async fn signed_line_of_exactly_64_kib_is_written_and_one_byte_more_is_dropped() {
    let work = tempfile::tempdir().unwrap();
    let signer = common::test_signer(&work.path().join("state"));
    let base = event("telnet", attempt(""));
    // ASCII letters serialise one byte each, and the signature has a fixed length: pad to the exact boundary.
    let pad = MAX_EVENT_BYTES - signed_len(&signer, &base);
    let exact = with_username(&base, "a".repeat(pad));
    let over = with_username(&base, "a".repeat(pad + 1));
    assert_eq!(signed_len(&signer, &exact), MAX_EVENT_BYTES);
    assert_eq!(signed_len(&signer, &over), MAX_EVENT_BYTES + 1);
    // The signature is what pushes it over: unsigned, the larger event is comfortably within the limit.
    let unsigned = serde_json::to_vec(&over).unwrap().len();
    assert!(unsigned < MAX_EVENT_BYTES - 150, "unsigned {unsigned}");
    assert!(within_event_limit(&signer.sign_line(&exact).unwrap()));
    assert!(!within_event_limit(&signer.sign_line(&over).unwrap()));

    let spool = work.path().join("spool");
    let config = SpoolConfig {
        dir: spool.clone(),
        ..SpoolConfig::default()
    };
    let stats = Arc::new(SpoolStats::default());
    let (tx, rx) = mpsc::channel(16);
    let writer = tokio::spawn(run_writer(config, rx, stats.clone(), signer.clone()));
    let small = with_username(&base, "after".into());
    for e in [exact.clone(), over, small.clone()] {
        tx.send(e).await.unwrap();
    }
    drop(tx);
    timeout(T, writer).await.unwrap().unwrap().unwrap();

    assert_eq!(stats.written.load(Ordering::Relaxed), 2);
    assert_eq!(stats.dropped_oversized.load(Ordering::Relaxed), 1);
    assert_eq!(stats.dropped_error.load(Ordering::Relaxed), 0);
    let files: Vec<_> = std::fs::read_dir(&spool).unwrap().collect();
    assert_eq!(files.len(), 1);
    let text = std::fs::read_to_string(files[0].as_ref().unwrap().path()).unwrap();
    let lines: Vec<&str> = text.lines().collect();
    assert_eq!(
        lines.len(),
        2,
        "the oversized event is dropped, not truncated"
    );
    assert_eq!(lines[0].len(), MAX_EVENT_BYTES);
    for (line, sent) in lines.iter().zip([&exact, &small]) {
        let v: serde_json::Value = serde_json::from_str(line).unwrap();
        assert_eq!(v["event_id"], sent.event_id.to_string());
        chimera_event::signing::verify_record_with_key(line, &signer.verifying_key()).unwrap();
    }
}

/// A session.end with an empty raw capture, for `session`.
fn small_end(base: &Event, session: Uuid) -> Event {
    let mut raw = PasswordPolicy::LengthOnly.raw_recorder(0);
    raw.record(b"x");
    let mut e = base.clone();
    e.event_id = Uuid::now_v7();
    e.session_id = session;
    e.body = EventBody::SessionEnd(SessionEnd {
        reason: EndReason::ClientClosed,
        duration_ms: 1,
        bytes_in: 1,
        bytes_out: 1,
        auth_attempts: 1,
        raw_input: raw.finish(),
        telnet: None,
        http: None,
        ssh: None,
        events_dropped_oversized: None,
    });
    e
}

/// #86 (PROVISIONAL): a session's oversized drops are reported, signed, on its `session.end` as
/// `events_dropped_oversized`; a session without drops carries no such field; drops whose `session.end` is itself lost
/// are counted locally.
#[tokio::test]
async fn oversized_drops_are_reported_on_the_session_end() {
    let work = tempfile::tempdir().unwrap();
    let signer = common::test_signer(&work.path().join("state"));
    let base = event("telnet", attempt(""));
    let over = |session: Uuid| {
        let mut e = with_username(&base, "a".repeat(MAX_EVENT_BYTES));
        e.event_id = Uuid::now_v7();
        e.session_id = session;
        e
    };
    let (a, b, c) = (Uuid::now_v7(), Uuid::now_v7(), Uuid::now_v7());
    let mut fine_a = with_username(&base, "fine".into());
    fine_a.event_id = Uuid::now_v7();
    fine_a.session_id = a;
    // Session c's session.end is itself too large, so its two drops (and itself) cannot be reported.
    let mut huge_end_c = small_end(&base, c);
    if let EventBody::SessionEnd(end) = &mut huge_end_c.body {
        end.raw_input.b64 = "A".repeat(MAX_EVENT_BYTES);
    }
    let sent = [
        over(a),
        fine_a,
        over(c),
        over(a),
        over(c),
        small_end(&base, b),
        small_end(&base, a),
        huge_end_c,
    ];

    let spool = work.path().join("spool");
    let config = SpoolConfig {
        dir: spool.clone(),
        ..SpoolConfig::default()
    };
    let stats = Arc::new(SpoolStats::default());
    let (tx, rx) = mpsc::channel(16);
    let writer = tokio::spawn(run_writer(config, rx, stats.clone(), signer.clone()));
    for e in sent {
        tx.send(e).await.unwrap();
    }
    drop(tx);
    timeout(T, writer).await.unwrap().unwrap().unwrap();

    assert_eq!(stats.dropped_oversized.load(Ordering::Relaxed), 5);
    assert_eq!(stats.oversized_unreported.load(Ordering::Relaxed), 3);
    assert_eq!(stats.written.load(Ordering::Relaxed), 3);
    let files: Vec<_> = std::fs::read_dir(&spool).unwrap().collect();
    let text = std::fs::read_to_string(files[0].as_ref().unwrap().path()).unwrap();
    let mut ends = Vec::new();
    for line in text.lines() {
        chimera_event::signing::verify_record_with_key(line, &signer.verifying_key()).unwrap();
        let v: serde_json::Value = serde_json::from_str(line).unwrap();
        if v["kind"] != "session.end" {
            assert!(
                v["data"].get("events_dropped_oversized").is_none(),
                "only on session.end: {line}"
            );
        }
        if v["kind"] == "session.end" {
            ends.push((
                v["session_id"].as_str().unwrap().to_owned(),
                v["data"].clone(),
            ));
        }
    }
    assert_eq!(ends.len(), 2);
    assert_eq!(ends[0].0, b.to_string());
    assert!(
        ends[0].1.get("events_dropped_oversized").is_none(),
        "omitted when 0: {}",
        ends[0].1
    );
    assert_eq!(ends[1].0, a.to_string());
    assert_eq!(ends[1].1["events_dropped_oversized"], 2);
    // The reported value is in the schema.
    let parsed: Vec<Event> = text
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    Validator::new().check_all(&parsed);
}

/// Worst-case Telnet events: `auth.attempt` with both credentials at the longest line (4096 bytes) of characters that
/// escape to six bytes each, in `plain` mode, and `session.end` with the largest raw capture and a full fingerprint.
#[test]
fn worst_case_telnet_events_fit_when_signed() {
    let work = tempfile::tempdir().unwrap();
    let signer = common::test_signer(&work.path().join("state"));
    let line = vec![1u8; 4096];
    let auth = event(
        "telnet",
        EventBody::AuthAttempt(AuthAttempt {
            attempt: 10,
            method: "telnet_login".into(),
            username: capture::text(&line, true),
            password: PasswordPolicy::Plain.password(&line, MAX_SAFE, true),
            success: false,
        }),
    );
    // Invalid UTF-8 instead: text grows by three bytes per byte, plus base64.
    let invalid = vec![0xffu8; 4096];
    let auth_invalid = event(
        "telnet",
        EventBody::AuthAttempt(AuthAttempt {
            attempt: 10,
            method: "telnet_login".into(),
            username: capture::text(&invalid, true),
            password: PasswordPolicy::Plain.password(&invalid, MAX_SAFE, true),
            success: false,
        }),
    );
    let mut raw = PasswordPolicy::Plain.raw_recorder(MAX_RAW_INPUT_BYTES);
    raw.record(&vec![0xffu8; 4 * MAX_RAW_INPUT_BYTES]);
    let end = event(
        "telnet",
        EventBody::SessionEnd(SessionEnd {
            reason: EndReason::MaxAttempts,
            duration_ms: MAX_SAFE,
            bytes_in: MAX_SAFE,
            bytes_out: MAX_SAFE,
            auth_attempts: 10,
            raw_input: raw.finish(),
            telnet: Some(TelnetFingerprint {
                options: vec![
                    TelnetOption {
                        command: TelnetCommand::Wont,
                        option: 255,
                    };
                    64
                ],
                options_truncated: true,
            }),
            http: None,
            ssh: None,
            events_dropped_oversized: std::num::NonZeroU32::new(u32::MAX),
        }),
    );
    for e in [&auth, &auth_invalid, &end] {
        let n = signed_len(&signer, e);
        assert!(n <= MAX_EVENT_BYTES, "{} is {n} bytes signed", e.kind());
    }
    Validator::new().check_all(&[auth, auth_invalid, end]);
}

async fn read_to_close(s: &mut TcpStream) {
    let mut buf = [0u8; 4096];
    loop {
        match timeout(T, s.read(&mut buf)).await.unwrap() {
            Ok(0) | Err(_) => break,
            Ok(_) => {}
        }
    }
}

/// The HTTP decoy at its most permissive limits, with `plain` capture (nothing redacted) and a request built to
/// expand as much as possible in JSON: every event it emits fits when signed, and what had to be left out is flagged.
#[tokio::test]
async fn worst_case_http_request_is_bounded_not_dropped() {
    let work = tempfile::tempdir().unwrap();
    let signer = common::test_signer(&work.path().join("state"));
    let config = HttpConfig {
        failure_delay_ms: 0,
        max_head_bytes: 65_536,
        max_headers: 256,
        max_body_bytes: 1024 * 1024,
        max_session_bytes: 4 * 1024 * 1024,
        profile: "p".repeat(64),
        ..HttpConfig::default()
    };
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (sink, mut events) = EventSink::channel(1024);
    let decoy = Arc::new(HttpDecoy::new(
        config,
        LONG_TENANT.into(),
        big_sensor("http"),
        PasswordPolicy::Plain,
        sink,
    ));
    let (stop, stop_rx) = watch::channel(false);
    let server = tokio::spawn(decoy.serve(listener, stop_rx));

    // Target: quotes and backslashes (two bytes each) and invalid UTF-8 (three bytes each, plus base64).
    let mut request = b"POST /".to_vec();
    for i in 0..6000 {
        request.extend_from_slice(match i % 3 {
            0 => b"\"",
            1 => b"\\",
            _ => b"\xff",
        });
    }
    request.extend_from_slice(b" HTTP/1.1\r\n");
    // Headers: control characters escape to six bytes each.
    let value = vec![1u8; 200];
    for i in 0..230 {
        request.extend_from_slice(format!("X-{i:03}: ").as_bytes());
        request.extend_from_slice(&value);
        request.extend_from_slice(b"\r\n");
    }
    let body = vec![0xabu8; 100 * 1024];
    request.extend_from_slice(
        format!(
            "Connection: close\r\nContent-Length: {}\r\n\r\n",
            body.len()
        )
        .as_bytes(),
    );
    assert!(request.len() <= 65_536, "head is {} bytes", request.len());
    request.extend_from_slice(&body);

    let mut s = TcpStream::connect(addr).await.unwrap();
    let _ = s.write_all(&request).await;
    read_to_close(&mut s).await;
    drop(s);
    stop.send(true).unwrap();
    timeout(T, server).await.unwrap().unwrap();
    let mut got = Vec::new();
    while let Ok(e) = events.try_recv() {
        got.push(e);
    }

    let req: Vec<&HttpRequest> = got
        .iter()
        .filter_map(|e| match &e.body {
            EventBody::HttpRequest(r) => Some(r),
            _ => None,
        })
        .collect();
    assert_eq!(req.len(), 1, "{got:#?}");
    let r = req[0];
    assert!(r.target.truncated);
    assert!(r.headers_truncated);
    assert!(!r.headers.is_empty());
    let b = r.body.as_ref().unwrap();
    // Bodies are never stored (SIEM review of #12): only metadata.
    assert!(b.redacted);
    assert_eq!(b.captured_bytes, 0);
    assert!(b.b64.is_empty() && b.sha256.is_empty());
    for e in &got {
        let n = signed_len(&signer, e);
        assert!(n <= MAX_EVENT_BYTES, "{} is {n} bytes signed", e.kind());
    }
    assert!(got.iter().any(|e| e.kind() == "session.end"));
    Validator::new().check_all(&got);
}
