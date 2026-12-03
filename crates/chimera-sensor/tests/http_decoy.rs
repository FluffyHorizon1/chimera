//! End-to-end tests of the HTTP decoy over loopback. All traffic here is synthetic and local.

// Test helpers outside `#[test]` functions are not covered by clippy's allow-unwrap-in-tests.
#![allow(clippy::unwrap_used)]
// Test code plays the attacker's side and connects to the decoys (#18 forbids that in the sensor itself).
#![allow(clippy::disallowed_methods)]

use std::sync::Arc;
use std::time::Duration;

use chimera_event::{
    AuthAttempt, EndReason, Environment, Event, EventBody, HttpRequest, PasswordMode, RejectReason,
    SensorInfo, SessionEnd,
};
use chimera_sensor::capture::PasswordPolicy;
use chimera_sensor::config::HttpConfig;
use chimera_sensor::http::HttpDecoy;
use chimera_sensor::sink::EventSink;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, watch};
use tokio::task::JoinHandle;
use tokio::time::timeout;

mod common;
use common::{Validator, json_lines, keyed, non_plain};

const T: Duration = Duration::from_secs(10);
const TENANT: &str = "test-tenant";

struct Harness {
    addr: std::net::SocketAddr,
    events: mpsc::Receiver<Event>,
    stop: watch::Sender<bool>,
    server: JoinHandle<()>,
}

fn sensor() -> SensorInfo {
    SensorInfo {
        sensor_id: common::TEST_SENSOR_ID.into(),
        display_name: None,
        deployment_id: "test".into(),
        environment: Environment::Lab,
        decoy: String::new(),
        profile: String::new(),
        software: "chimera-sensor test".into(),
    }
}

fn fast() -> HttpConfig {
    HttpConfig {
        failure_delay_ms: 0,
        ..HttpConfig::default()
    }
}

async fn start(config: HttpConfig, policy: PasswordPolicy) -> Harness {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (sink, events) = EventSink::channel(1024);
    let decoy = Arc::new(HttpDecoy::new(
        config,
        TENANT.into(),
        sensor(),
        policy,
        sink,
    ));
    let (stop, stop_rx) = watch::channel(false);
    let server = tokio::spawn(decoy.serve(listener, stop_rx));
    Harness {
        addr,
        events,
        stop,
        server,
    }
}

impl Harness {
    async fn stop(self) -> Vec<Event> {
        self.stop.send(true).unwrap();
        timeout(T, self.server).await.unwrap().unwrap();
        let mut events = self.events;
        let mut out = Vec::new();
        while let Ok(e) = events.try_recv() {
            out.push(e);
        }
        out
    }

    async fn next(&mut self) -> Event {
        timeout(T, self.events.recv()).await.unwrap().unwrap()
    }
}

/// Send `request` on a fresh connection and read until the server closes it.
async fn exchange(addr: std::net::SocketAddr, request: &[u8]) -> String {
    let mut s = TcpStream::connect(addr).await.unwrap();
    // The decoy may close before the whole request is written (limits); that is an expected outcome.
    let _ = s.write_all(request).await;
    read_to_close(&mut s).await
}

async fn read_to_close(s: &mut TcpStream) -> String {
    let mut out = Vec::new();
    let mut buf = [0u8; 4096];
    loop {
        match timeout(T, s.read(&mut buf)).await.unwrap() {
            Ok(0) | Err(_) => break,
            Ok(n) => out.extend_from_slice(&buf[..n]),
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn requests(events: &[Event]) -> Vec<&HttpRequest> {
    events
        .iter()
        .filter_map(|e| match &e.body {
            EventBody::HttpRequest(r) => Some(r),
            _ => None,
        })
        .collect()
}

fn attempts(events: &[Event]) -> Vec<&AuthAttempt> {
    events
        .iter()
        .filter_map(|e| match &e.body {
            EventBody::AuthAttempt(a) => Some(a),
            _ => None,
        })
        .collect()
}

fn end(events: &[Event]) -> &SessionEnd {
    events
        .iter()
        .find_map(|e| match &e.body {
            EventBody::SessionEnd(s) => Some(s),
            _ => None,
        })
        .expect("session.end")
}

#[tokio::test]
async fn serves_login_page_and_keeps_alive() {
    let h = start(fast(), PasswordPolicy::Plain).await;
    let reply = exchange(
        h.addr,
        b"GET / HTTP/1.1\r\nHost: 198.51.100.2\r\nUser-Agent: scan/1.0\r\n\r\n\
          GET /nope HTTP/1.1\r\nHost: 198.51.100.2\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(reply.starts_with("HTTP/1.1 200 OK\r\n"));
    assert!(reply.contains("<form method=\"post\" action=\"/login\">"));
    assert!(reply.contains("HTTP/1.1 404 Not Found\r\n"));

    let events = h.stop().await;
    let reqs = requests(&events);
    assert_eq!(reqs.len(), 2);
    assert_eq!(reqs[0].method.text, "GET");
    assert_eq!(reqs[0].target.text, "/");
    assert_eq!(reqs[0].status, 200);
    assert_eq!(reqs[1].status, 404);
    let ua = reqs[0]
        .headers
        .iter()
        .find(|h| h.name.text == "User-Agent")
        .unwrap();
    assert_eq!(ua.value.text, "scan/1.0");
    let end = end(&events);
    assert_eq!(end.http.as_ref().unwrap().requests, 2);
    assert_eq!(end.reason, EndReason::ClientClosed);
    assert!(events.iter().all(|e| e.sensor.decoy == "http"));
}

#[tokio::test]
async fn records_form_login_attempts() {
    let h = start(fast(), PasswordPolicy::Plain).await;
    let body = "username=admin&password=p%40ssw0rd";
    let req = format!(
        "POST /login HTTP/1.1\r\nHost: x\r\nContent-Type: application/x-www-form-urlencoded\r\n\
         Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    let reply = exchange(h.addr, req.as_bytes()).await;
    assert!(reply.starts_with("HTTP/1.1 200 OK"));
    assert!(reply.contains("Invalid username or password."));

    let events = h.stop().await;
    let a = attempts(&events);
    assert_eq!(a.len(), 1);
    assert_eq!(a[0].method, "http_form");
    assert_eq!(a[0].username.text, "admin");
    assert_eq!(a[0].password.value.as_ref().unwrap().text, "p@ssw0rd");
    assert!(!a[0].success);
    let r = requests(&events)[0];
    let b = r.body.as_ref().unwrap();
    assert_eq!(b.declared_length, Some(body.len() as u64));
    // Bodies are never stored, even in `plain` (SIEM review of #12); the credentials are in the auth.attempt.
    assert_eq!(b.captured_bytes, 0);
    assert!(b.redacted && b.b64.is_empty() && b.sha256.is_empty());
    // The http.request event precedes the attempt it carried.
    let kinds: Vec<_> = events.iter().map(Event::kind).collect();
    assert_eq!(
        kinds,
        [
            "session.start",
            "http.request",
            "auth.attempt",
            "session.end"
        ]
    );
}

#[tokio::test]
async fn basic_auth_challenge_and_attempt() {
    let h = start(fast(), PasswordPolicy::Plain).await;
    let reply = exchange(h.addr, b"GET /admin HTTP/1.0\r\n\r\n").await;
    assert!(reply.starts_with("HTTP/1.1 401 Unauthorized"));
    assert!(reply.contains("WWW-Authenticate: Basic realm=\"Router Login\""));
    // "admin:admin"
    let reply = exchange(
        h.addr,
        b"GET /admin HTTP/1.0\r\nAuthorization: Basic YWRtaW46YWRtaW4=\r\n\r\n",
    )
    .await;
    assert!(reply.starts_with("HTTP/1.1 401"));
    let events = h.stop().await;
    let a = attempts(&events);
    assert_eq!(a.len(), 1);
    assert_eq!(a[0].method, "http_basic");
    assert_eq!(a[0].username.text, "admin");
    assert_eq!(a[0].password.value.as_ref().unwrap().text, "admin");
}

#[tokio::test]
async fn non_plain_modes_leave_no_plaintext_password_in_events() {
    let validator = Validator::new();
    for policy in non_plain() {
        let h = start(fast(), policy.clone()).await;
        let body = "user=root&pass=Body-Secret-1";
        // "root:Basic-Secret-2"
        let req = format!(
            "POST /login?user=root&pwd=Query-Secret-3&PassPhrase=Query-Secret-4 HTTP/1.1\r\nHost: x\r\n\
             Authorization: Basic cm9vdDpCYXNpYy1TZWNyZXQtMg==\r\nProxy-Authorization: Basic Proxy-Secret-5\r\n\
             Content-Length: {}\r\n\r\n{body}",
            body.len()
        );
        // A JSON login on the same connection: not a form, but it carries a password, so its body is withheld too.
        let json_body = r#"{"username":"root","password":"Json-Secret-6"}"#;
        let json_req = format!(
            "POST /api/login HTTP/1.1\r\nHost: x\r\nContent-Type: application/json\r\n\
             Content-Length: {}\r\nConnection: close\r\n\r\n{json_body}",
            json_body.len()
        );
        exchange(h.addr, format!("{req}{json_req}").as_bytes()).await;
        let events = h.stop().await;
        validator.check_all(&events);
        let json = json_lines(&events);
        for (i, secret) in [
            "Body-Secret-1",
            "Basic-Secret-2",
            "Query-Secret-3",
            "Query-Secret-4",
            "Proxy-Secret-5",
            "Json-Secret-6",
            "cm9vdDpCYXNpYy1TZWNyZXQtMg",
        ]
        .into_iter()
        .enumerate()
        {
            assert!(
                !json.contains(secret),
                "{policy:?}: secret #{i} leaked into events"
            );
        }
        let a = attempts(&events);
        assert_eq!(a.len(), 3, "basic, query and form");
        for attempt in &a {
            let p = &attempt.password;
            assert_eq!(p.mode, policy.mode());
            assert!(p.value.is_none() && p.sha256.is_none());
            assert_eq!(
                p.hmac_sha256.is_some(),
                policy.mode() == PasswordMode::HmacSha256
            );
        }
        // Lengths are bytes as received: "Basic-Secret-2", "Query-Secret-3", "Body-Secret-1".
        let lengths: Vec<u64> = a.iter().map(|x| x.password.length).collect();
        assert_eq!(lengths, [14, 14, 13]);
        let r = requests(&events);
        assert_eq!(r.len(), 2);
        assert_eq!(r[0].headers.iter().filter(|h| h.redacted).count(), 2);
        assert!(r[0].body.as_ref().unwrap().redacted);
        assert_eq!(
            r[0].target.text,
            "/login?user=root&pwd=REDACTED&PassPhrase=REDACTED"
        );
        let json_req_body = r[1].body.as_ref().unwrap();
        assert!(json_req_body.redacted && json_req_body.b64.is_empty());
        let raw = &end(&events).raw_input;
        assert_eq!(raw.captured_bytes, 0);
        assert_eq!(raw.sha256, "", "no unkeyed hash of raw input outside plain");
        assert_eq!(
            raw.hmac_sha256.is_some(),
            policy.mode() == PasswordMode::HmacSha256
        );
    }
}

#[tokio::test]
async fn default_keyed_mode_records_known_hmacs_and_bodies_without_passwords() {
    let h = start(fast(), keyed()).await;
    // "admin:hunter2"
    let req = "GET /admin HTTP/1.1\r\nHost: x\r\nAuthorization: Basic YWRtaW46aHVudGVyMg==\r\n\r\n\
               POST /search HTTP/1.1\r\nHost: x\r\nContent-Length: 5\r\nConnection: close\r\n\r\nq=abc";
    exchange(h.addr, req.as_bytes()).await;
    let events = h.stop().await;
    Validator::new().check_all(&events);
    let a = attempts(&events);
    assert_eq!(a.len(), 1);
    let p = &a[0].password;
    assert_eq!(p.mode, PasswordMode::HmacSha256);
    assert_eq!(p.length, 7);
    assert_eq!(p.key_id.as_deref(), Some(common::TEST_ONLY_KEY_ID));
    // Known answer under the test-only key (docs/EVENT_SCHEMA.md).
    assert_eq!(
        p.hmac_sha256.as_deref(),
        Some("8629d712da366318588317f3f98c728c71d4819f843d95db8803c019c561c1e7")
    );
    // A body without any password-like name is not stored either: only its metadata.
    let r = requests(&events);
    let body = r[1].body.as_ref().unwrap();
    assert!(body.redacted);
    assert_eq!(body.captured_bytes, 0);
    assert_eq!(body.declared_length, Some(5));
}

#[tokio::test]
async fn plain_mode_events_validate() {
    let h = start(fast(), PasswordPolicy::Plain).await;
    let body = "username=admin&password=p%40ssw0rd";
    let req = format!(
        "POST /login HTTP/1.1\r\nHost: x\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    exchange(h.addr, req.as_bytes()).await;
    let events = h.stop().await;
    Validator::new().check_all(&events);
    // HTTP raw input carries bodies and cookies, so not even `plain` keeps its bytes or an unkeyed hash.
    let raw = &end(&events).raw_input;
    assert!(raw.captured_bytes == 0 && raw.b64.is_empty() && raw.sha256.is_empty());
    assert!(raw.hmac_sha256.is_none());
    assert_eq!(raw.total_bytes, end(&events).bytes_in);
}

#[tokio::test]
async fn never_reflects_request_content() {
    let h = start(fast(), PasswordPolicy::Plain).await;
    let marker = "zq7f3a";
    let req = format!(
        "GET /{marker}<script>?q={marker} HTTP/1.1\r\nHost: {marker}\r\nX-Probe: {marker}\r\n\
         Connection: close\r\n\r\n"
    );
    let reply = exchange(h.addr, req.as_bytes()).await;
    assert!(reply.starts_with("HTTP/1.1 404"));
    assert!(!reply.contains(marker));
    h.stop().await;
}

#[tokio::test]
async fn binary_probes_are_answered_400_immediately() {
    let h = start(fast(), PasswordPolicy::Plain).await;
    let started = std::time::Instant::now();
    let reply = exchange(h.addr, b"\x16\x03\x01\x00\xa5\x01\x00\x00\xa1\x03\x03").await;
    assert!(reply.starts_with("HTTP/1.1 400 Bad Request"));
    assert!(started.elapsed() < Duration::from_secs(5), "no idle wait");
    let events = h.stop().await;
    let end = end(&events);
    assert_eq!(end.reason, EndReason::ProtocolError);
    assert_eq!(end.raw_input.total_bytes, 11);
    assert!(requests(&events).is_empty());
}

#[tokio::test]
async fn proxy_and_connect_requests_are_not_proxied() {
    let h = start(fast(), PasswordPolicy::Plain).await;
    let reply = exchange(
        h.addr,
        b"CONNECT 192.0.2.1:443 HTTP/1.1\r\nHost: 192.0.2.1:443\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(reply.starts_with("HTTP/1.1 405"));
    let reply = exchange(
        h.addr,
        b"GET http://192.0.2.1/ HTTP/1.1\r\nHost: 192.0.2.1\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(reply.starts_with("HTTP/1.1 404"));
    let events = h.stop().await;
    let reqs = requests(&events);
    assert_eq!(reqs[0].method.text, "CONNECT");
    assert_eq!(reqs[1].target.text, "http://192.0.2.1/");
}

#[tokio::test]
async fn oversized_head_gets_431() {
    let config = HttpConfig {
        max_head_bytes: 256,
        ..fast()
    };
    let h = start(config, PasswordPolicy::Plain).await;
    let mut req = b"GET / HTTP/1.1\r\nX-Pad: ".to_vec();
    req.extend(std::iter::repeat_n(b'a', 600));
    let reply = exchange(h.addr, &req).await;
    assert!(reply.starts_with("HTTP/1.1 431"));
    let events = h.stop().await;
    assert_eq!(end(&events).reason, EndReason::ProtocolError);
}

#[tokio::test]
async fn long_bodies_are_truncated_and_close_the_connection() {
    let config = HttpConfig {
        max_body_bytes: 16,
        ..fast()
    };
    let h = start(config, PasswordPolicy::Plain).await;
    let mut req = b"POST /upload HTTP/1.1\r\nContent-Length: 1000\r\n\r\n".to_vec();
    req.extend(std::iter::repeat_n(b'b', 1000));
    let reply = exchange(h.addr, &req).await;
    assert!(reply.contains("Connection: close"));
    let events = h.stop().await;
    let body = requests(&events)[0].body.clone().unwrap();
    assert_eq!(body.captured_bytes, 0);
    assert!(body.redacted && body.b64.is_empty());
    assert!(body.truncated);
    assert_eq!(body.declared_length, Some(1000));
    assert_eq!(end(&events).reason, EndReason::ByteLimit);
}

#[tokio::test]
async fn request_limit_per_connection() {
    let config = HttpConfig {
        max_requests: 2,
        ..fast()
    };
    let h = start(config, PasswordPolicy::Plain).await;
    let reply = exchange(h.addr, &b"GET / HTTP/1.1\r\n\r\n".repeat(5)).await;
    assert_eq!(reply.matches("HTTP/1.1 200").count(), 2);
    let events = h.stop().await;
    assert_eq!(requests(&events).len(), 2);
    assert_eq!(end(&events).reason, EndReason::MaxRequests);
}

#[tokio::test]
async fn rejected_connections_are_rate_limited_per_source() {
    let config = HttpConfig {
        max_sessions_per_source: 1,
        ..fast()
    };
    let mut h = start(config, PasswordPolicy::Plain).await;
    let held = TcpStream::connect(h.addr).await.unwrap();
    assert_eq!(h.next().await.kind(), "session.start");
    for _ in 0..5 {
        let mut s = TcpStream::connect(h.addr).await.unwrap();
        assert!(read_to_close(&mut s).await.is_empty());
    }
    drop(held);
    let events = h.stop().await;
    let rejected: Vec<_> = events
        .iter()
        .filter_map(|e| match &e.body {
            EventBody::SessionRejected(r) => Some(r),
            _ => None,
        })
        .collect();
    assert_eq!(rejected.len(), 1, "one event per source per window");
    assert_eq!(rejected[0].reason, RejectReason::PerSourceLimit);
    assert_eq!(rejected[0].suppressed, 0);
}

/// #20: password field names hidden by percent-encoding or JSON escapes still withhold the body outside `plain`.
#[tokio::test]
async fn encoded_password_field_names_still_withhold_bodies() {
    for policy in non_plain() {
        let h = start(fast(), policy.clone()).await;
        let form = "user=root&%70assphrase=Enc-Secret-7";
        let json = r#"{"user":"root","\u0070asswd":"Enc-Secret-8"}"#;
        let req = format!(
            "POST /api/data HTTP/1.1\r\nHost: x\r\nContent-Type: application/x-www-form-urlencoded\r\n\
             Content-Length: {}\r\n\r\n{form}\
             POST /api/data HTTP/1.1\r\nHost: x\r\nContent-Type: application/json\r\n\
             Content-Length: {}\r\nConnection: close\r\n\r\n{json}",
            form.len(),
            json.len()
        );
        exchange(h.addr, req.as_bytes()).await;
        let events = h.stop().await;
        let all = json_lines(&events);
        for (i, secret) in ["Enc-Secret-7", "Enc-Secret-8"].into_iter().enumerate() {
            assert!(!all.contains(secret), "{policy:?}: secret #{i} leaked");
        }
        let r = requests(&events);
        assert_eq!(r.len(), 2);
        assert!(r.iter().all(|r| r.body.as_ref().unwrap().redacted));
    }
}

/// #20: a head whose final empty line uses a different line ending from the header before it is still complete.
#[tokio::test]
async fn mixed_line_endings_end_the_head() {
    let h = start(fast(), PasswordPolicy::Plain).await;
    let reply = exchange(
        h.addr,
        b"GET / HTTP/1.1\r\nHost: x\r\nConnection: close\n\r\n",
    )
    .await;
    assert!(reply.starts_with("HTTP/1.1 200"), "{reply}");
    let events = h.stop().await;
    assert_eq!(requests(&events).len(), 1);
}

/// #20: sensor shutdown is not held up by the failed-login delay.
#[tokio::test]
async fn shutdown_interrupts_the_failed_login_delay() {
    let config = HttpConfig {
        failure_delay_ms: 10_000,
        ..fast()
    };
    let mut h = start(config, PasswordPolicy::Plain).await;
    let mut s = TcpStream::connect(h.addr).await.unwrap();
    s.write_all(b"GET /login?user=a&pass=b HTTP/1.1\r\nHost: x\r\n\r\n")
        .await
        .unwrap();
    // session.start, http.request, auth.attempt: the session is now in the delay.
    for _ in 0..3 {
        h.next().await;
    }
    let started = std::time::Instant::now();
    let events = h.stop().await;
    assert!(
        started.elapsed() < Duration::from_secs(5),
        "{:?}",
        started.elapsed()
    );
    assert_eq!(end(&events).reason, EndReason::SensorShutdown);
}

/// Outside `plain`, multipart parts, encoded values, fragments, path parameters, user information and
/// uninspectable bodies are withheld or redacted.
#[tokio::test]
async fn non_plain_capture_redaction_is_fail_safe() {
    for policy in non_plain() {
        let h = start(fast(), policy.clone()).await;
        let multipart = "--b\r\nContent-Disposition: form-data; name=\"=?utf-8?b?cGFzc3dvcmQ=?=\"\r\n\
                         Content-Transfer-Encoding: base64\r\n\r\nTXAtU2VjcmV0LTk=\r\n--b--\r\n";
        // A zip archive header: its contents cannot be inspected.
        let gz = "PK\u{3}\u{4}opaque";
        let req = format!(
            "POST /upload HTTP/1.1\r\nHost: x\r\nContent-Type: multipart/form-data; boundary=b\r\n\
             Content-Length: {}\r\n\r\n{multipart}\
             GET /a?x=1#user=a&pass=Frag-Secret-10 HTTP/1.1\r\nHost: x\r\n\r\n\
             GET /a;pwd=Param-Secret-11 HTTP/1.1\r\nHost: x\r\n\r\n\
             GET http://u:Userinfo-Secret-12@example.test/ HTTP/1.1\r\nHost: x\r\n\r\n\
             GET / HTTP/1.1\r\nHost: x\r\nCookie: sid=1; pass=Cookie-Secret-13\r\n\r\n\
             POST /data HTTP/1.1\r\nHost: x\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{gz}",
            multipart.len(),
            gz.len()
        );
        exchange(h.addr, req.as_bytes()).await;
        let events = h.stop().await;
        Validator::new().check_all(&events);
        let all = json_lines(&events);
        for (i, secret) in [
            "TXAtU2VjcmV0LTk",
            "Frag-Secret-10",
            "Param-Secret-11",
            "Userinfo-Secret-12",
            "Cookie-Secret-13",
        ]
        .into_iter()
        .enumerate()
        {
            assert!(!all.contains(secret), "{policy:?}: secret #{i} leaked");
        }
        let r = requests(&events);
        assert_eq!(r.len(), 6);
        assert!(r[0].body.as_ref().unwrap().redacted);
        assert_eq!(r[1].target.text, "/a?x=1#user=a&pass=REDACTED");
        assert_eq!(r[2].target.text, "/a;pwd=REDACTED");
        assert_eq!(r[3].target.text, "http://REDACTED@example.test/");
        assert!(r[4].headers.iter().any(|h| h.redacted));
        assert!(
            r[5].body.as_ref().unwrap().redacted,
            "compressed body withheld"
        );
    }
}

/// SIEM review of #12: in every password mode, bodies are never stored, `Cookie` values are withheld, and
/// secret-like target parameters are redacted.
#[tokio::test]
async fn bodies_cookies_and_secret_parameters_are_never_stored() {
    for policy in [PasswordPolicy::Plain, PasswordPolicy::LengthOnly] {
        let h = start(fast(), policy).await;
        let body = "comment=hello";
        let req = format!(
            "POST /search?q=router&access_token=SYNTHETIC1&x-api-key=SYNTHETIC2 HTTP/1.1\r\nHost: x\r\n\
             Cookie: sid=SYNTHETIC3; theme=dark\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        );
        exchange(h.addr, req.as_bytes()).await;
        let events = h.stop().await;
        let r = requests(&events)[0];
        let b = r.body.as_ref().unwrap();
        assert!(b.redacted && b.b64.is_empty() && b.sha256.is_empty() && b.captured_bytes == 0);
        assert_eq!(b.declared_length, Some(body.len() as u64));
        let cookie = r
            .headers
            .iter()
            .find(|h| h.name.text.eq_ignore_ascii_case("cookie"))
            .unwrap();
        assert!(cookie.redacted && cookie.value.text.is_empty());
        assert_eq!(
            r.target.text,
            "/search?q=router&access_token=REDACTED&x-api-key=REDACTED"
        );
        let line = serde_json::to_string(&events).unwrap();
        for (i, secret) in ["SYNTHETIC1", "SYNTHETIC2", "SYNTHETIC3", "hello", "aGVsbG8"]
            .into_iter()
            .enumerate()
        {
            assert!(!line.contains(secret), "secret #{i} stored");
        }
        Validator::new().check_all(&events);
    }
}

/// Profiles (#23): the selected profile's title and `Server` header are presented, and explicit settings win.
#[tokio::test]
async fn profiles_select_title_and_server_header_and_explicit_settings_win() {
    let h = start(
        HttpConfig {
            profile: "generic-camera-web".into(),
            ..fast()
        },
        PasswordPolicy::Plain,
    )
    .await;
    let reply = exchange(h.addr, b"GET / HTTP/1.1\r\nConnection: close\r\n\r\n").await;
    assert!(reply.contains("\r\nServer: WebServer\r\n"), "{reply}");
    assert!(reply.contains("<title>Network Camera</title>"), "{reply}");
    let reply = exchange(h.addr, b"GET /admin HTTP/1.1\r\nConnection: close\r\n\r\n").await;
    let events = h.stop().await;
    assert!(
        events
            .iter()
            .all(|e| e.sensor.profile == "generic-camera-web")
    );
    drop(reply);

    let h = start(
        HttpConfig {
            profile: "generic-printer-web".into(),
            server_header: Some("srv".into()),
            title: Some("Front Desk".into()),
            ..fast()
        },
        PasswordPolicy::Plain,
    )
    .await;
    let reply = exchange(h.addr, b"GET / HTTP/1.1\r\nConnection: close\r\n\r\n").await;
    assert!(reply.contains("\r\nServer: srv\r\n"), "{reply}");
    assert!(reply.contains("<title>Front Desk</title>"), "{reply}");
    assert!(!reply.contains("Printer Status"));
    h.stop().await;
}

/// #125: the suppression list built from a password contains the HMAC a real HTTP form login carries, with the
/// password sent `%XX`- and `+`-encoded (the list holds the decoded bytes the decoy hashes).
#[tokio::test]
async fn suppression_list_contains_the_hmac_of_an_http_form_login() {
    let h = start(fast(), keyed()).await;
    // "p@ss wörd+1": `%40`, `+` for space, UTF-8 `%C3%B6`, and `%2B` for a literal plus.
    let body = "username=admin&password=p%40ss+w%C3%B6rd%2B1";
    let req = format!(
        "POST /login HTTP/1.1\r\nHost: x\r\nContent-Type: application/x-www-form-urlencoded\r\n\
         Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    exchange(h.addr, req.as_bytes()).await;
    let events = h.stop().await;
    let a = attempts(&events);
    assert_eq!(a.len(), 1);
    assert_eq!(a[0].method, "http_form");
    let hmac = a[0].password.hmac_sha256.clone().unwrap();
    let PasswordPolicy::HmacSha256(key) = keyed() else {
        unreachable!()
    };
    let list = "admin\np@ss wörd+1\r\n";
    let (built, _) = chimera_sensor::suppression::build(&key, TENANT, list.as_bytes()).unwrap();
    assert!(
        built.hmac_sha256.contains(&hmac),
        "the event's HMAC is not in the list"
    );
    // The encoded form is not what the decoy hashes.
    let (encoded, _) =
        chimera_sensor::suppression::build(&key, TENANT, "p%40ss+w%C3%B6rd%2B1\n".as_bytes())
            .unwrap();
    assert!(!encoded.hmac_sha256.contains(&hmac));
}
