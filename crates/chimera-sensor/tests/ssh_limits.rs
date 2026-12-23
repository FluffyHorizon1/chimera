//! SSH decoy: the per-session request cap and the refusal of requests made before authentication (#22), over a real
//! SSH client on loopback. All traffic here is synthetic and local.

// Test helpers outside `#[test]` functions are not covered by clippy's allow-unwrap-in-tests.
#![allow(clippy::unwrap_used)]
// Test code plays the attacker's side and connects to the decoys (#18 forbids that in the sensor itself).
#![allow(clippy::disallowed_methods)]

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use chimera_event::{EndReason, Environment, Event, EventBody, SensorInfo, SessionEnd};
use chimera_sensor::config::SshConfig;
use chimera_sensor::sink::EventSink;
use chimera_sensor::ssh::SshDecoy;
use tokio::net::TcpListener;
use tokio::sync::{mpsc, watch};
use tokio::task::JoinHandle;
use tokio::time::timeout;

mod common;
use common::{Validator, keyed};

const T: Duration = Duration::from_secs(10);
/// Authentication requests of any method one session may make before the decoy ends it.
const REQUEST_CAP: usize = 64;
/// Socket paths the tests ask for; they must never appear.
const SOCKET_A: &str = "/tmp/chimera-test-never-created-a.sock";
const SOCKET_B: &str = "/tmp/chimera-test-never-created-b.sock";

struct Harness {
    addr: SocketAddr,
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

fn fast() -> SshConfig {
    SshConfig {
        failure_delay_ms: 0,
        idle_timeout_secs: 5,
        session_timeout_secs: 20,
        handshake_start_burst: 10_000,
        handshake_starts_per_minute: 60_000,
        handshake_start_burst_per_prefix: 10_000,
        handshake_starts_per_minute_per_prefix: 60_000,
        ..SshConfig::default()
    }
}

async fn start(config: SshConfig) -> Harness {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (sink, events) = EventSink::channel(1024);
    let decoy = Arc::new(SshDecoy::new(
        config,
        "test-tenant".into(),
        sensor(),
        keyed(),
        4096,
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
    /// Stop the decoy and return every event it wrote, each checked against the JSON Schema.
    async fn stop(self) -> Vec<Event> {
        self.stop.send(true).unwrap();
        timeout(T, self.server).await.unwrap().unwrap();
        let mut events = self.events;
        let validator = Validator::new();
        let mut out = Vec::new();
        while let Ok(e) = events.try_recv() {
            validator.check_value(&serde_json::to_value(&e).unwrap());
            out.push(e);
        }
        out
    }
}

struct Client;

impl russh::client::Handler for Client {
    type Error = russh::Error;

    async fn check_server_key(
        &mut self,
        _key: &russh::keys::PublicKeyOrCertificate,
    ) -> Result<bool, Self::Error> {
        Ok(true)
    }
}

async fn connect(addr: SocketAddr) -> russh::client::Handle<Client> {
    let config = Arc::new(russh::client::Config::default());
    timeout(T, russh::client::connect(config, addr, Client))
        .await
        .unwrap()
        .unwrap()
}

fn session_ends(events: &[Event]) -> Vec<&SessionEnd> {
    events
        .iter()
        .filter_map(|e| match &e.body {
            EventBody::SessionEnd(end) => Some(end),
            _ => None,
        })
        .collect()
}

fn attempts(events: &[Event]) -> usize {
    events
        .iter()
        .filter(|e| matches!(e.body, EventBody::AuthAttempt(_)))
        .count()
}

/// A port nothing listens on right now (bound and released).
fn free_port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

fn nothing_listens_on(port: u16) -> bool {
    std::net::TcpStream::connect_timeout(
        &SocketAddr::from(([127, 0, 0, 1], port)),
        Duration::from_millis(500),
    )
    .is_err()
}

// ---------------------------------------------------------------------------------------------------------------
// The request cap
// ---------------------------------------------------------------------------------------------------------------

/// Requests that are not credential attempts (here the "none" method, which only asks what exists) still count
/// towards the per-session cap, so a client cannot keep one session busy with them. The session ends with
/// `max_attempts`, no request ever succeeds, and none of them is recorded as a credential attempt.
#[tokio::test]
async fn a_session_ends_after_the_request_cap() {
    let h = start(fast()).await;
    let mut c = connect(h.addr).await;
    // At the cap: each of the 64 requests is answered, and none succeeds.
    for n in 1..=REQUEST_CAP {
        let r = timeout(T, c.authenticate_none("root"))
            .await
            .unwrap()
            .unwrap_or_else(|_| panic!("request {n} of {REQUEST_CAP} was not answered"));
        assert!(!r.success(), "request {n} succeeded");
    }
    // Above the cap: the session must not answer another request.
    let extra = timeout(T, c.authenticate_none("root")).await.unwrap();
    assert!(
        extra.is_err(),
        "request {} , above the cap of {REQUEST_CAP}, was answered",
        REQUEST_CAP + 1
    );
    drop(c);
    let events = h.stop().await;
    let ends = session_ends(&events);
    assert_eq!(ends.len(), 1);
    assert_eq!(ends[0].reason, EndReason::MaxAttempts);
    assert_eq!(ends[0].auth_attempts, 0);
    assert_eq!(attempts(&events), 0);
}

/// The cap is per session: a new connection starts from zero.
#[tokio::test]
async fn the_request_cap_is_per_session() {
    let h = start(fast()).await;
    for _ in 0..2 {
        let mut c = connect(h.addr).await;
        for _ in 0..REQUEST_CAP / 2 {
            let r = timeout(T, c.authenticate_none("root")).await.unwrap();
            assert!(!r.unwrap().success());
        }
    }
    let events = h.stop().await;
    let ends = session_ends(&events);
    assert_eq!(ends.len(), 2);
    assert!(ends.iter().all(|e| e.reason != EndReason::MaxAttempts));
}

// ---------------------------------------------------------------------------------------------------------------
// Requests before authentication
// ---------------------------------------------------------------------------------------------------------------

/// Port forwarding, socket forwarding and X11 requests made before any authentication are refused: nothing starts
/// listening, no channel opens, and nothing is recorded as a credential attempt or as a success.
#[tokio::test]
async fn forwarding_requests_before_authentication_are_refused() {
    // A short idle time: a refused request that is simply not answered ends the session quickly.
    let h = start(SshConfig {
        idle_timeout_secs: 1,
        ..fast()
    })
    .await;
    let port = free_port();

    let c = connect(h.addr).await;
    let r = timeout(T, c.tcpip_forward("127.0.0.1", u32::from(port)))
        .await
        .unwrap();
    assert!(
        r.is_err(),
        "a port forward was granted before authentication"
    );
    assert!(nothing_listens_on(port), "a forward listener appeared");
    drop(c);

    let c = connect(h.addr).await;
    let r = timeout(T, c.streamlocal_forward(SOCKET_A)).await.unwrap();
    assert!(
        r.is_err(),
        "a socket forward was granted before authentication"
    );
    assert!(!std::path::Path::new(SOCKET_A).exists());
    drop(c);

    let c = connect(h.addr).await;
    assert!(
        timeout(T, c.channel_open_x11("127.0.0.1", 6000))
            .await
            .unwrap()
            .is_err(),
        "an X11 channel opened before authentication"
    );
    drop(c);

    let c = connect(h.addr).await;
    assert!(
        timeout(T, c.channel_open_direct_streamlocal(SOCKET_B))
            .await
            .unwrap()
            .is_err(),
        "a socket channel opened before authentication"
    );
    drop(c);

    let events = h.stop().await;
    assert_eq!(attempts(&events), 0);
    for end in session_ends(&events) {
        assert_eq!(end.auth_attempts, 0);
    }
    for e in &events {
        if let EventBody::AuthAttempt(a) = &e.body {
            assert!(!a.success);
        }
    }
}

/// A keep-alive that asks for a reply, and a session channel requested before authentication, open nothing and
/// authenticate nothing; the decoy still records the session and later sessions work.
#[tokio::test]
async fn stray_requests_before_authentication_do_not_wedge_the_decoy() {
    let h = start(fast()).await;
    let c = connect(h.addr).await;
    let _ = timeout(T, c.send_keepalive(true)).await.unwrap();
    assert!(
        timeout(T, c.channel_open_session()).await.unwrap().is_err(),
        "a session channel opened before authentication"
    );
    drop(c);

    // A fresh session still gets its password attempt recorded and refused.
    let mut c = connect(h.addr).await;
    let r = timeout(T, c.authenticate_password("root", "synthetic-not-a-secret"))
        .await
        .unwrap()
        .unwrap();
    assert!(!r.success());
    drop(c);

    let events = h.stop().await;
    assert_eq!(attempts(&events), 1);
    assert_eq!(session_ends(&events).len(), 2);
}
