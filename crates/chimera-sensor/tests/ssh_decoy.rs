//! End-to-end tests of the SSH decoy (#22 phases 1 and 2), over loopback. All traffic here is synthetic and local.

// Test helpers outside `#[test]` functions are not covered by clippy's allow-unwrap-in-tests.
#![allow(clippy::unwrap_used)]
// Test code plays the attacker's side and connects to the decoys (#18 forbids that in the sensor itself).
#![allow(clippy::disallowed_methods)]

use std::sync::Arc;
use std::time::Duration;

use chimera_event::{
    AuthAttempt, EndReason, Environment, Event, EventBody, PasswordMode, SensorInfo, SshHandshake,
    SshStage,
};
use chimera_sensor::admission::Admission;
use chimera_sensor::capture::PasswordPolicy;
use chimera_sensor::config::{LimitsConfig, SshConfig};
use chimera_sensor::sink::EventSink;
use chimera_sensor::ssh::SshDecoy;
use russh::client::KeyboardInteractiveAuthResponse;
use sha2::{Digest, Sha256};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, watch};
use tokio::task::JoinHandle;
use tokio::time::timeout;

mod common;
use common::{Validator, keyed};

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

async fn start(config: SshConfig) -> Harness {
    start_with(config, LimitsConfig::default()).await
}

async fn start_with(config: SshConfig, limits: LimitsConfig) -> Harness {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (sink, events) = EventSink::channel(1024);
    let decoy = Arc::new(
        SshDecoy::new(config, TENANT.into(), sensor(), keyed(), 4096, sink)
            .with_admission(Arc::new(Admission::new(&limits))),
    );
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

    /// Events of one session, up to its `session.end`.
    async fn session(&mut self) -> Vec<Event> {
        let mut out = Vec::new();
        loop {
            let e = timeout(T, self.events.recv()).await.unwrap().unwrap();
            let done = e.kind() == "session.end";
            out.push(e);
            if done {
                return out;
            }
        }
    }
}

/// A client `SSH_MSG_KEXINIT` packet with the given ten name-lists (synthetic).
fn kexinit_packet(lists: [&str; 10]) -> Vec<u8> {
    let mut payload = vec![20u8];
    payload.extend_from_slice(&[9u8; 16]);
    for l in lists {
        payload.extend_from_slice(&(l.len() as u32).to_be_bytes());
        payload.extend_from_slice(l.as_bytes());
    }
    payload.extend_from_slice(&[0, 0, 0, 0, 0]);
    let padding = 4 + (8 - (5 + payload.len() + 4) % 8) % 8;
    let mut p = ((1 + payload.len() + padding) as u32)
        .to_be_bytes()
        .to_vec();
    p.push(padding as u8);
    p.extend_from_slice(&payload);
    p.extend(std::iter::repeat_n(0u8, padding));
    p
}

const LISTS: [&str; 10] = [
    "curve25519-sha256,diffie-hellman-group14-sha256",
    "ssh-ed25519,rsa-sha2-256",
    "aes128-ctr,aes256-ctr",
    "aes256-ctr",
    "hmac-sha2-256",
    "hmac-sha1",
    "none",
    "none",
    "",
    "",
];

fn handshakes(events: &[Event]) -> Vec<&SshHandshake> {
    events
        .iter()
        .filter_map(|e| match &e.body {
            EventBody::SshHandshake(h) => Some(h),
            _ => None,
        })
        .collect()
}

fn end(events: &[Event]) -> &chimera_event::SessionEnd {
    events
        .iter()
        .find_map(|e| match &e.body {
            EventBody::SessionEnd(s) => Some(s),
            _ => None,
        })
        .unwrap()
}

/// Read the decoy's identification line.
async fn read_server_hello(s: &mut TcpStream) -> Vec<u8> {
    let mut seen = Vec::new();
    let mut buf = [0u8; 2048];
    while !seen.contains(&b'\n') {
        let n = timeout(T, s.read(&mut buf)).await.unwrap().unwrap();
        assert!(n > 0, "decoy closed early");
        seen.extend_from_slice(&buf[..n]);
    }
    seen
}

/// Quick refusals, and key exchange start limits out of the way (tests of those set their own).
fn fast() -> SshConfig {
    SshConfig {
        failure_delay_ms: 0,
        handshake_start_burst: 10_000,
        handshake_starts_per_minute: 60_000,
        handshake_start_burst_per_prefix: 10_000,
        handshake_starts_per_minute_per_prefix: 60_000,
        ..SshConfig::default()
    }
}

/// Every event passes the published schema and the reader's envelope rules.
fn validate(events: &[Event]) {
    Validator::new().check_all(events);
    for e in events {
        let line = serde_json::to_string(e).unwrap();
        Event::from_json(&line).unwrap_or_else(|err| panic!("{err}: {line}"));
    }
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

#[tokio::test]
async fn records_version_and_hassh_from_the_clear_text_offer() {
    let mut h = start(fast()).await;
    let mut s = TcpStream::connect(h.addr).await.unwrap();
    let hello = read_server_hello(&mut s).await;
    assert!(hello.starts_with(b"SSH-2.0-sshd\r\n"), "{hello:?}");
    let packet = kexinit_packet(LISTS);
    s.write_all(b"SSH-2.0-Synthetic_1.0\r\n").await.unwrap();
    s.write_all(&packet).await.unwrap();
    // The client gives up before the key exchange.
    s.shutdown().await.unwrap();
    let mut rest = Vec::new();
    let _ = timeout(T, s.read_to_end(&mut rest)).await.unwrap();
    let events = h.session().await;
    h.stop().await;
    validate(&events);
    let kinds: Vec<_> = events.iter().map(Event::kind).collect();
    assert_eq!(kinds, ["session.start", "ssh.handshake", "session.end"]);
    for e in &events {
        assert_eq!(e.sensor.decoy, "ssh");
        assert_eq!(e.sensor.profile, "generic-linux-server");
    }
    let hs = handshakes(&events);
    assert_eq!(hs[0].stage, SshStage::Kexinit);
    assert_eq!(hs[0].client_version, "SSH-2.0-Synthetic_1.0");
    assert!(!hs[0].client_version_truncated);
    assert_eq!(
        hs[0].hassh.as_deref(),
        Some("e43f5f36f5e718da5a7810ac99fa0938")
    );
    assert_eq!(
        hs[0].hassh_algorithms.as_deref(),
        Some(
            "curve25519-sha256,diffie-hellman-group14-sha256;aes128-ctr,aes256-ctr;hmac-sha2-256;none"
        )
    );
    assert_eq!(
        hs[0].server_host_key_algorithms.as_deref(),
        Some("ssh-ed25519,rsa-sha2-256")
    );
    let end = end(&events);
    assert!(
        matches!(
            end.reason,
            EndReason::ClientClosed | EndReason::ProtocolError
        ),
        "{:?}",
        end.reason
    );
    assert_eq!(end.auth_attempts, 0);
    let ssh = end.ssh.as_ref().unwrap();
    assert_eq!(ssh.kexinit_bytes.get(), packet.len() as u32);
    assert!(ssh.publickey_offers.is_none() && ssh.publickey_sha256.is_none());
    assert!(end.telnet.is_none() && end.http.is_none());
    // Never any raw bytes or hash for SSH.
    assert!(end.raw_input.b64.is_empty() && end.raw_input.captured_bytes == 0);
    assert!(end.raw_input.hmac_sha256.is_none() && end.raw_input.sha256.is_empty());
}

#[tokio::test]
async fn version_only_sessions_record_stage_version_and_no_ssh_summary() {
    let mut h = start(fast()).await;
    let mut s = TcpStream::connect(h.addr).await.unwrap();
    read_server_hello(&mut s).await;
    // Controls and a bidi override in the version are replaced; the client then hangs up.
    s.write_all("SSH-2.0-Go\u{202e}x\x1b[2J\r\n".as_bytes())
        .await
        .unwrap();
    s.shutdown().await.unwrap();
    let events = h.session().await;
    h.stop().await;
    validate(&events);
    let hs = handshakes(&events);
    assert_eq!(hs.len(), 1);
    assert_eq!(hs[0].stage, SshStage::Version);
    assert_eq!(hs[0].client_version, "SSH-2.0-Go\u{fffd}x\u{fffd}[2J");
    assert!(hs[0].hassh.is_none());
    let end = end(&events);
    assert!(
        matches!(
            end.reason,
            EndReason::ClientClosed | EndReason::ProtocolError
        ),
        "{:?}",
        end.reason
    );
    assert!(end.ssh.is_none(), "absent means 0");
}

#[tokio::test]
async fn non_ssh_clients_get_no_handshake_event() {
    let mut h = start(fast()).await;
    for probe in [
        b"GET / HTTP/1.1\r\nHost: x\r\n\r\n".as_slice(),
        b"\x16\x03\x01\x00\xa5",
        b"root\r\n",
    ] {
        let mut s = TcpStream::connect(h.addr).await.unwrap();
        s.write_all(probe).await.unwrap();
        s.shutdown().await.unwrap();
        let events = h.session().await;
        validate(&events);
        assert!(handshakes(&events).is_empty(), "{probe:?}");
        assert!(end(&events).ssh.is_none());
        assert_ne!(end(&events).reason, EndReason::MaxAttempts);
    }
    h.stop().await;
}

#[tokio::test]
async fn a_long_version_is_cut_and_flagged() {
    let mut h = start(fast()).await;
    let mut s = TcpStream::connect(h.addr).await.unwrap();
    read_server_hello(&mut s).await;
    let long = format!("SSH-2.0-{}\r\n", "v".repeat(600));
    s.write_all(long.as_bytes()).await.unwrap();
    // A packet that is not a KEXINIT.
    let mut packet = kexinit_packet(LISTS);
    packet[5] = 21;
    let _ = s.write_all(&packet).await;
    let _ = s.shutdown().await;
    let events = h.session().await;
    h.stop().await;
    validate(&events);
    let hs = handshakes(&events);
    assert_eq!(hs.len(), 1);
    assert_eq!(hs[0].stage, SshStage::Version);
    assert_eq!(hs[0].client_version.len(), 255);
    assert!(hs[0].client_version_truncated);
    assert_eq!(attempts(&events).len(), 0);
}

#[tokio::test]
async fn sessions_are_bounded_in_time_and_bytes() {
    // Idle: the client sends half a version line and waits.
    let mut h = start(SshConfig {
        idle_timeout_secs: 1,
        ..fast()
    })
    .await;
    let mut s = TcpStream::connect(h.addr).await.unwrap();
    s.write_all(b"SSH-2.0-sl").await.unwrap();
    let events = h.session().await;
    assert_eq!(end(&events).reason, EndReason::IdleTimeout);
    assert!(handshakes(&events).is_empty());
    drop(s);
    h.stop().await;

    // Bytes: a KEXINIT that announces more than the session may read.
    let mut h = start(SshConfig {
        max_session_bytes: 512,
        ..fast()
    })
    .await;
    let mut s = TcpStream::connect(h.addr).await.unwrap();
    s.write_all(b"SSH-2.0-big\r\n").await.unwrap();
    let big = "a".repeat(4000);
    let packet = kexinit_packet([&big, "", "", "", "", "", "", "", "", ""]);
    let _ = s.write_all(&packet).await;
    let events = h.session().await;
    h.stop().await;
    validate(&events);
    let end = end(&events);
    assert_eq!(end.reason, EndReason::ByteLimit);
    assert!(end.bytes_in <= 512);
    assert_eq!(end.raw_input.total_bytes, end.bytes_in);
    assert_eq!(handshakes(&events)[0].stage, SshStage::Version);
}

#[tokio::test]
async fn plain_mode_keeps_no_raw_bytes_for_ssh() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (sink, mut events) = EventSink::channel(64);
    let decoy = Arc::new(SshDecoy::new(
        fast(),
        TENANT.into(),
        sensor(),
        PasswordPolicy::Plain,
        4096,
        sink,
    ));
    let (stop, stop_rx) = watch::channel(false);
    let server = tokio::spawn(decoy.serve(listener, stop_rx));
    let mut s = TcpStream::connect(addr).await.unwrap();
    s.write_all(b"SSH-2.0-p\r\n").await.unwrap();
    s.shutdown().await.unwrap();
    let mut got = Vec::new();
    loop {
        let e = timeout(T, events.recv()).await.unwrap().unwrap();
        let done = e.kind() == "session.end";
        got.push(e);
        if done {
            break;
        }
    }
    stop.send(true).unwrap();
    timeout(T, server).await.unwrap().unwrap();
    let raw = &end(&got).raw_input;
    assert!(raw.b64.is_empty() && raw.captured_bytes == 0 && raw.sha256.is_empty());
    assert_eq!(raw.total_bytes, 11);
}

// ---------------------------------------------------------------------------------------------------------------
// Phase 2: credentials over a real SSH client (russh), all synthetic and local.
// ---------------------------------------------------------------------------------------------------------------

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

async fn connect(addr: std::net::SocketAddr) -> russh::client::Handle<Client> {
    let config = Arc::new(russh::client::Config::default());
    timeout(T, russh::client::connect(config, addr, Client))
        .await
        .unwrap()
        .unwrap()
}

/// "pässwörd" (10 UTF-8 bytes) under the TEST-ONLY key: the same HMAC as the Telnet decoy's test, so SSH passwords
/// correlate with the other decoys' under one key_id.
const PASSWORD: &str = "pässwörd";
const PASSWORD_HMAC: &str = "c2d786a6125fad443fe25e59a477ece9ba1ba167b354453317f7ebf36c216f7a";

#[tokio::test]
async fn password_attempts_are_recorded_refused_and_limited() {
    let mut h = start(fast()).await;
    let mut c = connect(h.addr).await;
    for i in 0..3 {
        let r = c.authenticate_password("root", PASSWORD).await;
        match r {
            Ok(r) => assert!(!r.success(), "attempt {i} succeeded"),
            // The third attempt ends the session.
            Err(_) => assert_eq!(i, 2),
        }
    }
    let events = h.session().await;
    h.stop().await;
    validate(&events);
    let kinds: Vec<_> = events.iter().map(Event::kind).collect();
    assert_eq!(
        kinds,
        [
            "session.start",
            "ssh.handshake",
            "auth.attempt",
            "auth.attempt",
            "auth.attempt",
            "session.end"
        ]
    );
    assert_eq!(handshakes(&events)[0].stage, SshStage::Kexinit);
    for (i, a) in attempts(&events).into_iter().enumerate() {
        assert_eq!(a.attempt, i as u32 + 1);
        assert_eq!(a.method, "ssh_password");
        assert_eq!(a.username.text, "root");
        assert!(!a.success);
        assert_eq!(a.password.mode, PasswordMode::HmacSha256);
        assert_eq!(a.password.length, 10);
        assert_eq!(a.password.key_id.as_deref(), Some(common::TEST_ONLY_KEY_ID));
        assert_eq!(a.password.hmac_sha256.as_deref(), Some(PASSWORD_HMAC));
        assert!(a.password.value.is_none());
    }
    let end = end(&events);
    assert_eq!(end.reason, EndReason::MaxAttempts);
    assert_eq!(end.auth_attempts, 3);
    assert!(end.raw_input.b64.is_empty() && end.raw_input.hmac_sha256.is_none());
    assert!(end.ssh.as_ref().unwrap().publickey_offers.is_none());
    // No password ever appears in clear in the events.
    assert!(!common::json_lines(&events).contains("pässwörd"));
}

/// Nothing ever authenticates, so no session channel, command, shell or port forward exists. A client that opens
/// one anyway (before or after failed attempts) is refused, and a forward to a loopback listener that this test
/// owns never connects there.
#[tokio::test]
async fn no_channel_command_or_forward_is_ever_available() {
    let canary = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    canary.set_nonblocking(true).unwrap();
    let canary_port = canary.local_addr().unwrap().port();
    let marker = std::env::temp_dir().join(format!("chimera-ssh-marker-{canary_port}"));
    let _ = std::fs::remove_file(&marker);

    let h = start(SshConfig {
        max_attempts: 10,
        ..fast()
    })
    .await;
    let c = connect(h.addr).await;
    // Before any authentication attempt.
    assert!(
        timeout(T, c.channel_open_session()).await.unwrap().is_err(),
        "a session channel opened before authentication"
    );
    // The connection may have been dropped by now; the rest is best effort on a fresh connection.
    let mut c = connect(h.addr).await;
    let r = c
        .authenticate_password(format!("$(touch {})", marker.display()), "x")
        .await;
    assert!(!r.unwrap().success());
    for attempt in 0..2 {
        let opened = timeout(
            T,
            c.channel_open_direct_tcpip("127.0.0.1", u32::from(canary_port), "127.0.0.1", 12345),
        )
        .await
        .unwrap();
        assert!(opened.is_err(), "attempt {attempt}: a forward opened");
        let opened = timeout(T, c.channel_open_session()).await.unwrap();
        assert!(
            opened.is_err(),
            "attempt {attempt}: a session channel opened"
        );
        // Whether the connection survives the refusal is up to the SSH library; a new one must not either.
        c = connect(h.addr).await;
        let r = c.authenticate_password("root", "http://127.0.0.1/x").await;
        assert!(!r.unwrap().success());
    }
    drop(c);
    // Keyboard-interactive and publickey leave the decoy without a channel as well.
    let mut c = connect(h.addr).await;
    let r = c.authenticate_none("root").await.unwrap();
    assert!(!r.success());
    assert!(timeout(T, c.channel_open_session()).await.unwrap().is_err());
    drop(c);
    let events = h.stop().await;
    for e in &events {
        if let EventBody::AuthAttempt(a) = &e.body {
            assert!(!a.success);
        }
    }
    assert!(
        matches!(canary.accept(), Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock),
        "the decoy connected to a host named by the client"
    );
    assert!(!marker.exists(), "client input was executed");
}

#[tokio::test]
async fn keyboard_interactive_rounds_capture_the_first_response_and_share_the_budget() {
    let mut h = start(SshConfig {
        max_attempts: 2,
        ..fast()
    })
    .await;
    let mut c = connect(h.addr).await;
    let r = c
        .authenticate_keyboard_interactive_start("admin", None::<String>)
        .await
        .unwrap();
    match r {
        KeyboardInteractiveAuthResponse::InfoRequest { prompts, .. } => {
            assert_eq!(prompts.len(), 1, "exactly one prompt per round");
            assert_eq!(prompts[0].prompt, "Password: ");
            assert!(!prompts[0].echo);
        }
        other => panic!("{other:?}"),
    }
    // A second response is ignored (no field records it).
    let r = c
        .authenticate_keyboard_interactive_respond(vec![PASSWORD.into(), "ignored-extra".into()])
        .await
        .unwrap();
    assert!(
        matches!(r, KeyboardInteractiveAuthResponse::Failure { .. }),
        "{r:?}"
    );
    // A password attempt uses the second (last) of the shared attempts.
    let _ = c.authenticate_password("admin", "x").await;
    let events = h.session().await;
    h.stop().await;
    validate(&events);
    let a = attempts(&events);
    assert_eq!(a.len(), 2);
    assert_eq!(a[0].method, "ssh_keyboard_interactive");
    assert_eq!(a[0].attempt, 1);
    assert_eq!(a[0].username.text, "admin");
    assert_eq!(a[0].password.length, 10);
    assert_eq!(a[0].password.hmac_sha256.as_deref(), Some(PASSWORD_HMAC));
    assert_eq!(a[1].method, "ssh_password");
    assert_eq!(a[1].attempt, 2);
    assert_eq!(a[1].password.length, 1);
    assert!(!common::json_lines(&events).contains("ignored-extra"));
    let end = end(&events);
    assert_eq!(end.reason, EndReason::MaxAttempts);
    assert_eq!(end.auth_attempts, 2);
}

#[tokio::test]
async fn publickey_offers_are_counted_with_distinct_fingerprints_and_never_succeed() {
    let mut h = start(fast()).await;
    let mut c = connect(h.addr).await;
    let keys: Vec<_> = (0..10)
        .map(|_| chimera_sensor::ssh_host_key::ephemeral().unwrap())
        .collect();
    let fingerprint = |k: &russh::keys::PrivateKey| -> String {
        let blob = k.public_key().to_bytes().unwrap();
        Sha256::digest(&blob)
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect()
    };
    // The first key twice, then nine more distinct keys: 11 offers, 10 distinct keys.
    for k in std::iter::once(&keys[0]).chain(&keys) {
        let key = russh::keys::PrivateKeyWithHashAlg::new(Arc::new(k.clone()), None);
        let r = c.authenticate_publickey("deploy", key).await.unwrap();
        assert!(!r.success());
    }
    c.disconnect(russh::Disconnect::ByApplication, "", "")
        .await
        .unwrap();
    let events = h.session().await;
    h.stop().await;
    validate(&events);
    assert!(
        attempts(&events).is_empty(),
        "a publickey offer is never an auth.attempt"
    );
    let end = end(&events);
    assert_eq!(end.auth_attempts, 0);
    let ssh = end.ssh.as_ref().unwrap();
    assert_eq!(ssh.publickey_offers.map(|n| n.get()), Some(11));
    let listed = ssh.publickey_sha256.as_ref().unwrap();
    // The first 8 distinct keys seen, sorted; the other two only set the flag.
    let mut want: Vec<String> = keys[..8].iter().map(fingerprint).collect();
    want.sort();
    assert_eq!(listed, &want);
    assert!(ssh.publickey_sha256_truncated);
}

#[tokio::test]
async fn the_persistent_host_key_is_presented() {
    let dir = tempfile::tempdir().unwrap();
    let (key, _) = chimera_sensor::ssh_host_key::load_or_create(dir.path()).unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (sink, _events) = EventSink::channel(64);
    let decoy = Arc::new(
        SshDecoy::new(fast(), TENANT.into(), sensor(), keyed(), 4096, sink)
            .with_host_key(key.clone()),
    );
    let (stop, stop_rx) = watch::channel(false);
    let server = tokio::spawn(decoy.serve(listener, stop_rx));

    struct Expect(russh::keys::PublicKey, Arc<std::sync::Mutex<bool>>);
    impl russh::client::Handler for Expect {
        type Error = russh::Error;
        async fn check_server_key(
            &mut self,
            key: &russh::keys::PublicKeyOrCertificate,
        ) -> Result<bool, Self::Error> {
            *self.1.lock().unwrap() = matches!(
                key,
                russh::keys::PublicKeyOrCertificate::PublicKey { key, .. } if *key == self.0
            );
            Ok(true)
        }
    }
    let seen = Arc::new(std::sync::Mutex::new(false));
    let c = timeout(
        T,
        russh::client::connect(
            Arc::new(russh::client::Config::default()),
            addr,
            Expect(key.public_key().clone(), Arc::clone(&seen)),
        ),
    )
    .await
    .unwrap()
    .unwrap();
    assert!(*seen.lock().unwrap());
    drop(c);
    stop.send(true).unwrap();
    timeout(T, server).await.unwrap().unwrap();
}

#[test]
fn the_ssh_decoy_is_off_by_default() {
    let sensor = "[sensor]\nname = \"lab-01\"\ndeployment_id = \"scs-lab\"\ntenant = \"scs\"\n\
                  [capture]\npassword = \"none\"\n";
    let c = chimera_sensor::config::Config::parse(&format!("{sensor}[telnet]\n")).unwrap();
    assert!(c.ssh.is_none());
    // The shipped example turns nothing on.
    let example = include_str!("../../../chimera.example.toml");
    assert!(!example.lines().any(|l| l.trim() == "[ssh]"));
    let c = chimera_sensor::config::Config::parse(&format!("{sensor}[ssh]\n")).unwrap();
    let ssh = c.ssh.unwrap();
    assert_eq!(ssh.listen.to_string(), "127.0.0.1:2222");
    assert!(!ssh.expose);
}

#[test]
fn server_version_rules() {
    let base = "[sensor]\nname = \"lab-01\"\ndeployment_id = \"scs-lab\"\ntenant = \"scs\"\n\
                [capture]\npassword = \"none\"\n[ssh]\n";
    let parse = |extra: &str| chimera_sensor::config::Config::parse(&format!("{base}{extra}"));
    let c = parse("server_version = \"SSH-2.0-sshd_lab some comment\"\n").unwrap();
    assert_eq!(
        c.ssh.unwrap().server_version(),
        "SSH-2.0-sshd_lab some comment"
    );
    let c = parse("profile = \"generic-router\"\n").unwrap();
    assert_eq!(c.ssh.unwrap().server_version(), "SSH-2.0-sshd_embedded");
    for bad in [
        "SSH-1.99-x",
        "SSH-2.0-",
        "SSH-2.0-a-b",
        "SSH-2.0-a\\u0007",
        "SSH-2.0-a password=hunter2",
    ] {
        assert!(
            parse(&format!("server_version = \"{bad}\"\n")).is_err(),
            "{bad}"
        );
    }
    let long = format!("server_version = \"SSH-2.0-{}\"\n", "a".repeat(246));
    assert!(parse(&long).is_err());
    assert!(parse("listen = \"0.0.0.0:22\"\n").is_err(), "needs expose");
    assert!(parse("max_session_bytes = 10\n").is_err());
    assert!(parse("max_attempts = 0\n").is_err());
    assert!(parse("max_attempts = 11\n").is_err());
    assert!(parse("failure_delay_ms = 10001\n").is_err());
    let c = parse("max_attempts = 10\nfailure_delay_ms = 0\n").unwrap();
    assert_eq!(c.ssh.unwrap().max_attempts, 10);
    // Distinct listen addresses across decoys.
    assert!(
        chimera_sensor::config::Config::parse(&format!(
            "{base}listen = \"127.0.0.1:9000\"\n[telnet]\nlisten = \"127.0.0.1:9000\"\n"
        ))
        .is_err()
    );
}

/// The names in the first name-list (key exchange algorithms) of the decoy's own `SSH_MSG_KEXINIT`.
async fn server_kex_offer(s: &mut TcpStream) -> Vec<String> {
    server_kexinit_lists(s).await.swap_remove(0)
}

/// All ten name-lists of the decoy's own `SSH_MSG_KEXINIT` (RFC 4253 section 7.1), in order: key exchange, host
/// key, ciphers and MACs (client to server, then server to client), compression (both ways) and languages.
async fn server_kexinit_lists(s: &mut TcpStream) -> Vec<Vec<String>> {
    s.write_all(b"SSH-2.0-Synthetic_1.0\r\n").await.unwrap();
    let mut seen = Vec::new();
    let mut buf = [0u8; 4096];
    loop {
        let n = timeout(T, s.read(&mut buf)).await.unwrap().unwrap();
        assert!(n > 0, "decoy closed early");
        seen.extend_from_slice(&buf[..n]);
        let Some(nl) = seen.iter().position(|b| *b == b'\n') else {
            continue;
        };
        let packet = &seen[nl + 1..];
        if packet.len() < 4 {
            continue;
        }
        let len = u32::from_be_bytes(packet[..4].try_into().unwrap()) as usize;
        if packet.len() < 4 + len {
            continue;
        }
        let padding = packet[4] as usize;
        let payload = &packet[5..4 + len - padding];
        assert_eq!(payload[0], 20, "not a KEXINIT");
        let mut at = 17;
        let mut lists = Vec::with_capacity(10);
        for _ in 0..10 {
            let list_len = u32::from_be_bytes(payload[at..at + 4].try_into().unwrap()) as usize;
            let list = std::str::from_utf8(&payload[at + 4..at + 4 + list_len]).unwrap();
            lists.push(if list.is_empty() {
                Vec::new()
            } else {
                list.split(',').map(str::to_owned).collect()
            });
            at += 4 + list_len;
        }
        return lists;
    }
}

#[tokio::test]
async fn offers_only_the_cheap_key_exchanges() {
    let h = start(fast()).await;
    let mut s = TcpStream::connect(h.addr).await.unwrap();
    let offer = server_kex_offer(&mut s).await;
    // The two at-names are built in parts: the scan for real e-mail addresses reads any `name@domain` text.
    let expected: Vec<String> = vec![
        "mlkem768x25519-sha256".into(),
        "curve25519-sha256".into(),
        format!("curve25519-sha256@{}", "libssh.org"),
        "ext-info-s".into(),
        format!("kex-strict-s-v00@{}", "openssh.com"),
    ];
    assert_eq!(offer, expected);
    // No Diffie-Hellman group of any size, no group exchange, and no elliptic-curve NIST variant.
    for name in &offer {
        assert!(
            !name.contains("diffie-hellman") && !name.starts_with("ecdh-"),
            "{name}"
        );
    }
    drop(s);
    h.stop().await;
}

/// The host key, cipher, MAC and compression lists the decoy offers are exactly the intended sets, in both
/// directions: an Ed25519 host key only, AEAD and AES-CTR ciphers, SHA-2 MACs only (no SHA-1, no MD5), and no
/// compression. A change in the SSH library's defaults or features shows up here.
#[tokio::test]
async fn offers_only_the_intended_host_key_cipher_and_mac_sets() {
    let h = start(fast()).await;
    let mut s = TcpStream::connect(h.addr).await.unwrap();
    let lists = server_kexinit_lists(&mut s).await;
    assert_eq!(lists.len(), 10);
    let names = |v: &[&str]| v.iter().map(|n| (*n).to_owned()).collect::<Vec<String>>();
    // The at-names are built in parts: the scan for real e-mail addresses reads any `name@domain` text.
    let at = |n: &str| format!("{n}@{}", "openssh.com");
    assert_eq!(lists[1], names(&["ssh-ed25519"]), "host key algorithms");
    let ciphers = vec![
        at("chacha20-poly1305"),
        at("aes256-gcm"),
        "aes256-ctr".to_owned(),
        "aes192-ctr".to_owned(),
        "aes128-ctr".to_owned(),
    ];
    assert_eq!(lists[2], ciphers, "ciphers, client to server");
    assert_eq!(lists[3], ciphers, "ciphers, server to client");
    let macs = vec![
        at("hmac-sha2-512-etm"),
        at("hmac-sha2-256-etm"),
        "hmac-sha2-512".to_owned(),
        "hmac-sha2-256".to_owned(),
    ];
    assert_eq!(lists[4], macs, "MACs, client to server");
    assert_eq!(lists[5], macs, "MACs, server to client");
    assert_eq!(lists[6], names(&["none"]), "compression, client to server");
    assert_eq!(lists[7], names(&["none"]), "compression, server to client");
    assert!(lists[8].is_empty() && lists[9].is_empty(), "languages");
    for name in lists[1..8].iter().flatten() {
        assert!(
            !name.contains("sha1")
                && !name.contains("md5")
                && !name.contains("cbc")
                && !name.starts_with("ssh-rsa"),
            "{name}"
        );
    }
    drop(s);
    h.stop().await;
}

#[tokio::test]
async fn a_client_offering_only_a_dh_group_gets_no_key_exchange() {
    let mut h = start(fast()).await;
    let mut s = TcpStream::connect(h.addr).await.unwrap();
    let _ = read_server_hello(&mut s).await;
    let lists = [
        "diffie-hellman-group18-sha512",
        "ssh-ed25519",
        "aes128-ctr",
        "aes128-ctr",
        "hmac-sha2-256",
        "hmac-sha2-256",
        "none",
        "none",
        "",
        "",
    ];
    s.write_all(b"SSH-2.0-Synthetic_1.0\r\n").await.unwrap();
    s.write_all(&kexinit_packet(lists)).await.unwrap();
    let events = h.session().await;
    assert_eq!(end(&events).reason, EndReason::ProtocolError);
    h.stop().await;
}

/// A decoy that admits many sessions, for the slot tests, with `ssh` for the handshake settings.
#[cfg(target_os = "linux")]
async fn start_wide_with(ssh: SshConfig) -> Harness {
    start_with(
        SshConfig {
            max_sessions: 128,
            max_sessions_per_source: 64,
            idle_timeout_secs: 30,
            ..ssh
        },
        LimitsConfig {
            max_sessions_per_source: 64,
            connect_burst_per_source: 64,
            ..LimitsConfig::default()
        },
    )
    .await
}

/// [`start_wide_with`] and the default handshake settings.
#[cfg(target_os = "linux")]
async fn start_wide() -> Harness {
    start_wide_with(fast()).await
}

/// A connection from the loopback address `src` (127.0.0.0/8 is all local on Linux), so that several sources can be
/// played from one machine.
#[cfg(target_os = "linux")]
async fn connect_from(addr: std::net::SocketAddr, src: [u8; 4]) -> TcpStream {
    let socket = tokio::net::TcpSocket::new_v4().unwrap();
    socket.bind(std::net::SocketAddr::from((src, 0))).unwrap();
    timeout(T, socket.connect(addr)).await.unwrap().unwrap()
}

/// Connect from `src` and send an identification line and a complete key exchange offer the decoy can agree to
/// (curve25519-sha256, ssh-ed25519).
#[cfg(target_os = "linux")]
async fn send_offer(addr: std::net::SocketAddr, src: [u8; 4]) -> TcpStream {
    let mut s = connect_from(addr, src).await;
    let _ = read_server_hello(&mut s).await;
    s.write_all(b"SSH-2.0-Synthetic_1.0\r\n").await.unwrap();
    let lists = [
        "curve25519-sha256",
        "ssh-ed25519",
        "aes256-ctr",
        "aes256-ctr",
        "hmac-sha2-256",
        "hmac-sha2-256",
        "none",
        "none",
        "",
        "",
    ];
    s.write_all(&kexinit_packet(lists)).await.unwrap();
    s
}

/// Send the offer, then only the header of the next packet, and stall: no handshake slot is needed yet.
#[cfg(target_os = "linux")]
async fn stall_before_kex_message(addr: std::net::SocketAddr, src: [u8; 4]) -> TcpStream {
    let mut s = send_offer(addr, src).await;
    // The header of a packet that never completes.
    s.write_all(&[0, 0, 1, 0]).await.unwrap();
    s
}

/// A client `SSH_MSG_KEX_ECDH_INIT` packet (RFC 5656, RFC 8731) with a synthetic X25519 public key.
#[cfg(target_os = "linux")]
fn kex_ecdh_init_packet() -> Vec<u8> {
    let mut payload = vec![30u8];
    payload.extend_from_slice(&32u32.to_be_bytes());
    payload.extend_from_slice(&[0x42u8; 32]);
    let padding = 4 + (8 - (5 + payload.len() + 4) % 8) % 8;
    let mut p = ((1 + payload.len() + padding) as u32)
        .to_be_bytes()
        .to_vec();
    p.push(padding as u8);
    p.extend_from_slice(&payload);
    p.extend(std::iter::repeat_n(0u8, padding));
    p
}

/// Send the offer and a complete key exchange message, then stall without answering: the point at which the decoy
/// grants a handshake slot and gives it back once the decoy's reply is written.
#[cfg(target_os = "linux")]
async fn stall_after_kex_message(addr: std::net::SocketAddr, src: [u8; 4]) -> TcpStream {
    let mut s = send_offer(addr, src).await;
    s.write_all(&kex_ecdh_init_packet()).await.unwrap();
    s
}

/// A complete, ordinary login attempt from loopback; returns how long it took.
#[cfg(target_os = "linux")]
async fn legitimate_attempt(addr: std::net::SocketAddr) -> Duration {
    let started = std::time::Instant::now();
    let mut c = connect(addr).await;
    let r = timeout(T, c.authenticate_password("root", PASSWORD))
        .await
        .unwrap();
    assert!(!r.unwrap().success());
    started.elapsed()
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn silent_connections_from_many_sources_hold_no_handshake_slot() {
    let mut h = start_wide().await;
    // Far more than the slots: each connects and says nothing, or only sends its identification line.
    let mut silent = Vec::new();
    for i in 1..=24u8 {
        let mut s = connect_from(h.addr, [127, 0, 1, i]).await;
        if i % 2 == 0 {
            s.write_all(b"SSH-2.0-Synthetic_1.0\r\n").await.unwrap();
        }
        silent.push(s);
    }
    let took = legitimate_attempt(h.addr).await;
    assert!(took < Duration::from_secs(3), "waited {took:?}");
    drop(silent);
    let events = h.session().await;
    validate(&events);
    h.stop().await;
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn one_source_cannot_hold_more_than_its_share_of_slots() {
    use chimera_sensor::ssh::MAX_CONCURRENT_HANDSHAKES;
    // Slots held for long enough that a wait for one would show.
    let h = start_wide_with(SshConfig {
        handshake_slot_ms: 5000,
        ..fast()
    })
    .await;
    // More stalled key exchanges from one address than there are slots in all.
    let mut stalled = Vec::new();
    for _ in 0..(MAX_CONCURRENT_HANDSHAKES + 4) {
        stalled.push(stall_after_kex_message(h.addr, [127, 0, 2, 1]).await);
    }
    tokio::time::sleep(Duration::from_millis(500)).await;
    // Another source is served at once, well inside the time a held slot lasts.
    let took = legitimate_attempt(h.addr).await;
    assert!(took < Duration::from_secs(3), "waited {took:?}");
    drop(stalled);
    h.stop().await;
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn stalls_before_the_key_exchange_message_hold_no_slot() {
    use chimera_sensor::ssh::MAX_CONCURRENT_HANDSHAKES;
    let h = start_wide_with(SshConfig {
        handshake_slot_ms: 5000,
        ..fast()
    })
    .await;
    // Far more sources than slots, each sending a complete offer and the start of the next packet.
    let mut stalled = Vec::new();
    for n in 0..(2 * MAX_CONCURRENT_HANDSHAKES) {
        for _ in 0..2 {
            stalled.push(stall_before_kex_message(h.addr, [127, 0, 3, n as u8 + 1]).await);
        }
    }
    tokio::time::sleep(Duration::from_millis(500)).await;
    let took = legitimate_attempt(h.addr).await;
    assert!(took < Duration::from_secs(3), "waited {took:?}");
    drop(stalled);
    h.stop().await;
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn stalls_after_the_key_exchange_message_do_not_delay_others() {
    use chimera_sensor::ssh::{MAX_CONCURRENT_HANDSHAKES, MAX_HANDSHAKES_PER_SOURCE};
    // A slot time far longer than the test waits for.
    let h = start_wide_with(SshConfig {
        handshake_slot_ms: 5000,
        ..fast()
    })
    .await;
    // Enough sources, each at its own limit, to fill every slot if they were held.
    let sources = MAX_CONCURRENT_HANDSHAKES / MAX_HANDSHAKES_PER_SOURCE;
    let mut stalled = Vec::new();
    for n in 0..sources {
        for _ in 0..MAX_HANDSHAKES_PER_SOURCE {
            stalled.push(stall_after_kex_message(h.addr, [127, 0, 4, n as u8 + 1]).await);
        }
    }
    // The slots are given back once the decoy has replied, so a further source is not made to wait for the slot time
    // (a wait of 5 s or more); the bound allows for a slow runner.
    let took = legitimate_attempt(h.addr).await;
    assert!(took < Duration::from_secs(3), "waited {took:?}");
    drop(stalled);
    h.stop().await;
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn many_stalled_key_exchanges_do_not_hold_up_concurrent_logins() {
    use chimera_sensor::ssh::MAX_CONCURRENT_HANDSHAKES;
    let h = start_wide_with(SshConfig {
        handshake_slot_ms: 5000,
        ..fast()
    })
    .await;
    // Three times the slots, from many sources, all stalled after their key exchange message; complete logins arrive
    // meanwhile.
    let mut stalled = Vec::new();
    for n in 0..(3 * MAX_CONCURRENT_HANDSHAKES / 2) {
        for _ in 0..2 {
            stalled.push(stall_after_kex_message(h.addr, [127, 0, 8, n as u8 + 1]).await);
        }
    }
    let addr = h.addr;
    let started = std::time::Instant::now();
    let attempts: Vec<_> = (0..6)
        .map(|_| tokio::spawn(async move { legitimate_attempt(addr).await }))
        .collect();
    for a in attempts {
        a.await.unwrap();
    }
    // Held for the slot time, three rounds of stalled sessions alone would take 15 s.
    let all = started.elapsed();
    assert!(all < Duration::from_secs(4), "waited {all:?}");
    drop(stalled);
    h.stop().await;
}

#[test]
fn the_default_slot_time_is_short() {
    assert_eq!(SshConfig::default().handshake_slot_ms, 1000);
}

#[test]
fn handshake_settings_are_validated() {
    let base = "[sensor]\nname = \"lab-01\"\ndeployment_id = \"scs-lab\"\ntenant = \"scs\"\n\
                [capture]\npassword = \"none\"\n[ssh]\n";
    let parse = |extra: &str| chimera_sensor::config::Config::parse(&format!("{base}{extra}"));
    let ssh = parse("").unwrap().ssh.unwrap();
    assert_eq!(ssh.handshake_slots, 8);
    assert_eq!(ssh.handshake_slots_per_source, 2);
    assert_eq!(ssh.handshake_slot_ms, 1000);
    assert_eq!(ssh.handshake_ipv6_prefix, 64);
    assert_eq!(
        (
            ssh.handshake_start_burst,
            ssh.handshake_starts_per_minute,
            ssh.handshake_start_burst_per_prefix,
            ssh.handshake_starts_per_minute_per_prefix,
            ssh.handshake_rate_max_tracked
        ),
        (10, 15, 20, 30, 16_384)
    );
    let rate = parse(
        "handshake_start_burst = 2\nhandshake_starts_per_minute = 6\n\
         handshake_start_burst_per_prefix = 2\nhandshake_starts_per_minute_per_prefix = 6\n\
         handshake_rate_max_tracked = 64\n",
    )
    .unwrap()
    .ssh
    .unwrap();
    assert_eq!(
        (
            rate.handshake_start_burst,
            rate.handshake_starts_per_minute,
            rate.handshake_start_burst_per_prefix,
            rate.handshake_starts_per_minute_per_prefix,
            rate.handshake_rate_max_tracked
        ),
        (2, 6, 2, 6, 64)
    );
    let ceiling = parse("handshake_rate_max_tracked = 131072\n")
        .unwrap()
        .ssh
        .unwrap();
    assert_eq!(ceiling.handshake_rate_max_tracked, 131_072);
    let ok = parse(
        "handshake_slots = 16\nhandshake_slots_per_source = 1\nhandshake_slot_ms = 500\n\
         handshake_ipv6_prefix = 56\n",
    )
    .unwrap()
    .ssh
    .unwrap();
    assert_eq!(
        (
            ok.handshake_slots,
            ok.handshake_slots_per_source,
            ok.handshake_slot_ms,
            ok.handshake_ipv6_prefix
        ),
        (16, 1, 500, 56)
    );
    for bad in [
        "handshake_slots = 0\n",
        "handshake_slots = 257\n",
        "handshake_slots_per_source = 0\n",
        "handshake_slots = 4\nhandshake_slots_per_source = 5\n",
        "handshake_slot_ms = 99\n",
        "handshake_slot_ms = 5001\n",
        "handshake_ipv6_prefix = 31\n",
        "handshake_ipv6_prefix = 129\n",
        "handshake_start_burst = 0\n",
        "handshake_start_burst = 10001\n",
        "handshake_starts_per_minute = 0\n",
        "handshake_starts_per_minute = 60001\n",
        "handshake_start_burst = 30\nhandshake_start_burst_per_prefix = 29\n",
        "handshake_start_burst_per_prefix = 10001\n",
        "handshake_starts_per_minute = 40\nhandshake_starts_per_minute_per_prefix = 39\n",
        "handshake_starts_per_minute_per_prefix = 60001\n",
        "handshake_rate_max_tracked = 63\n",
        "handshake_rate_max_tracked = 131073\n",
    ] {
        assert!(parse(bad).is_err(), "{bad}");
    }
}

/// Whether the decoy closes `s` within `within` (a session ended before its key exchange), rather than keeping it
/// open after its reply.
#[cfg(target_os = "linux")]
async fn closed_within(mut s: TcpStream, within: Duration) -> bool {
    let mut buf = [0u8; 4096];
    let read_to_end = async {
        loop {
            match s.read(&mut buf).await {
                Ok(0) | Err(_) => return,
                Ok(_) => {}
            }
        }
    };
    timeout(within, read_to_end).await.is_ok()
}

/// A decoy whose sources may start `burst` key exchanges back to back, then `per_minute` a minute.
#[cfg(target_os = "linux")]
async fn start_rate_limited(burst: u32, per_minute: u32) -> Harness {
    start_wide_with(SshConfig {
        failure_delay_ms: 0,
        handshake_start_burst: burst,
        handshake_starts_per_minute: per_minute,
        handshake_start_burst_per_prefix: burst,
        handshake_starts_per_minute_per_prefix: per_minute,
        ..SshConfig::default()
    })
    .await
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn bursts_of_key_exchanges_from_two_addresses_are_cut_while_others_log_in() {
    // Six back to back per address, then one a minute: the test never sees a refill. The third address makes five
    // logins in all, inside its own six.
    let mut h = start_rate_limited(6, 1).await;
    let addr = h.addr;
    // Two addresses each start 12 key exchanges at once, while four complete logins come from a third address.
    let floods: Vec<_> = [[127, 0, 10, 1], [127, 0, 10, 2]]
        .into_iter()
        .flat_map(|src| {
            (0..12).map(move |_| {
                tokio::spawn(async move {
                    let s = stall_after_kex_message(addr, src).await;
                    closed_within(s, Duration::from_millis(1500)).await
                })
            })
        })
        .collect();
    let logins: Vec<_> = (0..4)
        .map(|_| tokio::spawn(async move { legitimate_attempt(addr).await }))
        .collect();
    for l in logins {
        let took = l.await.unwrap();
        assert!(took < Duration::from_secs(4), "waited {took:?}");
    }
    let mut cut = 0;
    for f in floods {
        if f.await.unwrap() {
            cut += 1;
        }
    }
    // All but the six allowed per address.
    assert_eq!(cut, 2 * (12 - 6));
    // The legitimate address still has budget left afterwards.
    legitimate_attempt(addr).await;
    let mut events = Vec::new();
    while let Ok(Some(e)) = timeout(Duration::from_millis(500), h.events.recv()).await {
        events.push(e);
    }
    events.extend(h.stop().await);
    validate(&events);
    let refused = events
        .iter()
        .filter_map(|e| match &e.body {
            EventBody::SessionEnd(end) => Some(end),
            _ => None,
        })
        .filter(|end| end.reason == EndReason::RateLimited && end.auth_attempts == 0)
        .count();
    assert_eq!(refused, 2 * (12 - 6));
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn an_address_over_its_key_exchange_rate_recovers_once_its_bucket_refills() {
    // One back to back, then one a second.
    let h = start_rate_limited(1, 60).await;
    let src = [127, 0, 11, 1];
    let first = stall_after_kex_message(h.addr, src).await;
    let second = stall_after_kex_message(h.addr, src).await;
    assert!(
        closed_within(second, Duration::from_millis(700)).await,
        "second key exchange not cut"
    );
    tokio::time::sleep(Duration::from_millis(1200)).await;
    let third = stall_after_kex_message(h.addr, src).await;
    assert!(
        !closed_within(third, Duration::from_millis(700)).await,
        "refilled key exchange cut"
    );
    drop(first);
    h.stop().await;
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn the_default_key_exchange_rate_lets_a_short_burst_through() {
    let h = start_wide_with(SshConfig {
        failure_delay_ms: 0,
        ..SshConfig::default()
    })
    .await;
    // As many complete logins in a row from one address as the default burst.
    for _ in 0..chimera_sensor::handshake_rate::DEFAULT_START_BURST {
        legitimate_attempt(h.addr).await;
    }
    // The next key exchange from that address is cut; another address is unaffected.
    let s = stall_after_kex_message(h.addr, [127, 0, 0, 1]).await;
    assert!(closed_within(s, Duration::from_millis(1500)).await);
    let other = stall_after_kex_message(h.addr, [127, 0, 12, 1]).await;
    assert!(!closed_within(other, Duration::from_millis(700)).await);
    h.stop().await;
}
