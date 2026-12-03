//! End-to-end tests of the SSH decoy, phase 1 (#22), over loopback. All traffic here is synthetic and local.

// Test helpers outside `#[test]` functions are not covered by clippy's allow-unwrap-in-tests.
#![allow(clippy::unwrap_used)]
// Test code plays the attacker's side and connects to the decoys (#18 forbids that in the sensor itself).
#![allow(clippy::disallowed_methods)]

use std::sync::Arc;
use std::time::Duration;

use chimera_event::{EndReason, Environment, Event, EventBody, SensorInfo, SshHandshake, SshStage};
use chimera_sensor::capture::PasswordPolicy;
use chimera_sensor::config::SshConfig;
use chimera_sensor::sink::EventSink;
use chimera_sensor::ssh::SshDecoy;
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
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (sink, events) = EventSink::channel(1024);
    let decoy = Arc::new(SshDecoy::new(
        config,
        TENANT.into(),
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

/// Read the decoy's identification line and the start of its key exchange offer.
async fn read_server_hello(s: &mut TcpStream) -> Vec<u8> {
    let mut seen = Vec::new();
    let mut buf = [0u8; 2048];
    while !(seen.contains(&b'\n')
        && seen.len() > seen.iter().position(|&b| b == b'\n').unwrap() + 6)
    {
        let n = timeout(T, s.read(&mut buf)).await.unwrap().unwrap();
        assert!(n > 0, "decoy closed early");
        seen.extend_from_slice(&buf[..n]);
    }
    seen
}

#[tokio::test]
async fn records_version_and_hassh_then_closes() {
    let mut h = start(SshConfig::default()).await;
    let mut s = TcpStream::connect(h.addr).await.unwrap();
    let hello = read_server_hello(&mut s).await;
    assert!(hello.starts_with(b"SSH-2.0-sshd\r\n"), "{hello:?}");
    // The decoy's KEXINIT follows (message number 20 after length and padding length).
    assert_eq!(hello[14 + 5], 20);
    let packet = kexinit_packet(LISTS);
    s.write_all(b"SSH-2.0-Synthetic_1.0\r\n").await.unwrap();
    s.write_all(&packet).await.unwrap();
    // The decoy closes after the offer: it never continues the key exchange.
    let mut rest = Vec::new();
    timeout(T, s.read_to_end(&mut rest)).await.unwrap().unwrap();
    let events = h.session().await;
    h.stop().await;
    Validator::new().check_all(&events);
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
    assert_eq!(end.reason, EndReason::ProtocolError);
    assert_eq!(end.auth_attempts, 0);
    assert_eq!(
        end.ssh.map(|s| s.kexinit_bytes.get()),
        Some(packet.len() as u32)
    );
    assert!(end.telnet.is_none() && end.http.is_none());
    // Keyed mode: no raw bytes stored.
    assert!(end.raw_input.b64.is_empty());
}

#[tokio::test]
async fn version_only_sessions_record_stage_version_and_no_ssh_summary() {
    let mut h = start(SshConfig::default()).await;
    let mut s = TcpStream::connect(h.addr).await.unwrap();
    read_server_hello(&mut s).await;
    // Controls and a bidi override in the version are replaced; the client then hangs up.
    s.write_all("SSH-2.0-Go\u{202e}x\x1b[2J\r\n".as_bytes())
        .await
        .unwrap();
    s.shutdown().await.unwrap();
    let events = h.session().await;
    h.stop().await;
    Validator::new().check_all(&events);
    let hs = handshakes(&events);
    assert_eq!(hs.len(), 1);
    assert_eq!(hs[0].stage, SshStage::Version);
    assert_eq!(hs[0].client_version, "SSH-2.0-Go\u{fffd}x\u{fffd}[2J");
    assert!(hs[0].hassh.is_none());
    let end = end(&events);
    assert_eq!(end.reason, EndReason::ClientClosed);
    assert!(end.ssh.is_none(), "absent means 0");
}

#[tokio::test]
async fn non_ssh_clients_get_no_handshake_event() {
    let mut h = start(SshConfig::default()).await;
    for probe in [
        b"GET / HTTP/1.1\r\nHost: x\r\n\r\n".as_slice(),
        b"\x16\x03\x01\x00\xa5",
        b"root\r\n",
    ] {
        let mut s = TcpStream::connect(h.addr).await.unwrap();
        s.write_all(probe).await.unwrap();
        let events = h.session().await;
        assert!(handshakes(&events).is_empty(), "{probe:?}");
        assert_eq!(end(&events).reason, EndReason::ProtocolError);
        assert!(end(&events).ssh.is_none());
    }
    h.stop().await;
}

#[tokio::test]
async fn a_long_version_is_cut_and_flagged_and_a_bad_offer_keeps_stage_version() {
    let mut h = start(SshConfig::default()).await;
    let mut s = TcpStream::connect(h.addr).await.unwrap();
    read_server_hello(&mut s).await;
    let long = format!("SSH-2.0-{}\r\n", "v".repeat(600));
    s.write_all(long.as_bytes()).await.unwrap();
    // A packet that is not a KEXINIT.
    let mut packet = kexinit_packet(LISTS);
    packet[5] = 21;
    s.write_all(&packet).await.unwrap();
    let events = h.session().await;
    h.stop().await;
    Validator::new().check_all(&events);
    let hs = handshakes(&events);
    assert_eq!(hs.len(), 1);
    assert_eq!(hs[0].stage, SshStage::Version);
    assert_eq!(hs[0].client_version.len(), 255);
    assert!(hs[0].client_version_truncated);
    let end = end(&events);
    assert_eq!(end.reason, EndReason::ProtocolError);
    assert_eq!(
        end.ssh.map(|s| s.kexinit_bytes.get()),
        Some(packet.len() as u32)
    );
}

#[tokio::test]
async fn sessions_are_bounded_in_time_and_bytes() {
    // Idle: the client sends half a version line and waits.
    let mut h = start(SshConfig {
        idle_timeout_secs: 1,
        ..SshConfig::default()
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
        ..SshConfig::default()
    })
    .await;
    let mut s = TcpStream::connect(h.addr).await.unwrap();
    s.write_all(b"SSH-2.0-big\r\n").await.unwrap();
    let big = "a".repeat(4000);
    let packet = kexinit_packet([&big, "", "", "", "", "", "", "", "", ""]);
    let _ = s.write_all(&packet).await;
    let events = h.session().await;
    h.stop().await;
    let end = end(&events);
    assert_eq!(end.reason, EndReason::ByteLimit);
    assert!(end.raw_input.total_bytes <= 512);
    assert_eq!(handshakes(&events)[0].stage, SshStage::Version);
}

#[tokio::test]
async fn plain_mode_keeps_raw_bytes_like_the_other_decoys() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (sink, mut events) = EventSink::channel(64);
    let decoy = Arc::new(SshDecoy::new(
        SshConfig::default(),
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
    assert_eq!(end(&got).raw_input.b64, "U1NILTIuMC1wDQo=");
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
    // Distinct listen addresses across decoys.
    assert!(
        chimera_sensor::config::Config::parse(&format!(
            "{base}listen = \"127.0.0.1:9000\"\n[telnet]\nlisten = \"127.0.0.1:9000\"\n"
        ))
        .is_err()
    );
}
