//! End to end (#31): start the built `chimera-sensor` binary with a temporary configuration, talk to each decoy over
//! loopback, stop it, and validate every spooled line against the JSON Schema. Runs on Linux and Windows. All traffic
//! is synthetic and on loopback.

#![allow(clippy::unwrap_used)]
// Test code plays the attacker's side and connects to the decoys (#18 forbids that in the sensor itself).
#![allow(clippy::disallowed_methods)]

use std::collections::BTreeSet;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use chimera_event::{Event, EventBody};

mod common;
use common::Validator;

const BIN: &str = env!("CARGO_BIN_EXE_chimera-sensor");
/// Generous: the binary may start slowly on a busy CI runner.
const WAIT: Duration = Duration::from_secs(60);
const IO: Duration = Duration::from_secs(10);

/// A loopback port that was free a moment ago.
fn free_port() -> u16 {
    TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

/// A TOML literal string for a path (single quotes, so Windows backslashes need no escaping).
fn toml_path(p: &Path) -> String {
    format!("'{}'", p.display())
}

struct Sensor {
    child: Child,
    log: PathBuf,
}

impl Sensor {
    fn log(&self) -> String {
        std::fs::read_to_string(&self.log).unwrap_or_default()
    }

    /// Stop the sensor: Ctrl-C (SIGINT) on Unix, so shutdown runs; a hard kill on Windows, where a child cannot be
    /// sent Ctrl-C (the events checked are already flushed by then).
    fn stop(mut self) {
        #[cfg(unix)]
        {
            let status = Command::new("kill")
                .args(["-INT", &self.child.id().to_string()])
                .status()
                .unwrap();
            assert!(status.success());
            let deadline = Instant::now() + WAIT;
            loop {
                if let Some(status) = self.child.try_wait().unwrap() {
                    assert!(
                        status.success(),
                        "sensor exited with {status}\n{}",
                        self.log()
                    );
                    return;
                }
                assert!(
                    Instant::now() < deadline,
                    "sensor did not stop\n{}",
                    self.log()
                );
                std::thread::sleep(Duration::from_millis(50));
            }
        }
        #[cfg(not(unix))]
        {
            self.child.kill().unwrap();
            self.child.wait().unwrap();
        }
    }
}

fn connect(port: u16, sensor: &Sensor) -> TcpStream {
    let deadline = Instant::now() + WAIT;
    loop {
        if let Ok(s) = TcpStream::connect(("127.0.0.1", port)) {
            s.set_read_timeout(Some(IO)).unwrap();
            s.set_write_timeout(Some(IO)).unwrap();
            return s;
        }
        assert!(
            Instant::now() < deadline,
            "decoy on port {port} never accepted\n{}",
            sensor.log()
        );
        std::thread::sleep(Duration::from_millis(100));
    }
}

/// Read until `needle` appears or the peer closes; returns what was read.
fn read_until(s: &mut TcpStream, needle: &[u8]) -> Vec<u8> {
    let mut seen = Vec::new();
    let mut buf = [0u8; 2048];
    while !seen.windows(needle.len()).any(|w| w == needle) {
        match s.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => seen.extend_from_slice(&buf[..n]),
            Err(e) => panic!("read: {e}"),
        }
    }
    seen
}

/// A client SSH_MSG_KEXINIT packet (RFC 4253 section 7.1), unencrypted, no MAC.
fn kexinit_packet() -> Vec<u8> {
    let lists = [
        "curve25519-sha256",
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
    let mut payload = vec![20u8];
    payload.extend_from_slice(&[7u8; 16]);
    for l in lists {
        payload.extend_from_slice(&u32::try_from(l.len()).unwrap().to_be_bytes());
        payload.extend_from_slice(l.as_bytes());
    }
    payload.extend_from_slice(&[0, 0, 0, 0, 0]);
    let padding = 4 + (8 - (5 + payload.len() + 4) % 8) % 8;
    let mut p = u32::try_from(1 + payload.len() + padding)
        .unwrap()
        .to_be_bytes()
        .to_vec();
    p.push(u8::try_from(padding).unwrap());
    p.extend_from_slice(&payload);
    p.extend(std::iter::repeat_n(0u8, padding));
    p
}

/// Every spooled line, as raw JSON values.
fn spooled(dir: &Path) -> Vec<serde_json::Value> {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for entry in entries {
        let text = std::fs::read_to_string(entry.unwrap().path()).unwrap();
        for line in text.lines() {
            out.push(serde_json::from_str(line).unwrap());
        }
    }
    out
}

fn session_ends(lines: &[serde_json::Value]) -> BTreeSet<String> {
    lines
        .iter()
        .filter(|l| l["kind"] == "session.end")
        .filter_map(|l| l["sensor"]["decoy"].as_str().map(str::to_owned))
        .collect()
}

#[test]
fn sensor_binary_end_to_end_events_match_the_schema() {
    let dir = tempfile::tempdir().unwrap();
    let key = dir.path().join("capture.key");
    let out = Command::new(BIN)
        .args(["gen-key", "--out"])
        .arg(&key)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "gen-key: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    let (telnet, http, ssh) = (free_port(), free_port(), free_port());
    let spool = dir.path().join("spool");
    let config = dir.path().join("chimera.toml");
    std::fs::write(
        &config,
        format!(
            "[sensor]\nname = \"e2e\"\ndeployment_id = \"e2e\"\ntenant = \"test-tenant\"\nstate_dir = {}\n\
             [spool]\ndir = {}\n\
             [capture]\nkey_file = {}\nkey_id = \"test-only-e2e\"\n\
             [telnet]\nlisten = \"127.0.0.1:{telnet}\"\nfailure_delay_ms = 0\n\
             [http]\nlisten = \"127.0.0.1:{http}\"\nfailure_delay_ms = 0\n\
             [ssh]\nlisten = \"127.0.0.1:{ssh}\"\n",
            toml_path(&dir.path().join("state")),
            toml_path(&spool),
            toml_path(&key),
        ),
    )
    .unwrap();

    let log = dir.path().join("sensor.log");
    let log_file = std::fs::File::create(&log).unwrap();
    let mut cmd = Command::new(BIN);
    cmd.arg("run")
        .arg("--config")
        .arg(&config)
        .current_dir(dir.path())
        .stdin(Stdio::null())
        .stdout(log_file.try_clone().unwrap())
        .stderr(log_file);
    // Windows CI runners run as Administrator, which the sensor refuses without this flag (#17).
    if cfg!(windows) {
        cmd.arg("--allow-root");
    }
    let sensor = Sensor {
        child: cmd.spawn().unwrap(),
        log,
    };

    // Telnet: one failed login.
    let mut s = connect(telnet, &sensor);
    read_until(&mut s, b"login:");
    s.write_all(b"root\r\n").unwrap();
    read_until(&mut s, b"assword:");
    s.write_all(b"e2e-not-a-secret\r\n").unwrap();
    read_until(&mut s, b"Login incorrect");
    drop(s);

    // HTTP: one form login.
    let mut s = connect(http, &sensor);
    let form = "username=admin&password=e2e-not-a-secret";
    write!(
        s,
        "POST /login HTTP/1.1\r\nHost: x\r\nContent-Type: application/x-www-form-urlencoded\r\n\
         Content-Length: {}\r\nConnection: close\r\n\r\n{form}",
        form.len()
    )
    .unwrap();
    read_until(&mut s, b"\r\n\r\n");
    drop(s);

    // SSH: identification line and key exchange offer, then the client gives up before the key exchange.
    let mut s = connect(ssh, &sensor);
    read_until(&mut s, b"\r\n");
    s.write_all(b"SSH-2.0-e2e_client\r\n").unwrap();
    s.write_all(&kexinit_packet()).unwrap();
    s.shutdown(std::net::Shutdown::Write).unwrap();
    read_until(&mut s, b"\0never\0");
    drop(s);

    // Wait until every decoy's session.end is spooled.
    let want: BTreeSet<String> = ["http", "ssh", "telnet"].map(String::from).into();
    let deadline = Instant::now() + WAIT;
    while session_ends(&spooled(&spool)) != want {
        assert!(
            Instant::now() < deadline,
            "not every session.end was spooled: {:?}\n{}",
            session_ends(&spooled(&spool)),
            sensor.log()
        );
        std::thread::sleep(Duration::from_millis(100));
    }
    sensor.stop();

    let lines = spooled(&spool);
    let validator = Validator::new();
    let mut kinds = BTreeSet::new();
    for line in &lines {
        validator.check_value(line);
        let event = Event::from_json(&line.to_string()).unwrap();
        assert_eq!(event.tenant, "test-tenant");
        kinds.insert(event.kind().to_owned());
        if let EventBody::AuthAttempt(a) = &event.body {
            assert_eq!(
                a.password.mode,
                chimera_event::PasswordMode::HmacSha256,
                "the default password mode"
            );
        }
    }
    for kind in [
        "session.start",
        "auth.attempt",
        "http.request",
        "ssh.handshake",
        "session.end",
    ] {
        assert!(kinds.contains(kind), "no {kind} spooled: {kinds:?}");
    }
    let raw = lines
        .iter()
        .map(serde_json::Value::to_string)
        .collect::<String>();
    assert!(
        !raw.contains("e2e-not-a-secret"),
        "a password reached the spool"
    );
}
