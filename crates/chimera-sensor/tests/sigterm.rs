//! SIGTERM (what `systemctl stop` and `docker stop` send) stops the sensor the way Ctrl-C does: open sessions are
//! ended and spooled, and the final statistics are logged. Unix only. All traffic is synthetic and on loopback.
#![cfg(unix)]
#![allow(clippy::unwrap_used)]
// Test code plays the attacker's side and connects to the decoys (#18 forbids that in the sensor itself).
#![allow(clippy::disallowed_methods)]

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

const BIN: &str = env!("CARGO_BIN_EXE_chimera-sensor");
const WAIT: Duration = Duration::from_secs(60);

fn free_port() -> u16 {
    TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

fn signal_sensor_and_expect_a_clean_stop(signal: &str) {
    let dir = tempfile::tempdir().unwrap();
    let key = dir.path().join("capture.key");
    let out = Command::new(BIN)
        .args(["gen-key", "--out"])
        .arg(&key)
        .output()
        .unwrap();
    assert!(out.status.success());
    let port = free_port();
    let spool = dir.path().join("spool");
    let config = dir.path().join("chimera.toml");
    std::fs::write(
        &config,
        format!(
            "[sensor]\nname = \"e2e\"\ndeployment_id = \"e2e\"\ntenant = \"test-tenant\"\nstate_dir = '{}'\n\
             [spool]\ndir = '{}'\n\
             [capture]\nkey_file = '{}'\nkey_id = \"test-only-e2e\"\n\
             [telnet]\nlisten = \"127.0.0.1:{port}\"\nfailure_delay_ms = 0\n",
            dir.path().join("state").display(),
            spool.display(),
            key.display(),
        ),
    )
    .unwrap();
    let log = dir.path().join("sensor.log");
    let log_file = std::fs::File::create(&log).unwrap();
    let mut child = Command::new(BIN)
        .arg("run")
        .arg("--config")
        .arg(&config)
        .current_dir(dir.path())
        .stdin(Stdio::null())
        .stdout(log_file.try_clone().unwrap())
        .stderr(log_file)
        .spawn()
        .unwrap();
    let read_log = || std::fs::read_to_string(&log).unwrap_or_default();

    // An open session that has not ended by itself.
    let deadline = Instant::now() + WAIT;
    let mut s = loop {
        if let Ok(s) = TcpStream::connect(("127.0.0.1", port)) {
            break s;
        }
        assert!(Instant::now() < deadline, "never accepted\n{}", read_log());
        std::thread::sleep(Duration::from_millis(100));
    };
    s.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    let mut buf = [0u8; 256];
    let mut seen = Vec::new();
    while !seen.windows(6).any(|w| w == b"login:") {
        let n = s.read(&mut buf).unwrap();
        assert!(n > 0, "closed early");
        seen.extend_from_slice(&buf[..n]);
    }
    s.write_all(b"root\r\n").unwrap();
    // The session is registered once its first event is spooled; wait for the sensor to be running normally.
    std::thread::sleep(Duration::from_millis(500));

    let status = Command::new("kill")
        .args([signal, &child.id().to_string()])
        .status()
        .unwrap();
    assert!(status.success());
    let deadline = Instant::now() + WAIT;
    loop {
        if let Some(status) = child.try_wait().unwrap() {
            assert!(status.success(), "{status}\n{}", read_log());
            break;
        }
        assert!(Instant::now() < deadline, "did not stop\n{}", read_log());
        std::thread::sleep(Duration::from_millis(50));
    }

    let log = read_log();
    assert!(log.contains("shutting down"), "{log}");
    assert!(log.contains("stopped"), "no final statistics\n{log}");
    let mut text = String::new();
    for entry in std::fs::read_dir(&spool).unwrap() {
        text.push_str(&std::fs::read_to_string(entry.unwrap().path()).unwrap());
    }
    let ended = text
        .lines()
        .map(|l| serde_json::from_str::<serde_json::Value>(l).unwrap())
        .find(|v| v["kind"] == "session.end")
        .unwrap_or_else(|| panic!("no session.end was written\n{log}\n{text}"));
    assert_eq!(ended["data"]["reason"], "sensor_shutdown", "{ended}");
}

#[test]
fn sigterm_ends_open_sessions_and_logs_the_final_statistics() {
    signal_sensor_and_expect_a_clean_stop("-TERM");
}

#[test]
fn sigint_still_does_the_same() {
    signal_sensor_and_expect_a_clean_stop("-INT");
}
