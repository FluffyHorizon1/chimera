//! SIGTERM (what `systemctl stop` and `docker stop` send) stops the shipper the way Ctrl-C does: the cursor is
//! committed and the final statistics are logged. Unix only. The SIEM is a local mock.
#![cfg(unix)]
#![allow(clippy::unwrap_used)]

use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

mod common;
use common::{MockSiem, Pki};

#[tokio::test(flavor = "multi_thread")]
async fn sigterm_stops_the_shipper_cleanly_after_shipping() {
    let pki = Pki::generate();
    let siem = MockSiem::start(&pki).await;
    let work = tempfile::tempdir().unwrap();
    let spool = work.path().join("spool");
    let state_dir = work.path().join("ship-state");
    let lines: Vec<String> = (0..4).map(common::event_line).collect();
    common::append(&spool, "events-2026-12-03.jsonl", &lines);
    let config = work.path().join("chimera-ship.toml");
    std::fs::write(
        &config,
        format!(
            "[ship]\nenabled = true\nspool_dir = '{}'\nstate_dir = '{}'\nsensor_state_dir = '{}'\n\
             poll_interval_ms = 20\nbackoff_initial_ms = 10\nbackoff_max_ms = 50\n\
             [siem]\nhost = \"127.0.0.1\"\nport = {}\nserver_name = \"{}\"\nca_file = '{}'\n\
             client_cert_file = '{}'\nclient_key_file = '{}'\n\
             [sandbox]\nlandlock = \"off\"\n",
            spool.display(),
            state_dir.display(),
            pki.sensor_state_dir.display(),
            siem.port,
            common::SERVER_NAME,
            pki.ca_file.display(),
            pki.client_cert_file.display(),
            pki.client_key_file.display(),
        ),
    )
    .unwrap();
    let log = work.path().join("ship.log");
    let mut child = Command::new(env!("CARGO_BIN_EXE_chimera-ship"))
        .args(["run", "--config"])
        .arg(&config)
        .stdout(std::fs::File::create(&log).unwrap())
        .stderr(Stdio::inherit())
        .spawn()
        .unwrap();
    let read_log = || std::fs::read_to_string(&log).unwrap_or_default();

    let deadline = Instant::now() + Duration::from_secs(60);
    while siem.state.records().len() < lines.len() {
        assert!(Instant::now() < deadline, "nothing shipped\n{}", read_log());
        assert!(child.try_wait().unwrap().is_none(), "{}", read_log());
        tokio::time::sleep(Duration::from_millis(50)).await;
    }

    // The SIEM having read the records is not the same as the shipper having seen the confirmation and saved its
    // position: a stop before that leaves the cursor where it was and the batch is sent again on the next start (by
    // design, see `docs/SHIPPING.md`, "Delivery: at-least-once"). This test is about a stop after shipping, so wait
    // for the saved position first.
    let deadline = Instant::now() + Duration::from_secs(60);
    while chimera_ship::state::load(&state_dir).map_or(true, |s| s.position.is_none()) {
        assert!(
            Instant::now() < deadline,
            "no position saved\n{}",
            read_log()
        );
        assert!(child.try_wait().unwrap().is_none(), "{}", read_log());
        tokio::time::sleep(Duration::from_millis(20)).await;
    }

    let status = Command::new("kill")
        .args(["-TERM", &child.id().to_string()])
        .status()
        .unwrap();
    assert!(status.success());
    let deadline = Instant::now() + Duration::from_secs(60);
    loop {
        if let Some(status) = child.try_wait().unwrap() {
            assert!(status.success(), "{status}\n{}", read_log());
            break;
        }
        assert!(Instant::now() < deadline, "did not stop\n{}", read_log());
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let log = read_log();
    assert!(log.contains("shutting down"), "{log}");
    assert!(log.contains("metrics at shutdown"), "{log}");
    assert!(
        chimera_ship::state::load(&state_dir)
            .unwrap()
            .position
            .is_some()
    );
}
