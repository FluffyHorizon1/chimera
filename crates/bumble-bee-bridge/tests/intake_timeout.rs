//! The intake closes a connection that sends nothing for `intake.read_timeout_secs` and counts it, so idle
//! connections cannot hold the connection slots.

// The test connects to the bridge's own loopback intake; the crate-wide outbound ban does not apply here.
#![allow(clippy::disallowed_methods)]

use std::path::Path;
use std::time::Duration;

use bumble_bee_bridge::config::Config;
use bumble_bee_bridge::intake;
use tokio::io::AsyncReadExt;
use tokio::net::TcpStream;
use tokio::sync::watch;

#[tokio::test]
async fn idle_connections_are_closed_and_counted() {
    let root = tempfile::tempdir().unwrap();
    let toml_path = |p: &Path| p.display().to_string().replace('\\', "/");
    let config = Config::parse(&format!(
        "[node]\ntenant = \"test-tenant\"\ndeployment_id = \"bumble-bee\"\nstate_dir = \"{}\"\n\
         [intake]\nlisten = \"127.0.0.1:0\"\nmax_connections = 1\nread_timeout_secs = 1\n\
         [capture]\npassword = \"none\"\n\
         [health]\nheartbeat_secs = 0\n\
         [spool]\ndir = \"{}\"\n",
        toml_path(&root.path().join("state")),
        toml_path(&root.path().join("spool")),
    ))
    .unwrap();
    let (stop_tx, stop_rx) = watch::channel(false);
    let running = intake::start(&config, stop_rx).await.unwrap();

    // An idle connection takes the only slot, then is closed by the bridge after the timeout.
    let mut idle = TcpStream::connect(running.addr).await.unwrap();
    let mut buf = [0u8; 16];
    let n = tokio::time::timeout(Duration::from_secs(10), idle.read(&mut buf))
        .await
        .expect("closed by the bridge within the timeout")
        .unwrap_or(0);
    assert_eq!(n, 0);

    // The slot is free again: a new connection is accepted and served (not refused).
    tokio::time::sleep(Duration::from_millis(100)).await;
    let second = TcpStream::connect(running.addr).await.unwrap();
    tokio::time::sleep(Duration::from_millis(200)).await;
    drop(second);
    tokio::time::sleep(Duration::from_millis(200)).await;

    stop_tx.send(true).unwrap();
    let counters = tokio::time::timeout(Duration::from_secs(10), running.join())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(counters.connections_timed_out, 1, "{counters:?}");
    assert_eq!(counters.connections_refused, 0, "{counters:?}");
}
