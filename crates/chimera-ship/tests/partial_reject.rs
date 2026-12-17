//! chimera-ship when the SIEM does not take everything it was sent (a mock SIEM on loopback, never a real one).
//!
//! The protocol has no per-record answer: the shipper sends a batch and a heartbeat ping, and only the SIEM's signed
//! pong that echoes the ping confirms the batch. A bad record inside a valid batch is skipped by the SIEM on its own
//! and the batch is still confirmed (see the batch module). So the designed behaviour is:
//!
//! - records the SIEM skips inside a confirmed batch are not sent again (the shipper cannot know);
//! - a batch that is not confirmed (connection lost, no pong, an unexpected reply, a pong for something else) is
//!   sent again unchanged, under the same batch_seq, after a backoff, and the cursor does not move, so nothing after
//!   it is sent first and nothing is lost;
//! - the shipper writes nothing to the spool and keeps no dead-letter file: the spool is bounded by the sensor's
//!   retention, not by the shipper.
#![allow(clippy::unwrap_used)]

mod common;

use std::collections::HashSet;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

use chimera_ship::shipper::ShipStats;
use chimera_ship::state;
use common::{MockSiem, Pki, append, event_line, wait_until};
use tokio::sync::watch;

const DAY1: &str = "events-2026-11-28.jsonl";

struct Running {
    stop: watch::Sender<bool>,
    task: tokio::task::JoinHandle<anyhow::Result<()>>,
    stats: Arc<ShipStats>,
}

fn start(config: chimera_ship::config::Config) -> Running {
    let (stop, rx) = watch::channel(false);
    let stats = Arc::new(ShipStats::default());
    let s = stats.clone();
    let task = tokio::spawn(async move { chimera_ship::run(&config, s, rx).await });
    Running { stop, task, stats }
}

impl Running {
    async fn stop(self) -> Arc<ShipStats> {
        self.stop.send(true).unwrap();
        tokio::time::timeout(Duration::from_secs(10), self.task)
            .await
            .expect("shipper did not stop")
            .unwrap()
            .unwrap();
        self.stats
    }
}

fn event_ids(records: &[String]) -> Vec<String> {
    records
        .iter()
        .map(|r| {
            let v: serde_json::Value = serde_json::from_str(r).unwrap();
            v["event_id"].as_str().unwrap().to_owned()
        })
        .collect()
}

fn dir_bytes(dir: &std::path::Path) -> u64 {
    std::fs::read_dir(dir)
        .unwrap()
        .map(|e| e.unwrap().metadata().unwrap().len())
        .sum()
}

/// Names of the files in the shipper's state directory (none other than its cursor file may appear).
fn state_files(dir: &std::path::Path) -> Vec<String> {
    match std::fs::read_dir(dir) {
        Ok(rd) => rd
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect(),
        Err(_) => Vec::new(),
    }
}

fn assert_only_the_cursor_file(state_dir: &std::path::Path) {
    let cursor = state::path(state_dir);
    let cursor = cursor.file_name().unwrap().to_string_lossy().into_owned();
    for f in state_files(state_dir) {
        assert_eq!(f, cursor, "unexpected file in the shipper state directory");
    }
}

/// Everything the shipper dials is on loopback: the configured host is a loopback address and so is every peer the
/// mock saw.
fn assert_loopback_only(siem: &MockSiem, config: &chimera_ship::config::Config) {
    let host: std::net::IpAddr = config.siem.as_ref().unwrap().host.parse().unwrap();
    assert!(host.is_loopback());
    let peers = siem.state.peers.lock().unwrap();
    assert!(!peers.is_empty());
    assert!(peers.iter().all(|p| p.is_loopback()), "{peers:?}");
}

#[tokio::test]
async fn records_the_siem_skips_inside_a_confirmed_batch_are_neither_lost_nor_resent() {
    let pki = Pki::generate();
    let siem = MockSiem::start(&pki).await;
    let work = tempfile::tempdir().unwrap();
    let spool = work.path().join("spool");
    let state_dir = work.path().join("state");
    let lines: Vec<String> = (0..40).map(event_line).collect();
    append(&spool, DAY1, &lines);
    let ids = event_ids(&lines);
    let skipped: Vec<String> = ids.iter().step_by(3).cloned().collect();
    siem.state.behaviour.lock().unwrap().skip_ids = skipped.clone();
    let spool_before = dir_bytes(&spool);

    let config = siem.config(&pki, spool.clone(), state_dir.clone());
    let run = start(config.clone());
    let want: HashSet<String> = ids.iter().cloned().collect();
    assert!(
        wait_until(10, || {
            event_ids(&siem.state.records())
                .into_iter()
                .collect::<HashSet<_>>()
                == want
        })
        .await
    );
    let committed = {
        let target = 2; // 40 records: a batch of 32 and a batch of 8
        assert!(
            wait_until(10, || {
                state::load(&state_dir).is_ok_and(|s| s.next_batch_seq == target)
            })
            .await
        );
        state::load(&state_dir).unwrap()
    };
    let stats = run.stop().await;

    // Every record was sent exactly once, in spool order, and the cursor is at the end: the skipped ones are not
    // retried, because a confirmed batch is final from the shipper's side.
    let received = siem.state.records();
    assert_eq!(event_ids(&received), ids);
    assert_eq!(siem.state.rejected.lock().unwrap().len(), skipped.len());
    assert_eq!(
        siem.state.accepted.lock().unwrap().len(),
        ids.len() - skipped.len()
    );
    assert_eq!(ShipStats::get(&stats.delivery_failures), 0);
    assert_eq!(ShipStats::get(&stats.records_delivered), 40);
    assert!(committed.position.is_some());
    // Nothing else changed: the shipper did not touch the spool and kept no side file of rejected records.
    assert_eq!(dir_bytes(&spool), spool_before);
    assert_only_the_cursor_file(&state_dir);
    assert_loopback_only(&siem, &config);
}

#[tokio::test]
async fn an_unconfirmed_batch_is_resent_unchanged_before_anything_after_it_and_nothing_is_lost() {
    let pki = Pki::generate();
    let siem = MockSiem::start(&pki).await;
    siem.state.behaviour.lock().unwrap().drop_after_batch = 3;
    let work = tempfile::tempdir().unwrap();
    let spool = work.path().join("spool");
    let state_dir = work.path().join("state");
    let lines: Vec<String> = (0..70).map(event_line).collect();
    append(&spool, DAY1, &lines);
    let ids = event_ids(&lines);

    let config = siem.config(&pki, spool.clone(), state_dir.clone());
    let run = start(config.clone());
    let want: HashSet<String> = ids.iter().cloned().collect();
    assert!(
        wait_until(15, || {
            event_ids(&siem.state.records())
                .into_iter()
                .collect::<HashSet<_>>()
                == want
        })
        .await
    );
    assert!(
        wait_until(10, || {
            state::load(&state_dir).is_ok_and(|s| s.next_batch_seq == 3)
        })
        .await
    );
    let stats = run.stop().await;

    let batches = siem.state.batches.lock().unwrap().clone();
    // The first batch arrived four times (three refusals and the confirmed one), identical each time, and no later
    // batch was sent before it was confirmed.
    assert!(batches.len() >= 6, "{batches:?}");
    for b in &batches[..4] {
        assert_eq!(b.batch_seq, batches[0].batch_seq);
        assert_eq!(b.records, batches[0].records);
    }
    assert!(batches[4].batch_seq > batches[0].batch_seq);
    assert_eq!(ShipStats::get(&stats.delivery_failures), 3);
    // Order is the spool order, with the repeats only of the refused batch, and every record is there.
    let mut seen = Vec::new();
    for id in event_ids(&siem.state.records()) {
        if !seen.contains(&id) {
            seen.push(id);
        }
    }
    assert_eq!(seen, ids);
    assert_only_the_cursor_file(&state_dir);
    assert_loopback_only(&siem, &config);
}

#[tokio::test]
async fn a_siem_that_refuses_every_batch_is_retried_at_a_bounded_rate_and_the_cursor_never_moves() {
    let pki = Pki::generate();
    let siem = MockSiem::start(&pki).await;
    siem.state.behaviour.lock().unwrap().drop_after_batch = usize::MAX;
    let work = tempfile::tempdir().unwrap();
    let spool = work.path().join("spool");
    let state_dir = work.path().join("state");
    let lines: Vec<String> = (0..70).map(event_line).collect();
    append(&spool, DAY1, &lines);
    let ids = event_ids(&lines);
    let spool_before = dir_bytes(&spool);

    let mut config = siem.config(&pki, spool.clone(), state_dir.clone());
    config.ship.backoff_initial_ms = 100;
    config.ship.backoff_max_ms = 200;
    let run = start(config.clone());
    assert!(
        wait_until(15, || siem.state.batches.lock().unwrap().len() >= 3).await,
        "the shipper stopped retrying"
    );
    let stats = run.stop().await;

    let batches = siem.state.batches.lock().unwrap().clone();
    // Equal jitter waits at least half the step: 50 ms on the first retry (step 100 ms), then at least 100 ms
    // once the step is capped at backoff_max_ms (200). The gap is the backoff, not a fixed sleep.
    assert!(batches.len() >= 3, "gave up after {}", batches.len());
    for (i, pair) in batches.windows(2).enumerate() {
        let gap = pair[1]
            .received_at
            .saturating_duration_since(pair[0].received_at);
        let minimum = Duration::from_millis(if i == 0 { 50 } else { 100 });
        assert!(
            gap >= minimum,
            "gap {i} was {gap:?}, the backoff minimum is {minimum:?}"
        );
    }
    // Every attempt but possibly the last (cut short by the stop) counted as a failure.
    let failures = ShipStats::get(&stats.delivery_failures) as usize;
    assert!(
        failures == batches.len() || failures + 1 == batches.len(),
        "{failures} failures, {} batches",
        batches.len()
    );
    // Always the same first batch: nothing behind it was sent, and nothing was committed.
    for b in &batches {
        assert_eq!(b.batch_seq, 0);
        assert_eq!(b.records, batches[0].records);
    }
    let sent: HashSet<String> = event_ids(&batches[0].records).into_iter().collect();
    assert_eq!(sent.len(), 32);
    assert!(ids[32..].iter().all(|id| !sent.contains(id)));
    assert!(
        state::load(&state_dir)
            .map(|s| s.position.is_none() && s.next_batch_seq == 0)
            .unwrap_or(true)
    );
    assert_eq!(ShipStats::get(&stats.batches_delivered), 0);
    // The shipper added nothing to the spool and wrote no dead-letter file.
    assert_eq!(dir_bytes(&spool), spool_before);
    assert_eq!(std::fs::read_dir(&spool).unwrap().count(), 1);
    assert_only_the_cursor_file(&state_dir);
    assert_loopback_only(&siem, &config);
}

#[tokio::test]
async fn an_error_reply_or_a_pong_for_something_else_never_confirms_a_batch() {
    let pki = Pki::generate();
    let siem = MockSiem::start(&pki).await;
    {
        let mut b = siem.state.behaviour.lock().unwrap();
        b.error_frame_instead_of_pong = 1;
        b.wrong_pong_payload = 1;
    }
    let work = tempfile::tempdir().unwrap();
    let spool = work.path().join("spool");
    let state_dir = work.path().join("state");
    let lines: Vec<String> = (0..5).map(event_line).collect();
    append(&spool, DAY1, &lines);
    let ids = event_ids(&lines);

    let mut config = siem.config(&pki, spool.clone(), state_dir.clone());
    config.ship.ack_timeout_secs = 3;
    let run = start(config.clone());
    // After the first failure (the error-type reply was ignored and the ack timeout fired) nothing is committed.
    assert!(wait_until(10, || ShipStats::get(&run.stats.delivery_failures) >= 1).await);
    let early = state::load(&state_dir);
    assert!(early.map(|s| s.position.is_none()).unwrap_or(true));
    // The second attempt gets a validly signed pong for another payload: ignored too. The third is confirmed.
    assert!(
        wait_until(30, || {
            state::load(&state_dir).is_ok_and(|s| s.next_batch_seq == 1)
        })
        .await
    );
    let stats = run.stop().await;
    assert_eq!(ShipStats::get(&stats.delivery_failures), 2);
    let batches = siem.state.batches.lock().unwrap().clone();
    assert_eq!(batches.len(), 3);
    for b in &batches {
        assert_eq!(b.batch_seq, 0);
        assert_eq!(event_ids(&b.records), ids);
    }
    assert_eq!(siem.state.hmac_failures.load(Ordering::SeqCst), 0);
    assert_only_the_cursor_file(&state_dir);
    assert_loopback_only(&siem, &config);
}
