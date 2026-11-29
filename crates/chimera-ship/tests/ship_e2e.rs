//! End-to-end tests of chimera-ship against an in-process mock of the SIEM agent port (never a real SIEM).
#![allow(clippy::unwrap_used)]

mod common;

use std::collections::HashSet;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

use chimera_ship::shipper::ShipStats;
use chimera_ship::state;
use common::{DEVICE_ID, MockSiem, Pki, append, event_line, wait_until};
use tokio::sync::watch;

const DAY1: &str = "events-2026-11-28.jsonl";
const DAY2: &str = "events-2026-11-29.jsonl";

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

#[tokio::test]
async fn ships_everything_in_order_within_limits_and_resumes_after_restart() {
    let pki = Pki::generate();
    let siem = MockSiem::start(&pki).await;
    let work = tempfile::tempdir().unwrap();
    let spool = work.path().join("spool");
    let state_dir = work.path().join("state");
    let day1: Vec<String> = (0..50).map(event_line).collect();
    let day2: Vec<String> = (50..75).map(event_line).collect();
    append(&spool, DAY1, &day1);
    append(&spool, DAY2, &day2);

    let run = start(siem.config(&pki, spool.clone(), state_dir.clone()));
    assert!(wait_until(10, || siem.state.records().len() >= 75).await);
    run.stop().await;

    let expected: Vec<String> = day1.iter().chain(&day2).cloned().collect();
    // Byte-for-byte pass-through, in spool order, no loss, no duplicates on a clean run.
    assert_eq!(siem.state.records(), expected);
    let batches = siem.state.batches.lock().unwrap().clone();
    assert!(
        batches
            .iter()
            .all(|b| b.records.len() <= 32 && b.device_id == DEVICE_ID)
    );
    let seqs: Vec<u64> = batches.iter().map(|b| b.batch_seq).collect();
    assert_eq!(seqs, (0..seqs.len() as u64).collect::<Vec<_>>());
    assert_eq!(siem.state.limit_violations.load(Ordering::SeqCst), 0);
    assert_eq!(siem.state.hmac_failures.load(Ordering::SeqCst), 0);

    let saved = state::load(&state_dir).unwrap();
    let pos = saved.position.clone().unwrap();
    assert_eq!(pos.file, DAY2);
    assert_eq!(
        pos.offset,
        std::fs::metadata(spool.join(DAY2)).unwrap().len()
    );
    assert_eq!(saved.next_batch_seq, seqs.len() as u64);

    // Restart with new events: only the new ones are sent, and batch_seq continues.
    let more: Vec<String> = (75..85).map(event_line).collect();
    append(&spool, DAY2, &more);
    let run = start(siem.config(&pki, spool.clone(), state_dir.clone()));
    assert!(wait_until(10, || siem.state.records().len() >= 85).await);
    run.stop().await;
    let all = siem.state.records();
    assert_eq!(&all[75..], more.as_slice());
    assert_eq!(all.len(), 85);
    let last = siem.state.batches.lock().unwrap().last().unwrap().batch_seq;
    assert_eq!(last, seqs.len() as u64);
}

#[tokio::test]
async fn connection_lost_before_confirmation_resends_without_loss() {
    let pki = Pki::generate();
    let siem = MockSiem::start(&pki).await;
    siem.state.behaviour.lock().unwrap().drop_after_batch = 2;
    let work = tempfile::tempdir().unwrap();
    let spool = work.path().join("spool");
    let lines: Vec<String> = (0..40).map(event_line).collect();
    append(&spool, DAY1, &lines);

    let run = start(siem.config(&pki, spool.clone(), work.path().join("state")));
    let want: HashSet<String> = event_ids(&lines).into_iter().collect();
    assert!(
        wait_until(10, || {
            event_ids(&siem.state.records())
                .into_iter()
                .collect::<HashSet<_>>()
                == want
        })
        .await
    );
    let stats = run.stop().await;
    let received = siem.state.records();
    // At-least-once: every event arrived; the unconfirmed batches were sent again (duplicates, deduped on event_id).
    assert!(received.len() > lines.len());
    assert!(ShipStats::get(&stats.delivery_failures) >= 2);
    assert!(siem.state.tls_sessions.load(Ordering::SeqCst) >= 3);
}

#[tokio::test]
async fn unreachable_siem_is_retried_with_backoff_until_it_recovers() {
    let pki = Pki::generate();
    let siem = MockSiem::start(&pki).await;
    siem.state.behaviour.lock().unwrap().reject_connections = 3;
    let work = tempfile::tempdir().unwrap();
    let spool = work.path().join("spool");
    let lines: Vec<String> = (0..5).map(event_line).collect();
    append(&spool, DAY1, &lines);

    let run = start(siem.config(&pki, spool, work.path().join("state")));
    assert!(wait_until(10, || siem.state.records().len() >= 5).await);
    let stats = run.stop().await;
    assert_eq!(siem.state.records(), lines);
    assert!(ShipStats::get(&stats.connect_failures) >= 3);
}

#[tokio::test]
async fn session_without_a_matching_hmac_key_never_advances_the_cursor() {
    let pki = Pki::generate();
    let siem = MockSiem::start(&pki).await;
    siem.state.behaviour.lock().unwrap().zero_key = true;
    let work = tempfile::tempdir().unwrap();
    let spool = work.path().join("spool");
    let state_dir = work.path().join("state");
    append(&spool, DAY1, &[event_line(0)]);

    let run = start(siem.config(&pki, spool, state_dir.clone()));
    let stats_probe = run.stats.clone();
    assert!(wait_until(10, || ShipStats::get(&stats_probe.delivery_failures) >= 3).await);
    let stats = run.stop().await;
    assert_eq!(ShipStats::get(&stats.batches_delivered), 0);
    assert_eq!(state::load(&state_dir).unwrap().position, None);
}

#[tokio::test]
async fn untrusted_client_certificate_is_refused_and_nothing_is_committed() {
    let pki = Pki::generate();
    let siem = MockSiem::start(&pki).await;
    let work = tempfile::tempdir().unwrap();
    let spool = work.path().join("spool");
    let state_dir = work.path().join("state");
    append(&spool, DAY1, &[event_line(0)]);
    let mut config = siem.config(&pki, spool, state_dir.clone());
    let (cert, key) = pki.foreign_client();
    let siem_cfg = config.siem.as_mut().unwrap();
    siem_cfg.client_cert_file = cert;
    siem_cfg.client_key_file = key;

    let run = start(config);
    assert!(wait_until(10, || siem.state.tcp_accepts.load(Ordering::SeqCst) >= 2).await);
    let stats = run.stop().await;
    assert_eq!(siem.state.tls_sessions.load(Ordering::SeqCst), 0);
    assert!(siem.state.records().is_empty());
    assert_eq!(ShipStats::get(&stats.batches_delivered), 0);
    assert_eq!(state::load(&state_dir).unwrap().position, None);
}

#[tokio::test]
async fn disabled_shipping_opens_no_connection() {
    let pki = Pki::generate();
    let siem = MockSiem::start(&pki).await;
    let work = tempfile::tempdir().unwrap();
    let spool = work.path().join("spool");
    append(&spool, DAY1, &[event_line(0)]);
    let mut config = siem.config(&pki, spool, work.path().join("state"));
    config.ship.enabled = false;

    let (_tx, rx) = watch::channel(false);
    tokio::time::timeout(
        Duration::from_secs(5),
        chimera_ship::run(&config, Arc::new(ShipStats::default()), rx),
    )
    .await
    .expect("disabled shipper must return at once")
    .unwrap();
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!(siem.state.tcp_accepts.load(Ordering::SeqCst), 0);
    assert!(!work.path().join("state").exists());
}

#[tokio::test]
async fn oversized_and_invalid_records_are_skipped_and_legacy_omit_is_sent_as_none() {
    let pki = Pki::generate();
    let siem = MockSiem::start(&pki).await;
    let work = tempfile::tempdir().unwrap();
    let spool = work.path().join("spool");
    let mut big: serde_json::Value = serde_json::from_str(&event_line(1)).unwrap();
    big["data"]["padding"] = "x".repeat(chimera_event::MAX_EVENT_BYTES).into();
    let mut legacy: serde_json::Value = serde_json::from_str(&event_line(2)).unwrap();
    legacy["data"]["password"] = serde_json::json!({"mode": "omit", "length": 6});
    let first = event_line(0);
    let last = event_line(3);
    append(
        &spool,
        DAY1,
        &[
            first.clone(),
            big.to_string(),
            "garbage".into(),
            legacy.to_string(),
            last.clone(),
        ],
    );

    let run = start(siem.config(&pki, spool, work.path().join("state")));
    assert!(wait_until(10, || siem.state.records().len() >= 3).await);
    let stats = run.stop().await;
    let got = siem.state.records();
    assert_eq!(got.len(), 3);
    assert_eq!(got[0], first);
    assert_eq!(got[2], last);
    let sent_legacy: serde_json::Value = serde_json::from_str(&got[1]).unwrap();
    assert_eq!(sent_legacy["data"]["password"]["mode"], "none");
    assert!(got.iter().all(|r| !r.contains("\"omit\"")));
    assert_eq!(ShipStats::get(&stats.skipped_oversized), 1);
    assert_eq!(ShipStats::get(&stats.skipped_invalid), 1);
    assert_eq!(ShipStats::get(&stats.normalised_omit), 1);
    assert_eq!(siem.state.limit_violations.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn batches_split_at_256_kib_with_64_kib_records() {
    let pki = Pki::generate();
    let siem = MockSiem::start(&pki).await;
    let work = tempfile::tempdir().unwrap();
    let spool = work.path().join("spool");
    // Records just under 64 KiB: three fit in a 256 KiB payload, four do not.
    let lines: Vec<String> = (0..7)
        .map(|i| {
            let mut v: serde_json::Value = serde_json::from_str(&event_line(i)).unwrap();
            let base = v.to_string().len();
            v["data"]["padding"] = "x"
                .repeat(chimera_event::MAX_EVENT_BYTES - base - 14)
                .into();
            let s = v.to_string();
            assert!(s.len() <= chimera_event::MAX_EVENT_BYTES);
            s
        })
        .collect();
    append(&spool, DAY1, &lines);

    let run = start(siem.config(&pki, spool, work.path().join("state")));
    assert!(wait_until(10, || siem.state.records().len() >= 7).await);
    run.stop().await;
    let batches = siem.state.batches.lock().unwrap().clone();
    let sizes: Vec<usize> = batches.iter().map(|b| b.records.len()).collect();
    assert_eq!(sizes, [3, 3, 1]);
    assert!(
        batches
            .iter()
            .all(|b| b.payload_len <= chimera_ship::batch::MAX_BATCH_BYTES)
    );
    assert_eq!(siem.state.records(), lines);
}

#[tokio::test]
async fn tenant_and_sig_pass_through_unchanged() {
    // The signed records from the published test vectors, exactly as a signing sensor would spool them (#57).
    let vectors: serde_json::Value = serde_json::from_str(include_str!(
        "../../../schemas/test-vectors/chimera.event.v1.sig.json"
    ))
    .unwrap();
    let vectors = vectors["vectors"].as_array().unwrap();
    let mut lines: Vec<String> = vectors
        .iter()
        .map(|v| v["signed_event_line"].as_str().unwrap().to_owned())
        .collect();
    lines.push(event_line(9));
    let pki = Pki::generate();
    let siem = MockSiem::start(&pki).await;
    let work = tempfile::tempdir().unwrap();
    let spool = work.path().join("spool");
    append(&spool, DAY1, &lines);

    let run = start(siem.config(&pki, spool, work.path().join("state")));
    assert!(wait_until(10, || siem.state.records().len() >= lines.len()).await);
    run.stop().await;

    let got = siem.state.records();
    assert_eq!(got, lines, "records must reach the SIEM byte for byte");
    for (record, vector) in got.iter().zip(vectors) {
        let v: serde_json::Value = serde_json::from_str(record).unwrap();
        assert_eq!(v["tenant"], vector["signed_event"]["tenant"]);
        assert_eq!(v["sig"], vector["signed_event"]["sig"]);
        // What the SIEM would verify is still exactly what was signed.
        assert_eq!(
            chimera_event::canonical::signing_input_str(record).unwrap(),
            vector["canonical"].as_str().unwrap().as_bytes()
        );
    }
}
