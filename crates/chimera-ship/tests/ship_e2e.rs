//! End-to-end tests of chimera-ship against an in-process mock of the SIEM agent port (never a real SIEM).
#![allow(clippy::unwrap_used)]

mod common;

use std::collections::HashSet;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

use chimera_ship::shipper::ShipStats;
use chimera_ship::state;
use common::{
    MockSiem, Pki, TEST_SENSOR_ID, append, device_id, event_line, foreign_event_line, wait_until,
    write_sensor_id,
};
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

/// Records this run has delivered and committed: the counter is updated only after the cursor is saved.
fn committed(run: &Running) -> u64 {
    ShipStats::get(&run.stats.records_delivered)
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
    // Wait for the shipper's own commit, not the mock's receipt: the mock records a batch when it reads it, before
    // the shipper has its confirmation and has saved the cursor. Stopping in that window leaves the last batch
    // uncommitted by design (it is resent on the next start), which is not what this test checks (#274).
    assert!(wait_until(10, || committed(&run) >= 75).await);
    run.stop().await;

    let expected: Vec<String> = day1.iter().chain(&day2).cloned().collect();
    // Byte-for-byte pass-through, in spool order, no loss, no duplicates on a clean run.
    assert_eq!(siem.state.records(), expected);
    let batches = siem.state.batches.lock().unwrap().clone();
    assert!(
        batches
            .iter()
            .all(|b| b.records.len() <= 32 && b.device_id == device_id())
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
    assert!(wait_until(10, || committed(&run) >= 10).await);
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
async fn backlog_gauges_track_unconfirmed_spool_data() {
    let pki = Pki::generate();
    let siem = MockSiem::start(&pki).await;
    siem.state.behaviour.lock().unwrap().reject_connections = usize::MAX;
    let work = tempfile::tempdir().unwrap();
    let spool = work.path().join("spool");
    append(&spool, DAY1, &(0..3).map(event_line).collect::<Vec<_>>());
    append(&spool, DAY2, &(3..5).map(event_line).collect::<Vec<_>>());
    let total = std::fs::metadata(spool.join(DAY1)).unwrap().len()
        + std::fs::metadata(spool.join(DAY2)).unwrap().len();

    let run = start(siem.config(&pki, spool, work.path().join("state")));
    // The SIEM refuses connections: everything is backlog.
    assert!(
        wait_until(10, || {
            ShipStats::get(&run.stats.backlog_bytes) == total
                && ShipStats::get(&run.stats.backlog_files) == 2
        })
        .await
    );
    siem.state.behaviour.lock().unwrap().reject_connections = 0;
    assert!(wait_until(10, || siem.state.records().len() >= 5).await);
    // Once confirmed, the next spool read reports no backlog.
    assert!(
        wait_until(10, || {
            ShipStats::get(&run.stats.backlog_bytes) == 0
                && ShipStats::get(&run.stats.backlog_files) == 0
        })
        .await
    );
    run.stop().await;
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

#[tokio::test]
async fn ships_only_this_sensors_records_under_the_derived_device_id() {
    let pki = Pki::generate();
    let siem = MockSiem::start(&pki).await;
    let work = tempfile::tempdir().unwrap();
    let spool = work.path().join("spool");
    let mut no_sensor: serde_json::Value = serde_json::from_str(&event_line(3)).unwrap();
    no_sensor.as_object_mut().unwrap().remove("sensor");
    let own = [event_line(0), event_line(2), event_line(4)];
    append(
        &spool,
        DAY1,
        &[
            own[0].clone(),
            foreign_event_line(1),
            own[1].clone(),
            no_sensor.to_string(),
            own[2].clone(),
            foreign_event_line(5),
        ],
    );
    let state_dir = work.path().join("state");

    let run = start(siem.config(&pki, spool, state_dir));
    assert!(wait_until(10, || siem.state.records().len() >= 3).await);
    tokio::time::sleep(Duration::from_millis(200)).await;
    let stats = run.stop().await;
    assert_eq!(siem.state.records(), own);
    assert_eq!(ShipStats::get(&stats.skipped_foreign_sensor), 3);
    assert_eq!(ShipStats::get(&stats.skipped_invalid), 0);
    let batches = siem.state.batches.lock().unwrap().clone();
    assert!(!batches.is_empty());
    assert!(batches.iter().all(|b| b.device_id == device_id()));
    assert!(
        device_id() >= 1 << 30,
        "derived ids stay clear of small hand-set ones"
    );
}

/// Run a shipper that must refuse to start, and check it opened no connection and created nothing.
async fn refuses_to_start(siem: &MockSiem, config: chimera_ship::config::Config) -> String {
    let (_tx, rx) = watch::channel(false);
    let err = tokio::time::timeout(
        Duration::from_secs(5),
        chimera_ship::run(&config, Arc::new(ShipStats::default()), rx),
    )
    .await
    .expect("must fail at once")
    .unwrap_err();
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_eq!(siem.state.tcp_accepts.load(Ordering::SeqCst), 0);
    assert!(!config.ship.state_dir.exists());
    format!("{err:#}")
}

#[tokio::test]
async fn missing_or_corrupt_sensor_identity_fails_closed() {
    let pki = Pki::generate();
    let siem = MockSiem::start(&pki).await;
    let work = tempfile::tempdir().unwrap();
    let spool = work.path().join("spool");
    append(&spool, DAY1, &[event_line(0)]);

    // Missing: never created by the shipper.
    let mut config = siem.config(&pki, spool.clone(), work.path().join("state"));
    let sensor_state = work.path().join("sensor-state");
    config.ship.sensor_state_dir = sensor_state.clone();
    let err = refuses_to_start(&siem, config.clone()).await;
    assert!(err.contains("does not exist"), "{err}");
    assert!(!sensor_state.exists());

    // Corrupt: left exactly as it is.
    for bad in [
        "",
        "garbage\n",
        "3F6C2A1E-8B4D-4E7A-9C15-2D8E6F0A7B93\n",
        "3f6c2a1e-8b4d-1e7a-9c15-2d8e6f0a7b93\n",
    ] {
        write_sensor_id(&sensor_state, bad);
        let err = refuses_to_start(&siem, config.clone()).await;
        assert!(err.contains("corrupt"), "{bad:?}: {err}");
        assert_eq!(
            std::fs::read_to_string(chimera_event::identity::sensor_id_path(&sensor_state))
                .unwrap(),
            bad
        );
    }

    // A directory where the file should be.
    std::fs::remove_file(chimera_event::identity::sensor_id_path(&sensor_state)).unwrap();
    std::fs::create_dir(chimera_event::identity::sensor_id_path(&sensor_state)).unwrap();
    let err = refuses_to_start(&siem, config).await;
    assert!(err.contains("not a regular file"), "{err}");
}

#[tokio::test]
async fn deprecated_device_id_must_equal_the_derived_one() {
    let pki = Pki::generate();
    let siem = MockSiem::start(&pki).await;
    let work = tempfile::tempdir().unwrap();
    let spool = work.path().join("spool");
    append(&spool, DAY1, &[event_line(0)]);

    let mut config = siem.config(&pki, spool.clone(), work.path().join("state"));
    config.ship.device_id = Some(7001);
    let err = refuses_to_start(&siem, config).await;
    assert!(err.contains("deprecated"), "{err}");
    assert!(err.contains(&device_id().to_string()), "{err}");
    assert!(err.contains(TEST_SENSOR_ID), "{err}");

    // Equal to the derived value: accepted, so an already-migrated configuration keeps working.
    let mut config = siem.config(&pki, spool, work.path().join("state"));
    config.ship.device_id = Some(device_id());
    let run = start(config);
    assert!(wait_until(10, || !siem.state.records().is_empty()).await);
    run.stop().await;
    let batches = siem.state.batches.lock().unwrap().clone();
    assert!(batches.iter().all(|b| b.device_id == device_id()));
}

#[tokio::test]
async fn production_records_without_a_well_formed_sig_are_not_shipped() {
    let vectors: serde_json::Value = serde_json::from_str(include_str!(
        "../../../schemas/test-vectors/chimera.event.v1.sig.json"
    ))
    .unwrap();
    let signed_production = vectors["vectors"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v["signed_event_line"].as_str().unwrap().to_owned())
        .find(|l| l.contains(r#""environment":"production""#))
        .unwrap();
    let production = |seq: u32, sig: Option<serde_json::Value>| {
        let mut v: serde_json::Value = serde_json::from_str(&event_line(seq)).unwrap();
        v["sensor"]["environment"] = "production".into();
        if let Some(sig) = sig {
            v["sig"] = sig;
        }
        v.to_string()
    };
    let lab = event_line(0);
    let pki = Pki::generate();
    let siem = MockSiem::start(&pki).await;
    let work = tempfile::tempdir().unwrap();
    let spool = work.path().join("spool");
    append(
        &spool,
        DAY1,
        &[
            lab.clone(),
            production(1, None),
            production(
                2,
                Some(serde_json::json!({"alg": "ed25519", "key_id": "k", "value": "short"})),
            ),
            signed_production.clone(),
        ],
    );

    let run = start(siem.config(&pki, spool, work.path().join("state")));
    assert!(wait_until(10, || siem.state.records().len() >= 2).await);
    tokio::time::sleep(Duration::from_millis(200)).await;
    let stats = run.stop().await;
    assert_eq!(siem.state.records(), [lab, signed_production]);
    assert_eq!(ShipStats::get(&stats.skipped_unsigned_production), 2);
    assert_eq!(ShipStats::get(&stats.skipped_invalid), 0);
}

/// #64: read-level confirmation, as accepted for production. Confirmed batches commit and advance `batch_seq` by
/// exactly one; a batch the SIEM read but never confirmed (no pong, connection left open) is not committed: after
/// the ack timeout it is resent unchanged, with the same `batch_seq`, so the SIEM sees a duplicate (deduplicated on
/// `event_id`) and never a gap. A gap in `batch_seq` therefore only ever means a batch was committed but not
/// processed, which the SIEM alerts on.
#[tokio::test]
async fn confirmed_unconfirmed_and_duplicate_batches_keep_batch_seq_gap_free() {
    let pki = Pki::generate();
    let siem = MockSiem::start(&pki).await;
    siem.state.behaviour.lock().unwrap().silent_after_batch = 1;
    let work = tempfile::tempdir().unwrap();
    let spool = work.path().join("spool");
    let state_dir = work.path().join("state");
    let lines: Vec<String> = (0..70).map(event_line).collect();
    append(&spool, DAY1, &lines);

    let mut config = siem.config(&pki, spool.clone(), state_dir.clone());
    config.ship.ack_timeout_secs = 1;
    let run = start(config);
    let want: HashSet<String> = event_ids(&lines).into_iter().collect();
    assert!(
        wait_until(15, || {
            event_ids(&siem.state.records())
                .into_iter()
                .collect::<HashSet<_>>()
                == want
        })
        .await
    );
    // Wait for the shipper's own commit, not the mock's receipt: the mock records a batch when it reads it, before
    // the shipper has its confirmation and has saved next_batch_seq. Stopping in that window leaves the last batch
    // uncommitted by design (it is resent on the next start), which is not what this test checks (#281).
    // 70 records: batches of 32, 32 and 6, so the committed cursor is next_batch_seq == 3.
    assert!(
        wait_until(10, || {
            state::load(&state_dir).is_ok_and(|s| s.next_batch_seq == 3)
        })
        .await
    );
    let stats = run.stop().await;
    assert!(ShipStats::get(&stats.delivery_failures) >= 1);

    let batches = siem.state.batches.lock().unwrap().clone();
    // The unconfirmed first batch was sent again, byte for byte, under the same batch_seq.
    let first = &batches[0];
    let resends: Vec<_> = batches
        .iter()
        .filter(|b| b.batch_seq == first.batch_seq)
        .collect();
    assert!(resends.len() >= 2, "{batches:?}");
    for b in &resends {
        assert_eq!(b.records, first.records);
    }
    // Every batch_seq always carries the same records, and the distinct values are consecutive: no gap.
    let mut by_seq = std::collections::BTreeMap::new();
    for b in &batches {
        let prev = by_seq.insert(b.batch_seq, b.records.clone());
        if let Some(prev) = prev {
            assert_eq!(
                prev, b.records,
                "batch_seq {} reused for other records",
                b.batch_seq
            );
        }
    }
    let seqs: Vec<u64> = by_seq.keys().copied().collect();
    for w in seqs.windows(2) {
        assert_eq!(w[1], w[0] + 1, "gap in batch_seq: {seqs:?}");
    }
    // Every event was delivered in exactly one distinct batch.
    let distinct: Vec<String> = by_seq.values().flatten().cloned().collect();
    assert_eq!(event_ids(&distinct).len(), lines.len());
    // The committed cursor matches the last distinct batch_seq.
    let committed = state::load(&state_dir).unwrap();
    assert_eq!(committed.next_batch_seq, *seqs.last().unwrap() + 1);
}

/// #63: with `siem.crl_file`, a valid certificate under a current CRL ships; a CRL refreshed on disk to revoke the
/// SIEM certificate takes effect on the next connection, without a restart, and nothing more is committed.
#[tokio::test]
async fn crl_allows_a_valid_certificate_and_refuses_it_once_revoked() {
    let pki = Pki::generate();
    let siem = MockSiem::start(&pki).await;
    let work = tempfile::tempdir().unwrap();
    let spool = work.path().join("spool");
    let state_dir = work.path().join("state");
    let first: Vec<String> = (0..5).map(event_line).collect();
    append(&spool, DAY1, &first);
    let crl = pki.write_crl("test-only-ca.crl", false, -1, 7, false);
    let mut config = siem.config(&pki, spool.clone(), state_dir.clone());
    config.siem.as_mut().unwrap().crl_file = Some(crl.clone());

    let run = start(config);
    assert!(wait_until(10, || siem.state.records().len() == first.len()).await);
    let sessions = siem.state.tls_sessions.load(Ordering::SeqCst);
    assert!(sessions >= 1);

    // Revoke the SIEM certificate. The next batch goes out on the open session but is never confirmed (the mock
    // drops the connection), so the shipper must reconnect, and every reconnect is refused.
    let revoked = pki.write_crl("test-only-revoked.crl", true, -1, 7, false);
    std::fs::copy(&revoked, &crl).unwrap();
    siem.state.behaviour.lock().unwrap().drop_after_batch = 1;
    let accepts = siem.state.tcp_accepts.load(Ordering::SeqCst);
    let more: Vec<String> = (5..8).map(event_line).collect();
    append(&spool, DAY2, &more);
    assert!(
        wait_until(10, || siem.state.tcp_accepts.load(Ordering::SeqCst)
            >= accepts + 2)
        .await
    );
    run.stop().await;
    assert_eq!(
        siem.state.tls_sessions.load(Ordering::SeqCst),
        sessions,
        "no TLS session may complete once the certificate is revoked"
    );
    let received = event_ids(&siem.state.records());
    for id in event_ids(&more) {
        assert!(received.iter().filter(|r| **r == id).count() <= 1);
    }
    let committed = state::load(&state_dir).unwrap();
    assert_eq!(
        committed.next_batch_seq, 1,
        "only the first batch was committed"
    );
}

/// #63: fail-closed cases. A revoked certificate, a CRL past its nextUpdate, and a CRL from another CA (unknown
/// status) all refuse every connection, so nothing is committed; an empty CRL file stops the shipper at start.
#[tokio::test]
async fn crl_failures_refuse_the_connection() {
    for (name, revoke, this_update, next_update, foreign) in [
        ("revoked", true, -1, 7, false),
        ("expired", false, -10, -1, false),
        ("foreign", false, -1, 7, true),
    ] {
        let pki = Pki::generate();
        let siem = MockSiem::start(&pki).await;
        let work = tempfile::tempdir().unwrap();
        let spool = work.path().join("spool");
        let state_dir = work.path().join("state");
        append(&spool, DAY1, &[event_line(0)]);
        let crl = pki.write_crl(
            &format!("test-only-{name}.crl"),
            revoke,
            this_update,
            next_update,
            foreign,
        );
        let mut config = siem.config(&pki, spool, state_dir.clone());
        config.siem.as_mut().unwrap().crl_file = Some(crl);
        let run = start(config);
        assert!(
            wait_until(10, || siem.state.tcp_accepts.load(Ordering::SeqCst) >= 2).await,
            "{name}"
        );
        let stats = run.stop().await;
        assert!(siem.state.records().is_empty(), "{name}");
        assert_eq!(ShipStats::get(&stats.batches_delivered), 0, "{name}");
        assert_eq!(state::load(&state_dir).unwrap().position, None, "{name}");
    }

    let pki = Pki::generate();
    let siem = MockSiem::start(&pki).await;
    let work = tempfile::tempdir().unwrap();
    let empty = work.path().join("empty.crl");
    std::fs::write(&empty, "").unwrap();
    let mut config = siem.config(&pki, work.path().join("spool"), work.path().join("state"));
    config.siem.as_mut().unwrap().crl_file = Some(empty);
    let err = refuses_to_start(&siem, config).await;
    assert!(err.contains("no CRLs"), "{err}");
}
