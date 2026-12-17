//! Hostile and broken input for the bridge parsers (#225). Synthetic data only.

#![allow(clippy::unwrap_used)]

use bumble_bee_bridge::bridge::{Bridge, Counters};
use bumble_bee_bridge::capture::{CaptureKey, PasswordPolicy};
use bumble_bee_bridge::spool::{Limits, Spool};
use bumble_bee_bridge::state;
use zeroize::Zeroizing;

const CONNECT: &str = r#"{"eventid":"cowrie.session.connect","session":"e1","protocol":"ssh","src_ip":"192.0.2.9","src_port":4000,"dst_ip":"192.0.2.1","dst_port":22}"#;

fn feed(lines: &[Vec<u8>]) -> (Counters, Vec<String>) {
    let dir = tempfile::tempdir().unwrap();
    let signer = state::load_or_create(&dir.path().join("state"))
        .unwrap()
        .signer;
    let key = CaptureKey::new("bb-edge-1".into(), Zeroizing::new((1u8..=32).collect())).unwrap();
    let spool = Spool::open(&dir.path().join("spool"), Limits::daily_only(1 << 24)).unwrap();
    let mut b = Bridge::new(
        "test-tenant".into(),
        "bumble-bee".into(),
        None,
        PasswordPolicy::Hmac(key),
        signer,
        spool,
    );
    b.handle_line(CONNECT.as_bytes());
    for l in lines {
        b.handle_line(l);
    }
    let c = b.counters;
    drop(b);
    let mut out = Vec::new();
    for e in std::fs::read_dir(dir.path().join("spool")).unwrap() {
        out.extend(
            std::fs::read_to_string(e.unwrap().path())
                .unwrap()
                .lines()
                .map(str::to_owned),
        );
    }
    (c, out)
}

fn attempt(password: &str) -> Vec<u8> {
    format!(
        r#"{{"eventid":"cowrie.login.failed","session":"e1","username":"u","password":{}}}"#,
        serde_json::to_string(password).unwrap()
    )
    .into_bytes()
}

#[test]
fn truncated_and_non_utf8_lines_are_dropped() {
    let full = attempt("edge-pw-1");
    let (c, out) = feed(&[
        full[..full.len() - 5].to_vec(),
        b"{\"eventid\":\"cowrie.login.failed\",\xff\xfe}".to_vec(),
        vec![0xc3, 0x28],
    ]);
    assert_eq!(c.lines_malformed, 3, "{c:?}");
    assert_eq!(out.len(), 1, "only the session.start");
}

#[test]
fn duplicate_members_keep_the_last_value_and_never_leak_either() {
    let line = br#"{"eventid":"cowrie.login.failed","session":"e1","username":"u","password":"edge-first-1","password":"edge-second-2"}"#;
    let (c, out) = feed(&[line.to_vec()]);
    assert_eq!(c.events_written, 2, "{c:?}");
    assert!(
        out.iter()
            .all(|l| !l.contains("edge-first-1") && !l.contains("edge-second-2"))
    );
    let v: serde_json::Value = serde_json::from_str(&out[1]).unwrap();
    assert_eq!(v["data"]["password"]["length"], "edge-second-2".len());
}

#[test]
fn missing_members_and_wrong_types_are_counted() {
    let lines: Vec<Vec<u8>> = [
        r#"{"eventid":"cowrie.login.failed","session":"e1","username":"u"}"#,
        r#"{"eventid":"cowrie.login.failed","session":"e1","password":"edge-pw-3"}"#,
        r#"{"eventid":"cowrie.login.failed","session":"e1","username":7,"password":"edge-pw-4"}"#,
        r#"{"eventid":"cowrie.login.failed","session":"e1","username":"u","password":["edge-pw-5"]}"#,
        r#"{"eventid":"cowrie.login.failed","session":12,"username":"u","password":"edge-pw-6"}"#,
        r#"{"eventid":"cowrie.session.connect","session":"e2","protocol":"ssh","src_ip":"192.0.2.9","src_port":70000,"dst_ip":"192.0.2.1","dst_port":22}"#,
        r#"{"eventid":"cowrie.session.closed","session":"e1","duration":-3}"#,
        r#"{"eventid":"cowrie.client.kex","session":"e1","hassh":"XYZ","hasshAlgorithms":"a"}"#,
    ]
    .iter()
    .map(|s| s.as_bytes().to_vec())
    .collect();
    let (c, out) = feed(&lines);
    assert_eq!(c.lines_malformed, 8, "{c:?}");
    assert_eq!(out.len(), 1);
    assert!(out.iter().all(|l| !l.contains("edge-pw")));
}

#[test]
fn huge_strings_and_arrays_are_bounded() {
    let big_user = "u".repeat(100_000);
    let line = format!(
        r#"{{"eventid":"cowrie.login.failed","session":"e1","username":"{big_user}","password":"edge-pw-7","pad":[{}]}}"#,
        vec!["0"; 50_000].join(",")
    );
    let herald = format!(
        r#"{{"session_id":"h9","protocol":"ssh","source_ip":"192.0.2.9","source_port":1,"destination_ip":"192.0.2.1","destination_port":22,"auth_attempts":[{}]}}"#,
        vec![r#"{"username":"u","password":"edge-pw-8"}"#; 1000].join(",")
    );
    let (c, out) = feed(&[line.into_bytes(), herald.into_bytes()]);
    // The username is cut to 128 bytes; Heralding attempts are capped per session.
    let v: serde_json::Value = serde_json::from_str(&out[1]).unwrap();
    assert_eq!(v["data"]["username"]["text"].as_str().unwrap().len(), 128);
    assert_eq!(v["data"]["username"]["truncated"], true);
    let heralding_attempts = out
        .iter()
        .filter(|l| l.contains("\"auth.attempt\"") && l.contains("\"heralding\""))
        .count();
    assert_eq!(
        heralding_attempts,
        bumble_bee_bridge::bridge::MAX_ATTEMPTS_PER_SESSION as usize
    );
    assert!(
        out.iter()
            .all(|l| l.len() <= chimera_event::MAX_EVENT_BYTES && !l.contains("edge-pw"))
    );
    assert_eq!(c.events_dropped_error, 0, "{c:?}");
}
