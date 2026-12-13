//! Per-source mappers (#219): synthetic fixtures in `tests/fixtures/` against golden `chimera.event/1` output in
//! `tests/golden/`. Identifiers, times and signatures are replaced by placeholders before comparing; every record is
//! also checked against the JSON Schema and its signature. Regenerate the golden files with `BLESS=1`.

#![allow(clippy::unwrap_used)]

use std::collections::HashMap;
use std::path::Path;

use bumble_bee_bridge::bridge::{Bridge, Counters};
use bumble_bee_bridge::capture::{CaptureKey, PasswordPolicy};
use bumble_bee_bridge::spool::{Limits, Spool};
use bumble_bee_bridge::state;
use chimera_event::signing::verify_record_with_key;
use serde_json::Value;
use zeroize::Zeroizing;

fn run(fixture: &str) -> (Vec<Value>, Counters) {
    let root = tempfile::tempdir().unwrap();
    let signer = state::load_or_create(&root.path().join("state"))
        .unwrap()
        .signer;
    let public = signer.verifying_key();
    let key = CaptureKey::new(
        "bb-fixture-1".to_owned(),
        Zeroizing::new((1u8..=32).collect()),
    )
    .unwrap();
    let spool = Spool::open(&root.path().join("spool"), Limits::daily_only(1 << 24)).unwrap();
    let mut bridge = Bridge::new(
        "test-tenant".to_owned(),
        "bumble-bee".to_owned(),
        None,
        PasswordPolicy::Hmac(key),
        signer,
        spool,
    );
    let text = std::fs::read_to_string(
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures")
            .join(fixture),
    )
    .unwrap();
    for line in text.lines() {
        bridge.handle_line(line.as_bytes());
    }
    let counters = bridge.counters;
    drop(bridge);
    let mut out = Vec::new();
    for entry in std::fs::read_dir(root.path().join("spool")).unwrap() {
        let text = std::fs::read_to_string(entry.unwrap().path()).unwrap();
        for line in text.lines() {
            verify_record_with_key(line, &public).unwrap();
            out.push(serde_json::from_str(line).unwrap());
        }
    }
    (out, counters)
}

/// Replace values that differ on every run, keeping session identity visible as `session-N`.
fn normalise(records: &[Value]) -> String {
    let mut sessions: HashMap<String, usize> = HashMap::new();
    let mut text = String::new();
    for r in records {
        let mut r = r.clone();
        let obj = r.as_object_mut().unwrap();
        obj.remove("sig");
        obj.insert("event_id".into(), "<event_id>".into());
        obj.insert("ts".into(), "<ts>".into());
        let sid = obj["session_id"].as_str().unwrap().to_owned();
        let n = sessions.len();
        let n = *sessions.entry(sid).or_insert(n);
        obj.insert("session_id".into(), format!("session-{n}").into());
        obj["sensor"]["sensor_id"] = "<sensor_id>".into();
        obj["sensor"]["software"] = "<software>".into();
        text.push_str(&serde_json::to_string(&r).unwrap());
        text.push('\n');
    }
    text
}

fn check_golden(name: &str, records: &[Value]) {
    let schema = Validator::new();
    for r in records {
        schema.check(r);
        assert_eq!(r["sensor"]["environment"], "lab");
        if r["kind"] == "auth.attempt" {
            assert_eq!(r["data"]["password"]["mode"], "hmac_sha256");
            assert_eq!(r["data"]["success"], false);
        }
    }
    let got = normalise(records);
    assert!(
        !got.contains("fixture-pw"),
        "a fixture password reached the output"
    );
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/golden")
        .join(name);
    if std::env::var_os("BLESS").is_some() {
        std::fs::write(&path, &got).unwrap();
    }
    let want = std::fs::read_to_string(&path)
        .unwrap()
        .replace("\r\n", "\n");
    assert_eq!(
        got, want,
        "golden output {name} differs (BLESS=1 to regenerate)"
    );
}

fn kinds(records: &[Value]) -> Vec<&str> {
    records
        .iter()
        .map(|r| r["kind"].as_str().unwrap())
        .collect()
}

#[test]
fn cowrie_events_map_to_existing_kinds() {
    let (records, counters) = run("cowrie.jsonl");
    assert_eq!(
        kinds(&records),
        [
            "session.start",
            "ssh.handshake",
            "auth.attempt",
            "auth.attempt",
            "session.start",
            "auth.attempt",
            "session.end",
            "session.start",
            "ssh.handshake",
            "session.end",
            "session.end",
        ]
    );
    assert_eq!(records[1]["data"]["stage"], "kexinit");
    assert_eq!(records[8]["data"]["stage"], "version");
    // One source session keeps one session_id, with seq counting up.
    assert_eq!(records[0]["session_id"], records[6]["session_id"]);
    assert_eq!(records[6]["seq"], 4);
    assert_eq!(counters.lines_unknown, 1, "{counters:?}");
    check_golden("cowrie.jsonl", &records);
}

#[test]
fn heralding_records_map_per_session_and_unagreed_protocols_are_skipped() {
    let (records, counters) = run("heralding.jsonl");
    assert_eq!(
        kinds(&records),
        [
            "session.start",
            "auth.attempt",
            "auth.attempt",
            "session.end",
            "session.start",
            "session.end"
        ]
    );
    assert_eq!(records[1]["data"]["method"], "http_basic");
    assert_eq!(records[0]["sensor"]["profile"], "heralding");
    assert_eq!(counters.lines_unmapped_protocol, 1, "{counters:?}");
    check_golden("heralding.jsonl", &records);
}

#[test]
fn opencanary_logins_become_one_attempt_sessions() {
    let (records, counters) = run("opencanary.jsonl");
    assert_eq!(records.len(), 9);
    assert_eq!(records[1]["data"]["method"], "ssh_password");
    assert_eq!(records[4]["data"]["method"], "http_form");
    assert_eq!(records[7]["data"]["method"], "telnet_login");
    assert_eq!(counters.lines_unmapped_protocol, 1, "{counters:?}");
    assert_eq!(counters.lines_unknown, 1, "{counters:?}");
    check_golden("opencanary.jsonl", &records);
}

#[test]
fn unknown_sources_and_types_are_counted_never_guessed() {
    let root = tempfile::tempdir().unwrap();
    let signer = state::load_or_create(root.path()).unwrap().signer;
    let spool = Spool::open(&root.path().join("spool"), Limits::daily_only(1 << 24)).unwrap();
    let mut bridge = Bridge::new(
        "test-tenant".into(),
        "bumble-bee".into(),
        None,
        PasswordPolicy::LengthOnly,
        signer,
        spool,
    );
    for line in [
        r#"{"eventid":"dionaea.connection","password":"x"}"#,
        r#"{"logtype":"4002","node_id":"n"}"#,
        r#"{"eventid":"cowrie.session.file_download","session":"s1"}"#,
        r#"[1,2,3]"#,
        r#""just a string""#,
        "not json",
        "{\"eventid\":\"cowrie.session.connect\",\"session\":\"s1\",\"protocol\":\"rdp\",\"src_ip\":\"192.0.2.1\",\"src_port\":1,\"dst_ip\":\"192.0.2.2\",\"dst_port\":2}",
    ] {
        bridge.handle_line(line.as_bytes());
    }
    let c = bridge.counters;
    assert_eq!(c.events_written, 0, "{c:?}");
    assert_eq!(c.lines_unknown, 3, "{c:?}");
    assert_eq!(c.lines_malformed, 4, "{c:?}");
}

struct Validator {
    schemas: boon::Schemas,
    index: boon::SchemaIndex,
}

impl Validator {
    fn new() -> Self {
        let path = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../schemas/chimera.event.v1.schema.json");
        let schema: Value = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
        let mut schemas = boon::Schemas::new();
        let mut compiler = boon::Compiler::new();
        compiler.enable_format_assertions();
        compiler
            .add_resource(chimera_event::JSON_SCHEMA_ID, schema)
            .unwrap();
        let index = compiler
            .compile(chimera_event::JSON_SCHEMA_ID, &mut schemas)
            .unwrap();
        Self { schemas, index }
    }

    fn check(&self, value: &Value) {
        if let Err(e) = self.schemas.validate(value, self.index) {
            panic!("does not validate: {e:#}\n{value}");
        }
    }
}
