//! Property tests for the bridge (#225): any password is recorded as a keyed hash and length only, and any input
//! line produces only records that verify and validate. Synthetic data only.

#![allow(clippy::unwrap_used)]

use std::path::Path;

use bumble_bee_bridge::bridge::Bridge;
use bumble_bee_bridge::capture::{CaptureKey, PasswordPolicy};
use bumble_bee_bridge::spool::{Limits, Spool};
use bumble_bee_bridge::state::{self, NodeSigner};
use chimera_event::signing::verify_record_with_key;
use proptest::prelude::*;
use serde_json::{Value, json};
use zeroize::Zeroizing;

fn bridge(dir: &Path) -> (Bridge, chimera_event::signing::VerifyingKey) {
    let signer: NodeSigner = state::load_or_create(&dir.join("state")).unwrap().signer;
    let public = signer.verifying_key();
    let key = CaptureKey::new("bb-prop-1".into(), Zeroizing::new((1u8..=32).collect())).unwrap();
    let spool = Spool::open(&dir.join("spool"), Limits::daily_only(1 << 24)).unwrap();
    (
        Bridge::new(
            "test-tenant".into(),
            "bumble-bee".into(),
            None,
            PasswordPolicy::Hmac(key),
            signer,
            spool,
        ),
        public,
    )
}

fn spool(dir: &Path) -> Vec<String> {
    let mut out = Vec::new();
    for entry in std::fs::read_dir(dir.join("spool")).unwrap() {
        let text = std::fs::read_to_string(entry.unwrap().path()).unwrap();
        out.extend(text.lines().map(str::to_owned));
    }
    out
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

    fn valid(&self, value: &Value) -> bool {
        self.schemas.validate(value, self.index).is_ok()
    }
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 64, ..ProptestConfig::default() })]

    #[test]
    fn any_password_is_recorded_as_a_keyed_hash_only(
        body in "[ -~\u{a0}-\u{2fff}]{4,200}",
        user in "[a-z]{1,16}",
        source in 0usize..3,
    ) {
        let password = format!("bbprop-{body}");
        let line = match source {
            0 => json!({"eventid": "cowrie.login.failed", "session": "p1", "username": user, "password": password}),
            1 => json!({"session_id": "h1", "protocol": "ssh", "source_ip": "192.0.2.9", "source_port": 4000,
                        "destination_ip": "192.0.2.1", "destination_port": 22, "duration": 1,
                        "auth_attempts": [{"username": user, "password": password}]}),
            _ => json!({"logtype": 6001, "node_id": "n", "src_host": "192.0.2.9", "src_port": 4000,
                        "dst_host": "192.0.2.1", "dst_port": 23,
                        "logdata": {"USERNAME": user, "PASSWORD": password}}),
        };
        let dir = tempfile::tempdir().unwrap();
        let (mut b, public) = bridge(dir.path());
        b.handle_line(br#"{"eventid":"cowrie.session.connect","session":"p1","protocol":"ssh","src_ip":"192.0.2.9","src_port":4000,"dst_ip":"192.0.2.1","dst_port":22}"#);
        b.handle_line(line.to_string().as_bytes());
        drop(b);
        let lines = spool(dir.path());
        let validator = Validator::new();
        let mut attempts = 0;
        for l in &lines {
            prop_assert!(!l.contains(&password), "the password reached the spool");
            prop_assert!(!l.contains("bbprop-"));
            verify_record_with_key(l, &public).unwrap();
            let v: Value = serde_json::from_str(l).unwrap();
            prop_assert!(validator.valid(&v), "{}", v);
            if v["kind"] == "auth.attempt" {
                attempts += 1;
                prop_assert_eq!(v["data"]["password"]["mode"].as_str(), Some("hmac_sha256"));
                prop_assert_eq!(v["data"]["password"]["length"].as_u64(), Some(password.len() as u64));
            }
        }
        prop_assert_eq!(attempts, 1);
    }

    #[test]
    fn any_line_gives_only_valid_signed_records(lines in proptest::collection::vec(
        prop_oneof![
            proptest::collection::vec(any::<u8>(), 0..512),
            "\\{\"eventid\":\"cowrie\\.[a-z.]{1,20}\",\"session\":\"[a-z0-9]{1,8}\"[^\n]{0,200}".prop_map(String::into_bytes),
        ],
        1..16,
    )) {
        let dir = tempfile::tempdir().unwrap();
        let (mut b, public) = bridge(dir.path());
        for l in &lines {
            b.handle_line(l);
        }
        prop_assert_eq!(b.counters.events_dropped_error, 0);
        drop(b);
        let validator = Validator::new();
        for l in spool(dir.path()) {
            verify_record_with_key(&l, &public).unwrap();
            let v: Value = serde_json::from_str(&l).unwrap();
            prop_assert!(validator.valid(&v), "{}", v);
        }
    }
}
