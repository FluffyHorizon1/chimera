//! Helpers shared by the decoy tests: the test-only capture key, JSON Schema validation and log capture.

#![allow(clippy::unwrap_used, dead_code)]

use std::path::Path;
use std::sync::{Arc, Mutex};

use chimera_event::{Event, JSON_SCHEMA_ID};
use chimera_sensor::capture::{CaptureKey, PasswordPolicy};
use chimera_sensor::signing::{self, EventSigner};
use zeroize::Zeroizing;

/// TEST-ONLY key id and key (bytes 0x00..=0x1f, published in docs/EVENT_SCHEMA.md). Never use them in a deployment.
pub const TEST_ONLY_KEY_ID: &str = "test-only-k1";

pub fn keyed() -> PasswordPolicy {
    let key: Vec<u8> = (0u8..32).collect();
    PasswordPolicy::HmacSha256(Arc::new(
        CaptureKey::new(TEST_ONLY_KEY_ID.into(), Zeroizing::new(key)).unwrap(),
    ))
}

/// `sensor_id` of the test sensors (a fixed version 4 UUID).
pub const TEST_SENSOR_ID: &str = "3f6c2a1e-8b4d-4e7a-9c15-2d8e6f0a7b93";

/// A freshly generated signing key for [`TEST_SENSOR_ID`], stored in `state_dir`.
pub fn test_signer(state_dir: &Path) -> Arc<EventSigner> {
    let id = uuid::Uuid::parse_str(TEST_SENSOR_ID).unwrap();
    Arc::new(signing::load_or_create(state_dir, id).unwrap().signer)
}

/// The policies that must not store plaintext.
pub fn non_plain() -> [PasswordPolicy; 2] {
    [keyed(), PasswordPolicy::LengthOnly]
}

/// Validates events against the committed `schemas/chimera.event.v1.schema.json`.
pub struct Validator {
    schemas: boon::Schemas,
    index: boon::SchemaIndex,
}

impl Validator {
    pub fn new() -> Self {
        let path = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../schemas/chimera.event.v1.schema.json");
        let schema: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
        let mut schemas = boon::Schemas::new();
        let mut compiler = boon::Compiler::new();
        compiler.enable_format_assertions();
        compiler.add_resource(JSON_SCHEMA_ID, schema).unwrap();
        let index = compiler.compile(JSON_SCHEMA_ID, &mut schemas).unwrap();
        Self { schemas, index }
    }

    /// Validate one JSON value as received (for example a spool line), not re-serialised.
    pub fn check_value(&self, value: &serde_json::Value) {
        if let Err(e) = self.schemas.validate(value, self.index) {
            panic!("does not validate: {e:#}\n{value}");
        }
    }

    pub fn check_all(&self, events: &[Event]) {
        for event in events {
            let value = serde_json::to_value(event).unwrap();
            if let Err(e) = self.schemas.validate(&value, self.index) {
                panic!("{} does not validate: {e:#}\n{value}", event.kind());
            }
        }
    }
}

/// Collects everything the `tracing` subscriber writes.
#[derive(Clone, Default)]
pub struct LogBuffer(Arc<Mutex<Vec<u8>>>);

impl std::io::Write for LogBuffer {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(buf);
        Ok(buf.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl LogBuffer {
    /// Install a process-wide subscriber that writes every level here. Only for a test binary with a single test:
    /// thread-scoped subscribers race with the callsite-interest cache when tests run in parallel.
    pub fn install_global(&self) {
        let writer = self.clone();
        let subscriber = tracing_subscriber::fmt()
            .with_ansi(false)
            .with_max_level(tracing::Level::TRACE)
            .with_writer(move || writer.clone())
            .finish();
        tracing::subscriber::set_global_default(subscriber).unwrap();
    }

    /// A `MakeWriter` for this buffer, for tests that build their own subscriber.
    pub fn make_writer(&self) -> impl Fn() -> LogBuffer + Send + Sync + 'static {
        let writer = self.clone();
        move || writer.clone()
    }

    pub fn text(&self) -> String {
        String::from_utf8_lossy(&self.0.lock().unwrap()).into_owned()
    }
}

/// All events as one JSON Lines string, as the spool would write them.
pub fn json_lines(events: &[Event]) -> String {
    events
        .iter()
        .map(|e| serde_json::to_string(e).unwrap() + "\n")
        .collect()
}
