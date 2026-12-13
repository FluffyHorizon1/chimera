//! Release blocker (ADR 0010): no cleartext password reaches anything the bridge writes. One test in its own binary,
//! so that it can own the process-wide `tracing` subscriber. Everything is synthetic and on loopback.
//!
//! Canary passwords are fed through the real intake in every shape the bridge handles (mapped attempts, an orphan
//! attempt, a reported successful login, an unknown event type, malformed and over-long lines and an incomplete
//! last line). Then every file under the bridge's directories and the captured log output are scanned for each
//! canary in raw, lowercase hex, uppercase hex and base64 forms.

// Test code plays the honeypot's side and connects to the intake (the bridge itself never connects out).
#![allow(clippy::disallowed_methods)]
#![allow(clippy::unwrap_used)]

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use base64::Engine as _;
use bumble_bee_bridge::config::Config;
use bumble_bee_bridge::intake;
use chimera_event::signing::verify_record;
use chimera_event::signing::{EnrolledKey, decode_public_key};
use tokio::io::AsyncWriteExt;
use tokio::net::TcpStream;
use tokio::sync::watch;

#[derive(Clone, Default)]
struct LogBuffer(Arc<Mutex<Vec<u8>>>);

impl std::io::Write for LogBuffer {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(buf);
        Ok(buf.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

// TEST-ONLY capture key: synthetic, used only by this test.
const KEY_HEX: &str = "8f2a6c1d9e0b4f37a5c8d2e61b9f0a3c7d4e5f60718293a4b5c6d7e8f9011223";

fn canaries() -> Vec<String> {
    vec![
        "bbcanary-7f3a91c2e4".to_owned(),
        "bbcanary-ünïcødé-42".to_owned(),
        format!("bbcanary-long-{}", "x".repeat(300)),
        "bbcanary-orphan-55d1".to_owned(),
        "bbcanary-success-9e0a".to_owned(),
        "bbcanary-unknown-c3b7".to_owned(),
        "bbcanary-malformed-1f2e".to_owned(),
        "bbcanary-overlong-6a4d".to_owned(),
        "bbcanary-incomplete-0b8c".to_owned(),
    ]
}

fn needles(canary: &str) -> Vec<Vec<u8>> {
    let raw = canary.as_bytes();
    let lower: String = raw.iter().map(|b| format!("{b:02x}")).collect();
    vec![
        raw.to_vec(),
        lower.clone().into_bytes(),
        lower.to_uppercase().into_bytes(),
        base64::engine::general_purpose::STANDARD
            .encode(raw)
            .into_bytes(),
        base64::engine::general_purpose::URL_SAFE_NO_PAD
            .encode(raw)
            .into_bytes(),
    ]
}

fn files(dir: &Path, out: &mut Vec<PathBuf>) {
    for entry in std::fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            files(&path, out);
        } else {
            out.push(path);
        }
    }
}

fn contains(hay: &[u8], needle: &[u8]) -> bool {
    hay.windows(needle.len()).any(|w| w == needle)
}

fn line(v: serde_json::Value) -> String {
    format!("{v}\n")
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn no_cleartext_password_reaches_disk_or_logs() {
    let logs = LogBuffer::default();
    let writer = logs.clone();
    tracing::subscriber::set_global_default(
        tracing_subscriber::fmt()
            .with_ansi(false)
            .with_max_level(tracing::Level::TRACE)
            .with_writer(move || writer.clone())
            .finish(),
    )
    .unwrap();

    let root = tempfile::tempdir().unwrap();
    let key_file = root.path().join("capture.key");
    std::fs::write(&key_file, format!("{KEY_HEX}\n")).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&key_file, std::fs::Permissions::from_mode(0o600)).unwrap();
    }
    #[cfg(windows)]
    chimera_event::fs_perm::restrict_file(&key_file).unwrap();
    let toml_path = |p: &Path| p.display().to_string().replace('\\', "/");
    let config = Config::parse(&format!(
        "[node]\ntenant = \"test-tenant\"\ndeployment_id = \"bumble-bee\"\nstate_dir = \"{}\"\n\
         [intake]\nlisten = \"127.0.0.1:0\"\nmax_line_bytes = 1024\n\
         [capture]\npassword = \"hmac_sha256\"\nkey_file = \"{}\"\nkey_id = \"bb-test-1\"\n\
         [spool]\ndir = \"{}\"\n",
        toml_path(&root.path().join("state")),
        toml_path(&key_file),
        toml_path(&root.path().join("spool")),
    ))
    .unwrap();

    let (stop_tx, stop_rx) = watch::channel(false);
    let running = intake::start(&config, stop_rx).await.unwrap();
    let addr = running.addr;
    let c = canaries();

    let connect = |s: &str, proto: &str| {
        line(serde_json::json!({
            "eventid": "cowrie.session.connect", "session": s, "protocol": proto,
            "src_ip": "198.51.100.7", "src_port": 51000, "dst_ip": "203.0.113.5", "dst_port": 22,
            "timestamp": "2026-12-10T00:00:00.000000Z"
        }))
    };
    let failed = |s: &str, user: &str, pw: &str| {
        line(serde_json::json!({
            "eventid": "cowrie.login.failed", "session": s, "username": user, "password": pw,
            "src_ip": "198.51.100.7"
        }))
    };
    let mut input = String::new();
    input += &connect("aa01", "ssh");
    input += &failed("aa01", "root", &c[0]);
    input += &failed("aa01", "admin", &c[1]);
    input += &connect("bb02", "telnet");
    input += &failed("bb02", "user", &c[2]);
    input += &line(
        serde_json::json!({"eventid": "cowrie.session.closed", "session": "aa01", "duration": 1.25}),
    );
    input += &line(
        serde_json::json!({"eventid": "cowrie.session.closed", "session": "bb02", "duration": "0.5"}),
    );
    // Shapes that must produce nothing and log nothing of their content.
    input += &failed("zz99", "root", &c[3]);
    input += &line(serde_json::json!({
        "eventid": "cowrie.login.success", "session": "aa01", "username": "root", "password": c[4]
    }));
    input += &line(
        serde_json::json!({"eventid": "cowrie.command.input", "session": "aa01", "password": c[5]}),
    );
    input += &format!(
        "{{\"eventid\":\"cowrie.login.failed\",\"password\":\"{}\"\n",
        c[6]
    );
    input += &format!(
        "{{\"eventid\":\"cowrie.login.failed\",\"session\":\"aa01\",\"pad\":\"{}\",\"password\":\"{}\"}}\n",
        "p".repeat(2000),
        c[7]
    );
    input += &format!(
        "{{\"eventid\":\"cowrie.login.failed\",\"password\":\"{}\"",
        c[8]
    );

    let mut stream = TcpStream::connect(addr).await.unwrap();
    // Send in small pieces so lines span reads.
    for piece in input.as_bytes().chunks(97) {
        stream.write_all(piece).await.unwrap();
    }
    stream.shutdown().await.unwrap();
    drop(stream);
    tokio::time::sleep(Duration::from_millis(500)).await;
    stop_tx.send(true).unwrap();
    let counters = tokio::time::timeout(Duration::from_secs(10), running.join())
        .await
        .unwrap()
        .unwrap();

    assert_eq!(counters.lines_too_long, 1, "{counters:?}");
    assert_eq!(counters.events_orphan, 1, "{counters:?}");
    assert_eq!(counters.logins_success_ignored, 1, "{counters:?}");
    assert_eq!(counters.lines_unknown, 1, "{counters:?}");
    assert_eq!(counters.lines_malformed, 2, "{counters:?}");

    // The spool holds the mapped events, each signed, schema-valid, with keyed hashes only.
    let spool_dir = root.path().join("spool");
    let mut spool_files = Vec::new();
    files(&spool_dir, &mut spool_files);
    assert_eq!(spool_files.len(), 1, "{spool_files:?}");
    let spool = std::fs::read_to_string(&spool_files[0]).unwrap();
    let state = bumble_bee_bridge::state::load(&root.path().join("state"))
        .unwrap()
        .unwrap();
    let enrolment = state.enrolment("test-tenant");
    let public = decode_public_key(enrolment["public_key"].as_str().unwrap()).unwrap();
    let schema = Validator::new();
    let mut kinds = Vec::new();
    let mut hmacs = Vec::new();
    for l in spool.lines() {
        verify_record(l, |key_id| {
            (key_id == state.key_id()).then(|| EnrolledKey {
                public_key: public,
                sensor_id: state.sensor_id().hyphenated().to_string(),
                tenant: "test-tenant".to_owned(),
            })
        })
        .unwrap();
        let v: serde_json::Value = serde_json::from_str(l).unwrap();
        schema.check(&v);
        kinds.push(v["kind"].as_str().unwrap().to_owned());
        if v["kind"] == "auth.attempt" {
            assert_eq!(v["data"]["password"]["mode"], "hmac_sha256");
            assert_eq!(v["data"]["password"]["key_id"], "bb-test-1");
            assert!(v["data"]["password"].get("value").is_none());
            hmacs.push((
                v["data"]["password"]["length"].as_u64().unwrap(),
                v["data"]["password"]["hmac_sha256"]
                    .as_str()
                    .unwrap()
                    .to_owned(),
            ));
        }
    }
    assert_eq!(
        kinds,
        [
            "sensor.heartbeat",
            "session.start",
            "auth.attempt",
            "auth.attempt",
            "session.start",
            "auth.attempt",
            "session.end",
            "session.end"
        ]
    );
    for (i, (len, hmac)) in hmacs.iter().enumerate() {
        assert_eq!(*len, c[i].len() as u64);
        assert_eq!(hmac, &expected_hmac(c[i].as_bytes()));
    }

    // The blocker: no canary anywhere the bridge wrote, nor in its logs.
    let mut all = Vec::new();
    files(root.path(), &mut all);
    let logs = logs.0.lock().unwrap().clone();
    assert!(
        !logs.is_empty(),
        "the bridge logged nothing; the log scan would prove nothing"
    );
    for canary in &c {
        for needle in needles(canary) {
            for f in &all {
                if f == &key_file {
                    continue;
                }
                let bytes = std::fs::read(f).unwrap();
                assert!(
                    !contains(&bytes, &needle),
                    "a canary password reached {}",
                    f.display()
                );
            }
            assert!(
                !contains(&logs, &needle),
                "a canary password reached the logs"
            );
        }
    }
    // The generic "bbcanary" prefix never appears either.
    for f in all.iter().filter(|f| *f != &key_file) {
        assert!(!contains(&std::fs::read(f).unwrap(), b"bbcanary"));
    }
    assert!(!contains(&logs, b"bbcanary"));
}

fn expected_hmac(data: &[u8]) -> String {
    use hmac::{Hmac, KeyInit, Mac};
    let key: Vec<u8> = (0..KEY_HEX.len() / 2)
        .map(|i| u8::from_str_radix(&KEY_HEX[i * 2..i * 2 + 2], 16).unwrap())
        .collect();
    let mut mac = Hmac::<sha2::Sha256>::new_from_slice(&key).unwrap();
    mac.update(data);
    mac.finalize()
        .into_bytes()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

struct Validator {
    schemas: boon::Schemas,
    index: boon::SchemaIndex,
}

impl Validator {
    fn new() -> Self {
        let path = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../schemas/chimera.event.v1.schema.json");
        let schema: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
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

    fn check(&self, value: &serde_json::Value) {
        if let Err(e) = self.schemas.validate(value, self.index) {
            panic!("does not validate: {e:#}\n{value}");
        }
    }
}
