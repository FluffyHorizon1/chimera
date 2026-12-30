//! The published JSON Schema (`schemas/chimera.event.v1.schema.json`) and its examples.
//!
//! - The committed schema must equal the one generated from the Rust types. After changing the types, regenerate it
//!   with `CHIMERA_BLESS_SCHEMA=1 cargo test -p chimera-event --test json_schema` and review the diff.
//! - There is exactly one example per kind under `schemas/examples/`; each validates, parses and round-trips.
//! - Events built by the crate validate too, and the schema rejects what the encoding rules forbid.

use std::collections::BTreeSet;
use std::net::{IpAddr, Ipv4Addr};
use std::path::{Path, PathBuf};

use std::num::NonZeroU32;

use chimera_event::{
    AuthAttempt, CapturedText, EndReason, Endpoint, EnvelopeError, Environment, Event, EventBody,
    HttpBody, HttpHeader, HttpRequest, HttpSummary, JSON_SCHEMA_ID, KINDS, MAX_EVENT_BYTES,
    MAX_HEARTBEAT_SECS, MIN_HEARTBEAT_SECS, MSG_DECEPTION, ParseError, PasswordCapture,
    PasswordMode, RawCapture, RejectReason, SENSOR_HEALTH_FIELD_REV, SENSOR_HEARTBEAT_FIELD_REV,
    SENSOR_WIDE, SensorHealth, SensorHeartbeat, SensorInfo, SessionEnd, SessionRejected,
    SessionStart, TelnetCommand, TelnetFingerprint, TelnetOption, Transport, json_schema,
};
use serde_json::{Value, json};
use uuid::Uuid;

fn schemas_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../schemas")
}

fn schema_path() -> PathBuf {
    schemas_dir().join("chimera.event.v1.schema.json")
}

fn read_json(path: &Path) -> Value {
    let text = std::fs::read_to_string(path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
    serde_json::from_str(&text).unwrap_or_else(|e| panic!("{}: {e}", path.display()))
}

struct Validator {
    schemas: boon::Schemas,
    index: boon::SchemaIndex,
}

impl Validator {
    fn new() -> Self {
        let mut schemas = boon::Schemas::new();
        let mut compiler = boon::Compiler::new();
        compiler.enable_format_assertions();
        compiler
            .add_resource(JSON_SCHEMA_ID, read_json(&schema_path()))
            .expect("schema resource");
        let index = compiler
            .compile(JSON_SCHEMA_ID, &mut schemas)
            .unwrap_or_else(|e| panic!("schema must compile: {e:#}"));
        Self { schemas, index }
    }

    fn check(&self, instance: &Value) -> Result<(), String> {
        self.schemas
            .validate(instance, self.index)
            .map_err(|e| format!("{e:#}"))
    }
}

fn examples() -> Vec<(String, Value)> {
    let mut out: Vec<_> = std::fs::read_dir(schemas_dir().join("examples"))
        .expect("schemas/examples exists")
        .map(|entry| entry.expect("dir entry").path())
        .filter(|p| p.extension().is_some_and(|e| e == "json"))
        .map(|p| {
            let kind = p
                .file_stem()
                .and_then(|s| s.to_str())
                .expect("utf-8 file name")
                .to_owned();
            (kind, read_json(&p))
        })
        .collect();
    out.sort_by(|a, b| a.0.cmp(&b.0));
    out
}

#[test]
fn committed_schema_matches_the_rust_types() {
    let generated = json_schema();
    if std::env::var_os("CHIMERA_BLESS_SCHEMA").is_some() {
        let text = serde_json::to_string_pretty(&generated).unwrap() + "\n";
        std::fs::write(schema_path(), text).unwrap();
    }
    assert_eq!(
        read_json(&schema_path()),
        generated,
        "schemas/chimera.event.v1.schema.json is stale: regenerate it with CHIMERA_BLESS_SCHEMA=1 \
         cargo test -p chimera-event --test json_schema"
    );
}

#[test]
fn schema_is_draft_2020_12_with_stable_id() {
    let schema = read_json(&schema_path());
    assert_eq!(
        schema["$schema"],
        "https://json-schema.org/draft/2020-12/schema"
    );
    assert_eq!(schema["$id"], JSON_SCHEMA_ID);
    assert_eq!(schema["properties"]["schema"]["const"], "chimera.event/1");
}

#[test]
fn there_is_one_example_per_kind() {
    let found: BTreeSet<String> = examples().into_iter().map(|(k, _)| k).collect();
    let expected: BTreeSet<String> = KINDS.iter().map(|k| (*k).to_owned()).collect();
    assert_eq!(found, expected);
}

#[test]
fn every_example_validates_parses_and_round_trips() {
    let validator = Validator::new();
    for (kind, value) in examples() {
        validator
            .check(&value)
            .unwrap_or_else(|e| panic!("example {kind} does not validate: {e}"));
        let line = serde_json::to_string(&value).unwrap();
        assert!(line.len() <= MAX_EVENT_BYTES, "example {kind} too large");
        let event = Event::from_json(&line).unwrap_or_else(|e| panic!("example {kind}: {e}"));
        assert_eq!(event.kind(), kind);
        let back = serde_json::to_value(&event).unwrap();
        assert_eq!(back, value, "example {kind} does not round-trip");
        validator.check(&back).unwrap();
    }
}

#[test]
fn golden_fixture_validates() {
    let fixture = read_json(
        &Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/auth_attempt.v1.json"),
    );
    Validator::new().check(&fixture).unwrap();
}

fn sensor() -> SensorInfo {
    SensorInfo {
        sensor_id: "3f6c2a1e-8b4d-4e7a-9c15-2d8e6f0a7b93".into(),
        display_name: Some("lab-sensor-01".into()),
        deployment_id: "scs-lab".into(),
        environment: Environment::Lab,
        decoy: "telnet".into(),
        profile: "generic-router".into(),
        software: "chimera-sensor 0.0.0".into(),
    }
}

fn endpoint(last: u8, port: u16) -> Endpoint {
    Endpoint {
        ip: IpAddr::V4(Ipv4Addr::new(203, 0, 113, last)),
        port,
    }
}

fn text(s: &str) -> CapturedText {
    CapturedText {
        text: s.into(),
        raw_b64: None,
        truncated: false,
    }
}

fn password(mode: PasswordMode) -> PasswordCapture {
    let mut p = PasswordCapture {
        mode,
        length: 6,
        value: None,
        hmac_sha256: None,
        key_id: None,
        sha256: None,
    };
    match mode {
        PasswordMode::HmacSha256 => {
            p.hmac_sha256 = Some("ab".repeat(32));
            p.key_id = Some("scs-lab-2026-11".into());
        }
        PasswordMode::Plain => p.value = Some(text("xc3511")),
        PasswordMode::Sha256 => p.sha256 = Some("cd".repeat(32)),
        PasswordMode::LengthOnly => {}
    }
    p
}

fn built_events() -> Vec<Event> {
    let session = Uuid::now_v7();
    let mut bodies = vec![
        EventBody::SessionStart(SessionStart {
            transport: Transport::Tcp,
        }),
        EventBody::SessionRejected(SessionRejected {
            reason: RejectReason::GlobalLimit,
            suppressed: 0,
            events_dropped: 0,
        }),
        EventBody::SessionRejected(SessionRejected {
            reason: RejectReason::EventBudget,
            suppressed: 3,
            events_dropped: 41,
        }),
        EventBody::SessionRejected(SessionRejected {
            reason: RejectReason::RateLimit,
            suppressed: 7,
            events_dropped: 0,
        }),
        EventBody::SessionEnd(SessionEnd {
            reason: EndReason::RateLimited,
            duration_ms: 1,
            bytes_in: 0,
            bytes_out: 0,
            auth_attempts: 0,
            raw_input: RawCapture {
                b64: String::new(),
                captured_bytes: 0,
                total_bytes: 0,
                sha256: String::new(),
                hmac_sha256: None,
                key_id: None,
            },
            telnet: None,
            http: None,
            ssh: None,
            events_dropped_oversized: None,
        }),
        EventBody::SessionEnd(SessionEnd {
            reason: EndReason::MaxRequests,
            duration_ms: 10,
            bytes_in: 5,
            bytes_out: 7,
            auth_attempts: 0,
            raw_input: RawCapture {
                b64: "aGVsbG8=".into(),
                captured_bytes: 5,
                total_bytes: 5,
                sha256: "0f".repeat(32),
                hmac_sha256: None,
                key_id: None,
            },
            telnet: Some(TelnetFingerprint {
                options: vec![TelnetOption {
                    command: TelnetCommand::Sb,
                    option: 24,
                }],
                options_truncated: true,
            }),
            http: Some(HttpSummary { requests: 1 }),
            ssh: None,
            events_dropped_oversized: std::num::NonZeroU32::new(u32::MAX),
        }),
        EventBody::HttpRequest(HttpRequest {
            request: 1,
            method: text("GET"),
            target: text("/"),
            version: text("HTTP/1.1"),
            headers: vec![HttpHeader {
                name: text("Authorization"),
                value: text(""),
                redacted: true,
            }],
            headers_truncated: false,
            body: Some(HttpBody {
                declared_length: None,
                b64: String::new(),
                captured_bytes: 0,
                sha256: String::new(),
                truncated: false,
                redacted: true,
            }),
            status: 404,
        }),
    ];
    // Raw input under the non-plain modes (#24): keyed hash only, or counts only.
    for (hmac_sha256, key_id) in [
        (Some("1e".repeat(32)), Some("scs-lab-2026-11".to_owned())),
        (None, None),
    ] {
        bodies.push(EventBody::SessionEnd(SessionEnd {
            reason: EndReason::ClientClosed,
            duration_ms: 10,
            bytes_in: 5,
            bytes_out: 7,
            auth_attempts: 1,
            raw_input: RawCapture {
                b64: String::new(),
                captured_bytes: 0,
                total_bytes: 5,
                sha256: String::new(),
                hmac_sha256,
                key_id,
            },
            telnet: None,
            http: None,
            ssh: None,
            events_dropped_oversized: None,
        }));
    }
    for mode in [
        PasswordMode::HmacSha256,
        PasswordMode::LengthOnly,
        PasswordMode::Plain,
        PasswordMode::Sha256,
    ] {
        bodies.push(EventBody::AuthAttempt(AuthAttempt {
            attempt: 1,
            method: "telnet_login".into(),
            username: CapturedText {
                text: "r\u{fffd}ot".into(),
                raw_b64: Some("cv9vdA==".into()),
                truncated: true,
            },
            password: password(mode),
            success: false,
        }));
    }
    bodies.push(EventBody::CommandAttempt(chimera_event::CommandAttempt {
        command: std::num::NonZeroU32::MIN,
        context: chimera_event::CommandContext::TelnetLogin,
        line: "/bin/busybox wget http://192.0.2.44/x".into(),
        truncated: false,
        urls: Some(vec!["http://192.0.2.44/x".into()]),
        urls_truncated: false,
    }));
    bodies
        .into_iter()
        .enumerate()
        .map(|(seq, body)| {
            Event::new(
                "scs".into(),
                sensor(),
                session,
                seq as u32,
                endpoint(7, 51234),
                endpoint(1, 2323),
                body,
            )
            .expect("a valid decoy event")
        })
        .collect()
}

#[test]
fn events_built_by_the_crate_validate_and_round_trip() {
    let validator = Validator::new();
    for event in built_events() {
        let value = serde_json::to_value(&event).unwrap();
        validator
            .check(&value)
            .unwrap_or_else(|e| panic!("{}: {e}\n{value}", event.kind()));
        let line = serde_json::to_string(&event).unwrap();
        assert_eq!(Event::from_json(&line).unwrap(), event);
    }
}

#[test]
fn new_events_use_millisecond_utc_timestamps() {
    for event in built_events() {
        let value = serde_json::to_value(&event).unwrap();
        let ts = value["ts"].as_str().unwrap();
        // YYYY-MM-DDTHH:MM:SS.mmmZ
        assert_eq!(ts.len(), 24, "{ts}");
        assert!(ts.ends_with('Z') && ts.as_bytes()[19] == b'.', "{ts}");
    }
}

fn auth_example() -> Value {
    examples()
        .into_iter()
        .find(|(k, _)| k == "auth.attempt")
        .expect("auth.attempt example")
        .1
}

type Mutation = Box<dyn Fn(&mut Value)>;

#[test]
fn schema_rejects_what_the_encoding_forbids() {
    let validator = Validator::new();
    let cases: Vec<(&str, Mutation)> = vec![
        (
            "wrong schema",
            Box::new(|v| v["schema"] = "chimera.event/2".into()),
        ),
        (
            "unknown kind",
            Box::new(|v| v["kind"] = "auth.success".into()),
        ),
        (
            "missing data",
            Box::new(|v| {
                v.as_object_mut().unwrap().remove("data");
            }),
        ),
        (
            "non-UTC ts",
            Box::new(|v| v["ts"] = "2026-11-28T18:45:26.014+01:00".into()),
        ),
        ("bad ip", Box::new(|v| v["src"]["ip"] = "999.0.0.1".into())),
        (
            "bad uuid",
            Box::new(|v| v["event_id"] = "not-a-uuid".into()),
        ),
        (
            "null optional",
            Box::new(|v| v["sensor"]["display_name"] = Value::Null),
        ),
        (
            "success true",
            Box::new(|v| v["data"]["success"] = true.into()),
        ),
        (
            "hmac without key_id",
            Box::new(|v| {
                v["data"]["password"]
                    .as_object_mut()
                    .unwrap()
                    .remove("key_id");
            }),
        ),
        (
            "hmac with plaintext",
            Box::new(|v| v["data"]["password"]["value"] = json!({"text": "xc3511"})),
        ),
        (
            "plain without value",
            Box::new(|v| v["data"]["password"] = json!({"mode": "plain", "length": 6})),
        ),
        (
            "none with hash",
            Box::new(|v| {
                v["data"]["password"]["mode"] = "none".into();
                v["data"]["password"]
                    .as_object_mut()
                    .unwrap()
                    .remove("key_id");
            }),
        ),
        (
            "uppercase hmac",
            Box::new(|v| v["data"]["password"]["hmac_sha256"] = "AB".repeat(32).into()),
        ),
        (
            "bad sensor_id",
            Box::new(|v| v["sensor"]["sensor_id"] = "has space".into()),
        ),
        // #75: only a lowercase hyphenated version 4 UUID.
        (
            "pre-#13 sensor_id",
            Box::new(|v| v["sensor"]["sensor_id"] = "lab-sensor-01".into()),
        ),
        (
            "uppercase sensor_id",
            Box::new(|v| v["sensor"]["sensor_id"] = "3F6C2A1E-8B4D-4E7A-9C15-2D8E6F0A7B93".into()),
        ),
        (
            "version 1 sensor_id",
            Box::new(|v| v["sensor"]["sensor_id"] = "3f6c2a1e-8b4d-1e7a-9c15-2d8e6f0a7b93".into()),
        ),
        (
            "wrong-variant sensor_id",
            Box::new(|v| v["sensor"]["sensor_id"] = "3f6c2a1e-8b4d-4e7a-cc15-2d8e6f0a7b93".into()),
        ),
        (
            "unhyphenated sensor_id",
            Box::new(|v| v["sensor"]["sensor_id"] = "3f6c2a1e8b4d4e7a9c152d8e6f0a7b93".into()),
        ),
        (
            "braced sensor_id",
            Box::new(|v| {
                v["sensor"]["sensor_id"] = "{3f6c2a1e-8b4d-4e7a-9c15-2d8e6f0a7b93}".into()
            }),
        ),
        (
            "missing tenant",
            Box::new(|v| {
                v.as_object_mut().unwrap().remove("tenant");
            }),
        ),
        ("empty tenant", Box::new(|v| v["tenant"] = "".into())),
        ("uppercase tenant", Box::new(|v| v["tenant"] = "SCS".into())),
        (
            "tenant with dot",
            Box::new(|v| v["tenant"] = "scs.lab".into()),
        ),
        (
            "tenant ends in hyphen",
            Box::new(|v| v["tenant"] = "scs-".into()),
        ),
        (
            "tenant too long",
            Box::new(|v| v["tenant"] = "a".repeat(64).into()),
        ),
        (
            "production without sig",
            Box::new(|v| {
                v["sensor"]["environment"] = "production".into();
                v.as_object_mut().unwrap().remove("sig");
            }),
        ),
        (
            "unknown sig alg",
            Box::new(|v| v["sig"]["alg"] = "rsa".into()),
        ),
        (
            "padded sig value",
            Box::new(|v| {
                let value = v["sig"]["value"].as_str().unwrap()[..84].to_owned() + "==";
                v["sig"]["value"] = value.into();
            }),
        ),
        (
            "standard-alphabet sig value",
            Box::new(|v| v["sig"]["value"] = "+".repeat(86).into()),
        ),
        (
            "sig without key_id",
            Box::new(|v| {
                v["sig"].as_object_mut().unwrap().remove("key_id");
            }),
        ),
        ("null sig", Box::new(|v| v["sig"] = Value::Null)),
    ];
    for (name, mutate) in cases {
        let mut v = auth_example();
        mutate(&mut v);
        assert!(validator.check(&v).is_err(), "schema should reject: {name}");
    }
}

/// #273, the wire string agreed in SecureSeaHorseSIEM#55 (`9be9011`): `rate_limited`, not `rate_limit`.
#[test]
fn session_end_reason_rate_limited_validates() {
    let validator = Validator::new();
    let mut value = session_end_example();
    value["data"]["reason"] = json!("rate_limited");
    validator
        .check(&value)
        .unwrap_or_else(|e| panic!("rate_limited does not validate: {e}"));
    let line = serde_json::to_string(&value).unwrap();
    let event = Event::from_json(&line).unwrap_or_else(|e| panic!("rate_limited: {e}"));
    let EventBody::SessionEnd(end) = &event.body else {
        panic!("session.end");
    };
    assert_eq!(end.reason, EndReason::RateLimited);
    assert_eq!(
        serde_json::to_value(EndReason::RateLimited).unwrap(),
        json!("rate_limited")
    );
    let back = serde_json::to_value(&event).unwrap();
    validator.check(&back).unwrap();

    // session.rejected's reason is a different string and is not a session.end reason.
    value["data"]["reason"] = json!("rate_limit");
    assert!(
        validator.check(&value).is_err(),
        "rate_limit must not validate"
    );
    let rejected = serde_json::to_string(&value).unwrap();
    assert!(Event::from_json(&rejected).is_err());
}

fn session_end_example() -> Value {
    examples()
        .into_iter()
        .find(|(k, _)| k == "session.end")
        .expect("session.end example")
        .1
}

#[test]
fn raw_input_hashes_follow_the_password_mode() {
    let validator = Validator::new();
    let example = session_end_example();
    let raw = &example["data"]["raw_input"];
    // The example is a `hmac_sha256` sensor: no bytes, no unkeyed hash, a keyed hash with its key id.
    assert_eq!(raw["b64"], "");
    assert_eq!(raw["sha256"], "");
    assert!(raw["hmac_sha256"].is_string() && raw["key_id"].is_string());
    let accepted: Vec<(&str, Mutation)> = vec![
        (
            "none: counts only",
            Box::new(|v| {
                let raw = v["data"]["raw_input"].as_object_mut().unwrap();
                raw.remove("hmac_sha256");
                raw.remove("key_id");
            }),
        ),
        (
            "plain: unkeyed hash",
            Box::new(|v| {
                let raw = v["data"]["raw_input"].as_object_mut().unwrap();
                raw.remove("hmac_sha256");
                raw.remove("key_id");
                raw.insert("sha256".into(), "0f".repeat(32).into());
            }),
        ),
    ];
    for (name, mutate) in accepted {
        let mut v = example.clone();
        mutate(&mut v);
        validator
            .check(&v)
            .unwrap_or_else(|e| panic!("schema should accept {name}: {e}"));
    }
    let rejected: Vec<(&str, Mutation)> = vec![
        (
            "raw hmac without key_id",
            Box::new(|v| {
                v["data"]["raw_input"]
                    .as_object_mut()
                    .unwrap()
                    .remove("key_id");
            }),
        ),
        (
            "raw key_id without hmac",
            Box::new(|v| {
                v["data"]["raw_input"]
                    .as_object_mut()
                    .unwrap()
                    .remove("hmac_sha256");
            }),
        ),
        (
            "uppercase raw hmac",
            Box::new(|v| v["data"]["raw_input"]["hmac_sha256"] = "AB".repeat(32).into()),
        ),
        (
            "short raw sha256",
            Box::new(|v| v["data"]["raw_input"]["sha256"] = "ab".into()),
        ),
    ];
    for (name, mutate) in rejected {
        let mut v = example.clone();
        mutate(&mut v);
        assert!(validator.check(&v).is_err(), "schema should reject: {name}");
    }
}

#[test]
fn schema_and_reader_ignore_unknown_fields() {
    let mut v = auth_example();
    v["future_optional"] = "x".into();
    v["sensor"]["region"] = "uk".into();
    v["data"]["password"]["future"] = 1.into();
    Validator::new().check(&v).unwrap();
    Event::from_json(&v.to_string()).unwrap();
}

#[test]
fn compatibility_rule_unknown_kind_is_skippable_unknown_schema_is_rejected() {
    // A newer producer adds a kind: same major version, so the record is skipped, not treated as corrupt.
    let mut v = auth_example();
    v["kind"] = "ssh.command".into();
    v["data"] = json!({"command": "uname -a"});
    match Event::from_json(&v.to_string()) {
        Err(ParseError::UnknownKind(k)) => assert_eq!(k, "ssh.command"),
        other => panic!("expected UnknownKind, got {other:?}"),
    }
    // A new major version may change any shape: rejected by version before its body is looked at.
    let line = json!({"schema": "chimera.event/2", "id": 1}).to_string();
    match Event::from_json(&line) {
        Err(ParseError::UnsupportedSchema(s)) => assert_eq!(s, "chimera.event/2"),
        other => panic!("expected UnsupportedSchema, got {other:?}"),
    }
    // A known kind with a broken body is still invalid, not skippable.
    let mut v = auth_example();
    v["data"]["attempt"] = "one".into();
    assert!(matches!(
        Event::from_json(&v.to_string()),
        Err(ParseError::Invalid(_))
    ));
}

#[test]
fn legacy_omit_mode_is_read_as_none() {
    let mut v = auth_example();
    v["data"]["password"] = json!({"mode": "omit", "length": 6});
    let event = Event::from_json(&v.to_string()).unwrap();
    let EventBody::AuthAttempt(a) = &event.body else {
        panic!("auth.attempt expected");
    };
    assert_eq!(a.password.mode, PasswordMode::LengthOnly);
    assert_eq!(
        serde_json::to_value(&event).unwrap()["data"]["password"]["mode"],
        "none"
    );
}

#[test]
fn siem_message_type_is_0x0d() {
    assert_eq!(MSG_DECEPTION, 0x0D);
}

#[test]
fn sig_is_required_for_production_events_only() {
    let validator = Validator::new();
    // Lab events may be unsigned (for example from builds before #57) or signed.
    let mut lab = auth_example();
    validator.check(&lab).unwrap();
    lab.as_object_mut().unwrap().remove("sig");
    validator.check(&lab).unwrap();
    // Production events must carry a well-formed sig.
    let mut production = auth_example();
    production["sensor"]["environment"] = "production".into();
    validator.check(&production).unwrap();
    production.as_object_mut().unwrap().remove("sig");
    assert!(validator.check(&production).is_err());
}

#[test]
fn signature_test_vectors_validate() {
    let validator = Validator::new();
    let file = read_json(&schemas_dir().join("test-vectors/chimera.event.v1.sig.json"));
    for v in file["vectors"].as_array().unwrap() {
        let name = v["name"].as_str().unwrap();
        validator
            .check(&v["signed_event"])
            .unwrap_or_else(|e| panic!("vector {name}: {e}"));
        let line = v["signed_event_line"].as_str().unwrap();
        validator
            .check(&serde_json::from_str(line).unwrap())
            .unwrap_or_else(|e| panic!("vector {name}: {e}"));
    }
}

/// #86 as agreed with the SIEM: `events_dropped_oversized` is an integer from 1 to 2^32-1 on `session.end` only;
/// 0 is never emitted (absent instead), and both the schema and the reader refuse 0 and 2^32.
#[test]
fn events_dropped_oversized_is_1_to_u32_max_and_absent_when_0() {
    let v = Validator::new();
    let with = |n: Value| {
        let mut e = session_end_example();
        e.as_object_mut().unwrap().remove("sig");
        e["sensor"]["environment"] = "lab".into();
        e["data"]["events_dropped_oversized"] = n;
        e
    };
    for ok in [json!(1), json!(2), json!(4_294_967_295u64)] {
        let e = with(ok.clone());
        v.check(&e).unwrap_or_else(|err| panic!("{ok}: {err}"));
        let parsed = Event::from_json(&e.to_string()).unwrap();
        let EventBody::SessionEnd(end) = &parsed.body else {
            panic!()
        };
        assert_eq!(
            end.events_dropped_oversized.map(|n| u64::from(n.get())),
            ok.as_u64()
        );
    }
    for bad in [json!(0), json!(4_294_967_296u64), json!(-1), json!(1.5)] {
        let e = with(bad.clone());
        assert!(v.check(&e).is_err(), "schema must reject {bad}");
        assert!(
            Event::from_json(&e.to_string()).is_err(),
            "reader must reject {bad}"
        );
    }
    // None serialises as absent, never as 0.
    for event in built_events() {
        let value = serde_json::to_value(&event).unwrap();
        let present = value["data"].get("events_dropped_oversized");
        match &event.body {
            EventBody::SessionEnd(end) => match end.events_dropped_oversized {
                None => assert!(present.is_none(), "{value}"),
                Some(n) => assert_eq!(present.unwrap(), n.get()),
            },
            _ => assert!(present.is_none(), "only on session.end: {value}"),
        }
    }
}

// ------------------------------------------------------------------------------------------------------------------
// sensor.health as agreed with the SIEM (#123): every condition holds in the schema and in strict parsing.
// ------------------------------------------------------------------------------------------------------------------

fn example(kind: &str) -> Value {
    read_json(&schemas_dir().join("examples").join(format!("{kind}.json")))
}

/// Both the JSON Schema and `Event::from_json` accept `v`.
fn accepted(validator: &Validator, v: &Value) {
    validator
        .check(v)
        .unwrap_or_else(|e| panic!("schema rejects {v}: {e}"));
    Event::from_json(&v.to_string()).unwrap_or_else(|e| panic!("parse rejects {v}: {e}"));
}

/// Both the JSON Schema and `Event::from_json` reject `v`; returns the parse error.
fn rejected(validator: &Validator, v: &Value) -> ParseError {
    assert!(validator.check(v).is_err(), "schema accepts {v}");
    match Event::from_json(&v.to_string()) {
        Ok(_) => panic!("parse accepts {v}"),
        Err(e) => e,
    }
}

/// Condition 1: each counter is a JSON integer from 1 to 2^32-1; 0 (never sent) and anything else fail.
#[test]
fn sensor_health_counters_are_integers_from_1_to_u32_max() {
    let validator = Validator::new();
    for field in [
        "events_dropped_queue_full",
        "events_dropped_daily_cap",
        "events_dropped_error",
        "events_dropped_oversized_unreported",
        "events_dropped_budget",
    ] {
        for ok in [json!(1), json!(4_294_967_295u64)] {
            let mut v = example("sensor.health");
            v["data"] = json!({ field: ok });
            accepted(&validator, &v);
        }
        for bad in [
            json!(0),
            json!(-1),
            json!(4_294_967_296u64),
            json!(1.5),
            json!("1"),
        ] {
            let mut v = example("sensor.health");
            v["data"] = json!({ field: bad });
            assert!(
                matches!(rejected(&validator, &v), ParseError::Invalid(_)),
                "{field} = {bad}"
            );
        }
        // `null` is not a count either (optional fields are absent, never null).
        let mut v = example("sensor.health");
        v["data"] = json!({ field: null });
        rejected(&validator, &v);
    }
}

/// Condition 2: a report carries at least one counter, and the counter set is field rev 1.
#[test]
fn sensor_health_without_any_counter_is_refused_everywhere() {
    let validator = Validator::new();
    let mut v = example("sensor.health");
    v["data"] = json!({});
    assert!(matches!(
        rejected(&validator, &v),
        ParseError::Envelope(EnvelopeError::EmptyHealth)
    ));
    let built = Event::sensor_health(
        "scs".into(),
        sensor(),
        Uuid::now_v7(),
        0,
        SensorHealth::default(),
    );
    assert_eq!(built.unwrap_err(), EnvelopeError::EmptyHealth);
    assert_eq!(SENSOR_HEALTH_FIELD_REV, 1);
}

/// Condition 3, health side: the envelope is exactly `0.0.0.0:0` both ways and decoy = profile = `sensor`.
#[test]
fn sensor_health_envelope_is_exact() {
    let validator = Validator::new();
    accepted(&validator, &example("sensor.health"));
    let cases: [(&str, Value, EnvelopeError); 7] = [
        (
            "/src/ip",
            json!("203.0.113.7"),
            EnvelopeError::HealthWithAddress,
        ),
        ("/src/port", json!(1), EnvelopeError::HealthWithAddress),
        ("/dst/ip", json!("::"), EnvelopeError::HealthWithAddress),
        ("/dst/port", json!(2323), EnvelopeError::HealthWithAddress),
        (
            "/sensor/decoy",
            json!("telnet"),
            EnvelopeError::HealthWithDecoyProvenance,
        ),
        (
            "/sensor/profile",
            json!("generic-router"),
            EnvelopeError::HealthWithDecoyProvenance,
        ),
        (
            "/sensor/decoy",
            json!("Sensor"),
            EnvelopeError::HealthWithDecoyProvenance,
        ),
    ];
    for (path, value, want) in cases {
        let mut v = example("sensor.health");
        *v.pointer_mut(path).unwrap() = value;
        assert_eq!(
            match rejected(&validator, &v) {
                ParseError::Envelope(e) => e,
                other => panic!("{path}: {other}"),
            },
            want,
            "{path}"
        );
    }
    // The constructor forces the envelope, whatever provenance it is given.
    let e = Event::sensor_health(
        "scs".into(),
        sensor(),
        Uuid::now_v7(),
        0,
        SensorHealth {
            events_dropped_error: NonZeroU32::new(1),
            ..SensorHealth::default()
        },
    )
    .unwrap();
    assert_eq!(
        (e.src, e.dst),
        (Endpoint::UNSPECIFIED, Endpoint::UNSPECIFIED)
    );
    assert_eq!(
        (e.sensor.decoy.as_str(), e.sensor.profile.as_str()),
        (SENSOR_WIDE, SENSOR_WIDE)
    );
    assert_eq!(e.check_envelope(), Ok(()));
    validator.check(&serde_json::to_value(&e).unwrap()).unwrap();
}

/// Condition 3, decoy side: no decoy event is a `sensor.health`, and none uses the reserved name.
#[test]
fn decoy_events_never_use_the_sensor_wide_envelope() {
    let validator = Validator::new();
    let health = SensorHealth {
        events_dropped_budget: NonZeroU32::new(2),
        ..SensorHealth::default()
    };
    let new = |sensor: SensorInfo, body: EventBody| {
        Event::new(
            "scs".into(),
            sensor,
            Uuid::now_v7(),
            0,
            endpoint(7, 51234),
            endpoint(1, 2323),
            body,
        )
    };
    let start = || {
        EventBody::SessionStart(SessionStart {
            transport: Transport::Tcp,
        })
    };
    // A decoy cannot build a sensor.health, even with the sensor-wide envelope values.
    assert!(new(sensor(), EventBody::SensorHealth(health.clone())).is_err());
    assert!(
        new(
            sensor(),
            EventBody::SensorHeartbeat(SensorHeartbeat {
                interval_secs: 3600
            })
        )
        .is_err()
    );
    let mut wide = sensor();
    wide.decoy = SENSOR_WIDE.into();
    wide.profile = SENSOR_WIDE.into();
    assert!(new(wide.clone(), EventBody::SensorHealth(health)).is_err());
    assert!(
        new(
            wide,
            EventBody::SensorHeartbeat(SensorHeartbeat {
                interval_secs: 3600
            })
        )
        .is_err()
    );
    for (decoy, profile) in [(SENSOR_WIDE, "generic-router"), ("telnet", SENSOR_WIDE)] {
        let mut s = sensor();
        s.decoy = decoy.into();
        s.profile = profile.into();
        assert_eq!(
            new(s, start()).unwrap_err(),
            EnvelopeError::ReservedDecoyName
        );
    }
    assert!(new(sensor(), start()).is_ok());
    // On the wire, for every decoy kind.
    for kind in KINDS
        .iter()
        .filter(|k| !matches!(**k, "sensor.health" | "sensor.heartbeat"))
    {
        for field in ["/sensor/decoy", "/sensor/profile"] {
            let mut v = example(kind);
            *v.pointer_mut(field).unwrap() = json!(SENSOR_WIDE);
            assert!(
                matches!(
                    rejected(&validator, &v),
                    ParseError::Envelope(EnvelopeError::ReservedDecoyName)
                ),
                "{kind} {field}"
            );
        }
        accepted(&validator, &example(kind));
    }
    // A sensor.health body under a decoy's provenance fails as a health record.
    let mut v = example("sensor.health");
    v["sensor"]["decoy"] = json!("telnet");
    v["sensor"]["profile"] = json!("generic-router");
    v["src"] = json!({"ip": "203.0.113.7", "port": 51234});
    v["dst"] = json!({"ip": "198.51.100.2", "port": 2323});
    assert!(matches!(rejected(&validator, &v), ParseError::Envelope(_)));
}

/// #27, agreed as field rev 1: closed data, interval bounds and the sensor-wide envelope.
#[test]
fn sensor_heartbeat_bounds_and_envelope_are_enforced() {
    assert_eq!(SENSOR_HEARTBEAT_FIELD_REV, 1);
    let validator = Validator::new();
    accepted(&validator, &example("sensor.heartbeat"));
    let ev = Event::sensor_heartbeat("scs".into(), sensor(), Uuid::now_v7(), 0, 3600).unwrap();
    assert_eq!(ev.check_envelope(), Ok(()));
    validator
        .check(&serde_json::to_value(&ev).unwrap())
        .unwrap();
    for secs in [0, 1, 299, 86_401] {
        assert_eq!(
            Event::sensor_heartbeat("scs".into(), sensor(), Uuid::now_v7(), 0, secs).unwrap_err(),
            EnvelopeError::InvalidHeartbeat
        );
        let mut v = example("sensor.heartbeat");
        v["data"]["interval_secs"] = json!(secs);
        assert!(!rejected(&validator, &v).to_string().is_empty(), "{secs}");
    }
    for secs in [MIN_HEARTBEAT_SECS, 3600, MAX_HEARTBEAT_SECS] {
        Event::sensor_heartbeat("scs".into(), sensor(), Uuid::now_v7(), 0, secs).unwrap();
        let mut v = example("sensor.heartbeat");
        v["data"]["interval_secs"] = json!(secs);
        accepted(&validator, &v);
    }
    // Unknown members: the JSON Schema is closed; the typed reader still ignores them (SIEM_MAPPING.md).
    let mut v = example("sensor.heartbeat");
    v["data"]["extra"] = json!(1);
    assert!(
        validator.check(&v).is_err(),
        "schema must reject unknown members"
    );
    v = example("sensor.heartbeat");
    v["sensor"]["decoy"] = json!("telnet");
    assert!(matches!(rejected(&validator, &v), ParseError::Envelope(_)));
}

/// #103, agreed as field rev 1: the strict bounds hold in the JSON Schema and in `Event::from_json` alike.
#[test]
fn command_attempt_rev_1_bounds_are_enforced_everywhere() {
    use chimera_event::{COMMAND_ATTEMPT_FIELD_REV, MAX_COMMAND_LINE_BYTES};
    assert_eq!(COMMAND_ATTEMPT_FIELD_REV, 1);
    let validator = Validator::new();
    let base = example("command.attempt");
    accepted(&validator, &base);

    let with = |pointer: &str, value: Value| {
        let mut v = base.clone();
        *v.pointer_mut(pointer).unwrap() = value;
        v
    };
    let with_data = |key: &str, value: Value| {
        let mut v = base.clone();
        v["data"][key] = value;
        v
    };
    let without = |key: &str| {
        let mut v = base.clone();
        v["data"].as_object_mut().unwrap().remove(key);
        v
    };

    for ok in [
        with("/data/command", json!(4_294_967_295u64)),
        with_data("truncated", json!(true)),
        with_data("urls_truncated", json!(true)),
        without("urls"),
        with("/data/line", json!("x".repeat(MAX_COMMAND_LINE_BYTES))),
        with("/data/line", json!("echo \u{1b}[2J")),
        with(
            "/data/urls",
            json!(
                (0..8)
                    .map(|i| format!("tftp://192.0.2.{i}:69/a"))
                    .collect::<Vec<_>>()
            ),
        ),
        with(
            "/data/urls",
            json!([format!("https://{}", "a".repeat(248))]),
        ),
    ] {
        accepted(&validator, &ok);
    }

    // Rejected by both the schema and the reader.
    for bad in [
        with("/data/command", json!(0)),
        with("/data/command", json!(4_294_967_296u64)),
        with("/data/command", json!(1.5)),
        with("/data/context", json!("ssh_exec")),
        with("/data/context", json!("TELNET_LOGIN")),
        with("/data/line", json!("x".repeat(MAX_COMMAND_LINE_BYTES + 1))),
        with("/data/line", json!({"text": "enable"})),
        with_data("truncated", json!("yes")),
        with("/data/urls", json!([])),
        with(
            "/data/urls",
            json!(
                (0..9)
                    .map(|i| format!("http://192.0.2.{i}/a"))
                    .collect::<Vec<_>>()
            ),
        ),
        with(
            "/data/urls",
            json!([format!("https://{}", "a".repeat(249))]),
        ),
        with("/data/urls", json!(["http://u:p@192.0.2.1/a"])),
        with("/data/urls", json!(["http://192.0.2.1/a?k=v"])),
        with("/data/urls", json!(["http://192.0.2.1/a#f"])),
        with("/data/urls", json!(["gopher://192.0.2.1/a"])),
        with("/data/urls", json!(["HTTP://192.0.2.1/a"])),
        with("/data/urls", json!(["/relative/path"])),
        with("/data/urls", json!(["http:///no-host"])),
    ] {
        rejected(&validator, &bad);
    }

    // `false` flags are never written, though the schema refuses them and the reader tolerates them.
    for key in ["truncated", "urls_truncated"] {
        assert!(
            validator.check(&with_data(key, json!(false))).is_err(),
            "{key}"
        );
    }

    // A line of 1024 bytes of multi-byte UTF-8 is over the byte bound even though it is under 1024 characters: the
    // reader measures bytes on the unescaped string.
    let multi = with(
        "/data/line",
        json!("é".repeat(MAX_COMMAND_LINE_BYTES / 2 + 1)),
    );
    assert!(matches!(
        Event::from_json(&multi.to_string()),
        Err(ParseError::Envelope(EnvelopeError::InvalidCommand(_)))
    ));
}

/// #22 phase 1, agreed as rev 1: the `ssh.handshake` rules and `session.end` `data.ssh` hold in the JSON Schema and
/// in `Event::from_json` alike.
#[test]
fn ssh_handshake_rev_1_rules_are_enforced_everywhere() {
    use chimera_event::{
        MAX_SSH_CLIENT_VERSION_BYTES, MAX_SSH_HASSH_ALGORITHMS_BYTES,
        MAX_SSH_HOST_KEY_ALGORITHMS_BYTES, SSH_HANDSHAKE_FIELD_REV,
    };
    assert_eq!(SSH_HANDSHAKE_FIELD_REV, 1);
    let validator = Validator::new();
    let base = example("ssh.handshake");
    accepted(&validator, &base);

    let with_data = |key: &str, value: Value| {
        let mut v = base.clone();
        v["data"][key] = value;
        v
    };
    let without = |keys: &[&str]| {
        let mut v = base.clone();
        for key in keys {
            v["data"].as_object_mut().unwrap().remove(*key);
        }
        v
    };
    let version_only = || {
        let mut v = without(&["hassh", "hassh_algorithms", "server_host_key_algorithms"]);
        v["data"]["stage"] = json!("version");
        v
    };

    for ok in [
        version_only(),
        without(&["server_host_key_algorithms"]),
        with_data("client_version_truncated", json!(true)),
        with_data("hassh_algorithms_truncated", json!(true)),
        with_data("server_host_key_algorithms_truncated", json!(true)),
        with_data(
            "client_version",
            json!(format!(
                "SSH-{}",
                "x".repeat(MAX_SSH_CLIENT_VERSION_BYTES - 4)
            )),
        ),
        with_data("client_version", json!("SSH-2.0-\u{fffd}é")),
        with_data(
            "hassh_algorithms",
            json!("a".repeat(MAX_SSH_HASSH_ALGORITHMS_BYTES)),
        ),
        with_data(
            "server_host_key_algorithms",
            json!("a".repeat(MAX_SSH_HOST_KEY_ALGORITHMS_BYTES)),
        ),
    ] {
        accepted(&validator, &ok);
    }

    let mut version_with_hassh = version_only();
    version_with_hassh["data"]["hassh"] = json!("0".repeat(32));
    let mut version_with_hka = version_only();
    version_with_hka["data"]["server_host_key_algorithms"] = json!("ssh-ed25519");
    // Rejected by both the schema and the reader.
    for bad in [
        version_with_hassh,
        version_with_hka,
        without(&["hassh"]),
        without(&["hassh_algorithms"]),
        without(&["client_version"]),
        with_data("stage", json!("auth")),
        with_data("stage", json!("KEXINIT")),
        with_data("client_version", json!("OpenSSH_9.6")),
        with_data(
            "client_version",
            json!(format!(
                "SSH-{}",
                "x".repeat(MAX_SSH_CLIENT_VERSION_BYTES - 3)
            )),
        ),
        with_data("client_version", json!("SSH-2.0-x\u{0}")),
        with_data("client_version", json!("SSH-2.0-x\ty")),
        with_data("client_version", json!("SSH-2.0-x\u{7f}")),
        with_data("client_version", json!("SSH-2.0-x\u{85}")),
        with_data("client_version", json!("SSH-2.0-x\u{202e}")),
        with_data("client_version", json!("SSH-2.0-x\u{2066}")),
        with_data("hassh", json!("0".repeat(31))),
        with_data("hassh", json!("A".repeat(32))),
        with_data("hassh", json!("g".repeat(32))),
        with_data("hassh_algorithms", json!("")),
        with_data("hassh_algorithms", json!("a b")),
        with_data("hassh_algorithms", json!("é")),
        with_data(
            "hassh_algorithms",
            json!("a".repeat(MAX_SSH_HASSH_ALGORITHMS_BYTES + 1)),
        ),
        with_data("server_host_key_algorithms", json!("ssh-ed25519 x")),
        with_data(
            "server_host_key_algorithms",
            json!("a".repeat(MAX_SSH_HOST_KEY_ALGORITHMS_BYTES + 1)),
        ),
        with_data("client_version_truncated", json!("yes")),
    ] {
        rejected(&validator, &bad);
    }

    // A flag without its field.
    let mut flag_alone = without(&["server_host_key_algorithms"]);
    flag_alone["data"]["server_host_key_algorithms_truncated"] = json!(true);
    rejected(&validator, &flag_alone);
    let mut flag_alone = version_only();
    flag_alone["data"]["hassh_algorithms_truncated"] = json!(true);
    rejected(&validator, &flag_alone);

    // Only from the SSH decoy.
    let mut telnet = base.clone();
    telnet["sensor"]["decoy"] = json!("telnet");
    assert!(matches!(
        Event::from_json(&telnet.to_string()),
        Err(ParseError::Envelope(EnvelopeError::InvalidSsh(_)))
    ));

    // Closed member set in the schema (the typed reader stays tolerant of unknown members); `false` flags are never
    // written and the schema refuses them.
    assert!(validator.check(&with_data("x_future", json!(1))).is_err());
    for key in [
        "client_version_truncated",
        "hassh_algorithms_truncated",
        "server_host_key_algorithms_truncated",
    ] {
        assert!(
            validator.check(&with_data(key, json!(false))).is_err(),
            "{key}"
        );
    }

    // session.end data.ssh: 1 to 2^32-1, SSH decoy only, closed.
    let mut end = example("session.end");
    end["sensor"]["decoy"] = json!("ssh");
    end["data"].as_object_mut().unwrap().remove("telnet");
    for n in [json!(1), json!(4_294_967_295u64)] {
        let mut v = end.clone();
        v["data"]["ssh"] = json!({"kexinit_bytes": n});
        accepted(&validator, &v);
    }
    for n in [
        json!(0),
        json!(4_294_967_296u64),
        json!(-1),
        json!(1.5),
        json!("1"),
    ] {
        let mut v = end.clone();
        v["data"]["ssh"] = json!({"kexinit_bytes": n});
        rejected(&validator, &v);
    }
    let mut v = end.clone();
    v["data"]["ssh"] = json!({"kexinit_bytes": 1, "x_future": 1});
    assert!(validator.check(&v).is_err());
    let mut v = end.clone();
    v["data"]["ssh"] = json!({"kexinit_bytes": 7});
    v["sensor"]["decoy"] = json!("telnet");
    assert!(matches!(
        Event::from_json(&v.to_string()),
        Err(ParseError::Envelope(EnvelopeError::InvalidSsh(_)))
    ));
}
