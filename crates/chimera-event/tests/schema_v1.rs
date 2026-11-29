//! Wire-format tests for `chimera.event/1` against a golden fixture.

use chimera_event::{Event, EventBody, ParseError, PasswordMode, SCHEMA, SCHEMA_VERSION};

const GOLDEN: &str = include_str!("fixtures/auth_attempt.v1.json");

fn golden_line() -> &'static str {
    GOLDEN.trim_end()
}

#[test]
fn version_constant_is_v1() {
    assert_eq!(SCHEMA_VERSION, "chimera.event/1");
    assert_eq!(SCHEMA, SCHEMA_VERSION);
}

#[test]
fn golden_fixture_parses() {
    let event = Event::from_json(golden_line()).expect("golden fixture must parse");
    assert_eq!(event.schema, SCHEMA_VERSION);
    assert!(event.is_supported());
    assert_eq!(event.kind(), "auth.attempt");
    assert_eq!(event.seq, 1);
    assert_eq!(event.src.ip.to_string(), "203.0.113.7");
    assert_eq!(event.dst.port, 2323);
    assert_eq!(
        chimera_event::timestamp::format_rfc3339_millis(event.ts),
        "2026-11-28T18:45:26.014Z"
    );
    assert_eq!(event.ts.unix_timestamp_nanos(), 1_795_891_526_014_000_000);
    match &event.body {
        EventBody::AuthAttempt(a) => {
            assert_eq!(a.username.text, "root");
            assert_eq!(a.password.mode, PasswordMode::Plain);
            assert!(!a.success);
        }
        other => panic!("unexpected body {other:?}"),
    }
}

#[test]
fn golden_fixture_reserialises_byte_for_byte() {
    let event = Event::from_json(golden_line()).unwrap();
    assert_eq!(serde_json::to_string(&event).unwrap(), golden_line());
}

#[test]
fn round_trip_is_lossless() {
    let event = Event::from_json(golden_line()).unwrap();
    let line = serde_json::to_string(&event).unwrap();
    assert_eq!(Event::from_json(&line).unwrap(), event);
}

fn mutate(f: impl FnOnce(&mut serde_json::Value)) -> String {
    let mut v: serde_json::Value = serde_json::from_str(golden_line()).expect("fixture is JSON");
    f(&mut v);
    serde_json::to_string(&v).expect("value serialises")
}

#[test]
fn wrong_version_is_rejected() {
    for schema in ["chimera.event/2", "chimera.event/0", "", "CHIMERA.EVENT/1"] {
        let line = mutate(|v| v["schema"] = schema.into());
        match Event::from_json(&line) {
            Err(ParseError::UnsupportedSchema(s)) => assert_eq!(s, schema),
            other => panic!("schema {schema:?}: expected UnsupportedSchema, got {other:?}"),
        }
    }
}

#[test]
fn missing_schema_is_rejected() {
    let line = mutate(|v| {
        v.as_object_mut().unwrap().remove("schema");
    });
    assert!(matches!(
        Event::from_json(&line),
        Err(ParseError::Invalid(_))
    ));
}

#[test]
fn malformed_input_is_rejected() {
    let cases = [
        String::new(),
        "not json".to_owned(),
        "[]".to_owned(),
        golden_line()[..golden_line().len() / 2].to_owned(),
        mutate(|v| v["event_id"] = "not-a-uuid".into()),
        mutate(|v| v["ts"] = "yesterday".into()),
        mutate(|v| v["src"]["ip"] = "999.0.0.1".into()),
        mutate(|v| v["dst"]["port"] = 70000.into()),
        mutate(|v| v["seq"] = (-1).into()),
        mutate(|v| v["sensor"]["environment"] = "staging".into()),
        mutate(|v| {
            v.as_object_mut().unwrap().remove("data");
        }),
        mutate(|v| {
            v["sensor"].as_object_mut().unwrap().remove("sensor_id");
        }),
    ];
    for line in cases {
        assert!(
            matches!(Event::from_json(&line), Err(ParseError::Invalid(_))),
            "should be rejected: {line}"
        );
    }
}

#[test]
fn unknown_fields_are_ignored_for_forward_compat() {
    let line = mutate(|v| {
        v["future_optional"] = "x".into();
        v["sensor"]["region"] = "uk".into();
        v["data"]["client_banner"] = "y".into();
    });
    let event = Event::from_json(&line).expect("unknown fields must be tolerated");
    assert_eq!(event, Event::from_json(golden_line()).unwrap());
}

#[test]
fn unknown_kind_is_reported_as_skippable() {
    let line = mutate(|v| v["kind"] = "auth.success".into());
    assert!(matches!(
        Event::from_json(&line),
        Err(ParseError::UnknownKind(k)) if k == "auth.success"
    ));
}

/// #51: every published example keeps its exact `ts` bytes through a parse and re-serialise.
#[test]
fn published_examples_round_trip_ts_byte_for_byte() {
    let dir = concat!(env!("CARGO_MANIFEST_DIR"), "/../../schemas/examples");
    let mut seen = 0;
    for entry in std::fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        if path.extension().and_then(|e| e.to_str()) != Some("json") {
            continue;
        }
        let text = std::fs::read_to_string(&path).unwrap();
        let original: serde_json::Value = serde_json::from_str(&text).unwrap();
        let event = Event::from_json(&serde_json::to_string(&original).unwrap())
            .unwrap_or_else(|e| panic!("{}: {e:?}", path.display()));
        let again = serde_json::to_value(&event).unwrap();
        assert_eq!(again["ts"], original["ts"], "{}", path.display());
        let ts = again["ts"].as_str().unwrap();
        assert_eq!(ts.len(), 24, "{ts}");
        assert!(ts.ends_with('Z'), "{ts}");
        seen += 1;
    }
    assert!(seen >= 5, "expected the published examples, saw {seen}");
}

/// Regression (fuzzing, #29): a `ts` whose UTC equivalent is out of range is a parse error, not a panic.
#[test]
fn out_of_range_ts_offset_is_rejected_without_panicking() {
    let dir = concat!(env!("CARGO_MANIFEST_DIR"), "/../../schemas/examples");
    let text = std::fs::read_to_string(format!("{dir}/session.start.json")).unwrap();
    let mut value: serde_json::Value = serde_json::from_str(&text).unwrap();
    value["ts"] = "9999-12-31T23:59:50-08:50".into();
    assert!(chimera_event::Event::from_json(&value.to_string()).is_err());
}
