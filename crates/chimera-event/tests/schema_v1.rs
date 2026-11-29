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
    assert_eq!(event.ts.to_rfc3339(), "2026-11-28T18:45:26.014+00:00");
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
