//! The SIEM `CorrEvent` mapping (#12): the published table and examples (`schemas/siem-mapping.v1.json`) match the
//! reference implementation (`chimera_event::siem_mapping`), every kind is mapped, no single event maps above
//! `medium` (so never to `high` or `critical`), and the repeat rules' thresholds and windows are in the table.
//!
//! Regenerate the table with `CHIMERA_BLESS_SCHEMA=1 cargo test -p chimera-event --test siem_mapping`.
#![allow(clippy::unwrap_used)]

use std::path::{Path, PathBuf};

use chimera_event::siem_mapping::{
    CATEGORY_CREDENTIAL, CORRELATION_STATUS, CRITICAL_MIN_DISTINCT_DEVICES, CRITICAL_WINDOW_SECS,
    CorrEvent, DEDUP_KEYS, DROP_AT_INGEST, INDICATOR_PREFIX_LEN, MAX_DETAIL_BYTES,
    MAX_EVENT_SEVERITY, MAX_REPEAT_SEVERITY, MAX_TARGET_USER_BYTES, REPEAT_RULES, SOURCE,
    SUGGESTED_RULES, Severity, category, feeds_correlation, mapping_table, suggested_severity,
    target_path, to_corr_event,
};
use chimera_event::{Environment, Event, EventBody, KINDS, PasswordMode, json_schema};
use serde_json::{Value, json};

/// The `device_id` derived from the published `sensor_id` (docs/SHIPPING.md).
const DEVICE_ID: i32 = 1_988_090_721;

fn root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn table_path() -> PathBuf {
    root().join("schemas/siem-mapping.v1.json")
}

fn read(path: &Path) -> String {
    std::fs::read_to_string(path).unwrap_or_else(|e| panic!("{}: {e}", path.display()))
}

/// The published examples, by kind, in `KINDS` order.
fn examples() -> Vec<(String, Event)> {
    KINDS
        .iter()
        .map(|kind| {
            let rel = format!("schemas/examples/{kind}.json");
            let value: Value = serde_json::from_str(&read(&root().join(&rel))).unwrap();
            (rel, Event::from_json(&value.to_string()).unwrap())
        })
        .collect()
}

/// Every golden record (`tests/golden`, #11): all kinds, optional fields and enumerated values.
fn golden_events() -> Vec<Event> {
    KINDS
        .iter()
        .flat_map(|kind| {
            read(&Path::new(env!("CARGO_MANIFEST_DIR")).join(format!("tests/golden/{kind}.jsonl")))
                .lines()
                .map(|l| Event::from_json(l).unwrap())
                .collect::<Vec<_>>()
        })
        .collect()
}

fn generated() -> Value {
    let mut table = mapping_table();
    table["examples"] = examples()
        .into_iter()
        .map(|(input, event)| {
            json!({"input": input, "device_id": DEVICE_ID, "corr_event": to_corr_event(&event, DEVICE_ID)})
        })
        .collect();
    table
}

#[test]
fn committed_table_matches_the_reference_mapping() {
    let generated = generated();
    if std::env::var_os("CHIMERA_BLESS_SCHEMA").is_some() {
        std::fs::write(
            table_path(),
            serde_json::to_string_pretty(&generated).unwrap() + "\n",
        )
        .unwrap();
    }
    let committed: Value = serde_json::from_str(&read(&table_path())).unwrap();
    assert_eq!(
        committed, generated,
        "schemas/siem-mapping.v1.json is stale: regenerate it with CHIMERA_BLESS_SCHEMA=1"
    );
}

#[test]
fn severity_serialises_to_exactly_the_siem_strings() {
    for (s, text, rank) in [
        (Severity::Low, "low", 1),
        (Severity::Medium, "medium", 2),
        (Severity::High, "high", 3),
        (Severity::Critical, "critical", 4),
    ] {
        assert_eq!(serde_json::to_value(s).unwrap(), json!(text));
        assert_eq!(s.as_str(), text);
        assert_eq!(s.rank(), rank);
        assert_eq!(serde_json::from_value::<Severity>(json!(text)).unwrap(), s);
    }
    for bad in ["Low", "HIGH", "info", "warning", ""] {
        assert!(
            serde_json::from_value::<Severity>(json!(bad)).is_err(),
            "{bad}"
        );
    }
    assert_eq!(MAX_EVENT_SEVERITY, Severity::Medium);
    assert_eq!(MAX_REPEAT_SEVERITY, Severity::High);
}

#[test]
fn every_kind_has_a_mapping_in_the_table() {
    let table: Value = serde_json::from_str(&read(&table_path())).unwrap();
    for kind in KINDS {
        assert!(
            table["kinds"]
                .as_array()
                .unwrap()
                .iter()
                .any(|k| k["kind"] == *kind),
            "{kind} has no mapping"
        );
    }
    for k in table["kinds"].as_array().unwrap() {
        assert!(KINDS.contains(&k["kind"].as_str().unwrap()), "{k}");
        assert_ne!(k["severity"], "critical", "{k}");
        assert!(
            ["low", "medium"].contains(&k["severity"].as_str().unwrap()),
            "{k}"
        );
    }
}

/// No event maps to `critical` (or above the cap), and the Rust mapping agrees with the table, for every golden
/// record and every published example.
#[test]
fn nothing_maps_to_critical_and_the_table_agrees() {
    let table: Value = serde_json::from_str(&read(&table_path())).unwrap();
    let events: Vec<Event> = golden_events()
        .into_iter()
        .chain(examples().into_iter().map(|(_, e)| e))
        .chain(examples().into_iter().filter_map(|(_, mut e)| {
            // An attempt without a password (user name only).
            let EventBody::AuthAttempt(a) = &mut e.body else {
                return None;
            };
            a.password.mode = PasswordMode::LengthOnly;
            a.password.length = 0;
            a.password.hmac_sha256 = None;
            a.password.key_id = None;
            Some(e)
        }))
        .collect();
    assert!(events.len() >= 20);
    let mut categories = std::collections::BTreeSet::new();
    for event in &events {
        let severity = suggested_severity(event);
        assert!(severity <= MAX_EVENT_SEVERITY, "{}", event.kind());
        assert_ne!(severity, Severity::Critical);
        let ce = to_corr_event(event, DEVICE_ID);
        assert_ne!(serde_json::to_value(&ce).unwrap()["severity"], "critical");
        assert_ne!(serde_json::to_value(&ce).unwrap()["severity"], "high");
        let entry = table["kinds"]
            .as_array()
            .unwrap()
            .iter()
            .find(|k| k["kind"] == event.kind() && k["category"] == category(event))
            .unwrap_or_else(|| panic!("no table entry for {} / {}", event.kind(), category(event)));
        assert_eq!(entry["severity"], severity.as_str());
        categories.insert(category(event));
    }
    // Every table row is exercised by some record.
    assert_eq!(categories.len(), table["kinds"].as_array().unwrap().len());
    // And the examples in the table cover every kind.
    assert_eq!(table["examples"].as_array().unwrap().len(), KINDS.len());
}

#[test]
fn sensors_send_no_severity() {
    let schema = json_schema().to_string();
    assert!(
        !schema.contains("\"severity\""),
        "the wire schema must not have a severity field"
    );
    for event in golden_events() {
        let line = serde_json::to_string(&event).unwrap();
        assert!(!line.contains("\"severity\""), "{line}");
    }
}

/// Owner decision (#12): a single event never maps to `high`; only the SIEM's repeat rules raise repeated activity.
#[test]
fn no_single_event_maps_to_high() {
    let table: Value = serde_json::from_str(&read(&table_path())).unwrap();
    for event in golden_events()
        .into_iter()
        .chain(examples().into_iter().map(|(_, e)| e))
    {
        assert!(
            suggested_severity(&event) < Severity::High,
            "{}",
            event.kind()
        );
        assert!(to_corr_event(&event, DEVICE_ID).severity.rank() <= Severity::Medium.rank());
    }
    for k in table["kinds"].as_array().unwrap() {
        assert!(
            !["high", "critical"].contains(&k["severity"].as_str().unwrap()),
            "{k}"
        );
    }
    for ex in table["examples"].as_array().unwrap() {
        let sev = ex["corr_event"]["severity"].as_str().unwrap();
        assert!(["low", "medium"].contains(&sev), "{ex}");
    }
    assert_eq!(table["max_event_severity"], "medium");
}

/// The repeat rules (decided by the SIEM, not the sensor) are in the table with their thresholds and windows.
#[test]
fn repeat_rules_are_in_the_table() {
    let table: Value = serde_json::from_str(&read(&table_path())).unwrap();
    let c = &table["correlation"];
    assert_eq!(c["repeated_decided_by"], "siem");
    assert_eq!(c["max_repeat_severity"], "high");
    assert_eq!(c["indicator_prefix_len"]["ipv4"], INDICATOR_PREFIX_LEN.0);
    assert_eq!(c["indicator_prefix_len"]["ipv6"], INDICATOR_PREFIX_LEN.1);
    assert_eq!(INDICATOR_PREFIX_LEN, (32, 64));
    let rules = c["repeat_rules"].as_array().unwrap();
    assert_eq!(rules.len(), REPEAT_RULES.len());
    for (r, t) in REPEAT_RULES.iter().zip(rules) {
        assert_eq!(t["name"], r.name);
        assert_eq!(t["threshold"], r.threshold);
        assert_eq!(t["window_secs"], r.window_secs);
        assert_eq!(t["category"], r.category);
        assert_eq!(t["feeds_critical"], r.feeds_critical);
        assert_eq!(
            r.severity,
            Severity::High,
            "repeat rules never raise critical"
        );
        assert_eq!(t["severity"], "high");
    }
    // HIGH 1: 3 credential events from one (tenant, source) in 10 minutes. HIGH 2: one fingerprint on 2 enrolled
    // sensors in 24 hours (tenant + key_id + hmac only).
    assert_eq!(
        (REPEAT_RULES[0].threshold, REPEAT_RULES[0].window_secs),
        (3, 600)
    );
    assert_eq!(
        (REPEAT_RULES[1].threshold, REPEAT_RULES[1].window_secs),
        (2, 86_400)
    );
    assert!(REPEAT_RULES[1].group_by.contains("hmac_sha256"));
    assert!(!REPEAT_RULES[1].group_by.contains("value\""));
    for r in &REPEAT_RULES[..2] {
        assert_eq!(r.category, CATEGORY_CREDENTIAL);
        assert!(r.feeds_critical);
    }
    // #103 (agreed, field rev 1): HIGH-A, one source on 2 sensors in an hour; HIGH-B, one URL from 3 source
    // prefixes in 24 hours. Neither feeds the critical escalation.
    let (a, b) = (&REPEAT_RULES[2], &REPEAT_RULES[3]);
    assert_eq!((a.id, a.threshold, a.window_secs), ("HIGH-A", 2, 3_600));
    assert_eq!((b.id, b.threshold, b.window_secs), ("HIGH-B", 3, 86_400));
    for r in [a, b] {
        assert_eq!(r.category, chimera_event::siem_mapping::CATEGORY_COMMAND);
        assert!(
            !r.feeds_critical,
            "command highs stay out of the critical feed"
        );
    }
    assert!(
        c["critical"]["requires"]
            .as_str()
            .unwrap()
            .contains("never count")
    );
    assert_eq!(
        c["critical"]["min_distinct_devices"],
        CRITICAL_MIN_DISTINCT_DEVICES
    );
    const { assert!(CRITICAL_MIN_DISTINCT_DEVICES >= 2) };
}

#[test]
fn credential_submission_and_a_bare_attempt_are_medium() {
    let mut event = examples()
        .into_iter()
        .find(|(_, e)| e.kind() == "auth.attempt")
        .unwrap()
        .1;
    assert_eq!(suggested_severity(&event), Severity::Medium);
    assert_eq!(category(&event), CATEGORY_CREDENTIAL);
    let EventBody::AuthAttempt(a) = &mut event.body else {
        unreachable!()
    };
    a.password.length = 0;
    assert_eq!(suggested_severity(&event), Severity::Medium);
    assert_eq!(category(&event), "deception.auth.attempt");
}

#[test]
fn corr_event_fields_follow_the_spec() {
    for (_, event) in examples() {
        let ce: CorrEvent = to_corr_event(&event, DEVICE_ID);
        assert_eq!(ce.device_id, DEVICE_ID);
        assert_eq!(ce.source, SOURCE);
        if matches!(
            event.body,
            EventBody::SensorHealth(_) | EventBody::SensorHeartbeat(_)
        ) {
            // #123 / #27: sensor-wide, no connection, so no addresses.
            assert_eq!((ce.machine_ip.as_str(), ce.indicator.as_str()), ("", ""));
        } else {
            assert_eq!(ce.machine_ip, event.dst.ip.to_string());
            assert_eq!(ce.indicator, event.src.ip.to_string());
        }
        assert_eq!(
            i128::from(ce.timestamp_ms) * 1_000_000,
            event.ts.unix_timestamp_nanos()
        );
        let detail: Value = serde_json::from_str(&ce.detail).unwrap();
        assert_eq!(detail["event_id"], event.event_id.to_string());
        assert_eq!(detail["kind"], event.kind());
        match &event.body {
            EventBody::AuthAttempt(a) => assert_eq!(ce.target_user, a.username.text),
            _ => assert_eq!(ce.target_user, ""),
        }
    }
}

/// #86 (PROVISIONAL): a session.end's oversized-drop count reaches `detail` when it is not 0, and only then.
#[test]
fn session_end_detail_carries_oversized_drops_when_present() {
    let mut seen = (false, false);
    for event in golden_events() {
        let EventBody::SessionEnd(end) = &event.body else {
            continue;
        };
        let detail: Value = serde_json::from_str(&to_corr_event(&event, DEVICE_ID).detail).unwrap();
        if let Some(n) = end.events_dropped_oversized {
            assert_eq!(detail["events_dropped_oversized"], n.get());
            seen.0 = true;
        } else {
            assert!(detail.get("events_dropped_oversized").is_none(), "{detail}");
            seen.1 = true;
        }
    }
    assert_eq!(seen, (true, true), "the golden records cover both cases");
}

#[test]
fn lab_events_do_not_feed_correlation() {
    for (_, mut event) in examples() {
        event.sensor.environment = Environment::Lab;
        assert!(!feeds_correlation(&event));
        event.sensor.environment = Environment::Production;
        // #123 / #27: sensor.health and sensor.heartbeat never feed correlation, even in production.
        let health = matches!(
            event.body,
            EventBody::SensorHealth(_) | EventBody::SensorHeartbeat(_)
        );
        assert_eq!(feeds_correlation(&event), !health, "{}", event.kind());
    }
}

/// #123 (agreed): a sensor.health maps to low, with its present counters in `detail` and nothing else.
#[test]
fn sensor_health_maps_to_low_with_counters_in_detail() {
    let mut seen = 0;
    for event in golden_events() {
        let EventBody::SensorHealth(h) = &event.body else {
            continue;
        };
        let ce = to_corr_event(&event, DEVICE_ID);
        assert_eq!(ce.severity, Severity::Low);
        assert_eq!(ce.category, "deception.sensor.health");
        assert_eq!(ce.target_user, "");
        let detail: Value = serde_json::from_str(&ce.detail).unwrap();
        let data = serde_json::to_value(h).unwrap();
        for (k, v) in data.as_object().unwrap() {
            assert_eq!(&detail[k], v, "{k}");
        }
        for k in [
            "events_dropped_queue_full",
            "events_dropped_daily_cap",
            "events_dropped_error",
            "events_dropped_oversized_unreported",
            "events_dropped_budget",
        ] {
            assert_eq!(detail.get(k).is_some(), data.get(k).is_some(), "{k}");
        }
        seen += 1;
    }
    assert!(seen >= 2);
}

/// The CorrEvent never carries a plaintext password, raw input, a body or header values, and stays bounded
/// whatever the attacker sent.
#[test]
fn corr_event_carries_no_secrets_and_is_bounded() {
    for mut event in golden_events() {
        let secrets: Vec<String> = match &mut event.body {
            EventBody::AuthAttempt(a) => {
                assert!(a.password.value.is_none() || a.password.mode == PasswordMode::Plain);
                a.password.value.iter().map(|v| v.text.clone()).collect()
            }
            EventBody::SessionEnd(e) => vec![e.raw_input.b64.clone()],
            EventBody::HttpRequest(h) => h
                .body
                .iter()
                .map(|b| b.b64.clone())
                .chain(h.headers.iter().map(|x| x.value.text.clone()))
                .collect(),
            _ => vec![],
        };
        let ce = serde_json::to_string(&to_corr_event(&event, DEVICE_ID)).unwrap();
        for (i, secret) in secrets.iter().filter(|s| s.len() >= 4).enumerate() {
            assert!(
                !ce.contains(secret.as_str()),
                "secret #{i} leaked into the mapped event"
            );
        }
    }
    // Hostile, oversized text: escaping multiplies control characters six-fold.
    let mut event = examples()
        .into_iter()
        .find(|(_, e)| e.kind() == "http.request")
        .unwrap()
        .1;
    event.sensor.profile = "\u{1}".repeat(4000);
    event.sensor.decoy = "é".repeat(3000);
    if let EventBody::HttpRequest(h) = &mut event.body {
        h.target.text = "\u{7}\"\\".repeat(5000);
        h.method.text = "\u{2}".repeat(500);
    }
    let ce = to_corr_event(&event, DEVICE_ID);
    assert!(ce.detail.len() <= MAX_DETAIL_BYTES, "{}", ce.detail.len());
    let detail: Value = serde_json::from_str(&ce.detail).unwrap();
    assert_eq!(detail["kind"], "http.request");
    let mut auth = examples()
        .into_iter()
        .find(|(_, e)| e.kind() == "auth.attempt")
        .unwrap()
        .1;
    if let EventBody::AuthAttempt(a) = &mut auth.body {
        a.username.text = "ü".repeat(1000);
    }
    let ce = to_corr_event(&auth, DEVICE_ID);
    assert!(ce.target_user.len() <= MAX_TARGET_USER_BYTES);
    assert!(ce.target_user.chars().all(|c| c == 'ü'));
}

/// The example in docs/SIEM_MAPPING.md is the generated one.
#[test]
fn documented_example_is_current() {
    let doc = read(&root().join("docs/SIEM_MAPPING.md"));
    let auth = &generated()["examples"][2];
    assert_eq!(auth["input"], "schemas/examples/auth.attempt.json");
    let text = serde_json::to_string_pretty(&auth["corr_event"]).unwrap();
    assert!(
        doc.contains(&text),
        "docs/SIEM_MAPPING.md must contain the generated auth.attempt CorrEvent:\n{text}"
    );
}

/// The SIEM review of #12 (issue comment 7263210154), value by value: the code, the committed table and
/// SIEM_MAPPING.md say exactly what the review agreed, and nothing is left "to confirm".
#[test]
fn siem_review_values_match_code_table_and_doc() {
    let table: Value = serde_json::from_str(&read(&table_path())).unwrap();
    let doc = read(&root().join("docs/SIEM_MAPPING.md"));
    let c = &table["correlation"];

    // (1) A single credential attempt is medium.
    let row = table["kinds"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["category"] == CATEGORY_CREDENTIAL)
        .unwrap();
    assert_eq!(row["severity"], "medium");

    // (2) HIGH 1, HIGH 2 and CRITICAL exactly as defined.
    let [h1, h2, ..] = REPEAT_RULES;
    assert_eq!(
        (h1.id, h1.name, h1.threshold, h1.window_secs),
        ("HIGH 1", "deception_credential_spray", 3, 600)
    );
    assert!(h1.group_by.starts_with("(tenant, source)"));
    assert!(h1.count.contains("distinct event_ids"));
    assert_eq!(INDICATOR_PREFIX_LEN, (32, 64));
    assert_eq!(
        (h2.id, h2.name, h2.threshold, h2.window_secs),
        ("HIGH 2", "deception_credential_reuse", 2, 86_400)
    );
    assert_eq!(
        h2.group_by,
        "(tenant, password.key_id, password.hmac_sha256); never the value"
    );
    assert_eq!(h2.count, "distinct enrolled sensor_ids");
    for (r, t) in REPEAT_RULES
        .iter()
        .zip(c["repeat_rules"].as_array().unwrap())
    {
        assert_eq!(t["id"], r.id);
        assert_eq!(t["group_by"], r.group_by);
        assert_eq!(t["count"], r.count);
        assert_eq!(t["result_category"], r.result_category);
        assert_eq!(t["alert_once_per"], r.alert_once_per);
    }
    assert_eq!(
        (CRITICAL_MIN_DISTINCT_DEVICES, CRITICAL_WINDOW_SECS),
        (2, 300)
    );
    assert_eq!(c["critical"]["window_secs"], 300);
    assert_eq!(c["critical"]["min_distinct_devices"], 2);
    let requires = c["critical"]["requires"].as_str().unwrap();
    assert!(requires.contains("distinct enrolled sensor_ids") && requires.contains("same tenant"));
    assert!(requires.contains("verified high"));
    for line in [
        "| HIGH 1: `deception_credential_spray` | (`tenant`, source), source aggregated to IPv4 `/32` or IPv6 `/64` | 3 or more distinct `event_id`s",
        "| HIGH 2: `deception_credential_reuse` | (`tenant`, `password.key_id`, `password.hmac_sha256`), never the value | the same fingerprint on 2 or more distinct enrolled sensors (`sensor_id`s) | 86400 s (24 h)",
        "2 or more distinct enrolled sensors (`sensor_id`s, equivalently bound `device_id`s) of the same tenant, each contributing a verified `high`, within 300 s",
        "HIGH-A and HIGH-B `command.attempt` highs are kept out of this feed.",
        "| HIGH-A: `deception_command_multi_sensor` | (`tenant`, source), source aggregated to IPv4 `/32` or IPv6 `/64` | `deception.command.attempt` on 2 or more distinct enrolled sensors (`sensor_id`s) | 3600 s (sliding) | `high` |",
        "| HIGH-B: `deception_command_url_reuse` | (`tenant`, normalised URL) | the same normalised URL from 3 or more distinct source prefixes | 86400 s (24 h) (sliding) | `high` |",
    ] {
        assert!(doc.contains(line), "SIEM_MAPPING.md must say: {line}");
    }

    // (3) tenant is in every grouping and dedup key.
    assert_eq!(
        c["scope"],
        "per tenant; nothing is ever counted or matched across tenants"
    );
    for r in REPEAT_RULES {
        assert!(r.group_by.contains("tenant"), "{}", r.name);
        assert!(r.alert_once_per.contains("tenant"), "{}", r.name);
    }
    for (purpose, key) in DEDUP_KEYS {
        assert!(key.starts_with("(tenant, "), "{purpose}: {key}");
        assert_eq!(c["dedup_keys"][purpose], key);
        let doc_key = key
            .trim_start_matches('(')
            .split(") ")
            .next()
            .unwrap()
            .trim_end_matches(')')
            .split(", ")
            .map(|f| format!("`{f}`"))
            .collect::<Vec<_>>()
            .join(", ");
        assert!(
            doc.contains(&format!("({doc_key})")),
            "SIEM_MAPPING.md lacks the {purpose} key ({doc_key})"
        );
    }

    // (4) Query-string redaction of the http target is in the drop list, with bodies and Cookie values.
    let drops = table["drop_at_ingest"].as_array().unwrap();
    assert_eq!(drops.len(), DROP_AT_INGEST.len());
    let has = |field: &str, rule: &str| {
        drops.iter().any(|d| {
            d["field"].as_str().unwrap().contains(field)
                && d["rule"].as_str().unwrap().contains(rule)
        })
    };
    assert!(has("data.target", "query-string redaction"));
    assert!(has("data.body.b64, data.body.sha256", "always"));
    assert!(has("Cookie", "always"));
    assert!(doc.contains("re-applies the sensor's query-string redaction"));

    // Nothing is left to confirm.
    assert_eq!(c["status"], CORRELATION_STATUS);
    let text = read(&table_path()) + &doc;
    for marker in ["to confirm", "To confirm", "for the SIEM side to confirm"] {
        assert!(!text.contains(marker), "still marked {marker:?}");
    }
}

/// SIEM review of #12: a probe followed by a credential on one decoy is `medium`; no single-decoy suggested rule is
/// above `medium`, and the table carries the same values as the code.
#[test]
fn probe_then_credential_is_medium_and_suggested_rules_are_in_the_table() {
    let rule = SUGGESTED_RULES
        .iter()
        .find(|r| r.name == "deception_probe_then_credential")
        .unwrap();
    assert_eq!(rule.severity, Severity::Medium);
    for r in SUGGESTED_RULES {
        assert_ne!(r.severity, Severity::Critical, "{}", r.name);
        if !r.cross_device {
            assert!(r.severity <= MAX_EVENT_SEVERITY, "{}", r.name);
        }
    }
    let table: Value = serde_json::from_str(&read(&table_path())).unwrap();
    let rows = table["correlation"]["suggested_rules"].as_array().unwrap();
    assert_eq!(rows.len(), SUGGESTED_RULES.len());
    for (row, r) in rows.iter().zip(SUGGESTED_RULES) {
        assert_eq!(row["name"], r.name);
        assert_eq!(row["severity"], r.severity.as_str());
        assert_eq!(row["window_secs"], r.window_secs);
        assert_eq!(row["cross_device"], r.cross_device);
    }
    let doc = read(&root().join("docs/SIEM_MAPPING.md"));
    assert!(
        doc.contains("`deception_probe_then_credential` (`medium`"),
        "SIEM_MAPPING.md must agree"
    );
}

/// suggested_severity (code), the committed table and SIEM_MAPPING.md agree for every kind and category.
#[test]
fn suggested_severity_code_table_and_doc_agree() {
    let table: Value = serde_json::from_str(&read(&table_path())).unwrap();
    let doc = read(&root().join("docs/SIEM_MAPPING.md"));
    let mut rows_seen = 0;
    for row in table["kinds"].as_array().unwrap() {
        let event = golden_events()
            .into_iter()
            .chain(examples().into_iter().map(|(_, e)| e))
            .chain(examples().into_iter().filter_map(|(_, mut e)| {
                let EventBody::AuthAttempt(a) = &mut e.body else {
                    return None;
                };
                a.password.mode = PasswordMode::LengthOnly;
                a.password.length = 0;
                a.password.hmac_sha256 = None;
                a.password.key_id = None;
                Some(e)
            }))
            .find(|e| e.kind() == row["kind"] && category(e) == row["category"])
            .unwrap_or_else(|| panic!("no record for {row}"));
        let severity = suggested_severity(&event).as_str();
        assert_eq!(row["severity"], severity, "{row}");
        let cat = row["category"].as_str().unwrap();
        assert!(
            doc.lines()
                .any(|l| l.contains(&format!("`{cat}`")) && l.contains(&format!("`{severity}`"))),
            "SIEM_MAPPING.md has no line giving `{cat}` severity `{severity}`"
        );
        rows_seen += 1;
    }
    assert_eq!(rows_seen, table["kinds"].as_array().unwrap().len());
}

/// SIEM review of #12: no parameter value of an HTTP target reaches `detail`.
#[test]
fn detail_target_is_the_path_only() {
    for (input, want) in [
        ("/login?user=a&password=REDACTED", "/login"),
        ("/a;jsessionid=x?y=1", "/a"),
        ("/a#frag", "/a"),
        ("http://u:p@example.test/x?token=1", "http://example.test/x"),
        ("http://example.test?x=1", "http://example.test"),
        ("example.test:443", "example.test:443"),
        ("*", "*"),
        ("/plain/path", "/plain/path"),
    ] {
        assert_eq!(target_path(input), want, "{input}");
    }
    for event in golden_events()
        .into_iter()
        .chain(examples().into_iter().map(|(_, e)| e))
    {
        if let EventBody::HttpRequest(_) = &event.body {
            let detail: Value =
                serde_json::from_str(&to_corr_event(&event, DEVICE_ID).detail).unwrap();
            let target = detail["target"].as_str().unwrap();
            assert!(!target.contains(['?', '#', ';', '@']), "{target}");
        }
    }
}

/// #103 (agreed, field rev 1): `detail` carries `context`, `command` and the flags when present, never the line or
/// the URLs; the event is `medium` and `target_user` is empty.
#[test]
fn command_attempt_detail_never_carries_the_line_or_urls() {
    let (_, event) = examples()
        .into_iter()
        .find(|(rel, _)| rel.ends_with("/command.attempt.json"))
        .unwrap();
    let mut event = event;
    if let EventBody::CommandAttempt(c) = &mut event.body {
        c.truncated = true;
        c.urls_truncated = true;
    }
    let corr = to_corr_event(&event, 7);
    assert_eq!(corr.category, "deception.command.attempt");
    assert_eq!(corr.severity, Severity::Medium);
    assert_eq!(corr.target_user, "");
    let detail: Value = serde_json::from_str(&corr.detail).unwrap();
    assert_eq!(detail["context"], "telnet_login");
    assert_eq!(detail["command"], 1);
    assert_eq!(detail["truncated"], true);
    assert_eq!(detail["urls_truncated"], true);
    for absent in ["line", "urls", "url_count"] {
        assert!(detail.get(absent).is_none(), "{absent}");
    }
    assert!(!corr.detail.contains("192.0.2.44"), "{}", corr.detail);
}
