//! Reference implementation of the `chimera.event/1` → SIEM `CorrEvent` mapping (#12), specified in
//! `docs/SIEM_MAPPING.md` and tabulated in `schemas/siem-mapping.v1.json`.
//!
//! **Nothing here is on the wire.** Sensors send no severity (owner decision): the SIEM assigns it when it maps an
//! event. This module exists so that the mapping is precise, testable and identical to the published table and
//! examples. [`Severity`] is the SIEM's fixed scale; [`suggested_severity`] is at most [`Severity::Medium`] for any
//! single event. `high` comes only from the SIEM's repeat rules ([`REPEAT_RULES`]), which see across sensors and
//! sessions, and `critical` only from its cross-decoy escalation. Sensors stay stateless about severity.

use std::net::IpAddr;

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};

use crate::{Environment, Event, EventBody};

/// The SIEM's severity scale: exactly the lowercase strings `low`, `medium`, `high`, `critical` (ranked 1-4). Any
/// other string ranks below `low` on the SIEM and matches no correlation rule.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Low,
    Medium,
    High,
    /// SIEM-side escalation only (for example the coordinated-attack rule). Never suggested for a single event.
    Critical,
}

impl Severity {
    /// The SIEM's string for this severity.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Low => "low",
            Self::Medium => "medium",
            Self::High => "high",
            Self::Critical => "critical",
        }
    }

    /// The SIEM's rank (`low` = 1 ... `critical` = 4).
    pub fn rank(self) -> u8 {
        self as u8 + 1
    }
}

/// The highest severity a single decoy event may be given (owner decision, #12): `medium`.
pub const MAX_EVENT_SEVERITY: Severity = Severity::Medium;

/// The highest severity the SIEM's repeat rules may give ([`REPEAT_RULES`]): `high`. `critical` is only the SIEM's
/// escalation of repeat-rule hits on at least [`CRITICAL_MIN_DISTINCT_DEVICES`] distinct decoys.
pub const MAX_REPEAT_SEVERITY: Severity = Severity::High;

/// Distinct decoys (`device_id`s) whose `high` hits the SIEM needs before it may escalate to `critical`.
pub const CRITICAL_MIN_DISTINCT_DEVICES: u32 = 2;

/// IPv4 and IPv6 prefix lengths at which the repeat rules aggregate `indicator`: the sensor's default per-source
/// aggregation (#16), so one host with a routed IPv6 prefix counts once.
pub const INDICATOR_PREFIX_LEN: (u8, u8) = (32, 64);

/// A SIEM correlation rule that raises repeated activity to `high` (proposed; to confirm with the SIEM PM).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RepeatRule {
    /// Suggested rule name.
    pub name: &'static str,
    /// Category counted (individual events, deduplicated by `event_id` only).
    pub category: &'static str,
    /// What the events are grouped by.
    pub group_by: &'static str,
    /// What is counted within a group.
    pub count: &'static str,
    /// Least count that fires the rule.
    pub threshold: u32,
    /// Sliding window, in seconds.
    pub window_secs: u64,
    /// Severity of the resulting alert.
    pub severity: Severity,
}

/// The SIEM decides "repeated": these rules, not the sensor.
pub const REPEAT_RULES: [RepeatRule; 2] = [
    RepeatRule {
        name: "deception_credential_repeat_source",
        category: CATEGORY_CREDENTIAL,
        group_by: "indicator aggregated to the prefix lengths in indicator_prefix_len",
        count: "events",
        threshold: 3,
        window_secs: 600,
        severity: Severity::High,
    },
    RepeatRule {
        name: "deception_credential_reuse",
        category: CATEGORY_CREDENTIAL,
        group_by: "credential fingerprint (password.key_id, password.hmac_sha256); never the value",
        count: "distinct session_ids, or distinct decoys (device_id, sensor.decoy)",
        threshold: 2,
        window_secs: 86_400,
        severity: Severity::High,
    },
];

/// A further SIEM rule Chimera suggests (names for the SIEM to adopt or change; not on the wire).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SuggestedRule {
    /// Suggested rule name.
    pub name: &'static str,
    /// What the rule matches.
    pub matches: &'static str,
    /// Sliding window, in seconds.
    pub window_secs: u64,
    /// Whether the rule spans several decoys (`device_id`s).
    pub cross_device: bool,
    /// Severity of the resulting alert.
    pub severity: Severity,
}

/// Suggested rules beyond [`REPEAT_RULES`]. A probe followed by a credential is one actor's ordinary sequence on
/// one decoy, so it stays `medium` (SIEM review of #12); only spraying across decoys is `high`.
pub const SUGGESTED_RULES: [SuggestedRule; 2] = [
    SuggestedRule {
        name: "deception_probe_then_credential",
        matches: "deception.session.start followed by deception.auth.credential from the same indicator",
        window_secs: 600,
        cross_device: false,
        severity: Severity::Medium,
    },
    SuggestedRule {
        name: "deception_credential_spray",
        matches: "deception.auth.credential from the same indicator on two or more decoys",
        window_secs: 600,
        cross_device: true,
        severity: Severity::High,
    },
];

/// `CorrEvent.source` for every Chimera event.
pub const SOURCE: &str = "chimera";

/// Largest `CorrEvent.detail`, in bytes.
pub const MAX_DETAIL_BYTES: usize = 1024;
/// Largest `CorrEvent.target_user`, in bytes.
pub const MAX_TARGET_USER_BYTES: usize = 128;
/// Largest HTTP request target copied into `detail`, in bytes.
pub const MAX_DETAIL_TARGET_BYTES: usize = 256;

/// Category of an `auth.attempt` that submitted a non-empty password.
pub const CATEGORY_CREDENTIAL: &str = "deception.auth.credential";

/// `CorrEvent.category` for an event: `deception.<kind>`, except that an `auth.attempt` with a non-empty password is
/// [`CATEGORY_CREDENTIAL`].
pub fn category(event: &Event) -> &'static str {
    match &event.body {
        EventBody::SessionStart(_) => "deception.session.start",
        EventBody::SessionRejected(_) => "deception.session.rejected",
        EventBody::AuthAttempt(a) if a.password.length > 0 => CATEGORY_CREDENTIAL,
        EventBody::AuthAttempt(_) => "deception.auth.attempt",
        EventBody::SessionEnd(_) => "deception.session.end",
        EventBody::HttpRequest(_) => "deception.http.request",
    }
}

/// The severity the SIEM should assign to one event on its own. At most [`MAX_EVENT_SEVERITY`] (`medium`): never
/// `high` or `critical`, which only the SIEM's correlation of several events may raise.
pub fn suggested_severity(event: &Event) -> Severity {
    match &event.body {
        // Connection or banner probe, a refused connection, a request, a summary.
        EventBody::SessionStart(_)
        | EventBody::SessionRejected(_)
        | EventBody::SessionEnd(_)
        | EventBody::HttpRequest(_) => Severity::Low,
        // Credential submission, or an attempt without a password (for example a user name only). Repeated
        // submissions are `high` only through the SIEM's repeat rules.
        EventBody::AuthAttempt(_) => Severity::Medium,
    }
}

/// Whether the event may feed SIEM correlation and alerting: only `production` events. `lab` events are stored and
/// shown, never alerted on. (The SIEM additionally requires a verified signature, which it alone can check.)
pub fn feeds_correlation(event: &Event) -> bool {
    event.sensor.environment == Environment::Production
}

/// A `CorrEvent` as the SIEM's correlation engine holds it (`server/src/correlation_engine.h`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CorrEvent {
    pub device_id: i32,
    pub timestamp_ms: i64,
    pub source: String,
    pub category: String,
    pub severity: Severity,
    pub machine_ip: String,
    pub target_user: String,
    pub indicator: String,
    pub detail: String,
}

/// The longest prefix of `s` of at most `max` bytes that ends on a character boundary.
fn prefix(s: &str, max: usize) -> &str {
    if s.len() <= max {
        return s;
    }
    let mut end = max;
    while !s.is_char_boundary(end) {
        end -= 1;
    }
    &s[..end]
}

fn ip(ip: IpAddr) -> String {
    ip.to_string()
}

fn enum_str<T: Serialize>(v: &T) -> Value {
    serde_json::to_value(v).unwrap_or(Value::Null)
}

/// The `detail` object: identifiers plus a few per-kind fields that are safe to index. Never a password value, raw
/// input, a request body or header values. Compact JSON, at most [`MAX_DETAIL_BYTES`].
fn detail(event: &Event) -> String {
    let mut d = Map::new();
    d.insert("event_id".into(), event.event_id.to_string().into());
    d.insert("tenant".into(), event.tenant.clone().into());
    d.insert("sensor_id".into(), event.sensor.sensor_id.clone().into());
    d.insert("decoy".into(), prefix(&event.sensor.decoy, 64).into());
    d.insert("profile".into(), prefix(&event.sensor.profile, 64).into());
    d.insert("kind".into(), event.kind().into());
    d.insert("session_id".into(), event.session_id.to_string().into());
    d.insert("src_port".into(), event.src.port.into());
    d.insert("dst_port".into(), event.dst.port.into());
    match &event.body {
        EventBody::SessionStart(s) => {
            d.insert("transport".into(), enum_str(&s.transport));
        }
        EventBody::SessionRejected(r) => {
            d.insert("reason".into(), enum_str(&r.reason));
            d.insert("suppressed".into(), r.suppressed.into());
            d.insert("events_dropped".into(), r.events_dropped.into());
        }
        EventBody::AuthAttempt(a) => {
            d.insert("method".into(), prefix(&a.method, 32).into());
            d.insert("password_mode".into(), enum_str(&a.password.mode));
            d.insert("password_length".into(), a.password.length.into());
            if let (Some(h), Some(k)) = (&a.password.hmac_sha256, &a.password.key_id) {
                d.insert("password_hmac_sha256".into(), h.clone().into());
                d.insert("password_key_id".into(), k.clone().into());
            }
        }
        EventBody::SessionEnd(e) => {
            d.insert("reason".into(), enum_str(&e.reason));
            d.insert("duration_ms".into(), e.duration_ms.into());
            d.insert("bytes_in".into(), e.bytes_in.into());
            d.insert("auth_attempts".into(), e.auth_attempts.into());
        }
        EventBody::HttpRequest(h) => {
            d.insert("method".into(), prefix(&h.method.text, 16).into());
            d.insert(
                "target".into(),
                prefix(&target_path(&h.target.text), MAX_DETAIL_TARGET_BYTES).into(),
            );
            d.insert("status".into(), h.status.into());
        }
    }
    fit(d)
}

/// The path of a request target for `detail`: user information, query, fragment and path parameters removed, so
/// no parameter value (redacted or not) reaches correlation.
pub fn target_path(target: &str) -> String {
    let (head, rest) = match target.split_once("://") {
        Some((scheme, rest))
            if !scheme.is_empty()
                && scheme
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"+-.".contains(&b)) =>
        {
            let end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
            let authority = &rest[..end];
            let host = authority.rsplit_once('@').map_or(authority, |(_, h)| h);
            (format!("{scheme}://{host}"), &rest[end..])
        }
        _ => (String::new(), target),
    };
    let end = rest.find(['?', '#', ';']).unwrap_or(rest.len());
    format!("{head}{}", &rest[..end])
}

/// Serialise `d`, shortening its free-text members (escaping can multiply their size) until it fits
/// [`MAX_DETAIL_BYTES`].
fn fit(mut d: Map<String, Value>) -> String {
    const SHRINKABLE: [&str; 6] = [
        "target",
        "method",
        "profile",
        "decoy",
        "tenant",
        "sensor_id",
    ];
    loop {
        let text = Value::Object(d.clone()).to_string();
        if text.len() <= MAX_DETAIL_BYTES {
            return text;
        }
        let longest = SHRINKABLE
            .iter()
            .filter_map(|k| d.get(*k).and_then(Value::as_str).map(|v| (*k, v.len())))
            .filter(|(_, len)| *len > 0)
            .max_by_key(|(_, len)| *len);
        match longest {
            Some((key, len)) => {
                let shorter = prefix(d[key].as_str().unwrap_or_default(), len / 2).to_owned();
                d.insert(key.into(), shorter.into());
            }
            // Only fixed-size members are left; drop everything optional.
            None => {
                return json!({"kind": d.get("kind").cloned().unwrap_or(Value::Null)}).to_string();
            }
        }
    }
}

/// Map one event, received from `device_id`, to the `CorrEvent` the SIEM should build. The SIEM's own steps
/// (signature check, lab filtering via [`feeds_correlation`], plaintext stripping) are not part of this function.
pub fn to_corr_event(event: &Event, device_id: i32) -> CorrEvent {
    let target_user = match &event.body {
        EventBody::AuthAttempt(a) => prefix(&a.username.text, MAX_TARGET_USER_BYTES).to_owned(),
        _ => String::new(),
    };
    CorrEvent {
        device_id,
        timestamp_ms: (event.ts.unix_timestamp_nanos() / 1_000_000) as i64,
        source: SOURCE.into(),
        category: category(event).into(),
        severity: suggested_severity(event),
        machine_ip: ip(event.dst.ip),
        target_user,
        indicator: ip(event.src.ip),
        detail: detail(event),
    }
}

/// The machine-readable mapping table (`schemas/siem-mapping.v1.json` holds exactly this).
pub fn mapping_table() -> Value {
    json!({
        "description": "chimera.event/1 to SecureSeaHorse SIEM CorrEvent mapping (#12). Proposed by Chimera; see docs/SIEM_MAPPING.md. Severity is assigned by the SIEM, never sent by sensors. A single event is at most medium; high comes only from the SIEM's repeat rules, and critical only from escalating high hits on several decoys.",
        "schema": crate::SCHEMA_VERSION,
        "source": SOURCE,
        "severity_scale": ["low", "medium", "high", "critical"],
        "max_event_severity": MAX_EVENT_SEVERITY.as_str(),
        "correlation": {
            "environments": ["production"],
            "requires_verified_signature": true,
            "status": "proposed; to confirm with the SIEM PM",
            "repeated_decided_by": "siem",
            "indicator_prefix_len": {"ipv4": INDICATOR_PREFIX_LEN.0, "ipv6": INDICATOR_PREFIX_LEN.1},
            "max_repeat_severity": MAX_REPEAT_SEVERITY.as_str(),
            "repeat_rules": REPEAT_RULES.iter().map(|r| json!({
                "name": r.name,
                "category": r.category,
                "group_by": r.group_by,
                "count": r.count,
                "threshold": r.threshold,
                "window_secs": r.window_secs,
                "severity": r.severity.as_str(),
            })).collect::<Vec<_>>(),
            "suggested_rules": SUGGESTED_RULES.iter().map(|r| json!({
                "name": r.name,
                "matches": r.matches,
                "window_secs": r.window_secs,
                "cross_device": r.cross_device,
                "severity": r.severity.as_str(),
            })).collect::<Vec<_>>(),
            "critical": {
                "rule": "multi_device_campaign",
                "requires": "high repeat-rule hits on at least min_distinct_devices distinct device_ids",
                "min_distinct_devices": CRITICAL_MIN_DISTINCT_DEVICES,
            },
        },
        "fields": {
            "device_id": "device_id of the 0x0D batch (bound to the connection)",
            "timestamp_ms": "ts, as milliseconds since the Unix epoch (UTC)",
            "source": SOURCE,
            "category": "per kind, below",
            "severity": "per kind, below",
            "machine_ip": "dst.ip (the decoy's address as the attacker reached it)",
            "target_user": format!("auth.attempt: data.username.text, at most {MAX_TARGET_USER_BYTES} bytes; otherwise empty"),
            "indicator": "src.ip (the attacker)",
            "detail": format!("compact JSON of identifiers and safe per-kind fields, at most {MAX_DETAIL_BYTES} bytes"),
        },
        "kinds": [
            {"kind": "session.start", "category": "deception.session.start", "severity": "low",
             "meaning": "connection or banner probe"},
            {"kind": "session.rejected", "category": "deception.session.rejected", "severity": "low",
             "meaning": "connection refused by a sensor limit"},
            {"kind": "auth.attempt", "when": "data.password.length == 0", "category": "deception.auth.attempt",
             "severity": "medium", "meaning": "authentication attempt without a password"},
            {"kind": "auth.attempt", "when": "data.password.length > 0", "category": CATEGORY_CREDENTIAL,
             "severity": "medium", "meaning": "credential submission (high only through the repeat rules)"},
            {"kind": "session.end", "category": "deception.session.end", "severity": "low",
             "meaning": "session summary"},
            {"kind": "http.request", "category": "deception.http.request", "severity": "low",
             "meaning": "HTTP request to a decoy (the SIEM's content rules may raise it, at most to medium); detail.target is the path only"},
        ],
    })
}
