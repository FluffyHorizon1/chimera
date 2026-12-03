//! Reference implementation of the `chimera.event/1` → SIEM `CorrEvent` mapping (#12), specified in
//! `docs/SIEM_MAPPING.md` and tabulated in `schemas/siem-mapping.v1.json`.
//!
//! **Nothing here is on the wire.** Sensors send no severity (owner decision): the SIEM assigns it when it maps an
//! event. This module exists so that the mapping is precise, testable and identical to the published table and
//! examples. [`Severity`] is the SIEM's fixed scale; [`suggested_severity`] is at most [`Severity::Medium`] for any
//! single event. `high` comes only from the SIEM's repeat rules ([`REPEAT_RULES`]), which see across sensors and
//! sessions, and `critical` only from its cross-decoy escalation. Sensors stay stateless about severity.
//!
//! **Status: agreed** in the SIEM review of #12 (a SIEM v5.2 commitment). Every count and match is per `tenant`.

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

/// Distinct enrolled sensors (`sensor_id`s, equivalently bound `device_id`s) of one tenant, each contributing a
/// verified `high`, that the SIEM needs before it escalates to `critical`.
pub const CRITICAL_MIN_DISTINCT_DEVICES: u32 = 2;

/// Sliding window of the `critical` escalation, in seconds (the SIEM's existing campaign window).
pub const CRITICAL_WINDOW_SECS: u64 = 300;

/// Agreement status of the correlation section (SIEM review of #12).
pub const CORRELATION_STATUS: &str = "agreed in the SIEM review of #12; SIEM v5.2 commitment";

/// IPv4 and IPv6 prefix lengths at which the repeat rules aggregate `indicator`: the sensor's default per-source
/// aggregation (#16), so one host with a routed IPv6 prefix counts once.
pub const INDICATOR_PREFIX_LEN: (u8, u8) = (32, 64);

/// A SIEM correlation rule that raises repeated activity to `high` (agreed in the SIEM review of #12).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RepeatRule {
    /// The review's label (`HIGH 1`, `HIGH 2`; `HIGH-A`, `HIGH-B` for command attempts, #103).
    pub id: &'static str,
    /// Rule name.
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
    /// Category of the `high` `CorrEvent` the SIEM feeds back into correlation, so the escalation sees it.
    pub result_category: &'static str,
    /// Alert deduplication / cooldown.
    pub alert_once_per: &'static str,
    /// Whether the rule's `high` feeds the `critical` escalation (`multi_device_campaign`). Command-attempt highs
    /// (#103) do not.
    pub feeds_critical: bool,
}

/// The SIEM decides "repeated": these rules, not the sensor.
pub const REPEAT_RULES: [RepeatRule; 4] = [
    RepeatRule {
        id: "HIGH 1",
        name: "deception_credential_spray",
        category: CATEGORY_CREDENTIAL,
        group_by: "(tenant, source): indicator aggregated to the prefix lengths in indicator_prefix_len",
        count: "distinct event_ids, on any of the tenant's sensors, before the per-session collapse",
        threshold: 3,
        window_secs: 600,
        severity: Severity::High,
        result_category: "deception.auth.repeated",
        alert_once_per: "(tenant, source) cooldown",
        feeds_critical: true,
    },
    RepeatRule {
        id: "HIGH 2",
        name: "deception_credential_reuse",
        category: CATEGORY_CREDENTIAL,
        group_by: "(tenant, password.key_id, password.hmac_sha256); never the value",
        count: "distinct enrolled sensor_ids",
        threshold: 2,
        window_secs: 86_400,
        severity: Severity::High,
        result_category: "deception.credential.reuse",
        alert_once_per: "(tenant, password.key_id, password.hmac_sha256) per 24 h",
        feeds_critical: true,
    },
    // #103, agreed with the command.attempt field rev 1. Never critical: these highs stay out of the escalation.
    RepeatRule {
        id: "HIGH-A",
        name: "deception_command_multi_sensor",
        category: CATEGORY_COMMAND,
        group_by: "(tenant, source): indicator aggregated to the prefix lengths in indicator_prefix_len",
        count: "distinct enrolled sensor_ids",
        threshold: 2,
        window_secs: 3_600,
        severity: Severity::High,
        result_category: "deception.command.repeated",
        alert_once_per: "(tenant, source) per hour",
        feeds_critical: false,
    },
    RepeatRule {
        id: "HIGH-B",
        name: "deception_command_url_reuse",
        category: CATEGORY_COMMAND,
        group_by: "(tenant, normalised URL from data.urls: scheme and host lowercased, default port dropped, userinfo, query and fragment stripped); the URL is never fetched or resolved",
        count: "distinct sources, indicator aggregated to the prefix lengths in indicator_prefix_len",
        threshold: 3,
        window_secs: 86_400,
        severity: Severity::High,
        result_category: "deception.command.url_reuse",
        alert_once_per: "(tenant, URL) per 24 h",
        feeds_critical: false,
    },
];

/// A SIEM grouping rule over a client fingerprint (#22 phase 1, agreed rev 1). Unlike [`REPEAT_RULES`] it gives at
/// most `medium`, never feeds a `high` rule or the `critical` escalation, and is kept out of the critical feed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FingerprintRule {
    /// Rule name.
    pub name: &'static str,
    /// Category counted.
    pub category: &'static str,
    /// What the events are grouped by.
    pub group_by: &'static str,
    /// What is counted within a group.
    pub count: &'static str,
    /// Least count that fires the rule.
    pub threshold: u32,
    /// Sliding window, in seconds.
    pub window_secs: u64,
    /// Severity of the resulting alert (at most `medium`).
    pub severity: Severity,
    /// Alert deduplication / cooldown.
    pub alert_once_per: &'static str,
    /// The SIEM's bound on tracked groups.
    pub cap: &'static str,
}

/// Fingerprint rules: verified production events only, per tenant, never `high` or `critical`.
pub const FINGERPRINT_RULES: [FingerprintRule; 1] = [FingerprintRule {
    name: "deception_ssh_hassh_campaign",
    category: CATEGORY_SSH_HANDSHAKE,
    group_by: "(tenant, data.hassh)",
    count: "distinct sources, indicator aggregated to the prefix lengths in indicator_prefix_len",
    threshold: 10,
    window_secs: 86_400,
    severity: Severity::Medium,
    alert_once_per: "(tenant, hassh) per 24 h",
    cap: "4096 hassh values per tenant; overflow is counted, never evicted",
}];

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

/// Rules beyond [`REPEAT_RULES`]. A probe followed by a credential is one actor's ordinary sequence on one decoy,
/// so it stays `medium` (SIEM review of #12). The former `deception_credential_spray` suggestion is now `HIGH 1`.
pub const SUGGESTED_RULES: [SuggestedRule; 1] = [SuggestedRule {
    name: "deception_probe_then_credential",
    matches: "deception.session.start followed by deception.auth.credential from the same indicator",
    window_secs: 600,
    cross_device: false,
    severity: Severity::Medium,
}];

/// Deduplication keys (purpose, key). `tenant` is in every key: nothing is ever counted or matched across tenants.
pub const DEDUP_KEYS: [(&str, &str); 5] = [
    ("record_storage", "(tenant, event_id)"),
    (
        "correlation_feed",
        "(tenant, sensor.sensor_id, session_id, category)",
    ),
    (
        "alerts",
        "(tenant, sensor.sensor_id, indicator, category) per hour",
    ),
    (
        "password_grouping",
        "(tenant, password.key_id, password.hmac_sha256)",
    ),
    (
        "payload_grouping",
        "(tenant, raw_input.key_id, raw_input.hmac_sha256)",
    ),
];

/// What the SIEM drops at the ingest boundary, after verifying the signature and before anything is stored,
/// indexed, logged, correlated or placed in `detail` (field, rule).
pub const DROP_AT_INGEST: [(&str, &str); 7] = [
    (
        "data.password.value",
        "always (plain mode); the attempt still alerts",
    ),
    ("data.password.sha256", "always (deprecated unkeyed hash)"),
    (
        "data.raw_input.b64, data.raw_input.sha256",
        "always (non-empty only in plain mode)",
    ),
    (
        "http.request data.target",
        "re-apply the sensor's query-string redaction (secret and password parameter values) for plain-mode sensors",
    ),
    (
        "http.request data.body.b64, data.body.sha256",
        "always; keep only body.declared_length",
    ),
    (
        "http.request header values of Authorization, Proxy-Authorization and Cookie",
        "always; header names stay indexable",
    ),
    (
        "raw_b64 members (for example username.raw_b64)",
        "may be stored, never indexed",
    ),
];

/// `CorrEvent.source` for every Chimera event.
pub const SOURCE: &str = "chimera";

/// Largest `CorrEvent.detail`, in bytes.
pub const MAX_DETAIL_BYTES: usize = 1024;
/// Largest `CorrEvent.target_user`, in bytes.
pub const MAX_TARGET_USER_BYTES: usize = 128;
/// Largest HTTP request target copied into `detail`, in bytes.
pub const MAX_DETAIL_TARGET_BYTES: usize = 256;

/// Category of a `command.attempt` (#103, agreed, field rev 1).
pub const CATEGORY_COMMAND: &str = "deception.command.attempt";

/// Category of an `ssh.handshake` (#22 phase 1, agreed rev 1).
pub const CATEGORY_SSH_HANDSHAKE: &str = "deception.ssh.handshake";

/// Category of [`crate::EventBody::SensorHeartbeat`] (#27, agreed). Health view only; never a `CorrEvent`.
pub const CATEGORY_HEARTBEAT: &str = "deception.sensor.heartbeat";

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
        EventBody::SensorHealth(_) => "deception.sensor.health",
        EventBody::SensorHeartbeat(_) => CATEGORY_HEARTBEAT,
        EventBody::CommandAttempt(_) => CATEGORY_COMMAND,
        EventBody::SshHandshake(_) => CATEGORY_SSH_HANDSHAKE,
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
        // #123 (agreed): a sensor-health signal for the SIEM's health view, never a security one.
        EventBody::SensorHealth(_) | EventBody::SensorHeartbeat(_) => Severity::Low,
        // Credential submission, or an attempt without a password (for example a user name only). Repeated
        // submissions are `high` only through the SIEM's repeat rules.
        EventBody::AuthAttempt(_) => Severity::Medium,
        // #103 (agreed, field rev 1): a command sent blind to a decoy. `medium` per event; `high` only through the
        // SIEM's HIGH-A / HIGH-B repeat rules (docs/SIEM_MAPPING.md), never `critical`.
        EventBody::CommandAttempt(_) => Severity::Medium,
        // #22 phase 1 (agreed, rev 1): a client fingerprint, like a banner probe. `medium` at most through the
        // fingerprint rule, never `high` or `critical`.
        EventBody::SshHandshake(_) => Severity::Low,
    }
}

/// Whether the event may feed SIEM correlation and alerting: only `production` events. `lab` events are stored and
/// shown, never alerted on. (The SIEM additionally requires a verified signature, which it alone can check.)
/// `sensor.health` (#123) and `sensor.heartbeat` (#27, agreed) never feed correlation, alerts or response: they
/// are shown in the SIEM's health view only, and `sensor.heartbeat` is never a `CorrEvent`.
pub fn feeds_correlation(event: &Event) -> bool {
    event.sensor.environment == Environment::Production
        && !matches!(
            event.body,
            EventBody::SensorHealth(_) | EventBody::SensorHeartbeat(_)
        )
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
            if let Some(ssh) = &e.ssh {
                d.insert("kexinit_bytes".into(), ssh.kexinit_bytes.get().into());
            }
            if let Some(n) = e.events_dropped_oversized {
                d.insert("events_dropped_oversized".into(), n.get().into());
            }
        }
        EventBody::SensorHealth(h) => {
            for (k, v) in [
                ("events_dropped_queue_full", h.events_dropped_queue_full),
                ("events_dropped_daily_cap", h.events_dropped_daily_cap),
                ("events_dropped_error", h.events_dropped_error),
                (
                    "events_dropped_oversized_unreported",
                    h.events_dropped_oversized_unreported,
                ),
                ("events_dropped_budget", h.events_dropped_budget),
            ] {
                if let Some(n) = v {
                    d.insert(k.into(), n.get().into());
                }
            }
        }
        EventBody::SensorHeartbeat(b) => {
            d.insert("interval_secs".into(), b.interval_secs.into());
        }
        EventBody::CommandAttempt(c) => {
            // Identifiers and counts only: the line and URLs are attacker text and stay in the stored event.
            d.insert(
                "context".into(),
                serde_json::to_value(c.context).unwrap_or_default(),
            );
            d.insert("command".into(), c.command.get().into());
            if c.truncated {
                d.insert("truncated".into(), true.into());
            }
            if c.urls_truncated {
                d.insert("urls_truncated".into(), true.into());
            }
        }
        EventBody::SshHandshake(h) => {
            // The stage, the HASSH fingerprint (hex) and the flags; never the client's text.
            d.insert("stage".into(), enum_str(&h.stage));
            if let Some(hassh) = &h.hassh {
                d.insert("hassh".into(), prefix(hassh, 32).into());
            }
            for (k, v) in [
                ("client_version_truncated", h.client_version_truncated),
                ("hassh_algorithms_truncated", h.hassh_algorithms_truncated),
                (
                    "server_host_key_algorithms_truncated",
                    h.server_host_key_algorithms_truncated,
                ),
            ] {
                if v {
                    d.insert(k.into(), true.into());
                }
            }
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
    // A sensor-wide event (#123) involves no connection: no addresses to report.
    let sensor_wide = matches!(
        event.body,
        EventBody::SensorHealth(_) | EventBody::SensorHeartbeat(_)
    );
    let addr = |a: IpAddr| if sensor_wide { String::new() } else { ip(a) };
    CorrEvent {
        device_id,
        timestamp_ms: (event.ts.unix_timestamp_nanos() / 1_000_000) as i64,
        source: SOURCE.into(),
        category: category(event).into(),
        severity: suggested_severity(event),
        machine_ip: addr(event.dst.ip),
        target_user,
        indicator: addr(event.src.ip),
        detail: detail(event),
    }
}

/// The machine-readable mapping table (`schemas/siem-mapping.v1.json` holds exactly this).
pub fn mapping_table() -> Value {
    json!({
        "description": "chimera.event/1 to SecureSeaHorse SIEM CorrEvent mapping (#12). Agreed in the SIEM review of #12; see docs/SIEM_MAPPING.md. Severity is assigned by the SIEM, never sent by sensors. A single event is at most medium; high comes only from the SIEM's repeat rules, and critical only from escalating high hits on several decoys.",
        "schema": crate::SCHEMA_VERSION,
        "source": SOURCE,
        "severity_scale": ["low", "medium", "high", "critical"],
        "max_event_severity": MAX_EVENT_SEVERITY.as_str(),
        "correlation": {
            "environments": ["production"],
            "requires_verified_signature": true,
            "status": CORRELATION_STATUS,
            "repeated_decided_by": "siem",
            "scope": "per tenant; nothing is ever counted or matched across tenants",
            "inputs": "production events verified against an enrolled key, deduplicated on event_id; lab, unsigned, unknown_key, retired_key and failed events never count",
            "windows": "sliding, evaluated on each event; event time is ts clamped to SIEM receipt time; an event arriving later than a rule's window is stored but does not count",
            "indicator_prefix_len": {"ipv4": INDICATOR_PREFIX_LEN.0, "ipv6": INDICATOR_PREFIX_LEN.1},
            "max_repeat_severity": MAX_REPEAT_SEVERITY.as_str(),
            "repeat_rules": REPEAT_RULES.iter().map(|r| json!({
                "id": r.id,
                "name": r.name,
                "category": r.category,
                "group_by": r.group_by,
                "count": r.count,
                "threshold": r.threshold,
                "window_secs": r.window_secs,
                "severity": r.severity.as_str(),
                "result_category": r.result_category,
                "alert_once_per": r.alert_once_per,
                "feeds_critical": r.feeds_critical,
            })).collect::<Vec<_>>(),
            "fingerprint_rules": FINGERPRINT_RULES.iter().map(|r| json!({
                "name": r.name,
                "category": r.category,
                "group_by": r.group_by,
                "count": r.count,
                "threshold": r.threshold,
                "window_secs": r.window_secs,
                "severity": r.severity.as_str(),
                "alert_once_per": r.alert_once_per,
                "cap": r.cap,
                "feeds_high": false,
                "feeds_critical": false,
                "environments": ["production"],
                "requires_verified_signature": true,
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
                "requires": "at least min_distinct_devices distinct enrolled sensor_ids (bound device_ids) of the same tenant, each contributing a verified high from a repeat rule with feeds_critical, within window_secs; command-attempt highs (HIGH-A, HIGH-B) never count",
                "min_distinct_devices": CRITICAL_MIN_DISTINCT_DEVICES,
                "window_secs": CRITICAL_WINDOW_SECS,
                "scope": "per tenant, including the cooldown",
            },
            "dedup_keys": DEDUP_KEYS.iter().map(|(k, v)| (k.to_string(), Value::from(*v))).collect::<Map<_, _>>(),
        },
        "drop_at_ingest": DROP_AT_INGEST.iter().map(|(f, r)| json!({"field": f, "rule": r})).collect::<Vec<_>>(),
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
            {"kind": "sensor.health", "category": "deception.sensor.health", "severity": "low", "field_rev": crate::SENSOR_HEALTH_FIELD_REV,
             "meaning": "sensor-wide counts of events the sensor lost (#123, agreed, counter set field rev 1); a sensor-health signal for the SIEM's health view that never feeds correlation, alerts or response; machine_ip and indicator are empty"},
            {"kind": "sensor.heartbeat", "category": CATEGORY_HEARTBEAT, "severity": "low", "field_rev": crate::SENSOR_HEARTBEAT_FIELD_REV,
             "meaning": "periodic liveness so the SIEM can tell a quiet sensor from a silent one (#27, agreed, field rev 1); health view only, never a CorrEvent, never correlated; off by default; machine_ip and indicator are empty; detail carries interval_secs"},
            {"kind": "command.attempt", "category": CATEGORY_COMMAND, "severity": "medium", "field_rev": crate::COMMAND_ATTEMPT_FIELD_REV,
             "meaning": "a line that looks like a shell command, sent to a decoy that never runs anything (#103, agreed, field rev 1); off by default on sensors; detail carries context, command number and the truncated / urls_truncated flags when present, never the line or URLs; URLs are shown defanged and never fetched; high only through repeat rules HIGH-A and HIGH-B, never critical, and command highs stay out of the critical escalation feed"},
            {"kind": "ssh.handshake", "category": CATEGORY_SSH_HANDSHAKE, "severity": "low", "field_rev": crate::SSH_HANDSHAKE_FIELD_REV,
             "meaning": "the clear-text start of an SSH connection: client identification string and, at stage kexinit, the HASSH fingerprint (#22 phase 1, agreed, rev 1); SSH decoy only, off by default on sensors; at most one per session; detail carries stage, hassh and the truncation flags when present, never the client's text; medium at most through the fingerprint rule, never high or critical, out of the critical feed and never an input to high rules"},
        ],
    })
}
