//! Chimera event schema, version 1.
//!
//! **PROVISIONAL.** Every type and field in this crate is provisional until the format is agreed with the
//! SecureSeaHorse SIEM side (`docs/EVENT_SCHEMA.md`, FluffyHorizon1/SecureSeaHorseSIEM#28). Until then fields may still
//! be renamed or removed within `chimera.event/1`; after agreement the compatibility rule below applies strictly.
//!
//! Every record a Chimera decoy emits is an [`Event`]: a common envelope (identity, time, provenance, endpoints) plus a
//! kind-specific body. Events serialise to one JSON object per line (JSON Lines). The wire format is specified in
//! `docs/EVENT_SCHEMA.md` and, machine-checkably, in `schemas/chimera.event.v1.schema.json` (generated from these
//! types by [`json_schema`]; a test keeps the committed file in step). Keep all three in step.
//!
//! Compatibility rule: adding an optional field, a new `kind` or a new value of an enumerated field keeps
//! [`SCHEMA_VERSION`]; removing or renaming a field, changing its type or changing its meaning bumps the version.
//! Consumers must reject records whose `schema` they do not recognise ([`ParseError::UnsupportedSchema`]) and must
//! skip, not abort on, a `chimera.event/1` record whose `kind` they do not know ([`ParseError::UnknownKind`]).
//!
//! Forward-compatibility policy: readers are *tolerant of unknown fields* (they are ignored, not rejected), so that a
//! producer adding an optional field does not break older consumers on the same major version. `deny_unknown_fields`
//! is deliberately not used (it is also incompatible with the flattened body). A missing required field, a malformed
//! value or an unknown enumerated value is rejected as [`ParseError::Invalid`].
//!
//! Captured attacker input is carried only as inert data ([`CapturedText`], [`RawCapture`]). Nothing in this crate,
//! or anything that consumes it, may interpret that data as instructions.

use std::borrow::Cow;
use std::net::{IpAddr, SocketAddr};

use chrono::{DateTime, SecondsFormat, SubsecRound, Utc};
use schemars::{JsonSchema, Schema, SchemaGenerator, json_schema as schema};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use uuid::Uuid;

/// Identifier and major version of the event schema, carried in every record's `schema` field. PROVISIONAL.
pub const SCHEMA_VERSION: &str = "chimera.event/1";

/// Alias of [`SCHEMA_VERSION`], kept for existing callers.
pub const SCHEMA: &str = SCHEMA_VERSION;

/// `$id` of the published JSON Schema (`schemas/chimera.event.v1.schema.json`). PROVISIONAL.
pub const JSON_SCHEMA_ID: &str =
    "https://github.com/FluffyHorizon1/chimera/blob/main/schemas/chimera.event.v1.schema.json";

/// Every `kind` this crate version understands, in declaration order.
pub const KINDS: &[&str] = &[
    "session.start",
    "session.rejected",
    "auth.attempt",
    "session.end",
    "http.request",
];

/// SecureSeaHorse agent-protocol message type that carries `chimera.event/1` records to the SIEM
/// (`MSG_DECEPTION`, reserved in FluffyHorizon1/SecureSeaHorseSIEM#28; `0x0C` is the SIEM's `MSG_LOG_BATCH`).
///
/// The SIEM accepts it only on HMAC-verified protocol v2 sessions over its mutual-TLS agent port; servers without a
/// handler log and skip it. Framing, batching and acknowledgement are defined by the ingest contract (#10) and
/// implemented by the shipper (#7, #14), not by this crate. PROVISIONAL until the SIEM handler ships.
pub const MSG_DECEPTION: u8 = 0x0D;

/// Proposed upper bound, in bytes, for one serialised event (one JSON Lines line, without the newline).
///
/// PROVISIONAL and **not yet enforced by the sensor** (event-volume budgets are #16). Consumers may reject larger
/// records.
pub const MAX_EVENT_BYTES: usize = 64 * 1024;

/// Naming of the sensor's local JSON Lines spool files, shared by the spool writer (`chimera-sensor`) and the shipper
/// (`chimera-ship`) so neither depends on the other. Pure functions, no I/O.
pub mod spool {
    use chrono::NaiveDate;

    /// File-name prefix of a daily spool file.
    pub const FILE_PREFIX: &str = "events-";
    /// File-name suffix of a daily spool file.
    pub const FILE_SUFFIX: &str = ".jsonl";

    /// `events-YYYY-MM-DD.jsonl` for the given UTC date. Names sort in date order.
    pub fn file_name(date: NaiveDate) -> String {
        format!("{FILE_PREFIX}{}{FILE_SUFFIX}", date.format("%Y-%m-%d"))
    }

    /// The UTC date of a spool file name, or `None` if the name does not follow the scheme.
    pub fn parse_file_name(name: &str) -> Option<NaiveDate> {
        let date = name.strip_prefix(FILE_PREFIX)?.strip_suffix(FILE_SUFFIX)?;
        NaiveDate::parse_from_str(date, "%Y-%m-%d").ok()
    }
}

/// Why a JSON record could not be read as a supported [`Event`].
#[derive(Debug)]
pub enum ParseError {
    /// Not valid JSON, or not a valid `chimera.event/1` record (missing field, bad value, unknown enumerated value).
    Invalid(serde_json::Error),
    /// Well-formed, but the `schema` is not [`SCHEMA_VERSION`]. Consumers reject the record.
    UnsupportedSchema(String),
    /// A `chimera.event/1` record with a `kind` this crate version does not know (a newer producer added it).
    /// Under the compatibility rule this is not fatal: consumers skip the record (and should count it).
    UnknownKind(String),
}

impl std::fmt::Display for ParseError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Invalid(e) => write!(f, "invalid event record: {e}"),
            Self::UnsupportedSchema(s) => write!(
                f,
                "unsupported event schema {s:?}, expected {SCHEMA_VERSION:?}"
            ),
            Self::UnknownKind(k) => write!(f, "unknown event kind {k:?} in {SCHEMA_VERSION}"),
        }
    }
}

impl std::error::Error for ParseError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Invalid(e) => Some(e),
            Self::UnsupportedSchema(_) | Self::UnknownKind(_) => None,
        }
    }
}

/// Where an event was produced. Only `production` events are eligible as training data; `lab` covers development,
/// tests, CI and demonstrations, so that synthetic traffic can never be mistaken for real attacker behaviour. The SIEM
/// must not raise production alerts for `lab` events.
///
/// PROVISIONAL: draft `chimera.event/1`, pending agreement with the SIEM side. A finer split of `production`
/// (internet-facing versus inside a client network) is an open question (#12, #49).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "lowercase")]
pub enum Environment {
    #[default]
    Lab,
    Production,
}

/// Provenance: which sensor, deployment, decoy and software version produced the event.
///
/// PROVISIONAL: draft `chimera.event/1`, pending agreement with the SIEM side.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct SensorInfo {
    /// Stable identifier of the sensor. Approved model (#13): a random UUID generated on first run and persisted, to
    /// which the SIEM maps its `device_id` at enrolment (never derived from hostname or IP address). Until #13 lands,
    /// sensors send an operator-assigned identifier, so any value matching the pattern is accepted.
    #[schemars(length(min = 1, max = 128), regex(pattern = r"^[A-Za-z0-9._:-]+$"))]
    pub sensor_id: String,
    /// Operator-set, human-readable name of the sensor (#13). Display only: never use it as a key.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(length(min = 1, max = 128))]
    pub display_name: Option<String>,
    /// Client or deployment the sensor belongs to (operator-assigned).
    #[schemars(length(min = 1, max = 128), regex(pattern = r"^[A-Za-z0-9._:-]+$"))]
    pub deployment_id: String,
    pub environment: Environment,
    /// Decoy type, for example `telnet` or `http`. New values are additive.
    pub decoy: String,
    /// Persona the decoy presents, for example `generic-router`.
    pub profile: String,
    /// Software name and version, for example `chimera-sensor 0.1.0`.
    pub software: String,
}

/// One end of a connection.
///
/// PROVISIONAL: draft `chimera.event/1`, pending agreement with the SIEM side.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
pub struct Endpoint {
    /// IPv4 or IPv6 address (IPv4-mapped IPv6 is reported as IPv4).
    #[schemars(schema_with = "ip_schema")]
    pub ip: IpAddr,
    pub port: u16,
}

impl From<SocketAddr> for Endpoint {
    fn from(addr: SocketAddr) -> Self {
        Self {
            // Report IPv4-mapped IPv6 addresses (from dual-stack listeners) as plain IPv4.
            ip: addr.ip().to_canonical(),
            port: addr.port(),
        }
    }
}

/// The common envelope of every event.
///
/// PROVISIONAL: draft `chimera.event/1`, pending agreement with the SIEM side.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[schemars(
    title = "chimera.event/1",
    description = "One Chimera decoy event (PROVISIONAL)."
)]
pub struct Event {
    /// Always [`SCHEMA_VERSION`] for events produced by this version.
    #[schemars(extend("const" = "chimera.event/1"))]
    pub schema: String,
    /// Unique, time-ordered (UUIDv7) identifier of this event. Consumers deduplicate on it.
    pub event_id: Uuid,
    /// When the sensor observed the event: RFC 3339, UTC (`Z`). Producers write millisecond precision; readers
    /// accept any fractional precision.
    #[serde(serialize_with = "ts_ser", deserialize_with = "ts_de")]
    #[schemars(schema_with = "ts_schema")]
    pub ts: DateTime<Utc>,
    pub sensor: SensorInfo,
    /// Groups all events of one connection (UUIDv7).
    pub session_id: Uuid,
    /// Position of this event within its session, starting at 0.
    pub seq: u32,
    /// The remote peer (the attacker, as seen by the sensor). Personal data.
    pub src: Endpoint,
    /// The decoy's local address.
    pub dst: Endpoint,
    #[serde(flatten)]
    pub body: EventBody,
}

impl Event {
    /// Build an event stamped with the current time (millisecond precision) and a fresh identifier.
    pub fn new(
        sensor: SensorInfo,
        session_id: Uuid,
        seq: u32,
        src: Endpoint,
        dst: Endpoint,
        body: EventBody,
    ) -> Self {
        Self {
            schema: SCHEMA_VERSION.to_owned(),
            event_id: Uuid::now_v7(),
            ts: Utc::now().trunc_subsecs(3),
            sensor,
            session_id,
            seq,
            src,
            dst,
            body,
        }
    }

    /// Whether this record uses a schema version this crate understands.
    pub fn is_supported(&self) -> bool {
        self.schema == SCHEMA_VERSION
    }

    /// Parse one JSON record (one JSON Lines line) and check its schema version.
    ///
    /// Unknown fields are ignored (see the crate-level forward-compatibility policy). A `schema` other than
    /// [`SCHEMA_VERSION`] is [`ParseError::UnsupportedSchema`], a `chimera.event/1` record with a `kind` this crate does
    /// not know is [`ParseError::UnknownKind`] (skip it), and anything else that does not fit is
    /// [`ParseError::Invalid`].
    pub fn from_json(line: &str) -> Result<Self, ParseError> {
        match serde_json::from_str::<Self>(line) {
            Ok(event) if event.is_supported() => Ok(event),
            Ok(event) => Err(ParseError::UnsupportedSchema(event.schema)),
            Err(e) => Err(classify(line).unwrap_or(ParseError::Invalid(e))),
        }
    }

    /// The `kind` string of the body, as it appears on the wire.
    pub fn kind(&self) -> &'static str {
        self.body.kind()
    }
}

/// Explain why a record that failed typed parsing failed, when the reason is its `schema` or its `kind`.
fn classify(line: &str) -> Option<ParseError> {
    let value: serde_json::Value = serde_json::from_str(line).ok()?;
    let object = value.as_object()?;
    let schema = object.get("schema")?.as_str()?;
    if schema != SCHEMA_VERSION {
        return Some(ParseError::UnsupportedSchema(schema.to_owned()));
    }
    let kind = object.get("kind")?.as_str()?;
    (!KINDS.contains(&kind)).then(|| ParseError::UnknownKind(kind.to_owned()))
}

/// The JSON Schema (draft 2020-12) of `chimera.event/1`, generated from these types. It is committed as
/// `schemas/chimera.event.v1.schema.json`. PROVISIONAL.
///
/// Optional fields are modelled as absent, never `null`, matching the encoding rules.
pub fn json_schema() -> serde_json::Value {
    let mut schema = schemars::schema_for!(Event);
    schema.insert("$id".into(), JSON_SCHEMA_ID.into());
    let mut value: serde_json::Value = schema.into();
    strip_null(&mut value);
    value
}

/// Remove the `null` alternatives schemars adds for `Option` fields: this encoding omits empty optional fields.
fn strip_null(value: &mut serde_json::Value) {
    use serde_json::Value;
    let Value::Object(map) = value else {
        if let Value::Array(items) = value {
            items.iter_mut().for_each(strip_null);
        }
        return;
    };
    if let Some(Value::Array(types)) = map.get_mut("type") {
        types.retain(|t| t != "null");
        if let [only] = types.as_slice() {
            let only = only.clone();
            map.insert("type".into(), only);
        }
    }
    if let Some(Value::Array(alts)) = map.get("anyOf") {
        let is_null = |v: &Value| v.get("type").is_some_and(|t| t == "null");
        if alts.len() == 2 && alts.iter().any(is_null) {
            let keep = alts.iter().find(|v| !is_null(v)).cloned();
            map.remove("anyOf");
            if let Some(Value::Object(inner)) = keep {
                for (k, v) in inner {
                    map.entry(k).or_insert(v);
                }
            }
        }
    }
    map.values_mut().for_each(strip_null);
}

/// Kind-specific part of an event. Serialised as `"kind": "...", "data": { ... }` beside the envelope fields.
///
/// PROVISIONAL: draft `chimera.event/1`, pending agreement with the SIEM side.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "kind", content = "data")]
pub enum EventBody {
    /// A connection was accepted and a session started.
    #[serde(rename = "session.start")]
    SessionStart(SessionStart),
    /// A connection was refused because a limit was reached. No data was exchanged.
    #[serde(rename = "session.rejected")]
    SessionRejected(SessionRejected),
    /// The peer submitted credentials. Decoys never let authentication succeed.
    #[serde(rename = "auth.attempt")]
    AuthAttempt(AuthAttempt),
    /// A session ended. Carries the session summary.
    #[serde(rename = "session.end")]
    SessionEnd(SessionEnd),
    /// One HTTP request received by an HTTP decoy, and the status it was answered with.
    #[serde(rename = "http.request")]
    HttpRequest(HttpRequest),
}

impl EventBody {
    pub fn kind(&self) -> &'static str {
        match self {
            Self::SessionStart(_) => "session.start",
            Self::SessionRejected(_) => "session.rejected",
            Self::AuthAttempt(_) => "auth.attempt",
            Self::SessionEnd(_) => "session.end",
            Self::HttpRequest(_) => "http.request",
        }
    }
}

/// PROVISIONAL: draft `chimera.event/1`, pending agreement with the SIEM side.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum Transport {
    Tcp,
}

/// PROVISIONAL: draft `chimera.event/1`, pending agreement with the SIEM side.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct SessionStart {
    pub transport: Transport,
}

/// PROVISIONAL: draft `chimera.event/1`, pending agreement with the SIEM side.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum RejectReason {
    /// The sensor-wide concurrent session limit was reached.
    GlobalLimit,
    /// The per-source-address concurrent session limit was reached.
    PerSourceLimit,
}

/// PROVISIONAL: draft `chimera.event/1`, pending agreement with the SIEM side.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct SessionRejected {
    pub reason: RejectReason,
    /// Rejections of the same source that were not reported individually since its previous `session.rejected`
    /// event (the sensor reports at most one per source per minute). Omitted when 0.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub suppressed: u64,
}

/// Attacker-supplied text, stored as data.
///
/// `text` is the input decoded as UTF-8 with invalid sequences replaced (U+FFFD). When the input was not valid UTF-8,
/// `raw_b64` holds the exact bytes, base64-encoded (standard alphabet, padded). `truncated` is set when the input
/// exceeded the decoy's limit and only a prefix was kept.
///
/// PROVISIONAL: draft `chimera.event/1`, pending agreement with the SIEM side.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct CapturedText {
    pub text: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(regex(pattern = r"^[A-Za-z0-9+/]*={0,2}$"))]
    pub raw_b64: Option<String>,
    #[serde(default, skip_serializing_if = "is_false")]
    pub truncated: bool,
}

/// How a password was recorded, chosen by sensor configuration.
///
/// Approved model (#24): `hmac_sha256` is the default, `none` is supported and `plain` needs an explicit operator
/// opt-in. The sensor-side capture (key management, defaults, opt-in) is implemented in #24; until then the sensor
/// cannot produce `hmac_sha256`. `sha256` (unkeyed) is deprecated and kept only so existing records stay readable.
///
/// PROVISIONAL: draft `chimera.event/1`, pending agreement with the SIEM side.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum PasswordMode {
    /// Only HMAC-SHA256 of the bytes kept, under a per-deployment key, plus the length (approved default, #24).
    HmacSha256,
    /// Nothing but the length. Earlier builds wrote this as `omit`, which is still accepted when reading.
    #[serde(rename = "none", alias = "omit")]
    LengthOnly,
    /// The password is stored as [`CapturedText`]. Explicit operator opt-in only (#24).
    Plain,
    /// Deprecated: only the unkeyed SHA-256 of the bytes kept. Readable for existing records; do not produce it.
    Sha256,
}

/// PROVISIONAL: draft `chimera.event/1`, pending agreement with the SIEM side.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[schemars(extend("allOf" = [
    {
        "if": {"properties": {"mode": {"const": "hmac_sha256"}}},
        "then": {"required": ["hmac_sha256", "key_id"], "not": {"anyOf": [{"required": ["value"]}, {"required": ["sha256"]}]}}
    },
    {
        "if": {"properties": {"mode": {"const": "none"}}},
        "then": {"not": {"anyOf": [{"required": ["value"]}, {"required": ["sha256"]}, {"required": ["hmac_sha256"]}]}}
    },
    {
        "if": {"properties": {"mode": {"const": "plain"}}},
        "then": {"required": ["value"], "not": {"anyOf": [{"required": ["sha256"]}, {"required": ["hmac_sha256"]}]}}
    },
    {
        "if": {"properties": {"mode": {"const": "sha256"}}},
        "then": {"required": ["sha256"], "not": {"anyOf": [{"required": ["value"]}, {"required": ["hmac_sha256"]}]}}
    }
]))]
pub struct PasswordCapture {
    pub mode: PasswordMode,
    /// Length in bytes of the password as received (before any truncation).
    pub length: u64,
    /// Present only when `mode` is `plain`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub value: Option<CapturedText>,
    /// Lowercase hex HMAC-SHA256 of the bytes kept, keyed with the per-deployment key; present only when `mode` is
    /// `hmac_sha256`. Equal values mean the same password only when `key_id` is also equal.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(regex(pattern = r"^[0-9a-f]{64}$"))]
    pub hmac_sha256: Option<String>,
    /// Identifier of the per-deployment HMAC key (an operator-chosen label, never key material); present only when
    /// `mode` is `hmac_sha256`. Changes when the key is rotated.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(length(min = 1, max = 128), regex(pattern = r"^[A-Za-z0-9._:-]+$"))]
    pub key_id: Option<String>,
    /// Deprecated. Lowercase hex unkeyed SHA-256 of the bytes kept; present only when `mode` is `sha256`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(regex(pattern = r"^[0-9a-f]{64}$"))]
    pub sha256: Option<String>,
}

/// PROVISIONAL: draft `chimera.event/1`, pending agreement with the SIEM side.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct AuthAttempt {
    /// 1-based attempt number within the session.
    #[schemars(range(min = 1))]
    pub attempt: u32,
    /// Authentication mechanism: `telnet_login`, `http_form` or `http_basic`. New values are additive.
    pub method: String,
    pub username: CapturedText,
    pub password: PasswordCapture,
    /// Always `false`: decoys never grant access. Kept explicit so consumers do not have to assume it.
    #[schemars(extend("const" = false))]
    pub success: bool,
}

/// PROVISIONAL: draft `chimera.event/1`, pending agreement with the SIEM side.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum EndReason {
    ClientClosed,
    IdleTimeout,
    SessionTimeout,
    MaxAttempts,
    ByteLimit,
    SensorShutdown,
    IoError,
    /// The peer sent something the decoy could not parse as its protocol (HTTP).
    ProtocolError,
    /// The per-connection request limit was reached (HTTP keep-alive).
    MaxRequests,
}

/// A bounded prefix of the raw bytes the peer sent, protocol framing included.
///
/// PROVISIONAL: draft `chimera.event/1`, pending agreement with the SIEM side.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct RawCapture {
    /// Base64 (standard alphabet, padded) of the first `captured_bytes` bytes received. Empty unless the password
    /// mode is `plain`, because raw input contains the passwords.
    #[schemars(regex(pattern = r"^[A-Za-z0-9+/]*={0,2}$"))]
    pub b64: String,
    pub captured_bytes: u64,
    /// Total bytes received in the session.
    pub total_bytes: u64,
    /// Lowercase hex SHA-256 over all `total_bytes` bytes, so identical payloads can be grouped even when truncated.
    #[schemars(regex(pattern = r"^[0-9a-f]{64}$"))]
    pub sha256: String,
}

/// A Telnet option negotiation the peer sent (RFC 854/855).
///
/// PROVISIONAL: draft `chimera.event/1`, pending agreement with the SIEM side.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
pub struct TelnetOption {
    /// `will`, `wont`, `do`, `dont` or `sb` (subnegotiation).
    pub command: TelnetCommand,
    /// Option code (for example 24 = terminal type, 31 = window size).
    pub option: u8,
}

/// PROVISIONAL: draft `chimera.event/1`, pending agreement with the SIEM side.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "lowercase")]
pub enum TelnetCommand {
    Will,
    Wont,
    Do,
    Dont,
    Sb,
}

/// Protocol fingerprint of a Telnet client: the negotiations it sent, in order.
///
/// PROVISIONAL: draft `chimera.event/1`, pending agreement with the SIEM side.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct TelnetFingerprint {
    /// At most 64 entries.
    #[schemars(length(max = 64))]
    pub options: Vec<TelnetOption>,
    /// Set when the client sent more negotiations than the decoy records.
    #[serde(default, skip_serializing_if = "is_false")]
    pub options_truncated: bool,
}

/// PROVISIONAL: draft `chimera.event/1`, pending agreement with the SIEM side.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct SessionEnd {
    pub reason: EndReason,
    pub duration_ms: u64,
    pub bytes_in: u64,
    pub bytes_out: u64,
    pub auth_attempts: u32,
    pub raw_input: RawCapture,
    /// Present for Telnet sessions.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub telnet: Option<TelnetFingerprint>,
    /// Present for HTTP sessions.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub http: Option<HttpSummary>,
}

/// HTTP part of a session summary.
/// PROVISIONAL: draft `chimera.event/1`, pending agreement with the SIEM side.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct HttpSummary {
    /// Complete requests answered in the session.
    pub requests: u32,
}

/// One request header, as received (name case preserved).
/// PROVISIONAL: draft `chimera.event/1`, pending agreement with the SIEM side.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct HttpHeader {
    pub name: CapturedText,
    pub value: CapturedText,
    /// Set when the value was withheld because it carries credentials (the `Authorization` header when passwords
    /// are not stored in the clear). `value.text` is then empty.
    #[serde(default, skip_serializing_if = "is_false")]
    pub redacted: bool,
}

/// A bounded prefix of a request body.
/// PROVISIONAL: draft `chimera.event/1`, pending agreement with the SIEM side.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct HttpBody {
    /// The `Content-Length` the client declared.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub declared_length: Option<u64>,
    /// Base64 (standard alphabet, padded) of the bytes captured.
    #[schemars(regex(pattern = r"^[A-Za-z0-9+/]*={0,2}$"))]
    pub b64: String,
    pub captured_bytes: u64,
    /// Lowercase hex SHA-256 of the captured bytes; empty when `redacted`.
    #[schemars(regex(pattern = r"^([0-9a-f]{64})?$"))]
    pub sha256: String,
    /// The body was longer than the decoy captures.
    #[serde(default, skip_serializing_if = "is_false")]
    pub truncated: bool,
    /// The body was withheld because it carried a password that is not stored in the clear. `b64` is then empty.
    #[serde(default, skip_serializing_if = "is_false")]
    pub redacted: bool,
}

/// One HTTP request received by an HTTP decoy (`http.request`).
/// PROVISIONAL: draft `chimera.event/1`, pending agreement with the SIEM side.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct HttpRequest {
    /// 1-based request number within the session.
    #[schemars(range(min = 1))]
    pub request: u32,
    pub method: CapturedText,
    /// Request target as sent (path and query), not decoded.
    pub target: CapturedText,
    pub version: CapturedText,
    pub headers: Vec<HttpHeader>,
    /// Set when the client sent more headers than the decoy records.
    #[serde(default, skip_serializing_if = "is_false")]
    pub headers_truncated: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub body: Option<HttpBody>,
    /// HTTP status the decoy answered with.
    #[schemars(range(min = 100, max = 599))]
    pub status: u16,
}

fn is_false(b: &bool) -> bool {
    !*b
}

fn is_zero(n: &u64) -> bool {
    *n == 0
}

fn ts_ser<S: Serializer>(ts: &DateTime<Utc>, s: S) -> Result<S::Ok, S::Error> {
    s.serialize_str(&ts.to_rfc3339_opts(SecondsFormat::Millis, true))
}

fn ts_de<'de, D: Deserializer<'de>>(d: D) -> Result<DateTime<Utc>, D::Error> {
    let text = Cow::<str>::deserialize(d)?;
    DateTime::parse_from_rfc3339(&text)
        .map(|t| t.with_timezone(&Utc))
        .map_err(serde::de::Error::custom)
}

fn ts_schema(_: &mut SchemaGenerator) -> Schema {
    schema!({
        "type": "string",
        "format": "date-time",
        "pattern": r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d{1,9})?Z$",
        "description": "RFC 3339 timestamp in UTC (`Z`); producers write millisecond precision"
    })
}

fn ip_schema(_: &mut SchemaGenerator) -> Schema {
    schema!({
        "type": "string",
        "anyOf": [{"format": "ipv4"}, {"format": "ipv6"}]
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, Ipv6Addr};

    fn sensor() -> SensorInfo {
        SensorInfo {
            sensor_id: "test-sensor".into(),
            display_name: None,
            deployment_id: "test".into(),
            environment: Environment::Lab,
            decoy: "telnet".into(),
            profile: "generic-router".into(),
            software: "chimera-sensor 0.0.0".into(),
        }
    }

    fn endpoint(last: u8, port: u16) -> Endpoint {
        // RFC 5737 documentation range.
        Endpoint {
            ip: IpAddr::V4(Ipv4Addr::new(203, 0, 113, last)),
            port,
        }
    }

    fn auth_event() -> Event {
        Event::new(
            sensor(),
            Uuid::now_v7(),
            1,
            endpoint(7, 51234),
            endpoint(1, 2323),
            EventBody::AuthAttempt(AuthAttempt {
                attempt: 1,
                method: "telnet_login".into(),
                username: CapturedText {
                    text: "root".into(),
                    raw_b64: None,
                    truncated: false,
                },
                password: PasswordCapture {
                    mode: PasswordMode::Plain,
                    length: 5,
                    value: Some(CapturedText {
                        text: "admin".into(),
                        raw_b64: None,
                        truncated: false,
                    }),
                    hmac_sha256: None,
                    key_id: None,
                    sha256: None,
                },
                success: false,
            }),
        )
    }

    #[test]
    fn envelope_and_body_serialise_flat() {
        let event = auth_event();
        let v: serde_json::Value = serde_json::to_value(&event).unwrap();
        assert_eq!(v["schema"], SCHEMA);
        assert_eq!(v["kind"], "auth.attempt");
        assert_eq!(v["data"]["username"]["text"], "root");
        assert_eq!(v["data"]["password"]["mode"], "plain");
        assert_eq!(v["data"]["success"], false);
        assert_eq!(v["src"]["ip"], "203.0.113.7");
        assert_eq!(v["sensor"]["environment"], "lab");
        // Optional fields that are empty are left out rather than serialised as null/false.
        assert!(v["data"]["username"].get("raw_b64").is_none());
        assert!(v["data"]["username"].get("truncated").is_none());
    }

    #[test]
    fn round_trips_through_json() {
        let event = auth_event();
        let line = serde_json::to_string(&event).unwrap();
        assert!(!line.contains('\n'));
        let back: Event = serde_json::from_str(&line).unwrap();
        assert_eq!(back, event);
        assert!(back.is_supported());
        assert_eq!(back.kind(), "auth.attempt");
    }

    #[test]
    fn unknown_schema_is_not_supported() {
        let mut event = auth_event();
        event.schema = "chimera.event/2".into();
        assert!(!event.is_supported());
    }

    #[test]
    fn mapped_ipv6_is_reported_as_ipv4() {
        let mapped = Ipv4Addr::new(198, 51, 100, 9).to_ipv6_mapped();
        let ep = Endpoint::from(SocketAddr::new(IpAddr::V6(mapped), 23));
        assert_eq!(ep.ip, IpAddr::V4(Ipv4Addr::new(198, 51, 100, 9)));
        let v6 = Endpoint::from(SocketAddr::new(
            IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1)),
            23,
        ));
        assert_eq!(v6.ip.to_string(), "2001:db8::1");
    }

    #[test]
    fn session_end_round_trips() {
        let event = Event::new(
            sensor(),
            Uuid::now_v7(),
            3,
            endpoint(7, 51234),
            endpoint(1, 2323),
            EventBody::SessionEnd(SessionEnd {
                reason: EndReason::MaxAttempts,
                duration_ms: 1500,
                bytes_in: 30,
                bytes_out: 90,
                auth_attempts: 3,
                raw_input: RawCapture {
                    b64: "cm9vdA0K".into(),
                    captured_bytes: 6,
                    total_bytes: 30,
                    sha256: "00".repeat(32),
                },
                telnet: Some(TelnetFingerprint {
                    options: vec![TelnetOption {
                        command: TelnetCommand::Will,
                        option: 31,
                    }],
                    options_truncated: false,
                }),
                http: None,
            }),
        );
        let line = serde_json::to_string(&event).unwrap();
        let back: Event = serde_json::from_str(&line).unwrap();
        assert_eq!(back, event);
        let v: serde_json::Value = serde_json::from_str(&line).unwrap();
        assert_eq!(v["data"]["reason"], "max_attempts");
        assert_eq!(v["data"]["telnet"]["options"][0]["command"], "will");
    }
}
