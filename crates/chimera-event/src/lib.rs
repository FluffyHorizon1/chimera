//! Chimera event schema, version 1.
//!
//! **PROVISIONAL.** Every type and field in this crate is provisional until the format is agreed with the
//! SecureSeaHorse SIEM side (see `docs/DESIGN.md` §5 and `docs/EVENT_SCHEMA.md`). Until then fields may still be
//! renamed or removed within `chimera.event/1`; after agreement the compatibility rule below applies strictly.
//!
//! Every record a Chimera decoy emits is an [`Event`]: a common envelope (identity, time, provenance, endpoints) plus a
//! kind-specific body. Events serialise to one JSON object per line (JSON Lines). The wire format is specified in
//! `docs/EVENT_SCHEMA.md`; keep the two in step.
//!
//! Compatibility rule: adding an optional field keeps [`SCHEMA_VERSION`]; removing or renaming a field, or changing
//! its meaning, bumps the version. Consumers must reject records whose `schema` they do not recognise
//! ([`Event::is_supported`], [`Event::from_json`]).
//!
//! Forward-compatibility policy: readers are *tolerant of unknown fields* (they are ignored, not rejected), so that a
//! producer adding an optional field does not break older consumers on the same major version. `deny_unknown_fields`
//! is deliberately not used (it is also incompatible with the flattened body). An unknown `kind`, a missing required
//! field, a malformed value or an unsupported `schema` is rejected.
//!
//! Captured attacker input is carried only as inert data ([`CapturedText`], [`RawCapture`]). Nothing in this crate,
//! or anything that consumes it, may interpret that data as instructions.

use std::net::{IpAddr, SocketAddr};

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

/// Identifier and major version of the event schema, carried in every record's `schema` field. PROVISIONAL.
pub const SCHEMA_VERSION: &str = "chimera.event/1";

/// Alias of [`SCHEMA_VERSION`], kept for existing callers.
pub const SCHEMA: &str = SCHEMA_VERSION;

/// Why a JSON record could not be read as a supported [`Event`].
#[derive(Debug)]
pub enum ParseError {
    /// Not valid JSON, or not a valid `chimera.event/1` record (missing field, bad value, unknown `kind`).
    Invalid(serde_json::Error),
    /// Well-formed, but the `schema` is not [`SCHEMA_VERSION`].
    UnsupportedSchema(String),
}

impl std::fmt::Display for ParseError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Invalid(e) => write!(f, "invalid event record: {e}"),
            Self::UnsupportedSchema(s) => write!(
                f,
                "unsupported event schema {s:?}, expected {SCHEMA_VERSION:?}"
            ),
        }
    }
}

impl std::error::Error for ParseError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Invalid(e) => Some(e),
            Self::UnsupportedSchema(_) => None,
        }
    }
}

/// Where an event was produced. Only `production` events are eligible as training data; `lab` covers development,
/// tests, CI and demonstrations, so that synthetic traffic can never be mistaken for real attacker behaviour.
///
/// PROVISIONAL: draft `chimera.event/1`, pending agreement with the SIEM side.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Environment {
    #[default]
    Lab,
    Production,
}

/// Provenance: which sensor, deployment, decoy and software version produced the event.
///
/// PROVISIONAL: draft `chimera.event/1`, pending agreement with the SIEM side.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SensorInfo {
    /// Stable identifier of the sensor host (operator-assigned).
    pub sensor_id: String,
    /// Client or deployment the sensor belongs to (operator-assigned).
    pub deployment_id: String,
    pub environment: Environment,
    /// Decoy type, for example `telnet`.
    pub decoy: String,
    /// Persona the decoy presents, for example `generic-router`.
    pub profile: String,
    /// Software name and version, for example `chimera-sensor 0.1.0`.
    pub software: String,
}

/// One end of a connection.
///
/// PROVISIONAL: draft `chimera.event/1`, pending agreement with the SIEM side.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct Endpoint {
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
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Event {
    /// Always [`SCHEMA_VERSION`] for events produced by this version.
    pub schema: String,
    /// Unique, time-ordered (UUIDv7) identifier of this event.
    pub event_id: Uuid,
    /// When the sensor observed the event (UTC).
    pub ts: DateTime<Utc>,
    pub sensor: SensorInfo,
    /// Groups all events of one connection (UUIDv7).
    pub session_id: Uuid,
    /// Position of this event within its session, starting at 0.
    pub seq: u32,
    /// The remote peer (the attacker, as seen by the sensor).
    pub src: Endpoint,
    /// The decoy's local address.
    pub dst: Endpoint,
    #[serde(flatten)]
    pub body: EventBody,
}

impl Event {
    /// Build an event stamped with the current time and a fresh identifier.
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
            ts: Utc::now(),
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
    /// Unknown fields are ignored (see the crate-level forward-compatibility policy); anything else that does not fit
    /// the schema, and any `schema` other than [`SCHEMA_VERSION`], is an error.
    pub fn from_json(line: &str) -> Result<Self, ParseError> {
        let event: Self = serde_json::from_str(line).map_err(ParseError::Invalid)?;
        if event.is_supported() {
            Ok(event)
        } else {
            Err(ParseError::UnsupportedSchema(event.schema))
        }
    }

    /// The `kind` string of the body, as it appears on the wire.
    pub fn kind(&self) -> &'static str {
        self.body.kind()
    }
}

/// Kind-specific part of an event. Serialised as `"kind": "...", "data": { ... }` beside the envelope fields.
///
/// PROVISIONAL: draft `chimera.event/1`, pending agreement with the SIEM side.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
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
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Transport {
    Tcp,
}

/// PROVISIONAL: draft `chimera.event/1`, pending agreement with the SIEM side.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionStart {
    pub transport: Transport,
}

/// PROVISIONAL: draft `chimera.event/1`, pending agreement with the SIEM side.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RejectReason {
    /// The sensor-wide concurrent session limit was reached.
    GlobalLimit,
    /// The per-source-address concurrent session limit was reached.
    PerSourceLimit,
}

/// PROVISIONAL: draft `chimera.event/1`, pending agreement with the SIEM side.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionRejected {
    pub reason: RejectReason,
    /// Rejections of the same source that were not reported individually since its previous `session.rejected`
    /// event (the sensor reports at most one per source per minute).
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
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CapturedText {
    pub text: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub raw_b64: Option<String>,
    #[serde(default, skip_serializing_if = "is_false")]
    pub truncated: bool,
}

/// How a password was recorded, chosen by sensor configuration.
///
/// PROVISIONAL: draft `chimera.event/1`, pending agreement with the SIEM side.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum PasswordMode {
    /// The password is stored as [`CapturedText`].
    #[default]
    Plain,
    /// Only the SHA-256 of the exact bytes is stored.
    Sha256,
    /// Nothing but the length is stored.
    Omit,
}

/// PROVISIONAL: draft `chimera.event/1`, pending agreement with the SIEM side.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PasswordCapture {
    pub mode: PasswordMode,
    /// Length in bytes of the password as received (before any truncation).
    pub length: u64,
    /// Present when `mode` is `plain`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub value: Option<CapturedText>,
    /// Lowercase hex SHA-256 of the bytes kept; present when `mode` is `sha256`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sha256: Option<String>,
}

/// PROVISIONAL: draft `chimera.event/1`, pending agreement with the SIEM side.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuthAttempt {
    /// 1-based attempt number within the session.
    pub attempt: u32,
    /// Authentication mechanism, for example `telnet_login`.
    pub method: String,
    pub username: CapturedText,
    pub password: PasswordCapture,
    /// Always `false`: decoys never grant access. Kept explicit so consumers do not have to assume it.
    pub success: bool,
}

/// PROVISIONAL: draft `chimera.event/1`, pending agreement with the SIEM side.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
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
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RawCapture {
    /// Base64 (standard alphabet, padded) of the first `captured_bytes` bytes received.
    pub b64: String,
    pub captured_bytes: u64,
    /// Total bytes received in the session.
    pub total_bytes: u64,
    /// Lowercase hex SHA-256 over all `total_bytes` bytes, so identical payloads can be grouped even when truncated.
    pub sha256: String,
}

/// A Telnet option negotiation the peer sent (RFC 854/855).
///
/// PROVISIONAL: draft `chimera.event/1`, pending agreement with the SIEM side.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct TelnetOption {
    /// `will`, `wont`, `do`, `dont` or `sb` (subnegotiation).
    pub command: TelnetCommand,
    /// Option code (for example 24 = terminal type, 31 = window size).
    pub option: u8,
}

/// PROVISIONAL: draft `chimera.event/1`, pending agreement with the SIEM side.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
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
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TelnetFingerprint {
    pub options: Vec<TelnetOption>,
    /// Set when the client sent more negotiations than the decoy records.
    #[serde(default, skip_serializing_if = "is_false")]
    pub options_truncated: bool,
}

/// PROVISIONAL: draft `chimera.event/1`, pending agreement with the SIEM side.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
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
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct HttpSummary {
    /// Complete requests answered in the session.
    pub requests: u32,
}

/// One request header, as received (name case preserved).
/// PROVISIONAL: draft `chimera.event/1`, pending agreement with the SIEM side.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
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
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HttpBody {
    /// The `Content-Length` the client declared.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub declared_length: Option<u64>,
    /// Base64 (standard alphabet, padded) of the bytes captured.
    pub b64: String,
    pub captured_bytes: u64,
    /// Lowercase hex SHA-256 of the captured bytes.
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
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HttpRequest {
    /// 1-based request number within the session.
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
    pub status: u16,
}

fn is_false(b: &bool) -> bool {
    !*b
}

fn is_zero(n: &u64) -> bool {
    *n == 0
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, Ipv6Addr};

    fn sensor() -> SensorInfo {
        SensorInfo {
            sensor_id: "test-sensor".into(),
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
