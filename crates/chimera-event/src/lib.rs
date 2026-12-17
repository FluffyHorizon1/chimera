//! Chimera event schema, version 1.
//!
//! **Agreed.** The `chimera.event/1` schema was agreed with the SecureSeaHorse SIEM side in #8
//! (<https://github.com/FluffyHorizon1/chimera/issues/8#issuecomment-7260864345>; FluffyHorizon1/SecureSeaHorseSIEM#28), so the compatibility rule below applies strictly. Items added
//! after that review carry their own label (for example the sensor identity model of #13, pending #75).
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

use schemars::{JsonSchema, Schema, SchemaGenerator, json_schema as schema};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use uuid::Uuid;

/// Identifier and major version of the event schema, carried in every record's `schema` field (agreed in #8).
pub const SCHEMA_VERSION: &str = "chimera.event/1";

/// Alias of [`SCHEMA_VERSION`], kept for existing callers.
pub const SCHEMA: &str = SCHEMA_VERSION;

/// `$id` of the published JSON Schema (`schemas/chimera.event.v1.schema.json`).
pub const JSON_SCHEMA_ID: &str =
    "https://github.com/FluffyHorizon1/chimera/blob/main/schemas/chimera.event.v1.schema.json";

pub mod fs_perm;
pub mod identity;
pub mod metrics;
pub mod siem_mapping;
pub mod signing;
pub mod timestamp;

/// Every `kind` this crate version understands, in declaration order.
pub const KINDS: &[&str] = &[
    "session.start",
    "session.rejected",
    "auth.attempt",
    "session.end",
    "http.request",
    "sensor.health",
    "sensor.heartbeat",
    "command.attempt",
    "ssh.handshake",
];

/// `sensor.decoy` and `sensor.profile` of a sensor-wide event ([`SensorHealth`], [`SensorHeartbeat`]), which no
/// decoy produced. Reserved: no decoy event may use it (see [`Event::check_envelope`]).
pub const SENSOR_WIDE: &str = "sensor";

/// Field revision of the `sensor.health` counter set ([`SensorHealth`]), agreed with the SIEM (#123): the five
/// `events_dropped_*` counters, each an integer from 1 to 2^32-1, absent when 0, saturating.
pub const SENSOR_HEALTH_FIELD_REV: u32 = 1;

/// Field revision of `sensor.heartbeat` ([`SensorHeartbeat`]), agreed with the SIEM (#27): `data` is a closed object
/// with exactly one member, `interval_secs`, a JSON integer from 300 to 86400. The revision is not on the wire.
pub const SENSOR_HEARTBEAT_FIELD_REV: u32 = 1;

/// Inclusive bounds of `sensor.heartbeat` `data.interval_secs` and of `[health] heartbeat_secs` when the event is on.
pub const MIN_HEARTBEAT_SECS: u32 = 300;
pub const MAX_HEARTBEAT_SECS: u32 = 86_400;

/// SecureSeaHorse agent-protocol message type that carries `chimera.event/1` records to the SIEM
/// (`MSG_DECEPTION`, reserved in FluffyHorizon1/SecureSeaHorseSIEM#28; `0x0C` is the SIEM's `MSG_LOG_BATCH`).
///
/// The SIEM accepts it only on HMAC-verified protocol v2 sessions over its mutual-TLS agent port; servers without a
/// handler log and skip it. Framing, batching and acknowledgement are defined by the ingest contract (#10) and
/// implemented by the shipper (#7, #14), not by this crate; the batch format is agreed with the SIEM side (#10, #75).
pub const MSG_DECEPTION: u8 = 0x0D;

/// Upper bound, in bytes, for one serialised event (one JSON Lines line, without the newline), agreed with the SIEM
/// side in #8 (the SIEM handler enforces it).
///
/// The limit applies to the signed line, signature included. The sensor's spool writer drops (and counts) a
/// signed line over this limit, and the shipper counts and skips any larger record it finds in the spool, so no
/// record over this size is sent. Consumers may reject larger records.
pub const MAX_EVENT_BYTES: usize = 64 * 1024;

/// Maximum length of [`Event::tenant`], in bytes (the length of a DNS label).
pub const TENANT_MAX_LEN: usize = 63;

/// Pattern of [`Event::tenant`]: a lowercase slug of ASCII letters, digits and hyphens, 1 to [`TENANT_MAX_LEN`]
/// characters, starting and ending with a letter or digit.
pub const TENANT_PATTERN: &str = r"^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$";

/// Whether `tenant` matches [`TENANT_PATTERN`]. Producers must only emit tenants for which this is `true`.
pub fn is_valid_tenant(tenant: &str) -> bool {
    let bytes = tenant.as_bytes();
    let edge = |b: &u8| b.is_ascii_lowercase() || b.is_ascii_digit();
    match (bytes.first(), bytes.last()) {
        (Some(first), Some(last)) => {
            bytes.len() <= TENANT_MAX_LEN
                && edge(first)
                && edge(last)
                && bytes.iter().all(|b| edge(b) || *b == b'-')
        }
        _ => false,
    }
}

/// Value of [`Signature::alg`] for Ed25519 (RFC 8032, pure Ed25519, no pre-hash, no context).
pub const SIG_ALG_ED25519: &str = "ed25519";

/// Length of [`Signature::value`]: a 64-byte Ed25519 signature in unpadded base64url is 86 characters.
pub const SIG_VALUE_LEN: usize = 86;

/// The sensor's local JSON Lines spool: file naming, and the shipper's committed cursor. Shared by the spool writer
/// (`chimera-sensor`) and the shipper (`chimera-ship`) so neither depends on the other.
pub mod spool {
    use time::Date;

    /// File-name prefix of a daily spool file.
    pub const FILE_PREFIX: &str = "events-";
    /// File-name suffix of a daily spool file.
    pub const FILE_SUFFIX: &str = ".jsonl";

    /// `events-YYYY-MM-DD.jsonl` for the given UTC date. Names sort in date order.
    pub fn file_name(date: Date) -> String {
        format!(
            "{FILE_PREFIX}{}{FILE_SUFFIX}",
            crate::timestamp::format_date(date)
        )
    }

    /// The UTC date of a spool file name, or `None` if the name does not follow the scheme.
    pub fn parse_file_name(name: &str) -> Option<Date> {
        let date = name.strip_prefix(FILE_PREFIX)?.strip_suffix(FILE_SUFFIX)?;
        crate::timestamp::parse_date(date)
    }

    /// `true` if `name` is exactly the canonical spool file name of its date, so lexical order is date order.
    pub fn is_canonical_file_name(name: &str) -> bool {
        parse_file_name(name).is_some_and(|d| file_name(d) == name)
    }

    /// The shipper's durable cursor (`chimera-ship.state.json` in the shipper's state directory).
    ///
    /// `chimera-ship` writes it atomically (temporary file, fsync, rename) and only after a batch was confirmed, so
    /// it never points past an unshipped record and only moves forward. `chimera-sensor` reads it, read-only, so
    /// that retention keeps every spool file the shipper has not finished with: a file whose name sorts before
    /// [`ShipCursor::position`]'s file is fully shipped; that file and every later one are not.
    pub mod cursor {
        use std::io;
        use std::path::{Path, PathBuf};

        use serde::{Deserialize, Serialize};

        /// File name of the cursor inside the shipper's state directory.
        pub const FILE_NAME: &str = "chimera-ship.state.json";
        /// The only cursor format version this crate reads and writes.
        pub const VERSION: u32 = 1;

        /// Where the next unshipped byte is.
        #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
        pub struct Position {
            /// Spool file name (`events-YYYY-MM-DD.jsonl`), relative to the spool directory.
            pub file: String,
            /// Byte offset of the start of the next unread line.
            pub offset: u64,
        }

        /// The committed cursor.
        #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
        pub struct ShipCursor {
            pub version: u32,
            /// `None` until the first batch: nothing has been shipped, start at the oldest spool file.
            pub position: Option<Position>,
            /// `batch_seq` of the next batch to send.
            pub next_batch_seq: u64,
        }

        impl Default for ShipCursor {
            fn default() -> Self {
                Self {
                    version: VERSION,
                    position: None,
                    next_batch_seq: 0,
                }
            }
        }

        impl ShipCursor {
            /// The oldest spool file that is not fully shipped, or `None` when nothing has been shipped yet (every
            /// file is unshipped).
            pub fn first_unshipped_file(&self) -> Option<&str> {
                self.position.as_ref().map(|p| p.file.as_str())
            }
        }

        /// Path of the cursor file in `state_dir`.
        pub fn path(state_dir: &Path) -> PathBuf {
            state_dir.join(FILE_NAME)
        }

        /// Read the cursor. `Ok(None)` if the file does not exist (the shipper has not committed a batch yet). A
        /// file that is not valid JSON, has an unknown version, or names a position that is not a canonical spool
        /// file is an [`io::ErrorKind::InvalidData`] error: callers must not guess.
        pub fn read(state_dir: &Path) -> io::Result<Option<ShipCursor>> {
            let bytes = match std::fs::read(path(state_dir)) {
                Ok(b) => b,
                Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
                Err(e) => return Err(e),
            };
            let cursor: ShipCursor = serde_json::from_slice(&bytes)
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
            if cursor.version != VERSION {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("unsupported shipper cursor version {}", cursor.version),
                ));
            }
            if let Some(p) = &cursor.position
                && !super::is_canonical_file_name(&p.file)
            {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("shipper cursor names {:?}, not a spool file", p.file),
                ));
            }
            Ok(Some(cursor))
        }

        #[cfg(test)]
        mod tests {
            use super::*;

            #[test]
            fn missing_is_none_and_round_trip() {
                let tmp = tempfile::tempdir().unwrap();
                let d = tmp.path();
                assert!(read(d).unwrap().is_none());
                let c = ShipCursor {
                    position: Some(Position {
                        file: "events-2026-11-28.jsonl".into(),
                        offset: 12,
                    }),
                    next_batch_seq: 3,
                    ..ShipCursor::default()
                };
                std::fs::write(path(d), serde_json::to_vec(&c).unwrap()).unwrap();
                let back = read(d).unwrap().unwrap();
                assert_eq!(back, c);
                assert_eq!(back.first_unshipped_file(), Some("events-2026-11-28.jsonl"));
                for bad in [
                    &b"{not json"[..],
                    br#"{"version":2,"position":null,"next_batch_seq":0}"#,
                    br#"{"version":1,"position":{"file":"../etc/x","offset":0},"next_batch_seq":0}"#,
                ] {
                    std::fs::write(path(d), bad).unwrap();
                    assert_eq!(read(d).unwrap_err().kind(), io::ErrorKind::InvalidData);
                }
            }
        }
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
    /// An older SIEM rejects `sensor.heartbeat` this way (`unknown_kind`), which is why `heartbeat_secs = 0` exists for such a SIEM.
    UnknownKind(String),
    /// A well-formed record whose envelope does not fit its kind ([`Event::check_envelope`]), for example a
    /// `sensor.health` or `sensor.heartbeat` with connection addresses or a decoy event using the reserved
    /// [`SENSOR_WIDE`] name.
    Envelope(EnvelopeError),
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
            Self::Envelope(e) => write!(f, "invalid event envelope: {e}"),
        }
    }
}

impl std::error::Error for ParseError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Invalid(e) => Some(e),
            Self::Envelope(e) => Some(e),
            Self::UnsupportedSchema(_) | Self::UnknownKind(_) => None,
        }
    }
}

/// Why an event's envelope does not fit its kind (#123, #27, agreed with the SIEM). A `sensor.health` or
/// `sensor.heartbeat` is sensor-wide: `src` and `dst` are exactly `0.0.0.0:0`, `sensor.decoy` and `sensor.profile`
/// are exactly [`SENSOR_WIDE`]. Every other kind comes from a decoy and never uses [`SENSOR_WIDE`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EnvelopeError {
    /// A decoy event (any kind but `sensor.health` or `sensor.heartbeat`) with `sensor.decoy` or `sensor.profile`
    /// set to [`SENSOR_WIDE`].
    ReservedDecoyName,
    /// A sensor-wide event whose `sensor.decoy` or `sensor.profile` is not [`SENSOR_WIDE`].
    HealthWithDecoyProvenance,
    /// A sensor-wide event whose `src` or `dst` is not `0.0.0.0:0`.
    HealthWithAddress,
    /// A `sensor.health` with no counter.
    EmptyHealth,
    /// A `sensor.heartbeat` whose `interval_secs` is outside 300..=86400.
    InvalidHeartbeat,
    /// A `command.attempt` outside the agreed rev 1 bounds (#103).
    InvalidCommand(&'static str),
    /// An `ssh.handshake`, the `ssh` member of a `session.end` or an SSH `auth.attempt` outside the agreed rules
    /// (#22).
    InvalidSsh(&'static str),
}

impl std::fmt::Display for EnvelopeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::ReservedDecoyName => {
                "sensor.decoy and sensor.profile \"sensor\" are reserved for sensor.health and sensor.heartbeat"
            }
            Self::HealthWithDecoyProvenance => {
                "sensor.health and sensor.heartbeat must have sensor.decoy and sensor.profile \"sensor\""
            }
            Self::HealthWithAddress => "sensor.health and sensor.heartbeat must have src and dst 0.0.0.0:0",
            Self::EmptyHealth => "sensor.health must carry at least one counter",
            Self::InvalidHeartbeat => "sensor.heartbeat interval_secs must be 300..=86400",
            Self::InvalidCommand(why) => return write!(f, "command.attempt: {why}"),
            Self::InvalidSsh(why) => return write!(f, "ssh: {why}"),
        })
    }
}

impl std::error::Error for EnvelopeError {}

/// Where an event was produced. Only `production` events are eligible as training data; `lab` covers development,
/// tests, CI and demonstrations, so that synthetic traffic can never be mistaken for real attacker behaviour. The SIEM
/// must not raise production alerts for `lab` events.
///
/// Part of `chimera.event/1` as agreed with the SIEM side in #8. A finer split of `production`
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
/// Part of `chimera.event/1` as agreed with the SIEM side in #8.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct SensorInfo {
    /// Stable identifier of the sensor (#13): a random version 4 UUID in canonical lowercase hyphenated form, which
    /// `chimera-sensor` generates on first run and persists. The SIEM keys the sensor on it (with `tenant`), maps
    /// its `device_id` to it at enrolment (never derived from hostname or IP address) and rejects anything that is
    /// not a lowercase hyphenated v4 UUID (agreed in #75).
    #[schemars(
        length(min = 36, max = 36),
        regex(pattern = r"^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$")
    )]
    pub sensor_id: String,
    /// Operator-set, human-readable name of the sensor (#13, `[sensor] name`). Display only: never use it as a key;
    /// the SIEM treats it as an untrusted label (#75). `chimera-sensor` sends it in every event (1-64 characters of
    /// ASCII letters, digits, space and `._-:/#()`); it is optional in the schema because earlier builds omit it.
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
/// Part of `chimera.event/1` as agreed with the SIEM side in #8.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
pub struct Endpoint {
    /// IPv4 or IPv6 address (IPv4-mapped IPv6 is reported as IPv4).
    #[schemars(schema_with = "ip_schema")]
    pub ip: IpAddr,
    pub port: u16,
}

impl Endpoint {
    /// `0.0.0.0:0`: `src` and `dst` of a sensor-wide event, which involves no connection.
    pub const UNSPECIFIED: Self = Self {
        ip: IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED),
        port: 0,
    };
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
/// Part of `chimera.event/1` as agreed with the SIEM side in #8.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[schemars(
    title = "chimera.event/1",
    description = "One Chimera decoy event (chimera.event/1, agreed with the SIEM side in #8).",
    extend("allOf" = [{
        "if": {
            "properties": {"sensor": {"properties": {"environment": {"const": "production"}}, "required": ["environment"]}},
            "required": ["sensor"]
        },
        "then": {"required": ["sig"]}
    }, {
        "if": {"properties": {"kind": {"enum": ["sensor.health", "sensor.heartbeat"]}}, "required": ["kind"]},
        "then": {"properties": {
            "src": {"properties": {"ip": {"const": "0.0.0.0"}, "port": {"const": 0}}},
            "dst": {"properties": {"ip": {"const": "0.0.0.0"}, "port": {"const": 0}}},
            "sensor": {"properties": {"decoy": {"const": "sensor"}, "profile": {"const": "sensor"}}}
        }},
        "else": {"properties": {
            "sensor": {"properties": {"decoy": {"not": {"const": "sensor"}}, "profile": {"not": {"const": "sensor"}}}}
        }}
    }])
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
    pub ts: timestamp::Timestamp,
    /// SIEM tenant the event belongs to (operator-assigned). Required. A lowercase slug: see [`TENANT_PATTERN`] and
    /// [`is_valid_tenant`].
    #[schemars(
        length(min = 1, max = 63),
        regex(pattern = r"^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$")
    )]
    pub tenant: String,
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
    /// Per-event, per-sensor signature ([`Signature`]). Required for `production` events before production ingest
    /// (the JSON Schema enforces this); optional for `lab` events. `chimera-sensor` signs every event (#57, see
    /// [`signing`]).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sig: Option<Signature>,
}

impl Event {
    /// Build an unsigned decoy event stamped with the current time (millisecond precision) and a fresh identifier.
    ///
    /// Decoy events only: a [`EventBody::SensorHealth`] or [`EventBody::SensorHeartbeat`] body is refused (build
    /// them with [`Event::sensor_health`] or [`Event::sensor_heartbeat`]), as is a `sensor.decoy` or `sensor.profile`
    /// of [`SENSOR_WIDE`] ([`Event::check_envelope`]).
    pub fn new(
        tenant: String,
        sensor: SensorInfo,
        session_id: Uuid,
        seq: u32,
        src: Endpoint,
        dst: Endpoint,
        body: EventBody,
    ) -> Result<Self, EnvelopeError> {
        if matches!(
            body,
            EventBody::SensorHealth(_) | EventBody::SensorHeartbeat(_)
        ) {
            return Err(EnvelopeError::HealthWithDecoyProvenance);
        }
        let event = Self::build(tenant, sensor, session_id, seq, src, dst, body);
        event.check_envelope()?;
        Ok(event)
    }

    /// Build an unsigned sensor-wide `sensor.health` event (#123): `src` and `dst` are `0.0.0.0:0` and
    /// `sensor.decoy` and `sensor.profile` are [`SENSOR_WIDE`], whatever `sensor` held. `session_id` identifies the
    /// sensor run and `seq` counts its reports from 0. A report without any counter is refused.
    pub fn sensor_health(
        tenant: String,
        mut sensor: SensorInfo,
        session_id: Uuid,
        seq: u32,
        body: SensorHealth,
    ) -> Result<Self, EnvelopeError> {
        SENSOR_WIDE.clone_into(&mut sensor.decoy);
        SENSOR_WIDE.clone_into(&mut sensor.profile);
        let event = Self::build(
            tenant,
            sensor,
            session_id,
            seq,
            Endpoint::UNSPECIFIED,
            Endpoint::UNSPECIFIED,
            EventBody::SensorHealth(body),
        );
        event.check_envelope()?;
        Ok(event)
    }

    /// Build an unsigned sensor-wide `sensor.heartbeat` event (#27, agreed with the SIEM): `src` and `dst` are
    /// `0.0.0.0:0` and `sensor.decoy` and `sensor.profile` are [`SENSOR_WIDE`], whatever `sensor` held.
    /// `session_id` identifies the sensor run and `seq` counts its heartbeats from 0. `interval_secs` must be
    /// [`MIN_HEARTBEAT_SECS`]..=[`MAX_HEARTBEAT_SECS`].
    pub fn sensor_heartbeat(
        tenant: String,
        mut sensor: SensorInfo,
        session_id: Uuid,
        seq: u32,
        interval_secs: u32,
    ) -> Result<Self, EnvelopeError> {
        SENSOR_WIDE.clone_into(&mut sensor.decoy);
        SENSOR_WIDE.clone_into(&mut sensor.profile);
        let event = Self::build(
            tenant,
            sensor,
            session_id,
            seq,
            Endpoint::UNSPECIFIED,
            Endpoint::UNSPECIFIED,
            EventBody::SensorHeartbeat(SensorHeartbeat { interval_secs }),
        );
        event.check_envelope()?;
        Ok(event)
    }

    /// Check that the envelope fits the kind (agreed with the SIEM in #123). [`Event::from_json`] applies it, so a
    /// record that fails it is never accepted.
    pub fn check_envelope(&self) -> Result<(), EnvelopeError> {
        let wide = |s: &str| s == SENSOR_WIDE;
        match &self.body {
            EventBody::SensorHealth(health) => {
                if !wide(&self.sensor.decoy) || !wide(&self.sensor.profile) {
                    Err(EnvelopeError::HealthWithDecoyProvenance)
                } else if self.src != Endpoint::UNSPECIFIED || self.dst != Endpoint::UNSPECIFIED {
                    Err(EnvelopeError::HealthWithAddress)
                } else if health.is_empty() {
                    Err(EnvelopeError::EmptyHealth)
                } else {
                    Ok(())
                }
            }
            EventBody::SensorHeartbeat(beat) => {
                if !wide(&self.sensor.decoy) || !wide(&self.sensor.profile) {
                    Err(EnvelopeError::HealthWithDecoyProvenance)
                } else if self.src != Endpoint::UNSPECIFIED || self.dst != Endpoint::UNSPECIFIED {
                    Err(EnvelopeError::HealthWithAddress)
                } else {
                    beat.check()
                }
            }
            _ if wide(&self.sensor.decoy) || wide(&self.sensor.profile) => {
                Err(EnvelopeError::ReservedDecoyName)
            }
            EventBody::CommandAttempt(command) => command.check(),
            EventBody::SshHandshake(handshake) => {
                if self.sensor.decoy != SSH_DECOY {
                    return Err(EnvelopeError::InvalidSsh(
                        "ssh.handshake must have sensor.decoy \"ssh\"",
                    ));
                }
                handshake.check()
            }
            EventBody::SessionEnd(SessionEnd { ssh: Some(_), .. })
                if self.sensor.decoy != SSH_DECOY =>
            {
                Err(EnvelopeError::InvalidSsh(
                    "session.end data.ssh is only for sensor.decoy \"ssh\"",
                ))
            }
            EventBody::SessionEnd(SessionEnd { ssh: Some(ssh), .. }) => ssh.check(),
            EventBody::AuthAttempt(auth) => {
                let ssh_method = auth.method == SSH_PASSWORD_METHOD
                    || auth.method == SSH_KEYBOARD_INTERACTIVE_METHOD;
                match (self.sensor.decoy == SSH_DECOY, ssh_method) {
                    (true, false) => Err(EnvelopeError::InvalidSsh(
                        "auth.attempt from sensor.decoy \"ssh\" must have method ssh_password or \
                         ssh_keyboard_interactive",
                    )),
                    (false, true) => Err(EnvelopeError::InvalidSsh(
                        "auth.attempt methods ssh_password and ssh_keyboard_interactive are only for sensor.decoy \
                         \"ssh\"",
                    )),
                    _ if auth.success && self.sensor.decoy == SSH_DECOY => Err(
                        EnvelopeError::InvalidSsh("an SSH auth.attempt never has success true"),
                    ),
                    _ => Ok(()),
                }
            }
            _ => Ok(()),
        }
    }

    fn build(
        tenant: String,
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
            ts: timestamp::now_millis(),
            tenant,
            sensor,
            session_id,
            seq,
            src,
            dst,
            body,
            sig: None,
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
    /// [`ParseError::Invalid`]. A record whose envelope does not fit its kind is [`ParseError::Envelope`].
    pub fn from_json(line: &str) -> Result<Self, ParseError> {
        match serde_json::from_str::<Self>(line) {
            Ok(event) if event.is_supported() => match event.check_envelope() {
                Ok(()) => Ok(event),
                Err(e) => Err(ParseError::Envelope(e)),
            },
            Ok(event) => Err(ParseError::UnsupportedSchema(event.schema)),
            Err(e) => Err(classify(line).unwrap_or(ParseError::Invalid(e))),
        }
    }

    /// The `kind` string of the body, as it appears on the wire.
    pub fn kind(&self) -> &'static str {
        self.body.kind()
    }
}

/// Signature algorithm of a [`Signature`]. New values are additive.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "lowercase")]
pub enum SignatureAlg {
    /// Ed25519 (RFC 8032), pure: the signing input is signed directly, with no pre-hash and no context.
    Ed25519,
}

/// Per-event signature (`sig`) by the sensor's own key, on top of the transport's mutual TLS and HMAC.
///
/// `value` is the signature over the *signing input*: the RFC 8785 (JCS) canonical JSON of the whole event object
/// with its top-level `sig` member removed, unknown fields included ([`canonical::signing_input`]). Verifiers compute
/// it from the received JSON text, never from a re-serialised typed [`Event`] (which drops unknown fields).
/// `alg` and `key_id` are not covered: the verifier looks the public key up by `key_id`, and must reject the event if
/// that key is not enrolled for `sensor.sensor_id` and `tenant`. The full rules are in `docs/EVENT_SCHEMA.md`; sign and
/// verify with [`signing`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct Signature {
    pub alg: SignatureAlg,
    /// Identifier of the sensor's signing key, never key material. `chimera-sensor` derives it from the public key
    /// ([`signing::key_id_for`]); verifiers treat it as an opaque label. The SIEM's key registry binds each `key_id` to
    /// exactly one public key, `sensor_id` (#13) and tenant.
    #[schemars(length(min = 1, max = 128), regex(pattern = r"^[A-Za-z0-9._:-]+$"))]
    pub key_id: String,
    /// The 64-byte Ed25519 signature, base64url without padding (RFC 4648 section 5): exactly 86 characters.
    #[schemars(length(min = 86, max = 86), regex(pattern = r"^[A-Za-z0-9_-]{86}$"))]
    pub value: String,
}

/// RFC 8785 JSON Canonicalization Scheme (JCS), restricted to the JSON that `chimera.event/1` uses, and the
/// signing input of a [`Signature`]. Pure functions, no I/O and no cryptography.
///
/// Restriction: every number must be an integer with magnitude at most 2^53 - 1 (the I-JSON safe range), written
/// without fraction, exponent or minus zero. For such numbers RFC 8785's ECMAScript number formatting is the plain decimal
/// integer, so this is exact JCS for every record it accepts. Records with any other number, or with duplicate
/// member names, are refused ([`CanonicalError`]): they cannot be signed, and verifiers reject them.
pub mod canonical {
    use std::collections::BTreeMap;
    use std::fmt;

    use serde::Deserialize;
    use serde::de::{self, Deserializer, MapAccess, SeqAccess, Visitor};
    use serde_json::{Map, Value};

    /// Largest integer magnitude accepted (2^53 - 1).
    pub const MAX_SAFE_INTEGER: u64 = (1 << 53) - 1;

    /// Why a record cannot be canonicalised.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum CanonicalError {
        /// Not valid JSON (with the parser's message).
        Json(String),
        /// The same member name appears twice in one object (I-JSON, RFC 7493).
        DuplicateKey(String),
        /// A number that is not an integer within +/-(2^53 - 1).
        UnsupportedNumber(String),
        /// The signing input of an event must be a JSON object.
        NotAnObject,
    }

    impl fmt::Display for CanonicalError {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            match self {
                Self::Json(e) => write!(f, "not valid JSON: {e}"),
                Self::DuplicateKey(k) => write!(f, "duplicate member name {k:?}"),
                Self::UnsupportedNumber(n) => {
                    write!(f, "number {n} is not an integer within +/-(2^53 - 1)")
                }
                Self::NotAnObject => write!(f, "an event must be a JSON object"),
            }
        }
    }

    impl std::error::Error for CanonicalError {}

    /// Parse JSON text, refusing duplicate member names (which [`serde_json::Value`] would silently collapse).
    pub fn parse_strict(text: &str) -> Result<Value, CanonicalError> {
        let mut de = serde_json::Deserializer::from_str(text);
        let value = Strict::deserialize(&mut de).map_err(|e| {
            let msg = e.to_string();
            match msg.strip_prefix(DUPLICATE) {
                Some(rest) => CanonicalError::DuplicateKey(
                    rest.split(" at line ").next().unwrap_or(rest).to_owned(),
                ),
                None => CanonicalError::Json(msg),
            }
        })?;
        de.end().map_err(|e| CanonicalError::Json(e.to_string()))?;
        Ok(value.0)
    }

    /// The RFC 8785 canonical form of `value`, as UTF-8.
    pub fn canonicalize(value: &Value) -> Result<String, CanonicalError> {
        let mut out = String::new();
        write_value(value, &mut out)?;
        Ok(out)
    }

    /// The signing input of an event: the canonical form of the event object with its top-level `sig` removed.
    pub fn signing_input(event: &Value) -> Result<Vec<u8>, CanonicalError> {
        let Value::Object(map) = event else {
            return Err(CanonicalError::NotAnObject);
        };
        let mut unsigned = map.clone();
        unsigned.remove("sig");
        Ok(canonicalize(&Value::Object(unsigned))?.into_bytes())
    }

    /// The signing input of an event given as JSON text (one JSON Lines record), parsed strictly.
    pub fn signing_input_str(event: &str) -> Result<Vec<u8>, CanonicalError> {
        signing_input(&parse_strict(event)?)
    }

    fn write_value(value: &Value, out: &mut String) -> Result<(), CanonicalError> {
        match value {
            Value::Null => out.push_str("null"),
            Value::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
            Value::Number(n) => {
                let ok = n.as_u64().is_some_and(|u| u <= MAX_SAFE_INTEGER)
                    || n.as_i64()
                        .is_some_and(|i| i.unsigned_abs() <= MAX_SAFE_INTEGER);
                if !ok {
                    return Err(CanonicalError::UnsupportedNumber(n.to_string()));
                }
                out.push_str(&n.to_string());
            }
            Value::String(s) => write_string(s, out),
            Value::Array(items) => {
                out.push('[');
                for (i, item) in items.iter().enumerate() {
                    if i > 0 {
                        out.push(',');
                    }
                    write_value(item, out)?;
                }
                out.push(']');
            }
            Value::Object(map) => write_object(map, out)?,
        }
        Ok(())
    }

    fn write_object(map: &Map<String, Value>, out: &mut String) -> Result<(), CanonicalError> {
        // RFC 8785 section 3.2.3: members sorted by their names as arrays of UTF-16 code units.
        let mut members: Vec<(&String, &Value)> = map.iter().collect();
        members.sort_by(|a, b| a.0.encode_utf16().cmp(b.0.encode_utf16()));
        out.push('{');
        for (i, (key, value)) in members.into_iter().enumerate() {
            if i > 0 {
                out.push(',');
            }
            write_string(key, out);
            out.push(':');
            write_value(value, out)?;
        }
        out.push('}');
        Ok(())
    }

    /// RFC 8785 section 3.2.2.2: escape `"`, `\\` and U+0000..U+001F only, using the short forms where JSON has them
    /// and lowercase `\u00xx` otherwise; every other character is written as UTF-8.
    fn write_string(s: &str, out: &mut String) {
        out.push('"');
        for c in s.chars() {
            match c {
                '"' => out.push_str("\\\""),
                '\\' => out.push_str("\\\\"),
                '\u{08}' => out.push_str("\\b"),
                '\t' => out.push_str("\\t"),
                '\n' => out.push_str("\\n"),
                '\u{0c}' => out.push_str("\\f"),
                '\r' => out.push_str("\\r"),
                c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
                c => out.push(c),
            }
        }
        out.push('"');
    }

    const DUPLICATE: &str = "duplicate member name ";

    /// A [`Value`] deserialised with duplicate member names rejected.
    struct Strict(Value);

    impl<'de> Deserialize<'de> for Strict {
        fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
            d.deserialize_any(StrictVisitor).map(Strict)
        }
    }

    struct StrictVisitor;

    impl<'de> Visitor<'de> for StrictVisitor {
        type Value = Value;

        fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str("a JSON value")
        }
        fn visit_bool<E>(self, v: bool) -> Result<Value, E> {
            Ok(Value::Bool(v))
        }
        fn visit_i64<E>(self, v: i64) -> Result<Value, E> {
            Ok(Value::from(v))
        }
        fn visit_u64<E>(self, v: u64) -> Result<Value, E> {
            Ok(Value::from(v))
        }
        fn visit_f64<E: de::Error>(self, v: f64) -> Result<Value, E> {
            serde_json::Number::from_f64(v)
                .map(Value::Number)
                .ok_or_else(|| E::custom("non-finite number"))
        }
        fn visit_str<E>(self, v: &str) -> Result<Value, E> {
            Ok(Value::String(v.to_owned()))
        }
        fn visit_string<E>(self, v: String) -> Result<Value, E> {
            Ok(Value::String(v))
        }
        fn visit_unit<E>(self) -> Result<Value, E> {
            Ok(Value::Null)
        }
        fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Value, A::Error> {
            let mut items = Vec::new();
            while let Some(Strict(item)) = seq.next_element()? {
                items.push(item);
            }
            Ok(Value::Array(items))
        }
        fn visit_map<A: MapAccess<'de>>(self, mut access: A) -> Result<Value, A::Error> {
            let mut seen = BTreeMap::new();
            while let Some(key) = access.next_key::<String>()? {
                let Strict(value) = access.next_value()?;
                if seen.insert(key.clone(), value).is_some() {
                    return Err(de::Error::custom(format!("{DUPLICATE}{key:?}")));
                }
            }
            Ok(Value::Object(seen.into_iter().collect()))
        }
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
/// `schemas/chimera.event.v1.schema.json`.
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
/// Part of `chimera.event/1` as agreed with the SIEM side in #8.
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
    /// Sensor-wide health counters, not tied to any connection (#123, agreed with the SIEM, field rev 1). Never
    /// produced by a decoy: see [`Event::sensor_health`].
    #[serde(rename = "sensor.health")]
    SensorHealth(SensorHealth),
    /// A periodic liveness event so the SIEM can tell a quiet sensor from a silent one (#27, agreed, field rev 1,
    /// [`SENSOR_HEARTBEAT_FIELD_REV`]). On by default in the sensor. Never produced by a decoy: see [`Event::sensor_heartbeat`].
    #[serde(rename = "sensor.heartbeat")]
    SensorHeartbeat(SensorHeartbeat),
    /// A line that looks like a shell command, sent to a decoy that never runs anything. Agreed with the SIEM (#103,
    /// field rev 1, [`COMMAND_ATTEMPT_FIELD_REV`]); sensors emit it only when the operator turns it on.
    #[serde(rename = "command.attempt")]
    CommandAttempt(CommandAttempt),
    /// The clear-text start of an SSH connection: the client's identification string and, when it got that far, its
    /// key exchange offer (HASSH). Agreed with the SIEM (#22 phase 1, rev 1); only from the SSH decoy, which is off by
    /// default. At most one per session.
    #[serde(rename = "ssh.handshake")]
    SshHandshake(SshHandshake),
}

impl EventBody {
    pub fn kind(&self) -> &'static str {
        match self {
            Self::SessionStart(_) => "session.start",
            Self::SessionRejected(_) => "session.rejected",
            Self::AuthAttempt(_) => "auth.attempt",
            Self::SessionEnd(_) => "session.end",
            Self::HttpRequest(_) => "http.request",
            Self::SensorHealth(_) => "sensor.health",
            Self::SensorHeartbeat(_) => "sensor.heartbeat",
            Self::CommandAttempt(_) => "command.attempt",
            Self::SshHandshake(_) => "ssh.handshake",
        }
    }
}

/// Part of `chimera.event/1` as agreed with the SIEM side in #8.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum Transport {
    Tcp,
}

/// Part of `chimera.event/1` as agreed with the SIEM side in #8.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct SessionStart {
    pub transport: Transport,
}

/// Part of `chimera.event/1` as agreed with the SIEM side in #8.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum RejectReason {
    /// The sensor-wide concurrent session limit was reached.
    GlobalLimit,
    /// The per-source-address concurrent session limit was reached.
    PerSourceLimit,
    /// The source opened new connections faster than its per-source connection rate allows (#16).
    RateLimit,
    /// The source's event budget (bytes of events per day) is exhausted (#16).
    EventBudget,
}

/// Part of `chimera.event/1` as agreed with the SIEM side in #8.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct SessionRejected {
    pub reason: RejectReason,
    /// Rejections of the same source that were not reported individually since its previous `session.rejected`
    /// event (the sensor reports at most one per source per report interval, one minute by default, and caps reports
    /// sensor-wide). Omitted when 0.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub suppressed: u64,
    /// Events of the same source dropped by its event budget since its previous `session.rejected` event. Omitted
    /// when 0 (#16).
    #[serde(default, skip_serializing_if = "is_zero")]
    pub events_dropped: u64,
}

/// Attacker-supplied text, stored as data.
///
/// `text` is the input decoded as UTF-8 with invalid sequences replaced (U+FFFD). When the input was not valid UTF-8,
/// `raw_b64` holds the exact bytes, base64-encoded (standard alphabet, padded). `truncated` is set when the input
/// exceeded the decoy's limit and only a prefix was kept.
///
/// Part of `chimera.event/1` as agreed with the SIEM side in #8.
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
/// Approved model (#24): `hmac_sha256` is the sensor default, `none` is supported and `plain` needs an explicit
/// operator opt-in. `sha256` (unkeyed) is deprecated: current sensors never write it, and it is kept only so existing
/// records stay readable.
///
/// Part of `chimera.event/1` as agreed with the SIEM side in #8.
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

/// Part of `chimera.event/1` as agreed with the SIEM side in #8.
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

/// Part of `chimera.event/1` as agreed with the SIEM side in #8.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct AuthAttempt {
    /// 1-based attempt number within the session.
    #[schemars(range(min = 1))]
    pub attempt: u32,
    /// Authentication mechanism: `telnet_login`, `http_form`, `http_basic`, `ssh_password` or
    /// `ssh_keyboard_interactive` (the last two only from `sensor.decoy` `ssh`). New values are additive.
    pub method: String,
    pub username: CapturedText,
    pub password: PasswordCapture,
    /// Always `false`: decoys never grant access. Kept explicit so consumers do not have to assume it.
    #[schemars(extend("const" = false))]
    pub success: bool,
}

/// Part of `chimera.event/1` as agreed with the SIEM side in #8.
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
/// Raw input contains every password the peer sent, so it follows the sensor's password mode (#24):
///
/// - `plain`: the bytes (`b64`) and the unkeyed `sha256` of all of them;
/// - `hmac_sha256`: no bytes, no unkeyed hash; `hmac_sha256` and `key_id` instead, under the same per-deployment key
///   as the passwords;
/// - `none`: no bytes and no hash, only the counts.
///
/// Part of `chimera.event/1` as agreed with the SIEM side in #8.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[schemars(extend(
    "dependentRequired" = {"hmac_sha256": ["key_id"], "key_id": ["hmac_sha256"]}
))]
pub struct RawCapture {
    /// Base64 (standard alphabet, padded) of the first `captured_bytes` bytes received. Empty unless the password
    /// mode is `plain`, because raw input contains the passwords.
    #[schemars(regex(pattern = r"^[A-Za-z0-9+/]*={0,2}$"))]
    pub b64: String,
    pub captured_bytes: u64,
    /// Total bytes received in the session.
    pub total_bytes: u64,
    /// Lowercase hex SHA-256 over all `total_bytes` bytes, so identical payloads can be grouped even when truncated.
    /// Empty unless the password mode is `plain`: an unkeyed hash of a short session that contains a password can be
    /// reversed by guessing.
    #[schemars(regex(pattern = r"^([0-9a-f]{64})?$"))]
    pub sha256: String,
    /// Lowercase hex HMAC-SHA256 over all `total_bytes` bytes under the per-deployment key; present only when the
    /// password mode is `hmac_sha256`. Groups identical payloads within one `key_id`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(regex(pattern = r"^[0-9a-f]{64}$"))]
    pub hmac_sha256: Option<String>,
    /// Identifier of the key behind `hmac_sha256` (an operator label, never key material); present exactly when
    /// `hmac_sha256` is.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(length(min = 1, max = 128), regex(pattern = r"^[A-Za-z0-9._:-]+$"))]
    pub key_id: Option<String>,
}

/// A Telnet option negotiation the peer sent (RFC 854/855).
///
/// Part of `chimera.event/1` as agreed with the SIEM side in #8.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
pub struct TelnetOption {
    /// `will`, `wont`, `do`, `dont` or `sb` (subnegotiation).
    pub command: TelnetCommand,
    /// Option code (for example 24 = terminal type, 31 = window size).
    pub option: u8,
}

/// Part of `chimera.event/1` as agreed with the SIEM side in #8.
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
/// Part of `chimera.event/1` as agreed with the SIEM side in #8.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct TelnetFingerprint {
    /// At most 64 entries.
    #[schemars(length(max = 64))]
    pub options: Vec<TelnetOption>,
    /// Set when the client sent more negotiations than the decoy records.
    #[serde(default, skip_serializing_if = "is_false")]
    pub options_truncated: bool,
}

/// Part of `chimera.event/1` as agreed with the SIEM side in #8.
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
    /// SSH part of the summary (#22, agreed rev 1): only for `sensor.decoy` `ssh`, and only when the client sent
    /// key exchange bytes (absent means 0).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ssh: Option<SshSummary>,
    /// Events of this session the sensor dropped because their signed line exceeded the 64 KiB per-event limit
    /// (#71), agreed with the SIEM side (#86) as an informational counter with no severity effect. Only on
    /// `session.end`. An integer from 1 to 4294967295 (2^32-1): absent when no event was dropped (never 0), and
    /// saturating at 2^32-1 (never wrapping). Set by the spool writer, which drops oversized events whole (never
    /// truncated), so the SIEM sees the loss without the record.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(range(min = 1, max = 4_294_967_295u32))]
    pub events_dropped_oversized: Option<std::num::NonZeroU32>,
}

/// A sensor-wide health report of events the sensor lost that no `session.end` can report, so that the loss is
/// visible in the event stream (#123; agreed with the SIEM, counter set field rev 1, [`SENSOR_HEALTH_FIELD_REV`]).
/// A sensor-health signal, not a security one: the SIEM maps it to `low` in its health view and never uses it for
/// severity, correlation, alerts or response.
///
/// Envelope (enforced by [`Event::sensor_health`], [`Event::check_envelope`] and [`Event::from_json`]):
/// `session_id` identifies one sensor run (a new UUIDv7 at every start) and `seq` counts the run's `sensor.health`
/// events from 0, so a gap in `seq` shows a lost report. `src` and `dst` are exactly `0.0.0.0:0` (no connection is
/// involved) and `sensor.decoy` and `sensor.profile` are exactly `sensor`.
///
/// Every counter is the number of events lost **since the previous written `sensor.health` of the same run** (or
/// since the start), an integer from 1 to 4294967295 (2^32-1), absent when 0 and saturating at 2^32-1. A report that
/// could not be written is not lost: its counts carry forward into the next one. At least one counter is present.
/// The sensor sends one only when at least one counter is non-zero, at most once per configured interval (60 s or
/// more), and once more at shutdown.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[schemars(extend("minProperties" = 1))]
pub struct SensorHealth {
    /// Events dropped because the queue between the decoys and the spool writer was full.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(range(min = 1, max = 4_294_967_295u32))]
    pub events_dropped_queue_full: Option<std::num::NonZeroU32>,
    /// Events dropped because the day's spool file reached its size cap.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(range(min = 1, max = 4_294_967_295u32))]
    pub events_dropped_daily_cap: Option<std::num::NonZeroU32>,
    /// Events dropped because they could not be serialised, signed or written.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(range(min = 1, max = 4_294_967_295u32))]
    pub events_dropped_error: Option<std::num::NonZeroU32>,
    /// Events dropped for exceeding the 64 KiB per-event limit (#71) that no `session.end` reports
    /// (`events_dropped_oversized`, #86): the `session.end` was itself lost, or too many sessions had unreported
    /// drops at once.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(range(min = 1, max = 4_294_967_295u32))]
    pub events_dropped_oversized_unreported: Option<std::num::NonZeroU32>,
    /// Events dropped because their source's event budget was exhausted (#16).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(range(min = 1, max = 4_294_967_295u32))]
    pub events_dropped_budget: Option<std::num::NonZeroU32>,
}

impl SensorHealth {
    /// Whether every counter is absent (such a report is never sent).
    pub fn is_empty(&self) -> bool {
        *self == Self::default()
    }
}

/// A periodic liveness event, not a security one (#27, agreed with the SIEM, field rev 1, [`SENSOR_HEARTBEAT_FIELD_REV`]).
/// The SIEM maps it to `low` in its health view, never correlates it, and never uses it as a `CorrEvent`. Sensors send it
/// by default (`[health] heartbeat_secs = 3600`); a SIEM without support rejects the kind as `unknown_kind`, so use 0 there.
///
/// Envelope (enforced by [`Event::sensor_heartbeat`], [`Event::check_envelope`] and [`Event::from_json`]): the same
/// sensor-wide envelope as [`SensorHealth`]: `src` and `dst` are exactly `0.0.0.0:0`, and `sensor.decoy` and
/// `sensor.profile` are exactly `sensor`. `session_id` identifies one sensor run and `seq` counts that run's
/// heartbeats from 0.
///
/// `data` is a closed object with exactly one member, `interval_secs`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[schemars(extend("additionalProperties" = false))]
pub struct SensorHeartbeat {
    /// The configured period, in seconds, a JSON integer from 300 to 86400 ([`MIN_HEARTBEAT_SECS`]..=
    /// [`MAX_HEARTBEAT_SECS`]). The SIEM uses this as the last advertised interval when computing silence.
    #[schemars(range(min = 300, max = 86400))]
    pub interval_secs: u32,
}

impl SensorHeartbeat {
    /// Check the agreed bounds.
    pub fn check(&self) -> Result<(), EnvelopeError> {
        if (MIN_HEARTBEAT_SECS..=MAX_HEARTBEAT_SECS).contains(&self.interval_secs) {
            Ok(())
        } else {
            Err(EnvelopeError::InvalidHeartbeat)
        }
    }
}

/// Most `command.attempt` events one session emits (sensor-side bound, ADR 0005).
pub const MAX_COMMANDS_PER_SESSION: u32 = 16;
/// Most bytes of [`CommandAttempt::line`], measured on the unescaped UTF-8 string (agreed rev 1, #103).
pub const MAX_COMMAND_LINE_BYTES: usize = 1024;
/// Most entries in [`CommandAttempt::urls`] (agreed rev 1, #103).
pub const MAX_COMMAND_URLS: usize = 8;
/// Most bytes of one entry of [`CommandAttempt::urls`] (agreed rev 1, #103).
pub const MAX_COMMAND_URL_BYTES: usize = 256;
/// URL schemes recorded in [`CommandAttempt::urls`] (agreed rev 1, #103), lowercase.
pub const COMMAND_URL_SCHEMES: &[&str] = &["http", "https", "ftp", "tftp"];

/// Field revision of `command.attempt` ([`CommandAttempt`]). Rev 1 was agreed with the SIEM (#103). Rev 2 (#58 phase 1) adds the
/// optional members [`CommandAttempt::line_bytes`] and [`CommandAttempt::line_hmac`]; it is **proposed**, and the sensor
/// writes them only when the operator turns on `telnet.command_digest` (off by default). The SIEM's strict parser
/// rejects an unknown kind or revision, so any change to the field set or bounds needs a new revision agreed first.
pub const COMMAND_ATTEMPT_FIELD_REV: u32 = 2;

/// Where a `command.attempt` line was received. A closed set per field revision: rev 1 has only `telnet_login`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum CommandContext {
    /// Typed at a Telnet username prompt (never a password prompt).
    TelnetLogin,
}

/// A line that looks like a shell command, received by a decoy that never runs anything (`command.attempt`).
///
/// Agreed with the SIEM (#103), field rev 1 ([`COMMAND_ATTEMPT_FIELD_REV`]): category `deception.command.attempt`,
/// `medium`. Bounds and handling follow ADR 0005 (`docs/adr/0005-decoy-artifacts.md`): the line and the URLs are
/// inert data, never executed, resolved or fetched. [`CommandAttempt::check`] enforces the rev 1 bounds, and
/// [`Event::check_envelope`] applies it on read.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct CommandAttempt {
    /// 1-based command number within the session, an integer from 1 to 2^32-1.
    #[schemars(range(min = 1, max = 4_294_967_295u32))]
    pub command: std::num::NonZeroU32,
    /// Where the line was received (closed set, see [`CommandContext`]).
    pub context: CommandContext,
    /// The line as received, as UTF-8 (invalid sequences replaced with U+FFFD) of at most 1024 bytes measured on the
    /// unescaped string, cut on a character boundary. User information, query and fragment are removed from every
    /// URL in it. Control characters are JSON-escaped. Attacker input: never execute or interpret it.
    #[schemars(length(max = 1024))]
    pub line: String,
    /// `true` when the line was cut (by the decoy's line limit or [`MAX_COMMAND_LINE_BYTES`]); omitted otherwise,
    /// never `false`.
    #[serde(default, skip_serializing_if = "is_false")]
    #[schemars(schema_with = "true_or_omitted")]
    pub truncated: bool,
    /// The URLs named in the line, in order, as data only: never resolved or fetched. 1 to 8 entries, omitted when
    /// there are none. Each is absolute, with a scheme in [`COMMAND_URL_SCHEMES`], no user information, query or
    /// fragment, and at most 256 bytes.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "present_urls"
    )]
    #[schemars(
        length(min = 1, max = 8),
        inner(
            length(min = 1, max = 256),
            regex(pattern = r"^(http|https|ftp|tftp)://[^/?#@\s]+(/[^?#\s]*)?$")
        )
    )]
    pub urls: Option<Vec<String>>,
    /// `true` when the line named more URLs than are recorded; omitted otherwise, never `false`.
    #[serde(default, skip_serializing_if = "is_false")]
    #[schemars(schema_with = "true_or_omitted")]
    pub urls_truncated: bool,
    /// Rev 2, **proposed, not yet agreed with the SIEM** (#58 phase 1). The number of bytes the decoy received for
    /// the line, including those it did not keep, in the clear. Present only together with [`Self::line_hmac`], only
    /// when [`Self::truncated`] is `true`, and always greater than the length of [`Self::line`]. Omitted otherwise (a
    /// line kept whole is its own record). The sensor writes it only when `telnet.command_digest` is on, which is off
    /// by default.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(range(min = 1, max = 4_294_967_295u32))]
    pub line_bytes: Option<u32>,
    /// Rev 2, **proposed** (see [`Self::line_bytes`]). A keyed hash of every byte counted in `line_bytes`, never a
    /// plain digest. Present exactly when `line_bytes` is.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub line_hmac: Option<LineHmac>,
}

/// Rev 2 of `command.attempt` (#58 phase 1, **proposed**): the keyed hash of a command line the decoy had to cut.
/// HMAC-SHA256 under the per-deployment capture key, the same key and `key_id` as the passwords and the raw input
/// (ADR 0007), so a line cannot be guessed offline without the key. Equal values mean the same bytes only under the
/// same `key_id`. A closed object.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[schemars(extend("additionalProperties" = false))]
pub struct LineHmac {
    /// Lowercase hex HMAC-SHA256 of every byte counted in [`CommandAttempt::line_bytes`] (line terminators and NUL
    /// bytes excluded), 64 characters. The bytes that were not kept are never stored.
    #[schemars(regex(pattern = r"^[0-9a-f]{64}$"))]
    pub hmac_sha256: String,
    /// Identifier of the key (an operator label, never key material): 1-128 characters of `[A-Za-z0-9._:-]`, the
    /// same label as `password.key_id`.
    #[schemars(length(min = 1, max = 128), regex(pattern = r"^[A-Za-z0-9._:-]+$"))]
    pub key_id: String,
}

/// Whether one `urls` entry fits rev 1.
fn command_url_ok(url: &str) -> bool {
    if url.is_empty() || url.len() > MAX_COMMAND_URL_BYTES {
        return false;
    }
    let Some((scheme, rest)) = url.split_once("://") else {
        return false;
    };
    let authority = rest.split('/').next().unwrap_or_default();
    COMMAND_URL_SCHEMES.contains(&scheme)
        && !authority.is_empty()
        && !url.contains(['?', '#'])
        && !authority.contains('@')
        && !url.chars().any(char::is_whitespace)
}

impl CommandAttempt {
    /// Check the agreed rev 1 bounds: `line` at most [`MAX_COMMAND_LINE_BYTES`], `urls` absent or 1 to
    /// [`MAX_COMMAND_URLS`] valid entries.
    pub fn check(&self) -> Result<(), EnvelopeError> {
        if self.line.len() > MAX_COMMAND_LINE_BYTES {
            return Err(EnvelopeError::InvalidCommand(
                "line is longer than 1024 bytes",
            ));
        }
        match (self.line_bytes, &self.line_hmac) {
            (None, None) => {}
            (Some(bytes), Some(hmac)) => {
                if !self.truncated {
                    return Err(EnvelopeError::InvalidCommand(
                        "line_bytes and line_hmac are only for a truncated line",
                    ));
                }
                if usize::try_from(bytes).map_or(true, |b| b <= self.line.len()) {
                    return Err(EnvelopeError::InvalidCommand(
                        "line_bytes must be greater than the length of line",
                    ));
                }
                if hmac.hmac_sha256.len() != 64
                    || !hmac
                        .hmac_sha256
                        .bytes()
                        .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
                {
                    return Err(EnvelopeError::InvalidCommand(
                        "line_hmac.hmac_sha256 must be 64 lowercase hex digits",
                    ));
                }
                if hmac.key_id.is_empty()
                    || hmac.key_id.len() > 128
                    || !hmac.key_id.bytes().all(|b| {
                        b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b':' | b'-')
                    })
                {
                    return Err(EnvelopeError::InvalidCommand(
                        "line_hmac.key_id must be 1-128 characters of [A-Za-z0-9._:-]",
                    ));
                }
            }
            _ => {
                return Err(EnvelopeError::InvalidCommand(
                    "line_bytes and line_hmac go together",
                ));
            }
        }
        if let Some(urls) = &self.urls {
            if urls.is_empty() || urls.len() > MAX_COMMAND_URLS {
                return Err(EnvelopeError::InvalidCommand(
                    "urls must have 1 to 8 entries",
                ));
            }
            if !urls.iter().all(|u| command_url_ok(u)) {
                return Err(EnvelopeError::InvalidCommand(
                    "a url is not an absolute http, https, ftp or tftp URL of at most 256 bytes without user information, query or fragment",
                ));
            }
        }
        Ok(())
    }
}

/// `sensor.decoy` of the SSH decoy (#22). [`SshHandshake`] events and [`SessionEnd::ssh`] come only from it.
pub const SSH_DECOY: &str = "ssh";
/// Most bytes of [`SshHandshake::client_version`] (RFC 4253 section 4.2; agreed rev 1, #22).
pub const MAX_SSH_CLIENT_VERSION_BYTES: usize = 255;
/// Most bytes of [`SshHandshake::hassh_algorithms`] (agreed rev 1, #22).
pub const MAX_SSH_HASSH_ALGORITHMS_BYTES: usize = 2048;
/// Most bytes of [`SshHandshake::server_host_key_algorithms`] (agreed rev 1, #22).
pub const MAX_SSH_HOST_KEY_ALGORITHMS_BYTES: usize = 1024;
/// Field revision of `ssh.handshake` ([`SshHandshake`]), agreed with the SIEM (#22 phase 1). Not on the wire: an
/// incompatible change needs a new kind or a new schema version.
pub const SSH_HANDSHAKE_FIELD_REV: u32 = 1;
/// Field revision of [`SessionEnd::ssh`] ([`SshSummary`]): rev 1 (#22 phase 1) had `kexinit_bytes`; rev 2 (#22
/// phase 2, agreed with the SIEM) adds the optional `publickey_offers`, `publickey_sha256` and
/// `publickey_sha256_truncated`. Additive; not on the wire.
pub const SSH_SUMMARY_FIELD_REV: u32 = 2;
/// Internal revision of the SSH `auth.attempt` rules (#22 phase 2): the methods [`SSH_PASSWORD_METHOD`] and
/// [`SSH_KEYBOARD_INTERACTIVE_METHOD`], only from `sensor.decoy` `ssh`. Agreed with the SIEM as additive method values;
/// not on the wire.
pub const SSH_AUTH_FIELD_REV: u32 = 1;
/// `auth.attempt` `method` for the SSH "password" method (RFC 4252 section 8).
pub const SSH_PASSWORD_METHOD: &str = "ssh_password";
/// `auth.attempt` `method` for one SSH keyboard-interactive round (RFC 4256): one prompt, the first response captured.
pub const SSH_KEYBOARD_INTERACTIVE_METHOD: &str = "ssh_keyboard_interactive";
/// Most distinct key fingerprints in [`SshSummary::publickey_sha256`] (agreed rev 2, #22).
pub const MAX_SSH_PUBLICKEY_SHA256: usize = 8;

/// How far the SSH client got before the decoy closed the connection. A closed set.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum SshStage {
    /// The client sent its identification string (a line starting `SSH-`) but no complete key exchange offer.
    Version,
    /// The client also sent its key exchange offer (`SSH_MSG_KEXINIT`).
    Kexinit,
}

/// Whether `c` is replaced with U+FFFD in [`SshHandshake::client_version`]: C0 controls, DEL, C1 controls and the
/// Unicode bidirectional controls.
pub fn ssh_version_char_replaced(c: char) -> bool {
    c.is_control()
        || matches!(
            c,
            '\u{061C}' | '\u{200E}' | '\u{200F}' | '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}'
        )
}

/// Whether `s` is a non-empty SSH algorithm list as recorded: printable ASCII without spaces, at most `max` bytes.
fn ssh_algorithms_ok(s: &str, max: usize) -> bool {
    !s.is_empty() && s.len() <= max && s.bytes().all(|b| b.is_ascii_graphic())
}

/// The clear-text start of an SSH connection to the SSH decoy (`ssh.handshake`).
///
/// Agreed with the SIEM (#22 phase 1, rev 1, [`SSH_HANDSHAKE_FIELD_REV`]): category `deception.ssh.handshake`,
/// `low`. A closed member set; at most one per session; only with `sensor.decoy` `ssh`. Flags are `true` or
/// omitted, never `false`, and only beside their field. [`SshHandshake::check`] enforces the rules, and
/// [`Event::check_envelope`] applies it on read. Attacker input: never execute or interpret it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[schemars(extend(
    "additionalProperties" = false,
    "dependentRequired" = {
        "hassh_algorithms_truncated": ["hassh_algorithms"],
        "server_host_key_algorithms_truncated": ["server_host_key_algorithms"]
    },
    "allOf" = [
        {
            "if": {"properties": {"stage": {"const": "version"}}},
            "then": {"not": {"anyOf": [
                {"required": ["hassh"]},
                {"required": ["hassh_algorithms"]},
                {"required": ["server_host_key_algorithms"]}
            ]}}
        },
        {
            "if": {"properties": {"stage": {"const": "kexinit"}}},
            "then": {"required": ["hassh", "hassh_algorithms"]}
        }
    ]
))]
pub struct SshHandshake {
    /// How far the client got (closed set).
    pub stage: SshStage,
    /// The client's identification line without CR LF, decoded as UTF-8 (invalid sequences replaced), with C0, DEL,
    /// C1 and bidirectional controls replaced with U+FFFD, then cut to at most 255 bytes on a character boundary.
    #[schemars(
        length(min = 4, max = 255),
        regex(
            pattern = r"^SSH-[^\u0000-\u001F\u007F-\u009F\u061C\u200E\u200F\u202A-\u202E\u2066-\u2069]*$"
        )
    )]
    pub client_version: String,
    /// `true` when `client_version` was cut; omitted otherwise, never `false`.
    #[serde(default, skip_serializing_if = "is_false")]
    #[schemars(schema_with = "true_or_omitted")]
    pub client_version_truncated: bool,
    /// HASSH: MD5 (a fingerprint, not a security hash) of the full, uncut `kex;enc_c2s;mac_c2s;comp_c2s` algorithm
    /// lists, 32 lowercase hex. Present exactly when `stage` is `kexinit`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(length(min = 32, max = 32), regex(pattern = r"^[0-9a-f]{32}$"))]
    pub hassh: Option<String>,
    /// The `kex;enc_c2s;mac_c2s;comp_c2s` lists HASSH is computed over: printable ASCII, no spaces, at most 2048
    /// bytes. Present exactly when `stage` is `kexinit`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(length(min = 1, max = 2048), regex(pattern = r"^[!-~]+$"))]
    pub hassh_algorithms: Option<String>,
    /// `true` when `hassh_algorithms` was cut (`hassh` is still over the full lists); omitted otherwise.
    #[serde(default, skip_serializing_if = "is_false")]
    #[schemars(schema_with = "true_or_omitted")]
    pub hassh_algorithms_truncated: bool,
    /// The client's host key algorithm list: printable ASCII, no spaces, at most 1024 bytes. Optional; only when
    /// `stage` is `kexinit`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(length(min = 1, max = 1024), regex(pattern = r"^[!-~]+$"))]
    pub server_host_key_algorithms: Option<String>,
    /// `true` when `server_host_key_algorithms` was cut; omitted otherwise.
    #[serde(default, skip_serializing_if = "is_false")]
    #[schemars(schema_with = "true_or_omitted")]
    pub server_host_key_algorithms_truncated: bool,
}

impl SshHandshake {
    /// Check the agreed rev 1 rules.
    pub fn check(&self) -> Result<(), EnvelopeError> {
        let bad = |why| Err(EnvelopeError::InvalidSsh(why));
        let v = &self.client_version;
        if !v.starts_with("SSH-") || v.len() > MAX_SSH_CLIENT_VERSION_BYTES {
            return bad("client_version must start with SSH- and be at most 255 bytes");
        }
        if v.chars().any(ssh_version_char_replaced) {
            return bad("client_version contains a control or bidirectional character");
        }
        match self.stage {
            SshStage::Version => {
                if self.hassh.is_some()
                    || self.hassh_algorithms.is_some()
                    || self.server_host_key_algorithms.is_some()
                {
                    return bad(
                        "hassh, hassh_algorithms and server_host_key_algorithms are only at stage kexinit",
                    );
                }
            }
            SshStage::Kexinit => {
                let hex = |h: &str| {
                    h.len() == 32 && h.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
                };
                if !self.hassh.as_deref().is_some_and(hex) {
                    return bad("stage kexinit needs hassh, 32 lowercase hex");
                }
                if !self
                    .hassh_algorithms
                    .as_deref()
                    .is_some_and(|a| ssh_algorithms_ok(a, MAX_SSH_HASSH_ALGORITHMS_BYTES))
                {
                    return bad(
                        "stage kexinit needs hassh_algorithms, printable ASCII without spaces, at most 2048 bytes",
                    );
                }
                if let Some(a) = &self.server_host_key_algorithms
                    && !ssh_algorithms_ok(a, MAX_SSH_HOST_KEY_ALGORITHMS_BYTES)
                {
                    return bad(
                        "server_host_key_algorithms must be printable ASCII without spaces, at most 1024 bytes",
                    );
                }
            }
        }
        if self.hassh_algorithms_truncated && self.hassh_algorithms.is_none() {
            return bad("hassh_algorithms_truncated only beside hassh_algorithms");
        }
        if self.server_host_key_algorithms_truncated && self.server_host_key_algorithms.is_none() {
            return bad(
                "server_host_key_algorithms_truncated only beside server_host_key_algorithms",
            );
        }
        Ok(())
    }
}

/// SSH part of a session summary (#22, agreed rev 2, [`SSH_SUMMARY_FIELD_REV`]). A closed member set; only for
/// `sensor.decoy` `ssh`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[schemars(extend("additionalProperties" = false))]
pub struct SshSummary {
    /// Bytes of the client's key exchange packet the decoy read (complete or not), an integer from 1 to 2^32-1.
    /// `data.ssh` is omitted when there were none (absent means 0; an explicit 0 is invalid).
    #[schemars(range(min = 1, max = 4_294_967_295u32))]
    pub kexinit_bytes: std::num::NonZeroU32,
    /// Rev 2: "publickey" authentication requests (offers, with or without a signature), an integer from 1 to
    /// 2^32-1, saturating. Absent means 0. A publickey offer is never an `auth.attempt` and never succeeds.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(range(min = 1, max = 4_294_967_295u32))]
    pub publickey_offers: Option<std::num::NonZeroU32>,
    /// Rev 2, optional: the distinct offered keys, each the lowercase hex SHA-256 of the raw public key blob (64
    /// characters), sorted, at most 8. Only beside `publickey_offers`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(length(min = 1, max = 8), inner(regex(pattern = "^[0-9a-f]{64}$")))]
    pub publickey_sha256: Option<Vec<String>>,
    /// Rev 2: present (and true) only when more distinct keys were offered than `publickey_sha256` holds.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    #[schemars(schema_with = "true_or_omitted")]
    pub publickey_sha256_truncated: bool,
}

impl SshSummary {
    /// Check the agreed rev 2 rules.
    pub fn check(&self) -> Result<(), EnvelopeError> {
        let bad = |why| Err(EnvelopeError::InvalidSsh(why));
        match (&self.publickey_sha256, self.publickey_offers) {
            (Some(_), None) => return bad("publickey_sha256 only beside publickey_offers"),
            (Some(list), Some(offers)) => {
                let hex = |h: &str| {
                    h.len() == 64 && h.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
                };
                if list.is_empty() || list.len() > MAX_SSH_PUBLICKEY_SHA256 {
                    return bad("publickey_sha256 holds 1 to 8 fingerprints");
                }
                if !list.iter().all(|h| hex(h)) {
                    return bad("publickey_sha256 entries are 64 lowercase hex");
                }
                if !list.windows(2).all(|w| w[0] < w[1]) {
                    return bad("publickey_sha256 is sorted and distinct");
                }
                if u32::try_from(list.len()).is_ok_and(|n| n > offers.get()) {
                    return bad("publickey_sha256 has more keys than publickey_offers");
                }
            }
            _ => {}
        }
        if self.publickey_sha256_truncated
            && self
                .publickey_sha256
                .as_ref()
                .is_none_or(|l| l.len() != MAX_SSH_PUBLICKEY_SHA256)
        {
            return bad("publickey_sha256_truncated only beside a full publickey_sha256 (8 keys)");
        }
        Ok(())
    }
}

fn true_or_omitted(_: &mut SchemaGenerator) -> Schema {
    schema!({
        "type": "boolean",
        "const": true,
        "description": "Present only when true; never false"
    })
}

/// HTTP part of a session summary.
/// Part of `chimera.event/1` as agreed with the SIEM side in #8.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct HttpSummary {
    /// Complete requests answered in the session.
    pub requests: u32,
}

/// One request header, as received (name case preserved).
/// Part of `chimera.event/1` as agreed with the SIEM side in #8.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct HttpHeader {
    pub name: CapturedText,
    pub value: CapturedText,
    /// Set when the value was withheld because it carries credentials: always for `Cookie` (only its presence is
    /// recorded), and for `Authorization` or any value that may carry a password when passwords are not stored in
    /// the clear. `value.text` is then empty.
    #[serde(default, skip_serializing_if = "is_false")]
    pub redacted: bool,
}

/// A request body's metadata. Request bodies are never stored (SIEM review of #12): sensors write `b64` and
/// `sha256` empty, `captured_bytes` 0 and `redacted: true`. The fields are kept so the schema stays compatible;
/// a body that carries credentials is recorded separately, as an `auth.attempt`.
/// Part of `chimera.event/1` as agreed with the SIEM side in #8.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct HttpBody {
    /// The `Content-Length` the client declared.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub declared_length: Option<u64>,
    /// Always empty: the body is not stored. (Base64, standard alphabet, padded, in records from earlier sensors.)
    #[schemars(regex(pattern = r"^[A-Za-z0-9+/]*={0,2}$"))]
    pub b64: String,
    /// Always 0: the body is not stored. (The number of bytes in `b64` in records from earlier sensors.)
    pub captured_bytes: u64,
    /// Always empty: no hash of the body is kept. (Lowercase hex SHA-256 in records from earlier sensors.)
    #[schemars(regex(pattern = r"^([0-9a-f]{64})?$"))]
    pub sha256: String,
    /// The body was longer than the decoy reads.
    #[serde(default, skip_serializing_if = "is_false")]
    pub truncated: bool,
    /// The body was withheld; always set by current sensors.
    #[serde(default, skip_serializing_if = "is_false")]
    pub redacted: bool,
}

/// One HTTP request received by an HTTP decoy (`http.request`).
/// Part of `chimera.event/1` as agreed with the SIEM side in #8.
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

/// `urls` when present: an array, never `null` (absent means none; the schema has no `null` alternative).
fn present_urls<'de, D: Deserializer<'de>>(d: D) -> Result<Option<Vec<String>>, D::Error> {
    Vec::<String>::deserialize(d).map(Some)
}

fn ts_ser<S: Serializer>(ts: &timestamp::Timestamp, s: S) -> Result<S::Ok, S::Error> {
    s.serialize_str(&timestamp::format_rfc3339_millis(*ts))
}

fn ts_de<'de, D: Deserializer<'de>>(d: D) -> Result<timestamp::Timestamp, D::Error> {
    let text = Cow::<str>::deserialize(d)?;
    timestamp::parse_rfc3339(&text).map_err(serde::de::Error::custom)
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
            "test-tenant".into(),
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
        .unwrap()
    }

    fn ssh_summary(offers: Option<u32>, keys: Option<Vec<String>>, truncated: bool) -> SshSummary {
        SshSummary {
            kexinit_bytes: std::num::NonZeroU32::new(1000).unwrap(),
            publickey_offers: offers.and_then(std::num::NonZeroU32::new),
            publickey_sha256: keys,
            publickey_sha256_truncated: truncated,
        }
    }

    fn fingerprints(n: u8) -> Vec<String> {
        (0..n).map(|i| format!("{i:02x}").repeat(32)).collect()
    }

    #[test]
    fn ssh_summary_rev2_rules() {
        assert!(ssh_summary(None, None, false).check().is_ok());
        assert!(ssh_summary(Some(3), None, false).check().is_ok());
        assert!(
            ssh_summary(Some(3), Some(fingerprints(2)), false)
                .check()
                .is_ok()
        );
        assert!(
            ssh_summary(Some(20), Some(fingerprints(8)), true)
                .check()
                .is_ok()
        );
        // Keys without offers, more keys than offers, too many, none, unsorted, duplicate, bad hex.
        assert!(
            ssh_summary(None, Some(fingerprints(1)), false)
                .check()
                .is_err()
        );
        assert!(
            ssh_summary(Some(1), Some(fingerprints(2)), false)
                .check()
                .is_err()
        );
        assert!(
            ssh_summary(Some(20), Some(fingerprints(9)), false)
                .check()
                .is_err()
        );
        assert!(
            ssh_summary(Some(1), Some(Vec::new()), false)
                .check()
                .is_err()
        );
        let mut unsorted = fingerprints(2);
        unsorted.reverse();
        assert!(ssh_summary(Some(2), Some(unsorted), false).check().is_err());
        let dup = vec!["ab".repeat(32), "ab".repeat(32)];
        assert!(ssh_summary(Some(2), Some(dup), false).check().is_err());
        assert!(
            ssh_summary(Some(1), Some(vec!["AB".repeat(32)]), false)
                .check()
                .is_err()
        );
        assert!(
            ssh_summary(Some(1), Some(vec!["ab".repeat(31)]), false)
                .check()
                .is_err()
        );
        // Truncated only beside exactly 8 keys.
        assert!(ssh_summary(Some(20), None, true).check().is_err());
        assert!(
            ssh_summary(Some(20), Some(fingerprints(7)), true)
                .check()
                .is_err()
        );
        // Absent members stay absent on the wire; truncated is never written as false.
        let v = serde_json::to_value(ssh_summary(None, None, false)).unwrap();
        assert_eq!(v, serde_json::json!({"kexinit_bytes": 1000}));
    }

    #[test]
    fn ssh_auth_methods_are_only_for_the_ssh_decoy() {
        let with = |decoy: &str, method: &str, success: bool| {
            let mut e = auth_event();
            e.sensor.decoy = decoy.into();
            let EventBody::AuthAttempt(a) = &mut e.body else {
                unreachable!()
            };
            a.method = method.into();
            a.success = success;
            e.check_envelope()
        };
        assert!(with("ssh", SSH_PASSWORD_METHOD, false).is_ok());
        assert!(with("ssh", SSH_KEYBOARD_INTERACTIVE_METHOD, false).is_ok());
        assert!(with("ssh", "telnet_login", false).is_err());
        assert!(with("telnet", SSH_PASSWORD_METHOD, false).is_err());
        assert!(with("http", SSH_KEYBOARD_INTERACTIVE_METHOD, false).is_err());
        assert!(with("ssh", SSH_PASSWORD_METHOD, true).is_err());
        assert!(with("telnet", "telnet_login", false).is_ok());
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
            "test-tenant".into(),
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
                    hmac_sha256: None,
                    key_id: None,
                },
                telnet: Some(TelnetFingerprint {
                    options: vec![TelnetOption {
                        command: TelnetCommand::Will,
                        option: 31,
                    }],
                    options_truncated: false,
                }),
                http: None,
                ssh: None,
                events_dropped_oversized: None,
            }),
        )
        .unwrap();
        let line = serde_json::to_string(&event).unwrap();
        let back: Event = serde_json::from_str(&line).unwrap();
        assert_eq!(back, event);
        let v: serde_json::Value = serde_json::from_str(&line).unwrap();
        assert_eq!(v["data"]["reason"], "max_attempts");
        assert_eq!(v["data"]["telnet"]["options"][0]["command"], "will");
    }

    #[test]
    fn tenant_validation_matches_the_pattern() {
        for ok in [
            "a",
            "scs",
            "scs-lab",
            "client-01",
            "0",
            &"a".repeat(TENANT_MAX_LEN),
        ] {
            assert!(is_valid_tenant(ok), "{ok:?}");
        }
        for bad in [
            "",
            "-a",
            "a-",
            "Scs",
            "scs_lab",
            "scs.lab",
            "scs lab",
            "é",
            &"a".repeat(TENANT_MAX_LEN + 1),
        ] {
            assert!(!is_valid_tenant(bad), "{bad:?}");
        }
    }

    #[test]
    fn sig_is_omitted_when_absent_and_round_trips_when_present() {
        let mut event = auth_event();
        let v = serde_json::to_value(&event).unwrap();
        assert_eq!(v["tenant"], "test-tenant");
        assert!(v.get("sig").is_none());
        event.sig = Some(Signature {
            alg: SignatureAlg::Ed25519,
            key_id: "test-only-k1".into(),
            value: "A".repeat(SIG_VALUE_LEN),
        });
        let line = serde_json::to_string(&event).unwrap();
        let back: Event = serde_json::from_str(&line).unwrap();
        assert_eq!(back, event);
        let v: serde_json::Value = serde_json::from_str(&line).unwrap();
        assert_eq!(v["sig"]["alg"], SIG_ALG_ED25519);
    }

    mod jcs {
        use super::super::canonical::{
            CanonicalError, canonicalize, parse_strict, signing_input_str,
        };

        fn canon(text: &str) -> Result<String, CanonicalError> {
            canonicalize(&parse_strict(text)?)
        }

        #[test]
        fn sorts_members_by_utf16_code_units_recursively() {
            // U+20AC < U+1F600 (UTF-16 D83D DE00) < U+FB00 in UTF-16 order; UTF-8 byte order would differ.
            let text = "{\"\u{fb00}\":3,\"\u{1f600}\":2,\"\u{20ac}\":1,\"b\":{\"z\":[{\"y\":1,\"x\":2}],\"a\":null},\"a\":true}";
            assert_eq!(
                canon(text).unwrap(),
                "{\"a\":true,\"b\":{\"a\":null,\"z\":[{\"x\":2,\"y\":1}]},\"\u{20ac}\":1,\"\u{1f600}\":2,\"\u{fb00}\":3}"
            );
        }

        #[test]
        fn escapes_only_what_rfc_8785_escapes() {
            let text = r#"["\u0000\u0008\u0009\u000a\u000c\u000d\u001f\u007f", "\"\\/", "\u00e9\u20ac\ud83d\ude00", "<script>"]"#;
            assert_eq!(
                canon(text).unwrap(),
                "[\"\\u0000\\b\\t\\n\\f\\r\\u001f\u{7f}\",\"\\\"\\\\/\",\"\u{e9}\u{20ac}\u{1f600}\",\"<script>\"]"
            );
        }

        #[test]
        fn writes_integers_plainly_and_refuses_other_numbers() {
            assert_eq!(
                canon("[0,-1,9007199254740991,-9007199254740991]").unwrap(),
                "[0,-1,9007199254740991,-9007199254740991]"
            );
            for bad in [
                "[-0]",
                "[9007199254740992]",
                "[-9007199254740992]",
                "[1.5]",
                "[1.0]",
                "[1e3]",
                "[18446744073709551616]",
            ] {
                assert!(
                    matches!(canon(bad), Err(CanonicalError::UnsupportedNumber(_))),
                    "{bad}"
                );
            }
        }

        #[test]
        fn refuses_duplicate_member_names_at_any_depth() {
            for bad in [r#"{"a":1,"a":2}"#, r#"{"x":{"sig":1,"sig":2}}"#] {
                assert!(
                    matches!(parse_strict(bad), Err(CanonicalError::DuplicateKey(ref k)) if k.contains("\"")),
                    "{bad}: {:?}",
                    parse_strict(bad)
                );
            }
            assert!(matches!(parse_strict("{} x"), Err(CanonicalError::Json(_))));
        }

        #[test]
        fn signing_input_drops_only_the_top_level_sig() {
            let text = r#"{"sig":{"value":"x"},"b":{"sig":1},"a":1}"#;
            assert_eq!(
                signing_input_str(text).unwrap(),
                br#"{"a":1,"b":{"sig":1}}"#.to_vec()
            );
            assert_eq!(signing_input_str("[]"), Err(CanonicalError::NotAnObject));
        }
    }
}
