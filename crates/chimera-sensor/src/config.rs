//! Sensor configuration (TOML). Every limit has a safe default; see `chimera.example.toml`.

use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result, bail, ensure};
use chimera_event::{Environment, PasswordMode, SensorInfo};
use serde::Deserialize;
use uuid::Uuid;

use crate::bind::{self, ExposedListener};
use crate::capture::PasswordPolicy;
use crate::identity;
use crate::key;
use crate::persona;

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    pub sensor: SensorConfig,
    #[serde(default)]
    pub spool: SpoolConfig,
    #[serde(default)]
    pub capture: CaptureConfig,
    /// Sensor-wide per-source admission limits and event budgets (#16).
    #[serde(default)]
    pub limits: LimitsConfig,
    /// The Telnet decoy runs when this table is present.
    pub telnet: Option<TelnetConfig>,
    /// The HTTP admin-panel decoy runs when this table is present.
    pub http: Option<HttpConfig>,
    /// The SSH decoy (#22 phase 1) runs when this table is present. Off by default: the SIEM accepts its events only
    /// once its `ssh.handshake` support ships.
    pub ssh: Option<SshConfig>,
    /// Local runtime metrics (#25). Off by default.
    #[serde(default)]
    pub metrics: MetricsConfig,
    /// The sensor-wide `sensor.health` event (#123, agreed with the SIEM). On by default, every 300 s. Also
    /// `[health] heartbeat_secs` for `sensor.heartbeat` (#27), on by default, every hour.
    #[serde(default)]
    pub health: HealthConfig,
    /// In-process Landlock confinement (#111). `auto` by default.
    #[serde(default)]
    pub sandbox: SandboxConfig,
}

/// `[sandbox]`: in-process confinement of the sensor (#111, ADR 0003). See [`crate::sandbox`].
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct SandboxConfig {
    /// Landlock confinement after start-up (Linux): `auto` applies it where the kernel supports it and logs a warning
    /// where it does not; `off` never applies it; `required` refuses to start unless it is completely enforced.
    pub landlock: crate::sandbox::LandlockMode,
}

/// `[metrics]`: local runtime counters (#25), never sent anywhere by the sensor. See `docs/METRICS.md`.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct MetricsConfig {
    /// Serve Prometheus text at `GET /metrics` on this address (an IP literal with a port). Unset (the default): no
    /// endpoint. A loopback address is expected; any other address needs `expose = true`, like a decoy (#15).
    pub listen: Option<SocketAddr>,
    /// Allow a non-loopback `listen` address (the same explicit opt-in as the decoys). Metrics carry no event
    /// content, but they show the sensor's activity to anyone who can reach the endpoint.
    pub expose: bool,
    /// Log every non-zero counter at `info` this often, in seconds. 0 (the default) turns it off; otherwise
    /// 10..=86400.
    pub log_interval_secs: u64,
}

impl MetricsConfig {
    pub fn validate(&self) -> Result<()> {
        match self.listen {
            Some(listen) => {
                bind::check_listener("metrics", listen, self.expose)?;
            }
            None => ensure!(
                !self.expose,
                "metrics.expose = true needs metrics.listen (remove metrics.expose)"
            ),
        }
        ensure!(
            self.log_interval_secs == 0 || (10..=86_400).contains(&self.log_interval_secs),
            "metrics.log_interval_secs must be 0 (off) or 10..=86400"
        );
        Ok(())
    }

    /// `Some` when periodic metric logs are on.
    pub fn log_interval(&self) -> Option<Duration> {
        (self.log_interval_secs > 0).then(|| Duration::from_secs(self.log_interval_secs))
    }
}

/// `[health]`: the sensor-wide `sensor.health` event (#123, agreed with the SIEM), which reports
/// events the sensor lost that no `session.end` can report, and the optional `sensor.heartbeat` liveness event
/// (#27, agreed; off by default).
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct HealthConfig {
    /// Write a `sensor.health` event at most this often, in seconds, when events were lost since the previous one
    /// (and once more at shutdown): 60..=86400, default [`DEFAULT_HEALTH_INTERVAL_SECS`] (300). 0 turns it off.
    pub event_interval_secs: u64,
    /// Write a `sensor.heartbeat` event this often, in seconds (#27, agreed). Default
    /// [`DEFAULT_HEARTBEAT_SECS`] (3600). 0 turns it off. Otherwise 300..=86400. A SIEM without support for the kind
    /// rejects it as `unknown_kind`; set 0 for such a SIEM.
    pub heartbeat_secs: u64,
}

/// Default `health.event_interval_secs`: on, every five minutes (owner decision, #123).
pub const DEFAULT_HEALTH_INTERVAL_SECS: u64 = 300;

impl Default for HealthConfig {
    fn default() -> Self {
        Self {
            event_interval_secs: DEFAULT_HEALTH_INTERVAL_SECS,
            heartbeat_secs: DEFAULT_HEARTBEAT_SECS,
        }
    }
}

/// Default `health.heartbeat_secs`: one hour (#27, agreed; the SIEM side has merged support). 0 turns it off.
pub const DEFAULT_HEARTBEAT_SECS: u64 = 3600;

impl HealthConfig {
    pub fn validate(&self) -> Result<()> {
        ensure!(
            self.event_interval_secs == 0 || (60..=86_400).contains(&self.event_interval_secs),
            "health.event_interval_secs must be 0 (off) or 60..=86400"
        );
        ensure!(
            self.heartbeat_secs == 0
                || (u64::from(chimera_event::MIN_HEARTBEAT_SECS)
                    ..=u64::from(chimera_event::MAX_HEARTBEAT_SECS))
                    .contains(&self.heartbeat_secs),
            "health.heartbeat_secs must be 0 (off) or 300..=86400"
        );
        Ok(())
    }

    /// `Some` when the event is on.
    pub fn event_interval(&self) -> Option<Duration> {
        (self.event_interval_secs > 0).then(|| Duration::from_secs(self.event_interval_secs))
    }

    /// `Some` when `sensor.heartbeat` is on.
    pub fn heartbeat_interval(&self) -> Option<Duration> {
        (self.heartbeat_secs > 0).then(|| Duration::from_secs(self.heartbeat_secs))
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct HttpConfig {
    /// Listen address: an IP literal with a port (hostnames are rejected). Defaults to loopback; any other address
    /// needs `expose = true` (issue #15, see [`crate::bind`]).
    #[serde(deserialize_with = "crate::bind::deserialize_listen")]
    pub listen: SocketAddr,
    /// Explicit opt-in to listen on a non-loopback address. Off by default; rejected with a loopback `listen`.
    pub expose: bool,
    /// Persona name recorded in events. A name from the built-in catalogue ([`crate::profiles::HTTP`]) also selects
    /// the profile's text (#23).
    pub profile: String,
    /// Value of the `Server` response header. Unset: the profile's. An explicit value wins over the profile.
    pub server_header: Option<String>,
    /// Title of the login page and the Basic-auth realm. Unset: the profile's. An explicit value wins.
    pub title: Option<String>,
    /// Requests answered on one keep-alive connection before it is closed.
    pub max_requests: u32,
    pub idle_timeout_secs: u64,
    pub session_timeout_secs: u64,
    pub max_sessions: usize,
    pub max_sessions_per_source: usize,
    /// Request line plus headers.
    pub max_head_bytes: usize,
    pub max_headers: usize,
    /// Body bytes read and captured per request; a longer body is cut and the connection closed.
    pub max_body_bytes: usize,
    pub max_session_bytes: u64,
    /// Delay before answering a login attempt.
    pub failure_delay_ms: u64,
}

impl Default for HttpConfig {
    fn default() -> Self {
        Self {
            listen: SocketAddr::from(([127, 0, 0, 1], 8080)),
            expose: false,
            profile: crate::profiles::DEFAULT_HTTP.into(),
            server_header: None,
            title: None,
            max_requests: 8,
            idle_timeout_secs: 15,
            session_timeout_secs: 60,
            max_sessions: 256,
            max_sessions_per_source: 8,
            max_head_bytes: 8 * 1024,
            max_headers: 64,
            max_body_bytes: 8 * 1024,
            max_session_bytes: 64 * 1024,
            failure_delay_ms: 500,
        }
    }
}

impl HttpConfig {
    /// The effective `Server` header: the explicit setting, else the profile's.
    pub fn server_header(&self) -> &str {
        self.server_header
            .as_deref()
            .unwrap_or(crate::profiles::http_or_default(&self.profile).server_header)
    }

    /// The effective title: the explicit setting, else the profile's.
    pub fn title(&self) -> &str {
        self.title
            .as_deref()
            .unwrap_or(crate::profiles::http_or_default(&self.profile).title)
    }

    pub fn idle_timeout(&self) -> Duration {
        Duration::from_secs(self.idle_timeout_secs)
    }

    pub fn session_timeout(&self) -> Duration {
        Duration::from_secs(self.session_timeout_secs)
    }

    pub fn failure_delay(&self) -> Duration {
        Duration::from_millis(self.failure_delay_ms)
    }

    pub fn validate(&self) -> Result<()> {
        bind::check_listener("http", self.listen, self.expose)?;
        check_profile("http", &self.profile)?;
        ensure!(
            (1..=100).contains(&self.max_requests),
            "http.max_requests must be 1..=100"
        );
        ensure!(
            (256..=65_536).contains(&self.max_head_bytes),
            "http.max_head_bytes must be 256..=65536"
        );
        ensure!(
            (1..=256).contains(&self.max_headers),
            "http.max_headers must be 1..=256"
        );
        ensure!(
            self.max_body_bytes <= 1024 * 1024,
            "http.max_body_bytes must be at most 1048576"
        );
        ensure!(
            (1..=4 * 1024 * 1024).contains(&self.max_session_bytes),
            "http.max_session_bytes must be 1..=4194304"
        );
        ensure!(
            (1..=65_536).contains(&self.max_sessions),
            "http.max_sessions must be 1..=65536"
        );
        ensure!(
            (1..=self.max_sessions).contains(&self.max_sessions_per_source),
            "http.max_sessions_per_source must be 1..=http.max_sessions"
        );
        ensure!(
            (1..=3600).contains(&self.idle_timeout_secs),
            "http.idle_timeout_secs must be 1..=3600"
        );
        ensure!(
            (1..=3600).contains(&self.session_timeout_secs),
            "http.session_timeout_secs must be 1..=3600"
        );
        ensure!(
            self.failure_delay_ms <= 10_000,
            "http.failure_delay_ms must be at most 10000"
        );
        // Both values are written into responses (a header and HTML), so restrict them to inert printable text.
        for (name, value) in [
            ("http.server_header", self.server_header()),
            ("http.title", self.title()),
        ] {
            ensure!(
                !value.is_empty()
                    && value.len() <= 64
                    && value
                        .bytes()
                        .all(|b| (b' '..=b'~').contains(&b) && !b"<>&\"'\\".contains(&b)),
                "{name} must be 1-64 printable ASCII characters without <>&\"'\\"
            );
            if let Some(why) = persona::credential_like(value) {
                bail!(
                    "{name} {why}; decoy persona text must never carry credentials or secrets (issue #19)"
                );
            }
        }
        Ok(())
    }
}

/// Sensor-wide, per-source admission limits and event budgets (issue #16), shared by every decoy and applied before
/// each decoy's own `max_sessions` / `max_sessions_per_source`. See [`crate::admission`] and `chimera.example.toml`.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct LimitsConfig {
    /// Concurrent sessions across all decoys.
    pub max_sessions: usize,
    /// Concurrent sessions of one source across all decoys.
    pub max_sessions_per_source: usize,
    /// New connections one source may open back to back (token-bucket size).
    pub connect_burst_per_source: u32,
    /// Sustained new connections per minute per source (token-bucket refill).
    pub connect_per_minute_per_source: u32,
    /// Event budget per source: bytes of serialised events it may produce back to back.
    pub source_burst_bytes: u64,
    /// Event budget per source: sustained bytes of serialised events per day (refilled continuously). One source can
    /// add at most `source_burst_bytes + source_bytes_per_day` to any day's spool.
    pub source_bytes_per_day: u64,
    /// Hard cap on per-source records held in memory; least recently used idle records are evicted beyond it.
    pub max_tracked_sources: usize,
    /// IPv4 sources are aggregated to this prefix length (32: one address per source).
    pub ipv4_prefix_len: u8,
    /// IPv6 sources are aggregated to this prefix length (64: one subnet per source).
    pub ipv6_prefix_len: u8,
    /// At most one `session.rejected` per source per this many seconds; the rest are counted in `suppressed`.
    pub reject_report_interval_secs: u64,
    /// Sensor-wide cap on `session.rejected` events per minute; capped reports are counted into `suppressed`.
    pub max_reject_reports_per_minute: u32,
}

impl Default for LimitsConfig {
    fn default() -> Self {
        Self {
            max_sessions: 512,
            max_sessions_per_source: 8,
            connect_burst_per_source: 20,
            connect_per_minute_per_source: 30,
            source_burst_bytes: 1024 * 1024,
            source_bytes_per_day: 8 * 1024 * 1024,
            max_tracked_sources: 16_384,
            ipv4_prefix_len: 32,
            ipv6_prefix_len: 64,
            reject_report_interval_secs: 60,
            max_reject_reports_per_minute: 120,
        }
    }
}

impl LimitsConfig {
    /// Validate, including against the spool's daily cap.
    pub fn validate(&self, spool: &SpoolConfig) -> Result<()> {
        ensure!(
            (1..=131_072).contains(&self.max_sessions),
            "limits.max_sessions must be 1..=131072"
        );
        ensure!(
            (1..=self.max_sessions).contains(&self.max_sessions_per_source),
            "limits.max_sessions_per_source must be 1..=limits.max_sessions"
        );
        ensure!(
            (1..=10_000).contains(&self.connect_burst_per_source),
            "limits.connect_burst_per_source must be 1..=10000"
        );
        ensure!(
            (1..=60_000).contains(&self.connect_per_minute_per_source),
            "limits.connect_per_minute_per_source must be 1..=60000"
        );
        let min_budget = chimera_event::MAX_EVENT_BYTES as u64;
        ensure!(
            self.source_burst_bytes >= min_budget,
            "limits.source_burst_bytes must be at least {min_budget} (one maximum-size event)"
        );
        ensure!(
            self.source_bytes_per_day >= min_budget,
            "limits.source_bytes_per_day must be at least {min_budget}"
        );
        ensure!(
            self.source_burst_bytes
                .saturating_add(self.source_bytes_per_day)
                <= spool.max_daily_bytes / 2,
            "limits.source_burst_bytes + limits.source_bytes_per_day must be at most half of spool.max_daily_bytes \
             ({}), so that one source cannot fill a day's spool",
            spool.max_daily_bytes / 2
        );
        ensure!(
            self.max_tracked_sources > self.max_sessions && self.max_tracked_sources <= 1_048_576,
            "limits.max_tracked_sources must be greater than limits.max_sessions and at most 1048576"
        );
        ensure!(
            (8..=32).contains(&self.ipv4_prefix_len),
            "limits.ipv4_prefix_len must be 8..=32"
        );
        ensure!(
            (16..=128).contains(&self.ipv6_prefix_len),
            "limits.ipv6_prefix_len must be 16..=128"
        );
        ensure!(
            (1..=3600).contains(&self.reject_report_interval_secs),
            "limits.reject_report_interval_secs must be 1..=3600"
        );
        ensure!(
            (1..=60_000).contains(&self.max_reject_reports_per_minute),
            "limits.max_reject_reports_per_minute must be 1..=60000"
        );
        Ok(())
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SensorConfig {
    /// Operator-set display name (#13), written into every event as `sensor.display_name`. Display only: the SIEM
    /// keys the sensor by its generated `sensor_id`. See [`crate::identity::validate_name`] for the allowed form.
    pub name: String,
    /// Directory holding the sensor's own state: the persisted `sensor_id` (`sensor-id`, created on first run, see
    /// [`crate::identity`]). Keep it across upgrades and back it up: losing it gives the sensor a new identity.
    /// Default `state`, relative to the working directory.
    #[serde(default = "default_state_dir")]
    pub state_dir: PathBuf,
    /// No longer accepted (#13): the sensor generates and persists its `sensor_id`. Present only so that an old
    /// configuration fails with a migration hint instead of a bare "unknown field".
    #[serde(default, rename = "sensor_id")]
    pub legacy_sensor_id: Option<toml::Value>,
    pub deployment_id: String,
    /// SIEM tenant written into every event (`tenant`, required): a lowercase slug, see
    /// [`chimera_event::TENANT_PATTERN`].
    pub tenant: String,
    /// `lab` (default) or `production`. Only `production` data is eligible for training. The sensor signs every event
    /// (#57); the SIEM ingests `production` events only when the signature verifies against the key enrolled for
    /// this sensor and tenant.
    #[serde(default)]
    pub environment: Environment,
    /// Capacity of the queue between decoys and the spool writer.
    #[serde(default = "default_queue_capacity")]
    pub queue_capacity: usize,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct SpoolConfig {
    /// Directory for `events-YYYY-MM-DD.jsonl` files.
    pub dir: PathBuf,
    /// Daily files older than this many days (by UTC file date) are deleted; with `ship_state_dir` set, only once
    /// the shipper has sent them. 0 keeps only today's file.
    pub retention_days: u32,
    /// Size cap for one day's file; events beyond it are dropped and counted.
    pub max_daily_bytes: u64,
    /// The shipper's state directory (`[ship] state_dir` in `chimera-ship.toml`). When set, retention reads the
    /// shipper's committed cursor (read-only) and keeps spool files that are not shipped yet. Unset (the default):
    /// retention by age only, for sensors that do not ship.
    pub ship_state_dir: Option<PathBuf>,
    /// Hard ceiling, shipping-aware retention only: unshipped files older than this many days are deleted anyway
    /// (logged at error level and counted).
    pub unshipped_max_days: u32,
    /// Hard ceiling, shipping-aware retention only: while the spool is larger than this, the oldest files are
    /// deleted, shipped or not (never today's).
    pub max_total_bytes: u64,
    /// Give the sensor account's group read access to the spool (directory `0750`, files `0640`) and to the
    /// sensor's `sensor-id` (`0640`, in a `0750` state directory), so that a shipper running as its own user in that
    /// group can read them (#17, `packaging/`). Off by default: owner-only (`0700`/`0600`). The signing key and the
    /// capture key always stay owner-only. Unix only.
    pub share_with_group: bool,
}

/// Upper bound for `spool.retention_days` and `spool.unshipped_max_days` (ten years).
pub const MAX_RETENTION_DAYS: u32 = 3650;
/// Upper bound for `spool.max_daily_bytes` (1 TiB).
pub const MAX_SPOOL_BYTES: u64 = 1 << 40;
/// Upper bound for `spool.max_total_bytes` (16 TiB).
pub const MAX_SPOOL_TOTAL_BYTES: u64 = 16 << 40;

/// Default `unshipped_max_days`: twice the default retention.
pub const DEFAULT_UNSHIPPED_MAX_DAYS: u32 = 60;
/// Default `max_total_bytes`: 4 GiB, sixteen days at the default daily cap.
pub const DEFAULT_MAX_TOTAL_BYTES: u64 = 4 * 1024 * 1024 * 1024;

impl Default for SpoolConfig {
    fn default() -> Self {
        Self {
            dir: PathBuf::from("spool"),
            retention_days: 30,
            max_daily_bytes: 256 * 1024 * 1024,
            ship_state_dir: None,
            unshipped_max_days: DEFAULT_UNSHIPPED_MAX_DAYS,
            max_total_bytes: DEFAULT_MAX_TOTAL_BYTES,
            share_with_group: false,
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct CaptureConfig {
    /// How passwords (and the raw input that contains them) are recorded (#24). Unset means the default,
    /// `hmac_sha256`, which needs `key_file` and `key_id`. `none` records the length only (`omit` is still accepted as
    /// an alias). `plain` needs `allow_plain = true`. `sha256` (unkeyed) is deprecated and refused.
    pub password: Option<PasswordMode>,
    /// File holding the per-deployment HMAC key as hex (`chimera-sensor gen-key` writes one). Must be accessible by
    /// its owner only on Unix. Relative paths are relative to the working directory. Used only with `hmac_sha256`.
    pub key_file: Option<PathBuf>,
    /// Label recorded with every keyed hash (`key_id` in events); an operator-chosen name for the key, never key
    /// material. Change it whenever the key is rotated. Used only with `hmac_sha256`.
    pub key_id: Option<String>,
    /// Explicit opt-in required for `password = "plain"`, which stores credentials in clear text.
    pub allow_plain: bool,
    /// Raw input bytes kept per session in `session.end`; only under `plain` (no raw bytes are kept otherwise). At
    /// most [`MAX_RAW_INPUT_BYTES`], so that `session.end` (base64 grows it by a third) fits the 64 KiB event limit.
    pub raw_input_max_bytes: usize,
}

impl Default for CaptureConfig {
    fn default() -> Self {
        Self {
            password: None,
            key_file: None,
            key_id: None,
            allow_plain: false,
            raw_input_max_bytes: 4096,
        }
    }
}

/// Largest `capture.raw_input_max_bytes` (#71): 32 KiB is 43 692 bytes of base64, leaving ample room in a 64 KiB
/// `session.end` event for the rest of the summary and the signature.
pub const MAX_RAW_INPUT_BYTES: usize = 32 * 1024;

/// Largest `profile` length. The profile is in every event, so it must stay small (#71).
pub const MAX_PROFILE_LEN: usize = 64;

/// Check a decoy `profile`: 1-64 characters of `[A-Za-z0-9._:-]`, and never the reserved
/// [`chimera_event::SENSOR_WIDE`].
fn check_profile(section: &str, profile: &str) -> Result<()> {
    ensure!(
        (1..=MAX_PROFILE_LEN).contains(&profile.len())
            && profile
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"._:-".contains(&b)),
        "{section}.profile must be 1-{MAX_PROFILE_LEN} characters of [A-Za-z0-9._:-]"
    );
    ensure!(
        profile != chimera_event::SENSOR_WIDE,
        "{section}.profile \"{}\" is reserved for sensor-wide sensor.health events (#123)",
        chimera_event::SENSOR_WIDE
    );
    Ok(())
}

/// The default password mode (#24).
pub const DEFAULT_PASSWORD_MODE: PasswordMode = PasswordMode::HmacSha256;

impl CaptureConfig {
    /// The effective password mode (the default when unset).
    pub fn mode(&self) -> PasswordMode {
        self.password.unwrap_or(DEFAULT_PASSWORD_MODE)
    }

    pub fn validate(&self) -> Result<()> {
        ensure!(
            self.raw_input_max_bytes <= MAX_RAW_INPUT_BYTES,
            "capture.raw_input_max_bytes must be at most {MAX_RAW_INPUT_BYTES} (the 64 KiB per-event limit, #71)"
        );
        let mode = self.mode();
        match mode {
            PasswordMode::HmacSha256 => {
                if self.key_file.is_none() || self.key_id.is_none() {
                    let missing = match (&self.key_file, &self.key_id) {
                        (None, None) => "capture.key_file and capture.key_id are",
                        (None, Some(_)) => "capture.key_file is",
                        _ => "capture.key_id is",
                    };
                    let why = if self.password.is_none() {
                        "capture.password is not set, and the default is now \"hmac_sha256\" (keyed hash, issue #24)"
                    } else {
                        "capture.password = \"hmac_sha256\""
                    };
                    bail!(
                        "{why}, which needs a per-deployment key, but {missing} not set. Create a key with \
                         `chimera-sensor gen-key --out chimera-capture.key`, then set capture.key_file to that path \
                         and capture.key_id to a label for it (for example \"lab-2026-11\"). To record password \
                         lengths only, set capture.password = \"none\". Plain-text capture is no longer the default."
                    );
                }
                if let Some(id) = &self.key_id {
                    ensure!(
                        !id.is_empty()
                            && id.len() <= 128
                            && id
                                .bytes()
                                .all(|b| b.is_ascii_alphanumeric() || b"._:-".contains(&b)),
                        "capture.key_id must be 1-128 characters of [A-Za-z0-9._:-] (a label, never key material)"
                    );
                }
            }
            PasswordMode::Sha256 => bail!(
                "capture.password = \"sha256\" (unkeyed SHA-256) is deprecated and no longer written: unkeyed \
                 hashes of common passwords are reversed by lookup. Use the default \"hmac_sha256\" (see \
                 `chimera-sensor gen-key`) or \"none\""
            ),
            PasswordMode::LengthOnly | PasswordMode::Plain => {
                for (name, set) in [
                    ("capture.key_file", self.key_file.is_some()),
                    ("capture.key_id", self.key_id.is_some()),
                ] {
                    ensure!(
                        !set,
                        "{name} is only used with capture.password = \"hmac_sha256\"; remove it or switch modes"
                    );
                }
            }
        }
        if mode == PasswordMode::Plain {
            ensure!(
                self.allow_plain,
                "capture.password = \"plain\" stores captured passwords in clear text and needs the explicit \
                 opt-in capture.allow_plain = true (a warning is then logged at every start)"
            );
        } else {
            ensure!(
                !self.allow_plain,
                "capture.allow_plain = true is only valid with capture.password = \"plain\""
            );
        }
        Ok(())
    }

    /// Build the capture policy, loading and checking the key file for `hmac_sha256`. Call on a validated config.
    pub fn password_policy(&self) -> Result<PasswordPolicy> {
        Ok(match self.mode() {
            PasswordMode::HmacSha256 => {
                let (Some(file), Some(key_id)) = (&self.key_file, &self.key_id) else {
                    bail!("capture.key_file and capture.key_id are required for \"hmac_sha256\"");
                };
                PasswordPolicy::HmacSha256(Arc::new(key::load_key_file(file, key_id)?))
            }
            PasswordMode::LengthOnly => PasswordPolicy::LengthOnly,
            PasswordMode::Plain if self.allow_plain => PasswordPolicy::Plain,
            PasswordMode::Plain => {
                bail!("capture.password = \"plain\" needs capture.allow_plain = true")
            }
            PasswordMode::Sha256 => {
                bail!("capture.password = \"sha256\" is deprecated and refused")
            }
        })
    }
}

/// `[ssh]`: the SSH decoy (#22): `ssh.handshake` (phase 1) and, after the key exchange, every password and
/// keyboard-interactive attempt as `auth.attempt` and publickey offers in `session.end` (phase 2, agreed with the
/// SIEM). Nothing ever authenticates. Runs only when the table is present (off by default).
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct SshConfig {
    /// Listen address: an IP literal with a port. Defaults to loopback; any other address needs `expose = true`.
    #[serde(deserialize_with = "crate::bind::deserialize_listen")]
    pub listen: SocketAddr,
    /// Explicit opt-in to listen on a non-loopback address. Off by default; rejected with a loopback `listen`.
    pub expose: bool,
    /// Persona name recorded in events. A name from the built-in catalogue ([`crate::profiles::SSH`]) also selects
    /// the profile's identification string.
    pub profile: String,
    /// The server identification string sent first (`SSH-2.0-<softwareversion>[ <comments>]`, without CR LF).
    /// Unset: the profile's. An explicit value wins over the profile.
    pub server_version: Option<String>,
    pub idle_timeout_secs: u64,
    pub session_timeout_secs: u64,
    pub max_sessions: usize,
    pub max_sessions_per_source: usize,
    /// Most bytes read from one connection (everything the client sends, encrypted or not).
    pub max_session_bytes: u64,
    /// Credential attempts per connection (password requests and keyboard-interactive rounds together), 1..=10;
    /// then the session ends with `max_attempts` (#22 phase 2).
    pub max_attempts: u32,
    /// Every refused authentication request takes this long, in milliseconds (at most 10000).
    pub failure_delay_ms: u64,
    /// Sessions that may be in the key exchange at the same moment, across the whole decoy, 1..=256. A slot is taken
    /// only once the client's identification line, its key exchange offer and its complete next packet are in.
    pub handshake_slots: usize,
    /// Handshake slots one source may hold at once, 1..=`handshake_slots`. A source is one IPv4 address, or one IPv6
    /// prefix of `handshake_ipv6_prefix` bits.
    pub handshake_slots_per_source: usize,
    /// The longest a session holds its handshake slot after it was granted, in milliseconds, 100..=5000. The slot is
    /// normally given back sooner: as soon as the decoy has written its key exchange reply, or when the session ends.
    /// The session itself goes on.
    pub handshake_slot_ms: u64,
    /// IPv6 sources sharing this many leading bits count as one source for `handshake_slots_per_source` and for the
    /// per-prefix key exchange rate, 32..=128.
    pub handshake_ipv6_prefix: u8,
    /// Key exchanges one address (IPv4, or a whole IPv6 address) may start back to back, 1..=10000. A session over the
    /// limit ends before its key exchange with `session.end` reason `rate_limited` ([`crate::handshake_rate`]).
    pub handshake_start_burst: u32,
    /// The rate, per minute, at which one address may start key exchanges once its burst is used, 1..=60000.
    pub handshake_starts_per_minute: u32,
    /// Key exchanges all IPv6 addresses of one `handshake_ipv6_prefix` prefix may start back to back together,
    /// `handshake_start_burst`..=10000. IPv4 sources are limited per address only.
    pub handshake_start_burst_per_prefix: u32,
    /// The rate, per minute, at which one IPv6 prefix may start key exchanges once its burst is used,
    /// `handshake_starts_per_minute`..=60000.
    pub handshake_starts_per_minute_per_prefix: u32,
    /// Sources tracked for the key exchange rate, per table (addresses, IPv6 prefixes), 64..=131072. When a table is
    /// full, the least recently seen source is forgotten. 131072 keeps both full tables under 64 MiB.
    pub handshake_rate_max_tracked: usize,
}

impl Default for SshConfig {
    fn default() -> Self {
        Self {
            listen: SocketAddr::from(([127, 0, 0, 1], 2222)),
            expose: false,
            profile: crate::profiles::DEFAULT_SSH.into(),
            server_version: None,
            idle_timeout_secs: 30,
            session_timeout_secs: 60,
            max_sessions: 256,
            max_sessions_per_source: 4,
            max_session_bytes: 64 * 1024,
            max_attempts: 3,
            failure_delay_ms: 1000,
            handshake_slots: crate::ssh::MAX_CONCURRENT_HANDSHAKES,
            handshake_slots_per_source: crate::ssh::MAX_HANDSHAKES_PER_SOURCE,
            handshake_slot_ms: crate::ssh::HANDSHAKE_SLOT_MS,
            handshake_ipv6_prefix: crate::ssh::HANDSHAKE_IPV6_PREFIX_LEN,
            handshake_start_burst: crate::handshake_rate::DEFAULT_START_BURST,
            handshake_starts_per_minute: crate::handshake_rate::DEFAULT_STARTS_PER_MINUTE,
            handshake_start_burst_per_prefix: crate::handshake_rate::DEFAULT_START_BURST_PER_PREFIX,
            handshake_starts_per_minute_per_prefix:
                crate::handshake_rate::DEFAULT_STARTS_PER_MINUTE_PER_PREFIX,
            handshake_rate_max_tracked: crate::handshake_rate::DEFAULT_MAX_TRACKED,
        }
    }
}

impl SshConfig {
    /// The effective identification string: an explicit `server_version` wins over the profile's.
    pub fn server_version(&self) -> String {
        self.server_version.clone().unwrap_or_else(|| {
            crate::profiles::ssh_or_default(&self.profile)
                .server_version
                .into()
        })
    }

    pub fn idle_timeout(&self) -> Duration {
        Duration::from_secs(self.idle_timeout_secs)
    }

    pub fn session_timeout(&self) -> Duration {
        Duration::from_secs(self.session_timeout_secs)
    }

    pub fn handshake_slot_max(&self) -> Duration {
        Duration::from_millis(self.handshake_slot_ms)
    }

    pub fn failure_delay(&self) -> Duration {
        Duration::from_millis(self.failure_delay_ms)
    }

    pub fn validate(&self) -> Result<()> {
        bind::check_listener("ssh", self.listen, self.expose)?;
        ensure!(
            (1..=10).contains(&self.max_attempts),
            "ssh.max_attempts must be 1..=10"
        );
        ensure!(
            self.failure_delay_ms <= 10_000,
            "ssh.failure_delay_ms must be at most 10000"
        );
        check_profile("ssh", &self.profile)?;
        ensure!(
            (256..=1024 * 1024).contains(&self.max_session_bytes),
            "ssh.max_session_bytes must be 256..=1048576"
        );
        ensure!(
            (1..=65_536).contains(&self.max_sessions),
            "ssh.max_sessions must be 1..=65536"
        );
        ensure!(
            (1..=self.max_sessions).contains(&self.max_sessions_per_source),
            "ssh.max_sessions_per_source must be 1..=ssh.max_sessions"
        );
        ensure!(
            (1..=3600).contains(&self.idle_timeout_secs),
            "ssh.idle_timeout_secs must be 1..=3600"
        );
        ensure!(
            (1..=3600).contains(&self.session_timeout_secs),
            "ssh.session_timeout_secs must be 1..=3600"
        );
        ensure!(
            (1..=256).contains(&self.handshake_slots),
            "ssh.handshake_slots must be 1..=256"
        );
        ensure!(
            (1..=self.handshake_slots).contains(&self.handshake_slots_per_source),
            "ssh.handshake_slots_per_source must be 1..=ssh.handshake_slots"
        );
        ensure!(
            (100..=5000).contains(&self.handshake_slot_ms),
            "ssh.handshake_slot_ms must be 100..=5000"
        );
        ensure!(
            (32..=128).contains(&self.handshake_ipv6_prefix),
            "ssh.handshake_ipv6_prefix must be 32..=128"
        );
        ensure!(
            (1..=10_000).contains(&self.handshake_start_burst),
            "ssh.handshake_start_burst must be 1..=10000"
        );
        ensure!(
            (1..=60_000).contains(&self.handshake_starts_per_minute),
            "ssh.handshake_starts_per_minute must be 1..=60000"
        );
        ensure!(
            (self.handshake_start_burst..=10_000).contains(&self.handshake_start_burst_per_prefix),
            "ssh.handshake_start_burst_per_prefix must be ssh.handshake_start_burst..=10000"
        );
        ensure!(
            (self.handshake_starts_per_minute..=60_000)
                .contains(&self.handshake_starts_per_minute_per_prefix),
            "ssh.handshake_starts_per_minute_per_prefix must be ssh.handshake_starts_per_minute..=60000"
        );
        ensure!(
            (64..=131_072).contains(&self.handshake_rate_max_tracked),
            "ssh.handshake_rate_max_tracked must be 64..=131072"
        );
        let version = self.server_version();
        // RFC 4253 section 4.2: `SSH-2.0-softwareversion SP comments`, at most 255 bytes with CR LF; the software
        // version is printable ASCII without spaces or minus signs.
        let software = version.strip_prefix("SSH-2.0-").unwrap_or_default();
        let (software, comments) = software.split_once(' ').unwrap_or((software, ""));
        ensure!(
            version.len() <= 253
                && !software.is_empty()
                && software.bytes().all(|b| b.is_ascii_graphic() && b != b'-')
                && comments.bytes().all(|b| (b' '..=b'~').contains(&b)),
            "ssh.server_version must be SSH-2.0-<software version>[ <comments>], printable ASCII, at most 253 \
             bytes, with no spaces or minus signs in the software version"
        );
        if let Some(why) = persona::credential_like(&version) {
            bail!(
                "ssh.server_version {why}; decoy persona text must never carry credentials or secrets (issue #19)"
            );
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct TelnetConfig {
    /// Listen address: an IP literal with a port (hostnames are rejected). Defaults to loopback; any other address
    /// needs `expose = true` (issue #15, see [`crate::bind`]).
    #[serde(deserialize_with = "crate::bind::deserialize_listen")]
    pub listen: SocketAddr,
    /// Explicit opt-in to listen on a non-loopback address. Off by default; rejected with a loopback `listen`.
    pub expose: bool,
    /// Persona name recorded in events. A name from the built-in catalogue ([`crate::profiles::TELNET`]) also
    /// selects the profile's prompts and text (#23).
    pub profile: String,
    /// Shown in the `<hostname> login:` prompt. Unset: the profile's. An explicit value wins over the profile.
    pub hostname: Option<String>,
    /// Text sent before the first prompt (`\n` is sent as CR LF; empty for none). Unset: the profile's. An explicit
    /// value, including an empty one, wins over the profile.
    pub banner: Option<String>,
    pub max_attempts: u32,
    pub idle_timeout_secs: u64,
    pub session_timeout_secs: u64,
    pub max_sessions: usize,
    pub max_sessions_per_source: usize,
    pub max_line_bytes: usize,
    pub max_session_bytes: u64,
    /// Delay before `Login incorrect`, as real systems do.
    pub failure_delay_ms: u64,
    /// Emit a `command.attempt` event for each line typed at the username prompt that looks like a shell command
    /// (#103, agreed with the SIEM as field rev 1; ADR 0005). Off by default.
    pub command_events: bool,
}

impl Default for TelnetConfig {
    fn default() -> Self {
        Self {
            listen: SocketAddr::from(([127, 0, 0, 1], 2323)),
            expose: false,
            profile: crate::profiles::DEFAULT_TELNET.into(),
            hostname: None,
            banner: None,
            max_attempts: 3,
            idle_timeout_secs: 30,
            session_timeout_secs: 120,
            max_sessions: 256,
            max_sessions_per_source: 4,
            max_line_bytes: 256,
            max_session_bytes: 16 * 1024,
            failure_delay_ms: 1000,
            command_events: false,
        }
    }
}

/// The effective Telnet persona: the profile with explicit settings applied (#23).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TelnetPersona {
    pub hostname: String,
    pub banner: String,
    pub login_prompt: String,
    pub password_prompt: &'static str,
    pub failure: &'static str,
}

impl TelnetConfig {
    /// The effective persona: explicit `hostname` and `banner` win over the profile's.
    pub fn persona(&self) -> TelnetPersona {
        let p = crate::profiles::telnet_or_default(&self.profile);
        let hostname = self.hostname.clone().unwrap_or_else(|| p.hostname.into());
        TelnetPersona {
            login_prompt: p.login_prompt.replace(crate::profiles::HOSTNAME, &hostname),
            banner: self.banner.clone().unwrap_or_else(|| p.banner.into()),
            hostname,
            password_prompt: p.password_prompt,
            failure: p.failure,
        }
    }

    pub fn idle_timeout(&self) -> Duration {
        Duration::from_secs(self.idle_timeout_secs)
    }

    pub fn session_timeout(&self) -> Duration {
        Duration::from_secs(self.session_timeout_secs)
    }

    pub fn failure_delay(&self) -> Duration {
        Duration::from_millis(self.failure_delay_ms)
    }

    pub fn validate(&self) -> Result<()> {
        bind::check_listener("telnet", self.listen, self.expose)?;
        check_profile("telnet", &self.profile)?;
        ensure!(
            (1..=10).contains(&self.max_attempts),
            "telnet.max_attempts must be 1..=10"
        );
        ensure!(
            (1..=4096).contains(&self.max_line_bytes),
            "telnet.max_line_bytes must be 1..=4096"
        );
        ensure!(
            (1..=1024 * 1024).contains(&self.max_session_bytes),
            "telnet.max_session_bytes must be 1..=1048576"
        );
        ensure!(
            (1..=65_536).contains(&self.max_sessions),
            "telnet.max_sessions must be 1..=65536"
        );
        ensure!(
            (1..=self.max_sessions).contains(&self.max_sessions_per_source),
            "telnet.max_sessions_per_source must be 1..=telnet.max_sessions"
        );
        ensure!(
            (1..=3600).contains(&self.idle_timeout_secs),
            "telnet.idle_timeout_secs must be 1..=3600"
        );
        ensure!(
            (1..=3600).contains(&self.session_timeout_secs),
            "telnet.session_timeout_secs must be 1..=3600"
        );
        ensure!(
            self.failure_delay_ms <= 10_000,
            "telnet.failure_delay_ms must be at most 10000"
        );
        let persona = self.persona();
        ensure!(
            !persona.hostname.is_empty()
                && persona.hostname.len() <= 64
                && persona
                    .hostname
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'.'),
            "telnet.hostname must be 1-64 characters of [A-Za-z0-9.-]"
        );
        ensure!(
            persona.banner.len() <= 2048,
            "telnet.banner must be at most 2048 bytes"
        );
        ensure!(
            !persona
                .banner
                .chars()
                .any(|c| c.is_control() && c != '\n' && c != '\t'),
            "telnet.banner must not contain control characters other than newline and tab"
        );
        for (name, value) in [
            ("telnet.hostname", &persona.hostname),
            ("telnet.banner", &persona.banner),
        ] {
            if let Some(why) = persona::credential_like(value) {
                bail!(
                    "{name} {why}; decoy persona text must never carry credentials or secrets (issue #19)"
                );
            }
        }
        Ok(())
    }
}

fn default_queue_capacity() -> usize {
    4096
}

fn default_state_dir() -> PathBuf {
    PathBuf::from("state")
}

impl Config {
    /// Provenance written into every event: the persisted `sensor_id` (#13) with this configuration's display name,
    /// deployment and environment. Each decoy fills in `decoy` and `profile`.
    pub fn sensor_info(&self, sensor_id: Uuid) -> SensorInfo {
        SensorInfo {
            sensor_id: sensor_id.hyphenated().to_string(),
            display_name: Some(self.sensor.name.clone()),
            deployment_id: self.sensor.deployment_id.clone(),
            environment: self.sensor.environment,
            decoy: String::new(),
            profile: String::new(),
            software: concat!("chimera-sensor ", env!("CARGO_PKG_VERSION")).into(),
        }
    }

    pub fn load(path: &Path) -> Result<Self> {
        let text = std::fs::read_to_string(path)
            .with_context(|| format!("reading config {}", path.display()))?;
        Self::parse(&text).with_context(|| format!("in config {}", path.display()))
    }

    pub fn parse(text: &str) -> Result<Self> {
        let config: Self = toml::from_str(text)?;
        config.validate()?;
        Ok(config)
    }

    pub fn validate(&self) -> Result<()> {
        ensure!(
            self.sensor.legacy_sensor_id.is_none(),
            "sensor.sensor_id is no longer set in the configuration (issue #13): the sensor generates a random \
             sensor_id on first run and keeps it in sensor.state_dir. Remove sensor_id, and set sensor.name to the \
             display name (for example the old sensor_id value)"
        );
        identity::validate_name(&self.sensor.name)?;
        ensure!(
            !self.sensor.state_dir.as_os_str().is_empty(),
            "sensor.state_dir must not be empty"
        );
        ensure!(
            self.sensor.state_dir != self.spool.dir,
            "sensor.state_dir must differ from spool.dir"
        );
        ensure!(
            self.spool.ship_state_dir.as_ref() != Some(&self.sensor.state_dir),
            "sensor.state_dir must differ from spool.ship_state_dir (the shipper's state directory)"
        );
        let value = &self.sensor.deployment_id;
        ensure!(
            !value.is_empty()
                && value.len() <= 128
                && value
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"-_.:".contains(&b)),
            "sensor.deployment_id must be 1-128 characters of [A-Za-z0-9-_.:]"
        );
        ensure!(
            chimera_event::is_valid_tenant(&self.sensor.tenant),
            "sensor.tenant must be 1-63 characters of [a-z0-9-], starting and ending with a letter or digit"
        );
        ensure!(
            (1..=1_000_000).contains(&self.sensor.queue_capacity),
            "sensor.queue_capacity must be 1..=1000000"
        );
        self.capture.validate()?;
        ensure!(
            (4096..=MAX_SPOOL_BYTES).contains(&self.spool.max_daily_bytes),
            "spool.max_daily_bytes must be 4096..={MAX_SPOOL_BYTES}"
        );
        ensure!(
            self.spool.retention_days <= MAX_RETENTION_DAYS,
            "spool.retention_days must be 0..={MAX_RETENTION_DAYS}"
        );
        ensure!(
            !self.spool.dir.as_os_str().is_empty(),
            "spool.dir must not be empty"
        );
        self.limits.validate(&self.spool)?;
        if self.spool.ship_state_dir.is_some() {
            ensure!(
                (self.spool.retention_days..=MAX_RETENTION_DAYS)
                    .contains(&self.spool.unshipped_max_days),
                "spool.unshipped_max_days must be at least spool.retention_days and at most {MAX_RETENTION_DAYS}"
            );
            ensure!(
                (self.spool.max_daily_bytes..=MAX_SPOOL_TOTAL_BYTES)
                    .contains(&self.spool.max_total_bytes),
                "spool.max_total_bytes must be at least spool.max_daily_bytes and at most {MAX_SPOOL_TOTAL_BYTES}"
            );
        }
        if let Some(t) = &self.telnet {
            t.validate()?;
        }
        if let Some(h) = &self.http {
            h.validate()?;
        }
        if let Some(s) = &self.ssh {
            s.validate()?;
        }
        let listens = [
            self.telnet.as_ref().map(|t| ("telnet", t.listen)),
            self.http.as_ref().map(|h| ("http", h.listen)),
            self.ssh.as_ref().map(|s| ("ssh", s.listen)),
        ];
        for (i, a) in listens.iter().flatten().enumerate() {
            for b in listens.iter().flatten().skip(i + 1) {
                ensure!(a.1 != b.1, "{}.listen and {}.listen must differ", a.0, b.0);
            }
        }
        if self.telnet.is_none() && self.http.is_none() && self.ssh.is_none() {
            bail!("no decoy configured: add a [telnet], [http] and/or [ssh] table");
        }
        self.metrics.validate()?;
        self.health.validate()?;
        if let Some(m) = self.metrics.listen {
            let decoys = [
                self.telnet.as_ref().map(|t| t.listen),
                self.http.as_ref().map(|h| h.listen),
                self.ssh.as_ref().map(|s| s.listen),
            ];
            ensure!(
                !decoys.contains(&Some(m)),
                "metrics.listen must differ from every decoy's listen address"
            );
        }
        Ok(())
    }

    /// A short summary for `check-config`, safe to paste into a ticket: no paths, banners, host names, titles, key
    /// material or key ids; only the settings that decide what the sensor does. Call on a validated config.
    pub fn summary(&self) -> Vec<String> {
        let mut out = vec![
            format!(
                "sensor: tenant {}, environment {}, queue {}",
                self.sensor.tenant,
                format!("{:?}", self.sensor.environment).to_lowercase(),
                self.sensor.queue_capacity
            ),
            format!(
                "spool: retention {} days, daily cap {} bytes, {}",
                self.spool.retention_days,
                self.spool.max_daily_bytes,
                if self.spool.ship_state_dir.is_some() {
                    format!(
                        "shipping-aware (unshipped kept up to {} days, total cap {} bytes)",
                        self.spool.unshipped_max_days, self.spool.max_total_bytes
                    )
                } else {
                    "retention by age only".to_owned()
                }
            ),
        ];
        let decoy = |name: &str, listen: SocketAddr, expose: bool, profile: &str| {
            format!(
                "{name}: listen {listen}{}, profile {profile}",
                if expose { " (expose = true)" } else { "" }
            )
        };
        if let Some(t) = &self.telnet {
            out.push(decoy("telnet", t.listen, t.expose, &t.profile));
        }
        if let Some(h) = &self.http {
            out.push(decoy("http", h.listen, h.expose, &h.profile));
        }
        if let Some(s) = &self.ssh {
            out.push(decoy("ssh", s.listen, s.expose, &s.profile));
        }
        out.push(match self.metrics.listen {
            Some(m) => format!(
                "metrics: endpoint {m}{}",
                if self.metrics.expose {
                    " (expose = true)"
                } else {
                    ""
                }
            ),
            None => "metrics: no endpoint".to_owned(),
        });
        out.push(format!(
            "sandbox: landlock {}",
            self.sandbox.landlock.as_str()
        ));
        out.push(match self.health.event_interval_secs {
            0 => "health: sensor.health off".to_owned(),
            n => format!("health: sensor.health every {n} s"),
        });
        out.push(match self.health.heartbeat_secs {
            0 => "health: sensor.heartbeat off".to_owned(),
            n => format!("health: sensor.heartbeat every {n} s (±10%)"),
        });
        out
    }

    /// Decoy listeners opted in to a non-loopback address (`expose = true`). Call on a validated config.
    pub fn exposed_listeners(&self) -> Vec<ExposedListener> {
        let telnet = self.telnet.as_ref().map(|t| ("telnet", t.listen, t.expose));
        let http = self.http.as_ref().map(|h| ("http", h.listen, h.expose));
        let ssh = self.ssh.as_ref().map(|s| ("ssh", s.listen, s.expose));
        telnet
            .into_iter()
            .chain(http)
            .chain(ssh)
            .filter(|(_, _, expose)| *expose)
            .filter_map(|(decoy, listen, _)| {
                let scope = bind::classify(listen.ip()).ok()?;
                (!scope.is_loopback()).then_some(ExposedListener {
                    decoy,
                    listen,
                    scope,
                })
            })
            .collect()
    }

    /// Logs one warning per exposed listener (and nothing when every decoy is on loopback).
    pub fn log_exposure_warnings(&self) {
        for exposed in self.exposed_listeners() {
            tracing::warn!(
                decoy = exposed.decoy,
                listen = %exposed.listen,
                environment = ?self.sensor.environment,
                "{}",
                exposed.warning()
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A `[capture]` table for `hmac_sha256`, appended by [`parse`]. Parsing never reads the key file.
    const KEYED: &str = "[capture]\nkey_file = \"capture.key\"\nkey_id = \"test-k1\"\n";

    /// Parse a config that has no `[capture]` table, with the keyed default completed by [`KEYED`].
    fn parse(text: &str) -> Result<Config> {
        Config::parse(&format!("{text}\n{KEYED}"))
    }

    #[test]
    fn minimal_config_uses_safe_defaults() {
        let c = parse(
            "[sensor]\nname = \"lab-01\"\ndeployment_id = \"scs-lab\"\ntenant = \"scs\"\n[telnet]\n",
        )
        .unwrap();
        assert_eq!(c.sensor.environment, Environment::Lab);
        let t = c.telnet.unwrap();
        assert!(t.listen.ip().is_loopback());
        assert_eq!(t.max_attempts, 3);
        assert_eq!(c.spool.retention_days, 30);
        assert!(c.spool.ship_state_dir.is_none());
        assert_eq!(c.spool.unshipped_max_days, 60);
        assert_eq!(c.spool.max_total_bytes, 4 * 1024 * 1024 * 1024);
        assert_eq!(c.capture.mode(), PasswordMode::HmacSha256);
    }

    #[test]
    fn shipping_aware_retention_ceiling_is_checked() {
        let base = "[sensor]\nname = \"lab-01\"\ndeployment_id = \"scs-lab\"\ntenant = \"scs\"\n[telnet]\n";
        let ok = format!("{base}[spool]\nship_state_dir = \"ship-state\"\n");
        let c = parse(&ok).unwrap();
        assert_eq!(
            c.spool.ship_state_dir.as_deref(),
            Some(Path::new("ship-state"))
        );
        for bad in [
            "ship_state_dir = \"s\"\nretention_days = 90\n",
            "ship_state_dir = \"s\"\nmax_total_bytes = 4096\n",
        ] {
            assert!(parse(&format!("{base}[spool]\n{bad}")).is_err(), "{bad}");
        }
        // Without shipping awareness the ceilings are not used, so they are not checked (existing configs keep working).
        parse(&format!("{base}[spool]\nretention_days = 90\n")).unwrap();
    }

    #[test]
    fn limits_have_safe_defaults_and_are_validated() {
        let base = "[sensor]\nname = \"a\"\ndeployment_id = \"b\"\ntenant = \"t\"\n[telnet]\n";
        let c = parse(base).unwrap();
        let l = &c.limits;
        assert_eq!(l.max_sessions, 512);
        assert_eq!(l.max_sessions_per_source, 8);
        assert_eq!(l.connect_burst_per_source, 20);
        assert_eq!(l.connect_per_minute_per_source, 30);
        assert_eq!(l.source_burst_bytes, 1024 * 1024);
        assert_eq!(l.source_bytes_per_day, 8 * 1024 * 1024);
        assert_eq!(l.max_tracked_sources, 16_384);
        assert_eq!((l.ipv4_prefix_len, l.ipv6_prefix_len), (32, 64));
        assert_eq!(l.reject_report_interval_secs, 60);
        assert_eq!(l.max_reject_reports_per_minute, 120);
        // One source can take at most half of a day's spool budget.
        assert!(l.source_burst_bytes + l.source_bytes_per_day <= c.spool.max_daily_bytes / 2);

        parse(&format!(
            "{base}[limits]\nipv6_prefix_len = 48\nconnect_burst_per_source = 5\n"
        ))
        .unwrap();
        for bad in [
            "max_sessions = 0",
            "max_sessions = 200000",
            "max_sessions_per_source = 0",
            "max_sessions = 4\nmax_sessions_per_source = 5",
            "connect_burst_per_source = 0",
            "connect_per_minute_per_source = 0",
            "source_burst_bytes = 1024",
            "source_bytes_per_day = 1024",
            "source_bytes_per_day = 134217728",
            "max_tracked_sources = 512",
            "max_tracked_sources = 2000000",
            "ipv4_prefix_len = 7",
            "ipv4_prefix_len = 33",
            "ipv6_prefix_len = 15",
            "ipv6_prefix_len = 129",
            "reject_report_interval_secs = 0",
            "max_reject_reports_per_minute = 0",
            "unknown_limit = 1",
        ] {
            assert!(parse(&format!("{base}[limits]\n{bad}\n")).is_err(), "{bad}");
        }
        // The per-source budget is checked against the spool's daily cap.
        let err = format!(
            "{:#}",
            parse(&format!("{base}[spool]\nmax_daily_bytes = 4194304\n")).unwrap_err()
        );
        assert!(err.contains("half of spool.max_daily_bytes"), "{err}");
        parse(&format!(
            "{base}[spool]\nmax_daily_bytes = 4194304\n[limits]\nsource_burst_bytes = 65536\nsource_bytes_per_day = 1048576\n"
        ))
        .unwrap();
    }

    #[test]
    fn persona_text_must_not_carry_credentials() {
        let base = "[sensor]\nname = \"lab-01\"\ndeployment_id = \"scs-lab\"\ntenant = \"scs\"\n";
        for (section, field, value) in [
            ("telnet", "banner", "Default password: admin"),
            ("telnet", "banner", "API key: see sticker"),
            ("telnet", "hostname", "admin-token-01"),
            ("http", "title", "admin:admin@router"),
            ("http", "server_header", "httpd pass 1234"),
        ] {
            let err = parse(&format!("{base}[{section}]\n{field} = \"{value}\"\n"))
                .unwrap_err()
                .to_string();
            assert!(err.contains(&format!("{section}.{field}")), "{err}");
            assert!(err.contains("issue #19"), "{err}");
        }
        parse(&format!(
            "{base}[telnet]\nhostname = \"edge-gw-01\"\nbanner = \"Authorised use only. Compass Bay passage relay; bypass disabled.\"\n[http]\ntitle = \"Admin Console\"\n"
        ))
        .unwrap();
    }

    #[test]
    fn example_config_is_valid() {
        let text = include_str!("../../../chimera.example.toml");
        Config::parse(text).unwrap();
    }

    #[test]
    fn rejects_unknown_fields_and_bad_limits() {
        let base = "[sensor]\nname = \"a\"\ndeployment_id = \"b\"\ntenant = \"t\"\n";
        assert!(parse(&format!("{base}[telnet]\nmax_atempts = 3\n")).is_err());
        assert!(parse(&format!("{base}[telnet]\nmax_attempts = 0\n")).is_err());
        assert!(parse(&format!("{base}[telnet]\nhostname = \"a b\"\n")).is_err());
        assert!(parse(&format!("{base}[telnet]\nbanner = \"\\u001b[2J\"\n")).is_err());
        assert!(parse(base).is_err(), "no decoy configured");
        assert!(parse(&format!("{base}[http]\ntitle = \"<script>\"\n")).is_err());
        assert!(parse(&format!("{base}[http]\nserver_header = \"a\\r\\nX: y\"\n")).is_err());
        assert!(
            parse(&format!(
                "{base}[telnet]\nlisten = \"127.0.0.1:9000\"\n[http]\nlisten = \"127.0.0.1:9000\"\n"
            ))
            .is_err()
        );
    }

    #[test]
    fn every_table_rejects_unknown_keys() {
        let base = "[sensor]\nname = \"a\"\ndeployment_id = \"b\"\ntenant = \"t\"\n";
        let decoy = "[telnet]\n";
        for table in [
            "spool", "limits", "metrics", "health", "sandbox", "telnet", "http", "ssh",
        ] {
            let decoy = if table == "telnet" { "" } else { decoy };
            let text = format!("{base}{decoy}[{table}]\nno_such_setting = 1\n");
            let err = format!("{:#}", parse(&text).unwrap_err());
            assert!(err.contains("no_such_setting"), "[{table}]: {err}");
        }
        let err = format!(
            "{:#}",
            parse(&format!("{base}typo = 1\n{decoy}")).unwrap_err()
        );
        assert!(err.contains("typo"), "[sensor]: {err}");
        let text = format!("{base}{decoy}[capture]\nno_such_setting = 1\n");
        assert!(Config::parse(&text).is_err(), "[capture]");
        assert!(
            Config::parse(&format!("{base}{decoy}[nonsense]\n")).is_err(),
            "unknown table"
        );
    }

    #[test]
    fn spool_ranges_are_checked() {
        let base = "[sensor]\nname = \"a\"\ndeployment_id = \"b\"\ntenant = \"t\"\n[telnet]\n";
        let ok = |spool: &str| parse(&format!("{base}[spool]\n{spool}")).is_ok();
        assert!(ok("retention_days = 0\n"));
        assert!(ok("retention_days = 3650\nunshipped_max_days = 3650\n"));
        assert!(!ok("retention_days = 3651\n"));
        assert!(!ok("max_daily_bytes = 4095\n"));
        assert!(ok(
            "max_daily_bytes = 1099511627776\nmax_total_bytes = 1099511627776\n"
        ));
        assert!(!ok("max_daily_bytes = 1099511627777\n"));
        assert!(!ok("dir = \"\"\n"));
        let shipping = "ship_state_dir = \"ship-state\"\n";
        assert!(!ok(&format!("{shipping}unshipped_max_days = 3651\n")));
        assert!(!ok(&format!(
            "{shipping}max_total_bytes = 17592186044417\n"
        )));
        assert!(ok(&format!("{shipping}max_total_bytes = 17592186044416\n")));
    }

    #[test]
    fn per_source_session_caps_stay_within_the_decoy_cap() {
        let base = "[sensor]\nname = \"a\"\ndeployment_id = \"b\"\ntenant = \"t\"\n";
        for decoy in ["telnet", "http", "ssh"] {
            let ok = |v: &str| parse(&format!("{base}[{decoy}]\nmax_sessions = 8\n{v}")).is_ok();
            assert!(ok("max_sessions_per_source = 8\n"), "{decoy}");
            assert!(!ok("max_sessions_per_source = 9\n"), "{decoy}");
            assert!(!ok("max_sessions_per_source = 0\n"), "{decoy}");
        }
    }

    #[test]
    fn summary_is_safe_to_share() {
        let c = parse(
            "[sensor]\nname = \"zq-name\"\ndeployment_id = \"zq-deploy\"\ntenant = \"scs\"\n\
             state_dir = \"/home/alice/state\"\n[spool]\ndir = \"/home/alice/spool\"\n\
             ship_state_dir = \"/home/alice/ship\"\n[telnet]\nhostname = \"zq-host\"\n\
             banner = \"zq banner\"\n[http]\nlisten = \"127.0.0.1:8081\"\ntitle = \"zq title\"\n\
             server_header = \"zq-server\"\n[ssh]\nlisten = \"127.0.0.1:2223\"\n\
             server_version = \"SSH-2.0-zqd\"\n[metrics]\nlisten = \"127.0.0.1:9100\"\n",
        )
        .unwrap();
        let text = c.summary().join("\n");
        for leak in ["zq", "alice", "capture.key", "test-k1"] {
            assert!(!text.contains(leak), "{leak} in the summary");
        }
        for want in [
            "tenant scs",
            "retention 30 days",
            "telnet: listen",
            "http: listen",
            "ssh: listen",
        ] {
            assert!(text.contains(want), "{want} missing from the summary");
        }
    }

    #[test]
    fn toml_parser_stays_strict() {
        // Pins the parser behaviour the sensor relies on across toml crate upgrades (#100).
        let base = "[sensor]\nname = \"a\"\ndeployment_id = \"b\"\ntenant = \"t\"\n";
        assert!(
            parse(&format!("{base}name = \"c\"\n[telnet]\n")).is_err(),
            "duplicate key"
        );
        assert!(
            parse(&format!("{base}[telnet]\n[telnet]\n")).is_err(),
            "duplicate table"
        );
        assert!(
            parse(&format!("{base}[telnet]\nmax_attempts = \"3\"\n")).is_err(),
            "wrong type"
        );
        assert!(
            parse(&format!("{base}[telnet]\nmax_attempts = 3.0\n")).is_err(),
            "float for int"
        );
        assert!(
            parse(&format!("{base}[telnet]\nhostname = \"a\"")).is_ok(),
            "no final newline"
        );
        assert!(
            parse(&format!("{base}[telnet\n")).is_err(),
            "unterminated table header"
        );
        // The example config survives a parse, print, parse round trip unchanged.
        let text = include_str!("../../../chimera.example.toml");
        let value: toml::Table = toml::from_str(text).unwrap();
        let again: toml::Table = toml::from_str(&toml::to_string(&value).unwrap()).unwrap();
        assert_eq!(value, again);
    }

    const SENSOR: &str =
        "[sensor]\nname = \"a\"\ndeployment_id = \"b\"\ntenant = \"t\"\n[telnet]\n";

    fn capture(table: &str) -> Result<Config> {
        Config::parse(&format!("{SENSOR}[capture]\n{table}"))
    }

    fn err(table: &str) -> String {
        format!("{:#}", capture(table).unwrap_err())
    }

    #[test]
    fn default_mode_is_keyed_hash() {
        let c = capture("key_file = \"k\"\nkey_id = \"lab-2026-11\"\n").unwrap();
        assert_eq!(c.capture.password, None);
        assert_eq!(c.capture.mode(), PasswordMode::HmacSha256);
        assert_eq!(c.capture.key_id.as_deref(), Some("lab-2026-11"));
        let c = capture("password = \"hmac_sha256\"\nkey_file = \"k\"\nkey_id = \"k1\"\n").unwrap();
        assert_eq!(c.capture.mode(), PasswordMode::HmacSha256);
    }

    #[test]
    fn unset_mode_without_a_key_fails_with_upgrade_guidance() {
        // An existing config with no capture settings (previously `plain`) must not silently fall back to anything.
        let e = format!("{:#}", Config::parse(SENSOR).unwrap_err());
        assert!(e.contains("capture.password is not set"), "{e}");
        assert!(e.contains("chimera-sensor gen-key"), "{e}");
        assert!(
            e.contains("capture.key_file and capture.key_id are not set"),
            "{e}"
        );
        assert!(e.contains("\"none\""), "{e}");
        let e = err("key_file = \"k\"\n");
        assert!(e.contains("capture.key_id is not set"), "{e}");
        let e = err("key_id = \"k1\"\n");
        assert!(e.contains("capture.key_file is not set"), "{e}");
        let e = err("password = \"hmac_sha256\"\n");
        assert!(e.contains("capture.password = \"hmac_sha256\""), "{e}");
    }

    #[test]
    fn key_id_is_a_label() {
        for bad in ["", "has space", "a/b", &"k".repeat(129)] {
            let e = err(&format!("key_file = \"k\"\nkey_id = \"{bad}\"\n"));
            assert!(e.contains("capture.key_id must be"), "{bad:?}: {e}");
        }
    }

    #[test]
    fn plain_needs_explicit_opt_in() {
        let e = err("password = \"plain\"\n");
        assert!(e.contains("capture.allow_plain = true"), "{e}");
        let e = err("password = \"plain\"\nallow_plain = false\n");
        assert!(e.contains("capture.allow_plain = true"), "{e}");
        let c = capture("password = \"plain\"\nallow_plain = true\n").unwrap();
        assert_eq!(c.capture.mode(), PasswordMode::Plain);
        assert!(matches!(
            c.capture.password_policy().unwrap(),
            PasswordPolicy::Plain
        ));
        // The opt-in alone does not select plain, and is refused with any other mode.
        let e = err("allow_plain = true\nkey_file = \"k\"\nkey_id = \"k1\"\n");
        assert!(
            e.contains("only valid with capture.password = \"plain\""),
            "{e}"
        );
        let e = err("password = \"none\"\nallow_plain = true\n");
        assert!(e.contains("only valid"), "{e}");
    }

    #[test]
    fn none_and_legacy_omit_record_length_only() {
        for value in ["none", "omit"] {
            let c = capture(&format!("password = \"{value}\"\n")).unwrap();
            assert_eq!(c.capture.mode(), PasswordMode::LengthOnly, "{value}");
            assert!(matches!(
                c.capture.password_policy().unwrap(),
                PasswordPolicy::LengthOnly
            ));
        }
        let e = err("password = \"none\"\nkey_file = \"k\"\n");
        assert!(e.contains("capture.key_file is only used"), "{e}");
        let e = err("password = \"plain\"\nallow_plain = true\nkey_id = \"k1\"\n");
        assert!(e.contains("capture.key_id is only used"), "{e}");
    }

    #[test]
    fn unkeyed_sha256_is_deprecated_and_refused() {
        let e = err("password = \"sha256\"\n");
        assert!(e.contains("deprecated"), "{e}");
    }

    #[test]
    fn keyed_policy_loads_the_key_file_and_refuses_a_missing_one() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("capture.key");
        let toml_path = path.display().to_string().replace('\\', "\\\\");
        let c = capture(&format!("key_file = \"{toml_path}\"\nkey_id = \"k1\"\n")).unwrap();
        let e = format!("{:#}", c.capture.password_policy().unwrap_err());
        assert!(e.contains("opening capture.key_file"), "{e}");
        crate::key::generate_key_file(&path).unwrap();
        let policy = c.capture.password_policy().unwrap();
        match &policy {
            PasswordPolicy::HmacSha256(key) => assert_eq!(key.key_id(), "k1"),
            PasswordPolicy::LengthOnly | PasswordPolicy::Plain => {
                panic!("unexpected capture policy")
            }
        }
        // The default config produces keyed-hash captures.
        let p = policy.password(b"hunter2", 7, false);
        assert_eq!(p.mode, PasswordMode::HmacSha256);
        assert_eq!(p.hmac_sha256.map(|h| h.len()), Some(64));
        assert!(p.value.is_none());
    }

    #[test]
    fn raw_input_limit_is_checked() {
        let e = err("password = \"none\"\nraw_input_max_bytes = 70000\n");
        assert!(e.contains("raw_input_max_bytes"), "{e}");
        let e = err("password = \"none\"\nraw_input_max_bytes = 32769\n");
        assert!(e.contains("at most 32768"), "{e}");
        assert!(capture("password = \"none\"\nraw_input_max_bytes = 32768\n").is_ok());
    }

    #[test]
    fn profile_is_bounded() {
        const BASE: &str = "[sensor]\nname = \"a\"\ndeployment_id = \"b\"\ntenant = \"t\"\n";
        for section in ["telnet", "http"] {
            assert!(
                parse(&format!(
                    "{BASE}[{section}]\nprofile = \"{}\"\n",
                    "a".repeat(64)
                ))
                .is_ok()
            );
            for bad in ["", "two words", "\\u00e9"] {
                let e = format!(
                    "{:#}",
                    parse(&format!("{BASE}[{section}]\nprofile = \"{bad}\"\n")).unwrap_err()
                );
                assert!(e.contains("profile"), "{section} {bad:?}: {e}");
            }
            let long = format!("{BASE}[{section}]\nprofile = \"{}\"\n", "a".repeat(65));
            assert!(parse(&long).is_err());
        }
    }

    #[test]
    fn http_only_config_is_accepted_with_loopback_default() {
        let c = parse("[sensor]\nname = \"a\"\ndeployment_id = \"b\"\ntenant = \"t\"\n[http]\n")
            .unwrap();
        assert!(c.telnet.is_none());
        assert!(c.http.unwrap().listen.ip().is_loopback());
    }

    #[test]
    fn tenant_is_required_and_validated() {
        let head = "[sensor]\nname = \"a\"\ndeployment_id = \"b\"\n";
        let err = parse(&format!("{head}[telnet]\n")).unwrap_err();
        assert!(format!("{err:#}").contains("tenant"), "{err:#}");
        for bad in ["", "SCS", "scs_lab", "-scs", "scs-", &"a".repeat(64)] {
            let text = format!("{head}tenant = \"{bad}\"\n[telnet]\n");
            let err = parse(&text).unwrap_err();
            assert!(
                format!("{err:#}").contains("sensor.tenant"),
                "{bad:?}: {err:#}"
            );
        }
        let c = parse(&format!("{head}tenant = \"client-01\"\n[telnet]\n")).unwrap();
        assert_eq!(c.sensor.tenant, "client-01");
    }

    #[test]
    fn production_is_accepted_now_that_events_are_signed() {
        let text = "[sensor]\nname = \"a\"\ndeployment_id = \"b\"\ntenant = \"t\"\n\
                    environment = \"production\"\n[telnet]\n";
        assert_eq!(
            parse(text).unwrap().sensor.environment,
            Environment::Production
        );
    }

    const BASE: &str = "[sensor]\nname = \"a\"\ndeployment_id = \"b\"\ntenant = \"t\"\n";

    /// Every address class that is not loopback, written as TOML strings.
    const NON_LOOPBACK: &[&str] = &[
        "0.0.0.0:2323",
        "[::]:2323",
        "[::ffff:0.0.0.0]:2323",
        "169.254.1.1:2323",
        "[fe80::1]:2323",
        "192.0.2.10:2323",
        "10.0.0.5:2323",
        "[2001:db8::10]:2323",
        "[::ffff:192.0.2.10]:2323",
        "[::ffff:169.254.1.1]:2323",
    ];

    #[test]
    fn decoys_default_to_loopback_without_exposure() {
        let c = parse(&format!("{BASE}[telnet]\n[http]\n")).unwrap();
        let (t, h) = (c.telnet.as_ref().unwrap(), c.http.as_ref().unwrap());
        assert_eq!(t.listen, "127.0.0.1:2323".parse().unwrap());
        assert_eq!(h.listen, "127.0.0.1:8080".parse().unwrap());
        assert!(!t.expose && !h.expose);
        assert!(c.exposed_listeners().is_empty());
        assert!(TelnetConfig::default().listen.ip().is_loopback());
        assert!(HttpConfig::default().listen.ip().is_loopback());
    }

    #[test]
    fn loopback_listen_addresses_are_accepted() {
        for addr in [
            "127.0.0.1:2323",
            "127.0.0.2:2323",
            "[::1]:2323",
            "[::ffff:127.0.0.1]:2323",
        ] {
            for table in ["telnet", "http"] {
                let c = parse(&format!("{BASE}[{table}]\nlisten = \"{addr}\"\n"))
                    .unwrap_or_else(|e| panic!("{table} {addr}: {e:#}"));
                assert!(c.exposed_listeners().is_empty(), "{table} {addr}");
            }
        }
    }

    #[test]
    fn non_loopback_listen_without_opt_in_is_rejected() {
        for addr in NON_LOOPBACK {
            for table in ["telnet", "http"] {
                let err = parse(&format!("{BASE}[{table}]\nlisten = \"{addr}\"\n")).unwrap_err();
                let msg = format!("{err:#}");
                assert!(
                    msg.contains(&format!("{table}.expose = true"))
                        && msg.contains("not a loopback address"),
                    "{table} {addr}: {msg}"
                );
                let explicit_off =
                    format!("{BASE}[{table}]\nlisten = \"{addr}\"\nexpose = false\n");
                assert!(
                    parse(&explicit_off).is_err(),
                    "{table} {addr} expose = false"
                );
            }
        }
    }

    #[test]
    fn non_loopback_listen_with_opt_in_is_accepted_and_reported() {
        for addr in NON_LOOPBACK {
            for table in ["telnet", "http"] {
                let c = parse(&format!(
                    "{BASE}[{table}]\nlisten = \"{addr}\"\nexpose = true\n"
                ))
                .unwrap_or_else(|e| panic!("{table} {addr}: {e:#}"));
                let exposed = c.exposed_listeners();
                assert_eq!(exposed.len(), 1, "{table} {addr}");
                assert_eq!(exposed[0].decoy, table);
                assert_eq!(exposed[0].listen, addr.parse().unwrap());
                assert!(!exposed[0].scope.is_loopback());
            }
        }
    }

    #[test]
    fn opt_in_is_per_listener() {
        // Exposing one decoy does not expose the other.
        let text = format!(
            "{BASE}[telnet]\nlisten = \"0.0.0.0:2323\"\nexpose = true\n[http]\nlisten = \"0.0.0.0:8080\"\n"
        );
        let err = parse(&text).unwrap_err();
        assert!(format!("{err:#}").contains("http.expose = true"), "{err:#}");
        let c = parse(&format!(
            "{BASE}[telnet]\nlisten = \"0.0.0.0:2323\"\nexpose = true\n[http]\n"
        ))
        .unwrap();
        let exposed = c.exposed_listeners();
        assert_eq!(exposed.len(), 1);
        assert_eq!(exposed[0].decoy, "telnet");
    }

    #[test]
    fn expose_with_loopback_listen_is_rejected() {
        for table in ["telnet", "http"] {
            let err = parse(&format!("{BASE}[{table}]\nexpose = true\n")).unwrap_err();
            assert!(format!("{err:#}").contains("loopback"), "{table}: {err:#}");
        }
    }

    #[test]
    fn hostnames_and_malformed_listen_addresses_are_rejected() {
        for addr in [
            "localhost:2323",
            "router.example:2323",
            "0.0.0.0",
            "127.0.0.1",
            "::1:2323",
            "[fe80::1%eth0]:2323",
            "",
        ] {
            for table in ["telnet", "http"] {
                let text = format!("{BASE}[{table}]\nlisten = \"{addr}\"\nexpose = true\n");
                let err = parse(&text).unwrap_err();
                let msg = format!("{err:#}");
                assert!(msg.contains("IP address literal"), "{table} {addr}: {msg}");
            }
        }
    }

    #[test]
    fn multicast_and_broadcast_listen_addresses_are_rejected() {
        for addr in ["224.0.0.1:2323", "255.255.255.255:2323", "[ff02::1]:2323"] {
            let text = format!("{BASE}[telnet]\nlisten = \"{addr}\"\nexpose = true\n");
            let err = parse(&text).unwrap_err();
            assert!(format!("{err:#}").contains("multicast"), "{addr}: {err:#}");
        }
    }

    #[derive(Clone, Default)]
    struct Captured(std::sync::Arc<std::sync::Mutex<Vec<u8>>>);

    impl std::io::Write for Captured {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(buf);
            Ok(buf.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    fn captured_warnings(config: &Config) -> String {
        let buf = Captured::default();
        let writer = buf.clone();
        let subscriber = tracing_subscriber::fmt()
            .with_ansi(false)
            .with_max_level(tracing::Level::WARN)
            .with_writer(move || writer.clone())
            .finish();
        tracing::subscriber::with_default(subscriber, || config.log_exposure_warnings());
        let bytes = buf.0.lock().unwrap().clone();
        String::from_utf8(bytes).unwrap()
    }

    fn captured_logs(f: impl FnOnce()) -> String {
        let buf = Captured::default();
        let writer = buf.clone();
        let subscriber = tracing_subscriber::fmt()
            .with_ansi(false)
            .with_max_level(tracing::Level::INFO)
            .with_writer(move || writer.clone())
            .finish();
        tracing::subscriber::with_default(subscriber, f);
        let bytes = buf.0.lock().unwrap().clone();
        String::from_utf8(bytes).unwrap()
    }

    #[test]
    fn plain_opt_in_logs_a_startup_warning_naming_the_risk() {
        let c = capture("password = \"plain\"\nallow_plain = true\n").unwrap();
        let policy = c.capture.password_policy().unwrap();
        let log = captured_logs(|| policy.log_startup());
        let warn: Vec<&str> = log.lines().filter(|l| l.contains("WARN")).collect();
        assert_eq!(warn.len(), 1, "{log}");
        assert!(warn[0].contains("PLAINTEXT CREDENTIAL CAPTURE"), "{log}");
        assert!(warn[0].contains("clear text"), "{log}");
        assert!(warn[0].contains("third parties"), "{log}");
    }

    #[test]
    fn keyed_and_length_only_modes_start_without_a_warning_or_key_material() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("capture.key");
        crate::key::generate_key_file(&path).unwrap();
        let key_hex = std::fs::read_to_string(&path).unwrap();
        let toml_path = path.display().to_string().replace('\\', "\\\\");
        let keyed = capture(&format!(
            "key_file = \"{toml_path}\"\nkey_id = \"lab-k1\"\n"
        ))
        .unwrap();
        let none = capture("password = \"none\"\n").unwrap();
        for c in [keyed, none] {
            let policy = c.capture.password_policy().unwrap();
            let log = captured_logs(|| policy.log_startup());
            assert!(!log.contains("WARN"), "{log}");
            assert!(log.contains("credential capture"), "{log}");
            assert!(!log.contains(key_hex.trim()), "key material logged: {log}");
            let debug = format!("{c:?} {policy:?}");
            assert!(!debug.contains(key_hex.trim()), "key material in Debug");
        }
    }

    #[test]
    fn exposure_warning_is_logged_for_each_exposed_listener() {
        let c = parse(&format!(
            "{BASE}[telnet]\nlisten = \"0.0.0.0:2323\"\nexpose = true\n\
             [http]\nlisten = \"[2001:db8::10]:8080\"\nexpose = true\n"
        ))
        .unwrap();
        let log = captured_warnings(&c);
        let lines: Vec<&str> = log.lines().filter(|l| l.contains("WARN")).collect();
        assert_eq!(lines.len(), 2, "{log}");
        assert!(
            lines[0].contains("DECOY EXPOSED: telnet decoy listens on 0.0.0.0:2323"),
            "{log}"
        );
        assert!(lines[0].contains("ALL network interfaces"), "{log}");
        assert!(
            lines[1].contains("DECOY EXPOSED: http decoy listens on [2001:db8::10]:8080"),
            "{log}"
        );
        assert!(lines.iter().all(|l| l.contains("environment=Lab")), "{log}");
    }

    #[test]
    fn no_exposure_warning_on_loopback() {
        let c = parse(&format!("{BASE}[telnet]\n[http]\n")).unwrap();
        assert_eq!(captured_warnings(&c), "");
    }

    #[test]
    fn production_still_requires_explicit_exposure() {
        let text = "[sensor]\nname = \"a\"\ndeployment_id = \"b\"\ntenant = \"t\"\n\
                    environment = \"production\"\n[telnet]\nlisten = \"0.0.0.0:2323\"\n";
        assert!(parse(text).is_err());
    }

    #[test]
    fn example_config_keeps_every_decoy_on_loopback() {
        let c = Config::parse(include_str!("../../../chimera.example.toml")).unwrap();
        assert!(
            c.telnet
                .as_ref()
                .is_some_and(|t| t.listen.ip().is_loopback() && !t.expose)
        );
        assert!(
            c.http
                .as_ref()
                .is_some_and(|h| h.listen.ip().is_loopback() && !h.expose)
        );
        assert!(c.exposed_listeners().is_empty());
    }

    #[test]
    fn example_exposure_snippet_validates_once_uncommented() {
        // The commented exposure lines in chimera.example.toml, uncommented, must form a valid opt-in.
        let example = include_str!("../../../chimera.example.toml");
        let mut uncommented = String::new();
        for line in example.lines() {
            match line.strip_prefix("# EXPOSE: ") {
                Some(rest) => uncommented.push_str(rest),
                None if line.starts_with("listen = ") => continue,
                None => uncommented.push_str(line),
            }
            uncommented.push('\n');
        }
        let c = Config::parse(&uncommented).unwrap();
        let exposed = c.exposed_listeners();
        assert_eq!(exposed.len(), 2, "{uncommented}");
    }

    #[test]
    fn sensor_name_and_state_dir() {
        let tail = "deployment_id = \"b\"\ntenant = \"t\"\n[telnet]\n";
        let c = parse(&format!("[sensor]\nname = \"Lab sensor 1\"\n{tail}")).unwrap();
        assert_eq!(c.sensor.name, "Lab sensor 1");
        assert_eq!(c.sensor.state_dir, Path::new("state"));
        let id = Uuid::parse_str("3f6c2a1e-8b4d-4e7a-9c15-2d8e6f0a7b93").unwrap();
        let info = c.sensor_info(id);
        assert_eq!(info.sensor_id, "3f6c2a1e-8b4d-4e7a-9c15-2d8e6f0a7b93");
        assert_eq!(info.display_name.as_deref(), Some("Lab sensor 1"));
        assert_eq!(info.deployment_id, "b");

        let c = parse(&format!(
            "[sensor]\nname = \"a\"\nstate_dir = \"/var/lib/chimera\"\n{tail}"
        ))
        .unwrap();
        assert_eq!(c.sensor.state_dir, Path::new("/var/lib/chimera"));

        let missing = parse(&format!("[sensor]\n{tail}")).unwrap_err();
        assert!(format!("{missing:#}").contains("name"), "{missing:#}");
        for bad in ["", " x", "x\\ty", "<b>"] {
            let err = parse(&format!("[sensor]\nname = \"{bad}\"\n{tail}")).unwrap_err();
            assert!(
                format!("{err:#}").contains("sensor.name"),
                "{bad:?}: {err:#}"
            );
        }
        for (extra, expect) in [
            ("state_dir = \"\"\n", "must not be empty"),
            ("state_dir = \"spool\"\n", "spool.dir"),
        ] {
            let err = parse(&format!("[sensor]\nname = \"a\"\n{extra}{tail}")).unwrap_err();
            assert!(format!("{err:#}").contains(expect), "{extra}: {err:#}");
        }
        let err = parse(&format!(
            "[sensor]\nname = \"a\"\nstate_dir = \"ship\"\n{tail}[spool]\nship_state_dir = \"ship\"\n"
        ))
        .unwrap_err();
        assert!(
            format!("{err:#}").contains("spool.ship_state_dir"),
            "{err:#}"
        );
    }

    #[test]
    fn configured_sensor_id_is_refused_with_a_migration_hint() {
        let text = "[sensor]\nsensor_id = \"lab-01\"\nname = \"lab-01\"\ndeployment_id = \"b\"\ntenant = \"t\"\n[telnet]\n";
        let err = format!("{:#}", parse(text).unwrap_err());
        assert!(err.contains("sensor.sensor_id is no longer set"), "{err}");
        assert!(err.contains("sensor.name"), "{err}");
    }
}
