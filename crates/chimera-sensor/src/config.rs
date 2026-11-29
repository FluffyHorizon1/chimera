//! Sensor configuration (TOML). Every limit has a safe default; see `chimera.example.toml`.

use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::{Context, Result, bail, ensure};
use chimera_event::{Environment, PasswordMode};
use serde::Deserialize;

use crate::bind::{self, ExposedListener};

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    pub sensor: SensorConfig,
    #[serde(default)]
    pub spool: SpoolConfig,
    #[serde(default)]
    pub capture: CaptureConfig,
    /// The Telnet decoy runs when this table is present.
    pub telnet: Option<TelnetConfig>,
    /// The HTTP admin-panel decoy runs when this table is present.
    pub http: Option<HttpConfig>,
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
    /// Persona name recorded in events.
    pub profile: String,
    /// Value of the `Server` response header.
    pub server_header: String,
    /// Title of the login page and the Basic-auth realm.
    pub title: String,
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
            profile: "generic-router-admin".into(),
            server_header: "httpd".into(),
            title: "Router Login".into(),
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
            self.max_sessions_per_source >= 1,
            "http.max_sessions_per_source must be at least 1"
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
            ("http.server_header", &self.server_header),
            ("http.title", &self.title),
        ] {
            ensure!(
                !value.is_empty()
                    && value.len() <= 64
                    && value
                        .bytes()
                        .all(|b| (b' '..=b'~').contains(&b) && !b"<>&\"'\\".contains(&b)),
                "{name} must be 1-64 printable ASCII characters without <>&\"'\\"
            );
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SensorConfig {
    pub sensor_id: String,
    pub deployment_id: String,
    /// SIEM tenant written into every event (`tenant`, required): a lowercase slug, see
    /// [`chimera_event::TENANT_PATTERN`].
    pub tenant: String,
    /// `lab` (default) or `production`. Only `production` data is eligible for training. `production` is refused
    /// until the sensor signs events (#57), because the SIEM requires signatures on production events.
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
}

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
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct CaptureConfig {
    /// `plain`, `sha256` or `none` (`omit` is still accepted). `hmac_sha256` is rejected until #24 implements it.
    pub password: PasswordMode,
    /// Raw input bytes kept per session in `session.end` (all bytes are hashed).
    pub raw_input_max_bytes: usize,
}

impl Default for CaptureConfig {
    fn default() -> Self {
        Self {
            password: PasswordMode::Plain,
            raw_input_max_bytes: 4096,
        }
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
    /// Persona name recorded in events.
    pub profile: String,
    /// Shown in the `<hostname> login:` prompt.
    pub hostname: String,
    /// Optional text sent before the first prompt. `\n` is sent as CR LF.
    pub banner: String,
    pub max_attempts: u32,
    pub idle_timeout_secs: u64,
    pub session_timeout_secs: u64,
    pub max_sessions: usize,
    pub max_sessions_per_source: usize,
    pub max_line_bytes: usize,
    pub max_session_bytes: u64,
    /// Delay before `Login incorrect`, as real systems do.
    pub failure_delay_ms: u64,
}

impl Default for TelnetConfig {
    fn default() -> Self {
        Self {
            listen: SocketAddr::from(([127, 0, 0, 1], 2323)),
            expose: false,
            profile: "generic-router".into(),
            hostname: "router".into(),
            banner: String::new(),
            max_attempts: 3,
            idle_timeout_secs: 30,
            session_timeout_secs: 120,
            max_sessions: 256,
            max_sessions_per_source: 4,
            max_line_bytes: 256,
            max_session_bytes: 16 * 1024,
            failure_delay_ms: 1000,
        }
    }
}

impl TelnetConfig {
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
            self.max_sessions_per_source >= 1,
            "telnet.max_sessions_per_source must be at least 1"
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
        ensure!(
            !self.hostname.is_empty()
                && self.hostname.len() <= 64
                && self
                    .hostname
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'.'),
            "telnet.hostname must be 1-64 characters of [A-Za-z0-9.-]"
        );
        ensure!(
            self.banner.len() <= 2048,
            "telnet.banner must be at most 2048 bytes"
        );
        ensure!(
            !self
                .banner
                .chars()
                .any(|c| c.is_control() && c != '\n' && c != '\t'),
            "telnet.banner must not contain control characters other than newline and tab"
        );
        Ok(())
    }
}

fn default_queue_capacity() -> usize {
    4096
}

impl Config {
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
        for (name, value) in [
            ("sensor.sensor_id", &self.sensor.sensor_id),
            ("sensor.deployment_id", &self.sensor.deployment_id),
        ] {
            ensure!(
                !value.is_empty()
                    && value.len() <= 128
                    && value
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b"-_.:".contains(&b)),
                "{name} must be 1-128 characters of [A-Za-z0-9-_.:]"
            );
        }
        ensure!(
            chimera_event::is_valid_tenant(&self.sensor.tenant),
            "sensor.tenant must be 1-63 characters of [a-z0-9-], starting and ending with a letter or digit"
        );
        ensure!(
            self.sensor.environment != Environment::Production,
            "sensor.environment = \"production\" needs per-event signatures, which the sensor does not implement \
             yet (issue #57); use \"lab\""
        );
        ensure!(
            (1..=1_000_000).contains(&self.sensor.queue_capacity),
            "sensor.queue_capacity must be 1..=1000000"
        );
        ensure!(
            self.capture.password != PasswordMode::HmacSha256,
            "capture.password = \"hmac_sha256\" is not implemented yet; use \"plain\", \"sha256\" or \"none\""
        );
        ensure!(
            self.capture.raw_input_max_bytes <= 64 * 1024,
            "capture.raw_input_max_bytes must be at most 65536"
        );
        ensure!(
            self.spool.max_daily_bytes >= 4096,
            "spool.max_daily_bytes must be at least 4096"
        );
        if self.spool.ship_state_dir.is_some() {
            ensure!(
                self.spool.unshipped_max_days >= self.spool.retention_days,
                "spool.unshipped_max_days must be at least spool.retention_days"
            );
            ensure!(
                self.spool.max_total_bytes >= self.spool.max_daily_bytes,
                "spool.max_total_bytes must be at least spool.max_daily_bytes"
            );
        }
        if let Some(t) = &self.telnet {
            t.validate()?;
        }
        if let Some(h) = &self.http {
            h.validate()?;
        }
        if let (Some(t), Some(h)) = (&self.telnet, &self.http) {
            ensure!(
                t.listen != h.listen,
                "telnet.listen and http.listen must differ"
            );
        }
        if self.telnet.is_none() && self.http.is_none() {
            bail!("no decoy configured: add a [telnet] and/or [http] table");
        }
        Ok(())
    }

    /// Decoy listeners opted in to a non-loopback address (`expose = true`). Call on a validated config.
    pub fn exposed_listeners(&self) -> Vec<ExposedListener> {
        let telnet = self.telnet.as_ref().map(|t| ("telnet", t.listen, t.expose));
        let http = self.http.as_ref().map(|h| ("http", h.listen, h.expose));
        telnet
            .into_iter()
            .chain(http)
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

    #[test]
    fn minimal_config_uses_safe_defaults() {
        let c = Config::parse(
            "[sensor]\nsensor_id = \"lab-01\"\ndeployment_id = \"scs-lab\"\ntenant = \"scs\"\n[telnet]\n",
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
        assert_eq!(c.capture.password, PasswordMode::Plain);
    }

    #[test]
    fn shipping_aware_retention_ceiling_is_checked() {
        let base = "[sensor]\nsensor_id = \"lab-01\"\ndeployment_id = \"scs-lab\"\ntenant = \"scs\"\n[telnet]\n";
        let ok = format!("{base}[spool]\nship_state_dir = \"ship-state\"\n");
        let c = Config::parse(&ok).unwrap();
        assert_eq!(
            c.spool.ship_state_dir.as_deref(),
            Some(Path::new("ship-state"))
        );
        for bad in [
            "ship_state_dir = \"s\"\nretention_days = 90\n",
            "ship_state_dir = \"s\"\nmax_total_bytes = 4096\n",
        ] {
            assert!(
                Config::parse(&format!("{base}[spool]\n{bad}")).is_err(),
                "{bad}"
            );
        }
        // Without shipping awareness the ceilings are not used, so they are not checked (existing configs keep working).
        Config::parse(&format!("{base}[spool]\nretention_days = 90\n")).unwrap();
    }

    #[test]
    fn example_config_is_valid() {
        let text = include_str!("../../../chimera.example.toml");
        Config::parse(text).unwrap();
    }

    #[test]
    fn rejects_unknown_fields_and_bad_limits() {
        let base = "[sensor]\nsensor_id = \"a\"\ndeployment_id = \"b\"\ntenant = \"t\"\n";
        assert!(Config::parse(&format!("{base}[telnet]\nmax_atempts = 3\n")).is_err());
        assert!(Config::parse(&format!("{base}[telnet]\nmax_attempts = 0\n")).is_err());
        assert!(Config::parse(&format!("{base}[telnet]\nhostname = \"a b\"\n")).is_err());
        assert!(Config::parse(&format!("{base}[telnet]\nbanner = \"\\u001b[2J\"\n")).is_err());
        assert!(Config::parse(base).is_err(), "no decoy configured");
        assert!(Config::parse(&format!("{base}[http]\ntitle = \"<script>\"\n")).is_err());
        assert!(
            Config::parse(&format!("{base}[http]\nserver_header = \"a\\r\\nX: y\"\n")).is_err()
        );
        assert!(
            Config::parse(&format!(
                "{base}[telnet]\nlisten = \"127.0.0.1:9000\"\n[http]\nlisten = \"127.0.0.1:9000\"\n"
            ))
            .is_err()
        );
    }

    #[test]
    fn password_modes_parse_and_unimplemented_hmac_is_rejected() {
        let base = "[sensor]\nsensor_id = \"a\"\ndeployment_id = \"b\"\ntenant = \"t\"\n[telnet]\n";
        for (value, mode) in [
            ("plain", PasswordMode::Plain),
            ("sha256", PasswordMode::Sha256),
            ("none", PasswordMode::LengthOnly),
            ("omit", PasswordMode::LengthOnly),
        ] {
            let c = Config::parse(&format!("{base}[capture]\npassword = \"{value}\"\n")).unwrap();
            assert_eq!(c.capture.password, mode, "{value}");
        }
        let err =
            Config::parse(&format!("{base}[capture]\npassword = \"hmac_sha256\"\n")).unwrap_err();
        assert!(format!("{err:#}").contains("not implemented"), "{err:#}");
    }

    #[test]
    fn http_only_config_is_accepted_with_loopback_default() {
        let c = Config::parse(
            "[sensor]\nsensor_id = \"a\"\ndeployment_id = \"b\"\ntenant = \"t\"\n[http]\n",
        )
        .unwrap();
        assert!(c.telnet.is_none());
        assert!(c.http.unwrap().listen.ip().is_loopback());
    }

    #[test]
    fn tenant_is_required_and_validated() {
        let head = "[sensor]\nsensor_id = \"a\"\ndeployment_id = \"b\"\n";
        let err = Config::parse(&format!("{head}[telnet]\n")).unwrap_err();
        assert!(format!("{err:#}").contains("tenant"), "{err:#}");
        for bad in ["", "SCS", "scs_lab", "-scs", "scs-", &"a".repeat(64)] {
            let text = format!("{head}tenant = \"{bad}\"\n[telnet]\n");
            let err = Config::parse(&text).unwrap_err();
            assert!(
                format!("{err:#}").contains("sensor.tenant"),
                "{bad:?}: {err:#}"
            );
        }
        let c = Config::parse(&format!("{head}tenant = \"client-01\"\n[telnet]\n")).unwrap();
        assert_eq!(c.sensor.tenant, "client-01");
    }

    #[test]
    fn production_is_refused_until_events_are_signed() {
        let text = "[sensor]\nsensor_id = \"a\"\ndeployment_id = \"b\"\ntenant = \"t\"\n\
                    environment = \"production\"\n[telnet]\n";
        let err = Config::parse(text).unwrap_err();
        assert!(format!("{err:#}").contains("#57"), "{err:#}");
    }

    const BASE: &str = "[sensor]\nsensor_id = \"a\"\ndeployment_id = \"b\"\ntenant = \"t\"\n";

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
        let c = Config::parse(&format!("{BASE}[telnet]\n[http]\n")).unwrap();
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
                let c = Config::parse(&format!("{BASE}[{table}]\nlisten = \"{addr}\"\n"))
                    .unwrap_or_else(|e| panic!("{table} {addr}: {e:#}"));
                assert!(c.exposed_listeners().is_empty(), "{table} {addr}");
            }
        }
    }

    #[test]
    fn non_loopback_listen_without_opt_in_is_rejected() {
        for addr in NON_LOOPBACK {
            for table in ["telnet", "http"] {
                let err =
                    Config::parse(&format!("{BASE}[{table}]\nlisten = \"{addr}\"\n")).unwrap_err();
                let msg = format!("{err:#}");
                assert!(
                    msg.contains(&format!("{table}.expose = true"))
                        && msg.contains("not a loopback address"),
                    "{table} {addr}: {msg}"
                );
                let explicit_off =
                    format!("{BASE}[{table}]\nlisten = \"{addr}\"\nexpose = false\n");
                assert!(
                    Config::parse(&explicit_off).is_err(),
                    "{table} {addr} expose = false"
                );
            }
        }
    }

    #[test]
    fn non_loopback_listen_with_opt_in_is_accepted_and_reported() {
        for addr in NON_LOOPBACK {
            for table in ["telnet", "http"] {
                let c = Config::parse(&format!(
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
        let err = Config::parse(&text).unwrap_err();
        assert!(format!("{err:#}").contains("http.expose = true"), "{err:#}");
        let c = Config::parse(&format!(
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
            let err = Config::parse(&format!("{BASE}[{table}]\nexpose = true\n")).unwrap_err();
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
                let err = Config::parse(&text).unwrap_err();
                let msg = format!("{err:#}");
                assert!(msg.contains("IP address literal"), "{table} {addr}: {msg}");
            }
        }
    }

    #[test]
    fn multicast_and_broadcast_listen_addresses_are_rejected() {
        for addr in ["224.0.0.1:2323", "255.255.255.255:2323", "[ff02::1]:2323"] {
            let text = format!("{BASE}[telnet]\nlisten = \"{addr}\"\nexpose = true\n");
            let err = Config::parse(&text).unwrap_err();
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

    #[test]
    fn exposure_warning_is_logged_for_each_exposed_listener() {
        let c = Config::parse(&format!(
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
        let c = Config::parse(&format!("{BASE}[telnet]\n[http]\n")).unwrap();
        assert_eq!(captured_warnings(&c), "");
    }

    #[test]
    fn exposure_does_not_bypass_the_production_refusal() {
        let text = "[sensor]\nsensor_id = \"a\"\ndeployment_id = \"b\"\ntenant = \"t\"\n\
                    environment = \"production\"\n[telnet]\nlisten = \"0.0.0.0:2323\"\nexpose = true\n";
        let err = Config::parse(text).unwrap_err();
        assert!(format!("{err:#}").contains("#57"), "{err:#}");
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
}
