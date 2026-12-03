//! Shipper configuration (`chimera-ship.toml`). Shipping is **disabled by default**: with `enabled = false` the
//! shipper makes no outbound connection at all.
//!
//! The shipper has its own configuration file and process so that SIEM credentials (the mTLS client key) are never
//! available to the decoys.

use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::{Context, Result, bail};
use serde::Deserialize;

use crate::batch::{MAX_BATCH_BYTES, MAX_BATCH_RECORDS};

/// The SIEM's default agent port (`DEFAULT_PORT` in `server/src/server_protocol.h`).
pub const DEFAULT_SIEM_PORT: u16 = 65432;

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    #[serde(default)]
    pub ship: ShipConfig,
    /// Required when `ship.enabled` is true.
    pub siem: Option<SiemConfig>,
    /// Local runtime metrics (#25). Off by default.
    #[serde(default)]
    pub metrics: MetricsConfig,
    /// In-process confinement (#111). Landlock `auto` by default.
    #[serde(default)]
    pub sandbox: SandboxConfig,
}

/// `[sandbox]`: in-process confinement of the shipper (#111, ADR 0003). See [`crate::sandbox`].
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct SandboxConfig {
    /// In-process Landlock confinement after start-up (Linux only): `"auto"` (the default), `"off"` or
    /// `"required"`.
    pub landlock: crate::sandbox::LandlockMode,
}

/// `[metrics]`: the shipper's local runtime counters (#25), never sent anywhere. See `docs/METRICS.md`.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct MetricsConfig {
    /// Serve Prometheus text at `GET /metrics` on this address (an IP literal with a port) while shipping runs.
    /// Unset (the default): no endpoint. Must be a loopback address unless `expose = true`.
    pub listen: Option<SocketAddr>,
    /// Allow a non-loopback `listen` address (the same explicit opt-in as the sensor's listeners).
    pub expose: bool,
    /// Log every non-zero counter at `info` this often, in seconds. 0 (the default) turns it off; otherwise
    /// 10..=86400.
    pub log_interval_secs: u64,
}

impl MetricsConfig {
    pub fn validate(&self) -> Result<()> {
        match self.listen {
            Some(listen) if listen.ip().is_loopback() && self.expose => bail!(
                "metrics.expose = true but metrics.listen = \"{listen}\" is a loopback address; remove metrics.expose"
            ),
            Some(listen) if !listen.ip().is_loopback() && !self.expose => bail!(
                "metrics.listen = \"{listen}\" is not a loopback address. Exposing the metrics endpoint is an \
                 explicit decision: set metrics.expose = true to allow it, or use a loopback address such as \
                 \"127.0.0.1:{}\"",
                listen.port()
            ),
            Some(listen) if listen.ip().is_multicast() => {
                bail!("metrics.listen = \"{listen}\" is a multicast address")
            }
            None if self.expose => bail!("metrics.expose = true needs metrics.listen"),
            _ => {}
        }
        if self.log_interval_secs != 0 && !(10..=86_400).contains(&self.log_interval_secs) {
            bail!("metrics.log_interval_secs must be 0 (off) or 10..=86400");
        }
        Ok(())
    }

    /// `Some` when periodic metric logs are on.
    pub fn log_interval(&self) -> Option<Duration> {
        (self.log_interval_secs > 0).then(|| Duration::from_secs(self.log_interval_secs))
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct ShipConfig {
    /// Off by default. When false the shipper exits without connecting anywhere.
    pub enabled: bool,
    /// The sensor's spool directory (`[spool] dir` in the sensor configuration). Read-only for the shipper.
    pub spool_dir: PathBuf,
    /// Where the shipper keeps its cursor.
    pub state_dir: PathBuf,
    /// The sensor's state directory (`[sensor] state_dir` in the sensor configuration), where the sensor keeps its
    /// `sensor-id`. Read-only for the shipper: the SIEM `device_id` is derived from that identity (#74).
    pub sensor_state_dir: PathBuf,
    /// Deprecated (#74): the SIEM `device_id` is derived from the sensor's `sensor_id`. If set, it must equal the
    /// derived value (`chimera-ship check-config` prints it), otherwise the shipper refuses to start.
    pub device_id: Option<i32>,
    /// How often to look for new spool records when idle.
    pub poll_interval_ms: u64,
    /// Records per batch, at most 32 (the SIEM's limit).
    pub max_batch_records: usize,
    /// Batch payload bytes, at most 256 KiB (the SIEM's limit).
    pub max_batch_bytes: usize,
    pub connect_timeout_secs: u64,
    /// How long to wait for the heartbeat pong that confirms a batch was read by the SIEM.
    pub ack_timeout_secs: u64,
    /// Close an idle session after this long (the SIEM's own read timeout is 120 s by default).
    pub idle_timeout_secs: u64,
    pub backoff_initial_ms: u64,
    pub backoff_max_ms: u64,
    /// Give the shipper account's group read access to `state_dir` (`0750`) and the cursor (`0640`), so that a sensor
    /// running as its own user in that group can read the cursor for shipping-aware retention (#17,
    /// `packaging/`). Off by default: owner-only (`0700`/`0600`). Unix only.
    pub share_with_group: bool,
}

impl Default for ShipConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            spool_dir: PathBuf::from("spool"),
            state_dir: PathBuf::from("ship-state"),
            sensor_state_dir: PathBuf::from("state"),
            device_id: None,
            poll_interval_ms: 1000,
            max_batch_records: MAX_BATCH_RECORDS,
            max_batch_bytes: MAX_BATCH_BYTES,
            connect_timeout_secs: 10,
            ack_timeout_secs: 30,
            idle_timeout_secs: 60,
            backoff_initial_ms: 1000,
            backoff_max_ms: 60_000,
            share_with_group: false,
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SiemConfig {
    /// The SIEM agent endpoint. The shipper connects to this address and nowhere else.
    pub host: String,
    #[serde(default = "default_port")]
    pub port: u16,
    /// Name the SIEM certificate must be valid for. Defaults to `host`.
    pub server_name: Option<String>,
    /// PEM CA bundle that issued the SIEM server certificate.
    pub ca_file: PathBuf,
    /// PEM client certificate (chain) and private key enrolled with the SIEM.
    pub client_cert_file: PathBuf,
    pub client_key_file: PathBuf,
    /// Optional SHA-256 pin of the SIEM server certificate (hex, colons optional), like the SIEM agent's `cert_pin`.
    pub cert_pin_sha256: Option<String>,
    /// Optional PEM file of certificate revocation lists (CRLs) from the CA in `ca_file` (#63). When set, the SIEM
    /// certificate chain is checked against it on every connection, fail-closed: a revoked certificate, a chain
    /// certificate whose issuer has no CRL in the file, an expired CRL (past its `nextUpdate`), or an unreadable
    /// file refuses the connection. The file is re-read on every connection, so a refreshed CRL needs no restart.
    #[serde(default)]
    pub crl_file: Option<PathBuf>,
}

fn default_port() -> u16 {
    DEFAULT_SIEM_PORT
}

impl ShipConfig {
    pub fn poll_interval(&self) -> Duration {
        Duration::from_millis(self.poll_interval_ms)
    }
    pub fn connect_timeout(&self) -> Duration {
        Duration::from_secs(self.connect_timeout_secs)
    }
    pub fn ack_timeout(&self) -> Duration {
        Duration::from_secs(self.ack_timeout_secs)
    }
    pub fn idle_timeout(&self) -> Duration {
        Duration::from_secs(self.idle_timeout_secs)
    }
}

impl SiemConfig {
    pub fn server_name(&self) -> &str {
        self.server_name.as_deref().unwrap_or(&self.host)
    }
}

impl Config {
    pub fn load(path: &Path) -> Result<Self> {
        let text =
            std::fs::read_to_string(path).with_context(|| format!("reading {}", path.display()))?;
        Self::parse(&text).with_context(|| format!("in {}", path.display()))
    }

    pub fn parse(text: &str) -> Result<Self> {
        let config: Self = toml::from_str(text)?;
        config.validate()?;
        Ok(config)
    }

    /// A short summary for `check-config`, safe to paste into a ticket: no paths, host names, certificates or pins;
    /// only the settings that decide what the shipper does. Call on a validated config.
    pub fn summary(&self) -> Vec<String> {
        let s = &self.ship;
        let mut out = vec![format!(
            "ship: {}, batches of at most {} records and {} bytes, poll {} ms, backoff {}..{} ms",
            if s.enabled { "enabled" } else { "disabled" },
            s.max_batch_records,
            s.max_batch_bytes,
            s.poll_interval_ms,
            s.backoff_initial_ms,
            s.backoff_max_ms
        )];
        if let Some(siem) = &self.siem {
            out.push(format!(
                "siem: configured (mutual TLS{}{})",
                if siem.cert_pin_sha256.is_some() {
                    ", certificate pin set"
                } else {
                    ""
                },
                if siem.crl_file.is_some() {
                    ", CRL set"
                } else {
                    ""
                }
            ));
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
        out
    }

    pub fn validate(&self) -> Result<()> {
        let s = &self.ship;
        if !(1..=MAX_BATCH_RECORDS).contains(&s.max_batch_records) {
            bail!("ship.max_batch_records must be between 1 and {MAX_BATCH_RECORDS}");
        }
        let min_bytes = chimera_event::MAX_EVENT_BYTES + 1 + crate::batch::MAX_HEADER_BYTES;
        if !(min_bytes..=MAX_BATCH_BYTES).contains(&s.max_batch_bytes) {
            bail!("ship.max_batch_bytes must be between {min_bytes} and {MAX_BATCH_BYTES}");
        }
        if s.poll_interval_ms == 0
            || s.connect_timeout_secs == 0
            || s.ack_timeout_secs == 0
            || s.idle_timeout_secs == 0
            || s.backoff_initial_ms == 0
        {
            bail!("ship intervals and timeouts must be greater than zero");
        }
        if s.backoff_initial_ms > s.backoff_max_ms {
            bail!("ship.backoff_initial_ms must not exceed ship.backoff_max_ms");
        }
        let upper = [
            ("ship.poll_interval_ms", s.poll_interval_ms, 60_000),
            ("ship.connect_timeout_secs", s.connect_timeout_secs, 300),
            ("ship.ack_timeout_secs", s.ack_timeout_secs, 300),
            ("ship.idle_timeout_secs", s.idle_timeout_secs, 86_400),
            ("ship.backoff_max_ms", s.backoff_max_ms, 3_600_000),
        ];
        for (name, value, max) in upper {
            if value > max {
                bail!("{name} must be at most {max}");
            }
        }
        if s.device_id.is_some_and(|d| d <= 0) {
            bail!(
                "ship.device_id is deprecated and must be removed: the SIEM device_id is now derived from the \
                 sensor's sensor_id (see docs/SHIPPING.md, \"Device identity\")"
            );
        }
        self.metrics.validate()?;
        if !s.enabled {
            return Ok(());
        }
        let Some(siem) = &self.siem else {
            bail!("[siem] is required when shipping is enabled");
        };
        if siem.host.trim().is_empty() {
            bail!("siem.host must not be empty");
        }
        if siem.port == 0 {
            bail!("siem.port must not be 0");
        }
        if let Some(pin) = &siem.cert_pin_sha256 {
            crate::tls::parse_pin(pin)?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_config_is_disabled_and_valid() {
        let c = Config::parse("").unwrap();
        assert!(!c.ship.enabled);
        assert!(c.siem.is_none());
    }

    #[test]
    fn example_config_parses() {
        let c = Config::parse(include_str!("../../../chimera-ship.example.toml")).unwrap();
        assert!(!c.ship.enabled);
        assert_eq!(c.ship.device_id, None);
        assert_eq!(c.ship.sensor_state_dir, PathBuf::from("state"));
        assert_eq!(c.siem.unwrap().port, DEFAULT_SIEM_PORT);
    }

    #[test]
    fn ranges_and_unknown_keys_are_checked() {
        let ok = |ship: &str| Config::parse(&format!("[ship]\n{ship}")).is_ok();
        assert!(ok("poll_interval_ms = 60000\n"));
        assert!(!ok("poll_interval_ms = 60001\n"));
        assert!(!ok("connect_timeout_secs = 301\n"));
        assert!(!ok("ack_timeout_secs = 301\n"));
        assert!(!ok("idle_timeout_secs = 86401\n"));
        assert!(ok("backoff_max_ms = 3600000\n"));
        assert!(!ok("backoff_max_ms = 3600001\n"));
        assert!(!ok("no_such_setting = 1\n"));
        assert!(Config::parse("[metrics]\nno_such_setting = 1\n").is_err());
        assert!(Config::parse("[siem]\nno_such_setting = 1\n").is_err());
        assert!(Config::parse("[nonsense]\n").is_err());
    }

    #[test]
    fn summary_is_safe_to_share() {
        let siem = "[siem]\nhost = \"secret-siem.example\"\nca_file = \"/home/alice/ca.pem\"\n\
                    client_cert_file = \"/home/alice/c.pem\"\nclient_key_file = \"/home/alice/k.pem\"\n";
        let c = Config::parse(&format!(
            "[ship]\nspool_dir = \"/home/alice/spool\"\nstate_dir = \"/home/alice/ship\"\n{siem}"
        ))
        .unwrap();
        let text = c.summary().join("\n");
        for leak in ["secret", "alice", ".pem"] {
            assert!(!text.contains(leak), "{leak} in the summary");
        }
        assert!(text.contains("ship: disabled"));
        assert!(text.contains("siem: configured"));
    }

    #[test]
    fn enabled_requires_siem() {
        assert!(Config::parse("[ship]\nenabled = true\n").is_err());
        let siem = "[siem]\nhost = \"siem.example\"\nca_file = \"ca.pem\"\nclient_cert_file = \"c.pem\"\nclient_key_file = \"k.pem\"\n";
        let c = Config::parse(&format!("[ship]\nenabled = true\n{siem}")).unwrap();
        assert_eq!(c.siem.unwrap().server_name(), "siem.example");
        assert_eq!(c.ship.sensor_state_dir, PathBuf::from("state"));
        assert_eq!(c.ship.device_id, None);
    }

    #[test]
    fn deprecated_device_id_parses_but_must_be_positive() {
        let c = Config::parse("[ship]\ndevice_id = 1234567890\n").unwrap();
        assert_eq!(c.ship.device_id, Some(1_234_567_890));
        for bad in ["0", "-5"] {
            let err = format!(
                "{:#}",
                Config::parse(&format!("[ship]\ndevice_id = {bad}\n")).unwrap_err()
            );
            assert!(err.contains("deprecated"), "{err}");
        }
    }

    #[test]
    fn siem_limits_cannot_be_exceeded() {
        assert!(Config::parse("[ship]\nmax_batch_records = 33\n").is_err());
        assert!(Config::parse("[ship]\nmax_batch_records = 0\n").is_err());
        assert!(Config::parse("[ship]\nmax_batch_bytes = 262145\n").is_err());
        assert!(Config::parse("[ship]\nmax_batch_bytes = 1000\n").is_err());
        assert!(
            Config::parse("[ship]\nmax_batch_records = 32\nmax_batch_bytes = 262144\n").is_ok()
        );
        assert!(Config::parse("[ship]\nunknown = 1\n").is_err());
        assert!(Config::parse("[sandbox]\nunknown = 1\n").is_err());
        assert!(Config::parse("[sandbox]\nlandlock = \"on\"\n").is_err());
        assert_eq!(
            Config::parse("[sandbox]\nlandlock = \"required\"\n")
                .unwrap()
                .sandbox
                .landlock,
            crate::sandbox::LandlockMode::Required
        );
        assert_eq!(
            Config::parse("").unwrap().sandbox.landlock,
            crate::sandbox::LandlockMode::Auto
        );
    }

    #[test]
    fn metrics_are_off_by_default_and_loopback_unless_exposed() {
        let c = Config::parse("").unwrap();
        assert!(c.metrics.listen.is_none() && c.metrics.log_interval().is_none());
        assert!(Config::parse("[metrics]\nlisten = \"127.0.0.1:9465\"\n").is_ok());
        assert!(
            Config::parse("[metrics]\nlisten = \"[::1]:9465\"\nlog_interval_secs = 60\n").is_ok()
        );
        for bad in [
            "[metrics]\nlisten = \"0.0.0.0:9465\"\n",
            "[metrics]\nlisten = \"192.0.2.1:9465\"\n",
            "[metrics]\nlisten = \"127.0.0.1:9465\"\nexpose = true\n",
            "[metrics]\nexpose = true\n",
            "[metrics]\nlog_interval_secs = 5\n",
            "[metrics]\nlisten = \"localhost:9465\"\n",
            "[metrics]\nport = 1\n",
        ] {
            assert!(Config::parse(bad).is_err(), "{bad}");
        }
        assert!(Config::parse("[metrics]\nlisten = \"0.0.0.0:9465\"\nexpose = true\n").is_ok());
    }
}
