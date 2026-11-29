//! Shipper configuration (`chimera-ship.toml`). Shipping is **disabled by default**: with `enabled = false` the
//! shipper makes no outbound connection at all.
//!
//! The shipper has its own configuration file and process so that SIEM credentials (the mTLS client key) are never
//! available to the decoys.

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
    /// The SIEM `device_id` this sensor was enrolled as (positive integer, as for SIEM agents).
    pub device_id: i32,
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
}

impl Default for ShipConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            spool_dir: PathBuf::from("spool"),
            state_dir: PathBuf::from("ship-state"),
            device_id: 0,
            poll_interval_ms: 1000,
            max_batch_records: MAX_BATCH_RECORDS,
            max_batch_bytes: MAX_BATCH_BYTES,
            connect_timeout_secs: 10,
            ack_timeout_secs: 30,
            idle_timeout_secs: 60,
            backoff_initial_ms: 1000,
            backoff_max_ms: 60_000,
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
        if !s.enabled {
            return Ok(());
        }
        if s.device_id <= 0 {
            bail!("ship.device_id must be a positive integer when shipping is enabled");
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
        assert_eq!(c.siem.unwrap().port, DEFAULT_SIEM_PORT);
    }

    #[test]
    fn enabled_requires_siem_and_device_id() {
        assert!(Config::parse("[ship]\nenabled = true\ndevice_id = 5\n").is_err());
        let siem = "[siem]\nhost = \"siem.example\"\nca_file = \"ca.pem\"\nclient_cert_file = \"c.pem\"\nclient_key_file = \"k.pem\"\n";
        assert!(Config::parse(&format!("[ship]\nenabled = true\n{siem}")).is_err());
        let c = Config::parse(&format!("[ship]\nenabled = true\ndevice_id = 5\n{siem}")).unwrap();
        assert_eq!(c.siem.unwrap().server_name(), "siem.example");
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
    }
}
