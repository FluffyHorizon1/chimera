//! Bridge configuration (`bumble-bee-bridge.toml`). Unknown keys are rejected, and every value is checked at load
//! ([`Config::validate`]), as for the sensor (#28).

use std::net::SocketAddr;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail, ensure};
use chimera_event::{Environment, is_valid_tenant};
use serde::Deserialize;

/// Default intake address: loopback only.
pub const DEFAULT_LISTEN: &str = "127.0.0.1:9700";
pub const DEFAULT_MAX_LINE_BYTES: usize = 64 * 1024;
pub const MIN_MAX_LINE_BYTES: usize = 1024;
pub const MAX_MAX_LINE_BYTES: usize = 1024 * 1024;
pub const DEFAULT_MAX_CONNECTIONS: usize = 8;
pub const MAX_MAX_CONNECTIONS: usize = 64;
pub const DEFAULT_MAX_DAILY_BYTES: u64 = 64 * 1024 * 1024;
pub const MIN_MAX_DAILY_BYTES: u64 = 1024 * 1024;
pub const MAX_MAX_DAILY_BYTES: u64 = 4 * 1024 * 1024 * 1024;
pub const DEFAULT_MAX_TOTAL_BYTES: u64 = 256 * 1024 * 1024;
pub const MAX_MAX_TOTAL_BYTES: u64 = 16 * 1024 * 1024 * 1024;
pub const DEFAULT_MAX_AGE_DAYS: u32 = 7;
pub const MAX_MAX_AGE_DAYS: u32 = 90;
pub const DEFAULT_READ_TIMEOUT_SECS: u32 = 300;
pub const MAX_READ_TIMEOUT_SECS: u32 = 86_400;
pub const DEFAULT_HEARTBEAT_SECS: u32 = 3600;
/// Largest configuration file read.
const MAX_CONFIG_BYTES: u64 = 256 * 1024;

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    pub node: NodeConfig,
    #[serde(default)]
    pub intake: IntakeConfig,
    pub capture: CaptureConfig,
    pub spool: SpoolConfig,
    #[serde(default)]
    pub health: HealthConfig,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NodeConfig {
    /// SIEM/collector tenant slug.
    pub tenant: String,
    pub deployment_id: String,
    /// Display only, never a key.
    #[serde(default)]
    pub display_name: Option<String>,
    /// Only `lab` is accepted while Bumble Bee is lab only (ADR 0010, #49, #224).
    #[serde(default)]
    pub environment: Environment,
    /// Holds `sensor-id` and `signing-key`.
    pub state_dir: PathBuf,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct IntakeConfig {
    /// An IP literal with a port; loopback only (there is no `expose` opt-in for the intake).
    pub listen: SocketAddr,
    /// Longest accepted line, newline excluded; longer lines are dropped and counted.
    pub max_line_bytes: usize,
    /// Concurrent honeypot connections; further connections are closed at once.
    pub max_connections: usize,
    /// A connection that sends nothing for this many seconds is closed (and counted), so idle connections cannot
    /// hold the connection slots. Forwarders reconnect.
    pub read_timeout_secs: u32,
}

impl Default for IntakeConfig {
    fn default() -> Self {
        Self {
            listen: DEFAULT_LISTEN
                .parse()
                .unwrap_or_else(|_| unreachable!("valid default")),
            max_line_bytes: DEFAULT_MAX_LINE_BYTES,
            max_connections: DEFAULT_MAX_CONNECTIONS,
            read_timeout_secs: DEFAULT_READ_TIMEOUT_SECS,
        }
    }
}

/// How passwords are recorded. Parsed from every mode name so that refusals can say why.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PasswordSetting {
    /// HMAC-SHA256 plus length with a `key_id` (ADR 0007 default).
    HmacSha256,
    /// Length only.
    None,
    /// Refused by the bridge.
    Plain,
    /// Refused (deprecated unkeyed hash).
    Sha256,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CaptureConfig {
    pub password: PasswordSetting,
    /// Hex key file (owner-only); required for `hmac_sha256`.
    #[serde(default)]
    pub key_file: Option<PathBuf>,
    /// Label of the capture key, never key material; required for `hmac_sha256`.
    #[serde(default)]
    pub key_id: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SpoolConfig {
    /// Signed JSONL spool; memory-backed storage on a node (ADR 0010).
    pub dir: PathBuf,
    #[serde(default = "default_max_daily_bytes")]
    pub max_daily_bytes: u64,
    /// Largest total size of all day files; the oldest earlier day files are removed first to stay under it.
    #[serde(default = "default_max_total_bytes")]
    pub max_total_bytes: u64,
    /// Day files dated more than this many days before today are removed.
    #[serde(default = "default_max_age_days")]
    pub max_age_days: u32,
}

impl SpoolConfig {
    /// The spool limits.
    pub fn limits(&self) -> crate::spool::Limits {
        crate::spool::Limits {
            max_daily_bytes: self.max_daily_bytes,
            max_total_bytes: self.max_total_bytes,
            max_age_days: self.max_age_days,
        }
    }
}

fn default_max_daily_bytes() -> u64 {
    DEFAULT_MAX_DAILY_BYTES
}

fn default_max_total_bytes() -> u64 {
    DEFAULT_MAX_TOTAL_BYTES
}

fn default_max_age_days() -> u32 {
    DEFAULT_MAX_AGE_DAYS
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct HealthConfig {
    /// `sensor.heartbeat` period: 0 (off) or 300..=86400 seconds.
    pub heartbeat_secs: u32,
}

impl Default for HealthConfig {
    fn default() -> Self {
        Self {
            heartbeat_secs: DEFAULT_HEARTBEAT_SECS,
        }
    }
}

/// `true` for a label of 1..=`max` characters from `[A-Za-z0-9._:-]`.
fn is_label(text: &str, max: usize) -> bool {
    !text.is_empty()
        && text.len() <= max
        && text
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._:-".contains(&b))
}

impl Config {
    /// Read, parse and validate a configuration file.
    pub fn load(path: &Path) -> Result<Self> {
        use std::io::Read;
        let mut text = String::new();
        std::fs::File::open(path)
            .with_context(|| format!("opening {}", path.display()))?
            .take(MAX_CONFIG_BYTES + 1)
            .read_to_string(&mut text)
            .with_context(|| format!("reading {}", path.display()))?;
        ensure!(
            text.len() as u64 <= MAX_CONFIG_BYTES,
            "{} is larger than {MAX_CONFIG_BYTES} bytes",
            path.display()
        );
        Self::parse(&text).with_context(|| format!("invalid configuration {}", path.display()))
    }

    /// Parse and validate configuration text.
    pub fn parse(text: &str) -> Result<Self> {
        let config: Self = toml::from_str(text)?;
        config.validate()?;
        Ok(config)
    }

    /// Check every value. Errors name the setting, never a secret.
    pub fn validate(&self) -> Result<()> {
        let n = &self.node;
        ensure!(
            is_valid_tenant(&n.tenant),
            "node.tenant must be a lowercase slug of 1-63 characters (a-z, 0-9, -)"
        );
        ensure!(
            is_label(&n.deployment_id, 128),
            "node.deployment_id must be 1-128 characters of A-Z, a-z, 0-9 and ._:-"
        );
        if let Some(name) = &n.display_name {
            ensure!(
                !name.is_empty()
                    && name.chars().count() <= 64
                    && name
                        .chars()
                        .all(|c| c.is_ascii_alphanumeric() || " ._-:/#()".contains(c)),
                "node.display_name must be 1-64 characters of ASCII letters, digits, space and ._-:/#()"
            );
        }
        ensure!(
            n.environment == Environment::Lab,
            "node.environment must be \"lab\": Bumble Bee is lab only until the exposure gate (#49) and the Bumble Bee \
             sign-off (#224) are cleared"
        );
        ensure!(
            !n.state_dir.as_os_str().is_empty(),
            "node.state_dir must be set"
        );

        let i = &self.intake;
        ensure!(
            i.listen.ip().to_canonical().is_loopback(),
            "intake.listen must be a loopback address (127.0.0.0/8 or ::1); the intake is never exposed"
        );
        ensure!(
            (MIN_MAX_LINE_BYTES..=MAX_MAX_LINE_BYTES).contains(&i.max_line_bytes),
            "intake.max_line_bytes must be {MIN_MAX_LINE_BYTES}..={MAX_MAX_LINE_BYTES}"
        );
        ensure!(
            (1..=MAX_MAX_CONNECTIONS).contains(&i.max_connections),
            "intake.max_connections must be 1..={MAX_MAX_CONNECTIONS}"
        );
        ensure!(
            (1..=MAX_READ_TIMEOUT_SECS).contains(&i.read_timeout_secs),
            "intake.read_timeout_secs must be 1..={MAX_READ_TIMEOUT_SECS}"
        );

        let c = &self.capture;
        match c.password {
            PasswordSetting::Plain => bail!(
                "capture.password = \"plain\" is refused: the bridge never records a cleartext password (ADR 0010)"
            ),
            PasswordSetting::Sha256 => {
                bail!(
                    "capture.password = \"sha256\" is deprecated and refused; use \"hmac_sha256\""
                )
            }
            PasswordSetting::HmacSha256 => {
                ensure!(
                    c.key_file
                        .as_ref()
                        .is_some_and(|p| !p.as_os_str().is_empty()),
                    "capture.key_file is required for capture.password = \"hmac_sha256\""
                );
                ensure!(
                    c.key_id.as_deref().is_some_and(|k| is_label(k, 128)),
                    "capture.key_id is required for \"hmac_sha256\": 1-128 characters of A-Z, a-z, 0-9 and ._:-"
                );
            }
            PasswordSetting::None => {
                ensure!(
                    c.key_file.is_none() && c.key_id.is_none(),
                    "capture.key_file and capture.key_id are only used with capture.password = \"hmac_sha256\""
                );
            }
        }

        let s = &self.spool;
        ensure!(!s.dir.as_os_str().is_empty(), "spool.dir must be set");
        ensure!(
            (MIN_MAX_DAILY_BYTES..=MAX_MAX_DAILY_BYTES).contains(&s.max_daily_bytes),
            "spool.max_daily_bytes must be {MIN_MAX_DAILY_BYTES}..={MAX_MAX_DAILY_BYTES}"
        );
        ensure!(
            (s.max_daily_bytes..=MAX_MAX_TOTAL_BYTES).contains(&s.max_total_bytes),
            "spool.max_total_bytes must be at least spool.max_daily_bytes and at most {MAX_MAX_TOTAL_BYTES}"
        );
        ensure!(
            (1..=MAX_MAX_AGE_DAYS).contains(&s.max_age_days),
            "spool.max_age_days must be 1..={MAX_MAX_AGE_DAYS}"
        );
        let h = self.health.heartbeat_secs;
        ensure!(
            h == 0
                || (chimera_event::MIN_HEARTBEAT_SECS..=chimera_event::MAX_HEARTBEAT_SECS)
                    .contains(&h),
            "health.heartbeat_secs must be 0 (off) or {}..={}",
            chimera_event::MIN_HEARTBEAT_SECS,
            chimera_event::MAX_HEARTBEAT_SECS
        );
        Ok(())
    }
}
