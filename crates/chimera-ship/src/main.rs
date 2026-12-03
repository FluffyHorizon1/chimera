use std::path::PathBuf;
use std::sync::Arc;

use anyhow::{Context, Result};
use chimera_ship::config::Config;
use chimera_ship::shipper::ShipStats;
use clap::{Parser, Subcommand};
use tokio::sync::watch;

#[derive(Parser)]
#[command(
    name = "chimera-ship",
    version,
    long_version = env!("CHIMERA_LONG_VERSION"),
    about = "Chimera shipper: spool to SecureSeaHorse SIEM"
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Ship spooled events until interrupted (Ctrl-C). Exits at once if shipping is disabled.
    Run {
        #[arg(short, long, default_value = "chimera-ship.toml")]
        config: PathBuf,
        /// Log output format: `text` (default) or `json` (JSON Lines; see docs/LOGGING.md).
        #[arg(long, value_enum, default_value_t = LogFormatArg::Text)]
        log_format: LogFormatArg,
    },
    /// Validate a configuration file and print the sensor_id and the SIEM device_id derived from it (and load the
    /// TLS material if shipping is enabled). Never creates the sensor identity.
    CheckConfig {
        #[arg(short, long, default_value = "chimera-ship.toml")]
        config: PathBuf,
    },
}

fn main() -> Result<()> {
    let cli = Cli::parse();
    match cli.command {
        Command::CheckConfig { config } => {
            let config = Config::load(&config)?;
            // Read-only: the identity is never created here.
            let identity = chimera_ship::identity::resolve(&config.ship);
            if config.ship.enabled {
                let identity = identity.as_ref().map_err(|e| anyhow::anyhow!("{e:#}"))?;
                chimera_ship::transport::SiemConnector::new(&config, identity)?;
            }
            for line in config.summary() {
                println!("{line}");
            }
            match &identity {
                Ok(id) => {
                    println!("sensor_id: {}", id.sensor_id);
                    println!("SIEM device_id: {} (derived from sensor_id)", id.device_id);
                }
                // Shipping disabled: report, but the configuration itself is fine.
                Err(e) => println!("sensor identity: not available ({e:#})"),
            }
            println!(
                "configuration OK (shipping {})",
                if config.ship.enabled {
                    "enabled"
                } else {
                    "disabled"
                }
            );
            Ok(())
        }
        Command::Run { config, log_format } => {
            chimera_ship::logging::init(log_format.into());
            let config = Config::load(&config)?;
            let Some(started) = chimera_ship::start_up(&config)? else {
                return Ok(());
            };
            // Before the runtime starts any thread, so that every thread inherits the restriction (#111).
            chimera_ship::confine(&config)?;
            tokio::runtime::Builder::new_multi_thread()
                .enable_all()
                .build()
                .context("starting runtime")?
                .block_on(async move {
                    let (tx, rx) = watch::channel(false);
                    tokio::spawn(async move {
                        if tokio::signal::ctrl_c().await.is_ok() {
                            tracing::info!("shutting down");
                            let _ = tx.send(true);
                        }
                    });
                    chimera_ship::run_started(&config, started, Arc::new(ShipStats::default()), rx)
                        .await
                })
        }
    }
}

/// `--log-format` values.
#[derive(Debug, Clone, Copy, clap::ValueEnum)]
enum LogFormatArg {
    Text,
    Json,
}

impl From<LogFormatArg> for chimera_ship::logging::LogFormat {
    fn from(arg: LogFormatArg) -> Self {
        match arg {
            LogFormatArg::Text => Self::Text,
            LogFormatArg::Json => Self::Json,
        }
    }
}
