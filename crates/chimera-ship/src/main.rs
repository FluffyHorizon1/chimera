use std::path::PathBuf;
use std::sync::Arc;

use anyhow::{Context, Result};
use chimera_ship::config::Config;
use chimera_ship::shipper::ShipStats;
use clap::{Parser, Subcommand};
use tokio::sync::watch;
use tracing_subscriber::EnvFilter;

#[derive(Parser)]
#[command(
    name = "chimera-ship",
    version,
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
    },
    /// Validate a configuration file (and load the TLS material if shipping is enabled).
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
            if config.ship.enabled {
                chimera_ship::transport::SiemConnector::new(&config)?;
            }
            println!("{:#?}", config.ship);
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
        Command::Run { config } => {
            tracing_subscriber::fmt()
                .with_env_filter(
                    EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")),
                )
                .init();
            let config = Config::load(&config)?;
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
                    chimera_ship::run(&config, Arc::new(ShipStats::default()), rx).await
                })
        }
    }
}
