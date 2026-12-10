//! `bumble-bee-bridge` command line (lab only; see the crate documentation).

use std::path::PathBuf;
use std::process::ExitCode;

use anyhow::Result;
use bumble_bee_bridge::config::{Config, PasswordSetting};
use bumble_bee_bridge::{intake, state};
use clap::{Parser, Subcommand};
use tokio::sync::watch;

#[derive(Parser)]
#[command(
    version,
    about = "Bumble Bee bridge: honeypot JSON to signed chimera.event/1 (lab only)"
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Run the bridge until interrupted.
    Run {
        #[arg(long)]
        config: PathBuf,
    },
    /// Validate the configuration and print a summary (no secrets).
    CheckConfig {
        #[arg(long)]
        config: PathBuf,
    },
    /// Print the node's enrolment record for the collector (public data only), creating the identity if needed.
    Enrolment {
        #[arg(long)]
        config: PathBuf,
    },
}

fn main() -> ExitCode {
    tracing_subscriber::fmt()
        .with_writer(std::io::stderr)
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .init();
    match run(Cli::parse()) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("error: {e:#}");
            ExitCode::FAILURE
        }
    }
}

fn run(cli: Cli) -> Result<()> {
    match cli.command {
        Command::CheckConfig { config } => {
            let c = Config::load(&config)?;
            println!("configuration OK");
            println!("tenant: {}", c.node.tenant);
            println!("environment: lab");
            println!("intake: {} (loopback only)", c.intake.listen);
            println!(
                "password capture: {}",
                match c.capture.password {
                    PasswordSetting::HmacSha256 => format!(
                        "hmac_sha256, key_id {}",
                        c.capture.key_id.as_deref().unwrap_or_default()
                    ),
                    _ => "none (length only)".to_owned(),
                }
            );
            println!("spool: {}", c.spool.dir.display());
            Ok(())
        }
        Command::Enrolment { config } => {
            let c = Config::load(&config)?;
            let loaded = state::load_or_create(&c.node.state_dir)?;
            println!("{}", loaded.signer.enrolment(&c.node.tenant));
            Ok(())
        }
        Command::Run { config } => {
            let c = Config::load(&config)?;
            let runtime = tokio::runtime::Builder::new_multi_thread()
                .enable_all()
                .build()?;
            runtime.block_on(async {
                let (stop_tx, stop_rx) = watch::channel(false);
                let running = intake::start(&c, stop_rx).await?;
                tokio::signal::ctrl_c().await?;
                let _ = stop_tx.send(true);
                running.join().await?;
                Ok(())
            })
        }
    }
}
