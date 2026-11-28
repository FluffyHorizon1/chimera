use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::Ordering;

use anyhow::{Context, Result};
use chimera_event::{Environment, SensorInfo};
use chimera_sensor::config::Config;
use chimera_sensor::sink::EventSink;
use chimera_sensor::spool::{SpoolStats, run_writer};
use chimera_sensor::telnet::TelnetDecoy;
use clap::{Parser, Subcommand};
use tokio::net::TcpListener;
use tokio::sync::watch;
use tracing_subscriber::EnvFilter;

#[derive(Parser)]
#[command(name = "chimera-sensor", version, about = "Chimera decoy sensor")]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Run the configured decoys until interrupted (Ctrl-C).
    Run {
        #[arg(short, long, default_value = "chimera.toml")]
        config: PathBuf,
    },
    /// Validate a configuration file and print the effective settings.
    CheckConfig {
        #[arg(short, long, default_value = "chimera.toml")]
        config: PathBuf,
    },
}

fn main() -> Result<()> {
    let cli = Cli::parse();
    match cli.command {
        Command::CheckConfig { config } => {
            let config = Config::load(&config)?;
            println!("{config:#?}");
            println!("configuration OK");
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
                .block_on(run(config))
        }
    }
}

async fn run(config: Config) -> Result<()> {
    let sensor = SensorInfo {
        sensor_id: config.sensor.sensor_id.clone(),
        deployment_id: config.sensor.deployment_id.clone(),
        environment: config.sensor.environment,
        decoy: String::new(),
        profile: String::new(),
        software: concat!("chimera-sensor ", env!("CARGO_PKG_VERSION")).into(),
    };
    if sensor.environment == Environment::Lab {
        tracing::info!("environment = lab: events are excluded from training data");
    }

    let (sink, rx) = EventSink::channel(config.sensor.queue_capacity);
    let stats = Arc::new(SpoolStats::default());
    let mut writer = tokio::spawn(run_writer(config.spool.clone(), rx, Arc::clone(&stats)));

    let telnet = config
        .telnet
        .clone()
        .context("no [telnet] table in config")?;
    let listener = TcpListener::bind(telnet.listen)
        .await
        .with_context(|| format!("binding telnet decoy to {}", telnet.listen))?;
    tracing::info!(listen = %listener.local_addr()?, "telnet decoy listening");
    let decoy = Arc::new(TelnetDecoy::new(
        telnet,
        sensor,
        config.capture.password,
        config.capture.raw_input_max_bytes,
        sink.clone(),
    ));
    let (stop_tx, stop_rx) = watch::channel(false);
    let mut server = tokio::spawn(Arc::clone(&decoy).serve(listener, stop_rx));

    tokio::select! {
        r = tokio::signal::ctrl_c() => {
            r.context("waiting for Ctrl-C")?;
            tracing::info!("shutting down");
        }
        r = &mut writer => {
            // The spool writer only stops early on an I/O error; without storage there is no point running decoys.
            let _ = stop_tx.send(true);
            r.context("spool writer panicked")?.context("spool writer failed")?;
            anyhow::bail!("spool writer stopped unexpectedly");
        }
        r = &mut server => {
            r.context("telnet decoy panicked")?;
        }
    }

    let _ = stop_tx.send(true);
    if !server.is_finished() {
        server.await.context("telnet decoy panicked")?;
    }
    let dropped_queue = sink.dropped();
    drop(decoy);
    drop(sink);
    writer
        .await
        .context("spool writer panicked")?
        .context("spool writer failed")?;
    tracing::info!(
        written = stats.written.load(Ordering::Relaxed),
        dropped_queue_full = dropped_queue,
        dropped_daily_cap = stats.dropped_cap.load(Ordering::Relaxed),
        dropped_error = stats.dropped_error.load(Ordering::Relaxed),
        "stopped"
    );
    Ok(())
}
