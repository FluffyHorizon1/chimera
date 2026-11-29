use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::Ordering;

use anyhow::{Context, Result};
use chimera_event::Environment;
use chimera_sensor::admission::Admission;
use chimera_sensor::capture::{PLAIN_WARNING, PasswordPolicy};
use chimera_sensor::config::Config;
use chimera_sensor::http::HttpDecoy;
use chimera_sensor::identity;
use chimera_sensor::key::{GENERATED_KEY_BYTES, generate_key_file};
use chimera_sensor::sink::EventSink;
use chimera_sensor::spool::{SpoolStats, run_writer};
use chimera_sensor::telnet::TelnetDecoy;
use clap::{Parser, Subcommand};
use std::net::SocketAddr;
use tokio::net::TcpListener;
use tokio::sync::watch;
use tokio::task::JoinSet;
use tracing_subscriber::EnvFilter;

async fn bind(name: &str, addr: SocketAddr) -> Result<TcpListener> {
    let listener = TcpListener::bind(addr)
        .await
        .with_context(|| format!("binding {name} decoy to {addr}"))?;
    tracing::info!(decoy = name, listen = %listener.local_addr()?, "decoy listening");
    Ok(listener)
}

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
    /// Validate a configuration file (and load its capture key) and print the effective settings.
    CheckConfig {
        #[arg(short, long, default_value = "chimera.toml")]
        config: PathBuf,
    },
    /// Print this sensor's sensor_id, for enrolment in the SIEM (the SIEM maps its device_id to it). Generates and
    /// stores the identity in sensor.state_dir if this is the first run; never replaces an existing one.
    SensorId {
        #[arg(short, long, default_value = "chimera.toml")]
        config: PathBuf,
    },
    /// Write a new random per-deployment credential-capture key (32 bytes, hex) to a new file, owner-only (0600) on
    /// Unix. Never overwrites an existing file and never prints the key.
    GenKey {
        /// Path of the key file to create; set it as `capture.key_file`.
        #[arg(short, long)]
        out: PathBuf,
    },
}

fn main() -> Result<()> {
    let cli = Cli::parse();
    match cli.command {
        Command::CheckConfig { config } => {
            let config = Config::load(&config)?;
            // Loads and checks the key file too (the key itself is never printed).
            let policy = config.capture.password_policy()?;
            println!("{config:#?}");
            for exposed in config.exposed_listeners() {
                eprintln!("WARNING: {}", exposed.warning());
            }
            match &policy {
                PasswordPolicy::Plain => eprintln!("WARNING: {PLAIN_WARNING}"),
                PasswordPolicy::HmacSha256(key) => println!(
                    "credential capture: hmac_sha256, key_id {:?}, key file OK",
                    key.key_id()
                ),
                PasswordPolicy::LengthOnly => println!("credential capture: none (length only)"),
            }
            // Read-only: check-config never creates the identity.
            let path = identity::sensor_id_path(&config.sensor.state_dir);
            match identity::load(&config.sensor.state_dir)? {
                Some(id) => println!("sensor_id: {id} ({})", path.display()),
                None => println!(
                    "sensor_id: not generated yet; `run` or `sensor-id` creates {}",
                    path.display()
                ),
            }
            println!("configuration OK");
            Ok(())
        }
        Command::SensorId { config } => {
            let config = Config::load(&config)?;
            let identity = identity::load_or_create(&config.sensor.state_dir)?;
            if identity.created {
                eprintln!(
                    "generated a new sensor identity in {} (keep and back up this file)",
                    identity::sensor_id_path(&config.sensor.state_dir).display()
                );
            }
            println!("{}", identity.sensor_id);
            Ok(())
        }
        Command::GenKey { out } => {
            generate_key_file(&out)?;
            eprintln!(
                "wrote a new {GENERATED_KEY_BYTES}-byte credential-capture key to {} (owner-only; the key is not \
                 shown).\nSet [capture] key_file = {:?} and a new key_id label (for example \"lab-2026-11\") in \
                 chimera.toml. Keep the file secret and out of version control; copy it to every sensor of the same \
                 deployment.",
                out.display(),
                out.display().to_string()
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
            // Refuse to start without a usable key in `hmac_sha256` mode; never fall back to another mode.
            let policy = config.capture.password_policy()?;
            tokio::runtime::Builder::new_multi_thread()
                .enable_all()
                .build()
                .context("starting runtime")?
                .block_on(run(config, policy))
        }
    }
}

async fn run(config: Config, policy: PasswordPolicy) -> Result<()> {
    // The persisted identity (#13). A missing file is created; a corrupt one stops the sensor (never regenerated).
    let identity = identity::load_or_create(&config.sensor.state_dir)?;
    let sensor = config.sensor_info(identity.sensor_id);
    if identity.created {
        tracing::warn!(
            sensor_id = %identity.sensor_id,
            name = %config.sensor.name,
            file = %identity::sensor_id_path(&config.sensor.state_dir).display(),
            "generated a new sensor identity: enrol this sensor_id in the SIEM, and keep and back up the file"
        );
    } else {
        tracing::info!(sensor_id = %identity.sensor_id, name = %config.sensor.name, "sensor identity");
    }
    if sensor.environment == Environment::Lab {
        tracing::info!("environment = lab: events are excluded from training data");
    }
    // Validation already refused any non-loopback listener without `expose = true`; name every exposed one loudly.
    config.log_exposure_warnings();
    // `plain` is a warning naming the risk, on every start.
    policy.log_startup();

    match &config.spool.ship_state_dir {
        Some(dir) => tracing::info!(
            ship_state_dir = %dir.display(),
            unshipped_max_days = config.spool.unshipped_max_days,
            max_total_bytes = config.spool.max_total_bytes,
            "retention keeps spool files the shipper has not sent (hard ceiling as shown)"
        ),
        None => tracing::info!(
            retention_days = config.spool.retention_days,
            "retention by age only: spool.ship_state_dir is not set (set it when chimera-ship runs)"
        ),
    }

    let (sink, rx) = EventSink::channel(config.sensor.queue_capacity);
    let stats = Arc::new(SpoolStats::default());
    let mut writer = tokio::spawn(run_writer(config.spool.clone(), rx, Arc::clone(&stats)));

    // One admission controller for all decoys: per-source limits and event budgets are sensor-wide (#16).
    let admission = Arc::new(Admission::new(&config.limits));
    let l = &config.limits;
    tracing::info!(
        max_sessions = l.max_sessions,
        max_sessions_per_source = l.max_sessions_per_source,
        connect_burst_per_source = l.connect_burst_per_source,
        connect_per_minute_per_source = l.connect_per_minute_per_source,
        source_burst_bytes = l.source_burst_bytes,
        source_bytes_per_day = l.source_bytes_per_day,
        ipv4_prefix_len = l.ipv4_prefix_len,
        ipv6_prefix_len = l.ipv6_prefix_len,
        "per-source limits"
    );

    let (stop_tx, stop_rx) = watch::channel(false);
    let mut servers = JoinSet::new();
    if let Some(telnet) = config.telnet.clone() {
        let listener = bind("telnet", telnet.listen).await?;
        let decoy = Arc::new(
            TelnetDecoy::new(
                telnet,
                config.sensor.tenant.clone(),
                sensor.clone(),
                policy.clone(),
                config.capture.raw_input_max_bytes,
                sink.clone(),
            )
            .with_admission(Arc::clone(&admission)),
        );
        servers.spawn(decoy.serve(listener, stop_rx.clone()));
    }
    if let Some(http) = config.http.clone() {
        let listener = bind("http", http.listen).await?;
        let decoy = Arc::new(
            HttpDecoy::new(
                http,
                config.sensor.tenant.clone(),
                sensor.clone(),
                policy.clone(),
                config.capture.raw_input_max_bytes,
                sink.clone(),
            )
            .with_admission(Arc::clone(&admission)),
        );
        servers.spawn(decoy.serve(listener, stop_rx.clone()));
    }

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
        Some(r) = servers.join_next() => {
            r.context("decoy panicked")?;
        }
    }

    let _ = stop_tx.send(true);
    while let Some(r) = servers.join_next().await {
        r.context("decoy panicked")?;
    }
    // Every decoy (and its sink clone) has been dropped; dropping ours lets the writer drain and finish.
    let dropped_queue = sink.dropped();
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
        retention_deleted_files = stats.retention_deleted_files.load(Ordering::Relaxed),
        retention_held_files = stats.retention_held_files.load(Ordering::Relaxed),
        pruned_unshipped_files = stats.pruned_unshipped_files.load(Ordering::Relaxed),
        pruned_unshipped_bytes = stats.pruned_unshipped_bytes.load(Ordering::Relaxed),
        ship_cursor_errors = stats.ship_cursor_errors.load(Ordering::Relaxed),
        "stopped"
    );
    let a = admission.stats();
    tracing::info!(
        rejected_rate_limit = a.rejected_rate_limit.load(Ordering::Relaxed),
        rejected_event_budget = a.rejected_event_budget.load(Ordering::Relaxed),
        rejected_per_source = a.rejected_per_source.load(Ordering::Relaxed),
        rejected_global = a.rejected_global.load(Ordering::Relaxed),
        events_dropped_budget = a.events_dropped_budget.load(Ordering::Relaxed),
        reject_reports_capped = a.reports_capped.load(Ordering::Relaxed),
        sources_evicted = a.sources_evicted.load(Ordering::Relaxed),
        "per-source limits: totals"
    );
    Ok(())
}
