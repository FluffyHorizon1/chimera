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
use chimera_sensor::metrics::SensorMetrics;
use chimera_sensor::signing;
use chimera_sensor::sink::EventSink;
use chimera_sensor::spool::{
    HealthSettings, HeartbeatSettings, SpoolStats, run_writer_with_health,
};
use chimera_sensor::ssh::SshDecoy;
use chimera_sensor::telnet::TelnetDecoy;
use clap::{Parser, Subcommand};
use std::net::SocketAddr;
use tokio::net::TcpListener;
use tokio::sync::watch;
use tokio::task::JoinSet;

async fn bind(name: &str, addr: SocketAddr) -> Result<TcpListener> {
    let listener = TcpListener::bind(addr)
        .await
        .with_context(|| format!("binding {name} decoy to {addr}"))?;
    tracing::info!(decoy = name, listen = %listener.local_addr()?, "decoy listening");
    Ok(listener)
}

#[derive(Parser)]
#[command(
    name = "chimera-sensor",
    version,
    long_version = env!("CHIMERA_LONG_VERSION"),
    about = "Chimera decoy sensor"
)]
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
        /// Start even as root or Administrator (not recommended; see docs/DEPLOYMENT.md).
        #[arg(long)]
        allow_root: bool,
        /// Log output format: `text` (default) or `json` (JSON Lines; see docs/LOGGING.md).
        #[arg(long, value_enum, default_value_t = LogFormatArg::Text)]
        log_format: LogFormatArg,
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
    /// Manage this sensor's event-signing key (#57) and print its enrolment record for the SIEM.
    SigningKey {
        #[command(subcommand)]
        action: SigningKeyAction,
    },
    /// Verify the signatures of spool files (JSON Lines) with this sensor's active and pending keys, or with a given
    /// public key. Prints one summary line per file; exits with an error if any record fails.
    Verify {
        #[arg(short, long, default_value = "chimera.toml")]
        config: PathBuf,
        /// Verify with this public key (unpadded base64url, as printed by `signing-key show`) instead of this
        /// sensor's own keys. Base64url keys can start with `-`, so the value is taken as given.
        #[arg(long, allow_hyphen_values = true)]
        public_key: Option<String>,
        /// Spool files to check.
        #[arg(required = true)]
        files: Vec<PathBuf>,
    },
    /// HMAC a list of common passwords (one per line) under the capture key (`capture.key_file` + `capture.key_id`)
    /// and write the values as a suppression list for the SIEM (#125). The passwords are never printed, logged or
    /// spooled; only counts go to standard error. Needs `capture.password = "hmac_sha256"`. Run it only on a host
    /// that already holds the capture key; the key is read from `capture.key_file`, never from the command line.
    HmacPasswords {
        #[arg(short, long, default_value = "chimera.toml")]
        config: PathBuf,
        /// Password list to read, one per line (`-` for standard input).
        #[arg(short, long)]
        input: PathBuf,
        /// New file to write the suppression list to (never overwritten; owner-only, 0600, on Unix). Standard
        /// output when omitted.
        #[arg(short, long)]
        out: Option<PathBuf>,
    },
    /// Write a new random per-deployment credential-capture key (32 bytes, hex) to a new file, owner-only (0600) on
    /// Unix. Never overwrites an existing file and never prints the key.
    GenKey {
        /// Path of the key file to create; set it as `capture.key_file`.
        #[arg(short, long)]
        out: PathBuf,
    },
}

#[derive(Subcommand)]
enum SigningKeyAction {
    /// Print the enrolment record (JSON: sensor_id, device_id, tenant, alg, key_id, public_key, status) of the active key, and of
    /// the pending key if a rotation is in progress. Generates the identity and the key on first run; never replaces
    /// an existing one. Never prints private key material.
    Show {
        #[arg(short, long, default_value = "chimera.toml")]
        config: PathBuf,
    },
    /// Rotation step 1: create a pending key (signing-key.next) and print its enrolment record. The sensor keeps
    /// signing with the active key. Enrol the pending key in the SIEM, then run `activate`.
    Rotate {
        #[arg(short, long, default_value = "chimera.toml")]
        config: PathBuf,
    },
    /// Rotation step 2: make the pending key active (from the sensor's next start) and print the key_id to retire.
    Activate {
        #[arg(short, long, default_value = "chimera.toml")]
        config: PathBuf,
    },
    /// Print the active public key as 64 lowercase hex characters, the form the SIEM key store takes.
    /// Standard output is that one line. The enrolment JSON from `show` stays unpadded base64url.
    /// Generates the identity and the key on first run; never replaces an existing one. Never prints
    /// private key material.
    Hex {
        #[arg(short, long, default_value = "chimera.toml")]
        config: PathBuf,
    },
}

fn hmac_passwords(
    config: &std::path::Path,
    input: &std::path::Path,
    out: Option<&std::path::Path>,
) -> Result<()> {
    use std::io::Write;
    let config = Config::load(config)?;
    let PasswordPolicy::HmacSha256(key) = config.capture.password_policy()? else {
        anyhow::bail!(
            "hmac-passwords needs capture.password = \"hmac_sha256\" with capture.key_file and capture.key_id: \
             the suppression list must use the same key as the events"
        );
    };
    let (list, summary) = if input == std::path::Path::new("-") {
        chimera_sensor::suppression::build(&key, &config.sensor.tenant, std::io::stdin().lock())?
    } else {
        let file = std::fs::File::open(input)
            .with_context(|| format!("opening the password list {}", input.display()))?;
        chimera_sensor::suppression::build(
            &key,
            &config.sensor.tenant,
            std::io::BufReader::new(file),
        )?
    };
    let mut json = serde_json::to_vec(&list)?;
    json.push(b'\n');
    match out {
        Some(path) => {
            let mut options = std::fs::OpenOptions::new();
            options.write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                options.mode(0o600);
            }
            let mut f = options
                .open(path)
                .with_context(|| format!("creating {} (it must not exist yet)", path.display()))?;
            f.write_all(&json)?;
            f.sync_all()?;
        }
        None => std::io::stdout().lock().write_all(&json)?,
    }
    eprintln!(
        "hashed {} passwords into {} distinct values ({} blank and {} over-long lines skipped; line endings \
         removed: {} LF, {} CRLF; leading UTF-8 BOM removed: {}); the key_id is in the output",
        summary.hashed,
        summary.distinct,
        summary.blank,
        summary.too_long,
        summary.lf_stripped,
        summary.crlf_stripped,
        if summary.bom_stripped { "yes" } else { "no" }
    );
    if summary.distinct > chimera_sensor::suppression::RECOMMENDED_MAX_VALUES as u64 {
        eprintln!(
            "note: {} or fewer values are recommended",
            chimera_sensor::suppression::RECOMMENDED_MAX_VALUES
        );
    }
    Ok(())
}

fn print_json(value: &serde_json::Value) -> Result<()> {
    println!("{}", serde_json::to_string(value)?);
    Ok(())
}

fn signing_key(action: SigningKeyAction) -> Result<()> {
    match action {
        SigningKeyAction::Show { config } => {
            let config = Config::load(&config)?;
            let dir = &config.sensor.state_dir;
            let identity = identity::load_or_create(dir)?;
            let key = signing::load_or_create(dir, identity.sensor_id)?;
            if key.created {
                eprintln!(
                    "generated a new signing key in {} (owner-only; never shown). Enrol it in the SIEM and back up                      the state directory",
                    signing::key_path(dir).display()
                );
            }
            print_json(&key.signer.enrolment(&config.sensor.tenant, "active"))?;
            if let Some(pending) = signing::check_pending(dir, identity.sensor_id)? {
                if pending.stale {
                    eprintln!(
                        "warning: {}; `signing-key activate` will refuse it, run `signing-key rotate` to replace it",
                        pending.stale_reason(&signing::pending_key_path(dir))
                    );
                }
                print_json(&pending.signer.enrolment(&config.sensor.tenant, "pending"))?;
            }
            Ok(())
        }
        SigningKeyAction::Hex { config } => {
            let config = Config::load(&config)?;
            let dir = &config.sensor.state_dir;
            let identity = identity::load_or_create(dir)?;
            let key = signing::load_or_create(dir, identity.sensor_id)?;
            if key.created {
                eprintln!(
                    "generated a new signing key in {} (owner-only; never shown). Enrol it in the SIEM and back up \
                     the state directory",
                    signing::key_path(dir).display()
                );
            }
            println!(
                "{}",
                chimera_event::signing::encode_public_key_hex(&key.signer.verifying_key())
            );
            Ok(())
        }
        SigningKeyAction::Rotate { config } => {
            let config = Config::load(&config)?;
            let dir = &config.sensor.state_dir;
            let sensor_id = identity::load(dir)?.context(
                "this sensor has no identity yet; run `chimera-sensor signing-key show` first",
            )?;
            let pending = signing::rotate(dir, sensor_id)?;
            if let Some(old) = &pending.replaced_key_id {
                eprintln!(
                    "replaced stale pending signing key {old} (older than 7 days, never activated); remove it from \
                     the SIEM's enrolment"
                );
            }
            eprintln!(
                "{} pending signing key {} ({}). Enrol it in the SIEM alongside the active key, then run                  `chimera-sensor signing-key activate` and restart the sensor",
                if pending.created {
                    "created"
                } else {
                    "already have a"
                },
                pending.signer.key_id(),
                signing::pending_key_path(dir).display()
            );
            print_json(&pending.signer.enrolment(&config.sensor.tenant, "pending"))
        }
        SigningKeyAction::Activate { config } => {
            let config = Config::load(&config)?;
            let dir = &config.sensor.state_dir;
            let sensor_id = identity::load(dir)?.context("this sensor has no identity yet")?;
            let done = signing::activate(dir, sensor_id)?;
            eprintln!(
                "activated signing key {}; restart the sensor to use it. Retire key {} in the SIEM once every event                  signed with it has shipped (keep it for verification until then)",
                done.active.key_id(),
                done.retired_key_id
            );
            let mut record = done.active.enrolment(&config.sensor.tenant, "active");
            record["retires_key_id"] = done.retired_key_id.into();
            print_json(&record)
        }
    }
}

fn verify(config: PathBuf, public_key: Option<String>, files: Vec<PathBuf>) -> Result<()> {
    use chimera_event::signing::{decode_public_key, verify_record_with_key};
    let keys = match public_key {
        Some(text) => vec![decode_public_key(&text).context("--public-key")?],
        None => {
            let config = Config::load(&config)?;
            let dir = &config.sensor.state_dir;
            let sensor_id = identity::load(dir)?.context("this sensor has no identity yet")?;
            let mut keys = Vec::new();
            if let Some(k) = signing::load(dir, sensor_id)? {
                keys.push(k.verifying_key());
            }
            if let Some(k) = signing::load_pending(dir, sensor_id)? {
                keys.push(k.verifying_key());
            }
            anyhow::ensure!(!keys.is_empty(), "this sensor has no signing key yet");
            keys
        }
    };
    let mut failed_total = 0u64;
    for file in files {
        let text = std::fs::read_to_string(&file)
            .with_context(|| format!("reading {}", file.display()))?;
        let (mut ok, mut failed) = (0u64, 0u64);
        for line in text.lines().filter(|l| !l.trim().is_empty()) {
            if keys.iter().any(|k| verify_record_with_key(line, k).is_ok()) {
                ok += 1;
            } else {
                failed += 1;
            }
        }
        println!("{}: {ok} verified, {failed} failed", file.display());
        failed_total += failed;
    }
    anyhow::ensure!(
        failed_total == 0,
        "{failed_total} record(s) did not verify with the given key(s) (unsigned, tampered, or signed by a retired key)"
    );
    Ok(())
}

fn main() -> Result<()> {
    let cli = Cli::parse();
    match cli.command {
        Command::CheckConfig { config } => {
            let config = Config::load(&config)?;
            // Loads and checks the key file too (the key itself is never printed).
            let policy = config.capture.password_policy()?;
            for line in config.summary() {
                println!("{line}");
            }
            for exposed in config.exposed_listeners() {
                eprintln!("WARNING: {}", exposed.warning());
            }
            if let Some(w) = metrics_exposure_warning(&config) {
                eprintln!("WARNING: {w}");
            }
            match &policy {
                PasswordPolicy::Plain => eprintln!("WARNING: {PLAIN_WARNING}"),
                PasswordPolicy::HmacSha256(key) => println!(
                    "credential capture: hmac_sha256, key_id {:?}, key file OK",
                    key.key_id()
                ),
                PasswordPolicy::LengthOnly => println!("credential capture: none (length only)"),
            }
            // Read-only: check-config never creates the identity or the signing key.
            let dir = &config.sensor.state_dir;
            let path = identity::sensor_id_path(dir);
            match identity::load(dir)? {
                Some(id) => {
                    println!("sensor_id: {id} ({})", path.display());
                    println!(
                        "SIEM device_id: {} (derived from sensor_id; chimera-ship sends it)",
                        chimera_event::identity::siem_device_id(&id)
                    );
                    match signing::load(dir, id)? {
                        Some(key) => println!(
                            "signing key: {} ({})",
                            key.key_id(),
                            signing::key_path(dir).display()
                        ),
                        None => println!(
                            "signing key: not generated yet; `run` or `signing-key show` creates {}",
                            signing::key_path(dir).display()
                        ),
                    }
                    if let Some(pending) = signing::check_pending(dir, id)? {
                        println!(
                            "pending signing key: {} (rotation in progress)",
                            pending.signer.key_id()
                        );
                        if pending.stale {
                            eprintln!(
                                "WARNING: {}; `signing-key activate` will refuse it, run `signing-key rotate` to \
                                 replace it",
                                pending.stale_reason(&signing::pending_key_path(dir))
                            );
                        }
                    }
                }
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
            // stdout stays the bare sensor_id for scripts; the derived SIEM device_id goes to stderr.
            eprintln!(
                "SIEM device_id: {} (derived from sensor_id; enrol the sensor under it)",
                chimera_event::identity::siem_device_id(&identity.sensor_id)
            );
            Ok(())
        }
        Command::SigningKey { action } => signing_key(action),
        Command::Verify {
            config,
            public_key,
            files,
        } => verify(config, public_key, files),
        Command::HmacPasswords { config, input, out } => {
            hmac_passwords(&config, &input, out.as_deref())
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
        Command::Run {
            config,
            allow_root,
            log_format,
        } => {
            // Before anything else, so that no state is created with root ownership (#17).
            let privileged =
                chimera_sensor::privilege::check(chimera_sensor::privilege::current(), allow_root)?;
            chimera_sensor::logging::init(log_format.into());
            if privileged {
                tracing::warn!(
                    "running decoys as root/Administrator because --allow-root was given; this is not recommended"
                );
            }
            let config = Config::load(&config)?;
            // Refuse to start without a usable key in `hmac_sha256` mode; never fall back to another mode.
            let policy = config.capture.password_policy()?;
            // Everything that needs the state directory happens here, before the runtime exists.
            let started = start_up(&config)?;
            // Landlock applies to the calling thread and the threads it creates afterwards (#111), so confine the
            // main thread before the runtime starts its worker and blocking threads: every thread inherits it.
            confine(&config)?;
            tokio::runtime::Builder::new_multi_thread()
                .enable_all()
                .build()
                .context("starting runtime")?
                .block_on(run(config, policy, started))
        }
    }
}

/// The warning for a metrics endpoint on a non-loopback address (`metrics.expose = true`), if any.
fn metrics_exposure_warning(config: &Config) -> Option<String> {
    let listen = config.metrics.listen?;
    (!listen.ip().is_loopback()).then(|| {
        format!(
            "METRICS EXPOSED: the metrics endpoint listens on {listen} (metrics.expose = true). It shows the sensor's \
             activity to anyone who can reach it: restrict it with a host firewall"
        )
    })
}

/// Start the optional metrics endpoint and periodic metric logs (#25). Both only read counters.
fn start_metrics(config: &Config, metrics: &SensorMetrics, tasks: &mut JoinSet<()>) -> Result<()> {
    if let Some(listen) = config.metrics.listen {
        let listener = std::net::TcpListener::bind(listen)
            .with_context(|| format!("binding the metrics endpoint to {listen}"))?;
        let local = listener.local_addr()?;
        let m = metrics.clone();
        chimera_event::metrics::serve(listener, move || m.render())
            .context("starting the metrics endpoint")?;
        tracing::info!(listen = %local, path = chimera_event::metrics::PATH, "metrics endpoint listening");
        if let Some(w) = metrics_exposure_warning(config) {
            tracing::warn!("{w}");
        }
    }
    if let Some(every) = config.metrics.log_interval() {
        let m = metrics.clone();
        tasks.spawn(async move {
            let mut tick = tokio::time::interval_at(tokio::time::Instant::now() + every, every);
            loop {
                tick.tick().await;
                tracing::info!(target: "chimera::metrics", metrics = %m.compact(), "metrics");
            }
        });
    }
    Ok(())
}

/// What [`start_up`] loaded from the state directory.
struct StartedUp {
    sensor: chimera_event::SensorInfo,
    signer: Arc<signing::EventSigner>,
    /// The SSH decoy's host key, when `[ssh]` is configured (#22 phase 2).
    ssh_host_key: Option<russh::keys::PrivateKey>,
}

/// The start-up steps that use the sensor's state directory (identity, signing key). They run before the Landlock
/// confinement, which leaves the process only the spool directory.
fn start_up(config: &Config) -> Result<StartedUp> {
    // The persisted identity (#13). A missing file is created; a corrupt one stops the sensor (never regenerated).
    let identity = identity::load_or_create(&config.sensor.state_dir)?;
    if config.spool.share_with_group {
        identity::share_with_group(&config.sensor.state_dir)?;
    } else {
        identity::enforce_owner_only(&config.sensor.state_dir)?;
    }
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
    // The per-event signing key (#57), bound to the identity. Created on first run; a corrupt, unsafe or mismatched
    // key file stops the sensor. Every event is signed by the spool writer.
    let key = signing::load_or_create(&config.sensor.state_dir, identity.sensor_id)?;
    if key.created {
        tracing::warn!(
            key_id = key.signer.key_id(),
            "generated a new event-signing key: enrol it in the SIEM (`chimera-sensor signing-key show` prints the \
             enrolment record) and back up the state directory"
        );
    } else {
        tracing::info!(key_id = key.signer.key_id(), "event-signing key");
    }
    if let Some(pending) = signing::check_pending(&config.sensor.state_dir, identity.sensor_id)? {
        if pending.stale {
            // #79: never activated in time. The sensor keeps signing with the active key; `activate` refuses this one.
            tracing::warn!(
                pending_key_id = pending.signer.key_id(),
                "{}. `chimera-sensor signing-key activate` will refuse it: run `chimera-sensor signing-key rotate` \
                 to replace it, or delete it if the rotation was abandoned",
                pending.stale_reason(&signing::pending_key_path(&config.sensor.state_dir))
            );
        } else {
            tracing::info!(
                pending_key_id = pending.signer.key_id(),
                "a rotated signing key is pending; run `chimera-sensor signing-key activate` once the SIEM has \
                 enrolled it (pending keys expire after 7 days)"
            );
        }
    }
    let ssh_host_key = match &config.ssh {
        Some(_) => {
            let (key, created) =
                chimera_sensor::ssh_host_key::load_or_create(&config.sensor.state_dir)?;
            let shown = chimera_sensor::ssh_host_key::path(&config.sensor.state_dir);
            if created {
                tracing::warn!(file = %shown.display(), "generated a new SSH host key for the SSH decoy; back up the state directory");
            } else {
                tracing::info!(file = %shown.display(), "SSH host key");
            }
            Some(key)
        }
        None => None,
    };
    Ok(StartedUp {
        sensor,
        signer: Arc::new(key.signer),
        ssh_host_key,
    })
}

async fn run(config: Config, policy: PasswordPolicy, started: StartedUp) -> Result<()> {
    let StartedUp {
        sensor,
        signer,
        ssh_host_key,
    } = started;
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
    // One admission controller for all decoys: per-source limits and event budgets are sensor-wide (#16).
    let admission = Arc::new(Admission::new(&config.limits));
    // #123: sensor-wide reports of lost events; on by default (300 s), off with [health] event_interval_secs = 0.
    let health = config.health.event_interval().map(|interval| {
        let probe = sink.probe();
        let budget = Arc::clone(&admission);
        tracing::info!(
            interval_secs = interval.as_secs(),
            "sensor.health events on"
        );
        HealthSettings {
            interval,
            tenant: config.sensor.tenant.clone(),
            sensor: sensor.clone(),
            queue_full: Arc::new(move || probe.dropped()),
            budget: Arc::new(move || budget.stats().events_dropped_budget.load(Ordering::Relaxed)),
        }
    });
    let heartbeat = config.health.heartbeat_interval().map(|interval| {
        tracing::info!(
            interval_secs = interval.as_secs(),
            "sensor.heartbeat events on"
        );
        HeartbeatSettings {
            interval,
            interval_secs: config.health.heartbeat_secs as u32,
            tenant: config.sensor.tenant.clone(),
            sensor: sensor.clone(),
        }
    });
    let mut writer = tokio::spawn(run_writer_with_health(
        config.spool.clone(),
        rx,
        Arc::clone(&stats),
        signer,
        health,
        heartbeat,
    ));
    let metrics = SensorMetrics::new(Arc::clone(&stats), Arc::clone(&admission), sink.probe());
    let mut metric_tasks = JoinSet::new();
    start_metrics(&config, &metrics, &mut metric_tasks)?;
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

    let stop_signal = stop_signal()?;
    tokio::pin!(stop_signal);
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
                sink.clone(),
            )
            .with_admission(Arc::clone(&admission)),
        );
        servers.spawn(decoy.serve(listener, stop_rx.clone()));
    }

    if let Some(ssh) = config.ssh.clone() {
        let listener = bind("ssh", ssh.listen).await?;
        let mut decoy = SshDecoy::new(
            ssh,
            config.sensor.tenant.clone(),
            sensor.clone(),
            policy.clone(),
            config.capture.raw_input_max_bytes,
            sink.clone(),
        )
        .with_admission(Arc::clone(&admission));
        if let Some(key) = ssh_host_key {
            decoy = decoy.with_host_key(key);
        }
        let decoy = Arc::new(decoy);
        servers.spawn(decoy.serve(listener, stop_rx.clone()));
    }

    tokio::select! {
        signal = &mut stop_signal => {
            tracing::info!(signal, "shutting down");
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
    metric_tasks.abort_all();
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
        dropped_oversized = stats.dropped_oversized.load(Ordering::Relaxed),
        oversized_unreported = stats.oversized_unreported.load(Ordering::Relaxed),
        retention_deleted_files = stats.retention_deleted_files.load(Ordering::Relaxed),
        retention_held_files = stats.retention_held_files.load(Ordering::Relaxed),
        pruned_unshipped_files = stats.pruned_unshipped_files.load(Ordering::Relaxed),
        pruned_unshipped_bytes = stats.pruned_unshipped_bytes.load(Ordering::Relaxed),
        ship_cursor_errors = stats.ship_cursor_errors.load(Ordering::Relaxed),
        sign_failures = stats.sign_failures.load(Ordering::Relaxed),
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
        rejected_decoy_limit = a.rejected_decoy_limit.load(Ordering::Relaxed),
        "per-source limits: totals"
    );
    Ok(())
}

/// Resolves when the process is asked to stop: Ctrl-C (SIGINT) or, on Unix, SIGTERM, which is what `systemctl stop`
/// and `docker stop` send. On Windows: Ctrl-C, Ctrl-Break, closing the console and
/// system shutdown. For the last two, Windows ends the process a few seconds after the event; the handler does not
/// return, so the process runs until it has stopped by itself or Windows ends it, which leaves time to finish. The handlers are installed before this returns, so a signal sent right after start-up is
/// not lost. Without a handler SIGTERM ends the process at once, and as a container's first process it is ignored.
fn stop_signal() -> Result<impl std::future::Future<Output = &'static str>> {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        let mut term = signal(SignalKind::terminate()).context("installing the SIGTERM handler")?;
        let mut int = signal(SignalKind::interrupt()).context("installing the SIGINT handler")?;
        Ok(async move {
            tokio::select! {
                _ = term.recv() => "SIGTERM",
                _ = int.recv() => "SIGINT",
            }
        })
    }
    #[cfg(windows)]
    {
        use tokio::signal::windows::{ctrl_break, ctrl_c, ctrl_close, ctrl_shutdown};
        let mut c = ctrl_c().context("installing the Ctrl-C handler")?;
        let mut brk = ctrl_break().context("installing the Ctrl-Break handler")?;
        let mut close = ctrl_close().context("installing the console-close handler")?;
        let mut shutdown = ctrl_shutdown().context("installing the system-shutdown handler")?;
        Ok(async move {
            tokio::select! {
                _ = c.recv() => "Ctrl-C",
                _ = brk.recv() => "Ctrl-Break",
                _ = close.recv() => "console close",
                _ = shutdown.recv() => "system shutdown",
            }
        })
    }
    #[cfg(not(any(unix, windows)))]
    {
        Ok(async {
            let _ = tokio::signal::ctrl_c().await;
            "Ctrl-C"
        })
    }
}

/// In-process Landlock confinement (#111), applied on the main thread once the identity and keys are loaded and
/// before the runtime starts any other thread, so that every thread of the process is confined: from here on the
/// sensor can use only its spool directory (and read the shipper's cursor), cannot connect out and can bind only the
/// configured listen ports. Listening sockets are bound afterwards.
fn confine(config: &Config) -> Result<()> {
    use chimera_sensor::sandbox::{self, Outcome, Plan};

    // The spool writer creates the directory on its first run; make sure it exists (with its permissions) first, so
    // that the rule has something to attach to.
    chimera_sensor::spool::create_dir(&config.spool.dir, config.spool.share_with_group)
        .with_context(|| {
            format!(
                "preparing the spool directory {}",
                config.spool.dir.display()
            )
        })?;
    // Listeners are bound after this point, and only on the configured ports.
    let mut bind_ports: Vec<u16> = [
        config.telnet.as_ref().map(|c| c.listen),
        config.http.as_ref().map(|c| c.listen),
        config.ssh.as_ref().map(|c| c.listen),
        config.metrics.listen,
    ]
    .into_iter()
    .flatten()
    .map(|addr| addr.port())
    .collect();
    bind_ports.sort_unstable();
    bind_ports.dedup();
    let mut plan = Plan {
        read_write: vec![config.spool.dir.clone()],
        read_only: Vec::new(),
        bind_ports,
    };
    if let Some(dir) = &config.spool.ship_state_dir {
        if dir.is_dir() {
            plan.read_only.push(dir.clone());
        } else {
            tracing::warn!(
                "spool.ship_state_dir does not exist yet: the sandbox will not allow reading it, so retention keeps \
                 every file until the sensor is restarted after chimera-ship has created it"
            );
        }
    }
    match sandbox::apply(config.sandbox.landlock, &plan)? {
        Outcome::Disabled => tracing::info!("sandbox.landlock = off: no in-process confinement"),
        Outcome::Enforced { abi, ioctl, scoped } => tracing::info!(
            landlock_abi = abi,
            device_ioctl_restricted = ioctl,
            sockets_and_signals_scoped = scoped,
            "landlock: confined to the spool directory; outbound TCP connections are refused and listeners can bind \
             only the configured ports"
        ),
        Outcome::Partial { abi } => tracing::warn!(
            landlock_abi = abi,
            "landlock: partly enforced (this kernel lacks some of the restrictions, for example the TCP connect \
             rules before ABI v4); see docs/DEPLOYMENT.md"
        ),
        Outcome::Unavailable { reason } => tracing::warn!(
            reason,
            "landlock: not applied; the hardened service unit is the supported confinement \
             (set sandbox.landlock = \"off\" to silence this)"
        ),
    }
    Ok(())
}

/// `--log-format` values.
#[derive(Debug, Clone, Copy, clap::ValueEnum)]
enum LogFormatArg {
    Text,
    Json,
}

impl From<LogFormatArg> for chimera_sensor::logging::LogFormat {
    fn from(arg: LogFormatArg) -> Self {
        match arg {
            LogFormatArg::Text => Self::Text,
            LogFormatArg::Json => Self::Json,
        }
    }
}
