//! `chimera-ship`: forwards `chimera.event/1` records from the sensor's local spool to the SecureSeaHorse SIEM.
//!
//! Records go to the SIEM as agent-protocol v2 message type `0x0D` (`MSG_DECEPTION`, reserved in
//! FluffyHorizon1/SecureSeaHorseSIEM#28) over the SIEM's existing mutual-TLS agent port, on HMAC-verified sessions
//! only. Delivery is at-least-once with a durable cursor; see `docs/SHIPPING.md` for the protocol details, the
//! delivery rules and the open gaps.
//!
//! Modules:
//!
//! - [`frame`]: v2 frame header, HMAC and heartbeat encoding, matched to the SIEM's C++ code.
//! - [`identity`]: the sensor's `sensor_id` and the SIEM `device_id` derived from it.
//! - [`batch`]: the `MSG_DECEPTION` payload (`CHIMERA-DECEPTION/1`), agreed with the SIEM side (#10, #75).
//! - [`spool`]: reads complete records from the sensor's spool files, within the SIEM's limits.
//! - [`state`]: the durable cursor.
//! - [`transport`]: the [`transport::Connector`] / [`transport::Session`] seam and the SIEM implementation.
//! - [`shipper`]: the loop that ties them together.
//! - [`sandbox`]: in-process Landlock confinement of the `chimera-ship` binary (#111).
//!
//! Shipping is disabled by default; with it disabled, nothing in this crate opens a connection.

pub mod backoff;
pub mod batch;
pub mod config;
pub mod frame;
pub mod identity;
pub mod logging;
pub mod metrics;
pub mod sandbox;
pub mod shipper;
pub mod spool;
pub mod state;
pub mod tls;
pub mod transport;

#[cfg(test)]
mod test_fixtures;

use std::sync::Arc;

use anyhow::{Context, Result};
use tokio::sync::watch;

/// Start the optional metrics endpoint (a background thread that only reads `stats`) and periodic metric logs
/// (#25). The log task stops when the returned set is dropped.
pub fn start_metrics(
    config: &config::MetricsConfig,
    stats: &Arc<shipper::ShipStats>,
) -> Result<tokio::task::JoinSet<()>> {
    let mut tasks = tokio::task::JoinSet::new();
    if let Some(listen) = config.listen {
        let listener = std::net::TcpListener::bind(listen)
            .with_context(|| format!("binding the metrics endpoint to {listen}"))?;
        let local = listener.local_addr()?;
        let s = Arc::clone(stats);
        chimera_event::metrics::serve(listener, move || metrics::render_stats(&s))
            .context("starting the metrics endpoint")?;
        tracing::info!(listen = %local, path = chimera_event::metrics::PATH, "metrics endpoint listening");
        if !local.ip().is_loopback() {
            tracing::warn!(
                "METRICS EXPOSED: the metrics endpoint listens on {local} (metrics.expose = true); restrict it with \
                 a host firewall"
            );
        }
    }
    if let Some(every) = config.log_interval() {
        let s = Arc::clone(stats);
        tasks.spawn(async move {
            let mut tick = tokio::time::interval_at(tokio::time::Instant::now() + every, every);
            loop {
                tick.tick().await;
                tracing::info!(target: "chimera::metrics", metrics = %metrics::compact_stats(&s), "metrics");
            }
        });
    }
    Ok(tasks)
}

/// Run the shipper for a loaded configuration. Returns immediately, without any network activity (and without
/// reading the sensor identity), when shipping is disabled. Otherwise it reads the sensor's identity first and
/// refuses to start if it is missing, unsafe or corrupt, or if the deprecated `ship.device_id` does not match it.
///
/// This does not confine the calling process (tests run it in-process). The `chimera-ship` binary calls
/// [`start_up`], then [`confine`] on its main thread before the runtime exists, then [`run_started`].
pub async fn run(
    config: &config::Config,
    stats: Arc<shipper::ShipStats>,
    shutdown: watch::Receiver<bool>,
) -> Result<()> {
    match start_up(config)? {
        Some(started) => run_started(config, started, stats, shutdown).await,
        None => Ok(()),
    }
}

/// What [`start_up`] prepared.
pub struct StartedUp {
    identity: identity::DeviceIdentity,
    connector: transport::SiemConnector,
}

/// The synchronous start-up: validate, read the sensor identity, prepare the state directory, load the TLS material.
/// `None` when shipping is disabled (nothing was read).
pub fn start_up(config: &config::Config) -> Result<Option<StartedUp>> {
    config.validate()?;
    if !config.ship.enabled {
        tracing::info!("shipping is disabled (ship.enabled = false); not connecting anywhere");
        return Ok(None);
    }
    let identity = identity::resolve(&config.ship)?;
    tracing::info!(sensor_id = %identity.sensor_id, device_id = identity.device_id, "shipping as this sensor");
    state::secure_existing(&config.ship.state_dir, config.ship.share_with_group).with_context(
        || {
            format!(
                "restricting access to ship.state_dir {}",
                config.ship.state_dir.display()
            )
        },
    )?;
    let connector = transport::SiemConnector::new(config, &identity)?;
    Ok(Some(StartedUp {
        identity,
        connector,
    }))
}

/// Ship until `shutdown`, after [`start_up`].
pub async fn run_started(
    config: &config::Config,
    started: StartedUp,
    stats: Arc<shipper::ShipStats>,
    shutdown: watch::Receiver<bool>,
) -> Result<()> {
    let StartedUp {
        identity,
        connector,
    } = started;
    let _metric_logs = start_metrics(&config.metrics, &stats)?;
    let result = shipper::run(
        shipper::Settings::new(&config.ship, &identity),
        connector,
        Arc::clone(&stats),
        shutdown,
    )
    .await;
    tracing::info!(target: "chimera::metrics", metrics = %metrics::compact_stats(&stats), "metrics at shutdown");
    result
}

/// What the shipper still needs after start-up (see [`sandbox`] for the list).
pub fn sandbox_plan(config: &config::Config) -> Result<sandbox::Plan> {
    let mut plan = sandbox::Plan {
        read_write: vec![config.ship.state_dir.clone()],
        // The metrics listener is bound after the restriction, and is the only listener there is.
        bind_ports: config.metrics.listen.iter().map(|a| a.port()).collect(),
        ..sandbox::Plan::default()
    };
    if config.ship.spool_dir.is_dir() {
        plan.read_only.push(config.ship.spool_dir.clone());
    } else {
        tracing::warn!(
            "ship.spool_dir does not exist yet: the sandbox will not allow reading it, so nothing is shipped until \
             chimera-ship is restarted after the sensor has created it"
        );
    }
    let Some(siem) = &config.siem else {
        return Ok(plan);
    };
    plan.connect_ports.push(siem.port);
    // With a CRL every connection rebuilds the TLS configuration from the files. Their directories are allowed
    // (read-only) rather than the files, so that a CRL replaced by rename is still readable.
    if siem.crl_file.is_some() {
        let files = [
            Some(&siem.ca_file),
            Some(&siem.client_cert_file),
            Some(&siem.client_key_file),
            siem.crl_file.as_ref(),
        ];
        for file in files.into_iter().flatten() {
            let dir = match file.parent() {
                Some(p) if !p.as_os_str().is_empty() => p.to_path_buf(),
                _ => std::path::PathBuf::from("."),
            };
            if !plan.read_only.contains(&dir) {
                plan.read_only.push(dir);
            }
        }
    }
    if siem.host.parse::<std::net::IpAddr>().is_err() {
        // A host name: allow what the C library's resolver reads, and TCP port 53 for its DNS-over-TCP fallback.
        let mut extra: Vec<std::path::PathBuf> = sandbox::RESOLVER_FILES
            .iter()
            .chain(sandbox::RESOLVER_LIB_DIRS)
            .map(std::path::PathBuf::from)
            .filter(|p| p.exists())
            .collect();
        // `/etc/resolv.conf` is often a link to a file that a resolver daemon replaces; allow its directory.
        if let Ok(real) = std::fs::canonicalize("/etc/resolv.conf")
            && let Some(dir) = real.parent().filter(|d| *d != std::path::Path::new("/etc"))
        {
            extra.push(dir.to_path_buf());
        }
        for p in extra {
            if !plan.read_only.contains(&p) {
                plan.read_only.push(p);
            }
        }
        if !plan.connect_ports.contains(&53) {
            plan.connect_ports.push(53);
        }
        tracing::warn!(
            "siem.host is a name, so the sandbox also allows TCP connections to port 53 on any address (the \
             resolver's fallback); Landlock cannot limit them by address. Use the SIEM's IP address in siem.host to \
             drop that"
        );
    }
    Ok(plan)
}

/// Restrict this process with Landlock as `[sandbox] landlock` says (#111). Irreversible. Landlock applies to the
/// calling thread and the threads it creates afterwards, so call it on the main thread **before** the async runtime
/// is built, after [`start_up`].
pub fn confine(config: &config::Config) -> Result<()> {
    use sandbox::Outcome;

    state::prepare_dir(&config.ship.state_dir, config.ship.share_with_group).with_context(
        || {
            format!(
                "preparing ship.state_dir {}",
                config.ship.state_dir.display()
            )
        },
    )?;
    let plan = sandbox_plan(config)?;
    match sandbox::apply(config.sandbox.landlock, &plan)? {
        Outcome::Disabled => tracing::info!("sandbox.landlock = off: no in-process confinement"),
        Outcome::Enforced { abi, ioctl, scoped } => tracing::info!(
            landlock_abi = abi,
            device_ioctl_restricted = ioctl,
            sockets_and_signals_scoped = scoped,
            "landlock: confined to the state and spool directories; outbound TCP only to the SIEM port; \
             listeners can bind only the metrics port"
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
