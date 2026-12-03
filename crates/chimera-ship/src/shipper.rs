//! The shipping loop: spool -> batch -> deliver -> commit cursor, with at-least-once delivery.
//!
//! - The cursor advances only after [`Session::deliver`] succeeded, and is persisted before the next batch is read.
//!   A crash, shutdown, write error or timeout before that leaves the cursor where it was, and the same records are
//!   sent again after reconnecting (duplicates are possible; receivers deduplicate on `event_id`). No record is
//!   skipped except those counted in [`ShipStats`] (not a `chimera.event/1` record, over 64 KiB, truncated tail of a
//!   finished file, a record of another sensor, a production record without a well-formed signature, or a spool
//!   file deleted before it was shipped: by sensor retention without `ship_state_dir`, or by its hard ceiling).
//! - Batches respect all three SIEM limits: 64 KiB per record, 256 KiB per payload, 32 records.
//! - Failures back off exponentially with jitter, up to `backoff_max_ms`.
//! - The only outbound connections are the ones the [`Connector`] opens to the configured endpoint.

use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use anyhow::{Context, Result};
use tokio::sync::watch;

use crate::backoff::Backoff;
use crate::batch::{self, BatchHeader};
use crate::config::ShipConfig;
use crate::identity::DeviceIdentity;
use crate::spool::{self, Limits};
use crate::state::{self, ShipState};
use crate::transport::{Connector, Session};

/// Counters, for logs and tests.
#[derive(Debug, Default)]
pub struct ShipStats {
    pub batches_delivered: AtomicU64,
    pub records_delivered: AtomicU64,
    pub delivery_failures: AtomicU64,
    pub connect_failures: AtomicU64,
    pub skipped_invalid: AtomicU64,
    pub skipped_oversized: AtomicU64,
    pub skipped_truncated: AtomicU64,
    /// Records of another sensor (`sensor.sensor_id` is not this sensor's identity), or without a `sensor_id`.
    pub skipped_foreign_sensor: AtomicU64,
    /// `production` records without a well-formed `sig` (#14). The sensor signs every event, so alert on any increase.
    pub skipped_unsigned_production: AtomicU64,
    pub missing_files: AtomicU64,
    pub normalised_omit: AtomicU64,
    /// Gauge (#130): spool bytes after the committed cursor, measured at each spool read.
    pub backlog_bytes: AtomicU64,
    /// Gauge (#130): spool files with bytes after the committed cursor.
    pub backlog_files: AtomicU64,
}

impl ShipStats {
    pub fn get(counter: &AtomicU64) -> u64 {
        counter.load(Ordering::Relaxed)
    }
}

/// Settings the loop needs (a subset of [`ShipConfig`]).
#[derive(Debug, Clone)]
pub struct Settings {
    pub spool_dir: PathBuf,
    pub state_dir: PathBuf,
    pub device_id: i32,
    pub limits: Limits,
    pub poll_interval: Duration,
    pub idle_timeout: Duration,
    pub backoff_initial: Duration,
    pub backoff_max: Duration,
    /// Group-readable state directory and cursor ([`ShipConfig::share_with_group`]).
    pub share_with_group: bool,
}

impl Settings {
    /// Settings for `c`, shipping as `identity`: only records of `identity.sensor_id` are sent.
    pub fn new(c: &ShipConfig, identity: &DeviceIdentity) -> Self {
        Self {
            spool_dir: c.spool_dir.clone(),
            state_dir: c.state_dir.clone(),
            device_id: identity.device_id,
            limits: Limits {
                sensor_id: Some(identity.sensor_id),
                ..spool::limits(c.max_batch_records, c.max_batch_bytes)
            },
            poll_interval: c.poll_interval(),
            idle_timeout: c.idle_timeout(),
            backoff_initial: Duration::from_millis(c.backoff_initial_ms),
            backoff_max: Duration::from_millis(c.backoff_max_ms),
            share_with_group: c.share_with_group,
        }
    }
}

/// Wait for `d`, or return `true` early if shutdown was requested.
async fn sleep_or_shutdown(d: Duration, shutdown: &mut watch::Receiver<bool>) -> bool {
    if *shutdown.borrow() {
        return true;
    }
    tokio::select! {
        () = tokio::time::sleep(d) => *shutdown.borrow(),
        r = shutdown.changed() => r.is_err() || *shutdown.borrow(),
    }
}

/// Run until `shutdown` becomes `true` (or its sender is dropped). Returns an error only for local failures that
/// retrying cannot fix (unreadable spool directory, unwritable or corrupt cursor).
pub async fn run<C: Connector>(
    settings: Settings,
    connector: C,
    stats: Arc<ShipStats>,
    mut shutdown: watch::Receiver<bool>,
) -> Result<()> {
    let mut st: ShipState = state::load(&settings.state_dir).with_context(|| {
        format!(
            "loading shipper state from {}",
            settings.state_dir.display()
        )
    })?;
    let mut session: Option<(C::Session, Instant)> = None;
    let mut backoff = Backoff::new(settings.backoff_initial, settings.backoff_max);
    tracing::info!(position = ?st.position, next_batch_seq = st.next_batch_seq, "shipper started");

    loop {
        if *shutdown.borrow() {
            break;
        }
        let dir = settings.spool_dir.clone();
        let start = st.position.clone();
        let limits = settings.limits;
        let (chunk, backlog) = tokio::task::spawn_blocking(move || {
            let chunk = spool::read_chunk(&dir, start.as_ref(), limits)?;
            let backlog = spool::backlog(&dir, start.as_ref())?;
            std::io::Result::Ok((chunk, backlog))
        })
        .await
        .context("spool reader task failed")?
        .with_context(|| format!("reading spool {}", settings.spool_dir.display()))?;
        stats.backlog_bytes.store(backlog.bytes, Ordering::Relaxed);
        stats.backlog_files.store(backlog.files, Ordering::Relaxed);
        let s = &chunk.skipped;
        stats
            .skipped_invalid
            .fetch_add(s.invalid, Ordering::Relaxed);
        stats
            .skipped_oversized
            .fetch_add(s.oversized, Ordering::Relaxed);
        stats
            .skipped_truncated
            .fetch_add(s.truncated, Ordering::Relaxed);
        stats
            .skipped_foreign_sensor
            .fetch_add(s.foreign_sensor, Ordering::Relaxed);
        stats
            .skipped_unsigned_production
            .fetch_add(s.unsigned_production, Ordering::Relaxed);
        stats
            .missing_files
            .fetch_add(s.missing_files, Ordering::Relaxed);
        stats
            .normalised_omit
            .fetch_add(chunk.normalised, Ordering::Relaxed);

        if chunk.records.is_empty() {
            if chunk.end != st.position {
                // Only skipped lines were consumed: record the progress so they are not re-read.
                st.position = chunk.end;
                state::store(&settings.state_dir, &st, settings.share_with_group)
                    .context("saving shipper state")?;
            }
            if session
                .as_ref()
                .is_some_and(|(_, used)| used.elapsed() >= settings.idle_timeout)
            {
                session = None;
            }
            if sleep_or_shutdown(settings.poll_interval, &mut shutdown).await {
                break;
            }
            continue;
        }

        let header = BatchHeader {
            device_id: settings.device_id,
            batch_seq: st.next_batch_seq,
            // Never negative (the SIEM rejects that), even with a clock set before 1970.
            timestamp_ms: chimera_event::timestamp::unix_millis_now().max(0),
        };
        let payload = batch::encode(&header, &chunk.records).context("building batch")?;

        // Deliver this batch, reconnecting and re-sending until it is confirmed or shutdown is requested.
        let delivered = loop {
            if *shutdown.borrow() {
                break false;
            }
            if session
                .as_ref()
                .is_some_and(|(_, used)| used.elapsed() >= settings.idle_timeout)
            {
                session = None;
            }
            if session.is_none() {
                let connected = tokio::select! {
                    r = connector.connect() => r,
                    _ = shutdown.changed() => break false,
                };
                match connected {
                    Ok(s) => session = Some((s, Instant::now())),
                    Err(e) => {
                        stats.connect_failures.fetch_add(1, Ordering::Relaxed);
                        let delay = backoff.next_delay();
                        tracing::warn!(error = format!("{e:#}"), retry_in = ?delay, "cannot connect to the SIEM");
                        if sleep_or_shutdown(delay, &mut shutdown).await {
                            break false;
                        }
                        continue;
                    }
                }
            }
            let Some((s, used)) = session.as_mut() else {
                continue;
            };
            let result = tokio::select! {
                r = s.deliver(&payload) => r,
                _ = shutdown.changed() => break false,
            };
            match result {
                Ok(()) => {
                    *used = Instant::now();
                    break true;
                }
                Err(e) => {
                    session = None;
                    stats.delivery_failures.fetch_add(1, Ordering::Relaxed);
                    let delay = backoff.next_delay();
                    tracing::warn!(
                        error = format!("{e:#}"),
                        batch_seq = header.batch_seq,
                        retry_in = ?delay,
                        "batch not confirmed; will reconnect and resend"
                    );
                    if sleep_or_shutdown(delay, &mut shutdown).await {
                        break false;
                    }
                }
            }
        };
        if !delivered {
            break; // shutdown: the cursor still points at this batch, which is resent on the next start
        }
        backoff.reset();
        st.position = chunk.end;
        st.next_batch_seq += 1;
        state::store(&settings.state_dir, &st, settings.share_with_group)
            .context("saving shipper state")?;
        stats.batches_delivered.fetch_add(1, Ordering::Relaxed);
        stats
            .records_delivered
            .fetch_add(chunk.records.len() as u64, Ordering::Relaxed);
        tracing::debug!(
            batch_seq = header.batch_seq,
            records = chunk.records.len(),
            "batch delivered"
        );
    }
    tracing::info!("shipper stopped");
    Ok(())
}
