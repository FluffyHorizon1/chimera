//! Local spool: events are appended to one JSON Lines file per UTC day, with a size cap and retention pruning.
//!
//! The spool is the sensor's source of truth. It holds personal data (source IP addresses), so files are created
//! owner-only on Unix and are deleted once they are older than the retention period.
//!
//! When shipping-aware retention is configured (`[spool] ship_state_dir`), retention also reads the shipper's
//! committed cursor (read-only, [`chimera_event::spool::cursor`]) and keeps every file the shipper has not finished
//! with, up to a hard ceiling (`unshipped_max_days`, `max_total_bytes`) so that a dead shipper cannot fill the disk.
//! See `docs/SHIPPING.md` (Retention and the shipper cursor).

use std::collections::BTreeMap;
use std::io;
use std::num::NonZeroU32;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use chimera_event::spool::cursor;
use chimera_event::timestamp::today_utc;
use chimera_event::{Event, EventBody, MAX_EVENT_BYTES, SensorHealth, SensorInfo};
use time::Date;
use tokio::fs::{File, OpenOptions};
use tokio::io::AsyncWriteExt;
use tokio::sync::mpsc;
use tokio::time::MissedTickBehavior;

use crate::config::SpoolConfig;
use crate::signing::EventSigner;

#[derive(Debug, Default)]
pub struct SpoolStats {
    pub written: AtomicU64,
    /// Events dropped because the day's file reached `max_daily_bytes`.
    pub dropped_cap: AtomicU64,
    /// Events dropped because they could not be serialised, signed or written.
    pub dropped_error: AtomicU64,
    /// Events dropped because the signed line was longer than `MAX_EVENT_BYTES` (64 KiB), which the SIEM rejects
    /// (#71). Never truncated: that would break the signature. The decoys bound their inputs so that this stays 0;
    /// alert on any increase.
    pub dropped_oversized: AtomicU64,
    /// Oversized drops that could not be reported on their session's `session.end` (#86): the `session.end` was
    /// itself dropped (oversized, unsignable or over the daily cap), or more than [`MAX_TRACKED_SESSIONS`] sessions had unreported drops at once. Local only.
    pub oversized_unreported: AtomicU64,
    /// Spool files deleted by retention (any reason).
    pub retention_deleted_files: AtomicU64,
    /// Spool files the shipper had not finished with that were deleted anyway by the hard ceiling
    /// (`unshipped_max_days` or `max_total_bytes`). Their records never reached the SIEM. Alert on any increase.
    pub pruned_unshipped_files: AtomicU64,
    /// Bytes in [`Self::pruned_unshipped_files`].
    pub pruned_unshipped_bytes: AtomicU64,
    /// Files past `retention_days` kept at the last retention run because they are not shipped yet (a gauge).
    pub retention_held_files: AtomicU64,
    /// Retention runs that could not read the shipper cursor (unreadable, corrupt or unknown version).
    pub ship_cursor_errors: AtomicU64,
    /// Events that could not be signed (also counted in [`Self::dropped_error`]).
    pub sign_failures: AtomicU64,
    /// Bytes appended to spool files.
    pub bytes_written: AtomicU64,
    /// Size of the current day's spool file, in bytes (a gauge).
    pub today_bytes: AtomicU64,
    /// Events written, by `sensor.decoy` and `kind` (#25). Decoy names come from the configuration, so this stays
    /// small.
    written_by: Mutex<BTreeMap<(String, &'static str), u64>>,
}

impl SpoolStats {
    fn count_written(&self, decoy: &str, kind: &'static str) {
        let mut map = self.written_by.lock().unwrap_or_else(|e| e.into_inner());
        match map.get_mut(&(decoy.to_owned(), kind)) {
            Some(n) => *n += 1,
            None => {
                map.insert((decoy.to_owned(), kind), 1);
            }
        }
    }

    /// Events written so far, by `(decoy, kind)`.
    pub fn written_by(&self) -> Vec<((String, &'static str), u64)> {
        let map = self.written_by.lock().unwrap_or_else(|e| e.into_inner());
        map.iter().map(|(k, v)| (k.clone(), *v)).collect()
    }
}

pub fn file_name(date: Date) -> String {
    chimera_event::spool::file_name(date)
}

fn parse_file_date(name: &str) -> Option<Date> {
    chimera_event::spool::parse_file_name(name)
}

/// What retention does.
#[derive(Debug, Clone)]
pub struct RetentionPolicy {
    /// Files dated more than this many days before today are deleted (once shipped, when shipping-aware).
    pub retention_days: u32,
    /// `None`: retention by age only (shipping not configured on this sensor).
    pub ship: Option<ShipAware>,
}

/// Shipping-aware retention: keep unshipped files, within a hard ceiling.
#[derive(Debug, Clone)]
pub struct ShipAware {
    /// The shipper's state directory (`[ship] state_dir`), holding `chimera-ship.state.json`. Read only.
    pub state_dir: PathBuf,
    /// Unshipped files dated more than this many days before today are deleted anyway.
    pub unshipped_max_days: u32,
    /// The oldest files (shipped or not, never today's) are deleted while the spool is larger than this.
    pub max_total_bytes: u64,
}

impl RetentionPolicy {
    pub fn from_config(c: &SpoolConfig) -> Self {
        Self {
            retention_days: c.retention_days,
            ship: c.ship_state_dir.as_ref().map(|d| ShipAware {
                state_dir: d.clone(),
                unshipped_max_days: c.unshipped_max_days,
                max_total_bytes: c.max_total_bytes,
            }),
        }
    }

    /// Retention by age only (the behaviour without shipping).
    pub fn age_only(retention_days: u32) -> Self {
        Self {
            retention_days,
            ship: None,
        }
    }
}

/// Why a file was deleted.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeleteReason {
    /// Older than `retention_days` (and shipped, when shipping-aware).
    Retention,
    /// Unshipped, but older than `unshipped_max_days`.
    UnshippedMaxAge,
    /// The spool exceeded `max_total_bytes`.
    MaxTotalBytes,
}

#[derive(Debug)]
pub struct Deletion {
    pub path: PathBuf,
    pub bytes: u64,
    pub reason: DeleteReason,
    /// The shipper had not finished with this file: some or all of its records never reached the SIEM.
    pub unshipped: bool,
}

/// What retention found out about the shipper cursor.
#[derive(Debug)]
pub enum CursorStatus {
    /// Shipping-aware retention is not configured.
    NotConfigured,
    /// No cursor file yet: the shipper has not committed a batch, so every file counts as unshipped.
    Missing,
    /// Files dated before this one are shipped. `None`: the cursor has no position yet (nothing shipped).
    At(Option<String>),
    /// The cursor could not be read: every file counts as unshipped.
    Error(io::Error),
}

#[derive(Debug)]
pub struct PruneReport {
    pub deleted: Vec<Deletion>,
    /// Files past `retention_days` that were kept because the shipper has not finished with them.
    pub held: Vec<PathBuf>,
    /// Deletions that failed (for example a sharing violation on Windows); retried at the next run.
    pub failed: Vec<(PathBuf, io::Error)>,
    pub cursor: CursorStatus,
}

struct SpoolFile {
    path: PathBuf,
    date: Date,
    bytes: u64,
}

/// Read the shipper cursor for retention, with one retry for transient errors (on Windows, the shipper's atomic
/// rename can briefly make the file unavailable).
fn read_cursor(state_dir: &Path) -> CursorStatus {
    let mut attempt = 0;
    loop {
        match cursor::read(state_dir) {
            Ok(None) => return CursorStatus::Missing,
            Ok(Some(c)) => return CursorStatus::At(c.first_unshipped_file().map(str::to_owned)),
            Err(e) if e.kind() != io::ErrorKind::InvalidData && attempt == 0 => {
                attempt += 1;
                std::thread::sleep(Duration::from_millis(50));
            }
            Err(e) => return CursorStatus::Error(e),
        }
    }
}

/// Apply retention to the spool files in `dir` as of the UTC date `today`. Files that do not follow the naming
/// scheme, and today's (or a future-dated) file, are never deleted.
///
/// - Without shipping awareness: files dated more than `retention_days` before `today` are deleted.
/// - With shipping awareness: those files are deleted only if they are dated before the shipper cursor's file. An
///   unshipped file is kept until it is more than `unshipped_max_days` old, and the oldest files are deleted while the
///   spool is larger than `max_total_bytes`. A missing cursor means nothing is shipped yet; an unreadable or corrupt
///   one is treated the same way (fail safe), and both ceilings still apply.
///
/// The cursor only moves forward, so reading a slightly stale cursor while the shipper commits is conservative. A
/// failed deletion is reported and retried at the next run rather than aborting the run.
pub fn prune(dir: &Path, today: Date, policy: &RetentionPolicy) -> io::Result<PruneReport> {
    let mut files = Vec::new();
    for entry in std::fs::read_dir(dir)? {
        let entry = entry?;
        if !entry.file_type()?.is_file() {
            continue;
        }
        let Some(date) = entry.file_name().to_str().and_then(parse_file_date) else {
            continue;
        };
        let bytes = entry.metadata().map(|m| m.len()).unwrap_or(0);
        files.push(SpoolFile {
            path: entry.path(),
            date,
            bytes,
        });
    }
    files.sort_by(|a, b| a.date.cmp(&b.date).then_with(|| a.path.cmp(&b.path)));

    let cutoff = today.checked_sub(time::Duration::days(i64::from(policy.retention_days)));
    let mut report = PruneReport {
        deleted: Vec::new(),
        held: Vec::new(),
        failed: Vec::new(),
        cursor: CursorStatus::NotConfigured,
    };

    let Some(ship) = &policy.ship else {
        for f in files {
            if cutoff.is_some_and(|c| f.date < c) {
                delete(&mut report, f, DeleteReason::Retention, false);
            }
        }
        return Ok(report);
    };

    report.cursor = read_cursor(&ship.state_dir);
    // Files dated on or after `first_unshipped` are not fully shipped.
    let first_unshipped = match &report.cursor {
        CursorStatus::At(Some(name)) => parse_file_date(name).unwrap_or(Date::MIN),
        _ => Date::MIN,
    };
    let hard_cutoff = today.checked_sub(time::Duration::days(i64::from(ship.unshipped_max_days)));

    let mut kept = Vec::new();
    for f in files {
        let unshipped = f.date >= first_unshipped;
        let expired = cutoff.is_some_and(|c| f.date < c);
        if expired && !unshipped {
            delete(&mut report, f, DeleteReason::Retention, false);
        } else if unshipped && hard_cutoff.is_some_and(|c| f.date < c) {
            delete(&mut report, f, DeleteReason::UnshippedMaxAge, true);
        } else {
            if expired {
                report.held.push(f.path.clone());
            }
            kept.push((f, unshipped));
        }
    }

    let mut total: u64 = kept.iter().map(|(f, _)| f.bytes).sum();
    for (f, unshipped) in kept {
        if total <= ship.max_total_bytes || f.date >= today {
            break;
        }
        let bytes = f.bytes;
        report.held.retain(|p| p != &f.path);
        if delete(&mut report, f, DeleteReason::MaxTotalBytes, unshipped) {
            total = total.saturating_sub(bytes);
        }
    }
    Ok(report)
}

/// Delete one file, recording the outcome. Returns `true` if it is gone.
fn delete(report: &mut PruneReport, f: SpoolFile, reason: DeleteReason, unshipped: bool) -> bool {
    match std::fs::remove_file(&f.path) {
        Ok(()) => {}
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => {
            report.failed.push((f.path, e));
            return false;
        }
    }
    report.deleted.push(Deletion {
        path: f.path,
        bytes: f.bytes,
        reason,
        unshipped,
    });
    true
}

/// Spool directory and file modes: owner-only, or readable by the group with `share_with_group` (#17).
pub fn modes(share_with_group: bool) -> (u32, u32) {
    if share_with_group {
        (0o750, 0o640)
    } else {
        (0o700, 0o600)
    }
}

/// Create the spool directory and give it, and every spool file already in it, the configured permissions (#21):
/// on Unix the directory and file modes of [`modes`]; on Windows, without `share_with_group`, an owner-only access
/// control list that every file inherits (with it, the operator's ACL is kept; docs/DEPLOYMENT.md).
pub fn create_dir(dir: &Path, share_with_group: bool) -> io::Result<()> {
    std::fs::create_dir_all(dir)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let (dir_mode, file_mode) = modes(share_with_group);
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(dir_mode))?;
        // Files written before a restart, or before the setting changed, get the configured mode too.
        for entry in std::fs::read_dir(dir)? {
            let entry = entry?;
            let is_spool_file = entry
                .file_name()
                .to_str()
                .is_some_and(|n| parse_file_date(n).is_some());
            if is_spool_file && entry.file_type()?.is_file() {
                let path = entry.path();
                let mode = std::fs::metadata(&path)?.permissions().mode() & 0o777;
                if mode != file_mode {
                    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(file_mode))?;
                }
            }
        }
    }
    #[cfg(not(unix))]
    if !share_with_group {
        chimera_event::fs_perm::restrict_dir(dir)?;
    }
    Ok(())
}

async fn open_day(dir: &Path, date: Date, share_with_group: bool) -> io::Result<(File, u64)> {
    let mut opts = OpenOptions::new();
    opts.create(true).append(true);
    #[cfg(unix)]
    opts.mode(modes(share_with_group).1);
    let file = opts.open(dir.join(file_name(date))).await?;
    // A file created before the setting changed gets the configured mode too.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        file.set_permissions(std::fs::Permissions::from_mode(modes(share_with_group).1))
            .await?;
    }
    #[cfg(not(unix))]
    let _ = share_with_group;
    let len = file.metadata().await?.len();
    Ok((file, len))
}

fn apply_retention(dir: &Path, policy: &RetentionPolicy, stats: &SpoolStats) {
    match prune(dir, today_utc(), policy) {
        Ok(report) => log_report(&report, policy, stats),
        Err(e) => tracing::warn!(error = %e, "retention: pruning failed"),
    }
}

/// Log a retention run and update the counters. Deleting unshipped data is logged at error level.
pub fn log_report(report: &PruneReport, policy: &RetentionPolicy, stats: &SpoolStats) {
    if let CursorStatus::Error(e) = &report.cursor {
        stats.ship_cursor_errors.fetch_add(1, Ordering::Relaxed);
        let dir = policy
            .ship
            .as_ref()
            .map(|s| s.state_dir.display().to_string());
        tracing::error!(
            error = %e,
            ship_state_dir = dir.as_deref().unwrap_or(""),
            "retention: cannot read the shipper cursor; treating every spool file as unshipped (normal retention \
             deletes nothing; the hard ceiling still applies). Fix or restore chimera-ship.state.json"
        );
    }
    for d in &report.deleted {
        stats
            .retention_deleted_files
            .fetch_add(1, Ordering::Relaxed);
        if d.unshipped {
            stats.pruned_unshipped_files.fetch_add(1, Ordering::Relaxed);
            stats
                .pruned_unshipped_bytes
                .fetch_add(d.bytes, Ordering::Relaxed);
            tracing::error!(
                path = %d.path.display(),
                bytes = d.bytes,
                reason = ?d.reason,
                "retention: DELETED UNSHIPPED spool file; its records never reached the SIEM (shipper down or behind \
                 past the hard ceiling)"
            );
        } else if d.reason == DeleteReason::MaxTotalBytes {
            tracing::warn!(path = %d.path.display(), bytes = d.bytes, "retention: deleted shipped spool file early: spool over max_total_bytes");
        } else {
            tracing::info!(path = %d.path.display(), "retention: deleted spool file");
        }
    }
    stats
        .retention_held_files
        .store(report.held.len() as u64, Ordering::Relaxed);
    if let Some(oldest) = report.held.first() {
        let why = match &report.cursor {
            CursorStatus::Missing => {
                "no shipper cursor yet (the shipper has not delivered a batch)"
            }
            CursorStatus::Error(_) => "the shipper cursor is unreadable",
            _ => "the shipper has not sent them yet",
        };
        tracing::warn!(
            files = report.held.len(),
            oldest = %oldest.display(),
            reason = why,
            retention_days = policy.retention_days,
            "retention: keeping spool files past retention_days because they are not shipped; check chimera-ship"
        );
    }
    for (path, e) in &report.failed {
        tracing::warn!(path = %path.display(), error = %e, "retention: could not delete spool file; retrying at the next run");
    }
}

/// How often at most the writer logs oversized drops (the first one is logged at once).
const OVERSIZED_LOG_INTERVAL: Duration = Duration::from_secs(60);

/// Rate-limits the warning for oversized events: at most one line per [`OVERSIZED_LOG_INTERVAL`], with the number of
/// drops since the previous line.
#[derive(Default)]
struct OversizedLog {
    last: Option<Instant>,
    pending: u64,
}

impl OversizedLog {
    fn dropped(&mut self, kind: &str, session: uuid::Uuid, bytes: usize) {
        self.pending += 1;
        if self
            .last
            .is_some_and(|t| t.elapsed() < OVERSIZED_LOG_INTERVAL)
        {
            return;
        }
        // Never the content: only its kind, session and size.
        tracing::warn!(
            kind,
            session_id = %session,
            bytes,
            max_bytes = MAX_EVENT_BYTES,
            dropped = self.pending,
            "spool: dropped event(s) over the 64 KiB per-event limit (not truncated: that would break the signature)"
        );
        self.pending = 0;
        self.last = Some(Instant::now());
    }
}

/// Most sessions whose oversized drops (#86) the writer remembers until their `session.end`. Bounds memory when
/// sessions never end (for example a sensor stopped hard); further drops are counted in
/// [`SpoolStats::oversized_unreported`].
pub const MAX_TRACKED_SESSIONS: usize = 4096;

/// Oversized drops (#71) per session, reported on that session's `session.end` as `events_dropped_oversized` (#86).
/// Counts saturate at `u32::MAX`, the largest value the SIEM accepts; they never wrap.
#[derive(Default)]
struct OversizedBySession {
    counts: std::collections::HashMap<uuid::Uuid, std::num::NonZeroU32>,
}

impl OversizedBySession {
    /// Record one dropped event of `session`. `false` if it could not be tracked (table full).
    fn record(&mut self, session: uuid::Uuid) -> bool {
        if let Some(n) = self.counts.get_mut(&session) {
            *n = n.saturating_add(1);
            return true;
        }
        if self.counts.len() >= MAX_TRACKED_SESSIONS {
            return false;
        }
        self.counts.insert(session, std::num::NonZeroU32::MIN);
        true
    }

    /// The drops of `session` not yet reported, forgetting them. `None` (field absent) when there were none.
    fn take(&mut self, session: uuid::Uuid) -> Option<std::num::NonZeroU32> {
        self.counts.remove(&session)
    }
}

/// `true` if a signed spool line (without its newline) is within the per-event limit the SIEM and the shipper
/// enforce (#71).
pub fn within_event_limit(line: &[u8]) -> bool {
    line.len() <= MAX_EVENT_BYTES
}

/// A counter the writer reads for `sensor.health` (#123), owned by another component.
pub type CounterFn = Arc<dyn Fn() -> u64 + Send + Sync>;

/// Settings for the sensor-wide `sensor.health` event (#123, agreed with the SIEM): written by the spool writer at
/// most once per `interval` when events were lost since the previous written report, and once more at shutdown.
#[derive(Clone)]
pub struct HealthSettings {
    pub interval: Duration,
    pub tenant: String,
    /// The sensor's provenance; `decoy` and `profile` are replaced by [`chimera_event::SENSOR_WIDE`].
    pub sensor: SensorInfo,
    /// Events dropped because the decoys' queue was full ([`crate::sink::EventSink::dropped`]).
    pub queue_full: CounterFn,
    /// Events dropped by per-source event budgets ([`crate::admission::AdmissionStats::events_dropped_budget`]).
    pub budget: CounterFn,
}

/// Settings for the sensor-wide `sensor.heartbeat` event (#27, agreed with the SIEM): written by the spool writer
/// on a jittered period (`interval` ±10%) so the SIEM can tell a quiet sensor from a silent one. Off by default.
#[derive(Clone)]
pub struct HeartbeatSettings {
    /// Sleep period (jitter is applied around this). In production this equals `interval_secs`.
    pub interval: Duration,
    /// Advertised period written on the event, 300..=86400. Independent of `interval` so tests can use a short sleep.
    pub interval_secs: u32,
    pub tenant: String,
    /// The sensor's provenance; `decoy` and `profile` are replaced by [`chimera_event::SENSOR_WIDE`].
    pub sensor: SensorInfo,
}

/// A period of `interval` with up to ±10% jitter (#27). Always in `[90%, 110%]` of `interval`, at least 1 ms.
pub fn jittered_period(interval: Duration) -> Duration {
    let ms = u64::try_from(interval.as_millis()).unwrap_or(u64::MAX);
    let mut b = [0u8; 8];
    let _ = getrandom::fill(&mut b);
    let pct = 90 + (u64::from_le_bytes(b) % 21);
    Duration::from_millis(ms.saturating_mul(pct) / 100).max(Duration::from_millis(1))
}

struct Heartbeat {
    settings: HeartbeatSettings,
    session_id: uuid::Uuid,
    seq: u32,
    next: tokio::time::Instant,
}

impl Heartbeat {
    fn new(settings: HeartbeatSettings) -> Self {
        let interval = settings.interval;
        Self {
            settings,
            session_id: uuid::Uuid::now_v7(),
            seq: 0,
            // First beat after one jittered period, so start-up is not a burst of back-to-back events.
            next: tokio::time::Instant::now() + jittered_period(interval),
        }
    }

    fn event(&self) -> Option<Event> {
        Event::sensor_heartbeat(
            self.settings.tenant.clone(),
            self.settings.sensor.clone(),
            self.session_id,
            self.seq,
            self.settings.interval_secs,
        )
        .ok()
    }

    fn written(&mut self) {
        self.seq = self.seq.saturating_add(1);
        self.next = tokio::time::Instant::now() + jittered_period(self.settings.interval);
    }
}

/// Number of counters a `sensor.health` carries.
const HEALTH_COUNTERS: usize = 5;

/// The writer's `sensor.health` state: one stream per run, with the totals the last written report covered.
struct Health {
    settings: HealthSettings,
    session_id: uuid::Uuid,
    seq: u32,
    reported: [u64; HEALTH_COUNTERS],
}

/// A delta as a `sensor.health` counter: absent when 0, saturating at `u32::MAX`.
fn health_count(delta: u64) -> Option<NonZeroU32> {
    NonZeroU32::new(u32::try_from(delta).unwrap_or(u32::MAX))
}

impl Health {
    fn new(settings: HealthSettings) -> Self {
        Self {
            settings,
            session_id: uuid::Uuid::now_v7(),
            seq: 0,
            reported: [0; HEALTH_COUNTERS],
        }
    }

    fn totals(&self, stats: &SpoolStats) -> [u64; HEALTH_COUNTERS] {
        [
            (self.settings.queue_full)(),
            stats.dropped_cap.load(Ordering::Relaxed),
            stats.dropped_error.load(Ordering::Relaxed),
            stats.oversized_unreported.load(Ordering::Relaxed),
            (self.settings.budget)(),
        ]
    }

    /// The report for `totals`, or `None` when nothing was lost since the last written report.
    fn report(&self, totals: &[u64; HEALTH_COUNTERS]) -> Option<Event> {
        let d: Vec<Option<NonZeroU32>> = totals
            .iter()
            .zip(self.reported)
            .map(|(t, r)| health_count(t.saturating_sub(r)))
            .collect();
        let body = SensorHealth {
            events_dropped_queue_full: d[0],
            events_dropped_daily_cap: d[1],
            events_dropped_error: d[2],
            events_dropped_oversized_unreported: d[3],
            events_dropped_budget: d[4],
        };
        // `sensor_health` refuses an empty report (and forces the sensor-wide envelope): nothing was lost.
        Event::sensor_health(
            self.settings.tenant.clone(),
            self.settings.sensor.clone(),
            self.session_id,
            self.seq,
            body,
        )
        .ok()
    }

    /// Record that the report for `totals` was written. Until then its counts stay unreported, so a report that
    /// could not be written carries forward into the next one.
    fn written(&mut self, totals: [u64; HEALTH_COUNTERS]) {
        self.reported = totals;
        self.seq = self.seq.saturating_add(1);
    }
}

struct Day {
    date: Date,
    file: File,
    len: u64,
    cap_warned: bool,
}

/// The open file for today, rolling over (and running retention) when the UTC day changed.
async fn ensure_day<'a>(
    day: &'a mut Option<Day>,
    config: &SpoolConfig,
    policy: &RetentionPolicy,
    stats: &SpoolStats,
) -> io::Result<&'a mut Day> {
    let today = today_utc();
    if day.as_ref().is_none_or(|d| d.date != today) {
        if let Some(mut old) = day.take() {
            old.file.flush().await?;
        }
        apply_retention(&config.dir, policy, stats);
        let (file, len) = open_day(&config.dir, today, config.share_with_group).await?;
        stats.today_bytes.store(len, Ordering::Relaxed);
        return Ok(day.insert(Day {
            date: today,
            file,
            len,
            cap_warned: false,
        }));
    }
    match day {
        Some(d) => Ok(d),
        None => Err(io::Error::other("spool file not open")),
    }
}

/// Write a `sensor.health` report if events were lost since the last one (#123). It is signed like every event and
/// bypasses the daily size cap (it is small and at most one per interval), so that cap drops are reported too.
async fn write_health(
    health: &mut Health,
    stats: &SpoolStats,
    signer: &EventSigner,
    day: &mut Option<Day>,
    config: &SpoolConfig,
    policy: &RetentionPolicy,
) -> io::Result<()> {
    let totals = health.totals(stats);
    let Some(event) = health.report(&totals) else {
        return Ok(());
    };
    let mut line = match signer.sign_line(&event) {
        Ok(line) if within_event_limit(&line) => line,
        Ok(_) => {
            // Cannot happen (a few hundred bytes); counted like any unwritable event and reported next time.
            stats.dropped_error.fetch_add(1, Ordering::Relaxed);
            return Ok(());
        }
        Err(e) => {
            tracing::error!(error = %format!("{e:#}"), kind = event.kind(), "could not sign event; dropped");
            stats.dropped_error.fetch_add(1, Ordering::Relaxed);
            stats.sign_failures.fetch_add(1, Ordering::Relaxed);
            return Ok(());
        }
    };
    line.push(b'\n');
    let d = ensure_day(day, config, policy, stats).await?;
    d.file.write_all(&line).await?;
    d.file.flush().await?;
    d.len += line.len() as u64;
    stats.today_bytes.store(d.len, Ordering::Relaxed);
    stats
        .bytes_written
        .fetch_add(line.len() as u64, Ordering::Relaxed);
    stats.written.fetch_add(1, Ordering::Relaxed);
    stats.count_written(&event.sensor.decoy, event.kind());
    health.written(totals);
    Ok(())
}

async fn write_heartbeat(
    beat: &mut Heartbeat,
    signer: &EventSigner,
    day: &mut Option<Day>,
    config: &SpoolConfig,
    policy: &RetentionPolicy,
    stats: &SpoolStats,
) -> io::Result<()> {
    let Some(event) = beat.event() else {
        beat.written();
        return Ok(());
    };
    let mut line = match signer.sign_line(&event) {
        Ok(line) if within_event_limit(&line) => line,
        Ok(_) => {
            stats.dropped_error.fetch_add(1, Ordering::Relaxed);
            beat.written();
            return Ok(());
        }
        Err(e) => {
            tracing::error!(error = %format!("{e:#}"), kind = event.kind(), "could not sign event; dropped");
            stats.dropped_error.fetch_add(1, Ordering::Relaxed);
            stats.sign_failures.fetch_add(1, Ordering::Relaxed);
            beat.written();
            return Ok(());
        }
    };
    line.push(b'\n');
    let d = ensure_day(day, config, policy, stats).await?;
    d.file.write_all(&line).await?;
    d.file.flush().await?;
    d.len += line.len() as u64;
    stats.today_bytes.store(d.len, Ordering::Relaxed);
    stats
        .bytes_written
        .fetch_add(line.len() as u64, Ordering::Relaxed);
    stats.written.fetch_add(1, Ordering::Relaxed);
    stats.count_written(&event.sensor.decoy, event.kind());
    beat.written();
    Ok(())
}

/// Run the writer until every [`crate::sink::EventSink`] is dropped and the queue is drained.
///
/// Every event is signed with `signer` (#57) as it is serialised; an event that cannot be signed is dropped and
/// counted in [`SpoolStats::dropped_error`], never written unsigned. A signed line longer than `MAX_EVENT_BYTES` is
/// dropped and counted in [`SpoolStats::dropped_oversized`] (#71), so the spool never holds a record the SIEM would
/// reject; the limit is measured on the final signed line, signature included. The session's later `session.end` then
/// reports how many of its events were dropped this way (`events_dropped_oversized`, #86), signed with it.
pub async fn run_writer(
    config: SpoolConfig,
    rx: mpsc::Receiver<Event>,
    stats: Arc<SpoolStats>,
    signer: Arc<EventSigner>,
) -> io::Result<()> {
    run_writer_with_health(config, rx, stats, signer, None, None).await
}

/// [`run_writer`], also writing `sensor.health` reports (#123) when `health` is set: at most once per
/// `health.interval` if events were lost since the previous written report, and once more after the queue is drained.
/// Only the writer creates them: a `sensor.health` (or any event whose envelope does not fit its kind) arriving
/// through the queue is dropped and counted in [`SpoolStats::dropped_error`].
pub async fn run_writer_with_health(
    config: SpoolConfig,
    mut rx: mpsc::Receiver<Event>,
    stats: Arc<SpoolStats>,
    signer: Arc<EventSigner>,
    health: Option<HealthSettings>,
    heartbeat: Option<HeartbeatSettings>,
) -> io::Result<()> {
    create_dir(&config.dir, config.share_with_group)?;
    let mut health_tick = health.as_ref().map(|h| {
        let mut t = tokio::time::interval_at(tokio::time::Instant::now() + h.interval, h.interval);
        t.set_missed_tick_behavior(MissedTickBehavior::Delay);
        t
    });
    let mut health = health.map(Health::new);
    let mut heartbeat = heartbeat.map(Heartbeat::new);
    let policy = RetentionPolicy::from_config(&config);
    let mut day: Option<Day> = None;
    let mut batch = Vec::with_capacity(256);
    let mut oversized = OversizedLog::default();
    let mut oversized_by_session = OversizedBySession::default();
    // Retention runs at start-up, hourly, and whenever the UTC day rolls over, so an idle sensor still expires data.
    let mut retention_tick = tokio::time::interval(Duration::from_secs(3600));
    retention_tick.set_missed_tick_behavior(MissedTickBehavior::Skip);

    loop {
        tokio::select! {
            n = rx.recv_many(&mut batch, 256) => if n == 0 { break },
            _ = retention_tick.tick() => {
                apply_retention(&config.dir, &policy, &stats);
                continue;
            }
            () = async {
                match health_tick.as_mut() {
                    Some(t) => {
                        t.tick().await;
                    }
                    None => std::future::pending().await,
                }
            } => {
                if let Some(h) = health.as_mut() {
                    write_health(h, &stats, &signer, &mut day, &config, &policy).await?;
                }
                continue;
            }
            () = async {
                match heartbeat.as_ref() {
                    Some(h) => tokio::time::sleep_until(h.next).await,
                    None => std::future::pending().await,
                }
            } => {
                if let Some(h) = heartbeat.as_mut() {
                    write_heartbeat(h, &signer, &mut day, &config, &policy, &stats).await?;
                }
                continue;
            }
        }
        let d = ensure_day(&mut day, &config, &policy, &stats).await?;

        let mut buf = Vec::with_capacity(batch.len() * 512);
        for mut event in batch.drain(..) {
            // Decoys never emit sensor.health, and decoy events never use the sensor-wide envelope (#123).
            if matches!(
                event.body,
                EventBody::SensorHealth(_) | EventBody::SensorHeartbeat(_)
            ) || event.check_envelope().is_err()
            {
                tracing::error!(
                    kind = event.kind(),
                    decoy = %event.sensor.decoy,
                    "event from the queue does not fit its kind's envelope; dropped"
                );
                stats.dropped_error.fetch_add(1, Ordering::Relaxed);
                continue;
            }
            // #86: report this session's oversized drops on its session.end (and only there), before it is signed.
            let reported = match &mut event.body {
                EventBody::SessionEnd(end) => {
                    end.events_dropped_oversized = oversized_by_session.take(event.session_id);
                    Some(
                        end.events_dropped_oversized
                            .map_or(0, |n| u64::from(n.get())),
                    )
                }
                _ => None,
            };
            let mut line = match signer.sign_line(&event) {
                Ok(line) => line,
                Err(e) => {
                    tracing::error!(error = %format!("{e:#}"), kind = event.kind(), "could not sign event; dropped");
                    stats.dropped_error.fetch_add(1, Ordering::Relaxed);
                    stats.sign_failures.fetch_add(1, Ordering::Relaxed);
                    stats
                        .oversized_unreported
                        .fetch_add(reported.unwrap_or(0), Ordering::Relaxed);
                    continue;
                }
            };
            if !within_event_limit(&line) {
                stats.dropped_oversized.fetch_add(1, Ordering::Relaxed);
                oversized.dropped(event.kind(), event.session_id, line.len());
                let unreported = match reported {
                    // The session.end itself is lost, and with it the drops it would have reported.
                    Some(n) => n.saturating_add(1),
                    None if oversized_by_session.record(event.session_id) => 0,
                    None => 1,
                };
                if unreported > 0 {
                    stats
                        .oversized_unreported
                        .fetch_add(unreported, Ordering::Relaxed);
                }
                continue;
            }
            line.push(b'\n');
            if d.len + buf.len() as u64 + line.len() as u64 > config.max_daily_bytes {
                stats.dropped_cap.fetch_add(1, Ordering::Relaxed);
                stats
                    .oversized_unreported
                    .fetch_add(reported.unwrap_or(0), Ordering::Relaxed);
                if !d.cap_warned {
                    tracing::warn!(
                        max_daily_bytes = config.max_daily_bytes,
                        "spool: daily size cap reached; dropping events until UTC midnight"
                    );
                    d.cap_warned = true;
                }
                continue;
            }
            buf.extend_from_slice(&line);
            stats.written.fetch_add(1, Ordering::Relaxed);
            stats.count_written(&event.sensor.decoy, event.kind());
        }
        if !buf.is_empty() {
            d.file.write_all(&buf).await?;
            d.file.flush().await?;
            d.len += buf.len() as u64;
            stats.today_bytes.store(d.len, Ordering::Relaxed);
            stats
                .bytes_written
                .fetch_add(buf.len() as u64, Ordering::Relaxed);
        }
    }
    // A last report after the queue is drained, so drops during shutdown are not lost.
    if let Some(h) = health.as_mut() {
        write_health(h, &stats, &signer, &mut day, &config, &policy).await?;
    }
    if let Some(mut d) = day {
        d.file.flush().await?;
        d.file.sync_all().await?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// #86 (SIEM rules): one drop reports 1; counts saturate at u32::MAX (2^32-1) and never wrap.
    #[test]
    fn oversized_counts_start_at_one_and_saturate_at_u32_max() {
        let mut t = OversizedBySession::default();
        let s = uuid::Uuid::now_v7();
        assert_eq!(t.take(s), None);
        assert!(t.record(s));
        assert_eq!(t.take(s).map(|n| n.get()), Some(1));
        t.counts
            .insert(s, std::num::NonZeroU32::new(u32::MAX - 1).unwrap());
        for _ in 0..3 {
            assert!(t.record(s));
        }
        assert_eq!(t.take(s).map(|n| n.get()), Some(u32::MAX));
    }

    fn health(queue_full: u64) -> Health {
        Health::new(HealthSettings {
            interval: Duration::from_secs(60),
            tenant: "scs".into(),
            sensor: SensorInfo {
                sensor_id: "3f6c2a1e-8b4d-4e7a-9c15-2d8e6f0a7b93".into(),
                display_name: None,
                deployment_id: "scs-lab".into(),
                environment: chimera_event::Environment::Lab,
                decoy: "telnet".into(),
                profile: "generic-router".into(),
                software: "chimera-sensor 0.0.0".into(),
            },
            queue_full: Arc::new(move || queue_full),
            budget: Arc::new(|| 0),
        })
    }

    fn data(event: &Event) -> &SensorHealth {
        match &event.body {
            EventBody::SensorHealth(h) => h,
            _ => unreachable!("a health report"),
        }
    }

    /// #123 (SIEM condition 4): counts are deltas since the last written report; an unwritten report's counts carry
    /// forward into the next one, and only a written report advances `seq`.
    #[test]
    fn health_counts_carry_forward_until_a_report_is_written() {
        let stats = SpoolStats::default();
        let mut h = health(3);
        assert!(h.report(&[0; HEALTH_COUNTERS]).is_none(), "nothing lost");
        let first = h.report(&h.totals(&stats)).unwrap();
        assert_eq!(
            data(&first).events_dropped_queue_full.map(|n| n.get()),
            Some(3)
        );
        assert_eq!(first.seq, 0);
        // `first` could not be written: the next report covers its counts too, with the same seq.
        stats.dropped_error.store(1, Ordering::Relaxed);
        let totals = h.totals(&stats);
        let second = h.report(&totals).unwrap();
        assert_eq!(second.seq, 0);
        assert_eq!(
            data(&second).events_dropped_queue_full.map(|n| n.get()),
            Some(3)
        );
        assert_eq!(data(&second).events_dropped_error.map(|n| n.get()), Some(1));
        h.written(totals);
        assert!(h.report(&totals).is_none(), "everything reported");
        stats.dropped_cap.store(2, Ordering::Relaxed);
        let third = h.report(&h.totals(&stats)).unwrap();
        assert_eq!(third.seq, 1);
        assert_eq!(
            *data(&third),
            SensorHealth {
                events_dropped_daily_cap: NonZeroU32::new(2),
                ..SensorHealth::default()
            }
        );
        // The sensor-wide envelope, whatever provenance the settings carried.
        assert_eq!(third.check_envelope(), Ok(()));
        assert_eq!(third.sensor.decoy, chimera_event::SENSOR_WIDE);
        assert_eq!(third.session_id, first.session_id);
    }

    /// #123 (condition 4): every run is its own stream: a fresh session_id, seq from 0.
    #[test]
    fn each_run_gets_a_fresh_health_session() {
        let (a, b) = (health(1), health(1));
        assert_ne!(a.session_id, b.session_id);
        assert_eq!((a.seq, b.seq), (0, 0));
    }

    /// #86: per-session drop tracking is bounded; a session's count is reported once and then forgotten.
    #[test]
    fn oversized_tracking_is_bounded_and_reported_once() {
        let mut t = OversizedBySession::default();
        let first = uuid::Uuid::now_v7();
        assert!(t.record(first) && t.record(first));
        for _ in 1..MAX_TRACKED_SESSIONS {
            assert!(t.record(uuid::Uuid::now_v7()));
        }
        assert!(!t.record(uuid::Uuid::now_v7()), "table full");
        assert!(t.record(first), "a tracked session still counts");
        assert_eq!(t.take(first).map(|n| n.get()), Some(3));
        assert_eq!(t.take(first), None, "0 means absent");
        assert!(t.record(uuid::Uuid::now_v7()), "room again");
    }

    /// #21: the spool directory and the spool files already in it get the configured modes at start-up.
    #[cfg(unix)]
    #[test]
    fn spool_directory_and_existing_files_get_the_configured_modes() {
        use std::os::unix::fs::PermissionsExt;
        let mode = |p: &Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
        let root = tempfile::tempdir().unwrap();
        let dir = root.path().join("spool");
        std::fs::create_dir(&dir).unwrap();
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o755)).unwrap();
        let old = dir.join("events-2026-11-27.jsonl");
        let other = dir.join("notes.txt");
        for p in [&old, &other] {
            std::fs::write(p, b"{}\n").unwrap();
            std::fs::set_permissions(p, std::fs::Permissions::from_mode(0o644)).unwrap();
        }
        create_dir(&dir, false).unwrap();
        assert_eq!((mode(&dir), mode(&old)), (0o700, 0o600));
        // Only spool files are touched.
        assert_eq!(mode(&other), 0o644);
        create_dir(&dir, true).unwrap();
        assert_eq!((mode(&dir), mode(&old)), (0o750, 0o640));
        create_dir(&dir, false).unwrap();
        assert_eq!((mode(&dir), mode(&old)), (0o700, 0o600));
        // A new directory is created owner-only.
        let fresh = root.path().join("fresh");
        create_dir(&fresh, false).unwrap();
        assert_eq!(mode(&fresh), 0o700);
    }

    /// #21 on Windows: without share_with_group the spool directory gets a protected owner-only ACL, and spool
    /// files (existing and new) grant access to nobody else, even when the directory used to allow Everyone.
    #[cfg(windows)]
    #[test]
    fn spool_directory_gets_an_owner_only_acl_on_windows() {
        use chimera_event::fs_perm::{self, windows};
        let sid = windows::current_user_sid().unwrap();
        let root = tempfile::tempdir().unwrap();
        let dir = root.path().join("spool");
        std::fs::create_dir(&dir).unwrap();
        let old = dir.join("events-2026-11-27.jsonl");
        std::fs::write(&old, b"{}\n").unwrap();
        // Open it up first, as an inherited or hand-made ACL might.
        let status = std::process::Command::new("icacls")
            .arg(&dir)
            .args(["/grant", "*S-1-1-0:(OI)(CI)R", "/T", "/Q"])
            .status()
            .unwrap();
        assert!(status.success());
        assert!(!fs_perm::sddl_grants_only_owner(
            &windows::sddl(&old).unwrap(),
            &sid
        ));

        create_dir(&dir, false).unwrap();
        let dir_sddl = windows::sddl(&dir).unwrap();
        assert!(fs_perm::sddl_is_owner_only(&dir_sddl, &sid), "{dir_sddl}");
        let old_sddl = windows::sddl(&old).unwrap();
        assert!(
            fs_perm::sddl_grants_only_owner(&old_sddl, &sid),
            "{old_sddl}"
        );
        let new = dir.join("events-2026-11-28.jsonl");
        std::fs::write(&new, b"{}\n").unwrap();
        let new_sddl = windows::sddl(&new).unwrap();
        assert!(
            fs_perm::sddl_grants_only_owner(&new_sddl, &sid),
            "{new_sddl}"
        );
    }

    fn date(s: &str) -> Date {
        chimera_event::timestamp::parse_date(s).unwrap()
    }

    #[test]
    fn file_names_round_trip() {
        let d = date("2026-11-28");
        assert_eq!(file_name(d), "events-2026-11-28.jsonl");
        assert_eq!(parse_file_date(&file_name(d)), Some(d));
        assert_eq!(parse_file_date("events-2026-13-01.jsonl"), None);
        assert_eq!(parse_file_date("notes.txt"), None);
    }

    fn names(dir: &Path) -> Vec<String> {
        let mut left: Vec<_> = std::fs::read_dir(dir)
            .unwrap()
            .map(|e| e.unwrap().file_name().into_string().unwrap())
            .collect();
        left.sort();
        left
    }

    fn deleted_names(r: &PruneReport) -> Vec<String> {
        r.deleted
            .iter()
            .map(|d| d.path.file_name().unwrap().to_str().unwrap().to_owned())
            .collect()
    }

    /// One spool file per day from `first` to `last` inclusive, each with `records` lines.
    fn fill(dir: &Path, first: &str, last: &str, records: usize) {
        let mut d = date(first);
        while d <= date(last) {
            let mut text = String::new();
            for n in 0..records {
                text.push_str(&format!(
                    "{{\"schema\":\"chimera.event/1\",\"kind\":\"session.start\",\"n\":{n}}}\n"
                ));
            }
            std::fs::write(dir.join(file_name(d)), text).unwrap();
            d = d.next_day().unwrap();
        }
    }

    fn count_records(dir: &Path) -> usize {
        std::fs::read_dir(dir)
            .unwrap()
            .map(|e| {
                std::fs::read_to_string(e.unwrap().path())
                    .unwrap()
                    .lines()
                    .count()
            })
            .sum()
    }

    fn store_cursor(state: &Path, file: Option<&str>) {
        std::fs::create_dir_all(state).unwrap();
        let c = cursor::ShipCursor {
            position: file.map(|f| cursor::Position {
                file: f.into(),
                offset: 0,
            }),
            ..cursor::ShipCursor::default()
        };
        // Same pattern as the shipper: temporary file, then rename over the cursor.
        let tmp = state.join("cursor.tmp");
        std::fs::write(&tmp, serde_json::to_vec(&c).unwrap()).unwrap();
        // On Windows the rename can fail briefly while retention has the cursor open (chimera-ship retries too).
        let mut attempt = 0;
        while let Err(e) = std::fs::rename(&tmp, cursor::path(state)) {
            attempt += 1;
            assert!(attempt < 100, "rename: {e}");
            std::thread::sleep(Duration::from_millis(5));
        }
    }

    fn ship_policy(state: &Path, max_days: u32, max_bytes: u64) -> RetentionPolicy {
        RetentionPolicy {
            retention_days: 30,
            ship: Some(ShipAware {
                state_dir: state.to_owned(),
                unshipped_max_days: max_days,
                max_total_bytes: max_bytes,
            }),
        }
    }

    #[test]
    fn prune_deletes_only_expired_spool_files() {
        let dir = tempfile::tempdir().unwrap();
        for name in [
            "events-2026-10-28.jsonl", // 31 days old: expired
            "events-2026-10-29.jsonl", // 30 days old: kept
            "events-2026-11-28.jsonl", // today
            "events-2020-01-01.txt",   // not a spool file
            "operator-notes.md",
        ] {
            std::fs::write(dir.path().join(name), b"{}\n").unwrap();
        }
        let r = prune(
            dir.path(),
            date("2026-11-28"),
            &RetentionPolicy::age_only(30),
        )
        .unwrap();
        assert_eq!(deleted_names(&r), ["events-2026-10-28.jsonl"]);
        assert!(matches!(r.cursor, CursorStatus::NotConfigured));
        assert!(!r.deleted[0].unshipped && r.deleted[0].reason == DeleteReason::Retention);
        assert_eq!(
            names(dir.path()),
            [
                "events-2020-01-01.txt",
                "events-2026-10-29.jsonl",
                "events-2026-11-28.jsonl",
                "operator-notes.md"
            ]
        );
    }

    #[test]
    fn zero_retention_keeps_only_today() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("events-2026-11-27.jsonl"), b"").unwrap();
        std::fs::write(dir.path().join("events-2026-11-28.jsonl"), b"").unwrap();
        let r = prune(
            dir.path(),
            date("2026-11-28"),
            &RetentionPolicy::age_only(0),
        )
        .unwrap();
        assert_eq!(deleted_names(&r), ["events-2026-11-27.jsonl"]);
    }

    #[test]
    fn shipping_not_configured_keeps_age_retention_even_with_a_cursor_present() {
        // A sensor without ship_state_dir ignores any cursor: behaviour as before #62.
        let dir = tempfile::tempdir().unwrap();
        fill(dir.path(), "2026-10-20", "2026-11-28", 1);
        let cfg = SpoolConfig {
            dir: dir.path().to_owned(),
            ..SpoolConfig::default()
        };
        let r = prune(
            dir.path(),
            date("2026-11-28"),
            &RetentionPolicy::from_config(&cfg),
        )
        .unwrap();
        assert_eq!(r.deleted.len(), 9); // 2026-10-20 ..= 2026-10-28
        assert!(r.held.is_empty());
    }

    #[test]
    fn shipping_down_longer_than_retention_loses_no_records() {
        let dir = tempfile::tempdir().unwrap();
        let state = dir.path().join("ship-state");
        let spool = dir.path().join("spool");
        std::fs::create_dir(&spool).unwrap();
        // The shipper stopped 45 days ago, part-way through that day's file.
        fill(&spool, "2026-10-14", "2026-11-28", 3);
        store_cursor(&state, Some("events-2026-10-14.jsonl"));
        let before = count_records(&spool);
        let policy = ship_policy(&state, 60, DEFAULT_TEST_BIG);
        let r = prune(&spool, date("2026-11-28"), &policy).unwrap();
        assert!(r.deleted.is_empty(), "{:?}", deleted_names(&r));
        assert_eq!(r.held.len(), 15); // 2026-10-14 ..= 2026-10-28 are past retention
        assert_eq!(count_records(&spool), before);
        let stats = SpoolStats::default();
        log_report(&r, &policy, &stats);
        assert_eq!(stats.retention_held_files.load(Ordering::Relaxed), 15);
        assert_eq!(stats.pruned_unshipped_files.load(Ordering::Relaxed), 0);
    }

    const DEFAULT_TEST_BIG: u64 = u64::MAX;

    #[test]
    fn shipped_files_expire_and_the_cursor_file_is_kept() {
        let dir = tempfile::tempdir().unwrap();
        let state = dir.path().join("ship-state");
        let spool = dir.path().join("spool");
        std::fs::create_dir(&spool).unwrap();
        fill(&spool, "2026-10-20", "2026-11-28", 1);
        // Shipped up to (not including) 2026-10-25.
        store_cursor(&state, Some("events-2026-10-25.jsonl"));
        let r = prune(
            &spool,
            date("2026-11-28"),
            &ship_policy(&state, 60, DEFAULT_TEST_BIG),
        )
        .unwrap();
        assert_eq!(
            deleted_names(&r),
            [
                "events-2026-10-20.jsonl",
                "events-2026-10-21.jsonl",
                "events-2026-10-22.jsonl",
                "events-2026-10-23.jsonl",
                "events-2026-10-24.jsonl"
            ]
        );
        assert!(r.deleted.iter().all(|d| !d.unshipped));
        assert_eq!(r.held.len(), 4); // 2026-10-25 ..= 2026-10-28
        assert!(spool.join("events-2026-10-25.jsonl").exists());

        // Once the shipper is past them, the held files expire normally.
        store_cursor(&state, Some("events-2026-11-28.jsonl"));
        let r = prune(
            &spool,
            date("2026-11-28"),
            &ship_policy(&state, 60, DEFAULT_TEST_BIG),
        )
        .unwrap();
        assert_eq!(r.deleted.len(), 4);
        assert!(r.held.is_empty());
        assert_eq!(
            names(&spool).first().map(String::as_str),
            Some("events-2026-10-29.jsonl")
        );
    }

    #[test]
    fn missing_cursor_or_no_position_keeps_everything() {
        let dir = tempfile::tempdir().unwrap();
        let state = dir.path().join("ship-state");
        let spool = dir.path().join("spool");
        std::fs::create_dir(&spool).unwrap();
        fill(&spool, "2026-10-01", "2026-11-28", 1);
        let policy = ship_policy(&state, 60, DEFAULT_TEST_BIG);
        let r = prune(&spool, date("2026-11-28"), &policy).unwrap();
        assert!(matches!(r.cursor, CursorStatus::Missing));
        assert!(r.deleted.is_empty());
        assert_eq!(r.held.len(), 28);
        store_cursor(&state, None);
        let r = prune(&spool, date("2026-11-28"), &policy).unwrap();
        assert!(matches!(r.cursor, CursorStatus::At(None)));
        assert!(r.deleted.is_empty());
    }

    #[test]
    fn corrupt_cursor_fails_safe_and_is_counted() {
        let dir = tempfile::tempdir().unwrap();
        let state = dir.path().join("ship-state");
        let spool = dir.path().join("spool");
        std::fs::create_dir(&spool).unwrap();
        std::fs::create_dir(&state).unwrap();
        fill(&spool, "2026-10-01", "2026-11-28", 1);
        let policy = ship_policy(&state, 60, DEFAULT_TEST_BIG);
        let stats = SpoolStats::default();
        for bad in [
            &b"{\"version\":1,\"posi"[..],
            br#"{"version":7,"position":null,"next_batch_seq":0}"#,
            br#"{"version":1,"position":{"file":"elsewhere.txt","offset":0},"next_batch_seq":0}"#,
        ] {
            std::fs::write(cursor::path(&state), bad).unwrap();
            let r = prune(&spool, date("2026-11-28"), &policy).unwrap();
            assert!(matches!(r.cursor, CursorStatus::Error(_)));
            assert!(r.deleted.is_empty());
            log_report(&r, &policy, &stats);
        }
        assert_eq!(stats.ship_cursor_errors.load(Ordering::Relaxed), 3);
        assert_eq!(names(&spool).len(), 59);

        // The hard ceiling still applies with a corrupt cursor.
        let r = prune(
            &spool,
            date("2026-11-28"),
            &ship_policy(&state, 50, DEFAULT_TEST_BIG),
        )
        .unwrap();
        assert_eq!(r.deleted.len(), 8); // 2026-10-01 ..= 2026-10-08
        assert!(
            r.deleted
                .iter()
                .all(|d| d.unshipped && d.reason == DeleteReason::UnshippedMaxAge)
        );
    }

    #[test]
    fn hard_age_ceiling_deletes_unshipped_loudly_and_counts() {
        let dir = tempfile::tempdir().unwrap();
        let state = dir.path().join("ship-state");
        let spool = dir.path().join("spool");
        std::fs::create_dir(&spool).unwrap();
        fill(&spool, "2026-09-25", "2026-11-28", 2);
        store_cursor(&state, Some("events-2026-09-25.jsonl"));
        let policy = ship_policy(&state, 60, DEFAULT_TEST_BIG);
        let r = prune(&spool, date("2026-11-28"), &policy).unwrap();
        // 2026-09-25 ..= 2026-09-28 are more than 60 days old.
        assert_eq!(r.deleted.len(), 4);
        assert!(
            r.deleted
                .iter()
                .all(|d| d.unshipped && d.reason == DeleteReason::UnshippedMaxAge)
        );
        assert_eq!(r.held.len(), 30); // 2026-09-29 ..= 2026-10-28
        let stats = SpoolStats::default();
        log_report(&r, &policy, &stats);
        assert_eq!(stats.pruned_unshipped_files.load(Ordering::Relaxed), 4);
        let bytes: u64 = r.deleted.iter().map(|d| d.bytes).sum();
        assert!(bytes > 0);
        assert_eq!(stats.pruned_unshipped_bytes.load(Ordering::Relaxed), bytes);
    }

    #[test]
    fn size_ceiling_deletes_oldest_but_never_today() {
        let dir = tempfile::tempdir().unwrap();
        let state = dir.path().join("ship-state");
        let spool = dir.path().join("spool");
        std::fs::create_dir(&spool).unwrap();
        for (name, len) in [
            ("events-2026-11-24.jsonl", 100), // shipped
            ("events-2026-11-25.jsonl", 100), // unshipped from here on
            ("events-2026-11-26.jsonl", 100),
            ("events-2026-11-27.jsonl", 100),
            ("events-2026-11-28.jsonl", 500), // today
            ("events-2026-11-29.jsonl", 100), // future-dated (clock change): never deleted by the ceiling
        ] {
            std::fs::write(spool.join(name), vec![b'x'; len]).unwrap();
        }
        store_cursor(&state, Some("events-2026-11-25.jsonl"));
        let policy = ship_policy(&state, 60, 750);
        let r = prune(&spool, date("2026-11-28"), &policy).unwrap();
        assert_eq!(
            deleted_names(&r),
            [
                "events-2026-11-24.jsonl",
                "events-2026-11-25.jsonl",
                "events-2026-11-26.jsonl"
            ]
        );
        assert!(
            r.deleted
                .iter()
                .all(|d| d.reason == DeleteReason::MaxTotalBytes)
        );
        assert_eq!(
            r.deleted.iter().map(|d| d.unshipped).collect::<Vec<_>>(),
            [false, true, true]
        );
        let stats = SpoolStats::default();
        log_report(&r, &policy, &stats);
        assert_eq!(stats.pruned_unshipped_files.load(Ordering::Relaxed), 2);
        assert_eq!(stats.pruned_unshipped_bytes.load(Ordering::Relaxed), 200);

        // Today's file alone over the ceiling: nothing more to delete, today's file stays.
        let r = prune(&spool, date("2026-11-28"), &ship_policy(&state, 60, 10)).unwrap();
        assert_eq!(deleted_names(&r), ["events-2026-11-27.jsonl"]);
        assert!(spool.join("events-2026-11-28.jsonl").exists());
        assert!(spool.join("events-2026-11-29.jsonl").exists());
    }

    #[test]
    fn deleting_a_file_the_shipper_has_open_is_safe() {
        // The shipper may still be reading a shipped file when retention deletes it. On Unix and on Windows (std opens
        // files with FILE_SHARE_DELETE) the open handle keeps reading; if a platform refuses the deletion, it is
        // reported and retried at the next run rather than aborting retention.
        use std::io::Read;
        let dir = tempfile::tempdir().unwrap();
        let state = dir.path().join("ship-state");
        let spool = dir.path().join("spool");
        std::fs::create_dir(&spool).unwrap();
        fill(&spool, "2026-10-01", "2026-10-02", 2);
        store_cursor(&state, Some("events-2026-11-28.jsonl"));
        let mut open = std::fs::File::open(spool.join("events-2026-10-01.jsonl")).unwrap();
        let r = prune(
            &spool,
            date("2026-11-28"),
            &ship_policy(&state, 60, DEFAULT_TEST_BIG),
        )
        .unwrap();
        assert_eq!(r.deleted.len() + r.failed.len(), 2);
        assert!(r.deleted.iter().all(|d| !d.unshipped));
        let mut text = String::new();
        open.read_to_string(&mut text).unwrap();
        assert_eq!(text.lines().count(), 2);
    }

    #[test]
    fn cursor_moving_during_prune_never_deletes_unshipped_files() {
        // The shipper commits (temporary file + rename) while the sensor prunes. The cursor only moves forward, so
        // whatever version retention reads, it never deletes a file at or after the oldest cursor position.
        let dir = tempfile::tempdir().unwrap();
        let state = dir.path().join("ship-state");
        let spool = dir.path().join("spool");
        std::fs::create_dir(&spool).unwrap();
        fill(&spool, "2026-09-30", "2026-11-28", 1);
        store_cursor(&state, Some("events-2026-10-10.jsonl"));
        let writer_state = state.clone();
        let writer = std::thread::spawn(move || {
            let mut d = date("2026-10-10");
            for _ in 0..200 {
                store_cursor(&writer_state, Some(&file_name(d)));
                if d < date("2026-10-25") {
                    d = d.next_day().unwrap();
                }
            }
        });
        let policy = ship_policy(&state, 60, DEFAULT_TEST_BIG);
        for _ in 0..50 {
            let r = prune(&spool, date("2026-11-28"), &policy).unwrap();
            assert!(r.deleted.iter().all(|d| !d.unshipped));
            // Everything deleted is before the cursor as it stands now (it can only have moved forward since).
            let now = loop {
                if let Ok(Some(c)) = cursor::read(&state) {
                    break c.first_unshipped_file().map(str::to_owned).unwrap();
                }
            };
            for d in &r.deleted {
                assert!(d.path.file_name().unwrap().to_str().unwrap() < now.as_str());
            }
        }
        writer.join().unwrap();
        let r = prune(&spool, date("2026-11-28"), &policy).unwrap();
        assert!(r.held.is_empty() || r.held[0].ends_with("events-2026-10-25.jsonl"));
        assert_eq!(
            names(&spool).first().map(String::as_str),
            Some("events-2026-10-25.jsonl")
        );
    }
}
