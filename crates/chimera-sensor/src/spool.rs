//! Local spool: events are appended to one JSON Lines file per UTC day, with a size cap and retention pruning.
//!
//! The spool is the sensor's source of truth. It holds personal data (source IP addresses), so files are created
//! owner-only on Unix and are deleted once they are older than the retention period.

use std::io;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use chimera_event::Event;
use chrono::{Days, NaiveDate, Utc};
use tokio::fs::{File, OpenOptions};
use tokio::io::AsyncWriteExt;
use tokio::sync::mpsc;
use tokio::time::MissedTickBehavior;

use crate::config::SpoolConfig;

const PREFIX: &str = "events-";
const SUFFIX: &str = ".jsonl";

#[derive(Debug, Default)]
pub struct SpoolStats {
    pub written: AtomicU64,
    /// Events dropped because the day's file reached `max_daily_bytes`.
    pub dropped_cap: AtomicU64,
    /// Events dropped because they could not be serialised or written.
    pub dropped_error: AtomicU64,
}

pub fn file_name(date: NaiveDate) -> String {
    format!("{PREFIX}{}{SUFFIX}", date.format("%Y-%m-%d"))
}

fn parse_file_date(name: &str) -> Option<NaiveDate> {
    let date = name.strip_prefix(PREFIX)?.strip_suffix(SUFFIX)?;
    NaiveDate::parse_from_str(date, "%Y-%m-%d").ok()
}

/// Delete spool files dated more than `retention_days` before `today`. Files that do not follow the naming scheme are
/// left alone. Returns the deleted paths.
pub fn prune(dir: &Path, today: NaiveDate, retention_days: u32) -> io::Result<Vec<PathBuf>> {
    let Some(cutoff) = today.checked_sub_days(Days::new(u64::from(retention_days))) else {
        return Ok(Vec::new());
    };
    let mut removed = Vec::new();
    for entry in std::fs::read_dir(dir)? {
        let entry = entry?;
        if !entry.file_type()?.is_file() {
            continue;
        }
        let name = entry.file_name();
        let Some(date) = name.to_str().and_then(parse_file_date) else {
            continue;
        };
        if date < cutoff {
            std::fs::remove_file(entry.path())?;
            removed.push(entry.path());
        }
    }
    Ok(removed)
}

fn create_dir(dir: &Path) -> io::Result<()> {
    std::fs::create_dir_all(dir)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))?;
    }
    Ok(())
}

async fn open_day(dir: &Path, date: NaiveDate) -> io::Result<(File, u64)> {
    let mut opts = OpenOptions::new();
    opts.create(true).append(true);
    #[cfg(unix)]
    opts.mode(0o600);
    let file = opts.open(dir.join(file_name(date))).await?;
    let len = file.metadata().await?.len();
    Ok((file, len))
}

fn apply_retention(config: &SpoolConfig) {
    match prune(&config.dir, Utc::now().date_naive(), config.retention_days) {
        Ok(removed) => {
            for path in removed {
                tracing::info!(path = %path.display(), "retention: deleted spool file");
            }
        }
        Err(e) => tracing::warn!(error = %e, "retention: pruning failed"),
    }
}

struct Day {
    date: NaiveDate,
    file: File,
    len: u64,
    cap_warned: bool,
}

/// Run the writer until every [`crate::sink::EventSink`] is dropped and the queue is drained.
pub async fn run_writer(
    config: SpoolConfig,
    mut rx: mpsc::Receiver<Event>,
    stats: Arc<SpoolStats>,
) -> io::Result<()> {
    create_dir(&config.dir)?;
    let mut day: Option<Day> = None;
    let mut batch = Vec::with_capacity(256);
    // Retention runs at start-up, hourly, and whenever the UTC day rolls over, so an idle sensor still expires data.
    let mut retention_tick = tokio::time::interval(Duration::from_secs(3600));
    retention_tick.set_missed_tick_behavior(MissedTickBehavior::Skip);

    loop {
        tokio::select! {
            n = rx.recv_many(&mut batch, 256) => if n == 0 { break },
            _ = retention_tick.tick() => {
                apply_retention(&config);
                continue;
            }
        }
        let today = Utc::now().date_naive();
        if day.as_ref().is_none_or(|d| d.date != today) {
            if let Some(mut old) = day.take() {
                old.file.flush().await?;
            }
            apply_retention(&config);
            let (file, len) = open_day(&config.dir, today).await?;
            day = Some(Day {
                date: today,
                file,
                len,
                cap_warned: false,
            });
        }
        let Some(d) = day.as_mut() else {
            continue;
        };

        let mut buf = Vec::with_capacity(batch.len() * 512);
        for event in batch.drain(..) {
            let mut line = match serde_json::to_vec(&event) {
                Ok(line) => line,
                Err(e) => {
                    tracing::error!(error = %e, "could not serialise event");
                    stats.dropped_error.fetch_add(1, Ordering::Relaxed);
                    continue;
                }
            };
            line.push(b'\n');
            if d.len + buf.len() as u64 + line.len() as u64 > config.max_daily_bytes {
                stats.dropped_cap.fetch_add(1, Ordering::Relaxed);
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
        }
        if !buf.is_empty() {
            d.file.write_all(&buf).await?;
            d.file.flush().await?;
            d.len += buf.len() as u64;
        }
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

    fn date(s: &str) -> NaiveDate {
        NaiveDate::parse_from_str(s, "%Y-%m-%d").unwrap()
    }

    #[test]
    fn file_names_round_trip() {
        let d = date("2026-11-28");
        assert_eq!(file_name(d), "events-2026-11-28.jsonl");
        assert_eq!(parse_file_date(&file_name(d)), Some(d));
        assert_eq!(parse_file_date("events-2026-13-01.jsonl"), None);
        assert_eq!(parse_file_date("notes.txt"), None);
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
        let removed = prune(dir.path(), date("2026-11-28"), 30).unwrap();
        assert_eq!(removed.len(), 1);
        assert!(removed[0].ends_with("events-2026-10-28.jsonl"));
        let mut left: Vec<_> = std::fs::read_dir(dir.path())
            .unwrap()
            .map(|e| e.unwrap().file_name().into_string().unwrap())
            .collect();
        left.sort();
        assert_eq!(
            left,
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
        let removed = prune(dir.path(), date("2026-11-28"), 0).unwrap();
        assert_eq!(removed.len(), 1);
    }
}
