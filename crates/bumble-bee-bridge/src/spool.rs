//! The bridge's signed JSON Lines spool: one file per UTC day (`events-YYYY-MM-DD.jsonl`), owner-only, with a daily
//! size cap, a total size cap and a maximum age. On a node it lives on memory-backed storage (ADR 0010).
//!
//! - **Private from creation:** a new day file is created with [`chimera_event::fs_perm::create_private_file`] (mode
//!   `0600` on Unix; on Windows created and restricted in a private staging directory, then linked into place), so it
//!   is never readable by another account, even briefly. An existing day file that is not a regular file (for
//!   example a symbolic link) is refused.
//! - **Retention:** day files older than `max_age_days` are removed when the day changes and when the spool opens.
//!   When a write would take the spool past `max_total_bytes`, the oldest earlier day files are removed first.
//!   A day file that cannot be removed is left in place, still counted toward the total, and logged once; pruning
//!   continues with the next earlier file. Today's events are dropped (and counted) only when no removable earlier
//!   file can bring the spool under the cap. Removed events are counted in [`Pruned`].

use std::collections::HashSet;
use std::fs::{File, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};
use chimera_event::timestamp::{CalendarDate, format_date, parse_date, today_utc};

const PREFIX: &str = "events-";
const SUFFIX: &str = ".jsonl";

/// Spool limits.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Limits {
    /// Largest size of one day file.
    pub max_daily_bytes: u64,
    /// Largest total size of all day files.
    pub max_total_bytes: u64,
    /// Day files whose date is more than this many days before today are removed.
    pub max_age_days: u32,
}

impl Limits {
    /// Only a daily cap: no total cap and the default maximum age (for tests and fuzzing).
    pub fn daily_only(max_daily_bytes: u64) -> Self {
        Self {
            max_daily_bytes,
            max_total_bytes: u64::MAX,
            max_age_days: crate::config::DEFAULT_MAX_AGE_DAYS,
        }
    }
}

/// What retention removed so far (no content).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Pruned {
    /// Day files removed.
    pub files: u64,
    /// Events (lines) in the removed files.
    pub events: u64,
    /// Bytes in the removed files.
    pub bytes: u64,
}

pub struct Spool {
    dir: PathBuf,
    limits: Limits,
    day: String,
    written: u64,
    /// Total size of the earlier day files, as last measured.
    earlier_bytes: u64,
    file: Option<File>,
    pruned: Pruned,
    /// Day-file paths `remove_file` failed on. Each is logged once and then skipped, so a later earlier
    /// file can still be removed. The size stays in [`Self::earlier_bytes`].
    unremovable: HashSet<PathBuf>,
}

/// What happened to one record.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Written {
    Yes,
    /// Dropped: today's file reached `max_daily_bytes`.
    DailyCap,
    /// Dropped: the spool reached `max_total_bytes` and no removable earlier day file could free enough space.
    TotalCap,
}

impl Spool {
    /// Create the directory if needed (owner-only).
    pub fn open(dir: &Path, limits: Limits) -> Result<Self> {
        let mut builder = std::fs::DirBuilder::new();
        builder.recursive(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            builder.mode(0o700);
        }
        builder
            .create(dir)
            .with_context(|| format!("creating spool directory {}", dir.display()))?;
        chimera_event::fs_perm::restrict_dir(dir)
            .with_context(|| format!("restricting spool directory {}", dir.display()))?;
        let mut spool = Self {
            dir: dir.to_owned(),
            limits,
            // Set before the startup prune so today's file is not treated as an earlier file.
            day: format_date(today_utc()),
            written: 0,
            earlier_bytes: 0,
            file: None,
            pruned: Pruned::default(),
            unremovable: HashSet::new(),
        };
        spool.prune_by_age();
        Ok(spool)
    }

    /// What retention removed since the spool was opened.
    pub fn pruned(&self) -> Pruned {
        self.pruned
    }

    /// Append one record and a newline.
    pub fn write(&mut self, record: &[u8]) -> Result<Written> {
        let day = format_date(today_utc());
        if self.file.is_none() || day != self.day {
            self.file = None;
            let path = self.dir.join(format!("{PREFIX}{day}{SUFFIX}"));
            let file = open_day_file(&path)?;
            self.written = file
                .metadata()
                .with_context(|| format!("reading spool file {}", path.display()))?
                .len();
            self.file = Some(file);
            self.day = day;
            self.prune_by_age();
        }
        let len = record.len() as u64 + 1;
        if self.written + len > self.limits.max_daily_bytes {
            return Ok(Written::DailyCap);
        }
        while self.earlier_bytes + self.written + len > self.limits.max_total_bytes {
            if !self.prune_oldest() {
                return Ok(Written::TotalCap);
            }
        }
        let Some(file) = self.file.as_mut() else {
            unreachable!("opened above")
        };
        let mut line = Vec::with_capacity(record.len() + 1);
        line.extend_from_slice(record);
        line.push(b'\n');
        file.write_all(&line).context("writing spool record")?;
        self.written += len;
        Ok(Written::Yes)
    }

    /// Earlier day files (not today's), oldest first, with their dates and sizes. Other names are ignored.
    ///
    /// A directory whose name is a day file is included. [`std::fs::remove_file`] cannot delete a directory, on
    /// Linux or Windows, and retention must see that failure (count the directory, try the next file) rather than
    /// skip the name. Symbolic links are not followed and are not removed.
    fn earlier_files(&self) -> Vec<(CalendarDate, PathBuf, u64)> {
        let Ok(entries) = std::fs::read_dir(&self.dir) else {
            return Vec::new();
        };
        let today = parse_date(&self.day);
        let mut files: Vec<_> = entries
            .filter_map(|e| {
                let e = e.ok()?;
                let name = e.file_name();
                let name = name.to_str()?;
                let date = parse_date(name.strip_prefix(PREFIX)?.strip_suffix(SUFFIX)?)?;
                if Some(date) == today {
                    return None;
                }
                let meta = std::fs::symlink_metadata(e.path()).ok()?;
                let kind = meta.file_type();
                if !kind.is_file() && !kind.is_dir() {
                    return None;
                }
                Some((date, e.path(), meta.len()))
            })
            .collect();
        files.sort();
        files
    }

    /// Remove day files older than `max_age_days` and re-measure the earlier files.
    fn prune_by_age(&mut self) {
        let today = today_utc();
        let mut kept = 0u64;
        for (date, path, size) in self.earlier_files() {
            let age = (today - date).whole_days();
            if age > i64::from(self.limits.max_age_days) {
                if !self.remove(&path, size) {
                    kept += size;
                }
            } else {
                kept += size;
            }
        }
        self.earlier_bytes = kept;
    }

    /// Remove the oldest earlier day file that can be removed. A path that cannot be removed is skipped so a
    /// newer earlier file can still free space. Returns `false` when nothing could be removed.
    fn prune_oldest(&mut self) -> bool {
        let files = self.earlier_files();
        let mut removed = false;
        for (_, path, size) in files {
            if self.remove(&path, size) {
                removed = true;
                break;
            }
        }
        self.earlier_bytes = self.earlier_files().iter().map(|f| f.2).sum();
        removed
    }

    /// Remove one day file. A path already known to be unremovable is skipped with no further log. A file that
    /// disappeared is treated as gone. Returns `false` when the file is still there.
    fn remove(&mut self, path: &Path, size: u64) -> bool {
        if self.unremovable.contains(path) {
            return false;
        }
        let events = count_lines(path);
        match std::fs::remove_file(path) {
            Ok(()) => self.removed(path, size, events),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => self.removed(path, size, events),
            Err(e) => {
                self.unremovable.insert(path.to_owned());
                tracing::warn!(
                    file = %path.display(),
                    error = %e,
                    "spool retention could not remove a day file; it stays counted and will not be retried"
                );
                false
            }
        }
    }

    fn removed(&mut self, path: &Path, size: u64, events: u64) -> bool {
        self.pruned.files += 1;
        self.pruned.events += events;
        self.pruned.bytes += size;
        tracing::warn!(file = %path.display(), events, "spool retention removed an old day file");
        true
    }
}

/// Open today's file for appending, creating it private if it does not exist. Refuses anything but a regular file.
fn open_day_file(path: &Path) -> Result<File> {
    match std::fs::symlink_metadata(path) {
        Ok(meta) => {
            if !meta.file_type().is_file() {
                bail!(
                    "spool file {} is not a regular file (a symbolic link or other entry is refused)",
                    path.display()
                );
            }
            chimera_event::fs_perm::restrict_file(path)
                .with_context(|| format!("restricting spool file {}", path.display()))?;
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            match chimera_event::fs_perm::create_private_file(path, b"") {
                Ok(()) => {}
                // Created by someone else in between: checked below like any existing file.
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
                Err(e) => {
                    return Err(e)
                        .with_context(|| format!("creating spool file {}", path.display()));
                }
            }
        }
        Err(e) => {
            return Err(e).with_context(|| format!("checking spool file {}", path.display()));
        }
    }
    let file = OpenOptions::new()
        .append(true)
        .open(path)
        .with_context(|| format!("opening spool file {}", path.display()))?;
    let after = std::fs::symlink_metadata(path)
        .with_context(|| format!("checking spool file {}", path.display()))?;
    if !after.file_type().is_file() {
        bail!(
            "spool file {} is not a regular file (a symbolic link or other entry is refused)",
            path.display()
        );
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let opened = file
            .metadata()
            .with_context(|| format!("reading spool file {}", path.display()))?;
        if (opened.dev(), opened.ino()) != (after.dev(), after.ino()) {
            bail!("spool file {} changed while it was opened", path.display());
        }
    }
    Ok(file)
}

/// Lines in a file (best effort; 0 if it cannot be read).
fn count_lines(path: &Path) -> u64 {
    let Ok(mut file) = File::open(path) else {
        return 0;
    };
    let mut buf = vec![0u8; 64 * 1024];
    let mut lines = 0u64;
    loop {
        match file.read(&mut buf) {
            Ok(0) | Err(_) => return lines,
            Ok(n) => lines += buf[..n].iter().filter(|&&b| b == b'\n').count() as u64,
        }
    }
}
