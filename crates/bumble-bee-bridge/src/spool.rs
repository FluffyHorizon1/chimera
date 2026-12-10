//! The bridge's signed JSON Lines spool: one file per UTC day (`events-YYYY-MM-DD.jsonl`), owner-only, with a daily
//! size cap. On a node it lives on memory-backed storage (ADR 0010).

use std::fs::{File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use chimera_event::timestamp::{format_date, today_utc};

pub struct Spool {
    dir: PathBuf,
    max_daily_bytes: u64,
    day: String,
    written: u64,
    file: Option<File>,
}

/// What happened to one record.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Written {
    Yes,
    /// Dropped: today's file reached `max_daily_bytes`.
    DailyCap,
}

impl Spool {
    /// Create the directory if needed (owner-only).
    pub fn open(dir: &Path, max_daily_bytes: u64) -> Result<Self> {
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
        Ok(Self {
            dir: dir.to_owned(),
            max_daily_bytes,
            day: String::new(),
            written: 0,
            file: None,
        })
    }

    /// Append one record and a newline.
    pub fn write(&mut self, record: &[u8]) -> Result<Written> {
        let day = format_date(today_utc());
        if self.file.is_none() || day != self.day {
            let path = self.dir.join(format!("events-{day}.jsonl"));
            let mut options = OpenOptions::new();
            options.create(true).append(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                options.mode(0o600);
            }
            let file = options
                .open(&path)
                .with_context(|| format!("opening spool file {}", path.display()))?;
            chimera_event::fs_perm::restrict_file(&path)
                .with_context(|| format!("restricting spool file {}", path.display()))?;
            self.written = file
                .metadata()
                .with_context(|| format!("reading spool file {}", path.display()))?
                .len();
            self.file = Some(file);
            self.day = day;
        }
        let len = record.len() as u64 + 1;
        if self.written + len > self.max_daily_bytes {
            return Ok(Written::DailyCap);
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
}
