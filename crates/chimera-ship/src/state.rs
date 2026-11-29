//! The shipper's durable cursor: the spool position of the next unshipped byte and the next batch sequence number.
//!
//! Written atomically (temporary file, fsync, rename, then fsync of the directory on Unix) and only after a batch was
//! delivered, so a crash at any point either keeps the old cursor (the batch is sent again: at-least-once) or has
//! the new one. It never points past an undelivered record.

use std::io::{self, Write};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::spool::Position;

/// File name of the cursor inside the state directory.
pub const STATE_FILE: &str = "chimera-ship.state.json";
const STATE_VERSION: u32 = 1;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShipState {
    pub version: u32,
    /// `None` until the first batch: start at the beginning of the oldest spool file.
    pub position: Option<Position>,
    /// `batch_seq` of the next batch to send.
    pub next_batch_seq: u64,
}

impl Default for ShipState {
    fn default() -> Self {
        Self {
            version: STATE_VERSION,
            position: None,
            next_batch_seq: 0,
        }
    }
}

pub fn path(state_dir: &Path) -> PathBuf {
    state_dir.join(STATE_FILE)
}

/// Load the cursor. A missing file is a fresh start. A corrupt or unknown-version file is an error: the operator
/// decides, rather than the shipper silently re-sending or skipping the whole spool.
pub fn load(state_dir: &Path) -> io::Result<ShipState> {
    let bytes = match std::fs::read(path(state_dir)) {
        Ok(b) => b,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(ShipState::default()),
        Err(e) => return Err(e),
    };
    let state: ShipState = serde_json::from_slice(&bytes)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
    if state.version != STATE_VERSION {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("unsupported shipper state version {}", state.version),
        ));
    }
    Ok(state)
}

/// Persist the cursor atomically.
pub fn store(state_dir: &Path, state: &ShipState) -> io::Result<()> {
    create_dir(state_dir)?;
    let target = path(state_dir);
    let tmp = state_dir.join(format!("{STATE_FILE}.tmp"));
    {
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create(true).truncate(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut f = opts.open(&tmp)?;
        f.write_all(&serde_json::to_vec_pretty(state).map_err(io::Error::other)?)?;
        f.write_all(b"\n")?;
        f.sync_all()?;
    }
    std::fs::rename(&tmp, &target)?;
    #[cfg(unix)]
    std::fs::File::open(state_dir)?.sync_all()?;
    Ok(())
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn missing_state_is_a_fresh_start() {
        let d = tempfile::tempdir().unwrap();
        assert_eq!(load(d.path()).unwrap(), ShipState::default());
    }

    #[test]
    fn store_and_load_round_trip_and_overwrite() {
        let d = tempfile::tempdir().unwrap();
        let dir = d.path().join("state");
        let mut s = ShipState {
            position: Some(Position {
                file: "events-2026-11-28.jsonl".into(),
                offset: 1234,
            }),
            next_batch_seq: 7,
            ..ShipState::default()
        };
        store(&dir, &s).unwrap();
        assert_eq!(load(&dir).unwrap(), s);
        s.next_batch_seq = 8;
        store(&dir, &s).unwrap();
        assert_eq!(load(&dir).unwrap(), s);
        assert!(!dir.join(format!("{STATE_FILE}.tmp")).exists());
    }

    #[test]
    fn corrupt_state_is_an_error() {
        let d = tempfile::tempdir().unwrap();
        std::fs::write(path(d.path()), b"{not json").unwrap();
        assert!(load(d.path()).is_err());
        std::fs::write(
            path(d.path()),
            br#"{"version":9,"position":null,"next_batch_seq":0}"#,
        )
        .unwrap();
        assert!(load(d.path()).is_err());
    }
}
