//! The shipper's durable cursor: the spool position of the next unshipped byte and the next batch sequence number.
//!
//! Written atomically (temporary file, fsync, rename, then fsync of the directory on Unix) and only after a batch was
//! delivered, so a crash at any point either keeps the old cursor (the batch is sent again: at-least-once) or has
//! the new one. It never points past an undelivered record. The sensor reads the same file (read-only) so that
//! retention keeps spool files that are not shipped yet (#62).

use std::io::{self, Write};
use std::path::{Path, PathBuf};

use chimera_event::spool::cursor;

/// The cursor format is shared with `chimera-sensor`, whose retention reads it (`chimera_event::spool::cursor`).
pub use chimera_event::spool::cursor::ShipCursor as ShipState;

/// File name of the cursor inside the state directory.
pub const STATE_FILE: &str = cursor::FILE_NAME;

pub fn path(state_dir: &Path) -> PathBuf {
    cursor::path(state_dir)
}

/// Load the cursor. A missing file is a fresh start. A corrupt or unknown-version file is an error: the operator
/// decides, rather than the shipper silently re-sending or skipping the whole spool.
pub fn load(state_dir: &Path) -> io::Result<ShipState> {
    Ok(cursor::read(state_dir)?.unwrap_or_default())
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
    rename_with_retry(&tmp, &target)?;
    #[cfg(unix)]
    std::fs::File::open(state_dir)?.sync_all()?;
    Ok(())
}

/// On Windows, replacing the cursor can fail briefly while another process (the sensor's retention) has it open
/// for reading; retry a few times before giving up. Elsewhere the first attempt decides.
fn rename_with_retry(from: &Path, to: &Path) -> io::Result<()> {
    let mut attempt = 0u32;
    loop {
        match std::fs::rename(from, to) {
            Err(e)
                if cfg!(windows) && e.kind() == io::ErrorKind::PermissionDenied && attempt < 10 =>
            {
                attempt += 1;
                std::thread::sleep(std::time::Duration::from_millis(10 * u64::from(attempt)));
            }
            r => return r,
        }
    }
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
    use crate::spool::Position;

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

    #[test]
    fn sensor_reads_what_the_shipper_stores() {
        // The sensor's retention reads the committed cursor through the shared reader (#62).
        let d = tempfile::tempdir().unwrap();
        let s = ShipState {
            position: Some(Position {
                file: "events-2026-11-01.jsonl".into(),
                offset: 9,
            }),
            next_batch_seq: 2,
            ..ShipState::default()
        };
        store(d.path(), &s).unwrap();
        let read = cursor::read(d.path()).unwrap().unwrap();
        assert_eq!(read, s);
        assert_eq!(read.first_unshipped_file(), Some("events-2026-11-01.jsonl"));
        // The on-disk field names are part of the contract.
        let v: serde_json::Value =
            serde_json::from_slice(&std::fs::read(path(d.path())).unwrap()).unwrap();
        assert_eq!(v["version"], 1);
        assert_eq!(v["position"]["file"], "events-2026-11-01.jsonl");
        assert_eq!(v["position"]["offset"], 9);
        assert_eq!(v["next_batch_seq"], 2);
    }
}
