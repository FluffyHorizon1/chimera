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
pub fn store(state_dir: &Path, state: &ShipState, share_with_group: bool) -> io::Result<()> {
    let (dir_mode, file_mode) = if share_with_group {
        (0o750, 0o640)
    } else {
        (0o700, 0o600)
    };
    create_dir(state_dir, dir_mode)?;
    #[cfg(not(unix))]
    let _ = file_mode;
    let target = path(state_dir);
    let tmp = state_dir.join(format!("{STATE_FILE}.tmp"));
    {
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create(true).truncate(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(file_mode);
        }
        let mut f = opts.open(&tmp)?;
        // A leftover temporary file keeps its old mode through `open`; set it explicitly.
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            f.set_permissions(std::fs::Permissions::from_mode(file_mode))?;
        }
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

/// At start-up, before the Landlock rules are attached (#111): create the state directory with its configured
/// permissions if it does not exist yet.
pub fn prepare_dir(state_dir: &Path, share_with_group: bool) -> io::Result<()> {
    create_dir(state_dir, if share_with_group { 0o750 } else { 0o700 })
}

/// At start-up (#21): give an existing state directory its configured permissions again. Unix modes are also set on
/// every commit; on Windows an existing directory gets the owner-only access control list unless shared.
pub fn secure_existing(state_dir: &Path, share_with_group: bool) -> io::Result<()> {
    if !state_dir.is_dir() {
        return Ok(());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = if share_with_group { 0o750 } else { 0o700 };
        std::fs::set_permissions(state_dir, std::fs::Permissions::from_mode(mode))?;
    }
    #[cfg(not(unix))]
    if !share_with_group {
        chimera_event::fs_perm::restrict_dir(state_dir)?;
    }
    Ok(())
}

/// Create the state directory with the configured mode on Unix. On Windows a directory created here gets an
/// owner-only access control list (unless shared with the group, mode `0750`), which the cursor inherits (#21).
fn create_dir(dir: &Path, mode: u32) -> io::Result<()> {
    #[cfg(not(unix))]
    let existed = dir.exists();
    std::fs::create_dir_all(dir)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(mode))?;
    }
    #[cfg(not(unix))]
    if !existed && mode == 0o700 {
        chimera_event::fs_perm::restrict_dir(dir)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// #21 on Windows: a state directory created by the shipper, or an existing one at start-up, gets a protected
    /// owner-only ACL that the cursor inherits.
    #[cfg(windows)]
    #[test]
    fn state_directory_gets_an_owner_only_acl_on_windows() {
        use chimera_event::fs_perm::{self, windows};
        let sid = windows::current_user_sid().unwrap();
        let root = tempfile::tempdir().unwrap();
        let dir = root.path().join("ship");
        store(&dir, &ShipState::default(), false).unwrap();
        let dir_sddl = windows::sddl(&dir).unwrap();
        assert!(fs_perm::sddl_is_owner_only(&dir_sddl, &sid), "{dir_sddl}");
        let file_sddl = windows::sddl(&path(&dir)).unwrap();
        assert!(
            fs_perm::sddl_grants_only_owner(&file_sddl, &sid),
            "{file_sddl}"
        );

        let status = std::process::Command::new("icacls")
            .arg(&dir)
            .args(["/grant", "*S-1-1-0:(OI)(CI)R", "/T", "/Q"])
            .status()
            .unwrap();
        assert!(status.success());
        secure_existing(&dir, false).unwrap();
        let file_sddl = windows::sddl(&path(&dir)).unwrap();
        assert!(
            fs_perm::sddl_grants_only_owner(&file_sddl, &sid),
            "{file_sddl}"
        );
    }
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
        store(&dir, &s, false).unwrap();
        assert_eq!(load(&dir).unwrap(), s);
        s.next_batch_seq = 8;
        store(&dir, &s, false).unwrap();
        assert_eq!(load(&dir).unwrap(), s);
        assert!(!dir.join(format!("{STATE_FILE}.tmp")).exists());
    }

    #[cfg(unix)]
    #[test]
    fn modes_are_owner_only_unless_shared_with_the_group() {
        use std::os::unix::fs::PermissionsExt;
        let mode = |p: &Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
        let d = tempfile::tempdir().unwrap();
        let dir = d.path().join("state");
        let s = ShipState::default();
        store(&dir, &s, false).unwrap();
        assert_eq!((mode(&dir), mode(&path(&dir))), (0o700, 0o600));
        store(&dir, &s, true).unwrap();
        assert_eq!((mode(&dir), mode(&path(&dir))), (0o750, 0o640));
        store(&dir, &s, false).unwrap();
        assert_eq!((mode(&dir), mode(&path(&dir))), (0o700, 0o600));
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
        store(d.path(), &s, false).unwrap();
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
