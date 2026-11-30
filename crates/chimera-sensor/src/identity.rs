//! Persistent sensor identity (#13): a random UUID `sensor_id`, generated once and kept in the sensor's state
//! directory, plus the operator-set display name from the configuration.
//!
//! **Model (owner decision).** On first run the sensor generates a random (version 4) UUID and stores it in
//! `<state_dir>/sensor-id`. Every later run reuses it. The SIEM maps its `device_id` to this `sensor_id` at enrolment;
//! nothing is derived from the hostname, an IP address or any other host detail. Version 4 rather than version 7 on
//! purpose: a v7 UUID embeds its creation time, and the identity should reveal nothing about the sensor.
//!
//! **File.** One line: the UUID in canonical lowercase hyphenated form, with a trailing newline. It is not secret,
//! but it is the sensor's identity, so it is written with owner-only permissions (`0600`, in a `0700` directory when
//! the sensor creates it) and, on Unix, a file or directory that other users can **write** is refused.
//!
//! **Creation is atomic and never clobbers.** The UUID is written to a temporary file in the same directory and
//! flushed to disk (`fsync`), then published under the final name with a hard link, which fails if the name already
//! exists (a rename would silently replace it). The directory is then flushed too (Unix). A crash therefore leaves
//! either no `sensor-id` or a complete one, never a partial one; and when two processes start for the first time
//! together, exactly one identity wins and both use it.
//!
//! **Fail closed.** An existing file that does not hold exactly one valid version 4 UUID is an error: the sensor
//! refuses to start rather than generate a new identity, which would silently split the sensor's history in the SIEM.
//! To give a sensor a new identity on purpose, delete the file (and re-enrol the sensor in the SIEM).

use std::io::{ErrorKind, Write};
use std::path::Path;

use anyhow::{Context, Result, bail, ensure};
use uuid::{Builder, Uuid};

use chimera_event::identity::{IdentityError, check_not_writable_by_others as check_unsafe};
pub use chimera_event::identity::{SENSOR_ID_FILE, sensor_id_path};

/// The persisted identity of this sensor.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SensorIdentity {
    /// The sensor's `sensor_id`.
    pub sensor_id: Uuid,
    /// `true` if this call generated and stored the identity (first run): the sensor must be enrolled in the SIEM.
    pub created: bool,
}

/// Read the stored identity without creating anything. `Ok(None)` if none has been generated yet; an error if the
/// file exists but is unreadable, unsafe or corrupt. The rules are shared with the shipper
/// ([`chimera_event::identity::load`]).
pub fn load(state_dir: &Path) -> Result<Option<Uuid>> {
    chimera_event::identity::load(state_dir).map_err(|e| match e {
        IdentityError::Corrupt(..) => anyhow::Error::new(e).context(format!(
            "sensor identity file {} is corrupt; the sensor will not replace it with a new identity. Restore \
             it from a backup, or, to give this sensor a new identity on purpose, delete it and re-enrol the \
             sensor in the SIEM",
            sensor_id_path(state_dir).display()
        )),
        other => anyhow::Error::new(other),
    })
}

/// Load the stored identity, generating and storing a new one on first run. Creates `state_dir` (owner-only on Unix)
/// if it does not exist. Never replaces an existing identity file.
pub fn load_or_create(state_dir: &Path) -> Result<SensorIdentity> {
    prepare_dir(state_dir)?;
    if let Some(sensor_id) = load(state_dir)? {
        return Ok(SensorIdentity {
            sensor_id,
            created: false,
        });
    }
    let sensor_id = generate()?;
    if publish(state_dir, sensor_id)? {
        return Ok(SensorIdentity {
            sensor_id,
            created: true,
        });
    }
    // Another process created the identity between our check and our publish: use theirs.
    let sensor_id = load(state_dir)?.with_context(|| {
        format!(
            "sensor identity file {} vanished while it was being created",
            sensor_id_path(state_dir).display()
        )
    })?;
    Ok(SensorIdentity {
        sensor_id,
        created: false,
    })
}

/// A new random version 4 UUID from the operating system's random number generator.
fn generate() -> Result<Uuid> {
    let mut bytes = [0u8; 16];
    if let Err(e) = getrandom::fill(&mut bytes) {
        bail!("the operating system's random number generator failed: {e}");
    }
    Ok(Builder::from_random_bytes(bytes).into_uuid())
}

/// Create `dir` if needed (mode `0700` on Unix) and check it is a directory other users cannot write.
pub(crate) fn prepare_dir(dir: &Path) -> Result<()> {
    let shown = dir.display();
    let mut builder = std::fs::DirBuilder::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    if let Some(parent) = dir.parent().filter(|p| !p.as_os_str().is_empty()) {
        builder
            .recursive(true)
            .create(parent)
            .with_context(|| format!("creating the parent of sensor.state_dir {shown}"))?;
    }
    // Created here (not by a concurrent start, nor earlier): only then is it restricted below, once.
    let created = match builder.recursive(false).create(dir) {
        Ok(()) => true,
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => false,
        Err(e) => return Err(e).with_context(|| format!("creating sensor.state_dir {shown}")),
    };
    let meta =
        std::fs::metadata(dir).with_context(|| format!("reading sensor.state_dir {shown}"))?;
    ensure!(meta.is_dir(), "sensor.state_dir {shown} is not a directory");
    check_unsafe(dir, &meta).map_err(anyhow::Error::new)?;
    // A new directory is owner-only from the start on Windows too (Unix: the mode above).
    if created {
        chimera_event::fs_perm::restrict_dir(dir)
            .with_context(|| format!("restricting access to sensor.state_dir {shown}"))?;
    }
    Ok(())
}

/// Without `[spool] share_with_group` (#80): make an existing state directory owner-only again. On Unix the
/// directory becomes `0700` and `sensor-id` `0600` (a directory other users can write is refused earlier, never
/// repaired, because its contents can no longer be trusted); on Windows the directory gets an owner-only access
/// control list that everything in it inherits ([`chimera_event::fs_perm::restrict_dir`]). Key files keep their own
/// owner-only checks.
pub fn enforce_owner_only(dir: &Path) -> Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let fix = |p: &Path, mode: u32| -> Result<()> {
            let current = std::fs::metadata(p)
                .with_context(|| format!("reading {}", p.display()))?
                .permissions()
                .mode()
                & 0o777;
            if current & 0o077 != 0 {
                std::fs::set_permissions(p, std::fs::Permissions::from_mode(mode))
                    .with_context(|| format!("setting mode {mode:04o} on {}", p.display()))?;
                tracing::info!(path = %p.display(), from = format!("{current:04o}"), to = format!("{mode:04o}"),
                    "state: restricted permissions to the owner");
            }
            Ok(())
        };
        fix(dir, 0o700)?;
        let id = sensor_id_path(dir);
        if id.exists() {
            fix(&id, 0o600)?;
        }
    }
    #[cfg(not(unix))]
    chimera_event::fs_perm::restrict_dir(dir)
        .with_context(|| format!("restricting access to sensor.state_dir {}", dir.display()))?;
    Ok(())
}

/// Write `id` to a temporary file, flush it, and link it into place as `sensor-id`. `Ok(false)` if the file already
/// exists (it is left untouched).
fn publish(dir: &Path, id: Uuid) -> Result<bool> {
    let path = sensor_id_path(dir);
    let mut suffix = [0u8; 8];
    if let Err(e) = getrandom::fill(&mut suffix) {
        bail!("the operating system's random number generator failed: {e}");
    }
    let suffix: String = suffix.iter().map(|b| format!("{b:02x}")).collect();
    let tmp = dir.join(format!(
        ".{SENSOR_ID_FILE}.{}.{suffix}.tmp",
        std::process::id()
    ));

    let result = write_tmp(&tmp, id).and_then(|()| match std::fs::hard_link(&tmp, &path) {
        Ok(()) => Ok(true),
        Err(e) if e.kind() == ErrorKind::AlreadyExists => Ok(false),
        Err(e) => Err(e).with_context(|| {
            format!(
                "creating sensor identity file {} (the state directory's file system must support hard links)",
                path.display()
            )
        }),
    });
    // The temporary name is ours alone; remove it whatever happened (the identity, if published, has its own link).
    let _ = std::fs::remove_file(&tmp);
    let published = result?;
    if published {
        sync_dir(dir)?;
    }
    Ok(published)
}

fn write_tmp(tmp: &Path, id: Uuid) -> Result<()> {
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options
        .open(tmp)
        .with_context(|| format!("creating {}", tmp.display()))?;
    file.write_all(format!("{}\n", id.hyphenated()).as_bytes())
        .and_then(|()| file.sync_all())
        .with_context(|| format!("writing {}", tmp.display()))
}

#[cfg(unix)]
pub(crate) fn sync_dir(dir: &Path) -> Result<()> {
    std::fs::File::open(dir)
        .and_then(|d| d.sync_all())
        .with_context(|| format!("flushing sensor.state_dir {}", dir.display()))
}

#[cfg(not(unix))]
pub(crate) fn sync_dir(_dir: &Path) -> Result<()> {
    // Windows cannot open a directory as a file to flush it; NTFS journals the link itself.
    Ok(())
}

/// With `[spool] share_with_group` (#17): make the state directory (`0750`) and `sensor-id` (`0640`) readable by the
/// sensor account's group, so a shipper in that group can derive its `device_id` (#74). Every other file in the
/// directory (the signing key) keeps its own owner-only mode. A no-op off Unix: on Windows the directory then keeps
/// the access control list the operator gives it (docs/DEPLOYMENT.md).
pub fn share_with_group(dir: &Path) -> Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let set = |p: &Path, mode: u32| {
            std::fs::set_permissions(p, std::fs::Permissions::from_mode(mode))
                .with_context(|| format!("setting mode {mode:04o} on {}", p.display()))
        };
        set(dir, 0o750)?;
        set(&sensor_id_path(dir), 0o640)?;
    }
    #[cfg(not(unix))]
    let _ = dir;
    Ok(())
}

/// Maximum length of `sensor.name`, in bytes (all ASCII).
pub const MAX_NAME_LEN: usize = 64;

/// Check an operator-set display name: 1-64 characters of ASCII letters, digits, spaces and `. _ - : / # ( )`, not
/// starting or ending with a space. Names are shown in SIEM interfaces, so control, non-ASCII (look-alike and
/// bidirectional) and markup characters are refused.
pub fn validate_name(name: &str) -> Result<()> {
    ensure!(
        !name.is_empty()
            && name.len() <= MAX_NAME_LEN
            && !name.starts_with(' ')
            && !name.ends_with(' ')
            && name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b" ._-:/#()".contains(&b)),
        "sensor.name must be 1-{MAX_NAME_LEN} characters of A-Z, a-z, 0-9, space and . _ - : / # ( ), not starting \
         or ending with a space"
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generated_on_first_run_and_stable_afterwards() {
        let dir = tempfile::tempdir().unwrap();
        let state = dir.path().join("nested/state");
        assert_eq!(load(&state).unwrap(), None);
        let first = load_or_create(&state).unwrap();
        assert!(first.created);
        assert_eq!(first.sensor_id.get_version_num(), 4);
        let text = std::fs::read_to_string(sensor_id_path(&state)).unwrap();
        assert_eq!(text, format!("{}\n", first.sensor_id));
        for _ in 0..3 {
            let again = load_or_create(&state).unwrap();
            assert_eq!(again.sensor_id, first.sensor_id);
            assert!(!again.created);
        }
        assert_eq!(load(&state).unwrap(), Some(first.sensor_id));
        // No temporary files are left behind.
        let names: Vec<_> = std::fs::read_dir(&state)
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .collect();
        assert_eq!(names, [SENSOR_ID_FILE]);
    }

    #[test]
    fn different_sensors_get_different_ids() {
        let (a, b) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
        assert_ne!(
            load_or_create(a.path()).unwrap().sensor_id,
            load_or_create(b.path()).unwrap().sensor_id
        );
    }

    #[test]
    fn accepts_crlf_and_missing_newline() {
        let id = "3f6c2a1e-8b4d-4e7a-9c15-2d8e6f0a7b93";
        for text in [format!("{id}\n"), format!("{id}\r\n"), id.to_owned()] {
            assert_eq!(
                chimera_event::identity::parse(text.as_bytes())
                    .unwrap()
                    .to_string(),
                id
            );
        }
    }

    #[test]
    fn corrupt_file_fails_closed_and_is_never_replaced() {
        let dir = tempfile::tempdir().unwrap();
        let path = sensor_id_path(dir.path());
        let v7 = Uuid::now_v7().to_string();
        let upper = "3F6C2A1E-8B4D-4E7A-9C15-2D8E6F0A7B93".to_owned();
        let braced = "{3f6c2a1e-8b4d-4e7a-9c15-2d8e6f0a7b93}".to_owned();
        let simple = "3f6c2a1e8b4d4e7a9c152d8e6f0a7b93".to_owned();
        let two = "3f6c2a1e-8b4d-4e7a-9c15-2d8e6f0a7b93\n3f6c2a1e-8b4d-4e7a-9c15-2d8e6f0a7b94\n"
            .to_owned();
        let cases: [(&str, String, &str); 9] = [
            ("empty", String::new(), "empty"),
            ("newline only", "\n".into(), "empty"),
            ("truncated", "3f6c2a1e-8b4d-4e7a".into(), "36 characters"),
            ("garbage", "lab-sensor-01\n".into(), "36 characters"),
            ("uppercase", upper, "36 characters"),
            ("braced", braced, "36 characters"),
            ("simple", simple, "36 characters"),
            ("two ids", two, "36 characters"),
            ("version 7", v7, "version 4"),
        ];
        for (name, content, expect) in cases {
            std::fs::write(&path, &content).unwrap();
            for result in [
                load(dir.path()).map(|_| ()),
                load_or_create(dir.path()).map(|_| ()),
            ] {
                let msg = format!("{:#}", result.unwrap_err());
                assert!(msg.contains("corrupt"), "{name}: {msg}");
                assert!(msg.contains(expect), "{name}: {msg}");
            }
            assert_eq!(std::fs::read_to_string(&path).unwrap(), content, "{name}");
        }
        std::fs::write(&path, "0".repeat(1000)).unwrap();
        assert!(load_or_create(dir.path()).is_err());
        std::fs::remove_file(&path).unwrap();
        std::fs::create_dir(&path).unwrap();
        let msg = format!("{:#}", load_or_create(dir.path()).unwrap_err());
        assert!(msg.contains("not a regular file"), "{msg}");
    }

    #[test]
    fn state_dir_must_be_a_directory() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("f");
        std::fs::write(&file, "x").unwrap();
        assert!(load_or_create(&file).is_err());
    }

    #[test]
    fn concurrent_first_start_agrees_on_one_identity() {
        let dir = tempfile::tempdir().unwrap();
        let state = dir.path().join("state");
        let barrier = std::sync::Barrier::new(8);
        let results: Vec<SensorIdentity> = std::thread::scope(|s| {
            let handles: Vec<_> = (0..8)
                .map(|_| {
                    s.spawn(|| {
                        barrier.wait();
                        load_or_create(&state).unwrap()
                    })
                })
                .collect();
            handles.into_iter().map(|h| h.join().unwrap()).collect()
        });
        let id = results[0].sensor_id;
        assert!(results.iter().all(|r| r.sensor_id == id));
        assert_eq!(results.iter().filter(|r| r.created).count(), 1);
        assert_eq!(load(&state).unwrap(), Some(id));
        assert_eq!(
            std::fs::read_dir(&state).unwrap().count(),
            1,
            "temporary files left"
        );
    }

    #[cfg(unix)]
    #[test]
    fn owner_only_permissions_and_refuses_files_others_can_write() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let state = dir.path().join("state");
        load_or_create(&state).unwrap();
        let mode = |p: &Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
        let path = sensor_id_path(&state);
        assert_eq!(mode(&path), 0o600);
        assert_eq!(mode(&state), 0o700);
        for bad in [0o620, 0o602, 0o666] {
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(bad)).unwrap();
            let msg = format!("{:#}", load_or_create(&state).unwrap_err());
            assert!(msg.contains("chmod go-w"), "{bad:o}: {msg}");
        }
        // Readable by others is allowed: the identity is not secret.
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
        load_or_create(&state).unwrap();
        std::fs::set_permissions(&state, std::fs::Permissions::from_mode(0o777)).unwrap();
        let msg = format!("{:#}", load_or_create(&state).unwrap_err());
        assert!(msg.contains("chmod go-w"), "{msg}");
        std::fs::set_permissions(&state, std::fs::Permissions::from_mode(0o700)).unwrap();
    }

    #[test]
    fn names_are_validated() {
        for ok in [
            "lab-sensor-01",
            "Lab sensor 1 (rack 3/U12) #2",
            "a",
            &"x".repeat(64),
        ] {
            validate_name(ok).unwrap_or_else(|e| panic!("{ok:?}: {e}"));
        }
        for bad in [
            "",
            " lead",
            "trail ",
            &"x".repeat(65),
            "tab\there",
            "new\nline",
            "<script>",
            "caf\u{e9}",
            "rtl\u{202e}x",
            "quote\"",
        ] {
            let msg = format!("{:#}", validate_name(bad).unwrap_err());
            assert!(msg.contains("sensor.name"), "{bad:?}: {msg}");
        }
    }
}
