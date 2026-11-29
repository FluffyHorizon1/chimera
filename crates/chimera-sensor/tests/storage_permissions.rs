//! State directory permissions on every supported platform (#80; the spool is covered in `src/spool.rs`, #21).
//!
//! - Unix: a new state directory is `0700`, `sensor-id` and `signing-key` are `0600`; an existing directory or
//!   `sensor-id` that other users can read is made owner-only again at start-up; one that other users can write is
//!   refused.
//! - Windows: the state directory gets a protected access control list granting only the sensor's account,
//!   `SYSTEM` and `Administrators`, which `sensor-id` and `signing-key` inherit, including when the directory already
//!   existed with a wider list.
#![allow(clippy::unwrap_used)]

use chimera_sensor::{identity, signing};

#[cfg(unix)]
#[test]
fn unix_state_directory_and_files_are_owner_only() {
    use std::os::unix::fs::PermissionsExt;
    use std::path::Path;
    let mode = |p: &Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
    let root = tempfile::tempdir().unwrap();
    let state = root.path().join("state");
    let id = identity::load_or_create(&state).unwrap();
    signing::load_or_create(&state, id.sensor_id).unwrap();
    let sensor_id = identity::sensor_id_path(&state);
    let key = signing::key_path(&state);
    assert_eq!(
        (mode(&state), mode(&sensor_id), mode(&key)),
        (0o700, 0o600, 0o600)
    );

    // Opened up by hand (or left shared): made owner-only again at start-up.
    std::fs::set_permissions(&state, std::fs::Permissions::from_mode(0o755)).unwrap();
    std::fs::set_permissions(&sensor_id, std::fs::Permissions::from_mode(0o644)).unwrap();
    identity::load_or_create(&state).unwrap();
    identity::enforce_owner_only(&state).unwrap();
    assert_eq!((mode(&state), mode(&sensor_id)), (0o700, 0o600));

    // Shared with the group, then back.
    identity::share_with_group(&state).unwrap();
    assert_eq!((mode(&state), mode(&sensor_id)), (0o750, 0o640));
    identity::enforce_owner_only(&state).unwrap();
    assert_eq!((mode(&state), mode(&sensor_id)), (0o700, 0o600));

    // Writable by others: refused, never repaired.
    std::fs::set_permissions(&state, std::fs::Permissions::from_mode(0o777)).unwrap();
    assert!(identity::load_or_create(&state).is_err());
    std::fs::set_permissions(&state, std::fs::Permissions::from_mode(0o700)).unwrap();
}

#[cfg(windows)]
#[test]
fn windows_state_directory_gets_an_owner_only_acl() {
    use chimera_event::fs_perm::{self, windows};
    let sid = windows::current_user_sid().unwrap();
    let root = tempfile::tempdir().unwrap();

    // A new state directory.
    let state = root.path().join("state");
    let id = identity::load_or_create(&state).unwrap();
    signing::load_or_create(&state, id.sensor_id).unwrap();
    let dir_sddl = windows::sddl(&state).unwrap();
    assert!(fs_perm::sddl_is_owner_only(&dir_sddl, &sid), "{dir_sddl}");
    for file in [identity::sensor_id_path(&state), signing::key_path(&state)] {
        let sddl = windows::sddl(&file).unwrap();
        assert!(
            fs_perm::sddl_grants_only_owner(&sddl, &sid),
            "{}: {sddl}",
            file.display()
        );
    }

    // An existing directory that grants Everyone read access (inherited by its files) is restricted at start-up.
    let status = std::process::Command::new("icacls")
        .arg(&state)
        .args(["/grant", "*S-1-1-0:(OI)(CI)R", "/T", "/Q"])
        .status()
        .unwrap();
    assert!(status.success());
    let opened = windows::sddl(&identity::sensor_id_path(&state)).unwrap();
    assert!(!fs_perm::sddl_grants_only_owner(&opened, &sid), "{opened}");
    identity::enforce_owner_only(&state).unwrap();
    let dir_sddl = windows::sddl(&state).unwrap();
    assert!(fs_perm::sddl_is_owner_only(&dir_sddl, &sid), "{dir_sddl}");
    for file in [identity::sensor_id_path(&state), signing::key_path(&state)] {
        let sddl = windows::sddl(&file).unwrap();
        assert!(
            fs_perm::sddl_grants_only_owner(&sddl, &sid),
            "{}: {sddl}",
            file.display()
        );
    }
}
