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

/// #80 on Windows: a capture key file whose access control list grants anyone besides the running account, `SYSTEM`
/// and `Administrators` is refused, as a key readable by group or others is on Unix; `gen-key` restricts what it
/// creates.
#[cfg(windows)]
#[test]
fn windows_capture_key_acl_is_checked() {
    use chimera_event::fs_perm::{self, windows};
    use chimera_sensor::key;
    const KEY_ID: &str = "test-only-acl";
    let sid = windows::current_user_sid().unwrap();
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("capture.key");

    // A generated key is restricted and accepted.
    key::generate_key_file(&path).unwrap();
    let sddl = windows::sddl(&path).unwrap();
    assert!(fs_perm::sddl_grants_only_owner(&sddl, &sid), "{sddl}");
    key::load_key_file(&path, KEY_ID).unwrap();

    // Granting Users read access (and Everyone, separately) is refused, naming who and the fix.
    for (trustee, name) in [("*S-1-5-32-545:R", "Users"), ("*S-1-1-0:R", "Everyone")] {
        let status = std::process::Command::new("icacls")
            .arg(&path)
            .args(["/grant", trustee, "/Q"])
            .status()
            .unwrap();
        assert!(status.success());
        let msg = format!("{:#}", key::load_key_file(&path, KEY_ID).unwrap_err());
        assert!(msg.contains("other accounts"), "{msg}");
        assert!(msg.contains(name), "{msg}");
        assert!(msg.contains("icacls"), "{msg}");
        fs_perm::restrict_file(&path).unwrap();
        key::load_key_file(&path, KEY_ID).unwrap();
    }

    // A key that only inherits a wider list from its folder is refused too.
    let wide = dir.path().join("wide");
    std::fs::create_dir(&wide).unwrap();
    let status = std::process::Command::new("icacls")
        .arg(&wide)
        .args(["/grant", "*S-1-1-0:(OI)(CI)R", "/Q"])
        .status()
        .unwrap();
    assert!(status.success());
    let inherited = wide.join("capture.key");
    std::fs::write(&inherited, std::fs::read(&path).unwrap()).unwrap();
    let msg = format!("{:#}", key::load_key_file(&inherited, KEY_ID).unwrap_err());
    assert!(msg.contains("Everyone"), "{msg}");
    fs_perm::restrict_file(&inherited).unwrap();
    key::load_key_file(&inherited, KEY_ID).unwrap();
}

/// `gen-key` on Windows: the key file is private from the moment it exists, even in a folder that grants others read
/// access, its list is explicit and protected (not inherited from the folder), no staging directory is left behind,
/// and an existing file is never replaced.
#[cfg(windows)]
#[test]
fn windows_generated_key_is_private_from_creation() {
    use chimera_event::fs_perm::{self, windows};
    use chimera_sensor::key;
    let sid = windows::current_user_sid().unwrap();
    let root = tempfile::tempdir().unwrap();
    let wide = root.path().join("wide");
    std::fs::create_dir(&wide).unwrap();
    let status = std::process::Command::new("icacls")
        .arg(&wide)
        .args([
            "/grant",
            "*S-1-1-0:(OI)(CI)R",
            "*S-1-5-32-545:(OI)(CI)R",
            "/Q",
        ])
        .status()
        .unwrap();
    assert!(status.success());

    let path = wide.join("capture.key");
    key::generate_key_file(&path).unwrap();
    let sddl = windows::sddl(&path).unwrap();
    assert!(fs_perm::sddl_is_owner_only(&sddl, &sid), "{sddl}");
    key::load_key_file(&path, "test-only-gen").unwrap();
    let names: Vec<_> = std::fs::read_dir(&wide)
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    assert_eq!(names, ["capture.key"], "staging directory left behind");

    // Never replaced; nothing left behind either.
    let before = std::fs::read(&path).unwrap();
    assert!(key::generate_key_file(&path).is_err());
    assert_eq!(std::fs::read(&path).unwrap(), before);
    assert_eq!(std::fs::read_dir(&wide).unwrap().count(), 1);
}

/// The signing key and the SSH host key are checked on Windows like the capture and TLS client keys: a list that
/// grants anyone besides the running account, `SYSTEM` and `Administrators` is refused, naming who.
#[cfg(windows)]
#[test]
fn windows_signing_and_ssh_host_key_acls_are_checked() {
    use chimera_event::fs_perm;
    use chimera_sensor::ssh_host_key;
    let root = tempfile::tempdir().unwrap();
    let state = root.path().join("state");
    let id = identity::load_or_create(&state).unwrap();
    signing::load_or_create(&state, id.sensor_id).unwrap();
    ssh_host_key::load_or_create(&state).unwrap();

    let grant = |path: &std::path::Path, trustee: &str| {
        let status = std::process::Command::new("icacls")
            .arg(path)
            .args(["/grant", trustee, "/Q"])
            .status()
            .unwrap();
        assert!(status.success());
    };

    let key = signing::key_path(&state);
    for (trustee, name) in [("*S-1-5-32-545:R", "Users"), ("*S-1-1-0:R", "Everyone")] {
        grant(&key, trustee);
        let msg = format!(
            "{:#}",
            signing::load(&state, id.sensor_id).err().expect("refused")
        );
        assert!(msg.contains("other accounts"), "{msg}");
        assert!(msg.contains(name), "{msg}");
        fs_perm::restrict_file(&key).unwrap();
        signing::load(&state, id.sensor_id).unwrap().unwrap();
    }

    let host = ssh_host_key::path(&state);
    grant(&host, "*S-1-5-32-545:R");
    let msg = format!(
        "{:#}",
        ssh_host_key::load_or_create(&state).err().expect("refused")
    );
    assert!(msg.contains("other accounts"), "{msg}");
    assert!(msg.contains("Users"), "{msg}");
    fs_perm::restrict_file(&host).unwrap();
    let (_, created) = ssh_host_key::load_or_create(&state).unwrap();
    assert!(!created);
}
