//! The shipper refuses a TLS client key that other users can read or change. Unix only: other platforms have no
//! mode bits (restrict the file's ACL; docs/DEPLOYMENT.md).
#![cfg(unix)]
#![allow(clippy::unwrap_used)]

use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::process::{Command, Output};

mod common;
use common::Pki;

fn toml_path(p: &Path) -> String {
    format!("'{}'", p.display())
}

fn check_config(pki: &Pki, work: &Path) -> Output {
    let config = work.join("chimera-ship.toml");
    std::fs::write(
        &config,
        format!(
            "[ship]\nenabled = true\nspool_dir = {}\nstate_dir = {}\nsensor_state_dir = {}\n\
             [siem]\nhost = \"127.0.0.1\"\nserver_name = \"{}\"\nca_file = {}\nclient_cert_file = {}\n\
             client_key_file = {}\n",
            toml_path(&work.join("spool")),
            toml_path(&work.join("state")),
            toml_path(&pki.sensor_state_dir),
            common::SERVER_NAME,
            toml_path(&pki.ca_file),
            toml_path(&pki.client_cert_file),
            toml_path(&pki.client_key_file),
        ),
    )
    .unwrap();
    Command::new(env!("CARGO_BIN_EXE_chimera-ship"))
        .args(["check-config", "--config"])
        .arg(&config)
        .output()
        .unwrap()
}

fn set_mode(path: &Path, mode: u32) {
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
}

#[test]
fn a_client_key_with_group_or_other_bits_is_refused() {
    let pki = Pki::generate();
    let work = tempfile::tempdir().unwrap();

    for mode in [0o600, 0o400] {
        set_mode(&pki.client_key_file, mode);
        let out = check_config(&pki, work.path());
        assert!(
            out.status.success(),
            "mode {mode:o}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }
    for mode in [0o640, 0o604, 0o660, 0o644, 0o700 | 0o010, 0o602] {
        set_mode(&pki.client_key_file, mode);
        let out = check_config(&pki, work.path());
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(!out.status.success(), "mode {mode:o} was accepted");
        assert!(stderr.contains("chmod 600"), "mode {mode:o}: {stderr}");
        assert!(
            stderr.contains(&format!("{mode:04o}")),
            "mode {mode:o}: {stderr}"
        );
        // The message names the file and the fix, never the key.
        assert!(!stderr.contains("PRIVATE KEY"), "{stderr}");
    }
}
