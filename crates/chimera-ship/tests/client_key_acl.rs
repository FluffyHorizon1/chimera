//! On Windows the shipper refuses a TLS client key whose access control list grants anyone besides the running account,
//! `SYSTEM` and `Administrators` (the Unix counterpart is `client_key_mode.rs`).
#![cfg(windows)]
#![allow(clippy::unwrap_used)]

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

#[test]
fn a_client_key_open_to_other_accounts_is_refused() {
    let pki = Pki::generate();
    let work = tempfile::tempdir().unwrap();

    let out = check_config(&pki, work.path());
    assert!(
        out.status.success(),
        "restricted key: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    for (trustee, name) in [("*S-1-5-32-545:R", "Users"), ("*S-1-1-0:R", "Everyone")] {
        let status = Command::new("icacls")
            .arg(&pki.client_key_file)
            .args(["/grant", trustee, "/Q"])
            .status()
            .unwrap();
        assert!(status.success());
        let out = check_config(&pki, work.path());
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(!out.status.success(), "{name} read access was accepted");
        assert!(stderr.contains("other accounts"), "{name}: {stderr}");
        assert!(stderr.contains(name), "{name}: {stderr}");
        assert!(!stderr.contains("PRIVATE KEY"), "{stderr}");
        chimera_event::fs_perm::restrict_file(&pki.client_key_file).unwrap();
        let out = check_config(&pki, work.path());
        assert!(
            out.status.success(),
            "after restoring: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }
}
