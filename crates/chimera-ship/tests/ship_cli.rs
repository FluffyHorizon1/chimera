//! `chimera-ship check-config` and the sensor identity (#74).
#![allow(clippy::unwrap_used)]

use std::path::Path;
use std::process::{Command, Output};

const SENSOR_ID: &str = "3f6c2a1e-8b4d-4e7a-9c15-2d8e6f0a7b93";

fn check_config(config: &Path) -> Output {
    Command::new(env!("CARGO_BIN_EXE_chimera-ship"))
        .args(["check-config", "--config"])
        .arg(config)
        .output()
        .unwrap()
}

/// TOML literal string (no escapes, so Windows paths stay as they are).
fn lit(p: &Path) -> String {
    format!("'{}'", p.display())
}

#[test]
fn check_config_prints_the_derived_device_id_and_never_creates_the_identity() {
    let d = tempfile::tempdir().unwrap();
    let sensor_state = d.path().join("sensor-state");
    let config = d.path().join("chimera-ship.toml");
    std::fs::write(
        &config,
        format!("[ship]\nsensor_state_dir = {}\n", lit(&sensor_state)),
    )
    .unwrap();

    // Disabled and no identity yet: the configuration is fine, the identity is reported missing, nothing created.
    let out = check_config(&config);
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(out.status.success(), "{stdout}");
    assert!(
        stdout.contains("sensor identity: not available"),
        "{stdout}"
    );
    assert!(!sensor_state.exists());

    std::fs::create_dir(&sensor_state).unwrap();
    std::fs::write(sensor_state.join("sensor-id"), format!("{SENSOR_ID}\n")).unwrap();
    let out = check_config(&config);
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(out.status.success(), "{stdout}");
    let derived = chimera_event::identity::siem_device_id(&SENSOR_ID.parse().unwrap());
    assert!(
        stdout.contains(&format!("sensor_id: {SENSOR_ID}")),
        "{stdout}"
    );
    assert!(
        stdout.contains(&format!("SIEM device_id: {derived}")),
        "{stdout}"
    );
}

#[test]
fn enabled_check_config_fails_without_a_valid_identity() {
    let d = tempfile::tempdir().unwrap();
    let sensor_state = d.path().join("sensor-state");
    let config = d.path().join("chimera-ship.toml");
    let missing = d.path().join("missing.pem");
    std::fs::write(
        &config,
        format!(
            "[ship]\nenabled = true\nsensor_state_dir = {}\n[siem]\nhost = \"siem.example\"\nca_file = {m}\nclient_cert_file = {m}\nclient_key_file = {m}\n",
            lit(&sensor_state),
            m = lit(&missing)
        ),
    )
    .unwrap();
    let out = check_config(&config);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(!out.status.success());
    assert!(stderr.contains("does not exist"), "{stderr}");
    assert!(!sensor_state.exists());

    // A deprecated device_id that does not match is a migration error, before any TLS material is loaded.
    std::fs::create_dir(&sensor_state).unwrap();
    std::fs::write(sensor_state.join("sensor-id"), format!("{SENSOR_ID}\n")).unwrap();
    let text = std::fs::read_to_string(&config).unwrap();
    std::fs::write(
        &config,
        text.replace("enabled = true\n", "enabled = true\ndevice_id = 7001\n"),
    )
    .unwrap();
    let out = check_config(&config);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(!out.status.success());
    assert!(
        stderr.contains("ship.device_id = 7001 is deprecated"),
        "{stderr}"
    );
}
