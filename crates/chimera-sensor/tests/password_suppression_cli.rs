//! `chimera-sensor hmac-passwords` (#125) through the binary: the suppression list matches the capture key, never
//! contains the passwords, never overwrites a file, and needs the keyed-hash capture mode.

#![allow(clippy::unwrap_used)]

use std::path::Path;
use std::process::{Command, Output};

fn sensor(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_chimera-sensor"))
        .args(args)
        .output()
        .unwrap()
}

fn config_text(state_dir: &Path, capture: &str) -> String {
    format!(
        "[sensor]\nname = \"Lab sensor 1\"\nstate_dir = {:?}\ndeployment_id = \"scs-lab\"\ntenant = \"client-01\"\n\
         environment = \"lab\"\n[capture]\n{capture}\n[telnet]\n",
        state_dir.display().to_string()
    )
}

fn hex_decode(s: &str) -> Vec<u8> {
    let s = s.trim();
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

#[test]
fn writes_keyed_values_only() {
    let dir = tempfile::tempdir().unwrap();
    let key_file = dir.path().join("capture.key");
    let gen_key = sensor(&["gen-key", "--out", key_file.to_str().unwrap()]);
    assert!(gen_key.status.success());
    let config = dir.path().join("chimera.toml");
    std::fs::write(
        &config,
        config_text(
            &dir.path().join("state"),
            &format!(
                "password = \"hmac_sha256\"\nkey_file = {:?}\nkey_id = \"test-only-k1\"",
                key_file.display().to_string()
            ),
        ),
    )
    .unwrap();
    let list = dir.path().join("common.txt");
    std::fs::write(
        &list,
        "Synthetic-Pass-1\nSynthetic-Pass-2\r\nSynthetic-Pass-1\n\n",
    )
    .unwrap();
    let out = dir.path().join("suppression.json");
    let args = [
        "hmac-passwords",
        "--config",
        config.to_str().unwrap(),
        "--input",
        list.to_str().unwrap(),
        "--out",
        out.to_str().unwrap(),
    ];
    let run = sensor(&args);
    let stderr = String::from_utf8_lossy(&run.stderr).into_owned();
    assert!(run.status.success(), "{stderr}");
    assert!(
        stderr.contains("hashed 3 passwords into 2 distinct values under key_id test-only-k1"),
        "{stderr}"
    );

    let written = std::fs::read_to_string(&out).unwrap();
    for text in [
        &written,
        &stderr,
        &String::from_utf8_lossy(&run.stdout).into_owned(),
    ] {
        assert!(!text.contains("Synthetic-Pass"), "a password was output");
    }
    let v: serde_json::Value = serde_json::from_str(&written).unwrap();
    assert_eq!(v["format"], "chimera.password-suppression/1");
    assert_eq!(v["tenant"], "client-01");
    assert_eq!(v["key_id"], "test-only-k1");
    let key = hex_decode(&std::fs::read_to_string(&key_file).unwrap());
    let mut expected: Vec<String> = ["Synthetic-Pass-1", "Synthetic-Pass-2"]
        .iter()
        .map(|p| chimera_sensor::capture::hmac_sha256_hex(&key, p.as_bytes()))
        .collect();
    expected.sort();
    assert_eq!(v["hmac_sha256"], serde_json::json!(expected));

    // Never overwrites an existing file.
    let again = sensor(&args);
    assert!(!again.status.success());
    assert_eq!(std::fs::read_to_string(&out).unwrap(), written);
}

#[test]
fn refuses_without_a_capture_key() {
    let dir = tempfile::tempdir().unwrap();
    let config = dir.path().join("chimera.toml");
    std::fs::write(
        &config,
        config_text(&dir.path().join("state"), "password = \"none\""),
    )
    .unwrap();
    let list = dir.path().join("common.txt");
    std::fs::write(&list, "Synthetic-Pass-1\n").unwrap();
    let run = sensor(&[
        "hmac-passwords",
        "--config",
        config.to_str().unwrap(),
        "--input",
        list.to_str().unwrap(),
    ]);
    assert!(!run.status.success());
    let stderr = String::from_utf8_lossy(&run.stderr);
    assert!(stderr.contains("hmac_sha256"), "{stderr}");
    assert!(!stderr.contains("Synthetic-Pass") && run.stdout.is_empty());
}
