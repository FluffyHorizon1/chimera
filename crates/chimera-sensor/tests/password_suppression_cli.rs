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

/// Checks `v` against the committed `schemas/chimera.password-suppression.v1.schema.json`, and the rules the
/// schema cannot express (`count` equals the number of values; values sorted).
fn assert_valid(v: &serde_json::Value) {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../schemas/chimera.password-suppression.v1.schema.json");
    let schema: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    let id = schema["$id"].as_str().unwrap().to_owned();
    let mut schemas = boon::Schemas::new();
    let mut compiler = boon::Compiler::new();
    compiler.enable_format_assertions();
    compiler.add_resource(&id, schema).unwrap();
    let index = compiler.compile(&id, &mut schemas).unwrap();
    if let Err(e) = schemas.validate(v, index) {
        panic!("suppression list fails the schema: {e}");
    }
    let values = v["hmac_sha256"].as_array().unwrap();
    assert_eq!(v["count"].as_u64().unwrap(), values.len() as u64);
    assert!(
        values
            .windows(2)
            .all(|w| w[0].as_str().unwrap() < w[1].as_str().unwrap())
    );
}

/// A configuration with a freshly generated capture key; returns (config path, key bytes).
fn keyed_setup(dir: &Path) -> (std::path::PathBuf, Vec<u8>) {
    let key_file = dir.join("capture.key");
    assert!(
        sensor(&["gen-key", "--out", key_file.to_str().unwrap()])
            .status
            .success()
    );
    let config = dir.join("chimera.toml");
    std::fs::write(
        &config,
        config_text(
            &dir.join("state"),
            &format!(
                "password = \"hmac_sha256\"\nkey_file = {:?}\nkey_id = \"test-only-k1\"",
                key_file.display().to_string()
            ),
        ),
    )
    .unwrap();
    let key = hex_decode(&std::fs::read_to_string(&key_file).unwrap());
    (config, key)
}

#[test]
fn the_schema_rejects_unknown_members_and_bad_values() {
    let good = serde_json::json!({
        "format": "chimera.password-suppression/1",
        "tenant": "client-01",
        "key_id": "test-only-k1",
        "generated_at": "2026-12-03T00:00:00.000Z",
        "count": 1,
        "hmac_sha256": ["0".repeat(64)],
    });
    assert_valid(&good);
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../schemas/chimera.password-suppression.v1.schema.json");
    let schema: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    let id = schema["$id"].as_str().unwrap().to_owned();
    let mut schemas = boon::Schemas::new();
    let mut compiler = boon::Compiler::new();
    compiler.enable_format_assertions();
    compiler.add_resource(&id, schema).unwrap();
    let index = compiler.compile(&id, &mut schemas).unwrap();
    let bad: [(&str, serde_json::Value); 7] = [
        ("x_extra", serde_json::json!(true)),
        (
            "format",
            serde_json::json!("chimera.password-suppression/2"),
        ),
        ("key_id", serde_json::json!("has space")),
        (
            "generated_at",
            serde_json::json!("2026-12-03T00:00:00+01:00"),
        ),
        ("hmac_sha256", serde_json::json!(["A".repeat(64)])),
        ("hmac_sha256", serde_json::json!(["0".repeat(63)])),
        ("count", serde_json::json!(100_001)),
    ];
    for (member, value) in bad {
        let mut v = good.clone();
        v[member] = value;
        assert!(schemas.validate(&v, index).is_err(), "{member}");
    }
    let mut v = good.clone();
    v.as_object_mut().unwrap().remove("count");
    assert!(schemas.validate(&v, index).is_err());
}

#[test]
fn a_bom_is_removed_and_reported() {
    let dir = tempfile::tempdir().unwrap();
    let (config, key) = keyed_setup(dir.path());
    let list = dir.path().join("common.txt");
    std::fs::write(&list, b"\xEF\xBB\xBFSynthetic-Pass-1\r\n").unwrap();
    let run = sensor(&[
        "hmac-passwords",
        "--config",
        config.to_str().unwrap(),
        "--input",
        list.to_str().unwrap(),
    ]);
    let stderr = String::from_utf8_lossy(&run.stderr).into_owned();
    assert!(run.status.success(), "{stderr}");
    assert!(
        stderr.contains("line endings removed: 0 LF, 1 CRLF; leading UTF-8 BOM removed: yes"),
        "{stderr}"
    );
    let v: serde_json::Value = serde_json::from_slice(&run.stdout).unwrap();
    assert_valid(&v);
    assert_eq!(
        v["hmac_sha256"],
        serde_json::json!([chimera_sensor::capture::hmac_sha256_hex(
            &key,
            b"Synthetic-Pass-1"
        )])
    );
}

#[test]
fn too_many_values_is_an_error_and_writes_nothing() {
    let dir = tempfile::tempdir().unwrap();
    let (config, _) = keyed_setup(dir.path());
    let list = dir.path().join("common.txt");
    let text: String = (0..=chimera_sensor::suppression::MAX_VALUES)
        .map(|i| format!("{i}\n"))
        .collect();
    std::fs::write(&list, text).unwrap();
    let out = dir.path().join("suppression.json");
    let run = sensor(&[
        "hmac-passwords",
        "--config",
        config.to_str().unwrap(),
        "--input",
        list.to_str().unwrap(),
        "--out",
        out.to_str().unwrap(),
    ]);
    assert!(!run.status.success());
    assert!(String::from_utf8_lossy(&run.stderr).contains("100000"));
    assert!(!out.exists());
    assert!(run.stdout.is_empty());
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
        stderr.contains("hashed 3 passwords into 2 distinct values"),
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
    assert_eq!(v["count"], 2);
    let generated_at = v["generated_at"].as_str().unwrap();
    assert!(generated_at.ends_with('Z'), "{generated_at}");
    assert!(chimera_event::timestamp::parse_rfc3339(generated_at).is_ok());
    assert_valid(&v);
    assert!(
        stderr.contains("line endings removed: 3 LF, 1 CRLF; leading UTF-8 BOM removed: no"),
        "{stderr}"
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&out).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "{mode:o}");
    }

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
