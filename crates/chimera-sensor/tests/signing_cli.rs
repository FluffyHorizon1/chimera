//! Event signing (#57) end to end through the `chimera-sensor` binary: the enrolment record, two-step key rotation,
//! `check-config` reporting, `verify` on spool files, and that private key material is never printed.

#![allow(clippy::unwrap_used)]

use std::path::Path;
use std::process::{Command, Output};

use chimera_event::signing::{decode_public_key, key_id_for};
use chimera_sensor::{identity, signing};
use serde_json::Value;

fn config_text(state_dir: &Path, environment: &str) -> String {
    format!(
        "[sensor]\nname = \"Lab sensor 1\"\nstate_dir = {:?}\ndeployment_id = \"scs-lab\"\ntenant = \"client-01\"\n\
         environment = \"{environment}\"\n[capture]\npassword = \"none\"\n[telnet]\n",
        state_dir.display().to_string()
    )
}

fn sensor(args: &[&str], config: &Path) -> Output {
    Command::new(env!("CARGO_BIN_EXE_chimera-sensor"))
        .args(args)
        .arg("--config")
        .arg(config)
        .output()
        .unwrap()
}

fn ok(out: &Output) -> String {
    assert!(
        out.status.success(),
        "exit {:?}: {}",
        out.status,
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8(out.stdout.clone()).unwrap()
}

fn records(stdout: &str) -> Vec<Value> {
    stdout
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect()
}

fn seed_of(path: &Path) -> String {
    std::fs::read_to_string(path)
        .unwrap()
        .lines()
        .nth(2)
        .unwrap()
        .strip_prefix("ed25519_seed=")
        .unwrap()
        .to_owned()
}

#[test]
fn enrolment_record_rotation_and_verify() {
    let dir = tempfile::tempdir().unwrap();
    let state = dir.path().join("state");
    let config = dir.path().join("chimera.toml");
    std::fs::write(&config, config_text(&state, "production")).unwrap();

    // check-config accepts production now and creates nothing.
    let checked = ok(&sensor(&["check-config"], &config));
    assert!(checked.contains("configuration OK"), "{checked}");
    assert!(!state.exists());

    // First `show` creates the identity and the key and prints one enrolment record.
    let first = sensor(&["signing-key", "show"], &config);
    let shown = records(&ok(&first));
    assert!(String::from_utf8_lossy(&first.stderr).contains("generated a new signing key"));
    assert_eq!(shown.len(), 1);
    let active = &shown[0];
    let sensor_id = identity::load(&state).unwrap().unwrap();
    assert_eq!(active["sensor_id"], sensor_id.to_string());
    assert_eq!(
        active["device_id"],
        chimera_event::identity::siem_device_id(&sensor_id)
    );
    assert_eq!(active["tenant"], "client-01");
    assert_eq!(active["alg"], "ed25519");
    assert_eq!(active["status"], "active");
    let public = decode_public_key(active["public_key"].as_str().unwrap()).unwrap();
    assert_eq!(active["key_id"], key_id_for(&public));
    let keys: Vec<&str> = active
        .as_object()
        .unwrap()
        .keys()
        .map(String::as_str)
        .collect();
    assert_eq!(
        keys,
        [
            "alg",
            "device_id",
            "key_id",
            "public_key",
            "sensor_id",
            "status",
            "tenant"
        ]
    );
    let seed = seed_of(&signing::key_path(&state));
    assert!(!String::from_utf8_lossy(&first.stdout).contains(&seed[..16]));
    assert!(!String::from_utf8_lossy(&first.stderr).contains(&seed[..16]));

    // Stable across runs.
    assert_eq!(
        records(&ok(&sensor(&["signing-key", "show"], &config)))[0],
        *active
    );
    let checked = ok(&sensor(&["check-config"], &config));
    assert!(
        checked.contains(&format!(
            "signing key: {}",
            active["key_id"].as_str().unwrap()
        )),
        "{checked}"
    );
    assert!(
        checked.contains(&format!("SIEM device_id: {}", active["device_id"])),
        "{checked}"
    );

    // Events signed with the active key verify with `verify` (own key and explicit public key).
    let signer = signing::load(&state, sensor_id).unwrap().unwrap();
    let event = chimera_event::Event::new(
        "client-01".into(),
        chimera_event::SensorInfo {
            sensor_id: sensor_id.to_string(),
            display_name: Some("Lab sensor 1".into()),
            deployment_id: "scs-lab".into(),
            environment: chimera_event::Environment::Production,
            decoy: "telnet".into(),
            profile: "busybox".into(),
            software: "test".into(),
        },
        uuid::Uuid::now_v7(),
        0,
        chimera_event::Endpoint::from("203.0.113.9:4444".parse::<std::net::SocketAddr>().unwrap()),
        chimera_event::Endpoint::from("192.0.2.1:23".parse::<std::net::SocketAddr>().unwrap()),
        chimera_event::EventBody::SessionStart(chimera_event::SessionStart {
            transport: chimera_event::Transport::Tcp,
        }),
    )
    .unwrap();
    let old_line = String::from_utf8(signer.sign_line(&event).unwrap()).unwrap();
    let spool = dir.path().join("events-2026-11-29.jsonl");
    std::fs::write(&spool, format!("{old_line}\n")).unwrap();
    let spool_arg = spool.to_str().unwrap();
    assert!(ok(&sensor(&["verify", spool_arg], &config)).contains("1 verified, 0 failed"));
    let pk = active["public_key"].as_str().unwrap();
    assert!(
        ok(&sensor(&["verify", "--public-key", pk, spool_arg], &config))
            .contains("1 verified, 0 failed")
    );
    let tampered = dir.path().join("events-2026-11-30.jsonl");
    std::fs::write(
        &tampered,
        format!("{}\n", old_line.replace("\"seq\":0", "\"seq\":1")),
    )
    .unwrap();
    let out = sensor(&["verify", tampered.to_str().unwrap()], &config);
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stdout).contains("0 verified, 1 failed"));

    // Rotation step 1: a pending key with a different key_id; the active key is unchanged.
    let rotated = records(&ok(&sensor(&["signing-key", "rotate"], &config)));
    let pending = &rotated[0];
    assert_eq!(pending["status"], "pending");
    assert_eq!(pending["sensor_id"], active["sensor_id"]);
    assert_ne!(pending["key_id"], active["key_id"]);
    let both = records(&ok(&sensor(&["signing-key", "show"], &config)));
    assert_eq!(both, [active.clone(), pending.clone()]);
    assert!(ok(&sensor(&["check-config"], &config)).contains("pending signing key"));

    // Step 2: activate. The old key_id is reported for retirement; the pending key is now the active one.
    let activated = records(&ok(&sensor(&["signing-key", "activate"], &config)));
    assert_eq!(activated[0]["key_id"], pending["key_id"]);
    assert_eq!(activated[0]["status"], "active");
    assert_eq!(activated[0]["retires_key_id"], active["key_id"]);
    let now = records(&ok(&sensor(&["signing-key", "show"], &config)));
    assert_eq!(now.len(), 1);
    assert_eq!(now[0]["key_id"], pending["key_id"]);
    assert!(
        !sensor(&["signing-key", "activate"], &config)
            .status
            .success()
    );

    // Events signed before the rotation still verify with the retired public key, not with the new one.
    assert!(
        ok(&sensor(&["verify", "--public-key", pk, spool_arg], &config))
            .contains("1 verified, 0 failed")
    );
    assert!(!sensor(&["verify", spool_arg], &config).status.success());
}

#[test]
fn a_key_file_from_another_sensor_stops_the_sensor() {
    let dir = tempfile::tempdir().unwrap();
    let (a, b) = (dir.path().join("a"), dir.path().join("b"));
    let (ca, cb) = (dir.path().join("a.toml"), dir.path().join("b.toml"));
    std::fs::write(&ca, config_text(&a, "lab")).unwrap();
    std::fs::write(&cb, config_text(&b, "lab")).unwrap();
    ok(&sensor(&["signing-key", "show"], &ca));
    ok(&sensor(&["sensor-id"], &cb));
    let copied = std::fs::read(signing::key_path(&a)).unwrap();
    std::fs::write(signing::key_path(&b), &copied).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(
            signing::key_path(&b),
            std::fs::Permissions::from_mode(0o600),
        )
        .unwrap();
    }
    for args in [
        &["signing-key", "show"][..],
        &["check-config"],
        &["run", "--allow-root"],
    ] {
        let out = sensor(args, &cb);
        assert!(!out.status.success(), "{args:?} must fail");
        let err = String::from_utf8_lossy(&out.stderr);
        assert!(err.contains("belongs to sensor_id"), "{args:?}: {err}");
    }
    assert_eq!(std::fs::read(signing::key_path(&b)).unwrap(), copied);
}

/// `signing-key hex` prints the active public key as 64 lowercase hex characters, matching the enrolment record,
/// and never prints the private seed.
#[test]
fn signing_key_hex_prints_the_siem_form() {
    let dir = tempfile::tempdir().unwrap();
    let state = dir.path().join("state");
    let config = dir.path().join("chimera.toml");
    std::fs::write(&config, config_text(&state, "lab")).unwrap();

    let shown = records(&ok(&sensor(&["signing-key", "show"], &config)));
    let enrolled = decode_public_key(shown[0]["public_key"].as_str().unwrap()).unwrap();
    let expected = chimera_event::signing::encode_public_key_hex(&enrolled);

    let out = sensor(&["signing-key", "hex"], &config);
    let hex = ok(&out);
    assert_eq!(hex, format!("{expected}\n"));
    let seed = seed_of(&signing::key_path(&state));
    assert!(!hex.contains(&seed), "the private seed was printed");
    assert!(!String::from_utf8_lossy(&out.stderr).contains(&seed));
}

/// A base64url public key can start with `-` (1 in 64 keys); the CLI must take it as the value, not as a flag.
#[test]
fn verify_accepts_a_public_key_starting_with_a_hyphen() {
    let dir = tempfile::tempdir().unwrap();
    let spool = dir.path().join("events-2026-11-29.jsonl");
    std::fs::write(&spool, "").unwrap();
    let key = format!("-{}", "A".repeat(42));
    let out = sensor(
        &["verify", "--public-key", &key, spool.to_str().unwrap()],
        &dir.path().join("missing.toml"),
    );
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(!stderr.contains("unexpected argument"), "{stderr}");
}
