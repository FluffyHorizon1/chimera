//! Sensor identity (#13) end to end: the `chimera-sensor` binary keeps one `sensor_id` across restarts, refuses a
//! corrupt identity file, and the decoys emit the persisted `sensor_id` and the configured display name in
//! schema-valid events.

#![allow(clippy::unwrap_used)]
// Test code plays the attacker's side and connects to the decoys (#18 forbids that in the sensor itself).
#![allow(clippy::disallowed_methods)]

use std::path::Path;
use std::process::{Command, Output};
use std::sync::Arc;
use std::time::Duration;

use chimera_event::{Event, EventBody};
use chimera_sensor::capture::PasswordPolicy;
use chimera_sensor::config::{Config, TelnetConfig};
use chimera_sensor::identity;
use chimera_sensor::sink::EventSink;
use chimera_sensor::telnet::TelnetDecoy;
use tokio::io::AsyncReadExt;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;
use tokio::time::timeout;
use uuid::Uuid;

mod common;
use common::Validator;

const T: Duration = Duration::from_secs(10);

/// A minimal configuration whose state directory is `state_dir`. `none` capture needs no key file.
fn config_text(state_dir: &Path) -> String {
    format!(
        "[sensor]\nname = \"Lab sensor 1\"\nstate_dir = {:?}\ndeployment_id = \"scs-lab\"\ntenant = \"scs\"\n\
         [capture]\npassword = \"none\"\n[telnet]\n",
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

fn stdout(out: &Output) -> String {
    assert!(
        out.status.success(),
        "exit {:?}: {}",
        out.status,
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8(out.stdout.clone()).unwrap()
}

#[test]
fn sensor_id_is_generated_once_and_stable_across_restarts() {
    let dir = tempfile::tempdir().unwrap();
    let state = dir.path().join("state");
    let config = dir.path().join("chimera.toml");
    std::fs::write(&config, config_text(&state)).unwrap();

    // check-config is read-only: it reports that no identity exists yet and creates nothing.
    let checked = stdout(&sensor(&["check-config"], &config));
    assert!(checked.contains("not generated yet"), "{checked}");
    assert!(!state.exists());

    let first = sensor(&["sensor-id"], &config);
    let id = stdout(&first).trim().to_owned();
    assert!(String::from_utf8_lossy(&first.stderr).contains("generated a new sensor identity"));
    let uuid = Uuid::parse_str(&id).unwrap();
    assert_eq!(uuid.get_version_num(), 4);
    assert_eq!(uuid.hyphenated().to_string(), id);

    // Every later start ("restart") sees the same identity and says nothing about generating one.
    for _ in 0..2 {
        let again = sensor(&["sensor-id"], &config);
        assert_eq!(stdout(&again).trim(), id);
        let stderr = String::from_utf8_lossy(&again.stderr);
        assert!(!stderr.contains("generated"), "{stderr}");
        // The SIEM device_id derived from it (#74), on stderr so stdout stays the bare sensor_id.
        assert_eq!(
            stderr.lines().next().unwrap_or_default(),
            format!(
                "SIEM device_id: {} (derived from sensor_id; enrol the sensor under it)",
                chimera_event::identity::siem_device_id(&uuid)
            )
        );
    }
    let checked = stdout(&sensor(&["check-config"], &config));
    assert!(checked.contains(&format!("sensor_id: {id}")), "{checked}");
    assert!(
        checked.contains(&format!(
            "SIEM device_id: {}",
            chimera_event::identity::siem_device_id(&uuid)
        )),
        "{checked}"
    );
    assert_eq!(identity::load(&state).unwrap(), Some(uuid));
}

#[test]
fn corrupt_identity_stops_the_sensor_and_is_kept() {
    let dir = tempfile::tempdir().unwrap();
    let state = dir.path().join("state");
    let config = dir.path().join("chimera.toml");
    std::fs::write(&config, config_text(&state)).unwrap();
    std::fs::create_dir(&state).unwrap();
    let path = identity::sensor_id_path(&state);
    std::fs::write(&path, "not-a-uuid\n").unwrap();
    for args in [
        &["sensor-id"][..],
        &["check-config"],
        &["run", "--allow-root"],
    ] {
        let out = sensor(args, &config);
        assert!(!out.status.success(), "{args:?} must fail");
        let err = String::from_utf8_lossy(&out.stderr);
        assert!(err.contains("corrupt"), "{args:?}: {err}");
    }
    assert_eq!(std::fs::read_to_string(&path).unwrap(), "not-a-uuid\n");
}

#[test]
fn old_configs_with_sensor_id_fail_with_a_migration_hint() {
    let dir = tempfile::tempdir().unwrap();
    let config = dir.path().join("chimera.toml");
    let text = config_text(&dir.path().join("state"))
        .replace("[sensor]\n", "[sensor]\nsensor_id = \"lab-sensor-01\"\n");
    std::fs::write(&config, text).unwrap();
    let out = sensor(&["sensor-id"], &config);
    assert!(!out.status.success());
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(err.contains("sensor.sensor_id is no longer set"), "{err}");
    assert!(!dir.path().join("state").exists());
}

#[tokio::test]
async fn events_carry_the_persisted_id_and_display_name() {
    let dir = tempfile::tempdir().unwrap();
    let state = dir.path().join("state");
    let config = Config::parse(&config_text(&state)).unwrap();
    let id = identity::load_or_create(&config.sensor.state_dir).unwrap();
    assert!(id.created);

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (sink, mut rx) = EventSink::channel(64);
    let decoy = Arc::new(TelnetDecoy::new(
        TelnetConfig {
            failure_delay_ms: 0,
            ..TelnetConfig::default()
        },
        config.sensor.tenant.clone(),
        config.sensor_info(id.sensor_id),
        PasswordPolicy::LengthOnly,
        4096,
        sink,
    ));
    let (stop, stop_rx) = watch::channel(false);
    let server = tokio::spawn(decoy.serve(listener, stop_rx));

    let mut stream = TcpStream::connect(addr).await.unwrap();
    let mut buf = [0u8; 256];
    let _ = timeout(T, stream.read(&mut buf)).await.unwrap().unwrap();
    drop(stream);

    let mut events: Vec<Event> = Vec::new();
    while !events
        .iter()
        .any(|e| matches!(e.body, EventBody::SessionEnd(_)))
    {
        events.push(timeout(T, rx.recv()).await.unwrap().unwrap());
    }
    stop.send(true).unwrap();
    timeout(T, server).await.unwrap().unwrap();

    Validator::new().check_all(&events);
    let expected = id.sensor_id.hyphenated().to_string();
    for event in &events {
        assert_eq!(event.sensor.sensor_id, expected);
        assert_eq!(event.sensor.display_name.as_deref(), Some("Lab sensor 1"));
        assert_eq!(event.sensor.decoy, "telnet");
        let json = serde_json::to_value(event).unwrap();
        assert_eq!(json["sensor"]["display_name"], "Lab sensor 1");
        assert!(json.get("severity").is_none());
    }
}
