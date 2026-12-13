//! Node identity and signing key (#220).

use std::net::SocketAddr;

use bumble_bee_bridge::state;
use chimera_event::signing::verify_record_with_key;
use chimera_event::{Endpoint, Environment, Event, EventBody, SensorInfo, SessionStart, Transport};
use uuid::Uuid;

fn event(sensor_id: Uuid) -> Event {
    let src: SocketAddr = "192.0.2.10:40000".parse().expect("addr");
    let dst: SocketAddr = "127.0.0.1:2222".parse().expect("addr");
    Event::new(
        "test-tenant".to_owned(),
        SensorInfo {
            sensor_id: sensor_id.hyphenated().to_string(),
            display_name: None,
            deployment_id: "bumble-bee".to_owned(),
            environment: Environment::Lab,
            decoy: "ssh".to_owned(),
            profile: "cowrie".to_owned(),
            software: "bumble-bee-bridge test".to_owned(),
        },
        Uuid::now_v7(),
        0,
        Endpoint::from(src),
        Endpoint::from(dst),
        EventBody::SessionStart(SessionStart {
            transport: Transport::Tcp,
        }),
    )
    .expect("event")
}

#[test]
fn identity_and_key_are_created_once_and_reused() {
    let dir = tempfile::tempdir().expect("tempdir");
    let state_dir = dir.path().join("state");
    let first = state::load_or_create(&state_dir).expect("create");
    assert!(first.created);
    let second = state::load_or_create(&state_dir).expect("reuse");
    assert!(!second.created);
    assert_eq!(first.signer.sensor_id(), second.signer.sensor_id());
    assert_eq!(first.signer.key_id(), second.signer.key_id());
    assert_eq!(first.signer.sensor_id().get_version_num(), 4);
    let loaded = state::load(&state_dir).expect("load").expect("present");
    assert_eq!(loaded.key_id(), first.signer.key_id());
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode =
            |p: &std::path::Path| std::fs::metadata(p).expect("meta").permissions().mode() & 0o777;
        assert_eq!(mode(&state_dir), 0o700);
        assert_eq!(mode(&state::key_path(&state_dir)), 0o600);
        assert_eq!(mode(&state_dir.join("sensor-id")), 0o600);
    }
    // No temporary files are left behind.
    let names: Vec<_> = std::fs::read_dir(&state_dir)
        .expect("read_dir")
        .map(|e| e.expect("entry").file_name().into_string().expect("utf8"))
        .collect();
    let mut sorted = names.clone();
    sorted.sort();
    assert_eq!(sorted, ["sensor-id", "signing-key"], "{names:?}");
}

#[test]
fn signed_events_verify_with_the_node_key() {
    let dir = tempfile::tempdir().expect("tempdir");
    let loaded = state::load_or_create(dir.path()).expect("create");
    let signer = loaded.signer;
    let line = signer.sign_line(&event(signer.sensor_id())).expect("sign");
    let line = String::from_utf8(line).expect("utf8");
    let verified = verify_record_with_key(&line, &signer.verifying_key()).expect("verifies");
    assert_eq!(verified.key_id, signer.key_id());
    // An event that names another node is never signed.
    assert!(signer.sign_line(&event(Uuid::new_v4_for_test())).is_err());
}

trait TestUuid {
    fn new_v4_for_test() -> Uuid;
}

impl TestUuid for Uuid {
    fn new_v4_for_test() -> Uuid {
        uuid::Builder::from_random_bytes([7u8; 16]).into_uuid()
    }
}

#[test]
fn a_key_copied_from_another_node_is_refused() {
    let a = tempfile::tempdir().expect("tempdir");
    let b = tempfile::tempdir().expect("tempdir");
    state::load_or_create(a.path()).expect("a");
    state::load_or_create(b.path()).expect("b");
    std::fs::copy(state::key_path(a.path()), state::key_path(b.path())).expect("copy");
    let err = state::load_or_create(b.path()).expect_err("refused");
    assert!(
        format!("{err:#}").contains("different sensor_id"),
        "{err:#}"
    );
}

#[test]
fn a_corrupt_identity_or_key_is_never_replaced() {
    let dir = tempfile::tempdir().expect("tempdir");
    state::load_or_create(dir.path()).expect("create");
    let id_path = dir.path().join("sensor-id");
    std::fs::write(&id_path, "not-a-uuid\n").expect("write");
    assert!(state::load_or_create(dir.path()).is_err());
    assert_eq!(
        std::fs::read_to_string(&id_path).expect("read"),
        "not-a-uuid\n"
    );

    let dir = tempfile::tempdir().expect("tempdir");
    state::load_or_create(dir.path()).expect("create");
    let key = state::key_path(dir.path());
    let text = std::fs::read_to_string(&key).expect("read");
    let broken = text.replace("ed25519_seed=", "ed25519_seed=zz");
    std::fs::write(&key, &broken).expect("write");
    let err = state::load_or_create(dir.path()).expect_err("refused");
    let shown = format!("{err:#}");
    assert!(shown.contains("refused"), "{shown}");
    // The error names the file, never the seed.
    let seed = text
        .lines()
        .nth(2)
        .expect("seed line")
        .trim_start_matches("ed25519_seed=");
    assert!(!shown.contains(seed));
    assert_eq!(std::fs::read_to_string(&key).expect("read"), broken);
}

#[cfg(unix)]
#[test]
fn a_key_readable_by_others_is_refused() {
    use std::os::unix::fs::PermissionsExt;
    let dir = tempfile::tempdir().expect("tempdir");
    state::load_or_create(dir.path()).expect("create");
    let key = state::key_path(dir.path());
    std::fs::set_permissions(&key, std::fs::Permissions::from_mode(0o640)).expect("chmod");
    let err = state::load_or_create(dir.path()).expect_err("refused");
    assert!(format!("{err:#}").contains("chmod 600"), "{err:#}");
}

#[test]
fn the_enrolment_record_holds_public_data_only() {
    let dir = tempfile::tempdir().expect("tempdir");
    let signer = state::load_or_create(dir.path()).expect("create").signer;
    let record = signer.enrolment("test-tenant");
    let obj = record.as_object().expect("object");
    let mut keys: Vec<_> = obj.keys().map(String::as_str).collect();
    keys.sort_unstable();
    assert_eq!(
        keys,
        [
            "alg",
            "format",
            "key_id",
            "public_key",
            "sensor_id",
            "software",
            "tenant"
        ]
    );
    assert_eq!(record["format"], state::ENROLMENT_FORMAT);
    assert_eq!(
        record["sensor_id"],
        signer.sensor_id().hyphenated().to_string()
    );
    let text = std::fs::read_to_string(state::key_path(dir.path())).expect("read");
    let seed = text
        .lines()
        .nth(2)
        .expect("seed line")
        .trim_start_matches("ed25519_seed=");
    assert!(!record.to_string().contains(seed));
    assert!(!format!("{signer:?}").contains(seed));
}
