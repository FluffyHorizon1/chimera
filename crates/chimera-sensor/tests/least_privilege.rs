//! Least privilege (#17): `chimera-sensor run` refuses to start as root or Administrator unless `--allow-root` is
//! given, and `[spool] share_with_group` makes only the spool and `sensor-id` group-readable.

#![allow(clippy::unwrap_used)]

use std::path::Path;
use std::process::{Command, Output};

use chimera_sensor::privilege::SIMULATE_ENV;

fn config_text(state_dir: &Path, listen: &str) -> String {
    format!(
        "[sensor]\nname = \"Lab sensor 1\"\nstate_dir = {:?}\ndeployment_id = \"scs-lab\"\ntenant = \"scs\"\n\
         [capture]\npassword = \"none\"\n[telnet]\nlisten = {listen:?}\n",
        state_dir.display().to_string()
    )
}

fn run(args: &[&str], config: &Path, simulate_privileged: bool) -> Output {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_chimera-sensor"));
    cmd.arg("run").args(args).arg("--config").arg(config);
    if simulate_privileged {
        cmd.env(SIMULATE_ENV, "1");
    } else {
        cmd.env_remove(SIMULATE_ENV);
    }
    cmd.output().unwrap()
}

fn text(out: &Output) -> String {
    format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    )
}

#[test]
fn run_refuses_a_privileged_start_before_touching_any_state() {
    let dir = tempfile::tempdir().unwrap();
    let state = dir.path().join("state");
    let config = dir.path().join("chimera.toml");
    std::fs::write(&config, config_text(&state, "127.0.0.1:0")).unwrap();
    let out = run(&[], &config, true);
    assert!(!out.status.success());
    let all = text(&out);
    assert!(all.contains("refusing to run decoys as root"), "{all}");
    assert!(all.contains("--allow-root"), "{all}");
    assert!(
        !state.exists(),
        "no state may be created by a refused start"
    );
}

#[test]
fn allow_root_overrides_the_refusal_with_a_warning() {
    let dir = tempfile::tempdir().unwrap();
    let state = dir.path().join("state");
    let config = dir.path().join("chimera.toml");
    // A non-loopback listener without `expose` makes the start fail at configuration, just after the check.
    std::fs::write(&config, config_text(&state, "192.0.2.10:2323")).unwrap();
    let out = run(&["--allow-root"], &config, true);
    assert!(!out.status.success());
    let all = text(&out);
    assert!(!all.contains("refusing to run decoys"), "{all}");
    assert!(all.contains("--allow-root was given"), "{all}");
    assert!(
        all.contains("expose"),
        "failed later, at configuration: {all}"
    );
}

#[test]
fn an_unprivileged_start_passes_the_check() {
    if chimera_sensor::privilege::current() != chimera_sensor::privilege::Privilege::Unprivileged {
        // CI runners on Windows are elevated; the refusal itself is covered above.
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let config = dir.path().join("chimera.toml");
    std::fs::write(
        &config,
        config_text(&dir.path().join("state"), "192.0.2.10:2323"),
    )
    .unwrap();
    let all = text(&run(&[], &config, false));
    assert!(!all.contains("refusing to run decoys"), "{all}");
    assert!(all.contains("expose"), "{all}");
}

#[cfg(unix)]
#[tokio::test]
async fn share_with_group_opens_only_the_spool_and_sensor_id_to_the_group() {
    use std::os::unix::fs::PermissionsExt;
    use std::sync::Arc;

    use chimera_sensor::config::SpoolConfig;
    use chimera_sensor::spool::{SpoolStats, run_writer};
    use chimera_sensor::{identity, signing};

    let mode = |p: &Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
    for share in [false, true] {
        let dir = tempfile::tempdir().unwrap();
        let state = dir.path().join("state");
        let id = identity::load_or_create(&state).unwrap().sensor_id;
        let key = signing::load_or_create(&state, id).unwrap();
        if share {
            identity::share_with_group(&state).unwrap();
        }
        let spool = SpoolConfig {
            dir: dir.path().join("spool"),
            share_with_group: share,
            ..SpoolConfig::default()
        };
        let (tx, rx) = tokio::sync::mpsc::channel(4);
        let writer = tokio::spawn(run_writer(
            spool.clone(),
            rx,
            Arc::new(SpoolStats::default()),
            Arc::new(key.signer),
        ));
        tx.send(mod_common::event()).await.unwrap();
        drop(tx);
        writer.await.unwrap().unwrap();
        let file = std::fs::read_dir(&spool.dir)
            .unwrap()
            .next()
            .unwrap()
            .unwrap()
            .path();
        let (d, f, s, i) = if share {
            (0o750, 0o640, 0o750, 0o640)
        } else {
            (0o700, 0o600, 0o700, 0o600)
        };
        assert_eq!(mode(&spool.dir), d, "spool dir, share={share}");
        assert_eq!(mode(&file), f, "spool file, share={share}");
        assert_eq!(mode(&state), s, "state dir, share={share}");
        assert_eq!(
            mode(&identity::sensor_id_path(&state)),
            i,
            "sensor-id, share={share}"
        );
        // The signing key always stays owner-only, and the shared identity still loads.
        assert_eq!(mode(&signing::key_path(&state)), 0o600);
        assert_eq!(identity::load(&state).unwrap(), Some(id));
        assert!(signing::load(&state, id).unwrap().is_some());
    }
}

#[cfg(unix)]
mod mod_common {
    use chimera_event::{Endpoint, Event, EventBody, SensorInfo, SessionStart, Transport};

    pub fn event() -> Event {
        Event::new(
            "scs".into(),
            SensorInfo {
                sensor_id: "3f6c2a1e-8b4d-4e7a-9c15-2d8e6f0a7b93".into(),
                display_name: None,
                deployment_id: "test".into(),
                environment: chimera_event::Environment::Lab,
                decoy: "telnet".into(),
                profile: "p".into(),
                software: "test".into(),
            },
            uuid::Uuid::now_v7(),
            0,
            Endpoint {
                ip: "127.0.0.1".parse().unwrap(),
                port: 1,
            },
            Endpoint {
                ip: "127.0.0.1".parse().unwrap(),
                port: 2,
            },
            EventBody::SessionStart(SessionStart {
                transport: Transport::Tcp,
            }),
        )
        .unwrap()
    }
}
