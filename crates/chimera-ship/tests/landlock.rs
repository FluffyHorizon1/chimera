//! In-process Landlock confinement of the shipper (#111 part 2). Every enforcement test skips (and says so) on a
//! kernel without full Landlock support. Restricting a process cannot be undone, so the in-process test runs in a
//! child: the test binary runs itself with `CHIMERA_LANDLOCK_CHILD=1`.
#![allow(clippy::unwrap_used)]

mod common;

use std::path::{Path, PathBuf};

use chimera_ship::config::Config;
use chimera_ship::sandbox::{LandlockMode, Outcome, Plan, apply};

fn toml_path(p: &Path) -> String {
    format!("'{}'", p.display())
}

fn config_with(host: &str, crl: Option<&Path>) -> Config {
    let crl = crl
        .map(|p| format!("crl_file = {}\n", toml_path(p)))
        .unwrap_or_default();
    Config::parse(&format!(
        "[ship]\nenabled = true\nspool_dir = 'spool-that-does-not-exist'\nstate_dir = 'st'\n\
         [siem]\nhost = \"{host}\"\nport = 7777\nca_file = '/certs/ca.pem'\nclient_cert_file = '/certs/c.pem'\n\
         client_key_file = '/keys/c.key'\n{crl}"
    ))
    .unwrap()
}

#[test]
fn the_plan_allows_only_what_the_shipper_needs() {
    // An IP literal: no resolver files, only the SIEM port, the state directory writable.
    let c = config_with("192.0.2.10", None);
    let plan = chimera_ship::sandbox_plan(&c).unwrap();
    assert_eq!(plan.read_write, vec![PathBuf::from("st")]);
    // The spool directory does not exist, so it is not in the plan (a warning says so).
    assert!(plan.read_only.is_empty(), "{plan:?}");
    assert_eq!(plan.connect_ports, vec![7777]);

    // With a CRL, the TLS files are re-read on every connection: their directories become readable.
    let c = config_with("192.0.2.10", Some(Path::new("/crl/siem.crl")));
    let plan = chimera_ship::sandbox_plan(&c).unwrap();
    for dir in ["/certs", "/keys", "/crl"] {
        assert!(plan.read_only.contains(&PathBuf::from(dir)), "{plan:?}");
    }
    assert_eq!(
        plan.read_only
            .iter()
            .filter(|p| *p == Path::new("/certs"))
            .count(),
        1
    );

    // A host name: the resolver's files and TCP port 53 (the DNS-over-TCP fallback).
    let c = config_with("siem.example.net", None);
    let plan = chimera_ship::sandbox_plan(&c).unwrap();
    assert_eq!(plan.connect_ports, vec![7777, 53]);
    #[cfg(target_os = "linux")]
    if Path::new("/etc/hosts").exists() {
        assert!(plan.read_only.contains(&PathBuf::from("/etc/hosts")));
    }
    assert!(!plan.read_only.contains(&PathBuf::from("/etc")));

    // Off applies nothing, everywhere.
    assert_eq!(
        apply(LandlockMode::Off, &Plan::default()).unwrap(),
        Outcome::Disabled
    );
}

#[cfg(target_os = "linux")]
mod linux {
    use std::io::Write;
    use std::net::{TcpListener, TcpStream};
    use std::process::{Command, Stdio};
    use std::time::{Duration, Instant};

    use super::*;
    use common::{MockSiem, Pki};

    const CHILD: &str = "CHIMERA_LANDLOCK_CHILD";
    const SKIP: &str = "LANDLOCK-SKIP";

    /// Runs inside the child: confine the main thread, then start a multi-threaded runtime the way the binary does,
    /// and check the restriction holds on every worker and blocking thread.
    fn child_main() {
        let dir = PathBuf::from(std::env::var("CHILD_DIR").unwrap());
        let (rw, ro, other) = (dir.join("rw"), dir.join("ro"), dir.join("other"));
        let allowed = TcpListener::bind("127.0.0.1:0").unwrap();
        let denied = TcpListener::bind("127.0.0.1:0").unwrap();
        // Made before the restriction, so they are outside the sandbox: a TCP port to bind afterwards, one to be refused,
        // an abstract UNIX socket and a helper process (it ends when this process closes its stdin).
        let free_port = || {
            let l = TcpListener::bind("127.0.0.1:0").unwrap();
            l.local_addr().unwrap().port()
        };
        let (bind_port, other_port) = (free_port(), free_port());
        let abstract_name = format!("chimera-test-{}", std::process::id());
        let abstract_addr = {
            use std::os::linux::net::SocketAddrExt;
            std::os::unix::net::SocketAddr::from_abstract_name(abstract_name.as_bytes()).unwrap()
        };
        let _abstract_listener =
            std::os::unix::net::UnixListener::bind_addr(&abstract_addr).unwrap();
        #[allow(clippy::zombie_processes)] // it ends when this process closes its stdin
        let mut helper = Command::new("cat")
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .spawn()
            .unwrap();

        let plan = Plan {
            read_write: vec![rw.clone()],
            read_only: vec![ro.clone()],
            connect_ports: vec![allowed.local_addr().unwrap().port()],
            bind_ports: vec![bind_port],
        };
        let scoped = match apply(LandlockMode::Auto, &plan).unwrap() {
            Outcome::Enforced { abi, scoped, .. } => {
                println!("enforced abi={abi} scoped={scoped}");
                scoped
            }
            other => {
                println!("{SKIP} {other:?}");
                return;
            }
        };
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(4)
            .enable_all()
            .build()
            .unwrap();
        let (secret, allowed_addr, denied_addr) = (
            other.join("secret"),
            allowed.local_addr().unwrap(),
            denied.local_addr().unwrap(),
        );
        rt.block_on(async move {
            let mut tasks = Vec::new();
            for i in 0..64 {
                let secret = secret.clone();
                tasks.push(tokio::spawn(async move {
                    tokio::time::sleep(Duration::from_millis(i % 4)).await;
                    let worker = std::fs::read_to_string(&secret).is_err();
                    let s = secret.clone();
                    let blocking = tokio::task::spawn_blocking(move || std::fs::read(&s).is_err())
                        .await
                        .unwrap();
                    let refused = tokio::net::TcpStream::connect(denied_addr).await.is_err();
                    worker && blocking && refused
                }));
            }
            for t in tasks {
                assert!(t.await.unwrap(), "a runtime thread escaped the restriction");
            }
            // The SIEM port stays reachable.
            tokio::net::TcpStream::connect(allowed_addr).await.unwrap();
        });

        // The cursor's write pattern: temporary file, rename over the old one, in the state directory.
        std::fs::write(rw.join("cursor.json.tmp"), b"{}").unwrap();
        std::fs::rename(rw.join("cursor.json.tmp"), rw.join("cursor.json")).unwrap();
        std::fs::write(rw.join("cursor.json.tmp"), b"{}").unwrap();
        std::fs::rename(rw.join("cursor.json.tmp"), rw.join("cursor.json")).unwrap();
        // The spool: readable, never writable.
        assert_eq!(std::fs::read_to_string(ro.join("events")).unwrap(), "x");
        assert!(std::fs::write(ro.join("events"), b"y").is_err());
        assert!(std::fs::write(ro.join("new"), b"y").is_err());
        assert!(std::fs::read_to_string("/etc/passwd").is_err());
        let err = TcpStream::connect(denied.local_addr().unwrap()).unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::PermissionDenied, "{err}");
        // Binding: only the planned port. Another port, and an ephemeral one, are refused.
        let err = TcpListener::bind(("127.0.0.1", other_port)).unwrap_err();
        assert_eq!(
            err.kind(),
            std::io::ErrorKind::PermissionDenied,
            "bind: {err}"
        );
        let err = TcpListener::bind("127.0.0.1:0").unwrap_err();
        assert_eq!(
            err.kind(),
            std::io::ErrorKind::PermissionDenied,
            "bind 0: {err}"
        );
        let listener_on_plan = TcpListener::bind(("127.0.0.1", bind_port)).unwrap();
        drop(listener_on_plan);
        // On a kernel with the newer layers (ABI v6): an abstract UNIX socket made before the restriction, and a process
        // started before it, are out of reach.
        if scoped {
            let err = std::os::unix::net::UnixStream::connect_addr(&abstract_addr).unwrap_err();
            assert_eq!(
                err.kind(),
                std::io::ErrorKind::PermissionDenied,
                "abstract socket: {err}"
            );
            let err = helper.kill().unwrap_err();
            assert_eq!(
                err.kind(),
                std::io::ErrorKind::PermissionDenied,
                "signal: {err}"
            );
        }

        println!("child ok");
    }

    #[test]
    fn every_thread_of_the_runtime_is_confined() {
        if std::env::var_os(CHILD).is_some() {
            child_main();
            return;
        }
        let dir = tempfile::tempdir().unwrap();
        for sub in ["rw", "ro", "other"] {
            std::fs::create_dir(dir.path().join(sub)).unwrap();
        }
        std::fs::write(dir.path().join("ro/events"), b"x").unwrap();
        std::fs::write(dir.path().join("other/secret"), b"s").unwrap();
        let out = Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "linux::every_thread_of_the_runtime_is_confined",
                "--nocapture",
                "--test-threads=1",
            ])
            .env(CHILD, "1")
            .env("CHILD_DIR", dir.path())
            .output()
            .unwrap();
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert!(
            out.status.success(),
            "child failed:\n{stdout}\n{}",
            String::from_utf8_lossy(&out.stderr)
        );
        if stdout.contains(SKIP) {
            eprintln!("skipped: Landlock is not available here ({stdout})");
            return;
        }
        assert!(stdout.contains("child ok"), "{stdout}");
    }

    /// The real binary with `landlock = "required"` and a CRL (so the TLS files are re-read on every connection):
    /// it ships records written before and after start-up to the mock SIEM, keeps its cursor, and stops cleanly; or,
    /// on a kernel without full Landlock support, refuses to start and says why.
    #[tokio::test(flavor = "multi_thread")]
    async fn the_shipper_binary_ships_while_confined() {
        let pki = Pki::generate();
        let siem = MockSiem::start(&pki).await;
        let crl = pki.write_crl("siem.crl", false, -1, 30, false);
        let work = tempfile::tempdir().unwrap();
        let spool = work.path().join("spool");
        let state_dir = work.path().join("ship-state");
        let first: Vec<String> = (0..5).map(common::event_line).collect();
        common::append(&spool, "events-2026-12-03.jsonl", &first);
        let config = work.path().join("chimera-ship.toml");
        std::fs::write(
            &config,
            format!(
                "[ship]\nenabled = true\nspool_dir = {}\nstate_dir = {}\nsensor_state_dir = {}\n\
                 poll_interval_ms = 20\nbackoff_initial_ms = 10\nbackoff_max_ms = 50\nidle_timeout_secs = 1\n\
                 [siem]\nhost = \"127.0.0.1\"\nport = {}\nserver_name = \"{}\"\nca_file = {}\n\
                 client_cert_file = {}\nclient_key_file = {}\ncrl_file = {}\n\
                 [sandbox]\nlandlock = \"required\"\n",
                toml_path(&spool),
                toml_path(&state_dir),
                toml_path(&pki.sensor_state_dir),
                siem.port,
                common::SERVER_NAME,
                toml_path(&pki.ca_file),
                toml_path(&pki.client_cert_file),
                toml_path(&pki.client_key_file),
                toml_path(&crl),
            ),
        )
        .unwrap();
        let log = work.path().join("ship.log");
        let mut child = Command::new(env!("CARGO_BIN_EXE_chimera-ship"))
            .args(["run", "--config"])
            .arg(&config)
            .stdout(std::fs::File::create(&log).unwrap())
            .stderr(Stdio::inherit())
            .spawn()
            .unwrap();
        let read_log = || std::fs::read_to_string(&log).unwrap_or_default();

        let deadline = Instant::now() + Duration::from_secs(60);
        while siem.state.records().len() < 5 {
            if let Some(status) = child.try_wait().unwrap() {
                let text = read_log();
                assert!(!status.success(), "exited early: {text}");
                assert!(
                    text.contains("landlock") || text.contains("Landlock"),
                    "unexpected exit {status}: {text}"
                );
                eprintln!("skipped: the kernel does not fully support Landlock ({status})");
                return;
            }
            assert!(Instant::now() < deadline, "nothing shipped\n{}", read_log());
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        assert!(read_log().contains("landlock: confined"), "{}", read_log());

        // After the idle session closed, more records: a new connection re-reads the TLS files and the CRL.
        tokio::time::sleep(Duration::from_millis(1500)).await;
        let second: Vec<String> = (5..9).map(common::event_line).collect();
        {
            let mut f = std::fs::OpenOptions::new()
                .append(true)
                .open(spool.join("events-2026-12-03.jsonl"))
                .unwrap();
            for l in &second {
                writeln!(f, "{l}").unwrap();
            }
        }
        let deadline = Instant::now() + Duration::from_secs(60);
        while siem.state.records().len() < 9 {
            assert!(
                child.try_wait().unwrap().is_none(),
                "the shipper stopped\n{}",
                read_log()
            );
            assert!(
                Instant::now() < deadline,
                "second batch not shipped\n{}",
                read_log()
            );
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        let expected: Vec<String> = first.iter().chain(&second).cloned().collect();
        assert_eq!(siem.state.records(), expected);
        assert!(
            siem.state
                .tls_sessions
                .load(std::sync::atomic::Ordering::SeqCst)
                >= 2
        );

        let status = Command::new("kill")
            .args(["-INT", &child.id().to_string()])
            .status()
            .unwrap();
        assert!(status.success());
        let deadline = Instant::now() + Duration::from_secs(60);
        loop {
            if let Some(status) = child.try_wait().unwrap() {
                assert!(status.success(), "{status}\n{}", read_log());
                break;
            }
            assert!(Instant::now() < deadline, "did not stop\n{}", read_log());
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        // The cursor was committed inside the confined state directory.
        let saved = chimera_ship::state::load(&state_dir).unwrap();
        assert!(saved.position.is_some());
    }
}
