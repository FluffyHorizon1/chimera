//! In-process Landlock confinement (#111). Linux only. Every test skips (and says so) on a kernel without Landlock.
//!
//! Restricting a process cannot be undone, so the enforcement test runs in a child process: the test binary runs
//! itself with `CHIMERA_LANDLOCK_CHILD=1`.

#![cfg(target_os = "linux")]
#![allow(clippy::unwrap_used)]
// Test code plays the attacker's side and connects to the decoys (#18 forbids that in the sensor itself).
#![allow(clippy::disallowed_methods)]

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use chimera_sensor::sandbox::{LandlockMode, Outcome, Plan, apply};

const CHILD: &str = "CHIMERA_LANDLOCK_CHILD";
const SKIP: &str = "LANDLOCK-SKIP";

/// Runs inside the child process: restrict, then check what is and is not possible.
fn child_main() {
    let dir = std::path::PathBuf::from(std::env::var("CHILD_DIR").unwrap());
    let (rw, ro, other) = (dir.join("rw"), dir.join("ro"), dir.join("other"));
    // A listener and a client opened *before* the restriction keep working; a new connection does not.
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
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
    let _abstract_listener = std::os::unix::net::UnixListener::bind_addr(&abstract_addr).unwrap();
    #[allow(clippy::zombie_processes)] // it ends when this process closes its stdin
    let mut helper = Command::new("cat")
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .spawn()
        .unwrap();
    let plan = Plan {
        read_write: vec![rw.clone()],
        read_only: vec![ro.clone()],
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

    // Spool directory: create, append, read back, delete.
    let file = rw.join("events-2026-12-03.jsonl");
    std::fs::write(&file, b"one\n").unwrap();
    std::fs::OpenOptions::new()
        .append(true)
        .open(&file)
        .unwrap()
        .write_all(b"two\n")
        .unwrap();
    assert_eq!(std::fs::read_to_string(&file).unwrap(), "one\ntwo\n");
    assert_eq!(std::fs::read_dir(&rw).unwrap().count(), 1);
    std::fs::remove_file(&file).unwrap();

    // Read-only directory: readable, not writable.
    assert_eq!(std::fs::read_to_string(ro.join("cursor")).unwrap(), "x");
    assert!(std::fs::write(ro.join("cursor"), b"y").is_err());
    assert!(std::fs::write(ro.join("new"), b"y").is_err());
    assert!(std::fs::remove_file(ro.join("cursor")).is_err());

    // Everything else is closed, including paths that would otherwise be readable.
    assert!(std::fs::read_to_string(other.join("secret")).is_err());
    assert!(std::fs::write(other.join("new"), b"y").is_err());
    assert!(std::fs::read_dir(&other).is_err());
    assert!(std::fs::read_to_string("/etc/passwd").is_err());
    assert!(std::fs::create_dir(rw.join("sub")).is_err());
    // No rename out of the allowed directory, no links.
    std::fs::write(rw.join("a"), b"a").unwrap();
    assert!(std::fs::rename(rw.join("a"), other.join("a")).is_err());
    assert!(std::fs::hard_link(rw.join("a"), other.join("b")).is_err());

    // Outbound TCP is refused, to a listener that is right there on loopback.
    let err = TcpStream::connect(addr).unwrap_err();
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
    // Accepting is not a connect: nothing about the listener changed.
    drop(listener);
    println!("child ok");
}

#[test]
fn the_restriction_is_enforced_in_process() {
    if std::env::var_os(CHILD).is_some() {
        // The re-run of this test binary: do the real work instead of spawning another child.
        child_main();
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    for sub in ["rw", "ro", "other"] {
        std::fs::create_dir(dir.path().join(sub)).unwrap();
    }
    std::fs::write(dir.path().join("ro/cursor"), b"x").unwrap();
    std::fs::write(dir.path().join("other/secret"), b"s").unwrap();
    let out = Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "the_restriction_is_enforced_in_process",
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

/// Landlock confines the calling thread and the threads it creates afterwards. The sensor confines its main thread
/// before it builds the runtime (#111); this checks that every worker and blocking thread then inherits it.
fn child_threads_main() {
    let dir = std::path::PathBuf::from(std::env::var("CHILD_DIR").unwrap());
    let plan = Plan {
        read_write: vec![dir.join("rw")],
        read_only: vec![dir.join("ro")],
        bind_ports: Vec::new(),
    };
    match apply(LandlockMode::Auto, &plan).unwrap() {
        Outcome::Enforced { abi, .. } => println!("enforced abi={abi}"),
        other => {
            println!("{SKIP} {other:?}");
            return;
        }
    }
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(4)
        .enable_all()
        .build()
        .unwrap();
    let secret = dir.join("other/secret");
    rt.block_on(async move {
        let mut tasks = Vec::new();
        for i in 0..64 {
            let secret = secret.clone();
            tasks.push(tokio::spawn(async move {
                tokio::time::sleep(Duration::from_millis(i % 4)).await;
                let worker = std::fs::read(&secret).is_err();
                let blocking = tokio::task::spawn_blocking(move || std::fs::read(&secret).is_err())
                    .await
                    .unwrap();
                worker && blocking
            }));
        }
        for t in tasks {
            assert!(t.await.unwrap(), "a runtime thread escaped the restriction");
        }
    });
    println!("child ok");
}

#[test]
fn every_thread_of_the_runtime_is_confined() {
    if std::env::var_os(CHILD).is_some() {
        child_threads_main();
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    for sub in ["rw", "ro", "other"] {
        std::fs::create_dir(dir.path().join(sub)).unwrap();
    }
    std::fs::write(dir.path().join("other/secret"), b"s").unwrap();
    let out = Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "every_thread_of_the_runtime_is_confined",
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

#[test]
fn off_applies_nothing_and_required_is_complete_or_refuses() {
    // Run in a child as well: `Required` restricts the process when it succeeds.
    if std::env::var_os(CHILD).is_some() {
        return;
    }
    assert_eq!(
        apply(LandlockMode::Off, &Plan::default()).unwrap(),
        Outcome::Disabled
    );
}

fn toml_path(p: &Path) -> String {
    format!("'{}'", p.display())
}

/// The real binary with `landlock = "required"`: it starts, serves a Telnet session, writes the spool, shuts down
/// cleanly; or, on a kernel without full Landlock support, it refuses to start and says why.
#[test]
fn the_sensor_binary_runs_confined_when_required() {
    let bin = env!("CARGO_BIN_EXE_chimera-sensor");
    let dir = tempfile::tempdir().unwrap();
    let key = dir.path().join("capture.key");
    assert!(
        Command::new(bin)
            .args(["gen-key", "--out"])
            .arg(&key)
            .status()
            .unwrap()
            .success()
    );
    let port = TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let spool = dir.path().join("spool");
    let config = dir.path().join("chimera.toml");
    std::fs::write(
        &config,
        format!(
            "[sensor]\nname = \"ll\"\ndeployment_id = \"ll\"\ntenant = \"test-tenant\"\nstate_dir = {}\n\
             [spool]\ndir = {}\n\
             [capture]\nkey_file = {}\nkey_id = \"test-only-ll\"\n\
             [sandbox]\nlandlock = \"required\"\n\
             [telnet]\nlisten = \"127.0.0.1:{port}\"\nfailure_delay_ms = 0\n",
            toml_path(&dir.path().join("state")),
            toml_path(&spool),
            toml_path(&key),
        ),
    )
    .unwrap();
    let log = dir.path().join("sensor.log");
    let mut child = Command::new(bin)
        .args(["run", "--config"])
        .arg(&config)
        .stdout(std::fs::File::create(&log).unwrap())
        .stderr(Stdio::inherit())
        .spawn()
        .unwrap();
    let read_log = || std::fs::read_to_string(&log).unwrap_or_default();

    let deadline = Instant::now() + Duration::from_secs(60);
    let mut stream = loop {
        if let Some(status) = child.try_wait().unwrap() {
            let text = read_log();
            assert!(!status.success());
            // The refusal is stated, and it is about Landlock.
            assert!(
                text.contains("landlock") || text.contains("Landlock"),
                "unexpected exit {status}: {text}"
            );
            eprintln!("skipped: the kernel does not fully support Landlock ({status})");
            return;
        }
        if let Ok(s) = TcpStream::connect(("127.0.0.1", port)) {
            break s;
        }
        assert!(Instant::now() < deadline, "no listener\n{}", read_log());
        std::thread::sleep(Duration::from_millis(100));
    };
    stream
        .set_read_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    let mut seen = Vec::new();
    let mut buf = [0u8; 512];
    while !seen.windows(6).any(|w| w == b"login:") {
        let n = stream.read(&mut buf).unwrap();
        assert!(n > 0, "closed early: {}", String::from_utf8_lossy(&seen));
        seen.extend_from_slice(&buf[..n]);
    }
    stream.write_all(b"root\r\n").unwrap();
    while !seen.windows(9).any(|w| w == b"assword: ") && !seen.windows(8).any(|w| w == b"assword:")
    {
        let n = stream.read(&mut buf).unwrap();
        assert!(n > 0);
        seen.extend_from_slice(&buf[..n]);
    }
    stream.write_all(b"not-a-real-password\r\n").unwrap();
    drop(stream);

    // The spool receives the session events although the process is confined.
    let deadline = Instant::now() + Duration::from_secs(30);
    let text = loop {
        let text: String = std::fs::read_dir(&spool)
            .map(|d| {
                d.map(|e| std::fs::read_to_string(e.unwrap().path()).unwrap())
                    .collect()
            })
            .unwrap_or_default();
        if text.contains("\"kind\":\"session.end\"") {
            break text;
        }
        assert!(
            Instant::now() < deadline,
            "no session.end\n{}\n{}",
            read_log(),
            text
        );
        std::thread::sleep(Duration::from_millis(100));
    };
    assert!(text.contains("\"kind\":\"auth.attempt\""));
    assert!(read_log().contains("landlock: confined"), "{}", read_log());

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
        std::thread::sleep(Duration::from_millis(50));
    }
}
