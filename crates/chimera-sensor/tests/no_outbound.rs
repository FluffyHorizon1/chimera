//! The sensor never opens an outbound connection and never resolves a name (#18).
//!
//! Three layers:
//! - a code-level rule: `crates/chimera-sensor/clippy.toml` forbids every outbound or resolving call (`connect`,
//!   UDP, `lookup_host`, `to_socket_addrs`), and this test checks that the rule and the source agree;
//! - a dependency rule: the sensor's dependencies are a reviewed list, so a networking client cannot arrive unnoticed;
//! - a run-time check (Linux): a real `chimera-sensor run` process serves Telnet and HTTP sessions while every socket
//!   it holds is sampled, and none may be anything other than a decoy listener or a connection accepted on one.

#![allow(clippy::unwrap_used)]
// Test code plays the attacker's side and connects to the decoys (#18 forbids that in the sensor itself).
#![allow(clippy::disallowed_methods)]

use std::path::PathBuf;

fn crate_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

/// Calls that would open an outbound connection, send unsolicited datagrams or resolve a name.
const FORBIDDEN: &[&str] = &[
    "std::net::TcpStream::connect",
    "std::net::TcpStream::connect_timeout",
    "std::net::UdpSocket::bind",
    "std::net::UdpSocket::connect",
    "std::net::UdpSocket::send_to",
    "std::net::ToSocketAddrs::to_socket_addrs",
    "tokio::net::TcpStream::connect",
    "tokio::net::TcpSocket::connect",
    "tokio::net::UdpSocket::bind",
    "tokio::net::UdpSocket::connect",
    "tokio::net::UdpSocket::send_to",
    "tokio::net::lookup_host",
];

#[test]
fn clippy_forbids_every_outbound_call_in_the_sensor() {
    let text = std::fs::read_to_string(crate_dir().join("clippy.toml")).unwrap();
    let config: toml::Value = toml::from_str(&text).unwrap();
    let listed: Vec<&str> = config["disallowed-methods"]
        .as_array()
        .unwrap()
        .iter()
        .map(|m| m["path"].as_str().unwrap())
        .collect();
    for path in FORBIDDEN {
        assert!(
            listed.contains(path),
            "clippy.toml no longer forbids {path}"
        );
    }
    // The workspace settings are repeated (clippy reads only the nearest clippy.toml).
    assert_eq!(config["allow-unwrap-in-tests"].as_bool(), Some(true));
}

/// The non-test source, line by line: no outbound or resolving call, and no lint override for one.
#[test]
fn sensor_source_has_no_outbound_calls() {
    let needles = [
        "::connect(",
        "russh::client",
        "connect_timeout",
        "UdpSocket",
        "TcpSocket",
        "lookup_host",
        "to_socket_addrs",
        "disallowed_methods",
    ];
    for entry in std::fs::read_dir(crate_dir().join("src")).unwrap() {
        let path = entry.unwrap().path();
        let text = std::fs::read_to_string(&path).unwrap();
        // Unit tests may play the client; production code ends where `mod tests` starts.
        let code = text.split("#[cfg(test)]\nmod tests").next().unwrap();
        for (n, line) in code.lines().enumerate() {
            let line = line.split("//").next().unwrap();
            for needle in needles {
                assert!(
                    !line.contains(needle),
                    "{}:{}: {needle}",
                    path.display(),
                    n + 1
                );
            }
        }
    }
}

/// Adding a dependency to the sensor needs a review for network behaviour; update this list with it.
#[test]
fn sensor_dependencies_are_the_reviewed_set() {
    let text = std::fs::read_to_string(crate_dir().join("Cargo.toml")).unwrap();
    let manifest: toml::Value = toml::from_str(&text).unwrap();
    let mut deps: Vec<String> = manifest["dependencies"]
        .as_table()
        .unwrap()
        .keys()
        .cloned()
        .collect();
    if let Some(targets) = manifest.get("target").and_then(toml::Value::as_table) {
        for t in targets.values() {
            if let Some(d) = t.get("dependencies").and_then(toml::Value::as_table) {
                deps.extend(d.keys().cloned());
            }
        }
    }
    deps.sort();
    let reviewed = [
        "anyhow",
        "base64",
        "chimera-event",
        "clap",
        "getrandom",
        "hmac",
        "landlock",
        "md-5",
        // SSH decoy transport (#22 phase 2). It has a client module, which the sensor never uses (checked below):
        // the decoy only runs `russh::server::run_stream` over a connection it accepted.
        "russh",
        "rustix",
        "serde",
        "serde_json",
        "sha2",
        "time",
        "tokio",
        "toml",
        "tracing",
        "tracing-subscriber",
        "uuid",
        "zeroize",
    ];
    assert_eq!(
        deps, reviewed,
        "the sensor's dependencies changed: review the new crate for outbound network or name resolution \
         behaviour (#18), then update this list"
    );
}

/// Every socket of a running sensor, sampled while it serves sessions, is a decoy listener or a connection accepted
/// on a decoy port. Any other TCP socket (an outbound connection) or any UDP socket (a name lookup) fails.
#[cfg(target_os = "linux")]
#[test]
fn a_running_sensor_opens_no_outbound_sockets() {
    use std::io::{Read, Write};
    use std::net::{TcpListener, TcpStream};
    use std::process::{Command, Stdio};
    use std::time::{Duration, Instant};

    if chimera_sensor::privilege::current() != chimera_sensor::privilege::Privilege::Unprivileged {
        eprintln!("running as root; skipped (the sensor refuses to start)");
        return;
    }
    let free_port = || {
        TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port()
    };
    let (telnet, http) = (free_port(), free_port());
    let dir = tempfile::tempdir().unwrap();
    let config = dir.path().join("chimera.toml");
    std::fs::write(
        &config,
        format!(
            "[sensor]\nname = \"Lab sensor 1\"\nstate_dir = {:?}\ndeployment_id = \"scs-lab\"\ntenant = \"scs\"\n\
             [spool]\ndir = {:?}\n[capture]\npassword = \"none\"\n\
             [telnet]\nlisten = \"127.0.0.1:{telnet}\"\nfailure_delay_ms = 0\n\
             [http]\nlisten = \"127.0.0.1:{http}\"\nfailure_delay_ms = 0\n",
            dir.path().join("state").display().to_string(),
            dir.path().join("spool").display().to_string(),
        ),
    )
    .unwrap();
    let mut child = Command::new(env!("CARGO_BIN_EXE_chimera-sensor"))
        .args(["run", "--config"])
        .arg(&config)
        .env_remove(chimera_sensor::privilege::SIMULATE_ENV)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let pid = child.id();
    let decoy_ports = [telnet, http];

    // Wait for both listeners.
    let started = Instant::now();
    while decoy_ports
        .iter()
        .any(|p| TcpStream::connect(("127.0.0.1", *p)).is_err())
    {
        assert!(
            started.elapsed() < Duration::from_secs(20),
            "sensor did not start"
        );
        std::thread::sleep(Duration::from_millis(50));
    }

    let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let sampler = {
        let stop = stop.clone();
        std::thread::spawn(move || {
            let mut samples = 0u32;
            let mut violations = Vec::new();
            while !stop.load(std::sync::atomic::Ordering::Relaxed) {
                violations.extend(socket_violations(pid, &decoy_ports));
                samples += 1;
                std::thread::sleep(Duration::from_millis(5));
            }
            (samples, violations)
        })
    };

    // Attacker traffic: Telnet logins with option negotiation, and HTTP requests including absolute-form and
    // CONNECT targets, which a proxying server would follow.
    for _ in 0..3 {
        let mut s = TcpStream::connect(("127.0.0.1", telnet)).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        s.write_all(b"\xff\xfd\x18root\r\nhunter2\r\nadmin\r\nadmin\r\nuser\r\npass\r\n")
            .unwrap();
        let mut buf = Vec::new();
        let _ = s.read_to_end(&mut buf);
    }
    for req in [
        &b"GET / HTTP/1.1\r\nHost: example.test\r\nConnection: close\r\n\r\n"[..],
        b"GET http://example.test/ HTTP/1.1\r\nHost: example.test\r\nConnection: close\r\n\r\n",
        b"CONNECT example.test:443 HTTP/1.1\r\nHost: example.test:443\r\n\r\n",
        b"POST /login HTTP/1.1\r\nHost: 192.0.2.1\r\nContent-Length: 19\r\nConnection: close\r\n\r\nuser=a&password=b12",
    ] {
        let mut s = TcpStream::connect(("127.0.0.1", http)).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        s.write_all(req).unwrap();
        let mut buf = Vec::new();
        let _ = s.read_to_end(&mut buf);
    }
    std::thread::sleep(Duration::from_millis(200));
    stop.store(true, std::sync::atomic::Ordering::Relaxed);
    let (samples, violations) = sampler.join().unwrap();
    let _ = child.kill();
    let _ = child.wait();
    assert!(samples > 10, "too few samples ({samples})");
    assert!(violations.is_empty(), "{violations:#?}");
}

/// Inet sockets of process `pid` that are neither a listener on a decoy port nor a connection whose local port is
/// a decoy port.
#[cfg(target_os = "linux")]
fn socket_violations(pid: u32, decoy_ports: &[u16]) -> Vec<String> {
    let Ok(fds) = std::fs::read_dir(format!("/proc/{pid}/fd")) else {
        return Vec::new(); // exited
    };
    let inodes: std::collections::BTreeSet<String> = fds
        .filter_map(|e| std::fs::read_link(e.ok()?.path()).ok())
        .filter_map(|l| {
            let l = l.to_string_lossy().into_owned();
            Some(l.strip_prefix("socket:[")?.strip_suffix(']')?.to_string())
        })
        .collect();
    let mut out = Vec::new();
    for table in ["tcp", "tcp6", "udp", "udp6"] {
        let Ok(text) = std::fs::read_to_string(format!("/proc/{pid}/net/{table}")) else {
            continue;
        };
        for line in text.lines().skip(1) {
            let f: Vec<&str> = line.split_whitespace().collect();
            if f.len() < 10 || !inodes.contains(f[9]) {
                continue;
            }
            if table.starts_with("udp") {
                out.push(format!("{table}: {line}"));
                continue;
            }
            let local_port = port(f[1]);
            // State 0A is LISTEN; any other state is a connection, which must be one accepted on a decoy port.
            if !decoy_ports.contains(&local_port) {
                out.push(format!("{table}: {line}"));
            }
        }
    }
    out
}

#[cfg(target_os = "linux")]
fn port(addr: &str) -> u16 {
    u16::from_str_radix(addr.rsplit(':').next().unwrap(), 16).unwrap()
}
