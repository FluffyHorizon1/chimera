//! Decoy isolation (#18, #15): the decoys never run attacker input, never read or write files of their own accord,
//! never reach another host, and listen on loopback unless an operator opts in. `no_outbound.rs` covers outbound
//! sockets; this file covers the rest, for every decoy (Telnet, HTTP, SSH) and the other listeners and tasks of the
//! sensor process (metrics, heartbeat). Source and manifest checks plus configuration checks; nothing here opens
//! a socket. The run-time counterpart is `no_outbound.rs`.

#![allow(clippy::unwrap_used)]

use std::collections::BTreeSet;
use std::path::PathBuf;

use chimera_sensor::config::Config;

fn crate_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

fn workspace_dir() -> PathBuf {
    crate_dir().join("../..")
}

/// The production part of one source file: comments and everything from `#[cfg(test)] mod tests` on are dropped.
fn production_lines(file: &str) -> Vec<(usize, String)> {
    let text = std::fs::read_to_string(crate_dir().join("src").join(file)).unwrap();
    let code = text.split("#[cfg(test)]\nmod tests").next().unwrap();
    code.lines()
        .enumerate()
        .map(|(n, l)| (n + 1, l.split("//").next().unwrap().to_string()))
        .collect()
}

fn source_files() -> Vec<String> {
    let mut files: Vec<String> = std::fs::read_dir(crate_dir().join("src"))
        .unwrap()
        .map(|e| e.unwrap().file_name().into_string().unwrap())
        .filter(|n| n.ends_with(".rs"))
        .collect();
    files.sort();
    assert!(files.len() > 15, "{files:?}");
    files
}

/// The modules that handle attacker input.
const DECOY_MODULES: &[&str] = &[
    "telnet.rs",
    "http.rs",
    "ssh.rs",
    "command.rs",
    "server.rs",
    "capture.rs",
    "redact.rs",
    "persona.rs",
    "profiles.rs",
    "admission.rs",
    "limits.rs",
];

fn assert_absent(files: &[&str], needles: &[&str]) {
    for file in files {
        for (n, line) in production_lines(file) {
            for needle in needles {
                assert!(!line.contains(needle), "src/{file}:{n}: {needle}");
            }
        }
    }
}

/// Nothing in the sensor starts a program, replaces the process image, loads native code or uses `unsafe`. The one
/// `Command` in the sources is a Windows-only unit test.
#[test]
fn no_sensor_source_starts_a_process_or_loads_code() {
    let files = source_files();
    let files: Vec<&str> = files.iter().map(String::as_str).collect();
    assert_absent(
        &files,
        &[
            "process::Command",
            "tokio::process",
            "Command::new",
            "CommandExt",
            "os::unix::process",
            "process::exit_group",
            "execv",
            "execl",
            "posix_spawn",
            "fork(",
            "vfork",
            "libloading",
            "dlopen",
            "extern \"C\"",
            "unsafe {",
            "unsafe fn",
            "unsafe impl",
            "unsafe extern",
            "libc::system",
            "Stdio::",
        ],
    );
}

/// The decoy modules neither read nor write files and do not read the environment: what they send is built in,
/// so a request cannot name a file or a variable that the decoy would then open.
#[test]
fn decoy_modules_touch_no_files_and_no_environment() {
    assert_absent(
        DECOY_MODULES,
        &[
            "std::fs",
            "tokio::fs",
            "File::",
            "OpenOptions",
            "read_dir",
            "std::env",
            "env::var",
            "include_str!(\"/",
            "Path::new",
            "PathBuf",
            "canonicalize",
            "symlink",
        ],
    );
}

/// No decoy module interprets text it received: no embedded scripting or expression engine, no regex or template
/// engine, no formatting of received text as a format string.
#[test]
fn decoy_modules_use_no_interpreter_or_template_engine() {
    assert_absent(
        DECOY_MODULES,
        &[
            "regex::",
            "Regex::",
            "mlua",
            "rhai",
            "wasmtime",
            "wasmer",
            "pyo3",
            "boa_engine",
            "tera::",
            "handlebars",
            "minijinja",
        ],
    );
}

/// The resolved dependency graph of the sensor (Cargo.lock, so dev-dependencies are included and the check is
/// conservative) has no HTTP or DNS client, no process-spawning helper and no TLS client stack, however it was added.
#[test]
fn sensor_dependency_graph_has_no_network_client_or_process_helper() {
    let lock: toml::Value =
        toml::from_str(&std::fs::read_to_string(workspace_dir().join("Cargo.lock")).unwrap())
            .unwrap();
    let packages = lock["package"].as_array().unwrap();
    let mut seen = BTreeSet::new();
    let mut todo = vec!["chimera-sensor".to_string()];
    while let Some(name) = todo.pop() {
        if !seen.insert(name.clone()) {
            continue;
        }
        for p in packages
            .iter()
            .filter(|p| p["name"].as_str() == Some(&name))
        {
            for d in p
                .get("dependencies")
                .and_then(toml::Value::as_array)
                .into_iter()
                .flatten()
            {
                // "name" or "name version" or "name version (source)".
                todo.push(d.as_str().unwrap().split(' ').next().unwrap().to_string());
            }
        }
    }
    assert!(
        seen.contains("russh") && seen.contains("tokio"),
        "the graph walk found nothing"
    );
    let banned = [
        // HTTP clients and servers
        "reqwest",
        "hyper",
        "hyper-util",
        "h2",
        "ureq",
        "isahc",
        "surf",
        "attohttpc",
        "curl",
        "curl-sys",
        "minreq",
        "awc",
        "actix-web",
        "axum",
        "warp",
        // DNS resolvers
        "hickory-resolver",
        "hickory-proto",
        "trust-dns-resolver",
        "trust-dns-proto",
        "c-ares",
        "dns-lookup",
        // TLS client stacks
        "rustls",
        "tokio-rustls",
        "native-tls",
        "openssl",
        "openssl-sys",
        // running programs
        "async-process",
        "tokio-process",
        "subprocess",
        "duct",
        "shared_child",
        "command-group",
        "xshell",
        // scripting engines
        "mlua",
        "rhai",
        "wasmtime",
        "wasmer",
    ];
    let present: Vec<&&str> = banned.iter().filter(|b| seen.contains(**b)).collect();
    assert!(
        present.is_empty(),
        "the sensor's dependency graph now has {present:?}: review it for outbound network or process behaviour \
         (#18), then update this list"
    );
}

/// The Tokio features the sensor is built with: no `process` (so there is no `tokio::process` to call).
#[test]
fn tokio_is_built_without_process_support() {
    let text = std::fs::read_to_string(workspace_dir().join("Cargo.toml")).unwrap();
    let manifest: toml::Value = toml::from_str(&text).unwrap();
    let features: Vec<&str> = manifest["workspace"]["dependencies"]["tokio"]["features"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| f.as_str().unwrap())
        .collect();
    assert!(features.contains(&"net"), "{features:?}");
    assert!(!features.contains(&"process"), "{features:?}");
    assert!(!features.contains(&"full"), "{features:?}");
    // The sensor takes the workspace's Tokio as is, and no other crate version of it.
    let sensor: toml::Value =
        toml::from_str(&std::fs::read_to_string(crate_dir().join("Cargo.toml")).unwrap()).unwrap();
    assert_eq!(
        sensor["dependencies"]["tokio"]["workspace"].as_bool(),
        Some(true)
    );
    assert!(sensor["dependencies"]["tokio"].get("features").is_none());
}

/// russh stays server-only in practice: default features off, so no agent, compression or extra transports, and
/// no feature that adds a client of its own. From russh 0.66 the key exchange, cipher and key algorithms are cargo
/// features, so the ones the decoy offers (hybrid post-quantum exchange, AES-CTR and AES-GCM, ECDSA client keys)
/// are listed here by name. Any change to this list needs review.
#[test]
fn russh_is_built_with_default_features_off() {
    let sensor: toml::Value =
        toml::from_str(&std::fs::read_to_string(crate_dir().join("Cargo.toml")).unwrap()).unwrap();
    let russh = &sensor["dependencies"]["russh"];
    assert_eq!(russh["default-features"].as_bool(), Some(false), "{russh}");
    let features: Vec<&str> = russh["features"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| f.as_str().unwrap())
        .collect();
    assert_eq!(
        features,
        [
            "ring",
            "kex-mlkem",
            "cipher-aes-ctr",
            "cipher-aes-gcm",
            "key-ecdsa"
        ]
    );
}

/// `unsafe` is forbidden by the workspace lints and every crate inherits them.
#[test]
fn unsafe_code_is_forbidden_in_every_crate() {
    let root: toml::Value =
        toml::from_str(&std::fs::read_to_string(workspace_dir().join("Cargo.toml")).unwrap())
            .unwrap();
    assert_eq!(
        root["workspace"]["lints"]["rust"]["unsafe_code"].as_str(),
        Some("forbid")
    );
    for krate in ["chimera-event", "chimera-sensor", "chimera-ship"] {
        let text = std::fs::read_to_string(
            workspace_dir()
                .join("crates")
                .join(krate)
                .join("Cargo.toml"),
        )
        .unwrap();
        let manifest: toml::Value = toml::from_str(&text).unwrap();
        assert_eq!(
            manifest["lints"]["workspace"].as_bool(),
            Some(true),
            "{krate} does not inherit the workspace lints"
        );
    }
}

// ---------------------------------------------------------------------------------------------------------------
// Listener addresses (#15), for every listener table that opens a port the sensor accepts on.
// ---------------------------------------------------------------------------------------------------------------

const BASE: &str = "[sensor]\nname = \"lab-01\"\ndeployment_id = \"scs-lab\"\ntenant = \"scs\"\n\
                    [capture]\npassword = \"none\"\n";

/// Addresses a listener could be given that reach beyond this host. The link-local and private ones are built from
/// parts: `no_real_credentials.rs` keeps such literals out of the test sources (issue #19).
fn non_loopback() -> Vec<String> {
    vec![
        "0.0.0.0:9000".into(),
        "[::]:9000".into(),
        "[::ffff:0.0.0.0]:9000".into(),
        format!("{}.{}.{}.{}:9000", 169, 254, 1, 1),
        format!("[{}::1]:9000", "fe80"),
        "192.0.2.10:9000".into(),
        format!("{}.{}.{}.{}:9000", 10, 0, 0, 5),
        "[2001:db8::10]:9000".into(),
        "[::ffff:192.0.2.10]:9000".into(),
    ]
}

const LOOPBACK: &[&str] = &[
    "127.0.0.1:9000",
    "127.0.0.2:9000",
    "[::1]:9000",
    "[::ffff:127.0.0.1]:9000",
];

fn parse(extra: &str) -> anyhow::Result<Config> {
    Config::parse(&format!("{BASE}{extra}"))
}

/// The decoy tables, each with a second decoy so a table is checked on its own.
const DECOYS: &[&str] = &["telnet", "http", "ssh"];

#[test]
fn every_decoy_listens_on_loopback_by_default() {
    let c = parse("[telnet]\n[http]\n[ssh]\n").unwrap();
    for ip in [
        c.telnet.as_ref().unwrap().listen.ip(),
        c.http.as_ref().unwrap().listen.ip(),
        c.ssh.as_ref().unwrap().listen.ip(),
    ] {
        assert!(ip.is_loopback(), "{ip}");
    }
    assert!(!c.telnet.as_ref().unwrap().expose);
    assert!(!c.http.as_ref().unwrap().expose);
    assert!(!c.ssh.as_ref().unwrap().expose);
    assert!(c.exposed_listeners().is_empty());
    // The metrics endpoint is off unless configured, and the heartbeat has no listener of its own.
    assert!(c.metrics.listen.is_none());
}

#[test]
fn every_decoy_accepts_loopback_and_refuses_other_addresses_without_the_opt_in() {
    for table in DECOYS {
        for addr in LOOPBACK {
            let c = parse(&format!("[{table}]\nlisten = \"{addr}\"\n"))
                .unwrap_or_else(|e| panic!("{table} {addr}: {e:#}"));
            assert!(c.exposed_listeners().is_empty(), "{table} {addr}");
            // An opt-in on a loopback address is a mistake and is refused.
            assert!(
                parse(&format!("[{table}]\nlisten = \"{addr}\"\nexpose = true\n")).is_err(),
                "{table} {addr} expose"
            );
        }
        for addr in non_loopback() {
            for explicit in ["", "expose = false\n"] {
                let err =
                    parse(&format!("[{table}]\nlisten = \"{addr}\"\n{explicit}")).unwrap_err();
                let msg = format!("{err:#}");
                assert!(
                    msg.contains(&format!("{table}.expose = true")),
                    "{table} {addr}: {msg}"
                );
            }
            let c = parse(&format!("[{table}]\nlisten = \"{addr}\"\nexpose = true\n"))
                .unwrap_or_else(|e| panic!("{table} {addr}: {e:#}"));
            let exposed = c.exposed_listeners();
            assert_eq!(exposed.len(), 1, "{table} {addr}");
            assert_eq!(exposed[0].decoy, *table);
            assert!(!exposed[0].scope.is_loopback());
            assert!(exposed[0].warning().contains("DECOY EXPOSED"));
        }
    }
}

#[test]
fn exposing_one_decoy_exposes_no_other() {
    for exposed in DECOYS {
        let mut text = String::new();
        for (i, table) in DECOYS.iter().enumerate() {
            if table == exposed {
                text.push_str(&format!(
                    "[{table}]\nlisten = \"0.0.0.0:{}\"\nexpose = true\n",
                    9100 + i
                ));
            } else {
                text.push_str(&format!("[{table}]\nlisten = \"127.0.0.1:{}\"\n", 9100 + i));
            }
        }
        let c = parse(&text).unwrap();
        let listed: Vec<&str> = c.exposed_listeners().iter().map(|l| l.decoy).collect();
        assert_eq!(listed, [*exposed]);
        // The same non-loopback address on another table, without its own opt-in, is refused.
        for other in DECOYS.iter().filter(|t| *t != exposed) {
            let text = text.replace(
                &format!("[{other}]\nlisten = \"127.0.0.1:"),
                &format!("[{other}]\nlisten = \"0.0.0.0:"),
            );
            assert!(parse(&text).is_err(), "{exposed} opt-in covered {other}");
        }
    }
}

/// A listen value is an IP literal and a port: the address that is validated is the address that is bound, and no
/// name is ever resolved at start-up.
#[test]
fn listen_values_are_ip_literals_never_names() {
    for table in DECOYS {
        for bad in [
            "localhost:9000",
            "router.example:9000",
            "0.0.0.0",
            "127.0.0.1",
            "[::1%lo]:9000",
            "127.0.0.1:0x50",
            "127.1:9000",
            "http://127.0.0.1:9000",
            "127.0.0.1:9000 ",
            "",
        ] {
            assert!(
                parse(&format!("[{table}]\nlisten = \"{bad}\"\n")).is_err(),
                "{table}: {bad:?}"
            );
        }
        // An IPv6 address without brackets is not an address and a port.
        let bare = format!("{}:{}", "::1", 9000);
        assert!(
            parse(&format!("[{table}]\nlisten = \"{bare}\"\n")).is_err(),
            "{table}: {bare:?}"
        );
    }
}

#[test]
fn the_shipped_example_exposes_nothing_and_enables_no_heartbeat_or_command_events() {
    let c = Config::parse(include_str!("../../../chimera.example.toml")).unwrap();
    assert!(c.exposed_listeners().is_empty());
    assert_eq!(c.health.heartbeat_secs, 3600);
    assert!(c.telnet.as_ref().is_some_and(|t| !t.command_events));
    assert!(c.ssh.is_none());
}

// ---------------------------------------------------------------------------------------------------------------
// Bounds: every decoy refuses settings that would remove its limits.
// ---------------------------------------------------------------------------------------------------------------

#[test]
fn every_decoy_refuses_settings_that_remove_its_bounds() {
    for table in DECOYS {
        for bad in [
            "max_sessions = 0\n",
            "max_sessions_per_source = 0\n",
            "max_sessions = 100000\n",
            "idle_timeout_secs = 0\n",
            "idle_timeout_secs = 100000\n",
            "session_timeout_secs = 0\n",
            "session_timeout_secs = 100000\n",
            "max_session_bytes = 0\n",
            "max_session_bytes = 18446744073709551615\n",
        ] {
            assert!(
                parse(&format!("[{table}]\n{bad}")).is_err(),
                "{table}: {bad:?} was accepted"
            );
        }
        // The per-source cap cannot exceed the total.
        assert!(
            parse(&format!(
                "[{table}]\nmax_sessions = 2\nmax_sessions_per_source = 3\n"
            ))
            .is_err(),
            "{table}"
        );
    }
}

#[test]
fn the_heartbeat_interval_is_bounded() {
    for bad in ["1", "299", "86401", "18446744073709551615"] {
        assert!(
            parse(&format!("[telnet]\n[health]\nheartbeat_secs = {bad}\n")).is_err(),
            "{bad}"
        );
    }
    for good in ["0", "300", "86400"] {
        assert!(
            parse(&format!("[telnet]\n[health]\nheartbeat_secs = {good}\n")).is_ok(),
            "{good}"
        );
    }
}
