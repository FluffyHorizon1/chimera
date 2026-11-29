//! The hardened systemd units in `packaging/systemd` (#17) keep their least-privilege settings, and (where
//! `systemd-analyze` works) score at most [`MAX_EXPOSURE`] on `systemd-analyze security`.

#![allow(clippy::unwrap_used)]

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

/// Documented score is 1.3 for both units (docs/DEPLOYMENT.md); this leaves room for systemd version differences.
const MAX_EXPOSURE: f64 = 2.0;

fn dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../packaging/systemd")
}

/// `[Service]` settings: name to every value assigned (in order).
fn service(unit: &str) -> BTreeMap<String, Vec<String>> {
    let text = std::fs::read_to_string(dir().join(unit)).unwrap();
    let mut section = String::new();
    let mut out: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for line in text.lines().map(str::trim) {
        if line.starts_with('#') || line.is_empty() {
            continue;
        }
        if line.starts_with('[') {
            section = line.to_string();
            continue;
        }
        if section == "[Service]" {
            let (k, v) = line.split_once('=').unwrap();
            out.entry(k.into()).or_default().push(v.into());
        }
    }
    out
}

fn one<'a>(s: &'a BTreeMap<String, Vec<String>>, key: &str) -> &'a str {
    let v = s.get(key).unwrap_or_else(|| panic!("{key} missing"));
    assert_eq!(v.len(), 1, "{key} set more than once");
    &v[0]
}

#[test]
fn units_keep_their_least_privilege_settings() {
    for (unit, user, families) in [
        (
            "chimera-sensor.service",
            "chimera-sensor",
            "AF_INET AF_INET6",
        ),
        (
            "chimera-ship.service",
            "chimera-ship",
            "AF_INET AF_INET6 AF_UNIX",
        ),
    ] {
        let s = service(unit);
        assert_eq!(one(&s, "User"), user, "{unit}");
        assert_eq!(one(&s, "Group"), user, "{unit}");
        for (k, v) in [
            ("NoNewPrivileges", "yes"),
            ("ProtectSystem", "strict"),
            ("ProtectHome", "yes"),
            ("PrivateTmp", "yes"),
            ("PrivateDevices", "yes"),
            ("CapabilityBoundingSet", ""),
            ("AmbientCapabilities", ""),
            ("RestrictSUIDSGID", "yes"),
            ("RestrictNamespaces", "yes"),
            ("MemoryDenyWriteExecute", "yes"),
            ("LockPersonality", "yes"),
            ("ProtectKernelTunables", "yes"),
            ("ProtectKernelModules", "yes"),
            ("ProtectControlGroups", "yes"),
            ("SystemCallArchitectures", "native"),
            ("UMask", "0077"),
            ("RestrictAddressFamilies", families),
        ] {
            assert_eq!(one(&s, k), v, "{unit}: {k}");
        }
        // Writable paths come only from StateDirectory=; nothing else is opened up.
        for k in [
            "ReadWritePaths",
            "PrivateNetwork",
            "User=root",
            "DynamicUser",
        ] {
            assert!(!s.contains_key(k), "{unit}: {k}");
        }
        let exec = one(&s, "ExecStart");
        assert!(!exec.contains("--allow-root"), "{unit}: {exec}");
        assert!(
            s["SystemCallFilter"]
                .iter()
                .any(|f| f.starts_with('~') && f.contains("@privileged")),
            "{unit}"
        );
    }
    let sensor = service("chimera-sensor.service");
    assert_eq!(
        one(&sensor, "StateDirectory"),
        "chimera-sensor chimera-sensor/state chimera-sensor/spool"
    );
    let ship = service("chimera-ship.service");
    assert_eq!(one(&ship, "StateDirectory"), "chimera-ship");
    // The only capability ever granted, and only in the optional low-ports drop-in.
    let low = std::fs::read_to_string(dir().join("low-ports.conf.example")).unwrap();
    assert!(low.contains("CapabilityBoundingSet=CAP_NET_BIND_SERVICE\n"));
    assert!(low.contains("AmbientCapabilities=CAP_NET_BIND_SERVICE\n"));
}

/// Whether the score check must run here. On the Linux CI runner (`GITHUB_ACTIONS=true`), or with
/// `CHIMERA_REQUIRE_SYSTEMD_ANALYZE=1`, a missing or failing `systemd-analyze` is an error, not a skip.
fn systemd_analyze_required() -> bool {
    let set = |name: &str, value: &str| std::env::var(name).is_ok_and(|v| v == value);
    set("CHIMERA_REQUIRE_SYSTEMD_ANALYZE", "1")
        || (cfg!(target_os = "linux") && set("GITHUB_ACTIONS", "true"))
}

/// Runs where `systemd-analyze security --offline` works. Required (fails loudly) on the Linux CI runner; skipped
/// with a message elsewhere.
#[test]
fn units_score_low_on_systemd_analyze_security() {
    let required = systemd_analyze_required();
    for unit in ["chimera-sensor.service", "chimera-ship.service"] {
        let path = dir().join(unit).canonicalize().unwrap();
        let out = match std::process::Command::new("systemd-analyze")
            .args(["security", "--offline=true", "--no-pager"])
            .arg(&path)
            .output()
        {
            Ok(out) => out,
            Err(e) => {
                assert!(
                    !required,
                    "systemd-analyze is required here but could not run: {e}"
                );
                eprintln!("systemd-analyze not available; skipped: {e}");
                return;
            }
        };
        let text = String::from_utf8_lossy(&out.stdout);
        let Some(line) = text.lines().find(|l| l.contains("Overall exposure level")) else {
            let detail = format!(
                "status {:?}, stderr: {}",
                out.status.code(),
                String::from_utf8_lossy(&out.stderr)
            );
            assert!(
                !required,
                "systemd-analyze security is required here but did not score {unit}: {detail}"
            );
            eprintln!("systemd-analyze security did not run here; skipped: {detail}");
            return;
        };
        // Visible with --nocapture, and in the CI log when the test fails.
        eprintln!("{unit}: {}", line.trim());
        let score: f64 = line
            .split(':')
            .nth(1)
            .unwrap()
            .split_whitespace()
            .next()
            .unwrap()
            .parse()
            .unwrap();
        assert!(score <= MAX_EXPOSURE, "{unit}: {line}");
    }
}
