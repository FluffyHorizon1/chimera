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

/// Runs only where `systemd-analyze security --offline` works (a systemd host, such as the Linux CI runner).
#[test]
fn units_score_low_on_systemd_analyze_security() {
    for unit in ["chimera-sensor.service", "chimera-ship.service"] {
        let path = dir().join(unit).canonicalize().unwrap();
        let Ok(out) = std::process::Command::new("systemd-analyze")
            .args(["security", "--offline=true", "--no-pager"])
            .arg(&path)
            .output()
        else {
            eprintln!("systemd-analyze not available; skipped");
            return;
        };
        let text = String::from_utf8_lossy(&out.stdout);
        let Some(line) = text.lines().find(|l| l.contains("Overall exposure level")) else {
            eprintln!(
                "systemd-analyze security did not run here; skipped: {}",
                String::from_utf8_lossy(&out.stderr)
            );
            return;
        };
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
