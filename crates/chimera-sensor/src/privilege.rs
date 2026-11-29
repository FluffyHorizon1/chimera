//! Refuse to serve decoys as root or Administrator (#17).
//!
//! Decoys face hostile traffic. They need no privilege: the default ports are unprivileged, and a low port is reached
//! by port forwarding or, under systemd, `CAP_NET_BIND_SERVICE` alone (`packaging/systemd`). `chimera-sensor run`
//! therefore refuses to start when it runs as root (effective UID 0) on Unix or elevated (Administrator or
//! LocalSystem) on Windows, unless the operator passes `--allow-root` explicitly.

use anyhow::{Result, bail};

/// How the process runs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Privilege {
    Unprivileged,
    /// Effective UID 0 (Unix).
    Root,
    /// An elevated token: Administrator or LocalSystem (Windows).
    Administrator,
}

/// Test-only: when set to `1`, [`current`] reports [`Privilege::Root`]. It can only make the sensor refuse to start,
/// never allow it, so that the refusal can be tested without running the tests as root.
pub const SIMULATE_ENV: &str = "CHIMERA_TEST_SIMULATE_PRIVILEGED";

/// The current process's privilege.
pub fn current() -> Privilege {
    if std::env::var_os(SIMULATE_ENV).is_some_and(|v| v == "1") {
        return Privilege::Root;
    }
    os_privilege()
}

#[cfg(unix)]
fn os_privilege() -> Privilege {
    if rustix::process::geteuid().is_root() {
        Privilege::Root
    } else {
        Privilege::Unprivileged
    }
}

/// Without `unsafe` (forbidden in this workspace) there is no token query, so elevation is detected by a capability
/// only an elevated token has: opening the first physical disk for reading. A host without one reads as
/// unprivileged; the service guidance (a virtual service account, `docs/DEPLOYMENT.md`) is the primary control.
#[cfg(windows)]
fn os_privilege() -> Privilege {
    match std::fs::File::open(r"\\.\PhysicalDrive0") {
        Ok(_) => Privilege::Administrator,
        Err(_) => Privilege::Unprivileged,
    }
}

#[cfg(not(any(unix, windows)))]
fn os_privilege() -> Privilege {
    Privilege::Unprivileged
}

/// Refuse a privileged start unless `allow` (`--allow-root`). Returns whether the sensor runs privileged by override,
/// so the caller can log a warning.
pub fn check(privilege: Privilege, allow: bool) -> Result<bool> {
    let what = match privilege {
        Privilege::Unprivileged => return Ok(false),
        Privilege::Root => "root (effective UID 0)",
        Privilege::Administrator => "an elevated Administrator or LocalSystem account",
    };
    if !allow {
        bail!(
            "refusing to run decoys as {what}: decoys face hostile traffic and need no privilege. Run as a dedicated \
             unprivileged account (packaging/systemd, docs/DEPLOYMENT.md); use port forwarding or \
             CAP_NET_BIND_SERVICE for ports below 1024. Pass --allow-root to override (not recommended)"
        );
    }
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn privileged_starts_are_refused_unless_overridden() {
        assert!(!check(Privilege::Unprivileged, false).unwrap());
        assert!(!check(Privilege::Unprivileged, true).unwrap());
        for p in [Privilege::Root, Privilege::Administrator] {
            let err = check(p, false).unwrap_err().to_string();
            assert!(err.contains("refusing to run decoys as"), "{err}");
            assert!(err.contains("--allow-root"), "{err}");
            assert!(check(p, true).unwrap(), "override reports privileged");
        }
    }
}
