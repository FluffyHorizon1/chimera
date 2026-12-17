//! In-process Landlock confinement of the shipper (#111, ADR 0003). Linux only; best effort. The same modes and
//! outcomes as the sensor's (`chimera_sensor::sandbox`).
//!
//! After start-up (configuration, sensor identity and TLS material loaded, the state directory prepared, the metrics
//! listener bound) the shipper restricts itself, for the rest of its life, to
//!
//! - reading, writing, creating, renaming within and deleting files in its **state directory** (the cursor),
//! - reading the sensor's **spool directory**,
//! - reading the TLS files again, when `siem.crl_file` is set (they are re-read on every connection),
//! - reading the name-resolution files and libraries, when `siem.host` is a name rather than an IP address,
//! - nothing else on the file system, and **outbound TCP connections only to the SIEM port** (and port 53, the
//!   DNS-over-TCP fallback, when `siem.host` is a name) on Landlock ABI v4 or later. Landlock rules cover ports, not
//!   addresses: the shipper's own code still connects to `siem.host` only.
//! - **TCP `bind` only on the metrics port**, when it is enabled (ABI v4).
//!
//! The newer layers are best effort in every mode: device ioctls (ABI v5), and abstract UNIX sockets and signals outside
//! the sandbox (ABI v6). `required` insists on the core set above, not on these.
//!
//! Landlock is an optional layer on top of the supported confinement (the hardened systemd units, docs/DEPLOYMENT.md).
//! On a kernel without Landlock, or with fewer features than requested, `auto` carries on with what the kernel gives
//! and logs what is missing; `required` refuses to start. Other platforms have no Landlock: `auto` logs that, and
//! `required` refuses to start. The restriction cannot be lifted by the process once applied.

use std::path::PathBuf;

use anyhow::Result;
use serde::Deserialize;

/// `[sandbox] landlock`: what to do about in-process Landlock confinement.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LandlockMode {
    /// Apply it where the kernel supports it, and carry on (with a warning) where it does not. The default.
    #[default]
    Auto,
    /// Do not apply it.
    Off,
    /// Apply it, completely, or refuse to start.
    Required,
}

impl LandlockMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::Off => "off",
            Self::Required => "required",
        }
    }
}

/// What the restriction allows.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Plan {
    /// Directories the process may read, write, create files in, rename files within and delete files from.
    pub read_write: Vec<PathBuf>,
    /// Directories (everything beneath them) or single files the process may only read.
    pub read_only: Vec<PathBuf>,
    /// TCP ports the process may connect to. Every other outbound TCP connection is refused.
    pub connect_ports: Vec<u16>,
    /// TCP ports the process may bind a listener to (the metrics port, when enabled). Every other TCP `bind` is
    /// refused.
    pub bind_ports: Vec<u16>,
}

/// What [`apply`] did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Outcome {
    /// `landlock = "off"`.
    Disabled,
    /// Every restriction the core set asks for is enforced (file system, TCP connect and bind). `abi` is the
    /// Landlock ABI level in use. The newer layers are best effort in every mode: `ioctl` is set when device ioctls
    /// are restricted (ABI v5), `scoped` when abstract UNIX sockets and signals outside the sandbox are out of reach
    /// (ABI v6).
    Enforced {
        abi: String,
        ioctl: bool,
        scoped: bool,
    },
    /// Some of the core restrictions are enforced; the kernel lacks others (for example the TCP rules before ABI v4).
    Partial { abi: String },
    /// Landlock is not available here (`reason` says why); nothing was restricted.
    Unavailable { reason: String },
}

/// Restrict this process as described by `plan`. Irreversible. Call once, after start-up.
///
/// # Errors
/// With [`LandlockMode::Required`]: when the restriction is not completely enforced. With [`LandlockMode::Auto`]
/// this does not fail; problems are reported in the [`Outcome`].
pub fn apply(mode: LandlockMode, plan: &Plan) -> Result<Outcome> {
    if mode == LandlockMode::Off {
        return Ok(Outcome::Disabled);
    }
    let outcome = imp::restrict(mode == LandlockMode::Required, plan);
    match (&outcome, mode) {
        (Ok(Outcome::Enforced { .. }), _) => outcome,
        (Ok(other), LandlockMode::Required) => {
            anyhow::bail!(
                "sandbox.landlock = \"required\" but Landlock is not completely enforced ({other:?}); use \"auto\" \
                 or \"off\", or run on a kernel with Landlock ABI v4 or later"
            )
        }
        (Ok(_), _) => outcome,
        (Err(e), LandlockMode::Required) => {
            anyhow::bail!("sandbox.landlock = \"required\" but Landlock failed: {e:#}")
        }
        (Err(e), _) => Ok(Outcome::Unavailable {
            reason: format!("{e:#}"),
        }),
    }
}

/// Files the C library reads to resolve a host name. Those that exist are allowed read-only when `siem.host` is a
/// name. Name-service modules are loaded from the library directories in [`RESOLVER_LIB_DIRS`].
pub const RESOLVER_FILES: &[&str] = &[
    "/etc/resolv.conf",
    "/etc/hosts",
    "/etc/nsswitch.conf",
    "/etc/host.conf",
    "/etc/gai.conf",
    "/etc/services",
    "/etc/ld.so.cache",
];

/// Library directories (read-only) for the name-service modules the C library loads on its first lookup.
pub const RESOLVER_LIB_DIRS: &[&str] = &["/lib", "/lib64", "/usr/lib", "/usr/lib64"];

/// The `Seccomp:` mode (0 off, 1 strict, 2 filter) from the text of `/proc/self/status`.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn seccomp_mode(status: &str) -> Option<u8> {
    status
        .lines()
        .find_map(|l| l.strip_prefix("Seccomp:"))
        .and_then(|v| v.trim().parse().ok())
}

/// Context for a failed Landlock ruleset setup. A seccomp filter that omits `SystemCallFilter=@sandbox` makes the
/// `landlock_*` calls fail, and the crate reports that as incompatible access rights rather than as a missing
/// syscall. Name the filter so the refusal says why (`required` under the real units, #254).
///
/// Used from the Linux ruleset path and from unit tests. A non-test Windows build of the library does not call it.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn landlock_failure_note(what: &str, proc_status: Option<&str>) -> String {
    if proc_status.and_then(seccomp_mode) == Some(2) {
        format!(
            "{what}: the seccomp filter on this process refuses the landlock_* system calls \
             (with systemd, allow `SystemCallFilter=@sandbox`)"
        )
    } else {
        what.to_string()
    }
}

/// [`landlock_failure_note`] for this process.
#[cfg(target_os = "linux")]
fn landlock_failure_context(what: &str) -> String {
    let status = std::fs::read_to_string("/proc/self/status").ok();
    landlock_failure_note(what, status.as_deref())
}

#[cfg(target_os = "linux")]
mod imp {
    use anyhow::{Context, Result};
    use landlock::{
        ABI, Access, AccessFs, AccessNet, BitFlags, CompatLevel, Compatible, LandlockStatus,
        NetPort, PathBeneath, PathFd, Ruleset, RulesetAttr, RulesetCreatedAttr, RulesetStatus,
        Scope,
    };

    use super::{Outcome, Plan};

    /// The ABI the rules are written for. Older kernels get the subset they know (best effort); newer ones are used
    /// as v4 here, so a kernel update never widens what the shipper is allowed.
    const TARGET: ABI = ABI::V4;

    pub fn restrict(hard: bool, plan: &Plan) -> Result<Outcome> {
        let level = if hard {
            CompatLevel::HardRequirement
        } else {
            CompatLevel::BestEffort
        };
        let all_fs = AccessFs::from_all(TARGET);
        let read_file = BitFlags::from(AccessFs::ReadFile);
        let read = read_file | AccessFs::ReadDir;
        // The cursor is written to a temporary file, then renamed over the old one in the same directory.
        let write = read
            | AccessFs::WriteFile
            | AccessFs::MakeReg
            | AccessFs::RemoveFile
            | AccessFs::Truncate;

        let mut ruleset = Ruleset::default()
            .set_compatibility(level)
            .handle_access(all_fs)
            .with_context(|| super::landlock_failure_context("handling file system access"))?
            .handle_access(AccessNet::from_all(TARGET))
            .with_context(|| {
                super::landlock_failure_context("handling TCP connect and bind access")
            })?
            // The newer layers are best effort even for `required`: device ioctls (ABI v5), then abstract UNIX
            // sockets and signals outside the sandbox (ABI v6). A kernel without them simply goes without.
            .set_compatibility(CompatLevel::BestEffort)
            .handle_access(AccessFs::IoctlDev)
            .context("handling device ioctl access")?
            .scope(Scope::from_all(ABI::V6))
            .context("scoping UNIX sockets and signals")?
            .create()
            .with_context(|| super::landlock_failure_context("creating the ruleset"))?;
        for (paths, access) in [(&plan.read_write, write), (&plan.read_only, read)] {
            for path in paths {
                let fd = PathFd::new(path)
                    .with_context(|| format!("opening {} for the ruleset", path.display()))?;
                // A rule on a file may only carry file rights.
                let access = if path.is_dir() { access } else { read_file };
                ruleset = ruleset
                    .add_rule(PathBeneath::new(fd, access))
                    .with_context(|| format!("adding a rule for {}", path.display()))?;
            }
        }
        for &port in &plan.connect_ports {
            ruleset = ruleset
                .add_rule(NetPort::new(port, AccessNet::ConnectTcp))
                .with_context(|| format!("adding a connect rule for TCP port {port}"))?;
        }
        for &port in &plan.bind_ports {
            ruleset = ruleset
                .add_rule(NetPort::new(port, AccessNet::BindTcp))
                .with_context(|| format!("adding a bind rule for TCP port {port}"))?;
        }
        let status = ruleset.restrict_self().context("applying the ruleset")?;
        let (abi, level) = match status.landlock {
            LandlockStatus::Available {
                effective_abi,
                kernel_abi: None,
            } => (format!("{effective_abi}"), effective_abi),
            LandlockStatus::Available {
                effective_abi,
                kernel_abi: Some(k),
            } => (format!("{effective_abi} (kernel {k})"), effective_abi),
            LandlockStatus::NotEnabled => {
                return Ok(Outcome::Unavailable {
                    reason: "Landlock is supported by the kernel but not enabled".into(),
                });
            }
            LandlockStatus::NotImplemented => {
                // The probe reports "not implemented" for a refused call as well as for a missing one. A process
                // under a seccomp filter (a systemd `SystemCallFilter=`, a container profile) is the usual refuser.
                let filtered = std::fs::read_to_string("/proc/self/status")
                    .ok()
                    .and_then(|t| super::seccomp_mode(&t))
                    == Some(2);
                return Ok(Outcome::Unavailable {
                    reason: if filtered {
                        "Landlock is unavailable: this kernel has no Landlock, or the seccomp filter on this process \
                         refuses the landlock_* system calls (with systemd, allow `SystemCallFilter=@sandbox`)"
                            .into()
                    } else {
                        "this kernel has no Landlock".into()
                    },
                });
            }
        };
        let (ioctl, scoped) = (level >= ABI::V5, level >= ABI::V6);
        Ok(match status.ruleset {
            RulesetStatus::FullyEnforced => Outcome::Enforced { abi, ioctl, scoped },
            // The core set is complete from ABI v4; only the best-effort layers above it are missing.
            RulesetStatus::PartiallyEnforced if level >= ABI::V4 => {
                Outcome::Enforced { abi, ioctl, scoped }
            }
            RulesetStatus::PartiallyEnforced => Outcome::Partial { abi },
            RulesetStatus::NotEnforced => Outcome::Unavailable {
                reason: "the kernel supports none of the requested restrictions".into(),
            },
        })
    }
}

#[cfg(not(target_os = "linux"))]
mod imp {
    use anyhow::Result;

    use super::{Outcome, Plan};

    pub fn restrict(_hard: bool, _plan: &Plan) -> Result<Outcome> {
        Ok(Outcome::Unavailable {
            reason: "Landlock exists on Linux only".into(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_the_seccomp_mode_from_proc_status() {
        assert_eq!(
            seccomp_mode("Name:\tx\nSeccomp:\t2\nSeccomp_filters:\t1\n"),
            Some(2)
        );
        assert_eq!(seccomp_mode("Seccomp:\t0\n"), Some(0));
        assert_eq!(seccomp_mode("Name:\tx\n"), None);
    }

    #[test]
    fn a_seccomp_filter_is_named_when_landlock_setup_fails() {
        let filtered = "Name:\tx\nSeccomp:\t2\n";
        let note = landlock_failure_note("handling file system access", Some(filtered));
        assert!(note.contains("handling file system access"), "{note}");
        assert!(note.contains("seccomp filter"), "{note}");
        assert!(note.contains("SystemCallFilter=@sandbox"), "{note}");
        assert_eq!(
            landlock_failure_note("handling file system access", Some("Seccomp:\t0\n")),
            "handling file system access"
        );
        assert_eq!(
            landlock_failure_note("creating the ruleset", None),
            "creating the ruleset"
        );
    }

    #[test]
    fn off_does_nothing() {
        assert_eq!(
            apply(LandlockMode::Off, &Plan::default()).unwrap(),
            Outcome::Disabled
        );
    }

    #[test]
    fn modes_parse_from_toml() {
        #[derive(Deserialize)]
        struct T {
            m: LandlockMode,
        }
        for (text, mode) in [
            ("auto", LandlockMode::Auto),
            ("off", LandlockMode::Off),
            ("required", LandlockMode::Required),
        ] {
            let t: T = toml::from_str(&format!("m = \"{text}\"")).unwrap();
            assert_eq!(t.m, mode);
            assert_eq!(mode.as_str(), text);
        }
        assert!(toml::from_str::<T>("m = \"on\"").is_err());
    }
}
