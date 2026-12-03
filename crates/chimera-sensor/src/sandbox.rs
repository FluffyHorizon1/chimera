//! In-process Landlock confinement of the sensor (#111, ADR 0003). Linux only; best effort.
//!
//! After start-up (identity, signing key and capture key loaded, listeners bound, spool directory created) the sensor
//! restricts itself, for the rest of its life, to
//!
//! - reading, writing, creating and deleting files in the **spool directory**,
//! - reading the **shipper state directory** (`spool.ship_state_dir`, the shipper's cursor), and
//! - nothing else on the file system, and **no outbound TCP connections** (Landlock ABI v4 or later).
//!
//! The decoys only ever `accept()`; the sensor never connects out (#18), so the connect rule costs nothing. A
//! compromised process is left with the spool directory and the sockets it already holds.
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
    /// Directories the process may read, write, create files in and delete files from.
    pub read_write: Vec<PathBuf>,
    /// Directories the process may only read.
    pub read_only: Vec<PathBuf>,
}

/// What [`apply`] did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Outcome {
    /// `landlock = "off"`.
    Disabled,
    /// Every requested restriction is enforced. `abi` is the Landlock ABI level in use.
    Enforced { abi: String },
    /// Some restrictions are enforced; the kernel lacks others (for example the TCP connect rule before ABI v4).
    Partial { abi: String },
    /// Landlock is not available here (`reason` says why); nothing was restricted.
    Unavailable { reason: String },
}

/// Restrict this process as described by `plan`. Irreversible. Call once, after every file the sensor will need has
/// been opened or created and every listener is bound.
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

#[cfg(target_os = "linux")]
mod imp {
    use anyhow::{Context, Result};
    use landlock::{
        ABI, Access, AccessFs, AccessNet, CompatLevel, Compatible, LandlockStatus, PathBeneath,
        PathFd, Ruleset, RulesetAttr, RulesetCreatedAttr, RulesetStatus,
    };

    use super::{Outcome, Plan};

    /// The ABI the rules are written for. Older kernels get the subset they know (best effort); newer ones are used
    /// as v4 here, so a kernel update never widens what the sensor is allowed.
    const TARGET: ABI = ABI::V4;

    pub fn restrict(hard: bool, plan: &Plan) -> Result<Outcome> {
        let level = if hard {
            CompatLevel::HardRequirement
        } else {
            CompatLevel::BestEffort
        };
        let all_fs = AccessFs::from_all(TARGET);
        let read = AccessFs::ReadFile | AccessFs::ReadDir;
        // Spool files are appended to, created, and deleted by retention; nothing is renamed or linked.
        let write = read
            | AccessFs::WriteFile
            | AccessFs::MakeReg
            | AccessFs::RemoveFile
            | AccessFs::Truncate;

        let mut ruleset = Ruleset::default()
            .set_compatibility(level)
            .handle_access(all_fs)
            .context("handling file system access")?
            // No access rule is added for ConnectTcp, so every outbound TCP connection is refused.
            .handle_access(AccessNet::ConnectTcp)
            .context("handling TCP connect access")?
            .create()
            .context("creating the ruleset")?;
        for (paths, access) in [(&plan.read_write, write), (&plan.read_only, read)] {
            for path in paths {
                let fd = PathFd::new(path)
                    .with_context(|| format!("opening {} for the ruleset", path.display()))?;
                ruleset = ruleset
                    .add_rule(PathBeneath::new(fd, access))
                    .with_context(|| format!("adding a rule for {}", path.display()))?;
            }
        }
        let status = ruleset.restrict_self().context("applying the ruleset")?;
        let abi = match status.landlock {
            LandlockStatus::Available {
                effective_abi,
                kernel_abi: None,
            } => format!("{effective_abi}"),
            LandlockStatus::Available {
                effective_abi,
                kernel_abi: Some(k),
            } => format!("{effective_abi} (kernel {k})"),
            LandlockStatus::NotEnabled => {
                return Ok(Outcome::Unavailable {
                    reason: "Landlock is supported by the kernel but not enabled".into(),
                });
            }
            LandlockStatus::NotImplemented => {
                return Ok(Outcome::Unavailable {
                    reason: "this kernel has no Landlock".into(),
                });
            }
        };
        Ok(match status.ruleset {
            RulesetStatus::FullyEnforced => Outcome::Enforced { abi },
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
