//! `bumble-bee-bridge`: the per-node component of Bumble Bee (ADR 0010, `docs/adr/0010-bumble-bee-companion.md`).
//!
//! It reads third-party honeypot JSON events on a loopback-only intake, maps them to `chimera.event/1` and signs
//! each event with the node's own key ([`state`]). **Lab only:** the bridge opens no outbound connection (enforced
//! by `clippy.toml` in this crate), accepts `environment = "lab"` only, and no Bumble Bee node is exposed before the
//! #49 gate and the Bumble Bee sign-off (#224).
//!
//! **Release blocker:** no cleartext password is ever written ([`capture`]).

pub mod bridge;
pub mod capture;
pub mod config;
pub mod cowrie;
pub mod heralding;
pub mod intake;
pub mod opencanary;
pub mod sources;
pub mod spool;
pub mod state;
