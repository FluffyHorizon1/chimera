//! Chimera sensor: decoy services that record attacker interactions as [`chimera_event::Event`]s.
//!
//! Safety rules (see `docs/DESIGN.md` §2) that every module here follows:
//!
//! - attacker input is parsed as bytes by bounded state machines and is never executed, evaluated, used as a path or
//!   forwarded;
//! - decoys only accept connections; nothing in this crate opens an outbound connection;
//! - every per-connection resource is bounded, and the event queue drops rather than blocks;
//! - every source is rate-limited and budgeted sensor-wide, with bounded tracking state ([`admission`]);
//! - captured data is stored only as inert JSON, base64 and hashes;
//! - passwords, and the raw input that contains them, are stored in the clear only under the explicit `plain` opt-in
//!   (default: keyed hash, see [`capture`]).

pub mod admission;
pub mod bind;
pub mod capture;
pub mod command;
pub mod config;
pub mod handshake_rate;
pub mod http;
pub mod identity;
pub mod key;
pub mod limits;
pub mod logging;
pub mod metrics;
pub mod persona;
pub mod privilege;
pub mod profiles;
pub mod redact;
pub mod sandbox;
pub mod server;
pub mod signing;
pub mod sink;
pub mod spool;
pub mod ssh;
pub mod ssh_host_key;
pub mod suppression;
pub mod telnet;
#[cfg(test)]
mod test_fixtures;
