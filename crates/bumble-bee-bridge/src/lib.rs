//! `bumble-bee-bridge`: the per-node component of Bumble Bee ([ADR 0010](../../../docs/adr/0010-bumble-bee-companion.md)).
//!
//! It reads third-party honeypot JSON events on loopback, maps them to `chimera.event/1` and signs each event with the
//! node's own key. **Lab only:** nothing in this crate opens an outbound connection, and no Bumble Bee node is exposed
//! before the #49 gate.
//!
//! This module set is built in steps: [`state`] holds the node identity and signing key (#220).

pub mod state;
