# ADR 0010: Bumble Bee as a companion of Chimera

- Status: accepted (issue #217, accepted by the project owner)
- Scope: how Bumble Bee honeypot nodes relate to Chimera, where the bridge code lives, how credentials and
  identity are handled on a node, and which gate applies before any node is exposed

No node is exposed before the #49 gate and the separate Bumble Bee sign-off in #224.

Bumble Bee is a planned network of honeypot nodes. This ADR does not authorise any deployment, purchase or internet
exposure. Every Bumble Bee node falls under the [#49](https://github.com/FluffyHorizon1/chimera/issues/49)
exposure gate ([ADR 0009](0009-loopback-default-and-exposure.md)), and the work is subject to legal conditions.
Until then, all Bumble Bee code is built and tested in the lab, on loopback.

## Context

The nodes run third-party low-interaction honeypots (Cowrie, Heralding and OpenCanary). Their events should arrive
in the same `chimera.event/1` format as Chimera's own decoys, signed per node, so that one consumer can read both.
The honeypots are Python programs with their own logging, and some of their default outputs write credentials in
cleartext. Chimera's safety model (DESIGN §2) forbids `unsafe` code and keeps decoys as bounded state machines.
The nodes are disposable and rebuilt on a schedule from a golden image.

## Options

1. **A module inside `chimera-sensor`.** One binary, but third-party internet-facing code and a different
   lifecycle would sit inside the crate that ships to client networks.
2. **A companion.** The honeypots run on separate nodes. A new Rust component, `bumble-bee-bridge`, runs beside them,
   reads their JSON events on loopback, maps them to `chimera.event/1` and signs each event with the node's own key.
   It links `chimera-event` only and does not change the `chimera-sensor` decoys.

Code location: (a) a new workspace crate `crates/bumble-bee-bridge` in this repository, which keeps the schema and
signing code in step and reuses the seven required checks; or (b) a separate repository.

## Decision

- **Companion (option 2)**, with the code in a new workspace crate (option a). The crate depends on `chimera-event`
  and does not depend on `chimera-sensor` or `chimera-ship`.
- **Intake:** newline-delimited JSON on a loopback-only TCP listener, with a line-size cap and a connection cap.
  Non-loopback addresses are refused at config load; there is no `expose` opt-in for the intake. Over-long or
  malformed lines and unknown source event types are dropped and counted, never guessed.
- **Credentials:** a password is recorded only as HMAC-SHA256 plus length with a `key_id`, the
  [ADR 0007](0007-password-capture-mode.md) default. `plain` is refused by the bridge. The cleartext exists only in
  memory while a line is mapped and is never written to the spool, the bridge's logs or any other file. This is a
  release blocker for the bridge, enforced by tests that feed a canary password and scan every file the bridge
  wrote, and its log output, for it.
- **Honeypot configuration:** credential-bearing file logs are off or on memory-backed storage, third-party
  output and alert plugins are off, downloads are off, and Cowrie denies every login.
- **Node-side spool:** signed JSONL on memory-backed storage, shipped continuously. Unshipped events are lost if a
  node reboots or is rebuilt; the bridge reports what it can in `sensor.health`. Keeping the spool on persistent
  storage instead is a data-protection decision (#223), not an engineering default.
- **Identity and signing:** one UUID v4 `sensor_id` and one Ed25519 signing key per node, created and checked with
  the [ADR 0008](0008-sensor-identity.md) rules and used with [ADR 0002](0002-event-signing.md) signing. Never
  derived from a hostname or address, and never copied between nodes. The capture (HMAC) key is separate from the
  signing key. Revoking one node does not affect the others.
- **Identity across scheduled rebuilds:** recommended, keep the state directory on a small persistent volume that the
  rebuild does not wipe and that is excluded from provider backups; otherwise, a new identity per rebuild with
  automated enrolment. Re-provisioning the same key from outside the node is not recommended, because the signing
  key would then exist off the node.
- **Transport to the collector:** not built in this phase. When it is, the preferred route is the
  `transport::Connector` seam in [ADR 0001](0001-crate-layout.md) with the existing spool reader and cursor; a
  separate small shipper is the fallback if that seam does not fit.
- **Event contract:** sources are mapped to existing `chimera.event/1` kinds only. Gaps (new `method` or
  `sensor.decoy` values, new kinds) are proposals for agreement with the SIEM (#226) and are not added before then.

## Decided points

The project owner accepted this ADR with these points, which settle the open questions above. Where a point
differs from a recommendation in the Decision section, the point applies.

- **Identity per rebuild:** every rebuild creates a new Ed25519 signing key and a new UUID v4 `sensor_id`. The
  state directory is not kept across rebuilds and keys are not re-provisioned from outside the node.
- **Memory-only spool:** the node-side spool stays on memory-backed storage, so unshipped events are lost on a
  rebuild.
- **Lab use only:** Bumble Bee is built and tested in the lab, with no SMB service.
- **Exposure:** any exposure or production use needs the separate
  [#49](https://github.com/FluffyHorizon1/chimera/issues/49) sign-off. This ADR does not give it.

## Consequences

- Chimera releases are not held up by Bumble Bee, and Chimera's progress does not clear any Bumble Bee gate.
- The bridge is tested and fuzzed like the sensor (#225), and its credential handling is tested as a release
  blocker.
- Deploy layout, reference units and the egress checklist are documentation only (#221, #222).
- Data-protection inputs are tracked in #223 and the exposure linkage in #224. No exposure date is set here.
