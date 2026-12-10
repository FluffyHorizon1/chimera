# Bumble Bee bridge (lab only)

`crates/bumble-bee-bridge` is the per-node component of Bumble Bee, a companion of Chimera
([ADR 0010](adr/0010-bumble-bee-companion.md), proposed). It turns third-party honeypot JSON events into signed
`chimera.event/1` records. **Lab only:** it is built and tested on loopback. No Bumble Bee node is deployed or exposed
before the [#49](https://github.com/FluffyHorizon1/chimera/issues/49) gate and the Bumble Bee sign-off in #224, and the
work is subject to legal conditions.

## Node identity and signing key (#220)

Each node has its own identity and key in its state directory, with the [ADR 0008](adr/0008-sensor-identity.md) and
[ADR 0002](adr/0002-event-signing.md) rules:

| File | Content | Rules |
| --- | --- | --- |
| `sensor-id` | One random UUID v4, lowercase hyphenated | Created once per node; never derived from a hostname or address; never copied between nodes. |
| `signing-key` | `chimera.signing-key/1`, `sensor_id=<id>`, `ed25519_seed=<64 hex>` (the sensor's format) | One Ed25519 key per node, bound to its `sensor_id`: a key copied from another node is refused. |

The state directory is created owner-only (`0700` on Unix; restricted to the running account on Windows). A key file
that a group or other user can read or write is refused. Both files are created atomically and never replaced: a
corrupt, unsafe or mismatched file stops the bridge, and error messages name the file, never its content. The
password capture (HMAC) key is a separate file and is never used for signing.

### Enrolment record

The internal collector enrols each node from one JSON object with public data only:

```json
{
  "format": "bumble-bee.enrolment/1",
  "tenant": "<tenant slug>",
  "sensor_id": "<UUID v4>",
  "alg": "ed25519",
  "key_id": "ed25519:<32 hex digits>",
  "public_key": "<base64url public key>",
  "software": "bumble-bee-bridge <version>"
}
```

`key_id` and `public_key` use the same encoding as the sensor (`chimera_event::signing`). The collector verifies each
event's `sig` against the key enrolled for its `sensor_id` and `tenant`. Revoking one node's key does not affect any
other node.

### Scheduled rebuilds

Nodes are rebuilt from a golden image on a schedule. Options (ADR 0010; the choice is the owner's):

1. **Recommended:** keep the state directory on a small persistent volume that the rebuild does not wipe and that is
   excluded from provider backups. Identity and key survive rebuilds; nothing is enrolled again.
2. A new identity and key per rebuild, with automated enrolment at the collector and retirement of old identities.
3. Not recommended: re-provisioning the same key from outside the node, because the signing key would then exist off
   the node.
