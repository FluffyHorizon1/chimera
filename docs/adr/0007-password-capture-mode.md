# ADR 0007: Password and raw-input capture mode

- Status: accepted (issue #24, owner-approved default; recorded after the fact)
- Scope: how a decoy records a password, and the raw input that may contain one

This ADR records a decision that was already made and implemented. Sources: [#24](https://github.com/FluffyHorizon1/chimera/issues/24)
(the decision and its decision comment), with the event fields agreed with the SIEM side in #8 and #10.

## Context

Decoys see attacker-supplied credentials. Storing them in clear text makes the spool a store of real third-party
passwords, which is personal data and a liability, and most of the analytic value (repeat use of the same
password, reuse across sensors) survives if the value is only comparable, not readable. The first implementation
stored passwords in clear text (`plain`) by default.

## Options

1. **Clear text by default.** Most useful to an analyst, worst for data protection and for a stolen spool.
2. **Unkeyed hash (SHA-256).** Not readable at a glance, but a short or common password is recovered by guessing.
3. **Keyed hash (HMAC-SHA256 with a per-deployment key) and the length.** Values are comparable within one
   deployment and cannot be guessed offline without the key.
4. **Length only (`none`).** Smallest footprint; loses comparability.

## Decision

- The default is **`hmac_sha256`**: the value is HMAC-SHA256 over the exact bytes received, under a per-deployment
  key, recorded with the byte length and the `key_id` of the key used. The same rule applies to the raw input of a
  session, which can contain a password.
- **`none`** records the length only. `omit` is still accepted as a legacy alias; the shipper rewrites it to `none`
  on the way to the SIEM, which requires that value.
- **`plain`** stores the bytes and is an explicit opt-in: it needs `capture.allow_plain = true`, is rejected at
  config validation without it, and logs a warning at every start. It is for approved lab exercises only.
- The unkeyed `sha256` mode is deprecated and refused.
- Key management: `chimera-sensor gen-key` writes the key to a file that must be owner-only on Unix; the key is
  loaded at start, never logged and never put in an event. `capture.key_id` is an operator-chosen label that is
  changed whenever the key is rotated. A deployment without a usable key does not start in this mode.
- The same rule covers every decoy that captures a password, including the SSH decoy's password and
  keyboard-interactive rounds (#22): one keyed hash of the exact bytes, under the same `key_id`.

## Consequences

- The default configuration needs a key file; `chimera.example.toml` and the README say so, and tests cover the
  default, the rejection of `plain` without `allow_plain` and the start-up warning.
- Hashes are comparable only within one key. Rotating the key breaks comparison across the rotation, which is
  intended; the `key_id` records which key was used.
- The capture key is an asset: whoever holds it can test guesses against recorded hashes ([THREAT_MODEL.md](../THREAT_MODEL.md)).
- A change that stores more of a credential than this ADR allows needs a new ADR and the data-protection decision
  under #39.
