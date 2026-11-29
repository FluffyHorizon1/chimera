# ADR 0002: Per-event signatures, canonicalisation and key lifecycle

- Status: accepted (issue #57; format reviewed by the SIEM side in #8)
- Scope: the `sig` field of `chimera.event/1`, the sensor's signing key, and how the SIEM verifies

## Context

The project owner decided that every event carries a per-sensor signature and that signatures are required before
production ingest, on top of mutual TLS and the agent-protocol HMAC. Transport security protects a connection; a
per-event signature lets the SIEM attribute each record to one enrolled sensor and tenant end to end, including after
it has been spooled, shipped and stored.

## Decision

- **Scheme.** Pure Ed25519 (RFC 8032), one key per sensor. Small keys and signatures, deterministic signing (no
  per-signature randomness to get wrong), and constant-time implementations on both sides.
- **Signing input.** The RFC 8785 (JCS) canonical JSON of the whole event object with its top-level `sig` member
  removed, as UTF-8. Unknown fields are covered. Numbers are restricted to integers within ±(2^53−1) and duplicate
  member names are invalid, so every implementation produces the same bytes. Verifiers work on the received JSON
  text, never on a re-serialised typed event. `alg` and `key_id` are not signed; the key is selected by `key_id`.
- **Encoding.** `sig` = `{alg: "ed25519", key_id, value}`, `value` the 64-byte signature in unpadded base64url.
  Verifiers use strict verification (no small-order keys, canonical `S`, canonical base64).
- **`key_id`.** `ed25519:` + the first 16 bytes of SHA-256 of the public key, hex. Deterministic and derived only from
  the public key: the SIEM can recompute it, rotation always changes it, and it carries no other information. Trust
  comes from the enrolment registry (`key_id` → public key, `sensor_id`, tenant), never from the label.
- **Where signing happens.** In the sensor's spool writer, as each event is serialised: the event becomes a JSON
  value once, is signed, and that value is written. Every event in the spool and on the ship path is signed, `lab`
  and `production` alike. An event that cannot be signed is dropped and counted, never written unsigned. The signer
  refuses events naming another `sensor_id`.
- **Storage.** `<state_dir>/signing-key`, a small text file holding a format line, the `sensor_id` it belongs to
  and the 32-byte seed. Owner-only, atomic no-clobber creation, fail closed on corruption, unsafe permissions or a
  `sensor_id` mismatch (as for `sensor-id`, #13). No environment-variable or configuration source.
- **Rotation.** Two-step: `signing-key rotate` creates `signing-key.next` and prints its enrolment record; after the
  SIEM enrols it, `signing-key activate` renames it over `signing-key`, effective at the next start. Old and new keys
  overlap at the SIEM; the retired key verifies only the spooled backlog (events older than the switch) until the
  backlog has shipped, then is removed.
- **Revocation.** A SIEM registry operation: a revoked `key_id` verifies nothing, including spooled events. The sensor
  rotates immediately.
- **Shipper.** Forwards signed records byte for byte. Its legacy `omit`→`none` rewrite applies only to unsigned
  records; a signed `omit` record (never produced) is skipped.
- **Code.** `chimera_event::signing` (no I/O): `key_id_for`, `sign_value`, `verify_record` (full SIEM-side steps
  including enrolment binding) and `verify_record_with_key`. `chimera_sensor::signing`: the key file, rotation and the
  spool signer. `ed25519-dalek` 3 with zeroize; the seed is only ever in zeroizing buffers and the signer's key.

## Consequences

- `environment = "production"` is accepted again; production ingest additionally needs SIEM-side verification, the
  key registry and tenant binding.
- Each event grows by about 150 bytes, and the writer spends one Ed25519 signature (tens of microseconds) per event.
- A copied state directory clones the key; operators must give each sensor its own (documented).
- Re-identifying a sensor means a new `sensor-id` and a new key, both enrolled again.
- Procedures: [SIGNING.md](../SIGNING.md). Format: [EVENT_SCHEMA.md](../EVENT_SCHEMA.md#signatures-sig).
