# Event signing: keys, enrolment, rotation and revocation

Every `chimera.event/1` record that `chimera-sensor` writes carries `sig`: an Ed25519 signature by that sensor's own
key (issue #57). The wire format, the signing input (RFC 8785 canonical JSON without `sig`) and the verifying steps
are specified in [EVENT_SCHEMA.md](EVENT_SCHEMA.md#signatures-sig); the design is recorded in
[ADR 0002](adr/0002-event-signing.md). This page is the operator and SIEM procedure.

Owner decision: per-event, per-sensor signatures are **required before production ingest**, on top of mutual TLS and
the agent-protocol HMAC. The SIEM ingests a `production` event as production data only if its signature verifies
against a key enrolled for that event's `sensor.sensor_id` and `tenant`.

## The key

- **Generation.** On first start (or on the first `chimera-sensor signing-key show`) the sensor generates an Ed25519
  key from the operating system's random number generator and stores it in `<state_dir>/signing-key`
  (`[sensor] state_dir`, default `state`), next to `sensor-id`.
- **Storage.** The file is created owner-only (`0600`, in a `0700` directory) with an atomic, no-clobber write. On
  Unix a key file that any group or other user can read or write is refused (`chmod 600` fixes it). On Windows the
  key file gets its own protected owner-only access control list before the key is written (also when
  `[spool] share_with_group = true` keeps the operator's list on the state directory; see
  [DEPLOYMENT.md](DEPLOYMENT.md#storage-permissions-on-every-platform-80-21)), and a key file whose list grants
  anyone besides the running account, `SYSTEM` and `Administrators` is refused at start, as on Unix. Run the sensor as an unprivileged user.
- **Binding.** The file records the `sensor_id` it belongs to. A key file from another sensor, or one left over after
  the identity was reset, stops the sensor; so does a corrupt file. Neither is ever replaced automatically.
- **Handling.** The private key is never printed, logged or written to events. In memory it is held only by the
  signer and zeroized on drop.
- **`key_id`.** Derived from the public key: `ed25519:` plus the first 16 bytes of SHA-256 of the 32-byte public key,
  in lowercase hex (for example `ed25519:43f6e033f1fa7a0daf2883afaa0b6612` for the public test-only key). It is
  deterministic, so the SIEM can recompute it from the public key, and every new key has a new `key_id`.
- **Backups.** Back up the state directory with the configuration, and protect the backup like the key itself.
  Cloning a state directory to another host clones the identity *and* the key: give each sensor its own.

## Enrolment

1. On the sensor host:

   ```sh
   chimera-sensor signing-key show --config chimera.toml
   ```

   prints one JSON object per line (creating the identity and key on first use):

   ```json
   {"alg":"ed25519","device_id":<integer>,"key_id":"ed25519:<32 hex>","public_key":"<43 characters of base64url>","sensor_id":"<uuid>","status":"active","tenant":"<tenant>"}
   ```

   `public_key` is the raw 32-byte Ed25519 public key in unpadded base64url. The SIEM key store takes that same
   key as 64 lowercase hex characters ([SHIPPING.md](SHIPPING.md#device-identity)). `chimera-sensor signing-key hex`
   prints exactly that line and nothing else. `device_id` is the SIEM device ID
   derived from `sensor_id` that `chimera-ship` sends (see [SHIPPING.md](SHIPPING.md#device-identity)). During a rotation a second line with
   `"status":"pending"` follows.

2. Hand the record to the SIEM operator over an authenticated channel. The SIEM:
   - checks that `key_id` equals the value recomputed from `public_key` (see above), that the key is a valid point,
     not a small-order point, and canonically encoded (re-encoding gives the same 32 bytes), as
     `chimera_event::signing::decode_public_key` does (#75);
   - maps its `device_id` to `sensor_id` (see [EVENT_SCHEMA.md](EVENT_SCHEMA.md#sensor-identity-and-enrolment));
   - stores `key_id` → (`public_key`, `sensor_id`, `tenant`) in its key registry, state `active`.

3. Only then set `environment = "production"` and start (or restart) the sensor. The SIEM rejects production events
   whose `key_id` is unknown, revoked, or bound to another sensor or tenant.

`chimera-sensor check-config` shows the `sensor_id`, the active `key_id` and any pending key without creating
anything.

## Rotation (planned)

Rotation is two-step so that the old and new keys overlap at the SIEM and no event is ever signed with a key the SIEM
does not know.

1. **Create the next key.**

   ```sh
   chimera-sensor signing-key rotate --config chimera.toml
   ```

   creates `<state_dir>/signing-key.next` and prints its enrolment record (`"status":"pending"`). The running sensor
   keeps signing with the active key. Running `rotate` again prints the same pending key, unless it has expired (see
   [Pending-key age limit](#pending-key-age-limit-79)).

2. **Enrol the new key** at the SIEM as above, *alongside* the old one. Both are now accepted.

3. **Activate it.**

   ```sh
   chimera-sensor signing-key activate --config chimera.toml
   ```

   replaces `signing-key` with the pending key (atomic rename) and prints the new record with `"retires_key_id"`, the
   old `key_id`. Restart the sensor: from then on every new event carries the new `key_id`. The old private key is
   no longer stored on the sensor.

4. **Retire the old key at the SIEM.** Events written before the restart are still in the spool with the old
   `key_id` and are shipped later, so the SIEM does not delete the old key at once. It moves it to state `retired`:
   - a retired key still verifies events, but only those with `ts` before the retirement time (the activation
     time, or the first event seen under the new `key_id`), so the backlog is ingested and nothing newer is accepted;
   - it is removed once the shipper has caught up, and at the latest after the sensor's unshipped-data ceiling
     (`[spool] unshipped_max_days`), after which no older record can arrive.

   `chimera-sensor verify --public-key <old key> FILE...` checks old spool files against a retired key.

### Pending-key age limit (#79)

A pending key must be activated within **7 days** of `rotate` creating it. The file records when it was created
(a `created_at=` line in UTC); for a pending key created by an older version, which has no such line, the file's
modification time is used instead.

- **`signing-key activate`** refuses a pending key older than 7 days, with an error naming the file, its `key_id`
  and its age. Nothing changes: the active key stays in use.
- **`signing-key rotate`** replaces an expired pending key with a new one and prints that it did so. Enrol the new
  key, remove the expired `key_id` from the SIEM's enrolment (it never signed anything), then activate.
- **At start-up** the sensor logs a warning if the pending key has expired. `signing-key show` and `check-config`
  warn too. The sensor keeps signing with the active key.
- A `created_at` more than one day in the future (a clock error or an edited file) also counts as expired, so a
  pending key can never stay usable indefinitely. A malformed `created_at` makes the file corrupt, like any other
  bad line, and the sensor stops until it is fixed or removed.
- To abandon a rotation, delete `signing-key.next` and remove its `key_id` from the SIEM.
- **Downgrade.** Binaries from before #79 reject a key file that carries a `created_at=` line (`unexpected content
  after the seed`). After a rotation — and after `activate`, which keeps the line on the new active key — remove
  that line by hand from `signing-key` and/or `signing-key.next` before running an older binary.

### Runbook: remove an expired or abandoned pending key from the SIEM (#124)

A pending key that is never activated has signed nothing, but it may already be enrolled at the SIEM from step 2.
Remove it there so the SIEM's key registry only lists keys that can appear on events. This step belongs to the operator runbook in [OPERATIONS.md](OPERATIONS.md#stale-or-abandoned-pending-signing-key) (#35).

1. **Find the `key_id`.**
   - `rotate` replaced an expired pending key: it prints `replaced stale pending signing key <key_id> (older than 7
     days, never activated); remove it from the SIEM's enrolment` on standard error. Note that `key_id`; the new
     pending key is printed after it.
   - You are abandoning a rotation: *before* deleting the file, run `chimera-sensor signing-key show --config
     chimera.toml` and note the `key_id` of the record with `"status":"pending"`. Then delete
     `<state_dir>/signing-key.next`.
2. **Check it is not the active key.** `signing-key show` (or `check-config`) prints the active `key_id`; it must
   differ from the one you are removing. Never remove the active key this way: that is revocation, below.
3. **Remove that `key_id` from the SIEM's enrolment** for this `sensor_id`, using the SIEM's own key-registry
   procedure. Delete it outright: unlike a retired key (step 4 above), it needs no grace period, because no event in
   any spool carries it. If the SIEM ever sees an event under that `key_id`, treat it as a key compromise.
4. **Carry on.** After a replacement, enrol the new pending key and activate it within 7 days. After abandoning a
   rotation, nothing else changes: the sensor keeps signing with the active key.

Rotate on a schedule chosen by the deployment owner, when an operator with access to the state directory leaves, and
whenever the key may have been exposed (then follow revocation instead).

## Revocation (key compromise)

If the private key may be known to anyone else:

1. **Revoke** its `key_id` at the SIEM immediately. From then on the SIEM rejects every event signed with it as
   production data, including events still in the spool: their authenticity can no longer be established.
2. Stop the sensor, then `signing-key rotate`, enrol the new key, `signing-key activate` and start the sensor. (The
   overlap in the planned procedure is not needed: the old key must not be trusted for anything.)
3. Investigate the host: a stolen signing key usually means a compromised sensor, whose identity, capture key and
   spool should be treated as compromised too. Re-identifying the sensor means deleting `sensor-id` *and*
   `signing-key` and enrolling both anew.

Never reuse a revoked key, and never copy a key between sensors.

## Verifying spool files

```sh
chimera-sensor verify --config chimera.toml spool/events-2026-11-29.jsonl      # this sensor's active and pending keys
chimera-sensor verify --public-key <base64url> spool/events-2026-11-28.jsonl   # any enrolled public key
```

prints `N verified, M failed` per file and exits non-zero if any record fails. It checks signatures only; the
enrolment binding (`sensor_id`, `tenant`) is the SIEM's check. Rust consumers can use
`chimera_event::signing::verify_record`, which implements the full verifying steps including the binding.

## Test keys

The key in `schemas/test-vectors/chimera.event.v1.sig.json` is public and test-only. Never enrol it. Tests generate
fresh keys per run; no other key material is committed.
