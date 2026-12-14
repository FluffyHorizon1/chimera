# Shipping events to the SecureSeaHorse SIEM (`chimera-ship`)

`chimera-ship` reads `chimera.event/1` records from the sensor's local spool and sends them to the SecureSeaHorse
SIEM as agent-protocol v2 message type **`0x0D` (`MSG_DECEPTION`)** over the SIEM's existing mutual-TLS agent port
(SecureSeaHorseSIEM#28). It is a separate process with its own configuration (`chimera-ship.example.toml`), so the
decoys never hold SIEM credentials. **Shipping is disabled by default**; with `enabled = false` the shipper opens no
connection. Crate layout: [ADR 0001](adr/0001-crate-layout.md).

SIEM servers without a `MSG_DECEPTION` handler (v5.1.1 and earlier) read the frame, log `Unknown v2 msg_type` and
continue; the tests therefore run against an in-process mock of the agent port, never a real SIEM.

```bash
cp chimera-ship.example.toml chimera-ship.toml   # git-ignored; set sensor_state_dir and the [siem] section
cargo run -p chimera-ship -- check-config --config chimera-ship.toml   # prints sensor_id and the SIEM device_id
cargo run -p chimera-ship -- run --config chimera-ship.toml
```

## Wire protocol (matched to the SIEM source)

References are to FluffyHorizon1/SecureSeaHorseSIEM at `0809e36` (v5.1.1), read-only.

| Aspect | Rule | SIEM reference |
|---|---|---|
| Transport | TCP, default port 65432; TLS 1.2+ with mutual authentication (the server requires a client certificate); ECDHE + AES-GCM/ChaCha20 suites | `server/src/server.cpp` TLS context setup (`SSL_VERIFY_FAIL_IF_NO_PEER_CERT`, min TLS 1.2); `client/src/client.cpp` cipher list; `server_protocol.h` `DEFAULT_PORT` |
| Session start | No application handshake: frames start straight after TLS | `handle_client_ssl` |
| Session key | 32 bytes of RFC 5705 exported keying material, label `SEAHORSE_SIEM_HMAC_V1` **including its NUL terminator** (`EKM_LABEL_LEN = 22`), no context | `crypto_utils.h` `EKM_LABEL`, `derive_hmac_key` |
| Frame header | 44 bytes, big-endian: magic `0xDEADBEEF` (4), version `2` (2), `msg_type` (1), `payload_len` (4), HMAC-SHA256 (32), reserved `0` (1) | `crypto_utils.h` `PacketHeaderV2`, `build_v2_header` |
| HMAC | HMAC-SHA256 over the payload; over the 11 header bytes before the HMAC when the payload is empty | `build_v2_header`, `verify_hmac` |
| Frame cap | `payload_len > 1048576` drops the connection | `handle_client_ssl` |
| HMAC failure | The frame is dropped, the stream continues | `handle_client_ssl` |
| Heartbeat | `MSG_HEARTBEAT_PING` (0x01) with a 16-byte payload (`int64 timestamp_ms`, `int32 device_id`, `uint32 seq`, big-endian); the server echoes it as `MSG_HEARTBEAT_PONG` (0x02), signed with the session key | `HeartbeatPayload`, `send_heartbeat_ping`, `send_heartbeat_pong` |
| Device identity | Signed 32-bit integer `device_id` per agent, in the heartbeat and the batch header; Chimera derives it from `sensor_id` (see [Device identity](#device-identity)) | `client.cpp` `device_id`, `log_batch.h` |

## Device identity

The SIEM identifies an agent by an integer `device_id`. The shipper does not take it from its own configuration
(#74): it reads the sensor's persisted `sensor_id` ([EVENT_SCHEMA.md](EVENT_SCHEMA.md#sensor-identity-and-enrolment))
and derives `device_id` from it, so a sensor has one identity and the SIEM enrols that one.

- **Source.** `[ship] sensor_state_dir` is the sensor's `[sensor] state_dir` (default `state`). The shipper reads
  `<sensor_state_dir>/sensor-id` with the sensor's own rules (shared code in `chimera_event::identity`) and only
  reads it: it never creates an identity or a directory.
- **Fail closed.** With shipping enabled, the shipper refuses to start if the file is missing (run the sensor, or
  `chimera-sensor sensor-id`, first), is not a regular file, is writable by other users, or does not hold one
  lowercase hyphenated version 4 UUID. With shipping disabled, `run` does not read it.
- **Mapping.** `device_id` = the first four bytes (big-endian) of SHA-256(`"chimera.device_id/1"`, a NUL byte, the
  16 bytes of `sensor_id`), shifted right by two bits, with bit 30 set. The result is always between 2^30
  (1073741824) and 2^31 − 1: positive, fits the SIEM's `int32`, deterministic, and clear of small hand-assigned
  agent IDs such as 7001. Example: `sensor_id` `3f6c2a1e-8b4d-4e7a-9c15-2d8e6f0a7b93` (the one in the schema
  examples) gives `device_id` `1988090721`, a value the SIEM side has reproduced independently (#75). The SIEM
  reserves 2^30..2^31 − 1 for derived IDs, and once its device binding lands it refuses native agents configured
  inside that range. Because it is a 30-bit hash, two sensors could in principle collide (about 1 in 900,000 among
  50 sensors; about even odds at roughly 38,600 sensors on one SIEM); the SIEM refuses to enrol a `device_id` that is
  already taken, and the operator then re-identifies one sensor (new `sensor-id` and signing key) and enrols again.
  `device_id` identifies a sensor but does not authenticate it: that comes from the SIEM's binding of the connection
  to the device and tenant, together with the per-event signatures.
- **Enrolment.** `chimera-ship check-config` prints `sensor_id` and the derived `device_id`; the sensor's enrolment
  record (`chimera-sensor signing-key show`, [SIGNING.md](SIGNING.md)) and `chimera-sensor check-config` carry the
  same `device_id`. The SIEM enrols the sensor under that `device_id` and maps it to the `sensor_id`.
- **Signing key format.** `signing-key show` prints `public_key` as 43 characters of unpadded base64url. The SIEM
  key store takes the same 32-byte Ed25519 public key as **64 lowercase hex characters**. Event signatures stay
  unpadded base64url (`sig.value`, below); only the enrolled key is hex. Decode the base64url value and write those
  32 bytes as lowercase hex. `key_id` does not change: it is `ed25519:` plus the first 16 bytes of SHA-256 of the
  raw key, in hex, and the SIEM recomputes it from the hex key.
- **Client certificate name.** The SIEM binds the verified client certificate to a device id
  (`server/src/mtls_identity.h`). The first tier that contains a device-id name wins, and later tiers are not
  consulted: a subject alternative name suppresses the CN, as in RFC 6125. Tier 1 is a DNS SAN of exactly
  `device-<id>.agent.seahorse` (one trailing dot ignored; ASCII case-insensitive). Tier 2 is a URI SAN of exactly
  `urn:seahorse:device:<id>`. Tier 3, the subject CN, is used only when no device-id SAN matched, and then only
  as `device-<id>`, `device-<id>.agent.seahorse`, or `<id>`. `<id>` is the decimal `device_id` with no leading
  zeros (for the example above, `1988090721`). Issue `siem.client_cert_file` with the DNS SAN
  `device-1988090721.agent.seahorse`. A CN of `device-1988090721` is used only when the certificate has no
  device-id SAN. A certificate with none of these names is unbound. The SIEM default
  (`mtls_device_bind = enforce`) refuses it.
- **Only this sensor's records.** A spool record whose `sensor.sensor_id` is missing or differs from the identity is
  not shipped under this sensor's `device_id`: it is skipped, logged and counted (`skipped_foreign_sensor`). A spool
  directory should only ever hold one sensor's events; this guards against a copied or shared spool.
- **Access.** The shipper's account needs read access to `sensor_state_dir` and `sensor-id`. Run the shipper under
  the sensor's account, or (recommended, [DEPLOYMENT.md](DEPLOYMENT.md)) under its own account in the sensor
  account's group with `[spool] share_with_group = true` in `chimera.toml`, which makes the directory `0750` and
  `sensor-id` `0640`. Do not loosen `signing-key`: it stays owner-only and the sensor refuses it otherwise.
- **Migration from `[ship] device_id`.** The key is deprecated. If it is still set, it must equal the derived value,
  otherwise the shipper (and `check-config` with shipping enabled) refuses to start with a message giving the
  derived value; `0` or a negative value is rejected outright. To migrate: run `chimera-ship check-config`, enrol the
  printed `device_id` in the SIEM for the sensor (or update its device record), remove `device_id` from
  `chimera-ship.toml`, and restart the shipper. Events already delivered under the old hand-set `device_id` stay
  under that device in the SIEM; key per-sensor history on `sensor_id`.

## `MSG_DECEPTION` payload

Agreed with the SIEM side (#10; confirmed on #75): the SIEM's `0x0D` parser (SecureSeaHorseSIEM#28) will accept
exactly what `chimera_ship::batch::encode` writes.

Modelled on `MSG_LOG_BATCH` (`SSH-LOGBATCH/1`, `server/src/log_batch.h`): a text header, an empty line, then one
compact `chimera.event/1` JSON object per line, exactly as in the spool.

```text
CHIMERA-DECEPTION/1
device_id=1988090721
batch_seq=42
timestamp_ms=1795891526014
record_count=2

{"schema":"chimera.event/1",...}
{"schema":"chimera.event/1",...}
```

Limits, all enforced by the SIEM and by the shipper:

- one record at most **64 KiB** (`chimera_event::MAX_EVENT_BYTES`). A larger record cannot be shipped: it is
  counted, logged and skipped, and does not block the records behind it. Since #71 the sensor never writes one
  (it bounds captured input and drops what is still too large, see
  [EVENT_SCHEMA.md](EVENT_SCHEMA.md#size-limit)), so this check is a second line of defence;
- one payload at most **256 KiB** (as `kLogBatchMaxBytes`);
- **1 to 32 records** per batch (as `kLogBatchMaxRecords`); the shipper never sends an empty batch.

The SIEM drops a whole batch (counted and logged) whose envelope breaks any of these rules, and skips a bad record
inside a valid batch on its own. `chimera_ship::batch::encode` refuses header values outside them and
`chimera_ship::batch::decode` applies the same rules:

- **Framing.** The first line is exactly `CHIMERA-DECEPTION/1`. Lines end in LF only; a CR byte anywhere in the
  payload is rejected, not stripped (the shipper skips and counts a spool record with a CR inside it, which only
  hand-edited JSON could contain). The payload is UTF-8, with exactly one empty line after the header and exactly
  one LF after the last record, and nothing after it.
- **Header keys.** `device_id`, `batch_seq`, `timestamp_ms` and `record_count` each appear exactly once, in any
  order. A duplicate key is rejected, and so is an **unknown key**: the `/1` key set is closed, and a new header key
  means a new version, `CHIMERA-DECEPTION/2`.
- **Numbers.** Plain decimal only (`0` or `[1-9][0-9]*`): no sign, no `+`, no leading zeros, no whitespace.
- **`device_id`** is a derived ID, 2^30..2^31 − 1 (see [Device identity](#device-identity)). Once the SIEM's device
  binding lands it must also equal the device bound to the connection, and each record's `sensor.sensor_id` (and the
  `device_id` recomputed from it) is checked against the enrolment record by record.
- **`record_count`** is 1..32 and equals the number of record lines.
- **`batch_seq`** is 0..2^63 − 1 (it fits a signed 64-bit column). It goes up by one for every batch the shipper
  commits, is unchanged when a batch is resent (after a reconnect or restart, starting at the same record), and goes
  back to 0 when the shipper's state is reset (its state file is missing), in which case the spool is shipped again.
  The SIEM keeps the last value per device: the same value is a resend, last + 1 is normal, a jump forward raises a
  data-loss alert for that device, and a lower value is treated as a shipper reset (re-baselined and logged, no
  alert). Records are deduplicated on `event_id` in every case.
- **`timestamp_ms`** is a non-negative 64-bit integer: the shipper's clock when it built the batch (a resend gets a
  new value). It is informational only; the SIEM never uses it for ordering, deduplication or key-retirement
  decisions.

The header is authenticated only by the connection's frame HMAC, so the SIEM treats it as routing and bookkeeping.
What makes a record trustworthy is the connection's device binding plus the record's own signature.

Records are forwarded as JSON values, not rebuilt field by field: anything the sensor writes (including fields
added to the schema later) reaches the SIEM unchanged. The single exception is the legacy password mode `omit`,
which the SIEM rejects: the shipper rewrites it to `none` before sending. Current sensors never write `omit`.

Credentials arrive as the sensor recorded them (#24): by default a keyed hash (`password.hmac_sha256`, with
`password.length` and `password.key_id`), and the same for raw session input (`raw_input.hmac_sha256`). The
shipper never sees or needs the sensor's credential-capture key, and neither does the SIEM; keep the key file out
of the shipper's configuration and state directory. Plaintext passwords reach the SIEM only from a sensor whose
operator opted in to `plain`, and the SIEM strips them at ingest (owner decision, see
[EVENT_SCHEMA.md](EVENT_SCHEMA.md#authattempt)).

## Delivery: at-least-once

The SIEM sends no application-level acknowledgement for `0x0D` (as for `0x0C`), so delivery rests on the transport:

1. The shipper reads up to one batch of complete lines from its cursor (spool file + byte offset).
2. It writes the `0x0D` frame and, behind it on the same connection, a heartbeat ping, and flushes both.
3. It waits for the matching pong. The SIEM reads each connection in order and answers a ping only after it has
   read and dispatched every earlier frame, so the pong shows the batch was read by the SIEM, not just buffered
   locally. The pong's HMAC must verify under the session key; a server with HMAC disabled or failed key derivation
   signs with an all-zero key and is refused (0x0D is HMAC-v2 only).
4. Only then is the cursor advanced and persisted (written to a temporary file, synced and renamed).

Any write error, timeout, closed connection or bad pong drops the session; the shipper reconnects with exponential
backoff and jitter and resends from the last committed cursor, with the same `batch_seq`. Duplicates are therefore
possible and are removed on `event_id` by the SIEM. A crash or restart at any point loses nothing: the cursor never
moves past a record that was not confirmed.

**Confirmation level (#64): read-level, accepted for production.** The SIEM side and Chimera agreed on #10 and #75
that `0x0D` has no application-level acknowledgement, as for `0x0C`. Production relies on read-level confirmation
(the pong above) plus the SIEM's end-to-end check on `batch_seq`:

- A batch that is not confirmed is never committed. It is resent unchanged, with the same `batch_seq`, and the SIEM
  deduplicates its records on `event_id`. So a resend never creates a gap.
- A gap (a jump forward in `batch_seq`) can only mean the SIEM read and confirmed a batch that it then failed to
  process. The SIEM raises a data-loss alert for that device, so such a loss is detected rather than silent.
- A lower `batch_seq` means the shipper's state was reset; the SIEM re-baselines without an alert.

The mock-SIEM tests cover a confirmed batch, an unconfirmed batch (connection lost, or kept open with no pong until
the ack timeout) and the resulting duplicate. They also check that `batch_seq` stays gap-free and always carries the
same records. If the SIEM later offers an ingest-level acknowledgement, the shipper would advance the cursor only on
that confirmation, a change confined to `transport.rs`.

Lines that are skipped rather than shipped, and counted: not a `chimera.event/1` JSON object; over 64 KiB; a record
of another sensor (`sensor.sensor_id` missing or not this sensor's, see [Device identity](#device-identity)); a
`production` record without a well-formed signature (see below); the unterminated last line of a spool file the sensor
has finished with (crash mid-write). A line the sensor is still writing is never consumed.

**Only signed records go to production ingest (#14).** A record whose `sensor.environment` is `production` is shipped
only if it has a `sig` that is well formed: `alg` `ed25519`, a valid `key_id` (1-128 characters of `[A-Za-z0-9._:-]`)
and a `value` that decodes as unpadded base64url to a 64-byte signature (`chimera_event::signing::check_sig_format`).
Anything else is skipped, logged and counted in `skipped_unsigned_production`. The sensor signs every event (#57), so
this should stay 0; alert on any increase. The shipper does not verify the signature itself: it has no key registry,
and the SIEM verifies every production record against the key enrolled for its `sensor_id` and `tenant`. `lab`
records may be unsigned and are shipped either way.

## Retention and the shipper cursor

The sensor's retention (`[spool] retention_days`, 30 by default) and the shipper run as separate processes and do
not talk to each other. They share two things on disk: the spool, which only the sensor writes, and the shipper's
cursor (`chimera-ship.state.json` in `[ship] state_dir`), which only the shipper writes. The cursor format lives in
`chimera_event::spool::cursor`, so neither crate depends on the other (ADR 0001).

To stop retention deleting events that were never shipped, point the sensor at the shipper's state directory:

```toml
# chimera.toml
[spool]
ship_state_dir = "ship-state"     # the same directory as [ship] state_dir in chimera-ship.toml
unshipped_max_days = 60           # hard ceiling: age
max_total_bytes = 4294967296      # hard ceiling: size (4 GiB)
```

With `ship_state_dir` set, each retention run (at start-up, hourly and at each UTC day change) reads the committed
cursor, read-only, and:

| Spool file | Retention |
|---|---|
| dated before the cursor's file (fully shipped) | deleted once older than `retention_days`, as before |
| the cursor's file and every later file (not fully shipped) | **kept**, even past `retention_days`; a warning names the oldest held file and `retention_held_files` counts them |
| unshipped and older than `unshipped_max_days` | **deleted anyway**: error-level log, counted in `pruned_unshipped_files` / `pruned_unshipped_bytes` |
| any file (oldest first) while the spool is larger than `max_total_bytes` | deleted; error-level log and counted if unshipped |
| today's file, and future-dated files | never deleted |

- **Shipping not configured** (`ship_state_dir` unset, the default): retention is by age only, exactly as before.
  The ceilings are not used. This is the right setting for a sensor that does not ship; for a sensor that does,
  leaving it unset reproduces the old gap (unshipped files expire after `retention_days`).
- **No cursor yet** (the shipper has not delivered its first batch, or is configured but disabled): nothing has been
  shipped, so every file is kept, up to the ceilings.
- **Unreadable or corrupt cursor** (bad JSON, unknown version, a position that is not a spool file, or no read
  permission): fail safe. Every file is treated as unshipped, an error is logged on every run and
  `ship_cursor_errors` is counted. The ceilings still apply. The shipper itself refuses to start with a corrupt
  cursor, so this needs an operator in either case.
- **Disk-safety ceiling.** The defaults keep unshipped data for up to 60 days (twice the default retention) and the
  spool under 4 GiB (sixteen days at the default 256 MiB daily cap; typical sensors write far less). The trade-off:
  a larger ceiling rides out a longer SIEM or shipper outage, but keeps personal data (source IP addresses) for
  longer than `retention_days` and uses more disk. Any deletion of unshipped data is logged at error level and
  counted; alert on `pruned_unshipped_files` increasing. The counters are reported in the sensor's `stopped` log
  line until the metrics endpoint (#25) exposes them.
- **Access.** The sensor's account needs read access to the cursor file. The shipper keeps its state directory
  owner-only (Unix modes; an owner-only ACL on Windows), as the sensor does for the spool, so run both under the same service account, or set
  `[ship] share_with_group = true` (directory `0750`, cursor `0640`) and put the sensor's account in the shipper's
  group, as `packaging/systemd` does ([DEPLOYMENT.md](DEPLOYMENT.md)). Without access, retention fails safe as above.
- **Races.** The cursor is replaced atomically (temporary file and rename) and only moves forward, so a cursor read
  during a commit is either the old or the new one, and an older one only keeps more. Retention may delete a shipped
  file the shipper still has open: on Linux the open file stays readable, and on Windows Rust opens files with
  delete sharing, so the same holds; if a platform refuses a deletion, it is logged and retried at the next run. If
  a file disappears under the shipper anyway (the ceiling), the shipper counts it in `missing_files` and continues
  with the next file. On Windows, the shipper retries the cursor rename briefly if the sensor has the file open.

## Severity

The shipper carries no severity: the SIEM assigns severity when it maps an event (#12). See
[EVENT_SCHEMA.md](EVENT_SCHEMA.md#severity-and-the-siem) for the cap rule.

## Certificate revocation

`[siem] crl_file` (optional) names a PEM file of CRLs from the CA in `ca_file` (#63,
[ADR 0004](adr/0004-shipper-revocation.md)). When it is set, every connection checks the SIEM certificate chain
against it, **fail-closed**:

- a revoked certificate refuses the connection;
- a chain certificate whose issuer has no CRL in the file (unknown status) refuses the connection;
- a CRL past its `nextUpdate` refuses the connection;
- an empty or unreadable file refuses the connection, and stops the shipper if found at start.

The file is re-read on every connection, so replacing it takes effect without a restart. Refresh it before its
`nextUpdate`. A refused connection is retried with backoff and nothing is committed, so no data is lost while the
CRL is fixed. With `cert_pin_sha256` also set, the certificate must match the pin and must not be revoked.

## Known gaps

- **SIEM handler.** No released SIEM ingests `0x0D` yet; the payload format above is Chimera's proposal pending the
  handler (SecureSeaHorseSIEM#28).
- **Confirmation is "read by the SIEM", not "ingested"** (accepted, #64). A SIEM that reads a batch and then fails to
  process it cannot tell the shipper. The loss is still detected, as a `batch_seq` gap that the SIEM alerts on
  (see [Delivery](#delivery-at-least-once)), but the shipper cannot resend that batch.
- **Retention ceiling.** With `[spool] ship_state_dir` set, retention keeps unshipped files (see above), but an outage
  longer than the hard ceiling (`unshipped_max_days`, `max_total_bytes`) still deletes unshipped data, loudly and
  counted. Without `ship_state_dir`, retention is by age only.
- **Device ID collisions.** The derived `device_id` is a 30-bit hash of `sensor_id` (see
  [Device identity](#device-identity)); uniqueness relies on the SIEM refusing a duplicate at enrolment.
- **Schema fields `tenant` and `sig`.** The required `tenant` field and the per-event signature `sig` (specified in
  [EVENT_SCHEMA.md](EVENT_SCHEMA.md#signatures-sig); signed by the sensor since #57) pass through unchanged, because
  the shipper forwards records as written; tests ship the signed test vectors and check them byte for byte. The one
  rewrite the shipper makes, legacy `omit` to `none`, would invalidate a signature, so it applies only to unsigned
  records from builds that predate signing. A signed record with `omit` (which no signing sensor writes) is skipped
  and counted as invalid rather than rewritten. An unsigned `production` record is skipped before that rewrite is
  considered.
- **OCSP not supported.** Revocation is checked against a CRL file (`siem.crl_file`, see
  [Certificate revocation](#certificate-revocation)); OCSP stapling is not (ADR 0004).
