# Shipping events to the SecureSeaHorse SIEM (`chimera-ship`)

`chimera-ship` reads `chimera.event/1` records from the sensor's local spool and sends them to the SecureSeaHorse
SIEM as agent-protocol v2 message type **`0x0D` (`MSG_DECEPTION`)** over the SIEM's existing mutual-TLS agent port
(SecureSeaHorseSIEM#28). It is a separate process with its own configuration (`chimera-ship.example.toml`), so the
decoys never hold SIEM credentials. **Shipping is disabled by default**; with `enabled = false` the shipper opens no
connection. Crate layout: [ADR 0001](adr/0001-crate-layout.md).

SIEM servers without a `MSG_DECEPTION` handler (v5.1.1 and earlier) read the frame, log `Unknown v2 msg_type` and
continue; the tests therefore run against an in-process mock of the agent port, never a real SIEM.

```bash
cp chimera-ship.example.toml chimera-ship.toml   # git-ignored; set device_id and the [siem] section
cargo run -p chimera-ship -- check-config --config chimera-ship.toml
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
| Device identity | Integer `device_id`, configured per agent | `client.cpp` `device_id`, `log_batch.h` |

## `MSG_DECEPTION` payload (PROVISIONAL until the SIEM handler ships)

Modelled on `MSG_LOG_BATCH` (`SSH-LOGBATCH/1`, `server/src/log_batch.h`): a text header, an empty line, then one
compact `chimera.event/1` JSON object per line, exactly as in the spool.

```text
CHIMERA-DECEPTION/1
device_id=7001
batch_seq=42
timestamp_ms=1764355526014
record_count=2

{"schema":"chimera.event/1",...}
{"schema":"chimera.event/1",...}
```

Limits, all enforced by the SIEM and by the shipper:

- one record at most **64 KiB** (`chimera_event::MAX_EVENT_BYTES`). A larger record cannot be shipped: it is
  counted, logged and skipped, and does not block the records behind it;
- one payload at most **256 KiB** (as `kLogBatchMaxBytes`);
- at most **32 records** per batch (as `kLogBatchMaxRecords`).

The SIEM drops a batch whose envelope is corrupt, and skips bad records inside a valid batch individually.
Receivers ignore unknown header keys and deduplicate records on `event_id`.

Records are forwarded as JSON values, not rebuilt field by field: anything the sensor writes (including fields
added to the schema later) reaches the SIEM unchanged. The single exception is the legacy password mode `omit`,
which the SIEM rejects: the shipper rewrites it to `none` before sending. Current sensors never write `omit`.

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

Lines that are skipped rather than shipped, and counted: not a `chimera.event/1` JSON object; over 64 KiB; the
unterminated last line of a spool file the sensor has finished with (crash mid-write). A line the sensor is still
writing is never consumed.

## Severity

The shipper carries no severity: the SIEM assigns severity when it maps an event (#12). See
[EVENT_SCHEMA.md](EVENT_SCHEMA.md#severity-and-the-siem) for the cap rule.

## Known gaps

- **SIEM handler.** No released SIEM ingests `0x0D` yet; the payload format above is Chimera's proposal pending the
  handler (SecureSeaHorseSIEM#28).
- **Confirmation is "read by the SIEM", not "ingested".** Without an application ACK, a SIEM that reads a batch and
  then fails to process it cannot tell the shipper.
- **Retention.** Sensor retention does not consult the shipper's cursor. If shipping is down for longer than
  `retention_days`, unshipped files are deleted; the shipper logs and counts the gap.
- **Sensor identity.** `device_id` is configured by hand; the mapping to `sensor_id` is #13.
- **Schema fields `tenant` and `sig`.** The required `tenant` field and the per-event signature `sig` (specified in
  [EVENT_SCHEMA.md](EVENT_SCHEMA.md#signatures-sig); signing itself is #57) pass through unchanged, because the
  shipper forwards records as written; a test ships the signed test vectors and checks them byte for byte. The one
  rewrite the shipper makes, legacy `omit` to `none`, would invalidate a signature, but it applies only to records
  from builds that predate signing: signing sensors write `none`.
- **TLS options not mirrored.** The SIEM agent's CRL and OCSP-stapling options are not implemented; certificate
  pinning (`cert_pin_sha256`) and server-name checking are.
