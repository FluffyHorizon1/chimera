# ADR 0001: Crate layout and the spool-to-shipper boundary

- Status: accepted (issue #7)
- Scope: workspace crates, dependency direction, and how events leave a sensor host

## Context

The workspace had two crates: `chimera-event` (schema types, no I/O) and `chimera-sensor` (decoys, spool writer,
configuration and the sensor binary). DESIGN.md §3 planned a shipper (`chimera-ship`) and a SIEM adapter
(`chimera-siem`). The SIEM has reserved agent-protocol message type `0x0D` (`MSG_DECEPTION`) for Chimera events
(SecureSeaHorseSIEM#28), and the SIEM side has agreed the limits and delivery rules for it (#8, #10). The layout
needs fixing before more code lands so that decoys, shipping and SIEM forwarding have clear boundaries.

## Decision

Three crates, all `publish = false` and under the workspace lints:

| Crate            | Contents                                                                                     | I/O              |
|------------------|----------------------------------------------------------------------------------------------|------------------|
| `chimera-event`  | `chimera.event/1` types, JSON Schema, `MSG_DECEPTION`, size limits, spool file naming         | none             |
| `chimera-sensor` | decoys, bounded event queue, spool writer and retention, sensor configuration and binary     | inbound only     |
| `chimera-ship`   | spool reader, durable cursor, batching, agent-protocol v2 framing, mTLS transport, binary    | outbound only    |

Dependency direction: `chimera-sensor -> chimera-event` and `chimera-ship -> chimera-event`. Nothing depends on
`chimera-sensor`, and the two binaries do not depend on each other. Spool file naming moved into
`chimera_event::spool` (pure functions) so the shipper can read the spool without linking the sensor.

### The SIEM adapter is a module, not a crate

The SecureSeaHorse path (framing, HMAC, heartbeat confirmation, TLS) lives in `chimera-ship` behind a small seam:
`transport::Connector` opens a session to the one configured endpoint, and `transport::Session::deliver` returns
`Ok` only when a batch is known to have reached the receiver. `SiemConnector` is the SecureSeaHorse implementation.
A future SCS collector transport (DESIGN §3, phase 2) is a second implementation of the same traits; it can move
into its own crate if it grows its own dependencies. A separate `chimera-siem` crate today would hold one module and
add nothing but a dependency edge.

### Decoy protocol state machines stay in `chimera-sensor` for now

The Telnet and HTTP state machines are already bounded and parse bytes without I/O inside each module. When the fuzz
targets land (#29), they move into a `chimera-decoy-proto` crate (no tokio, no I/O) if the fuzz harness needs it;
that move is mechanical and changes no behaviour. Doing it now would churn both decoys with no consumer.

### Spool-to-shipper boundary

- The spool (`events-YYYY-MM-DD.jsonl`, one JSON object per line) stays the sensor's source of truth. The shipper
  only reads it: it never rewrites, truncates or deletes spool files.
- The shipper keeps its own cursor (`chimera-ship.state.json`: spool file name, byte offset, next batch sequence),
  written atomically and only after a batch is confirmed. Shipping resumes from the cursor after a restart or outage.
- The shipper forwards each record as the JSON value the sensor wrote. It checks only that the line is a JSON object
  with `schema` = `chimera.event/1`, so fields added to the schema later pass through unchanged. The one rewrite is
  the legacy password mode `omit` to `none`, which the SIEM requires.
- Separate processes and configuration files: the decoys never hold SIEM credentials, and the sensor opens no
  outbound connection. Shipping is disabled by default.

## Consequences

- `chimera-ship` adds rustls (ring provider) and tokio-rustls, plus HMAC/SHA-2 from RustCrypto. No OpenSSL. `ISC`
  (used by `ring`, `rustls-webpki` and `untrusted`) is added to the permissive licences cargo-deny accepts.
- Retention in the sensor honours the shipper's committed cursor when `[spool] ship_state_dir` is set (#62). The
  cursor format moved to `chimera_event::spool::cursor`, so the sensor reads it without depending on
  `chimera-ship`; the sensor never writes it. A hard ceiling (`unshipped_max_days`, `max_total_bytes`) bounds disk
  use, and deleting unshipped data is logged and counted. See `docs/SHIPPING.md`.
- DESIGN.md §3 should link this ADR and replace "`chimera-siem`, the adapter" with the transport module above
  (DESIGN.md is maintained separately).
