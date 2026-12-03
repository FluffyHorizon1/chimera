# Chimera design

Status: draft for review. Owner decisions that are still open are collected in [Open questions](#open-questions).

## 1. Purpose

Chimera (also called Lure) is a deception grid. It runs decoy network services that look like real systems, records
how attackers interact with them, and emits each interaction as a structured event.

The events serve two goals:

1. **Training data for a shared model.** Chimera collects *real, observed* attacker behaviour. Nothing it emits is
   fabricated. Together with verified open sources, this data trains a private, non-public model (the "big brain",
   not yet named). Every SecureSeaHorse SIEM deployment draws on that model to cut false positives and missed
   threats on client networks.
2. **High-confidence detection.** A decoy inside a client network has no legitimate users, so any interaction with it
   is a strong signal. These events go to the client's SecureSeaHorse SIEM as alerts.

Non-goals:

- Chimera does not attack back, scan, or contact attacker infrastructure.
- It does not emulate a full operating system.
- It does not run attacker code.

## 2. Safety model

Decoys are exposed to hostile traffic on purpose, so they are built to give an attacker nothing to use. These rules
are binding on every decoy:

| Rule | How it is enforced |
| --- | --- |
| **No real shell or execution.** Attacker input is never executed, evaluated, interpreted as a path, or passed to an OS facility. | Decoys are pure state machines over bytes. There are no `std::process` calls and no filesystem access keyed on input. `unsafe_code` is forbidden workspace-wide. |
| **No pivoting and no third-party harm.** A decoy never opens an outbound connection, resolves a name, or relays traffic. | Decoys only ever `accept()`. Deployment adds a default-deny egress firewall as a second layer (§7). |
| **No reflection or amplification.** | Decoys use TCP only, with small fixed responses. They never echo attacker input back. |
| **Bounded resources.** | Every limit has a default: concurrent sessions overall and per source IP, idle and total session time, bytes per session, line length, and login attempts. The event queue is bounded and drops (and counts) rather than blocking. The daily spool file has a size cap. |
| **Captures are inert.** | Payloads are stored as escaped JSON strings, base64 and SHA-256. Nothing reads a captured payload back to act on it, and spool files are created without execute permission. |
| **Safe logs.** | Operator logs print attacker strings with `Debug` escaping, so control characters cannot forge log lines or terminal escapes. |
| **Safe defaults.** | Decoys bind to loopback unless a listener sets `expose = true`. A non-loopback listen logs a `DECOY EXPOSED` warning at startup. The default `environment` is `lab`. |
| **Signing keys stay on the host.** | The per-sensor signing key lives in the sensor state directory, next to the persisted identity. Protect that directory: a copy of it copies the key. A full threat model is in [THREAT_MODEL.md](THREAT_MODEL.md) (#36); platform permission hardening for the state directory is **Done (#80, PR #116)**. |
| **No real credentials.** Decoy personas, banners and planted material are synthetic. | Policy and checks are in [CONTRIBUTING.md, Synthetic data only](../CONTRIBUTING.md#synthetic-data-only). The sensor refuses persona text that looks like a real credential at start-up. |

Interaction level: this phase builds **low-interaction** decoys only. They capture the handshake, banners, credentials
and pre-authentication input, and authentication always fails. A medium-interaction "emulated shell" (fake responses,
still with no execution) yields richer data but also more risk and more fingerprinting surface, so it is deferred and
needs a separate decision (Q6).

## 3. Architecture

```
            hostile traffic
                  │
     ┌────────────▼────────────┐   chimera-sensor (one process per host)
     │ decoy listeners          │   telnet, http, ssh (built; ssh off by default pending review)
     │  bounded state machines  │
     └────────────┬────────────┘
                  │ Event (chimera.event/1), bounded channel, drop on full
     ┌────────────▼────────────┐
     │ spool writer             │   events-YYYY-MM-DD.jsonl, 0600, size cap,
     │  + signing + retention   │   each event signed (ADR 0002);
     │                          │   if ship_state_dir is set, expiry waits
     └────────────┬────────────┘
                  │ shipper: batched, sequenced, signed records; mTLS
     ┌────────────▼────────────┐
     │ collector (SCS-run)      │──── pseudonymise / minimise ────► training store ─► big brain
     └────────────┬────────────┘                                     (+ verified open sources)
                  │ per-client routing
                  ▼
        SecureSeaHorse SIEM (client)  ◄──── model artefacts / scores from big brain
```

Crates:

- `chimera-event` defines the event schema. It has no I/O and is shared by the sensor, shipper, collector and any
  SIEM-side adapter.
- `chimera-sensor` contains the decoys, the spool writer, retention, configuration and the `chimera-sensor` binary.
- `chimera-ship` contains the spool reader, durable cursor, batching and the `chimera-ship` binary. It connects
  outbound only, to one configured endpoint, and is disabled by default. The SIEM adapter is a transport module
  inside `chimera-ship` (behind a connector/session seam) that speaks the SecureSeaHorse agent protocol over message
  type `0x0D`; it is not a separate crate. A future SCS collector transport would be a second implementation of the
  same seam.

The layout, dependency direction and the spool-to-shipper boundary are recorded in
[ADR 0001: crate layout](adr/0001-crate-layout.md). Per-event signing is recorded in
[ADR 0002: event signing](adr/0002-event-signing.md). ADR 0006 (signing and provenance) is proposed
(draft [PR #149](https://github.com/FluffyHorizon1/chimera/pull/149)) and not accepted. Operator notes are in [SHIPPING.md](SHIPPING.md) and
[SIGNING.md](SIGNING.md).

The sensor writes to a local spool first, so a network or collector outage never loses data or stalls a decoy.

## 4. Event schema (summary)

The full specification is in `docs/EVENT_SCHEMA.md`, which lands with the first decoy. Events are JSON Lines, one
object per line, UTF-8.

```jsonc
{
  "schema": "chimera.event/1",
  "event_id": "0193f1c2-…",          // UUIDv7, time-ordered
  "ts": "2026-11-28T18:40:12.345Z",  // UTC, RFC 3339, ms
  "tenant": "scs",                   // required lowercase slug, 1–63
  "sensor": { "sensor_id": "3f6c2a1e-8b4d-4e7a-9c15-2d8e6f0a7b93",  // persisted v4 UUID
              "display_name": "lab-sensor-01", "deployment_id": "…",
              "environment": "production|lab",
              "decoy": "telnet", "profile": "…", "software": "chimera-sensor 0.1.0" },
  "session_id": "…",                 // UUIDv7, groups one connection
  "seq": 2,                          // order within the session
  "src": { "ip": "203.0.113.7", "port": 51234 },
  "dst": { "ip": "198.51.100.2", "port": 23 },
  "kind": "auth.attempt",
  "data": { … kind-specific … },
  "sig": { "alg": "ed25519", "key_id": "…", "value": "…" }
                                     // required when environment=production
}
```

`tenant` is a required lowercase slug of 1–63 characters (`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`). `sig` is
`{ "alg": "ed25519", "key_id": "…", "value": "…" }` with `value` in unpadded base64url, over the RFC 8785 JCS form of
the event with the top-level `sig` removed. It is required when `sensor.environment` is `production`. The sensor
signs every event (#57, PR #76). The 64 KiB per-event limit is enforced on the signed line: oversized events are
dropped and counted, never truncated (#71, PR #84). A session's `session.end` may include
`events_dropped_oversized` (**agreed for 0.1.0, field rev 1**; #86, PR #121), an informational
sensor-health counter. Pending signing keys expire after 7 days (#79, PR #118); see
[`SIGNING.md`](SIGNING.md#pending-key-age-limit-79). Details are in [`EVENT_SCHEMA.md`](EVENT_SCHEMA.md) and
[`SIGNING.md`](SIGNING.md). Runtime metrics (local `/metrics` endpoint, off by default) are in
[`METRICS.md`](METRICS.md). Fuzz targets are in [`FUZZING.md`](FUZZING.md).

`sensor.sensor_id` is a random version 4 UUID, generated on first run and stored in
`[sensor] state_dir/sensor-id` (default `state/`). A missing file is treated as a new sensor; a corrupt or unsafe
file stops the sensor rather than being replaced. `[sensor] name` is required (1–64 ASCII characters) and is written
into every event as `sensor.display_name`. The identity cannot be set in the configuration;
`chimera-sensor sensor-id` prints it for SIEM enrolment. The per-sensor signing key is stored in the same state
directory (`signing-key`); `chimera-sensor signing-key show` prints the enrolment record. See
[`SIGNING.md`](SIGNING.md).

Kinds in v1:

- `session.start`
- `session.rejected` (over a limit)
- `auth.attempt`
- `session.end` (with duration, byte counts, end reason, client protocol fingerprint, a bounded raw-input capture
  with its hash, and optional `events_dropped_oversized`)
- `http.request`
- `sensor.health` (**agreed, counter set field rev 1**; #123, PRs #128 and #131): sensor-wide dropped-event
  counts, on by default every 300 s (`[health] event_interval_secs`, 60–86400; 0 turns it off). The SIEM mapping
  is agreed (`low`, `deception.sensor.health`, health view only). See [`EVENT_SCHEMA.md`](EVENT_SCHEMA.md) and
  [`METRICS.md`](METRICS.md).
- `command.attempt` (**implemented**, agreed field rev 1, `COMMAND_ATTEMPT_FIELD_REV`; #103, PR #146): a
  command line captured by a decoy, off by default (`telnet.command_events = false`). The SIEM mapping is
  agreed (`medium`, `deception.command.attempt`). See [`EVENT_SCHEMA.md`](EVENT_SCHEMA.md) and
  [`SIEM_MAPPING.md`](SIEM_MAPPING.md).

Design choices:

- **`environment` separates real from test data at the source.** Lab and CI traffic is tagged `lab`, and the training
  pipeline accepts only `production`. This keeps the "real data only" rule enforceable instead of a matter of
  convention.
- **Provenance in every record.** `sensor`, `software` and `schema` together make every training example traceable to
  the deployment and code version that produced it.
- **Versioning.** Additive fields keep `/1`. A removal, rename or change of meaning bumps the version. Consumers reject
  unknown major versions.
- **Mapping to the SIEM.** The SIEM's normalised bus is `CorrEvent {device_id, timestamp_ms, source, category,
  severity, machine_ip, target_user, indicator, detail}`. The agreed mapping is in
  [`SIEM_MAPPING.md`](SIEM_MAPPING.md) (#12, PR #119; earlier PRs #95, #105, #113), matching the
  [SIEM review of #12](https://github.com/FluffyHorizon1/chimera/issues/12#issuecomment-7263210154):
  - `source = "chimera"`
  - `category` is under `deception.*` (`deception.session.start`, `deception.session.rejected`,
    `deception.session.end`, `deception.http.request`, `deception.auth.attempt`,
    `deception.auth.credential` for an `auth.attempt` that includes a password,
    `deception.command.attempt` for `command.attempt`, and
    `deception.sensor.health` for `sensor.health`)
  - Severity: `session.*`, `session.rejected`, `http.request` and `sensor.health` are `low`. A single event
    is at most `medium`: an `auth.attempt`, including one with a password, is `medium`, and so is a
    `command.attempt` (**agreed, field rev 1**; #103). `high` comes only from the SIEM repeat rules in
    [`SIEM_MAPPING.md`](SIEM_MAPPING.md) (`deception_credential_spray`,
    `deception_credential_reuse`, and the `command.attempt` HIGH-A and HIGH-B rules). The command
    `high`s are kept out of the `critical` escalation feed. `critical` needs a verified `high` from at
    least two enrolled sensors of the same tenant within 300 s. Nothing from the sensor is `critical`.
    Lab events never feed correlation. `events_dropped_oversized` is informational and never changes
    severity. `sensor.health` is a sensor-health signal: health view only, never correlation, alerts or
    response; agreed, field rev 1, and on by default (#123, PR #131).
  - `machine_ip` is the decoy address (`dst.ip`), not the attacker (`src.ip` is `indicator`)
  - `target_user` is the username on `auth.attempt`, otherwise empty
  - `detail` is a bounded safe summary, not the full event

  OCSF (on the SIEM's own roadmap) is a natural later export target, and the field names were chosen to map cleanly.

## 5. Integration with SecureSeaHorse SIEM

The SIEM lives in [FluffyHorizon1/SecureSeaHorseSIEM](https://github.com/FluffyHorizon1/SecureSeaHorseSIEM). Findings from reading its `server` (read-only):

- The only live ingestion path is the agent protocol:
  - TCP port 65432 with mutual TLS 1.2+.
  - A binary v2 header (`0xDEADBEEF`, version, `msg_type`, length, HMAC-SHA256 keyed from TLS exported keying
    material).
  - Payloads are pipe- and newline-delimited text reports, for example `SESS|…`.
  - Message types 0x00 to 0x0B are allocated, and 0x0C is `MSG_LOG_BATCH` (auth/syslog batches).
  - 0x0D (`MSG_DECEPTION`) is reserved for Chimera's `chimera.event/1` records ([FluffyHorizon1/SecureSeaHorseSIEM#28](https://github.com/FluffyHorizon1/SecureSeaHorseSIEM/issues/28)).
- The syslog ingestor (UDP 514, TLS 6514) is declared but not implemented.
- The REST API has no ingest route.
- Devices are keyed by an integer `device_id` and auto-register on first sight. Chimera sensors enrol under a
  `device_id` derived from their persisted `sensor_id` (#74, PR #82), rather than appearing under an arbitrary
  first-sight ID. The range 2^30..2^31−1 is reserved for those derived IDs.
- ML today is an in-process Extended Isolation Forest over seven telemetry features, plus a beaconing scorer.
  Analyst dispositions are stored as future supervised labels.
- The roadmap lists a v7.0 "deception / canary engine", per-tenant thresholds and an FP retraining loop (v5.3), and
  OCSF normalisation.

Agreed integration (phase 2; SIEM-side handler tracked in [FluffyHorizon1/SecureSeaHorseSIEM#28](https://github.com/FluffyHorizon1/SecureSeaHorseSIEM/issues/28)):

- **Detection path:** Chimera's shipper speaks the existing agent protocol v2 with message type **0x0D
  (`MSG_DECEPTION`)**. The payload is batched `chimera.event/1` JSON lines. The 0x0D batch format is agreed with the
  SIEM and is strict: unknown header keys are rejected (#10, PR #88). The SIEM accepts 0x0D only on
  HMAC-verified v2 sessions over the existing mTLS agent port, so it gains no new unauthenticated listener. SIEM
  servers up to v5.1.1 log a warning and skip 0x0D until the handler ships. The handler
  maps to `CorrEvent` (above) and raises an alert at high severity, because decoy hits are low-false-positive by
  construction.
- **Model path:** the big brain consumes the collector's training store, not the SIEM. The SIEM consumes the model's
  outputs: thresholds, scores, IoC lists and, later, model weights. This covers both options in Q1, standalone or
  in-SIEM.

## 6. Data protection (UK GDPR)

Captured source IP addresses, and some usernames and passwords, are personal data. A password may be a real person's
credential taken from a breach list. Chimera's handling:

- **Lawful basis.**
  - Legitimate interests in network and information security. UK GDPR Recital 49 names this explicitly.
  - SCS should record a Legitimate Interests Assessment and a DPIA before the first production deployment.
- **Roles.** These need a decision (Q4) and must be written into client contracts:
  - On a client network, the client is likely the controller and SCS the processor.
  - For the shared training store, SCS is likely a controller in its own right, because data from many clients is
    combined into one model.
- **Minimisation.**
  - Decoys record only what the protocol exchange contains, plus connection metadata.
  - Capture is bounded in size.
  - Password capture modes are `hmac_sha256` (the default: `key_file` + `key_id`, with the key from
    `chimera-sensor gen-key`), `none` (length only), and `plain` (opt-in: `password = "plain"` and
    `allow_plain = true`, which logs a warning at every start). Unkeyed `sha256` is deprecated and refused for writing.
  - HTTP request bodies are never stored (the field stays in the schema but is never filled) and cookie values
    are always withheld (#12, PR #113). The HTTP `target` keeps the path only, with secret query parameters
    redacted.
- **Retention.**
  - The local spool keeps identifiable raw events for `retention_days`, 30 by default. Daily files older than that
    are deleted automatically at start-up and at each UTC day rollover.
  - When `[spool] ship_state_dir` is set, expiry waits for shipping: files the shipper has not yet sent are kept.
    A missing or corrupt cursor fails safe and keeps everything. A disk-safety ceiling (`unshipped_max_days = 60`
    and `max_total_bytes = 4 GiB` by default) can still prune the oldest unshipped files first, with an error log
    and a counter. The project owner decided (29 Nov 2026) that unshipped data may be kept for up to 60 days;
    shipped data, and retention when shipping is not configured, stay at 30 days.
  - The collector and training store hold pseudonymised data only:
    - The IP is replaced by a keyed HMAC, with the key held by SCS and rotated.
    - Coarse context (/24 or /48, ASN, country) is kept as features.
    - The clear IP stays only in the client's SIEM, under the client's own retention.
  - Training sets record which pseudonymised records they used, so a deletion can be honoured on the next retrain.
- **Security.**
  - Spool files are owner-only (0600 on Unix).
  - The signing key and sensor identity live in the state directory; that directory needs the same care as the
    spool (owner-only on Unix; permission hardening **Done (#80 and #21, PR #116)**). A copied state directory copies the key,
    so each sensor must have its own. The written threat model is [THREAT_MODEL.md](THREAT_MODEL.md) (#36).
  - Transport to the collector uses mTLS (phase 2).
  - Real captures are never committed to this repository or used in tests.
- **Rights and transparency.**
  - Requests from data subjects are rare and hard to verify for IP addresses.
  - A documented process and a privacy notice entry are still needed.
- **International transfers.** Client data leaving the UK, or collectors outside it, need a transfer mechanism (Q4).

## 7. Deployment guidance (initial)

The reference guidance is in [`DEPLOYMENT.md`](DEPLOYMENT.md), with packaging files in
[`packaging/`](../packaging/), the sandboxing decision in
[ADR 0003](adr/0003-process-sandboxing.md), and shipper revocation checking in
[ADR 0004](adr/0004-shipper-revocation.md).

- The sensor refuses to run as root (or Administrator) by default; `--allow-root` overrides this for short
  lab diagnosis only.
- Run the sensor as an unprivileged user in a dedicated VM or container with nothing else on it.
- Bind to a high port and forward 23→2323 with the host firewall, rather than running as root or using
  `--allow-root`.
- `listen` must be an IP literal (hostnames are rejected). Multicast and broadcast addresses are always refused.
  A non-loopback listen requires `expose = true` on that listener and logs a `DECOY EXPOSED` warning at startup.
  Exposing one decoy does not expose another.
- Apply a default-deny egress firewall. The sensor needs no outbound access until the shipper exists, and then only
  to the collector.
- Keep the decoy host apart from real assets: a separate VLAN or DMZ for internal decoys, and a separate cloud
  account for internet-facing ones.
- Set `environment = "production"` only on real deployments. Enrol the sensor's signing key before production
  ingest (see [`SIGNING.md`](SIGNING.md)). Production ingest still waits on SIEM-side verification, key store and
  tenant binding.
- Optional `[siem] crl_file` is checked on every connection and fails closed; an expired CRL stops shipping
  until it is refreshed ([ADR 0004](adr/0004-shipper-revocation.md)).

## 8. Phases

| Phase | Scope | Exit criteria |
| --- | --- | --- |
| **0. Foundation** (this pass) | Workspace, CI, design, event schema v1, Telnet low-interaction decoy, JSONL spool with retention. | Decoy records auth attempts end to end; tests and CI green. |
| **1. More decoys** | SSH auth-only decoy (KEX, client version and HASSH-style fingerprint, credentials, always reject), HTTP admin-panel decoy, decoy profiles (banner sets). **Done (#16, PR #69):** per-source event-volume limit — a per-source connect token bucket, a per-day event byte budget, and per-source and global session caps, configured in `[limits]`. | Three decoy types under one sensor; fuzzing of parsers. |
| **2. Shipping and SIEM** | Shipper (batched, sequenced, signed, resumable, mTLS) and collector; SIEM agent-protocol adapter and SIEM-side `MSG_DECEPTION` (0x0D) handler; sensor health and tamper heartbeats. | Events visible as SIEM alerts in a lab SIEM; no loss across an outage. |
| **3. Training pipeline** | Collector-side pseudonymisation and minimisation, training store, dataset versioning and lineage, feature extraction, ingestion of verified open sources (with licence and provenance checks), labelling with SIEM analyst dispositions. | A reproducible dataset build; DPIA signed off. |
| **4. Grid operations** | Fleet configuration, decoy rotation and anti-fingerprinting, canary tokens and credentials, internal-network deployment templates. | Managed rollout to a pilot client. |

## Open questions

1. **Big brain placement.** Standalone service, or inside the SIEM? The design keeps either open (§5). This affects
   whether model outputs ship as artefacts or as a scoring API.
2. **Name.** The model is unnamed. Chimera and Lure are both in use for this tool, so which goes in the product
   name?
3. **SIEM change.** *Resolved:* the SIEM reserved 0x0D (`MSG_DECEPTION`), see [FluffyHorizon1/SecureSeaHorseSIEM#28](https://github.com/FluffyHorizon1/SecureSeaHorseSIEM/issues/28); sensor identity is
   decided in chimera#13. *`device_id` (#74, PR #82):* the shipper derives it from the persisted `sensor_id` as the
   first four bytes (big-endian) of SHA-256(`"chimera.device_id/1"`, a NUL byte, and the 16 UUID bytes), shifted
   right by two bits, with bit 30 set, giving a positive `int32` in 2^30..2^31−1. The SIEM should refuse a
   duplicate `device_id` at enrolment. Details are in [`SHIPPING.md`](SHIPPING.md#device-identity). Original
   question: is adding a `DECEPTION` message type to the agent protocol acceptable? The alternatives are to
   implement the declared syslog ingestor and send CEF/RFC 5424, or to add an authenticated JSON ingest route. How
   should sensors get a `device_id`?
4. **GDPR roles and contracts.** *Retention decided by the project owner (29 Nov 2026, #39):* default spool
   retention is 30 days for shipped data and when shipping is not configured; unshipped data may be kept for up to
   60 days (`unshipped_max_days`, default 60). Roles: the project owner's organisation is the controller for its
   own sensors and the processor for customer-hosted sensors. A DPIA is required before any pilot that touches
   third-party traffic. Still open: the pseudonymisation key holder, and data residency for collectors.
5. **Credential capture default.** *Implemented (#24, PR #68):* `hmac_sha256` is the default (`key_file` + `key_id`,
   key from `chimera-sensor gen-key`); `none` is supported (length only); `plain` requires `password = "plain"` and
   `allow_plain = true` and logs a warning at every start. Unkeyed `sha256` is deprecated and refused for writing.
   Original question: `plain` gives the most useful data, because common passwords are the signal, but
   it stores possibly real third-party credentials. Hashing low-entropy passwords protects little, because they are
   easy to reverse.
6. **Interaction level.** Should a later phase add a medium-interaction emulated shell (no execution) for
   post-login behaviour, or stay low-interaction and get post-login data some other way?
7. **Internal versus internet decoys.** Internal decoys on a client network will capture *internal* addresses that
   may identify employees. Do those events go to the shared training store at all, or only to the client's SIEM?
8. **Open sources.** Which feeds count as "verified", and do their licences allow training a commercial model?
9. **Licence wording.** The SCS licence (copied from the qpuforge text; the atomforge copy was not available on the
   build machine to compare) forbids using the Software to train ML models (§3(f)). That binds third parties, not
   SCS, but confirm the wording suits a tool whose output is training data.
