# Chimera production-readiness roadmap

Status: draft for review. Owner: Chimera PM. Last updated 2026-12-03.

This roadmap takes Chimera (codename Lure) from its current Phase 0 foundation to a release-ready sensor. It
complements [`DESIGN.md`](DESIGN.md), which stays the source of truth for architecture, the safety model and data
protection, and [`EVENT_SCHEMA.md`](EVENT_SCHEMA.md), which specifies the wire format. Each item below is tracked as a
GitHub issue carrying the matching milestone label.

Items marked **Owner decision** need a decision from the repository owner (Finnian Bond) before anyone acts on them:
releases, deployments, repository settings or visibility, exposing decoys to the internet, and anything that costs
money. Contributors prepare options and evidence for those items; they do not carry them out.

## 1. Where we are

| Area | State on `main` |
| --- | --- |
| Crates | `chimera-event` (schema types, no I/O), `chimera-sensor` (decoys, spool, config, binary) and `chimera-ship` (outbound-only shipper, off by default; #7, PR #60). Layout in [ADR 0001](adr/0001-crate-layout.md). Rust 2024, `unsafe_code` forbidden. |
| Decoys | Low-interaction **Telnet**, **HTTP admin-panel** and **SSH auth-only** decoys behind a shared decoy server (HTTP re-landed in #52). SSH (#22) is implemented on `main`, runs only when `[ssh]` is configured, and is not in a tagged release. |
| Event schema | `chimera.event/1`: Rust types, Markdown spec, JSON Schema and one example per kind (PR #56). Required `tenant` and per-event `sig` fields added (PR #65); persisted UUID `sensor_id` and `display_name` (#13, PR #72). `sensor_id` is a lowercase v4 UUID (#75, PR #88). Per-event signing landed (#57, PR #76). Schema and payload contract agreed with the SIEM ([#8 review](https://github.com/FluffyHorizon1/chimera/issues/8#issuecomment-7260864345); #10, PR #88). Production ingest now waits only on SIEM-side verification, key store and tenant binding. `command.attempt` field rev 1 is **implemented** (#103, PR #146) and off by default (`telnet.command_events = false`). |
| Storage | Local JSON Lines spool, one file per UTC day, owner-only permissions on Unix, daily size cap, retention pruning. Shipping-aware retention when `[spool] ship_state_dir` is set (#62, PR #66): expiry waits for the shipper cursor; a missing or unreadable cursor fails safe (every file is treated as unshipped), and the daily, total and unshipped-age ceilings still apply (`unshipped_max_days = 60`, `max_total_bytes = 4 GiB` by default). |
| Config | TOML, validated at load (`check-config`), loopback defaults with per-listener `expose = true` opt-in for non-loopback binds (#15, PR #67). Every setting is documented with its default and allowed values in [`CONFIG.md`](CONFIG.md); out-of-range values fail at load, and `check-config` prints a shareable summary (#28, PR #165). The `toml` crate is 1.x (#100 closed by PR #148). |
| Logging | `tracing` with `RUST_LOG` filter, human-readable or `--log-format json` (JSON Lines) (#26, PR #166). Local Prometheus-text `/metrics` endpoints and periodic metric logs for the sensor and shipper, off by default (#25, PR #128). See [`METRICS.md`](METRICS.md) and [`LOGGING.md`](LOGGING.md). |
| Tests | Unit tests plus loopback end-to-end tests for the Telnet, HTTP and SSH decoys, an end-to-end test of the sensor binary against the JSON Schema (#31, PR #168), and property tests for capture, limits and spool retention (#32, PR #169). Seventeen cargo-fuzz targets with synthetic seeds (including SSH and the Bumble Bee bridge), and a non-required CI workflow that builds them and replays those seeds only (#29, #78, PR #129). See [`FUZZING.md`](FUZZING.md). A non-required `Coverage` workflow reports workspace line coverage and fails below the agreed 90% floor (#33, PRs #173 and #175). The flaky Windows loopback test is fixed (#133, PR #138). Load and soak tests for session and event limits are documented in [`TESTING.md`](TESTING.md) (#34, PR #174). |
| CI | GitHub Actions: rustfmt, clippy (`-D warnings`), tests on Ubuntu and Windows, cargo-audit, cargo-deny (#50), and an `msrv` job that builds with `rust-version` 1.89 (#9, PR #91). All seven are required checks on `main`. A non-required `secret-scan (gitleaks)` job was added (#147). The seven required checks are unchanged. |
| Docs | README, CONTRIBUTING, DESIGN (safety model, GDPR, phases, open questions), EVENT_SCHEMA, [SIGNING.md](SIGNING.md), [SIEM_MAPPING.md](SIEM_MAPPING.md), [METRICS.md](METRICS.md), [FUZZING.md](FUZZING.md), [PROFILES.md](PROFILES.md), [CONFIG.md](CONFIG.md), [TESTING.md](TESTING.md), [THREAT_MODEL.md](THREAT_MODEL.md) (#36, PR #170), [SECURITY.md](../SECURITY.md) (#38), [RELEASING.md](RELEASING.md), [ADR 0002](adr/0002-event-signing.md), [ADR 0005](adr/0005-decoy-artifacts.md) (proposed), and [ADR 0006](adr/0006-release-signing-provenance.md) (proposed; the upload job attests build provenance, and acceptance of the ADR is still the owner's call). |
| Packaging | Release workflow (PR #126) builds Linux and Windows binaries, CycloneDX 1.5 SBOMs and `SHA256SUMS`, and uploads them to an existing published release. **v0.1.0** is a GitHub pre-release at `03d40de`; **v0.1.1** is a GitHub pre-release at `ee69731`. The workspace version is `0.2.1`. **v0.2.0** is a GitHub pre-release at `4d0cbca`, with its binaries, SBOMs and `SHA256SUMS`; it contains the Telnet and HTTP decoys only. No container image is published (one is built and tested in CI only, #43). Keyless build provenance on the owner-approved upload is implemented. Cosign signing of release assets, any long-lived signing key and code-signing certificates remain open (#45) and need the owner's decision. Automated draft creation (#46) remains open. ADR 0006 is proposed ([PR #149](https://github.com/FluffyHorizon1/chimera/pull/149)); accepting it is the owner's call. |
| SIEM integration | `chimera-ship` sends batches over message type 0x0D within the agreed limits (PR #60). The 0x0D batch format is agreed and strict; unknown header keys are rejected (#10, PR #88). The shipper skips and counts unsigned or malformed-signature production records (#14, PR #87). The SIEM-side handler is on SecureSeaHorse SIEM `main`, off by default, and not in a SIEM release (latest release v5.1.1). The SIEM reserved message type 0x0D (`MSG_DECEPTION`) for Chimera events ([FluffyHorizon1/SecureSeaHorseSIEM#28](https://github.com/FluffyHorizon1/SecureSeaHorseSIEM/issues/28)). |

## 2. Architecture (target)

```
 hostile traffic ─► decoy listeners (telnet, http, ssh-auth, …)   bounded state machines, never execute input
                         │ chimera.event/1, bounded queue (drop + count)
                         ▼
                    spool writer (JSONL, 0600, cap, retention)     source of truth on the sensor
                         │
                         ▼ shipper (batched, sequenced, signed, resumable, mTLS)
                    collector (SCS) ─► pseudonymise ─► training store
                         │ per-client routing
                         ▼
                    SecureSeaHorse SIEM (client) ◄── model outputs
```

Crate layout (agreed in #7, [ADR 0001](adr/0001-crate-layout.md)):

| Crate | Role |
| --- | --- |
| `chimera-event` | Schema types, JSON Schema, validation helpers. No I/O. Shared by every component. |
| `chimera-sensor` | Binary: config, decoy server, spool, metrics, logging. |
| decoy modules (`telnet`, `http`, `ssh`) | Protocol state machines, kept I/O-light so they can be fuzzed directly. Split into their own crate(s) if the layout issue decides so. |
| `chimera-ship` | Shipper binary: spool reader, durable cursor, batching. The SecureSeaHorse adapter is a transport module inside it, not a separate crate (ADR 0001). |

## 3. Decoy types

| Decoy | Status | Target milestone |
| --- | --- | --- |
| Telnet (login prompt, option negotiation, always refuses) | On `main`; M2 hardening done | — |
| HTTP admin panel (login form, Basic auth, always refuses) | On `main` (#52); M2 hardening done | — |
| SSH auth-only (version, KEX fingerprint, credentials, always refuses) | Implemented on `main` (#22), off unless `[ssh]` is configured, and not in a tagged release. The SIEM-side handler is on SIEM main, off by default, and unreleased; there is no end-to-end deployment. | Post-0.1.0 features (#22) |
| Decoy profiles / personas | **Done** (#23, PR #135); see [`PROFILES.md`](PROFILES.md) | — |

All decoys stay **low-interaction**. A medium-interaction emulated shell is out of scope until the owner decides
otherwise (DESIGN Q6).

## 4. Event schema `chimera.event/1`

The schema is versioned by the `schema` field. Additive, optional changes keep `/1`; removing or renaming a field or
changing its meaning bumps the major version, and consumers reject majors they do not know. The exact compatibility
rule for new `kind` values must be settled before the HTTP decoy lands (the stacked branch relaxes it so that new kinds
stay `/1` and consumers skip unknown kinds).

The schema contract is **agreed with the SecureSeaHorse SIEM team** ([#8 review](https://github.com/FluffyHorizon1/chimera/issues/8#issuecomment-7260864345)). Per-event signing landed (#57, PR #76). Production ingest now waits only on SIEM-side verification, key store and tenant binding. Deliverables:

- Rust types in `chimera-event` (source of truth).
- `schemas/chimera.event.v1.schema.json` (JSON Schema 2020-12), generated or hand-written, checked in CI against the
  Rust types and against every example.
- One example per `kind` under `schemas/examples/`, using synthetic values and documentation address ranges only.
- A mapping table to the SIEM's normalised event (`CorrEvent`) and, later, OCSF.

Envelope sketch (normative details are in [`EVENT_SCHEMA.md`](EVENT_SCHEMA.md); the SIEM contract was agreed in #8):

```json
{
  "$schema": "https://json-schema.org/draft/2020-12/schema",
  "$id": "https://github.com/FluffyHorizon1/chimera/schemas/chimera.event.v1.schema.json",
  "title": "chimera.event/1",
  "type": "object",
  "required": ["schema", "event_id", "ts", "tenant", "sensor", "session_id", "seq", "src", "dst", "kind", "data"],
  "properties": {
    "schema": { "const": "chimera.event/1" },
    "event_id": { "type": "string", "format": "uuid" },
    "ts": { "type": "string", "format": "date-time" },
    "tenant": { "type": "string", "pattern": "^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$" },
    "sensor": {
      "type": "object",
      "required": ["sensor_id", "deployment_id", "environment", "decoy", "profile", "software"],
      "properties": {
        "sensor_id": { "type": "string", "minLength": 36, "maxLength": 36, "pattern": "^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$" },
        "display_name": { "type": "string", "minLength": 1, "maxLength": 128 },
        "deployment_id": { "type": "string", "pattern": "^[A-Za-z0-9._:-]{1,128}$" },
        "environment": { "enum": ["lab", "production"] },
        "decoy": { "type": "string" },
        "profile": { "type": "string" },
        "software": { "type": "string" }
      }
    },
    "session_id": { "type": "string", "format": "uuid" },
    "seq": { "type": "integer", "minimum": 0 },
    "src": { "$ref": "#/$defs/endpoint" },
    "dst": { "$ref": "#/$defs/endpoint" },
    "kind": { "enum": ["session.start", "session.rejected", "auth.attempt", "session.end"] },
    "data": { "type": "object" }
  },
  "$defs": {
    "endpoint": {
      "type": "object",
      "required": ["ip", "port"],
      "properties": {
        "ip": { "type": "string", "anyOf": [{ "format": "ipv4" }, { "format": "ipv6" }] },
        "port": { "type": "integer", "minimum": 0, "maximum": 65535 }
      }
    }
  }
}
```

Example (synthetic, RFC 5737 addresses). `sig` is required when `sensor.environment` is `production` and is omitted
on this lab example. The sensor now signs every event (#57, PR #76).

```json
{"schema":"chimera.event/1","event_id":"01a22379-f97e-70d0-aba1-66dd2431755d","ts":"2026-11-28T18:45:26.014Z","tenant":"example-tenant","sensor":{"sensor_id":"3f6c2a1e-8b4d-4e7a-9c15-2d8e6f0a7b93","display_name":"lab-sensor-01","deployment_id":"scs-lab","environment":"lab","decoy":"telnet","profile":"generic-router","software":"chimera-sensor 0.1.0"},"session_id":"01a22379-f95c-710a-8918-45bbf10579c0","seq":1,"src":{"ip":"203.0.113.7","port":51234},"dst":{"ip":"198.51.100.2","port":2323},"kind":"auth.attempt","data":{"attempt":1,"method":"telnet_login","username":{"text":"root"},"password":{"mode":"hmac_sha256","length":6,"hmac_sha256":"57db291199c4e313bca414cdfbb22811c73a327564693b183431bfd40897af63","key_id":"test-only-k1"},"success":false}}
```

## 5. Safe isolation of decoys

Decoys face hostile traffic on purpose. In addition to the binding rules in DESIGN §2:

- **Least privilege.** Run as a dedicated unprivileged user; never as root/Administrator. Use port forwarding for low
  ports. Ship a hardened service unit (no new privileges, read-only system, private temp, restricted address families,
  minimal capabilities) and a non-root, read-only container image.
- **Sandboxing.** In-process Landlock is applied on Linux (ADR 0003, #111): the sensor and the shipper confine
  themselves before the async runtime starts. Seccomp is the systemd unit's `SystemCallFilter`, not an in-process
  filter. In-process seccomp is not used.
- **No real credentials.** Decoy personas, banners and any planted credentials are synthetic. Nothing in the repo or a
  decoy profile may be a working credential for any real system.
- **Egress control.** The sensor makes no outbound connections until the shipper exists, then only to the collector.
  Deployment guidance ships default-deny egress rules, and a test asserts the decoys never connect out.
- **Bind defaults.** **Done (#15, PR #67):** listeners default to loopback. A non-loopback listen requires
  `expose = true` on that listener and logs a `DECOY EXPOSED` warning at startup. `listen` must be an IP literal;
  multicast and broadcast addresses are refused. Exposing a decoy to the public internet is an **Owner decision**.
- **Resource bounds.** Every limit has a default and an upper bound validated at load, including event volume per
  source, so that a noisy peer cannot exhaust the queue or the daily spool budget.
- **Input handling.** Protocol parsers are reviewed for input validation and bounded allocation, and fuzzed (M4).

## 6. Milestones

### M0 Foundations & CI

Issues: #5–#9 (label `M0 Foundations & CI`).

Goal: one coherent `main`, a gating CI pipeline, and the agreed crate layout and schema types to build on.

- Re-land the HTTP admin-panel decoy and shared decoy server (PR #3) on `main`, without dropping `docs/DESIGN.md`.
- CI: add `cargo audit` and `cargo deny` (advisories, licences, bans, sources) with a checked-in `deny.toml`; keep
  `fmt --check`, `clippy -D warnings`, `test`.
- Replace the unmaintained `chrono` crate with `time` 0.3. **Done (#51, PR #89).**
- CI hardening: pin actions by commit SHA, pin the toolchain (`rust-toolchain.toml`) and an MSRV, cache builds,
  least-privilege workflow permissions. **Done (#9, PR #91):** actions are SHA-pinned, the cache is saved only on
  `main`, and an `msrv` job builds with `rust-version` 1.89. All seven jobs are required checks on `main`.
- Crate layout: decide and implement the workspace structure (section 2).
- `chimera.event/1` schema types in `chimera-event`, agreed with the SIEM team (spec pending).

### M1 Event schema & SIEM integration

Issues: #10–#14 (label `M1 Event schema & SIEM`).

Goal: a published, machine-checkable schema and an agreed, authenticated path into the SIEM.

- JSON Schema for `chimera.event/1` plus one example per kind; CI validates examples and emitted events.
  **Done (#10, PR #88).**
- Schema compatibility tests: round-trip, golden files, rejection of unknown major versions, handling of unknown
  kinds. **Done (#11, PR #92).**
- SIEM ingest transport: **agreed**. The SIEM reserved agent-protocol message type 0x0D (`MSG_DECEPTION`), accepted
  only on HMAC-verified v2 sessions over the mTLS agent port ([FluffyHorizon1/SecureSeaHorseSIEM#28](https://github.com/FluffyHorizon1/SecureSeaHorseSIEM/issues/28)). Document the payload contract (#10).
  **Done (#10, PR #88):** the 0x0D batch format is agreed and strict; unknown header keys are rejected.
- `CorrEvent` mapping and severity specification, using the SIEM's fixed scale `low`/`medium`/`high`/`critical`.
  **Done (#12, PR #119):** agreed with the SIEM in the [review of #12](https://github.com/FluffyHorizon1/chimera/issues/12#issuecomment-7263210154).
  Spec in [`SIEM_MAPPING.md`](SIEM_MAPPING.md) (earlier PRs #95, #105, #113). A single credential attempt is
  `medium`; `high` comes only from the two SIEM repeat rules (`deception_credential_spray` and
  `deception_credential_reuse`); `critical` needs a verified `high` from at least two enrolled sensors of the same
  tenant within 300 s. Sensors never emit `critical`.
- Sensor identity: persistent random UUID `sensor_id` mapped to the SIEM `device_id` at enrolment. **Done (#13, PR #72).** The SIEM `device_id` is now derived from `sensor_id`. **Done (#74, PR #82).** SIEM identity binding confirmed and the `sensor_id` pattern narrowed to a v4 UUID. **Done (#75, PR #88).**
- Per-event, per-sensor signatures (Ed25519, key tied to `sensor_id`), required before production ingest.
  **Done (#57, PR #76).** Production ingest now waits only on SIEM-side verification, key store and tenant binding.
- Shipper design and first implementation (`chimera-ship`): batched, sequenced, resumable, mTLS (after the transport
  decision). **Done (#14, PR #87):** the shipper skips and counts unsigned or malformed-signature production records.
- Read-level delivery confirmation for 0x0D is accepted (the SIEM has read the batch, not necessarily ingested it).
  **Done (#64, PR #114).**
- Shipping-aware spool retention: when `[spool] ship_state_dir` is set, expiry waits for the shipper cursor, with a
  hard disk-safety ceiling. **Done (#62, PR #66).**
- 64 KiB per-event limit enforced on the signed line: oversized events are dropped and counted, never truncated.
  **Done (#71, PR #84).**
- `session.end` reports oversized-event drops as `events_dropped_oversized` (**agreed for 0.1.0, field rev 1**).
  **Done (#86, PRs #120 and #121).** The SIEM indexes it as an informational sensor-health counter (shown when
  non-zero, never used to change severity). Valid only on `session.end`, as a JSON integer from 1 to 2^32−1;
  omitted when 0. Drops that cannot be tied to a `session.end` are counted locally as `oversized_unreported`;
  the sensor-wide `sensor.health` event reports those (**agreed, field rev 1**; #123, PRs #128 and #131; on by default every 300 s).
- DESIGN §5 refreshed to match the SIEM's current protocol (done).

### M2 Decoy hardening & isolation

Issues: #15–#24 (label `M2 Decoy hardening & isolation`).

- Explicit opt-in and validation for non-loopback binds. **Done (#15, PR #67):** per-listener `expose = true`.
- Per-source event-rate limits and event-volume budgets. **Done (#16, PR #69).**
- Hardened service unit and sandboxing evaluation for the sensor process. **Done (#17, PR #106):** hardened
  systemd units in [`packaging/systemd/`](../packaging/systemd/), default refusal to run as root
  (`--allow-root` overrides), and [ADR 0003](adr/0003-process-sandboxing.md).
- Egress control: reference firewall rules and a no-outbound-connections test. **Done (#18, PR #107):** a
  clippy ban on outbound and DNS calls in the sensor, `tests/no_outbound.rs`, and egress rules in
  [`DEPLOYMENT.md`](DEPLOYMENT.md).
- No-real-credentials policy and checks for decoy personas. **Done (#19, PR #108):** CONTRIBUTING
  [Synthetic data only](../CONTRIBUTING.md#synthetic-data-only), a start-up persona check, and a repo-wide
  scan for secrets and real IPs/emails.
- Review input validation and resource bounds in the Telnet and HTTP parsers. **Done (#20, PR #101).**
- Review spool storage permissions and handling on all supported platforms. **Done (#21, PR #116).**
- Review state directory permissions on all supported platforms. **Done (#80, PR #116):** Unix repairs readable
  state to 0700/0600 and refuses world-writable directories; Windows sets owner-only ACLs. Separate Windows
  accounts need `share_with_group` and manual grants ([DEPLOYMENT.md](DEPLOYMENT.md)).
- Shipper TLS: optional certificate revocation checking via `[siem] crl_file`, reloaded on each connect and
  fail-closed. **Done (#63, PR #115):** [ADR 0004](adr/0004-shipper-revocation.md). An expired CRL stops shipping.
- Pending signing keys expire after 7 days. **Done (#79, PR #118):** a `created_at` line with an mtime fallback;
  `activate` refuses keys older than 7 days; `rotate` replaces them and prints the old `key_id`; warnings at start,
  `show` and `check-config`. A future-dated `created_at` counts as expired. See
  [`SIGNING.md`](SIGNING.md#pending-key-age-limit-79).
- SSH auth-only decoy. **Implemented** on `main` (#22); off unless `[ssh]` is configured; not in a tagged release. See the decoy-types table above.
- Decoy profiles and fingerprint resistance. **Done (#23, PR #135):** built-in Telnet, HTTP and SSH profiles. The three SSH profiles are `generic-linux-server`, `generic-router` and `generic-camera`. See [`PROFILES.md`](PROFILES.md).
- Default credential capture: keyed hash by default, `plain` only by explicit opt-in. **Done (#24, PR #68).**

### M3 Observability & configuration

Issues: #25–#28 (label `M3 Observability & config`).

- Structured logging: optional JSON output, consistent field names, attacker data always escaped. **Done (#26, PR #166):**
  `--log-format json` and consistent `decoy`, `src` and `session_id` fields. See [`LOGGING.md`](LOGGING.md).
- Metrics endpoint (loopback by default). **Done (#25, PR #128):** local Prometheus-text `/metrics` for the sensor
  and shipper, off by default, plus periodic logs. See [`METRICS.md`](METRICS.md). Shipper backlog gauges
  (`chimera_ship_backlog_bytes` and `chimera_ship_backlog_files`) are **done (#130, PR #155)**.
- Health and heartbeat: `GET /healthz` and the periodic `sensor.heartbeat` are **done (#27, closed).** The
  heartbeat was agreed with the SIEM and is on by default every 3600 s (`heartbeat_secs = 0` turns it off). The sensor-wide `sensor.health`
  event is **done (#123, PRs #128 and #131):** agreed with the SIEM (`low`, `deception.sensor.health`, health view
  only), counter set field rev 1, and **on by default** every 300 s (`[health] event_interval_secs`, 60–86400; 0
  turns it off).
- Configuration: reject unknown keys, document every setting (`docs/CONFIG.md`), validate ranges, and print a
  shareable `check-config` summary. **Done (#28, PR #165).**

### M4 Testing & fuzzing

Issues: #29–#34 (label `M4 Testing & fuzzing`).

- `cargo-fuzz` targets. **Done (#29, #78, PR #129):** seventeen targets with synthetic seeds, plus
  [`FUZZING.md`](FUZZING.md). Public CI (`fuzz.yml`) is not required and only builds the targets and replays
  committed seeds.
- Flaky Windows loopback test. **Done (#133, PR #138).**
- Scheduled fuzzing in CI with a stored corpus. **Open (#30):** an owner decision, because the repository is
  public and scheduled or live fuzzing needs a private runner or private crash storage.
- End-to-end test of the sensor binary: start, connect, check spool output against the JSON Schema. **Done (#31, PR #168).**
- Property tests for capture, limits and spool retention. **Done (#32, PR #169).**
- Coverage reporting. **Done for the report-and-floor job (#33, PRs #173 and #175):** a non-required `Coverage`
  workflow runs `cargo llvm-cov` and fails below the agreed 90% workspace line floor. It is not a required check.
- Load and soak tests for the session and event limits. **Done (#34, PR #174):** `#[ignore]` tests and
  [`TESTING.md`](TESTING.md).

### M5 Security review & docs

Issues: #35–#41 (label `M5 Security review & docs`).

- Threat model (STRIDE) for sensor, spool, shipper and SIEM path. **Done (#36, PR #170):** [`THREAT_MODEL.md`](THREAT_MODEL.md).
- Internal security review checklist, run before each release candidate. **The checklist is merged**
  ([`SECURITY_REVIEW_CHECKLIST.md`](SECURITY_REVIEW_CHECKLIST.md), #37). It is an internal review, not an
  external audit or certification.
- `SECURITY.md` with a private reporting route. **Done (#38, PR #171):** GitHub private vulnerability reporting is
  the only route (Security tab > Report a vulnerability). Supported versions are the latest 0.x pre-release and
  `main`. Private reporting was already enabled (an owner-managed setting; this work did not change repository
  settings).
- Operator documentation: deployment guide, configuration reference, runbook. **Done (#35):**
  [`OPERATIONS.md`](OPERATIONS.md), [`CONFIG.md`](CONFIG.md) and [`DEPLOYMENT.md`](DEPLOYMENT.md).
- **Owner decision:** data protection (DPIA, Legitimate Interests Assessment, controller/processor roles, internal
  decoy data, DESIGN Q4 and Q7).
- **Owner decision:** licence wording (DESIGN Q9).
- Architecture decision records for major choices. **Done (#41):** [`docs/adr/`](adr/).

### M6 Packaging & release-ready

Issues: #42–#49 (label `M6 Packaging & release-ready`).

- Release build profile, version stamping, reproducible builds.
- Container image: minimal, non-root, read-only root filesystem.
- Linux packaging with the hardened service unit.
- SBOM generation and artefact signing. **SBOM done (PR #126):** the release workflow writes a CycloneDX 1.5 SBOM
  per binary. The owner-approved upload job attests build provenance for each binary, SBOM and `SHA256SUMS`.
  **Cosign signing of release assets, any long-lived signing key and code-signing certificates remain open (#45)**
  and need the owner's decision. ADR 0006 is proposed ([PR #149](https://github.com/FluffyHorizon1/chimera/pull/149));
  accepting it is the owner's call.
- Release workflow. **Done for build, SBOM and checksums (PR #126):** [`.github/workflows/release.yml`](../.github/workflows/release.yml)
  runs on a pushed `vX.Y.Z` tag (or `workflow_dispatch` with a tag), builds Linux and Windows `chimera-sensor` and
  `chimera-ship`, writes CycloneDX 1.5 SBOMs and `SHA256SUMS`, and uploads them only to an existing release, after
  the `release` Environment approval. It never creates a release or a tag. See [`RELEASING.md`](RELEASING.md). **Draft creation is not automated and remains open
  (#46).**
- Changelog and versioning policy (crate semver and schema version). **Done (#47):**
  [`CHANGELOG.md`](../CHANGELOG.md) and [`VERSIONING.md`](VERSIONING.md).
- **Owner decision:** first release, publishing channels and any registry or hosting costs. **Done (#48):**
  v0.1.0 was published as a GitHub pre-release at `03d40de`, with binaries, CycloneDX 1.5 SBOMs and `SHA256SUMS`.
  Nothing was published to crates.io or other registries.
- **Owner decision:** first production or internet-facing deployment (pilot).

## 7. Owner decisions (approved by the project owner, 29 Nov 2026)

| Issue | Decision |
| --- | --- |
| #12 Severity escalation | A single credential attempt is `medium`. `high` comes only from the two SIEM repeat rules (`deception_credential_spray` and `deception_credential_reuse`), as agreed in the [SIEM review of #12](https://github.com/FluffyHorizon1/chimera/issues/12#issuecomment-7263210154) (PR #119). A verified `high` from at least two enrolled sensors of the same tenant within 300 s escalates to `critical`. Sensors never emit `critical` themselves. |
| #8 SIEM contract | Field set accepted (including `http.request`). No severity on the wire; the SIEM assigns it on mapping. Limits: 64 KiB per event, 256 KiB and 32 records per batch. 64 KiB per event is enforced on the signed line, dropped and counted, never truncated (#71, PR #84). No application ACK; a corrupt envelope drops the batch, bad or unknown records in a valid batch are skipped. Producers write credential mode `none`, never `omit`. A **required** `tenant` field is added to the schema. Schema contract agreed with the SIEM ([review comment](https://github.com/FluffyHorizon1/chimera/issues/8#issuecomment-7260864345)), including `tenant`, `sig`, keyed `raw_input`, and `session.rejected` reasons. Per-event signing landed (#57, PR #76). Production ingest now waits only on SIEM-side verification, key store and tenant binding. |
| #57 Event signatures | **Required** per-event, per-sensor signatures (Ed25519, key tied to `sensor_id`) before production ingest, on top of mTLS and HMAC. **Done (#57, PR #76).** Production ingest now waits only on SIEM-side verification, key store and tenant binding. |
| SIEM plaintext handling | The SIEM strips plaintext password fields at ingest and still raises the alert. |
| #13 Sensor identity | Each sensor generates a random UUID `sensor_id` on first run, persists it, and carries an operator-set display name. The SIEM `device_id` maps to `sensor_id` at enrolment, never derived from hostname or IP. **Done (#13, PR #72).** The shipper now derives `device_id` from `sensor_id`. **Done (#74, PR #82).** SIEM identity binding confirmed and the `sensor_id` pattern narrowed to a v4 UUID. **Done (#75, PR #88).** |
| #24 Credential capture | Default is a keyed hash (HMAC-SHA256 with a per-deployment key, plus length). `none` is supported. `plain` needs explicit opt-in and logs a startup warning. |
| #39 Data protection | Captured IPs and credentials are personal data. Default spool retention is 30 days for shipped data and when shipping is not configured, with data minimisation. Unshipped data may be kept for up to 60 days (`unshipped_max_days`, default 60), as decided by the project owner on 29 Nov 2026. The "30-day retention documented" acceptance criterion is met (defaults and documentation in [`CONFIG.md`](CONFIG.md) and [`DEPLOYMENT.md`](DEPLOYMENT.md#what-the-sensor-stores-and-for-how-long-58), via #28). A DPIA is completed before any pilot that touches third-party traffic; #39 stays open for that criterion, and the recorded decision is unchanged. The project owner's organisation is controller for its own sensors and processor for customer-hosted ones. |
| #40 Licence | Keep the existing Secured Cyber Solutions proprietary licence (closed). |
| #48 First release | v0.1.0 as a GitHub pre-release only after M0–M2 close, with binaries, SBOM and checksums. No crates.io or other registries yet. **Done:** v0.1.0 was published as a GitHub pre-release at `03d40de`. Automated draft creation remains open (#46). |
| #49 Pilot and exposure | No internet exposure until M2 and M5 close. First pilot on an isolated lab server with outbound egress blocked, a non-root service account and a 2-week review; the project owner signs off before go-live. #49 stays open as the gate. |

## 8. Owner decisions: repository settings

These are repository settings, so they are not tracked as issues. They are listed here for the owner:

- Branch protection on `main` with required status checks: in place (rulesets require a PR, no force-push, and all seven CI checks, including `msrv`).
- Dependabot (version and security updates) for Cargo and GitHub Actions.
- Secret scanning and push protection.
- GitHub private vulnerability reporting (see the SECURITY.md issue).

## 9. Definition of production-ready

- `main` builds; CI (fmt, clippy, test, audit, deny, and `msrv` at `rust-version` 1.89) is required and green.
- Schema published with JSON Schema, examples and compatibility tests; SIEM path agreed and demonstrated in a lab.
- Every decoy passes fuzzing, the isolation checklist and the internal security review.
- Logs, metrics and health are documented and usable by an operator.
- Signed artefacts, SBOM and operator docs exist; release and deployment approved by the owner.

## 10. Post-0.1.0 features

Milestone **Post-0.1.0 features** (GitHub milestone 8). Feature work deferred past v0.1.0 by owner decision (29 Nov 2026):

- SSH auth-only decoy (#22).
- Decoy profiles and fingerprint resistance. **Done (#23, PR #135);** see [`PROFILES.md`](PROFILES.md).
- Artifacts: capture, size limits and storage (#58). **[ADR 0005](adr/0005-decoy-artifacts.md) proposed
  (PR #132), not yet implemented.**
- `command.attempt` event kind. **Done (#103, PR #146):** agreed field rev 1
  (`COMMAND_ATTEMPT_FIELD_REV`), implemented and off by default
  (`telnet.command_events = false`). See [`EVENT_SCHEMA.md`](EVENT_SCHEMA.md) and
  [`SIEM_MAPPING.md`](SIEM_MAPPING.md).
