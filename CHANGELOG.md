# Changelog

All notable changes to this project are recorded here. Crate semver and how schema changes are versioned are in [`docs/VERSIONING.md`](docs/VERSIONING.md).

## Unreleased

### Added

- SSH decoy: a limit on how often one source may start a key exchange, per address and per IPv6 prefix (a /64 by default), with new settings `ssh.handshake_start_burst` (10), `ssh.handshake_starts_per_minute` (15), `ssh.handshake_start_burst_per_prefix` (20), `ssh.handshake_starts_per_minute_per_prefix` (30) and `ssh.handshake_rate_max_tracked` (16384), documented in `docs/CONFIG.md`. A session over the limit ends before its key exchange with `session.end` reason `rate_limited` (#273). The `handshake_rate_max_tracked` ceiling dropped from 1048576 to 131072, and a configuration above 131072 is refused at validation.
- `session.end` reason `rate_limited` (#273, agreed with the SIEM in SecureSeaHorseSIEM#55, `9be9011`): an additive `chimera.event/1` value. The SSH decoy emits it when a per-source or per-prefix key-exchange start rate ends a session before the key exchange. `max_attempts` stays the per-session authentication attempt cap. Existing reason values are unchanged.

### Changed

- Dependencies: `russh` 0.67.1 (from 0.66.2). The SSH decoy still offers the same key exchanges, ciphers, MACs and
  host key, and the event schema is unchanged. `russh::server::Config` is now built from `Default` because the type
  is non-exhaustive. The library's 0.67 protections stay in effect: a rekey starts only after authentication (the
  decoy never authenticates, so a later client `KEXINIT` is answered with `SSH_MSG_UNIMPLEMENTED`), at most 1024
  channels per connection, and Diffie-Hellman groups 15-18 stay off the default list. The decoy already offered no
  Diffie-Hellman group. The fuzz lockfile is updated to the same `russh` release.
- Keyless signing of draft artefacts (#45): the non-required `Draft artefacts` workflow signs its Linux and Windows binaries, SBOMs and checksums with Sigstore (cosign) on pushes to `main` and by hand (not on pull requests), using GitHub OIDC (no signing key or secret). `release.yml` stays unsigned. See `docs/RELEASING.md`.
- Non-required `Draft artefacts` workflow (#46): Linux and Windows release binaries, a CycloneDX SBOM per binary and target, and `SHA256SUMS` on every push to `main` and by hand, kept as workflow artefacts only (never a release). It runs the same reusable build recipe as `release.yml` (`.github/workflows/build-artefacts.yml`), and `crates/chimera-sensor/tests/workflow_hygiene.rs` checks that it stays read-only and that actions stay pinned by commit SHA. See `docs/RELEASING.md`.
- SSH decoy: a key exchange slot is now given back as soon as the decoy has written its key exchange reply, instead of being held until the key exchange is over or `ssh.handshake_slot_ms` passes (which stays the upper bound, and the session still ends the hold). The session itself goes on under its existing limits. A packet after the key exchange offer that declares more than 16 KiB (larger than any key exchange message the decoy accepts) now ends the session at once as a protocol error, without taking a slot. The same applies to an offer that announces a guessed key exchange packet (`first_kex_packet_follows`) or cannot be read, and to any packet after the offer other than the key exchange message (`SSH_MSG_KEX_ECDH_INIT`). If a slot reaches `ssh.handshake_slot_ms` with no reply written, the session ends on its next read. Other limits, settings, defaults and events are unchanged (`docs/CONFIG.md`).

## 0.2.1 — 2026-12-22 (pre-release)

GitHub pre-release, tagged `v0.2.1` on the owner's go. Release assets carry build provenance attestations (see
`docs/RELEASING.md`). Nothing is published to crates.io or other registries. The workspace crate version is `0.2.1`.

### Upgrade note

**Behaviour change in a patch release (Windows).** `chimera-sensor` now refuses to start if its signing key or SSH
host key file is readable by other accounts (an access control list granting anyone besides the running account,
`SYSTEM` and `Administrators`, including a grant inherited from a shared state folder). The error message gives the
`icacls` command that fixes the file's permissions. Before upgrading a Windows host, run `check-config` and fix any
key it refuses. Linux and other Unix hosts are unaffected by this change.

**Heartbeat.** `[health] heartbeat_secs` now defaults to 3600, so an upgraded sensor emits `sensor.heartbeat` hourly
unless the configuration sets `heartbeat_secs = 0`. Set 0 before upgrading a sensor whose SIEM does not accept that
kind. The allowed values stay 0 or 300..=86400.

**SSH handshake slots.** The defaults are 8 slots, at most 2 held by one source (one IPv4 address, or one IPv6 /64),
for 1000 ms, and a slot is taken only once the client's complete key exchange message has arrived. A slot is
given back 1 s after it was granted (was 5 s). Check a custom `[ssh]` configuration that assumed the old timing.

### Added

- `bumble-bee-bridge` (lab only): spool retention with `spool.max_total_bytes` (256 MiB) and `spool.max_age_days` (7), which removes expired day files at start and when the day changes, removes the oldest day files first to stay under the total, and counts what it removes. A day file that cannot be removed stays counted, is logged once, and does not block pruning of newer day files. An intake read timeout, `intake.read_timeout_secs` (300), closes and counts idle connections. New day files are owner-only from creation on Windows too, and a symbolic link at a day-file path is refused (`docs/BUMBLE_BEE.md`).
- Release assets get build provenance: the owner-approved upload job in `release.yml` attests every binary, SBOM and `SHA256SUMS` with `actions/attest-build-provenance` (pinned by commit SHA). Check a download with `gh attestation verify <file> --repo FluffyHorizon1/chimera` (`docs/RELEASING.md`). Earlier releases have no attestations.
- Windows binaries carry a version resource (product name, file and product version, description, build commit), embedded at build time with the `winresource` build-dependency (MIT; Windows hosts only). Release and draft-artefact builds fail without it, and the `Draft artefacts` workflow checks it.
- SSH decoy settings `ssh.handshake_slots` (8), `ssh.handshake_slots_per_source` (2), `ssh.handshake_slot_ms` (1000) and `ssh.handshake_ipv6_prefix` (64), documented in `docs/CONFIG.md`.
- `bumble-bee-bridge` crate (lab only, not part of the sensor or shipper binaries): per-node identity and signing key, a loopback intake, mappings for Cowrie, Heralding and OpenCanary records, and tests that no cleartext password is written to disk. ADR 0010 (accepted) records Bumble Bee as a companion of Chimera: a new identity on every rebuild, a memory-only spool and lab use only; no node is exposed before #49. Nothing is deployed.
- `chimera-sensor signing-key hex` (#261) prints the active Ed25519 public key as 64 lowercase hex characters, the form the SIEM key store takes. `signing-key show` still prints the enrolment JSON with the key in unpadded base64url.
- Docs: README and ROADMAP list the SSH decoy among the three decoys on `main`.
- Windows: the capture key and the shipper's TLS client key are checked at start, as the Unix mode check does: a key whose access control list grants anyone besides the running account, `SYSTEM` and `Administrators` is refused, and `gen-key` restricts the file it creates. Uses the system's `icacls` and `whoami`; no `unsafe` code and no new dependencies.
- Windows: `chimera-sensor` and `chimera-ship` now also stop cleanly on Ctrl-Break, console close and system shutdown (they handled Ctrl-C only), so open sessions are ended and spooled and the final statistics are written when a service wrapper stops them. Tests send real console events on `windows-2025`.
- `packaging/windows`: a reference Windows service definition (WinSW XML for both programs and an install script that sets virtual service accounts and folder permissions). Docs and scripts only; nothing is built or published from it.
- Docs: Windows is stated as best-effort for v0.x and Linux (package with hardened units, container) as the production platform, with a list of what Windows does not cover yet (`docs/DEPLOYMENT.md`, README).
- A non-required `Soak` workflow runs the ignored load and soak tests weekly and on request (`.github/workflows/soak.yml`, docs/TESTING.md).
- Fuzz targets `ssh_kexinit`, `password_suppression` and `heartbeat_ssh_summary`, each with a synthetic seed corpus under `fuzz/seeds/`. As with every target, CI only builds them and replays the seeds; no random fuzzing runs in CI. See `docs/FUZZING.md`.
- `docs/dependency-reviews/`: short written reviews of the `russh`, `landlock` and `md-5` dependencies (what they can do, what is constrained, when to review again), and a rule that a new direct dependency needs one. Not an external audit.
- Docs: `docs/THREAT_MODEL.md` covers the SSH decoy, the shipper's client-key check and shutdown handling, the heartbeat, the container image and the Debian/Ubuntu package, and the Landlock limits; `docs/DEPLOYMENT.md` lists the SSH, command-line and heartbeat data the sensor stores and the spool ceilings.
- Container docs publish on the host's loopback only (`-p 127.0.0.1:2323:2323`) and say that publishing beyond loopback needs the #49 decision and that Docker bypasses host firewalls.
- Docs refresh: ADR 0005 (still proposed) no longer calls `command.attempt` provisional or SSH planned, and records the standing constraint that an upload-accepting decoy records hash and length only; `docs/THREAT_MODEL.md` reflects shipper Landlock, the heartbeat and SSH phase 2 as delivered; `docs/OPERATIONS.md` and `docs/SIEM_MAPPING.md` say recorded URLs are never fetched, including by automated enrichment.
- ADRs 0007 (password and raw-input capture mode), 0008 (sensor identity) and 0009 (loopback-only listeners, the expose opt-in and the exposure gate): records of decisions already made, with the `docs/adr/README.md` index updated.
- ADR index and template (#41): `docs/adr/README.md` lists each architecture decision record with its status, and `docs/adr/TEMPLATE.md` is the starting point for a new one.
- Versioning policy (#47): `docs/VERSIONING.md` records crate semver while `0.x`, how schema changes map to a new kind or to `chimera.event/2` (there is no field revision on the wire), and the per-feature `FIELD_REV` switches.
- Operator documentation (#35): `docs/OPERATIONS.md` is the deployment guide, a configuration reference that points at `docs/CONFIG.md`, and a runbook for the stale-key procedure, retention, shipper backlog metrics, heartbeat and silence alerts, and Landlock `auto` vs `required`. Loopback-only defaults stay prominent; internet exposure and the first pilot need the #49 gate.
- `sensor.heartbeat` (#27, agreed with the SIEM; on by default every 3600 s, `heartbeat_secs = 0` turns it off): a periodic liveness event (`[health] heartbeat_secs`, 0 or 300..=86400, jittered ±10%) sent through the normal spool, signing and shipper path so the SIEM can tell a quiet sensor from a silent one. `sensor.health` is unchanged. See `docs/EVENT_SCHEMA.md` and `docs/SIEM_MAPPING.md`.
- Debian/Ubuntu package (#44): `packaging/deb/build-deb.sh` (binaries, hardened units, service accounts, examples; never enables a service) and a non-required `Packages` workflow that builds it and installs it in a clean Ubuntu 24.04 container. Workflow artefact only, never published. See `docs/DEPLOYMENT.md`.
- Container image (#43): `packaging/container/Dockerfile` (distroless, non-root, digest-pinned bases, for a read-only root filesystem) and a non-required `Container` workflow that builds it and runs a smoke test with a read-only root filesystem and no capabilities. Never pushed to a registry. See `docs/DEPLOYMENT.md`.
- Keyless signing of draft artefacts (#45): the non-required `Draft artefacts` workflow signs its Linux and Windows binaries and checksums with Sigstore (cosign) on pushes to `main`, using GitHub OIDC (no signing key or secret). `release.yml` stays unsigned. See `docs/RELEASING.md`.
- `docs/SECURITY_REVIEW_CHECKLIST.md`: the internal checklist to work through before each release candidate (#37); outcomes are recorded privately.
- Non-required `SBOM` workflow (#45): CycloneDX SBOMs for the Linux release binaries on every push to `main`, kept as workflow artefacts. See `docs/RELEASING.md`.
- Non-required `Draft artefacts` workflow (#46): Linux and Windows release binaries with SHA256SUMS on every push to `main`, kept as workflow artefacts only (never a release). See `docs/RELEASING.md`.
- Release profile (fat LTO, one codegen unit, unwinding panics, overflow checks, stripped symbols), the git commit in `--version` of both binaries, `tools/reproducible-build.sh`, and a non-required `Reproducible build` workflow that builds twice and compares the binaries (#42). See `docs/RELEASING.md`.
- SSH decoy phase 2 (#22, agreed with the SIEM; the SSH decoy stays off by default): the decoy now completes the key exchange with its own Ed25519 host key (created in the state directory, `ssh-host-key`) and records each SSH password request and keyboard-interactive round (one prompt, first response) as `auth.attempt` (`ssh_password`, `ssh_keyboard_interactive`), captured like the other decoys' passwords and limited by the new `ssh.max_attempts` (default 3). Publickey offers are counted in `session.end` `data.ssh` rev 2 (`publickey_offers`, up to 8 `publickey_sha256` fingerprints, `publickey_sha256_truncated`). Nothing ever authenticates. `session.end` `raw_input` is always empty for SSH. New `ssh.failure_delay_ms`. Adds the `russh` crate (ring backend; no RSA private-key code, no compression).
- Load and soak test for session and event limits (`crates/chimera-sensor/tests/load_soak.rs`, `#[ignore]` so required CI stays fast) and `docs/TESTING.md` (#34).
- A non-required `Coverage` workflow (#33): `cargo llvm-cov` over the workspace tests, with the summary in the job summary and the LCOV file as an artefact. The job fails below 90% workspace line coverage (agreed floor); it is not a required check.
- In-process Landlock confinement of the shipper on Linux (#111 part 2, ADR 0003): its state directory read-write, the spool read-only, the TLS files (with a CRL) and the resolver's files (with a host name) read-only, and outbound TCP only to the SIEM port. `[sandbox] landlock` in `chimera-ship.toml`, `auto` by default. Both binaries apply Landlock on the main thread before the async runtime starts, so the restriction covers every thread. See `docs/DEPLOYMENT.md`.
- `SECURITY.md`: vulnerability reports go through GitHub private reporting only; the latest 0.x pre-release and `main` are supported (#38).
- `docs/THREAT_MODEL.md`: a STRIDE-style threat model for the sensor, spool, shipper and SIEM path, with the control for each threat linked to code, configuration or documentation (#36).
- End-to-end test of the `chimera-sensor` binary: start, connect, and check spool output against the JSON Schema (#31).
- Property tests for capture, limits and spool retention (#32).
- In-process Landlock confinement of the sensor on Linux (#111, ADR 0003): after start-up it can use only its spool directory (and read the shipper's state directory) and cannot make outbound TCP connections (ABI v4). `[sandbox] landlock = "auto" | "off" | "required"`, `auto` by default with a warning where the kernel lacks Landlock. Adds the `landlock` crate on Linux. See `docs/DEPLOYMENT.md`.
- `GET /healthz` liveness check on the metrics endpoint of the sensor and the shipper (#27). See `docs/METRICS.md`.
- `docs/CONFIG.md`: every sensor and shipper setting with its default and allowed values (#28).
- `--log-format json` for `chimera-sensor run` and `chimera-ship run`: JSON Lines logs (#26). See `docs/LOGGING.md`.
- Shipper backlog gauges `chimera_ship_backlog_bytes` and `chimera_ship_backlog_files`: spool data after the
  committed cursor, on the metrics endpoint and in the periodic metrics logs (#130). See `docs/METRICS.md`.
- `chimera-sensor hmac-passwords`: a common-password suppression list for the SIEM
  (`chimera.password-suppression/1`, agreed with the SIEM), HMACed under the capture key so the SIEM never sees the
  passwords (#125). The SIEM uses it at HIGH 2 evaluation only, from v5.2. See `docs/SIEM_MAPPING.md` and
  `schemas/chimera.password-suppression.v1.schema.json`.
- SSH decoy, phase 1 (#22), **off by default** (`[ssh]` table): records the client's identification string and
  HASSH fingerprint as the new `ssh.handshake` kind (agreed with the SIEM as rev 1). `session.end` gains
  `ssh.kexinit_bytes` for SSH sessions. Keep the decoy off until the SIEM supports `ssh.handshake`. Phase 2 (above)
  completes the key exchange and records the sign-in attempts. See `docs/EVENT_SCHEMA.md`, `docs/SIEM_MAPPING.md`
  and `docs/PROFILES.md`.

### Changed

- `release.yml` never replaces an existing release asset: there is no `--clobber`, and the upload job fails before attesting or uploading anything if an asset name is already attached. `docs/RELEASING.md` documents creating the release as a pre-release that is not marked latest (`gh release create --verify-tag --prerelease --latest=false`); the workflow still never creates or publishes a release.
- SSH decoy: a key exchange slot is now requested only once the client's complete key exchange message is in, and is given back 1 s after it was granted by default (was 5 s). The per-source share counts an IPv4 address or an IPv6 /64 as one source. All four limits are configurable (see Added).
- Windows key files: `gen-key`, the signing key and the SSH host key are created with a protected owner-only access control list before the key is written (new `chimera_event::fs_perm::create_private_file`; Unix keeps mode `0600` at creation). The signing key and the SSH host key are now checked at start like the capture and TLS client keys, and the check counts every allow entry type and names an owner other than the running account, `SYSTEM` or `Administrators`. A signing key or SSH host key whose list grants other accounts is now refused, with the `icacls` command that fixes it.
- Dependencies: `rustls` 0.23.48 (the *ring* provider it now marks deprecated stays in use under a scoped allow; a post-quantum provider is tracked in #234), `serde`, `serde_json` and `ecdsa` updated to current patch releases (replacing yanked versions in `Cargo.lock`), and the `taiki-e/install-action` CI action bumped.
- Dependencies: `russh` 0.66.1 (the SSH decoy now selects its key exchange, cipher and host key features explicitly; the key exchange, cipher, MAC and host key lists it offers are unchanged, the server signature algorithms it advertises changed and no longer include RSA entries, and the event schema is unchanged), `p521` 0.14.1 and `serde_json` 1.0.157 in the lockfiles, and the fuzz lockfile refreshed to current `serde` releases (replacing yanked versions).
- Dependencies (#243): `getrandom` 0.4.4, `r-efi` 7.2.0 and `rcgen` 0.14.12.
- SSH decoy (#262, #251): a session answers 64 authentication requests and refuses the next. The request-cap test requires exactly 64.
- `[health] heartbeat_secs` now defaults to 3600 (an hourly `sensor.heartbeat`), now that the SIEM supports the kind; 0 still turns it off and the valid values stay 0 or 300..=86400. Use 0 with a SIEM that does not support the kind.
- The packaged systemd units allow the `@sandbox` system-call group (which holds the `landlock_*` calls) in their `SystemCallFilter`, so the programs' own Landlock confinement applies under the units as well; `systemd-units.yml` now checks that both programs log it. Custom units need the same line (`docs/DEPLOYMENT.md`).
- Landlock (sensor and shipper): TCP `bind` is limited to the configured listen and metrics ports, and, where the kernel supports them (best effort, never required), device ioctls and abstract UNIX sockets and signals outside the sandbox are refused. The shipper warns when a host name in `siem.host` opens TCP port 53. `docs/DEPLOYMENT.md` lists what Landlock does not cover.
- The container build context is an allow-list (`.dockerignore`), and the patterns that keep keys, configuration, spools, sensor state and `*.jsonl` out of it match at any depth. A test applies the rules to example paths.
- `chimera-sensor` and `chimera-ship` handle SIGTERM like Ctrl-C (SIGINT): open sessions are ended and spooled, the cursor is committed and the final statistics are logged, so `systemctl stop` and `docker stop` shut them down cleanly. The container no longer waits for its stop timeout. End-to-end tests send SIGTERM to each binary.
- The SSH decoy offers only `mlkem768x25519-sha256`, `curve25519-sha256` and the pre-standard name of `curve25519-sha256` for key exchange (with the extension and strict-key-exchange markers), and at most 8 sessions at a time are in the key exchange; the others wait their turn. A test asserts the offer. The decoy stays off by default.
- `chimera-ship` refuses a TLS client key (`siem.client_key_file`) with any group or other permission bit on Unix, as the sensor does for its capture key, at start-up and in `check-config`. Windows has no mode bits: restrict the file's ACL.
- `cargo-deny` and `cargo-audit` check only the shipped targets (#162).
- Docs record the agreed SIEM ingest order (schema check before signature verification), the future-only timestamp clamp, how a saturated u32 counter is displayed, and the wording "fields outside supported revs" (#163).
- The `source_limits` flood test has its own timeout so it stays stable under load (#142, PR #164).
- Configuration (#28): upper bounds for `spool.retention_days`, `spool.unshipped_max_days` (3650),
  `spool.max_daily_bytes` (1 TiB), `spool.max_total_bytes` (16 TiB), the shipper's `poll_interval_ms`, timeouts and
  `backoff_max_ms`; a decoy's `max_sessions_per_source` may not exceed its `max_sessions`; `spool.dir` may not be
  empty. A configuration outside these bounds now fails at load.
- `check-config` (sensor and shipper) prints a short summary that is safe to share instead of the full configuration
  (#28).
- Logs (#26): decoy log events now carry `decoy`, `src` and `session_id` (was `session`), and session start logs
  `src_port` (was `port`).
- `command.attempt` URL extraction now follows the agreed contract more strictly (#158).

## 0.2.0 — 2026-12-02 (pre-release)

GitHub pre-release; the tag and the release are created separately, after this heading is merged. Nothing is
published to crates.io or other registries. The workspace crate version is `0.2.0` (it stayed at `0.1.0`
through v0.1.1), so `sensor.software` reads `chimera-sensor 0.2.0`.

### Added

- Built-in decoy profiles (#23, PR #135): four generic profiles each for Telnet and HTTP, selected by
  `profile`, with explicit `hostname`, `banner`, `server_header` and `title` settings winning. See
  [`docs/PROFILES.md`](docs/PROFILES.md). Existing configurations behave as before.
- `command.attempt` event kind (#103), **agreed with the SIEM as field rev 1** (`COMMAND_ATTEMPT_FIELD_REV`):
  shell-like lines typed at the Telnet username prompt, with the URLs they name recorded as data only (never
  fetched; userinfo, query and fragment removed, also inside the line). Off by default
  (`telnet.command_events = false`). `medium`; `high` only through the SIEM repeat rules HIGH-A and HIGH-B,
  which never feed the `critical` escalation. See [`docs/EVENT_SCHEMA.md`](docs/EVENT_SCHEMA.md),
  [`docs/SIEM_MAPPING.md`](docs/SIEM_MAPPING.md) and ADR 0005.

### Changed

- Dependency and CI updates: `base64` 0.23 without its SIMD default feature (PR #140), `actions/checkout` v7
  (PR #96), `sha2` 0.11.3 and `pin-project-lite` 0.2.19 in place of yanked versions (PRs #137 and #143), and CI
  aligned with the SCS CI and Security Standard v1.0 (PR #136), plus a non-required `secret-scan (gitleaks)` job
  (PR #147). The seven required checks are unchanged.
- Docs mark decoy profiles (#23, PR #135) done, record [ADR 0005](docs/adr/0005-decoy-artifacts.md)
  for artifacts (#58, PR #132) as proposed (not yet implemented), and record the flaky Windows test
  fix (#133, PR #138).
- The `toml` config parser is now 1.x (replaces Dependabot #100). Configuration files that parsed before
  parse the same way; duplicate keys and tables, wrong types and unknown fields are still rejected.

### Changed (Rust API)

- `EventBody::CommandAttempt` and `EnvelopeError::InvalidCommand` are new variants: exhaustive matches need an
  arm. `siem_mapping::RepeatRule` has a new `feeds_critical` field, and `REPEAT_RULES` now has four entries.
- `TelnetConfig::hostname` and `banner`, and `HttpConfig::server_header` and `title`, are now `Option<String>`
  (unset means the profile's value). Use `TelnetConfig::persona()`, `HttpConfig::server_header()` and
  `HttpConfig::title()` for the effective values.

## 0.1.1 — 2026-11-29

GitHub pre-release at `ee69731dda1447f96550b0961b4c10a0aa2b2514`. Nothing published to crates.io or other
registries.

### Added

- Local Prometheus-text `/metrics` endpoints and periodic metric logs for the sensor and shipper, off by default
  (#25, PR #128). See [`docs/METRICS.md`](docs/METRICS.md).
- `sensor.health` event kind (#123, PRs #128 and #131): sensor-wide dropped-event counts, **on by default every
  300 s** (`[health] event_interval_secs`, at least 60; 0 turns it off) and sent only when something was lost.
  Agreed with the SIEM (`low`, category `deception.sensor.health`, health view only, never correlation, alerts or
  response), counter set **field rev 1**. The envelope (`src` = `dst` = `0.0.0.0:0`, `sensor.decoy` =
  `sensor.profile` = `sensor`) and a non-empty `data` are enforced when events are built and parsed, and in the
  JSON Schema. `sensor` is reserved: a decoy `profile = "sensor"` is a configuration error.
- Eight cargo-fuzz targets with synthetic seeds, [`docs/FUZZING.md`](docs/FUZZING.md), and a non-required CI
  workflow that builds the targets and replays committed seeds only (#29, #78, PR #129).

### Changed

- `parse_rfc3339` now uses stricter RFC 3339 timestamp validation: timestamps whose UTC equivalent falls outside
  years 0000–9999 are rejected (#29, #78, PR #129).
- Docs mark `events_dropped_oversized` as **agreed for 0.1.0, field rev 1** (#86, PR #121): an informational
  sensor-health counter, valid only on `session.end`, as a JSON integer from 1 to 2^32−1, omitted when 0, and never
  used to change severity. SIEM v5.2 strict parse rejects unknown keys except for provisional fields whitelisted
  by field revision, as agreed for #120.
- Docs record the release workflow (PR #126), the v0.1.0 GitHub pre-release, and the remaining open items for
  artefact signing (#45), draft creation (#46), scheduled fuzzing (#30) and a shipper cursor-lag metric (#130).

### Rust API breaks

- `chimera_event::EventBody` gains a `SensorHealth` variant (#123, PR #128).
- `chimera_event::Event::new` returns `Result<Event, EnvelopeError>` and is for decoy events only; build
  `sensor.health` with `Event::sensor_health`. `ParseError` gains an `Envelope` variant (#123, PR #131).

## 0.1.0 — 2026-11-29

GitHub pre-release at `03d40de8c74cb4f08b68c308bc90b4d793640a24`. Nothing published to crates.io or other
registries.

- M0–M2 closed: required CI, `chimera.event/1` with signatures and a persisted `sensor_id`, `chimera-ship` over
  message type 0x0D, agreed SIEM mapping, Telnet and HTTP decoys, and M2 hardening.
- `session.end` may include `events_dropped_oversized` (**agreed for 0.1.0, field rev 1**; #86, PR #121): an
  informational sensor-health counter, valid only on `session.end`, as a JSON integer from 1 to 2^32−1, omitted
  when 0.
- Release workflow (PR #126) attaches Linux and Windows binaries, CycloneDX 1.5 SBOMs and `SHA256SUMS` when a
  release is published.
- Rust API break: `SessionEnd::events_dropped_oversized` changed from `u64` to `Option<NonZeroU32>` (wire unchanged
  for valid values).
