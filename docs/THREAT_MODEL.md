# Threat model: sensor, spool, shipper and SIEM path

Status: current (#36). It follows [DESIGN §2](DESIGN.md#2-safety-model) (safety model) and
[DESIGN §3](DESIGN.md#3-architecture) (architecture). It describes what the project defends against, how, and where
the controls live. It is a design document, not an assurance statement: it makes no claim of audit, certification or
accreditation, and a finding that contradicts it is a bug in either the code or this document.

Reports of weaknesses go through the private route in [SECURITY.md](../SECURITY.md), not public issues.

## Scope

In scope: `chimera-sensor` (decoys, spool writer, signing), `chimera-ship` (spool reader, shipper), `chimera-event`
(schema, signing and verification code), the files they share on a host, and the path to the SecureSeaHorse SIEM.

Out of scope: the SIEM's own internals, the planned collector and training store (DESIGN §3, §5; they need their own
model when built), the host operating system, and the network fabric around the sensor.

## Assets

| Asset | Why it matters |
| --- | --- |
| **Signing key** (`signing-key` in the sensor state directory) | Anyone holding it can forge events that the SIEM accepts as that sensor. |
| **Capture key** (`key_file`) | Lets the holder test guesses against HMACed passwords and the suppression list. |
| **Sensor identity** (`sensor-id`) | Binds events to an enrolment at the SIEM. |
| **Spool files** | Hold captured source addresses and credentials attempts: personal data ([DESIGN §6](DESIGN.md#6-data-protection-uk-gdpr)). |
| **Event integrity and completeness** | The SIEM acts on them; gaps and forgeries mislead analysts. |
| **Shipper TLS client key** | Authenticates the shipper to the SIEM. |
| **Host and network** | The sensor must not become a foothold, a relay or a source of attack traffic. |
| **Availability of the host** | A decoy must not make its host less reliable. |

## Actors

| Actor | Capability assumed |
| --- | --- |
| **Remote attacker** | Reaches the exposed decoy ports; sends arbitrary bytes, at any rate, from any number of sources. |
| **Hostile source of data in events** | Controls every captured string (usernames, passwords, request lines, banners). Anything stored or logged is attacker text. |
| **Local unprivileged user** on the host | Can read what file permissions allow; cannot become the service account. |
| **Network attacker between shipper and SIEM** | Can observe, modify, replay and drop traffic. |
| **Rogue or mistaken operator** | Misconfigures exposure, copies a state directory, or shares diagnostics. |
| **Compromised host (root or service account)** | Out of scope for the decoys: such an attacker has the keys. We limit the blast radius and make compromise detectable where we can. |

## Trust boundaries

```
 1. Internet / hostile network ──► decoy listeners (sensor)         untrusted bytes in
 2. Decoy session  ──► event, bounded queue ──► spool writer         attacker text becomes data only
 3. Spool files (disk) ◄──► shipper                                  shared files between two accounts
 4. Shipper ──► SIEM (mTLS, agent protocol v2, 0x0D)                 the only outbound path
 5. Operator ──► configuration, key files, packaging                 trusted input, validated
```

## Threats and mitigations (STRIDE)

"Where" points to code, configuration or documentation. An item marked **Open** or **Accepted** has an owner in the
issue tracker or a documented reason.

### Boundary 1: hostile input at the decoys

| # | Category | Threat | Mitigation | Where |
| --- | --- | --- | --- | --- |
| 1.1 | Elevation | Attacker input is executed, interpreted as a path or passed to the OS. | Decoys are state machines over bytes: no process spawning, no filesystem access keyed on input, and `unsafe_code` is forbidden workspace-wide. | DESIGN §2; `Cargo.toml` lints; `crates/chimera-sensor/src/{telnet,http,ssh}.rs` |
| 1.2 | Denial of service | Many sessions, slow clients or large inputs exhaust CPU, memory, file descriptors or disk. | Limits on sessions (sensor-wide, per source and per decoy), idle and total session time, bytes per session, line length and attempts; a per-source connection rate and a per-source event budget; a bounded event queue that drops and counts. Fuzz targets cover the parsers. | `admission.rs`, `limits.rs`, `server.rs`, `config.rs`; [CONFIG.md](CONFIG.md); [FUZZING.md](FUZZING.md); `tests/source_limits.rs`, load and soak test ([TESTING.md](TESTING.md)) |
| 1.3 | Denial of service | One noisy source fills the day's spool and hides everyone else. | Per-source event budget (burst plus daily refill) and a daily spool file cap; drops are counted. | `admission.rs`; `spool.rs`; `tests/source_limits.rs` |
| 1.4 | Spoofing | Attacker reaches the decoy through a different address, or hides many hosts behind one prefix. | Sources are aggregated to a configurable prefix (IPv4 /32, IPv6 /64 by default) for limits. Source addresses in events are the TCP peer address and are not authenticated beyond that. | `admission.rs` (`SourceKey`) |
| 1.5 | Information disclosure | The decoy reveals real host details or credentials. | Personas and banners are synthetic; start-up refuses persona text that looks like a real credential; the SSH decoy never grants access and offers no channels. | [CONTRIBUTING.md](../CONTRIBUTING.md#synthetic-data-only); `persona.rs`; `tests/no_real_credentials.rs` |
| 1.6 | Tampering | Reflection or amplification through the decoy. | TCP only; small fixed responses; attacker input is never echoed back. | DESIGN §2 |
| 1.7 | Elevation | A decoy becomes a pivot (outbound connections). | The sensor never opens outbound connections or resolves names; a test checks its dependencies for network clients; default-deny egress rules are the second layer. | `tests/no_outbound.rs`; [DEPLOYMENT.md](DEPLOYMENT.md#egress-control-18) |
| 1.8 | Elevation | The service runs with more privilege than needed. | The sensor refuses to run as root or Administrator (explicit override only); hardened systemd units; Windows virtual service accounts. | `privilege.rs`; `packaging/systemd/`; `tests/packaging.rs`, `tests/least_privilege.rs`; [DEPLOYMENT.md](DEPLOYMENT.md) |
| 1.9 | Information disclosure | Decoys are exposed by accident. | Listeners bind to loopback; any other address needs `expose = true` on that listener and logs a warning at start. The default environment is `lab`. | `bind.rs`; [CONFIG.md](CONFIG.md) |
| 1.10 | Denial of service | The SSH decoy's key exchange costs more CPU than the other decoys' work and runs on the shared workers. | Only the elliptic-curve and hybrid key exchanges are offered (no Diffie-Hellman groups, no group exchange), by default at most 8 sessions are in the key exchange at once, at most 2 of them from one source (an IPv4 address or an IPv6 /64), and the others wait their turn (a slot is taken only once the client has sent its identification line, its offer and its complete key exchange message, so connections that stall earlier hold none, and is given back after 1 s at the latest), and the per-source connection rate and session limits apply as for every decoy. All four limits are configurable (`ssh.handshake_*`, docs/CONFIG.md). | `ssh.rs` (`KEX_ALGORITHMS`, `MAX_CONCURRENT_HANDSHAKES`, `MAX_HANDSHAKES_PER_SOURCE`, `HANDSHAKE_SLOT_MS`, `handshake_source`); `tests/ssh_decoy.rs` |
| 1.11 | Elevation, Information disclosure | The SSH decoy grants access, opens channels or forwards traffic. | Authentication always fails (password, keyboard-interactive and public-key offers are recorded and refused), a request cap ends the session, and no channel, forwarding or global request is served. Only a keyed hash of a credential is stored by default; passwords are bounded (256 bytes) and `raw_input` is always empty. | `ssh.rs`; `tests/ssh_decoy.rs`; [EVENT_SCHEMA.md](EVENT_SCHEMA.md#sshhandshake) |
| 1.12 | Tampering | The SSH library (`russh`) is a large third-party parser reachable from the network. | Used in server mode only with `ring` and no RSA private-key code; pinned and checked by `cargo-audit` and `cargo-deny`; the clear-text identification string and key exchange offer are parsed by the sensor's own bounded decoder and fuzzed. A short [dependency review](dependency-reviews/russh.md) records what the crate can do and what is constrained. | `Cargo.toml`; `crates/chimera-sensor/src/ssh.rs`; [FUZZING.md](FUZZING.md); [dependency-reviews/russh.md](dependency-reviews/russh.md) |

### Boundary 2: attacker text inside events and logs

| # | Category | Threat | Mitigation | Where |
| --- | --- | --- | --- | --- |
| 2.1 | Tampering | Attacker text forges log lines or terminal escapes in operator logs. | Attacker strings are logged with `Debug` escaping; with `--log-format json` they are fields, not line structure. | `logging.rs`; [LOGGING.md](LOGGING.md); `tests/json_logs.rs`, `tests/no_plaintext_in_logs.rs` |
| 2.2 | Information disclosure | Captured passwords leak in logs or events. | Password capture is `hmac_sha256` by default, `none` (length only) or an explicit `plain` opt-in that warns at every start; cookies and request bodies are never stored; secret query parameters are redacted. | `capture.rs`, `redact.rs`; `tests/no_plaintext_in_logs.rs`; DESIGN §6 |
| 2.3 | Tampering | Stored captures are later read and acted on (stored injection into tools). | Captures are inert: escaped JSON, base64 and hashes; nothing in the project reads them back to act on them. Consumers must treat every string as hostile. Command lines and URLs in `command.attempt` are never fetched or run. | DESIGN §2; [EVENT_SCHEMA.md](EVENT_SCHEMA.md) |
| 2.4 | Denial of service | Oversized events are rejected downstream and silently lost. | Captures are bounded so a line fits `MAX_EVENT_BYTES`; an oversized event is dropped and counted, never truncated after signing, and reported on `session.end`. | `chimera-event` `MAX_EVENT_BYTES`; `spool.rs`; `tests/event_size_limit.rs` |
| 2.5 | Information disclosure | Diagnostics shared for support expose configuration. | `check-config` prints a summary with no paths, hosts, banners, pins or keys. | `config.rs` (`summary`); `tests` in `config.rs` |

### Boundary 3: spool, keys and files on the host

| # | Category | Threat | Mitigation | Where |
| --- | --- | --- | --- | --- |
| 3.1 | Information disclosure | A local user reads spool files, the signing key or the capture key. | Files are created owner-only (0600) and directories 0700 on Unix; Windows ACLs; the sensor checks permissions at start. | `chimera-event` `fs_perm.rs`; `tests/storage_permissions.rs`; [DEPLOYMENT.md](DEPLOYMENT.md#storage-permissions-on-every-platform-80-21) |
| 3.2 | Tampering, Repudiation | Events are altered or forged after writing. | Every event carries an Ed25519 signature over its canonical form; the SIEM verifies against the enrolled key and binds it to the sensor and tenant. `chimera-sensor verify` checks files offline. | [ADR 0002](adr/0002-event-signing.md); [SIGNING.md](SIGNING.md); `signing.rs` |
| 3.3 | Spoofing | A copied state directory impersonates a sensor. | Each sensor has its own key; the runbook says never to copy keys; revocation at the SIEM invalidates a key. A copied key remains a risk of whoever can read the directory (see 3.1). | [SIGNING.md](SIGNING.md#revocation-key-compromise) |
| 3.4 | Denial of service | The spool fills the disk. | Daily file cap, total cap, retention by age (30 days by default), and a hard ceiling for unshipped data that prunes oldest first, with an error log and a counter. | `spool.rs`; [CONFIG.md](CONFIG.md); [SHIPPING.md](SHIPPING.md#retention-and-the-shipper-cursor) |
| 3.5 | Denial of service | A corrupt or missing shipper cursor leads to data loss. | A missing or unreadable cursor fails safe: every file is treated as unshipped, so shipping-aware retention will not delete it as already sent. The daily, total and unshipped-age ceilings still apply. | `spool.rs` (`ShipAware`); `tests` in `spool.rs` |
| 3.6 | Elevation | A compromised sensor process reads or writes other files, or connects out. | The hardened systemd units are the supported confinement. In addition, on Linux, the sensor confines itself with Landlock after start-up: read-write access only to the spool directory, read-only access to the shipper's state directory, and no outbound TCP connections (#111, [ADR 0003](adr/0003-process-sandboxing.md)). With the default `sandbox.landlock = "auto"`, a kernel without Landlock (or with a lower ABI) logs a warning and continues; `"required"` refuses to start unless confinement is complete (ABI v4). The shipper confines itself the same way once its identity and TLS material are loaded (#111 part 2): its own state directory, the spool read-only, the TLS and resolver files read-only, and outbound TCP only to the SIEM port. Both binaries can bind TCP listeners only on their configured ports, and, where the kernel supports them (best effort, never required), refuse device ioctls and reaching abstract UNIX sockets or sending signals outside the sandbox. Both binaries apply Landlock on the main thread before the async runtime starts, so the restriction covers every thread. In-process seccomp is deliberately not used. Landlock is Linux only; on other platforms the supported confinement is the service account and file permissions. | `crates/chimera-sensor/src/sandbox.rs`, `crates/chimera-ship/src/sandbox.rs`; `tests/landlock.rs`; `packaging/systemd/`; [DEPLOYMENT.md](DEPLOYMENT.md#in-process-landlock-confinement-111) |
| 3.7 | Information disclosure | Personal data is kept longer than needed. | Default retention is 30 days everywhere; documented; unshipped data may be kept up to the ceiling. | DESIGN §6; [DEPLOYMENT.md](DEPLOYMENT.md#what-the-sensor-stores-and-for-how-long-58); `tests/config_docs.rs` |
| 3.8 | Spoofing | The shipper's TLS client key is readable by another local user, who could then pose as the sensor to the SIEM. | On Unix the shipper refuses a client key with any group or other permission bit, at start-up and in `check-config`; on Windows the file's ACL must be restricted. | `crates/chimera-ship/src/tls.rs`; `tests/client_key_mode.rs`; [DEPLOYMENT.md](DEPLOYMENT.md#accounts-and-files) |
| 3.9 | Repudiation, Denial of service | A stop request ends the process before open sessions and the cursor are written, so events are lost. | Both binaries handle SIGTERM (and Ctrl-C; on Windows also Ctrl-Break, console close and system shutdown) by ending open sessions, spooling `session.end`, committing the shipper's cursor and logging the final counters; the container's stop signal reaches the process. | `crates/chimera-sensor/src/main.rs`, `crates/chimera-ship/src/main.rs`; `tests/sigterm.rs`, `tests/windows_stop.rs` |

### Boundary 4: shipper to SIEM

| # | Category | Threat | Mitigation | Where |
| --- | --- | --- | --- | --- |
| 4.1 | Spoofing, Information disclosure | A network attacker impersonates the SIEM or reads the traffic. | Mutual TLS (1.2 or 1.3) to one configured endpoint, a configured CA, an optional certificate pin, and an optional CRL checked fail-closed. | `crates/chimera-ship/src/tls.rs`; [SHIPPING.md](SHIPPING.md#certificate-revocation); [ADR 0004](adr/0004-shipper-revocation.md) |
| 4.2 | Tampering | Batches are altered or replayed on the wire. | The agent protocol v2 frame is HMAC-protected with a key derived from the TLS session; batches carry sequence numbers; records are individually signed. | [SHIPPING.md](SHIPPING.md#wire-protocol-matched-to-the-siem-source); `frame.rs`, `batch.rs` |
| 4.3 | Repudiation, Denial of service | Loss or reordering is not noticed. | At-least-once delivery with a durable cursor committed only after confirmation; `batch_seq` gaps are detected at the SIEM; a `sensor.health` event reports local loss. | [SHIPPING.md](SHIPPING.md#delivery-at-least-once); `state.rs`; [METRICS.md](METRICS.md) |
| 4.4 | Elevation | The shipper becomes a general outbound client. | It connects to one configured endpoint only, is disabled by default, and is covered by the egress rules. | DESIGN §3; [DEPLOYMENT.md](DEPLOYMENT.md#egress-control-18) |
| 4.5 | Denial of service | A hostile or broken SIEM floods or stalls the shipper. | Bounded batch size and record count, timeouts, and backoff with a cap. | `config.rs`, `backoff.rs`, `transport.rs` |
| 4.6 | Repudiation | **Accepted:** confirmation means "read by the SIEM", not "ingested". | Loss is detected as a sequence gap, but the shipper cannot resend it. | [SHIPPING.md](SHIPPING.md#known-gaps) |
| 4.7 | Repudiation, Denial of service | A sensor that has stopped, or whose path to the SIEM is broken, is not noticed because a quiet decoy sends nothing. | `sensor.heartbeat` (on by default, hourly; `heartbeat_secs = 0` turns it off): a signed, jittered liveness event through the normal spool, signing and shipper path, so it exercises the whole route; the SIEM raises a low-severity silence alert, kept out of correlation. It is a liveness signal only and proves nothing about the host's integrity. | `[health] heartbeat_secs`; [EVENT_SCHEMA.md](EVENT_SCHEMA.md); [SIEM_MAPPING.md](SIEM_MAPPING.md); [OPERATIONS.md](OPERATIONS.md) |

### Boundary 5: configuration, build and release

| # | Category | Threat | Mitigation | Where |
| --- | --- | --- | --- | --- |
| 5.1 | Tampering | Misconfiguration weakens controls. | Unknown keys are rejected; every setting has a range check; documented defaults are safe; `check-config` validates without starting. | `config.rs`; [CONFIG.md](CONFIG.md); `tests/config_docs.rs` |
| 5.2 | Tampering | A vulnerable or untrusted dependency. | Locked dependencies, `cargo-deny` and `cargo-audit` as required checks, pinned CI actions, a minimal direct dependency list checked by a test. | `deny.toml`, `.cargo/audit.toml`; `.github/workflows/ci.yml`; `tests/no_outbound.rs` |
| 5.3 | Tampering | A malicious or altered release. | Releases are built by a workflow behind an approval environment; release signing and provenance are proposed in [ADR 0006](adr/0006-release-signing-provenance.md) and are **not yet in place for releases** (draft artefacts are signed keylessly, build-only). | `.github/workflows/release.yml`; [RELEASING.md](RELEASING.md) |
| 5.4 | Information disclosure | Secrets or real captures committed to the repository. | Secret scanning in CI; fixtures are synthetic; real captures are never used in tests. | `.github/workflows/ci.yml`; CONTRIBUTING |
| 5.5 | Tampering | Changes reach `main` without checks. | A ruleset requires seven checks (formatting, lints, tests on Linux and Windows, audit, deny, MSRV). | Repository ruleset (owner-managed) |
| 5.6 | Elevation, Information disclosure | The container image runs with too much privilege, exposes the decoy by accident or carries secrets. | Distroless base pinned by digest, non-root user, designed for a read-only root filesystem with no capabilities and no privilege gain; the build context is an allow-list that never sends keys, configuration, spools or state; the image is built in CI only and never pushed to a registry; the docs publish the decoy port on the host's loopback only (publishing beyond it needs the #49 decision, and Docker bypasses host firewalls). | `packaging/container/`; `.dockerignore`; `tests/packaging.rs`; [DEPLOYMENT.md](DEPLOYMENT.md#container-43) |
| 5.7 | Elevation | The Debian/Ubuntu package starts or exposes a service, or runs it with more privilege than the units. | The package installs the hardened units, service accounts and examples, never enables or starts a service, and changes only `ExecStart`; a CI job installs it in a clean container and checks that nothing is enabled. It is a workflow artefact only, never published. | `packaging/deb/`; [DEPLOYMENT.md](DEPLOYMENT.md#debian-and-ubuntu-package-44) |

## Residual risks and open items

- **Compromised host:** an attacker with the service account has the signing and capture keys. Mitigations are
  confinement (3.6), per-sensor keys and revocation (3.3), and not reusing a revoked key.
- **Source address trust:** events record the TCP peer address; spoofing of established TCP sessions is outside the
  decoy's control.
- **Release signing and provenance (ADR 0006)** is proposed, and release assets are not yet signed. The draft-artefacts workflow (#46) is signed keylessly on `main` (#45, build-only, never published), but `release.yml` stays unsigned (it carries build provenance only) until the ADR is accepted by the owner.
- **Landlock limits:** its network rules are per TCP port, not per address, and cover TCP only. A host name in the shipper's `siem.host` also opens TCP port 53 on any address (use the IP address to avoid it), and UDP is not covered, so the host firewall remains the egress control ([DEPLOYMENT.md](DEPLOYMENT.md#in-process-landlock-confinement-111)).
- **Published container ports:** a container port published on every host interface is internet exposure, and Docker's own forwarding rules bypass host firewalls such as ufw. The documented example publishes on the loopback only; anything wider needs the #49 decision.
- **Windows confinement:** Landlock is Linux only. On Windows the supported confinement is the service account and file permissions; there is no in-process sandbox yet.
- **Heartbeat and liveness of the sensor** as seen by the SIEM: `sensor.heartbeat` (#27, agreed with the SIEM) is delivered and **on by default** every hour (`[health] heartbeat_secs = 3600`); `GET /healthz` is the local check. With the heartbeat turned off (`heartbeat_secs = 0`), a silent sensor is not noticed by the SIEM. A heartbeat is only a liveness signal: it is signed like any event and proves nothing about the host's integrity.
- **Collector and training store** are not built; they need their own threat model, including pseudonymisation key
  handling and deletion on retrain.
- **SSH authentication capture (#22 phase 2)** is delivered and **off by default** (the SSH decoy runs only when `[ssh]` is configured). It completes the key exchange with a persistent host key and records password and keyboard-interactive attempts as `auth.attempt` (keyed hash by default, like the other decoys) and publickey offers as counts and fingerprints in `session.end`. Nothing ever authenticates and there are no channels. Residual risks: a new third-party parser (`russh`, reviewed and pinned), the host key as one more file in the state directory, and attacker-controlled identification and key-exchange strings, which are bounded and stored as escaped text.

## Keeping this document true

- Every row links to code, configuration or documentation. When a control is renamed or removed, update the row in the
  same change.
- Add a row for every new decoy, new event kind with attacker text, new outbound path or new file the services write.
- Review the document before each release.
