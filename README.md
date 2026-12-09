# chimera

Chimera (also called Lure) is a deception grid: a set of decoy network services that look like real, vulnerable
systems, record how attackers interact with them, and emit those interactions as structured events.

The events have two consumers:

- **Training data.** Real, observed attacker behaviour, never fabricated, feeds a private model that every
  SecureSeaHorse SIEM deployment draws on, so that it raises fewer false positives and misses fewer threats.
- **Detection.** Inside a client network nothing legitimate should touch a decoy, so any interaction is a
  high-confidence alert for the SIEM.

Decoys are built to be safe to expose. They have no real shell, never execute or forward anything an attacker sends,
make no outbound connections and bound every resource. See [`docs/DESIGN.md`](docs/DESIGN.md).

## Status

Phase 1 in progress. Three low-interaction decoys exist (Telnet, an HTTP admin panel, and SSH). All always
refuse the login and bound every resource. The SSH decoy runs only when an `[ssh]` table is present; it is off
in the example configuration and is not in a published release.

- **Telnet:** records login attempts, client option negotiation and bounded raw input (raw bytes only under the
  `plain` opt-in).
- **HTTP admin panel:** serves a static login page and a Basic-auth challenge. It records every request (line,
  headers, bounded body) and every credential submitted through a form, a query string or `Authorization: Basic`.
- **SSH:** sends an identification string (default `SSH-2.0-sshd`) and records the client's identification string
  and the HASSH of its key-exchange offer. It completes the key exchange with its own host key and records password
  and keyboard-interactive attempts, captured like the other decoys' passwords. Every login is refused. Off unless
  an `[ssh]` table is set.

Events are written to a local JSON Lines spool, with a daily size cap and automatic retention pruning. Per-source
limits (below) stop one noisy peer from dominating the event queue or the daily spool budget.

- Architecture and phase plan: [`docs/DESIGN.md`](docs/DESIGN.md)
- Operator guide (lab deploy, configuration pointer, runbook): [`docs/OPERATIONS.md`](docs/OPERATIONS.md)
- Event format: [`docs/EVENT_SCHEMA.md`](docs/EVENT_SCHEMA.md)
- Versioning (crate semver and schema): [`docs/VERSIONING.md`](docs/VERSIONING.md)
- Architecture decision records: [`docs/adr/README.md`](docs/adr/README.md)
- Shipping to the SIEM: [`docs/SHIPPING.md`](docs/SHIPPING.md); crate layout: [`docs/adr/0001-crate-layout.md`](docs/adr/0001-crate-layout.md)
- Runtime metrics and the `sensor.health` event: [`docs/METRICS.md`](docs/METRICS.md)
- Fuzzing the parsers: [`docs/FUZZING.md`](docs/FUZZING.md)
- Tests, property tests and the load and soak procedure: [`docs/TESTING.md`](docs/TESTING.md)
- Threat model: [`docs/THREAT_MODEL.md`](docs/THREAT_MODEL.md)
- Internal security review checklist (run before each release candidate): [`docs/SECURITY_REVIEW_CHECKLIST.md`](docs/SECURITY_REVIEW_CHECKLIST.md)
- Decoy profiles: [`docs/PROFILES.md`](docs/PROFILES.md)

## Platforms

Linux is the production platform: the Debian/Ubuntu package with the hardened systemd units, or the container image
(see [docs/DEPLOYMENT.md](docs/DEPLOYMENT.md)). Windows is best-effort for v0.x, for evaluation and lab use; what it
does not cover yet is listed in [docs/DEPLOYMENT.md](docs/DEPLOYMENT.md#windows).

## Build

Requires stable Rust (via [rustup](https://rustup.rs)).

```bash
cargo build --workspace
cargo test --workspace
```

## Run

```bash
cp chimera.example.toml chimera.toml     # git-ignored; edit name / deployment_id / tenant
cargo run -p chimera-sensor -- gen-key --out chimera-capture.key   # once per deployment, see below
cargo run -p chimera-sensor -- check-config --config chimera.toml
cargo run -p chimera-sensor -- sensor-id --config chimera.toml     # prints the sensor_id to enrol in the SIEM
cargo run -p chimera-sensor -- run --config chimera.toml
```

Every setting, with its default and allowed values, is in [docs/CONFIG.md](docs/CONFIG.md); unknown keys are
rejected at load.
Logs go to standard output, as text or, with `--log-format json`, as JSON Lines ([docs/LOGGING.md](docs/LOGGING.md)).

Each decoy runs when its table (`[telnet]`, `[http]`, `[ssh]`) is present in the configuration; at least one is
required. Telnet and HTTP listen on loopback by default (`127.0.0.1:2323` and `127.0.0.1:8080`). The SSH decoy
is off unless `[ssh]` is present (default listen `127.0.0.1:2222`). Events are written under `spool/`.

### Sensor identity

On first run the sensor generates a random UUID `sensor_id` and stores it in `state/sensor-id` (`[sensor] state_dir`,
owner-only permissions on every platform, re-applied at each start; see
[docs/DEPLOYMENT.md](docs/DEPLOYMENT.md#storage-permissions-on-every-platform-80-21)); every later run reuses it (issue #13). Nothing is derived from the hostname or an IP
address. `chimera-sensor sensor-id` prints it (creating it if needed) so it can be enrolled in the SIEM, together with the
SIEM `device_id` derived from it, which `chimera-ship` sends (it reads the `sensor_id` and never sets one by hand;
see [docs/SHIPPING.md](docs/SHIPPING.md#device-identity)). The operator-set `[sensor] name` travels in every event as `sensor.display_name`, for
display only. Keep and back up the state directory: without the file the sensor gets a new identity, which must be
enrolled again. A corrupt identity file stops the sensor; it is never silently replaced.

### Event signing

Every event carries `sig`, an Ed25519 signature by the sensor's own key (issue #57), so the SIEM can attribute it to
one enrolled sensor and tenant and detect any change. The key is generated on first run in `state/signing-key`
(owner-only, bound to the `sensor_id`) and is never printed. `chimera-sensor signing-key show` prints the enrolment
record (`sensor_id`, `tenant`, `alg`, `key_id`, `public_key`) for the SIEM; `signing-key rotate` and
`signing-key activate` rotate the key with an overlap; `chimera-sensor verify FILE...` checks spool files. See
[`docs/SIGNING.md`](docs/SIGNING.md) for enrolment, rotation and revocation.

### Credential capture

Captured passwords may be real credentials of third parties, so by default the sensor never stores them
(issue #24). Each password is recorded as an HMAC-SHA256 under a secret per-deployment key, plus its length in bytes
and the key's label (`key_id`). Repeated passwords can still be grouped, and the SIEM still alerts on every attempt.
Raw session input follows the same rule: under the default, no raw bytes and no unkeyed hash of them are kept.

```toml
[capture]
password = "hmac_sha256"          # the default; may be omitted
key_file = "chimera-capture.key"  # written by `chimera-sensor gen-key --out chimera-capture.key`
key_id = "lab-2026-11"            # a label for the key, never key material
```

- **Key file.** `gen-key` writes 32 random bytes as hex to a new file. On Unix the file is created with mode `0600`.
  `gen-key` never overwrites an existing file and never prints the key. You can also supply your own key: at least
  32 bytes, as hex. On Unix the sensor refuses to start if group or other users can read or write the key file
  (fix it with `chmod 600`). On Windows, restrict the file's ACL to the service account. The key is read once at
  startup into memory that is zeroized when released, and is never logged or written to events. It is never needed by the shipper or
  the SIEM, so keep it apart from the spool. The key cannot be supplied in an environment variable, because child
  processes and process listings can read those; mount it as a file instead.
- **One key per tenant (recommended).** Use the same key file and `key_id` on every sensor of a tenant, and a
  different key for each tenant. The SIEM matches a credential across sessions and decoys only within one key, so
  sensors with different keys cannot be correlated; separate tenants should never share one.
- **Rotation.** Generate a new key file, set a new `key_id`, and restart. Hashes are comparable only under the same
  `key_id`. Delete the old key once nothing needs to match against it.
- **No key, no start.** In `hmac_sha256` mode the sensor refuses to start when the key is missing, too short, or
  readable by others. It never falls back to another mode. `check-config` loads and checks the key too.
- **Other modes.** `password = "none"` records the length only and needs no key. `password = "plain"` stores
  passwords and raw input in clear text. It needs the explicit opt-in `allow_plain = true` and logs a warning at
  every start; use it only for an approved, time-limited lab exercise. The unkeyed `"sha256"` mode is deprecated and
  refused.
- **Upgrading.** Earlier builds stored passwords in plain text by default. A configuration with no `[capture]`
  password setting now selects `hmac_sha256` and fails validation until `key_file` and `key_id` are set. The error
  message explains the fix. `password = "plain"` without `allow_plain = true`, and `password = "sha256"`, are
  refused.

The event fields and known-answer test values are in [`docs/EVENT_SCHEMA.md`](docs/EVENT_SCHEMA.md#authattempt).

### Per-source limits

Every decoy shares one sensor-wide admission check, configured in `[limits]` (see `chimera.example.toml`; all
values have safe defaults and are validated at startup). A source is a peer address aggregated to a prefix: one IPv4
address and one IPv6 `/64` by default (`ipv4_prefix_len`, `ipv6_prefix_len`).

| Limit | Default | On reaching it |
| --- | --- | --- |
| New connections per source (token bucket) | burst 20, then 30 per minute | refused, reason `rate_limit` |
| Event budget per source (bytes of events, token bucket) | burst 1 MiB, then 8 MiB per day | events dropped and counted; new connections refused, reason `event_budget` |
| Concurrent sessions per source, all decoys | 8 | refused, reason `per_source_limit` |
| Concurrent sessions, all decoys | 512 | refused, reason `global_limit` |

Each decoy's own `max_sessions` and `max_sessions_per_source` still apply on top. A refused connection is closed at
once with nothing sent. `session.rejected` events are aggregated: at most one per source per minute
(`reject_report_interval_secs`), carrying the number of rejections suppressed since the previous one and any events
dropped by the budget, and at most 120 per minute for the whole sensor (`max_reject_reports_per_minute`).

One source can add at most `source_burst_bytes + source_bytes_per_day` to any day's spool, and validation requires
that to be at most half of `spool.max_daily_bytes`. Memory is bounded too: at most `max_tracked_sources` (16384)
source records are kept, and the least recently used idle one is forgotten when the table is full. Counters are
logged when the sensor stops.

### Exposing a decoy

A decoy only listens on loopback unless you opt in. `listen` must be an IP address with a port (`"127.0.0.1:2323"`,
`"[::1]:2323"`); hostnames are rejected, so the address that is checked is the address that is bound. Any address
that is not loopback, including `0.0.0.0`, `::`, link-local, private and public addresses and their IPv4-mapped
IPv6 forms, is refused at config validation unless the same table sets `expose = true`:

```toml
[telnet]
listen = "192.0.2.10:2323"   # an address on the sensor host
expose = true                # explicit opt-in for this listener only
```

`expose = true` on a loopback address is also refused, so the flag always means the decoy is reachable from a
network. Each exposed listener is named in a `DECOY EXPOSED` warning at startup (and by `check-config`).

Exposing a decoy invites hostile traffic, and a decoy reachable from the internet is a decision for the project owner,
not a configuration default. The **first pilot** and **any internet exposure** need a recorded decision under the
[#49 gate](https://github.com/FluffyHorizon1/chimera/issues/49) and must not be done otherwise. The operator steps
are in [`docs/OPERATIONS.md`](docs/OPERATIONS.md#loopback-only-defaults). Before you set `expose = true` on a private
network, follow the deployment guidance in [`docs/DESIGN.md`](docs/DESIGN.md) §7:

- run it as an unprivileged user (never root/Administrator: `chimera-sensor run` refuses unless given
  `--allow-root`) on an isolated host, using the hardened service units in [`packaging/systemd`](packaging/systemd)
  ([`docs/DEPLOYMENT.md`](docs/DEPLOYMENT.md));
- apply a default-deny egress firewall (reference nftables and Windows Firewall rules in
  [`docs/DEPLOYMENT.md`](docs/DEPLOYMENT.md#egress-control-18); the sensor itself never connects out);
- forward port 23 (or 80) to the decoy's high port in the host firewall rather than binding a privileged port;
- prefer one specific interface address over `0.0.0.0` / `::`, which listen on every interface.

Leave `environment = "lab"` unless the sensor is a real deployment. The SIEM ingests `production` events only when
their signature verifies against the key enrolled for that sensor and tenant, so enrol the signing key first
([`docs/SIGNING.md`](docs/SIGNING.md)). Production does not lift the exposure rules above.

Spool files contain personal data (attacker IP addresses). Never commit them.

To forward events to the SecureSeaHorse SIEM, run the separate shipper (`chimera-ship`, disabled by default); see
[`docs/SHIPPING.md`](docs/SHIPPING.md). When it runs, set `[spool] ship_state_dir` in `chimera.toml` to the shipper's
`state_dir`, so that retention keeps spool files that are not shipped yet. A hard ceiling (60 days or 4 GiB by
default) still deletes unshipped data to protect the disk, logged at error level and counted
([`docs/SHIPPING.md`](docs/SHIPPING.md#retention-and-the-shipper-cursor)).

## Licence

Copyright (c) 2026 Secured Cyber Solutions Ltd. All rights reserved. Proprietary; see [LICENSE](LICENSE) and
[NOTICE](NOTICE).
