# Bumble Bee bridge (lab only)

`crates/bumble-bee-bridge` is the per-node component of Bumble Bee, a companion of Chimera
([ADR 0010](adr/0010-bumble-bee-companion.md), proposed). It turns third-party honeypot JSON events into signed
`chimera.event/1` records. **Lab only:** it is built and tested on loopback. No Bumble Bee node is deployed or exposed
before the [#49](https://github.com/FluffyHorizon1/chimera/issues/49) gate and the Bumble Bee sign-off in #224, and the
work is subject to legal conditions.

## Node identity and signing key (#220)

Each node has its own identity and key in its state directory, with the [ADR 0008](adr/0008-sensor-identity.md) and
[ADR 0002](adr/0002-event-signing.md) rules:

| File | Content | Rules |
| --- | --- | --- |
| `sensor-id` | One random UUID v4, lowercase hyphenated | Created once per node; never derived from a hostname or address; never copied between nodes. |
| `signing-key` | `chimera.signing-key/1`, `sensor_id=<id>`, `ed25519_seed=<64 hex>` (the sensor's format) | One Ed25519 key per node, bound to its `sensor_id`: a key copied from another node is refused. |

The state directory is created owner-only (`0700` on Unix; restricted to the running account on Windows). A key file
that a group or other user can read or write is refused. Both files are created atomically and never replaced: a
corrupt, unsafe or mismatched file stops the bridge, and error messages name the file, never its content. The
password capture (HMAC) key is a separate file and is never used for signing.

### Enrolment record

The internal collector enrols each node from one JSON object with public data only:

```json
{
  "format": "bumble-bee.enrolment/1",
  "tenant": "<tenant slug>",
  "sensor_id": "<UUID v4>",
  "alg": "ed25519",
  "key_id": "ed25519:<32 hex digits>",
  "public_key": "<base64url public key>",
  "software": "bumble-bee-bridge <version>"
}
```

`key_id` and `public_key` use the same encoding as the sensor (`chimera_event::signing`). The collector verifies each
event's `sig` against the key enrolled for its `sensor_id` and `tenant`. Revoking one node's key does not affect any
other node.

### Scheduled rebuilds

Nodes are rebuilt from a golden image on a schedule. Options (ADR 0010; the choice is the owner's):

1. **Recommended:** keep the state directory on a small persistent volume that the rebuild does not wipe and that is
   excluded from provider backups. Identity and key survive rebuilds; nothing is enrolled again.
2. A new identity and key per rebuild, with automated enrolment at the collector and retirement of old identities.
3. Not recommended: re-provisioning the same key from outside the node, because the signing key would then exist off
   the node.

## Intake and Cowrie mapping (#218)

`bumble-bee-bridge run --config <file>` listens on a **loopback-only** TCP intake for newline-delimited JSON, maps
each line and appends signed `chimera.event/1` records to its spool (`events-YYYY-MM-DD.jsonl`, owner-only, daily size
cap). `check-config` validates a file and prints a summary with no secrets; `enrolment` prints the enrolment record.

```toml
[node]
tenant = "example-tenant"                # placeholder; the real slug is kept privately
deployment_id = "bumble-bee"
environment = "lab"                  # only "lab" is accepted
state_dir = "/var/lib/bumble-bee/state"

[intake]
listen = "127.0.0.1:9700"            # loopback only; there is no expose opt-in
max_line_bytes = 65536               # 1024..=1048576; longer lines are dropped and counted
max_connections = 8                  # 1..=64
read_timeout_secs = 300              # 1..=86400; a connection idle this long is closed and counted

[capture]
password = "hmac_sha256"             # or "none" (length only); "plain" and "sha256" are refused
key_file = "/etc/bumble-bee/capture.key"   # hex, owner-only
key_id = "bb-capture-1"

[spool]
dir = "/run/bumble-bee/spool"        # memory-backed storage on a node
max_daily_bytes = 67108864           # 1 MiB..=4 GiB per day file; further events that day are dropped and counted
max_total_bytes = 268435456          # max_daily_bytes..=16 GiB in total; oldest day files are removed first
max_age_days = 7                     # 1..=90; older day files are removed

[health]
heartbeat_secs = 3600                # 0 (off) or 300..=86400
```

Spool retention: day files dated more than `max_age_days` before today are removed when the day changes and at
start. When a write would take the spool past `max_total_bytes`, the oldest earlier day files are removed first.
A day file that cannot be removed is left in place, its size still counts, and the failure is logged once; pruning
continues with the next earlier file. Today's events are dropped only when no removable earlier file can bring the
spool under the cap. Removed files and their events, and events dropped by either cap, are counted and logged. A new day file is owner-only from creation (on Windows it is created and
restricted in a private staging folder, then linked into place), and a day-file path that is a symbolic link or
another non-regular entry is refused. Intake connections that send nothing for `read_timeout_secs` are closed and
counted, so idle connections cannot hold the connection slots; forwarders should reconnect.

Unknown keys are rejected. Lines that are not JSON objects, lack required members, belong to no open session, or
have an event type the bridge does not map are dropped and counted, never guessed. The bridge opens no outbound
connection (refused in this crate by `clippy.toml`).

| Cowrie `eventid` | Event |
| --- | --- |
| `cowrie.session.connect` | `session.start` (`sensor.decoy` `ssh` or `telnet`, `sensor.profile` `cowrie`) |
| `cowrie.login.failed` | `auth.attempt` (`ssh_password` or `telnet_login`; `success` is always `false`) |
| `cowrie.session.closed` | `session.end` (`duration_ms`) |
| `cowrie.login.success` | nothing; counted and warned about (Cowrie must deny every login) |
| `cowrie.client.version` / `cowrie.client.kex` | one `ssh.handshake` per session: stage `kexinit` with `hassh`, or stage `version` at the end of a session without a key exchange offer |

`ts` is the time the bridge mapped the event.

## Heralding and OpenCanary (#219)

The bridge recognises each source by the shape of its lines (Cowrie: `eventid` `cowrie.*`; Heralding: a session
record with `session_id`, `protocol` and `auth_attempts`; OpenCanary: an integer `logtype` and `node_id`). Only
existing `chimera.event/1` kinds and values are produced.

| Source | Input | Events |
| --- | --- | --- |
| Heralding | session record, `protocol` `ssh` / `telnet` / `http` / `https` | `session.start`, one `auth.attempt` per entry (`ssh_password`, `telnet_login`, `http_basic`), `session.end` |
| OpenCanary | `logtype` 4002 (SSH), 6001 (Telnet), 3001 (HTTP login form) | a one-attempt session: `session.start`, `auth.attempt` (`ssh_password`, `telnet_login`, `http_form`), `session.end` |

`sensor.profile` names the honeypot (`cowrie`, `heralding`, `opencanary`). OpenCanary reports single events without a
session, so each login attempt is its own session.

**Gaps (proposals for #226, not implemented):** Heralding records for FTP, POP3, IMAP, SMTP, VNC, PostgreSQL, MySQL
and SOCKS5, and OpenCanary FTP (2000), RDP (14001), SMB (5000) and port-scan (5001-5005) events, need new additive
`sensor.decoy` and `auth.attempt` `method` values or new kinds. They are skipped whole and counted
(`lines_unmapped_protocol`). Passwords in skipped records are taken out and dropped like any other. The proposal
for the SIEM is below. Nothing in it is in `chimera.event/1` until the SIEM agrees.

## SIEM mapping proposal (#226)

Planning only. This section does not add a field, a kind or a value to the schema, and it does not authorise a
deployment or any internet exposure. No Bumble Bee node is exposed before the #49 gate. Each item is a proposal
for the SecureSeaHorse PM. Agreement or rejection is recorded per item. A change that is not additive needs a new
kind or `chimera.event/2`.

The bridge today emits only existing values (`telnet_login`, `http_form`, `http_basic`, `ssh_password`, and
`sensor.decoy` `telnet`, `http`, `ssh`). Unmapped protocols are counted and dropped.

| Item | Proposal | Why it can stay on `/1` | Status |
| --- | --- | --- | --- |
| 1 | Additive `auth.attempt.data.method` values: `ftp_login`, `pop3_login`, `imap_login`, `smtp_login`, `vnc_login`, `postgresql_login`, `mysql_login`, `rdp_login`, `socks5_login` | `method` is already a string. The SSH values were added the same way, with no wire revision | Not agreed |
| 2 | Additive `sensor.decoy` values: `ftp`, `pop3`, `imap`, `smtp`, `rdp`, `smb`, `vnc`, `postgresql`, `mysql`, `socks5` | `sensor.decoy` is already a string | Not agreed |
| 3 | Source attribution stays in `sensor.software`, for example `bumble-bee-bridge <ver> (cowrie <ver>)`. An optional `sensor.source` field is not proposed | Reuses a field the SIEM already stores. A new field would be a field revision | Proposed as the software string only |
| 4 | Optional kind `probe.connection` for a connection or scan with no login | A new kind is additive only if consumers skip unknown kinds. Low priority | Not agreed |
| 5 | Optional kind `smb.access` for SMB share access | Same as item 4, and only if SMB stays in scope. This lab build has no SMB service | Not agreed |
| 6 | No representation of a successful login | Every login on a Chimera decoy fails. A success value would be a new meaning and is not recommended | Proposed: do not add |

Question for the SIEM, not decided here: which internal consumers ingest Bumble Bee events. The shared contract
should list any value that is later added.

Until an item is agreed, the bridge keeps skipping that input. Passwords in skipped records are dropped and are
not written to disk.

Fixtures and golden output: `crates/bumble-bee-bridge/tests/fixtures/` and `tests/golden/` (synthetic data only;
`BLESS=1` regenerates the golden files).

## No cleartext password is ever written (release blocker)

A password exists only in memory while its line is mapped. It is recorded as HMAC-SHA256 plus length with a
`key_id` (or length only), and the buffers the bridge holds it in are zeroized. `plain` is refused by the
configuration. `tests/no_cleartext_on_disk.rs` runs the real intake on loopback with canary passwords in every
shape the bridge handles (mapped attempts, an attempt outside a session, a reported successful login, an unknown
event type, malformed, over-long and incomplete lines), then scans every file the bridge wrote and its complete log
output for each canary in raw, hex and base64 forms. Any hit fails the required test jobs. The same check must pass
on a node's image before it is used and after every rebuild (#224).
