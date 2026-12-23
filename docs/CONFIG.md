# Configuration reference

Every setting of `chimera-sensor` (`chimera.toml`) and `chimera-ship` (`chimera-ship.toml`), with its default and
allowed values. The commented examples are [`chimera.example.toml`](../chimera.example.toml) and
[`chimera-ship.example.toml`](../chimera-ship.example.toml). The operator guide is [OPERATIONS.md](OPERATIONS.md);
this document is the reference, not a second copy of those settings.

## Rules

- **Unknown keys and tables are rejected.** A misspelt setting is an error at load, never silently replaced by a
  default. Duplicate keys and tables are errors too.
- **Every limit is range-checked at load.** A value outside the allowed range stops the program with a message naming
  the setting and the range. Nothing is clamped or corrected.
- **Check before deploying.** `chimera-sensor check-config --config chimera.toml` and
  `chimera-ship check-config --config chimera-ship.toml` load and validate the configuration without starting
  anything. They print a short summary that is safe to share: the tenant, retention, listeners, profiles and capture
  mode. It never includes paths, banners, host names, page titles, certificates, pins or key material. Warnings (for
  example an exposed listener) go to standard error.
- A decoy runs only when its table (`[telnet]`, `[http]`, `[ssh]`) is present; at least one is required. The SSH
  decoy is off unless `[ssh]` is present.
- Listen addresses are IP literals with a port. Anything other than loopback needs `expose = true` on that
  listener. Listen addresses must be pairwise distinct.

## Retention and personal data

Spool files hold attacker-supplied data, including source addresses, so treat the spool as personal data. Spool files
are kept for **30 days** by default (`spool.retention_days`); keep the shortest period your deployment needs. With
shipping-aware retention (`spool.ship_state_dir`), files the shipper has not sent yet are kept until they are sent, up to
`spool.unshipped_max_days` and `spool.max_total_bytes`. See [SHIPPING.md](SHIPPING.md) for the details.

## chimera-sensor (`chimera.toml`)

### `[sensor]`

| Setting | Default | Allowed values | Meaning |
| --- | --- | --- | --- |
| `sensor.name` | required | — | Operator-set display name (#13), written into every event as `sensor.display_name`. Display only: the SIEM keys the sensor by its generated `sensor_id`. See `crate::identity::validate_name` for the allowed form. |
| `sensor.state_dir` | `"state"` | must differ from spool.dir; must differ from spool.ship_state_dir (the shipper's state directory); must not be empty | Directory holding the sensor's own state: the persisted `sensor_id` (`sensor-id`, created on first run, see `crate::identity`). Keep it across upgrades and back it up: losing it gives the sensor a new identity. Default `state`, relative to the working directory. |
| `sensor.sensor_id` | (rejected) | must not be set | No longer accepted (#13): the sensor generates and persists its `sensor_id`. Present only so that an old configuration fails with a migration hint instead of a bare "unknown field". |
| `sensor.deployment_id` | required | 1-128 characters of [A-Za-z0-9-_.:] | Deployment label written into every event (`sensor.deployment_id`). |
| `sensor.tenant` | required | 1-63 characters of [a-z0-9-], starting and ending with a letter or digit | SIEM tenant written into every event (`tenant`, required): a lowercase slug, see `chimera_event::TENANT_PATTERN`. |
| `sensor.environment` | `"lab"` | — | `lab` (default) or `production`. Only `production` data is eligible for training. The sensor signs every event (#57); the SIEM ingests `production` events only when the signature verifies against the key enrolled for this sensor and tenant. |
| `sensor.queue_capacity` | 4096 | 1..=1000000 | Capacity of the queue between decoys and the spool writer. |

### `[spool]`

| Setting | Default | Allowed values | Meaning |
| --- | --- | --- | --- |
| `spool.dir` | `"spool"` | must not be empty | Directory for `events-YYYY-MM-DD.jsonl` files. |
| `spool.retention_days` | 30 | 0..=3650 | Daily files older than this many days (by UTC file date) are deleted; with `ship_state_dir` set, only once the shipper has sent them. 0 keeps only today's file. |
| `spool.max_daily_bytes` | 268435456 (256 MiB) | 4096..=1099511627776 (1 TiB) | Size cap for one day's file; events beyond it are dropped and counted. |
| `spool.ship_state_dir` | unset | — | The shipper's state directory (`[ship] state_dir` in `chimera-ship.toml`). When set, retention reads the shipper's committed cursor (read-only) and keeps spool files that are not shipped yet. Unset (the default): retention by age only, for sensors that do not ship. |
| `spool.unshipped_max_days` | 60 | `retention_days`..=3650 (checked with `ship_state_dir`) | Hard ceiling, shipping-aware retention only: unshipped files older than this many days are deleted anyway (logged at error level and counted). |
| `spool.max_total_bytes` | 4294967296 (4 GiB) | `max_daily_bytes`..=17592186044416 (16 TiB) (checked with `ship_state_dir`) | Hard ceiling, shipping-aware retention only: while the spool is larger than this, the oldest files are deleted, shipped or not (never today's). |
| `spool.share_with_group` | `false` | — | Give the sensor account's group read access to the spool (directory `0750`, files `0640`) and to the sensor's `sensor-id` (`0640`, in a `0750` state directory), so that a shipper running as its own user in that group can read them (#17, `packaging/`). Off by default: owner-only (`0700`/`0600`). The signing key and the capture key always stay owner-only. Unix only. |

### `[capture]`

| Setting | Default | Allowed values | Meaning |
| --- | --- | --- | --- |
| `capture.password` | unset (`"hmac_sha256"`) | `"hmac_sha256"`, `"none"`, `"plain"` (with `allow_plain`) | How passwords (and the raw input that contains them) are recorded (#24). Unset means the default, `hmac_sha256`, which needs `key_file` and `key_id`. `none` records the length only (`omit` is still accepted as an alias). `plain` needs `allow_plain = true`. `sha256` (unkeyed) is deprecated and refused. |
| `capture.key_file` | unset | — | File holding the per-deployment HMAC key as hex (`chimera-sensor gen-key` writes one). Must be accessible by its owner only on Unix. Relative paths are relative to the working directory. Used only with `hmac_sha256`. |
| `capture.key_id` | unset | 1-128 characters of `[A-Za-z0-9._:-]` | Label recorded with every keyed hash (`key_id` in events); an operator-chosen name for the key, never key material. Change it whenever the key is rotated. Used only with `hmac_sha256`. |
| `capture.allow_plain` | `false` | — | Explicit opt-in required for `password = "plain"`, which stores credentials in clear text. |
| `capture.raw_input_max_bytes` | 4096 (4 KiB) | 0..=32768 | Raw input bytes kept per session in `session.end`; only under `plain` (no raw bytes are kept otherwise). At most `MAX_RAW_INPUT_BYTES`, so that `session.end` (base64 grows it by a third) fits the 64 KiB event limit. |

### `[limits]`

| Setting | Default | Allowed values | Meaning |
| --- | --- | --- | --- |
| `limits.max_sessions` | 512 | 1..=131072 | Concurrent sessions across all decoys. |
| `limits.max_sessions_per_source` | 8 | 1..=`limits.max_sessions` | Concurrent sessions of one source across all decoys. |
| `limits.connect_burst_per_source` | 20 | 1..=10000 | New connections one source may open back to back (token-bucket size). |
| `limits.connect_per_minute_per_source` | 30 | 1..=60000 | Sustained new connections per minute per source (token-bucket refill). |
| `limits.source_burst_bytes` | 1048576 (1 MiB) | at least 65536 (one maximum-size event) | Event budget per source: bytes of serialised events it may produce back to back. |
| `limits.source_bytes_per_day` | 8388608 (8 MiB) | at least 65536 | Event budget per source: sustained bytes of serialised events per day (refilled continuously). One source can add at most `source_burst_bytes + source_bytes_per_day` to any day's spool. |
| `limits.max_tracked_sources` | 16384 (16 KiB) | greater than limits.max_sessions and at most 1048576 | Hard cap on per-source records held in memory; least recently used idle records are evicted beyond it. |
| `limits.ipv4_prefix_len` | 32 | 8..=32 | IPv4 sources are aggregated to this prefix length (32: one address per source). |
| `limits.ipv6_prefix_len` | 64 | 16..=128 | IPv6 sources are aggregated to this prefix length (64: one subnet per source). |
| `limits.reject_report_interval_secs` | 60 | 1..=3600 | At most one `session.rejected` per source per this many seconds; the rest are counted in `suppressed`. |
| `limits.max_reject_reports_per_minute` | 120 | 1..=60000 | Sensor-wide cap on `session.rejected` events per minute; capped reports are counted into `suppressed`. |

### `[telnet]`

| Setting | Default | Allowed values | Meaning |
| --- | --- | --- | --- |
| `telnet.listen` | `127.0.0.1:2323` | — | Listen address: an IP literal with a port (hostnames are rejected). Defaults to loopback; any other address needs `expose = true` (issue #15, see `crate::bind`). |
| `telnet.expose` | `false` | — | Explicit opt-in to listen on a non-loopback address. Off by default; rejected with a loopback `listen`. |
| `telnet.profile` | `"generic-router"` | 1-64 characters of `[A-Za-z0-9._:-]` | Persona name recorded in events. A name from the built-in catalogue (`crate::profiles::TELNET`) also selects the profile's prompts and text (#23). |
| `telnet.hostname` | unset | 1-64 characters of [A-Za-z0-9.-] | Shown in the `<hostname> login:` prompt. Unset: the profile's. An explicit value wins over the profile. |
| `telnet.banner` | unset | at most 2048 bytes; must not contain control characters other than newline and tab | Text sent before the first prompt (`\n` is sent as CR LF; empty for none). Unset: the profile's. An explicit value, including an empty one, wins over the profile. |
| `telnet.max_attempts` | 3 | 1..=10 | Login attempts per session before it is closed. |
| `telnet.idle_timeout_secs` | 30 | 1..=3600 | Close a session idle this long. |
| `telnet.session_timeout_secs` | 120 | 1..=3600 | Close a session after this long in total. |
| `telnet.max_sessions` | 256 | 1..=65536 | Concurrent Telnet sessions. |
| `telnet.max_sessions_per_source` | 4 | 1..=`telnet.max_sessions` | Concurrent Telnet sessions of one source. |
| `telnet.max_line_bytes` | 256 | 1..=4096 | Longest line kept (username, password, command); the rest of the line is cut. |
| `telnet.max_session_bytes` | 16384 (16 KiB) | 1..=1048576 | Most bytes read from one connection. |
| `telnet.failure_delay_ms` | 1000 | at most 10000 | Delay before `Login incorrect`, as real systems do. |
| `telnet.command_events` | `false` | — | Emit a `command.attempt` event for each line typed at the username prompt that looks like a shell command (#103, agreed with the SIEM as field rev 1; ADR 0005). Off by default. |

### `[http]`

| Setting | Default | Allowed values | Meaning |
| --- | --- | --- | --- |
| `http.listen` | `127.0.0.1:8080` | — | Listen address: an IP literal with a port (hostnames are rejected). Defaults to loopback; any other address needs `expose = true` (issue #15, see `crate::bind`). |
| `http.expose` | `false` | — | Explicit opt-in to listen on a non-loopback address. Off by default; rejected with a loopback `listen`. |
| `http.profile` | `"generic-router-admin"` | 1-64 characters of `[A-Za-z0-9._:-]` | Persona name recorded in events. A name from the built-in catalogue (`crate::profiles::HTTP`) also selects the profile's text (#23). |
| `http.server_header` | unset | 1-64 printable ASCII characters without `<>&"'\`; no credential-like text | Value of the `Server` response header. Unset: the profile's. An explicit value wins over the profile. |
| `http.title` | unset | 1-64 printable ASCII characters without `<>&"'\`; no credential-like text | Title of the login page and the Basic-auth realm. Unset: the profile's. An explicit value wins. |
| `http.max_requests` | 8 | 1..=100 | Requests answered on one keep-alive connection before it is closed. |
| `http.idle_timeout_secs` | 15 | 1..=3600 | Close a session idle this long. |
| `http.session_timeout_secs` | 60 | 1..=3600 | Close a session after this long in total. |
| `http.max_sessions` | 256 | 1..=65536 | Concurrent HTTP sessions. |
| `http.max_sessions_per_source` | 8 | 1..=`http.max_sessions` | Concurrent HTTP sessions of one source. |
| `http.max_head_bytes` | 8192 (8 KiB) | 256..=65536 | Request line plus headers. |
| `http.max_headers` | 64 | 1..=256 | Most request headers read. |
| `http.max_body_bytes` | 8192 (8 KiB) | at most 1048576 | Body bytes read and captured per request; a longer body is cut and the connection closed. |
| `http.max_session_bytes` | 65536 (64 KiB) | 1..=4194304 | Most bytes read from one connection. |
| `http.failure_delay_ms` | 500 | at most 10000 | Delay before answering a login attempt. |

### `[ssh]`

| Setting | Default | Allowed values | Meaning |
| --- | --- | --- | --- |
| `ssh.listen` | `127.0.0.1:2222` | — | Listen address: an IP literal with a port. Defaults to loopback; any other address needs `expose = true`. |
| `ssh.expose` | `false` | — | Explicit opt-in to listen on a non-loopback address. Off by default; rejected with a loopback `listen`. |
| `ssh.profile` | `"generic-linux-server"` | 1-64 characters of `[A-Za-z0-9._:-]` | Persona name recorded in events. A name from the built-in catalogue (`crate::profiles::SSH`) also selects the profile's identification string. |
| `ssh.server_version` | unset | `SSH-2.0-<software version>[ <comments>]`, printable ASCII, at most 253 bytes, no spaces or minus signs in the software version; no credential-like text | The server identification string sent first (`SSH-2.0-<softwareversion>[ <comments>]`, without CR LF). Unset: the profile's. An explicit value wins over the profile. |
| `ssh.idle_timeout_secs` | 30 | 1..=3600 | Close a session idle this long. |
| `ssh.session_timeout_secs` | 60 | 1..=3600 | Close a session after this long in total. |
| `ssh.max_sessions` | 256 | 1..=65536 | Concurrent SSH sessions. |
| `ssh.max_sessions_per_source` | 4 | 1..=`ssh.max_sessions` | Concurrent SSH sessions of one source. |
| `ssh.max_session_bytes` | 65536 (64 KiB) | 256..=1048576 | Most bytes read from one connection (everything the client sends, encrypted or not). |
| `ssh.max_attempts` | 3 | 1..=10 | Credential attempts per connection (password requests and keyboard-interactive rounds together), 1..=10; then the session ends with `max_attempts` (#22 phase 2). |
| `ssh.failure_delay_ms` | 1000 | 0..=10000 | Every refused authentication request takes this long, in milliseconds (at most 10000). |
| `ssh.handshake_slots` | 8 | 1..=256 | Sessions that may be in the key exchange at the same moment, across the whole decoy; the rest wait their turn. A slot is taken only once the client's identification line, key exchange offer and complete key exchange message are in. |
| `ssh.handshake_slots_per_source` | 2 | 1..=`ssh.handshake_slots` | Handshake slots one source may hold at once. A source is one IPv4 address, or one IPv6 prefix of `ssh.handshake_ipv6_prefix` bits. |
| `ssh.handshake_slot_ms` | 1000 | 100..=5000 | A session gives its handshake slot back this long after it was granted at the latest, in milliseconds. It gives it back sooner: as soon as the decoy has written its key exchange reply (the costly steps are done by then, whatever the client sends next), or when the session ends. The session itself goes on. |
| `ssh.handshake_ipv6_prefix` | 64 | 32..=128 | IPv6 sources sharing this many leading bits count as one source for `ssh.handshake_slots_per_source` and for the per-prefix key exchange start rate (`ssh.handshake_start_burst_per_prefix`, `ssh.handshake_starts_per_minute_per_prefix`). |
| `ssh.handshake_start_burst` | 10 | 1..=10000 | Key exchanges one address (an IPv4 address, or one whole IPv6 address) may start back to back. A key exchange is counted when the decoy would ask for a handshake slot. Once an address's budget is used, its next session ends before the key exchange, with `session.end` reason `max_attempts` and no `auth.attempt`. Event formats are unchanged. |
| `ssh.handshake_starts_per_minute` | 15 | 1..=60000 | The rate at which one address's key exchange budget refills, per minute (token bucket of `ssh.handshake_start_burst`). |
| `ssh.handshake_start_burst_per_prefix` | 20 | `ssh.handshake_start_burst`..=10000 | Key exchanges all IPv6 addresses of one `ssh.handshake_ipv6_prefix` prefix (a /64 by default) may start back to back together, on top of each address's own limit. IPv4 sources are limited per address only. |
| `ssh.handshake_starts_per_minute_per_prefix` | 30 | `ssh.handshake_starts_per_minute`..=60000 | The rate at which one IPv6 prefix's key exchange budget refills, per minute. |
| `ssh.handshake_rate_max_tracked` | 16384 | 64..=131072 | Sources whose key exchange budget is tracked, per table (addresses, IPv6 prefixes). When a table is full, the least recently seen source is forgotten and starts afresh if it returns, so memory stays bounded however many sources connect. On a 64-bit build a full table is about 212 bytes per tracked bucket (the map entry and its place in the recency order). Both tables together are about 424 bytes times this setting: about 6.6 MiB at the default 16384, and about 53 MiB when both tables are full at 131072. The ceiling is 131072 so that worst case stays under 64 MiB. |

### `[metrics]`

| Setting | Default | Allowed values | Meaning |
| --- | --- | --- | --- |
| `metrics.listen` | unset | must differ from every decoy's listen address | Serve Prometheus text at `GET /metrics` on this address (an IP literal with a port). Unset (the default): no endpoint. A loopback address is expected; any other address needs `expose = true`, like a decoy (#15). |
| `metrics.expose` | `false` | — | Allow a non-loopback `listen` address (the same explicit opt-in as the decoys). Metrics carry no event content, but they show the sensor's activity to anyone who can reach the endpoint. |
| `metrics.log_interval_secs` | 0 | 0 (off) or 10..=86400 | Log every non-zero counter at `info` this often, in seconds. 0 (the default) turns it off; otherwise 10..=86400. |

### `[health]`

| Setting | Default | Allowed values | Meaning |
| --- | --- | --- | --- |
| `health.event_interval_secs` | 300 | 0 (off) or 60..=86400 | Write a `sensor.health` event at most this often, in seconds, when events were lost since the previous one (and once more at shutdown): 60..=86400, default `DEFAULT_HEALTH_INTERVAL_SECS` (300). 0 turns it off. |
| `health.heartbeat_secs` | 3600 | 0 (off) or 300..=86400 | Write a `sensor.heartbeat` event this often, in seconds (#27, agreed). 0 turns it off; use 0 with a SIEM that does not support the kind, which rejects it as `unknown_kind`. When on: 300..=86400. The period is jittered by up to ±10%. |

### `[sandbox]`

| Setting | Default | Allowed values | Meaning |
| --- | --- | --- | --- |
| `sandbox.landlock` | `"auto"` | `"auto"`, `"off"`, `"required"` | In-process Landlock confinement after start-up (Linux only, #111; see [DEPLOYMENT.md](DEPLOYMENT.md#in-process-landlock-confinement-111)). `auto` applies it where the kernel supports it and logs a warning where it does not; `off` never applies it; `required` refuses to start unless it is completely enforced (Landlock ABI v4 or later). |

## chimera-ship (`chimera-ship.toml`)

### `[ship]`

| Setting | Default | Allowed values | Meaning |
| --- | --- | --- | --- |
| `ship.enabled` | `false` | — | Off by default. When false the shipper exits without connecting anywhere. |
| `ship.spool_dir` | `"spool"` | — | The sensor's spool directory (`[spool] dir` in the sensor configuration). Read-only for the shipper. |
| `ship.state_dir` | `"ship-state"` | — | Where the shipper keeps its cursor. |
| `ship.sensor_state_dir` | `"state"` | — | The sensor's state directory (`[sensor] state_dir` in the sensor configuration), where the sensor keeps its `sensor-id`. Read-only for the shipper: the SIEM `device_id` is derived from that identity (#74). |
| `ship.device_id` | unset | deprecated; if set, must equal the derived value | Deprecated (#74): the SIEM `device_id` is derived from the sensor's `sensor_id`. If set, it must equal the derived value (`chimera-ship check-config` prints it), otherwise the shipper refuses to start. |
| `ship.poll_interval_ms` | 1000 | 1..=60000 | How often to look for new spool records when idle. |
| `ship.max_batch_records` | 32 | 1..=32 | Records per batch, at most 32 (the SIEM's limit). |
| `ship.max_batch_bytes` | 262144 (256 KiB) | one maximum-size record plus the batch header ..=262144 | Batch payload bytes, at most 256 KiB (the SIEM's limit). |
| `ship.connect_timeout_secs` | 10 | 1..=300 | Give up a connection attempt after this long. |
| `ship.ack_timeout_secs` | 30 | 1..=300 | How long to wait for the heartbeat pong that confirms a batch was read by the SIEM. |
| `ship.idle_timeout_secs` | 60 | 1..=86400 | Close an idle session after this long (the SIEM's own read timeout is 120 s by default). |
| `ship.backoff_initial_ms` | 1000 | 1..=`backoff_max_ms` | First reconnect delay after a failure; doubles up to `backoff_max_ms`. |
| `ship.backoff_max_ms` | 60000 | `backoff_initial_ms`..=3600000 | Longest reconnect delay. |
| `ship.share_with_group` | `false` | — | Give the shipper account's group read access to `state_dir` (`0750`) and the cursor (`0640`), so that a sensor running as its own user in that group can read the cursor for shipping-aware retention (#17, `packaging/`). Off by default: owner-only (`0700`/`0600`). Unix only. |

### `[siem]`

| Setting | Default | Allowed values | Meaning |
| --- | --- | --- | --- |
| `siem.host` | required | must not be empty | The SIEM agent endpoint. The shipper connects to this address and nowhere else. |
| `siem.port` | 65432 | 1..=65535 | The SIEM agent port. |
| `siem.server_name` | `host` | — | Name the SIEM certificate must be valid for. Defaults to `host`. |
| `siem.ca_file` | required | — | PEM CA bundle that issued the SIEM server certificate. |
| `siem.client_cert_file` | required | — | PEM client certificate (chain) and private key enrolled with the SIEM. |
| `siem.client_key_file` | required | — | PEM private key for `client_cert_file`. |
| `siem.cert_pin_sha256` | unset | 64 hex characters, colons optional | Optional SHA-256 pin of the SIEM server certificate (hex, colons optional), like the SIEM agent's `cert_pin`. |
| `siem.crl_file` | unset | — | Optional PEM file of certificate revocation lists (CRLs) from the CA in `ca_file` (#63). When set, the SIEM certificate chain is checked against it on every connection, fail-closed: a revoked certificate, a chain certificate whose issuer has no CRL in the file, an expired CRL (past its `nextUpdate`), or an unreadable file refuses the connection. The file is re-read on every connection, so a refreshed CRL needs no restart. |

### `[metrics]`

| Setting | Default | Allowed values | Meaning |
| --- | --- | --- | --- |
| `metrics.listen` | unset | — | Serve Prometheus text at `GET /metrics` on this address (an IP literal with a port) while shipping runs. Unset (the default): no endpoint. Must be a loopback address unless `expose = true`. |
| `metrics.expose` | `false` | — | Allow a non-loopback `listen` address (the same explicit opt-in as the sensor's listeners). |
| `metrics.log_interval_secs` | 0 | 0 (off) or 10..=86400 | Log every non-zero counter at `info` this often, in seconds. 0 (the default) turns it off; otherwise 10..=86400. |

### `[sandbox]` (chimera-ship)

| Setting | Default | Allowed values | Meaning |
| --- | --- | --- | --- |
| `sandbox.landlock` | `"auto"` | `"auto"`, `"off"`, `"required"` | In-process Landlock confinement of the shipper after start-up (Linux only, #111): its state directory, the spool read-only, and outbound TCP only to `siem.port`. The same values as the sensor's; see [DEPLOYMENT.md](DEPLOYMENT.md#in-process-landlock-confinement-111). |
