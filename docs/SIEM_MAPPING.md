# Mapping `chimera.event/1` to the SIEM's `CorrEvent` (#12)

Status: **agreed** in the [SIEM review of #12](https://github.com/FluffyHorizon1/chimera/issues/12#issuecomment-7263210154)
(SecureSeaHorseSIEM#28). Everything the SIEM does here is a SIEM v5.2 commitment, after the device/tenant binding
and signature verification of #75. The machine-readable form is
[`schemas/siem-mapping.v1.json`](../schemas/siem-mapping.v1.json), and the reference implementation is
`chimera_event::siem_mapping` (`to_corr_event`). Tests in `crates/chimera-event/tests/siem_mapping.rs` check that
the table, the examples and the code agree, that every kind has a mapping, that no single event maps above
`medium` (so never to `high` or `critical`), and that the repeat rules' thresholds and windows are in the table.

## Principles (owner decisions)

- **Sensors send no severity.** `chimera.event/1` has no severity field; the SIEM assigns severity when it maps an
  event. The severities below are what Chimera suggests the SIEM assign.
- **A single decoy event is at most `medium`** (owner decision, #12). A single `auth.attempt` that submits a
  password is `medium`.
- **`high` is only for repeated or spray activity, and the SIEM decides what is repeated.** Only the SIEM sees
  across sensors and sessions; sensors stay stateless about severity. See [Repeat rules](#repeat-rules-high).
- **`critical` is only the SIEM's escalation**: 2 or more distinct enrolled sensors of the same tenant, each with a
  verified `high`, within 300 s ([Escalation](#escalation-to-critical)). Nothing a sensor sends maps to it.
- **Everything is per `tenant`.** Nothing is ever counted, grouped, deduplicated or matched across tenants.
- **`lab` events never raise production alerts.** They are stored and shown, but never fed to correlation or
  alerting.
- **Plaintext passwords are stripped at ingest, and the SIEM still alerts** on the attempt (see
  [EVENT_SCHEMA.md](EVENT_SCHEMA.md#authattempt)).

The SIEM's severity scale is fixed: exactly the lowercase strings `low`, `medium`, `high` and `critical`, ranked 1 to
4. Any other string ranks below `low` and matches no rule. In Rust this is `chimera_event::siem_mapping::Severity`.

## Ingest order

For each record of a `0x0D` batch, the SIEM does the strict parse and schema check before signature verification;
a record rejected there is not verified or quarantined, it is dropped as rejected. It is counted per sensor on the
health view and never mapped, alerted on, correlated or partially parsed. In order, the SIEM:

1. parses it as strict JSON;
2. checks it against the batch's `device_id` (the enrolment binding, #75);
3. checks it against the schema and rejects unsupported versions. A kind the SIEM does not know is rejected as
   `unknown_kind`, and fields outside supported revs are rejected. Unknown keys fail SIEM v5.2 strict parse,
   except for kinds and fields whitelisted by field revision, as agreed for #120
   (`events_dropped_oversized`, field rev 1), #123 (`sensor.health`, field rev 1,
   `SENSOR_HEALTH_FIELD_REV`), #27 (`sensor.heartbeat`, field rev 1, `SENSOR_HEARTBEAT_FIELD_REV`), #103 (`command.attempt`, field rev 1, `COMMAND_ATTEMPT_FIELD_REV`) and #22
   phase 1 (`ssh.handshake` and `session.end` `data.ssh`, rev 1, `SSH_HANDSHAKE_FIELD_REV`; accepted once SIEM
   support ships, see [`ssh.handshake`](#sshhandshake)). Each rev the SIEM supports is listed explicitly;
4. verifies the Ed25519 signature **on the received bytes** (see [SIGNING.md](SIGNING.md) and #75). A record that
   passed the schema check but fails verification (unsigned, unknown or retired key, bad signature) is
   quarantined, never mapped. Verification comes before stripping because the signature covers the unstripped
   record; for a stripped record the SIEM stores the verification result;
5. strips what must not be stored (see [Fields the SIEM must drop](#fields-the-siem-must-drop));
6. stores the record;
7. builds its `CorrEvent` as below;
8. deduplicates ([Deduplication keys](#deduplication-keys));
9. feeds the `CorrEvent` to correlation and alerting **only if** `sensor.environment` is `production` and the
   signature verified against an enrolled key (`siem_mapping::feeds_correlation` covers the environment part).

## `CorrEvent` fields

| `CorrEvent` field | Value |
| --- | --- |
| `device_id` | The `device_id` of the `0x0D` batch (bound to the connection; derived from `sensor.sensor_id`) |
| `timestamp_ms` | `ts` as milliseconds since the Unix epoch, UTC. `ts` is the sensor's clock. If `ts` is more than 300000 ms after the SIEM's receive time, the event time is set to the receive time (not to the receive time plus 300000 ms). A `ts` up to 300000 ms ahead is kept as it is; past timestamps are never changed. |
| `source` | `"chimera"` for every kind |
| `category` | Per kind, below |
| `severity` | Per kind, below; at most `medium` for a single event |
| `machine_ip` | `dst.ip`: the decoy's address as the attacker reached it (the "machine" attacked, as for agent events) |
| `target_user` | `auth.attempt`: `data.username.text`, at most 128 bytes (cut on a character boundary); otherwise empty |
| `indicator` | `src.ip`: the attacker |
| `detail` | Compact JSON object, at most 1024 bytes: `event_id`, `tenant`, `sensor_id`, `session_id`, `decoy`, `profile`, `kind`, `src_port`, `dst_port`, and per kind the fields listed below. Free-text members are shortened until it fits. |

`detail` per kind:

- `session.start`: `transport`.
- `session.rejected`: `reason`, `suppressed`, `events_dropped`.
- `auth.attempt`: `method`, `password_mode`, `password_length`, and `password_hmac_sha256` with `password_key_id`
  when the mode is `hmac_sha256`. Never a password value.
- `session.end`: `reason`, `duration_ms`, `bytes_in`, `auth_attempts`, `kexinit_bytes` when `data.ssh` is present
  (#22), and `events_dropped_oversized` when it is
  present (**agreed for 0.1.0, field rev 1**; #86, PR #121). This is an informational sensor-health counter for
  events of the session the sensor dropped for exceeding 64 KiB. The SIEM shows it in detail only when
  non-zero and never uses it to change severity. Strict parse: a JSON integer from 1 to 2^32−1; absent
  means 0; an explicit 0 or any other value fails parse and is not coerced.
- `sensor.health` (**agreed, counter set field rev 1**; #123, PR #128): each `events_dropped_*` counter that is
  present (`queue_full`, `daily_cap`, `error`, `oversized_unreported`, `budget`). A sensor-health signal, not a
  security one: it updates only the per-sensor health view (lab and production, labelled by `environment`) and
  never feeds correlation, alerts, response, or the source-prefix and fingerprint stores. An enrolled-key
  verification is required to update that view. It involves no connection, so `machine_ip` and `indicator` are
  empty and `src_port`/`dst_port` are 0. Strict parse is in [sensor.health](#sensorhealth).
- `http.request`: `method`, `target` and `status`. `target` is the path only (at most 256 bytes): user
  information, query, fragment and path parameters are removed, so no parameter value reaches correlation. Never
  header values or the body (which sensors no longer store).
- `command.attempt` (**agreed, field rev 1**, `COMMAND_ATTEMPT_FIELD_REV`; #103; off by default): `context`, `command` and `truncated` / `urls_truncated` when present. Never `line` or
  `urls`.
- `ssh.handshake` (**agreed, rev 1**, `SSH_HANDSHAKE_FIELD_REV`; #22 phase 1; SSH decoy off by default): `stage`,
  `hassh` when present, and `client_version_truncated` / `hassh_algorithms_truncated` /
  `server_host_key_algorithms_truncated` when present. Never `client_version` or the algorithm lists.

## Category and severity per kind

| Kind | Condition | `category` | Severity | Meaning |
| --- | --- | --- | --- | --- |
| `session.start` | | `deception.session.start` | `low` | Connection or banner probe |
| `session.rejected` | | `deception.session.rejected` | `low` | Connection refused by a sensor limit (#16) |
| `auth.attempt` | `password.length` = 0 | `deception.auth.attempt` | `medium` | Authentication attempt without a password |
| `auth.attempt` | `password.length` > 0 | `deception.auth.credential` | `medium` | Credential submission (`high` only through the repeat rules) |
| `session.end` | | `deception.session.end` | `low` | Session summary |
| `http.request` | | `deception.http.request` | `low` | Request to an HTTP decoy |
| `sensor.health` | | `deception.sensor.health` | `low` | Sensor-wide counts of lost events (#123, agreed, field rev 1); health view only, never correlated |
| `sensor.heartbeat` | | `deception.sensor.heartbeat` | `low` | Periodic liveness (#27, agreed, field rev 1); health view only, never a CorrEvent, never correlated; on by default (hourly), `heartbeat_secs = 0` turns it off |
| `command.attempt` | | `deception.command.attempt` | `medium` | Command line captured by a decoy (#103, agreed, field rev 1; off by default). `high` only through HIGH-A and HIGH-B, which never escalate to `critical` |
| `ssh.handshake` | | `deception.ssh.handshake` | `low` | SSH client identification and HASSH fingerprint (#22 phase 1, agreed, rev 1; SSH decoy off by default). At most `medium` through the fingerprint rule; never `high` or `critical` |

- The condition uses `password.length`, which is present in every password mode, so the result does not depend on
  how the sensor captures passwords.

`auth.attempt` `method` values (additive: the SIEM accepts any method string of 1–128 characters, and a value it
does not know maps like any other `auth.attempt`, at `medium`):

| `method` | Decoy | Meaning |
| --- | --- | --- |
| `telnet_login` | `telnet` | A login and password pair at the Telnet prompt |
| `http_form` | `http` | Credential fields in a form or query |
| `http_basic` | `http` | `Authorization: Basic` |
| `ssh_password` | `ssh` | The SSH "password" method (#22 phase 2) |
| `ssh_keyboard_interactive` | `ssh` | One SSH keyboard-interactive round: one prompt, the first response captured (#22 phase 2) |

The two SSH values were agreed as additive method values with no wire revision (`SSH_AUTH_FIELD_REV` in
`chimera-event` is internal only). They map exactly like the other methods (`medium`; `high` only through the repeat
rules), with the same capture key, so an SSH password correlates with the same password at the other decoys.
- The SIEM may still raise a single `http.request` with its own content rules (for example its Sigma
  rules), **at most to `medium`**.
- New kinds are additive (EVENT_SCHEMA.md). A kind the SIEM does not know (`unknown_kind`) and fields outside
  supported revs are rejected as in [Ingest order](#ingest-order), and are never mapped at a default severity.

### `sensor.health`

The SIEM has agreed this kind (#123, PR #128). The counter set is **field rev 1** (`SENSOR_HEALTH_FIELD_REV` in
`chimera-event`, `field_rev` in `schemas/siem-mapping.v1.json`), so the SIEM can whitelist it by revision. The
sensor sends it **on by default** every 300 s (`[health] event_interval_secs`, at least 60; 0 turns it off), and
only when something was lost. `chimera-event` enforces the envelope, the counter bounds and the non-empty `data`
below when it builds and when it parses an event, and the JSON Schema expresses the same rules.

SIEM v5.2 strict parse:

- Each counter is a JSON integer from 1 to 2^32−1. Absent means 0. An explicit 0, a negative, a float, a string
  or an out-of-range value fails parse and is not coerced. A value of exactly 2^32−1 is shown as saturated
  (`>= 4294967295`), not as an exact count.
- `data` must have at least one of the five known counters. An empty `data`, or one with only unknown members,
  fails parse. Unknown members alongside known ones are ignored and noted in the health view, never stored as
  values.
- The envelope must have `src` and `dst` exactly `0.0.0.0:0` and `sensor.decoy` / `sensor.profile` = `sensor`.
  Any other combination with `kind: sensor.health` fails parse.
- The SIEM tracks `seq` per (`tenant`, `sensor_id`, `session_id`). A gap is shown as lost health report(s); a new
  `session_id` is shown as a sensor restart. Dedup is on `event_id` as usual. Counts are summed as deltas, which
  matches the sensor's carry-forward rule for lost reports.
- The SIEM stores at most one `sensor.health` per sensor per 60 s. Excess reports are counted, flagged as a
  sensor-health anomaly, and not stored.

Unknown keys in any event fail SIEM v5.2 strict parse, except for kinds and fields that have been
whitelisted by field revision, as agreed for #120 (`events_dropped_oversized`, field rev 1), #123
(`sensor.health`, field rev 1, `SENSOR_HEALTH_FIELD_REV`), #27 (`sensor.heartbeat`, field rev 1,
`SENSOR_HEARTBEAT_FIELD_REV`), #103 (`command.attempt`, field rev 1,
`COMMAND_ATTEMPT_FIELD_REV`) and #22 phase 1 (`ssh.handshake` and `session.end` `data.ssh`, rev 1,
`SSH_HANDSHAKE_FIELD_REV`). The JSON Schema and the typed Chimera reader still ignore unknown
members; that tolerance does not apply to the SIEM's strict parser.

### `sensor.heartbeat`

**Agreed with the SIEM (#27), field rev 1** (`SENSOR_HEARTBEAT_FIELD_REV` in `chimera-event`, `field_rev` in
`schemas/siem-mapping.v1.json`). On by default on the sensor (`[health] heartbeat_secs = 3600`) now that the SIEM
supports the kind; a SIEM without that support rejects it as `unknown_kind`, so use `heartbeat_secs = 0` with one.
`0` turns it off; otherwise `heartbeat_secs` is 300..=86400 and the period is jittered by up to ±10%. `sensor.health` is unchanged: it remains a loss report.

The event must be signed and verified. Unsigned or bad signatures are quarantined. It updates the **health view
only**: it never enters correlation and is never a `CorrEvent`. The usual `event_id` dedup applies. The SIEM accepts
at most one `sensor.heartbeat` per sensor per 60 s and counts the extras as `health_suppressed`.

Alert `deception.sensor.silent` is `low`, never higher, and is excluded from all correlation and `critical` rules. A
sensor is known once a verified heartbeat arrives from it. The alert fires when no verified event of any kind has
arrived for `chimera_heartbeat_missed_periods` × the last `interval_secs` + 300 s, where
`chimera_heartbeat_missed_periods` is set per tenant from 2 to 24 (default 2). Any verified event resets the timer.
It fires once per silence and clears on the next verified event. An operator retire action stops alerts for a
removed sensor. A sensor with `heartbeat_secs = 0` never gets a silence alert.

SIEM v5.2 strict parse:

- `data` is a closed object with exactly one member, `interval_secs`, a JSON integer from 300 to 86400. Any other
  member, a missing `interval_secs`, or a value outside that range fails parse.
- The envelope must have `src` and `dst` exactly `0.0.0.0:0` and `sensor.decoy` / `sensor.profile` = `sensor`. Any
  other combination with `kind: sensor.heartbeat` fails parse.

### `command.attempt`

The SIEM has agreed this kind as **field rev 1** (#103, `COMMAND_ATTEMPT_FIELD_REV` in `chimera-event`,
and `field_rev` in `schemas/siem-mapping.v1.json`). The sensor emits it only when turned on; it is
**off by default** (`telnet.command_events = false`). A single event maps to category
`deception.command.attempt` at `medium`. Only verified `production` events feed rules.

SIEM v5.2 strict parse (rev 1):

- `context` is a closed enum: only `telnet_login` in rev 1. Any other value, and any new value, needs a
  new field rev; an unknown value fails parse.
- `command` is a JSON integer from 1 to 2^32−1. An explicit 0, a negative, a float, a string or an
  out-of-range value fails parse and is not coerced.
- `line` is UTF-8 text of at most 1024 bytes, measured after JSON unescaping, with control characters
  JSON-escaped. A longer value fails parse; the SIEM does not truncate it.
- `truncated` is `true` or omitted, never `false`.
- `urls` is an array of 1 to 8 entries and is omitted when empty. Each entry is at most 256 bytes, has
  no userinfo, query or fragment, and is an absolute URL whose scheme is lowercase and one of `http`,
  `https`, `ftp` or `tftp`. Anything outside those rules fails parse; the SIEM does not truncate the
  array or the entries.
- `urls_truncated` is `true` or omitted, never `false`.
- Fields outside supported revs are rejected and never partially parsed.

**Field rev 2 (#58 phase 1), proposed, not yet agreed with the SIEM.** Rev 2 adds two optional members to `data`; every rev 1 rule above is unchanged, and a rev 1 record is a valid rev 2 record. Strict parse (rev 2):

- `line_bytes`: a JSON integer from 1 to 2^32−1, optional. Anything else (zero, a negative, a float, a string, `null`, out of range) fails parse.
- `line_hmac`: a closed object with exactly two members, optional. `hmac_sha256` is 64 lowercase hex digits and `key_id` is 1 to 128 characters of `[A-Za-z0-9._:-]` (the `password.key_id` syntax). A missing or extra member, a wrong type or a wrong form fails parse.
- Both or neither. Only when `truncated` is `true`. `line_bytes` is greater than the byte length of `line`. A record that breaks any of these fails parse.
- `line_hmac` is a keyed hash (HMAC-SHA256 under the sensor's capture key, the ADR 0007 approach); the SIEM does not hold the key and cannot reverse or recompute it. It may group identical cut lines within one (`tenant`, `key_id`). It is never placed in `detail` or in SIEM log lines, and it does not change category, severity, deduplication or alerting.
- **Off by default on the sensor** (`telnet.command_digest = false`), and the SIEM's ingest of the two members is off by default until the SIEM side has agreed the revision and shipped support: until then a sensor must not enable `telnet.command_digest`, because a SIEM without the whitelist rejects the whole record (the same rollout rule as `command.attempt` itself).

The SIEM re-applies userinfo, query and fragment stripping to `urls` and to any URL found inside
`line`. `line` is stored and searchable for analysts, always escaped, and never placed in `detail` or
in SIEM log lines. `urls` are shown only as defanged text (`hxxp`, `[.]`), never as links. The SIEM
never fetches or resolves them and never sends them to outside services. Matching against locally
loaded indicator lists is allowed, with no network access.

Alerts are deduplicated to one per (`tenant`, `sensor_id`, source, `category`) per hour.

### `ssh.handshake`

The SIEM has agreed this kind as **rev 1** (#22 phase 1, `SSH_HANDSHAKE_FIELD_REV` in `chimera-event`, and
`field_rev` in `schemas/siem-mapping.v1.json`). The revision is not on the wire: an incompatible change needs a new
kind or a new schema version. Only the SSH decoy (`sensor.decoy` `ssh`) emits it, at most once per session (the
SIEM rejects a second one per `tenant`, `sensor_id`, `session_id` and kind). A single event maps to category
`deception.ssh.handshake` at `low`.

**Rollout.** The SSH decoy is **off by default** (it runs only when an `[ssh]` table is configured). Phase 1 reads
the client's clear-text identification string and key exchange offer; phase 2 (#22, agreed) completes the key
exchange and records password and keyboard-interactive attempts as `auth.attempt` and publickey offers in
`session.end` `data.ssh` rev 2 (below). Current SIEM ingest rejects a `session.end` with an `ssh` member, so the SSH
decoy must not be enabled by default until SIEM support ships. (`command.attempt` likewise stays off by default until the SIEM supports it.)

SIEM strict parse (rev 1):

- `data` is a closed member set: `stage`, `client_version`, `client_version_truncated`, `hassh`,
  `hassh_algorithms`, `hassh_algorithms_truncated`, `server_host_key_algorithms`,
  `server_host_key_algorithms_truncated`. Any other member fails parse.
- `stage` is a closed enum: `version` or `kexinit`.
- `client_version` is required: at most 255 bytes, starting `SSH-`, with no raw bytes member. The sensor emits it
  only after a line starting `SSH-`; it strips CR/LF, decodes UTF-8 lossily, replaces C0, DEL, C1 and bidirectional
  controls with U+FFFD, then cuts to 255 bytes on a character boundary. A record still containing those characters
  fails parse.
- `hassh` and `hassh_algorithms` appear only at stage `kexinit`, and both are required there. `hassh` is 32
  lowercase hex (MD5 of the full `kex;enc_c2s;mac_c2s;comp_c2s` lists: a fingerprint, not a security hash).
  `hassh_algorithms` is ASCII without spaces, at most 2048 bytes.
- `server_host_key_algorithms` is optional, only at stage `kexinit`: ASCII without spaces, at most 1024 bytes.
- `client_version_truncated`, `hassh_algorithms_truncated` and `server_host_key_algorithms_truncated` are `true` or
  omitted, never `false`, and only alongside their field.
- `session.end` `data.ssh` is a closed object, only for `sensor.decoy` `ssh`. Rev 1: `{"kexinit_bytes": n}`, `n` a
  JSON integer from 1 to 2^32−1 (bytes of the client's key exchange packet the decoy read); absent means 0, an
  explicit 0 fails parse. **Rev 2** (#22 phase 2, agreed) keeps `kexinit_bytes` and adds three optional members:
  `publickey_offers` (JSON integer 1 to 2^32−1, saturating; absent means 0), `publickey_sha256` (1 to 8 distinct
  values, each 64 lowercase hex: SHA-256 of the raw public key blob; sorted; only beside `publickey_offers`) and
  `publickey_sha256_truncated` (`true` or omitted; only beside 8 values). A publickey offer is never an
  `auth.attempt`, never `success = true` and never raises severity; `session.end` stays `low`.
- SSH `auth.attempt` (phase 2): `method` `ssh_password` or `ssh_keyboard_interactive` (see the method table above),
  `success` always false; mapping `medium` as for every `auth.attempt`. `session.end` `raw_input` is always empty for
  SSH.

`client_version` is attacker text: stored and searchable, always escaped, and never placed in `detail` or in SIEM
log lines.

### Recorded URLs and command lines are never fetched

The `urls` and `line` members of `command.attempt` are attacker text recorded as data. The SIEM, its enrichers and
its playbooks must **never fetch a recorded URL, never resolve its host name and never open or execute its content,
including through automated enrichment** (reputation lookups that retrieve the URL, sandbox submission, crawlers,
link previews and response actions). Matching a normalised URL as a string, as the HIGH-B rule does, is fine.
Display the values escaped. The sensor does not fetch them either ([ADR 0005](adr/0005-decoy-artifacts.md)).

## Correlation and rules

### What every rule counts

- **Inputs:** only `production` events that verified against an enrolled key, after deduplication on `event_id`, so
  resends never inflate a count. Lab, unsigned, `unknown_key`, `retired_key` and failed events never feed any rule,
  alert, response action or fingerprint store.
- **Scope:** per `tenant`, always.
- **Windows:** sliding, evaluated on each event. Event time is `ts` after the future clamp in [`CorrEvent` fields](#correvent-fields). An event that
  arrives later than a rule's window (for example a spool backlog after an outage) is stored and searchable but does
  not count, so a backlog replay cannot look like a burst.
- **Source:** the attacker address (`indicator`) aggregated to IPv4 `/32` or IPv6 `/64`, the sensor's own
  per-source aggregation (#16), so one IPv6 host does not look like many.
- Per-event fields such as `attempt`, `suppressed` and `events_dropped_oversized` are informational: the SIEM may
  show them but never uses them to raise severity. `events_dropped_oversized` is a sensor-health signal.

### Repeat rules (`high`)

The SIEM decides "repeated"; sensors stay stateless about severity. The values are also in
`schemas/siem-mapping.v1.json` (`correlation.repeat_rules`) and `chimera_event::siem_mapping::REPEAT_RULES`.

| Rule | Groups by | Fires on | Window | Severity |
| --- | --- | --- | --- | --- |
| HIGH 1: `deception_credential_spray` | (`tenant`, source), source aggregated to IPv4 `/32` or IPv6 `/64` | 3 or more distinct `event_id`s of `deception.auth.credential`, on any of the tenant's sensors | 600 s (sliding) | `high` |
| HIGH 2: `deception_credential_reuse` | (`tenant`, `password.key_id`, `password.hmac_sha256`), never the value | the same fingerprint on 2 or more distinct enrolled sensors (`sensor_id`s) | 86400 s (24 h) (sliding) | `high` |
| HIGH-A: `deception_command_multi_sensor` | (`tenant`, source), source aggregated to IPv4 `/32` or IPv6 `/64` | `deception.command.attempt` on 2 or more distinct enrolled sensors (`sensor_id`s) | 3600 s (sliding) | `high` |
| HIGH-B: `deception_command_url_reuse` | (`tenant`, normalised URL) | the same normalised URL from 3 or more distinct source prefixes | 86400 s (24 h) (sliding) | `high` |

- HIGH 1 counts attempts **before** the per-session collapse used for the escalation feed, so one session making 3
  attempts is "repeated". Its cooldown is per (`tenant`, source), not global. Its result is fed back into
  correlation as a `high` `deception.auth.repeated` `CorrEvent` carrying the originating sensor's `device_id`.
- HIGH 2 raises one alert per fingerprint per 24 h, fed back as `deception.credential.reuse`. Repeats on one sensor
  are covered by HIGH 1. It only applies in the default `hmac_sha256` password mode (`length_only` and `none` carry
  no fingerprint, and a `plain` value is stripped at ingest), and fingerprints compare only within one `key_id`, so
  a key rotation starts afresh. The SIEM keeps a 24 h fingerprint store and never holds the capture key.
- **Recommendation: one capture HMAC key per tenant.** HIGH 2 matches across decoys only within one capture key:
  two deployments of a tenant with different keys produce different HMACs for the same password and never match.
  Give every sensor of a tenant the same key file and `key_id`, and give each tenant its own key, never shared
  across tenants. The SIEM records the `key_id`s seen per tenant and flags a `key_id` that appears under two tenants.
- Neither HIGH 1 nor HIGH 2 ever gives `critical`.
- HIGH-A (#103, `command.attempt`): the same (`tenant`, source /32 or /64) with `command.attempt` on 2
  or more distinct enrolled sensors within a 3600 s sliding window. One alert per (`tenant`, source)
  per hour. Late-arrival clamping applies as for the other rules. This `high` is **kept out of** the
  `critical` escalation feed.
- HIGH-B (#103, `command.attempt`): the same (`tenant`, normalised URL) from 3 or more distinct source
  prefixes within 86400 s. Normalising means lower-casing the scheme and host, dropping the default
  port, and stripping userinfo, query and fragment as above. One alert per (`tenant`, URL) per 24 h.
  Never across tenants. Late-arrival clamping applies. This `high` is **kept out of** the `critical`
  escalation feed.
- HIGH-A and HIGH-B never give `critical`.

### Common-password suppression (#125, agreed with the SIEM)

Very common passwords (`admin`, `123456`, vendor defaults) are tried by almost every scanner, so their fingerprints
add noise to HIGH 2. The sensor can give the SIEM the fingerprints of such a list without the SIEM ever seeing the
passwords or the capture key. SIEM support lands with HIGH 2 in v5.2.

**Operator.** Run the command only on a host that already holds the tenant's capture key (a sensor of that
deployment, with the same `capture.key_file` and `capture.key_id` as the other sensors). The key is read from
`capture.key_file`; it is never put on the command line, never appears in any output, and is never copied to a
laptop or workstation to build the list.

```sh
chimera-sensor hmac-passwords --config chimera.toml --input common-passwords.txt --out suppression.json
```

- Use a public list of common or default passwords, never collected credentials.
- The command needs `capture.password = "hmac_sha256"`. It never prints, logs or spools the passwords; standard
  error shows only counts (entries hashed, distinct values, blank and over-long lines skipped, line endings and
  byte order mark removed). `--out` must name a new file (it is never overwritten) and is created owner-only
  (`0600`) on Unix; without `--out` the list goes to standard output.
- More than 100,000 distinct values is an error and nothing is written (the list is never truncated); 10,000 or
  fewer is recommended. The SIEM rejects files over 8 MiB or with more than 100,000 values.
- The capture key is reused for the list with no domain separation (the list values are the same HMACs the events
  carry, which is what makes the comparison possible). This is a known, accepted point.

**Canonicalisation.** Each list entry is the exact bytes a decoy hashes: no normalisation, case folding, trimming
or decoding. The only changes: a trailing `\n` or `\r\n` ends each line and is removed, and a UTF-8 byte order mark
at the very start of the file is removed (both are reported in the standard error counts). Leading and trailing
spaces, a lone `\r` and a byte order mark anywhere else are part of the entry. Blank lines and lines over 4096 bytes
are skipped. HTTP form passwords are hashed after `%XX` and `+` decoding, so the list holds the decoded password,
never its encoded form. Decoys hash the bytes they kept, at most `telnet.max_line_bytes` (Telnet) or 256 bytes
(HTTP), so a longer entry never matches.

**Output** (`chimera.password-suppression/1`, one JSON object with a closed member set; the SIEM rejects unknown
members and format values; schema: [`schemas/chimera.password-suppression.v1.schema.json`](../schemas/chimera.password-suppression.v1.schema.json)):

```json
{"format":"chimera.password-suppression/1","tenant":"client-01","key_id":"lab-2026-11","generated_at":"2026-12-03T00:00:00.000Z","count":2,"hmac_sha256":["<64 hex>","<64 hex>"]}
```

- `tenant`: `sensor.tenant`. `key_id`: the capture key's `key_id`, same 1-128 token syntax as `password.key_id`.
- `generated_at`: RFC 3339, UTC, with `Z`.
- `count`: must equal the number of values.
- `hmac_sha256`: 64 lowercase hex characters each, sorted, distinct.

**Rotation.** Values only compare within one `key_id`. When rotating the capture key, build the new key's list and
load it into the SIEM **before** activating the new key on the sensors, so suppression never lapses. The SIEM keeps
sets per (`tenant`, `key_id`), at most 4 per tenant, and purges a retired key's set 24 h plus the backlog window after
the key is retired.

**SIEM.**

- The list is loaded through an authenticated, audit-logged admin channel. The tenant comes from the authenticated
  context and must equal the file's `tenant`; otherwise the load is rejected. Never apply a set to another tenant or
  `key_id`.
- A load replaces the set for that (`tenant`, `key_id`).
- The check applies at HIGH 2 evaluation only: an `auth.attempt` whose (`tenant`, `password.key_id`,
  `password.hmac_sha256`) is in the set is left out of the HIGH 2 fingerprint store, so common passwords never raise
  `deception_credential_reuse`. Suppressed events are counted per tenant.
- HIGH 1, severity, storage and alerts are unchanged: the event is still ingested, mapped, stored and counted by
  HIGH 1 as usual (spraying common passwords is still spraying).

### Fingerprint rule (`medium`)

Agreed with #22 phase 1 (`fingerprint_rules` in `schemas/siem-mapping.v1.json`, `siem_mapping::FINGERPRINT_RULES`):

| Rule | Groups by | Fires on | Window | Severity |
| --- | --- | --- | --- | --- |
| `deception_ssh_hassh_campaign` | (`tenant`, `data.hassh`) | the same `hassh` from 10 or more distinct source prefixes (IPv4 `/32`, IPv6 `/64`) | 86400 s (24 h) (sliding) | at most `medium` |

- Verified `production` events only, per tenant, never across tenants.
- One alert per (`tenant`, `hassh`) per 24 h.
- Never `critical`, kept out of the `critical` escalation feed, and never an input to a `high` rule.
- The SIEM tracks at most 4,096 `hassh` values per tenant; overflow is counted, never evicted.

### Escalation to `critical`

- **Coordinated attack (`multi_device_campaign`, `critical`):** 2 or more distinct enrolled sensors (`sensor_id`s, equivalently bound `device_id`s) of the same tenant, each contributing a verified `high`, within 300 s
  (the SIEM's campaign window). The rule and its cooldown are per tenant; the correlation-feed deduplication
  applies, so one session counts once. A decoy plus a real host of the same tenant counts as two devices.
  HIGH-A and HIGH-B `command.attempt` highs are kept out of this feed.
  The `ssh.handshake` fingerprint rule never feeds it either.
- Single events (at most `medium`) never feed the escalation directly.

### Other rules

- **Existing agent rules.** `source` is `chimera`, so decoy events do not match rules written for agent telemetry
  (`session`/`login_failed`, `traffic`/`brute_force` and so on), nor the alert-engine thresholds on agent
  `SecurityEvent` categories. That is intended: a decoy touch is already a low-false-positive signal and should not
  be counted as a failed logon on a real host. The campaign rule matches any source at `high`, as intended.
- **Sigma** runs on agent telemetry only until it filters on `logsource`; any Sigma hit on a Chimera event is capped
  at `high`.
- **Response actions.** Incidents raised from decoy events do not trigger automated response actions (quarantine or
  IP blocking) unless the operator opts in.
- `deception_probe_then_credential` (`medium`, single device, as agreed in the SIEM review of #12):
  `deception.session.start` followed by `deception.auth.credential` from the same source within 600 s. It is in
  `schemas/siem-mapping.v1.json` (`correlation.suggested_rules`) and `chimera_event::siem_mapping::SUGGESTED_RULES`.
- Per-event alerting: one alert per (`tenant`, `sensor.sensor_id`, source, `category`) per hour, with a count, at the
  event's own severity (at most `medium`).

## Deduplication keys

`tenant` is in every key (`correlation.dedup_keys` in the table, `siem_mapping::DEDUP_KEYS` in code).

| Purpose | Key | Notes |
| --- | --- | --- |
| Record storage | (`tenant`, `event_id`) | Agreed on #8; resends after a reconnect are expected. `event_id` is globally unique; the tenant keeps stores apart |
| Correlation feed | (`tenant`, `sensor.sensor_id`, `session_id`, `category`) | For the escalation and rules other than the repeat rules: one `CorrEvent` per session and category, so one brute-force session counts once. HIGH 1 counts `event_id`s before this collapse |
| Alerts | (`tenant`, `sensor.sensor_id`, `indicator`, `category`) per hour | One alert with a count instead of one per attempt |
| Password grouping | (`tenant`, `password.key_id`, `password.hmac_sha256`) | Equal hashes mean equal passwords only under the same `key_id` and tenant; never compare across key ids or tenants |
| Payload grouping | (`tenant`, `raw_input.key_id`, `raw_input.hmac_sha256`) | The same rule |

## Fields the SIEM may index

`schema`, `event_id`, `ts`, `tenant`, `sensor.sensor_id`, `sensor.deployment_id`, `sensor.environment`,
`sensor.decoy`, `sensor.profile`, `sensor.software`, `session_id`, `seq`, `src`, `dst`, `kind`, every `reason`,
the counters (`suppressed`, `events_dropped`, `events_dropped_oversized`, `duration_ms`, `bytes_in`, `bytes_out`, `auth_attempts`,
`captured_bytes`, `total_bytes`, `requests`), `auth.attempt` `attempt`, `method`, `username.text`,
`password.mode`, `password.length`, `password.hmac_sha256`, `password.key_id`, `raw_input.hmac_sha256` and
`raw_input.key_id`, `telnet.options`, `http.request` `method`, `target`, `version`, `status` and header **names**,
`body.declared_length`, `command.attempt` `context`, `command`, `truncated` and `urls_truncated`,
`ssh.handshake` `stage`, `hassh`, `hassh_algorithms`, `server_host_key_algorithms` and the truncation flags,
`session.end` `ssh.kexinit_bytes`, `ssh.publickey_offers` and `ssh.publickey_sha256` (rev 2), and `sig.key_id` with the SIEM's signature state. `command.attempt` `line` may be stored and searched
by analysts (always escaped) but is not placed in `detail` or in log lines. `urls` may be stored
after stripping and shown only as defanged text, never as links, and are not placed in `detail`.

- `sensor.display_name` is a display label only: it may be shown (escaped) but never indexed for matching,
  correlation or authorisation (#75).
- Every captured field (`CapturedText`, header names, `target`) is untrusted attacker input: escape it on display
  and never evaluate or interpolate it (EVENT_SCHEMA.md).
- Source addresses and usernames are personal data: index them under the SIEM's retention policy. Users sometimes
  type a password at the username prompt, so `username.text` is shown escaped and never used in a fingerprint.

## Fields the SIEM must drop

At the parse boundary, after the signature is verified and before anything is stored, indexed, logged, correlated or
placed in `detail` (`drop_at_ingest` in the table, `siem_mapping::DROP_AT_INGEST` in code). SIEM log lines for
Chimera events carry only identifiers and counters, never captured fields.

- `password.value` (`plain` mode). Owner decision: stripped, and the attempt still alerts.
- `password.sha256` (deprecated unkeyed hash; reversible for common passwords).
- `raw_input.b64` and `raw_input.sha256` (non-empty only in `plain` mode, and they contain the passwords).
- `http.request` `target`: the SIEM re-applies the sensor's query-string redaction (secret and password parameter
  values) for `plain`-mode sensors, because `target` reaches `detail` and the index.
- `http.request` `body.b64` and `body.sha256`, always: only `body.declared_length` is kept. (Sensors no longer store
  bodies.)
- `http.request` header values of `Authorization`, `Proxy-Authorization` and `Cookie`, always. Header names stay
  indexable.
- `username.raw_b64` and other `raw_b64` members may be stored but not indexed.
- `command.attempt` `urls`, and any URL found inside `line`: the SIEM re-applies the sensor's
  stripping of userinfo, query and fragment. These values never go in `detail` or in log lines.
  The SIEM never fetches, resolves or forwards them.

`sig.value` may be stored for re-verification; it is not useful as an index.

## Example

Input (`schemas/examples/auth.attempt.json`, received in a batch from `device_id` 1988090721):

```json
{"schema":"chimera.event/1","event_id":"01a22379-f97e-70d0-aba1-66dd2431755d","ts":"2026-11-28T18:45:26.014Z","tenant":"example-tenant","sensor":{"sensor_id":"3f6c2a1e-8b4d-4e7a-9c15-2d8e6f0a7b93","display_name":"lab-sensor-01","deployment_id":"scs-lab","environment":"lab","decoy":"telnet","profile":"generic-router","software":"chimera-sensor 0.1.0"},"session_id":"01a22379-f95c-710a-8918-45bbf10579c0","seq":1,"src":{"ip":"203.0.113.7","port":51234},"dst":{"ip":"198.51.100.2","port":2323},"kind":"auth.attempt","data":{"attempt":1,"method":"telnet_login","username":{"text":"root"},"password":{"mode":"hmac_sha256","length":6,"hmac_sha256":"c0889fd7c7c286a97552680057dfb9be6d7c48bcd14f083b5cce4a1200c20f7a","key_id":"scs-lab-2026-11"},"success":false},"sig":{"alg":"ed25519","key_id":"test-only-k1","value":"NdCxz1_cFLOMi1xD7XGvdn4EJRQ9S8-ZyUKwX8w84jVlHgNokc3uEDT6OYttsC4CPcX5H3FOB2NjZbTN9Iy_Cg"}}
```

Resulting `CorrEvent`:

```json
{
  "category": "deception.auth.credential",
  "detail": "{\"decoy\":\"telnet\",\"dst_port\":2323,\"event_id\":\"01a22379-f97e-70d0-aba1-66dd2431755d\",\"kind\":\"auth.attempt\",\"method\":\"telnet_login\",\"password_hmac_sha256\":\"c0889fd7c7c286a97552680057dfb9be6d7c48bcd14f083b5cce4a1200c20f7a\",\"password_key_id\":\"scs-lab-2026-11\",\"password_length\":6,\"password_mode\":\"hmac_sha256\",\"profile\":\"generic-router\",\"sensor_id\":\"3f6c2a1e-8b4d-4e7a-9c15-2d8e6f0a7b93\",\"session_id\":\"01a22379-f95c-710a-8918-45bbf10579c0\",\"src_port\":51234,\"tenant\":\"scs\"}",
  "device_id": 1988090721,
  "indicator": "203.0.113.7",
  "machine_ip": "198.51.100.2",
  "severity": "medium",
  "source": "chimera",
  "target_user": "root",
  "timestamp_ms": 1795891526014
}
```

This example is a `lab` event, so it is stored but not fed to correlation or alerting; the same record from a
`production` sensor, with a verified signature, would be. `schemas/siem-mapping.v1.json` has one example per kind.

## Later: OCSF

OCSF is on the SIEM's roadmap and is a natural export target. Likely classes: Authentication (3002) for
`auth.attempt`, Network Activity (4001) for `session.start`, `session.rejected` and `session.end`, and HTTP Activity
(4002) for `http.request`, with `src` and `dst` as endpoints. Not specified here.

## Agreed in the SIEM review (#12)

The [SIEM review](https://github.com/FluffyHorizon1/chimera/issues/12#issuecomment-7263210154) accepted the
categories, the `CorrEvent` field mapping, `source = "chimera"`, the deduplication keys (with `tenant` added) and the
drop list (with the additions above), and confirmed:

1. A single credential submission is `medium`; a bare attempt is `medium`; everything else is `low`.
2. HIGH 1, HIGH 2 and the `critical` escalation as defined above, decided by the SIEM.
3. Every count and key is per tenant; only `production`, verified, enrolled events count.
4. The ingest order: verify before stripping.
5. The clamp for future `timestamp_ms` (the original `ts` is kept in the stored record): more than 300000 ms
   after receive time is set to the receive time; anything else is kept.
6. OCSF as a later export target.
7. The SIEM treats event counters as u32 and shows a saturated one as `>= 4294967295`.

All of it is SIEM v5.2 work, after the device/tenant binding and signature verification from #75. An optional
idea from the review, not adopted yet: a `chimera-sensor` command that computes the HMACs of a common-password list
with the deployment key, for the SIEM to use as a suppression list.
