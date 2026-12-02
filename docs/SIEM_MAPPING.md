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

For each record of a `0x0D` batch, the SIEM:

1. parses it strictly and drops unsupported versions and unknown kinds (counted), as in EVENT_SCHEMA.md.
   Unknown keys fail SIEM v5.2 strict parse, except for provisional fields whitelisted by field revision, as
   agreed for #120 (`events_dropped_oversized`, field rev 1);
2. verifies the signature and the enrolment binding **on the received bytes** (see [SIGNING.md](SIGNING.md) and
   #75); a record that fails is rejected, not mapped. Verification comes before stripping because the signature
   covers the unstripped record; for a stripped record the SIEM stores the verification result;
3. strips what must not be stored (see [Fields the SIEM must drop](#fields-the-siem-must-drop));
4. stores the record;
5. builds its `CorrEvent` as below;
6. deduplicates ([Deduplication keys](#deduplication-keys));
7. feeds the `CorrEvent` to correlation and alerting **only if** `sensor.environment` is `production` and the
   signature verified against an enrolled key (`siem_mapping::feeds_correlation` covers the environment part).

## `CorrEvent` fields

| `CorrEvent` field | Value |
| --- | --- |
| `device_id` | The `device_id` of the `0x0D` batch (bound to the connection; derived from `sensor.sensor_id`) |
| `timestamp_ms` | `ts` as milliseconds since the Unix epoch, UTC. `ts` is the sensor's clock: the SIEM should clamp a value in the future (beyond its clock-skew allowance) to its receive time. |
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
- `session.end`: `reason`, `duration_ms`, `bytes_in`, `auth_attempts`, and `events_dropped_oversized` when it is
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
- `command.attempt` (**agreed, field rev 1**; #103): `context`, `command` (the number) and `url_count`. **Never
  the line or the URLs**, which are attacker text and stay in the stored event.
- `http.request`: `method`, `target` and `status`. `target` is the path only (at most 256 bytes): user
  information, query, fragment and path parameters are removed, so no parameter value reaches correlation. Never
  header values or the body (which sensors no longer store).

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
| `command.attempt` | | `deception.command.attempt` | `medium` | A shell-like command line sent to a decoy (#103, agreed, field rev 1); `high` only through HIGH-A / HIGH-B; off by default on sensors |

- The condition uses `password.length`, which is present in every password mode, so the result does not depend on
  how the sensor captures passwords.
- **Command attempts** have their own kind, `command.attempt` (#103, agreed, field rev 1, below). Exploit attempts over HTTP have
  none: the SIEM may raise a single `http.request` with its own content rules (for example its Sigma rules), **at
  most to `medium`**.
- New kinds are additive (EVENT_SCHEMA.md). Until a mapping is agreed for one, the SIEM stores it and maps it as
  `deception.<kind>` at `low`.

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

Unknown keys in any event fail SIEM v5.2 strict parse, except for provisional fields that have been whitelisted
by field revision, as agreed for #120 (`events_dropped_oversized`, field rev 1). The JSON Schema and the typed
Chimera reader still ignore unknown members; that tolerance does not apply to the SIEM's strict parser.

### `command.attempt`

The SIEM has agreed this kind (#103), **field rev 1** (`COMMAND_ATTEMPT_FIELD_REV` in `chimera-event`, `field_rev`
in `schemas/siem-mapping.v1.json`). Fields and strict types are in
[EVENT_SCHEMA.md](EVENT_SCHEMA.md#commandattempt-103-agreed-field-rev-1). Sensors emit it only when
`telnet.command_events = true` (off by default).

- `category` `deception.command.attempt`, **`medium`** per event. `target_user` is empty and `indicator` is
  `src.ip`.
- SIEM v5.2 strict parse rejects an unknown kind or revision (`unknown_kind` / `unknown_rev`) and anything over a
  rev 1 limit: `context` outside the closed set (`telnet_login`), `command` outside 1 to 2^32−1, a `line` over 1024
  bytes after JSON unescaping, a `truncated` or `urls_truncated` that is not `true`, an empty `urls` or one with more
  than 8 entries, and any entry over 256 bytes, not absolute, with a scheme outside `http`, `https`, `ftp`, `tftp`, or
  with user information, query or fragment.
- The sensor strips user information, query and fragment from every URL inside `line` before recording it; the
  SIEM strips them again.
- `line` and `urls` may be stored and searched. URLs are shown **defanged** and are **never fetched, resolved or
  followed**, by the SIEM or by any enrichment (ADR 0005).
- `high` only through the repeat rules **HIGH-A** and **HIGH-B** ([Correlation and rules](#correlation-and-rules)).
  **Never `critical`**: command `high`s are kept out of the critical escalation feed.

## Correlation and rules

### What every rule counts

- **Inputs:** only `production` events that verified against an enrolled key, after deduplication on `event_id`, so
  resends never inflate a count. Lab, unsigned, `unknown_key`, `retired_key` and failed events never feed any rule,
  alert, response action or fingerprint store.
- **Scope:** per `tenant`, always.
- **Windows:** sliding, evaluated on each event. Event time is `ts` clamped to the SIEM's receipt time. An event that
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
| HIGH-A: `deception_command_multi_sensor` (#103) | (`tenant`, source), source aggregated to IPv4 `/32` or IPv6 `/64` | `deception.command.attempt` from the same source on 2 or more distinct enrolled sensors | 3600 s (sliding) | `high`, never fed to the escalation |
| HIGH-B: `deception_command_url_reuse` (#103) | (`tenant`, normalised URL from `data.urls`); the URL is never fetched or resolved | the same URL from 3 or more distinct source prefixes (`/32` or `/64`) | 86400 s (24 h) (sliding) | `high`, never fed to the escalation |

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
- HIGH-A and HIGH-B (agreed with `command.attempt` field rev 1, #103) are fed back as `deception.command.repeated`
  and `deception.command.url_reuse`. Their `high`s are **kept out of the critical escalation feed**
  (`feeds_critical: false` in the table).
- No repeat rule ever gives `critical`.

### Escalation to `critical`

- **Coordinated attack (`multi_device_campaign`, `critical`):** 2 or more distinct enrolled sensors (`sensor_id`s, equivalently bound `device_id`s) of the same tenant, each contributing a verified `high` from HIGH 1 or HIGH 2 (never HIGH-A or HIGH-B), within 300 s
  (the SIEM's campaign window). The rule and its cooldown are per tenant; the correlation-feed deduplication
  applies, so one session counts once. A decoy plus a real host of the same tenant counts as two devices.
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
`body.declared_length`, and `sig.key_id` with the SIEM's signature state.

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

`sig.value` may be stored for re-verification; it is not useful as an index.

## Example

Input (`schemas/examples/auth.attempt.json`, received in a batch from `device_id` 1988090721):

```json
{"schema":"chimera.event/1","event_id":"01a22379-f97e-70d0-aba1-66dd2431755d","ts":"2026-11-28T18:45:26.014Z","tenant":"scs","sensor":{"sensor_id":"3f6c2a1e-8b4d-4e7a-9c15-2d8e6f0a7b93","display_name":"lab-sensor-01","deployment_id":"scs-lab","environment":"lab","decoy":"telnet","profile":"generic-router","software":"chimera-sensor 0.1.0"},"session_id":"01a22379-f95c-710a-8918-45bbf10579c0","seq":1,"src":{"ip":"203.0.113.7","port":51234},"dst":{"ip":"198.51.100.2","port":2323},"kind":"auth.attempt","data":{"attempt":1,"method":"telnet_login","username":{"text":"root"},"password":{"mode":"hmac_sha256","length":6,"hmac_sha256":"c0889fd7c7c286a97552680057dfb9be6d7c48bcd14f083b5cce4a1200c20f7a","key_id":"scs-lab-2026-11"},"success":false},"sig":{"alg":"ed25519","key_id":"test-only-k1","value":"NdCxz1_cFLOMi1xD7XGvdn4EJRQ9S8-ZyUKwX8w84jVlHgNokc3uEDT6OYttsC4CPcX5H3FOB2NjZbTN9Iy_Cg"}}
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
5. The clamp for future `timestamp_ms` (the original `ts` is kept in the stored record).
6. OCSF as a later export target.

All of it is SIEM v5.2 work, after the device/tenant binding and signature verification from #75. An optional
idea from the review, not adopted yet: a `chimera-sensor` command that computes the HMACs of a common-password list
with the deployment key, for the SIEM to use as a suppression list.
