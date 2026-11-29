# Mapping `chimera.event/1` to the SIEM's `CorrEvent` (#12)

Status: **proposed by Chimera, for the SIEM side to confirm** (SecureSeaHorseSIEM#28). The machine-readable form is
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
- **`critical` is only the SIEM's escalation** of `high` repeat-rule hits on **at least two distinct decoys**
  (`device_id`s), through the coordinated-attack correlation (approved on #12). Nothing a sensor sends maps to it.
- **`lab` events never raise production alerts.** They are stored and shown, but never fed to correlation or
  alerting.
- **Plaintext passwords are stripped at ingest, and the SIEM still alerts** on the attempt (see
  [EVENT_SCHEMA.md](EVENT_SCHEMA.md#authattempt)).

The SIEM's severity scale is fixed: exactly the lowercase strings `low`, `medium`, `high` and `critical`, ranked 1 to
4. Any other string ranks below `low` and matches no rule. In Rust this is `chimera_event::siem_mapping::Severity`.

## Ingest order

For each record of a `0x0D` batch, the SIEM:

1. parses it strictly and drops unsupported versions and unknown kinds (counted), as in EVENT_SCHEMA.md;
2. checks the enrolment binding and the signature (see [SIGNING.md](SIGNING.md) and #75); a record that fails is
   rejected, not mapped;
3. strips what must not be stored (see [Fields the SIEM must drop](#fields-the-siem-must-drop));
4. stores the record and builds its `CorrEvent` as below;
5. feeds the `CorrEvent` to correlation and alerting **only if** `sensor.environment` is `production` and the
   signature verified (`siem_mapping::feeds_correlation` covers the environment part).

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
- `session.end`: `reason`, `duration_ms`, `bytes_in`, `auth_attempts`.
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

- The condition uses `password.length`, which is present in every password mode, so the result does not depend on
  how the sensor captures passwords.
- **Command or exploit attempts** have no kind of their own yet: decoys never grant access, so there is no command
  execution to report. The SIEM may raise a single `http.request` with its own content rules (for example its Sigma
  rules), **at most to `medium`**. A future command kind would also be `medium` per event, with repeat rules for
  `high`.
- New kinds are additive (EVENT_SCHEMA.md). Until a mapping is agreed for one, the SIEM stores it and maps it as
  `deception.<kind>` at `low`.

## Correlation and rules

### Repeat rules (`high`)

Status: **proposed, to confirm with the SIEM PM.** The thresholds and windows are also in
`schemas/siem-mapping.v1.json` (`correlation.repeat_rules`) and in `chimera_event::siem_mapping::REPEAT_RULES`.
Both rules count individual `deception.auth.credential` events from `production` sensors with verified signatures,
deduplicated by `event_id` only (not by session), and raise one `high` alert per group and window.

| Rule (suggested name) | Groups by | Fires when | Window | Severity |
| --- | --- | --- | --- | --- |
| 1. `deception_credential_repeat_source` | `indicator`, aggregated to the sensor's per-source prefix (IPv4 `/32`, IPv6 `/64`, as #16) | 3 or more password-bearing `auth.attempt` events | 10 minutes (sliding) | `high` |
| 2. `deception_credential_reuse` | Credential fingerprint: `password.key_id` plus `password.hmac_sha256`, **never the value** | The same fingerprint in 2 or more distinct sessions (`session_id`), or on 2 or more distinct decoys (`device_id`, `sensor.decoy`) | 24 hours (sliding) | `high` |

- Rule 1 aggregates IPv6 indicators to `/64` so that one host with a routed prefix counts once.
- Rule 2 only applies in the default `hmac_sha256` password mode: `length_only` and `none` carry no fingerprint, and
  a `plain` value is stripped at ingest. Fingerprints only compare within one `key_id`, so a key rotation starts
  afresh.
- **Recommendation: one capture HMAC key per tenant.** Cross-decoy credential matching (rule 2 and the spray rule)
  only works between sensors that share a capture key and `key_id`. Give every sensor of a tenant the same key file
  and `key_id`, and give each tenant its own key, so hashes never compare across tenants. Rotate per tenant.
- Neither rule ever gives `critical`.

### Escalation to `critical`

- **Coordinated attack (existing `multi_device_campaign`, `critical`).** Only `high` repeat-rule hits take part,
  and per the owner decision the escalation needs hits on **at least two distinct decoys**: the rule must count
  distinct `device_id`s (at least two) rather than events. The SIEM side to confirm.
- Single events (at most `medium`) never feed the escalation directly.

### Other rules

- **Existing agent rules.** `source` is `chimera`, so decoy events do not match rules written for agent telemetry
  (`session`/`login_failed`, `traffic`/`brute_force` and so on). That is intended: a decoy touch is already a
  low-false-positive signal and should not be counted as a failed logon on a real host.
- **Suggested further rules** (names for the SIEM to adopt or change):
  - `deception_credential_spray` (`high`, cross-device): `deception.auth.credential` from the same `indicator` on
    two or more decoys within 10 minutes. This needs grouping by `indicator`, which the SIEM's rules do not offer
    today. Rule 1 above covers the single-decoy case.
  - `deception_probe_then_credential` (`medium`, single device, as agreed in the SIEM review of #12):
    `deception.session.start` followed by `deception.auth.credential` from the same `indicator` within 10 minutes.
  - Both suggested rules are also in `schemas/siem-mapping.v1.json` (`correlation.suggested_rules`) and in
    `chimera_event::siem_mapping::SUGGESTED_RULES`.
  - Per-event alerting: any `medium` production decoy event raises an alert at its own severity, subject to the
    alert deduplication below.

## Deduplication keys

| Purpose | Key | Notes |
| --- | --- | --- |
| Record storage | `event_id` | Agreed on #8; resends after a reconnect are expected |
| Correlation feed | (`sensor.sensor_id`, `session_id`, `category`) | For rules other than the repeat rules: at most one `CorrEvent` per session and category reaches them, so one brute-force session counts once. The repeat rules count events (deduplicated by `event_id` only), and `critical` needs at least two distinct decoys whatever the count |
| Alerts | (`tenant`, `sensor.sensor_id`, `indicator`, `category`) per hour | One alert with a count instead of one per attempt |
| Password grouping | (`password.key_id`, `password.hmac_sha256`) | Equal hashes mean equal passwords only under the same `key_id`; never compare across key ids |
| Payload grouping | (`raw_input.key_id`, `raw_input.hmac_sha256`) | The same rule |

## Fields the SIEM may index

`schema`, `event_id`, `ts`, `tenant`, `sensor.sensor_id`, `sensor.deployment_id`, `sensor.environment`,
`sensor.decoy`, `sensor.profile`, `sensor.software`, `session_id`, `seq`, `src`, `dst`, `kind`, every `reason`,
the counters (`suppressed`, `events_dropped`, `duration_ms`, `bytes_in`, `bytes_out`, `auth_attempts`,
`captured_bytes`, `total_bytes`, `requests`), `auth.attempt` `attempt`, `method`, `username.text`,
`password.mode`, `password.length`, `password.hmac_sha256`, `password.key_id`, `raw_input.hmac_sha256` and
`raw_input.key_id`, `telnet.options`, `http.request` `method`, `target`, `version`, `status` and header **names**,
`body.declared_length`, and `sig.key_id` with the SIEM's signature state.

- `sensor.display_name` is a display label only: it may be shown (escaped) but never indexed for matching,
  correlation or authorisation (#75).
- Every captured field (`CapturedText`, header names, `target`) is untrusted attacker input: escape it on display
  and never evaluate or interpolate it (EVENT_SCHEMA.md).
- Source addresses and usernames are personal data: index them under the SIEM's retention policy.

## Fields the SIEM must drop

At the ingest boundary, before anything is stored or indexed:

- `password.value` (`plain` mode). Owner decision: stripped, and the attempt still alerts.
- `password.sha256` (deprecated unkeyed hash; reversible for common passwords).
- `raw_input.b64` and `raw_input.sha256` (non-empty only in `plain` mode, and they contain the passwords).
- In `http.request`: the values of `Authorization` and `Proxy-Authorization` headers, and the body (`body.b64`,
  `body.sha256`) when the body carries, or may carry, a password. That is the sensor's own redaction rule for
  non-`plain` modes, applied again at ingest so that `plain`-mode sensors get the same treatment.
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

## For the SIEM side to confirm or implement

1. The category names, the severities per kind (a single event at most `medium`) and the `CorrEvent` field mapping
   above.
2. `multi_device_campaign` counts distinct `device_id`s (at least two) for the decoy escalation.
3. Lab and unverified events are kept out of correlation and alerting.
4. The correlation-feed and alert deduplication keys.
5. The ingest stripping rules, including the HTTP header and body rule for `plain`-mode sensors.
6. The clamp for future `timestamp_ms`.
7. Whether to adopt the suggested rules, and grouping by `indicator` for the credential-spray rule.
8. The two repeat rules (`high`) as specified: the thresholds and windows, `indicator` aggregation to `/32` and
   `/64`, grouping by the credential fingerprint (`key_id` plus `hmac_sha256`, never the value), and counting
   events rather than sessions for them.
9. That `critical` comes only from escalating `high` repeat-rule hits on at least two distinct `device_id`s.
