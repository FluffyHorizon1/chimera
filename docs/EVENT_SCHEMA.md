# Chimera event schema — `chimera.event/1`

> **PROVISIONAL.** Every field, kind and value in this document is provisional until the format is agreed with the
> SecureSeaHorse SIEM side ([FluffyHorizon1/SecureSeaHorseSIEM#28](https://github.com/FluffyHorizon1/SecureSeaHorseSIEM/issues/28),
> tracked here in #8). Until that agreement, fields may still be renamed or removed without a version bump;
> afterwards the compatibility rules below apply strictly.

The source of truth is `crates/chimera-event/src/lib.rs`. This document must stay in step with it. The version string
is the public constant `chimera_event::SCHEMA_VERSION` (`"chimera.event/1"`).

## Machine-readable schema

- `schemas/chimera.event.v1.schema.json` is a JSON Schema (draft 2020-12) generated from the Rust types
  (`chimera_event::json_schema()`). A test fails when the committed file is stale; regenerate it with
  `CHIMERA_BLESS_SCHEMA=1 cargo test -p chimera-event --test json_schema` and review the diff.
- `schemas/examples/<kind>.json` holds one example per kind, with synthetic values and documentation address ranges
  only (RFC 5737, RFC 3849). Tests check that there is exactly one per kind, that each validates against the schema,
  parses with `Event::from_json`, stays under the size limit and re-serialises to the same JSON. Events built by the
  crate's tests and the golden fixture are validated too. All of this runs in CI as part of `cargo test`.
- The schema validates records produced by this version. It allows unknown fields (see Forward compatibility) but
  not unknown kinds or enumerated values, and it does not accept the legacy password mode `omit`, which only the
  typed reader still accepts.

## Encoding

- JSON Lines: one UTF-8 JSON object per line, `\n`-terminated. Control characters in captured text are JSON-escaped,
  so a line never contains a raw newline or terminal escape.
- Keys are `snake_case`. Optional fields are **omitted** when empty, never serialised as `null`.
- Timestamps are RFC 3339 in UTC with a `Z` suffix. Producers write millisecond precision
  (`2026-11-28T18:45:26.014Z`); readers accept any fractional precision.
- Proposed size limit: one serialised event (one line, without the newline) is at most 64 KiB
  (`chimera_event::MAX_EVENT_BYTES`). **Not yet enforced by the sensor**; see the TODOs below.
- The sensor spool writes one file per UTC day: `events-YYYY-MM-DD.jsonl`.

## Transport to the SIEM

The SIEM has reserved agent-protocol message type **`0x0D` (`MSG_DECEPTION`)** for `chimera.event/1`
(`0x0C` is its `MSG_LOG_BATCH`); see SecureSeaHorseSIEM#28. It is accepted only on HMAC-verified protocol v2 sessions
over the existing mutual-TLS agent port; servers without a handler log a warning and skip it. The value is exported
as `chimera_event::MSG_DECEPTION`. Only the shipper sends it, reading the sensor's local spool; decoys never hold
SIEM credentials. Framing, batching, size caps (64 KiB per event, 256 KiB and 32 records per batch) and delivery
rules are in [SHIPPING.md](SHIPPING.md). The shipper forwards records as written, except that the legacy password
mode `omit` is sent as `none` (the SIEM rejects `omit`).

## Compatibility

- Adding an optional field, a new `kind`, or a new value of an enumerated string (such as `reason`) keeps
  `chimera.event/1`.
- Removing or renaming a field, changing a type, or changing a field's meaning bumps the version to
  `chimera.event/2`.
- Consumers must reject records whose `schema` they do not recognise: `Event::from_json` returns
  `ParseError::UnsupportedSchema`, and checks the version before the shape of the body.
- Consumers must **skip** (and should count) a `chimera.event/1` record whose `kind` they do not know, rather than
  treating it as corrupt or failing a batch: `Event::from_json` returns `ParseError::UnknownKind` for it.
- A record of a known kind with a missing field, a malformed value or an enumerated value the reader does not know
  is `ParseError::Invalid`. A consumer may skip such a record too, but must not ingest it partially.

Tests cover each rule (`crates/chimera-event/tests/`).

### Forward compatibility

Readers are tolerant of unknown fields: an unrecognised field is ignored, not rejected, so a producer that adds an
optional field does not break older consumers of `chimera.event/1`. (`deny_unknown_fields` is deliberately not used;
it is also incompatible with the flattened `kind`/`data` body.) The JSON Schema allows unknown fields for the same
reason.

### Severity and the SIEM

`chimera.event/1` carries no severity field. Severity is assigned on the SIEM side when an event is mapped to the
SIEM's correlation event (#12). `environment` drives it: `lab` events must not raise production alerts.

Neither the sensor nor the shipper assigns or implies a severity. When the SIEM maps decoy events, a single sensor's
event is at most `high` (credential submission and command execution are `high`), never `critical`: `critical` is
reserved for the SIEM's own escalation of activity across several decoys or devices.

### Golden fixture

`crates/chimera-event/tests/fixtures/auth_attempt.v1.json` is the example at the end of this document. Tests require
it to parse, to validate against the JSON Schema and to re-serialise byte for byte, so any change to the wire format
shows up as a test failure.

## Envelope (every event)

| Field | Type | Meaning |
| --- | --- | --- |
| `schema` | string | `"chimera.event/1"` |
| `event_id` | UUID string | UUIDv7, unique and time-ordered; consumers deduplicate on it |
| `ts` | RFC 3339 string, UTC (`Z`), milliseconds | When the sensor observed the event |
| `sensor.sensor_id` | string, 1–128 of `[A-Za-z0-9._:-]` | Stable sensor identifier. Approved model (#13): a random UUID generated on first run and persisted; the SIEM maps its `device_id` to it at enrolment, never to hostname or IP address. Until #13 lands, sensors send an operator-assigned identifier. |
| `sensor.display_name` | string, 1–128, optional | Operator-set display name (#13). Display only, never a key. Not emitted until #13 lands. |
| `sensor.deployment_id` | string, 1–128 of `[A-Za-z0-9._:-]` | Client or deployment identifier |
| `sensor.environment` | `"lab"` \| `"production"` | Only `production` events are eligible as training data; `lab` events must not raise production alerts |
| `sensor.decoy` | string | Decoy type: `"telnet"` or `"http"`; new values are additive |
| `sensor.profile` | string | Persona the decoy presented, for example `"generic-router"` |
| `sensor.software` | string | Producer and version, for example `"chimera-sensor 0.1.0"` |
| `session_id` | UUID string | UUIDv7 shared by all events of one connection |
| `seq` | integer ≥ 0 | Order of the event within its session |
| `src.ip`, `src.port` | string, integer | Remote peer (IPv4-mapped IPv6 is reported as IPv4). **Personal data.** |
| `dst.ip`, `dst.port` | string, integer | Decoy's local address |
| `kind` | string | One of the kinds below |
| `data` | object | Kind-specific body |

## Kinds

### `session.start`

`data`: `{ "transport": "tcp" }`

### `session.rejected`

The connection was closed immediately, with nothing sent, because a limit was reached. It has its own `session_id`
and `seq` 0, and no other events.

`data`: `{ "reason": "global_limit" | "per_source_limit", "suppressed"?: integer }`

While a source keeps being rejected, the sensor reports at most one `session.rejected` per source per minute.
`suppressed` counts the rejections of that source that were not reported individually since its previous event, and
is omitted when 0.

### `auth.attempt`

| Field | Type | Meaning |
| --- | --- | --- |
| `attempt` | integer ≥ 1 | Attempt number within the session |
| `method` | string | `"telnet_login"`, `"http_form"` (form or query fields) or `"http_basic"` (`Authorization: Basic`) |
| `username` | CapturedText | As typed |
| `password.mode` | `"hmac_sha256"` \| `"none"` \| `"plain"` \| `"sha256"` | Set by sensor configuration; see below |
| `password.length` | integer | Bytes received, before truncation |
| `password.hmac_sha256` | lowercase hex (64) | Only when `mode` is `hmac_sha256`: HMAC-SHA256 of the bytes kept, keyed with the per-deployment key |
| `password.key_id` | string, 1–128 of `[A-Za-z0-9._:-]` | Only when `mode` is `hmac_sha256`: identifies the key (an operator label, never key material). Changes on rotation; equal hashes mean equal passwords only under the same `key_id`. |
| `password.value` | CapturedText | Only when `mode` is `plain` |
| `password.sha256` | lowercase hex (64) | Only when `mode` is `sha256` (deprecated): unkeyed hash of the bytes kept |
| `success` | bool | Always `false`. Decoys never grant access. |

**Password modes.** The approved model (#24) is:

- `hmac_sha256` (approved default): keyed hash plus length, so repeated passwords can be grouped without storing
  them. The sensor cannot produce it yet; key management and the capture itself are implemented in #24, and until
  then the sensor's configuration rejects it.
- `none`: length only. Earlier builds wrote `omit`; the typed reader still accepts `omit` and re-serialises it as
  `none`.
- `plain`: the password as CapturedText. Explicit operator opt-in only, with a startup warning (#24). Today it is
  still the sensor's default.
- `sha256` (deprecated): unkeyed SHA-256. Kept so existing records remain readable; new deployments should not
  produce it.

The JSON Schema enforces which of `value`, `hmac_sha256`, `key_id` and `sha256` may appear for each mode. On the
SIEM side the proposal is to accept hash and length only, and to reject or strip any plaintext password at the
ingest boundary (SecureSeaHorseSIEM#28).

**CapturedText**: `{ "text": string, "raw_b64"?: string, "truncated"?: true }`

- `text` is the input decoded as UTF-8, with invalid sequences replaced by U+FFFD.
- `raw_b64` is present only when the input was not valid UTF-8. It holds the exact bytes, base64-encoded (standard
  alphabet, padded).
- `truncated` is present only when the input exceeded the line limit.

### `session.end`

| Field | Type | Meaning |
| --- | --- | --- |
| `reason` | string | `client_closed` (the client closed, or asked to), `idle_timeout`, `session_timeout`, `max_attempts`, `byte_limit`, `sensor_shutdown`, `io_error`, `protocol_error` (not parseable as the decoy's protocol, or using framing the decoy does not support, such as chunked HTTP bodies) or `max_requests` |
| `duration_ms` | integer | Session length |
| `bytes_in`, `bytes_out` | integer | Bytes received and sent |
| `auth_attempts` | integer | Attempts recorded in the session |
| `raw_input.b64` | string | Base64 of the first `captured_bytes` bytes received, Telnet framing included. Empty (`captured_bytes` 0) when the password mode is not `plain`, because raw input contains the passwords. |
| `raw_input.captured_bytes` | integer | Bytes captured |
| `raw_input.total_bytes` | integer | Bytes received in total |
| `raw_input.sha256` | hex string | SHA-256 over all `total_bytes` bytes, for grouping identical payloads |
| `telnet.options` | array of `{command, option}` | Negotiations the client sent, in order. `command` is one of `will`, `wont`, `do`, `dont` or `sb`; `option` is the code (0–255). At most 64 entries. |
| `telnet.options_truncated` | `true`, optional | The client sent more than 64 negotiations |
| `http.requests` | integer | HTTP sessions only: complete requests answered |

### `http.request`

One request received by the HTTP decoy, emitted before any `auth.attempt` it carried.

| Field | Type | Meaning |
| --- | --- | --- |
| `request` | integer ≥ 1 | Request number within the session (keep-alive) |
| `method`, `version` | CapturedText | As sent, for example `GET` and `HTTP/1.1` |
| `target` | CapturedText | Request target as sent: path and query, not decoded. Absolute-form (`http://…`) and `CONNECT` authority-form targets are recorded but never proxied. |
| `headers` | array of `{name, value, redacted?}` | Up to the configured limit (64 by default), in order, name case preserved. Both fields are CapturedText. |
| `headers_truncated` | `true`, optional | More headers were sent than recorded |
| `body.declared_length` | integer, optional | The `Content-Length` the client sent |
| `body.b64`, `body.captured_bytes`, `body.sha256` | string, integer, hex | The captured prefix of the body (8 KiB by default) and its hash |
| `body.truncated` | `true`, optional | The body was longer than captured; the connection was then closed |
| `body.redacted` | `true`, optional | See below |
| `status` | integer | Status the decoy answered with (200, 400, 401, 404, 405 or 431) |

**Redaction when the password mode is not `plain`:**

- `Authorization` and `Proxy-Authorization` header values are withheld: `value.text` is empty and `redacted` is `true`.
- A body that carried a password field is withheld: `b64` and `sha256` are empty, `captured_bytes` is 0, and
  `redacted` is `true`.
- Password values in the query string are replaced with `REDACTED` in `target`.
- `session.end` keeps no raw input bytes.

**Handling captured HTTP data:** captured requests routinely contain exploit payloads aimed at web applications and
log pipelines, such as script tags, template expressions, JNDI lookups and SQL. Any tool that displays or processes
these events must treat every captured field as untrusted text. It must escape the fields on display and never
evaluate or interpolate them.

## Reconciliation with the SIEM-side draft field specification

A draft field specification for `chimera.event/1` was proposed from the SIEM side on 29 Nov 2026. It was reconciled
with this schema using these priorities: owner-approved decisions first (#13 sensor identity, #24 credential
capture), then the SIEM transport (SecureSeaHorseSIEM#28), then wire compatibility with existing producers.

| Draft proposal | Decision | Why |
| --- | --- | --- |
| `schema`, `event_id` (UUIDv7), JSON Lines, `snake_case`, unknown keys ignored, breaking change → `/2` | Already the case; kept | Same rules |
| `ts` RFC 3339 UTC with milliseconds | Adopted: producers write milliseconds with `Z`; readers accept any precision | Compatible with existing records |
| Max 64 KiB per event | Adopted as a proposed limit (`MAX_EVENT_BYTES`), not yet enforced | Enforcement is sensor work (#16) |
| `sensor.id` (operator string such as `chm-lab-01`) | `sensor.sensor_id` kept, defined as the persisted random UUID; `sensor.display_name` added | Owner decision #13 overrides the draft |
| `sensor.deployment` (`lab` / `internet` / `client_internal`) and `tenant_id` | Not adopted; `sensor.environment` (`lab` / `production`) and `sensor.deployment_id` kept | The SIEM proposal already keys on `environment`; a finer split is an open question (#12, #49) |
| `sensor.version` | Covered by `sensor.software` | Avoids renaming an existing field |
| `decoy` object (`kind`, `profile`, `name`) | Covered by `sensor.decoy` and `sensor.profile`; no advertised-hostname field yet | Avoids moving existing fields; the hostname is part of decoy profiles (#23) |
| `session` object (`id`, `seq`, `started`, totals) | Covered by `session_id`, `seq`, the `session.start` event and the `session.end` totals | Avoids moving existing fields |
| `src.transport`, `client_fingerprint` | Covered by `session.start.transport`, the Telnet fingerprint in `session.end` and HTTP headers in `http.request` | Existing fields |
| `asn`, `as_org`, `country` | Not part of the sensor schema | Enrichment happens at ingest, not on the sensor (#12) |
| `phase` / `action` / `outcome` | Not adopted; `kind` kept (`outcome` is carried by `auth.attempt.success` and `http.request.status`) | The SIEM mapping already uses `deception.<kind>` (SecureSeaHorseSIEM#28) |
| `data` keyed by decoy type | Not adopted; `data` stays keyed by `kind` | Existing producers; one body type per kind is easier to validate |
| Password as salted HMAC-SHA256 plus length and a salt id | Adopted as `mode: "hmac_sha256"` with `hmac_sha256`, `length` and `key_id`; `none` and opt-in `plain` kept | Owner decision #24; capture implementation is #24 |
| `password_class` | Not adopted yet | Would need to be computed on the sensor before hashing; decide in #24 |
| `redaction` object | Not adopted; per-field `truncated` / `redacted` flags and the password mode are kept | Existing producers; the key id now travels with the hash |
| Spool file `chimera-YYYYMMDD-HH.jsonl` and syslog/CEF transport | Not adopted | Spool layout is the sensor's; transport is `0x0D` over the agent protocol (SecureSeaHorseSIEM#28, #14) |
| `sig` (signed events), `artifacts`, `attack`, `labels` | Deferred | See the TODOs below |
| JSON Schema export via `schemars` | Adopted (`schemas/chimera.event.v1.schema.json`) | Machine-checkable contract (#10) |
| `time` crate instead of `chrono` | Deferred | Tracked in #51 |

## TODO (out of scope for this version of the document)

- **Signed events.** The draft proposes an Ed25519 signature over the canonical JSON (RFC 8785) of each event.
  Today integrity in transit comes from mutual TLS and the per-packet HMAC of the agent protocol. Whether records
  are also signed at rest, and with which key handling, belongs with the shipper (#14) and the threat model (#36);
  it needs its own issue before any field is added.
- **Artifacts.** Download URLs and uploaded payload metadata only become relevant once a decoy accepts commands or
  uploads (for example the SSH decoy, #22). Decoys must never fetch attacker-supplied URLs. Needs its own issue.
- **ATT&CK tagging.** Whether the sensor or the SIEM tags techniques is part of the mapping in #12.
- **Training labels** (`malicious`, `synthetic`, scanner allowlists, reviewer). `environment` already separates lab
  traffic from production; analyst labels belong downstream of the sensor. Pseudonymising usernames for training is
  part of the data-protection work (#39).
- **Sensor identity and display name** in sensor output: #13. **Keyed credential capture**: #24.
- **Event size limit enforcement** and per-source budgets: #16. **End-to-end validation of the sensor's own output
  against the JSON Schema**: #31.
- **SIEM sign-off.** The provisional markers stay until the SIEM side records its agreement in #8 (ingest contract:
  #10).

## Example

An `auth.attempt` line, with synthetic values and the RFC 5737 documentation address range. It uses the `plain`
mode (opt-in only); `schemas/examples/auth.attempt.json` shows the approved `hmac_sha256` mode.

```json
{"schema":"chimera.event/1","event_id":"01a22379-f97e-70d0-aba1-66dd2431755d","ts":"2026-11-28T18:45:26.014Z","sensor":{"sensor_id":"lab-sensor-01","deployment_id":"scs-lab","environment":"lab","decoy":"telnet","profile":"generic-router","software":"chimera-sensor 0.1.0"},"session_id":"01a22379-f95c-710a-8918-45bbf10579c0","seq":1,"src":{"ip":"203.0.113.7","port":51234},"dst":{"ip":"198.51.100.2","port":2323},"kind":"auth.attempt","data":{"attempt":1,"method":"telnet_login","username":{"text":"root"},"password":{"mode":"plain","length":6,"value":{"text":"xc3511"}},"success":false}}
```
