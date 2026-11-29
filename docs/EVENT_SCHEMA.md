# Chimera event schema — `chimera.event/1`

> **PROVISIONAL.** Every field, kind and value in this document is provisional until the format is agreed with the
> SecureSeaHorse SIEM side (see `docs/DESIGN.md` §5). Until that agreement, fields may still be renamed or removed
> without a version bump; afterwards the compatibility rules below apply strictly.

The source of truth is `crates/chimera-event/src/lib.rs`. This document must stay in step with it. The version string
is the public constant `chimera_event::SCHEMA_VERSION` (`"chimera.event/1"`).

## Encoding

- JSON Lines: one UTF-8 JSON object per line, `\n`-terminated. Control characters in captured text are JSON-escaped,
  so a line never contains a raw newline or terminal escape.
- The sensor spool writes one file per UTC day: `events-YYYY-MM-DD.jsonl`.
- Optional fields are **omitted** when empty, never serialised as `null`.

## Compatibility

- Adding an optional field, a new `kind`, or a new value of an enumerated string (such as `reason`) keeps
  `chimera.event/1`. Consumers must skip kinds they do not know. Values they do not know must be treated as opaque
  strings.
- Removing or renaming a field, changing a type, or changing a field's meaning bumps the version to
  `chimera.event/2`.
- Consumers must reject records whose `schema` they do not recognise. `Event::from_json` does this.

### Forward compatibility

Readers are tolerant of unknown fields: an unrecognised field is ignored, not rejected, so a producer that adds an
optional field does not break older consumers of `chimera.event/1`. (`deny_unknown_fields` is deliberately not used;
it is also incompatible with the flattened `kind`/`data` body.) A missing required field, a malformed value, an
unknown `kind` or an unsupported `schema` is rejected.

The typed reader `Event::from_json` only knows the kinds of its own crate version, so it returns
`ParseError::Invalid` for a newer `kind` (for example `http.request` read by a build that predates it). A consumer
that follows the rule above treats that error on a record whose `schema` is `chimera.event/1` as "skip this record",
not as a fatal error.

### Severity and the SIEM

`chimera.event/1` carries no severity field. Severity is assigned on the SIEM side when an event is mapped to the
SIEM's normalised event (`docs/DESIGN.md` §4–5); no decoy-event ingest exists in the SIEM yet, so there is no
SIEM-defined format to match.

### Golden fixture

`crates/chimera-event/tests/fixtures/auth_attempt.v1.json` is the example below. Tests require it to parse and to
re-serialise byte for byte, so any change to the wire format shows up as a test failure.

## Envelope (every event)

| Field | Type | Meaning |
| --- | --- | --- |
| `schema` | string | `"chimera.event/1"` |
| `event_id` | UUID string | UUIDv7, unique and time-ordered |
| `ts` | RFC 3339 string, UTC | When the sensor observed the event |
| `sensor.sensor_id` | string | Operator-assigned sensor identifier |
| `sensor.deployment_id` | string | Client or deployment identifier |
| `sensor.environment` | `"lab"` \| `"production"` | Only `production` events are eligible as training data |
| `sensor.decoy` | string | Decoy type: `"telnet"` or `"http"` |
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
| `password.mode` | `"plain"` \| `"sha256"` \| `"omit"` | Set by sensor configuration |
| `password.length` | integer | Bytes received, before truncation |
| `password.value` | CapturedText | Only when `mode` is `plain` |
| `password.sha256` | hex string | Only when `mode` is `sha256`; hash of the bytes kept |
| `success` | bool | Always `false`. Decoys never grant access. |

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

## Example

An `auth.attempt` line, with synthetic values and the RFC 5737 documentation address range:

```json
{"schema":"chimera.event/1","event_id":"01a22379-f97e-70d0-aba1-66dd2431755d","ts":"2026-11-28T18:45:26.014Z","sensor":{"sensor_id":"lab-sensor-01","deployment_id":"scs-lab","environment":"lab","decoy":"telnet","profile":"generic-router","software":"chimera-sensor 0.1.0"},"session_id":"01a22379-f95c-710a-8918-45bbf10579c0","seq":1,"src":{"ip":"203.0.113.7","port":51234},"dst":{"ip":"198.51.100.2","port":2323},"kind":"auth.attempt","data":{"attempt":1,"method":"telnet_login","username":{"text":"root"},"password":{"mode":"plain","length":6,"value":{"text":"xc3511"}},"success":false}}
```
