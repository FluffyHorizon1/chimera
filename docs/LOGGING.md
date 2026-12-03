# Logging

`chimera-sensor run` and `chimera-ship run` write their logs to standard output. Logs are for operating the
sensor; the events themselves go to the spool (see [EVENT_SCHEMA.md](EVENT_SCHEMA.md)).

## Format

`--log-format text` (the default) writes human-readable lines. `--log-format json` writes JSON Lines: one JSON object
per log event, for log collectors.

```sh
chimera-sensor run --config chimera.toml --log-format json
chimera-ship run --config chimera-ship.toml --log-format json
```

The level is set with `RUST_LOG` (default `info`), for example `RUST_LOG=chimera_sensor=debug`.

Every JSON object has `timestamp` (RFC 3339, UTC), `level` (`TRACE` to `ERROR`), `target` (the Rust module) and
`message`, and the log event's own fields at the top level next to them:

```json
{"timestamp":"2026-12-03T10:15:02.123456Z","level":"INFO","message":"telnet: login attempt","decoy":"telnet","src":"203.0.113.7","session_id":"01a22379-f95c-710a-8918-45bbf10579c0","attempt":1,"username":"Some(\"root\")","target":"chimera_sensor::telnet"}
```

## Attacker-supplied text

Attacker-supplied values (usernames, HTTP methods and paths) are logged in Rust debug form, so quotes, backslashes and
control characters are escaped (for example `\u{1b}`), and in JSON output every value is also JSON-escaped. A log
line is always exactly one line, and a log viewer never receives raw control or bidirectional characters from an
attacker. Passwords are never logged outside `plain` mode (tested by `tests/no_plaintext_in_logs.rs`); raw input and
HTTP bodies are never logged.

## Decoy fields

Every log event about a decoy session carries the same three fields:

| Field | Meaning |
| --- | --- |
| `decoy` | `telnet`, `http` or `ssh` |
| `src` | The peer's IP address |
| `session_id` | The session's UUID, the same as `session_id` in its events |

| Message | Further fields |
| --- | --- |
| `<decoy>: session start` | `src_port` |
| `<decoy>: session end` | `reason`, `bytes_in`; Telnet and HTTP also `attempts`; HTTP also `requests` |
| `telnet: login attempt`, `http: login attempt` | `attempt`, `username`; HTTP also `method` (`http_form` or `http_basic`) |
| `telnet: command attempt` | `command` (count in the session), `urls` (count) |
| `http: request` | `request` (count in the session), `method`, `path`, `status` |
| `ssh: handshake` | `stage`, `hassh` |
| `ssh: login attempt` | `attempt`, `method` (`ssh_password` or `ssh_keyboard_interactive`), `username` |

Other sensor log events use `decoy` for the decoy they concern (for example `decoy listening`, `accept failed` and
`connection rejected`, which also has `src`). Spool warnings name the event's `kind` and `session_id`, never its
content. The metrics log line (`[metrics] log_interval_secs`) is described in [METRICS.md](METRICS.md).

Field names are kept stable. A rename is listed in the CHANGELOG.
