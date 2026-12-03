# ADR 0005: Decoy artifacts

- Status: **proposed** (issue #58). Needs SIEM agreement (#8) for any schema change and the data-protection review
  (#39) before anything beyond what is recorded here is captured.
- Scope: what "artifacts" Chimera decoys capture, how they are represented, bounded, stored, shipped and retained

## Context

`docs/EVENT_SCHEMA.md` defers `artifacts`: download URLs, uploaded payload metadata and similar material that only
becomes relevant once a decoy accepts commands or uploads. Today every decoy is low-interaction. Telnet and HTTP
never grant access, and the SSH decoy (#22, delivered, off by default) is auth-only. Captures are inert and bounded inside events: the
raw input of a session is kept only as a keyed hash and a length under the default `hmac_sha256` capture mode
(#24), HTTP bodies and cookies are never stored, and decoys never fetch attacker-supplied URLs (#18). The command
event kind (#103) brings the first data that looks like an artifact: commands that bots send blind, often with a
download URL in them.

## Options

1. **No artifacts.** Keep only what events already carry. Simple, but drops the most useful indicator in a command
   attempt: the URL a bot tries to fetch its payload from.
2. **Artifact metadata in events, no separate storage.** Record bounded, inert metadata (the command text and the
   URLs it names, as strings) inside the event that observed it. No new storage, no new ship path.
3. **Separate blob store.** Keep uploaded files or fetched payloads as files referenced by hash from events. Needs a
   decoy that accepts uploads or a fetcher. Both contradict the low-interaction design and the egress rule, and a
   blob store would need its own permissions, quotas, ship path and DPIA.

## Decision

Option 2, for the artifact types below. Option 3 is not adopted; it would need a new ADR, a DPIA update (#39) and
owner approval.

| Artifact type | Decision | Where |
| --- | --- | --- |
| Captured payloads (session raw input) | Unchanged: keyed hash and length by default; bytes only under the explicit `plain` opt-in (#24) | `session.end` `raw_input` |
| Command transcripts | Captured as single bounded command lines, one event each, from the username prompt only (never the password prompt) | `command.attempt` (#103) |
| Referenced URLs | Extracted from a captured command as **data only**, never fetched, never resolved. User information, query and fragment are removed before recording | `command.attempt` `data.urls` (#103) |
| Uploaded files | **Not captured.** No decoy accepts uploads (no SFTP, SCP, file transfer or HTTP upload handling) | none |
| Fetched payloads | **Not captured, never fetched** (#18) | none |
| HTTP request bodies | **Not stored** (unchanged since the SIEM review of #12): only the length and the keyed hash | `http.request` |

Rules for every artifact that is recorded:

- **Inert.** Artifacts are text inside a JSON event. They are never written as separate files, never executed,
  interpreted, decoded into files, resolved or fetched. Consumers treat them as untrusted text (EVENT_SCHEMA.md).
- **Bounded.**
  - Per artifact: a command line is at most 1024 bytes of JSON text (marked `truncated` when cut); at most 8 URLs
    per command, each at most 256 bytes.
  - Per session: at most 16 `command.attempt` events, within the session's event budget (#16) and the
    decoy's existing line, byte and attempt limits.
  - Per day: the spool's `max_daily_bytes` cap; per source: the event budget (#16).
  - Per event: the 64 KiB event limit (#71).
- **Storage and permissions.** Only the spool, with its existing owner-only permissions on every platform (#21,
  #80). No new directory.
- **Shipping.** Artifacts travel inside signed events on the existing path (#14). No new message type.
- **Retention.** The spool's 30-day default, and the 60-day ceiling for unshipped events (#39).
- **Personal data.** Commands and URLs can contain personal data or third-party credentials. Minimisation: command
  capture is from the username prompt only, so no password is ever captured as a command; URL user information,
  query and fragment are dropped; the operator can turn command capture off. The approved data-protection rules
  (#39) apply as for every captured field.

### Standing constraint on uploads

Until a later ADR says otherwise, **any decoy that accepts uploads records the hash and the length only, and never
stores the bytes**: no uploaded file, payload or archive is written to disk, held in memory beyond the hashing,
executed, interpreted or fetched. The hash is a keyed hash or a plain digest chosen in that later ADR, and it
follows the same bounds, retention and data-protection rules as every other artifact in this record. No decoy
accepts uploads today, so this is a constraint on future work, not a behaviour change. Storing the bytes would be
option 3 and needs a new ADR, a DPIA update (#39) and owner approval.

## Consequences

- #103 added the `command.attempt` kind with the bounds above. The SIEM agreed its fields and mapping as field rev 1
  and it is delivered, off by default (`telnet.command_events = false`). Its fields are documented in
  `docs/EVENT_SCHEMA.md`, `docs/SIEM_MAPPING.md` and the JSON Schema.
- No new storage, dependency, network access or `unsafe` code.
- Tests must show that recorded URLs are never fetched (the existing no-outbound tests, #18) and that the bounds
  hold.
- The SSH decoy (#22, phases 1 and 2 delivered) stays auth-only: no channels, so no commands or uploads over SSH. If a later decoy accepts
  commands or uploads, this ADR is revisited first.
- Operator documentation (DEPLOYMENT.md) describes what is stored and for how long.
