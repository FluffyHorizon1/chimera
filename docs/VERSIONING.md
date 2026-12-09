# Versioning policy (#47)

Chimera versions two things independently: the **crates and binaries** (Cargo semver, currently `0.x`) and the
**event schema** (`chimera.event/N` on the wire). A crate release does not imply a schema bump, and a schema bump
does not require a particular crate major version.

The human-readable history is [CHANGELOG.md](../CHANGELOG.md) (Keep a Changelog). How a change is expressed on the
wire is in [EVENT_SCHEMA.md](EVENT_SCHEMA.md#compatibility); this policy says which lever to pull.

## Crate and binary semver (`0.x`)

The workspace crates (`chimera-event`, `chimera-sensor`, `chimera-ship`) share one version in the root `Cargo.toml`.
They are `publish = false`. The version still follows [Cargo's semver rules for `0.x`](https://doc.rust-lang.org/cargo/reference/semver.html):

- While the version is `0.y.z` with `y ≥ 1` (today: `0.2.0`), a **breaking** change increments `y` and resets `z`
  (`0.2.0` → `0.3.0`). A compatible addition or fix increments `z` (`0.2.0` → `0.2.1`).
- There is no promise of a `1.0` while the project is a pre-release. Going to `1.0.0` would start the usual major /
  minor / patch rules; that is a later decision.

Breaking, in this sense, includes a change that operators or Rust callers cannot ignore: removing or renaming a
setting or CLI flag, changing a default that alters behaviour, tightening a range so a previously valid
configuration fails, or a breaking change to a public Rust type in `chimera-event`. Compatible additions include a
new optional setting with a conservative default, a new CLI subcommand, and a new optional event kind that is off
by default.

Document every release in [CHANGELOG.md](../CHANGELOG.md). The binaries also print the git commit they were built
from (`--version`); that is a build stamp, not a semver component ([RELEASING.md](RELEASING.md)).

## Schema version (`chimera.event/N`)

The wire schema is the `schema` field on every event, the public constant `chimera_event::SCHEMA_VERSION`, today
`"chimera.event/1"`. It is independent of the crate version: `0.2.0` already emits `chimera.event/1`, and a later
`0.3.0` may still emit `chimera.event/1` if the contract stays compatible.

There is **no field-revision field on the wire**. Compatibility is expressed in one of three ways:

| Change | What to do |
| --- | --- |
| Add an optional field, a new `kind`, or a new value of an enumerated string (for example `reason` or an `auth.attempt` `method`) | Stay on `chimera.event/1`. Agree it with the SIEM first. New kinds are often off by default until the SIEM side has merged support, because an older SIEM rejects an unknown kind as `unknown_kind`. |
| Remove or rename a field, change a type, or change a field's meaning | Bump the schema to `chimera.event/2`. Consumers must reject a `schema` they do not recognise (`ParseError::UnsupportedSchema`). |
| Incompatible change to one kind only, when a new kind is clearer than a whole-schema bump | Introduce a new `kind` (or a clearly versioned member such as `session.end` `data.ssh` under a new field revision, below) and stop emitting the old shape. Do not silently change the meaning of an existing field. |

The typed Chimera reader and the JSON Schema ignore unknown object members so an older Chimera consumer can still
read a `chimera.event/1` record after an additive change. The SIEM's strict parse is tighter: unknown keys fail
unless they have been whitelisted by a field revision, and an unknown kind is `unknown_kind` (dropped as rejected,
not quarantined). See [EVENT_SCHEMA.md](EVENT_SCHEMA.md#forward-compatibility) and
[SIEM_MAPPING.md](SIEM_MAPPING.md#ingest-order).

Any `chimera.event/1` contract change needs SecureSeaHorse SIEM agreement via the Chimera PM before it is built.

## Per-feature `FIELD_REV` switches

`FIELD_REV` constants in `chimera-event` (and the matching `field_rev` in `schemas/siem-mapping.v1.json`) are
**internal markers**. They are not written on the event. They record which additive member set the SIEM has agreed
to accept for a given kind or nested object, so the SIEM can reject "fields outside supported revs" without a
`chimera.event/2` bump.

Rules:

- A new `FIELD_REV` (or a bump, for example `SSH_SUMMARY_FIELD_REV` from 1 to 2) is for an **agreed, additive**
  change to that feature: new optional members, or new enumerated values that do not change existing ones. The
  revision is listed in `EVENT_SCHEMA.md`, `SIEM_MAPPING.md` and the mapping schema.
- The revision does not appear in the JSON. An older SIEM that does not whitelist the new members will reject them
  under strict parse; an older Chimera reader will ignore them.
- An incompatible change to a feature is **not** a `FIELD_REV` bump on the same shape. Use a new kind, or bump
  `chimera.event/N`, as in the table above.
- Some constants are documentation-only and stay off the wire even as names. `SSH_AUTH_FIELD_REV` is one: new
  `method` values such as `ssh_password` are additive strings, so they need no wire revision.

Current markers (all starting at or documented as the revision shown):

| Constant | Feature | Rev | On the wire? |
| --- | --- | --- | --- |
| `SENSOR_HEALTH_FIELD_REV` | `sensor.health` | 1 | No |
| `SENSOR_HEARTBEAT_FIELD_REV` | `sensor.heartbeat` | 1 | No |
| `COMMAND_ATTEMPT_FIELD_REV` | `command.attempt` | 2 (rev 1 agreed; rev 2, #58 phase 1, proposed) | No |
| `SSH_HANDSHAKE_FIELD_REV` | `ssh.handshake` | 1 | No |
| `SSH_SUMMARY_FIELD_REV` | `session.end` `data.ssh` | 2 | No (`ssh/2` is the agreed member set; the event `schema` stays `chimera.event/1`) |
| `SSH_AUTH_FIELD_REV` | `auth.attempt` SSH methods | 1 | No; internal only |

`events_dropped_oversized` (#120) is an additive event field, agreed as field rev 1, with no separate `FIELD_REV` constant. The revision is still not a property on the JSON; it only names the SIEM whitelist.

When in doubt, add a new kind or bump `chimera.event/N` rather than overload an existing field, and agree the change
with the SIEM before writing code.
