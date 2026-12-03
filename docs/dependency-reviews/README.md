# Dependency reviews

A short written note for each direct dependency that is new to the sensor or shipper and that touches the network, the
file system, the kernel or cryptography. Each note records what the crate is used for, what it can do, what we
constrain, and when to look again. They are the project's own reading of the source and metadata, **not an external
audit** and not a guarantee about the crate.

The mechanical checks stay as they are: `cargo-deny` (licences, sources, advisories) and `cargo-audit` are required
checks, `tests/no_outbound.rs` holds the reviewed direct-dependency list, and `tests/decoy_isolation.rs` checks the
resolved graph for network clients and process helpers. A new direct dependency needs a note here in the same pull
request (checklist item 3.2 in [SECURITY_REVIEW_CHECKLIST.md](../SECURITY_REVIEW_CHECKLIST.md)).

| Crate | Used by | For | Note |
| --- | --- | --- | --- |
| `russh` 0.65.4 | `chimera-sensor` | The SSH decoy's transport (server side only) | [russh.md](russh.md) |
| `landlock` 0.4.8 | `chimera-sensor`, `chimera-ship` | In-process Landlock confinement | [landlock.md](landlock.md) |
| `md-5` 0.11.0 | `chimera-sensor` | The HASSH fingerprint of an SSH client's key exchange offer | [md-5.md](md-5.md) |

Each note carries the date it was written (UK time). Review again when the crate's version changes in `Cargo.lock`, an
advisory is published for it, or the way we use it changes.
