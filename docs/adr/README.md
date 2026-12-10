# Architecture decision records

Short records of the major choices in Chimera. Each file is `NNNN-short-title.md` in this directory. Start a new
one from [TEMPLATE.md](TEMPLATE.md). Status is one of:

- **proposed:** written, not yet accepted (and not a licence to implement a contract or release change).
- **accepted:** the decision is in force.
- **superseded:** replaced by a later ADR; the file stays for history.

| ADR | Title | Status |
| --- | --- | --- |
| [0001](0001-crate-layout.md) | Crate layout and the spool-to-shipper boundary | accepted (#7) |
| [0002](0002-event-signing.md) | Per-event signatures, canonicalisation and key lifecycle | accepted (#57; format reviewed with the SIEM in #8) |
| [0003](0003-process-sandboxing.md) | Process sandboxing (seccomp and Landlock) | accepted (#17; Landlock updates in #111) |
| [0004](0004-shipper-revocation.md) | Certificate revocation checking in the shipper | accepted (#63) |
| [0005](0005-decoy-artifacts.md) | Decoy artifacts | proposed (#58); needs SIEM agreement and the #39 data-protection review before anything further is captured |
| [0006](0006-release-signing-provenance.md) | Release signing and provenance | proposed (#45); acceptance is the owner's call, because it governs how releases are signed. The ADR's text is about `release.yml`. |
| [0007](0007-password-capture-mode.md) | Password and raw-input capture mode | accepted (#24) |
| [0008](0008-sensor-identity.md) | Sensor identity | accepted (#13, #75) |
| [0009](0009-loopback-default-and-exposure.md) | Loopback-only listeners, the expose opt-in and the exposure gate | accepted (#15; the gate is #49) |
| [0010](0010-bumble-bee-companion.md) | Bumble Bee as a companion of Chimera | proposed (#217); acceptance is the owner's call. No Bumble Bee node is exposed before the #49 gate. |

0001 also records the shipping **transport** choice: a separate `chimera-ship` process, agent-protocol v2 framing
and mTLS to one configured endpoint, with a `transport::Connector` seam for a later collector. 0004 is the
revocation part of that path. 0007, 0008 and 0009 record decisions that were made earlier by the project owner and
implemented; they were written down afterwards so that every major choice has a record.
