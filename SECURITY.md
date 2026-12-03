# Security policy

Chimera is deception (honeypot) software: it is built to face hostile input, so we treat security reports as a
priority.

## Supported versions

Chimera is pre-1.0. Only the latest 0.x pre-release and `main` get security fixes. Please check that a problem still
exists in the latest 0.x pre-release (or `main`) before you report it.

| Version | Supported |
| --- | --- |
| `main` | Yes |
| Latest 0.x pre-release | Yes |
| Anything older | No |

## Reporting a vulnerability

**Please don't report vulnerabilities in public issues, pull requests or discussions.** The only reporting route is
GitHub private vulnerability reporting: on this repository, use **Security tab > Report a vulnerability**.

Please include:

- the affected version or commit, and the component (`chimera-sensor`, `chimera-ship` or `chimera-event`);
- steps to reproduce, and the impact you expect;
- how you found it (a fuzzing crash input is welcome as an attachment; keep it out of public places).

Please don't include real credentials, real captured traffic or personal data in a report. Describe or synthesise it
instead.

## What to expect

- We review reports on a best-effort basis and will acknowledge them and give a first assessment when we can. We do
  not commit to a response-time SLA.
- We fix accepted issues privately, then publish a fix and a GitHub security advisory, crediting you unless you ask us
  not to. We will try to coordinate the publication date with you, and we ask you not to disclose the issue publicly
  before then.
- If we decide a report is not a vulnerability, we will say why.

## Scope

In scope: the code in this repository and the release assets built from it, including the decoys, the spool, the
signing code and the shipper.

Out of scope:

- deployments run by third parties, and their configuration;
- findings that need an attacker who already controls the host the sensor runs on, or who can read the sensor's state
  directory;
- the SecureSeaHorse SIEM itself (report to that project);
- denial of service that only needs more resources than the documented limits allow, unless a limit does not hold.

## Testing in good faith

Please test only against software you run yourself, never against other people's systems or against real
deployments. Decoys are designed to accept hostile traffic, but a deployment you don't own is not yours to test.
Don't access, change or keep data that isn't yours.

For how the system is meant to resist attack, see the [threat model](docs/THREAT_MODEL.md) and
[DESIGN §2](docs/DESIGN.md#2-safety-model).
