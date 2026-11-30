# Security policy

Chimera is deception (honeypot) software: it is built to face hostile input, so we treat security reports as a
priority.

## Supported versions

Chimera is pre-1.0. Only the latest release and `main` get security fixes.

| Version | Supported |
| --- | --- |
| `main` | Yes |
| 0.1.x (latest pre-release) | Yes |
| Anything older | No |

## Reporting a vulnerability

**Please don't report vulnerabilities in public issues, pull requests or discussions.** Report them privately:

1. **Primary channel: GitHub private vulnerability reporting.** On this repository, use **Security tab > Report a
   vulnerability**.
2. **Email:** `<<PLACEHOLDER: security contact address, to be chosen by the owner>>`

<!-- TODO(owner): replace the email placeholder above with the confirmed address before relying on it. Until then,
     use GitHub private vulnerability reporting (Security tab > Report a vulnerability). -->

Please include the affected version or commit, the component (`chimera-sensor`, `chimera-ship`, `chimera-event`),
steps to reproduce, and the impact you expect. A fuzzing crash input is welcome as an attachment; keep it out of
public places.

## What to expect

- We acknowledge a report within **5 working days**.
- We aim to give a first assessment (accepted or not, and severity) within **10 working days**.
- We fix accepted issues privately, then publish a fix and a GitHub security advisory, crediting you unless you ask us
  not to.

## Scope

In scope: the code in this repository and the release assets built from it. Out of scope: deployments run by third
parties, and findings that need an attacker who already controls the host the sensor runs on.
