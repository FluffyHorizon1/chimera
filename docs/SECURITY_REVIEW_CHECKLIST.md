# Internal security review checklist

Status: checklist (#37). This is the list the maintainers work through **before each release candidate**. It is an
internal review aid only: it is not an external audit, a certification or an accreditation, and the presence of this
document does not mean that a review has taken place or that any release has passed one. Outcomes are recorded
privately (see [Recording the outcome](#recording-the-outcome)), never in this repository or in public issues.

Use it with the [threat model](THREAT_MODEL.md) (what each control defends against) and [SECURITY.md](../SECURITY.md)
(how weaknesses are reported). Anything found during a review is handled through the private route in SECURITY.md,
not in a public issue or pull request.

## How to run it

1. Pick the exact commit of the release candidate and note it in the private record.
2. Go through every section below against that commit. Each item is answered **yes**, **no** (with a private note
   and a tracking reference) or **not applicable** (with the reason).
3. A **no** on an item marked **(blocking)** stops the release candidate until it is fixed or the project owner
   accepts the risk in writing in the private record.
4. Re-check the threat model: does any change since the last review add an entry point, an asset or a trust
   boundary that it doesn't cover? If so, update it before release.

## 1. Isolation and privilege

- [ ] **(blocking)** The sensor still refuses to run as root or Administrator unless explicitly overridden, and the
      documented deployments never need the override.
- [ ] **(blocking)** No decoy executes, evaluates or forwards attacker input: commands are recorded, never run; no
      outbound connection is made on an attacker's behalf (the `no_outbound` tests pass and their reviewed
      dependency list matches `Cargo.toml`).
- [ ] The hardened systemd units (`packaging/systemd`) still match `docs/DEPLOYMENT.md`, and any loosened directive
      has a recorded reason.
- [ ] Landlock confinement (`[sandbox]`) is applied before the async runtime starts in both binaries, and its
      allowed paths and ports are the minimum the configuration needs.
- [ ] The container image runs as a non-root user with a read-only root filesystem, and the package never enables
      or starts a service on install.
- [ ] Every listener is loopback-only unless `expose = true` is set, and exposure is logged loudly at start-up.

## 2. Input handling

- [ ] **(blocking)** Every decoy enforces its byte, line, attempt, session-time and idle limits; new protocol code
      has the same limits and tests for them.
- [ ] Parsers of untrusted input (Telnet, HTTP, SSH, spool records, configuration) have fuzz targets or property
      tests, and the fuzz replay job passes.
- [ ] Captured text is stored escaped and bounded; nothing captured is interpreted as a format string, a path or a
      command anywhere downstream in this project.
- [ ] The per-source and global admission limits still hold under the load test (`load_soak`, ignored by default).

## 3. Dependencies and supply chain

- [ ] **(blocking)** `cargo audit` and `cargo deny` pass on the release candidate commit, with no new ignore entries
      that lack a written reason and an expiry.
- [ ] Every new direct dependency since the last review was reviewed for network, process and file-system behaviour,
      unsafe code and maintenance status, and the review is noted in [`docs/dependency-reviews/`](dependency-reviews/).
- [ ] Every GitHub Action is pinned to a full commit SHA; base images are pinned by digest; downloaded tools are
      checksum-verified.
- [ ] The release build is reproducible (the `Reproducible build` workflow passes on the candidate commit), and an
      SBOM is generated for it.

## 4. Secrets and keys

- [ ] **(blocking)** No secret, key or real credential is in the repository or its history (the secret-scan job
      passes; test keys are labelled test-only).
- [ ] The signing key, capture key and TLS client key are created owner-only and refused when readable by others.
- [ ] No key, password or token is written to logs, metrics, events or error messages.
- [ ] CI workflows use the least token permissions they need, and no workflow outside the release upload job can
      write to the repository or a release.

## 5. Data protection

- [ ] **(blocking)** Passwords are captured in the configured mode only (`hmac_sha256` by default), and plain capture
      warns on every start.
- [ ] Spool retention and the hard size ceiling work as documented, including when the shipper is behind.
- [ ] Events carry no more personal data than `docs/EVENT_SCHEMA.md` documents, and lab events stay excluded from
      training data.
- [ ] The data-protection section of `docs/DEPLOYMENT.md` still describes what is stored and for how long.

## 6. Integrity and transport

- [ ] Every event is signed when the spool writer stores it, and the signature verification tests in `chimera-event` pass.
- [ ] The shipper uses mutual TLS with the documented versions and verification, and refuses to fall back to an
      unauthenticated connection.
- [ ] Changes to `chimera.event/1` since the last review were agreed with the SIEM side, and the compatibility goldens
      and schema were updated together.

## 7. Logging and monitoring

- [ ] Logs are structured, bounded and free of captured secrets; attacker-controlled text in logs is escaped.
- [ ] Health and loss counters (`sensor.health`, metrics, `/healthz`) report dropped or suppressed events.
- [ ] Operator-facing warnings (exposure, plain capture, missing Landlock, new identity or keys) still appear.

## 8. Release process

- [ ] **(blocking)** Release automation only builds and attaches assets; it never creates or publishes a release,
      pushes a tag or publishes to a registry, and the upload runs only after the owner's approval.
- [ ] The CHANGELOG lists every user-visible change since the previous release, without weakness details.
- [ ] Public text (release notes, docs, PRs) makes no audit, certification or accreditation claim.

## Recording the outcome

Keep the record outside this repository, in the maintainers' private notes, with: the release candidate commit, the
date, who reviewed, the answer to every item, private notes and tracking references for every **no**, and the owner's
decision for any accepted risk. Public artefacts (release notes, issues, pull requests) may say only that the
internal checklist was run for a release candidate, never what it found.
