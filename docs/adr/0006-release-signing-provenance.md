# ADR 0006: Release signing and provenance

- Status: **proposed** (CTO audit). Nothing here is implemented yet.
- Scope: how a Chimera release lets an operator check that its binaries and SBOMs came from this repository's
  release workflow, built from the tagged commit, before they run them on a sensor host.
- **Needs Finnian:** creating or registering any signing key, any change to repository settings, rulesets or the
  `release` Environment, and any change to how a release is cut or published. This ADR only proposes; an agent
  must not take any of those steps.

## Context

`release.yml` builds `chimera-sensor` and `chimera-ship` for Linux and Windows with `cargo build --release --locked`
from a clean tree (no build cache), generates one CycloneDX SBOM per binary and target, and, after an owner
approval on the `release` Environment, uploads the binaries, the SBOMs and a `SHA256SUMS` file to an existing
release. The workflow never creates a tag or a release and never publishes to a registry.

`SHA256SUMS` proves only that a download matches the file next to it on the release page. It does not show who
built the files, from which commit or with which workflow, and anyone who can edit the release can replace the
files and the checksum file together. Sensors run on hosts that are exposed on purpose, so the operator should be
able to check a binary before installing it, with tooling they already have and without trusting the release page.

## Options

### 1. Signing the artifacts and SBOMs

- **1a. Keyless signing (Sigstore).** The release job gets a short-lived certificate for its GitHub Actions OIDC
  identity (repository, workflow file, ref) and signs each asset. Signatures and certificates go into the public
  Rekor transparency log. No long-lived key to create, store, rotate or lose. Verification pins the identity:
  `cosign verify-blob --certificate-identity-regexp '^https://github.com/FluffyHorizon1/chimera/.github/workflows/release.yml@refs/tags/v' --certificate-oidc-issuer https://token.actions.githubusercontent.com`.
  Costs: the job needs `id-token: write`; signing depends on Sigstore being up at release time; the log
  publicly records that a release was signed, which is acceptable for a public repository.
- **1b. A long-lived key (minisign, GPG or cosign with a key pair).** Works offline and without a transparency log.
  Costs: someone must create the key, keep the private half out of the repository (an Environment secret or
  hardware token), publish the public half, and plan rotation and revocation. A key in an Actions secret is only as
  safe as the workflow that can read it. **Creating the key and storing it is Finnian's decision and action.**
- **1c. Both.** Keyless by default, with an owner-held key signing `SHA256SUMS` by hand for operators who cannot
  reach Sigstore. Most assurance, most ceremony.

### 2. Build provenance

- **GitHub artifact attestations** (`actions/attest-build-provenance`, SHA-pinned like every other action): a SLSA
  v1 provenance statement per asset, signed keylessly through Sigstore and stored with the repository. Operators
  check it with `gh attestation verify <file> --repo FluffyHorizon1/chimera`, optionally pinning the signer
  workflow. The SBOMs can be attested as well (`actions/attest-sbom`), binding each SBOM to its binary's digest.
  Needs `id-token: write` and `attestations: write` on the job that attests, and nothing else.
- **SLSA build level.** Attestations from a GitHub-hosted runner give SLSA Build L2. L3 needs the build isolated
  from the attesting job (a reusable workflow that does both, called from `release.yml`), which is a later step.

### 3. Reproducible builds

Lets a third party rebuild a tag and get the same bytes, so provenance does not rest on trusting the runner alone.
Needs an exact toolchain version for release builds (`rust-toolchain.toml` tracks `stable` today), `--locked`
(already used), `--remap-path-prefix`
for the checkout and cargo home paths, `SOURCE_DATE_EPOCH`, and a check job that builds twice on different runners
and compares digests. Windows MSVC builds are harder to make bit-for-bit identical than Linux ones; the Linux
binaries come first.

## Decision (proposed)

In this order, each as its own PR merged on green:

1. **Attestations first.** Add build-provenance attestations for every binary and SBOM attestations binding each
   SBOM to its binary, in the job that already has the assets (or a new attest job between `build`/`sbom` and
   `upload`), with only `id-token: write` and `attestations: write` added to that job. Keep `SHA256SUMS`. Document
   `gh attestation verify` in the operator docs and the release notes template.
2. **Keyless signing (1a)** of `SHA256SUMS`, which covers every asset through the digests, published as
   `SHA256SUMS.sig` plus certificate (or a Sigstore bundle) next to it, with the exact `cosign verify-blob`
   command in the docs. A long-lived key (1b or 1c) only if Finnian decides operators need offline verification.
3. **Reproducible Linux builds**, with a CI job that compares two independent builds of the tag; Windows later.
4. **SLSA Build L3** through a reusable build-and-attest workflow, once 1–3 are stable.

## What needs Finnian (not for an agent)

- Any signing key: creating it, where the private key lives, publishing the public key, rotation and revocation.
- Repository settings: Actions permissions, the `release` Environment's reviewers and secrets, rulesets, and any
  required status checks for the release workflow.
- Release changes: cutting a tag, creating or publishing a release, re-running `release.yml` for an existing tag,
  and the v0.2.0 hold.
- Approving the first signed and attested release, and checking its verification commands by hand.

## Consequences

- Operators can verify a binary's origin and SBOM without trusting the release page. The verification commands
  become part of the install docs, and a failed verification means "do not install".
- `release.yml` gains `id-token: write` and `attestations: write` on one job. The other jobs keep read-only
  permissions, and the upload job keeps its Environment approval.
- Signing and attesting depend on Sigstore and GitHub at release time; a failure stops the release instead of
  shipping unsigned assets.
- Reproducible builds add CI time to release runs only.
