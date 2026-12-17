# ADR 0006: Release signing and provenance

- Status: **proposed** (issue #45). Accepting this ADR is the owner's call. The owner-approved upload job in
  `release.yml` already attests build provenance for each binary, SBOM and `SHA256SUMS`
  (`actions/attest-build-provenance`). Cosign signing of those release assets and any long-lived signing key are
  not implemented. This record does not authorise a tag, a release, a signing key or a settings change.
- Scope: how a Chimera release lets an operator check that its binaries and SBOMs came from this repository's
  release workflow, built from the tagged commit and approved for upload, before they run them on a sensor host.
  Written so it can serve as the SCS template for any repository that ships binaries; app-store publishing (for
  example Z-Messenger) is a separate process and out of scope.
- **Needs Finnian:** creating or registering any signing key, any change to repository settings, rulesets, tag
  protection or the `release` Environment, and any change to how a release is cut or published. This ADR only
  proposes; an agent must not take any of those steps.

## Context

`release.yml` builds `chimera-sensor` and `chimera-ship` for Linux and Windows with `cargo build --release --locked`
from a clean tree (no build cache) and generates one CycloneDX SBOM per binary and target. After the owner approves
the `release` Environment, its upload job writes `SHA256SUMS` and attaches the binaries, the SBOMs and the checksum
file to an existing release. The workflow never creates a tag or a release and never publishes to a registry. It
runs on a pushed `vX.Y.Z[-pre]` tag, or by hand (`workflow_dispatch`) with a `tag` input ([RELEASING.md](../RELEASING.md)).

`SHA256SUMS` lets an operator check that a download matches the file next to it on the release page. Signatures and
provenance add who built the files, from which commit and with which workflow, checked with tooling the operator
already has and without relying on the release page.

## Options

### 1. Signing the artifacts and SBOMs

- **1a. Keyless signing (Sigstore).** The signing job gets a short-lived certificate for its GitHub Actions OIDC
  identity (repository, workflow file, ref) and signs. Signatures and certificates go into the public Rekor
  transparency log. No long-lived key to create, store, rotate or lose. Needs `id-token: write` on the signing job
  and Sigstore being available at release time.
- **1b. A long-lived key (minisign, GPG or cosign with a key pair).** Works offline and without a transparency log.
  Someone must create the key, keep the private half out of the repository (an Environment secret or hardware
  token), publish the public half, and plan rotation and revocation. **Creating and storing the key is Finnian's
  decision and action.**
- **1c. Both.** Keyless by default, with an owner-held key signing `SHA256SUMS` by hand for operators who cannot
  reach Sigstore.

### 2. Build provenance

- **GitHub artifact attestations** (`actions/attest-build-provenance` and `actions/attest-sbom`, SHA-pinned like
  every other action): a SLSA v1 provenance statement per asset and an SBOM attestation binding each SBOM to its
  binary's digest, signed keylessly and stored with the repository. Needs `id-token: write` and
  `attestations: write` on the job that attests, and nothing else.
- **SLSA build level.** Attestations from a GitHub-hosted runner give SLSA Build L2. L3 needs the build isolated from
  the attesting job (a reusable workflow that does both, called from `release.yml`), which is a later step.

### 3. Reproducible builds

A third party rebuilds a tag and gets the same bytes. Needs an exact toolchain version (`rust-toolchain.toml` tracks
`stable` today), `--locked` (already used), `--remap-path-prefix` for the checkout and cargo home paths,
`SOURCE_DATE_EPOCH`, and a job that builds twice on different runners and compares digests. Windows MSVC builds are
harder to make bit-for-bit identical; Linux comes first.

## Decision (proposed)

### Where signing happens

Attestation and signing run **inside the `upload` job**, the one that runs in the `release` Environment after the
owner's approval, over the exact files it uploads: after `SHA256SUMS` is written and before `gh release upload`.
Only that job gets `id-token: write` and `attestations: write` (in addition to its existing `contents: write`).
The build and SBOM jobs keep read-only permissions and never sign.

### Signer identity

- The signing step fails unless `github.ref` is exactly `refs/tags/<resolved tag>` and the tag matches
  `^v[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?$`. A manual re-run is therefore dispatched **from the tag ref**
  (`gh workflow run release.yml --ref vX.Y.Z -f tag=vX.Y.Z`), never from a branch.
- Operators always pin the signer workflow file and the tag ref. The identity is never widened to a branch ref such
  as `refs/heads/main`:

  ```sh
  cosign verify-blob SHA256SUMS --bundle SHA256SUMS.sigstore.json \
    --certificate-oidc-issuer https://token.actions.githubusercontent.com \
    --certificate-identity "https://github.com/FluffyHorizon1/chimera/.github/workflows/release.yml@refs/tags/vX.Y.Z"
  gh attestation verify <binary> --repo FluffyHorizon1/chimera \
    --signer-workflow FluffyHorizon1/chimera/.github/workflows/release.yml --source-ref refs/tags/vX.Y.Z
  ```

- Operators also check that the source digest in the provenance equals `git rev-parse refs/tags/vX.Y.Z` (the commit
  the tag names), so a valid signature over a different commit is rejected.
- The docs pin the cosign version they were written against and give one verification sequence covering the binary
  (provenance), its SBOM (SBOM attestation) and `SHA256SUMS` (signature, then `sha256sum -c`). A failed check means
  "do not install".

### Order

Each step is its own PR, merged on green, with Finnian's approval for anything touching settings or releases:

1. **Attestations:** build provenance for every binary and SBOM attestations binding each SBOM to its binary, in the
   `upload` job as above. Keep `SHA256SUMS`. Document verification in RELEASING.md and the release notes template.
2. **Keyless signing (1a)** of `SHA256SUMS`, which covers every asset through the digests, published next to it as a
   Sigstore bundle. A long-lived key (1b or 1c) only if Finnian decides operators need offline verification.
3. **Reproducible Linux builds.** Prerequisite: `rust-toolchain.toml` pinned to an exact version. Then a CI job that
   compares two independent builds of the tag; Windows later.
4. **SLSA Build L3** through a reusable build-and-attest workflow, once 1–3 are stable. This changes the certificate
   identity to the reusable workflow, so that PR updates the operator pins and the docs in the same change.

### Testing

`release.yml` does not run on pull requests, so green CI does not exercise signing. Each implementation PR adds a
`workflow_dispatch` dry run that signs and attests throwaway files without uploading, and a `scripts/verify-release.sh`
that runs the full verification sequence against a downloaded release, so the steps can be checked before the first
signed release.

### Re-runs

Today's upload replaces existing assets (`--clobber`). Once a release has signed assets, a re-run must not silently
replace them: the upload refuses to overwrite assets of a release that already carries a signature bundle, unless the
owner deletes the old assets first (and the re-run is then approved as usual). v0.1.0 and v0.1.1 stay unsigned
unless Finnian asks for them to be re-built and signed.

### Rollback

Reverting the workflow PR returns releases to unsigned assets plus `SHA256SUMS`. Attestations and transparency-log
entries already issued remain valid and visible; they cannot be withdrawn, only superseded by later releases.

## What needs Finnian (not for an agent)

- Any signing key: creating it, where the private key lives, publishing the public key, rotation and revocation.
- Repository settings: Actions permissions, the `release` Environment's reviewers and secrets, rulesets, tag
  protection and signed tags (already on the settings list).
- Release changes: cutting a tag, creating or publishing a release, re-running `release.yml` for an existing tag,
  and re-signing older releases.
- Approving the first signed and attested release, and checking its verification commands by hand.

## Consequences

- Operators can verify a binary's origin, its SBOM and its checksum without trusting the release page. The
  verification commands become part of the install docs.
- One job, the Environment-approved `upload` job, gains `id-token: write` and `attestations: write`. Every other job
  keeps read-only permissions.
- Signing and attesting depend on Sigstore and GitHub at release time; a failure stops the upload instead of
  shipping unsigned assets.
- Reproducible builds add CI time to release runs only.
