# Release assets

`.github/workflows/release.yml` builds the assets for a release tag and attaches them to the release for that tag
once it exists. It never creates, edits or publishes a release, never pushes a tag and never publishes to a registry.
A maintainer pushes the tag and creates the release; the workflow only builds, attests and uploads assets.

Create the release as a **pre-release that is not marked latest** (v0.x releases are pre-releases):

```sh
gh release create vX.Y.Z --repo FluffyHorizon1/chimera --verify-tag --prerelease --latest=false \
  --title vX.Y.Z --notes-file <notes>
```

`--verify-tag` refuses to create a tag that was not pushed first. Promoting a release to latest is a separate, manual
decision for the owner.

## Draft artefacts (every push to `main`)

`.github/workflows/artefacts.yml` (#46, not a required check) builds the same Linux and Windows release binaries on
every push to `main`, by hand (`workflow_dispatch`), and on pull requests that change the workflow (its dry run). It
keeps them as **workflow artefacts only** (`draft-<target>`, 14 days), named `<binary>-<commit12>-<target>[.exe]`,
with `SHA256SUMS-<target>`. On a push to `main` or a run by hand (not on a pull request), a follow-up job
keyless-signs every file with Sigstore (cosign v3.1.6, pinned and checksum-verified): the job's GitHub Actions OIDC
identity gets a short-lived certificate, so there is no signing key or secret. The signed set is the `draft-signed`
artefact. `release.yml` stays unsigned until [ADR 0006](adr/0006-release-signing-provenance.md) is accepted.

The workflow never creates, edits or publishes a release, pushes no tag, publishes to no registry, and uses only a
read token plus `id-token: write` on the signing job. Download the artefacts from the run's summary page to test a
build before any release. To check a signature:

```sh
IDENTITY=https://github.com/FluffyHorizon1/chimera/.github/workflows/artefacts.yml@refs/heads/main
cosign verify-blob SHA256SUMS-x86_64-unknown-linux-gnu \
  --bundle SHA256SUMS-x86_64-unknown-linux-gnu.sigstore.json \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  --certificate-identity "$IDENTITY"
```

Replace the filename for each binary. The identity's ref is `refs/heads/main` for a push to `main`, or the ref the
workflow was dispatched from.

## Triggers

Per the SCS CI & Security Standard v1.0 (§8.2), the workflow runs only on a tag or by hand, never on a push to `main`
or a pull request:

- A pushed tag `vX.Y.Z` or `vX.Y.Z-pre`: builds the binaries, SBOMs and checksums. If a release for the tag already
  exists, the upload job attaches them (after approval, see below); otherwise they stay as workflow artefacts (7 days)
  and nothing is uploaded.
- `workflow_dispatch` with a `tag` input: builds and uploads the assets for an existing release. Use this after
  creating a release whose tag was pushed earlier.

The run fails if the tag isn't `vX.Y.Z[-pre]`, or, when run by hand, if no release exists for it. The upload never
replaces assets (there is no `--clobber`): if any asset name is already attached to the release, the job fails before
attesting or uploading anything. To rebuild, the owner deletes the old assets first and approves the re-run.

## Approval

The upload job runs in the `release` GitHub Environment. That Environment must have the project owner as a required
reviewer (§8.3), so assets are attached to a release only after the owner approves the run. Building artefacts inside
CI for testing needs no approval (§8.4).

## Assets

For each tag `vX.Y.Z`:

| Asset | Contents |
| --- | --- |
| `chimera-sensor-vX.Y.Z-x86_64-unknown-linux-gnu`, `chimera-ship-vX.Y.Z-x86_64-unknown-linux-gnu` | Linux binaries (ubuntu-24.04, `--release --locked`) |
| `chimera-sensor-vX.Y.Z-x86_64-pc-windows-msvc.exe`, `chimera-ship-vX.Y.Z-x86_64-pc-windows-msvc.exe` | Windows binaries (windows-2025, `--release --locked`) |
| `<binary>-vX.Y.Z-<target>.cdx.json` | CycloneDX 1.5 JSON SBOM per binary and target (`cargo-cyclonedx`, pinned, installed with `--locked`) |
| `SHA256SUMS` | SHA-256 of every other asset |

The Windows binaries carry a version resource (file and product version, product name, description, and the build
commit in Comments), embedded by `tools/build-version.rs` with the `winresource` build-dependency on Windows hosts.
Release and draft-artefact builds set `CHIMERA_REQUIRE_VERSION_RESOURCE=1`, so a missing resource compiler fails the
build instead of shipping a binary without it.

To check a download, run `sha256sum -c SHA256SUMS --ignore-missing` in the download directory, then check its build
provenance. The approved upload job attests every binary, SBOM and `SHA256SUMS` with `actions/attest-build-provenance`
(GitHub artifact attestation, SLSA v1 provenance):

```sh
gh attestation verify chimera-sensor-vX.Y.Z-x86_64-unknown-linux-gnu --repo FluffyHorizon1/chimera
```

Releases before this change (v0.1.x, v0.2.0) have no attestations. Signing `SHA256SUMS` is still planned in
[ADR 0006](adr/0006-release-signing-provenance.md).

## SBOM on every push to `main`

`.github/workflows/sbom.yml` (#45, not a required check) builds the Linux release binaries on every push to `main`
(and by hand) and generates one CycloneDX 1.5 JSON SBOM per binary with the same pinned `cargo-cyclonedx` as the
release workflow. The binaries, SBOMs and `SHA256SUMS` are kept as workflow artefacts (`sbom-<target>`, 14 days),
so a dependency change shows up in an SBOM before any release. It signs nothing: signing stays with the release
workflow as planned in ADR 0006, keyless and only in the owner-approved upload job.


## Permissions

The workflow's token is `contents: read` everywhere except the final upload job, which gets `contents: write` to
attach the assets, plus `id-token: write` and `attestations: write` for build provenance, and runs only after the
`release` Environment approval. It uses only `GITHUB_TOKEN`; there are no other secrets. Actions are pinned by commit SHA and
checkouts don't persist credentials. Builds don't use a cache.

## Dry run

To check the build and SBOM steps locally (Linux):

```sh
TAG=v0.0.0-dryrun TARGET=x86_64-unknown-linux-gnu
cargo build --release --locked --target "$TARGET" -p chimera-sensor -p chimera-ship
cargo install cargo-cyclonedx --version 0.5.10 --locked
cargo cyclonedx --format json --spec-version 1.5 --describe binaries --target "$TARGET" --target-in-filename
```

## Release profile

`[profile.release]` in the workspace `Cargo.toml` (#42):

| Setting | Value | Why |
| --- | --- | --- |
| `lto` | `"fat"` | Whole-program optimisation: smaller, faster binaries |
| `codegen-units` | 1 | Better optimisation and a deterministic build |
| `panic` | `"unwind"` | A panic in one connection's task ends that task only; the sensor keeps serving and spooling. `abort` would stop every decoy at once |
| `overflow-checks` | `true` | The same arithmetic behaviour as the tested debug builds |
| `debug` / `strip` | `false` / `"symbols"` | No debug information or symbol table in the shipped binaries |

## Version stamping

Both binaries embed the git commit they were built from (`tools/build-version.rs`, a shared build script):

```text
$ chimera-sensor --version
chimera-sensor 0.2.0 (commit 0123456789abcdef0123456789abcdef01234567)
$ chimera-sensor -V
chimera-sensor 0.2.0
```

The commit comes from the `CHIMERA_BUILD_COMMIT` environment variable when set (40 hex characters; anything else
gives `unknown`), else from `git rev-parse HEAD`, else `unknown` (for example, a source archive without `.git`). The
event field `sensor.software` stays `chimera-sensor <version>`: it is part of `chimera.event/1`, and adding the commit
to it needs the SIEM's agreement.

## Reproducible builds

`tools/reproducible-build.sh [SOURCE_DIR]` builds both binaries with the release profile and `--locked`, remaps the
source, cargo and rustup paths to fixed names (`--remap-path-prefix`), and prints their SHA-256. The build embeds no
time, user, host name or build path, so two builds of the same commit with the same toolchain
(`rust-toolchain.toml`) for the same target give identical binaries, wherever the source is checked out.

The non-required `Reproducible build` workflow (`.github/workflows/reproducible.yml`) checks this on every push to
`main`, on pull requests that touch the build inputs, and by hand: it builds twice from two checkouts in different
directories and fails if the binaries differ. It uploads nothing.

To check a build yourself:

```sh
git clone https://github.com/FluffyHorizon1/chimera.git a && git clone https://github.com/FluffyHorizon1/chimera.git b
git -C a checkout <commit> && git -C b checkout <commit>
bash a/tools/reproducible-build.sh a
bash b/tools/reproducible-build.sh b   # same two hashes
```

Known limits:

- The toolchain version and the target must match (`rust-toolchain.toml` pins the channel, not an exact version, so
  compare builds made with the same `rustc --version`).
- Builds without the path remapping (a plain `cargo build --release`) embed the build directory in panic location
  strings, so they match only when built in the same directory.
- Only the Linux build is checked. Windows (MSVC) reproducibility is not verified yet.
