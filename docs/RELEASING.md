# Release assets

`.github/workflows/release.yml` builds the assets for a release tag and attaches them to the release for that tag
once it exists. It never creates, edits or publishes a release, never pushes a tag and never publishes to a registry.
A maintainer pushes the tag and publishes the release; the workflow only builds and uploads assets.

## Draft artefacts (every push to `main`)

`.github/workflows/artefacts.yml` (#46, not a required check) builds the same Linux and Windows release binaries on
every push to `main`, by hand (`workflow_dispatch`), and on pull requests that change the workflow (its dry run). It
keeps them as **workflow artefacts only** (`draft-<target>`, 14 days), named `<binary>-<commit12>-<target>[.exe]`,
with `SHA256SUMS-<target>`. It never creates, edits or publishes a release, pushes no tag, publishes to no registry,
and uses only a read token. Download them from the run's summary page to test a build before any release.

## Triggers

Per the SCS CI & Security Standard v1.0 (§8.2), the workflow runs only on a tag or by hand, never on a push to `main`
or a pull request:

- A pushed tag `vX.Y.Z` or `vX.Y.Z-pre`: builds the binaries, SBOMs and checksums. If a release for the tag already
  exists, the upload job attaches them (after approval, see below); otherwise they stay as workflow artefacts (7 days)
  and nothing is uploaded.
- `workflow_dispatch` with a `tag` input: rebuilds and uploads (`--clobber`) the assets for an existing release. Use
  this after publishing a release whose tag was pushed earlier.

The run fails if the tag isn't `vX.Y.Z[-pre]`, or, when run by hand, if no release exists for it.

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

To check a download, run `sha256sum -c SHA256SUMS --ignore-missing` in the download directory.

Signing and build provenance for release assets are planned in [ADR 0006](adr/0006-release-signing-provenance.md)
(proposed). Until they are implemented, `SHA256SUMS` is the only check.

## Permissions

The workflow's token is `contents: read` everywhere except the final upload job, which gets `contents: write` to
attach the assets and runs only after the `release` Environment approval. It uses only `GITHUB_TOKEN`; there are no other secrets. Actions are pinned by commit SHA and
checkouts don't persist credentials. Builds don't use a cache.

## Dry run

To check the build and SBOM steps locally (Linux):

```sh
TAG=v0.0.0-dryrun TARGET=x86_64-unknown-linux-gnu
cargo build --release --locked --target "$TARGET" -p chimera-sensor -p chimera-ship
cargo install cargo-cyclonedx --version 0.5.10 --locked
cargo cyclonedx --format json --spec-version 1.5 --describe binaries --target "$TARGET" --target-in-filename
```
