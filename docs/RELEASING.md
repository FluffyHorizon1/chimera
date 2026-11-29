# Release assets

`.github/workflows/release.yml` builds the assets for a release that already exists. It never creates, edits or
publishes a release, never pushes a tag and never publishes to a registry. A maintainer publishes the release (which
creates the tag); the workflow then attaches the assets to it.

## Triggers

- `release: published`: runs automatically for the published release's tag.
- `workflow_dispatch` with a `tag` input: rebuilds and re-uploads (`--clobber`) the assets for an existing release.

The run fails if the tag isn't `vX.Y.Z[-pre]` or if no release exists for it.

## Assets

For each tag `vX.Y.Z`:

| Asset | Contents |
| --- | --- |
| `chimera-sensor-vX.Y.Z-x86_64-unknown-linux-gnu`, `chimera-ship-vX.Y.Z-x86_64-unknown-linux-gnu` | Linux binaries (ubuntu-24.04, `--release --locked`) |
| `chimera-sensor-vX.Y.Z-x86_64-pc-windows-msvc.exe`, `chimera-ship-vX.Y.Z-x86_64-pc-windows-msvc.exe` | Windows binaries (windows-2025, `--release --locked`) |
| `<binary>-vX.Y.Z-<target>.cdx.json` | CycloneDX 1.5 JSON SBOM per binary and target (`cargo-cyclonedx`, pinned, installed with `--locked`) |
| `SHA256SUMS` | SHA-256 of every other asset |

To check a download, run `sha256sum -c SHA256SUMS --ignore-missing` in the download directory.

## Permissions

The workflow's token is `contents: read` everywhere except the final upload job, which gets `contents: write` to
attach the assets. It uses only `GITHUB_TOKEN`; there are no other secrets. Actions are pinned by commit SHA and
checkouts don't persist credentials. Builds don't use a cache.

## Dry run

To check the build and SBOM steps locally (Linux):

```sh
TAG=v0.0.0-dryrun TARGET=x86_64-unknown-linux-gnu
cargo build --release --locked --target "$TARGET" -p chimera-sensor -p chimera-ship
cargo install cargo-cyclonedx --version 0.5.10 --locked
cargo cyclonedx --format json --spec-version 1.5 --describe binaries --target "$TARGET" --target-in-filename
```
