#!/usr/bin/env bash
# Reproducible release build of chimera-sensor and chimera-ship (#42, docs/RELEASING.md).
#
# usage: tools/reproducible-build.sh [SOURCE_DIR]   (default: the current directory)
#
# Builds with the release profile, --locked, into SOURCE_DIR/target, with the build paths (source, cargo home,
# rustup home) remapped to fixed names so the binaries don't depend on where the source was checked out. The commit
# is taken from git (or CHIMERA_BUILD_COMMIT when set). Prints the SHA-256 of both binaries. Two runs of the same
# commit with the same toolchain on the same target produce identical binaries.
set -euo pipefail
cd "${1:-.}"
src=$(pwd -P)
cargo_home=${CARGO_HOME:-$HOME/.cargo}
rustup_home=${RUSTUP_HOME:-$HOME/.rustup}
export CHIMERA_BUILD_COMMIT=${CHIMERA_BUILD_COMMIT:-$(git rev-parse HEAD)}
export RUSTFLAGS="-D warnings --remap-path-prefix=$src=/build/chimera --remap-path-prefix=$cargo_home=/build/cargo-home --remap-path-prefix=$rustup_home=/build/rustup-home"
export CARGO_TARGET_DIR="$src/target"
cargo build --release --locked -p chimera-sensor -p chimera-ship
cd target/release
sha256sum chimera-sensor chimera-ship
