#!/usr/bin/env bash
# Parses the Bumble Bee reference units (#221) with systemd-analyze verify. Reference only: nothing is installed or
# started. Each ExecStart binary is replaced by a stub in a scratch root, because the real programs are not
# installed on a CI runner; the copies in the scratch root point at the stubs.
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
scratch="$(mktemp -d)"
trap 'rm -rf "$scratch"' EXIT
mkdir -p "$scratch/units"
for unit in "$here"/*.service; do
  name="$(basename "$unit")"
  exe="$(sed -n 's/^ExecStart=\([^ ]*\).*/\1/p' "$unit")"
  stub="$scratch/bin/$(basename "$exe")"
  mkdir -p "$scratch/bin"
  printf '#!/bin/sh\nexit 0\n' > "$stub"
  chmod 0755 "$stub"
  sed "s|^ExecStart=$exe|ExecStart=$stub|" "$unit" > "$scratch/units/$name"
done
cd "$scratch/units"
out="$(systemd-analyze verify --man=no ./*.service 2>&1 || true)"
printf '%s\n' "$out"
# Missing accounts and unresolved Wants=/After= peers are expected outside a node; anything else fails.
if printf '%s\n' "$out" | grep -v -e 'Failed to resolve user' -e 'Failed to resolve group' -e 'not found' -e '^$' | grep -q .; then
  echo "systemd-analyze reported problems in the Bumble Bee reference units" >&2
  exit 1
fi
echo "Bumble Bee reference units parse cleanly"
