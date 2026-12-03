#!/usr/bin/env bash
# Installs the .deb in a clean Ubuntu 24.04 container and checks the result (#44): accounts, units, binaries, no
# service enabled, then removes it. Needs docker. Used by .github/workflows/packages.yml.
#
# usage: packaging/deb/test-install.sh DEB
set -euo pipefail
deb=$(cd "$(dirname "$1")" && pwd)/$(basename "$1")
# ubuntu:24.04, pinned by digest; bump deliberately.
image=docker.io/library/ubuntu@sha256:261d8cb462e9e7dba34577fd5e443220b1d9cc650157958bbab4523a5c5124e2
docker run --rm -v "$deb:/tmp/chimera.deb:ro" "$image" bash -euxc '
  export DEBIAN_FRONTEND=noninteractive
  apt-get update -qq
  apt-get install -y -qq /tmp/chimera.deb > /dev/null
  dpkg -s chimera | grep -q "^Status: install ok installed"
  getent passwd chimera-sensor | grep -q ":/usr/sbin/nologin$"
  getent passwd chimera-ship | grep -q ":/usr/sbin/nologin$"
  test "$(stat -c %U:%a /usr/bin/chimera-sensor)" = root:755
  chimera-sensor --version
  chimera-ship --version
  runuser -u chimera-sensor -- chimera-sensor --version
  grep -q "^ExecStart=/usr/bin/chimera-sensor run" /usr/lib/systemd/system/chimera-sensor.service
  grep -q "^ExecStart=/usr/bin/chimera-ship run" /usr/lib/systemd/system/chimera-ship.service
  grep -q "^User=chimera-sensor$" /usr/lib/systemd/system/chimera-sensor.service
  test -d /etc/chimera
  test ! -e /etc/chimera/chimera.toml
  for unit in chimera-sensor chimera-ship; do
    if systemctl is-enabled "$unit.service"; then echo "$unit is enabled on install" >&2; exit 1; fi
  done
  systemd-analyze verify /usr/lib/systemd/system/chimera-sensor.service /usr/lib/systemd/system/chimera-ship.service
  apt-get remove -y -qq chimera > /dev/null
  test ! -e /usr/bin/chimera-sensor
  echo "package install test passed"
'
