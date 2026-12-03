#!/usr/bin/env bash
# Builds the chimera .deb (#44) from already-built release binaries. Build only: nothing is uploaded or published.
#
# usage: packaging/deb/build-deb.sh BIN_DIR OUT_DIR
#   BIN_DIR  holds chimera-sensor and chimera-ship (for example target/release)
#   OUT_DIR  receives chimera_<version>_amd64.deb
#
# The package installs the binaries in /usr/bin, the hardened units from packaging/systemd (ExecStart pointed at
# /usr/bin), the service accounts (sysusers.d) and the example configurations. It never enables or starts a service:
# the operator writes /etc/chimera/*.toml first (docs/DEPLOYMENT.md, "Debian and Ubuntu package"). systemd creates
# the state and spool directories under /var/lib when a service starts (StateDirectory=). File times come from the
# last commit (SOURCE_DATE_EPOCH), so the same binaries give the same package.
set -euo pipefail
bin_dir=$(cd "$1" && pwd)
out_dir=$2
repo=$(cd "$(dirname "$0")/../.." && pwd)
version=$(sed -n 's/^version = "\(.*\)"$/\1/p' "$repo/Cargo.toml" | head -n1)
[ -n "$version" ] || { echo "no workspace version in Cargo.toml" >&2; exit 1; }
export SOURCE_DATE_EPOCH=${SOURCE_DATE_EPOCH:-$(git -C "$repo" log -1 --format=%ct)}

root=$(mktemp -d)
chmod 0755 "$root"
trap 'rm -rf "$root"' EXIT
install -d "$root/DEBIAN" "$root/usr/bin" "$root/usr/lib/systemd/system" "$root/usr/lib/sysusers.d" \
  "$root/usr/share/doc/chimera/examples"
install -m 0755 "$bin_dir/chimera-sensor" "$bin_dir/chimera-ship" "$root/usr/bin/"
for unit in chimera-sensor chimera-ship; do
  sed "s|/usr/local/bin/|/usr/bin/|g" "$repo/packaging/systemd/$unit.service" > "$root/usr/lib/systemd/system/$unit.service"
  chmod 0644 "$root/usr/lib/systemd/system/$unit.service"
done
install -m 0644 "$repo/packaging/systemd/chimera.sysusers.conf" "$root/usr/lib/sysusers.d/chimera.conf"
install -m 0644 "$repo/chimera.example.toml" "$repo/chimera-ship.example.toml" \
  "$repo/packaging/systemd/low-ports.conf.example" "$repo/packaging/systemd/ship-egress.conf.example" \
  "$root/usr/share/doc/chimera/examples/"
install -m 0644 "$repo/LICENSE" "$root/usr/share/doc/chimera/copyright"

# The highest glibc symbol version the binaries need.
glibc=$(objdump -T "$root/usr/bin/chimera-sensor" "$root/usr/bin/chimera-ship" \
  | grep -o 'GLIBC_[0-9.]*' | sed 's/GLIBC_//' | sort -uV | tail -n1)
size=$(du -sk --exclude=DEBIAN "$root" | cut -f1)

cat > "$root/DEBIAN/control" <<CONTROL
Package: chimera
Version: $version
Architecture: amd64
Section: net
Priority: optional
Depends: libc6 (>= $glibc), libgcc-s1, systemd
Installed-Size: $size
Maintainer: Chimera maintainers <https://github.com/FluffyHorizon1/chimera>
Homepage: https://github.com/FluffyHorizon1/chimera
Description: Chimera decoy sensor and shipper
 chimera-sensor runs decoy services that record attacker interactions as
 chimera.event/1 records; chimera-ship forwards them to the SIEM. Hardened
 systemd units and service accounts included. Services are not enabled or
 started on install.
CONTROL

cat > "$root/DEBIAN/postinst" <<'SCRIPT'
#!/bin/sh
set -e
if [ "$1" = "configure" ]; then
  systemd-sysusers chimera.conf
  install -d -o root -g root -m 0755 /etc/chimera
  if [ -d /run/systemd/system ]; then
    systemctl daemon-reload || true
  fi
fi
exit 0
SCRIPT
cat > "$root/DEBIAN/prerm" <<'SCRIPT'
#!/bin/sh
set -e
if [ "$1" = "remove" ] && [ -d /run/systemd/system ]; then
  systemctl stop chimera-ship.service chimera-sensor.service || true
  systemctl disable chimera-ship.service chimera-sensor.service || true
fi
exit 0
SCRIPT
cat > "$root/DEBIAN/postrm" <<'SCRIPT'
#!/bin/sh
set -e
if [ -d /run/systemd/system ]; then
  systemctl daemon-reload || true
fi
exit 0
SCRIPT
chmod 0755 "$root/DEBIAN/postinst" "$root/DEBIAN/prerm" "$root/DEBIAN/postrm"

find "$root" -exec touch -h -d "@$SOURCE_DATE_EPOCH" {} +
mkdir -p "$out_dir"
deb="$out_dir/chimera_${version}_amd64.deb"
dpkg-deb --root-owner-group -Zxz --build "$root" "$deb"
dpkg-deb --info "$deb"
dpkg-deb --contents "$deb"
