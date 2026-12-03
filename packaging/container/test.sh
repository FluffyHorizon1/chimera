#!/usr/bin/env bash
# Container smoke test (#43): runs the image as non-root with a read-only root filesystem, no capabilities and no
# privilege gain, sends one Telnet login, and checks the event reached the spool volume. Needs docker and sudo (to
# give the mounted configuration to the image's user, uid 65532). Used by .github/workflows/container.yml.
#
# usage: packaging/container/test.sh [IMAGE]   (default chimera:ci)
set -euo pipefail
img=${1:-chimera:ci}
name=chimera-ci-$$
vol=chimera-ci-data-$$
work=$(mktemp -d)
cleanup() {
  docker rm -f "$name" > /dev/null 2>&1 || true
  docker volume rm "$vol" > /dev/null 2>&1 || true
  sudo rm -rf "$work"
}
trap cleanup EXIT

mkdir -p "$work/etc"
cat > "$work/etc/chimera.toml" <<'TOML'
[sensor]
name = "container-ci"
deployment_id = "container-ci"
tenant = "test-tenant"
state_dir = "/var/lib/chimera-sensor/state"

[spool]
dir = "/var/lib/chimera-sensor/spool"

[capture]
key_file = "/etc/chimera/capture.key"
key_id = "test-only-container"

[telnet]
# Inside the container: published only on the host's loopback by the test below.
listen = "0.0.0.0:2323"
expose = true
failure_delay_ms = 0
TOML
sudo chown -R 65532:65532 "$work/etc"

hardening=(--read-only --cap-drop ALL --security-opt no-new-privileges:true)
docker run --rm "${hardening[@]}" -v "$work/etc:/etc/chimera" "$img" gen-key --out /etc/chimera/capture.key
docker volume create "$vol" > /dev/null
docker run -d --name "$name" "${hardening[@]}" \
  -v "$work/etc:/etc/chimera:ro" -v "$vol:/var/lib/chimera-sensor" \
  -p 127.0.0.1:2323:2323 "$img" > /dev/null

for _ in $(seq 1 60); do
  docker logs "$name" 2>&1 | grep -q 'decoy listening' && break
  sleep 1
done
docker logs "$name" 2>&1 | grep -q 'decoy listening' || { docker logs "$name"; echo "sensor did not start" >&2; exit 1; }

user=$(docker inspect -f '{{.Config.User}}' "$name")
readonly_rootfs=$(docker inspect -f '{{.HostConfig.ReadonlyRootfs}}' "$name")
uid=$(docker top "$name" -eo pid,uid | awk 'NR == 2 { print $2 }')
echo "image user: $user, running uid: $uid, read-only rootfs: $readonly_rootfs"
[ "$user" = "65532:65532" ] && [ "$uid" = "65532" ] && [ "$readonly_rootfs" = "true" ] \
  || { echo "expected non-root (65532) with a read-only root filesystem" >&2; exit 1; }

python3 - <<'PY'
import socket
s = socket.create_connection(("127.0.0.1", 2323), timeout=10)
def until(marker):
    buf = b""
    while marker not in buf:
        chunk = s.recv(4096)
        if not chunk:
            raise SystemExit(f"connection closed before {marker!r}")
        buf += chunk
until(b"login:")
s.sendall(b"root\r\n")
until(b"assword:")
s.sendall(b"container-ci-not-a-secret\r\n")
until(b"incorrect")
s.close()
PY

docker stop -t 20 "$name" > /dev/null
docker cp "$name:/var/lib/chimera-sensor/spool" "$work/out"
cat "$work"/out/*
grep -q '"kind":"auth.attempt"' "$work"/out/* || { docker logs "$name"; echo "no auth.attempt in the spool" >&2; exit 1; }
if docker logs "$name" 2>&1 | grep -q '"level":"ERROR"'; then
  docker logs "$name"; echo "the sensor logged an error" >&2; exit 1
fi
echo "container smoke test passed"
