#!/usr/bin/env bash
# Starts the hardened units from the .deb under a real systemd (the GitHub-hosted Ubuntu runner), not just verifies
# them: installs the package, writes a loopback-only test configuration, starts chimera-ship (shipping disabled, so
# it exits at once) and chimera-sensor, checks the running sensor is confined as the unit says, sends one Telnet
# login, checks the event reached the spool, then stops the services and removes the package. Needs sudo, systemd as
# PID 1 and python3. It changes the machine it runs on: use a disposable runner. Used by
# .github/workflows/systemd-units.yml.
#
# usage: packaging/deb/test-systemd.sh DEB
set -euo pipefail
deb=$(cd "$(dirname "$1")" && pwd)/$(basename "$1")
work=$(mktemp -d)
sensor_unit=chimera-sensor.service
ship_unit=chimera-ship.service

dump() {
  echo "::group::journal"
  sudo journalctl -u "$sensor_unit" -u "$ship_unit" --no-pager -o short-iso || true
  echo "::endgroup::"
}
# shellcheck disable=SC2154
trap 'rc=$?; [ "$rc" -eq 0 ] || dump; rm -rf "$work"; exit "$rc"' EXIT
fail() { echo "FAIL: $*" >&2; exit 1; }

[ "$(ps -p 1 -o comm=)" = systemd ] || fail "systemd is not PID 1 here"
sudo systemctl is-system-running --wait > /dev/null 2>&1 || true

sudo DEBIAN_FRONTEND=noninteractive apt-get install -y -qq "$deb" > /dev/null
getent passwd chimera-sensor chimera-ship > /dev/null
for unit in "$sensor_unit" "$ship_unit"; do
  if systemctl is-enabled "$unit" > /dev/null 2>&1; then fail "$unit is enabled on install"; fi
  if systemctl is-active "$unit" > /dev/null 2>&1; then fail "$unit is running after install"; fi
done

# Configuration: loopback only, a test-only capture key, owner-only files as DEPLOYMENT.md describes.
chimera-sensor gen-key --out "$work/capture.key" 2> /dev/null
sudo install -o chimera-sensor -g chimera-sensor -m 0600 "$work/capture.key" /etc/chimera/chimera-capture.key
sudo tee /etc/chimera/chimera.toml > /dev/null <<'TOML'
[sensor]
name = "systemd-ci"
deployment_id = "systemd-ci"
tenant = "test-tenant"
state_dir = "/var/lib/chimera-sensor/state"

[spool]
dir = "/var/lib/chimera-sensor/spool"
share_with_group = true
ship_state_dir = "/var/lib/chimera-ship"

[capture]
key_file = "/etc/chimera/chimera-capture.key"
key_id = "test-only-systemd"

[telnet]
listen = "127.0.0.1:2323"
failure_delay_ms = 0

[metrics]
listen = "127.0.0.1:9464"
TOML
sudo tee /etc/chimera/chimera-ship.toml > /dev/null <<'TOML'
[ship]
enabled = false
spool_dir = "/var/lib/chimera-sensor/spool"
state_dir = "/var/lib/chimera-ship"
sensor_state_dir = "/var/lib/chimera-sensor/state"
share_with_group = true
TOML
sudo chown root:chimera-sensor /etc/chimera/chimera.toml
sudo chown root:chimera-ship /etc/chimera/chimera-ship.toml
sudo chmod 0640 /etc/chimera/chimera.toml /etc/chimera/chimera-ship.toml

# The shipper: with shipping disabled it starts under its hardened unit, logs that, and exits cleanly. systemd
# creates its state directory (StateDirectory=), which the sensor reads.
sudo systemctl start "$ship_unit"
for _ in $(seq 1 30); do
  [ "$(systemctl show -p ActiveState --value "$ship_unit")" = inactive ] && break
  sleep 1
done
[ "$(systemctl show -p Result --value "$ship_unit")" = success ] || fail "$ship_unit did not exit cleanly"
sudo journalctl -u "$ship_unit" --no-pager -o cat | grep -q "shipping is disabled" || fail "no shipper start-up line"
[ "$(stat -c %U:%a /var/lib/chimera-ship)" = chimera-ship:750 ] || fail "unexpected shipper state directory mode"

# The sensor.
sudo systemctl start "$sensor_unit"
up=0
for _ in $(seq 1 60); do
  if (exec 3<> /dev/tcp/127.0.0.1/2323) 2> /dev/null; then up=1; break; fi
  systemctl is-active --quiet "$sensor_unit" || fail "$sensor_unit stopped while starting"
  sleep 1
done
[ "$up" = 1 ] || fail "the sensor did not listen on 127.0.0.1:2323"

pid=$(systemctl show -p MainPID --value "$sensor_unit")
[ "$pid" -gt 1 ] || fail "no main process"
[ "$(ps -o user= -p "$pid")" = chimera-sensor ] || fail "the sensor does not run as chimera-sensor"
status=$(sudo cat "/proc/$pid/status")
echo "$status" | grep -E '^(Uid|Gid|Groups|NoNewPrivs|Seccomp|CapEff|CapBnd|CapAmb):'
echo "$status" | grep -q '^NoNewPrivs:[[:space:]]*1$' || fail "NoNewPrivs is not set"
echo "$status" | grep -q '^CapEff:[[:space:]]*0000000000000000$' || fail "the sensor has effective capabilities"
echo "$status" | grep -q '^CapBnd:[[:space:]]*0000000000000000$' || fail "the capability bounding set is not empty"
echo "$status" | grep -q '^Seccomp:[[:space:]]*2$' || fail "no seccomp filter is active"
curl -fsS --max-time 5 http://127.0.0.1:9464/healthz > /dev/null || fail "/healthz did not answer"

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
s.sendall(b"systemd-ci-not-a-secret\r\n")
until(b"incorrect")
s.close()
PY
found=0
for _ in $(seq 1 30); do
  if sudo sh -c 'cat /var/lib/chimera-sensor/spool/* 2> /dev/null' | grep -q '"kind":"auth.attempt"'; then found=1; break; fi
  sleep 1
done
[ "$found" = 1 ] || fail "no auth.attempt reached the spool"
[ "$(sudo stat -c %U /var/lib/chimera-sensor/spool)" = chimera-sensor ] || fail "the spool is not owned by chimera-sensor"
systemctl is-active --quiet "$sensor_unit" || fail "$sensor_unit is no longer running"

# In-process Landlock under the unit's seccomp filter: the filter must let the three landlock_* calls through (they
# are not in @system-service), so that both layers apply. The kernel's list of active security modules is printed
# for the log.
echo "security modules: $(cat /sys/kernel/security/lsm 2> /dev/null || echo unknown)"
sensor_log=$(sudo journalctl -u "$sensor_unit" --no-pager -o cat)
echo "$sensor_log" | grep -E 'landlock' || true
echo "$sensor_log" | grep -q 'landlock: confined' || fail "the sensor did not apply Landlock under its unit"
echo "$sensor_log" | grep -q 'landlock: not applied' && fail "the sensor skipped Landlock under its unit"

# The shipper with shipping enabled (it confines itself only once it has something to ship). A test-only certificate
# authority and client certificate are made here; nothing listens on the SIEM port, so it just retries.
sudo install -d -o chimera-ship -g chimera-ship -m 0750 /etc/chimera/ship
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 2 -subj "/CN=test-only-ca" \
  -keyout "$work/ca.key" -out "$work/ca.pem" 2> /dev/null
openssl req -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -subj "/CN=test-only-shipper" \
  -keyout "$work/ship.key" -out "$work/ship.csr" 2> /dev/null
# A version 3 certificate (the shipper refuses version 1), for client authentication.
printf 'basicConstraints=CA:FALSE\nextendedKeyUsage=clientAuth\n' > "$work/ship.ext"
openssl x509 -req -in "$work/ship.csr" -CA "$work/ca.pem" -CAkey "$work/ca.key" -CAcreateserial -days 2 \
  -extfile "$work/ship.ext" -out "$work/ship.pem" 2> /dev/null
sudo install -o chimera-ship -g chimera-ship -m 0644 "$work/ca.pem" /etc/chimera/ship/ca.pem
sudo install -o chimera-ship -g chimera-ship -m 0644 "$work/ship.pem" /etc/chimera/ship/ship.pem
sudo install -o chimera-ship -g chimera-ship -m 0600 "$work/ship.key" /etc/chimera/ship/ship.key
sudo tee /etc/chimera/chimera-ship.toml > /dev/null <<'TOML'
[ship]
enabled = true
spool_dir = "/var/lib/chimera-sensor/spool"
state_dir = "/var/lib/chimera-ship"
sensor_state_dir = "/var/lib/chimera-sensor/state"
share_with_group = true
backoff_initial_ms = 1000
backoff_max_ms = 2000

[siem]
host = "127.0.0.1"
server_name = "siem.example.test"
port = 65432
ca_file = "/etc/chimera/ship/ca.pem"
client_cert_file = "/etc/chimera/ship/ship.pem"
client_key_file = "/etc/chimera/ship/ship.key"
TOML
sudo chown root:chimera-ship /etc/chimera/chimera-ship.toml
sudo chmod 0640 /etc/chimera/chimera-ship.toml
sudo systemctl start "$ship_unit"
confined=0
for _ in $(seq 1 30); do
  if sudo journalctl -u "$ship_unit" --no-pager -o cat | grep -q 'landlock: confined'; then confined=1; break; fi
  systemctl is-active --quiet "$ship_unit" || fail "$ship_unit stopped while starting"
  sleep 1
done
sudo journalctl -u "$ship_unit" --no-pager -o cat | grep -E 'landlock' || true
[ "$confined" = 1 ] || fail "the shipper did not apply Landlock under its unit"
sudo journalctl -u "$ship_unit" --no-pager -o cat | grep -q 'landlock: not applied' && fail "the shipper skipped Landlock under its unit"
ship_pid=$(systemctl show -p MainPID --value "$ship_unit")
ship_status=$(sudo cat "/proc/$ship_pid/status")
echo "$ship_status" | grep -q '^Seccomp:[[:space:]]*2$' || fail "no seccomp filter is active on the shipper"
echo "$ship_status" | grep -q '^CapEff:[[:space:]]*0000000000000000$' || fail "the shipper has effective capabilities"
sudo systemctl stop "$ship_unit"
systemctl is-active --quiet "$ship_unit" && fail "$ship_unit did not stop"

echo "::group::systemd-analyze security (informational)"
systemd-analyze security "$sensor_unit" "$ship_unit" --no-pager || true
echo "::endgroup::"

sudo journalctl -u "$sensor_unit" -u "$ship_unit" --no-pager -o cat | grep -E '(^|[[:space:]])ERROR[[:space:]]' && fail "a unit logged an error"

sudo systemctl stop "$sensor_unit"
systemctl is-active --quiet "$sensor_unit" && fail "$sensor_unit did not stop"

# Removal stops and disables the units and leaves the configuration and data in place.
sudo DEBIAN_FRONTEND=noninteractive apt-get remove -y -qq chimera > /dev/null
[ ! -e /usr/bin/chimera-sensor ] || fail "the binary is still installed"
[ -e /etc/chimera/chimera.toml ] || fail "removal deleted the configuration"
echo "systemd start test passed"
