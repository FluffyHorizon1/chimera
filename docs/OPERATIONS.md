# Operating Chimera (#35)

This is the operator guide: how to deploy a lab sensor, where every setting is documented, and the runbook for
day-to-day operation. It does not replace the detailed references:

| Topic | Document |
| --- | --- |
| Least-privilege install, systemd units, the Debian/Ubuntu package, containers, Windows, egress and storage | [DEPLOYMENT.md](DEPLOYMENT.md) |
| Every setting, with its default and allowed values | [CONFIG.md](CONFIG.md) |
| Signing keys, enrolment, rotation, revocation and the stale-key procedure | [SIGNING.md](SIGNING.md) |
| Shipping events to the SIEM | [SHIPPING.md](SHIPPING.md) |
| Prometheus metrics, `/healthz` and `sensor.health` | [METRICS.md](METRICS.md) |
| Heartbeat events and the `deception.sensor.silent` alert | [SIEM_MAPPING.md](SIEM_MAPPING.md#sensorheartbeat) |

## Loopback-only defaults

**Decoys listen on loopback only**, unless a listener sets `expose = true`. The examples and the packaged units do
not change that: `127.0.0.1:2323` (Telnet) and `127.0.0.1:8080` (HTTP) stay on the sensor host.

A decoy reachable from the **internet**, and the **first pilot**, are decisions for the project owner under the
[#49 gate](https://github.com/FluffyHorizon1/chimera/issues/49). Do not do either until that decision is recorded.
Until then, leave every listener on loopback and do not set `expose = true` for a public or otherwise
internet-reachable address.

Exposing a decoy on a private network is still a deliberate opt-in (`expose = true` on that listener only), not a
default. Follow [DEPLOYMENT.md](DEPLOYMENT.md) (unprivileged accounts, hardened units, default-deny egress, port
forwarding rather than binding a privileged port) and the steps under [Exposing a decoy](../README.md#exposing-a-decoy)
in the README. Prefer one specific interface address over `0.0.0.0` / `::`.

## Deploy a lab sensor

A new operator should be able to bring up a loopback-only lab sensor from this section and the links it gives.
Nothing here publishes, registers or exposes a decoy on a network.

1. **Use an unprivileged account.** `chimera-sensor run` refuses to start as root or Administrator unless you pass
   `--allow-root`, which is for a short diagnosis only. The default decoy ports (2323, 8080) need no privilege. See
   [DEPLOYMENT.md](DEPLOYMENT.md#the-sensor-refuses-to-run-as-root-or-administrator).
2. **Build or unpack the binaries.** From a checkout: `cargo build -p chimera-sensor -p chimera-ship` (see the
   README). For a Linux service install, use the hardened units in [`packaging/systemd`](../packaging/systemd), or
   the Debian/Ubuntu package built by `packaging/deb/build-deb.sh` ([DEPLOYMENT.md](DEPLOYMENT.md#debian-and-ubuntu-package-44)).
   The package never enables or starts a service: write the configuration first.
3. **Write a configuration from the example:**

   ```bash
   cp chimera.example.toml chimera.toml     # git-ignored; set name / deployment_id / tenant
   cargo run -p chimera-sensor -- gen-key --out chimera-capture.key   # once per deployment
   cargo run -p chimera-sensor -- check-config --config chimera.toml
   cargo run -p chimera-sensor -- sensor-id --config chimera.toml     # prints the sensor_id to enrol
   cargo run -p chimera-sensor -- run --config chimera.toml
   ```

   Leave `environment = "lab"` unless this is a real deployment. Leave every `listen` address on loopback. Leave
   `[health] heartbeat_secs` at its default (3600, an hourly `sensor.heartbeat`); set it to 0 only for a SIEM that
   does not support the kind yet, which rejects it as `unknown_kind`.
4. **Confirm it is up, on loopback.** From the same host, a Telnet client to `127.0.0.1:2323` or an HTTP client to
   `127.0.0.1:8080` should reach a decoy that never authenticates. Events are written under `spool/` as JSON Lines.
   If you set `[metrics] listen = "127.0.0.1:9464"`, `GET /healthz` on that address answers `200` with the body `ok`
   while the process is running ([METRICS.md](METRICS.md)).
5. **Optional: the shipper.** Shipping is off by default. To forward events, follow [SHIPPING.md](SHIPPING.md), set
   `[spool] ship_state_dir` so retention does not delete unshipped files, and enrol the signing key first
   ([SIGNING.md](SIGNING.md)). Apply a default-deny egress firewall so only the shipper can reach the SIEM
   ([DEPLOYMENT.md](DEPLOYMENT.md#egress-control-18)); the sensor itself never connects out.

For systemd accounts and file modes, storage permissions, ports below 1024, the container image and Windows, use
[DEPLOYMENT.md](DEPLOYMENT.md). Prefer forwarding a low port in the host firewall (for example 23 to 2323) rather
than granting `CAP_NET_BIND_SERVICE`. With the container image, publish only on the host's loopback
(`-p 127.0.0.1:2323:2323`); publishing beyond loopback needs the #49 decision, and Docker bypasses host firewalls such
as ufw (see [DEPLOYMENT.md](DEPLOYMENT.md#container-43)).

## Configuration reference

Do not copy settings into this guide; they drift. **Every setting, with its default and allowed values, is in
[CONFIG.md](CONFIG.md).** Unknown keys are rejected at load. Out-of-range values fail at load; nothing is clamped.

Before you start a service, and after every configuration or binary change, run:

```bash
chimera-sensor check-config --config /etc/chimera/chimera.toml
chimera-ship check-config --config /etc/chimera/chimera-ship.toml
```

The summary is safe to share: it never includes paths, banners, host names, certificates or key material. Warnings
(for example an exposed listener) go to standard error.

## Upgrades

1. Read the Unreleased (or release) section of [CHANGELOG.md](../CHANGELOG.md) and, for a packaged build,
   [RELEASING.md](RELEASING.md).
2. `check-config` the current files with the **new** binaries before you restart, so a rejected setting fails closed
   while the old process is still running.
3. Replace the binaries (or install the new package) and restart the sensor, then the shipper. The Debian/Ubuntu
   package still does not enable a service that you have not enabled yourself.
4. Signing-key files may carry a `created_at=` line after a rotation. Binaries from before that change reject the
   file; see [SIGNING.md](SIGNING.md#pending-key-age-limit-79) before you run an older binary against a current key
   file.
5. Confirm `/healthz` (if metrics are enabled), a fresh `landlock: confined` or expected `landlock:` warning in the
   log, and that the shipper's backlog is not growing (below).

## Runbook

### Health checks

- The sensor and, when shipping is enabled, the shipper are running under their unprivileged accounts.
- `check-config` still succeeds on the live files.
- `GET /healthz` (and `HEAD`) on each enabled metrics listener returns `200` / `ok`. The endpoint is off until
  `[metrics] listen` is set; it serves only `/metrics` and `/healthz`, and a loopback address is expected
  ([METRICS.md](METRICS.md)).
- `sensor.health` events (on by default every 300 s when events were lost) reach the spool and, if shipping is
  enabled, the SIEM. They are a loss report, not a liveness signal.
- On Linux, the start-up log should show `landlock: confined ...` when `[sandbox] landlock` is `auto` or `required`
  and the kernel supports it.

### Stale or abandoned pending signing key

A pending key must be activated within 7 days of `rotate`. If it expires, or you abandon a rotation, **remove that
`key_id` from the SIEM's enrolment** so the registry only lists keys that can appear on events. The canonical
procedure is [SIGNING.md, Runbook: remove an expired or abandoned pending key](SIGNING.md#runbook-remove-an-expired-or-abandoned-pending-key-from-the-siem-124):

1. **Find the `key_id`.** After `rotate` replaces a stale pending key, it prints the old `key_id` and tells you to
   remove it from the SIEM. If you are abandoning a rotation, run `chimera-sensor signing-key show --config …` and
   note the pending `key_id` *before* deleting `<state_dir>/signing-key.next`.
2. **Check it is not the active key.** `signing-key show` (or `check-config`) prints the active `key_id`; it must
   differ. Never remove the active key this way: that is revocation, in [SIGNING.md](SIGNING.md#revocation-key-compromise).
3. **Remove that `key_id` from the SIEM's enrolment** for this `sensor_id`, using the SIEM's own key-registry
   procedure. Delete it outright: it has signed nothing, so it needs no grace period. If the SIEM ever sees an event
   under that `key_id`, treat it as a key compromise.
4. **Carry on.** After a replacement, enrol the new pending key and activate it within 7 days. After abandoning a
   rotation, the sensor keeps signing with the active key.

### Retention

Everything the sensor captures lives in signed JSON events in the spool. There is no other data store. Defaults and
the hard ceiling are in [DEPLOYMENT.md](DEPLOYMENT.md#what-the-sensor-stores-and-for-how-long-58) and
[SHIPPING.md](SHIPPING.md#retention-and-the-shipper-cursor):

- `spool.retention_days` is 30 by default: shipped (or, with no shipper, all) daily files older than that are
  deleted.
- When shipping is enabled, set `[spool] ship_state_dir` to the shipper's `state_dir` so unshipped files are kept.
  A hard ceiling (60 days or 4 GiB by default) still deletes unshipped data to protect the disk; that is logged at
  error level and counted as `chimera_sensor_retention_pruned_unshipped_*`.
- Without `ship_state_dir`, retention is by age only and unshipped files can expire after 30 days.

Spool files hold attacker IP addresses and other personal data. Never commit them. Data-protection decisions for a
third-party pilot are recorded under issue #39; this guide does not add to that process.

### Recorded URLs and command lines: never fetch them

`command.attempt` events record command lines and the URLs they name as **data only**. **Never fetch a recorded
URL, and never resolve its host name, run or open its content: not by hand, not from an analyst workstation, and not
through automated enrichment** (reputation lookups that fetch, sandboxes, crawlers, link unfurlers or any SIEM or
SOAR playbook that retrieves it). The sensor never fetches them either ([ADR 0005](adr/0005-decoy-artifacts.md)).
Treat every recorded string as hostile text: display it escaped and never paste it into a shell or a browser. If
you need to look at a payload, that is a separate, owner-approved investigation outside these systems.

### Shipper backlog

When shipping is enabled, scrape or log the shipper metrics ([METRICS.md](METRICS.md#shipper-chimera-ship-chimera-shiptoml)):

| Metric | Meaning |
| --- | --- |
| `chimera_ship_backlog_bytes` | Spool bytes after the committed cursor, not yet confirmed by the SIEM |
| `chimera_ship_backlog_files` | Spool files with bytes after the committed cursor |

They are measured from file sizes (no spool content is read). A small non-zero value is normal: it can include a
line the sensor is still writing. **A backlog that keeps growing while `chimera_ship_records_delivered_total` stays
flat** means the shipper cannot deliver. Check `chimera_ship_connect_failures_total` and
`chimera_ship_delivery_failures_total`. Left alone, sensor retention will eventually delete unshipped files
(`chimera_ship_missing_files_total`, and the sensor's `retention_pruned_unshipped_*` counters).

Also alert on any increase of `chimera_ship_records_skipped_total` with `reason` `foreign_sensor` or
`unsigned_production`, and of `chimera_ship_missing_files_total`.

### Heartbeat and silence alerts

`sensor.heartbeat` (#27, agreed) is a periodic liveness event on the normal spool, signing and shipper path, so the
SIEM can tell a quiet sensor from a silent one. `sensor.health` is unchanged (a loss report).

- **Default `[health] heartbeat_secs = 3600` (on, hourly).** The SIEM side has merged support. `0` turns it off, which
  is the setting for a SIEM that does not support the kind yet (it rejects it as `unknown_kind`); otherwise the
  allowed range is 300..=86400 seconds. The sensor jitters the period by up to ±10%.
- On the SIEM, a verified heartbeat updates the health view only: it never enters correlation and is never a
  `CorrEvent`. At most one heartbeat per sensor per 60 s is stored; extras count as `health_suppressed`.
- Alert `deception.sensor.silent` is **low**, never higher, and is excluded from all correlation and `critical`
  rules. A sensor is known once a verified heartbeat arrives from it. The alert fires when no verified event of any
  kind has arrived for `chimera_heartbeat_missed_periods` × the last `interval_secs` + 300 s, where
  `chimera_heartbeat_missed_periods` is set per tenant from 2 to 24 (default 2). Any verified event resets the
  timer. It fires once per silence and clears on the next verified event.
- An operator **retire** action on the SIEM stops alerts for a removed sensor. A sensor with `heartbeat_secs = 0`
  never gets a silence alert.

See [SIEM_MAPPING.md](SIEM_MAPPING.md#sensorheartbeat) and [CONFIG.md](CONFIG.md) (`health.heartbeat_secs`).

### Landlock: `auto` vs `required`

On Linux, both binaries confine themselves with Landlock after start-up ([DEPLOYMENT.md](DEPLOYMENT.md#in-process-landlock-confinement-111),
[ADR 0003](adr/0003-process-sandboxing.md)). `[sandbox] landlock` in `chimera.toml` and in `chimera-ship.toml`
chooses what happens if the kernel cannot apply the full restriction:

| Value | When to use it |
| --- | --- |
| `"auto"` (default) | Normal deployments, including mixed or older kernels. Apply what the kernel supports; log a warning and carry on if Landlock is missing or only partly enforced. Other platforms log that it is not applied. |
| `"required"` | Hosts whose kernel is known to support Landlock ABI v4, where you would rather refuse to start than run with a weaker confinement. |
| `"off"` | Only when you must disable it (for example a runtime that blocks the Landlock system calls and cannot be changed). The hardened systemd unit remains the supported confinement. |

Check that Landlock is enabled: `cat /sys/kernel/security/lsm` should list `landlock`. Start the sensor before the
shipper so the spool directory exists, and create the shipper's state directory (or start the shipper once) before
the sensor if retention must read the cursor. Prefer an IP address in `siem.host` (with `siem.server_name` for the
certificate name) so the shipper does not need resolver files or port 53.

### Common failures

| Symptom | What to check |
| --- | --- |
| `refusing to run decoys as root` | Run as the service account; use port forwarding instead of privilege. `--allow-root` is a short lab override only. |
| Config rejected: listen address is not loopback | Set `expose = true` only for a deliberate private-network opt-in. Do not use it for internet exposure without the #49 gate. |
| `landlock: partly enforced` or a start-up refusal under `required` | Kernel or container seccomp does not give ABI v4. Use `auto` until it does, or fix `lsm=` / the runtime profile. |
| Shipper log: spool directory is not allowed | The sensor has not created `spool.dir` yet. Start the sensor, then restart `chimera-ship`. |
| Growing `chimera_ship_backlog_bytes` / `_files`, flat `records_delivered_total` | SIEM reachability, TLS/CRL, `connect_failures_total` and `delivery_failures_total`. Retention will eventually drop unshipped files. |
| Warning that a pending signing key has expired | Follow [Stale or abandoned pending signing key](#stale-or-abandoned-pending-signing-key). The active key is still in use. |
| `DECOY EXPOSED` at start-up or from `check-config` | A listener has `expose = true`. Confirm that was intended and that it is not internet-reachable without the #49 gate. |
