# Deploying Chimera with least privilege (#17)

This guide runs the sensor and the shipper as two separate unprivileged service accounts, each in a hardened
sandbox. It changes nothing about exposure: decoys still listen on loopback unless a listener sets `expose = true`,
and exposing a decoy is the project owner's decision (README, "Exposing a decoy"). Egress rules are covered separately
(#18).

## The sensor refuses to run as root or Administrator

`chimera-sensor run` stops at once, before it reads its state or binds a port, when it runs as root (effective UID 0)
on Unix or with an elevated token (Administrator or LocalSystem) on Windows:

```text
refusing to run decoys as root (effective UID 0): ... Pass --allow-root to override (not recommended)
```

`--allow-root` overrides this and logs a warning at start-up. Use it only for a short diagnosis on a lab host. Decoys
need no privilege: the default ports (2323, 8080) are unprivileged, and a low port should be reached by port
forwarding in the host firewall. On Windows, elevation is detected without a token query (the workspace forbids
`unsafe` code), by whether the process can open the first physical disk, which only an elevated token can. A host
without one reads as unprivileged, so the service account below is the primary control there.

## Linux (systemd)

The units in [`packaging/systemd`](../packaging/systemd) are the reference:

| File | Install as |
| --- | --- |
| `chimera.sysusers.conf` | `/usr/lib/sysusers.d/chimera.conf`, then run `systemd-sysusers` |
| `chimera-sensor.service` | `/etc/systemd/system/chimera-sensor.service` |
| `chimera-ship.service` | `/etc/systemd/system/chimera-ship.service` |
| `low-ports.conf.example` | Only if a decoy must bind a port below 1024: `/etc/systemd/system/chimera-sensor.service.d/low-ports.conf` |

### Accounts and files

| Path | Owner and mode | Who reads it |
| --- | --- | --- |
| `/usr/local/bin/chimera-sensor`, `/usr/local/bin/chimera-ship` | `root:root 0755` | |
| `/etc/chimera/chimera.toml` | `root:chimera-sensor 0640` | Sensor |
| `/etc/chimera/chimera-capture.key` | `chimera-sensor:chimera-sensor 0600` | Sensor only (it refuses a group-readable key) |
| `/etc/chimera/chimera-ship.toml` | `root:chimera-ship 0640` | Shipper |
| `/etc/chimera/ship/` (TLS client key and certificate, CA) | `chimera-ship`, key `0600` | Shipper only |
| `/var/lib/chimera-sensor/state/` | `chimera-sensor`, `0750` | `sensor-id` (`0640`) is read by the shipper; `signing-key` stays `0600` |
| `/var/lib/chimera-sensor/spool/` | `chimera-sensor`, `0750`, files `0640` | Read by the shipper |
| `/var/lib/chimera-ship/` | `chimera-ship`, `0750`, cursor `0640` | Read by the sensor's retention |

systemd creates the `/var/lib` directories (`StateDirectory=`). Each unit adds the other service's group with
`SupplementaryGroups=`: the shipper joins `chimera-sensor` to read the spool and `sensor-id` (#74), and the sensor
joins `chimera-ship` to read the cursor. The group-readable modes come from two settings, both off by default:

```toml
# chimera.toml
[sensor]
state_dir = "/var/lib/chimera-sensor/state"
[spool]
dir = "/var/lib/chimera-sensor/spool"
ship_state_dir = "/var/lib/chimera-ship"
share_with_group = true   # spool 0750/0640 and sensor-id 0640; the signing and capture keys stay 0600

# chimera-ship.toml
[ship]
spool_dir = "/var/lib/chimera-sensor/spool"
sensor_state_dir = "/var/lib/chimera-sensor/state"
state_dir = "/var/lib/chimera-ship"
share_with_group = true   # state directory 0750, cursor 0640
```

Without `share_with_group`, everything stays owner-only (`0700`/`0600`), which suits a single account running both
programs.

### What the units restrict

Both units:

- run as their own system account, with `NoNewPrivileges=yes`, empty `CapabilityBoundingSet=` and
  `AmbientCapabilities=`, and `RestrictSUIDSGID=yes`;
- can write only their `StateDirectory=` (`ProtectSystem=strict`), with `ProtectHome=yes`, `PrivateTmp=yes`,
  `PrivateDevices=yes`, `PrivateIPC=yes` and `UMask=0077`;
- protect kernel tunables, modules, logs, control groups, the clock and the host name, and hide other processes
  (`ProtectProc=invisible`, `ProcSubset=pid`);
- refuse namespaces, realtime scheduling, personality changes and writable-executable memory;
- allow only native system calls from `@system-service`, minus the privileged, mount, debug, resource, raw-I/O,
  clock, module, reboot and swap sets;
- limit address families: `AF_INET` and `AF_INET6` for the sensor, plus `AF_UNIX` for the shipper (host name
  resolution through the local resolver);
- cap tasks, open files and memory.

`systemd-analyze security --offline=true` (systemd 257) rates both units **1.3 ("OK")**. A test
(`crates/chimera-sensor/tests/packaging.rs`) keeps these settings and, on a systemd host such as the Linux CI runner,
checks the score stays at or below 2.0. The remaining points are deliberate:

| Not set | Why |
| --- | --- |
| `PrivateNetwork=`, `RestrictAddressFamilies=~AF_INET…`, `IPAddressDeny=` | The sensor must accept connections and the shipper must reach the SIEM. Egress is restricted by the host firewall (#18). |
| `SupplementaryGroups=` (flagged as present) | Needed for the read-only sharing between the two accounts above. |
| `PrivateUsers=` | Its user namespace maps supplementary groups to `nobody`, which would break that sharing. |
| `RootDirectory=`/`RootImage=` | Left to a later packaging step. |
| `DeviceAllow=` (`char-rtc:r`) | The default of `PrivateDevices=yes`. |

### Ports below 1024

Prefer forwarding in the host firewall (for example port 23 to 2323). If that isn't possible, install
`low-ports.conf.example` as a drop-in. It grants exactly `CAP_NET_BIND_SERVICE` and leaves every other restriction in
place. The sensor still never runs as root.

## Windows

- Run each program as its own **virtual service account** (`NT SERVICE\chimera-sensor`, `NT SERVICE\chimera-ship`),
  for example with a service wrapper, never as LocalSystem or an Administrator. The sensor refuses an elevated
  start.
- Use high decoy ports and the Windows Firewall to forward or restrict traffic; nothing needs elevation.
- Grant NTFS permissions to match the table above: the sensor account gets Modify on its state and spool folders;
  the shipper account gets Read on the spool folder and on `sensor-id` only (not `signing-key`), and Modify on its
  own state folder; the sensor account gets Read on the shipper's cursor. Remove inherited access for `Users`.
- Keep the capture key and the TLS client key readable only by the account that uses them.

## Other platforms

Run each program under its own unprivileged account with the same file permissions. The root check applies on every
Unix.
