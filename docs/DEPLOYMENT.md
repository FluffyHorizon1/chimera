# Deploying Chimera with least privilege (#17)

This guide runs the sensor and the shipper as two separate unprivileged service accounts, each in a hardened
sandbox. Day-to-day operation, a lab walkthrough and the operator runbook are in [OPERATIONS.md](OPERATIONS.md).
It changes nothing about exposure: decoys still listen on loopback unless a listener sets `expose = true`.
A decoy reachable from the internet, and the first pilot, need a recorded decision under the
[#49 gate](https://github.com/FluffyHorizon1/chimera/issues/49) and must not be done otherwise (README,
"Exposing a decoy"; [OPERATIONS.md](OPERATIONS.md#loopback-only-defaults)). Egress rules are covered separately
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

### Debian and Ubuntu package (#44)

`packaging/deb/build-deb.sh` builds `chimera_<version>_amd64.deb` from release binaries; the non-required
`Packages` workflow builds it on every push to `main`, installs it in a clean Ubuntu 24.04 container
(`packaging/deb/test-install.sh`) and keeps it as a workflow artefact. It is not published to any package
repository. The separate non-required `Systemd units` workflow installs it on a GitHub-hosted Ubuntu runner (real
systemd) and starts both hardened units (`packaging/deb/test-systemd.sh`). The package installs:

| Path | Contents |
| --- | --- |
| `/usr/bin/chimera-sensor`, `/usr/bin/chimera-ship` | The binaries (`root:root 0755`) |
| `/usr/lib/systemd/system/chimera-{sensor,ship}.service` | The units above, with `ExecStart=` pointing at `/usr/bin` |
| `/usr/lib/sysusers.d/chimera.conf` | The two service accounts, created on install (`systemd-sysusers`) |
| `/usr/share/doc/chimera/examples/` | `chimera.example.toml`, `chimera-ship.example.toml` and the two drop-in examples |

It creates `/etc/chimera` (`root:root 0755`) but no configuration, and **never enables or starts a service**: write
the files in the table below first, then `systemctl enable --now chimera-sensor` (and `chimera-ship`). systemd
creates the state and spool directories under `/var/lib` when a service starts. Removing the package stops and
disables the services and leaves `/etc/chimera` and `/var/lib/chimera-*` (configuration, keys and captured data) for
the operator to delete.

### Accounts and files

| Path | Owner and mode | Who reads it |
| --- | --- | --- |
| `/usr/local/bin/chimera-sensor`, `/usr/local/bin/chimera-ship` | `root:root 0755` | |
| `/etc/chimera/chimera.toml` | `root:chimera-sensor 0640` | Sensor |
| `/etc/chimera/chimera-capture.key` | `chimera-sensor:chimera-sensor 0600` | Sensor only (it refuses a group-readable key) |
| `/etc/chimera/chimera-ship.toml` | `root:chimera-ship 0640` | Shipper |
| `/etc/chimera/ship/` (TLS client key and certificate, CA) | `chimera-ship`, key `0600` | Shipper only (it refuses a client key with any group or other permission bit on Unix) |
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

### Storage permissions on every platform (#80, #21)

The sensor's state directory (`sensor-id`, `signing-key`), its spool and the shipper's state directory are set at
every start, including when they already exist:

| | Unix, default | Unix, `share_with_group = true` | Windows, default | Windows, `share_with_group = true` |
|---|---|---|---|---|
| Sensor `state_dir` | `0700`; `sensor-id` `0600` | `0750`; `sensor-id` `0640` | owner-only ACL (below) | left as the operator set it |
| `signing-key` | `0600`, refused otherwise | `0600`, refused otherwise | inherits the state directory's ACL | as the directory |
| Spool directory and `events-*.jsonl` | `0700` / `0600` | `0750` / `0640` | owner-only ACL, inherited by every file | left as the operator set it |
| Shipper `state_dir` and cursor | `0700` / `0600` | `0750` / `0640` | owner-only ACL | left as the operator set it |

- **Unix.** A directory or file other users can only read is tightened back to the configured mode; a
  state directory other users can *write* is refused, never repaired, because its contents can no longer be
  trusted.
- **Windows.** "Owner-only ACL" means a protected access control list (no inheritance from the parent folder)
  granting Full control to the account running the program, `SYSTEM` and `Administrators` only, inherited by every
  file and subfolder; existing entries on files inside are reset to inherit it. It is applied with the system's
  `icacls.exe` and checked afterwards; a failure stops the program. With separate sensor and shipper accounts, set
  `share_with_group = true` in both configs and grant the access in [Windows](#windows) below by hand: the programs
  then leave the ACLs alone.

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

### In-process Landlock confinement (#111)

On Linux the sensor and the shipper also confine themselves, whatever starts them
([ADR 0003](adr/0003-process-sandboxing.md)). Once the sensor's identity and keys are loaded and the spool directory
exists, and before it starts any other thread, it uses the kernel's
[Landlock](https://docs.kernel.org/userspace-api/landlock.html) to restrict itself (every thread) for the rest of its
life to:

- **the spool directory** (`spool.dir`): read, create, append to and delete files;
- **the shipper's state directory** (`spool.ship_state_dir`), read only, so retention can read the cursor;
- **no other file system access**, and **no outbound TCP connections** (Landlock ABI v4, Linux 6.7 or later). The
  decoys only ever accept connections, so this changes nothing in normal operation;
- **TCP `bind` only on the configured ports** (the `listen` ports of the enabled decoys and of `[metrics]`; ABI v4).
  The listeners are bound after the restriction, so a port that is not configured cannot be opened later.

The shipper (`chimera-ship`, its own `[sandbox] landlock` in `chimera-ship.toml`) restricts itself, once the sensor
identity and the TLS material are loaded, to:

- **its state directory** (`ship.state_dir`): read, create, replace (rename) and delete files, for the cursor;
- **the sensor's spool directory** (`ship.spool_dir`), read only;
- with `siem.crl_file`: the **directories** of `ca_file`, `client_cert_file`, `client_key_file` and `crl_file`,
  read only, because every connection re-reads them (a directory, so that a CRL replaced by rename stays readable);
- with a host name in `siem.host` (not an IP address): what the C library's resolver reads, read only
  (`/etc/resolv.conf`, `/etc/hosts`, `/etc/nsswitch.conf`, `/etc/host.conf`, `/etc/gai.conf`, `/etc/services`,
  `/etc/ld.so.cache`, the directory `/etc/resolv.conf` links to if it is outside `/etc`, and the library directories
  `/lib`, `/lib64`, `/usr/lib`, `/usr/lib64` for the name-service modules), and TCP port 53 for DNS over TCP;
- **outbound TCP only to `siem.port`** (ABI v4). Landlock rules are per port, not per address; the shipper's own code
  connects to `siem.host` only, and the host firewall rules above restrict the address;
- **TCP `bind` only on the `[metrics]` port**, when it is enabled (none otherwise).

This is defence in depth on top of the hardened unit above, which stays the supported confinement. A compromised
process cannot widen the restriction. The log line `landlock: confined ...` names the ABI level in use.

Both programs also ask for the newer layers, best effort in every mode (`required` does not insist on them, because
older kernels do not have them): on ABI v5 (Linux 6.10) ioctls on device files are refused, and on ABI v6 (Linux 6.12)
the process cannot connect to an abstract UNIX socket created outside the sandbox or send signals to processes outside
it. The log line says which of the two are in force (`device_ioctl_restricted`, `sockets_and_signals_scoped`).

What Landlock does not cover, so the units, the host firewall and the container runtime still matter:

- **Addresses.** TCP rules are per port. A host name in `siem.host` also opens TCP port 53 on any address (the shipper
  logs a warning); an IP address in `siem.host` does not.
- **UDP and other protocols.** Landlock's network rules cover TCP only (a host-name lookup uses UDP, which is why the
  host firewall is the egress control).
- **Pathname UNIX sockets.** Connecting to a socket file is not a file system right before ABI v9 (a newer kernel than
  the rules here are written for). The hardened units restrict address families; a container needs its own seccomp
  profile for this.
- **What was open before the restriction**, such as the listening sockets, the standard streams and files already
  opened, and the system calls themselves (seccomp is the unit's `SystemCallFilter`, not Landlock).

`[sandbox] landlock` chooses what happens:

| Value | Behaviour |
| --- | --- |
| `"auto"` (default) | Apply it where the kernel supports it. On a kernel without Landlock, or with fewer features (a `landlock: partly enforced` warning names what is missing), carry on with what the kernel gives. Other platforms (Windows, macOS) log that Landlock is not applied. |
| `"off"` | Never apply it. |
| `"required"` | Refuse to start unless the restriction is completely enforced. Use it where the kernel is known to support Landlock ABI v4 and you want a failure rather than a silent downgrade. |

Notes:

- Use an IP address in `siem.host` (with `siem.server_name` for the certificate name) for the narrowest shipper
  rules: no resolver files and no port 53.
- If `ship.spool_dir` does not exist when the shipper starts, it is not allowed (a warning says so): start the sensor
  first, then restart `chimera-ship`.
- If `/etc/resolv.conf` is replaced by a file outside the allowed paths while the shipper runs, restart it.
- If `spool.ship_state_dir` does not exist when the sensor starts, it is not allowed (a warning says so): create it, or
  start `chimera-ship` once, then restart the sensor. Until then retention reads no cursor and keeps every file.
- Check that Landlock is on: `cat /sys/kernel/security/lsm` should list `landlock`. Some distributions need
  `lsm=...,landlock` on the kernel command line.
- A container runtime or seccomp profile that blocks the `landlock_*` system calls makes `auto` log a warning and
  `required` refuse to start.
  The packaged systemd units allow the `@sandbox` system-call group (`landlock_*`, `seccomp`) in
  their `SystemCallFilter` (it is not part of `@system-service`), so the unit's seccomp filter and Landlock apply
  together. A unit you wrote yourself, or a copy made before this was added, needs the same line.

### Ports below 1024

Prefer forwarding in the host firewall (for example port 23 to 2323). If that isn't possible, install
`low-ports.conf.example` as a drop-in. It grants exactly `CAP_NET_BIND_SERVICE` and leaves every other restriction in
place. The sensor still never runs as root.

## Container (#43)

`packaging/container/Dockerfile` builds an image with `chimera-sensor` (the entrypoint) and `chimera-ship` on a
distroless base (glibc only: no shell, no package manager), as user `65532:65532`. Base images are pinned by digest.
The non-required `Container` workflow builds it and runs `packaging/container/test.sh` on every push to `main`; the
image is never pushed to a registry (publishing one is an owner decision), so build it yourself:

```sh
docker build -f packaging/container/Dockerfile --build-arg CHIMERA_BUILD_COMMIT=$(git rev-parse HEAD) -t chimera .
```

Run it with a read-only root filesystem, no capabilities and no privilege gain. The only writable path is the volume
at `/var/lib/chimera-sensor` (`state/` and `spool/`); the configuration and capture key are mounted read-only at
`/etc/chimera`, owned by uid 65532 (the key `0600`):

```sh
docker run -d --name chimera-sensor --read-only --cap-drop ALL --security-opt no-new-privileges:true \
  -v /srv/chimera/etc:/etc/chimera:ro -v chimera-data:/var/lib/chimera-sensor \
  -p 127.0.0.1:2323:2323 chimera
```

In `chimera.toml` set `state_dir = "/var/lib/chimera-sensor/state"`, `[spool] dir = "/var/lib/chimera-sensor/spool"`,
and a decoy `listen = "0.0.0.0:<port>"` with `expose = true` (inside the container, a loopback listener can't be
reached through a published port). Keep the container's ports at 1024 and above. Logs go to standard output (JSON
Lines by default in the image). Landlock (`[sandbox] landlock = "auto"`) applies where the runtime's seccomp profile allows it, and otherwise logs a warning; `required` makes it
mandatory. To run `chimera-ship` from the same image, override the entrypoint:
`--entrypoint /usr/local/bin/chimera-ship ... run --config /etc/chimera/chimera-ship.toml`.

**Publish on loopback only.** Always give the host address in `-p` (`127.0.0.1:2323:2323`). `-p 2323:2323` publishes on
every host interface, which is exposure to any network that can reach the host. Publishing beyond loopback needs the #49
decision (see [OPERATIONS.md](OPERATIONS.md)). Docker adds its own forwarding rules, so a published port **bypasses
host firewalls** such as ufw and the usual nftables input rules: a deny rule there does not stop it. Restrict published
ports in the `DOCKER-USER` chain, or keep the publish address on loopback and forward from a host firewall you
control. Do not publish a low port such as 23 directly either; it is the same exposure.

## Windows

**Windows is best-effort for v0.x.** Linux, with the Debian/Ubuntu package and its hardened units, or the container, is
the production platform; use Windows for evaluation and lab work. The programs build and their tests run on Windows in
CI, but the controls below that exist on Linux do not all have a Windows counterpart yet.

- Run each program as its own **virtual service account** (`NT SERVICE\chimera-sensor`, `NT SERVICE\chimera-ship`),
  for example with a service wrapper (a reference is in [`packaging/windows`](../packaging/windows/README.md)), never as LocalSystem or an Administrator. The sensor refuses an elevated
  start.
- Use high decoy ports and the Windows Firewall to forward or restrict traffic; nothing needs elevation.
- With one account for both programs, nothing is needed: the folders get owner-only ACLs at every start
  ([Storage permissions](#storage-permissions-on-every-platform-80-21)).
- With separate accounts, set `share_with_group = true` in `chimera.toml` (`[spool]`) and `chimera-ship.toml`
  (`[ship]`), so the programs keep the ACLs you set, and grant NTFS permissions to match the table above: the sensor
  account gets Modify on its state and spool folders; the shipper account gets Read on the spool folder and on
  `sensor-id` only (not `signing-key`), and Modify on its own state folder; the sensor account gets Read on the
  shipper's cursor. Disable inheritance and remove access for `Users`.
- Keep the capture key and the TLS client key readable only by the account that uses them. Both programs refuse a key whose
  ACL grants anyone else access, and say how to fix it (`icacls <file> /inheritance:r /grant:r "*<your SID>:R"`).

### Windows: what is not covered yet

| Area | Linux | Windows today |
|---|---|---|
| In-process confinement | Landlock (files, TCP ports, and more) | None. The service account, file permissions and the firewall rules below are the controls. Real confinement is deferred ([#207](https://github.com/FluffyHorizon1/chimera/issues/207)). |
| Outbound traffic from the sensor | Refused in-process, and by the unit's restrictions | Only the Windows Firewall rule in [Egress control](#windows-firewall) when you apply it. |
| Elevation check | Effective UID | Whether the process can open the first physical disk; some hosts read as unprivileged when elevated. Use a virtual service account. |
| Capture key and TLS client key permissions | Checked at start; a key readable by others is refused | Checked at start: a key whose access control list grants access to any account besides the running one, `SYSTEM` and `Administrators` (inherited entries included) is refused. `gen-key` restricts the file it creates. |
| Stopping the service | `SIGTERM` and `SIGINT` end sessions, write the final statistics and commit the cursor | Ctrl-C only. A service wrapper must send Ctrl-C; there is no service-control integration. |
| Capture key and TLS client key permissions | Checked at start; a key readable by others is refused | Not checked; restrict the file's ACL yourself. |
| Stopping the service | `SIGTERM` and `SIGINT` end sessions, write the final statistics and commit the cursor | Ctrl-C, Ctrl-Break, closing the console and system shutdown end sessions, write the final statistics and commit the cursor, so a service wrapper that sends Ctrl+C or Ctrl-Break on stop works. The programs have no service-control integration of their own: ending the process without a console event (for example `taskkill /f`) skips the clean stop. |
| Service definition and installer | systemd units, Debian/Ubuntu package | A reference only: WinSW definitions and an install script in [`packaging/windows`](../packaging/windows/README.md) (not tested on a host by CI beyond parsing). No installer or package. |
| Container | Linux image | Not applicable (Linux containers only). |
| Tests | Full suite, including confinement, shutdown and packaging tests | The cross-platform suite on `windows-2025`; Linux-only tests do not run. |

## Other platforms

Run each program under its own unprivileged account with the same file permissions. The root check applies on every
Unix.

## Egress control (#18)

**The sensor never opens an outbound connection and never resolves a name.** Decoys only accept connections, and
they answer only on the connection the attacker opened. Three checks enforce this in CI:

- **Code:** `crates/chimera-sensor/clippy.toml` forbids every outbound or resolving call in the sensor (TCP
  `connect`, any UDP socket, `lookup_host`, `to_socket_addrs`), so the `clippy` job fails on one.
- **Dependencies:** `crates/chimera-sensor/tests/no_outbound.rs` checks that the source has no such call, and that
  the sensor's dependencies are a reviewed list.
- **Run time (Linux):** the same test runs `chimera-sensor run`, drives Telnet and HTTP sessions at it (including
  absolute-form and `CONNECT` requests a proxy would follow), and samples every socket the process holds. Each one
  must be a decoy listener or a connection accepted on one, and the process must have no UDP sockets.

The shipper is the only component that connects out, and only to the SIEM (`[siem]` in `chimera-ship.toml`, port
65432 by default). A host firewall that denies all other egress is the second layer, and is required before a decoy
is exposed.

### nftables (Linux)

Replace `192.0.2.50` (a documentation address) with the SIEM's address. Load the rules with `nft -f`, keeping your
own management rules (SSH, NTP, package updates) for administrative accounts only.

```nft
table inet chimera_egress {
    chain output {
        type filter hook output priority filter; policy drop;

        oif "lo" accept
        # Replies on connections that were opened from outside (decoy sessions, SSH).
        ct state established,related accept

        # The shipper, and only the shipper, to the SIEM.
        meta skuid "chimera-ship" ip daddr 192.0.2.50 tcp dport 65432 ct state new accept
        # Only if [siem] names a host: let the shipper reach the local resolver.
        # meta skuid "chimera-ship" ip daddr 127.0.0.53 udp dport 53 accept

        # Anything the sensor tries is logged and dropped.
        meta skuid "chimera-sensor" log prefix "chimera-sensor egress: " drop

        # Host management for administrative accounts goes here, for example:
        # meta skuid 0 udp dport 123 accept
    }
}
```

- `policy drop` makes the default deny. The sensor gets nothing new, because replies to inbound sessions match
  `established`.
- For an IPv6 SIEM, use `ip6 daddr` in the shipper rule.
- Check with `nft list ruleset`. Then, from the sensor host, a `sudo -u chimera-sensor` connection attempt to any
  address must fail, while `chimera-ship` must still deliver: its log shows batches confirmed.

**systemd layer (optional).** `packaging/systemd/ship-egress.conf.example` limits the shipper's unit to the SIEM
address with `IPAddressDeny=any` and `IPAddressAllow=`. The sensor unit doesn't use `IPAddressDeny=`, because it
filters inbound traffic too. On a sensor host the host firewall above is the egress control.

### Windows Firewall

Run in an elevated PowerShell. Set the paths and the SIEM address first, and keep your own outbound rules for host
management:

```powershell
Set-NetFirewallProfile -Profile Domain,Private,Public -DefaultOutboundAction Block
New-NetFirewallRule -DisplayName "Chimera shipper to SIEM" -Direction Outbound -Action Allow `
  -Program "C:\Program Files\Chimera\chimera-ship.exe" -Protocol TCP -RemoteAddress 192.0.2.50 -RemotePort 65432
New-NetFirewallRule -DisplayName "Chimera sensor: no outbound" -Direction Outbound -Action Block `
  -Program "C:\Program Files\Chimera\chimera-sensor.exe"
```

The firewall is stateful, so the sensor's replies to inbound decoy sessions are still allowed. Inbound rules for the
decoy ports are part of the exposure decision and are not shown here.

## What the sensor stores, and for how long (#58)

Everything the sensor captures is inside signed JSON events in the spool (`spool.dir`), with owner-only
permissions. There is no other data store, and the sensor never writes captured input to separate files. See
[ADR 0005](adr/0005-decoy-artifacts.md) for the decisions.

- **Credentials:** a keyed hash (HMAC-SHA256) and the length by default; never the password unless
  `capture.password = "plain"` is set for an approved lab exercise (#24).
- **Session input:** the length and the keyed hash; the bytes only under `plain`.
- **HTTP requests:** method, path, selected headers (credential-bearing values withheld) and the body length and
  keyed hash. Never the body or cookies.
- **Command lines and URLs (`command.attempt`, off by default):** a line typed at the Telnet username prompt that
  looks like a shell command, up to 1024 bytes, with userinfo, query and fragment removed from any URL in it, plus up
  to 8 extracted URLs of at most 256 bytes. The line is also recorded as the username of the `auth.attempt` that
  follows. Never fetched, resolved or run. Fields are in [EVENT_SCHEMA.md](EVENT_SCHEMA.md#commandattempt).
- **SSH (off by default; only when `[ssh]` is configured):** the client's identification string (at most 255 bytes,
  control characters replaced), the key exchange offer (as a hash and its size), passwords and keyboard-interactive
  responses as for the other decoys (keyed hash by default), and for public-key offers only their count and up to 8
  SHA-256 fingerprints, never a key. No channel, command or file is ever accepted, and `raw_input` stays empty. The
  persistent host key (`ssh-host-key`, `0600`) is one more file in the state directory.
- **Health and liveness:** `sensor.health` (counters of local loss) and, unless `[health] heartbeat_secs = 0`, a
  periodic `sensor.heartbeat` (hourly by default) carrying just its interval. Neither carries captured data.
- **Artifacts:** no uploaded files and no downloaded payloads. Decoys never fetch a URL they are sent.
- **Retention:** spool files are deleted after `spool.retention_days` (30 by default). Unshipped events are kept at
  most `spool.unshipped_max_days` (60) when shipping is enabled, and the oldest files are deleted, shipped or not,
  while the spool is larger than `spool.max_total_bytes` (4 GiB); both ceilings are logged and counted when they
  delete data.
