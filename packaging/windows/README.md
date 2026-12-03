# Windows reference service definition

Windows is a best-effort platform for v0.x; Linux (the Debian/Ubuntu package with its hardened units, or the container)
is the production platform ([DEPLOYMENT.md](../../docs/DEPLOYMENT.md#windows)). This folder is a **reference** for
running the two programs as Windows services. Nothing here is built, signed, published or run by CI (CI only parses
the script and checks the files for the settings below), and no installer is shipped.

| File | What it is |
|---|---|
| `winsw/chimera-sensor.xml`, `winsw/chimera-ship.xml` | Service definitions for [WinSW](https://github.com/winsw/winsw), a service wrapper you download yourself |
| `install-reference.ps1` | Elevated PowerShell script that installs both services, creates the folders and sets their permissions. Starts nothing |

Both programs are console programs without service-control integration, so a wrapper runs them. On stop, WinSW sends
Ctrl+C to the console program and waits `stoptimeout` (20 s here) before ending it; the programs treat Ctrl+C as a
request to stop and write their final statistics (see the "Stopping the service" row in
[DEPLOYMENT.md](../../docs/DEPLOYMENT.md#windows-what-is-not-covered-yet)).

## Layout

| Path | Contents |
|---|---|
| `C:\Program Files\Chimera\` | `chimera-sensor.exe`, `chimera-ship.exe`, and `svc\` with a copy of the wrapper plus its XML for each service |
| `C:\ProgramData\Chimera\sensor\` | `chimera.toml`, `state\`, `spool\`, `logs\` |
| `C:\ProgramData\Chimera\ship\` | `chimera-ship.toml`, `ship-state\`, `logs\` |

## Accounts and permissions

- Each service runs as its own **virtual service account** (`NT SERVICE\chimera-sensor`, `NT SERVICE\chimera-ship`),
  set with `sc.exe config ... obj=` after the service is installed. Never LocalSystem or an Administrator; the
  sensor refuses an elevated start.
- The data folders have inheritance removed and grant Modify only to the service's own account, plus `SYSTEM` and
  `Administrators`. The shipper additionally gets Read on the sensor's spool and `sensor-id` (not `signing-key`), and the sensor gets Read
  on the shipper's cursor, which is why both configuration files set `share_with_group = true`.
- Keep the capture key and the TLS client key readable only by the account that uses them.
- The script sets no firewall rules. Apply the ones in [DEPLOYMENT.md](../../docs/DEPLOYMENT.md#windows-firewall) and
  keep every `listen` address on loopback unless the exposure decision in [OPERATIONS.md](../../docs/OPERATIONS.md)
  says otherwise.

## Use

1. Download a WinSW release and check it yourself; this repository does not bundle or pin it.
2. In an elevated PowerShell: `.\install-reference.ps1 -Wrapper C:\path\WinSW-x64.exe -Programs C:\path\to\programs`
   (add `-SkipShipper` to install the sensor only).
3. Create the two configuration files and follow the "Next" steps the script prints.

## What this does not give you

No in-process confinement, no installer or package, and no service-control integration of the programs themselves.
See the list in [DEPLOYMENT.md](../../docs/DEPLOYMENT.md#windows-what-is-not-covered-yet). The script and XML are not
tested on a Windows host by CI beyond parsing, so review them before use.
