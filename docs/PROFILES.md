# Decoy profiles (#23)

A profile is the text a decoy presents: prompts, banners, hostnames, page titles and the `Server` header. Each decoy's
`profile` setting selects one from the built-in catalogue (`crates/chimera-sensor/src/profiles.rs`). The name is
recorded in every event as `sensor.profile`.

Rules:

- **Explicit settings win.** `telnet.hostname`, `telnet.banner`, `http.server_header`, `http.title` and
  `ssh.server_version` override the profile when set, including an explicitly empty banner.
- **Custom personas.** A `profile` name that is not in the catalogue is recorded as configured and uses the default
  profile's text, unless the settings above are given. Existing configurations keep working unchanged.
- **Generic only.** Profiles imitate a class of device, never a vendor or product, and contain no trademarks or
  product version strings. A test checks every profile for vendor names.
- **No credentials.** Profile hostnames, banners, titles and headers pass the same persona checks as configured text
  (#19). Every login still fails, whatever the profile.
- Profiles change only presented text. Limits, timeouts, capture rules and events are the same for every profile.

## Telnet

| Profile | Hostname | Banner | Username prompt | Failure message |
| --- | --- | --- | --- | --- |
| `generic-router` (default) | `router` | none | `router login: ` | `Login incorrect` |
| `generic-switch` | `switch` | `Network switch management console` / `Unauthorized access is prohibited.` | `Username: ` | `Authentication failed` |
| `generic-camera` | `ipcam` | none | `ipcam login: ` | `Login incorrect` |
| `generic-linux-server` | `server01` | `Authorized access only. Activity may be monitored.` | `server01 login: ` | `Login incorrect` |

The password prompt is `Password: ` for every profile. `<hostname> login: ` uses the effective hostname, so an
explicit `telnet.hostname` changes the prompt too. `generic-switch` does not show the hostname.

## HTTP

| Profile | `Server` header | Title and Basic-auth realm |
| --- | --- | --- |
| `generic-router-admin` (default) | `httpd` | `Router Login` |
| `generic-camera-web` | `WebServer` | `Network Camera` |
| `generic-nas-web` | `HTTP Server` | `Storage Manager` |
| `generic-printer-web` | `Embedded Web Server` | `Printer Status` |

## SSH

The SSH decoy (#22 phase 1) is off by default; see [EVENT_SCHEMA.md](EVENT_SCHEMA.md#sshhandshake).

| Profile | Identification string |
| --- | --- |
| `generic-linux-server` (default) | `SSH-2.0-sshd` |
| `generic-router` | `SSH-2.0-sshd_embedded` |
| `generic-camera` | `SSH-2.0-ipcam_sshd` |

An explicit `ssh.server_version` must be `SSH-2.0-<software version>[ <comments>]`: printable ASCII, at most 253
bytes, with no spaces or minus signs in the software version (RFC 4253 section 4.2). Every profile offers the same
algorithm lists.

## Fingerprinting

A fixed set of profiles is itself a fingerprint. Choose a profile that fits the network the decoy sits in, and vary the
hostname and banner per deployment. Profile text is public in this repository.
