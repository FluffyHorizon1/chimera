# Bumble Bee node layout and reference units (#221)

> **Reference only.** Bumble Bee is a lab-only companion of Chimera ([ADR 0010](adr/0010-bumble-bee-companion.md),
> proposed). Nothing on this page is deployed, and no node is exposed before the
> [#49](https://github.com/FluffyHorizon1/chimera/issues/49) gate and the Bumble Bee sign-off in #224. The work is
> subject to legal conditions. Every address, hostname and identifier here is a placeholder: documentation
> addresses (192.0.2.0/24) and `.invalid` names. Hosting is "UK/EU hosting"; nothing more specific is published.

The bridge itself is described in [BUMBLE_BEE.md](BUMBLE_BEE.md); the checks a node must pass before and after
exposure are in [BUMBLE_BEE_EGRESS.md](BUMBLE_BEE_EGRESS.md).

## Components on a node

| Component | Account | Listens | Connects out to |
| --- | --- | --- | --- |
| Cowrie (SSH, Telnet lures) | `bumble-bee-cowrie` | lure ports (redirected to 2222/2223) | bridge intake on loopback only |
| Heralding (other credential lures) | `bumble-bee-heralding` | its lure ports (redirected to high ports) | nothing |
| OpenCanary (remaining lure ports) | `bumble-bee-opencanary` | its lure ports | nothing |
| Log forwarder, per honeypot without socket output | the honeypot's account | nothing | bridge intake on loopback only |
| `bumble-bee-bridge` | `bumble-bee-bridge` | `127.0.0.1:9700` | nothing |
| Shipper (not built in this phase) | `bumble-bee-ship` | nothing | tunnel connector's loopback endpoint |
| Tunnel connector | `bumble-bee-tunnel` | loopback endpoint for the shipper | the tunnel edge only |

One owner per lure port: Cowrie for SSH and Telnet, Heralding for the other credential protocols, OpenCanary only
for ports neither of them owns (its SSH and Telnet modules are off).

## Directory tree

```text
/etc/bumble-bee/                       root:root 0755
├── bridge.toml                        root:bumble-bee-bridge 0640   bridge configuration (BUMBLE_BEE.md)
├── capture.key                        bumble-bee-bridge 0600        HMAC capture key, hex
├── ship.toml                          root:bumble-bee-ship 0640     shipper configuration (future)
├── collector/                         bumble-bee-ship 0700          collector client credentials
├── tunnel/                            bumble-bee-tunnel 0700        tunnel connector configuration and credential
├── cowrie/cowrie.cfg, userdb.txt      root:bumble-bee-cowrie 0640
├── heralding/heralding.yml            root:bumble-bee-heralding 0640
└── opencanary/opencanary.conf         root:bumble-bee-opencanary 0640
/opt/bumble-bee/{cowrie,heralding,opencanary}/   root-owned, read-only installs (one virtual environment each)
/var/lib/bumble-bee/state/             bumble-bee-bridge 0700        sensor-id and signing key (small persistent volume)
/var/lib/bumble-bee-ship/              bumble-bee-ship 0700          shipper cursor (future)
/run/bumble-bee/spool/                 bumble-bee-bridge 0750        signed events, memory-backed
/run/bumble-bee-{cowrie,heralding,opencanary}/   per account 0700    honeypot buffers and JSON logs, memory-backed
```

Only the identity under `/var/lib/bumble-bee/state` survives a reboot. It sits on a small persistent volume that a
scheduled rebuild does not wipe and that is excluded from provider backups (ADR 0010, "Identity across scheduled
rebuilds"). Everything that can hold a submitted password is under `/run`, which is memory-backed.

## Reference units

In [`packaging/bumble-bee/`](../packaging/bumble-bee/):

| File | Purpose |
| --- | --- |
| `bumble-bee-bridge.service` | the bridge; writable paths are its state and spool only; `IPAddressAllow=localhost` |
| `bumble-bee-ship.service` | the shipper's shape for when transport is built; loopback only |
| `bumble-bee-tunnel.service` | the only unit allowed off the host, to the tunnel edge placeholder |
| `bumble-bee-cowrie.service`, `bumble-bee-heralding.service`, `bumble-bee-opencanary.service` | the honeypots |
| `bumble-bee-forward-heralding.service`, `bumble-bee-forward-opencanary.service` | forward a honeypot's memory-backed JSON log to the intake (coreutils and bash only) |
| `bumble-bee.sysusers.conf` | the accounts |
| `lure-ports.nft.example` | lure port redirects and the per-account outbound policy |

Every unit runs as its own unprivileged account with `NoNewPrivileges=yes`, empty `CapabilityBoundingSet=` and
`AmbientCapabilities=`, `ProtectSystem=strict`, `ProtectHome=yes`, private `/tmp` and devices, and a
`@system-service` system call filter. Lure ports below 1024 are redirected by the host firewall rather than granted
`CAP_NET_BIND_SERVICE`.

The units are checked by `packaging/bumble-bee/verify-units.sh` (`systemd-analyze verify`, with stub binaries) in
the non-required workflow `.github/workflows/bumble-bee-units.yml`.

### Outbound per account

The honeypots accept inbound connections, so their units cannot use `IPAddressDeny=` (it also drops inbound
packets). Instead the host firewall's output chain drops every new outbound connection that is not on loopback,
except from the tunnel connector to the tunnel edge and from the time service to a fixed time source
(`lure-ports.nft.example`). Replies to inbound connections are allowed by connection state. The bridge, shipper and
forwarders additionally carry `IPAddressDeny=any` / `IPAddressAllow=localhost` as a second layer.

## Tunnel layout

- A node only ever connects **outbound**, to the tunnel edge, using its own tunnel credential.
- The collector is reached through a dedicated collector hostname (placeholder `collector.example.invalid`) that
  exists only inside the tunnel. The collector's own address is never configured on, or reachable from, a node.
- The shipper talks to the tunnel connector's loopback endpoint; it has no route of its own off the host.
- Revoking one node's tunnel credential and enrolment (BUMBLE_BEE.md, "Enrolment record") does not affect the others.

## Honeypot configuration notes

Check key names against the installed version of each honeypot; the requirements are what matter.

**All honeypots**
- Credential-bearing file logs are off, or written only under the honeypot's `/run` directory.
- Third-party output, alert, reputation and feed plugins are off (they call external services).
- Downloads, uploads, session recordings and transcripts are off.
- Proxy-type and forwarding capabilities are off.
- Banners are generic, with no third-party brand or customer impersonation.

**Cowrie**
- Deny every login: an authentication database whose only entry rejects all users and passwords. A successful
  login is never mapped by the bridge; it is counted and warned about.
- JSON and text file outputs off; socket output on, to `127.0.0.1:9700`.
- SFTP, port forwarding and download handling off.

**Heralding**
- Only the protocols this node lures with are enabled; capabilities that proxy or relay are off.
- The session JSON log is written to `/run/bumble-bee-heralding/events.json`; the authentication CSV log is off or
  under the same `/run` directory. `bumble-bee-forward-heralding.service` forwards the JSON to the intake.
- Feed and publish outputs off.

**OpenCanary**
- Modules only for ports no other honeypot owns; SSH and Telnet modules off.
- One file log handler, writing JSON to `/run/bumble-bee-opencanary/events.json`, forwarded by
  `bumble-bee-forward-opencanary.service`. Every network handler (mail, webhook, syslog to remote) is off.

## Open items

- **Transport.** The shipper is not built in this phase (ADR 0010). Its unit fixes the account, paths and network
  policy only.
- **Spool sharing.** The bridge writes owner-only spool files today; the shipper will need group read access, as
  `chimera-sensor`'s `share_with_group` provides. This is decided when transport is built.
- **File intake.** The bridge's intake is TCP loopback only. A file-tail intake (with rotation and truncation
  handling) would replace the forwarder; it is not planned in this phase.
