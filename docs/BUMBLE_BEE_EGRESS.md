# Bumble Bee egress and isolation checklist (#222)

> **Checklist only.** Bumble Bee is lab only ([ADR 0010](adr/0010-bumble-bee-companion.md), proposed). This page
> authorises no deployment or exposure. No node is exposed before the
> [#49](https://github.com/FluffyHorizon1/chimera/issues/49) gate and the Bumble Bee sign-off in #224, and the work is
> subject to legal conditions.

A node passes every item **before any lure is left reachable from the internet, and again after every rebuild or
update**. A failed item takes the node off the internet until the checklist is re-run and passed. The record of each
run (date, node placeholder, result per item) is kept privately with the deployment records, not in this repository.
The node layout these items refer to is in [BUMBLE_BEE_DEPLOY.md](BUMBLE_BEE_DEPLOY.md).

## Network

- [ ] **Default-deny egress on the host.** The output chain drops and logs every new connection that is not on
      loopback, except the tunnel connector to the tunnel edge and time sync to a fixed source
      (`packaging/bumble-bee/lure-ports.nft.example`).
- [ ] **Second layer where available.** If the hosting offers an outbound network firewall, the same default-deny
      policy is applied there.
- [ ] **Egress test per account.** From each honeypot account and from the bridge's account, an attempt to reach an
      outside address (TCP and UDP, by address and by name) fails. Run as each account, for example with
      `systemd-run --uid=<account> --wait --pipe` and a short connection attempt.
- [ ] **Bridge and shipper loopback only.** Their units carry `IPAddressDeny=any` and `IPAddressAllow=localhost`
      (the shipper's only route out is the tunnel connector's loopback endpoint).
- [ ] **No inter-node traffic**, forwarding (`net.ipv4.ip_forward=0`, `net.ipv6.conf.all.forwarding=0`), proxy
      capability, open resolver or mail service. A port scan of the node from outside shows only the lure ports
      and nothing else.
- [ ] **The collector's address is not on the node.** It appears in no configuration file, resolver cache or
      route; the node knows only the in-tunnel collector hostname.

## Honeypots

- [ ] Third-party output, alert, reputation and feed plugins are disabled in every honeypot.
- [ ] Cowrie denies every login (try a handful of common credentials; every one is refused).
- [ ] No download or upload storage, and no session recordings or transcripts.
- [ ] Generic banners only, with no third-party brand or customer impersonation.
- [ ] One owner per lure port (BUMBLE_BEE_DEPLOY.md, "Components on a node").

## Credentials on disk

- [ ] **No credential-bearing file on persistent storage.** After a scripted run of login attempts with known canary
      passwords, a search of every persistent filesystem for each canary (raw, hex and base64 forms) finds nothing.
      Checked on the golden image and after each rebuild or update. The bridge's own tests make the same check for
      everything the bridge writes (BUMBLE_BEE.md, "No cleartext password is ever written").
- [ ] Honeypot logs that can hold a password are under `/run` only (memory-backed).
- [ ] The capture key and signing key are owner-only (0600) and readable by the bridge's account alone.

## Administration

- [ ] Public port 22 is the lure only. Administrative access is key-only, allow-listed, and only over a management
      path that is not the lure address.
- [ ] No password authentication for administration; no shared administrative keys between nodes.

## Data handling

- [ ] Events are shipped before a scheduled rebuild wipes the node; the bridge's health events show what was lost.
- [ ] No provider backups or snapshots of node disks. The small identity volume is excluded from backups.
- [ ] Retention follows the separate honeypot DPIA (#223).
