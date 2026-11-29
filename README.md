# chimera

Chimera (also called Lure) is a deception grid: a set of decoy network services that look like real, vulnerable
systems, record how attackers interact with them, and emit those interactions as structured events.

The events have two consumers:

- **Training data.** Real, observed attacker behaviour, never fabricated, feeds a private model that every
  SecureSeaHorse SIEM deployment draws on, so that it raises fewer false positives and misses fewer threats.
- **Detection.** Inside a client network nothing legitimate should touch a decoy, so any interaction is a
  high-confidence alert for the SIEM.

Decoys are built to be safe to expose. They have no real shell, never execute or forward anything an attacker sends,
make no outbound connections and bound every resource. See [`docs/DESIGN.md`](docs/DESIGN.md).

## Status

Phase 1 in progress. Two low-interaction decoys exist. Both always refuse the login and bound every resource.

- **Telnet:** records login attempts, client option negotiation and bounded raw input.
- **HTTP admin panel:** serves a static login page and a Basic-auth challenge. It records every request (line,
  headers, bounded body) and every credential submitted through a form, a query string or `Authorization: Basic`.

Events are written to a local JSON Lines spool, with a daily size cap and automatic retention pruning. Rejected
connections are reported at most once per source per minute.

- Architecture and phase plan: [`docs/DESIGN.md`](docs/DESIGN.md)
- Event format: [`docs/EVENT_SCHEMA.md`](docs/EVENT_SCHEMA.md)
- Shipping to the SIEM: [`docs/SHIPPING.md`](docs/SHIPPING.md); crate layout: [`docs/adr/0001-crate-layout.md`](docs/adr/0001-crate-layout.md)

## Build

Requires stable Rust (via [rustup](https://rustup.rs)).

```bash
cargo build --workspace
cargo test --workspace
```

## Run

```bash
cp chimera.example.toml chimera.toml     # git-ignored; edit sensor_id / deployment_id / tenant
cargo run -p chimera-sensor -- check-config --config chimera.toml
cargo run -p chimera-sensor -- run --config chimera.toml
```

Each decoy runs when its table (`[telnet]`, `[http]`) is present in the configuration. Both listen on loopback by
default (`127.0.0.1:2323` and `127.0.0.1:8080`), and events are written under `spool/`. To expose a decoy,
follow the deployment guidance in [`docs/DESIGN.md`](docs/DESIGN.md) §7:

- run it as an unprivileged user on an isolated host;
- apply a default-deny egress firewall;
- forward port 23 to a high port.

Leave `environment = "lab"` unless the sensor is a real deployment.

Spool files contain personal data (attacker IP addresses). Never commit them.

To forward events to the SecureSeaHorse SIEM, run the separate shipper (`chimera-ship`, disabled by default); see
[`docs/SHIPPING.md`](docs/SHIPPING.md). When it runs, set `[spool] ship_state_dir` in `chimera.toml` to the shipper's
`state_dir`, so that retention keeps spool files that are not shipped yet. A hard ceiling (60 days or 4 GiB by
default) still deletes unshipped data to protect the disk, logged at error level and counted
([`docs/SHIPPING.md`](docs/SHIPPING.md#retention-and-the-shipper-cursor)).

## Licence

Copyright (c) 2026 Secured Cyber Solutions Ltd. All rights reserved. Proprietary; see [LICENSE](LICENSE) and
[NOTICE](NOTICE).
