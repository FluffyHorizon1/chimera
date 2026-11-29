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

Phase 0 (foundation). One decoy exists: a low-interaction **Telnet** decoy. It records login attempts, client
option negotiation and bounded raw input, and always refuses the login. Events are written to a local JSON Lines
spool, with a daily size cap and automatic retention pruning.

- Architecture and phase plan: [`docs/DESIGN.md`](docs/DESIGN.md)
- Event format: [`docs/EVENT_SCHEMA.md`](docs/EVENT_SCHEMA.md)

## Build

Requires stable Rust (via [rustup](https://rustup.rs)).

```bash
cargo build --workspace
cargo test --workspace
```

## Run

```bash
cp chimera.example.toml chimera.toml     # git-ignored; edit sensor_id / deployment_id
cargo run -p chimera-sensor -- check-config --config chimera.toml
cargo run -p chimera-sensor -- run --config chimera.toml
```

The decoy listens on `127.0.0.1:2323` by default, and events are written under `spool/`. To expose the decoy,
follow the deployment guidance in [`docs/DESIGN.md`](docs/DESIGN.md) §7:

- run it as an unprivileged user on an isolated host;
- apply a default-deny egress firewall;
- forward port 23 to a high port.

Leave `environment = "lab"` unless the sensor is a real deployment.

Spool files contain personal data (attacker IP addresses). Never commit them.

## Licence

Copyright (c) 2026 Secured Cyber Solutions Ltd. All rights reserved. Proprietary; see [LICENSE](LICENSE) and
[NOTICE](NOTICE).
