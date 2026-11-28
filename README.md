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

Early development. See [`docs/DESIGN.md`](docs/DESIGN.md) for the architecture and the phase plan.

## Build

Requires stable Rust (via [rustup](https://rustup.rs)).

```bash
cargo build --workspace
cargo test --workspace
```

## Licence

Copyright (c) 2026 Secured Cyber Solutions Ltd. All rights reserved. Proprietary; see [LICENSE](LICENSE) and
[NOTICE](NOTICE).
