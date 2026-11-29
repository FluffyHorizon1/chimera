# Contributing to chimera

Thank you for helping with chimera. This repository is a **Rust (edition 2024) Cargo workspace**: crates live under
`crates/`, design documents under `docs/`.

## Licence

Copyright (c) 2026 Secured Cyber Solutions Ltd. All rights reserved.

chimera is proprietary software, licensed under the [Secured Cyber Solutions Proprietary Software Licence v1.0](LICENSE). It is **not open source**: no use, copying, modification or distribution is permitted without written permission from SCS. Third-party components are listed in [NOTICE](NOTICE).

By contributing, you confirm that you have the right to submit the change and that SCS may use it under that licence.

## Branch and pull-request workflow

- Do your work on a **new branch**. Open a pull request for review.
- **Never push to `main` or to any `release/*` branch.** Do not merge, close, tag, or change repository settings unless the owner has approved that specific action.
- Prefer a short, descriptive branch name (`fix/…`, `docs/…`, `chore/…`, `feat/…`, `ci/…`, `test/…`).
- Keep pull requests focused. Describe what changed and how you tested it.

## Build and test

```bash
cargo fmt --all --check
cargo clippy --workspace --all-targets --all-features --locked -- -D warnings
cargo test --workspace --all-features --locked
cargo audit --deny warnings                      # cargo install --locked cargo-audit
cargo deny check advisories bans licenses sources # cargo install --locked cargo-deny
```

CI runs exactly these steps (see `.github/workflows/ci.yml`; policy in `deny.toml` and `.cargo/audit.toml`). The
toolchain is pinned to stable in `rust-toolchain.toml`. Please run them before opening a pull request, and mention any you could not run, and why.

## Code style

- Stable Rust, `rustfmt` defaults, no clippy warnings. Crates use `#![forbid(unsafe_code)]`; do not lift it.
- Do not add a dependency without a clear reason in the pull request. Prefer well-maintained crates with permissive licences, and commit the updated `Cargo.lock`.
- Changes to the event schema (`crates/chimera-event`) must keep `docs/EVENT_SCHEMA.md` in step. A change that removes or renames a field, or changes its meaning, bumps the schema version.

## Safety

chimera's decoys face hostile traffic. Read the safety rules in [`docs/DESIGN.md`](docs/DESIGN.md) before changing a decoy. In short: never execute or forward attacker input, bound every resource, store captures only as inert data, and never commit real captured data. Tests use loopback and documentation address ranges only.

Licensing enquiries: https://securedcybersolutions.co.uk
