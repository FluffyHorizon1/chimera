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
- Changes to the event schema (`crates/chimera-event`) must keep `docs/EVENT_SCHEMA.md` in step. A change that removes or renames a field, or changes its meaning, bumps the schema version. See [`docs/VERSIONING.md`](docs/VERSIONING.md) for crate semver, when to add a kind or bump `chimera.event/N`, and the `FIELD_REV` switches.

## Safety

chimera's decoys face hostile traffic. Read the safety rules in [`docs/DESIGN.md`](docs/DESIGN.md) before changing a decoy. In short: never execute or forward attacker input, bound every resource, store captures only as inert data, and never commit real captured data. Tests use loopback and documentation address ranges only (see below).

## Synthetic data only

Decoy personas, examples, tests and documentation must never contain a real credential, secret, key or address.
This covers banners, hostnames, page titles, server headers, example configs, packaging, test fixtures and docs.

- **No planted credentials.** Every login on a chimera decoy fails; there are no accounts to plant. Persona text
  (`telnet.banner`, `telnet.hostname`, `http.title`, `http.server_header`) must not mention a password, secret,
  token, API key or credential (matched as whole words, so `compass` or `passage` are fine; `pass:` is not), contain a `user:password@` pair, or carry a key-like string. The sensor refuses
  such a configuration at start-up (`crates/chimera-sensor/src/persona.rs`).
- **Keys.** Never commit a private key, token or key file (`*.pem`, `*.key`, `*.p12`, `id_*`, `.env`, …). Keys are
  generated per deployment (`chimera-sensor gen-key`, `signing-key rotate`). Tests use only the published TEST-ONLY
  keys (bytes `0x00`–`0x1f`, `schemas/test-vectors/`). Label every hex key value, and any value derived from one, as
  TEST-ONLY within the four lines before it. Example configs and packaging name key *files*, never key values.
- **Placeholders.** Use obviously fake values: `example.test`, `example.com/.net/.org`, `.invalid` or `.example`
  domains for names and e-mail; `lab-…`, `scs-lab`, `acme` style identifiers; `hunter2`-style passwords in tests.
- **Addresses.** Use `127.0.0.0/8`, `::1` or `0.0.0.0`/`::` to listen and connect, and the documentation ranges
  `192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24` and `2001:db8::/32` for any other address. Private, link-local
  and multicast addresses are allowed only in address-classification tests (`bind.rs`, `config.rs`); globally
  routable addresses never.

CI enforces these rules in the `test` jobs (`crates/chimera-sensor/tests/no_real_credentials.rs`): known secret
formats, key files, unlabelled key material, e-mail domains and IP ranges. A failure names the file and line. If a
new published test vector needs an exception, add it to that test with a comment and say why in the pull request.

Licensing enquiries: https://securedcybersolutions.co.uk
