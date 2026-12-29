# Dependency review: `russh` 0.67.1

Reviewed 2026-12-03 by the project (reading the source and metadata; not an external audit). Re-reviewed 2026-12-29
for the 0.67.1 bump.

| | |
| --- | --- |
| Used by | `chimera-sensor` (the SSH decoy, `src/ssh.rs`, `src/ssh_host_key.rs`) |
| Purpose | The SSH transport and authentication protocol, so the decoy can complete a key exchange and see the credentials a client tries (#22 phase 2). Server side only. |
| Licence | Apache-2.0 (allowed by `deny.toml`) |
| Source | crates.io; repository `warp-tech/russh`; pinned by `Cargo.lock`, `cargo-deny` allows crates.io only |
| Maintenance | Created 2022, 0.67.1 published 2026-12-22. Actively maintained. |
| Features we use | `default-features = false, features = ["ring", "kex-mlkem", "cipher-aes-ctr", "cipher-aes-gcm", "key-ecdsa"]`: `ring` for cryptography, the hybrid post-quantum key exchange, AES-CTR and AES-GCM, and ECDSA client keys. No `aws-lc-rs`, no `rsa` (so no RSA private-key code), no compression (`flate2`), no `kex-dh`, no `des`, `dsa` or `serde`. |
| Direct dependencies pulled in | About 45 (RustCrypto primitives, `ed25519-dalek`, `ml-kem`, `ring`, `num-bigint`, `futures`, `russh-cryptovec`, `russh-util`). All are covered by `cargo-deny` and `cargo-audit`. |

## What it can do

- **Network:** the crate has a client (`russh::client`, including a `TcpStream::connect`) and a server. The sensor must
  never connect out (#18), so `tests/no_outbound.rs` fails if any sensor source mentions `russh::client`, and the
  decoy only calls `russh::server::run_stream` over a connection it has already accepted. The client code is compiled
  in but unreachable from our code.
- **File system and environment:** the crate can read key files, `known_hosts` and `SSH_AUTH_SOCK` (agent client).
  Our code uses none of those: the host key is read and written by `ssh_host_key.rs` with the sensor's own
  permission-checked file code, and passed in as a parsed key. (`tests/decoy_isolation.rs` also checks that the
  decoy modules use no file or environment APIs.)
- **Processes:** none outside the crate's own tests.
- **Unsafe code:** one `unsafe` block in `russh` itself (an offset computation in `server/encrypted.rs`), and a small
  amount in `russh-cryptovec` (a zeroising buffer). Our crates forbid `unsafe_code`; this is third-party code.

## What we constrain

- Only the key exchanges `mlkem768x25519-sha256`, `curve25519-sha256` and its pre-standard alias are offered, never a
  Diffie-Hellman group or group exchange (they cost far more CPU per handshake than the others), and at most 8
  sessions are in the key exchange at once. The `kex-dh` feature stays off, so the finite-field groups are not
  compiled in.
- Authentication always fails; no channel, forwarding or global request is served; a 64-request cap ends the session.
  russh 0.67 also refuses a rekey until the client is authenticated (this decoy never authenticates) and caps open
  channels at 1024 per connection. Those library defaults are left unchanged.
- Timeouts, byte limits and attempt limits come from `[ssh]` and the sensor-wide admission limits.
- The client's identification string and key exchange offer are parsed by the sensor's own bounded decoder
  (`ClientDecoder`), which is fuzzed, before and independently of the library.
- The library's own authentication handler runs in our `Handler`, which records and refuses; passwords are bounded
  (256 bytes) and stored as a keyed hash by default.

## Risks and follow-ups

- A large third-party parser reachable from the network when `[ssh]` is enabled. The decoy is **off by default**.
- The library's server path is not fuzzed here (only the sensor's own decoder is); it needs an async harness.
- Re-review on every minor version bump, and when an advisory is published for `russh` or one of its cryptography
  crates.
