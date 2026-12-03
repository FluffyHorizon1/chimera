# Dependency review: `md-5` 0.11.0

Reviewed 2026-12-03 by the project (reading the source and metadata; not an external audit).

| | |
| --- | --- |
| Used by | `chimera-sensor` (`src/ssh.rs`) |
| Purpose | The HASSH fingerprint of an SSH client: the MD5 of the client's key exchange, cipher, MAC and compression lists. The fingerprint format is defined by its authors and the SIEM expects it, so the algorithm is fixed. |
| Licence | MIT OR Apache-2.0 (allowed by `deny.toml`) |
| Source | crates.io; repository `RustCrypto/hashes`; pinned by `Cargo.lock`. Workspace dependency with `default-features = false`. |
| Maintenance | RustCrypto project; a very widely used crate (hundreds of millions of downloads); current release 0.11.0 (2026-03-27). |
| Dependencies | `digest` and `cfg-if` only. |

## What it can do

- **Network, file system, processes, environment:** none. It is a pure hash function.
- **Unsafe code:** one `unsafe` block, in an assembly routine for the LoongArch64 architecture only (`cfg`-gated, not
  built for x86-64 or AArch64). Our crates forbid `unsafe_code`; this is third-party code.

## What we constrain

- MD5 is used **only as a fingerprint of client-supplied text** for the `hassh` field of `ssh.handshake`. It is not
  used to authenticate, sign, protect or derive anything: signatures are Ed25519, credential hashes are HMAC-SHA256,
  and `sha2` is used everywhere else. A collision on HASSH would only make two clients look alike.
- The input is the bounded, escaped offer the decoder already holds (`hassh_algorithms`), so the hash cost is fixed.
- A test pins the fingerprint to the published definition (`hassh_is_md5_of_the_four_client_to_server_lists`).

## Risks and follow-ups

- MD5 is not collision resistant. Anyone reading the field must not treat HASSH as an identity or a proof; the
  SIEM mapping documents it as a fingerprint for grouping.
- Nothing to follow up unless the HASSH definition changes. Re-review on a major version bump.
