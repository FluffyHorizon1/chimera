# Fuzzing

`fuzz/` holds [cargo-fuzz](https://github.com/rust-fuzz/cargo-fuzz) targets for the code that parses untrusted or
hand-edited input (#29, #78). It is a separate crate with its own `Cargo.lock`, outside the main workspace, because it
needs a nightly toolchain and `libfuzzer-sys`. The workspace builds, checks and audits don't include it.

| Target | What it exercises | Checks beyond "no panic" |
| --- | --- | --- |
| `telnet` | Telnet option decoding and line assembly (`TelnetDecoder`, `LineAssembler`), in arbitrary chunks | Chunked decoding equals one-shot decoding; output is never longer than input; lines respect the length limit and carry no CR, LF or NUL |
| `http_request` | Head framing, request line and headers, `Content-Length`, form and Basic credentials, target and header redaction | Parsed heads stay within their limits; a redacted target differs from the original |
| `event_parse` | `Event::from_json` and the SIEM mapping of whatever parses | Serialising is stable after one round; `detail` and `target_user` stay within their limits |
| `batch_decode` | The `CHIMERA-DECEPTION/1` batch decoder and the v2 frame header | Whatever decodes re-encodes to the same batch |
| `verify_record` | `verify_record` and `verify_record_with_key` (#78), with the published TEST-ONLY key enrolled | A verified record is bound to the enrolment and verifies against the bare key |
| `decode_public_key` | Enrolment's strict public-key parsing | An accepted key re-encodes to exactly the given text and is not weak |
| `timestamp` | `ts` (RFC 3339) and spool-date parsing | Accepted values format and re-parse stably |
| `config` | `chimera.toml` and `chimera-ship.toml` parsing and validation | No panic (validation runs as part of parsing) |
| `command` | Command classification and URL extraction for login-prompt lines (#103) | At most 8 URLs, each 1-256 bytes with no user information, query or fragment; the recorded line fits 1024 bytes of JSON |
| `ssh` | SSH decoy input: the client identification line and key exchange offer (`ClientDecoder`), in arbitrary chunks, and the `ssh.handshake` built from them (#22) | Chunked decoding equals one-shot decoding; every resulting `ssh.handshake` passes the agreed rev 1 checks; `client_version` fits 255 bytes |

Seed inputs are in `fuzz/seeds/<target>/`. They are synthetic only: the published examples, golden records and
signature test vectors, the example configurations, and hand-written protocol samples. Inputs that once crashed a
target are kept in `fuzz/regressions/<target>/`, each with a unit test next to the fix.

## Running locally

You need a nightly toolchain and cargo-fuzz (Linux or macOS):

```sh
rustup toolchain install nightly-2026-11-29 --profile minimal
cargo install cargo-fuzz --version 0.13.2 --locked
cd fuzz
cargo +nightly-2026-11-29 fuzz list
# Fuzz one target for 10 minutes. New interesting inputs go to corpus/<target> (git-ignored).
mkdir -p corpus/telnet
cargo +nightly-2026-11-29 fuzz run telnet corpus/telnet seeds/telnet -- -max_total_time=600
```

To replay the seeds and regression inputs once without fuzzing (what CI does):

```sh
cargo +nightly-2026-11-29 fuzz run timestamp seeds/timestamp regressions/timestamp -- -runs=0
```

A crash writes the input to `fuzz/artifacts/<target>/` (git-ignored) and prints how to reproduce it. For a crash:

1. Fix it and add a unit or integration test with the input.
2. Copy the input to `fuzz/regressions/<target>/` with a descriptive name.
3. Keep the details out of public issues and PRs until the fix is merged; report it privately.

## CI

`.github/workflows/fuzz.yml` is not a required check. It builds every target with the pinned nightly and replays the
seed and regression inputs once, on pull requests and pushes that touch `crates/`, `fuzz/` or `Cargo.lock`, and by
hand. It does not fuzz: random fuzzing runs locally, so that a new crash is never printed in a public CI log.
Scheduled fuzzing with a stored corpus is #30.
