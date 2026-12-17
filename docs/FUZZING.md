# Fuzzing

`fuzz/` holds [cargo-fuzz](https://github.com/rust-fuzz/cargo-fuzz) targets for the code that parses untrusted or
hand-edited input (#29, #78). It is a separate crate with its own `Cargo.lock`, outside the main workspace, because it
needs a nightly toolchain and `libfuzzer-sys`. The workspace build and test jobs don't include it. CI runs
`cargo audit` and `cargo deny` against `fuzz/Cargo.lock` in a separate, non-required job (#250).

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
| `ssh_kexinit` | `client_version` and `parse_kexinit` directly, from structured input, and the incremental `ClientDecoder` fed in chunks (#22) | A recorded version line fits 255 bytes with no control characters; a parsed key exchange offer holds only ASCII graphic names; chunked decoding equals one-shot decoding |
| `password_suppression` | The password-suppression list reader (`suppression::build_at`): byte-order mark, LF and CRLF lines, blank and over-long lines, in arbitrary bytes (#24) | The result matches an independent model of the documented line rules; entries are sorted and distinct; the counters add up |
| `heartbeat_ssh_summary` | Parsing and validating `sensor.heartbeat` and the `ssh` members of `session.end` through `Event::from_json`, plus the SIEM mapping (#27, #22) | Accepted events stay within the agreed bounds, re-serialise stably and map to a sensor-wide `CorrEvent` where required |
| `bb_intake` | Whole Bumble Bee bridge lines through `Bridge::handle_line`: parsing, source detection, mapping, password capture, signing and the spool (#225) | Never panics; no record fails signing or envelope checks |
| `bb_cowrie`, `bb_heralding`, `bb_opencanary` | Each Bumble Bee source mapper on arbitrary JSON objects (#225) | Never panics; when an attempt is mapped, its password is no longer in the parsed object |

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
