# Testing

| Layer | Where | Runs in CI |
| --- | --- | --- |
| Unit tests | `#[cfg(test)]` modules in each crate | Yes (`test` jobs, Linux and Windows) |
| Integration tests | `crates/*/tests/`: decoys over loopback, spool, signing, shipping, configuration and documentation checks | Yes |
| Property tests | `crates/chimera-sensor/tests/properties.rs` (proptest): capture bounding and UTF-8 handling, the connection limiter, spool file naming and retention (#32) | Yes |
| End-to-end binary test | `crates/chimera-sensor/tests/sensor_binary_e2e.rs`: runs the `chimera-sensor` binary and validates every event against the schema (#31) | Yes |
| In-process confinement | `crates/chimera-sensor/tests/landlock.rs`: the Landlock restriction in a child process and with the real binary (#111); skips on a kernel without Landlock | Yes (Linux) |
| SSH session limits | `crates/chimera-sensor/tests/ssh_limits.rs`: the per-session request cap and requests made before authentication, over a real SSH client | Yes |
| Fuzzing | `fuzz/`, see [`FUZZING.md`](FUZZING.md) | Build only |
| Coverage | `.github/workflows/coverage.yml`: `cargo llvm-cov` over the workspace tests (#33), with a 90% line floor | Yes, as a separate non-required workflow |
| Load and soak | `crates/chimera-sensor/tests/load_soak.rs` (#34), below | No (ignored test: by hand, or the non-required `.github/workflows/soak.yml`, weekly and on request) |

All test traffic is synthetic and stays on loopback. No test connects out.

## Load and soak test

`load_and_soak_limits_hold` drives many concurrent clients against a Telnet decoy wired to the real admission
control and spool writer. Each client connects, answers the login prompt with one failed attempt and hangs up, then
starts again, until the time is up. On Linux the clients use several loopback source addresses (`127.0.x.y`); on other
platforms they all come from `127.0.0.1`.

It is `#[ignore]`d so the required CI jobs stay fast. The non-required `Soak` workflow (`.github/workflows/soak.yml`) runs
both load tests every Monday and on request (Actions, Run workflow, with the duration in seconds, 300 by default). To run
them by hand, use release mode:

```sh
# Load: 30 seconds, 128 clients, 16 sources
cargo test --release -p chimera-sensor --test load_soak -- --ignored --nocapture

# Soak: two hours, a sample every minute, a large daily spool cap
CHIMERA_SOAK_SECS=7200 CHIMERA_SOAK_SAMPLE_SECS=60 CHIMERA_SOAK_SPOOL_BYTES=268435456 \
  cargo test --release -p chimera-sensor --test load_soak -- --ignored --nocapture
```

| Variable | Default | Meaning |
| --- | --- | --- |
| `CHIMERA_SOAK_SECS` | 30 | How long the load runs |
| `CHIMERA_LOAD_CLIENTS` | 128 | Concurrent clients |
| `CHIMERA_LOAD_SOURCES` | 16 | Loopback source addresses (Linux only) |
| `CHIMERA_SOAK_SAMPLE_SECS` | 5 | Interval between samples |
| `CHIMERA_SOAK_SPOOL_BYTES` | 4194304 | Daily spool cap (`max_daily_bytes`) |

The test uses a sensor-wide limit of 64 sessions (8 per source, a burst of 50 connections and 600 per minute per source),
the default per-source event budget, and a decoy limit of 32 sessions (4 per source).

`ssh_load_and_soak_limits_hold` is the same idea for the SSH decoy, over a real SSH client: short sessions with one
failed password attempt from several loopback sources, a decoy limit of 16 sessions (4 per source), and checks that
concurrent sessions never exceed the limit, every started session ends, memory stays bounded and a session is admitted
afterwards. It is smaller by default (20 seconds, 24 clients, 8 sources) and uses the same variables. Run it with
`cargo test --release -p chimera-sensor --test load_soak ssh_ -- --ignored --nocapture`.

While it runs it prints one CSV line per sample to standard error: elapsed seconds, resident memory in KiB (Linux
only), spool bytes and files, events written, events dropped at the daily cap, completed logins and refused
connections. At the end it prints a summary with the admission counters, then checks that:

- no spool file is larger than the daily cap, and the number of files only grows with the date;
- the session events in the spool stay within the per-source event budget (each source's burst plus its refill for
  the time elapsed), and `session.rejected` reports stay within the sensor-wide report cap;
- replaying `session.start` and `session.end` from the spool, no more sessions were open at once than the decoy's
  limit;
- no event was oversized or failed to be written;
- after the warm-up (the first quarter of the run), resident memory grows by at most half plus 32 MiB;
- once the load stops, a new session is admitted again, so no session slot leaked.

To record a run, keep the CSV and summary output together with the commit, the platform and the settings used.

### Recorded runs

Platform: Linux 6.12, x86_64, 8 CPUs, release build, this repository's `ctl/load-soak-34` tree. Settings unless noted: 128 clients, 64 loopback sources, 256 MiB daily spool cap, sample every 60 s. The sensor-wide limit is 64 sessions (the decoy cap is 32).

| When (Europe/London) | Duration | Result | Notes |
| --- | --- | --- | --- |
| 3 Dec 2026, 03:31 | 30 s (4 MiB cap, 16 sources, sample 5 s) | pass | RSS 4.4 MiB → 6.1 MiB; peak concurrent sessions 32 (at the decoy cap); daily cap dropped events once the 4 MiB file filled; a session was admitted after the load. |
| 3 Dec 2026, 03:55 | 150 s | pass | RSS 4.4 MiB → 6.7 MiB and then flat; 77 459 events written, none oversized; peak 32; event-budget bound held; a session was admitted after the load. |
| 3 Dec 2026, 04:20 | 60 s | pass | RSS 4.5 MiB → 6.3 MiB; peak 32; 9 911 sessions started and ended (none missing). |
| 3 Dec 2026, 04:19 | 600 s (10 min) | observations recorded | RSS 4.4 MiB → 6.7 MiB by 3 min and then **flat** at 6 676 KiB to the end. One spool file, 91.7 MiB (under the 256 MiB cap). 119 316 events written, 0 oversized, 0 daily-cap drops. The per-source event budget began refusing new events after a few minutes (155 985 budget refusals). An earlier form of the peak-concurrency check, which counted sessions whose `session.end` had been dropped by that budget, reported a false peak of 76; the test now counts only sessions with both a start and an end. The 30 s, 60 s and 150 s runs above passed the corrected check at peak 32. |

Memory and file growth stayed bounded on every run. No new CI job: the test is `#[ignore]`d and is run by hand (see above).

## Coverage

The `Coverage` workflow runs on pull requests and on `main` when code or dependencies change. It prints a per-file
summary (lines, regions, functions) in the job summary and uploads `lcov.info` as an artefact. After publishing the report it
fails if workspace line coverage is below **90%** (the floor agreed in #33). It is not a required check, so a dip
shows as a red non-required check rather than blocking a merge; fix it or discuss it in the pull request. To measure locally:

```sh
rustup component add llvm-tools-preview
cargo install cargo-llvm-cov --locked
cargo llvm-cov --workspace --all-features --summary-only       # table
cargo llvm-cov --workspace --all-features --html               # browsable report in target/llvm-cov/html
```
