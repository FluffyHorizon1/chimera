# Dependency review: `landlock` 0.4.8

Reviewed 2026-12-03 by the project (reading the source and metadata; not an external audit).

| | |
| --- | --- |
| Used by | `chimera-sensor` and `chimera-ship` (`src/sandbox.rs`, Linux only, `[target.'cfg(target_os = "linux")'.dependencies]`) |
| Purpose | In-process Landlock confinement (#111, [ADR 0003](../adr/0003-process-sandboxing.md)): file system rules, TCP connect and bind rules, and the newer device-ioctl and scoping layers. |
| Licence | MIT OR Apache-2.0 (allowed by `deny.toml`) |
| Source | crates.io; repository `landlock-lsm/rust-landlock`, maintained by the Landlock kernel author; pinned by `Cargo.lock` |
| Maintenance | Created 2021, current release published 2026-11-20, about 23 million downloads. Tracks new kernel ABIs. |
| Dependencies | `libc`, `enumflags2`, `thiserror` only. |

## What it can do

- **Network:** none. It has no socket code; it only builds rules that name TCP ports.
- **File system:** it opens the paths we give it (as `PathFd`, with `O_PATH`) to attach rules; it reads and writes no
  file contents.
- **Processes:** it calls `prctl(PR_SET_NO_NEW_PRIVS)` and the three Landlock system calls on the calling thread. The
  restriction applies to that thread and the threads it creates later, which is why both binaries confine before the
  async runtime starts (tests check every runtime thread).
- **Unsafe code:** a few dozen `unsafe` uses, all wrapping system calls and kernel structures (most are in generated
  bindings). Our crates forbid `unsafe_code`; this is third-party code.

## What we constrain

- The rule set is written for a fixed core (ABI v4) and the newer layers are requested best effort, so a kernel update
  never widens what the programs may do, and `required` insists only on the core.
- The library's compatibility handling (`BestEffort` or `HardRequirement`) is chosen explicitly from
  `[sandbox] landlock`; the outcome (enforced, partial, unavailable) is logged and tested in child processes.
- The library is a restriction only. It can only remove rights from the process; a bug in it can make the process
  more restricted or less restricted than intended, which is covered by `tests/landlock.rs` in both crates.

## Risks and follow-ups

- Behaviour depends on the kernel: older kernels enforce less (reported, not hidden). Distributions that disable
  Landlock or block its system calls make `auto` log a warning and `required` refuse to start.
- Landlock's TCP rules are per port, not per address, and cover TCP only (see
  [DEPLOYMENT.md](../DEPLOYMENT.md#in-process-landlock-confinement-111)).
- Re-review when a new kernel ABI is adopted in our rule set, and on every minor version bump.
