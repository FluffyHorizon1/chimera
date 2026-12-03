# ADR 0003: Process sandboxing for the sensor (seccomp and Landlock)

- Status: accepted (issue #17)
- Scope: confinement of `chimera-sensor` (and `chimera-ship`) on Linux beyond an unprivileged account

## Context

Decoys parse hostile input. They already run as an unprivileged account, never as root (the sensor refuses), and
the parsers are bounded (#20). #17 asked us to evaluate in-process confinement as well: a seccomp system-call filter
and Landlock file-system rules applied by the program itself, compared with what the service manager already
provides.

## Options

1. **systemd sandboxing only** (`packaging/systemd`). This covers seccomp (`SystemCallFilter=`,
   `SystemCallArchitectures=`), file-system confinement (`ProtectSystem=strict` with writes limited to
   `StateDirectory=`), namespaces, capabilities and address families, rated 1.3 by `systemd-analyze security`. It
   needs no code and no `unsafe`, and operators can audit and adjust it.
2. **In-process seccomp** (for example with the `seccompiler` crate). This works under any service manager and
   could be tighter (only the calls Tokio and the decoys make). But the allow-list must follow the Rust standard
   library, Tokio, rustls and glibc across versions and architectures, and an incomplete one fails at run time,
   often only on a rare path such as retention, key rotation or a reconnect. It also needs maintained,
   per-architecture tests.
3. **In-process Landlock** (for example with the `landlock` crate). After start-up, the process restricts itself to
   reading its configuration and key files and to writing its state and spool directories. It is unprivileged, and
   on kernels without Landlock it degrades to a no-op (best effort). Landlock ABI v4 and later can also restrict TCP
   bind and connect ports, which would enforce "no outbound connections" (#18) inside the sensor itself.

## Decision

- **Now:** option 1. The hardened units are the supported Linux deployment, and their settings are covered by a test.
  Windows deployments use virtual service accounts (docs/DEPLOYMENT.md).
- **Not now:** in-process seccomp (option 2). On Linux it duplicates `SystemCallFilter=` and carries a real risk of
  production crashes from allow-list drift. We will revisit it only if we must support a non-systemd Linux target.
- **Next (a follow-up issue):** in-process Landlock (option 3), best effort, as defence in depth that travels with the
  binary.
  - Paths come from the configuration.
  - With ABI v4+, it adds a "no TCP connect" rule for the sensor and "connect only to the SIEM port" for the
    shipper.
  - It must be applied after the identity, signing key and capture key are loaded and the listeners are bound. It
    must log the ABI level it got.

## Consequences

- No new dependency or `unsafe` code in this change. The workspace keeps `unsafe_code = "forbid"`.
- Confinement on Linux depends on running under the provided units. A test checks their settings and score.
- The Landlock follow-up needs a dependency review (cargo-deny) and integration tests that skip on kernels without
  Landlock.

## Update: Landlock for the sensor (#111)

In-process Landlock is built for `chimera-sensor` (`crates/chimera-sensor/src/sandbox.rs`), best effort, as described
above: spool directory read-write, shipper state directory read-only, no outbound TCP connect (ABI v4), applied after
the identity, keys and listeners are ready, with the ABI level logged, and a no-op on kernels without Landlock
(`[sandbox] landlock = "auto" | "off" | "required"`). See `docs/DEPLOYMENT.md`.

## Update: Landlock for the shipper, and every thread (#111 part 2)

`chimera-ship` now confines itself the same way (`crates/chimera-ship/src/sandbox.rs`, its own `[sandbox] landlock`):
state directory read-write, spool directory read-only, the TLS file directories read-only when a CRL makes it re-read
them, the resolver's files read-only when `siem.host` is a name, and outbound TCP only to `siem.port` (plus port 53
for a host name), ABI v4.

Landlock restricts the calling thread and the threads it creates afterwards, not threads that already exist. Both
binaries therefore apply the restriction on the main thread **before** the async runtime starts its worker and
blocking threads, so every thread inherits it; start-up work that needs other files (identity, keys, TLS material) is
done first, synchronously. Binding listeners is not restricted by these rules, so it may happen afterwards. Tests run
the runtime in a confined child process and check that no worker or blocking thread can read outside the rules.
