# ADR 0009: Loopback-only listeners, the expose opt-in and the exposure gate

- Status: accepted (issues #15 and #49, owner decisions; recorded after the fact)
- Scope: where decoys and diagnostic endpoints listen by default, what it takes to listen elsewhere, and who
  decides on internet exposure and a first pilot

This ADR records decisions that were already made and implemented. Sources:
[#15](https://github.com/FluffyHorizon1/chimera/issues/15) (safe defaults and the opt-in) and
[#49](https://github.com/FluffyHorizon1/chimera/issues/49) (the gate, approved by the project owner on 29 Nov
2026; the issue stays open as the gate).

## Context

A decoy is deliberately attractive and faces hostile traffic. Exposing one is a visible, accountable choice with
operational, legal and data-protection consequences, not a configuration default.

## Options

1. **Bind wherever the configuration says.** Simple, and easy to expose a decoy by accident.
2. **A sensor-wide "public" flag.** One switch exposes everything, including listeners nobody meant to expose.
3. **Loopback by default, with an explicit per-listener opt-in** for any other address.

## Decision

- Every listener (the decoys and the metrics endpoints) **defaults to loopback**: `127.0.0.1:2323` and
  `127.0.0.1:8080` for the decoys.
- `listen` must be an IP literal with a port (hostnames are rejected, so the address that is checked is the address
  that is bound). Any address that is not loopback, including `0.0.0.0`, `::`, link-local, private and public
  addresses and their IPv4-mapped IPv6 forms, is **rejected at config validation unless the same table sets
  `expose = true`**. The flag is per listener, and `expose = true` on a loopback address is also rejected, so the flag
  always means "reachable from a network".
- Each exposed listener is named in a `DECOY EXPOSED` warning at start-up and by `check-config`.
- The default `environment` is `lab`. Production does not lift any of these rules.
- **Exposing a decoy to the internet, and the first pilot, are decisions for the project owner** and are gated by
  #49: a recorded decision, the milestones it names, a completed DPIA (#39), an isolated lab server with outbound
  egress blocked and a non-root service account, a two-week review, and the owner's sign-off recorded on the issue
  before go-live. Nobody else, human or automated, turns that on. Operators, agents and documentation must not
  describe or perform internet exposure outside that gate.

## Consequences

- The shipped examples, the hardened units and the container image stay on loopback or on the container-internal
  address with `expose = true` only where the runtime requires it; the README, [DEPLOYMENT.md](../DEPLOYMENT.md) and
  [OPERATIONS.md](../OPERATIONS.md) repeat the gate.
- A change that widens a default (a new listener that binds beyond loopback, a flag that exposes several listeners
  at once, or a way around the per-listener opt-in) needs a new ADR.
- Egress control is the second layer, not a substitute for the opt-in ([DEPLOYMENT.md](../DEPLOYMENT.md#egress-control-18)).
