# ADR 0004: Certificate revocation checking in the shipper

- Status: accepted (issue #63)
- Scope: how `chimera-ship` checks that the SIEM's server certificate has not been revoked

## Context

`chimera-ship` connects to the SIEM agent port with mutual TLS. It already verifies the SIEM certificate against a
configured CA (`siem.ca_file`), checks its name (`siem.server_name`), and can pin it (`siem.cert_pin_sha256`). The
SIEM's own agent also offers CRL checking and OCSP stapling. #63 asked whether the shipper should check revocation,
and how that fits with pinning.

## Options

1. **CRL file, checked locally.** The operator provides the CA's CRL as a PEM file. The shipper checks the whole
   chain against it with the TLS library's built-in verifier (no new dependency, no network access).
2. **OCSP stapling.** The TLS library does not verify stapled OCSP responses for clients, and the SIEM's private CA
   runs no OCSP responder, so this would need a new dependency and new SIEM infrastructure.
3. **Fetching CRLs or OCSP responses over the network.** This adds outbound connections beyond the SIEM, against the
   egress rule (#18).
4. **Pinning only.** A pin already rejects any certificate except one, but it must be changed by hand on every
   renewal and does not express "this certificate was revoked" for deployments that do not pin.

## Decision

Option 1, configurable and fail-closed:

- `[siem] crl_file` (optional) names a PEM file of CRLs (`-----BEGIN X509 CRL-----`) from the CA in `ca_file`.
- When it is set, every connection checks the SIEM certificate chain against it and **fails closed**: a revoked
  certificate, a chain certificate whose issuer has no CRL in the file (unknown status), a CRL past its
  `nextUpdate`, or a file that is empty or unreadable refuses the connection. An empty or unreadable file at start
  stops the shipper.
- The file is re-read on every connection, so a refreshed CRL takes effect without a restart. Operators must
  refresh it before `nextUpdate`, otherwise shipping stops (loudly) until they do.
- When it is not set, behaviour is unchanged (CA, name and optional pin). It is off by default only because there is
  no CRL to point at until the operator provides one; once the SIEM CA publishes CRLs, deployments should set it.
- Pinning and CRL checking combine: with both set, the certificate must match the pin **and** must not be revoked.
- OCSP is not supported (options 2 and 3); revisit if the SIEM adds an OCSP responder.

## Consequences

- No new dependency and no new outbound connection.
- Tests with the mock SIEM cover a valid certificate under a current CRL, a revoked certificate, revocation picked up
  without a restart, an expired CRL, a CRL from another CA, and an empty CRL file.
- Operators need a process to copy the CA's current CRL to each shipper host before it expires.
