//! TEST-ONLY cryptographic fixtures: published known-answer vectors and fixed throwaway keys used by unit tests.
//!
//! Compiled only under `#[cfg(test)]`, so none of these values can reach a release build. Shipped code takes its keys
//! from configuration or the TLS exporter, never from here. Keeping them in one file also lets code scanning tell test
//! fixtures apart from production code.

use crate::frame::HMAC_KEY_LEN;

/// Fixed throwaway session keys for frame tests.
pub(crate) const SESSION_KEY: [u8; HMAC_KEY_LEN] = [7; HMAC_KEY_LEN];
pub(crate) const OTHER_SESSION_KEY: [u8; HMAC_KEY_LEN] = [8; HMAC_KEY_LEN];

/// TEST-ONLY: RFC 4231 test case 2 (HMAC-SHA-256) key, data and expected MAC.
pub(crate) const RFC4231_2_KEY: &[u8] = b"Jefe";
pub(crate) const RFC4231_2_DATA: &[u8] = b"what do ya want for nothing?";
pub(crate) const RFC4231_2_MAC: &str =
    "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843";
