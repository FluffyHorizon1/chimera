//! TEST-ONLY fixed keys for the mock SIEM. Integration-test code only; never part of a shipped build.

/// An all-zero session key, used to make the mock sign pongs with the wrong key.
pub const ZERO_SESSION_KEY: [u8; 32] = [0; 32];
