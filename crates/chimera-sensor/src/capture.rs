//! Turning attacker bytes into inert, bounded event data.

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use chimera_event::{CapturedText, PasswordCapture, PasswordMode, RawCapture};
use sha2::{Digest, Sha256};

/// Capture `bytes` as text. `truncated` reports that the caller already cut the input to its limit.
pub fn text(bytes: &[u8], truncated: bool) -> CapturedText {
    match std::str::from_utf8(bytes) {
        Ok(s) => CapturedText {
            text: s.to_owned(),
            raw_b64: None,
            truncated,
        },
        Err(_) => CapturedText {
            text: String::from_utf8_lossy(bytes).into_owned(),
            raw_b64: Some(B64.encode(bytes)),
            truncated,
        },
    }
}

/// Capture a password according to the configured mode.
///
/// `length` is the length as received, which may exceed `bytes.len()` when the input was truncated.
pub fn password(bytes: &[u8], length: u64, truncated: bool, mode: PasswordMode) -> PasswordCapture {
    match mode {
        PasswordMode::Plain => PasswordCapture {
            mode,
            length,
            value: Some(text(bytes, truncated)),
            hmac_sha256: None,
            key_id: None,
            sha256: None,
        },
        PasswordMode::Sha256 => PasswordCapture {
            mode,
            length,
            value: None,
            hmac_sha256: None,
            key_id: None,
            sha256: Some(sha256_hex(bytes)),
        },
        // Keyed hashing (`hmac_sha256`) is not implemented yet (#24) and config validation rejects it. Never claim a
        // hash that was not computed: record the length only.
        PasswordMode::LengthOnly | PasswordMode::HmacSha256 => PasswordCapture {
            mode: PasswordMode::LengthOnly,
            length,
            value: None,
            hmac_sha256: None,
            key_id: None,
            sha256: None,
        },
    }
}

pub fn sha256_hex(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}

/// Accumulates the raw input of a session: keeps a bounded prefix and hashes everything.
pub struct RawRecorder {
    kept: Vec<u8>,
    limit: usize,
    total: u64,
    hasher: Sha256,
}

impl RawRecorder {
    pub fn new(limit: usize) -> Self {
        Self {
            kept: Vec::with_capacity(limit.min(4096)),
            limit,
            total: 0,
            hasher: Sha256::new(),
        }
    }

    pub fn record(&mut self, bytes: &[u8]) {
        self.total += bytes.len() as u64;
        self.hasher.update(bytes);
        let room = self.limit.saturating_sub(self.kept.len());
        self.kept.extend_from_slice(&bytes[..room.min(bytes.len())]);
    }

    pub fn total(&self) -> u64 {
        self.total
    }

    pub fn finish(self) -> RawCapture {
        RawCapture {
            b64: B64.encode(&self.kept),
            captured_bytes: self.kept.len() as u64,
            total_bytes: self.total,
            sha256: format!("{:x}", self.hasher.finalize()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn valid_utf8_has_no_raw_copy() {
        let c = text(b"admin", false);
        assert_eq!(c.text, "admin");
        assert!(c.raw_b64.is_none());
    }

    #[test]
    fn invalid_utf8_keeps_exact_bytes() {
        let c = text(&[b'a', 0xC3, b'b'], true);
        assert_eq!(c.text, "a\u{FFFD}b");
        assert_eq!(
            B64.decode(c.raw_b64.unwrap()).unwrap(),
            vec![b'a', 0xC3, b'b']
        );
        assert!(c.truncated);
    }

    #[test]
    fn password_modes() {
        let p = password(b"hunter2", 7, false, PasswordMode::Sha256);
        assert!(p.value.is_none());
        assert_eq!(
            p.sha256.as_deref(),
            Some("f52fbd32b2b3b86ff88ef6c490628285f482af15ddcb29541f94bcf526a3f6c7")
        );
        let p = password(b"hunter2", 7, false, PasswordMode::LengthOnly);
        assert!(p.value.is_none() && p.sha256.is_none());
        assert_eq!(p.length, 7);
        let p = password(b"hunter2", 7, false, PasswordMode::Plain);
        assert_eq!(p.value.unwrap().text, "hunter2");
    }

    #[test]
    fn raw_recorder_bounds_kept_bytes_but_hashes_all() {
        let mut r = RawRecorder::new(4);
        r.record(b"abc");
        r.record(b"defg");
        let cap = r.finish();
        assert_eq!(B64.decode(&cap.b64).unwrap(), b"abcd");
        assert_eq!(cap.captured_bytes, 4);
        assert_eq!(cap.total_bytes, 7);
        assert_eq!(cap.sha256, sha256_hex(b"abcdefg"));
    }
}
