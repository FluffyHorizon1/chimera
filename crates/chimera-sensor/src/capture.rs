//! Turning attacker bytes into inert, bounded event data, and recording credentials under the configured password
//! mode (#24).
//!
//! - `hmac_sha256` (default): HMAC-SHA256 under the per-deployment key ([`CaptureKey`]) plus the length.
//! - `none`: the length only.
//! - `plain`: the password as text (explicit opt-in only, see `config.rs`).
//!
//! `length` is always the number of **bytes** received (before truncation), never characters: attacker input is
//! often not valid UTF-8, so bytes are the only length every input has. The HMAC covers the bytes kept (after the
//! decoy's truncation limit), as the protocol delivered them (Telnet line after option stripping, form values after
//! `%XX` decoding, Basic credentials after base64 decoding).
//!
//! Raw session input contains the passwords too, so it follows the same rule ([`RawRecorder`]).

use std::fmt;
use std::sync::Arc;

use anyhow::{Result, ensure};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use chimera_event::{CapturedText, PasswordCapture, PasswordMode, RawCapture};
use hmac::{Hmac, KeyInit, Mac};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

type HmacSha256 = Hmac<Sha256>;

/// Minimum length of the per-deployment HMAC key, in bytes (the SHA-256 output size).
pub const MIN_KEY_BYTES: usize = 32;
/// Maximum length of the per-deployment HMAC key, in bytes.
pub const MAX_KEY_BYTES: usize = 1024;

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

/// Length in bytes of `value` serialised as compact JSON, as the spool writes it.
pub fn json_len<T: serde::Serialize + ?Sized>(value: &T) -> usize {
    struct Count(usize);
    impl std::io::Write for Count {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.0 += buf.len();
            Ok(buf.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    let mut count = Count(0);
    // Serialising these plain data types cannot fail; a failure would only make the estimate smaller.
    let _ = serde_json::to_writer(&mut count, value);
    count.0
}

/// Capture `bytes` as text whose JSON form is at most `max_json` bytes (#71): the longest prefix that fits, marked
/// `truncated` if it had to be cut. Escaping can make the JSON up to six times longer than the input (control
/// characters become `\u00XX`), and invalid UTF-8 adds `raw_b64`, so the cut is measured on the JSON, not the input.
pub fn text_within(bytes: &[u8], truncated: bool, max_json: usize) -> CapturedText {
    let whole = text(bytes, truncated);
    if json_len(&whole) <= max_json {
        return whole;
    }
    // Invariant: a prefix of `lo` bytes fits (the empty one always does for any sane limit), `hi` bytes do not.
    let (mut lo, mut hi) = (0usize, bytes.len());
    while hi - lo > 1 {
        let mid = lo + (hi - lo) / 2;
        if json_len(&text(&bytes[..mid], true)) <= max_json {
            lo = mid;
        } else {
            hi = mid;
        }
    }
    text(&bytes[..lo], true)
}

pub(crate) fn lower_hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    bytes
        .iter()
        .fold(String::with_capacity(bytes.len() * 2), |mut s, b| {
            let _ = write!(s, "{b:02x}");
            s
        })
}

pub fn sha256_hex(bytes: &[u8]) -> String {
    lower_hex(&Sha256::digest(bytes))
}

/// Lowercase hex HMAC-SHA256 of `data` under `key` (RFC 2104 with SHA-256).
pub fn hmac_sha256_hex(key: &[u8], data: &[u8]) -> String {
    let mut mac = new_mac(key);
    mac.update(data);
    lower_hex(&mac.finalize().into_bytes())
}

fn new_mac(key: &[u8]) -> HmacSha256 {
    // HMAC accepts keys of any length; `new_from_slice` only fails for fixed-size MACs.
    match HmacSha256::new_from_slice(key) {
        Ok(mac) => mac,
        Err(_) => unreachable!("HMAC-SHA256 accepts any key length"),
    }
}

/// The per-deployment HMAC key and its label. The key bytes are zeroized on drop and never printed: `Debug` shows
/// only the `key_id`.
pub struct CaptureKey {
    key_id: String,
    key: Zeroizing<Vec<u8>>,
}

impl CaptureKey {
    /// `key_id` is an operator label (validated by the config); `key` must be [`MIN_KEY_BYTES`]..=[`MAX_KEY_BYTES`]
    /// bytes and not a single repeated byte (a placeholder, not a key).
    pub fn new(key_id: String, key: Zeroizing<Vec<u8>>) -> Result<Self> {
        ensure!(
            key.len() >= MIN_KEY_BYTES,
            "the capture key is {} bytes; at least {MIN_KEY_BYTES} bytes ({} hex digits) are required \
             (create one with `chimera-sensor gen-key`)",
            key.len(),
            MIN_KEY_BYTES * 2
        );
        ensure!(
            key.len() <= MAX_KEY_BYTES,
            "the capture key is longer than {MAX_KEY_BYTES} bytes"
        );
        ensure!(
            key.iter().any(|&b| b != key[0]),
            "the capture key is one repeated byte, which is a placeholder rather than a key \
             (create one with `chimera-sensor gen-key`)"
        );
        Ok(Self { key_id, key })
    }

    pub fn key_id(&self) -> &str {
        &self.key_id
    }

    pub fn hmac_hex(&self, data: &[u8]) -> String {
        hmac_sha256_hex(&self.key, data)
    }

    fn mac(&self) -> HmacSha256 {
        new_mac(&self.key)
    }
}

impl fmt::Debug for CaptureKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CaptureKey")
            .field("key_id", &self.key_id)
            .field("key", &"<redacted>")
            .finish()
    }
}

/// How passwords (and the raw input that contains them) are recorded. Built from a validated config by
/// [`crate::config::CaptureConfig::password_policy`].
#[derive(Debug, Clone)]
pub enum PasswordPolicy {
    /// HMAC-SHA256 under the per-deployment key, plus the length (the default).
    HmacSha256(Arc<CaptureKey>),
    /// The length only.
    LengthOnly,
    /// The password as text. Explicit opt-in only.
    Plain,
}

impl PasswordPolicy {
    pub fn mode(&self) -> PasswordMode {
        match self {
            Self::HmacSha256(_) => PasswordMode::HmacSha256,
            Self::LengthOnly => PasswordMode::LengthOnly,
            Self::Plain => PasswordMode::Plain,
        }
    }

    /// Whether captured credentials are stored in the clear (and so need no redaction elsewhere).
    pub fn is_plain(&self) -> bool {
        matches!(self, Self::Plain)
    }

    /// Capture a password. `bytes` are the bytes kept; `length` is the length in bytes as received, which may exceed
    /// `bytes.len()` when the input was truncated (`truncated`).
    pub fn password(&self, bytes: &[u8], length: u64, truncated: bool) -> PasswordCapture {
        let mut capture = PasswordCapture {
            mode: self.mode(),
            length,
            value: None,
            hmac_sha256: None,
            key_id: None,
            sha256: None,
        };
        match self {
            Self::HmacSha256(key) => {
                capture.hmac_sha256 = Some(key.hmac_hex(bytes));
                capture.key_id = Some(key.key_id().to_owned());
            }
            Self::LengthOnly => {}
            Self::Plain => capture.value = Some(text(bytes, truncated)),
        }
        capture
    }

    /// A keyed hasher for command lines that the decoy cuts (#58 phase 1), under the same key and `key_id` as the
    /// passwords. Only the `hmac_sha256` mode has a key, so any other mode gives `None` (and `telnet.command_digest` is
    /// refused at config validation for them).
    pub fn line_mac(&self) -> Option<LineMac> {
        match self {
            Self::HmacSha256(key) => Some(LineMac {
                fresh: key.mac(),
                mac: key.mac(),
                key_id: key.key_id().to_owned(),
            }),
            Self::LengthOnly | Self::Plain => None,
        }
    }

    /// A recorder for a session's raw input. Raw bytes are kept (up to `limit`) only under `plain`.
    pub fn raw_recorder(&self, limit: usize) -> RawRecorder {
        let (limit, hash) = match self {
            Self::Plain => (limit, RawHash::Sha256(Sha256::new())),
            Self::HmacSha256(key) => (
                0,
                RawHash::Hmac(Box::new(key.mac()), key.key_id().to_owned()),
            ),
            Self::LengthOnly => (0, RawHash::None),
        };
        RawRecorder {
            kept: Vec::with_capacity(limit.min(4096)),
            limit,
            total: 0,
            hash,
        }
    }

    /// A recorder that never keeps raw bytes, in any mode: the length always, and the keyed hash under
    /// `hmac_sha256`. Used where the raw input would carry data that is never stored, such as HTTP request bodies
    /// and cookies (SIEM review of #12). Under `plain` no unkeyed hash is kept either.
    pub fn raw_recorder_without_bytes(&self) -> RawRecorder {
        match self {
            Self::Plain => RawRecorder {
                kept: Vec::new(),
                limit: 0,
                total: 0,
                hash: RawHash::None,
            },
            other => other.raw_recorder(0),
        }
    }

    /// Log the capture mode at startup. `plain` is a warning naming the risk; it is logged on every start.
    pub fn log_startup(&self) {
        match self {
            Self::HmacSha256(key) => tracing::info!(
                password_capture = "hmac_sha256",
                key_id = key.key_id(),
                "credential capture: keyed hash (HMAC-SHA256) and length; no password or raw input is stored"
            ),
            Self::LengthOnly => tracing::info!(
                password_capture = "none",
                "credential capture: length only; no password, hash or raw input is stored"
            ),
            Self::Plain => tracing::warn!(password_capture = "plain", "{PLAIN_WARNING}"),
        }
    }
}

/// The startup warning for `plain` (also printed by `check-config`).
pub const PLAIN_WARNING: &str = "PLAINTEXT CREDENTIAL CAPTURE: capture.password = \"plain\" stores every captured \
     password, and the raw session input, in clear text in the spool and in events sent to the SIEM. Captured \
     passwords can be real credentials of third parties (personal data). Use it only for an approved, time-limited \
     lab exercise; the default is \"hmac_sha256\".";

/// A running HMAC-SHA256 of the bytes of one line, under the per-deployment capture key (#58 phase 1). Restarts for
/// each line ([`LineMac::finish_line`]). Holds key-derived state, so it is never printed: `Debug` shows only the `key_id`.
#[derive(Clone)]
pub struct LineMac {
    fresh: HmacSha256,
    mac: HmacSha256,
    key_id: String,
}

impl LineMac {
    pub fn update(&mut self, bytes: &[u8]) {
        self.mac.update(bytes);
    }

    /// The keyed hash of everything fed since the last call (or since creation), and start over.
    pub fn finish_line(&mut self) -> KeyedDigest {
        KeyedDigest {
            hmac_sha256: lower_hex(
                &std::mem::replace(&mut self.mac, self.fresh.clone())
                    .finalize()
                    .into_bytes(),
            ),
            key_id: self.key_id.clone(),
        }
    }
}

impl fmt::Debug for LineMac {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LineMac")
            .field("key_id", &self.key_id)
            .finish_non_exhaustive()
    }
}

/// The keyed hash of one line and the label of the key behind it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyedDigest {
    pub hmac_sha256: String,
    pub key_id: String,
}

enum RawHash {
    Sha256(Sha256),
    // Boxed: the HMAC state is several times larger than the other variants.
    Hmac(Box<HmacSha256>, String),
    None,
}

/// Accumulates the raw input of a session: keeps a bounded prefix (only under `plain`) and hashes everything (unkeyed
/// under `plain`, keyed under `hmac_sha256`, not at all under `none`).
pub struct RawRecorder {
    kept: Vec<u8>,
    limit: usize,
    total: u64,
    hash: RawHash,
}

impl RawRecorder {
    pub fn record(&mut self, bytes: &[u8]) {
        self.total += bytes.len() as u64;
        match &mut self.hash {
            RawHash::Sha256(h) => h.update(bytes),
            RawHash::Hmac(mac, _) => mac.update(bytes),
            RawHash::None => {}
        }
        let room = self.limit.saturating_sub(self.kept.len());
        self.kept.extend_from_slice(&bytes[..room.min(bytes.len())]);
    }

    pub fn total(&self) -> u64 {
        self.total
    }

    pub fn finish(self) -> RawCapture {
        let (sha256, hmac_sha256, key_id) = match self.hash {
            RawHash::Sha256(h) => (lower_hex(&h.finalize()), None, None),
            RawHash::Hmac(mac, key_id) => (
                String::new(),
                Some(lower_hex(&mac.finalize().into_bytes())),
                Some(key_id),
            ),
            RawHash::None => (String::new(), None, None),
        };
        RawCapture {
            b64: B64.encode(&self.kept),
            captured_bytes: self.kept.len() as u64,
            total_bytes: self.total,
            sha256,
            hmac_sha256,
            key_id,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// TEST-ONLY key (bytes 0x00..=0x1f), also used in docs/EVENT_SCHEMA.md. Never use it in a deployment.
    pub(crate) const TEST_ONLY_KEY_HEX: &str =
        "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f";

    #[test]
    fn text_within_keeps_the_longest_prefix_that_fits() {
        // Fits already: unchanged.
        assert_eq!(text_within(b"abc", false, 100), text(b"abc", false));
        // Control characters escape to six bytes each: `{"text":"` + 6n + `","truncated":true}`.
        let ctl = [1u8; 100];
        let t = text_within(&ctl, false, 200);
        assert!(t.truncated);
        assert!(json_len(&t) <= 200);
        let n = t.text.len();
        assert!(json_len(&text(&ctl[..n + 1], true)) > 200);
        // Invalid UTF-8 adds raw_b64; the cut still fits and is exact about the bytes kept.
        let bad = [0xffu8; 300];
        let t = text_within(&bad, true, 256);
        assert!(t.truncated && json_len(&t) <= 256);
        assert!(t.raw_b64.is_some());
        // Nothing fits but the empty prefix.
        assert_eq!(text_within(&ctl, false, 30).text, "");
    }

    fn test_key() -> Arc<CaptureKey> {
        let key: Vec<u8> = (0u8..32).collect();
        Arc::new(CaptureKey::new("test-only-k1".into(), Zeroizing::new(key)).unwrap())
    }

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
    fn hmac_matches_rfc_4231() {
        // RFC 4231 test cases 1 and 2 (HMAC-SHA-256).
        use crate::test_fixtures as fx;
        assert_eq!(
            hmac_sha256_hex(&fx::RFC4231_1_KEY, fx::RFC4231_1_DATA),
            fx::RFC4231_1_MAC
        );
        assert_eq!(
            hmac_sha256_hex(fx::RFC4231_2_KEY, fx::RFC4231_2_DATA),
            fx::RFC4231_2_MAC
        );
    }

    #[test]
    fn password_known_answers_under_the_test_only_key() {
        // Independently computed (Python hmac/hashlib) and published in docs/EVENT_SCHEMA.md.
        assert_eq!(
            TEST_ONLY_KEY_HEX,
            (0u8..32).map(|b| format!("{b:02x}")).collect::<String>()
        );
        let policy = PasswordPolicy::HmacSha256(test_key());
        for (password, length, hmac) in [
            (
                "hunter2".as_bytes(),
                7,
                "8629d712da366318588317f3f98c728c71d4819f843d95db8803c019c561c1e7",
            ),
            (
                // Length counts UTF-8 bytes, not characters: 8 characters, 10 bytes.
                "pässwörd".as_bytes(),
                10,
                "c2d786a6125fad443fe25e59a477ece9ba1ba167b354453317f7ebf36c216f7a",
            ),
            (
                b"",
                0,
                "d38b42096d80f45f826b44a9d5607de72496a415d3f4a1a8c88e3bb9da8dc1cb",
            ),
            (
                b"\xff\xfeadmin",
                7,
                "74538505e289c3d5a7b631421e31d236f67a6a71222600c30944365a6720586f",
            ),
        ] {
            let p = policy.password(password, password.len() as u64, false);
            assert_eq!(p.mode, PasswordMode::HmacSha256);
            assert_eq!(p.length, length);
            assert_eq!(p.hmac_sha256.as_deref(), Some(hmac));
            assert_eq!(p.key_id.as_deref(), Some("test-only-k1"));
            assert!(p.value.is_none() && p.sha256.is_none());
        }
    }

    #[test]
    fn length_is_as_received_while_the_hash_covers_the_bytes_kept() {
        let policy = PasswordPolicy::HmacSha256(test_key());
        let p = policy.password(b"hunter2", 300, true);
        assert_eq!(p.length, 300);
        assert_eq!(
            p.hmac_sha256.as_deref(),
            Some("8629d712da366318588317f3f98c728c71d4819f843d95db8803c019c561c1e7")
        );
    }

    #[test]
    fn none_and_plain_modes() {
        let p = PasswordPolicy::LengthOnly.password(b"hunter2", 7, false);
        assert_eq!(p.mode, PasswordMode::LengthOnly);
        assert!(p.value.is_none() && p.sha256.is_none() && p.hmac_sha256.is_none());
        assert!(p.key_id.is_none());
        assert_eq!(p.length, 7);
        let p = PasswordPolicy::Plain.password(b"hunter2", 7, false);
        assert_eq!(p.value.unwrap().text, "hunter2");
        assert!(p.hmac_sha256.is_none());
    }

    #[test]
    fn short_or_placeholder_keys_are_refused() {
        let short = CaptureKey::new(
            "k".into(),
            Zeroizing::new(vec![7; 31].into_iter().collect()),
        );
        assert!(format!("{:#}", short.unwrap_err()).contains("at least 32 bytes"));
        let zeros = CaptureKey::new("k".into(), Zeroizing::new(vec![0; 32]));
        assert!(format!("{:#}", zeros.unwrap_err()).contains("placeholder"));
        let long = CaptureKey::new(
            "k".into(),
            Zeroizing::new((0..=255u8).cycle().take(1025).collect()),
        );
        assert!(long.is_err());
    }

    #[test]
    fn debug_never_shows_key_material() {
        let key = test_key();
        let shown = format!("{key:?} {:?}", PasswordPolicy::HmacSha256(Arc::clone(&key)));
        assert!(shown.contains("test-only-k1") && shown.contains("<redacted>"));
        assert!(!shown.contains("[0, 1, 2"), "{shown}");
        assert!(!shown.contains("000102"), "{shown}");
    }

    #[test]
    fn plain_raw_recorder_bounds_kept_bytes_but_hashes_all() {
        let mut r = PasswordPolicy::Plain.raw_recorder(4);
        r.record(b"abc");
        r.record(b"defg");
        let cap = r.finish();
        assert_eq!(B64.decode(&cap.b64).unwrap(), b"abcd");
        assert_eq!(cap.captured_bytes, 4);
        assert_eq!(cap.total_bytes, 7);
        assert_eq!(cap.sha256, sha256_hex(b"abcdefg"));
        assert!(cap.hmac_sha256.is_none() && cap.key_id.is_none());
    }

    #[test]
    fn keyed_raw_recorder_keeps_no_bytes_and_no_unkeyed_hash() {
        let mut r = PasswordPolicy::HmacSha256(test_key()).raw_recorder(4096);
        r.record(b"root\r\n");
        r.record(b"xc3511\r\n");
        let cap = r.finish();
        assert_eq!((cap.b64.as_str(), cap.captured_bytes), ("", 0));
        assert_eq!(cap.total_bytes, 14);
        assert_eq!(cap.sha256, "");
        assert_eq!(
            cap.hmac_sha256.as_deref(),
            Some("f545daf8730dc1fc71b1f1a9bb23d2f2f86856674ef4562a7279e80694d641ef")
        );
        assert_eq!(cap.key_id.as_deref(), Some("test-only-k1"));
    }

    #[test]
    fn length_only_raw_recorder_keeps_counts_only() {
        let mut r = PasswordPolicy::LengthOnly.raw_recorder(4096);
        r.record(b"root\r\nxc3511\r\n");
        let cap = r.finish();
        assert_eq!((cap.b64.as_str(), cap.captured_bytes), ("", 0));
        assert_eq!(cap.total_bytes, 14);
        assert_eq!(cap.sha256, "");
        assert!(cap.hmac_sha256.is_none() && cap.key_id.is_none());
    }
}
