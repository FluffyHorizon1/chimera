//! Password and text capture (ADR 0007, ADR 0010).
//!
//! **Release blocker: no cleartext password is ever written.** A password exists only in memory while one intake
//! line is mapped; it is turned into HMAC-SHA256 plus length (or length only) and dropped, and the buffers the bridge
//! holds it in are zeroized. `plain` is refused by the configuration ([`crate::config`]). Tests feed canary
//! passwords and scan every file the bridge wrote and its log output for them (`tests/no_cleartext_on_disk.rs`).

use std::fmt;
use std::io::Read;
use std::path::Path;

use anyhow::{Context, Result, ensure};
use chimera_event::{CapturedText, PasswordCapture, PasswordMode};
use hmac::{Hmac, KeyInit, Mac};
use sha2::Sha256;
use zeroize::Zeroizing;

type HmacSha256 = Hmac<Sha256>;

/// Shortest capture key, in bytes.
pub const MIN_KEY_BYTES: usize = 32;
/// Longest capture key, in bytes.
pub const MAX_KEY_BYTES: usize = 1024;
/// Largest key file read (hex plus surrounding whitespace).
const MAX_KEY_FILE_BYTES: u64 = (MAX_KEY_BYTES as u64) * 2 + 64;
/// Longest username kept, in bytes; longer ones are cut at a character boundary and marked `truncated`.
pub const MAX_USERNAME_BYTES: usize = 128;

/// The capture (HMAC) key and its label. Zeroized on drop; `Debug` shows only the label.
pub struct CaptureKey {
    key_id: String,
    key: Zeroizing<Vec<u8>>,
}

impl fmt::Debug for CaptureKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CaptureKey")
            .field("key_id", &self.key_id)
            .field("key", &"<redacted>")
            .finish()
    }
}

impl CaptureKey {
    pub fn new(key_id: String, key: Zeroizing<Vec<u8>>) -> Result<Self> {
        ensure!(
            (MIN_KEY_BYTES..=MAX_KEY_BYTES).contains(&key.len()),
            "the capture key must be {MIN_KEY_BYTES}..={MAX_KEY_BYTES} bytes ({} or more hex digits)",
            MIN_KEY_BYTES * 2
        );
        ensure!(
            key.iter().any(|&b| b != key[0]),
            "the capture key is one repeated byte, which is a placeholder rather than a key"
        );
        Ok(Self { key_id, key })
    }

    /// Read a hex key file. The file must be a regular file that only its owner can read or write. Errors name the
    /// file, never its content.
    pub fn load(path: &Path, key_id: String) -> Result<Self> {
        let shown = path.display();
        let mut file =
            std::fs::File::open(path).with_context(|| format!("opening capture key {shown}"))?;
        let meta = file
            .metadata()
            .with_context(|| format!("reading capture key {shown}"))?;
        ensure!(meta.is_file(), "capture key {shown} is not a regular file");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = meta.permissions().mode() & 0o777;
            ensure!(
                mode & 0o077 == 0,
                "capture key {shown} has permissions {mode:04o}; it must be readable and writable by its owner \
                 only (chmod 600)"
            );
        }
        chimera_event::fs_perm::check_private_file(path)
            .with_context(|| format!("capture key {shown} is not private to this account"))?;
        let mut text = Zeroizing::new(Vec::new());
        Read::by_ref(&mut file)
            .take(MAX_KEY_FILE_BYTES + 1)
            .read_to_end(&mut text)
            .with_context(|| format!("reading capture key {shown}"))?;
        ensure!(
            text.len() as u64 <= MAX_KEY_FILE_BYTES,
            "capture key {shown} is too large"
        );
        let hex = text.trim_ascii();
        ensure!(
            hex.len() % 2 == 0 && hex.iter().all(u8::is_ascii_hexdigit),
            "capture key {shown} must hold the key as hexadecimal text"
        );
        let mut key = Zeroizing::new(Vec::with_capacity(hex.len() / 2));
        for i in (0..hex.len()).step_by(2) {
            key.push((hex_val(hex[i]) << 4) | hex_val(hex[i + 1]));
        }
        Self::new(key_id, key).with_context(|| format!("capture key {shown} is refused"))
    }

    pub fn key_id(&self) -> &str {
        &self.key_id
    }

    fn hmac_hex(&self, data: &[u8]) -> String {
        let mut mac = match HmacSha256::new_from_slice(&self.key) {
            Ok(mac) => mac,
            Err(_) => unreachable!("HMAC-SHA256 accepts any key length"),
        };
        mac.update(data);
        lower_hex(&mac.finalize().into_bytes())
    }
}

fn hex_val(b: u8) -> u8 {
    match b {
        b'0'..=b'9' => b - b'0',
        b'a'..=b'f' => b - b'a' + 10,
        _ => b - b'A' + 10,
    }
}

pub(crate) fn lower_hex(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(char::from(DIGITS[usize::from(b >> 4)]));
        out.push(char::from(DIGITS[usize::from(b & 0x0f)]));
    }
    out
}

/// How the bridge records passwords. There is no cleartext variant.
#[derive(Debug)]
pub enum PasswordPolicy {
    /// HMAC-SHA256 plus length with the key's `key_id` (ADR 0007 default).
    Hmac(CaptureKey),
    /// Length only.
    LengthOnly,
}

impl PasswordPolicy {
    /// Record `password` (the bytes as received). The caller drops and zeroizes the cleartext afterwards.
    pub fn capture(&self, password: &[u8]) -> PasswordCapture {
        let length = password.len() as u64;
        match self {
            Self::Hmac(key) => PasswordCapture {
                mode: PasswordMode::HmacSha256,
                length,
                value: None,
                hmac_sha256: Some(key.hmac_hex(password)),
                key_id: Some(key.key_id.clone()),
                sha256: None,
            },
            Self::LengthOnly => PasswordCapture {
                mode: PasswordMode::LengthOnly,
                length,
                value: None,
                hmac_sha256: None,
                key_id: None,
                sha256: None,
            },
        }
    }
}

/// Attacker-supplied text (already UTF-8, from a JSON string), cut to `max` bytes at a character boundary.
pub fn text(value: &str, max: usize) -> CapturedText {
    if value.len() <= max {
        return CapturedText {
            text: value.to_owned(),
            raw_b64: None,
            truncated: false,
        };
    }
    let mut end = max;
    while !value.is_char_boundary(end) {
        end -= 1;
    }
    CapturedText {
        text: value[..end].to_owned(),
        raw_b64: None,
        truncated: true,
    }
}
