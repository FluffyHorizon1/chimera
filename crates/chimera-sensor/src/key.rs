//! The per-deployment credential-capture key (#24): loading it from a file and generating one.
//!
//! **Format.** The key file holds the key as hexadecimal text (at least 64 hex digits, i.e. 32 bytes; at most 2048),
//! optionally surrounded by whitespace such as a trailing newline. `chimera-sensor gen-key` writes 32 random bytes in
//! this form.
//!
//! **Checks.** The file must be a regular file. On Unix the sensor **refuses** a key file that any group or other user
//! can read or write (any of the `0o077` permission bits set), as OpenSSH does for private keys: fix it with
//! `chmod 600`. On Windows the sensor refuses a key file whose access control list grants access to any account other than
//! the running one, `SYSTEM` and `Administrators` (inherited entries included), and `gen-key` restricts the file it
//! creates the same way; to fix an existing file, disable inheritance and grant the service account only.
//!
//! **Handling.** The key is read into zeroizing buffers, kept only in [`CaptureKey`] (zeroized on drop, redacted in
//! `Debug`), and never logged or written to events; error messages name the file, never its content. There is no
//! environment-variable source on purpose: environment variables are inherited by child processes and readable from
//! process listings and crash reports. Container deployments mount the key as a secret file instead.

use std::fs::File;
use std::io::{Read, Write};
use std::path::Path;

use anyhow::{Context, Result, bail, ensure};
use zeroize::Zeroizing;

use crate::capture::{CaptureKey, MAX_KEY_BYTES};

/// Bytes `gen-key` generates.
pub const GENERATED_KEY_BYTES: usize = 32;

/// Largest key file read: the maximum key in hex plus room for surrounding whitespace.
const MAX_FILE_BYTES: u64 = (MAX_KEY_BYTES * 2 + 64) as u64;

/// Load and check the key file `path`, labelled `key_id`.
pub fn load_key_file(path: &Path, key_id: &str) -> Result<CaptureKey> {
    let shown = path.display();
    let mut file = File::open(path).with_context(|| {
        format!(
            "opening capture.key_file {shown} (create a key with `chimera-sensor gen-key --out {shown}`, or set \
             capture.password = \"none\")"
        )
    })?;
    // Check the opened file itself, so that the checks and the read see the same file.
    let meta = file
        .metadata()
        .with_context(|| format!("reading metadata of capture.key_file {shown}"))?;
    ensure!(
        meta.is_file(),
        "capture.key_file {shown} is not a regular file"
    );
    check_permissions(path, &meta)?;
    ensure!(
        meta.len() <= MAX_FILE_BYTES,
        "capture.key_file {shown} is larger than {MAX_FILE_BYTES} bytes; it must contain only the key in hex"
    );
    // Allocate once so the key text is never reallocated (and left behind unzeroized) while reading.
    let mut text = Zeroizing::new(Vec::with_capacity(MAX_FILE_BYTES as usize + 1));
    Read::by_ref(&mut file)
        .take(MAX_FILE_BYTES + 1)
        .read_to_end(&mut text)
        .with_context(|| format!("reading capture.key_file {shown}"))?;
    ensure!(
        text.len() as u64 <= MAX_FILE_BYTES,
        "capture.key_file {shown} is larger than {MAX_FILE_BYTES} bytes"
    );
    let key = decode_hex_key(&text).with_context(|| format!("in capture.key_file {shown}"))?;
    CaptureKey::new(key_id.to_owned(), key).with_context(|| format!("in capture.key_file {shown}"))
}

#[cfg(unix)]
fn check_permissions(path: &Path, meta: &std::fs::Metadata) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    let mode = meta.permissions().mode() & 0o777;
    ensure!(
        mode & 0o077 == 0,
        "capture.key_file {} has permissions {mode:04o}, so other users can read or change it; it must be \
         accessible by its owner only: run `chmod 600 {}`",
        path.display(),
        path.display()
    );
    Ok(())
}

#[cfg(not(unix))]
fn check_permissions(path: &Path, _meta: &std::fs::Metadata) -> Result<()> {
    // No POSIX mode bits. On Windows the access control list must grant nobody but the running account, SYSTEM and
    // Administrators (a no-op on other platforms).
    chimera_event::fs_perm::check_private_file(path).map_err(|e| {
        anyhow::anyhow!(
            "capture.key_file {} can be read or changed by other accounts: {e}",
            path.display()
        )
    })
}

/// Decode the key text. Errors describe the problem, never the content.
fn decode_hex_key(text: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    let hex = text.trim_ascii();
    ensure!(
        !hex.is_empty(),
        "the key file is empty (create a key with `chimera-sensor gen-key`)"
    );
    let all_hex = hex.iter().all(u8::is_ascii_hexdigit);
    ensure!(
        all_hex && hex.len().is_multiple_of(2),
        "the key file must contain only the key as an even number of hexadecimal digits, as written by \
         `chimera-sensor gen-key`"
    );
    let mut key = Zeroizing::new(Vec::with_capacity(hex.len() / 2));
    for [hi, lo] in hex.as_chunks::<2>().0 {
        key.push(nibble(*hi) << 4 | nibble(*lo));
    }
    Ok(key)
}

fn nibble(b: u8) -> u8 {
    match b {
        b'0'..=b'9' => b - b'0',
        b'a'..=b'f' => b - b'a' + 10,
        b'A'..=b'F' => b - b'A' + 10,
        _ => 0, // unreachable: checked by the caller
    }
}

/// Write a new random key to `path` (hex, trailing newline). The file is created exclusively (an existing file is
/// never overwritten) with mode `0600` on Unix. The key is not printed.
pub fn generate_key_file(path: &Path) -> Result<()> {
    let shown = path.display();
    let mut key = Zeroizing::new([0u8; GENERATED_KEY_BYTES]);
    if let Err(e) = getrandom::fill(key.as_mut()) {
        bail!("the operating system's random number generator failed: {e}");
    }
    let mut text = Zeroizing::new(String::with_capacity(GENERATED_KEY_BYTES * 2 + 1));
    for b in key.iter() {
        text.push(char::from(HEX[usize::from(b >> 4)]));
        text.push(char::from(HEX[usize::from(b & 0xf)]));
    }
    text.push('\n');

    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(path).with_context(|| {
        format!("creating {shown} (an existing key file is never overwritten; choose a new path to rotate)")
    })?;
    file.write_all(text.as_bytes())
        .and_then(|()| file.sync_all())
        .with_context(|| format!("writing {shown}"))?;
    // Windows: the counterpart of mode 0600, so the file is accepted by `load_key_file` (a no-op elsewhere).
    chimera_event::fs_perm::restrict_file(path)
        .with_context(|| format!("restricting access to {shown}"))?;
    Ok(())
}

const HEX: &[u8; 16] = b"0123456789abcdef";

#[cfg(test)]
mod tests {
    use super::*;

    const KEY_ID: &str = "test-only-k1";
    /// TEST-ONLY key (bytes 0x00..=0x1f). Never use it in a deployment.
    const TEST_ONLY_KEY_HEX: &str =
        "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f";

    fn write(dir: &Path, name: &str, content: &str) -> std::path::PathBuf {
        let path = dir.join(name);
        std::fs::write(&path, content).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        }
        path
    }

    #[test]
    fn loads_hex_key_with_surrounding_whitespace() {
        let dir = tempfile::tempdir().unwrap();
        let path = write(dir.path(), "k", &format!("  {TEST_ONLY_KEY_HEX}\n"));
        let key = load_key_file(&path, KEY_ID).unwrap();
        assert_eq!(key.key_id(), KEY_ID);
        // HMAC of "hunter2" under the TEST-ONLY key (docs/EVENT_SCHEMA.md).
        assert_eq!(
            key.hmac_hex(b"hunter2"),
            "8629d712da366318588317f3f98c728c71d4819f843d95db8803c019c561c1e7"
        );
        let upper = write(dir.path(), "u", &TEST_ONLY_KEY_HEX.to_uppercase());
        assert_eq!(
            load_key_file(&upper, KEY_ID).unwrap().hmac_hex(b"hunter2"),
            key.hmac_hex(b"hunter2")
        );
    }

    #[test]
    fn rejects_bad_key_files_without_echoing_content() {
        let dir = tempfile::tempdir().unwrap();
        let secretish = "zz-not-hex-but-maybe-a-secret-zz";
        for (name, content, expect) in [
            ("empty", "\n", "empty"),
            ("short", &TEST_ONLY_KEY_HEX[..62], "at least 32 bytes"),
            ("odd", &TEST_ONLY_KEY_HEX[..63], "hexadecimal"),
            ("nonhex", secretish, "hexadecimal"),
            ("zeros", &"0".repeat(64), "placeholder"),
            ("inner-space", "0001 0203", "hexadecimal"),
        ] {
            let path = write(dir.path(), name, content);
            let msg = format!("{:#}", load_key_file(&path, KEY_ID).unwrap_err());
            assert!(msg.contains(expect), "{name}: {msg}");
            assert!(!msg.contains(secretish), "{name}: content echoed: {msg}");
            assert!(!msg.contains(&TEST_ONLY_KEY_HEX[..16]), "{name}: {msg}");
        }
        let big = write(dir.path(), "big", &"ab".repeat(2000));
        assert!(format!("{:#}", load_key_file(&big, KEY_ID).unwrap_err()).contains("larger"));
        let missing = load_key_file(&dir.path().join("missing"), KEY_ID).unwrap_err();
        assert!(format!("{missing:#}").contains("opening capture.key_file"));
        assert!(format!("{missing:#}").contains("chimera-sensor gen-key"));
        assert!(load_key_file(dir.path(), KEY_ID).is_err(), "a directory");
    }

    #[cfg(unix)]
    #[test]
    fn refuses_key_files_readable_by_others() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let path = write(dir.path(), "k", TEST_ONLY_KEY_HEX);
        for mode in [0o644, 0o640, 0o604, 0o620, 0o602] {
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode)).unwrap();
            let msg = format!("{:#}", load_key_file(&path, KEY_ID).unwrap_err());
            assert!(msg.contains("chmod 600"), "{mode:o}: {msg}");
        }
        for mode in [0o600, 0o400] {
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode)).unwrap();
            load_key_file(&path, KEY_ID).unwrap();
        }
    }

    #[test]
    fn generated_keys_load_differ_and_are_never_overwritten() {
        let dir = tempfile::tempdir().unwrap();
        let (a, b) = (dir.path().join("a.key"), dir.path().join("b.key"));
        generate_key_file(&a).unwrap();
        generate_key_file(&b).unwrap();
        let text = std::fs::read_to_string(&a).unwrap();
        assert_eq!(text.len(), GENERATED_KEY_BYTES * 2 + 1);
        assert!(text.ends_with('\n'));
        let (ka, kb) = (
            load_key_file(&a, KEY_ID).unwrap(),
            load_key_file(&b, KEY_ID).unwrap(),
        );
        assert_ne!(ka.hmac_hex(b"x"), kb.hmac_hex(b"x"));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&a).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }
        let err = generate_key_file(&a).unwrap_err();
        assert!(format!("{err:#}").contains("never overwritten"), "{err:#}");
        assert_eq!(std::fs::read_to_string(&a).unwrap(), text);
    }
}
