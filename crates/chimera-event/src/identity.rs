//! The sensor's persisted identity file (#13), read-only, and the SIEM `device_id` derived from it (#74).
//!
//! `chimera-sensor` generates the identity (a random version 4 UUID) on first run and stores it in
//! `<state_dir>/sensor-id`; creating it is the sensor's job (`chimera_sensor::identity`). This module holds the
//! read-only side and the file format, so that the shipper validates the file with exactly the same rules without
//! depending on the sensor crate.
//!
//! **File.** One line: the UUID in canonical lowercase hyphenated form, optionally followed by `\n` or `\r\n`. A file
//! that does not hold exactly that is corrupt, and readers fail closed. On Unix a file or directory that other users
//! can write is refused.
//!
//! **SIEM `device_id`.** The SIEM agent protocol identifies a device by a positive 32-bit integer (in the frame and
//! heartbeat headers and in the `MSG_DECEPTION` batch header), not by a UUID. [`siem_device_id`] maps a `sensor_id` to
//! that form deterministically, so the sensor's identity alone determines the `device_id` it ships under.

use std::fmt;
use std::fs::File;
use std::io::{self, ErrorKind, Read};
use std::path::{Path, PathBuf};

use uuid::{Uuid, Variant};

/// File name of the persisted identity inside the sensor's state directory.
pub const SENSOR_ID_FILE: &str = "sensor-id";

/// Largest identity file read: a UUID (36 bytes) plus room for a line ending.
const MAX_FILE_BYTES: u64 = 64;

/// Path of the identity file in `state_dir`.
pub fn sensor_id_path(state_dir: &Path) -> PathBuf {
    state_dir.join(SENSOR_ID_FILE)
}

/// Why the identity file could not be used. Messages describe the problem; [`IdentityError::Corrupt`] never echoes
/// the content.
#[derive(Debug)]
pub enum IdentityError {
    /// The path exists but is not a regular file.
    NotRegularFile(PathBuf),
    /// Reading the file failed.
    Io(PathBuf, io::Error),
    /// The file exists but does not hold exactly one version 4 UUID (the reason).
    Corrupt(PathBuf, &'static str),
    /// Other users can write the file or its directory (Unix); the mode is given.
    WritableByOthers(PathBuf, u32),
}

impl fmt::Display for IdentityError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotRegularFile(p) => {
                write!(
                    f,
                    "sensor identity file {} is not a regular file",
                    p.display()
                )
            }
            Self::Io(p, e) => write!(f, "reading sensor identity file {}: {e}", p.display()),
            Self::Corrupt(p, why) => {
                write!(f, "sensor identity file {} is corrupt: {why}", p.display())
            }
            Self::WritableByOthers(p, mode) => write!(
                f,
                "{} has permissions {mode:04o}, so other users can change the sensor identity; it must be writable \
                 by its owner only: run `chmod go-w {}`",
                p.display(),
                p.display()
            ),
        }
    }
}

impl std::error::Error for IdentityError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(_, e) => Some(e),
            _ => None,
        }
    }
}

/// Read the stored identity without creating anything. `Ok(None)` if the file does not exist; an error if it exists
/// but is unreadable, unsafe or corrupt.
pub fn load(state_dir: &Path) -> Result<Option<Uuid>, IdentityError> {
    let path = sensor_id_path(state_dir);
    // Checked before opening too, because Windows refuses to open a directory as a file ("access denied").
    if std::fs::metadata(&path).is_ok_and(|m| !m.is_file()) {
        return Err(IdentityError::NotRegularFile(path));
    }
    let mut file = match File::open(&path) {
        Ok(f) => f,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(IdentityError::Io(path, e)),
    };
    let meta = match file.metadata() {
        Ok(m) => m,
        Err(e) => return Err(IdentityError::Io(path, e)),
    };
    if !meta.is_file() {
        return Err(IdentityError::NotRegularFile(path));
    }
    check_not_writable_by_others(&path, &meta)?;
    let mut text = Vec::new();
    if let Err(e) = Read::by_ref(&mut file)
        .take(MAX_FILE_BYTES + 1)
        .read_to_end(&mut text)
    {
        return Err(IdentityError::Io(path, e));
    }
    parse(&text)
        .map(Some)
        .map_err(|why| IdentityError::Corrupt(path, why))
}

/// Parse the file content: one canonical lowercase hyphenated version 4 UUID, optionally followed by a line ending.
pub fn parse(text: &[u8]) -> Result<Uuid, &'static str> {
    let line = text
        .strip_suffix(b"\n")
        .map(|l| l.strip_suffix(b"\r").unwrap_or(l))
        .unwrap_or(text);
    if line.is_empty() {
        return Err("the file is empty");
    }
    if !(line.len() == 36
        && line.iter().enumerate().all(|(i, b)| match i {
            8 | 13 | 18 | 23 => *b == b'-',
            _ => b.is_ascii_digit() || (b'a'..=b'f').contains(b),
        }))
    {
        return Err(
            "the file must contain only a UUID in lowercase hyphenated form (36 characters)",
        );
    }
    let id = Uuid::try_parse_ascii(line).map_err(|_| "the file does not contain a valid UUID")?;
    if id.get_version_num() != 4 || id.get_variant() != Variant::RFC4122 {
        return Err("the UUID is not a random (version 4) UUID");
    }
    Ok(id)
}

/// Check that other users cannot write `path` (a file or a directory). No-op where there are no POSIX mode bits
/// (restrict the ACL to the service account instead).
#[cfg(unix)]
pub fn check_not_writable_by_others(
    path: &Path,
    meta: &std::fs::Metadata,
) -> Result<(), IdentityError> {
    use std::os::unix::fs::PermissionsExt;
    let mode = meta.permissions().mode() & 0o777;
    if mode & 0o022 != 0 {
        return Err(IdentityError::WritableByOthers(path.to_owned(), mode));
    }
    Ok(())
}

/// Check that other users cannot write `path` (a file or a directory). No-op where there are no POSIX mode bits
/// (restrict the ACL to the service account instead).
#[cfg(not(unix))]
pub fn check_not_writable_by_others(
    _path: &Path,
    _meta: &std::fs::Metadata,
) -> Result<(), IdentityError> {
    Ok(())
}

/// Smallest derived SIEM `device_id` (`2^30`). The SIEM reserves `2^30..=2^31 - 1` for derived IDs (#75).
pub const SIEM_DEVICE_ID_MIN: i32 = 0x4000_0000;

/// Domain-separation prefix of the `device_id` derivation.
const DEVICE_ID_DOMAIN: &[u8] = b"chimera.device_id/1\0";

/// The SIEM `device_id` of the sensor `sensor_id`: a positive 32-bit integer in `1073741824..=2147483647`
/// (`2^30..2^31`).
///
/// It is the first 4 bytes (big-endian) of SHA-256(`"chimera.device_id/1\0"` || the 16 UUID bytes), shifted right by
/// two bits with bit 30 set. Deterministic and stable for the life of the identity. The range keeps derived values
/// clear of small hand-assigned agent IDs (such as `7001`). Two sensors can collide (30 bits), so the SIEM must refuse
/// to enrol a `device_id` that is already taken; the fix is then to give one sensor a new identity.
pub fn siem_device_id(sensor_id: &Uuid) -> i32 {
    use sha2::{Digest, Sha256};
    let mut h = Sha256::new();
    h.update(DEVICE_ID_DOMAIN);
    h.update(sensor_id.as_bytes());
    let d = h.finalize();
    let word = u32::from_be_bytes([d[0], d[1], d[2], d[3]]);
    // Fits in i32: at most 0x7fff_ffff.
    ((word >> 2) | 0x4000_0000) as i32
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn device_id_is_deterministic_positive_and_in_range() {
        let id = Uuid::parse_str("3f6c2a1e-8b4d-4e7a-9c15-2d8e6f0a7b93").unwrap();
        let d = siem_device_id(&id);
        // Published vector (docs/SHIPPING.md), computed independently of this code.
        assert_eq!(d, 1_988_090_721);
        assert!((SIEM_DEVICE_ID_MIN..=i32::MAX).contains(&d));
        let mut seen = std::collections::HashSet::new();
        for _ in 0..2000 {
            let mut bytes = [0u8; 16];
            bytes.iter_mut().for_each(|b| *b = fastrand::u8(..));
            let d = siem_device_id(&uuid::Builder::from_random_bytes(bytes).into_uuid());
            assert!((0x4000_0000..=i32::MAX).contains(&d));
            seen.insert(d);
        }
        assert!(seen.len() > 1990);
    }

    #[test]
    fn parse_accepts_only_one_lowercase_v4_uuid() {
        let id = "3f6c2a1e-8b4d-4e7a-9c15-2d8e6f0a7b93";
        for ok in [format!("{id}\n"), format!("{id}\r\n"), id.to_owned()] {
            assert_eq!(parse(ok.as_bytes()).unwrap().to_string(), id);
        }
        for bad in [
            "",
            "\n",
            "lab-sensor-01",
            "3F6C2A1E-8B4D-4E7A-9C15-2D8E6F0A7B93",
            "{3f6c2a1e-8b4d-4e7a-9c15-2d8e6f0a7b93}",
            "3f6c2a1e-8b4d-7e7a-9c15-2d8e6f0a7b93",
        ] {
            assert!(parse(bad.as_bytes()).is_err(), "{bad:?}");
        }
    }
}
