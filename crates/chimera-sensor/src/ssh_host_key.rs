//! The SSH decoy's host key (#22 phase 2): an Ed25519 key created on the first run with `[ssh]` configured, kept in
//! the sensor's state directory (`ssh-host-key`, owner-only) so that returning clients see the same host. It is never
//! written to events or logs. Loaded at start-up, before the Landlock confinement (#111).
//!
//! Format (text): `chimera-ssh-host-key/1`, then `ed25519_seed=<64 lowercase hex>`, one per line.

use std::io::{ErrorKind, Read};
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail, ensure};
use russh::keys::PrivateKey;
use russh::keys::ssh_key::private::Ed25519Keypair;
use zeroize::Zeroizing;

use crate::identity;

/// File name in the state directory.
pub const HOST_KEY_FILE: &str = "ssh-host-key";
const HEADER: &str = "chimera-ssh-host-key/1";
const MAX_FILE_BYTES: u64 = 256;

/// The host key path for a state directory.
pub fn path(state_dir: &Path) -> PathBuf {
    state_dir.join(HOST_KEY_FILE)
}

/// A host key that lives only in memory (for tests and for a decoy built without a key file).
pub fn ephemeral() -> Result<PrivateKey> {
    let mut seed = Zeroizing::new([0u8; 32]);
    if let Err(e) = getrandom::fill(seed.as_mut()) {
        bail!("the operating system's random number generator failed: {e}");
    }
    Ok(PrivateKey::from(Ed25519Keypair::from_seed(&seed)))
}

/// Load the host key, creating it on first use. Returns the key and whether it was created. A corrupt or unsafe file
/// stops the sensor; it is never replaced silently.
pub fn load_or_create(state_dir: &Path) -> Result<(PrivateKey, bool)> {
    identity::prepare_dir(state_dir)?;
    let file = path(state_dir);
    if let Some(key) = read(&file)? {
        return Ok((key, false));
    }
    let mut seed = Zeroizing::new([0u8; 32]);
    if let Err(e) = getrandom::fill(seed.as_mut()) {
        bail!("the operating system's random number generator failed: {e}");
    }
    let mut text = Zeroizing::new(String::with_capacity(128));
    text.push_str(HEADER);
    text.push_str("\ned25519_seed=");
    for b in seed.iter() {
        text.push_str(&format!("{b:02x}"));
    }
    text.push('\n');
    // Owner-only from the moment it exists (mode 0600 on Unix; on Windows a private, protected list set before the
    // key is written), never replacing an existing file.
    match chimera_event::fs_perm::create_private_file(&file, text.as_bytes()) {
        Ok(()) => identity::sync_dir(state_dir)?,
        // Created concurrently: use that one.
        Err(e) if e.kind() == ErrorKind::AlreadyExists => {}
        Err(e) => {
            return Err(e).with_context(|| format!("creating the SSH host key {}", file.display()));
        }
    }
    let key = read(&file)?.with_context(|| {
        format!(
            "the SSH host key {} vanished while it was being created",
            file.display()
        )
    })?;
    Ok((key, true))
}

fn read(file: &Path) -> Result<Option<PrivateKey>> {
    let shown = file.display();
    let mut f = match std::fs::File::open(file) {
        Ok(f) => f,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e).with_context(|| format!("opening the SSH host key {shown}")),
    };
    let meta = f
        .metadata()
        .with_context(|| format!("reading metadata of the SSH host key {shown}"))?;
    ensure!(
        meta.is_file(),
        "the SSH host key {shown} is not a regular file"
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = meta.permissions().mode() & 0o777;
        ensure!(
            mode & 0o077 == 0,
            "the SSH host key {shown} has permissions {mode:04o}; it must be accessible by its owner only: run \
             `chmod 600 {shown}`"
        );
    }
    // Windows: the access control list must grant nobody but this account, SYSTEM and Administrators (inherited
    // entries included), as for the other private keys. A no-op elsewhere.
    chimera_event::fs_perm::check_private_file(file).map_err(|e| {
        anyhow::anyhow!("the SSH host key {shown} is accessible to other accounts: {e}")
    })?;
    let mut text = Zeroizing::new(Vec::new());
    Read::by_ref(&mut f)
        .take(MAX_FILE_BYTES + 1)
        .read_to_end(&mut text)
        .with_context(|| format!("reading the SSH host key {shown}"))?;
    let seed = parse(&text).with_context(|| {
        format!(
            "the SSH host key {shown} is corrupt; the sensor will not replace it. Restore it from a backup, or delete \
             it to create a new one (clients will see a changed host key)"
        )
    })?;
    Ok(Some(PrivateKey::from(Ed25519Keypair::from_seed(&seed))))
}

/// Parse the file. Errors describe the problem, never the content.
fn parse(text: &[u8]) -> Result<Zeroizing<[u8; 32]>> {
    ensure!(text.len() as u64 <= MAX_FILE_BYTES, "the file is too large");
    let text = std::str::from_utf8(text)
        .ok()
        .context("the file is not text")?;
    let mut lines = text.lines();
    ensure!(lines.next() == Some(HEADER), "unknown header");
    let hex = lines
        .next()
        .and_then(|l| l.strip_prefix("ed25519_seed="))
        .context("no ed25519_seed line")?;
    ensure!(
        lines.all(|l| l.is_empty()),
        "unexpected content after the seed"
    );
    ensure!(
        hex.len() == 64 && hex.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')),
        "the seed is not 64 lowercase hex characters"
    );
    let mut seed = Zeroizing::new([0u8; 32]);
    for (i, out) in seed.iter_mut().enumerate() {
        *out = u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).context("bad hex")?;
    }
    Ok(seed)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn created_once_then_reused_and_corruption_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let state = dir.path().join("state");
        let (a, created) = load_or_create(&state).unwrap();
        assert!(created);
        let (b, created) = load_or_create(&state).unwrap();
        assert!(!created);
        assert_eq!(a.public_key(), b.public_key());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(path(&state))
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o600);
            std::fs::set_permissions(path(&state), std::fs::Permissions::from_mode(0o644)).unwrap();
            assert!(load_or_create(&state).is_err());
            std::fs::set_permissions(path(&state), std::fs::Permissions::from_mode(0o600)).unwrap();
        }
        std::fs::write(path(&state), "chimera-ssh-host-key/1\ned25519_seed=zz\n").unwrap();
        let err = format!("{:#}", load_or_create(&state).unwrap_err());
        assert!(err.contains("corrupt"), "{err}");
        assert!(!err.contains("zz"));
    }

    #[test]
    fn ephemeral_keys_differ() {
        assert_ne!(
            ephemeral().unwrap().public_key(),
            ephemeral().unwrap().public_key()
        );
    }
}
