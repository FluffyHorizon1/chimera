//! Per-node identity and signing key (#220, ADR 0008, ADR 0002).
//!
//! **Identity.** `<state_dir>/sensor-id` holds one random version 4 UUID, read with the shared rules in
//! [`chimera_event::identity`]. It is generated once per node, never derived from a hostname or address, and never
//! replaced automatically: a corrupt or unsafe file stops the bridge.
//!
//! **Signing key.** `<state_dir>/signing-key`, in the same format as the sensor's key file:
//!
//! ```text
//! chimera.signing-key/1
//! sensor_id=<the node's sensor_id>
//! ed25519_seed=<64 lowercase hex digits>
//! ```
//!
//! The `sensor_id` line binds the key to this node, so a key file copied from another node is refused. On Unix the
//! state directory is created `0700` and a key file any group or other user can read or write is refused; on Windows
//! the directory and file are restricted to the running account (see [`chimera_event::fs_perm`]).
//!
//! **Creation is atomic and never clobbers:** each file is written to a temporary name, flushed and linked into place
//! under its final name, which fails if the name already exists. The seed is held in zeroizing buffers and is never
//! logged or printed; error messages name the file, never its content.

use std::fs::File;
use std::io::{ErrorKind, Read, Write};
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail, ensure};
use chimera_event::Event;
use chimera_event::identity::{self, IdentityError};
use chimera_event::signing::{SigningKey, VerifyingKey, encode_public_key, key_id_for, sign_value};
use serde_json::{Value, json};
use uuid::{Builder, Uuid};
use zeroize::Zeroizing;

/// File name of the node's signing key inside the state directory.
pub const SIGNING_KEY_FILE: &str = "signing-key";
/// First line of a key file.
const HEADER: &str = "chimera.signing-key/1";
/// Largest key file read.
const MAX_KEY_FILE_BYTES: u64 = 256;
/// `format` member of the enrolment record.
pub const ENROLMENT_FORMAT: &str = "bumble-bee.enrolment/1";

/// Path of the signing key file in `state_dir`.
pub fn key_path(state_dir: &Path) -> PathBuf {
    state_dir.join(SIGNING_KEY_FILE)
}

/// The node's identity and signing key.
pub struct NodeSigner {
    key: SigningKey,
    key_id: String,
    sensor_id: Uuid,
}

impl std::fmt::Debug for NodeSigner {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NodeSigner")
            .field("key_id", &self.key_id)
            .field("sensor_id", &self.sensor_id)
            .field("key", &"<redacted>")
            .finish()
    }
}

impl NodeSigner {
    fn from_seed(seed: &[u8; 32], sensor_id: Uuid) -> Self {
        let key = SigningKey::from_bytes(seed);
        let key_id = key_id_for(&key.verifying_key());
        Self {
            key,
            key_id,
            sensor_id,
        }
    }

    pub fn key_id(&self) -> &str {
        &self.key_id
    }

    pub fn sensor_id(&self) -> Uuid {
        self.sensor_id
    }

    pub fn verifying_key(&self) -> VerifyingKey {
        self.key.verifying_key()
    }

    /// Sign `event` and serialise it as one JSON Lines record (without the newline). An event that names another
    /// `sensor_id` is refused and never written unsigned.
    pub fn sign_line(&self, event: &Event) -> Result<Vec<u8>> {
        ensure!(
            Uuid::try_parse(&event.sensor.sensor_id).is_ok_and(|id| id == self.sensor_id),
            "event names a different sensor_id than the node's signing key is bound to"
        );
        let mut value = serde_json::to_value(event).context("serialising event")?;
        sign_value(&mut value, &self.key, &self.key_id)?;
        serde_json::to_vec(&value).context("serialising signed event")
    }

    /// The enrolment record the internal collector needs for this node: one JSON object with public data only.
    pub fn enrolment(&self, tenant: &str) -> Value {
        json!({
            "format": ENROLMENT_FORMAT,
            "tenant": tenant,
            "sensor_id": self.sensor_id.hyphenated().to_string(),
            "alg": chimera_event::SIG_ALG_ED25519,
            "key_id": self.key_id,
            "public_key": encode_public_key(&self.verifying_key()),
            "software": concat!("bumble-bee-bridge ", env!("CARGO_PKG_VERSION")),
        })
    }
}

/// The node's identity and key, and whether this call created them.
#[derive(Debug)]
pub struct Loaded {
    pub signer: NodeSigner,
    /// `true` when this call generated the identity or the key: the node must be (re-)enrolled at the collector.
    pub created: bool,
}

/// Load the node's identity and signing key, creating them on first run. Creates `state_dir` (owner-only) if needed.
/// Never replaces an existing file: a corrupt, unsafe or mismatched file is an error.
pub fn load_or_create(state_dir: &Path) -> Result<Loaded> {
    prepare_dir(state_dir)?;
    let (sensor_id, id_created) = load_or_create_sensor_id(state_dir)?;
    if let Some(signer) = load_key(state_dir, sensor_id)? {
        return Ok(Loaded {
            signer,
            created: id_created,
        });
    }
    let mut seed = Zeroizing::new([0u8; 32]);
    random(&mut seed[..])?;
    let mut text = Zeroizing::new(String::new());
    text.push_str(HEADER);
    text.push_str("\nsensor_id=");
    text.push_str(&sensor_id.hyphenated().to_string());
    text.push_str("\ned25519_seed=");
    for b in seed.iter() {
        text.push_str(&format!("{b:02x}"));
    }
    text.push('\n');
    if publish(state_dir, SIGNING_KEY_FILE, text.as_bytes())? {
        return Ok(Loaded {
            signer: NodeSigner::from_seed(&seed, sensor_id),
            created: true,
        });
    }
    // Another process created the key first: use it.
    let signer = load_key(state_dir, sensor_id)?.with_context(|| {
        format!(
            "signing key {} vanished while it was being created",
            key_path(state_dir).display()
        )
    })?;
    Ok(Loaded {
        signer,
        created: id_created,
    })
}

/// Load the existing identity and key without creating anything. `Ok(None)` if either does not exist yet.
pub fn load(state_dir: &Path) -> Result<Option<NodeSigner>> {
    let Some(sensor_id) = identity::load(state_dir).map_err(identity_error)? else {
        return Ok(None);
    };
    load_key(state_dir, sensor_id)
}

fn load_or_create_sensor_id(state_dir: &Path) -> Result<(Uuid, bool)> {
    if let Some(id) = identity::load(state_dir).map_err(identity_error)? {
        return Ok((id, false));
    }
    let mut bytes = [0u8; 16];
    random(&mut bytes)?;
    let id = Builder::from_random_bytes(bytes).into_uuid();
    let line = format!("{}\n", id.hyphenated());
    if publish(state_dir, identity::SENSOR_ID_FILE, line.as_bytes())? {
        return Ok((id, true));
    }
    let id = identity::load(state_dir)
        .map_err(identity_error)?
        .context("the node identity file vanished while it was being created")?;
    Ok((id, false))
}

fn identity_error(e: IdentityError) -> anyhow::Error {
    match e {
        IdentityError::Corrupt(..) => anyhow::Error::new(e).context(
            "the node identity is corrupt; the bridge will not replace it. Restore it, or delete it on purpose and \
             enrol the node again",
        ),
        other => anyhow::Error::new(other),
    }
}

fn random(buf: &mut [u8]) -> Result<()> {
    if let Err(e) = getrandom::fill(buf) {
        bail!("the operating system's random number generator failed: {e}");
    }
    Ok(())
}

/// Create `dir` if needed (owner-only) and check that other users cannot write it.
fn prepare_dir(dir: &Path) -> Result<()> {
    let mut builder = std::fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    builder
        .create(dir)
        .with_context(|| format!("creating state directory {}", dir.display()))?;
    let meta = std::fs::metadata(dir)
        .with_context(|| format!("reading state directory {}", dir.display()))?;
    ensure!(meta.is_dir(), "{} is not a directory", dir.display());
    identity::check_not_writable_by_others(dir, &meta).map_err(anyhow::Error::new)?;
    chimera_event::fs_perm::restrict_dir(dir)
        .with_context(|| format!("restricting state directory {}", dir.display()))?;
    Ok(())
}

/// Write `content` to `dir/name` atomically without replacing an existing file. `Ok(false)` if the name exists.
fn publish(dir: &Path, name: &str, content: &[u8]) -> Result<bool> {
    let mut suffix = [0u8; 8];
    random(&mut suffix)?;
    let tmp = dir.join(format!(
        ".{name}.tmp-{}",
        suffix
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>()
    ));
    let final_path = dir.join(name);
    let result = (|| -> Result<bool> {
        let mut options = std::fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let mut file = options
            .open(&tmp)
            .with_context(|| format!("creating {}", tmp.display()))?;
        chimera_event::fs_perm::restrict_file(&tmp)
            .with_context(|| format!("restricting {}", tmp.display()))?;
        file.write_all(content)
            .and_then(|()| file.sync_all())
            .with_context(|| format!("writing {}", tmp.display()))?;
        drop(file);
        match std::fs::hard_link(&tmp, &final_path) {
            Ok(()) => Ok(true),
            Err(e) if e.kind() == ErrorKind::AlreadyExists => Ok(false),
            Err(e) => Err(e).with_context(|| format!("creating {}", final_path.display())),
        }
    })();
    let _ = std::fs::remove_file(&tmp);
    result
}

/// Read and check the key file. `Ok(None)` if it does not exist.
fn load_key(state_dir: &Path, sensor_id: Uuid) -> Result<Option<NodeSigner>> {
    let path = key_path(state_dir);
    let shown = path.display();
    if std::fs::metadata(&path).is_ok_and(|m| !m.is_file()) {
        bail!("signing key {shown} is not a regular file");
    }
    let mut file = match File::open(&path) {
        Ok(f) => f,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e).with_context(|| format!("opening signing key {shown}")),
    };
    let meta = file
        .metadata()
        .with_context(|| format!("reading signing key {shown}"))?;
    ensure!(meta.is_file(), "signing key {shown} is not a regular file");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = meta.permissions().mode() & 0o777;
        ensure!(
            mode & 0o077 == 0,
            "signing key {shown} has permissions {mode:04o}; it must be readable and writable by its owner only \
             (chmod 600)"
        );
    }
    chimera_event::fs_perm::check_private_file(&path)
        .with_context(|| format!("signing key {shown} is not private to this account"))?;
    let mut text = Zeroizing::new(Vec::new());
    Read::by_ref(&mut file)
        .take(MAX_KEY_FILE_BYTES + 1)
        .read_to_end(&mut text)
        .with_context(|| format!("reading signing key {shown}"))?;
    ensure!(
        text.len() as u64 <= MAX_KEY_FILE_BYTES,
        "signing key {shown} is corrupt: the file is too large"
    );
    let seed = parse_key(&text, sensor_id)
        .map_err(|why| anyhow::anyhow!("signing key {shown} is refused: {why}"))?;
    Ok(Some(NodeSigner::from_seed(&seed, sensor_id)))
}

/// Parse a key file and check its binding to `sensor_id`. The reason names no key material.
fn parse_key(text: &[u8], sensor_id: Uuid) -> Result<Zeroizing<[u8; 32]>, &'static str> {
    let text = std::str::from_utf8(text).map_err(|_| "the file is not UTF-8 text")?;
    let mut lines = text.lines();
    if lines.next() != Some(HEADER) {
        return Err("the first line is not the key file header");
    }
    let id = lines
        .next()
        .and_then(|l| l.strip_prefix("sensor_id="))
        .ok_or("the sensor_id line is missing")?;
    if Uuid::try_parse(id).ok() != Some(sensor_id) || id != sensor_id.hyphenated().to_string() {
        return Err(
            "it is bound to a different sensor_id (copied from another node, or the identity was reset)",
        );
    }
    let hex = lines
        .next()
        .and_then(|l| l.strip_prefix("ed25519_seed="))
        .ok_or("the ed25519_seed line is missing")?;
    if lines.any(|l| !l.is_empty()) {
        return Err("the file has unexpected extra lines");
    }
    if hex.len() != 64
        || !hex
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err("the seed is not 64 lowercase hex digits");
    }
    let mut seed = Zeroizing::new([0u8; 32]);
    for (i, out) in seed.iter_mut().enumerate() {
        *out = u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16).map_err(|_| "the seed is not hex")?;
    }
    Ok(seed)
}
