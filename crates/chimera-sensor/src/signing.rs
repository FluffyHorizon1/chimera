//! The sensor's per-event signing key (#57): generation, storage, rotation and signing.
//!
//! **Model (owner decision).** Every event the sensor writes carries `sig`: an Ed25519 signature by this sensor's own
//! key over the event's RFC 8785 canonical form ([`chimera_event::signing`], `docs/EVENT_SCHEMA.md`). The SIEM
//! verifies it against the public key enrolled for the event's `sensor_id` and `tenant` before production ingest.
//!
//! **Key identifier.** `key_id` is derived from the public key ([`chimera_event::signing::key_id_for`]):
//! `ed25519:<32 hex digits>`. A rotated key therefore always has a different `key_id`.
//!
//! **File.** `<state_dir>/signing-key`, three lines:
//!
//! ```text
//! chimera.signing-key/1
//! sensor_id=<the sensor's sensor_id>
//! ed25519_seed=<64 lowercase hex digits>
//! ```
//!
//! The `sensor_id` line binds the key to the persisted identity ([`crate::identity`]): a key file whose `sensor_id`
//! is not this sensor's is refused, so a key copied from another sensor, or left over after the identity was reset,
//! is never used. The file is created owner-only (`0600`, in the `0700` state directory) and, on Unix, a key file any
//! group or other user can read or write is refused, as OpenSSH does for private keys. On Windows restrict the state
//! directory's ACL to the service account.
//!
//! **Creation is atomic and never clobbers**, as for the identity: the key is written to a temporary file, flushed,
//! and linked into place under its final name, which fails if the name exists. **Fail closed:** a corrupt, unsafe or
//! mismatched key file stops the sensor; it is never replaced by a new key automatically.
//!
//! **Rotation** is two-step so that the old and new keys overlap at the SIEM ([`rotate`], [`activate`]):
//! `signing-key rotate` creates `signing-key.next` and prints its enrolment record while the sensor keeps signing with
//! the current key; once the SIEM has enrolled it, `signing-key activate` replaces `signing-key` with it (an atomic
//! rename) and the sensor uses it from its next start. Events already in the spool keep the old `key_id`, so the SIEM
//! keeps the old key for verification until the backlog has shipped (see `docs/EVENT_SCHEMA.md`).
//!
//! **Handling.** The seed is read and written through zeroizing buffers and lives only inside [`EventSigner`]
//! (zeroized on drop by `ed25519-dalek`, redacted in `Debug`). It is never logged, printed or written to events;
//! error messages name the file, never its content.

use std::fs::File;
use std::io::{ErrorKind, Read, Write};
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail, ensure};
use chimera_event::Event;
use chimera_event::signing::{SigningKey, VerifyingKey, encode_public_key, key_id_for, sign_value};
use serde_json::{Value, json};
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::identity;

/// File name of the active signing key inside the state directory.
pub const SIGNING_KEY_FILE: &str = "signing-key";
/// File name of a key created by [`rotate`] and not yet activated.
pub const PENDING_KEY_FILE: &str = "signing-key.next";

/// First line of a key file.
const HEADER: &str = "chimera.signing-key/1";
/// Largest key file read.
const MAX_FILE_BYTES: u64 = 256;

/// Path of the active key file in `state_dir`.
pub fn key_path(state_dir: &Path) -> PathBuf {
    state_dir.join(SIGNING_KEY_FILE)
}

/// Path of the pending (rotated, not yet active) key file in `state_dir`.
pub fn pending_key_path(state_dir: &Path) -> PathBuf {
    state_dir.join(PENDING_KEY_FILE)
}

/// This sensor's signing key, bound to its `sensor_id`.
pub struct EventSigner {
    key: SigningKey,
    key_id: String,
    sensor_id: Uuid,
}

impl std::fmt::Debug for EventSigner {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EventSigner")
            .field("key_id", &self.key_id)
            .field("sensor_id", &self.sensor_id)
            .field("key", &"<redacted>")
            .finish()
    }
}

impl EventSigner {
    fn from_seed(seed: &[u8; 32], sensor_id: Uuid) -> Self {
        let key = SigningKey::from_bytes(seed);
        let key_id = key_id_for(&key.verifying_key());
        Self {
            key,
            key_id,
            sensor_id,
        }
    }

    /// The `sig.key_id` this signer writes.
    pub fn key_id(&self) -> &str {
        &self.key_id
    }

    /// The `sensor_id` the key is bound to.
    pub fn sensor_id(&self) -> Uuid {
        self.sensor_id
    }

    /// The public key, for enrolment and verification.
    pub fn verifying_key(&self) -> VerifyingKey {
        self.key.verifying_key()
    }

    /// Sign `event` and serialise it as one JSON Lines record (without the newline).
    ///
    /// The bytes returned are exactly what was signed (up to canonicalisation): the event is converted to a JSON
    /// value once, signed, and that same value is serialised. An event that cannot be canonicalised, or that names a
    /// different `sensor_id` than the one this key is bound to, is an error and is never written unsigned.
    pub fn sign_line(&self, event: &Event) -> Result<Vec<u8>> {
        ensure!(
            Uuid::try_parse(&event.sensor.sensor_id).is_ok_and(|id| id == self.sensor_id),
            "event names a different sensor_id than the signing key is bound to"
        );
        let mut value = serde_json::to_value(event).context("serialising event")?;
        sign_value(&mut value, &self.key, &self.key_id)?;
        serde_json::to_vec(&value).context("serialising signed event")
    }

    /// The enrolment record the SIEM needs for this key: one JSON object.
    pub fn enrolment(&self, tenant: &str, status: &str) -> Value {
        json!({
            "sensor_id": self.sensor_id.hyphenated().to_string(),
            "device_id": chimera_event::identity::siem_device_id(&self.sensor_id),
            "tenant": tenant,
            "alg": chimera_event::SIG_ALG_ED25519,
            "key_id": self.key_id,
            "public_key": encode_public_key(&self.verifying_key()),
            "status": status,
        })
    }
}

/// The active key, and whether this call generated it.
#[derive(Debug)]
pub struct LoadedKey {
    pub signer: EventSigner,
    /// `true` on first run: the key must be enrolled in the SIEM before production events are ingested.
    pub created: bool,
}

/// Read the active key without creating anything. `Ok(None)` if there is none yet.
pub fn load(state_dir: &Path, sensor_id: Uuid) -> Result<Option<EventSigner>> {
    read_key_file(&key_path(state_dir), sensor_id)
}

/// Read the pending key (created by [`rotate`]) without creating anything. `Ok(None)` if there is none.
pub fn load_pending(state_dir: &Path, sensor_id: Uuid) -> Result<Option<EventSigner>> {
    read_key_file(&pending_key_path(state_dir), sensor_id)
}

/// Load the active key, generating and storing one on first run. Never replaces an existing key file.
pub fn load_or_create(state_dir: &Path, sensor_id: Uuid) -> Result<LoadedKey> {
    identity::prepare_dir(state_dir)?;
    let path = key_path(state_dir);
    if let Some(signer) = read_key_file(&path, sensor_id)? {
        return Ok(LoadedKey {
            signer,
            created: false,
        });
    }
    let created = create_key_file(state_dir, SIGNING_KEY_FILE, sensor_id)?;
    let signer = read_key_file(&path, sensor_id)?.with_context(|| {
        format!(
            "signing key file {} vanished while it was being created",
            path.display()
        )
    })?;
    Ok(LoadedKey { signer, created })
}

/// Step 1 of a rotation: create the pending key `signing-key.next` (or return the existing pending key). The active
/// key is untouched and stays in use until [`activate`]. Needs an active key.
pub fn rotate(state_dir: &Path, sensor_id: Uuid) -> Result<LoadedKey> {
    identity::prepare_dir(state_dir)?;
    ensure!(
        load(state_dir, sensor_id)?.is_some(),
        "there is no active signing key in {} to rotate; `chimera-sensor signing-key show` creates one",
        state_dir.display()
    );
    let path = pending_key_path(state_dir);
    if let Some(signer) = read_key_file(&path, sensor_id)? {
        return Ok(LoadedKey {
            signer,
            created: false,
        });
    }
    let created = create_key_file(state_dir, PENDING_KEY_FILE, sensor_id)?;
    let signer = read_key_file(&path, sensor_id)?.with_context(|| {
        format!(
            "signing key file {} vanished while it was being created",
            path.display()
        )
    })?;
    Ok(LoadedKey { signer, created })
}

/// Result of [`activate`].
#[derive(Debug)]
pub struct Activated {
    /// `key_id` of the key that was replaced: retire it at the SIEM once the spool backlog has shipped.
    pub retired_key_id: String,
    /// The key now active (from the sensor's next start).
    pub active: EventSigner,
}

/// Step 2 of a rotation: make the pending key the active one (atomic rename over `signing-key`). The old private key
/// is no longer stored. A running sensor keeps the old key until it restarts.
pub fn activate(state_dir: &Path, sensor_id: Uuid) -> Result<Activated> {
    identity::prepare_dir(state_dir)?;
    let old = load(state_dir, sensor_id)?
        .with_context(|| format!("there is no active signing key in {}", state_dir.display()))?;
    let Some(new) = load_pending(state_dir, sensor_id)? else {
        bail!(
            "there is no pending signing key ({}); run `chimera-sensor signing-key rotate` first",
            pending_key_path(state_dir).display()
        );
    };
    std::fs::rename(pending_key_path(state_dir), key_path(state_dir)).with_context(|| {
        format!(
            "replacing {} with {}",
            key_path(state_dir).display(),
            pending_key_path(state_dir).display()
        )
    })?;
    identity::sync_dir(state_dir)?;
    Ok(Activated {
        retired_key_id: old.key_id,
        active: new,
    })
}

/// Generate a key and publish it as `name` in `dir`. `Ok(false)` if the file already exists (left untouched).
fn create_key_file(dir: &Path, name: &str, sensor_id: Uuid) -> Result<bool> {
    let mut seed = Zeroizing::new([0u8; 32]);
    if let Err(e) = getrandom::fill(seed.as_mut()) {
        bail!("the operating system's random number generator failed: {e}");
    }
    let mut text = Zeroizing::new(String::with_capacity(MAX_FILE_BYTES as usize));
    text.push_str(HEADER);
    text.push_str("\nsensor_id=");
    text.push_str(&sensor_id.hyphenated().to_string());
    text.push_str("\ned25519_seed=");
    for b in seed.iter() {
        text.push(char::from(HEX[usize::from(b >> 4)]));
        text.push(char::from(HEX[usize::from(b & 0xf)]));
    }
    text.push('\n');

    let path = dir.join(name);
    let mut suffix = [0u8; 8];
    if let Err(e) = getrandom::fill(&mut suffix) {
        bail!("the operating system's random number generator failed: {e}");
    }
    let suffix: String = suffix.iter().map(|b| format!("{b:02x}")).collect();
    let tmp = dir.join(format!(".{name}.{}.{suffix}.tmp", std::process::id()));
    let result = write_tmp(&tmp, text.as_bytes()).and_then(|()| match std::fs::hard_link(&tmp, &path) {
        Ok(()) => Ok(true),
        Err(e) if e.kind() == ErrorKind::AlreadyExists => Ok(false),
        Err(e) => Err(e).with_context(|| {
            format!(
                "creating signing key file {} (the state directory's file system must support hard links)",
                path.display()
            )
        }),
    });
    let _ = std::fs::remove_file(&tmp);
    let published = result?;
    if published {
        identity::sync_dir(dir)?;
    }
    Ok(published)
}

fn write_tmp(tmp: &Path, bytes: &[u8]) -> Result<()> {
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options
        .open(tmp)
        .with_context(|| format!("creating {}", tmp.display()))?;
    file.write_all(bytes)
        .and_then(|()| file.sync_all())
        .with_context(|| format!("writing {}", tmp.display()))
}

fn read_key_file(path: &Path, sensor_id: Uuid) -> Result<Option<EventSigner>> {
    let shown = path.display();
    if std::fs::metadata(path).is_ok_and(|m| !m.is_file()) {
        bail!("signing key file {shown} is not a regular file");
    }
    let mut file = match File::open(path) {
        Ok(f) => f,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e).with_context(|| format!("opening signing key file {shown}")),
    };
    let meta = file
        .metadata()
        .with_context(|| format!("reading metadata of signing key file {shown}"))?;
    ensure!(
        meta.is_file(),
        "signing key file {shown} is not a regular file"
    );
    check_permissions(path, &meta)?;
    let mut text = Zeroizing::new(Vec::with_capacity(MAX_FILE_BYTES as usize + 1));
    Read::by_ref(&mut file)
        .take(MAX_FILE_BYTES + 1)
        .read_to_end(&mut text)
        .with_context(|| format!("reading signing key file {shown}"))?;
    let (file_sensor_id, seed) = parse(&text).with_context(|| {
        format!(
            "signing key file {shown} is corrupt; the sensor will not replace it. Restore it from a backup, or, to \
             give this sensor a new key on purpose, delete it and enrol the new key in the SIEM"
        )
    })?;
    ensure!(
        file_sensor_id == sensor_id,
        "signing key file {shown} belongs to sensor_id {file_sensor_id}, not to this sensor ({sensor_id}); the key \
         is not used. Restore this sensor's own key, or delete the file and enrol the new key in the SIEM"
    );
    Ok(Some(EventSigner::from_seed(&seed, sensor_id)))
}

/// Parse the key file. Errors describe the problem, never the content.
fn parse(text: &[u8]) -> Result<(Uuid, Zeroizing<[u8; 32]>)> {
    ensure!(
        text.len() as u64 <= MAX_FILE_BYTES,
        "the file is larger than {MAX_FILE_BYTES} bytes"
    );
    let text = std::str::from_utf8(text)
        .ok()
        .context("the file is not UTF-8 text")?;
    let mut lines = text.lines();
    ensure!(
        lines.next() == Some(HEADER),
        "the first line must be {HEADER:?}"
    );
    let sensor = lines
        .next()
        .and_then(|l| l.strip_prefix("sensor_id="))
        .context("the second line must be sensor_id=<uuid>")?;
    let sensor_id = Uuid::try_parse(sensor)
        .ok()
        .filter(|u| u.hyphenated().to_string() == sensor)
        .context("sensor_id is not a lowercase hyphenated UUID")?;
    let hex = lines
        .next()
        .and_then(|l| l.strip_prefix("ed25519_seed="))
        .context("the third line must be ed25519_seed=<64 hex digits>")?;
    ensure!(lines.next().is_none(), "unexpected content after the seed");
    let hex = hex.as_bytes();
    ensure!(
        hex.len() == 64
            && hex
                .iter()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(b)),
        "the seed must be 64 lowercase hexadecimal digits"
    );
    let mut seed = Zeroizing::new([0u8; 32]);
    for (i, [hi, lo]) in hex.as_chunks::<2>().0.iter().enumerate() {
        seed[i] = nibble(*hi) << 4 | nibble(*lo);
    }
    ensure!(
        seed.iter().any(|&b| b != 0),
        "the seed is all zeros (a placeholder)"
    );
    Ok((sensor_id, seed))
}

fn nibble(b: u8) -> u8 {
    match b {
        b'0'..=b'9' => b - b'0',
        b'a'..=b'f' => b - b'a' + 10,
        _ => 0, // unreachable: checked by the caller
    }
}

#[cfg(unix)]
fn check_permissions(path: &Path, meta: &std::fs::Metadata) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    let mode = meta.permissions().mode() & 0o777;
    ensure!(
        mode & 0o077 == 0,
        "signing key file {} has permissions {mode:04o}, so other users can read or change it; it must be \
         accessible by its owner only: run `chmod 600 {}`",
        path.display(),
        path.display()
    );
    Ok(())
}

#[cfg(not(unix))]
fn check_permissions(_path: &Path, _meta: &std::fs::Metadata) -> Result<()> {
    // No POSIX mode bits; see the module documentation (restrict the ACL).
    Ok(())
}

const HEX: &[u8; 16] = b"0123456789abcdef";

#[cfg(test)]
mod tests {
    use super::*;
    use chimera_event::signing::{EnrolledKey, verify_record, verify_record_with_key};
    use chimera_event::{Endpoint, EventBody, SensorInfo, SessionStart, Transport};

    fn sensor_id() -> Uuid {
        Uuid::parse_str("3f6c2a1e-8b4d-4e7a-9c15-2d8e6f0a7b93").unwrap()
    }

    fn event(sensor_id: Uuid) -> Event {
        Event::new(
            "client-01".into(),
            SensorInfo {
                sensor_id: sensor_id.to_string(),
                display_name: Some("Lab sensor 1".into()),
                deployment_id: "scs-lab".into(),
                environment: chimera_event::Environment::Production,
                decoy: "telnet".into(),
                profile: "busybox".into(),
                software: "test".into(),
            },
            Uuid::now_v7(),
            0,
            Endpoint::from("203.0.113.9:4444".parse::<std::net::SocketAddr>().unwrap()),
            Endpoint::from("192.0.2.1:23".parse::<std::net::SocketAddr>().unwrap()),
            EventBody::SessionStart(SessionStart {
                transport: Transport::Tcp,
            }),
        )
    }

    fn enrolled(signer: &EventSigner) -> EnrolledKey {
        EnrolledKey {
            public_key: signer.verifying_key(),
            sensor_id: signer.sensor_id().to_string(),
            tenant: "client-01".into(),
        }
    }

    #[test]
    fn generated_on_first_run_stable_and_signs_verifiable_events() {
        let dir = tempfile::tempdir().unwrap();
        let state = dir.path().join("state");
        assert!(load(&state, sensor_id()).unwrap_or(None).is_none());
        let first = load_or_create(&state, sensor_id()).unwrap();
        assert!(first.created);
        assert!(first.signer.key_id().starts_with("ed25519:"));
        assert_eq!(first.signer.key_id().len(), 40);
        let again = load_or_create(&state, sensor_id()).unwrap();
        assert!(!again.created);
        assert_eq!(again.signer.key_id(), first.signer.key_id());
        assert_eq!(again.signer.verifying_key(), first.signer.verifying_key());

        let line = String::from_utf8(first.signer.sign_line(&event(sensor_id())).unwrap()).unwrap();
        let e = enrolled(&first.signer);
        let v =
            verify_record(&line, |id| (id == first.signer.key_id()).then(|| e.clone())).unwrap();
        assert_eq!(v.key_id, first.signer.key_id());
        // Only the key file is left; no temporary files.
        let names: Vec<_> = std::fs::read_dir(&state)
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .collect();
        assert_eq!(names, [SIGNING_KEY_FILE]);
    }

    #[test]
    fn different_sensors_get_different_keys() {
        let (a, b) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
        assert_ne!(
            load_or_create(a.path(), sensor_id())
                .unwrap()
                .signer
                .key_id(),
            load_or_create(b.path(), sensor_id())
                .unwrap()
                .signer
                .key_id()
        );
    }

    #[test]
    fn refuses_events_of_another_sensor() {
        let dir = tempfile::tempdir().unwrap();
        let key = load_or_create(dir.path(), sensor_id()).unwrap();
        let other = Uuid::parse_str("11111111-2222-4333-8444-555555555555").unwrap();
        assert!(key.signer.sign_line(&event(other)).is_err());
    }

    #[test]
    fn debug_and_errors_never_show_the_seed() {
        let dir = tempfile::tempdir().unwrap();
        let key = load_or_create(dir.path(), sensor_id()).unwrap();
        let text = std::fs::read_to_string(key_path(dir.path())).unwrap();
        let seed = text
            .lines()
            .nth(2)
            .unwrap()
            .strip_prefix("ed25519_seed=")
            .unwrap();
        assert_eq!(seed.len(), 64);
        let debug = format!("{:?} {:?}", key.signer, key);
        assert!(
            !debug.contains(seed) && !debug.contains(&seed[..16]),
            "{debug}"
        );
        assert!(debug.contains("redacted"));
        let enrolment = key.signer.enrolment("client-01", "active").to_string();
        assert!(!enrolment.contains(&seed[..16]), "{enrolment}");
        // A corrupt file's error never echoes its content.
        std::fs::write(
            key_path(dir.path()),
            text.replace("chimera.signing-key/1", "x"),
        )
        .unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(key_path(dir.path()), std::fs::Permissions::from_mode(0o600))
                .unwrap();
        }
        let msg = format!("{:#}", load(dir.path(), sensor_id()).unwrap_err());
        assert!(
            msg.contains("corrupt") && !msg.contains(&seed[..16]),
            "{msg}"
        );
    }

    #[test]
    fn corrupt_or_foreign_key_files_fail_closed_and_are_never_replaced() {
        let dir = tempfile::tempdir().unwrap();
        let good = {
            load_or_create(dir.path(), sensor_id()).unwrap();
            std::fs::read_to_string(key_path(dir.path())).unwrap()
        };
        let seed_line = good.lines().nth(2).unwrap().to_owned();
        let cases: Vec<(&str, String, &str)> = vec![
            ("empty", String::new(), "first line"),
            ("garbage", "hello\n".into(), "first line"),
            (
                "no seed",
                good.lines().take(2).collect::<Vec<_>>().join("\n"),
                "third line",
            ),
            (
                "short seed",
                good.replace(&seed_line, &seed_line[..60]),
                "64 lowercase",
            ),
            (
                "upper seed",
                good.replace(
                    &seed_line,
                    &seed_line
                        .to_uppercase()
                        .replace("ED25519_SEED", "ed25519_seed"),
                ),
                "64 lowercase",
            ),
            (
                "zero seed",
                good.replace(&seed_line, &format!("ed25519_seed={}", "0".repeat(64))),
                "placeholder",
            ),
            ("trailing", format!("{good}extra\n"), "unexpected"),
            (
                "bad uuid",
                good.replace(&sensor_id().to_string(), "not-a-uuid"),
                "UUID",
            ),
            (
                "other sensor",
                good.replace(
                    &sensor_id().to_string(),
                    "11111111-2222-4333-8444-555555555555",
                ),
                "belongs to sensor_id",
            ),
            ("huge", "a".repeat(1000), "larger"),
        ];
        for (name, content, expect) in cases {
            std::fs::write(key_path(dir.path()), &content).unwrap();
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                std::fs::set_permissions(
                    key_path(dir.path()),
                    std::fs::Permissions::from_mode(0o600),
                )
                .unwrap();
            }
            let msg = format!("{:#}", load_or_create(dir.path(), sensor_id()).unwrap_err());
            assert!(msg.contains(expect), "{name}: {msg}");
            assert_eq!(
                std::fs::read_to_string(key_path(dir.path())).unwrap(),
                content,
                "{name}"
            );
        }
        std::fs::remove_file(key_path(dir.path())).unwrap();
        std::fs::create_dir(key_path(dir.path())).unwrap();
        let msg = format!("{:#}", load_or_create(dir.path(), sensor_id()).unwrap_err());
        assert!(msg.contains("not a regular file"), "{msg}");
    }

    #[cfg(unix)]
    #[test]
    fn owner_only_and_refuses_key_files_others_can_access() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let state = dir.path().join("state");
        load_or_create(&state, sensor_id()).unwrap();
        let mode = |p: &Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode(&key_path(&state)), 0o600);
        assert_eq!(mode(&state), 0o700);
        for bad in [0o640, 0o604, 0o620, 0o644] {
            std::fs::set_permissions(key_path(&state), std::fs::Permissions::from_mode(bad))
                .unwrap();
            let msg = format!("{:#}", load_or_create(&state, sensor_id()).unwrap_err());
            assert!(msg.contains("chmod 600"), "{bad:o}: {msg}");
        }
        std::fs::set_permissions(key_path(&state), std::fs::Permissions::from_mode(0o400)).unwrap();
        load_or_create(&state, sensor_id()).unwrap();
    }

    #[test]
    fn concurrent_first_start_agrees_on_one_key() {
        let dir = tempfile::tempdir().unwrap();
        let barrier = std::sync::Barrier::new(8);
        let ids: Vec<(String, bool)> = std::thread::scope(|s| {
            let handles: Vec<_> = (0..8)
                .map(|_| {
                    s.spawn(|| {
                        barrier.wait();
                        let k = load_or_create(dir.path(), sensor_id()).unwrap();
                        (k.signer.key_id().to_owned(), k.created)
                    })
                })
                .collect();
            handles.into_iter().map(|h| h.join().unwrap()).collect()
        });
        assert!(ids.iter().all(|(id, _)| *id == ids[0].0));
        assert_eq!(ids.iter().filter(|(_, c)| *c).count(), 1);
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 1);
    }

    #[test]
    fn rotation_overlaps_then_activates_and_both_keys_verify_their_own_events() {
        let dir = tempfile::tempdir().unwrap();
        let state = dir.path();
        assert!(rotate(state, sensor_id()).is_err(), "nothing to rotate yet");
        assert!(activate(state, sensor_id()).is_err());
        let old = load_or_create(state, sensor_id()).unwrap().signer;
        assert!(activate(state, sensor_id()).is_err(), "no pending key");
        let before = String::from_utf8(old.sign_line(&event(sensor_id())).unwrap()).unwrap();

        // Step 1: a pending key, while the active one is unchanged.
        let pending = rotate(state, sensor_id()).unwrap();
        assert!(pending.created);
        assert_ne!(pending.signer.key_id(), old.key_id());
        let again = rotate(state, sensor_id()).unwrap();
        assert!(!again.created);
        assert_eq!(again.signer.key_id(), pending.signer.key_id());
        assert_eq!(
            load(state, sensor_id()).unwrap().unwrap().key_id(),
            old.key_id()
        );

        // Step 2: activate.
        let done = activate(state, sensor_id()).unwrap();
        assert_eq!(done.retired_key_id, old.key_id());
        assert_eq!(done.active.key_id(), pending.signer.key_id());
        let new = load_or_create(state, sensor_id()).unwrap();
        assert!(!new.created);
        assert_eq!(new.signer.key_id(), pending.signer.key_id());
        assert!(load_pending(state, sensor_id()).unwrap().is_none());
        let after = String::from_utf8(new.signer.sign_line(&event(sensor_id())).unwrap()).unwrap();

        // During the overlap the SIEM has both keys enrolled: each event verifies under its own key_id only.
        let registry = [enrolled(&old), enrolled(&new.signer)];
        let lookup = |id: &str| {
            registry
                .iter()
                .find(|k| chimera_event::signing::key_id_for(&k.public_key) == id)
                .cloned()
        };
        assert_eq!(verify_record(&before, lookup).unwrap().key_id, old.key_id());
        assert_eq!(
            verify_record(&after, lookup).unwrap().key_id,
            new.signer.key_id()
        );
        assert!(verify_record_with_key(&before, &new.signer.verifying_key()).is_err());
        assert!(verify_record_with_key(&after, &old.verifying_key()).is_err());
        // Once the old key is retired (removed from the registry) its events no longer verify.
        let retired = |id: &str| (id == new.signer.key_id()).then(|| enrolled(&new.signer));
        assert!(verify_record(&before, retired).is_err());
        assert!(verify_record(&after, retired).is_ok());
    }
}
