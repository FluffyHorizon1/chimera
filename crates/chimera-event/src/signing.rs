//! Signing and verifying `chimera.event/1` records (`sig`, #57). The `sig` format was agreed with the SIEM side in
//! #8; the `key_id` derivation below is this producer's convention, opaque to verifiers.
//!
//! The format is fixed in `docs/EVENT_SCHEMA.md` ("Signatures"): pure Ed25519 (RFC 8032) over the RFC 8785 (JCS)
//! canonical form of the event object with its top-level `sig` member removed ([`crate::canonical::signing_input`]),
//! encoded as unpadded base64url. The published test vectors (`schemas/test-vectors/chimera.event.v1.sig.json`)
//! verify with [`verify_record`].
//!
//! **Key identifiers.** A sensor's `key_id` is derived from its public key alone ([`key_id_for`]):
//! `ed25519:` followed by the first 16 bytes of SHA-256 of the 32-byte public key, in lowercase hex. It is
//! deterministic, so the SIEM can recompute it from the enrolled public key, and every new key (rotation) gets a new
//! `key_id`. It is a label for lookup only: trust comes from the SIEM's enrolment registry, which binds each
//! `key_id` to one public key, one `sensor_id` and one tenant ([`EnrolledKey`]).
//!
//! **Verification** ([`verify_record`]) follows the SIEM-side rules: parse the *received* text strictly (duplicate
//! member names and non-integer numbers are refused), look the key up by `key_id`, check the enrolment binding to
//! `sensor.sensor_id` and `tenant`, then verify with `verify_strict` over the signing input recomputed from the
//! received JSON. It never panics on any input, so it can be fed untrusted bytes directly.
//!
//! This module holds no key storage: the sensor keeps its key in its state directory (`chimera_sensor::signing`).

use std::fmt;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use ed25519_dalek::Signer as _;
pub use ed25519_dalek::{SigningKey, VerifyingKey};
use serde_json::Value;
use sha2::{Digest, Sha256};

use crate::canonical::{CanonicalError, parse_strict, signing_input};
use crate::{SIG_ALG_ED25519, SIG_VALUE_LEN, Signature, SignatureAlg};

/// Prefix of every `key_id` derived by [`key_id_for`].
pub const KEY_ID_PREFIX: &str = "ed25519:";

/// Bytes of the SHA-256 fingerprint of the public key kept in a derived `key_id` (128 bits, shown as 32 hex digits).
pub const KEY_ID_FINGERPRINT_BYTES: usize = 16;

/// Longest `key_id` the schema allows.
pub const KEY_ID_MAX_LEN: usize = 128;

/// The `key_id` of `key`: `ed25519:` plus the first 16 bytes of SHA-256 of the raw 32-byte public key, lowercase
/// hex (40 characters in total). Different keys get different identifiers; the same key always gets the same one.
pub fn key_id_for(key: &VerifyingKey) -> String {
    let digest = Sha256::digest(key.as_bytes());
    let mut id = String::with_capacity(KEY_ID_PREFIX.len() + 2 * KEY_ID_FINGERPRINT_BYTES);
    id.push_str(KEY_ID_PREFIX);
    for b in &digest[..KEY_ID_FINGERPRINT_BYTES] {
        id.push(char::from(HEX[usize::from(b >> 4)]));
        id.push(char::from(HEX[usize::from(b & 0xf)]));
    }
    id
}

/// Whether `key_id` is a valid `sig.key_id`: 1-128 characters of `[A-Za-z0-9._:-]`.
pub fn is_valid_key_id(key_id: &str) -> bool {
    !key_id.is_empty()
        && key_id.len() <= KEY_ID_MAX_LEN
        && key_id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._:-".contains(&b))
}

/// A public key as unpadded base64url (43 characters), the form used for enrolment.
pub fn encode_public_key(key: &VerifyingKey) -> String {
    URL_SAFE_NO_PAD.encode(key.as_bytes())
}

/// The same 32-byte public key as 64 lowercase hex characters, the form the SIEM key store takes.
/// [`encode_public_key`] stays the enrolment JSON form.
pub fn encode_public_key_hex(key: &VerifyingKey) -> String {
    let mut out = String::with_capacity(64);
    for byte in key.as_bytes() {
        out.push(char::from(b"0123456789abcdef"[(byte >> 4) as usize]));
        out.push(char::from(b"0123456789abcdef"[(byte & 0x0f) as usize]));
    }
    out
}

/// Decode an enrolled public key from unpadded base64url. Refuses anything that is not exactly 32 bytes, is not a
/// valid Ed25519 point, is a small-order (weak) point, or is a non-canonical encoding of a point (a `y` coordinate
/// of at least the field prime, or a set sign bit with `x = 0`): the key must re-encode to exactly the bytes given.
/// These are the SIEM registry's enrolment rules too (#75).
pub fn decode_public_key(text: &str) -> Result<VerifyingKey, VerifyError> {
    let bytes = URL_SAFE_NO_PAD
        .decode(text.trim())
        .map_err(|_| VerifyError::BadPublicKey)?;
    let bytes: [u8; 32] = bytes.try_into().map_err(|_| VerifyError::BadPublicKey)?;
    let key = VerifyingKey::from_bytes(&bytes).map_err(|_| VerifyError::BadPublicKey)?;
    if key.is_weak() || key.to_edwards().compress().to_bytes() != bytes {
        return Err(VerifyError::BadPublicKey);
    }
    Ok(key)
}

/// Why a record could not be signed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SignError {
    /// The event cannot be canonicalised (for example a non-integer number).
    Canonical(CanonicalError),
    /// The `key_id` does not match the schema's pattern.
    BadKeyId,
}

impl fmt::Display for SignError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Canonical(e) => write!(f, "event cannot be signed: {e}"),
            Self::BadKeyId => write!(f, "key_id must be 1-128 characters of [A-Za-z0-9._:-]"),
        }
    }
}

impl std::error::Error for SignError {}

/// Sign an event given as a JSON object, replacing any existing top-level `sig`, and return the signature.
///
/// The value is signed as it is: serialise it (in any member order or whitespace) and the result verifies, because
/// the signing input is canonical.
pub fn sign_value(
    event: &mut Value,
    key: &SigningKey,
    key_id: &str,
) -> Result<Signature, SignError> {
    if !is_valid_key_id(key_id) {
        return Err(SignError::BadKeyId);
    }
    let input = signing_input(event).map_err(SignError::Canonical)?;
    let signature = Signature {
        alg: SignatureAlg::Ed25519,
        key_id: key_id.to_owned(),
        value: URL_SAFE_NO_PAD.encode(key.sign(&input).to_bytes()),
    };
    if let Value::Object(map) = event {
        map.insert(
            "sig".to_owned(),
            serde_json::json!({
                "alg": SIG_ALG_ED25519,
                "key_id": signature.key_id,
                "value": signature.value,
            }),
        );
    }
    Ok(signature)
}

/// What a verifier's registry knows about one enrolled `key_id`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EnrolledKey {
    pub public_key: VerifyingKey,
    /// The only `sensor.sensor_id` this key may sign for.
    pub sensor_id: String,
    /// The only `tenant` this key may sign for.
    pub tenant: String,
}

/// A record that verified.
#[derive(Debug, Clone, PartialEq)]
pub struct Verified {
    /// The strictly parsed record, unknown fields included.
    pub event: Value,
    pub key_id: String,
}

/// Why a record failed verification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VerifyError {
    /// Not strict JSON, a duplicate member name, a non-integer number, or not an object.
    Parse(CanonicalError),
    /// No top-level `sig`.
    Unsigned,
    /// `sig` is not an object with a known `alg`, a valid `key_id` and an 86-character base64url `value`.
    MalformedSig,
    /// `sig.key_id` is not enrolled (unknown or revoked).
    UnknownKey,
    /// The key is enrolled for a different `sensor.sensor_id` or `tenant` than the event names (or the event lacks
    /// them).
    BindingMismatch,
    /// The signature does not verify.
    BadSignature,
    /// An enrolled public key is not a valid Ed25519 key.
    BadPublicKey,
}

impl fmt::Display for VerifyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Parse(e) => write!(f, "record cannot be verified: {e}"),
            Self::Unsigned => write!(f, "record is unsigned"),
            Self::MalformedSig => write!(f, "sig is malformed"),
            Self::UnknownKey => write!(f, "sig.key_id is not enrolled"),
            Self::BindingMismatch => {
                write!(
                    f,
                    "sig.key_id is enrolled for a different sensor_id or tenant"
                )
            }
            Self::BadSignature => write!(f, "signature does not verify"),
            Self::BadPublicKey => write!(f, "not a valid Ed25519 public key"),
        }
    }
}

impl std::error::Error for VerifyError {}

/// Verify one received record (one JSON Lines line, without its newline) as the SIEM does.
///
/// `lookup` maps a `key_id` to its enrolment, or `None` if it is unknown or revoked. The event's
/// `sensor.sensor_id` and `tenant` must equal the enrolment's.
pub fn verify_record<F>(line: &str, lookup: F) -> Result<Verified, VerifyError>
where
    F: FnOnce(&str) -> Option<EnrolledKey>,
{
    let event = parse_strict(line).map_err(VerifyError::Parse)?;
    let Value::Object(map) = &event else {
        return Err(VerifyError::Parse(CanonicalError::NotAnObject));
    };
    let sig = map.get("sig").ok_or(VerifyError::Unsigned)?;
    let (key_id, signature) = parse_sig(sig)?;
    let enrolled = lookup(&key_id).ok_or(VerifyError::UnknownKey)?;
    let sensor_id = map
        .get("sensor")
        .and_then(|s| s.get("sensor_id"))
        .and_then(Value::as_str);
    let tenant = map.get("tenant").and_then(Value::as_str);
    if sensor_id != Some(enrolled.sensor_id.as_str()) || tenant != Some(enrolled.tenant.as_str()) {
        return Err(VerifyError::BindingMismatch);
    }
    let input = signing_input(&event).map_err(VerifyError::Parse)?;
    enrolled
        .public_key
        .verify_strict(&input, &signature)
        .map_err(|_| VerifyError::BadSignature)?;
    Ok(Verified { event, key_id })
}

/// Verify the signature of one record against a single key, without enrolment binding checks. For tools and tests
/// that already know the key (for example `chimera-sensor verify` on the sensor's own spool); a SIEM uses
/// [`verify_record`].
pub fn verify_record_with_key(line: &str, key: &VerifyingKey) -> Result<Verified, VerifyError> {
    let event = parse_strict(line).map_err(VerifyError::Parse)?;
    if !event.is_object() {
        return Err(VerifyError::Parse(CanonicalError::NotAnObject));
    }
    let sig = event.get("sig").ok_or(VerifyError::Unsigned)?;
    let (key_id, signature) = parse_sig(sig)?;
    let input = signing_input(&event).map_err(VerifyError::Parse)?;
    // `verify_strict` also refuses small-order keys and non-canonical signatures; plain `verify` is weaker.
    key.verify_strict(&input, &signature)
        .map_err(|_| VerifyError::BadSignature)?;
    Ok(Verified { event, key_id })
}

/// Check that `sig` (the value of a record's `sig` member) is well formed: an object with a known `alg`, a valid
/// `key_id` and a `value` that decodes to a 64-byte signature. No key lookup and no cryptographic verification; for
/// forwarders such as `chimera-ship` that must not pass on records the SIEM would reject outright.
pub fn check_sig_format(sig: &Value) -> Result<(), VerifyError> {
    parse_sig(sig).map(|_| ())
}

fn parse_sig(sig: &Value) -> Result<(String, ed25519_dalek::Signature), VerifyError> {
    let sig: Signature =
        serde_json::from_value(sig.clone()).map_err(|_| VerifyError::MalformedSig)?;
    if sig.alg != SignatureAlg::Ed25519
        || !is_valid_key_id(&sig.key_id)
        || sig.value.len() != SIG_VALUE_LEN
    {
        return Err(VerifyError::MalformedSig);
    }
    let bytes = URL_SAFE_NO_PAD
        .decode(&sig.value)
        .map_err(|_| VerifyError::MalformedSig)?;
    let signature =
        ed25519_dalek::Signature::from_slice(&bytes).map_err(|_| VerifyError::MalformedSig)?;
    Ok((sig.key_id, signature))
}

const HEX: &[u8; 16] = b"0123456789abcdef";
