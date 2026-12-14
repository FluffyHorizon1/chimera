//! The library signer and verifier (`chimera_event::signing`, #57) against the published test vectors, plus tamper,
//! wrong-key, binding, rotation and robustness tests. The only key material here is the public, TEST-ONLY key from
//! `schemas/test-vectors/chimera.event.v1.sig.json` and keys generated per test run.
#![allow(clippy::unwrap_used)]

use std::path::Path;

use chimera_event::signing::{
    EnrolledKey, SignError, SigningKey, VerifyError, decode_public_key, encode_public_key,
    encode_public_key_hex, is_valid_key_id, key_id_for, sign_value, verify_record,
    verify_record_with_key,
};
use serde_json::{Value, json};

fn vectors() -> Value {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../schemas/test-vectors/chimera.event.v1.sig.json");
    serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
}

/// The TEST-ONLY key, rebuilt from the vector file's published seed.
fn test_key(file: &Value) -> SigningKey {
    let hex = file["test_key"]["seed_hex"].as_str().unwrap();
    let seed: Vec<u8> = (0..32)
        .map(|i| u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).unwrap())
        .collect();
    SigningKey::from_bytes(&seed.try_into().unwrap())
}

fn random_key() -> SigningKey {
    let mut seed = [0u8; 32];
    for b in &mut seed {
        *b = fastrand::u8(..);
    }
    SigningKey::from_bytes(&seed)
}

/// A registry with one key, enrolled for the sensor and tenant of `event`, under `key_id`.
fn registry_for<'a>(
    key_id: &'a str,
    key: &SigningKey,
    event: &Value,
) -> impl Fn(&str) -> Option<EnrolledKey> + Copy + use<'a> {
    let public = key.verifying_key();
    let sensor_id: &'static str = event["sensor"]["sensor_id"]
        .as_str()
        .unwrap()
        .to_owned()
        .leak();
    let tenant: &'static str = event["tenant"].as_str().unwrap().to_owned().leak();
    move |id: &str| {
        (id == key_id).then(|| EnrolledKey {
            public_key: public,
            sensor_id: sensor_id.into(),
            tenant: tenant.into(),
        })
    }
}

#[test]
fn signer_reproduces_the_published_vectors_and_the_verifier_accepts_them() {
    let file = vectors();
    let key = test_key(&file);
    let key_id = file["test_key"]["key_id"].as_str().unwrap();
    assert_eq!(
        encode_public_key(&key.verifying_key()),
        file["test_key"]["public_key_b64url"]
    );
    for v in file["vectors"].as_array().unwrap() {
        let name = v["name"].as_str().unwrap();
        // Ed25519 is deterministic: signing the unsigned event reproduces the published signed event exactly.
        let mut signed = v["unsigned_event"].clone();
        let sig = sign_value(&mut signed, &key, key_id).unwrap();
        assert_eq!(sig.value, v["signature"].as_str().unwrap(), "{name}");
        assert_eq!(signed, v["signed_event"], "{name}");
        // Re-signing an already signed event replaces `sig` and gives the same result.
        let mut resigned = signed.clone();
        sign_value(&mut resigned, &key, key_id).unwrap();
        assert_eq!(resigned, signed, "{name}");

        let line = v["signed_event_line"].as_str().unwrap();
        let lookup = registry_for(key_id, &key, &v["signed_event"]);
        let verified = verify_record(line, lookup).unwrap_or_else(|e| panic!("{name}: {e}"));
        assert_eq!(verified.key_id, key_id);
        assert_eq!(verified.event, v["signed_event"]);
        verify_record_with_key(line, &key.verifying_key()).unwrap();
        // Any serialisation of the signed value verifies (the signing input is canonical).
        let pretty = serde_json::to_string_pretty(&signed).unwrap();
        verify_record(&pretty, lookup).unwrap_or_else(|e| panic!("{name} pretty: {e}"));
    }
    for v in file["invalid"].as_array().unwrap() {
        let name = v["name"].as_str().unwrap();
        let line = v["signed_event_line"].as_str().unwrap();
        assert!(
            verify_record_with_key(line, &key.verifying_key()).is_err(),
            "{name} must not verify"
        );
    }
}

#[test]
fn key_id_is_derived_from_the_public_key() {
    let file = vectors();
    let key = test_key(&file);
    // Known answer for the TEST-ONLY key (public key 5a0568...380d).
    assert_eq!(
        key_id_for(&key.verifying_key()),
        "ed25519:43f6e033f1fa7a0daf2883afaa0b6612"
    );
    let public_hex = encode_public_key_hex(&key.verifying_key());
    assert_eq!(public_hex.len(), 64);
    assert!(
        public_hex
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    );
    assert!(
        public_hex.starts_with("5a0568") && public_hex.ends_with("380d"),
        "{public_hex}"
    );
    let mut raw = [0u8; 32];
    for i in 0..32 {
        raw[i] = u8::from_str_radix(&public_hex[2 * i..2 * i + 2], 16).unwrap();
    }
    assert_eq!(raw, *key.verifying_key().as_bytes());
    let (a, b) = (random_key(), random_key());
    assert_ne!(
        key_id_for(&a.verifying_key()),
        key_id_for(&b.verifying_key())
    );
    assert_eq!(
        key_id_for(&a.verifying_key()),
        key_id_for(&a.verifying_key())
    );
    assert!(is_valid_key_id(&key_id_for(&a.verifying_key())));
    // Enrolment form round-trips.
    let text = encode_public_key(&a.verifying_key());
    assert_eq!(text.len(), 43);
    assert_eq!(decode_public_key(&text).unwrap(), a.verifying_key());
    for bad in [
        "",
        "AAAA",
        &format!("{text}A"),
        &"A".repeat(43),
        "not base64!",
    ] {
        assert_eq!(
            decode_public_key(bad),
            Err(VerifyError::BadPublicKey),
            "{bad:?}"
        );
    }
}

/// #75: enrolment refuses small-order and non-canonically encoded public keys (the SIEM registry's rules), and the
/// verifier refuses the small-order key's record even though it passes the plain cofactorless equation.
#[test]
fn crypto_edge_public_keys_are_refused() {
    let file = vectors();
    let keys = file["invalid_public_keys"].as_array().unwrap();
    assert!(keys.len() >= 2);
    for v in keys {
        let name = v["name"].as_str().unwrap();
        let text = v["public_key_b64url"].as_str().unwrap();
        assert_eq!(
            decode_public_key(text),
            Err(VerifyError::BadPublicKey),
            "{name}"
        );
        if let Some(line) = v["signed_event_line"].as_str() {
            let bytes: [u8; 32] = hex_bytes(v["public_key_hex"].as_str().unwrap());
            let key = ed25519_dalek::VerifyingKey::from_bytes(&bytes).unwrap();
            assert!(verify_record_with_key(line, &key).is_err(), "{name}");
        }
    }
    // The published test key itself is canonical and accepted.
    let key = test_key(&file).verifying_key();
    assert_eq!(
        decode_public_key(file["test_key"]["public_key_b64url"].as_str().unwrap()).unwrap(),
        key
    );
}

fn hex_bytes(hex: &str) -> [u8; 32] {
    (0..32)
        .map(|i| u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).unwrap())
        .collect::<Vec<_>>()
        .try_into()
        .unwrap()
}

/// Every leaf of `value`, as a JSON pointer.
fn leaves(value: &Value, path: String, out: &mut Vec<String>) {
    match value {
        Value::Object(map) => {
            for (k, v) in map {
                leaves(
                    v,
                    format!("{path}/{}", k.replace('~', "~0").replace('/', "~1")),
                    out,
                );
            }
        }
        Value::Array(items) if !items.is_empty() => {
            for (i, v) in items.iter().enumerate() {
                leaves(v, format!("{path}/{i}"), out);
            }
        }
        _ => out.push(path),
    }
}

fn changed(leaf: &Value) -> Value {
    match leaf {
        Value::Null => json!(false),
        Value::Bool(b) => json!(!b),
        Value::Number(n) => json!(n.as_i64().unwrap() + 1),
        Value::String(s) => json!(format!("{s}x")),
        Value::Array(_) => json!([0]),
        Value::Object(_) => json!({"x": 0}),
    }
}

#[test]
fn changing_any_field_breaks_the_signature() {
    let file = vectors();
    let key = test_key(&file);
    let key_id = file["test_key"]["key_id"].as_str().unwrap();
    for v in file["vectors"].as_array().unwrap() {
        let signed = &v["signed_event"];
        let lookup = registry_for(key_id, &key, signed);
        let mut paths = Vec::new();
        leaves(signed, String::new(), &mut paths);
        assert!(paths.len() > 20);
        for path in paths.iter().filter(|p| !p.starts_with("/sig/")) {
            let mut tampered = signed.clone();
            let leaf = tampered.pointer_mut(path).unwrap();
            *leaf = changed(leaf);
            let line = serde_json::to_string(&tampered).unwrap();
            let err = verify_record(&line, lookup).unwrap_err();
            // Changing sensor_id or tenant fails the enrolment binding first; anything else fails the signature.
            if path == "/sensor/sensor_id" || path == "/tenant" {
                assert_eq!(err, VerifyError::BindingMismatch, "{path}");
            } else {
                assert_eq!(err, VerifyError::BadSignature, "{path}");
            }
            assert!(
                verify_record_with_key(&line, &key.verifying_key()).is_err(),
                "{path}"
            );
        }
        // Adding or removing a member breaks it too.
        let mut added = signed.clone();
        added["x_added"] = json!(1);
        assert_eq!(
            verify_record(&added.to_string(), lookup),
            Err(VerifyError::BadSignature)
        );
        let mut removed = signed.clone();
        removed.as_object_mut().unwrap().remove("seq");
        assert_eq!(
            verify_record(&removed.to_string(), lookup),
            Err(VerifyError::BadSignature)
        );
    }
}

#[test]
fn unknown_wrong_or_misbound_keys_are_rejected() {
    let file = vectors();
    let key = test_key(&file);
    let key_id = file["test_key"]["key_id"].as_str().unwrap();
    let v = &file["vectors"][1];
    let line = v["signed_event_line"].as_str().unwrap();
    let signed = &v["signed_event"];

    // Unknown (or revoked) key_id.
    assert_eq!(
        verify_record(line, |_| None).unwrap_err(),
        VerifyError::UnknownKey
    );
    // Right key_id, wrong public key.
    let other = random_key();
    let wrong = registry_for(key_id, &other, signed);
    assert_eq!(
        verify_record(line, wrong).unwrap_err(),
        VerifyError::BadSignature
    );
    assert!(verify_record_with_key(line, &other.verifying_key()).is_err());
    // Key enrolled for another sensor or another tenant.
    for (sensor_id, tenant) in [
        ("11111111-2222-4333-8444-555555555555", "client-01"),
        ("3f6c2a1e-8b4d-4e7a-9c15-2d8e6f0a7b93", "scs"),
    ] {
        let public = key.verifying_key();
        let lookup = |_: &str| {
            Some(EnrolledKey {
                public_key: public,
                sensor_id: sensor_id.into(),
                tenant: tenant.into(),
            })
        };
        assert_eq!(
            verify_record(line, lookup).unwrap_err(),
            VerifyError::BindingMismatch
        );
    }
    // Swapping key_id to another enrolled key does not help.
    let mut swapped = signed.clone();
    swapped["sig"]["key_id"] = json!("other-key");
    let lookup = registry_for("other-key", &other, signed);
    assert_eq!(
        verify_record(&swapped.to_string(), lookup).unwrap_err(),
        VerifyError::BadSignature
    );
}

#[test]
fn unsigned_and_malformed_signatures_are_rejected() {
    let file = vectors();
    let key = test_key(&file);
    let signed = &file["vectors"][0]["signed_event"];
    let unsigned = &file["vectors"][0]["unsigned_event"];
    let k = key.verifying_key();
    assert_eq!(
        verify_record_with_key(&unsigned.to_string(), &k).unwrap_err(),
        VerifyError::Unsigned
    );
    let value = signed["sig"]["value"].as_str().unwrap();
    let mut flipped_last = value.to_owned();
    // The last character carries 2 padding bits that must be zero: a non-canonical encoding is refused.
    flipped_last.replace_range(85.., if value.ends_with('A') { "B" } else { "A" });
    for (name, sig) in [
        ("not an object", json!("x")),
        ("alg", json!({"alg": "rsa", "key_id": "k", "value": value})),
        ("no key_id", json!({"alg": "ed25519", "value": value})),
        (
            "bad key_id",
            json!({"alg": "ed25519", "key_id": "a b", "value": value}),
        ),
        (
            "long key_id",
            json!({"alg": "ed25519", "key_id": "k".repeat(129), "value": value}),
        ),
        (
            "short value",
            json!({"alg": "ed25519", "key_id": "k", "value": &value[..85]}),
        ),
        (
            "padded value",
            json!({"alg": "ed25519", "key_id": "k", "value": format!("{}==", &value[..84])}),
        ),
        (
            "std alphabet",
            json!({"alg": "ed25519", "key_id": "k", "value": "+".repeat(86)}),
        ),
        (
            "non-canonical",
            json!({"alg": "ed25519", "key_id": "k", "value": flipped_last}),
        ),
    ] {
        let mut bad = signed.clone();
        bad["sig"] = sig;
        let err = verify_record_with_key(&bad.to_string(), &k).unwrap_err();
        assert!(
            matches!(err, VerifyError::MalformedSig | VerifyError::BadSignature),
            "{name}: {err:?}"
        );
    }
    assert!(matches!(
        verify_record_with_key("[]", &k),
        Err(VerifyError::Parse(_))
    ));
    // Signing refuses an invalid key_id and non-canonicalisable events.
    let mut v = unsigned.clone();
    assert_eq!(sign_value(&mut v, &key, "a b"), Err(SignError::BadKeyId));
    v["seq"] = json!(1.5);
    assert!(matches!(
        sign_value(&mut v, &key, "k"),
        Err(SignError::Canonical(_))
    ));
}

#[test]
fn rotation_both_keys_verify_their_own_events_during_the_overlap() {
    let file = vectors();
    let unsigned = &file["vectors"][1]["unsigned_event"];
    let (old, new) = (random_key(), random_key());
    let (old_id, new_id) = (
        key_id_for(&old.verifying_key()),
        key_id_for(&new.verifying_key()),
    );
    assert_ne!(old_id, new_id);
    let mut before = unsigned.clone();
    sign_value(&mut before, &old, &old_id).unwrap();
    let mut after = unsigned.clone();
    sign_value(&mut after, &new, &new_id).unwrap();
    let enrol = |k: &SigningKey| EnrolledKey {
        public_key: k.verifying_key(),
        sensor_id: unsigned["sensor"]["sensor_id"].as_str().unwrap().into(),
        tenant: unsigned["tenant"].as_str().unwrap().into(),
    };
    let both = |id: &str| {
        if id == old_id {
            Some(enrol(&old))
        } else if id == new_id {
            Some(enrol(&new))
        } else {
            None
        }
    };
    assert_eq!(
        verify_record(&before.to_string(), both).unwrap().key_id,
        old_id
    );
    assert_eq!(
        verify_record(&after.to_string(), both).unwrap().key_id,
        new_id
    );
    // After the old key is retired at the SIEM, only new events verify.
    let only_new = |id: &str| (id == new_id).then(|| enrol(&new));
    assert_eq!(
        verify_record(&before.to_string(), only_new).unwrap_err(),
        VerifyError::UnknownKey
    );
    assert!(verify_record(&after.to_string(), only_new).is_ok());
}

#[test]
fn verifier_never_panics_on_mutated_input() {
    // A small deterministic fuzz loop: random byte edits of a valid record must give Ok or Err, never a panic, and
    // an edit must never still verify unless it left the signed content unchanged (whitespace, or `sig.key_id`,
    // which is not signed: the SIEM's registry lookup by key_id is what binds it).
    let file = vectors();
    let key = test_key(&file);
    let k = key.verifying_key();
    let line = file["vectors"][1]["signed_event_line"]
        .as_str()
        .unwrap()
        .as_bytes()
        .to_vec();
    let original =
        chimera_event::canonical::parse_strict(std::str::from_utf8(&line).unwrap()).unwrap();
    fastrand::seed(57);
    for _ in 0..3000 {
        let mut bytes = line.clone();
        for _ in 0..fastrand::usize(1..4) {
            let i = fastrand::usize(..bytes.len());
            match fastrand::u8(..3) {
                0 => bytes[i] = fastrand::u8(..),
                1 => {
                    bytes.remove(i);
                }
                _ => bytes.insert(i, fastrand::u8(..)),
            }
        }
        let Ok(text) = std::str::from_utf8(&bytes) else {
            continue;
        };
        if let Ok(v) = verify_record_with_key(text, &k) {
            assert_eq!(
                chimera_event::canonical::signing_input(&v.event).unwrap(),
                chimera_event::canonical::signing_input(&original).unwrap(),
                "a changed record verified: {text}"
            );
            assert_eq!(v.event["sig"]["value"], original["sig"]["value"]);
        }
    }
}

#[test]
fn check_sig_format_accepts_only_well_formed_sigs() {
    use chimera_event::signing::check_sig_format;
    let good = json!({"alg": "ed25519", "key_id": "ed25519:00112233445566778899aabbccddeeff", "value": "A".repeat(86)});
    assert_eq!(check_sig_format(&good), Ok(()));
    let mut bad = vec![
        json!(null),
        json!("sig"),
        json!({}),
        json!({"alg": "ed25519", "key_id": "k"}),
    ];
    for (field, value) in [
        ("alg", json!("rsa")),
        ("key_id", json!("")),
        ("key_id", json!("bad key")),
        ("value", json!("A".repeat(85))),
        ("value", json!("A".repeat(87))),
        ("value", json!(format!("{}+", "A".repeat(85)))),
        ("value", json!(86)),
    ] {
        let mut v = good.clone();
        v[field] = value;
        bad.push(v);
    }
    for v in bad {
        assert_eq!(check_sig_format(&v), Err(VerifyError::MalformedSig), "{v}");
    }
}
