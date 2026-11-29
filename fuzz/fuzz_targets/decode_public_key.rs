//! `decode_public_key`: enrolment's strict key parsing. Anything accepted re-encodes to exactly the given text.
#![no_main]

use chimera_event::signing::{decode_public_key, encode_public_key, key_id_for};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    let Ok(key) = decode_public_key(text) else {
        return;
    };
    assert_eq!(encode_public_key(&key), text.trim());
    assert!(!key.is_weak());
    let _ = key_id_for(&key);
});
