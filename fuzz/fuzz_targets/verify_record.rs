//! `verify_record` (#78) and `verify_record_with_key` on arbitrary lines, with the published TEST-ONLY key
//! enrolled (schemas/test-vectors). Must never panic; whatever verifies is a signed object bound to the enrolment.
#![no_main]

use std::sync::LazyLock;

use chimera_event::signing::{
    EnrolledKey, VerifyingKey, decode_public_key, verify_record, verify_record_with_key,
};
use libfuzzer_sys::fuzz_target;

/// The published TEST-ONLY public key (`test_key` in schemas/test-vectors/chimera.event.v1.sig.json).
const TEST_ONLY_PUBLIC_KEY: &str = "WgVoQh9pPadR3VAntF7sREAQmTGPbZPGgwV8_tlGOA0";
const SENSOR_ID: &str = "3f6c2a1e-8b4d-4e7a-9c15-2d8e6f0a7b93";
const TENANT: &str = "scs";

static KEY: LazyLock<VerifyingKey> =
    LazyLock::new(|| decode_public_key(TEST_ONLY_PUBLIC_KEY).expect("published test key"));

fuzz_target!(|data: &[u8]| {
    let Ok(line) = std::str::from_utf8(data) else {
        return;
    };
    let bound = verify_record(line, |key_id| {
        (key_id == "test-only-k1").then(|| EnrolledKey {
            public_key: *KEY,
            sensor_id: SENSOR_ID.into(),
            tenant: TENANT.into(),
        })
    });
    let unbound = verify_record_with_key(line, &KEY);
    if let Ok(v) = &bound {
        assert_eq!(v.key_id, "test-only-k1");
        assert_eq!(v.event["sensor"]["sensor_id"], SENSOR_ID);
        assert_eq!(v.event["tenant"], TENANT);
        // A record that verifies with binding also verifies against the bare key.
        assert!(unbound.is_ok());
    }
    if let Ok(v) = &unbound {
        assert!(v.event.get("sig").is_some());
    }
});
