//! Event deserialisation (#29): `Event::from_json` on arbitrary text, the re-serialisation round trip and the SIEM
//! mapping of anything that parses.
#![no_main]

use chimera_event::Event;
use chimera_event::siem_mapping::{MAX_DETAIL_BYTES, MAX_TARGET_USER_BYTES, to_corr_event};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    let Ok(event) = Event::from_json(text) else {
        return;
    };
    // Serialising is stable after one round (the first may normalise, for example `ts` to milliseconds).
    let once = serde_json::to_string(&event).expect("a parsed event serialises");
    let again = Event::from_json(&once).expect("a serialised event parses");
    assert_eq!(serde_json::to_string(&again).unwrap(), once);
    let ce = to_corr_event(&event, 1);
    assert!(ce.detail.len() <= MAX_DETAIL_BYTES);
    assert!(ce.target_user.len() <= MAX_TARGET_USER_BYTES);
    assert!(serde_json::from_str::<serde_json::Value>(&ce.detail).is_ok());
});
