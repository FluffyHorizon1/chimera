//! Bumble Bee bridge (#225): the heralding mapper on arbitrary JSON objects. It must never panic, and when it maps a
//! login attempt the password has been taken out of the parsed object (so nothing later can copy it).
#![no_main]

use bumble_bee_bridge::bridge::{Mapped, Skip};
use libfuzzer_sys::fuzz_target;
use serde_json::{Map, Value};
use zeroize::Zeroizing;

fuzz_target!(|data: &[u8]| {
    let Ok(Value::Object(mut obj)) = serde_json::from_slice::<Value>(data) else {
        return;
    };
    let top = match obj.remove("password") {
        Some(Value::String(p)) => Some(Zeroizing::new(p)),
        _ => None,
    };
    if let Ok(all) = map(&mut obj, top)
        && all.iter().any(|m| matches!(m, Mapped::Auth { .. }))
    {
        assert!(obj.get("auth_attempts").and_then(Value::as_array).is_none_or(|l| l.iter().all(|a| a.get("password").is_none())), "the password is still in the parsed object");
    }
});

fn map(obj: &mut Map<String, Value>, top: Option<Zeroizing<String>>) -> Result<Vec<Mapped>, Skip> {
    drop(top);
    bumble_bee_bridge::heralding::map(obj)
}
