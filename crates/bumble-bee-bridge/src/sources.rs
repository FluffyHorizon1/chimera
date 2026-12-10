//! Which honeypot a line came from, by its shape. Each source has its own mapper; a line that matches none is
//! counted and skipped, never guessed.
//!
//! | Source | Recognised by |
//! | --- | --- |
//! | Cowrie ([`crate::cowrie`]) | `eventid` starting `cowrie.` |
//! | Heralding ([`crate::heralding`]) | a session record: `session_id`, `protocol` and an `auth_attempts` array |
//! | OpenCanary ([`crate::opencanary`]) | an integer `logtype` and a `node_id` |

use serde_json::{Map, Value};
use zeroize::Zeroizing;

use crate::bridge::{Mapped, Skip};

/// Map one parsed line. `password` is the top-level `password` member, already removed from `obj`.
pub fn map(
    obj: &mut Map<String, Value>,
    password: Option<Zeroizing<String>>,
) -> Result<Vec<Mapped>, Skip> {
    if obj
        .get("eventid")
        .and_then(Value::as_str)
        .is_some_and(|e| e.starts_with("cowrie."))
    {
        return crate::cowrie::map(obj, password).map(|m| vec![m]);
    }
    drop(password);
    if obj.contains_key("session_id")
        && obj.contains_key("protocol")
        && obj.get("auth_attempts").is_some_and(Value::is_array)
    {
        return crate::heralding::map(obj);
    }
    if obj.get("logtype").is_some_and(Value::is_u64) && obj.contains_key("node_id") {
        return crate::opencanary::map(obj);
    }
    Err(Skip::Unknown)
}

/// Take a string member out of a JSON object as a zeroizing password.
pub(crate) fn take_password(obj: &mut Map<String, Value>, name: &str) -> Option<Zeroizing<String>> {
    match obj.remove(name) {
        Some(Value::String(p)) => Some(Zeroizing::new(p)),
        _ => None,
    }
}
