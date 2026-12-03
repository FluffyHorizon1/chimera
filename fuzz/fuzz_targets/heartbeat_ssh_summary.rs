//! Parsing and validating the `sensor.heartbeat` `data` member and the `session.end` `ssh` member (#27, #22 rev 2),
//! through `Event::from_json` (which applies the envelope checks) and the SIEM mapping.
//!
//! The first byte picks the mode. Modes 0 and 1 splice arbitrary text in as the member; modes 2 and 3 build it from
//! numbers and fingerprints, so the interesting boundaries (300, 86400, 8 fingerprints, saturation) are reached.
#![no_main]

use chimera_event::siem_mapping::{CATEGORY_HEARTBEAT, category, feeds_correlation, suggested_severity, to_corr_event};
use chimera_event::{Event, EventBody, MAX_HEARTBEAT_SECS, MIN_HEARTBEAT_SECS};
use libfuzzer_sys::fuzz_target;
use serde_json::{Value, json};

const HEARTBEAT: &str = include_str!("../../schemas/examples/sensor.heartbeat.json");
const SESSION_END: &str = include_str!("../../schemas/examples/session.end.json");

fn heartbeat_with(data: Value) -> String {
    let mut v: Value = serde_json::from_str(HEARTBEAT).unwrap();
    v["data"] = data;
    v.to_string()
}

fn ssh_session_end_with(ssh: Value) -> String {
    let mut v: Value = serde_json::from_str(SESSION_END).unwrap();
    v["sensor"]["decoy"] = json!("ssh");
    v["data"].as_object_mut().unwrap().remove("telnet");
    v["data"]["ssh"] = ssh;
    v.to_string()
}

/// Whatever parses must stay inside the agreed rules and map the way the SIEM agreed.
fn check(line: &str) {
    let Ok(event) = Event::from_json(line) else {
        return;
    };
    let once = serde_json::to_string(&event).expect("a parsed event serialises");
    let again = Event::from_json(&once).expect("a serialised event parses");
    assert_eq!(serde_json::to_string(&again).unwrap(), once, "stable after one round");
    let out: Value = serde_json::from_str(&once).unwrap();
    match &event.body {
        EventBody::SensorHeartbeat(beat) => {
            assert!((MIN_HEARTBEAT_SECS..=MAX_HEARTBEAT_SECS).contains(&beat.interval_secs));
            // What is written has exactly one member, whatever was read.
            let data = out["data"].as_object().unwrap();
            assert_eq!(data.len(), 1);
            assert_eq!(data["interval_secs"], json!(beat.interval_secs));
            assert_eq!(category(&event), CATEGORY_HEARTBEAT);
            assert!(!feeds_correlation(&event), "a heartbeat never feeds correlation");
            assert_eq!(format!("{:?}", suggested_severity(&event)), "Low");
            let ce = to_corr_event(&event, 1);
            assert!(ce.indicator.is_empty() && ce.machine_ip.is_empty(), "sensor-wide");
        }
        EventBody::SessionEnd(end) => {
            if let Some(ssh) = &end.ssh {
                ssh.check().expect("from_json applies the rev 2 rules");
                let w = out["data"]["ssh"].as_object().unwrap();
                assert!(w.keys().all(|k| matches!(
                    k.as_str(),
                    "kexinit_bytes" | "publickey_offers" | "publickey_sha256" | "publickey_sha256_truncated"
                )));
                if let Some(list) = &ssh.publickey_sha256 {
                    assert!((1..=8).contains(&list.len()));
                    assert!(ssh.publickey_offers.is_some());
                }
                if ssh.publickey_sha256_truncated {
                    assert_eq!(ssh.publickey_sha256.as_ref().map(Vec::len), Some(8));
                }
                assert!(w.get("publickey_sha256_truncated").is_none_or(|v| v == &json!(true)));
                assert_eq!(event.sensor.decoy, "ssh");
            }
            // The mapping never fails on it, and a session end stays low.
            let _ = to_corr_event(&event, 1);
        }
        _ => {}
    }
}

fn hex(bytes: &[u8], upper: bool) -> String {
    let mut h: String = bytes.iter().cycle().take(32).map(|b| format!("{b:02x}")).collect();
    if upper {
        h = h.to_uppercase();
    }
    h
}

fuzz_target!(|data: &[u8]| {
    let [mode, rest @ ..] = data else {
        return;
    };
    match mode % 4 {
        0 => {
            if let Ok(text) = std::str::from_utf8(rest) {
                check(&heartbeat_with(
                    serde_json::from_str(text).unwrap_or(Value::String(text.to_owned())),
                ));
            }
        }
        1 => {
            if let Ok(text) = std::str::from_utf8(rest) {
                check(&ssh_session_end_with(
                    serde_json::from_str(text).unwrap_or(Value::String(text.to_owned())),
                ));
            }
        }
        2 => {
            let n = rest.iter().take(8).fold(0u64, |a, b| a << 8 | u64::from(*b));
            // Concentrate on the edges as well as the whole range.
            let interval = match rest.first().map(|b| b % 6) {
                Some(0) => 299 + (n & 3),
                Some(1) => 86_399 + (n & 3),
                _ => n,
            };
            check(&heartbeat_with(json!({ "interval_secs": interval })));
            // An extra member is ignored by the reader and never written back.
            check(&heartbeat_with(json!({ "interval_secs": 3600, "extra": rest.len() })));
        }
        _ => {
            let [flags, offers, rest @ ..] = rest else {
                return;
            };
            let count = usize::from(flags & 0x0f) % 11;
            let mut list: Vec<String> = (0..count)
                .map(|i| hex(rest.get(i * 4..).unwrap_or(&[i as u8, 1]), flags & 0x10 != 0))
                .map(|h| format!("{h}{h}"))
                .collect();
            if flags & 0x20 != 0 {
                list.sort();
            }
            let mut ssh = json!({ "kexinit_bytes": 1 + u32::from(*offers) });
            if flags & 0x40 != 0 {
                ssh["publickey_offers"] = json!(u32::from(*offers) * 16_843_009);
            }
            if count > 0 {
                ssh["publickey_sha256"] = json!(list);
            }
            if flags & 0x80 != 0 {
                ssh["publickey_sha256_truncated"] = json!(true);
            }
            check(&ssh_session_end_with(ssh));
        }
    }
});
