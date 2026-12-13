//! Bumble Bee bridge (#225): arbitrary intake lines through the whole bridge (parse, source detection, mapping,
//! capture, signing, spool). Every record it writes must verify and parse; nothing may panic.
#![no_main]

use std::sync::{Mutex, OnceLock};

use bumble_bee_bridge::bridge::Bridge;
use bumble_bee_bridge::capture::{CaptureKey, PasswordPolicy};
use bumble_bee_bridge::spool::{Limits, Spool};
use bumble_bee_bridge::state;
use libfuzzer_sys::fuzz_target;
use zeroize::Zeroizing;

struct Rig {
    bridge: Bridge,
}

fn rig() -> &'static Mutex<Rig> {
    static RIG: OnceLock<Mutex<Rig>> = OnceLock::new();
    RIG.get_or_init(|| {
        // A fresh directory per fuzzing process; it holds only synthetic data.
        let dir = std::env::temp_dir().join(format!("bb-intake-fuzz-{}", std::process::id()));
        let signer = state::load_or_create(&dir.join("state")).expect("state").signer;
        let key = CaptureKey::new("fuzz".into(), Zeroizing::new((1u8..=32).collect())).expect("key");
        // The smallest daily cap: once reached, records are dropped and counted, so the disk use stays bounded.
        let spool = Spool::open(&dir.join("spool"), Limits::daily_only(1024 * 1024)).expect("spool");
        let bridge = Bridge::new("fuzz".into(), "fuzz".into(), None, PasswordPolicy::Hmac(key), signer, spool);
        Mutex::new(Rig { bridge })
    })
}

fuzz_target!(|data: &[u8]| {
    let mut rig = rig().lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    // One input may hold several lines, as the intake splits them.
    for line in data.split(|&b| b == b'\n').take(64) {
        rig.bridge.handle_line(line);
    }
    let c = rig.bridge.counters;
    assert_eq!(c.events_dropped_error, 0, "signing or envelope checks failed: {c:?}");
});
