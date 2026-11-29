//! Configuration parsing and validation (#29) for both binaries. Parsing never touches the file system: key files,
//! identities and certificates are only read when a command runs.
#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    if let Ok(c) = chimera_sensor::config::Config::parse(text) {
        // A valid configuration stays valid, and its derived values do not panic.
        c.validate().expect("a parsed configuration validates");
        let _ = c.exposed_listeners();
    }
    if let Ok(c) = chimera_ship::config::Config::parse(text) {
        c.validate().expect("a parsed configuration validates");
    }
});
