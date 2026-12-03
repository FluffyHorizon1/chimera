//! Command classification, URL extraction and line cleaning (#103, field rev 1) on arbitrary login-prompt lines.
#![no_main]

use std::num::NonZeroU32;

use chimera_event::{
    COMMAND_URL_SCHEMES, MAX_COMMAND_LINE_BYTES, MAX_COMMAND_URL_BYTES, MAX_COMMAND_URLS,
};
use chimera_sensor::command;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let text = String::from_utf8_lossy(data);
    let (urls, more) = command::urls(&text);
    assert!(urls.len() <= MAX_COMMAND_URLS);
    assert!(!more || urls.len() == MAX_COMMAND_URLS);
    for url in &urls {
        assert!(!url.is_empty() && url.len() <= MAX_COMMAND_URL_BYTES);
        let authority = url.split_once("://").map_or("", |(_, r)| r).split('/').next();
        assert!(!authority.unwrap_or_default().contains('@'), "user information is removed");
        assert!(!url.contains(['?', '#']));
        assert!(
            COMMAND_URL_SCHEMES.iter().any(|s| url.starts_with(&format!("{s}://"))),
            "only listed schemes, in lowercase"
        );
    }
    if let Some(body) = command::telnet_login(data, false, NonZeroU32::MIN) {
        assert!(command::is_command(&text));
        assert!(body.line.len() <= MAX_COMMAND_LINE_BYTES);
        assert_eq!(body.urls.as_deref().unwrap_or_default(), urls.as_slice());
        // Every rev 1 bound holds, so the event is accepted by the reader and the SIEM's strict parser.
        body.check().unwrap();
        // Cleaning the line is idempotent: nothing left to strip.
        assert_eq!(command::strip_urls(&body.line), body.line);
    }
});
