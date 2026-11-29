//! Timestamp and date parsing (`ts`, spool file names): accepted values format and re-parse stably.
#![no_main]

use chimera_event::timestamp::{
    format_date, format_http_date, format_rfc3339_millis, parse_date, parse_rfc3339,
};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    if let Ok(t) = parse_rfc3339(text) {
        let formatted = format_rfc3339_millis(t);
        let back = parse_rfc3339(&formatted).expect("formatted timestamps parse");
        assert_eq!(format_rfc3339_millis(back), formatted);
        let _ = format_http_date(t);
    }
    if let Some(d) = parse_date(text) {
        assert_eq!(parse_date(&format_date(d)), Some(d));
    }
});
