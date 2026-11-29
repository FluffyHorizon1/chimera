//! HTTP request parsing (#29): head framing, the request line and headers, Content-Length, credential extraction and
//! the redaction applied before anything is stored.
#![no_main]

use chimera_sensor::http::{
    basic_credential, find_head_end, form_credential, form_decode, parse_head, plausible_start,
};
use chimera_sensor::redact::{may_mention_password, redact_target, withhold_header};
use libfuzzer_sys::fuzz_target;

const MAX_HEADERS: usize = 16;

fuzz_target!(|data: &[u8]| {
    let _ = plausible_start(data);
    let head = match find_head_end(data) {
        Some((head_len, sep)) => {
            assert!(head_len + sep <= data.len());
            &data[..head_len]
        }
        None => data,
    };
    if let Some(h) = parse_head(head, MAX_HEADERS) {
        assert!(!h.method.is_empty() && h.method.len() <= 16);
        assert!(h.version == b"HTTP/1.1" || h.version == b"HTTP/1.0");
        assert!(h.headers.len() <= MAX_HEADERS);
        let _ = h.content_length();
        for passwords in [true, false] {
            if let Some(r) = redact_target(&h.target, passwords) {
                assert_ne!(r, h.target);
            }
        }
        for (name, value) in &h.headers {
            let _ = withhold_header(name, value);
            let _ = basic_credential(value);
        }
    }
    let decoded = form_decode(data);
    assert!(decoded.len() <= data.len());
    let _ = form_credential(data);
    let _ = may_mention_password(data);
});
