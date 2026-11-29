//! Batch payload decoding (`CHIMERA-DECEPTION/1`, #10) and the v2 frame header, as the shipper's peer sees them.
#![no_main]

use chimera_ship::batch::{decode, encode};
use chimera_ship::frame::{HEADER_LEN, decode_header};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Some(header) = data.first_chunk::<HEADER_LEN>() {
        let _ = decode_header(header);
    }
    let Ok(batch) = decode(data) else {
        return;
    };
    // Whatever decodes re-encodes, and decodes to the same batch.
    let encoded = encode(&batch.header, &batch.records).expect("a decoded batch re-encodes");
    let again = decode(&encoded).expect("a re-encoded batch decodes");
    assert_eq!(again.header, batch.header);
    assert_eq!(again.records, batch.records);
});
