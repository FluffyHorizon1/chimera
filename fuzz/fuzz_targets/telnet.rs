//! Telnet input handling (#29): option negotiation decoding and line assembly, fed in arbitrary chunks.
#![no_main]

use chimera_sensor::telnet::{LineAssembler, TelnetDecoder};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let [max, chunk, input @ ..] = data else {
        return;
    };
    let max = usize::from(*max) + 1;
    let chunk = usize::from(*chunk).max(1);

    // Decoding in one go and in chunks must give the same data and fingerprint.
    let mut whole = TelnetDecoder::new();
    let mut whole_out = Vec::new();
    whole.decode(input, &mut whole_out);

    let mut decoder = TelnetDecoder::new();
    let mut assembler = LineAssembler::new(max);
    let mut out = Vec::new();
    let mut lines = Vec::new();
    for piece in input.chunks(chunk) {
        let start = out.len();
        decoder.decode(piece, &mut out);
        assembler.push(&out[start..], &mut lines);
    }
    assert_eq!(out, whole_out);
    assert!(out.len() <= input.len());
    assert_eq!(decoder.into_fingerprint(), whole.into_fingerprint());

    for line in &lines {
        assert!(line.bytes.len() <= max);
        assert_eq!(line.truncated, line.length > line.bytes.len() as u64);
        assert!(!line.bytes.iter().any(|b| matches!(b, b'\r' | b'\n' | 0)));
    }
});
