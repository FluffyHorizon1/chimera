//! SSH decoy input handling (#22 phase 1): the client identification line and key exchange offer, fed in arbitrary
//! chunks, and the `ssh.handshake` built from them.
#![no_main]

use chimera_sensor::ssh::{ClientDecoder, Progress, handshake};
use libfuzzer_sys::fuzz_target;

fn run(input: &[u8], chunk: usize) -> (Progress, ClientDecoder) {
    let mut d = ClientDecoder::new();
    let mut progress = Progress::More;
    for piece in input.chunks(chunk) {
        progress = d.push(piece);
        if progress != Progress::More {
            break;
        }
    }
    (progress, d)
}

fuzz_target!(|data: &[u8]| {
    let [chunk, input @ ..] = data else {
        return;
    };
    let chunk = usize::from(*chunk).max(1);
    // Chunked decoding gives the same result as decoding in one go.
    let (whole_progress, whole) = run(input, input.len().max(1));
    let (progress, d) = run(input, chunk);
    assert_eq!(progress, whole_progress);
    assert_eq!(d.version, whole.version);
    assert_eq!(d.kexinit, whole.kexinit);
    assert!(d.kexinit_bytes <= 32 * 1024);
    if let Some(version) = &d.version {
        // Whatever the client sent, the event fits the agreed rev 1 rules.
        let h = handshake(version, d.kexinit.as_ref());
        h.check().unwrap();
        assert!(h.client_version.len() <= 255);
    } else {
        assert!(d.kexinit.is_none());
    }
});
