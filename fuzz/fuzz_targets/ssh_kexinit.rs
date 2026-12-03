//! SSH identification line and KEXINIT handling in depth (#22): `client_version`, `parse_kexinit` and the decoder fed a
//! structure-aware packet. Complements `ssh`, which feeds raw bytes and rarely gets past the identification line.
//!
//! The first byte picks the mode; the rest is the input.
#![no_main]

use chimera_sensor::ssh::{ClientDecoder, Progress, client_version, handshake, parse_kexinit};
use libfuzzer_sys::fuzz_target;

/// A binary packet around `payload` (RFC 4253 section 6) with a valid length and minimal padding.
fn packet(payload: &[u8]) -> Vec<u8> {
    let mut padding = 8 - (payload.len() + 5) % 8;
    if padding < 4 {
        padding += 8;
    }
    let mut p = Vec::new();
    p.extend_from_slice(&((payload.len() + padding + 1) as u32).to_be_bytes());
    p.push(padding as u8);
    p.extend_from_slice(payload);
    p.extend(std::iter::repeat_n(0u8, padding));
    p
}

/// A client KEXINIT payload whose ten name-lists are cut from `data` at positions `data` itself chooses.
fn kexinit_payload(data: &[u8]) -> Vec<u8> {
    let mut payload = vec![20u8]; // SSH_MSG_KEXINIT
    payload.extend_from_slice(&[7u8; 16]); // cookie
    let mut rest = data;
    for _ in 0..10 {
        let (len, tail) = match rest.split_first() {
            Some((n, tail)) => (usize::from(*n) % 40, tail),
            None => (0, rest),
        };
        let (list, tail) = tail.split_at(len.min(tail.len()));
        payload.extend_from_slice(&(list.len() as u32).to_be_bytes());
        payload.extend_from_slice(list);
        rest = tail;
    }
    payload.extend_from_slice(&[0, 0, 0, 0, 0]); // first_kex_packet_follows, reserved
    payload
}

fn decode(input: &[u8], chunk: usize) -> (Progress, ClientDecoder) {
    let mut d = ClientDecoder::new();
    let mut progress = Progress::More;
    for piece in input.chunks(chunk.max(1)) {
        progress = d.push(piece);
        if progress != Progress::More {
            break;
        }
    }
    (progress, d)
}

fuzz_target!(|data: &[u8]| {
    let [mode, input @ ..] = data else {
        return;
    };
    match mode % 3 {
        // The identification line alone.
        0 => {
            let (flag, line) = input.split_first().map_or((0, &[][..]), |(f, l)| (*f, l));
            let (text, cut) = client_version(line, flag & 1 == 1);
            assert!(text.len() <= 255);
            assert!(!text.contains(['\r', '\n']));
            assert!(text.chars().all(|c| !c.is_control()));
            assert!(cut || flag & 1 == 0);
            // Cleaning is idempotent and never cuts again.
            let (again, cut_again) = client_version(text.as_bytes(), false);
            assert_eq!(again, text);
            assert!(!cut_again);
        }
        // A KEXINIT payload, as the decoder hands it to the parser.
        1 => {
            if let Some(k) = parse_kexinit(input) {
                assert!(
                    k.hassh_algorithms
                        .bytes()
                        .all(|b| b.is_ascii_graphic())
                );
                assert!(k.server_host_key_algorithms.bytes().all(|b| b.is_ascii_graphic()));
                let hassh = k.hassh();
                assert_eq!(hassh.len(), 32);
                assert!(hassh.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')));
            }
        }
        // A well-formed stream: identification line, then a packet built around fuzzed name-lists.
        _ => {
            let (chunk, input) = input.split_first().map_or((1, &[][..]), |(c, i)| (*c, i));
            let (version, lists) = match input.iter().position(|&b| b == b'\n') {
                Some(i) => (&input[..i], &input[i + 1..]),
                None => (input, &[][..]),
            };
            let mut stream = b"SSH-2.0-".to_vec();
            stream.extend_from_slice(version);
            stream.extend_from_slice(b"\r\n");
            let payload = kexinit_payload(lists);
            stream.extend_from_slice(&packet(&payload));
            let (whole_progress, whole) = decode(&stream, stream.len());
            let (progress, d) = decode(&stream, usize::from(chunk));
            assert_eq!(progress, whole_progress);
            assert_eq!(d.version, whole.version);
            assert_eq!(d.kexinit, whole.kexinit);
            assert_eq!(d.kexinit_bytes, whole.kexinit_bytes);
            if progress == Progress::Done {
                // The decoder and the parser agree on what the packet said.
                assert_eq!(d.kexinit, parse_kexinit(&payload));
                let version = d.version.as_ref().expect("a finished handshake has a version");
                handshake(version, d.kexinit.as_ref()).check().unwrap();
            }
        }
    }
});
