//! The common-password suppression list reader (#125, `chimera.password-suppression/1`): `build_at` on arbitrary
//! bytes, checked against an independent model of the documented line rules and against reader buffering.
//!
//! The key is the published TEST-ONLY one (bytes 1..=32); no real key or password is involved.
#![no_main]

use std::collections::BTreeSet;
use std::io::{BufReader, Cursor};

use chimera_sensor::capture::CaptureKey;
use chimera_sensor::suppression::{MAX_PASSWORD_BYTES, build_at};
use libfuzzer_sys::fuzz_target;
use zeroize::Zeroizing;

const BOM: &[u8] = b"\xEF\xBB\xBF";

fn test_only_key() -> CaptureKey {
    CaptureKey::new("test-only-fuzz".into(), Zeroizing::new((1u8..=32).collect())).unwrap()
}

fuzz_target!(|data: &[u8]| {
    let key = test_only_key();
    let ts = "2026-11-29T00:00:00.000Z";
    let (list, summary) = build_at(&key, "scs", Cursor::new(data), ts).expect("a bounded input builds");

    // Internal consistency of what the SIEM would receive.
    assert_eq!(list.count, list.hmac_sha256.len());
    assert!(list.hmac_sha256.windows(2).all(|w| w[0] < w[1]), "sorted and distinct");
    assert!(
        list.hmac_sha256
            .iter()
            .all(|h| h.len() == 64 && h.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')))
    );
    assert_eq!(summary.distinct as usize, list.count);
    assert!(summary.distinct <= summary.hashed);

    // The result does not depend on how the reader buffers the input.
    let cap = 1 + usize::from(data.first().copied().unwrap_or(0)) % 64;
    let (again, again_summary) =
        build_at(&key, "scs", BufReader::with_capacity(cap, data), ts).unwrap();
    assert_eq!(serde_json::to_string(&list).unwrap(), serde_json::to_string(&again).unwrap());
    assert_eq!(summary, again_summary);

    // Independent model: BOM at the very start, lines end at LF, a CR before that LF goes too, blank lines are
    // skipped and a line longer than MAX_PASSWORD_BYTES is skipped and counted.
    let bom = data.starts_with(BOM);
    let mut want = BTreeSet::new();
    let (mut hashed, mut blank, mut too_long, mut lf, mut crlf) = (0u64, 0u64, 0u64, 0u64, 0u64);
    for (i, whole) in data.split_inclusive(|&b| b == b'\n').enumerate() {
        // The reader takes at most one byte past the longest line (and room for a BOM on the first line); anything
        // longer is skipped and counted without being looked at.
        let limit = MAX_PASSWORD_BYTES + 2 + if i == 0 { BOM.len() } else { 0 };
        let complete = whole.last() == Some(&b'\n');
        if whole.len() > limit || (!complete && whole.len() == limit) {
            too_long += 1;
            continue;
        }
        let piece = if i == 0 && bom { &whole[BOM.len()..] } else { whole };
        let mut line = if complete { &piece[..piece.len() - 1] } else { piece };
        if complete {
            if let Some(l) = line.strip_suffix(b"\r") {
                line = l;
                crlf += 1;
            } else {
                lf += 1;
            }
        }
        if line.len() > MAX_PASSWORD_BYTES {
            too_long += 1;
        } else if line.is_empty() {
            blank += 1;
        } else {
            hashed += 1;
            want.insert(key.hmac_hex(line));
        }
    }
    assert_eq!(list.hmac_sha256, want.into_iter().collect::<Vec<_>>());
    assert_eq!(summary.hashed, hashed);
    assert_eq!(summary.blank, blank);
    assert_eq!(summary.too_long, too_long);
    assert_eq!(summary.lf_stripped, lf);
    assert_eq!(summary.crlf_stripped, crlf);
    assert_eq!(summary.bom_stripped, bom);
});
