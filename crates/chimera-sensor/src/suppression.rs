//! Common-password suppression list for the SIEM (#125), format `chimera.password-suppression/1` as agreed with
//! the SIEM.
//!
//! The SIEM can ignore credential fingerprints of very common passwords, so that they do not inflate credential reuse
//! grouping (HIGH 2). `chimera-sensor hmac-passwords` HMACs a list of such passwords under this deployment's capture
//! key (`capture.key_file` + `capture.key_id`), so the SIEM receives only the values it already sees in
//! `auth.attempt` events, never the passwords. See `docs/SIEM_MAPPING.md`, "Common-password suppression".
//!
//! **Canonicalisation.** Each entry is the exact bytes a decoy hashes: no normalisation, case folding, trimming or
//! decoding. The only changes are: a trailing `\n` or `\r\n` ends the line and is removed, and a UTF-8 byte order
//! mark at the very start of the input is removed; both are reported in [`Summary`]. Leading and trailing spaces are
//! part of the password. Blank lines are skipped. Lines longer than [`MAX_PASSWORD_BYTES`] are skipped and counted.
//! Input is read in bounded lines and never logged, printed, kept after hashing or written to the spool.
//!
//! **Output.** One JSON object (see [`SuppressionList`]): `format`, `tenant`, `key_id`, `generated_at`, `count` and
//! the distinct lowercase hex HMAC-SHA256 values, sorted. More than [`MAX_VALUES`] distinct values is an error (the
//! list is never truncated).

use std::collections::BTreeSet;
use std::io::{BufRead, Read};

use anyhow::{Context, Result, bail};
use serde::Serialize;
use zeroize::Zeroizing;

use crate::capture::CaptureKey;

/// Longest password line accepted, in bytes (the largest `telnet.max_line_bytes`). Decoys hash at most the bytes
/// they kept, so a longer entry could never match an event.
pub const MAX_PASSWORD_BYTES: usize = 4096;

/// Most distinct values in one list. The SIEM rejects larger lists (and files over 8 MiB); the command fails rather
/// than truncate. 10,000 or fewer is recommended.
pub const MAX_VALUES: usize = 100_000;

/// Recommended upper bound on the number of values.
pub const RECOMMENDED_MAX_VALUES: usize = 10_000;

/// Format name of the output file.
pub const FORMAT: &str = "chimera.password-suppression/1";

/// UTF-8 byte order mark.
const BOM: &[u8] = b"\xEF\xBB\xBF";

/// The file handed to the SIEM. The member set is closed: the SIEM rejects unknown members.
#[derive(Debug, Serialize)]
pub struct SuppressionList {
    pub format: &'static str,
    pub tenant: String,
    /// The capture key's `key_id` (same 1-128 token syntax as `password.key_id`).
    pub key_id: String,
    /// When the list was generated: RFC 3339, UTC, `Z`.
    pub generated_at: String,
    /// Number of values; always equals `hmac_sha256.len()`.
    pub count: usize,
    /// Distinct lowercase hex HMAC-SHA256 values (64 characters), sorted.
    pub hmac_sha256: Vec<String>,
}

/// Counts for the operator (never content).
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct Summary {
    /// Non-blank lines hashed.
    pub hashed: u64,
    /// Distinct values written.
    pub distinct: u64,
    /// Blank lines skipped.
    pub blank: u64,
    /// Lines over [`MAX_PASSWORD_BYTES`] skipped.
    pub too_long: u64,
    /// Lines whose trailing `\n` was removed.
    pub lf_stripped: u64,
    /// Lines whose trailing `\r\n` was removed.
    pub crlf_stripped: u64,
    /// Whether a leading UTF-8 byte order mark was removed.
    pub bom_stripped: bool,
}

/// HMAC every password line of `input` under `key`, stamped with the current time.
pub fn build(
    key: &CaptureKey,
    tenant: &str,
    input: impl BufRead,
) -> Result<(SuppressionList, Summary)> {
    let now = chimera_event::timestamp::now_millis();
    build_at(
        key,
        tenant,
        input,
        &chimera_event::timestamp::format_rfc3339_millis(now),
    )
}

/// [`build`] with an explicit `generated_at` (RFC 3339, UTC, `Z`).
pub fn build_at(
    key: &CaptureKey,
    tenant: &str,
    mut input: impl BufRead,
    generated_at: &str,
) -> Result<(SuppressionList, Summary)> {
    let mut values = BTreeSet::new();
    let mut summary = Summary::default();
    let mut line = Zeroizing::new(Vec::new());
    let mut first = true;
    loop {
        line.clear();
        // Read at most one byte past the limit (plus a BOM on the first line), so an over-long line is detected
        // without buffering all of it.
        let bom_room = if first { BOM.len() } else { 0 };
        let limit = (MAX_PASSWORD_BYTES + 2 + bom_room) as u64;
        let n = (&mut input)
            .take(limit)
            .read_until(b'\n', &mut line)
            .context("reading the password list")?;
        if n == 0 {
            break;
        }
        let mut start = 0;
        if first {
            first = false;
            if line.starts_with(BOM) {
                summary.bom_stripped = true;
                start = BOM.len();
            }
        }
        let complete = line.last() == Some(&b'\n');
        if !complete && n as u64 == limit {
            // Over-long: skip the rest of this line.
            summary.too_long += 1;
            skip_line(&mut input)?;
            continue;
        }
        let mut end = line.len();
        if complete {
            end -= 1;
            if end > start && line[end - 1] == b'\r' {
                end -= 1;
                summary.crlf_stripped += 1;
            } else {
                summary.lf_stripped += 1;
            }
        }
        let password = &line[start..end];
        if password.len() > MAX_PASSWORD_BYTES {
            summary.too_long += 1;
        } else if password.is_empty() {
            summary.blank += 1;
        } else {
            summary.hashed += 1;
            values.insert(key.hmac_hex(password));
            if values.len() > MAX_VALUES {
                bail!(
                    "the password list has more than {MAX_VALUES} distinct entries, the most the SIEM accepts; \
                     shorten it ({RECOMMENDED_MAX_VALUES} or fewer is recommended). Nothing was written"
                );
            }
        }
    }
    summary.distinct = values.len() as u64;
    let hmac_sha256: Vec<String> = values.into_iter().collect();
    Ok((
        SuppressionList {
            format: FORMAT,
            tenant: tenant.to_owned(),
            key_id: key.key_id().to_owned(),
            generated_at: generated_at.to_owned(),
            count: hmac_sha256.len(),
            hmac_sha256,
        },
        summary,
    ))
}

fn skip_line(input: &mut impl BufRead) -> Result<()> {
    loop {
        let buf = input.fill_buf().context("reading the password list")?;
        if buf.is_empty() {
            return Ok(());
        }
        if let Some(i) = buf.iter().position(|&b| b == b'\n') {
            input.consume(i + 1);
            return Ok(());
        }
        let len = buf.len();
        input.consume(len);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::capture::hmac_sha256_hex;

    /// TEST-ONLY throwaway key (synthetic, never deployed).
    fn test_only_key() -> (Vec<u8>, CaptureKey) {
        let bytes: Vec<u8> = (1u8..=32).collect();
        let key = CaptureKey::new("test-only-k1".into(), Zeroizing::new(bytes.clone())).unwrap();
        (bytes, key)
    }

    #[test]
    fn hashes_each_line_like_an_event_and_dedups() {
        let (raw, key) = test_only_key();
        let input = b"example-pw\r\nexample-pw\n\n  spaced  \nlast-no-newline".as_slice();
        let (list, summary) = build(&key, "scs", input).unwrap();
        let mut expected: Vec<String> = ["example-pw", "  spaced  ", "last-no-newline"]
            .iter()
            .map(|p| hmac_sha256_hex(&raw, p.as_bytes()))
            .collect();
        expected.sort();
        assert_eq!(list.hmac_sha256, expected);
        // Same value as an auth.attempt capture of that password under the same key.
        let event = crate::capture::PasswordPolicy::HmacSha256(std::sync::Arc::new(
            CaptureKey::new("test-only-k1".into(), Zeroizing::new(raw.clone())).unwrap(),
        ))
        .password(b"example-pw", 10, false);
        assert!(
            list.hmac_sha256
                .contains(event.hmac_sha256.as_ref().unwrap())
        );
        assert_eq!(
            summary,
            Summary {
                hashed: 4,
                distinct: 3,
                blank: 1,
                too_long: 0,
                lf_stripped: 3,
                crlf_stripped: 1,
                bom_stripped: false,
            }
        );
        assert_eq!(list.key_id, "test-only-k1");
        assert_eq!(list.tenant, "scs");
        assert_eq!(list.format, FORMAT);
        assert_eq!(list.count, 3);
    }

    #[test]
    fn skips_over_long_lines_and_keeps_reading() {
        let (raw, key) = test_only_key();
        let mut input: Vec<u8> = std::iter::repeat_n(b'x', MAX_PASSWORD_BYTES).collect();
        input.push(b'\n');
        input.extend(std::iter::repeat_n(b'y', MAX_PASSWORD_BYTES + 1));
        input.extend_from_slice(b"\r\n");
        input.extend(std::iter::repeat_n(b'z', 3 * MAX_PASSWORD_BYTES));
        input.extend_from_slice(b"\nafter\n");
        let (list, summary) = build(&key, "scs", input.as_slice()).unwrap();
        assert_eq!(summary.too_long, 2);
        assert_eq!(summary.hashed, 2);
        let mut expected = vec![
            hmac_sha256_hex(&raw, &[b'x'; MAX_PASSWORD_BYTES]),
            hmac_sha256_hex(&raw, b"after"),
        ];
        expected.sort();
        assert_eq!(list.hmac_sha256, expected);
    }

    #[test]
    fn output_never_contains_the_input() {
        let (_, key) = test_only_key();
        let (list, _) = build_at(
            &key,
            "scs",
            b"Synthetic-Pass-1\n".as_slice(),
            "2026-12-03T00:00:00.000Z",
        )
        .unwrap();
        let json = serde_json::to_string(&list).unwrap();
        assert!(!json.contains("Synthetic-Pass-1"));
        assert!(json.starts_with(
            r#"{"format":"chimera.password-suppression/1","tenant":"scs","key_id":"test-only-k1","generated_at":"2026-12-03T00:00:00.000Z","count":1,"hmac_sha256":["#
        ));
    }

    #[test]
    fn generated_at_is_utc_with_z() {
        let (_, key) = test_only_key();
        let (list, _) = build(&key, "scs", b"a\n".as_slice()).unwrap();
        assert!(list.generated_at.ends_with('Z'), "{}", list.generated_at);
        assert!(chimera_event::timestamp::parse_rfc3339(&list.generated_at).is_ok());
    }

    #[test]
    fn a_leading_bom_is_stripped_and_reported_and_nothing_else_is_changed() {
        let (raw, key) = test_only_key();
        // BOM only at the very start; a BOM later is part of the password, as are case and spaces.
        let input = b"\xEF\xBB\xBFAdmin\r\n\xEF\xBB\xBFadmin\n ADMIN \n%41\n".as_slice();
        let (list, summary) = build(&key, "scs", input).unwrap();
        assert!(summary.bom_stripped);
        assert_eq!((summary.lf_stripped, summary.crlf_stripped), (3, 1));
        let mut expected: Vec<String> = [
            b"Admin".as_slice(),
            b"\xEF\xBB\xBFadmin",
            b" ADMIN ",
            b"%41",
        ]
        .iter()
        .map(|p| hmac_sha256_hex(&raw, p))
        .collect();
        expected.sort();
        assert_eq!(list.hmac_sha256, expected);
        assert_eq!(list.count, 4);
        // A BOM-only first line is blank.
        let (list, summary) = build(&key, "scs", b"\xEF\xBB\xBF\nx".as_slice()).unwrap();
        assert!(summary.bom_stripped);
        assert_eq!((summary.blank, list.count), (1, 1));
        // A lone CR is part of the password, and the first line may be a full MAX_PASSWORD_BYTES after a BOM.
        let mut input = BOM.to_vec();
        input.extend(std::iter::repeat_n(b'q', MAX_PASSWORD_BYTES));
        input.extend_from_slice(b"\r\nx\r");
        let (list, summary) = build(&key, "scs", input.as_slice()).unwrap();
        assert_eq!(summary.too_long, 0);
        let mut expected = vec![
            hmac_sha256_hex(&raw, &[b'q'; MAX_PASSWORD_BYTES]),
            hmac_sha256_hex(&raw, b"x\r"),
        ];
        expected.sort();
        assert_eq!(list.hmac_sha256, expected);
    }

    #[test]
    fn values_are_sorted_distinct_lowercase_hex_and_count_matches() {
        let (_, key) = test_only_key();
        let input: String = (0..500).map(|i| format!("pw-{}\n", i % 300)).collect();
        let (list, summary) = build(&key, "scs", input.as_bytes()).unwrap();
        assert_eq!(list.count, 300);
        assert_eq!(list.count, list.hmac_sha256.len());
        assert_eq!(summary.distinct, 300);
        assert!(list.hmac_sha256.windows(2).all(|w| w[0] < w[1]));
        assert!(list.hmac_sha256.iter().all(|v| {
            v.len() == 64
                && v.bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        }));
    }

    #[test]
    fn more_than_the_limit_is_an_error_never_a_truncated_list() {
        let (_, key) = test_only_key();
        let at_limit: String = (0..MAX_VALUES).map(|i| format!("{i}\n")).collect();
        let (list, _) = build(&key, "scs", at_limit.as_bytes()).unwrap();
        assert_eq!(list.count, MAX_VALUES);
        // The largest list stays well under the SIEM's 8 MiB file limit.
        assert!(serde_json::to_vec(&list).unwrap().len() < 8 * 1024 * 1024);
        let over = format!("{at_limit}one-more\n");
        let err = build(&key, "scs", over.as_bytes()).unwrap_err();
        assert!(err.to_string().contains("100000"), "{err}");
        // Duplicates do not count towards the limit.
        let dups = format!("{at_limit}0\n1\n");
        assert!(build(&key, "scs", dups.as_bytes()).is_ok());
    }
}
