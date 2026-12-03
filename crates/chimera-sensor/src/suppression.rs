//! Common-password suppression list for the SIEM (#125).
//!
//! The SIEM can ignore credential fingerprints of very common passwords, so that they do not inflate reuse or spray
//! grouping. `chimera-sensor hmac-passwords` HMACs a list of such passwords under this deployment's capture key
//! (`capture.key_file` + `capture.key_id`), so the SIEM receives only the values it already sees in
//! `auth.attempt` events, never the passwords. See `docs/SIEM_MAPPING.md`, "Common-password suppression".
//!
//! **Input.** One password per line, as bytes. A trailing `\n` or `\r\n` is removed; nothing else is changed, so
//! leading and trailing spaces are part of the password. Blank lines are skipped. Lines longer than
//! [`MAX_PASSWORD_BYTES`] are skipped and counted. Input is read in bounded lines and never logged, printed, kept
//! after hashing or written to the spool.
//!
//! **Output.** One JSON object (see [`SuppressionList`]): the format name, `tenant`, `key_id` and the distinct
//! lowercase hex HMAC-SHA256 values, sorted, so the same list and key always give the same file.

use std::collections::BTreeSet;
use std::io::{BufRead, Read};

use anyhow::{Context, Result};
use serde::Serialize;
use zeroize::Zeroizing;

use crate::capture::CaptureKey;

/// Longest password line accepted, in bytes (the largest `telnet.max_line_bytes`). Decoys hash at most the bytes
/// they kept, so a longer entry could never match an event.
pub const MAX_PASSWORD_BYTES: usize = 4096;

/// Format name of the output file.
pub const FORMAT: &str = "chimera.password-suppression/1";

/// The file handed to the SIEM.
#[derive(Debug, Serialize)]
pub struct SuppressionList {
    pub format: &'static str,
    pub tenant: String,
    pub key_id: String,
    /// Distinct lowercase hex HMAC-SHA256 values, sorted.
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
}

/// HMAC every password line of `input` under `key`.
pub fn build(
    key: &CaptureKey,
    tenant: &str,
    mut input: impl BufRead,
) -> Result<(SuppressionList, Summary)> {
    let mut values = BTreeSet::new();
    let mut summary = Summary::default();
    let mut line = Zeroizing::new(Vec::new());
    loop {
        line.clear();
        // Read at most one byte past the limit, so an over-long line is detected without buffering all of it.
        let limit = (MAX_PASSWORD_BYTES + 2) as u64;
        let n = (&mut input)
            .take(limit)
            .read_until(b'\n', &mut line)
            .context("reading the password list")?;
        if n == 0 {
            break;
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
            if end > 0 && line[end - 1] == b'\r' {
                end -= 1;
            }
        }
        let password = &line[..end];
        if password.len() > MAX_PASSWORD_BYTES {
            summary.too_long += 1;
        } else if password.is_empty() {
            summary.blank += 1;
        } else {
            summary.hashed += 1;
            values.insert(key.hmac_hex(password));
        }
    }
    summary.distinct = values.len() as u64;
    Ok((
        SuppressionList {
            format: FORMAT,
            tenant: tenant.to_owned(),
            key_id: key.key_id().to_owned(),
            hmac_sha256: values.into_iter().collect(),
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
                too_long: 0
            }
        );
        assert_eq!(list.key_id, "test-only-k1");
        assert_eq!(list.tenant, "scs");
        assert_eq!(list.format, FORMAT);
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
        let (list, _) = build(&key, "scs", b"Synthetic-Pass-1\n".as_slice()).unwrap();
        let json = serde_json::to_string(&list).unwrap();
        assert!(!json.contains("Synthetic-Pass-1"));
        assert!(json.starts_with(r#"{"format":"chimera.password-suppression/1","tenant":"scs","key_id":"test-only-k1","hmac_sha256":["#));
    }
}
