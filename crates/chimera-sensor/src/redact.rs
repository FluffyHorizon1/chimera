//! Capture redaction rules for modes other than `plain`.
//!
//! The rules are deliberately fail-safe: a false positive only withholds data from an event, so whenever a request
//! part may carry a password, or cannot be inspected, it is withheld (bodies) or replaced with `REDACTED` (target
//! parts and header values). Field names are checked as written and after undoing common encodings, repeatedly.

use base64::Engine as _;
use base64::alphabet;
use base64::engine::DecodePaddingMode;
use base64::engine::general_purpose::{GeneralPurpose, GeneralPurposeConfig};

/// Replacement for a withheld value.
pub const REDACTED: &[u8] = b"REDACTED";

/// Substrings that mark text as password-related (case-insensitive): `passwd`, `user_password`, `pwd1`,
/// `PassPhrase`, ...
const MARKERS: &[&[u8]] = &[b"pass", b"pwd", b"psw"];

/// Short names that mark a field as a password only as a whole word (`pw=`, `"pw":`).
const SHORT_NAMES: &[&[u8]] = &[b"pw"];

/// Rounds of decoding applied to find a hidden name (`%2570` is `%70` is `p`).
const DECODE_ROUNDS: usize = 3;

/// Shortest base64 or hex run that is decoded and checked.
const MIN_TOKEN: usize = 6;

/// The tail of a body that was cut while reading is checked for the start of a name or an escape.
const TAIL: usize = 8;

fn contains_ignore_case(haystack: &[u8], needle: &[u8]) -> bool {
    haystack.len() >= needle.len()
        && haystack
            .windows(needle.len())
            .any(|w| w.eq_ignore_ascii_case(needle))
}

fn has_word(haystack: &[u8], word: &[u8]) -> bool {
    let n = word.len();
    haystack.len() >= n
        && (0..=haystack.len() - n).any(|i| {
            haystack[i..i + n].eq_ignore_ascii_case(word)
                && (i == 0 || !haystack[i - 1].is_ascii_alphanumeric())
                && haystack
                    .get(i + n)
                    .is_none_or(|b| !b.is_ascii_alphanumeric())
        })
}

/// Whether `text`, exactly as given, contains a password marker.
fn mentions(text: &[u8]) -> bool {
    MARKERS.iter().any(|m| contains_ignore_case(text, m))
        || SHORT_NAMES.iter().any(|w| has_word(text, w))
}

fn hex(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn hex2(h: u8, l: u8) -> Option<u8> {
    Some(hex(h)? << 4 | hex(l)?)
}

/// One round of undoing escapes that can spell a byte: `%XX`, quoted-printable `=XX` and soft line breaks,
/// `\xXX`, `\u00XX`, `&#NN;` and `&#xXX;`. NUL bytes are dropped, so UTF-16 text reads as ASCII. Anything that is
/// not a complete escape is kept as is.
pub fn decode_once(s: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(s.len());
    let mut i = 0;
    while i < s.len() {
        let rest = &s[i..];
        let (byte, used) = match rest {
            [b'%' | b'=', h, l, ..] if hex2(*h, *l).is_some() => (hex2(*h, *l), 3),
            [b'=', b'\r', b'\n', ..] => (None, 3),
            [b'=', b'\n', ..] => (None, 2),
            [b'\\', b'x' | b'X', h, l, ..] if hex2(*h, *l).is_some() => (hex2(*h, *l), 4),
            [b'\\', b'u' | b'U', b'0', b'0', h, l, ..] if hex2(*h, *l).is_some() => {
                (hex2(*h, *l), 6)
            }
            [b'&', b'#', ..] => match numeric_entity(rest) {
                Some((b, n)) => (Some(b), n),
                None => (Some(b'&'), 1),
            },
            [0, ..] => (None, 1),
            [b, ..] => (Some(*b), 1),
            [] => unreachable!("loop condition"),
        };
        if let Some(b) = byte {
            out.push(b);
        }
        i += used;
    }
    out
}

/// `&#NN;` or `&#xXX;` for a value below 256: `(byte, length)`.
fn numeric_entity(s: &[u8]) -> Option<(u8, usize)> {
    let (digits, radix, start) = match s.get(2)? {
        b'x' | b'X' => (&s[3..], 16, 3),
        _ => (&s[2..], 10, 2),
    };
    let len = digits
        .iter()
        .take(8)
        .take_while(|b| b.is_ascii_hexdigit())
        .count();
    if len == 0 || digits.get(len) != Some(&b';') {
        return None;
    }
    let text = std::str::from_utf8(&digits[..len]).ok()?;
    let value = u32::from_str_radix(text, radix).ok()?;
    Some((u8::try_from(value).ok()?, start + len + 1))
}

const B64_CONFIG: GeneralPurposeConfig = GeneralPurposeConfig::new()
    .with_decode_allow_trailing_bits(true)
    .with_decode_padding_mode(DecodePaddingMode::Indifferent);
const B64_STD: GeneralPurpose = GeneralPurpose::new(&alphabet::STANDARD, B64_CONFIG);
const B64_URL: GeneralPurpose = GeneralPurpose::new(&alphabet::URL_SAFE, B64_CONFIG);

fn is_b64(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'-' | b'_')
}

/// Whether any base64 or hex run in `s`, decoded at any alignment, mentions a password marker.
pub fn encoded_runs_mention(s: &[u8]) -> bool {
    let mut i = 0;
    while i < s.len() {
        if !is_b64(s[i]) {
            i += 1;
            continue;
        }
        let len = s[i..].iter().take_while(|&&b| is_b64(b)).count();
        let run = &s[i..i + len];
        i += len;
        if len < MIN_TOKEN {
            continue;
        }
        for offset in 0..4.min(len) {
            let t = &run[offset..];
            let t = &t[..t.len() - t.len() % 4];
            for engine in [&B64_STD, &B64_URL] {
                if let Ok(decoded) = engine.decode(t)
                    && (mentions(&decoded) || mentions(&decode_once(&decoded)))
                {
                    return true;
                }
            }
        }
        if run.iter().all(u8::is_ascii_hexdigit) {
            for offset in 0..2.min(len) {
                let decoded: Vec<u8> = run[offset..]
                    .as_chunks::<2>()
                    .0
                    .iter()
                    .filter_map(|&[h, l]| hex2(h, l))
                    .collect();
                if mentions(&decoded) {
                    return true;
                }
            }
        }
    }
    false
}

/// Whether `text` may mention a password: as written, after up to [`DECODE_ROUNDS`] rounds of [`decode_once`], or
/// inside a base64 or hex run.
pub fn may_mention_password(text: &[u8]) -> bool {
    if mentions(text) || encoded_runs_mention(text) {
        return true;
    }
    let mut current = text.to_vec();
    for _ in 0..DECODE_ROUNDS {
        let next = decode_once(&current);
        if next == current {
            break;
        }
        if mentions(&next) || encoded_runs_mention(&next) {
            return true;
        }
        current = next;
    }
    false
}

/// Exact field names that select a password (also checked after decoding).
const PASS_KEYS: &[&str] = &["password", "pass", "passwd", "pwd", "pw", "psw"];

/// Whether a field name is password-like.
pub fn is_password_like_key(key: &[u8]) -> bool {
    let exact = |k: &[u8]| {
        PASS_KEYS
            .iter()
            .any(|p| k.eq_ignore_ascii_case(p.as_bytes()))
    };
    exact(key) || exact(&decode_once(key)) || may_mention_password(key)
}

/// Whether a body must be withheld outside `plain`. True when it may carry a password, or when it cannot be
/// inspected:
///
/// - any marker in the body, as written or decoded (forms, JSON, XML, multipart part headers and base64 or
///   quoted-printable part bodies alike);
/// - a `Content-Encoding` other than `identity`, or compressed data (gzip, zlib, zip, bzip2, xz, 7z) anywhere in it;
/// - a declared charset that is not ASCII-compatible (UTF-16, UTF-32, UTF-7, UCS-2/4);
/// - a body cut short while reading whose last bytes could start a name or an escape.
pub fn withhold_body(
    content_type: Option<&[u8]>,
    content_encoding: Option<&[u8]>,
    body: &[u8],
    cut_while_reading: bool,
) -> bool {
    if body.is_empty() {
        return false;
    }
    if content_encoding.is_some_and(|ce| {
        let ce = trim(ce);
        !ce.is_empty() && !ce.eq_ignore_ascii_case(b"identity")
    }) {
        return true;
    }
    if content_type.is_some_and(|ct| {
        [
            &b"utf-16"[..],
            b"utf16",
            b"utf-32",
            b"utf32",
            b"utf-7",
            b"utf7",
            b"ucs-2",
            b"ucs-4",
            b"ucs2",
            b"ucs4",
        ]
        .iter()
        .any(|cs| contains_ignore_case(ct, cs))
    }) {
        return true;
    }
    if contains_compressed(body) {
        return true;
    }
    if may_mention_password(body) {
        return true;
    }
    cut_while_reading && tail_is_ambiguous(body)
}

fn trim(mut s: &[u8]) -> &[u8] {
    while let [b' ' | b'\t', rest @ ..] = s {
        s = rest;
    }
    while let [rest @ .., b' ' | b'\t'] = s {
        s = rest;
    }
    s
}

/// Signatures of compressed or archived data, whose contents cannot be inspected.
const COMPRESSED: &[&[u8]] = &[
    b"\x1f\x8b\x08",       // gzip
    b"PK\x03\x04",         // zip
    b"BZh",                // bzip2 (with a block size digit, checked below)
    b"\xfd7zXZ\x00",       // xz
    b"7z\xbc\xaf\x27\x1c", // 7z
    b"\x28\xb5\x2f\xfd",   // zstd
];

fn contains_compressed(body: &[u8]) -> bool {
    let zlib = body.len() >= 2 && body[0] == 0x78 && matches!(body[1], 0x01 | 0x5e | 0x9c | 0xda);
    zlib || COMPRESSED.iter().any(|sig| {
        body.windows(sig.len()).enumerate().any(|(i, w)| {
            w == *sig
                && (*sig != b"BZh" || body.get(i + 3).is_some_and(|d| (b'1'..=b'9').contains(d)))
        })
    })
}

/// Whether the end of a cut body could be the start of a password name or of an escape that spells one.
fn tail_is_ambiguous(body: &[u8]) -> bool {
    let tail = &body[body.len().saturating_sub(TAIL)..];
    if tail
        .iter()
        .any(|b| matches!(b, b'%' | b'=' | b'\\' | b'&' | 0))
    {
        return true;
    }
    MARKERS.iter().chain(SHORT_NAMES).any(|m| {
        (1..m.len())
            .any(|n| tail.len() >= n && tail[tail.len() - n..].eq_ignore_ascii_case(&m[..n]))
    })
}

/// Parameter names that carry a secret other than a password (tokens, API keys, session identifiers, signatures).
/// A name matches when, decoded and lowercased, it equals one of these or ends with one after `_`, `-` or `.`
/// (`access_token`, `client_secret`, `x-api-key`).
const SECRET_KEYS: &[&str] = &[
    "token",
    "secret",
    "apikey",
    "api_key",
    "api-key",
    "key",
    "auth",
    "authorization",
    "credential",
    "credentials",
    "session",
    "sessionid",
    "session_id",
    "sid",
    "jsessionid",
    "phpsessid",
    "sig",
    "signature",
    "otp",
    "code",
];

/// Whether a parameter name carries a secret other than a password ([`SECRET_KEYS`]).
pub fn is_secret_like_key(key: &[u8]) -> bool {
    let matches = |k: &[u8]| {
        let k = String::from_utf8_lossy(k).to_ascii_lowercase();
        let k = k.trim_end_matches("[]");
        SECRET_KEYS.iter().any(|s| {
            k == *s
                || k.strip_suffix(s)
                    .is_some_and(|head| head.ends_with(['_', '-', '.', '[']))
                || k.strip_suffix(']')
                    .and_then(|k| k.strip_suffix(s))
                    .is_some_and(|head| head.ends_with('['))
        })
    };
    matches(key) || matches(&decode_once(key))
}

/// Redact a request target; `None` when nothing changed.
///
/// - The user information of an absolute-form target (`http://user:secret@host/`) is replaced.
/// - In the query, fragment and path parameters (after the first `?`, `#` or `;`), every `name=value` part whose
///   name is secret-like ([`is_secret_like_key`]) has its value replaced, in every capture mode.
/// - With `passwords` (every mode except `plain`), every `name=value` part whose name or value may mention a
///   password has its value replaced, and every bare part that may mention one is replaced whole.
///
/// Parts are split at `&`, `;`, `#` and `?`.
pub fn redact_target(target: &[u8], passwords: bool) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(target.len());
    let mut changed = false;
    let mut rest = target;

    // Absolute form: scheme "://" authority.
    if let Some(p) = find(rest, b"://")
        && rest[..p]
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || b"+-.".contains(b))
    {
        let auth_start = p + 3;
        let auth_len = rest[auth_start..]
            .iter()
            .position(|b| matches!(b, b'/' | b'?' | b'#'))
            .unwrap_or(rest.len() - auth_start);
        let authority = &rest[auth_start..auth_start + auth_len];
        out.extend_from_slice(&rest[..auth_start]);
        if let Some(at) = authority.iter().rposition(|&b| b == b'@') {
            out.extend_from_slice(REDACTED);
            out.extend_from_slice(&authority[at..]);
            changed = true;
        } else {
            out.extend_from_slice(authority);
        }
        rest = &rest[auth_start + auth_len..];
    }

    let split = rest
        .iter()
        .position(|b| matches!(b, b'?' | b'#' | b';'))
        .unwrap_or(rest.len());
    out.extend_from_slice(&rest[..split]);
    let mut parts = &rest[split..];
    while let [sep, tail @ ..] = parts {
        out.push(*sep);
        let len = tail
            .iter()
            .position(|b| matches!(b, b'&' | b';' | b'#' | b'?'))
            .unwrap_or(tail.len());
        let part = &tail[..len];
        match part.iter().position(|&b| b == b'=') {
            Some(eq) => {
                let (key, value) = (&part[..eq], &part[eq + 1..]);
                if is_secret_like_key(key)
                    || (passwords && (is_password_like_key(key) || may_mention_password(value)))
                {
                    out.extend_from_slice(key);
                    out.push(b'=');
                    out.extend_from_slice(REDACTED);
                    changed = true;
                } else {
                    out.extend_from_slice(part);
                }
            }
            None if passwords && !part.is_empty() && may_mention_password(part) => {
                out.extend_from_slice(REDACTED);
                changed = true;
            }
            None => out.extend_from_slice(part),
        }
        parts = &tail[len..];
    }
    changed.then_some(out)
}

fn find(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack.windows(needle.len()).position(|w| w == needle)
}

/// Whether a header value must be withheld outside `plain`: always for `Authorization` and
/// `Proxy-Authorization`, and for any header whose name is password-like or whose value may mention a password.
pub fn withhold_header(name: &[u8], value: &[u8]) -> bool {
    name.eq_ignore_ascii_case(b"authorization")
        || name.eq_ignore_ascii_case(b"proxy-authorization")
        || is_password_like_key(name)
        || may_mention_password(value)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn plain_markers_and_short_names() {
        for s in [
            &b"password=x"[..],
            b"{\"PassWord\":1}",
            b"user_pwd",
            b"psw1",
            b"pw=1",
            b"{\"pw\":1}",
        ] {
            assert!(may_mention_password(s), "{}", String::from_utf8_lossy(s));
        }
        for s in [
            &b"q=abc"[..],
            b"user=root",
            b"pwa=1",
            b"upwards",
            b"GET / HTTP/1.1",
        ] {
            assert!(!may_mention_password(s), "{}", String::from_utf8_lossy(s));
        }
    }

    #[test]
    fn encoded_names_are_found() {
        for s in [
            &b"%70ass=x"[..],
            b"%2570ass=x",               // double percent-encoding
            b"=70ass=x",                 // quoted-printable
            b"pa=\r\nss",                // quoted-printable soft line break
            b"\\x70ass",                 // C-style
            b"\\u0070ass",               // JSON
            b"&#112;ass",                // HTML decimal
            b"&#x70;ass",                // HTML hex
            b"p\0a\0s\0s\0",             // UTF-16LE
            b"cGFzc3dvcmQ=",             // base64 "password"
            b"x=cGFzc3dvcmQ",            // base64 without padding
            b"ZZcGFzc3dvcmQ",            // base64 at another alignment
            b"70617373776f7264",         // hex "password"
            b"=?utf-8?b?cGFzc3dvcmQ=?=", // RFC 2047 encoded word
            b"=?utf-8?q?=70assword?=",
            b"name*=utf-8''%70assword", // RFC 2231
        ] {
            assert!(may_mention_password(s), "{}", String::from_utf8_lossy(s));
        }
    }

    #[test]
    fn multipart_parts_with_password_names_or_encoded_values() {
        let body = b"--b\r\nContent-Disposition: form-data; name=\"user\"\r\n\r\nroot\r\n\
--b\r\nContent-Disposition: form-data; name=\"=?utf-8?b?cGFzc3dvcmQ=?=\"\r\n\
Content-Transfer-Encoding: base64\r\n\r\naHVudGVyMg==\r\n--b--\r\n";
        assert!(withhold_body(
            Some(b"multipart/form-data; boundary=b"),
            None,
            body,
            false
        ));
        let benign = b"--b\r\nContent-Disposition: form-data; name=\"file\"; filename=\"a.txt\"\r\n\r\nhello\r\n--b--\r\n";
        assert!(!withhold_body(
            Some(b"multipart/form-data; boundary=b"),
            None,
            benign,
            false
        ));
    }

    #[test]
    fn uninspectable_bodies_are_withheld() {
        assert!(withhold_body(None, Some(b"gzip"), b"anything", false));
        assert!(withhold_body(
            None,
            Some(b"identity, br"),
            b"anything",
            false
        ));
        assert!(!withhold_body(None, Some(b"identity"), b"q=abc", false));
        assert!(withhold_body(
            Some(b"text/plain; charset=UTF-16"),
            None,
            b"q",
            false
        ));
        assert!(withhold_body(None, None, b"\x1f\x8b\x08\x00rest", false));
        assert!(withhold_body(
            None,
            None,
            b"--b\r\n\r\nPK\x03\x04zip",
            false
        ));
        assert!(withhold_body(None, None, b"\x78\x9cdata", false));
        assert!(!withhold_body(None, None, b"", true));
    }

    #[test]
    fn cut_bodies_with_an_ambiguous_tail_are_withheld() {
        assert!(withhold_body(None, None, b"q=abc&pa", true));
        assert!(withhold_body(None, None, b"q=abc&x%7", true));
        assert!(withhold_body(None, None, b"aaaaaaaaaaaaq=", true));
        assert!(!withhold_body(None, None, b"aaaaaaaaaaaaaaaa", true));
        assert!(
            !withhold_body(None, None, b"q=abc&pa", false),
            "not cut: nothing follows"
        );
    }

    #[test]
    fn targets() {
        let r = |t: &[u8]| redact_target(t, true).map(|v| String::from_utf8(v).unwrap());
        assert_eq!(
            r(b"/login?user=a&pass=s&x=1").unwrap(),
            "/login?user=a&pass=REDACTED&x=1"
        );
        assert_eq!(r(b"/login?user=a"), None);
        assert_eq!(r(b"/login"), None);
        assert_eq!(r(b"/a#pass=s").unwrap(), "/a#pass=REDACTED");
        assert_eq!(
            r(b"/a?x=1#user=a&pwd=s").unwrap(),
            "/a?x=1#user=a&pwd=REDACTED"
        );
        assert_eq!(r(b"/a;password=s").unwrap(), "/a;password=REDACTED");
        assert_eq!(r(b"/a?%70w=s").unwrap(), "/a?%70w=REDACTED");
        assert_eq!(r(b"/a?x=cGFzc3dvcmQ6cw").unwrap(), "/a?x=REDACTED");
        assert_eq!(r(b"/a?password").unwrap(), "/a?REDACTED");
        assert_eq!(
            r(b"http://user:secret@example.test/x?a=1").unwrap(),
            "http://REDACTED@example.test/x?a=1"
        );
        assert_eq!(r(b"http://example.test/x"), None);
        // The path itself is kept: it names a resource, not a value.
        assert_eq!(r(b"/password/reset"), None);
    }

    #[test]
    fn secret_parameters_are_redacted_in_every_mode() {
        for passwords in [true, false] {
            let r = |t: &[u8]| redact_target(t, passwords).map(|v| String::from_utf8(v).unwrap());
            for (input, want) in [
                ("/a?token=abc&x=1", "/a?token=REDACTED&x=1"),
                ("/a?access_token=abc", "/a?access_token=REDACTED"),
                ("/a?client_secret=abc", "/a?client_secret=REDACTED"),
                ("/a?API_KEY=abc", "/a?API_KEY=REDACTED"),
                ("/a?x-api-key=abc", "/a?x-api-key=REDACTED"),
                ("/a?apikey=abc", "/a?apikey=REDACTED"),
                ("/a;jsessionid=abc", "/a;jsessionid=REDACTED"),
                ("/a?PHPSESSID=abc", "/a?PHPSESSID=REDACTED"),
                ("/a?sig=abc&q=1", "/a?sig=REDACTED&q=1"),
                ("/a#auth=abc", "/a#auth=REDACTED"),
                ("/a?user[token]=abc", "/a?user[token]=REDACTED"),
                ("/a?%74oken=abc", "/a?%74oken=REDACTED"),
                ("http://u:p@example.test/", "http://REDACTED@example.test/"),
            ] {
                assert_eq!(
                    r(input.as_bytes()).as_deref(),
                    Some(want),
                    "{input} ({passwords})"
                );
            }
            for keep in [
                "/a?q=tokens",
                "/a?monkey=1",
                "/a?oauth_version=1",
                "/a?page=2",
            ] {
                assert_eq!(r(keep.as_bytes()), None, "{keep}");
            }
        }
        // Password parameters are left alone only in `plain`.
        assert_eq!(redact_target(b"/a?pass=s", false), None);
        assert!(redact_target(b"/a?pass=s", true).is_some());
    }

    #[test]
    fn headers() {
        assert!(withhold_header(b"Authorization", b"Bearer x"));
        assert!(withhold_header(b"proxy-authorization", b"x"));
        assert!(withhold_header(b"X-Password", b"x"));
        assert!(withhold_header(b"Cookie", b"sid=1; pass=x"));
        assert!(!withhold_header(b"Host", b"example.test"));
        assert!(!withhold_header(b"User-Agent", b"curl/8"));
    }

    #[test]
    fn decoding_is_bounded_and_total() {
        // Every two-byte input decodes without panicking.
        for a in 0..=255u8 {
            for b in 0..=255u8 {
                let _ = decode_once(&[a, b]);
                let _ = may_mention_password(&[b'&', b'#', a, b]);
            }
        }
        let big = vec![b'%'; 1 << 20];
        assert!(!may_mention_password(&big));
    }
}
