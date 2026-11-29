//! Decoy persona text (issue #19): banners, hostnames, page titles and server headers are shown to attackers, so
//! they must never carry credentials, secrets or key material. Every login on a chimera decoy fails, so there is no
//! reason for a persona to mention one.
//!
//! [`credential_like`] is checked when the configuration is loaded; `tests/no_real_credentials.rs` applies the
//! repository-wide rules (secret patterns, placeholder conventions, address ranges) in CI.

use crate::redact;

/// Password words that are unambiguous anywhere inside a token (`adminpassword`, `passwords`).
const PASSWORD_STEMS: &[&str] = &["password", "passwd", "passphrase", "passcode", "credential"];

/// Short password and secret words that count only as a whole token (`pass:` and `pw` fail; `compass`, `passage`,
/// `bypass` and `secretary` pass).
const WHOLE_WORDS: &[&str] = &[
    "pass", "pwd", "pw", "psw", "pwds", "secret", "secrets", "token", "tokens", "apikey", "apikeys",
];

/// Pairs of consecutive tokens (`API key`, `api_key`, `api-key`, `private key`).
const WORD_PAIRS: &[(&str, &str)] = &[
    ("api", "key"),
    ("api", "keys"),
    ("private", "key"),
    ("secret", "key"),
];

/// Number of decoding rounds applied before matching (percent, quoted-printable, entity and escape forms).
const DECODE_ROUNDS: usize = 3;

/// Shortest run of key-like characters (`[A-Za-z0-9+=_-]`, with both letters and digits) treated as key material.
/// `/` separates runs, so paths and URLs are read segment by segment.
pub const KEY_LIKE_RUN: usize = 24;

/// Why `text` looks like it carries a credential or secret, or `None` when it does not.
///
/// Words are matched as whole tokens: the text is split on anything that is not a letter or digit, and again at
/// lower-to-upper case and letter-digit boundaries (`adminPassword`, `pass123`). Long, unambiguous stems
/// (`password`, `credential`, ...) also match inside a token. Encoded forms are decoded first.
pub fn credential_like(text: &str) -> Option<&'static str> {
    let mut views = vec![text.as_bytes().to_vec()];
    for _ in 0..DECODE_ROUNDS {
        let next = redact::decode_once(views.last().map(Vec::as_slice).unwrap_or_default());
        if views.contains(&next) {
            break;
        }
        views.push(next);
    }
    for view in &views {
        let view = String::from_utf8_lossy(view);
        if let Some(why) = word_match(&tokens(&view)) {
            return Some(why);
        }
    }
    if redact::encoded_runs_mention(text.as_bytes()) {
        return Some("mentions a password (encoded)");
    }
    if has_userinfo(text) {
        return Some("contains a user:password@ pair");
    }
    if has_key_like_run(text) {
        return Some("contains a key-like run of letters and digits");
    }
    None
}

/// Lower-case tokens, split on non-alphanumerics, lower-to-upper case changes and letter-digit boundaries.
fn tokens(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    for word in text.split(|c: char| !c.is_alphanumeric()) {
        let mut current = String::new();
        let mut prev: Option<char> = None;
        for c in word.chars() {
            let boundary = prev.is_some_and(|p| {
                (p.is_lowercase() && c.is_uppercase()) || (p.is_alphabetic() != c.is_alphabetic())
            });
            if boundary && !current.is_empty() {
                out.push(std::mem::take(&mut current));
            }
            current.extend(c.to_lowercase());
            prev = Some(c);
        }
        if !current.is_empty() {
            out.push(current);
        }
    }
    out
}

fn word_match(tokens: &[String]) -> Option<&'static str> {
    for t in tokens {
        if PASSWORD_STEMS.iter().any(|s| t.contains(s)) || WHOLE_WORDS.contains(&t.as_str()) {
            return Some("mentions a password, secret, token, API key or credential");
        }
    }
    let joined: Vec<String> = tokens
        .windows(2)
        .map(|w| format!("{}{}", w[0], w[1]))
        .collect();
    if tokens
        .windows(2)
        .any(|w| WORD_PAIRS.contains(&(w[0].as_str(), w[1].as_str())))
        || joined.iter().any(|j| j == "apikey")
    {
        return Some("mentions a password, secret, token, API key or credential");
    }
    None
}

/// `name:value@` with no spaces, slashes or `@` in either part.
fn has_userinfo(text: &str) -> bool {
    text.split(|c: char| c.is_whitespace() || c == '/')
        .any(|word| match word.split_once('@') {
            Some((before, _)) => before
                .split_once(':')
                .is_some_and(|(user, pass)| !user.is_empty() && !pass.is_empty()),
            None => false,
        })
}

fn has_key_like_run(text: &str) -> bool {
    let key_char = |c: char| c.is_ascii_alphanumeric() || "+=_-".contains(c);
    text.split(|c: char| !key_char(c)).any(|run| {
        run.len() >= KEY_LIKE_RUN
            && run.chars().any(|c| c.is_ascii_digit())
            && run.chars().any(|c| c.is_ascii_alphabetic())
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ordinary_persona_text_passes() {
        for ok in [
            "",
            "router",
            "Router Login",
            "httpd",
            "lighttpd/1.4.59",
            "BusyBox v1.36.1 (2023-01-03 10:00:00 UTC) built-in shell (ash)",
            "Unauthorised access is prohibited.\nAll activity is monitored.",
            "edge-gw-01.example.test",
            "Admin Console",
            "compass",
            "Passage to the admin console",
            "Bypass mode disabled",
            "Secretary office printer",
            "Tokenring gateway",
            "Keyboard-interactive login",
            "passport office",
            "Unauthorised access is prohibited",
        ] {
            assert_eq!(credential_like(ok), None, "{ok:?}");
        }
    }

    #[test]
    fn credential_like_text_is_refused() {
        for bad in [
            "default password: admin",
            "Default PASS is 1234",
            "pwd=letmein",
            "login with pw abc",
            "cGFzc3dvcmQ9YWRtaW4=",
            "pass%77ord",
            "API key inside",
            "x-api-key",
            "secret sauce",
            "session token here",
            "admin:admin@router",
            "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIC0123456789abcdef",
            "Credentials are on the sticker",
            "Private Key follows",
            "password",
            "passwd",
            "pass:",
            "pass: 1234",
            "Passwords are reset monthly",
            "adminPassword",
            "pass123",
            "PWD",
            "api_key",
            "ApiKey",
            "secret",
            "pass&#119;ord",
            "PASSWORD",
        ] {
            assert!(credential_like(bad).is_some(), "{bad:?}");
        }
    }
}
