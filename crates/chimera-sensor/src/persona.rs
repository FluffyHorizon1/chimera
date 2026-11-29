//! Decoy persona text (issue #19): banners, hostnames, page titles and server headers are shown to attackers, so
//! they must never carry credentials, secrets or key material. Every login on a chimera decoy fails, so there is no
//! reason for a persona to mention one.
//!
//! [`credential_like`] is checked when the configuration is loaded; `tests/no_real_credentials.rs` applies the
//! repository-wide rules (secret patterns, placeholder conventions, address ranges) in CI.

use crate::redact;

/// Words that suggest a credential or secret, matched case-insensitively anywhere in the text. Password markers
/// (`pass`, `pwd`, `psw`, `pw`, also encoded) come from [`redact::may_mention_password`].
const SECRET_WORDS: &[&str] = &[
    "secret",
    "token",
    "apikey",
    "api-key",
    "api_key",
    "api key",
    "credential",
    "private key",
    "passphrase",
];

/// Shortest run of key-like characters (`[A-Za-z0-9+=_-]`, with both letters and digits) treated as key material.
/// `/` separates runs, so paths and URLs are read segment by segment.
pub const KEY_LIKE_RUN: usize = 24;

/// Why `text` looks like it carries a credential or secret, or `None` when it does not.
pub fn credential_like(text: &str) -> Option<&'static str> {
    if redact::may_mention_password(text.as_bytes()) {
        return Some("mentions a password");
    }
    let lower = text.to_ascii_lowercase();
    if SECRET_WORDS.iter().any(|w| lower.contains(w)) {
        return Some("mentions a secret, token, API key or credential");
    }
    if has_userinfo(text) {
        return Some("contains a user:password@ pair");
    }
    if has_key_like_run(text) {
        return Some("contains a key-like run of letters and digits");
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
        ] {
            assert!(credential_like(bad).is_some(), "{bad:?}");
        }
    }
}
