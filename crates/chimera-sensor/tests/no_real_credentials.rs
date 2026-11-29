//! No real credentials, secrets or addresses in the repository (issue #19; policy in CONTRIBUTING.md, "Synthetic
//! data only").
//!
//! Every tracked text file under the workspace root (sources, tests, docs, schemas, examples, packaging, CI) is
//! checked for:
//! - known secret formats (private keys, cloud and chat tokens) and key or certificate files;
//! - key material: a long hex run within four lines of the word "key" or "secret" must be labelled test-only, unless it is a
//!   published test vector; example configs and packaging carry no key-like values at all;
//! - e-mail addresses outside the reserved example domains (RFC 2606 / RFC 6761);
//! - IP addresses outside loopback, unspecified and the documentation ranges (RFC 5737, RFC 3849). Address
//!   classification tests may also use private, link-local and multicast ranges, in the files listed below.
//!
//! Decoy persona text (banners, hostnames, titles, server headers) is checked at configuration load
//! (`chimera_sensor::persona`).

#![allow(clippy::unwrap_used)]

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::{Path, PathBuf};

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..")
}

/// Directories never scanned: build output and VCS metadata.
const SKIP_DIRS: &[&str] = &["target", ".git"];

/// Files that carry no authored data (checksums only).
const SKIP_FILES: &[&str] = &["Cargo.lock"];

/// Files that test address classification and so may use private, link-local, multicast and broadcast addresses.
const CLASSIFICATION_FILES: &[&str] = &[
    "crates/chimera-sensor/src/bind.rs",
    "crates/chimera-sensor/src/config.rs",
];

/// Published test vectors: hashes, HMACs and signatures computed from documented test-only inputs.
const VECTOR_DIRS: &[&str] = &[
    "schemas/test-vectors/",
    "schemas/examples/",
    "crates/chimera-event/tests/golden/",
];

struct TextFile {
    rel: String,
    text: String,
}

fn collect(dir: &Path, root: &Path, out: &mut Vec<TextFile>) {
    for entry in std::fs::read_dir(dir).unwrap() {
        let entry = entry.unwrap();
        let path = entry.path();
        let name = entry.file_name().to_string_lossy().into_owned();
        if entry.file_type().unwrap().is_dir() {
            if !SKIP_DIRS.contains(&name.as_str()) {
                collect(&path, root, out);
            }
            continue;
        }
        let rel = path
            .strip_prefix(root)
            .unwrap()
            .to_string_lossy()
            .replace('\\', "/");
        if SKIP_FILES.contains(&name.as_str()) {
            continue;
        }
        // Binary files are checked by name only (see `no_key_or_certificate_files`).
        if let Ok(text) = std::fs::read_to_string(&path) {
            out.push(TextFile { rel, text });
        }
    }
}

fn files() -> Vec<TextFile> {
    let root = repo_root().canonicalize().unwrap();
    let mut out = Vec::new();
    collect(&root, &root, &mut out);
    assert!(
        out.iter().any(|f| f.rel == "CONTRIBUTING.md")
            && out
                .iter()
                .any(|f| f.rel == "crates/chimera-sensor/src/telnet.rs"),
        "scan did not find the repository"
    );
    out
}

fn report(what: &str, violations: Vec<String>) {
    assert!(
        violations.is_empty(),
        "{what} (issue #19; CONTRIBUTING.md, \"Synthetic data only\"):\n{}",
        violations.join("\n")
    );
}

// ---------- secret formats ----------

/// `(prefix, shortest body, body characters)`: a prefix followed by at least that many body characters. Prefixes are
/// split so this file does not match itself.
fn secret_formats() -> Vec<(String, usize, &'static str)> {
    let upper_digits = "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";
    let token = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_";
    let google = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_-";
    let mut v = vec![
        (format!("AK{}", "IA"), 16, upper_digits),
        (format!("AS{}", "IA"), 16, upper_digits),
        (format!("github{}", "_pat_"), 20, token),
        (format!("AI{}", "za"), 35, google),
        (format!("sk_{}", "live_"), 16, token),
        (format!("rk_{}", "live_"), 16, token),
        (format!("glp{}", "at-"), 20, google),
        (format!("npm{}", "_"), 36, token),
    ];
    for p in ["ghp_", "gho_", "ghu_", "ghs_", "ghr_"] {
        v.push((format!("{}{}", &p[..2], &p[2..]), 30, token));
    }
    for p in ["xoxa-", "xoxb-", "xoxp-", "xoxr-", "xoxs-"] {
        v.push((
            format!("{}{}", &p[..2], &p[2..]),
            10,
            "0123456789-ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz",
        ));
    }
    v
}

fn find_secret_format(line: &str) -> Option<String> {
    let pem = format!("PRIVATE {}-----", "KEY");
    if line.contains(&format!("-----BE{}", "GIN ")) && line.contains(&pem) {
        return Some("PEM private key".into());
    }
    if line.contains(&format!("hooks.slack.com/{}", "services/")) {
        return Some("Slack webhook".into());
    }
    for (prefix, min, chars) in secret_formats() {
        let mut from = 0;
        while let Some(i) = line[from..].find(&prefix) {
            let start = from + i + prefix.len();
            let body = line[start..]
                .bytes()
                .take_while(|b| chars.as_bytes().contains(b))
                .count();
            if body >= min {
                return Some(format!("{prefix}… token"));
            }
            from = start;
        }
    }
    None
}

#[test]
fn no_known_secret_formats() {
    let mut violations = Vec::new();
    for f in files() {
        for (n, line) in f.text.lines().enumerate() {
            if let Some(what) = find_secret_format(line) {
                violations.push(format!("{}:{}: {what}", f.rel, n + 1));
            }
        }
    }
    report("Known secret formats found", violations);
}

#[test]
fn secret_format_detection_works() {
    let aws = format!("aws_access_key_id = {}{}", "AK", "IAABCDEFGHIJKLMNOP");
    let gh = format!(
        "token: {}{}",
        "gh", "p_0123456789abcdefghijklmnopqrstuvwxyz"
    );
    let pem = format!("-----BEGIN RSA PRIVATE {}-----", "KEY");
    let slack = format!("{}{}", "xo", "xb-1234-5678-abcdefghij");
    for s in [aws, gh, pem, slack] {
        assert!(find_secret_format(&s).is_some(), "{s}");
    }
    for s in [
        "key_id = \"lab-2026-11\"",
        "AKIA short",
        "ghp_ is a prefix only",
    ] {
        assert!(find_secret_format(s).is_none(), "{s}");
    }
}

#[test]
fn no_key_or_certificate_files() {
    let mut violations = Vec::new();
    let root = repo_root().canonicalize().unwrap();
    let mut stack = vec![root.clone()];
    while let Some(dir) = stack.pop() {
        for entry in std::fs::read_dir(&dir).unwrap() {
            let entry = entry.unwrap();
            let name = entry.file_name().to_string_lossy().to_ascii_lowercase();
            if entry.file_type().unwrap().is_dir() {
                if !SKIP_DIRS.contains(&name.as_str()) {
                    stack.push(entry.path());
                }
                continue;
            }
            let ext = name.rsplit_once('.').map(|(_, e)| e).unwrap_or("");
            let key_name = [
                "pem", "key", "p12", "pfx", "jks", "keystore", "der", "crt", "cer", "p8",
            ]
            .contains(&ext)
                || name.starts_with("id_rsa")
                || name.starts_with("id_ed25519")
                || name.starts_with("id_ecdsa")
                || name == ".env"
                || name.ends_with(".env");
            if key_name {
                violations.push(entry.path().display().to_string());
            }
        }
    }
    report(
        "Key, certificate or environment files are committed",
        violations,
    );
}

// ---------- key material ----------

fn hex_runs(line: &str, min: usize) -> Vec<&str> {
    line.split(|c: char| !c.is_ascii_hexdigit())
        .filter(|r| r.len() >= min)
        .collect()
}

fn mentions_key(line: &str) -> bool {
    let l = line.to_ascii_lowercase();
    let l = l
        .replace("key_id", "")
        .replace("keyid", "")
        .replace("keyed", "")
        .replace("public", "");
    l.contains("key") || l.contains("secret")
}

fn labelled_test_only(line: &str) -> bool {
    let l = line.to_ascii_lowercase().replace('_', "-");
    l.contains("test-only")
}

#[test]
fn key_material_is_labelled_test_only() {
    let mut violations = Vec::new();
    for f in files() {
        if VECTOR_DIRS.iter().any(|d| f.rel.starts_with(d)) {
            continue;
        }
        let lines: Vec<&str> = f.text.lines().collect();
        for (n, line) in lines.iter().enumerate() {
            if hex_runs(line, 32).is_empty() {
                continue;
            }
            let context = &lines[n.saturating_sub(4)..=n];
            if context.iter().any(|l| mentions_key(l))
                && !context.iter().any(|l| labelled_test_only(l))
            {
                violations.push(format!(
                    "{}:{}: hex key material without a TEST-ONLY label",
                    f.rel,
                    n + 1
                ));
            }
        }
    }
    report("Unlabelled key material found", violations);
}

fn is_example_or_packaging(rel: &str) -> bool {
    rel.starts_with("packaging/") || rel.contains(".example")
}

#[test]
fn examples_and_packaging_carry_no_key_like_values() {
    let mut violations = Vec::new();
    for f in files()
        .into_iter()
        .filter(|f| is_example_or_packaging(&f.rel))
    {
        for (n, line) in f.text.lines().enumerate() {
            if let Some(why) =
                chimera_sensor::persona::credential_like(line).filter(|w| w.contains("key-like"))
            {
                violations.push(format!("{}:{}: {why}", f.rel, n + 1));
            }
            if !hex_runs(line, 32).is_empty() {
                violations.push(format!("{}:{}: hex key material", f.rel, n + 1));
            }
        }
    }
    report(
        "Example configs and packaging must use placeholders and key file paths, never key values",
        violations,
    );
}

// ---------- e-mail addresses ----------

fn reserved_domain(domain: &str) -> bool {
    let d = domain.to_ascii_lowercase();
    ["example.com", "example.net", "example.org"]
        .iter()
        .any(|e| d == *e || d.ends_with(&format!(".{e}")))
        || [".test", ".example", ".invalid", ".localhost"]
            .iter()
            .any(|t| d.ends_with(t))
}

fn email_domains(line: &str) -> Vec<String> {
    let local = |c: char| c.is_ascii_alphanumeric() || "._%+-".contains(c);
    let host = |c: char| c.is_ascii_alphanumeric() || ".-".contains(c);
    let mut out = Vec::new();
    for (i, _) in line.match_indices('@') {
        let before = line[..i].chars().rev().take_while(|&c| local(c)).count();
        let domain: String = line[i + 1..].chars().take_while(|&c| host(c)).collect();
        let domain = domain.trim_end_matches(['.', '-']).to_string();
        let tld_ok = domain
            .rsplit_once('.')
            .is_some_and(|(_, tld)| tld.len() >= 2 && tld.chars().all(|c| c.is_ascii_alphabetic()));
        if before > 0 && tld_ok {
            out.push(domain);
        }
    }
    out
}

#[test]
fn email_addresses_use_reserved_domains() {
    let mut violations = Vec::new();
    for f in files() {
        for (n, line) in f.text.lines().enumerate() {
            for d in email_domains(line) {
                if !reserved_domain(&d) {
                    violations.push(format!("{}:{}: e-mail domain {d}", f.rel, n + 1));
                }
            }
        }
    }
    report(
        "E-mail addresses must use example.com/.net/.org or .test/.example/.invalid",
        violations,
    );
}

// ---------- IP addresses ----------

#[derive(Debug, PartialEq)]
enum AddrClass {
    /// Loopback, unspecified or a documentation range: allowed everywhere.
    Allowed,
    /// Private, shared, link-local, multicast, broadcast or reserved: only in address classification tests.
    SpecialPurpose,
    /// Globally routable: never.
    Global,
}

fn classify_v4(ip: Ipv4Addr) -> AddrClass {
    let o = ip.octets();
    let doc = matches!(o, [192, 0, 2, _] | [198, 51, 100, _] | [203, 0, 113, _]);
    if ip.is_loopback() || ip.is_unspecified() || doc {
        AddrClass::Allowed
    } else if ip.is_private()
        || ip.is_link_local()
        || ip.is_multicast()
        || ip.is_broadcast()
        || o[0] == 0
        || o[0] >= 240
        || (o[0] == 100 && (64..128).contains(&o[1]))
        || (o[0] == 198 && (18..20).contains(&o[1]))
    {
        AddrClass::SpecialPurpose
    } else {
        AddrClass::Global
    }
}

fn classify_v6(ip: Ipv6Addr) -> AddrClass {
    let s = ip.segments();
    if let Some(v4) = ip.to_ipv4_mapped() {
        return classify_v4(v4);
    }
    if ip.is_loopback() || ip.is_unspecified() || (s[0] == 0x2001 && s[1] == 0x0db8) {
        AddrClass::Allowed
    } else if s[0] & 0xe000 == 0x2000 {
        AddrClass::Global
    } else {
        AddrClass::SpecialPurpose
    }
}

/// IPv4 literals: four dot-separated decimal octets, not part of a longer dotted number or a section reference.
fn ipv4_literals(line: &str) -> Vec<Ipv4Addr> {
    let mut out = Vec::new();
    let bytes = line.as_bytes();
    let token = |b: u8| b.is_ascii_digit() || b == b'.';
    let mut i = 0;
    while i < bytes.len() {
        if !bytes[i].is_ascii_digit()
            || (i > 0 && (token(bytes[i - 1]) || bytes[i - 1].is_ascii_alphabetic()))
        {
            i += 1;
            continue;
        }
        let end = i + bytes[i..].iter().take_while(|&&b| token(b)).count();
        let word = line[i..end].trim_end_matches('.');
        let section = line[..i].to_ascii_lowercase();
        let is_section =
            section.ends_with("section ") || section.ends_with("§") || section.ends_with("§ ");
        if word.split('.').count() == 4
            && !is_section
            && let Ok(ip) = word.parse::<Ipv4Addr>()
        {
            out.push(ip);
        }
        i = end.max(i + 1);
    }
    out
}

/// IPv6 literals: whole words of hex digits, colons and dots (bounded by characters that cannot be part of an
/// identifier or path) that contain a digit and parse as IPv6. Rust paths (`f64::MAX`, `de::Deserialize`) do not parse.
fn ipv6_literals(line: &str) -> Vec<Ipv6Addr> {
    let word_char = |c: char| c.is_ascii_alphanumeric() || c == '_' || c == ':' || c == '.';
    line.split(|c: char| !word_char(c))
        .map(|w| w.trim_matches('.'))
        .filter(|w| w.matches(':').count() >= 2 && w.chars().any(|c| c.is_ascii_digit()))
        .filter_map(|w| w.parse::<Ipv6Addr>().ok())
        .collect()
}

fn address_violations(rel: &str, line: &str) -> Vec<String> {
    let classification_test = CLASSIFICATION_FILES.contains(&rel);
    let mut addrs: Vec<(IpAddr, AddrClass)> = ipv4_literals(line)
        .into_iter()
        .map(|ip| (IpAddr::V4(ip), classify_v4(ip)))
        .collect();
    addrs.extend(
        ipv6_literals(line)
            .into_iter()
            .map(|ip| (IpAddr::V6(ip), classify_v6(ip))),
    );
    addrs
        .into_iter()
        .filter_map(|(ip, class)| match class {
            AddrClass::Allowed => None,
            AddrClass::SpecialPurpose if classification_test => None,
            AddrClass::SpecialPurpose => Some(format!(
                "{ip} is not loopback or a documentation range (only address classification tests may use it)"
            )),
            AddrClass::Global => Some(format!("{ip} is a globally routable address")),
        })
        .collect()
}

#[test]
fn addresses_are_loopback_or_documentation_ranges() {
    let mut violations = Vec::new();
    for f in files() {
        for (n, line) in f.text.lines().enumerate() {
            for v in address_violations(&f.rel, line) {
                violations.push(format!("{}:{}: {v}", f.rel, n + 1));
            }
        }
    }
    report(
        "Use 127.0.0.0/8, ::1, 192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24 or 2001:db8::/32",
        violations,
    );
}

#[test]
fn address_detection_works() {
    let public_v4 = format!("connect to {}.{}.{}.{}:53", 8, 8, 4, 4);
    let public_v6 = format!("[{}:{}::{}]:53", "2001", "4860", 8888);
    let private = format!("listen = \"{}.{}.{}.{}:23\"", 10, 1, 2, 3);
    for line in [&public_v4, &public_v6, &private] {
        assert!(
            !address_violations("crates/x/tests/t.rs", line).is_empty(),
            "{line}"
        );
    }
    assert!(address_violations("crates/chimera-sensor/src/bind.rs", &private).is_empty());
    assert!(!address_violations("crates/chimera-sensor/src/bind.rs", &public_v4).is_empty());
    for line in [
        "listen = \"127.0.0.1:2323\"",
        "[::1]:8080 and 0.0.0.0",
        "src 203.0.113.7, 198.51.100.2, 192.0.2.10 and 2001:db8::7",
        "[::ffff:192.0.2.1]:23",
        "RFC 8785 section 3.2.2.2",
        "version 1.100.1",
        "f64::MAX, Self::new, a::b::c, de::Deserialize, D::Error, Thread::spawn, u8::from(e)",
        "time 08:49:37",
        "999.0.0.1 is not an address",
    ] {
        assert!(
            address_violations("crates/x/tests/t.rs", line).is_empty(),
            "{line}: {:?}",
            address_violations("crates/x/tests/t.rs", line)
        );
    }
}

#[test]
fn email_detection_works() {
    assert_eq!(
        email_domains("mail secret@example.test now"),
        ["example.test"]
    );
    assert!(reserved_domain("example.test") && reserved_domain("mail.example.com"));
    let real = format!("ops@{}.co.uk", "acme");
    assert!(email_domains(&real).iter().any(|d| !reserved_domain(d)));
    assert!(email_domains("git@ and @ alone").is_empty());
}
