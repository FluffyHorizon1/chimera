//! #103 `command.attempt` (agreed with the SIEM as field rev 1): negative and boundary tests for every limit of the
//! contract in `docs/EVENT_SCHEMA.md`, checked against both the published JSON Schema and `Event::from_json`.
//!
//! The JSON Schema's `maxLength` counts characters, so the 1024-byte bound on `line` is enforced by the reader and
//! the SIEM, not the schema (documented in `docs/EVENT_SCHEMA.md`). Tests that depend on that difference say so.

// Test helpers outside `#[test]` functions are not covered by clippy's allow-unwrap-in-tests.
#![allow(clippy::unwrap_used)]

use std::path::{Path, PathBuf};

use chimera_event::{
    COMMAND_ATTEMPT_FIELD_REV, COMMAND_URL_SCHEMES, CommandAttempt, CommandContext, EnvelopeError,
    Event, EventBody, JSON_SCHEMA_ID, MAX_COMMAND_LINE_BYTES, MAX_COMMAND_URL_BYTES,
    MAX_COMMAND_URLS, MAX_EVENT_BYTES, ParseError,
};
use serde_json::{Value, json};

fn schemas_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../schemas")
}

fn read_json(path: &Path) -> Value {
    let text = std::fs::read_to_string(path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
    serde_json::from_str(&text).unwrap_or_else(|e| panic!("{}: {e}", path.display()))
}

/// Validates instances against the committed `schemas/chimera.event.v1.schema.json`.
struct Validator {
    schemas: boon::Schemas,
    index: boon::SchemaIndex,
}

impl Validator {
    fn new() -> Self {
        let mut schemas = boon::Schemas::new();
        let mut compiler = boon::Compiler::new();
        compiler.enable_format_assertions();
        compiler
            .add_resource(
                JSON_SCHEMA_ID,
                read_json(&schemas_dir().join("chimera.event.v1.schema.json")),
            )
            .expect("schema resource");
        let index = compiler
            .compile(JSON_SCHEMA_ID, &mut schemas)
            .unwrap_or_else(|e| panic!("schema must compile: {e:#}"));
        Self { schemas, index }
    }

    fn schema_accepts(&self, v: &Value) -> bool {
        self.schemas.validate(v, self.index).is_ok()
    }
}

fn base() -> Value {
    read_json(&schemas_dir().join("examples").join("command.attempt.json"))
}

/// The example event with `data.<key>` replaced.
fn with_data(key: &str, value: Value) -> Value {
    let mut v = base();
    v["data"][key] = value;
    v
}

fn without_data(key: &str) -> Value {
    let mut v = base();
    v["data"].as_object_mut().unwrap().remove(key);
    v
}

/// Both the schema and the reader accept `v`.
fn accepted(validator: &Validator, v: &Value) {
    assert!(validator.schema_accepts(v), "schema rejects {v}");
    Event::from_json(&v.to_string()).unwrap_or_else(|e| panic!("reader rejects {v}: {e}"));
}

/// Both the schema and the reader reject `v`; returns the reader's error.
fn rejected(validator: &Validator, v: &Value) -> ParseError {
    assert!(!validator.schema_accepts(v), "schema accepts {v}");
    reader_rejects(v)
}

/// The reader rejects `v` (the schema is not consulted).
fn reader_rejects(v: &Value) -> ParseError {
    match Event::from_json(&v.to_string()) {
        Ok(_) => panic!("reader accepts {v}"),
        Err(e) => e,
    }
}

fn urls_of(n: usize) -> Value {
    json!(
        (0..n)
            .map(|i| format!("http://192.0.2.{i}/a"))
            .collect::<Vec<_>>()
    )
}

// ---------------------------------------------------------------------------------------------------------------
// Field revision and enumerations
// ---------------------------------------------------------------------------------------------------------------

#[test]
fn field_rev_is_2_and_the_committed_mapping_agrees() {
    assert_eq!(COMMAND_ATTEMPT_FIELD_REV, 2);
    let mapping = read_json(&schemas_dir().join("siem-mapping.v1.json"));
    let entries: Vec<&Value> = mapping["kinds"]
        .as_array()
        .expect("kind table in siem-mapping.v1.json")
        .iter()
        .filter(|e| e["kind"] == "command.attempt")
        .collect();
    assert_eq!(entries.len(), 1, "exactly one command.attempt mapping");
    assert_eq!(entries[0]["field_rev"], json!(COMMAND_ATTEMPT_FIELD_REV));
    assert_eq!(entries[0]["category"], "deception.command.attempt");
    assert_eq!(entries[0]["severity"], "medium");
}

#[test]
fn the_wire_format_has_no_revision_member_to_forge() {
    // The revision is agreed out of band (constant + mapping file), so an event cannot claim another one: an extra
    // member is ignored by the reader (it never changes how the body is read), and the body is still bounds-checked.
    let validator = Validator::new();
    let mut v = base();
    v["data"]["field_rev"] = json!(2);
    accepted(&validator, &v);
    let mut v = base();
    v["data"]["field_rev"] = json!(2);
    v["data"]["line"] = json!("x".repeat(MAX_COMMAND_LINE_BYTES + 1));
    assert!(matches!(
        reader_rejects(&v),
        ParseError::Envelope(EnvelopeError::InvalidCommand(_))
    ));
}

#[test]
fn contract_constants_are_the_agreed_values() {
    assert_eq!(MAX_COMMAND_LINE_BYTES, 1024);
    assert_eq!(MAX_COMMAND_URLS, 8);
    assert_eq!(MAX_COMMAND_URL_BYTES, 256);
    assert_eq!(COMMAND_URL_SCHEMES, &["http", "https", "ftp", "tftp"]);
}

#[test]
fn only_the_telnet_login_context_is_accepted() {
    let validator = Validator::new();
    accepted(&validator, &with_data("context", json!("telnet_login")));
    for bad in [
        json!("ssh_exec"),
        json!("http_login"),
        json!("telnet"),
        json!("TELNET_LOGIN"),
        json!("Telnet_Login"),
        json!("telnet_login "),
        json!(" telnet_login"),
        json!(""),
        json!(null),
        json!(0),
        json!(true),
        json!(["telnet_login"]),
    ] {
        rejected(&validator, &with_data("context", bad));
    }
    rejected(&validator, &without_data("context"));
    // The typed enum has the one variant too.
    assert_eq!(
        serde_json::to_value(CommandContext::TelnetLogin).unwrap(),
        json!("telnet_login")
    );
}

#[test]
fn required_members_and_their_types() {
    let validator = Validator::new();
    for key in ["context", "command", "line"] {
        rejected(&validator, &without_data(key));
    }
    for bad in [
        json!(0),
        json!(-1),
        json!(4_294_967_296u64),
        json!(1.0e10),
        json!(2.5),
        json!("1"),
        json!(null),
        json!(true),
    ] {
        rejected(&validator, &with_data("command", bad));
    }
    for bad in [json!(null), json!(1), json!(["enable"]), json!(true)] {
        rejected(&validator, &with_data("line", bad));
    }
    // The data member itself must be an object.
    for bad in [json!(null), json!("enable"), json!([])] {
        let mut v = base();
        v["data"] = bad;
        rejected(&validator, &v);
    }
}

// ---------------------------------------------------------------------------------------------------------------
// line: at most 1024 bytes, measured on the unescaped string
// ---------------------------------------------------------------------------------------------------------------

#[test]
fn line_of_exactly_1024_bytes_is_accepted_and_1025_is_rejected() {
    let validator = Validator::new();
    accepted(
        &validator,
        &with_data("line", json!("a".repeat(MAX_COMMAND_LINE_BYTES))),
    );
    accepted(&validator, &with_data("line", json!("")));
    // ASCII: the schema's character count and the byte count agree, so both reject.
    let err = rejected(
        &validator,
        &with_data("line", json!("a".repeat(MAX_COMMAND_LINE_BYTES + 1))),
    );
    assert!(matches!(
        err,
        ParseError::Envelope(EnvelopeError::InvalidCommand(_))
    ));
}

#[test]
fn line_bound_is_in_bytes_for_multibyte_characters() {
    let validator = Validator::new();
    // 2-, 3- and 4-byte characters: exactly 1024 bytes passes; one more byte fails the reader. (The schema counts
    // characters and accepts all of these, which is why the reader owns this bound.)
    for (ch, width) in [("é", 2usize), ("€", 3), ("😀", 4)] {
        let full = MAX_COMMAND_LINE_BYTES / width;
        let rem = MAX_COMMAND_LINE_BYTES - full * width;
        let exact = format!("{}{}", ch.repeat(full), "a".repeat(rem));
        assert_eq!(exact.len(), MAX_COMMAND_LINE_BYTES, "{ch}");
        accepted(&validator, &with_data("line", json!(exact)));

        let over = format!("{exact}a");
        assert_eq!(over.len(), MAX_COMMAND_LINE_BYTES + 1);
        assert!(
            matches!(
                reader_rejects(&with_data("line", json!(over))),
                ParseError::Envelope(EnvelopeError::InvalidCommand(_))
            ),
            "{ch}"
        );

        // One more whole character is over by `width` bytes.
        let over = format!("{exact}{ch}");
        assert!(matches!(
            reader_rejects(&with_data("line", json!(over))),
            ParseError::Envelope(EnvelopeError::InvalidCommand(_))
        ));
    }
}

#[test]
fn line_bound_is_measured_after_json_unescaping() {
    let validator = Validator::new();
    // 1024 quotation marks are 2048 bytes in the JSON text but 1024 bytes once unescaped: accepted.
    let quotes = "\"".repeat(MAX_COMMAND_LINE_BYTES);
    let text = with_data("line", json!(quotes)).to_string();
    assert!(
        text.len() > 2 * MAX_COMMAND_LINE_BYTES,
        "escaped on the wire"
    );
    accepted(&validator, &with_data("line", json!(quotes)));
    // 1025 unescaped bytes is rejected however it is written.
    let over = "\"".repeat(MAX_COMMAND_LINE_BYTES + 1);
    assert!(matches!(
        reader_rejects(&with_data("line", json!(over))),
        ParseError::Envelope(EnvelopeError::InvalidCommand(_))
    ));
    // The same holds for a `\uXXXX`-escaped control character written by hand in the JSON text.
    let mut v = base();
    v["data"]["line"] = json!("PLACEHOLDER");
    let raw = v.to_string().replace(
        "\"PLACEHOLDER\"",
        &format!("\"{}\"", "\\u001b".repeat(MAX_COMMAND_LINE_BYTES + 1)),
    );
    assert!(matches!(
        Event::from_json(&raw),
        Err(ParseError::Envelope(EnvelopeError::InvalidCommand(_)))
    ));
    let raw = v.to_string().replace(
        "\"PLACEHOLDER\"",
        &format!("\"{}\"", "\\u001b".repeat(MAX_COMMAND_LINE_BYTES)),
    );
    Event::from_json(&raw).unwrap();
}

#[test]
fn the_largest_valid_command_attempt_fits_the_event_size_limit() {
    // Worst case on the wire: every control character in `line` is written as a six-byte escape, plus 8 URLs of 256
    // bytes. Serialised, it must stay under `MAX_EVENT_BYTES`.
    let validator = Validator::new();
    let mut v = base();
    v["data"]["line"] = json!("\u{1b}".repeat(MAX_COMMAND_LINE_BYTES));
    let url = format!(
        "tftp://192.0.2.1/{}",
        "a".repeat(MAX_COMMAND_URL_BYTES - 17)
    );
    assert_eq!(url.len(), MAX_COMMAND_URL_BYTES);
    v["data"]["urls"] = json!(vec![url; MAX_COMMAND_URLS]);
    v["data"]["truncated"] = json!(true);
    v["data"]["urls_truncated"] = json!(true);
    accepted(&validator, &v);
    let event = Event::from_json(&v.to_string()).unwrap();
    let text = serde_json::to_string(&event).unwrap();
    assert!(text.len() < MAX_EVENT_BYTES, "{} bytes", text.len());
}

// ---------------------------------------------------------------------------------------------------------------
// urls: 1 to 8 entries, each at most 256 bytes, an allowed lowercase scheme, no userinfo/query/fragment
// ---------------------------------------------------------------------------------------------------------------

#[test]
fn url_count_boundaries() {
    let validator = Validator::new();
    // 0: omitted is fine, an empty array is not.
    accepted(&validator, &without_data("urls"));
    rejected(&validator, &with_data("urls", json!([])));
    // 1 and 8 are fine; 9 and far more are not.
    accepted(&validator, &with_data("urls", urls_of(1)));
    accepted(&validator, &with_data("urls", urls_of(MAX_COMMAND_URLS)));
    for n in [MAX_COMMAND_URLS + 1, 16, 100] {
        let err = rejected(&validator, &with_data("urls", urls_of(n)));
        assert!(
            matches!(err, ParseError::Envelope(EnvelopeError::InvalidCommand(_))),
            "{n}"
        );
    }
    // Wrong container types.
    for bad in [
        json!("http://192.0.2.1/a"),
        json!({"0": "http://192.0.2.1/a"}),
        json!([1]),
        json!([null]),
        json!([["http://192.0.2.1/a"]]),
    ] {
        rejected(&validator, &with_data("urls", bad));
    }
}

#[test]
fn null_urls_are_rejected_by_the_schema() {
    // `urls` is omitted when there are none; the schema allows no `null`.
    assert!(!Validator::new().schema_accepts(&with_data("urls", json!(null))));
}

#[test]
fn null_urls_are_rejected_by_the_reader() {
    reader_rejects(&with_data("urls", json!(null)));
}

#[test]
fn url_length_boundary_is_256_bytes() {
    let validator = Validator::new();
    let pad = |n: usize| format!("https://{}", "a".repeat(n));
    accepted(
        &validator,
        &with_data("urls", json!([pad(MAX_COMMAND_URL_BYTES - 8)])),
    );
    rejected(
        &validator,
        &with_data("urls", json!([pad(MAX_COMMAND_URL_BYTES - 7)])),
    );
    // An empty entry.
    rejected(&validator, &with_data("urls", json!([""])));
    // One long entry among valid ones fails the whole event.
    rejected(
        &validator,
        &with_data(
            "urls",
            json!(["http://192.0.2.1/a", pad(MAX_COMMAND_URL_BYTES)]),
        ),
    );
}

#[test]
fn only_http_https_ftp_and_tftp_schemes_are_accepted() {
    let validator = Validator::new();
    for scheme in COMMAND_URL_SCHEMES {
        accepted(
            &validator,
            &with_data("urls", json!([format!("{scheme}://192.0.2.1:8080/x")])),
        );
        accepted(
            &validator,
            &with_data("urls", json!([format!("{scheme}://example.test")])),
        );
    }
    for bad in [
        // Other schemes, with and without an authority.
        "file:///etc/passwd",
        "file://192.0.2.1/share",
        "javascript://192.0.2.1/a",
        "javascript:alert(1)",
        "data:text/plain;base64,AAAA",
        "gopher://192.0.2.1/a",
        "ssh://192.0.2.1/a",
        "sftp://192.0.2.1/a",
        "ftps://192.0.2.1/a",
        "ws://192.0.2.1/a",
        "wss://192.0.2.1/a",
        "ldap://192.0.2.1/a",
        "smb://192.0.2.1/a",
        "telnet://192.0.2.1/",
        "mailto:a@192.0.2.1",
        "http+evil://192.0.2.1/a",
        "xhttp://192.0.2.1/a",
        // Mixed and upper case: the scheme is lowercase in the event.
        "HTTP://192.0.2.1/a",
        "Http://192.0.2.1/a",
        "hTTps://192.0.2.1/a",
        "FTP://192.0.2.1/a",
        "TFTP://192.0.2.1/a",
        "tFtP://192.0.2.1/a",
        // Not absolute URLs.
        "192.0.2.1/a",
        "//192.0.2.1/a",
        "/a/b",
        "http:/192.0.2.1/a",
        "http:192.0.2.1/a",
        "http//192.0.2.1/a",
        "://192.0.2.1/a",
        "http://",
        "http:///a",
        " http://192.0.2.1/a",
        "http://192.0.2.1/a ",
        "http://192.0.2.1/ a",
        "http://192.0.2.1/a\tb",
        "http://192.0.2.1/a\nb",
    ] {
        rejected(&validator, &with_data("urls", json!([bad])));
    }
}

#[test]
fn urls_with_userinfo_query_or_fragment_are_rejected() {
    let validator = Validator::new();
    for bad in [
        "http://user@192.0.2.1/a",
        "http://user:pass@192.0.2.1/a",
        "http://:pass@192.0.2.1/a",
        "http://@192.0.2.1/a",
        "https://user@example.test",
        "ftp://anonymous:x@192.0.2.1/pub",
        "tftp://u@192.0.2.1/z",
        "http://192.0.2.1/a?k=v",
        "http://192.0.2.1/a?",
        "http://192.0.2.1?k=v",
        "http://192.0.2.1/?",
        "http://192.0.2.1/a#frag",
        "http://192.0.2.1/a#",
        "http://192.0.2.1#frag",
        "http://192.0.2.1/a?k=v#frag",
        "http://u:p@192.0.2.1/a?k=v#frag",
    ] {
        rejected(&validator, &with_data("urls", json!([bad])));
    }
    // One bad entry among valid ones fails the event.
    rejected(
        &validator,
        &with_data(
            "urls",
            json!(["http://192.0.2.1/a", "http://u:p@192.0.2.1/b"]),
        ),
    );
    // An `@` after the authority is path text, not userinfo.
    accepted(
        &validator,
        &with_data("urls", json!(["http://192.0.2.1/a@b"])),
    );
}

// ---------------------------------------------------------------------------------------------------------------
// truncated / urls_truncated: `true` or omitted, never `false`
// ---------------------------------------------------------------------------------------------------------------

fn body(truncated: bool, urls_truncated: bool, urls: Option<Vec<String>>) -> CommandAttempt {
    CommandAttempt {
        command: std::num::NonZeroU32::MIN,
        context: CommandContext::TelnetLogin,
        line: "enable".into(),
        truncated,
        urls,
        urls_truncated,
        line_bytes: None,
        line_hmac: None,
    }
}

#[test]
fn false_flags_are_never_serialised() {
    for (t, u) in [(false, false), (true, false), (false, true), (true, true)] {
        let value = serde_json::to_value(body(t, u, None)).unwrap();
        let object = value.as_object().unwrap();
        for (key, set) in [("truncated", t), ("urls_truncated", u)] {
            if set {
                assert_eq!(object.get(key), Some(&json!(true)), "{key}");
            } else {
                assert!(
                    !object.contains_key(key),
                    "{key} must be omitted, not false"
                );
            }
        }
        let text = serde_json::to_string(&body(t, u, None)).unwrap();
        assert!(!text.contains("false"), "{text}");
        // The empty/absent URL list is omitted too, never `null` or `[]`.
        assert!(!object.contains_key("urls"), "{text}");
    }
}

#[test]
fn flags_in_an_event_must_be_true_or_omitted() {
    let validator = Validator::new();
    for key in ["truncated", "urls_truncated"] {
        accepted(&validator, &with_data(key, json!(true)));
        accepted(&validator, &without_data(key));
        // The schema refuses an explicit `false`; the reader tolerates it (sensors never write it), so only the
        // schema is asserted for that value.
        assert!(
            !validator.schema_accepts(&with_data(key, json!(false))),
            "{key}"
        );
        for bad in [
            json!(0),
            json!(1),
            json!("true"),
            json!("false"),
            json!(null),
        ] {
            rejected(&validator, &with_data(key, bad));
        }
    }
}

// ---------------------------------------------------------------------------------------------------------------
// CommandAttempt::check and the typed round trip
// ---------------------------------------------------------------------------------------------------------------

#[test]
fn check_rejects_each_violation_and_accepts_the_limits() {
    let ok = |line: String, urls: Option<Vec<String>>| {
        let mut b = body(false, false, urls);
        b.line = line;
        b
    };
    let url = |i: usize| format!("http://192.0.2.{i}/a");
    // Limits are accepted.
    ok("a".repeat(MAX_COMMAND_LINE_BYTES), None)
        .check()
        .unwrap();
    ok(String::new(), Some((0..1).map(url).collect()))
        .check()
        .unwrap();
    ok(
        String::new(),
        Some((0..MAX_COMMAND_URLS).map(url).collect()),
    )
    .check()
    .unwrap();
    // Each violation is an `InvalidCommand`.
    for b in [
        ok("a".repeat(MAX_COMMAND_LINE_BYTES + 1), None),
        ok("é".repeat(MAX_COMMAND_LINE_BYTES / 2 + 1), None),
        ok(String::new(), Some(Vec::new())),
        ok(
            String::new(),
            Some((0..=MAX_COMMAND_URLS).map(url).collect()),
        ),
        ok(String::new(), Some(vec!["file:///etc/passwd".into()])),
        ok(String::new(), Some(vec!["HTTP://192.0.2.1/a".into()])),
        ok(String::new(), Some(vec!["http://u@192.0.2.1/a".into()])),
        ok(String::new(), Some(vec!["http://192.0.2.1/a?q".into()])),
        ok(String::new(), Some(vec!["http://192.0.2.1/a#f".into()])),
        ok(String::new(), Some(vec![String::new()])),
    ] {
        assert!(
            matches!(b.check(), Err(EnvelopeError::InvalidCommand(_))),
            "{b:?}"
        );
    }
}

#[test]
fn a_rejected_command_attempt_is_never_partially_parsed() {
    // Any single violation rejects the whole event: there is no truncating or coercing reader.
    let v = with_data("line", json!("a".repeat(MAX_COMMAND_LINE_BYTES + 1)));
    assert!(Event::from_json(&v.to_string()).is_err());
    let ok = Event::from_json(&base().to_string()).unwrap();
    assert!(matches!(ok.body, EventBody::CommandAttempt(_)));
}

// ---------------------------------------------------------------------------------------------------------------
// #58 phase 1 (field rev 2, proposed): `line_bytes` and `line_hmac` for a line that was cut
// ---------------------------------------------------------------------------------------------------------------

/// A TEST-ONLY HMAC value (not the output of any real key).
const MAC: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
const KEY_ID: &str = "test-only-k1";

fn mac(hex: Value, key_id: Value) -> Value {
    json!({"hmac_sha256": hex, "key_id": key_id})
}

/// The example event as a cut line with both members.
fn cut_with(bytes: Value, line_hmac: Value) -> Value {
    let mut v = with_data("truncated", json!(true));
    v["data"]["line_bytes"] = bytes;
    v["data"]["line_hmac"] = line_hmac;
    v
}

#[test]
fn the_rev_2_members_are_optional_and_absent_by_default() {
    let validator = Validator::new();
    // A rev 1 record (neither member) is unchanged and still valid.
    accepted(&validator, &base());
    let text = serde_json::to_string(&body(true, false, None)).unwrap();
    assert!(
        !text.contains("line_bytes") && !text.contains("line_hmac"),
        "{text}"
    );
    // No plain digest member exists.
    assert!(!text.contains("sha256"), "{text}");
}

#[test]
fn a_cut_line_may_carry_its_length_and_keyed_hash() {
    let validator = Validator::new();
    let line_len = base()["data"]["line"].as_str().unwrap().len();
    accepted(
        &validator,
        &cut_with(json!(line_len + 1), mac(json!(MAC), json!(KEY_ID))),
    );
    accepted(
        &validator,
        &cut_with(json!(u32::MAX), mac(json!(MAC), json!(KEY_ID))),
    );
    let event =
        Event::from_json(&cut_with(json!(5000), mac(json!(MAC), json!(KEY_ID))).to_string())
            .unwrap();
    let EventBody::CommandAttempt(c) = event.body else {
        panic!("not a command attempt")
    };
    assert_eq!(c.line_bytes, Some(5000));
    let h = c.line_hmac.as_ref().unwrap();
    assert_eq!((h.hmac_sha256.as_str(), h.key_id.as_str()), (MAC, KEY_ID));
    c.check().unwrap();
}

#[test]
fn the_rev_2_members_go_together_and_only_with_a_cut_line() {
    let line_len = base()["data"]["line"].as_str().unwrap().len();
    // One without the other.
    let mut only_bytes = with_data("truncated", json!(true));
    only_bytes["data"]["line_bytes"] = json!(line_len + 1);
    let mut only_hmac = with_data("truncated", json!(true));
    only_hmac["data"]["line_hmac"] = mac(json!(MAC), json!(KEY_ID));
    for v in [only_bytes, only_hmac] {
        reader_rejects(&v);
    }
    // Not for a line that was kept whole.
    let mut whole = base();
    whole["data"]["line_bytes"] = json!(line_len + 1);
    whole["data"]["line_hmac"] = mac(json!(MAC), json!(KEY_ID));
    // The schema cannot compare two members, so only the reader is asserted for the cross-member rules.
    reader_rejects(&whole);
    // The length must exceed what was kept.
    for bytes in [json!(0), json!(line_len), json!(line_len - 1)] {
        reader_rejects(&cut_with(bytes, mac(json!(MAC), json!(KEY_ID))));
    }
}

#[test]
fn the_rev_2_members_have_exact_types_and_forms() {
    let validator = Validator::new();
    for bad in [
        json!(-1),
        json!(1.5),
        json!("100"),
        json!(null),
        json!(4_294_967_296u64),
        json!(true),
    ] {
        rejected(&validator, &cut_with(bad, mac(json!(MAC), json!(KEY_ID))));
    }
    for bad in [
        json!(MAC.to_uppercase()),
        json!(&MAC[..63]),
        json!(format!("{MAC}0")),
        json!(format!("{}g", &MAC[..63])),
        json!(format!("sha256:{MAC}")),
        json!(""),
        json!(null),
        json!(5),
    ] {
        rejected(&validator, &cut_with(json!(5000), mac(bad, json!(KEY_ID))));
    }
    // The key label: 1-128 of [A-Za-z0-9._:-], required, a string.
    let long = "k".repeat(129);
    for bad in [
        json!(""),
        json!(long),
        json!("has space"),
        json!("slash/x"),
        json!(null),
        json!(5),
    ] {
        rejected(&validator, &cut_with(json!(5000), mac(json!(MAC), bad)));
    }
    accepted(
        &validator,
        &cut_with(json!(5000), mac(json!(MAC), json!("k".repeat(128)))),
    );
    // The object is closed and needs both members; a plain digest member is not a rev 2 member.
    for bad in [
        json!({"hmac_sha256": MAC}),
        json!({"key_id": KEY_ID}),
        json!({"sha256": MAC, "key_id": KEY_ID}),
        json!(MAC),
        json!(null),
        json!([]),
    ] {
        rejected(&validator, &cut_with(json!(5000), bad));
    }
    // The typed reader ignores unknown members by policy (the SIEM's strict parse does not); the schema is closed.
    let extra = json!({"hmac_sha256": MAC, "key_id": KEY_ID, "extra": 1});
    assert!(!validator.schema_accepts(&cut_with(json!(5000), extra)));
    let mut plain = with_data("truncated", json!(true));
    plain["data"]["line_bytes"] = json!(5000);
    plain["data"]["line_sha256"] = json!(MAC);
    reader_rejects(&plain);
}
