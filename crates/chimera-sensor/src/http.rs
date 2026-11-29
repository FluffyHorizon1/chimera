//! Low-interaction HTTP admin-panel decoy.
//!
//! It serves a static login page and a Basic-auth challenge, records every request (line, headers, bounded body) and
//! every credential submitted (form fields, query parameters, `Authorization: Basic`), and never lets a login succeed.
//!
//! Safety:
//! - responses are fixed pages chosen by exact path match; nothing from the request is reflected in a response, no
//!   file is ever read, and nothing is proxied (absolute-form targets and `CONNECT` get no special treatment);
//! - request heads, bodies, header counts, requests per connection, bytes, and time are all bounded;
//! - captured data is stored only as escaped text, base64 and hashes. Downstream viewers must treat it as untrusted:
//!   exploit payloads aimed at web applications (script tags, template and JNDI strings) are expected content.

use std::sync::Arc;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use chimera_event::{
    AuthAttempt, CapturedText, EndReason, Endpoint, Event, EventBody, HttpBody, HttpHeader,
    HttpRequest, HttpSummary, SensorInfo, SessionEnd, SessionStart, Transport,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;
use tokio::time::Instant;
use uuid::Uuid;

use crate::admission::Admission;
use crate::capture::{self, PasswordPolicy, RawRecorder};
use crate::config::HttpConfig;
use crate::server::{self, Common, Decoy, io_end_reason, pause_until, stopped, write_bounded};
use crate::sink::EventSink;

/// Room kept for the event envelope (schema, IDs, sensor, addresses, timestamp, signature: about 1 KiB at most) when
/// sizing the data of an `http.request` event, so the signed line stays within `MAX_EVENT_BYTES` (#71).
pub const ENVELOPE_RESERVE: usize = 2048;
/// Most bytes the data of an `http.request` event may take as JSON.
pub const MAX_REQUEST_DATA_JSON: usize = chimera_event::MAX_EVENT_BYTES - ENVELOPE_RESERVE;
/// Most bytes the request target may take as JSON in an event; a longer one is cut and marked truncated.
pub const MAX_TARGET_JSON: usize = 16 * 1024;
/// Most body bytes carried in an event (16 KiB as base64). `http.max_body_bytes` bounds what is read, and may be
/// larger; the rest is marked truncated.
pub const MAX_EVENT_BODY_BYTES: usize = 12 * 1024;

/// Credentials longer than this are cut (and marked truncated) in `auth.attempt` events.
const MAX_CREDENTIAL_BYTES: usize = 256;
/// Form fields parsed from one query string or body.
const MAX_FORM_FIELDS: usize = 64;

const LOGIN_PATHS: &[&str] = &[
    "/",
    "/index.html",
    "/index.htm",
    "/login",
    "/login.html",
    "/login.htm",
];
/// Paths answered with a Basic-auth challenge, as many embedded admin panels do.
const BASIC_PATHS: &[&str] = &["/admin", "/admin/", "/manager/html", "/setup.cgi"];
const USER_KEYS: &[&str] = &[
    "username",
    "user",
    "login",
    "uname",
    "usr",
    "name",
    "email",
    "user_name",
    "account",
];
const PASS_KEYS: &[&str] = &["password", "pass", "passwd", "pwd", "pw", "psw"];
const REDACTED: &[u8] = b"REDACTED";

// ---------------------------------------------------------------------------------------------------------------
// Request parsing (pure, bounded)
// ---------------------------------------------------------------------------------------------------------------

/// Position of the end of the request head: `(head_len, separator_len)`. The head ends at the first empty line,
/// whatever mix of CR LF and bare LF line endings the client uses (#20): `\r\n\r\n`, `\n\n`, `\n\r\n` (and
/// `\r\n\n`).
pub fn find_head_end(buf: &[u8]) -> Option<(usize, usize)> {
    for (i, _) in buf.iter().enumerate().filter(|&(_, &b)| b == b'\n') {
        let end = match &buf[i + 1..] {
            [b'\n', ..] => i + 2,
            [b'\r', b'\n', ..] => i + 3,
            _ => continue,
        };
        let head_len = if i > 0 && buf[i - 1] == b'\r' {
            i - 1
        } else {
            i
        };
        return Some((head_len, end - head_len));
    }
    None
}

/// Whether `buf` could still be the start of an HTTP request: optional leading blank lines, then a method token
/// followed by a space. Lets the decoy answer binary probes (TLS, SSH, RDP) at once instead of waiting for a head
/// that will never come.
pub fn plausible_start(buf: &[u8]) -> bool {
    let start = buf
        .iter()
        .position(|&b| b != b'\r' && b != b'\n')
        .unwrap_or(buf.len());
    let rest = &buf[start..];
    let token_len = rest.iter().take_while(|&&b| is_tchar(b)).count();
    match rest.get(token_len) {
        None => token_len <= 16,
        Some(b' ') => (1..=16).contains(&token_len),
        Some(_) => false,
    }
}

/// A `Content-Length` that is not a number, or several that disagree.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BadContentLength;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Head {
    pub method: Vec<u8>,
    pub target: Vec<u8>,
    pub version: Vec<u8>,
    pub headers: Vec<(Vec<u8>, Vec<u8>)>,
    pub headers_truncated: bool,
}

fn is_tchar(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b)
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

/// Parse a request head (without the terminating blank line). Returns `None` for anything that is not a plausible
/// HTTP/1.0 or HTTP/1.1 request.
pub fn parse_head(head: &[u8], max_headers: usize) -> Option<Head> {
    let mut lines = head
        .split(|&b| b == b'\n')
        .map(|l| l.strip_suffix(b"\r").unwrap_or(l))
        .skip_while(|l| l.is_empty());
    let request_line = lines.next()?;
    let mut parts = request_line.splitn(3, |&b| b == b' ');
    let method = parts.next()?;
    let target = parts.next()?;
    let version = parts.next()?;
    if method.is_empty() || method.len() > 16 || !method.iter().all(|&b| is_tchar(b)) {
        return None;
    }
    if target.is_empty() || target.iter().any(|&b| b <= b' ' || b == 0x7f) {
        return None;
    }
    if version != b"HTTP/1.1" && version != b"HTTP/1.0" {
        return None;
    }
    let mut headers = Vec::new();
    let mut headers_truncated = false;
    for line in lines {
        if line.is_empty() {
            continue;
        }
        if line[0] == b' ' || line[0] == b'\t' {
            // Obsolete line folding: ignored.
            continue;
        }
        let colon = line.iter().position(|&b| b == b':')?;
        let name = &line[..colon];
        if name.is_empty() || !name.iter().all(|&b| is_tchar(b)) {
            return None;
        }
        if headers.len() < max_headers {
            headers.push((name.to_vec(), trim(&line[colon + 1..]).to_vec()));
        } else {
            headers_truncated = true;
        }
    }
    Some(Head {
        method: method.to_vec(),
        target: target.to_vec(),
        version: version.to_vec(),
        headers,
        headers_truncated,
    })
}

impl Head {
    fn header_values<'a>(&'a self, name: &'a str) -> impl Iterator<Item = &'a [u8]> + 'a {
        self.headers
            .iter()
            .filter(move |(n, _)| n.eq_ignore_ascii_case(name.as_bytes()))
            .map(|(_, v)| v.as_slice())
    }

    fn header<'a>(&'a self, name: &'a str) -> Option<&'a [u8]> {
        self.header_values(name).next()
    }

    /// `Ok(None)` without a `Content-Length`; `Err` when it is malformed or contradictory.
    pub fn content_length(&self) -> Result<Option<u64>, BadContentLength> {
        let mut found = None;
        for v in self.header_values("content-length") {
            if v.is_empty() || v.len() > 19 || !v.iter().all(u8::is_ascii_digit) {
                return Err(BadContentLength);
            }
            let n: u64 = std::str::from_utf8(v)
                .ok()
                .and_then(|s| s.parse().ok())
                .ok_or(BadContentLength)?;
            if found.is_some_and(|f| f != n) {
                return Err(BadContentLength);
            }
            found = Some(n);
        }
        Ok(found)
    }

    fn keep_alive(&self) -> bool {
        let close = self
            .header_values("connection")
            .any(|v| contains_ignore_case(v, b"close"));
        self.version == b"HTTP/1.1" && !close
    }

    fn path(&self) -> &[u8] {
        let end = self
            .target
            .iter()
            .position(|&b| b == b'?' || b == b'#')
            .unwrap_or(self.target.len());
        &self.target[..end]
    }

    fn query(&self) -> Option<&[u8]> {
        let start = self.target.iter().position(|&b| b == b'?')? + 1;
        let rest = &self.target[start..];
        let end = rest.iter().position(|&b| b == b'#').unwrap_or(rest.len());
        Some(&rest[..end])
    }
}

fn contains_ignore_case(haystack: &[u8], needle: &[u8]) -> bool {
    haystack
        .windows(needle.len())
        .any(|w| w.eq_ignore_ascii_case(needle))
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// `application/x-www-form-urlencoded` decoding: `+` is a space, `%XX` a byte; malformed escapes are kept literally.
pub fn form_decode(s: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(s.len());
    let mut i = 0;
    while i < s.len() {
        match s[i] {
            b'+' => out.push(b' '),
            b'%' if i + 2 < s.len() => match (hex_val(s[i + 1]), hex_val(s[i + 2])) {
                (Some(h), Some(l)) => {
                    out.push(h << 4 | l);
                    i += 2;
                }
                _ => out.push(b'%'),
            },
            b => out.push(b),
        }
        i += 1;
    }
    out
}

/// Raw `key=value` pairs of a form or query string, split but not decoded.
fn form_pairs(s: &[u8]) -> impl Iterator<Item = (&[u8], &[u8])> {
    s.split(|&b| b == b'&')
        .filter(|p| !p.is_empty())
        .take(MAX_FORM_FIELDS)
        .map(|p| match p.iter().position(|&b| b == b'=') {
            Some(eq) => (&p[..eq], &p[eq + 1..]),
            None => (p, &p[p.len()..]),
        })
}

fn key_in(key: &[u8], keys: &[&str]) -> bool {
    keys.iter().any(|k| key.eq_ignore_ascii_case(k.as_bytes()))
}

/// The first username/password pair in a form or query string. A password field is required; the username may be
/// empty.
pub fn form_credential(s: &[u8]) -> Option<(Vec<u8>, Vec<u8>)> {
    let mut user = None;
    let mut pass = None;
    for (k, v) in form_pairs(s) {
        let key = form_decode(k);
        if user.is_none() && key_in(&key, USER_KEYS) {
            user = Some(form_decode(v));
        } else if pass.is_none() && key_in(&key, PASS_KEYS) {
            pass = Some(form_decode(v));
        }
    }
    Some((user.unwrap_or_default(), pass?))
}

/// Substrings that mark a field name as password-like for redaction (broader than [`PASS_KEYS`], which selects the
/// credential that is recorded): `passwd`, `user_password`, `pwd1`, `PassPhrase`, ...
const PASS_MARKERS: &[&[u8]] = &[b"pass", b"pwd", b"psw"];

/// Whether a field name should have its value withheld when passwords are not stored in the clear.
fn is_password_like_key(key: &[u8]) -> bool {
    key_in(key, PASS_KEYS) || PASS_MARKERS.iter().any(|m| contains_ignore_case(key, m))
}

/// Whether a body mentions a password-like name anywhere (case-insensitive). Deliberately broad: a false positive
/// only withholds a body from the event, a false negative would store a password in the clear.
fn mentions_password(body: &[u8]) -> bool {
    PASS_MARKERS.iter().any(|m| contains_ignore_case(body, m))
}

/// Undo JSON `\u00XX` escapes of single bytes, leaving everything else as is, so that [`mentions_password`] sees
/// field names written as `"\u0070assword"` (#20).
fn json_unescape_ascii(s: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(s.len());
    let mut i = 0;
    while i < s.len() {
        if let [b'\\', b'u' | b'U', b'0', b'0', h, l, ..] = s[i..]
            && let (Some(h), Some(l)) = (hex_val(h), hex_val(l))
        {
            out.push(h << 4 | l);
            i += 6;
        } else {
            out.push(s[i]);
            i += 1;
        }
    }
    out
}

/// Replace the values of password-like fields in a query string; `None` when there was none.
fn redact_query_target(target: &[u8]) -> Option<Vec<u8>> {
    let q = target.iter().position(|&b| b == b'?')?;
    let (path, query) = (&target[..=q], &target[q + 1..]);
    let mut changed = false;
    let mut out = path.to_vec();
    for (i, pair) in query.split(|&b| b == b'&').enumerate() {
        if i > 0 {
            out.push(b'&');
        }
        let eq = pair.iter().position(|&b| b == b'=');
        let key = &pair[..eq.unwrap_or(pair.len())];
        if eq.is_some() && is_password_like_key(&form_decode(key)) {
            out.extend_from_slice(key);
            out.push(b'=');
            out.extend_from_slice(REDACTED);
            changed = true;
        } else {
            out.extend_from_slice(pair);
        }
    }
    changed.then_some(out)
}

/// Credentials from an `Authorization: Basic` header value.
pub fn basic_credential(value: &[u8]) -> Option<(Vec<u8>, Vec<u8>)> {
    let value = trim(value);
    if value.len() < 6 || !value[..6].eq_ignore_ascii_case(b"basic ") {
        return None;
    }
    let decoded = B64.decode(trim(&value[6..])).ok()?;
    Some(match decoded.iter().position(|&b| b == b':') {
        Some(c) => (decoded[..c].to_vec(), decoded[c + 1..].to_vec()),
        None => (decoded, Vec::new()),
    })
}

// ---------------------------------------------------------------------------------------------------------------
// Responses (static)
// ---------------------------------------------------------------------------------------------------------------

struct Pages {
    login: Vec<u8>,
    login_failed: Vec<u8>,
    not_found: Vec<u8>,
    unauthorized: Vec<u8>,
    bad_request: Vec<u8>,
    not_allowed: Vec<u8>,
    too_large: Vec<u8>,
}

impl Pages {
    /// `title` is validated by the configuration to contain no HTML-special characters.
    fn new(title: &str) -> Self {
        let login = |error: &str| {
            format!(
                "<!DOCTYPE html>\n<html><head><meta charset=\"utf-8\"><title>{title}</title></head>\n\
                 <body><form method=\"post\" action=\"/login\"><h1>{title}</h1>{error}\n\
                 <p><label>Username <input name=\"username\" autocomplete=\"username\"></label></p>\n\
                 <p><label>Password <input name=\"password\" type=\"password\" autocomplete=\"current-password\"></label></p>\n\
                 <p><button type=\"submit\">Log in</button></p></form></body></html>\n"
            )
            .into_bytes()
        };
        let simple = |heading: &str| {
            format!("<html><head><title>{heading}</title></head><body><h1>{heading}</h1></body></html>\n")
                .into_bytes()
        };
        Self {
            login: login(""),
            login_failed: login("<p class=\"error\">Invalid username or password.</p>"),
            not_found: simple("404 Not Found"),
            unauthorized: simple("401 Unauthorized"),
            bad_request: simple("400 Bad Request"),
            not_allowed: simple("405 Method Not Allowed"),
            too_large: simple("431 Request Header Fields Too Large"),
        }
    }
}

fn reason_phrase(status: u16) -> &'static str {
    match status {
        200 => "OK",
        400 => "Bad Request",
        401 => "Unauthorized",
        404 => "Not Found",
        405 => "Method Not Allowed",
        431 => "Request Header Fields Too Large",
        _ => "Error",
    }
}

struct Response<'p> {
    status: u16,
    body: &'p [u8],
    extra: Vec<(&'static str, String)>,
}

fn render(resp: &Response<'_>, server_header: &str, head_only: bool, keep_alive: bool) -> Vec<u8> {
    let mut out = format!(
        "HTTP/1.1 {} {}\r\nServer: {server_header}\r\nDate: {}\r\nContent-Type: text/html; charset=utf-8\r\n\
         Content-Length: {}\r\nCache-Control: no-store\r\nConnection: {}\r\n",
        resp.status,
        reason_phrase(resp.status),
        chimera_event::timestamp::format_http_date(time::OffsetDateTime::now_utc()),
        resp.body.len(),
        if keep_alive { "keep-alive" } else { "close" },
    );
    for (name, value) in &resp.extra {
        out.push_str(name);
        out.push_str(": ");
        out.push_str(value);
        out.push_str("\r\n");
    }
    out.push_str("\r\n");
    let mut bytes = out.into_bytes();
    if !head_only {
        bytes.extend_from_slice(resp.body);
    }
    bytes
}

// ---------------------------------------------------------------------------------------------------------------
// Server
// ---------------------------------------------------------------------------------------------------------------

pub struct HttpDecoy {
    pub config: HttpConfig,
    pub policy: PasswordPolicy,
    raw_input_max_bytes: usize,
    common: Common,
    pages: Pages,
}

impl HttpDecoy {
    pub fn new(
        config: HttpConfig,
        tenant: String,
        mut sensor: SensorInfo,
        policy: PasswordPolicy,
        raw_input_max_bytes: usize,
        sink: EventSink,
    ) -> Self {
        sensor.decoy = "http".into();
        sensor.profile = config.profile.clone();
        let common = Common::new(
            tenant,
            sensor,
            sink,
            config.max_sessions,
            config.max_sessions_per_source,
        );
        let pages = Pages::new(&config.title);
        Self {
            config,
            policy,
            raw_input_max_bytes,
            common,
            pages,
        }
    }

    /// Share the sensor-wide per-source admission controller (#16) with the other decoys. Without this call the
    /// decoy uses a private one with the default limits.
    pub fn with_admission(mut self, admission: Arc<Admission>) -> Self {
        self.common.set_admission(admission);
        self
    }

    pub async fn serve(self: Arc<Self>, listener: TcpListener, shutdown: watch::Receiver<bool>) {
        server::serve(self, listener, shutdown).await;
    }
}

impl Decoy for HttpDecoy {
    fn common(&self) -> &Common {
        &self.common
    }

    async fn session(
        self: Arc<Self>,
        stream: TcpStream,
        src: Endpoint,
        dst: Endpoint,
        shutdown: watch::Receiver<bool>,
    ) {
        Session::new(&self, src, dst, shutdown.clone())
            .run(stream, shutdown)
            .await;
    }
}

type Step = Result<(), EndReason>;

struct Credential {
    method: &'static str,
    username: Vec<u8>,
    password: Vec<u8>,
}

struct Session<'a> {
    decoy: &'a HttpDecoy,
    /// End of the session's time budget; also bounds every write.
    deadline: Instant,
    /// Shutdown signal for writes and delays (reads use the one passed down).
    shutdown: watch::Receiver<bool>,
    id: Uuid,
    seq: u32,
    src: Endpoint,
    dst: Endpoint,
    bytes_out: u64,
    attempts: u32,
    requests: u32,
}

impl<'a> Session<'a> {
    fn new(
        decoy: &'a HttpDecoy,
        src: Endpoint,
        dst: Endpoint,
        shutdown: watch::Receiver<bool>,
    ) -> Self {
        Self {
            decoy,
            deadline: Instant::now() + decoy.config.session_timeout(),
            shutdown,
            id: Uuid::now_v7(),
            seq: 0,
            src,
            dst,
            bytes_out: 0,
            attempts: 0,
            requests: 0,
        }
    }

    fn emit(&mut self, body: EventBody) {
        let event = Event::new(
            self.decoy.common.tenant.clone(),
            self.decoy.common.sensor.clone(),
            self.id,
            self.seq,
            self.src,
            self.dst,
            body,
        );
        self.seq += 1;
        self.decoy.common.emit(event);
    }

    async fn send(&mut self, stream: &mut TcpStream, bytes: &[u8]) -> Step {
        let idle = self.decoy.config.idle_timeout();
        write_bounded(stream, bytes, idle, self.deadline, &mut self.shutdown).await?;
        self.bytes_out += bytes.len() as u64;
        Ok(())
    }

    async fn run(mut self, mut stream: TcpStream, mut shutdown: watch::Receiver<bool>) {
        let decoy: &'a HttpDecoy = self.decoy;
        let started = Instant::now();
        let deadline = self.deadline;
        tracing::info!(src = %self.src.ip, port = self.src.port, session = %self.id, "http: session start");
        self.emit(EventBody::SessionStart(SessionStart {
            transport: Transport::Tcp,
        }));
        // Raw input contains any password submitted: raw bytes are kept only under `plain` (see the policy).
        let mut raw = decoy.policy.raw_recorder(decoy.raw_input_max_bytes);
        let mut buf = Vec::new();
        let reason = self
            .converse(&mut stream, &mut shutdown, deadline, &mut raw, &mut buf)
            .await
            .err()
            .unwrap_or(EndReason::ClientClosed);
        let _ = stream.shutdown().await;
        tracing::info!(
            src = %self.src.ip, session = %self.id, ?reason, requests = self.requests,
            attempts = self.attempts, bytes_in = raw.total(), "http: session end"
        );
        let end = SessionEnd {
            reason,
            duration_ms: u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX),
            bytes_in: raw.total(),
            bytes_out: self.bytes_out,
            auth_attempts: self.attempts,
            raw_input: raw.finish(),
            telnet: None,
            http: Some(HttpSummary {
                requests: self.requests,
            }),
        };
        self.emit(EventBody::SessionEnd(end));
    }

    /// Read one chunk into `buf`, within the session's time and byte budgets.
    async fn read_more(
        &mut self,
        stream: &mut TcpStream,
        shutdown: &mut watch::Receiver<bool>,
        deadline: Instant,
        raw: &mut RawRecorder,
        buf: &mut Vec<u8>,
    ) -> Step {
        let cfg = &self.decoy.config;
        let budget = cfg.max_session_bytes.saturating_sub(raw.total());
        if budget == 0 {
            return Err(EndReason::ByteLimit);
        }
        let now = Instant::now();
        if now >= deadline {
            return Err(EndReason::SessionTimeout);
        }
        let wait = cfg.idle_timeout().min(deadline - now);
        let mut chunk = [0u8; 2048];
        let n = tokio::select! {
            () = stopped(shutdown) => return Err(EndReason::SensorShutdown),
            read = tokio::time::timeout(wait, stream.read(&mut chunk)) => match read {
                Err(_) if Instant::now() >= deadline => return Err(EndReason::SessionTimeout),
                Err(_) => return Err(EndReason::IdleTimeout),
                Ok(Err(e)) => return Err(io_end_reason(&e)),
                Ok(Ok(0)) => return Err(EndReason::ClientClosed),
                Ok(Ok(n)) => n,
            },
        };
        let take = n.min(usize::try_from(budget).unwrap_or(usize::MAX));
        raw.record(&chunk[..take]);
        buf.extend_from_slice(&chunk[..take]);
        Ok(())
    }

    async fn converse(
        &mut self,
        stream: &mut TcpStream,
        shutdown: &mut watch::Receiver<bool>,
        deadline: Instant,
        raw: &mut RawRecorder,
        buf: &mut Vec<u8>,
    ) -> Step {
        let decoy: &'a HttpDecoy = self.decoy;
        let cfg = &decoy.config;
        loop {
            // Request head.
            let (head_len, sep_len) = loop {
                if let Some(found) = find_head_end(buf)
                    && found.0 <= cfg.max_head_bytes
                {
                    break found;
                }
                if !plausible_start(buf) {
                    let resp = Response {
                        status: 400,
                        body: &decoy.pages.bad_request,
                        extra: Vec::new(),
                    };
                    self.send(stream, &render(&resp, &cfg.server_header, false, false))
                        .await?;
                    return Err(EndReason::ProtocolError);
                }
                if buf.len() > cfg.max_head_bytes {
                    let resp = Response {
                        status: 431,
                        body: &decoy.pages.too_large,
                        extra: Vec::new(),
                    };
                    self.send(stream, &render(&resp, &cfg.server_header, false, false))
                        .await?;
                    return Err(EndReason::ProtocolError);
                }
                self.read_more(stream, shutdown, deadline, raw, buf).await?;
            };
            let head_bytes: Vec<u8> = buf.drain(..head_len + sep_len).take(head_len).collect();
            let Some(head) = parse_head(&head_bytes, cfg.max_headers) else {
                let resp = Response {
                    status: 400,
                    body: &decoy.pages.bad_request,
                    extra: Vec::new(),
                };
                self.send(stream, &render(&resp, &cfg.server_header, false, false))
                    .await?;
                return Err(EndReason::ProtocolError);
            };

            // Body framing. Chunked bodies are not decoded: the request is answered and the connection closed.
            let chunked = head.header("transfer-encoding").is_some();
            let Ok(declared) = head.content_length() else {
                let resp = Response {
                    status: 400,
                    body: &decoy.pages.bad_request,
                    extra: Vec::new(),
                };
                self.send(stream, &render(&resp, &cfg.server_header, false, false))
                    .await?;
                return Err(EndReason::ProtocolError);
            };
            let mut body = Vec::new();
            let mut body_truncated = false;
            if let (Some(len), false) = (declared, chunked) {
                let want = usize::try_from(len)
                    .unwrap_or(usize::MAX)
                    .min(cfg.max_body_bytes);
                while buf.len() < want {
                    self.read_more(stream, shutdown, deadline, raw, buf).await?;
                }
                body = buf.drain(..want).collect();
                body_truncated = len > want as u64;
            }
            let keep_alive = !chunked
                && !body_truncated
                && head.keep_alive()
                && self.requests + 1 < cfg.max_requests;

            self.requests += 1;
            let (resp, creds) = self.route(&head, &body);
            self.record_request(&head, declared, &body, body_truncated, &creds, resp.status);
            for cred in &creds {
                self.record_attempt(cred);
            }
            if !creds.is_empty() {
                pause_until(
                    (Instant::now() + cfg.failure_delay()).min(deadline),
                    shutdown,
                )
                .await?;
            }
            let head_only = head.method == b"HEAD";
            self.send(
                stream,
                &render(&resp, &cfg.server_header, head_only, keep_alive),
            )
            .await?;

            if !keep_alive {
                return Err(if body_truncated {
                    EndReason::ByteLimit
                } else if chunked {
                    EndReason::ProtocolError
                } else if self.requests >= cfg.max_requests {
                    EndReason::MaxRequests
                } else {
                    EndReason::ClientClosed
                });
            }
        }
    }

    /// Choose the static response and extract any credentials. Nothing from the request goes into the response.
    fn route(&self, head: &Head, body: &[u8]) -> (Response<'a>, Vec<Credential>) {
        let decoy: &'a HttpDecoy = self.decoy;
        let pages = &decoy.pages;
        let realm = || {
            vec![(
                "WWW-Authenticate",
                format!("Basic realm=\"{}\"", decoy.config.title),
            )]
        };
        let mut creds = Vec::new();
        if let Some((username, password)) = head.header("authorization").and_then(basic_credential)
        {
            creds.push(Credential {
                method: "http_basic",
                username,
                password,
            });
        }
        if let Some((username, password)) = head.query().and_then(form_credential) {
            creds.push(Credential {
                method: "http_form",
                username,
                password,
            });
        }
        let is_post = head.method == b"POST";
        if is_post
            && !body.is_empty()
            && !is_non_form_body(head)
            && let Some((username, password)) = form_credential(body)
        {
            creds.push(Credential {
                method: "http_form",
                username,
                password,
            });
        }

        let path = head.path();
        let is_login_path = LOGIN_PATHS.iter().any(|p| path == p.as_bytes());
        let resp = if !matches!(head.method.as_slice(), b"GET" | b"HEAD" | b"POST") {
            Response {
                status: 405,
                body: &pages.not_allowed,
                extra: vec![("Allow", "GET, HEAD, POST".into())],
            }
        } else if creds.iter().any(|c| c.method == "http_basic")
            || BASIC_PATHS.iter().any(|p| path == p.as_bytes())
        {
            Response {
                status: 401,
                body: &pages.unauthorized,
                extra: realm(),
            }
        } else if is_login_path || (is_post && !creds.is_empty()) {
            let failed = !creds.is_empty() || is_post;
            Response {
                status: 200,
                body: if failed {
                    &pages.login_failed
                } else {
                    &pages.login
                },
                extra: Vec::new(),
            }
        } else {
            Response {
                status: 404,
                body: &pages.not_found,
                extra: Vec::new(),
            }
        };
        (resp, creds)
    }

    fn record_request(
        &mut self,
        head: &Head,
        declared: Option<u64>,
        body: &[u8],
        body_truncated: bool,
        creds: &[Credential],
        status: u16,
    ) {
        let redact = !self.decoy.policy.is_plain();
        // Withhold any body that carries, or may carry, a password: a form with a password field (whatever the
        // method), or any body (JSON, XML, multipart, ...) that mentions a password-like name.
        let body_has_password = creds.iter().any(|c| c.method == "http_form")
            || form_credential(body).is_some()
            || mentions_password(body)
            // Field names may be percent-encoded (`%70ass=`), and a form may have more fields than
            // `form_credential` looks at (#20).
            || mentions_password(&form_decode(body))
            || mentions_password(&json_unescape_ascii(body));
        let target = match redact.then(|| redact_query_target(&head.target)).flatten() {
            Some(t) => capture::text_within(&t, false, MAX_TARGET_JSON),
            None => capture::text_within(&head.target, false, MAX_TARGET_JSON),
        };
        let headers: Vec<HttpHeader> = head
            .headers
            .iter()
            .map(|(name, value)| {
                let sensitive = name.eq_ignore_ascii_case(b"authorization")
                    || name.eq_ignore_ascii_case(b"proxy-authorization");
                if redact && sensitive {
                    HttpHeader {
                        name: capture::text(name, false),
                        value: CapturedText {
                            text: String::new(),
                            raw_b64: None,
                            truncated: false,
                        },
                        redacted: true,
                    }
                } else {
                    HttpHeader {
                        name: capture::text(name, false),
                        value: capture::text(value, false),
                        redacted: false,
                    }
                }
            })
            .collect();
        let body = (declared.is_some() || !body.is_empty()).then(|| {
            if redact && body_has_password {
                HttpBody {
                    declared_length: declared,
                    b64: String::new(),
                    captured_bytes: 0,
                    sha256: String::new(),
                    truncated: body_truncated,
                    redacted: true,
                }
            } else {
                let kept = &body[..body.len().min(MAX_EVENT_BODY_BYTES)];
                HttpBody {
                    declared_length: declared,
                    b64: B64.encode(kept),
                    captured_bytes: kept.len() as u64,
                    sha256: capture::sha256_hex(kept),
                    truncated: body_truncated || kept.len() < body.len(),
                    redacted: false,
                }
            }
        });
        tracing::info!(
            src = %self.src.ip, session = %self.id, request = self.requests,
            method = ?String::from_utf8_lossy(&head.method), path = ?String::from_utf8_lossy(head.path()),
            status, "http: request"
        );
        let request = fit_headers(
            HttpRequest {
                request: self.requests,
                method: capture::text(&head.method, false),
                target,
                version: capture::text(&head.version, false),
                headers: Vec::new(),
                headers_truncated: head.headers_truncated,
                body,
                status,
            },
            headers,
        );
        self.emit(EventBody::HttpRequest(request));
    }

    fn record_attempt(&mut self, cred: &Credential) {
        self.attempts += 1;
        let cut = |b: &[u8]| {
            (
                b[..b.len().min(MAX_CREDENTIAL_BYTES)].to_vec(),
                b.len() > MAX_CREDENTIAL_BYTES,
            )
        };
        let (user, user_cut) = cut(&cred.username);
        let (pass, pass_cut) = cut(&cred.password);
        let username = capture::text(&user, user_cut);
        tracing::info!(
            src = %self.src.ip, session = %self.id, attempt = self.attempts, method = cred.method,
            username = ?username.text, "http: login attempt"
        );
        let password = self
            .decoy
            .policy
            .password(&pass, cred.password.len() as u64, pass_cut);
        let attempt = self.attempts;
        self.emit(EventBody::AuthAttempt(AuthAttempt {
            attempt,
            method: cred.method.into(),
            username,
            password,
            success: false,
        }));
    }
}

/// Add `headers` to `request` in order while its JSON stays within [`MAX_REQUEST_DATA_JSON`] (#71). The first
/// header that does not fit, and every one after it, is left out and `headers_truncated` is set, as for headers
/// beyond `http.max_headers`. With the target and body already bounded, this keeps every `http.request` event within
/// the per-event limit, so the spool writer never has to drop one.
pub fn fit_headers(mut request: HttpRequest, headers: Vec<HttpHeader>) -> HttpRequest {
    let mut room = MAX_REQUEST_DATA_JSON.saturating_sub(capture::json_len(&request));
    for header in headers {
        // One more array element: the header and a separating comma.
        let needed = capture::json_len(&header) + 1;
        if needed > room {
            request.headers_truncated = true;
            break;
        }
        room -= needed;
        request.headers.push(header);
    }
    request
}

/// Bodies that are clearly not URL-encoded forms (JSON, multipart, XML) are not searched for form credentials.
fn is_non_form_body(head: &Head) -> bool {
    head.header("content-type").is_some_and(|ct| {
        contains_ignore_case(ct, b"json")
            || contains_ignore_case(ct, b"multipart")
            || contains_ignore_case(ct, b"xml")
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn finds_head_end_with_either_line_ending() {
        assert_eq!(find_head_end(b"GET / HTTP/1.1\r\n\r\nbody"), Some((14, 4)));
        assert_eq!(find_head_end(b"GET / HTTP/1.0\n\n"), Some((14, 2)));
        assert_eq!(find_head_end(b"GET / HTTP/1.1\r\nHost: a\r\n"), None);
    }

    #[test]
    fn finds_head_end_with_mixed_line_endings() {
        // #20: the empty line may follow a header line ended differently.
        assert_eq!(
            find_head_end(b"GET / HTTP/1.1\r\nHost: a\n\r\nrest"),
            Some((23, 3))
        );
        assert_eq!(
            find_head_end(b"GET / HTTP/1.1\r\nHost: a\r\n\nrest"),
            Some((23, 3))
        );
        assert_eq!(
            find_head_end(b"GET / HTTP/1.1\nHost: a\r\n\r\n"),
            Some((22, 4))
        );
        // A lone CR is not a line ending, and a buffer ending in a partial terminator is not complete.
        assert_eq!(find_head_end(b"GET / HTTP/1.1\r\r\n"), None);
        assert_eq!(find_head_end(b"GET / HTTP/1.1\r\n\r"), None);
        assert_eq!(find_head_end(b""), None);
        // Whatever the endings, the head parses to the same request.
        for raw in [
            &b"GET / HTTP/1.1\r\nHost: a\n\r\n"[..],
            b"GET / HTTP/1.1\r\nHost: a\r\n\n",
        ] {
            let (len, _) = find_head_end(raw).unwrap();
            let head = parse_head(&raw[..len], 8).unwrap();
            assert_eq!(head.headers, vec![(b"Host".to_vec(), b"a".to_vec())]);
        }
    }

    #[test]
    fn percent_encoded_password_names_are_detected() {
        // #20: `mentions_password` on the decoded form catches what the raw bytes hide.
        let body = b"user=root&%70assphrase=x";
        assert!(!mentions_password(body));
        assert!(mentions_password(&form_decode(body)));
    }

    #[test]
    fn json_escaped_password_names_are_detected() {
        let body = br#"{"user":"root","\u0070ass\u0077ord":"x"}"#;
        assert!(!mentions_password(body));
        assert_eq!(
            json_unescape_ascii(body),
            br#"{"user":"root","password":"x"}"#.to_vec()
        );
        assert!(mentions_password(&json_unescape_ascii(body)));
        // Incomplete or non-ASCII escapes are kept literally; nothing panics at the end of the input.
        assert_eq!(json_unescape_ascii(br"\u00"), br"\u00".to_vec());
        assert_eq!(
            json_unescape_ascii(br"\u00zz\u2603"),
            br"\u00zz\u2603".to_vec()
        );
    }

    #[test]
    fn parses_request_head() {
        let h = parse_head(
            b"\r\nPOST /login?x=1 HTTP/1.1\r\nHost: 203.0.113.5\r\nUser-Agent:  curl/8 \r\nContent-Length: 5",
            64,
        )
        .unwrap();
        assert_eq!(h.method, b"POST");
        assert_eq!(h.target, b"/login?x=1");
        assert_eq!(h.path(), b"/login");
        assert_eq!(h.query(), Some(&b"x=1"[..]));
        assert_eq!(h.header("user-agent"), Some(&b"curl/8"[..]));
        assert_eq!(h.content_length(), Ok(Some(5)));
        assert!(h.keep_alive());
    }

    #[test]
    fn rejects_non_http_and_malformed_heads() {
        assert!(
            parse_head(b"\x16\x03\x01\x02\x00\x01", 64).is_none(),
            "TLS ClientHello"
        );
        assert!(parse_head(b"SSH-2.0-libssh", 64).is_none());
        assert!(parse_head(b"GET / HTTP/2.0", 64).is_none());
        assert!(parse_head(b"GET / HTTP/1.1\r\nno colon here", 64).is_none());
        assert!(parse_head(b"G(T / HTTP/1.1", 64).is_none());
    }

    #[test]
    fn plausible_start_detects_binary_probes_early() {
        assert!(plausible_start(b""));
        assert!(plausible_start(b"GE"));
        assert!(plausible_start(b"\r\nGET / HT"));
        assert!(!plausible_start(b"\x16\x03\x01"), "TLS");
        assert!(
            !plausible_start(b"SSH-2.0-OpenSSH\r\n"),
            "no space after token"
        );
        assert!(!plausible_start(b"\x03\x00\x00\x13"), "RDP");
        assert!(
            !plausible_start(b"AAAAAAAAAAAAAAAAAAAAAAAA"),
            "token too long"
        );
    }

    #[test]
    fn header_count_is_bounded() {
        let mut head = b"GET / HTTP/1.1".to_vec();
        for i in 0..10 {
            head.extend_from_slice(format!("\r\nX-{i}: v").as_bytes());
        }
        let h = parse_head(&head, 4).unwrap();
        assert_eq!(h.headers.len(), 4);
        assert!(h.headers_truncated);
    }

    #[test]
    fn content_length_must_be_valid_and_consistent() {
        let h = |s: &[u8]| parse_head(s, 64).unwrap().content_length();
        assert_eq!(h(b"GET / HTTP/1.1"), Ok(None));
        assert!(h(b"GET / HTTP/1.1\r\nContent-Length: -1").is_err());
        assert!(h(b"GET / HTTP/1.1\r\nContent-Length: 5\r\nContent-Length: 6").is_err());
        assert_eq!(
            h(b"GET / HTTP/1.1\r\nContent-Length: 5\r\ncontent-length: 5"),
            Ok(Some(5))
        );
        assert!(h(b"GET / HTTP/1.1\r\nContent-Length: 99999999999999999999").is_err());
    }

    #[test]
    fn http10_and_connection_close_disable_keep_alive() {
        assert!(!parse_head(b"GET / HTTP/1.0", 64).unwrap().keep_alive());
        assert!(
            !parse_head(b"GET / HTTP/1.1\r\nConnection: Close", 64)
                .unwrap()
                .keep_alive()
        );
    }

    #[test]
    fn form_decoding() {
        assert_eq!(form_decode(b"a+b%20c%2"), b"a b c%2");
        assert_eq!(form_decode(b"%zz%41"), b"%zzA");
        assert_eq!(form_decode(b"%"), b"%");
        assert_eq!(form_decode(b"%4"), b"%4");
    }

    #[test]
    fn extracts_form_credentials() {
        assert_eq!(
            form_credential(b"username=admin&password=p%40ss&submit=1"),
            Some((b"admin".to_vec(), b"p@ss".to_vec()))
        );
        assert_eq!(
            form_credential(b"PWD=x"),
            Some((Vec::new(), b"x".to_vec())),
            "password alone counts"
        );
        assert_eq!(
            form_credential(b"username=admin"),
            None,
            "no password field"
        );
    }

    #[test]
    fn extracts_basic_credentials() {
        // "root:toor"
        assert_eq!(
            basic_credential(b"Basic cm9vdDp0b29y"),
            Some((b"root".to_vec(), b"toor".to_vec()))
        );
        assert_eq!(basic_credential(b"Bearer abc"), None);
        assert_eq!(basic_credential(b"Basic !!!"), None);
    }

    #[test]
    fn redacts_password_values_in_query() {
        assert_eq!(
            redact_query_target(b"/login?user=a&pass=secret&x=1").unwrap(),
            b"/login?user=a&pass=REDACTED&x=1"
        );
        assert_eq!(redact_query_target(b"/login?user=a"), None);
        assert_eq!(redact_query_target(b"/login"), None);
    }

    #[test]
    fn rendered_response_is_well_formed() {
        let pages = Pages::new("Router Login");
        let resp = Response {
            status: 404,
            body: &pages.not_found,
            extra: Vec::new(),
        };
        let full = render(&resp, "httpd", false, true);
        let text = String::from_utf8(full.clone()).unwrap();
        assert!(text.starts_with("HTTP/1.1 404 Not Found\r\n"));
        assert!(text.contains(&format!("Content-Length: {}\r\n", pages.not_found.len())));
        let (head, body) = text.split_once("\r\n\r\n").unwrap();
        assert!(head.contains("Connection: keep-alive"));
        assert_eq!(body.as_bytes(), pages.not_found.as_slice());
        let head_only = render(&resp, "httpd", true, false);
        assert!(head_only.ends_with(b"\r\n\r\n"));
    }
}
