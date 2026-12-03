//! Low-interaction SSH decoy, phase 1 (#22; `ssh.handshake` agreed with the SIEM as rev 1).
//!
//! It sends its identification string and its key exchange offer (`SSH_MSG_KEXINIT`), reads the client's
//! identification string and key exchange offer, both sent in clear before any key exchange, records them as one
//! `ssh.handshake` (the client version and its HASSH fingerprint), and closes. It uses no SSH cryptography library,
//! completes no key exchange, receives no credentials, never echoes attacker input, executes nothing and opens no
//! outbound connections. Every session is bounded in time and bytes. Off by default (`[ssh]` table absent).

use std::sync::Arc;

use chimera_event::{
    EndReason, Endpoint, EventBody, MAX_SSH_CLIENT_VERSION_BYTES, MAX_SSH_HASSH_ALGORITHMS_BYTES,
    MAX_SSH_HOST_KEY_ALGORITHMS_BYTES, SensorInfo, SessionEnd, SessionStart, SshHandshake,
    SshStage, SshSummary, Transport, ssh_version_char_replaced,
};
use md5::{Digest, Md5};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;
use tokio::time::Instant;
use uuid::Uuid;

use crate::admission::Admission;
use crate::capture::{PasswordPolicy, RawRecorder};
use crate::config::SshConfig;
use crate::server::{self, Common, Decoy, io_end_reason, stopped, write_bounded};
use crate::sink::EventSink;

/// Longest client identification line read, in bytes, before the decoy gives up on it (RFC 4253 allows 255 with
/// CR LF; anything longer is cut when recorded).
pub const MAX_VERSION_LINE_BYTES: usize = 8 * 1024;
/// Largest client key exchange packet accepted, in bytes including the 4-byte length.
pub const MAX_KEXINIT_PACKET_BYTES: usize = 32 * 1024;
/// `SSH_MSG_KEXINIT` (RFC 4253 section 7.1).
const MSG_KEXINIT: u8 = 20;

/// Algorithm lists the decoy offers (names of algorithms, not of any product).
const SERVER_LISTS: [&str; 10] = [
    "curve25519-sha256,ecdh-sha2-nistp256,diffie-hellman-group14-sha256",
    "ssh-ed25519,rsa-sha2-512,rsa-sha2-256",
    "aes128-ctr,aes192-ctr,aes256-ctr",
    "aes128-ctr,aes192-ctr,aes256-ctr",
    "hmac-sha2-256,hmac-sha2-512",
    "hmac-sha2-256,hmac-sha2-512",
    "none",
    "none",
    "",
    "",
];

// ---------------------------------------------------------------------------------------------------------------
// Protocol decoding (pure, bounded)
// ---------------------------------------------------------------------------------------------------------------

/// `client_version` from the client's identification line (`line` without its LF): CR and LF removed, decoded as
/// UTF-8 with invalid sequences replaced, C0, DEL, C1 and bidirectional controls replaced with U+FFFD, then cut to
/// [`MAX_SSH_CLIENT_VERSION_BYTES`] on a character boundary. Returns the text and whether it was cut.
pub fn client_version(line: &[u8], already_cut: bool) -> (String, bool) {
    let kept: Vec<u8> = line
        .iter()
        .copied()
        .filter(|b| *b != b'\r' && *b != b'\n')
        .collect();
    let text: String = String::from_utf8_lossy(&kept)
        .chars()
        .map(|c| {
            if ssh_version_char_replaced(c) {
                char::REPLACEMENT_CHARACTER
            } else {
                c
            }
        })
        .collect();
    let (text, cut) = cut_on_char_boundary(text, MAX_SSH_CLIENT_VERSION_BYTES);
    (text, cut || already_cut)
}

fn cut_on_char_boundary(mut text: String, max: usize) -> (String, bool) {
    if text.len() <= max {
        return (text, false);
    }
    let mut end = max;
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    text.truncate(end);
    (text, true)
}

/// The parts of a client `SSH_MSG_KEXINIT` the decoy records.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Kexinit {
    /// `kex;enc_c2s;mac_c2s;comp_c2s`, uncut.
    pub hassh_algorithms: String,
    pub server_host_key_algorithms: String,
}

impl Kexinit {
    /// HASSH: lowercase hex MD5 of the uncut `hassh_algorithms` (a fingerprint, not a security hash).
    pub fn hassh(&self) -> String {
        let digest = Md5::digest(self.hassh_algorithms.as_bytes());
        digest.iter().map(|b| format!("{b:02x}")).collect()
    }
}

/// Parse the payload of a binary packet as a client `SSH_MSG_KEXINIT`. `None` if it is not one, or if a name-list
/// the decoy records is not printable ASCII without spaces (RFC 4251 section 5).
pub fn parse_kexinit(payload: &[u8]) -> Option<Kexinit> {
    let (&msg, rest) = payload.split_first()?;
    if msg != MSG_KEXINIT {
        return None;
    }
    // 16-byte cookie, then ten name-lists.
    let mut rest = rest.get(16..)?;
    let mut lists: Vec<&str> = Vec::with_capacity(10);
    for _ in 0..10 {
        let len = u32::from_be_bytes(rest.get(..4)?.try_into().ok()?) as usize;
        let bytes = rest.get(4..4 + len)?;
        rest = &rest[4 + len..];
        lists.push(std::str::from_utf8(bytes).ok()?);
    }
    // first_kex_packet_follows and the reserved uint32.
    rest.get(..5)?;
    let recorded = [lists[0], lists[1], lists[2], lists[4], lists[6]];
    if !recorded
        .iter()
        .all(|l| l.bytes().all(|b| b.is_ascii_graphic()))
    {
        return None;
    }
    Some(Kexinit {
        hassh_algorithms: format!("{};{};{};{}", lists[0], lists[2], lists[4], lists[6]),
        server_host_key_algorithms: lists[1].to_owned(),
    })
}

/// The `ssh.handshake` body for a client that sent `version` (and, at stage `kexinit`, `kexinit`).
pub fn handshake(version: &(String, bool), kexinit: Option<&Kexinit>) -> SshHandshake {
    let mut h = SshHandshake {
        stage: SshStage::Version,
        client_version: version.0.clone(),
        client_version_truncated: version.1,
        hassh: None,
        hassh_algorithms: None,
        hassh_algorithms_truncated: false,
        server_host_key_algorithms: None,
        server_host_key_algorithms_truncated: false,
    };
    if let Some(k) = kexinit {
        let (algorithms, cut) =
            cut_on_char_boundary(k.hassh_algorithms.clone(), MAX_SSH_HASSH_ALGORITHMS_BYTES);
        h.stage = SshStage::Kexinit;
        h.hassh = Some(k.hassh());
        h.hassh_algorithms = Some(algorithms);
        h.hassh_algorithms_truncated = cut;
        if !k.server_host_key_algorithms.is_empty() {
            let (hka, cut) = cut_on_char_boundary(
                k.server_host_key_algorithms.clone(),
                MAX_SSH_HOST_KEY_ALGORITHMS_BYTES,
            );
            h.server_host_key_algorithms = Some(hka);
            h.server_host_key_algorithms_truncated = cut;
        }
    }
    h
}

/// The decoy's own `SSH_MSG_KEXINIT` as an unencrypted binary packet (RFC 4253 section 6), with a random cookie and
/// random padding.
pub fn server_kexinit_packet() -> Vec<u8> {
    let mut payload = vec![MSG_KEXINIT];
    let mut cookie = [0u8; 16];
    fill_random(&mut cookie);
    payload.extend_from_slice(&cookie);
    for list in SERVER_LISTS {
        payload.extend_from_slice(&(list.len() as u32).to_be_bytes());
        payload.extend_from_slice(list.as_bytes());
    }
    payload.push(0); // first_kex_packet_follows
    payload.extend_from_slice(&[0; 4]); // reserved
    // packet_length (4) + padding_length (1) + payload + padding is a multiple of 8, with at least 4 bytes of padding.
    let mut padding = 8 - (5 + payload.len()) % 8;
    if padding < 4 {
        padding += 8;
    }
    let mut packet = Vec::with_capacity(5 + payload.len() + padding);
    packet.extend_from_slice(&((1 + payload.len() + padding) as u32).to_be_bytes());
    packet.push(padding as u8);
    packet.extend_from_slice(&payload);
    let mut pad = vec![0u8; padding];
    fill_random(&mut pad);
    packet.extend_from_slice(&pad);
    packet
}

fn fill_random(buf: &mut [u8]) {
    // Not secret: a cookie and padding only. If the OS refuses, they stay zero (still a valid packet).
    let _ = getrandom::fill(buf);
}

/// What the client has sent so far, decoded incrementally from its byte stream.
#[derive(Debug, Default)]
pub struct ClientDecoder {
    buf: Vec<u8>,
    /// The identification line, once complete: (`client_version`, cut).
    pub version: Option<(String, bool)>,
    /// The key exchange offer, once complete and valid.
    pub kexinit: Option<Kexinit>,
    /// Bytes of the client's key exchange packet received (complete or not).
    pub kexinit_bytes: u64,
}

/// What the decoder needs next.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Progress {
    /// More bytes.
    More,
    /// Both parts are in: the handshake is complete.
    Done,
    /// The client sent something that is not the start of SSH (or exceeds the bounds).
    Invalid,
}

impl ClientDecoder {
    pub fn new() -> Self {
        Self::default()
    }

    /// Feed the next bytes the client sent.
    pub fn push(&mut self, data: &[u8]) -> Progress {
        self.buf.extend_from_slice(data);
        if self.version.is_none() {
            let Some(lf) = self.buf.iter().position(|&b| b == b'\n') else {
                // A line that cannot be an identification string, or one that never ends.
                if !b"SSH-".starts_with(&self.buf[..self.buf.len().min(4)])
                    || self.buf.len() > MAX_VERSION_LINE_BYTES
                {
                    return Progress::Invalid;
                }
                return Progress::More;
            };
            if lf > MAX_VERSION_LINE_BYTES || !self.buf.starts_with(b"SSH-") {
                return Progress::Invalid;
            }
            self.version = Some(client_version(&self.buf[..lf], false));
            self.buf.drain(..=lf);
        }
        self.kexinit_bytes = self.buf.len().min(MAX_KEXINIT_PACKET_BYTES) as u64;
        let Some(len) = self.buf.get(..4) else {
            return Progress::More;
        };
        let packet_length = u32::from_be_bytes([len[0], len[1], len[2], len[3]]) as usize;
        // padding_length, a payload of at least the message number, and at least 4 bytes of padding.
        if packet_length < 1 + 1 + 4 || packet_length + 4 > MAX_KEXINIT_PACKET_BYTES {
            return Progress::Invalid;
        }
        let total = packet_length + 4;
        if self.buf.len() < total {
            return Progress::More;
        }
        self.kexinit_bytes = total as u64;
        let padding = usize::from(self.buf[4]);
        if padding + 1 > packet_length {
            return Progress::Invalid;
        }
        let payload = &self.buf[5..total - padding];
        match parse_kexinit(payload) {
            Some(k) => {
                self.kexinit = Some(k);
                Progress::Done
            }
            None => Progress::Invalid,
        }
    }
}

// ---------------------------------------------------------------------------------------------------------------
// Server
// ---------------------------------------------------------------------------------------------------------------

/// Everything an SSH session needs. Shared by all sessions of one listener.
pub struct SshDecoy {
    pub config: SshConfig,
    pub policy: PasswordPolicy,
    pub raw_input_max_bytes: usize,
    /// The identification line sent first, with CR LF.
    server_version_line: Vec<u8>,
    common: Common,
}

impl SshDecoy {
    pub fn new(
        config: SshConfig,
        tenant: String,
        mut sensor: SensorInfo,
        policy: PasswordPolicy,
        raw_input_max_bytes: usize,
        sink: EventSink,
    ) -> Self {
        chimera_event::SSH_DECOY.clone_into(&mut sensor.decoy);
        sensor.profile = config.profile.clone();
        let common = Common::new(
            tenant,
            sensor,
            sink,
            config.max_sessions,
            config.max_sessions_per_source,
        );
        let server_version_line = format!("{}\r\n", config.server_version()).into_bytes();
        Self {
            config,
            policy,
            raw_input_max_bytes,
            server_version_line,
            common,
        }
    }

    /// Share the sensor-wide per-source admission controller (#16) with the other decoys.
    pub fn with_admission(mut self, admission: Arc<Admission>) -> Self {
        self.common.set_admission(admission);
        self
    }

    /// Accept connections until `shutdown` becomes `true`, then wait for open sessions to finish.
    pub async fn serve(self: Arc<Self>, listener: TcpListener, shutdown: watch::Receiver<bool>) {
        server::serve(self, listener, shutdown).await;
    }
}

impl Decoy for SshDecoy {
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

struct Session<'a> {
    decoy: &'a SshDecoy,
    deadline: Instant,
    shutdown: watch::Receiver<bool>,
    id: Uuid,
    seq: u32,
    src: Endpoint,
    dst: Endpoint,
    bytes_out: u64,
}

type Step = Result<(), EndReason>;

impl<'a> Session<'a> {
    fn new(
        decoy: &'a SshDecoy,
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
        }
    }

    fn emit(&mut self, body: EventBody) {
        let event = self
            .decoy
            .common
            .event(self.id, self.seq, self.src, self.dst, body);
        self.seq += 1;
        if let Some(event) = event {
            self.decoy.common.emit(event);
        }
    }

    async fn send(&mut self, stream: &mut TcpStream, bytes: &[u8]) -> Step {
        let idle = self.decoy.config.idle_timeout();
        write_bounded(stream, bytes, idle, self.deadline, &mut self.shutdown).await?;
        self.bytes_out += bytes.len() as u64;
        Ok(())
    }

    async fn run(mut self, mut stream: TcpStream, mut shutdown: watch::Receiver<bool>) {
        let decoy: &'a SshDecoy = self.decoy;
        let started = Instant::now();
        tracing::info!(decoy = "ssh", src = %self.src.ip, src_port = self.src.port, session_id = %self.id, "ssh: session start");
        self.emit(EventBody::SessionStart(SessionStart {
            transport: Transport::Tcp,
        }));
        let mut client = ClientDecoder::new();
        let mut raw = decoy.policy.raw_recorder(decoy.raw_input_max_bytes);
        let reason = self
            .converse(&mut stream, &mut shutdown, &mut client, &mut raw)
            .await
            .err()
            .unwrap_or(EndReason::ClientClosed);
        let _ = stream.shutdown().await;

        // At most one ssh.handshake per session, and only after a line starting `SSH-`.
        if let Some(version) = &client.version {
            let body = handshake(version, client.kexinit.as_ref());
            tracing::info!(
                decoy = "ssh", src = %self.src.ip, session_id = %self.id, stage = ?body.stage, hassh = body.hassh.as_deref(),
                "ssh: handshake"
            );
            self.emit(EventBody::SshHandshake(body));
        }
        let duration_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
        let bytes_in = raw.total();
        tracing::info!(decoy = "ssh", src = %self.src.ip, session_id = %self.id, ?reason, bytes_in, "ssh: session end");
        let ssh = u32::try_from(client.kexinit_bytes)
            .ok()
            .and_then(std::num::NonZeroU32::new)
            .map(|kexinit_bytes| SshSummary { kexinit_bytes });
        let bytes_out = self.bytes_out;
        self.emit(EventBody::SessionEnd(SessionEnd {
            reason,
            duration_ms,
            bytes_in,
            bytes_out,
            auth_attempts: 0,
            raw_input: raw.finish(),
            telnet: None,
            http: None,
            ssh,
            // Filled in by the spool writer (#86).
            events_dropped_oversized: None,
        }));
    }

    /// The exchange. Returns `Err(reason)` when the session should end; after a complete key exchange offer the
    /// decoy ends with `protocol_error` (phase 1 never continues the key exchange).
    async fn converse(
        &mut self,
        stream: &mut TcpStream,
        shutdown: &mut watch::Receiver<bool>,
        client: &mut ClientDecoder,
        raw: &mut RawRecorder,
    ) -> Step {
        let decoy: &'a SshDecoy = self.decoy;
        let cfg = &decoy.config;
        self.send(stream, &decoy.server_version_line).await?;
        self.send(stream, &server_kexinit_packet()).await?;
        let mut buf = [0u8; 4096];
        loop {
            let now = Instant::now();
            if now >= self.deadline {
                return Err(EndReason::SessionTimeout);
            }
            let wait = cfg.idle_timeout().min(self.deadline - now);
            let n = tokio::select! {
                () = stopped(shutdown) => return Err(EndReason::SensorShutdown),
                read = tokio::time::timeout(wait, stream.read(&mut buf)) => match read {
                    Err(_) if Instant::now() >= self.deadline => return Err(EndReason::SessionTimeout),
                    Err(_) => return Err(EndReason::IdleTimeout),
                    Ok(Err(e)) => return Err(io_end_reason(&e)),
                    Ok(Ok(0)) => return Err(EndReason::ClientClosed),
                    Ok(Ok(n)) => n,
                },
            };
            let budget = cfg.max_session_bytes.saturating_sub(raw.total());
            let take = n.min(usize::try_from(budget).unwrap_or(usize::MAX));
            raw.record(&buf[..take]);
            match client.push(&buf[..take]) {
                Progress::Done | Progress::Invalid => return Err(EndReason::ProtocolError),
                Progress::More => {}
            }
            if take < n || raw.total() >= cfg.max_session_bytes {
                return Err(EndReason::ByteLimit);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A client `SSH_MSG_KEXINIT` packet with the given ten name-lists (synthetic).
    pub(crate) fn kexinit_packet(lists: [&str; 10]) -> Vec<u8> {
        let mut payload = vec![MSG_KEXINIT];
        payload.extend_from_slice(&[7u8; 16]);
        for l in lists {
            payload.extend_from_slice(&(l.len() as u32).to_be_bytes());
            payload.extend_from_slice(l.as_bytes());
        }
        payload.extend_from_slice(&[0, 0, 0, 0, 0]);
        let padding = 4 + (8 - (5 + payload.len() + 4) % 8) % 8;
        let mut p = ((1 + payload.len() + padding) as u32)
            .to_be_bytes()
            .to_vec();
        p.push(padding as u8);
        p.extend_from_slice(&payload);
        p.extend(std::iter::repeat_n(0u8, padding));
        p
    }

    const LISTS: [&str; 10] = [
        "curve25519-sha256,diffie-hellman-group14-sha256",
        "ssh-ed25519,rsa-sha2-256",
        "aes128-ctr,aes256-ctr",
        "aes256-ctr",
        "hmac-sha2-256",
        "hmac-sha1",
        "none",
        "none,zlib",
        "",
        "",
    ];

    #[test]
    fn hassh_is_md5_of_the_four_client_to_server_lists() {
        let p = kexinit_packet(LISTS);
        let k = parse_kexinit(&p[5..p.len() - usize::from(p[4])]).unwrap();
        assert_eq!(
            k.hassh_algorithms,
            "curve25519-sha256,diffie-hellman-group14-sha256;aes128-ctr,aes256-ctr;hmac-sha2-256;none"
        );
        assert_eq!(k.hassh(), "e43f5f36f5e718da5a7810ac99fa0938");
        assert_eq!(k.server_host_key_algorithms, "ssh-ed25519,rsa-sha2-256");
    }

    #[test]
    fn decoder_takes_the_version_and_kexinit_in_any_split() {
        let mut input = b"SSH-2.0-Synthetic_1.0\r\n".to_vec();
        let packet = kexinit_packet(LISTS);
        input.extend_from_slice(&packet);
        for chunk in [1, 2, 7, 64, input.len()] {
            let mut d = ClientDecoder::new();
            let mut progress = Progress::More;
            for part in input.chunks(chunk) {
                assert_eq!(progress, Progress::More);
                progress = d.push(part);
            }
            assert_eq!(progress, Progress::Done, "chunk {chunk}");
            assert_eq!(d.version, Some(("SSH-2.0-Synthetic_1.0".to_owned(), false)));
            assert_eq!(d.kexinit_bytes, packet.len() as u64);
            let h = handshake(d.version.as_ref().unwrap(), d.kexinit.as_ref());
            assert_eq!(h.stage, SshStage::Kexinit);
            assert_eq!(h.hassh.as_deref(), Some("e43f5f36f5e718da5a7810ac99fa0938"));
            h.check().unwrap();
        }
    }

    #[test]
    fn client_version_is_cleaned_and_cut_on_a_character_boundary() {
        // CR removed; C0, DEL, C1 and bidi controls replaced; invalid UTF-8 replaced.
        let (v, cut) = client_version(b"SSH-2.0-a\tb\x7fc\xc2\x85d\xe2\x80\xaee\xffz\r", false);
        assert_eq!(v, "SSH-2.0-a\u{fffd}b\u{fffd}c\u{fffd}d\u{fffd}e\u{fffd}z");
        assert!(!cut);
        for c in [
            '\u{061c}', '\u{200e}', '\u{200f}', '\u{202a}', '\u{2066}', '\u{2069}', '\u{0}',
        ] {
            let line = format!("SSH-2.0-x{c}y");
            let (v, _) = client_version(line.as_bytes(), false);
            assert_eq!(v, "SSH-2.0-x\u{fffd}y", "{c:?}");
        }
        // 255 bytes exactly is whole; one more is cut; a multi-byte character is never split.
        let exact = format!("SSH-2.0-{}", "a".repeat(255 - 8));
        assert_eq!(
            client_version(exact.as_bytes(), false),
            (exact.clone(), false)
        );
        let over = format!("{exact}b");
        assert_eq!(client_version(over.as_bytes(), false), (exact, true));
        let multi = format!("SSH-2.0-{}é", "a".repeat(255 - 9));
        let (v, cut) = client_version(multi.as_bytes(), false);
        assert!(cut && v.len() == 254 && v.ends_with('a'));
        // Replacement characters count in bytes after cleaning.
        let controls = format!("SSH-2.0-{}", "\u{1}".repeat(100));
        let (v, cut) = client_version(controls.as_bytes(), false);
        assert!(cut && v.len() <= 255);
    }

    #[test]
    fn version_only_handshake_has_no_kexinit_fields() {
        let h = handshake(&("SSH-2.0-x".into(), true), None);
        assert_eq!(h.stage, SshStage::Version);
        assert!(h.client_version_truncated);
        assert!(h.hassh.is_none() && h.hassh_algorithms.is_none());
        assert!(h.server_host_key_algorithms.is_none());
        h.check().unwrap();
    }

    #[test]
    fn long_lists_are_cut_with_flags_and_hassh_over_the_whole() {
        let kex = "k".repeat(3000);
        let hka = "h".repeat(2000);
        let p = kexinit_packet([&kex, &hka, "e", "e", "m", "m", "c", "c", "", ""]);
        let k = parse_kexinit(&p[5..p.len() - usize::from(p[4])]).unwrap();
        let h = handshake(&("SSH-2.0-x".into(), false), Some(&k));
        assert_eq!(
            h.hassh_algorithms.as_ref().unwrap().len(),
            MAX_SSH_HASSH_ALGORITHMS_BYTES
        );
        assert!(h.hassh_algorithms_truncated);
        assert_eq!(
            h.server_host_key_algorithms.as_ref().unwrap().len(),
            MAX_SSH_HOST_KEY_ALGORITHMS_BYTES
        );
        assert!(h.server_host_key_algorithms_truncated);
        assert_eq!(h.hassh, Some(k.hassh()));
        h.check().unwrap();
        // An empty host key list is omitted.
        let mut lists = LISTS;
        lists[1] = "";
        let p = kexinit_packet(lists);
        let k = parse_kexinit(&p[5..p.len() - usize::from(p[4])]).unwrap();
        let h = handshake(&("SSH-2.0-x".into(), false), Some(&k));
        assert!(h.server_host_key_algorithms.is_none());
        h.check().unwrap();
    }

    #[test]
    fn invalid_input_is_refused_without_a_handshake() {
        for input in [
            b"GET / HTTP/1.1\r\n".to_vec(),
            b"\x16\x03\x01".to_vec(),
            b"ssh-2.0-lower\r\n".to_vec(),
            format!("SSH-{}", "a".repeat(MAX_VERSION_LINE_BYTES)).into_bytes(),
        ] {
            let mut d = ClientDecoder::new();
            assert_eq!(d.push(&input), Progress::Invalid);
            assert!(d.version.is_none());
        }
        let version = b"SSH-2.0-x\r\n".to_vec();
        let mut bad_packets: Vec<Vec<u8>> = vec![
            // Too large, too small.
            vec![0, 0, 0x80, 0, 4],
            vec![0, 0, 0, 2, 4],
        ];
        // Not a KEXINIT.
        let mut p = kexinit_packet(LISTS);
        p[5] = 21;
        bad_packets.push(p);
        // Padding longer than the packet.
        let mut p = kexinit_packet(LISTS);
        p[4] = 255;
        bad_packets.push(p);
        // A name-list with a space or non-ASCII.
        let mut lists = LISTS;
        lists[0] = "curve25519 sha256";
        bad_packets.push(kexinit_packet(lists));
        let mut lists = LISTS;
        lists[2] = "aes128-ctré";
        bad_packets.push(kexinit_packet(lists));
        // Truncated name-lists.
        let mut p = kexinit_packet(LISTS);
        let len = p.len();
        p[22..26].copy_from_slice(&(len as u32).to_be_bytes());
        bad_packets.push(p);
        for packet in bad_packets {
            let mut d = ClientDecoder::new();
            let mut input = version.clone();
            input.extend_from_slice(&packet);
            assert_eq!(d.push(&input), Progress::Invalid, "{packet:?}");
            // The version still counts: the decoy records stage `version`.
            assert!(d.version.is_some() && d.kexinit.is_none());
            assert!(d.kexinit_bytes > 0);
        }
    }

    #[test]
    fn server_kexinit_is_a_well_formed_packet() {
        let p = server_kexinit_packet();
        let len = u32::from_be_bytes([p[0], p[1], p[2], p[3]]) as usize;
        assert_eq!(len + 4, p.len());
        assert_eq!(p.len() % 8, 0);
        let padding = usize::from(p[4]);
        assert!(padding >= 4);
        let k = parse_kexinit(&p[5..p.len() - padding]).unwrap();
        assert!(k.hassh_algorithms.starts_with("curve25519-sha256"));
        // Random cookie.
        assert_ne!(server_kexinit_packet()[5..22], p[5..22]);
    }
}
