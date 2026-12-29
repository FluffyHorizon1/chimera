//! Low-interaction SSH decoy (#22). Phase 1 (`ssh.handshake`, agreed rev 1) and phase 2 (credentials, agreed with the
//! SIEM): off by default (`[ssh]` table absent).
//!
//! The decoy speaks SSH through `russh` with its own host key: key exchange, then the authentication protocol, where
//! every request is recorded and refused. Nothing ever authenticates, so no channel, shell or command exists.
//!
//! - The client's identification string and key exchange offer (sent in clear) give one `ssh.handshake` (client
//!   version and HASSH fingerprint), decoded from the stream on its way in.
//! - Each "password" request, and each keyboard-interactive round (exactly one prompt; the first response only), is
//!   one `auth.attempt` (`ssh_password`, `ssh_keyboard_interactive`), captured under the same password policy and
//!   key as the other decoys. They share `ssh.max_attempts`; then the session ends with `max_attempts`.
//! - "publickey" offers are counted, with up to 8 distinct key fingerprints, in `session.end` `data.ssh` (rev 2).
//!   They are never an `auth.attempt` and never succeed.
//! - `session.end` `raw_input` is always empty: the stream is encrypted and, decrypted, carries passwords.
//!
//! It never echoes attacker input, executes nothing and opens no outbound connections. Every session is bounded in
//! time and bytes.

use std::collections::{BTreeSet, HashMap};
use std::net::IpAddr;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context as TaskContext, Poll};
use std::time::Duration;

use chimera_event::{
    AuthAttempt, EndReason, Endpoint, EventBody, MAX_SSH_CLIENT_VERSION_BYTES,
    MAX_SSH_HASSH_ALGORITHMS_BYTES, MAX_SSH_HOST_KEY_ALGORITHMS_BYTES, MAX_SSH_PUBLICKEY_SHA256,
    RawCapture, SSH_KEYBOARD_INTERACTIVE_METHOD, SSH_PASSWORD_METHOD, SensorInfo, SessionEnd,
    SessionStart, SshHandshake, SshStage, SshSummary, Transport, ssh_version_char_replaced,
};
use md5::{Digest, Md5};
use russh::kex;
use russh::keys::PrivateKey;
use russh::server::{Auth, Handler, PublicKeyOffer, Response};
use russh::{MethodKind, MethodSet};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Notify, OwnedSemaphorePermit, Semaphore, watch};
use tokio::time::Instant;
use uuid::Uuid;

use crate::admission::Admission;
use crate::capture::{self, PasswordPolicy};
use crate::config::SshConfig;
use crate::server::{self, Common, Decoy, io_end_reason, stopped};
use crate::sink::EventSink;

/// Longest client identification line read, in bytes, before the decoy gives up on it (RFC 4253 allows 255 with
/// CR LF; anything longer is cut when recorded).
pub const MAX_VERSION_LINE_BYTES: usize = 8 * 1024;
/// Largest client key exchange packet accepted, in bytes including the 4-byte length.
pub const MAX_KEXINIT_PACKET_BYTES: usize = 32 * 1024;
/// `SSH_MSG_KEXINIT` (RFC 4253 section 7.1).
const MSG_KEXINIT: u8 = 20;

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
    /// The stream offset after which the client's bytes may start the expensive key exchange: the end of its key
    /// exchange offer once that is complete, or the end of the identification line when the offer is not valid.
    /// `None` until one of those is known (and for a stream that is not SSH at all).
    pub gate_at: Option<u64>,
    /// Stream offset of the first byte of `buf`.
    buf_offset: u64,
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
        let progress = self.push_inner(data);
        if self.gate_at.is_none() && self.version.is_some() {
            match progress {
                Progress::More => {}
                Progress::Done => {
                    self.gate_at = Some(self.buf_offset + self.kexinit_bytes);
                }
                Progress::Invalid => self.gate_at = Some(self.buf_offset),
            }
        }
        progress
    }

    fn push_inner(&mut self, data: &[u8]) -> Progress {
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
            self.buf_offset += lf as u64 + 1;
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

/// Most authentication requests of any method in one session (russh's own limit), so that a client cannot spin on
/// publickey offers. Credential attempts are limited separately by `ssh.max_attempts`.
const MAX_AUTH_REQUESTS: usize = 64;
/// Bytes of a user name or password kept (RFC 4252 allows more; the rest is counted in `length` and flagged).
pub const MAX_CREDENTIAL_BYTES: usize = 256;
/// The single keyboard-interactive prompt.
const KI_PROMPT: &str = "Password: ";
/// Largest single read from the client.
const READ_CHUNK: usize = 16 * 1024;

/// Default for `ssh.handshake_slots`: sessions that may be in the key exchange at the same moment, across the whole
/// decoy. The key exchange is the only expensive step of a session and runs on the shared worker threads, so a burst
/// of clients that are ready for it queues here instead of taking every worker. A slot is taken only once the
/// client's identification line, its key exchange offer and the whole packet after the offer (its key exchange
/// message) are in, and that packet is held back until the slot is held. A client that connects and says nothing,
/// or stalls anywhere before that point, holds none.
pub const MAX_CONCURRENT_HANDSHAKES: usize = 8;
/// Default for `ssh.handshake_slots_per_source`: slots one source may hold at once, so a few sources cannot starve the
/// rest. A source is one IPv4 address or one IPv6 prefix ([`HANDSHAKE_IPV6_PREFIX_LEN`]).
pub const MAX_HANDSHAKES_PER_SOURCE: usize = 2;
/// Default for `ssh.handshake_slot_ms`: a session gives its handshake slot back this long after it was granted even if
/// the key exchange is not over. By then the client's key exchange message has long been processed (it was complete
/// before the slot was granted), so a client that stops answering cannot hold a slot for longer.
pub const HANDSHAKE_SLOT_MS: u64 = 1000;
/// Default for `ssh.handshake_ipv6_prefix`: IPv6 sources in the same /64 count as one source.
pub const HANDSHAKE_IPV6_PREFIX_LEN: u8 = 64;
/// The longest packet after the key exchange offer that is waited for in full before a slot is asked for. A longer
/// declared length is not a key exchange message the decoy accepts: the slot is asked for at once, and russh refuses
/// the packet and ends the session (which frees the slot).
const MAX_KEX_MESSAGE_BYTES: usize = 16 * 1024;

/// The source a handshake slot is counted against: the IPv4 address (also for an IPv4-mapped IPv6 address), or the
/// IPv6 address cut to its first `ipv6_prefix_len` bits.
pub fn handshake_source(ip: IpAddr, ipv6_prefix_len: u8) -> IpAddr {
    match ip {
        IpAddr::V4(_) => ip,
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                return IpAddr::V4(v4);
            }
            let bits = u32::from(ipv6_prefix_len.min(128));
            let mask = u128::MAX.checked_shl(128 - bits).unwrap_or(0);
            IpAddr::V6(std::net::Ipv6Addr::from(u128::from(v6) & mask))
        }
    }
}

/// Whether `held` (the bytes after the client's key exchange offer) holds the whole next packet, or a header that no
/// accepted key exchange message has.
fn next_packet_in(held: &[u8]) -> bool {
    let Some(header) = held.first_chunk::<4>() else {
        return false;
    };
    let len = usize::try_from(u32::from_be_bytes(*header)).unwrap_or(usize::MAX);
    len > MAX_KEX_MESSAGE_BYTES || held.len() >= 4 + len
}

/// A held handshake slot: one global and one per-source permit.
struct HandshakeSlot {
    _source: OwnedSemaphorePermit,
    _global: OwnedSemaphorePermit,
}

type SlotFuture = Pin<Box<dyn std::future::Future<Output = Option<HandshakeSlot>> + Send>>;

/// Everything an SSH session needs. Shared by all sessions of one listener.
pub struct SshDecoy {
    pub config: SshConfig,
    pub policy: PasswordPolicy,
    russh: Arc<russh::server::Config>,
    common: Common,
    handshake_slots: Arc<Semaphore>,
    /// Per-source semaphores, keyed by [`handshake_source`].
    source_slots: Mutex<HashMap<IpAddr, Arc<Semaphore>>>,
}

impl SshDecoy {
    /// A decoy with an in-memory host key (see [`SshDecoy::with_host_key`] for the persistent one).
    ///
    /// # Panics
    /// If the operating system's random number generator fails.
    pub fn new(
        config: SshConfig,
        tenant: String,
        mut sensor: SensorInfo,
        policy: PasswordPolicy,
        _raw_input_max_bytes: usize,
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
        #[allow(clippy::expect_used)]
        let key = crate::ssh_host_key::ephemeral().expect("generating an SSH host key");
        let russh = Arc::new(russh_config(&config, key));
        let handshake_slots = Arc::new(Semaphore::new(config.handshake_slots));
        Self {
            config,
            policy,
            russh,
            common,
            handshake_slots,
            source_slots: Mutex::new(HashMap::new()),
        }
    }

    /// Wait for a handshake slot for `ip`: first one of its source's own ([`handshake_source`]), then a global one (so
    /// a source at its limit queues behind itself and does not take a place in the global queue).
    fn acquire_handshake_slot(self: Arc<Self>, ip: IpAddr) -> SlotFuture {
        let source = handshake_source(ip, self.config.handshake_ipv6_prefix);
        let per_source_limit = self.config.handshake_slots_per_source;
        Box::pin(async move {
            let per_source = {
                let mut map = self
                    .source_slots
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                // An entry nobody holds or waits on is only the map's own reference: forget it.
                map.retain(|_, s| Arc::strong_count(s) > 1);
                Arc::clone(
                    map.entry(source)
                        .or_insert_with(|| Arc::new(Semaphore::new(per_source_limit))),
                )
            };
            let source = per_source.acquire_owned().await.ok()?;
            let global = Arc::clone(&self.handshake_slots)
                .acquire_owned()
                .await
                .ok()?;
            Some(HandshakeSlot {
                _source: source,
                _global: global,
            })
        })
    }

    /// Use `key` (the persistent host key, [`crate::ssh_host_key::load_or_create`]).
    pub fn with_host_key(mut self, key: PrivateKey) -> Self {
        self.russh = Arc::new(russh_config(&self.config, key));
        self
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

/// The key exchange algorithms the decoy offers, most preferred first: the elliptic-curve and hybrid exchanges that
/// current clients prefer, and the markers for extension negotiation and strict key exchange. No Diffie-Hellman
/// group and no group exchange is offered: their cost is borne by the sensor, and a modern client never needs them.
pub const KEX_ALGORITHMS: &[kex::Name] = &[
    kex::MLKEM768X25519_SHA256,
    kex::CURVE25519,
    kex::CURVE25519_PRE_RFC_8731,
    kex::EXTENSION_SUPPORT_AS_CLIENT,
    kex::EXTENSION_SUPPORT_AS_SERVER,
    kex::EXTENSION_OPENSSH_STRICT_KEX_AS_CLIENT,
    kex::EXTENSION_OPENSSH_STRICT_KEX_AS_SERVER,
];

fn russh_config(config: &SshConfig, key: PrivateKey) -> russh::server::Config {
    // russh 0.67 marks `server::Config` `#[non_exhaustive]`, so it is built from `Default` and then
    // filled in. That keeps the library defaults this decoy relies on, including `max_channels`
    // (1024) and the refusal of a rekey before authentication.
    let mut server = russh::server::Config::default();
    server.preferred = russh::Preferred {
        kex: std::borrow::Cow::Borrowed(KEX_ALGORITHMS),
        ..russh::Preferred::DEFAULT
    };
    server.server_id = russh::SshId::Standard(config.server_version().into());
    server.methods = MethodSet::from(
        &[
            MethodKind::Password,
            MethodKind::KeyboardInteractive,
            MethodKind::PublicKey,
        ][..],
    );
    server.auth_rejection_time = config.failure_delay();
    // The first "none" request only asks which methods exist.
    server.auth_rejection_time_initial = Some(Duration::ZERO);
    server.keys = vec![key];
    server.max_auth_attempts = MAX_AUTH_REQUESTS;
    server.inactivity_timeout = Some(config.idle_timeout());
    server.nodelay = true;
    server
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
        run_session(self, stream, src, dst, shutdown).await;
    }
}

/// What a session has seen so far, shared by the stream tap, the authentication handler and the session task.
struct State {
    seq: u32,
    client: ClientDecoder,
    /// The client stream is no longer decoded (handshake complete or not SSH).
    decoded: bool,
    handshake_emitted: bool,
    bytes_in: u64,
    bytes_out: u64,
    attempts: u32,
    auth_requests: usize,
    publickey_offers: u32,
    publickey_sha256: BTreeSet<String>,
    publickey_sha256_truncated: bool,
    /// Set when the decoy itself ends the session (byte limit, attempt limit).
    end: Option<EndReason>,
}

struct Ctx {
    /// Signalled when the key exchange is over (the first authentication request) or the session ends.
    handshake_over: Notify,
    decoy: Arc<SshDecoy>,
    id: Uuid,
    src: Endpoint,
    dst: Endpoint,
    state: Mutex<State>,
}

impl Ctx {
    fn lock(&self) -> std::sync::MutexGuard<'_, State> {
        // A panic while holding the lock leaves plain counters behind; carry on with them.
        self.state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    fn emit(&self, state: &mut State, body: EventBody) {
        let event = self
            .decoy
            .common
            .event(self.id, state.seq, self.src, self.dst, body);
        state.seq += 1;
        if let Some(event) = event {
            self.decoy.common.emit(event);
        }
    }

    /// The `ssh.handshake`, at most once per session and only after a line starting `SSH-`.
    fn emit_handshake(&self, state: &mut State) {
        if state.handshake_emitted {
            return;
        }
        let Some(version) = state.client.version.clone() else {
            return;
        };
        state.handshake_emitted = true;
        let body = handshake(&version, state.client.kexinit.as_ref());
        tracing::info!(
            decoy = "ssh", src = %self.src.ip, session_id = %self.id, stage = ?body.stage, hassh = body.hassh.as_deref(),
            "ssh: handshake"
        );
        self.emit(state, EventBody::SshHandshake(body));
    }

    /// One credential attempt (a password request or a keyboard-interactive round). Returns `false` when the
    /// session has used its attempts and must end.
    fn credential(&self, method: &str, user: &str, secret: &[u8]) -> bool {
        let mut state = self.lock();
        self.emit_handshake(&mut state);
        state.attempts += 1;
        let user = user.as_bytes();
        let username = capture::text(
            &user[..user.len().min(MAX_CREDENTIAL_BYTES)],
            user.len() > MAX_CREDENTIAL_BYTES,
        );
        let kept = &secret[..secret.len().min(MAX_CREDENTIAL_BYTES)];
        let password = self.decoy.policy.password(
            kept,
            secret.len() as u64,
            secret.len() > MAX_CREDENTIAL_BYTES,
        );
        tracing::info!(
            decoy = "ssh", src = %self.src.ip, session_id = %self.id, attempt = state.attempts, method,
            username = ?username.text, "ssh: login attempt"
        );
        let attempt = state.attempts;
        self.emit(
            &mut state,
            EventBody::AuthAttempt(AuthAttempt {
                attempt,
                method: method.into(),
                username,
                password,
                success: false,
            }),
        );
        if state.attempts >= self.decoy.config.max_attempts {
            state.end = Some(EndReason::MaxAttempts);
            return false;
        }
        true
    }
}

/// The client stream, observed on the way to russh: counts bytes both ways, enforces `max_session_bytes`, and
/// decodes the clear-text identification line and key exchange offer for `ssh.handshake`. Nothing else of the
/// (encrypted) stream is kept.
struct Tap {
    inner: TcpStream,
    ctx: Arc<Ctx>,
    /// Bytes read from the client and not yet passed to russh.
    pending: Vec<u8>,
    /// Bytes passed to russh so far (a stream offset).
    fed: u64,
    gate: Gate,
}

/// Whether the bytes after the client's key exchange offer may be passed on yet.
enum Gate {
    /// No slot asked for yet.
    Closed,
    /// Waiting for a handshake slot.
    Waiting(SlotFuture),
    /// A slot is held (its release is handled by [`release_handshake_slot`]).
    Open,
}

impl Tap {
    /// Read what the client has sent (never past the byte budget), decode the clear-text start of the stream, and
    /// append it to `pending`. `Ready(Ok(0))` is the end of the stream.
    fn fill(&mut self, cx: &mut TaskContext<'_>) -> Poll<std::io::Result<usize>> {
        let limit = self.ctx.decoy.config.max_session_bytes;
        let room = {
            let mut state = self.ctx.lock();
            if state.end.is_some() {
                return Poll::Ready(Err(std::io::Error::other("session ended by the decoy")));
            }
            let room = limit.saturating_sub(state.bytes_in);
            if room == 0 {
                state.end = Some(EndReason::ByteLimit);
                return Poll::Ready(Err(std::io::Error::other("session byte limit")));
            }
            usize::try_from(room).unwrap_or(usize::MAX)
        };
        let mut tmp = vec![0u8; room.min(READ_CHUNK)];
        let mut part = ReadBuf::new(&mut tmp);
        match Pin::new(&mut self.inner).poll_read(cx, &mut part) {
            Poll::Ready(Ok(())) => {}
            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
            Poll::Pending => return Poll::Pending,
        }
        let data = part.filled();
        if data.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let mut state = self.ctx.lock();
        state.bytes_in += data.len() as u64;
        if !state.decoded {
            match state.client.push(data) {
                Progress::More => {}
                Progress::Done => {
                    state.decoded = true;
                    self.ctx.emit_handshake(&mut state);
                }
                Progress::Invalid => state.decoded = true,
            }
        }
        drop(state);
        self.pending.extend_from_slice(data);
        Poll::Ready(Ok(data.len()))
    }
}

impl AsyncRead for Tap {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        let this = &mut *self;
        // Do not hand russh bytes that arrived after the decoy ended the session, including a request
        // past the authentication cap that is already in `pending` (#251).
        if this.ctx.lock().end.is_some() {
            return Poll::Ready(Err(std::io::Error::other("session ended by the decoy")));
        }
        if this.pending.is_empty() {
            match this.fill(cx) {
                Poll::Ready(Ok(0)) => return Poll::Ready(Ok(())),
                Poll::Ready(Ok(_)) => {}
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => return Poll::Pending,
            }
        }
        // Hold back what follows the key exchange offer until a handshake slot is held, and ask for one only once the
        // whole next packet (the client's key exchange message) is in, so that the slot is used at once.
        let mut allowed = this.pending.len();
        let gate_at = this.ctx.lock().client.gate_at;
        if !matches!(this.gate, Gate::Open)
            && let Some(at) = gate_at
        {
            allowed =
                allowed.min(usize::try_from(at.saturating_sub(this.fed)).unwrap_or(usize::MAX));
            if allowed == 0 {
                if matches!(this.gate, Gate::Closed) {
                    // `fed == at` here, so `pending` is exactly what the client sent after its offer.
                    while !next_packet_in(&this.pending) {
                        match this.fill(cx) {
                            // The client hung up before its key exchange message was complete.
                            Poll::Ready(Ok(0)) => return Poll::Ready(Ok(())),
                            Poll::Ready(Ok(_)) => {}
                            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                            Poll::Pending => return Poll::Pending,
                        }
                    }
                    let decoy = Arc::clone(&this.ctx.decoy);
                    this.gate = Gate::Waiting(decoy.acquire_handshake_slot(this.ctx.src.ip));
                }
                if let Gate::Waiting(wait) = &mut this.gate {
                    match wait.as_mut().poll(cx) {
                        Poll::Pending => return Poll::Pending,
                        Poll::Ready(None) => {
                            return Poll::Ready(Err(std::io::Error::other(
                                "handshake slots closed",
                            )));
                        }
                        Poll::Ready(Some(slot)) => {
                            tokio::spawn(release_handshake_slot(slot, Arc::clone(&this.ctx)));
                            this.gate = Gate::Open;
                            allowed = this.pending.len();
                        }
                    }
                }
            }
        }
        let n = allowed.min(buf.remaining());
        buf.put_slice(&this.pending[..n]);
        this.pending.drain(..n);
        this.fed += n as u64;
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for Tap {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        data: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        let this = &mut *self;
        let result = Pin::new(&mut this.inner).poll_write(cx, data);
        if let Poll::Ready(Ok(n)) = &result {
            this.ctx.lock().bytes_out += *n as u64;
        }
        result
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
    ) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

/// Why the decoy stops a session from inside russh.
#[derive(Debug)]
enum Stop {
    Russh(russh::Error),
    /// The decoy ended the session itself (see [`State::end`]).
    Decoy,
}

impl From<russh::Error> for Stop {
    fn from(e: russh::Error) -> Self {
        Self::Russh(e)
    }
}

/// The authentication side: every request is recorded and refused. No method ever succeeds.
struct AuthHandler {
    ctx: Arc<Ctx>,
}

impl AuthHandler {
    fn reject() -> Auth {
        Auth::Reject {
            proceed_with_methods: None,
            partial_success: false,
        }
    }

    /// Count one authentication request. Returns `false` once the cap is already used, so a request that
    /// arrived in the same read as the last allowed one is not answered. Closing the socket on the next read
    /// is not enough: under load the next packet is already buffered (#251).
    fn request(&self) -> bool {
        // Authentication starts after the key exchange: give the slot back.
        self.ctx.handshake_over.notify_one();
        let mut state = self.ctx.lock();
        if state.auth_requests >= MAX_AUTH_REQUESTS {
            state.end = Some(EndReason::MaxAttempts);
            return false;
        }
        state.auth_requests += 1;
        if state.auth_requests >= MAX_AUTH_REQUESTS {
            state.end = Some(EndReason::MaxAttempts);
        }
        true
    }
}

impl Handler for AuthHandler {
    type Error = Stop;

    async fn auth_none(&mut self, _user: &str) -> Result<Auth, Stop> {
        if !self.request() {
            return Err(Stop::Decoy);
        }
        Ok(Self::reject())
    }

    async fn auth_password(&mut self, user: &str, password: &str) -> Result<Auth, Stop> {
        if !self.request() {
            return Err(Stop::Decoy);
        }
        if self
            .ctx
            .credential(SSH_PASSWORD_METHOD, user, password.as_bytes())
        {
            Ok(Self::reject())
        } else {
            Err(Stop::Decoy)
        }
    }

    async fn auth_keyboard_interactive<'a>(
        &'a mut self,
        user: &str,
        _submethods: &str,
        response: Option<Response<'a>>,
    ) -> Result<Auth, Stop> {
        let Some(mut response) = response else {
            // A new round: exactly one prompt, not echoed.
            if !self.request() {
                return Err(Stop::Decoy);
            }
            return Ok(Auth::Partial {
                name: "".into(),
                instructions: "".into(),
                prompts: vec![(KI_PROMPT.into(), false)].into(),
            });
        };
        // The answer to the round: the first response only; any others are ignored.
        let first = response.next().unwrap_or_default();
        if self
            .ctx
            .credential(SSH_KEYBOARD_INTERACTIVE_METHOD, user, &first)
        {
            Ok(Self::reject())
        } else {
            Err(Stop::Decoy)
        }
    }

    async fn auth_publickey_offered(
        &mut self,
        _user: &str,
        offer: PublicKeyOffer<'_>,
    ) -> Result<Auth, Stop> {
        if !self.request() {
            return Err(Stop::Decoy);
        }
        let digest = offer.public_key.fingerprint(russh::keys::HashAlg::Sha256);
        let hex: String = digest
            .as_bytes()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        let mut state = self.ctx.lock();
        self.ctx.emit_handshake(&mut state);
        state.publickey_offers = state.publickey_offers.saturating_add(1);
        if !state.publickey_sha256.contains(&hex) {
            if state.publickey_sha256.len() < MAX_SSH_PUBLICKEY_SHA256 {
                state.publickey_sha256.insert(hex);
            } else {
                state.publickey_sha256_truncated = true;
            }
        }
        Ok(Self::reject())
    }

    async fn auth_publickey(
        &mut self,
        _user: &str,
        _key: russh::server::VerifiedPublicKey<'_>,
    ) -> Result<Auth, Stop> {
        // Not reached: every offer is refused before a signature is checked.
        Ok(Self::reject())
    }
}

async fn run_session(
    decoy: Arc<SshDecoy>,
    stream: TcpStream,
    src: Endpoint,
    dst: Endpoint,
    mut shutdown: watch::Receiver<bool>,
) {
    let started = Instant::now();
    let deadline = started + decoy.config.session_timeout();
    let ctx = Arc::new(Ctx {
        handshake_over: Notify::new(),
        decoy: Arc::clone(&decoy),
        id: Uuid::now_v7(),
        src,
        dst,
        state: Mutex::new(State {
            seq: 0,
            client: ClientDecoder::new(),
            decoded: false,
            handshake_emitted: false,
            bytes_in: 0,
            bytes_out: 0,
            attempts: 0,
            auth_requests: 0,
            publickey_offers: 0,
            publickey_sha256: BTreeSet::new(),
            publickey_sha256_truncated: false,
            end: None,
        }),
    });
    tracing::info!(decoy = "ssh", src = %src.ip, src_port = src.port, session_id = %ctx.id, "ssh: session start");
    {
        let mut state = ctx.lock();
        ctx.emit(
            &mut state,
            EventBody::SessionStart(SessionStart {
                transport: Transport::Tcp,
            }),
        );
    }
    let tap = Tap {
        inner: stream,
        ctx: Arc::clone(&ctx),
        pending: Vec::new(),
        fed: 0,
        gate: Gate::Closed,
    };
    let handler = AuthHandler {
        ctx: Arc::clone(&ctx),
    };
    let reason = converse(&decoy, tap, handler, deadline, &mut shutdown).await;
    ctx.handshake_over.notify_one();
    let reason = ctx.lock().end.unwrap_or(reason);

    let mut state = ctx.lock();
    ctx.emit_handshake(&mut state);
    let duration_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
    let (bytes_in, bytes_out) = (state.bytes_in, state.bytes_out);
    tracing::info!(decoy = "ssh", src = %src.ip, session_id = %ctx.id, ?reason, bytes_in, "ssh: session end");
    let ssh = u32::try_from(state.client.kexinit_bytes)
        .ok()
        .and_then(std::num::NonZeroU32::new)
        .map(|kexinit_bytes| SshSummary {
            kexinit_bytes,
            publickey_offers: std::num::NonZeroU32::new(state.publickey_offers),
            publickey_sha256: (!state.publickey_sha256.is_empty())
                .then(|| state.publickey_sha256.iter().cloned().collect()),
            publickey_sha256_truncated: state.publickey_sha256_truncated,
        });
    let auth_attempts = state.attempts;
    ctx.emit(
        &mut state,
        EventBody::SessionEnd(SessionEnd {
            reason,
            duration_ms,
            bytes_in,
            bytes_out,
            auth_attempts,
            // Always empty for SSH: the stream is encrypted and, decrypted, carries passwords (#22).
            raw_input: RawCapture {
                b64: String::new(),
                captured_bytes: 0,
                total_bytes: bytes_in,
                sha256: String::new(),
                hmac_sha256: None,
                key_id: None,
            },
            telnet: None,
            http: None,
            ssh,
            // Filled in by the spool writer (#86).
            events_dropped_oversized: None,
        }),
    );
}

/// Run the SSH protocol until the client leaves, a limit is reached or the sensor stops.
async fn converse(
    decoy: &SshDecoy,
    tap: Tap,
    handler: AuthHandler,
    deadline: Instant,
    shutdown: &mut watch::Receiver<bool>,
) -> EndReason {
    let config = Arc::clone(&decoy.russh);
    // Until the identification strings are exchanged, russh applies no timeout of its own.
    let idle_end = (Instant::now() + decoy.config.idle_timeout()).min(deadline);
    let ended = || {
        if idle_end >= deadline {
            EndReason::SessionTimeout
        } else {
            EndReason::IdleTimeout
        }
    };
    let start = russh::server::run_stream(config, tap, handler);
    let session = tokio::select! {
        () = stopped(shutdown) => return EndReason::SensorShutdown,
        () = tokio::time::sleep_until(idle_end) => return ended(),
        r = start => match r {
            Ok(session) => session,
            Err(e) => return stop_reason(&e),
        },
    };
    let handle = session.handle();
    let mut session = std::pin::pin!(session);
    let reason = tokio::select! {
        () = stopped(shutdown) => EndReason::SensorShutdown,
        () = tokio::time::sleep_until(deadline) => EndReason::SessionTimeout,
        r = &mut session => return match r {
            Ok(()) => EndReason::ClientClosed,
            Err(e) => stop_reason(&e),
        },
    };
    // Close the connection: russh owns it in its own task.
    let _ = handle
        .disconnect(
            russh::Disconnect::ByApplication,
            String::new(),
            String::new(),
        )
        .await;
    let _ = tokio::time::timeout(Duration::from_secs(5), &mut session).await;
    reason
}

/// Hold `slot` until the key exchange is over, the session ends or `ssh.handshake_slot_ms` passes (from the moment it
/// was granted).
async fn release_handshake_slot(slot: HandshakeSlot, ctx: Arc<Ctx>) {
    let max = ctx.decoy.config.handshake_slot_max();
    let _ = tokio::time::timeout(max, ctx.handshake_over.notified()).await;
    drop(slot);
}

fn stop_reason(e: &Stop) -> EndReason {
    match e {
        // The decoy's own reason is in the state.
        Stop::Decoy => EndReason::MaxAttempts,
        Stop::Russh(e) => match e {
            russh::Error::InactivityTimeout
            | russh::Error::Elapsed(_)
            | russh::Error::ConnectionTimeout
            | russh::Error::KeepaliveTimeout => EndReason::IdleTimeout,
            russh::Error::Disconnect | russh::Error::HUP => EndReason::ClientClosed,
            russh::Error::IO(io) => io_end_reason(io),
            _ => EndReason::ProtocolError,
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn handshake_sources_are_ipv4_addresses_and_ipv6_prefixes() {
        let ip = |s: &str| s.parse::<IpAddr>().unwrap();
        // IPv4: the address itself.
        assert_eq!(handshake_source(ip("192.0.2.7"), 64), ip("192.0.2.7"));
        assert_ne!(
            handshake_source(ip("192.0.2.7"), 64),
            handshake_source(ip("192.0.2.8"), 64)
        );
        // IPv4-mapped IPv6 counts as the IPv4 address.
        assert_eq!(
            handshake_source(ip("::ffff:192.0.2.7"), 64),
            ip("192.0.2.7")
        );
        // IPv6: every address of one /64 is one source; another /64 is another.
        let a = handshake_source(ip("2001:db8:1:2:aaaa::1"), 64);
        assert_eq!(a, ip("2001:db8:1:2::"));
        assert_eq!(
            a,
            handshake_source(ip("2001:db8:1:2:ffff:ffff:ffff:ffff"), 64)
        );
        assert_ne!(a, handshake_source(ip("2001:db8:1:3::1"), 64));
        // Other prefix lengths, including the whole address.
        assert_eq!(
            handshake_source(ip("2001:db8:1:2::9"), 48),
            ip("2001:db8:1::")
        );
        assert_eq!(handshake_source(ip("2001:db8::9"), 128), ip("2001:db8::9"));
        assert_eq!(handshake_source(ip("2001:db8::9"), 0), ip("::"));
    }

    #[test]
    fn a_slot_is_asked_for_only_once_the_next_packet_is_complete() {
        assert!(!next_packet_in(&[]));
        assert!(!next_packet_in(&[0, 0, 1]));
        // A 44-byte packet: incomplete until all 4 + 44 bytes are in.
        let mut held = vec![0, 0, 0, 44];
        assert!(!next_packet_in(&held));
        held.extend_from_slice(&[0u8; 43]);
        assert!(!next_packet_in(&held));
        held.push(0);
        assert!(next_packet_in(&held));
        // A length no accepted key exchange message has: asked for at once (russh refuses the packet).
        let huge = u32::try_from(MAX_KEX_MESSAGE_BYTES + 1)
            .unwrap()
            .to_be_bytes();
        assert!(next_packet_in(&huge));
        assert!(next_packet_in(&[0xff, 0xff, 0xff, 0xff]));
    }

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
}
