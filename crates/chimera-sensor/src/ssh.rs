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
use crate::handshake_rate::HandshakeRate;
use crate::server::{self, Common, Decoy, io_end_reason, stopped};
use crate::sink::EventSink;

/// Longest client identification line read, in bytes, before the decoy gives up on it (RFC 4253 allows 255 with
/// CR LF; anything longer is cut when recorded).
pub const MAX_VERSION_LINE_BYTES: usize = 8 * 1024;
/// Largest client key exchange packet accepted, in bytes including the 4-byte length.
pub const MAX_KEXINIT_PACKET_BYTES: usize = 32 * 1024;
/// `SSH_MSG_KEXINIT` (RFC 4253 section 7.1).
const MSG_KEXINIT: u8 = 20;
/// `SSH_MSG_KEX_ECDH_INIT` (RFC 5656 section 4, RFC 8731): the client's key exchange message for every key exchange
/// the decoy offers (`curve25519-sha256` and `mlkem768x25519-sha256`).
const MSG_KEX_ECDH_INIT: u8 = 30;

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
    parse_kexinit_and_guess(payload).map(|(k, _)| k)
}

/// [`parse_kexinit`], and whether the client set `first_kex_packet_follows` (it sends a guessed key exchange packet
/// before it has seen the server's offer).
fn parse_kexinit_and_guess(payload: &[u8]) -> Option<(Kexinit, bool)> {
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
    let guess_follows = *rest.get(..5)?.first()? != 0;
    let recorded = [lists[0], lists[1], lists[2], lists[4], lists[6]];
    if !recorded
        .iter()
        .all(|l| l.bytes().all(|b| b.is_ascii_graphic()))
    {
        return None;
    }
    Some((
        Kexinit {
            hassh_algorithms: format!("{};{};{};{}", lists[0], lists[2], lists[4], lists[6]),
            server_host_key_algorithms: lists[1].to_owned(),
        },
        guess_follows,
    ))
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
    /// The offer's `first_kex_packet_follows` flag. The decoy does not take guessed key exchange packets.
    pub first_kex_packet_follows: bool,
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
        match parse_kexinit_and_guess(payload) {
            Some((k, guess_follows)) => {
                self.kexinit = Some(k);
                self.first_kex_packet_follows = guess_follows;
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
/// before the slot was granted), so a client that stops answering cannot hold a slot for longer. The slot is given back
/// sooner: as soon as the decoy has written its key exchange reply, because the costly part of the exchange is done
/// by then.
pub const HANDSHAKE_SLOT_MS: u64 = 1000;
/// Default for `ssh.handshake_ipv6_prefix`: IPv6 sources in the same /64 count as one source.
pub const HANDSHAKE_IPV6_PREFIX_LEN: u8 = 64;
/// The longest packet after the key exchange offer that is waited for in full before a slot is asked for. A longer
/// declared length is not a key exchange message the decoy accepts: the session is ended at once as a protocol error,
/// without asking for a slot and without passing the packet on.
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

/// What `held` (the bytes after the client's key exchange offer) holds of the next packet.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum NextPacket {
    /// Not all of it yet.
    Incomplete,
    /// All of it: the client's key exchange message.
    Whole,
    /// A declared length above [`MAX_KEX_MESSAGE_BYTES`]: no key exchange message the decoy accepts.
    Oversized,
}

fn next_packet(held: &[u8]) -> NextPacket {
    let Some(header) = held.first_chunk::<4>() else {
        return NextPacket::Incomplete;
    };
    let len = usize::try_from(u32::from_be_bytes(*header)).unwrap_or(usize::MAX);
    if len > MAX_KEX_MESSAGE_BYTES {
        NextPacket::Oversized
    } else if held.len() >= 4 + len {
        NextPacket::Whole
    } else {
        NextPacket::Incomplete
    }
}

/// The message type of the whole packet at the start of `held`, or `None` if its payload is empty or its padding
/// does not fit.
fn packet_type(held: &[u8]) -> Option<u8> {
    let len = usize::try_from(u32::from_be_bytes(*held.first_chunk::<4>()?)).ok()?;
    let padding = usize::from(*held.get(4)?);
    // padding_length, then a payload of at least one byte, then the padding.
    if padding + 1 >= len {
        return None;
    }
    held.get(5).copied()
}

/// End the session from the stream tap as a protocol error, before anything more reaches russh.
fn refuse(ctx: &Ctx, why: &'static str) -> Poll<std::io::Result<()>> {
    ctx.lock().end = Some(EndReason::ProtocolError);
    Poll::Ready(Err(std::io::Error::new(
        std::io::ErrorKind::InvalidData,
        why,
    )))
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
    /// How often each address and IPv6 prefix may start a key exchange.
    handshake_rate: HandshakeRate,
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
        let handshake_rate = HandshakeRate::from_config(&config);
        Self {
            config,
            policy,
            russh,
            common,
            handshake_slots,
            source_slots: Mutex::new(HashMap::new()),
            handshake_rate,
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
    /// Signalled when the decoy has written its first bytes after the client's key exchange message was passed on:
    /// the key exchange reply, which holds the result of the key exchange's costly steps.
    reply_sent: Notify,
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
struct Tap<S = TcpStream> {
    inner: S,
    ctx: Arc<Ctx>,
    /// Bytes read from the client and not yet passed to russh.
    pending: Vec<u8>,
    /// Bytes passed to russh so far (a stream offset).
    fed: u64,
    gate: Gate,
    /// The first write after the slot was granted has been reported.
    reply_noted: bool,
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

impl<S: AsyncRead + AsyncWrite + Unpin> Tap<S> {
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

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncRead for Tap<S> {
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
                    // Only a valid offer without a guessed key exchange packet goes on to a slot.
                    let offer_ok = {
                        let state = this.ctx.lock();
                        state.client.kexinit.is_some() && !state.client.first_kex_packet_follows
                    };
                    if !offer_ok {
                        return refuse(&this.ctx, "key exchange offer not accepted");
                    }
                    // `fed == at` here, so `pending` is exactly what the client sent after its offer.
                    loop {
                        match next_packet(&this.pending) {
                            NextPacket::Whole => break,
                            NextPacket::Oversized => {
                                // Refused before any slot is asked for; nothing of it reaches russh.
                                return refuse(
                                    &this.ctx,
                                    "key exchange message exceeds size limit",
                                );
                            }
                            NextPacket::Incomplete => {}
                        }
                        match this.fill(cx) {
                            // The client hung up before its key exchange message was complete.
                            Poll::Ready(Ok(0)) => return Poll::Ready(Ok(())),
                            Poll::Ready(Ok(_)) => {}
                            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                            Poll::Pending => return Poll::Pending,
                        }
                    }
                    // A slot is only for the client's key exchange message: any other packet here (including
                    // ones russh would skip) ends the session without one.
                    if packet_type(&this.pending) != Some(MSG_KEX_ECDH_INIT) {
                        return refuse(
                            &this.ctx,
                            "unexpected packet before the key exchange message",
                        );
                    }
                    let decoy = Arc::clone(&this.ctx.decoy);
                    // A source over its key exchange start rate ends here, before any slot or key exchange work,
                    // with `rate_limited` (not the per-session `max_attempts` cap).
                    if let Err(limited) = decoy
                        .handshake_rate
                        .try_start(this.ctx.src.ip, Instant::now())
                    {
                        this.ctx.lock().end = Some(EndReason::RateLimited);
                        tracing::debug!(
                            decoy = "ssh",
                            src = %this.ctx.src.ip,
                            session_id = %this.ctx.id,
                            ?limited,
                            "ssh: key exchange start rate reached"
                        );
                        return Poll::Ready(Err(std::io::Error::other(
                            "key exchange start rate reached",
                        )));
                    }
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

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncWrite for Tap<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        data: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        let this = &mut *self;
        let result = Pin::new(&mut this.inner).poll_write(cx, data);
        if let Poll::Ready(Ok(n)) = &result {
            this.ctx.lock().bytes_out += *n as u64;
            // A completed write of nothing has not sent the reply, so the slot stays held.
            if !this.reply_noted && matches!(this.gate, Gate::Open) && *n > 0 {
                // The first bytes written once the key exchange message is passed on are the key exchange reply.
                this.reply_noted = true;
                this.ctx.reply_sent.notify_one();
            }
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

/// A new session's shared state.
fn new_ctx(decoy: &Arc<SshDecoy>, src: Endpoint, dst: Endpoint) -> Arc<Ctx> {
    Arc::new(Ctx {
        handshake_over: Notify::new(),
        reply_sent: Notify::new(),
        decoy: Arc::clone(decoy),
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
    })
}

/// Tells the session's handshake slot (if it holds one) that the session is over, whichever way the session task ends.
struct HandshakeOverGuard(Arc<Ctx>);

impl Drop for HandshakeOverGuard {
    fn drop(&mut self) {
        self.0.handshake_over.notify_one();
    }
}

async fn run_session<S: AsyncRead + AsyncWrite + Unpin + Send + 'static>(
    decoy: Arc<SshDecoy>,
    stream: S,
    src: Endpoint,
    dst: Endpoint,
    mut shutdown: watch::Receiver<bool>,
) {
    let started = Instant::now();
    let deadline = started + decoy.config.session_timeout();
    let ctx = new_ctx(&decoy, src, dst);
    // However this task ends, even by a panic, a handshake slot that is still held is given back.
    let _slot_guard = HandshakeOverGuard(Arc::clone(&ctx));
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
        reply_noted: false,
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
async fn converse<S: AsyncRead + AsyncWrite + Unpin + Send + 'static>(
    decoy: &SshDecoy,
    tap: Tap<S>,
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

/// Hold `slot` until `hold_slot` returns, then give it back.
async fn release_handshake_slot(slot: HandshakeSlot, ctx: Arc<Ctx>) {
    let max = ctx.decoy.config.handshake_slot_max();
    if !hold_slot(max, &ctx.handshake_over, &ctx.reply_sent).await {
        // The slot time passed with no reply written: the client is not taking it. End the session (on its next
        // read), so that nothing more of its key exchange runs without a slot.
        ctx.lock().end.get_or_insert(EndReason::IdleTimeout);
    }
    drop(slot);
}

/// Wait until a handshake slot is to be given back: the decoy has written its key exchange reply (`reply`; the costly
/// steps of the exchange are done by then, and nothing the client sends next changes that), the key exchange is over or
/// the session has ended (`over`), or `max` (`ssh.handshake_slot_ms`) has passed since the slot was granted, whichever
/// is first.
/// `true` if it ended by a signal, `false` if by `max`.
async fn hold_slot(max: Duration, over: &Notify, reply: &Notify) -> bool {
    tokio::time::timeout(max, async {
        tokio::select! {
            () = over.notified() => {}
            () = reply.notified() => {}
        }
    })
    .await
    .is_ok()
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

    // -----------------------------------------------------------------------------------------------------------
    // Handshake slot release, on a paused clock, through the real Tap, Ctx, semaphores and session task. The client
    // side is an in-memory stream, so nothing here depends on the wall clock or on sockets (Ubuntu and Windows alike).
    // -----------------------------------------------------------------------------------------------------------

    use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream};
    use tokio::sync::mpsc;

    /// A decoy with its event channel and a stop signal.
    struct Rig {
        decoy: Arc<SshDecoy>,
        events: mpsc::Receiver<chimera_event::Event>,
        stop: watch::Sender<bool>,
    }

    fn config(slots: usize, per_source: usize, slot_ms: u64) -> SshConfig {
        SshConfig {
            handshake_slots: slots,
            handshake_slots_per_source: per_source,
            handshake_slot_ms: slot_ms,
            failure_delay_ms: 0,
            idle_timeout_secs: 60,
            session_timeout_secs: 3600,
            ..SshConfig::default()
        }
    }

    fn rig(config: SshConfig) -> Rig {
        let (sink, events) = EventSink::channel(1024);
        let sensor = SensorInfo {
            sensor_id: "3f6c2a1e-8b4d-4e7a-9c15-2d8e6f0a7b93".into(),
            display_name: None,
            deployment_id: "test".into(),
            environment: chimera_event::Environment::Lab,
            decoy: String::new(),
            profile: String::new(),
            software: "chimera-sensor test".into(),
        };
        let decoy = Arc::new(SshDecoy::new(
            config,
            "test-tenant".into(),
            sensor,
            PasswordPolicy::LengthOnly,
            4096,
            sink,
        ));
        let (stop, _) = watch::channel(false);
        Rig {
            decoy,
            events,
            stop,
        }
    }

    fn endpoint(ip: &str) -> Endpoint {
        Endpoint {
            ip: ip.parse().unwrap(),
            port: 40000,
        }
    }

    /// A session served over an in-memory stream.
    struct Conn {
        client: DuplexStream,
        task: tokio::task::JoinHandle<()>,
    }

    impl Rig {
        fn open(&self, ip: &str) -> Conn {
            let (client, server) = tokio::io::duplex(1 << 20);
            let task = tokio::spawn(run_session(
                Arc::clone(&self.decoy),
                server,
                endpoint(ip),
                endpoint("192.0.2.1"),
                self.stop.subscribe(),
            ));
            Conn { client, task }
        }

        /// Take a slot for `ip` by hand, as a session does.
        async fn take(&self, ip: &str) -> HandshakeSlot {
            Arc::clone(&self.decoy)
                .acquire_handshake_slot(ip.parse().unwrap())
                .await
                .unwrap()
        }

        /// Take a slot for `ip` by hand and hand it to the real release task of a session context.
        async fn take_and_release_by_the_session_rules(&self, ip: &str) -> Arc<Ctx> {
            let slot = self.take(ip).await;
            let ctx = new_ctx(&self.decoy, endpoint(ip), endpoint("192.0.2.1"));
            tokio::spawn(release_handshake_slot(slot, Arc::clone(&ctx)));
            ctx
        }

        fn global_free(&self) -> usize {
            self.decoy.handshake_slots.available_permits()
        }

        fn source_free(&self, ip: &str) -> usize {
            let source =
                handshake_source(ip.parse().unwrap(), self.decoy.config.handshake_ipv6_prefix);
            self.decoy
                .source_slots
                .lock()
                .unwrap()
                .get(&source)
                // A source nobody holds or waits on has no entry yet or any more: all its permits are free.
                .map_or(self.decoy.config.handshake_slots_per_source, |s| {
                    s.available_permits()
                })
        }

        /// Both kinds of permit are all back, for each of `ips`.
        fn all_free(&self, ips: &[&str]) -> bool {
            self.global_free() == self.decoy.config.handshake_slots
                && ips
                    .iter()
                    .all(|ip| self.source_free(ip) == self.decoy.config.handshake_slots_per_source)
        }

        /// The `session.end` reasons seen so far.
        fn ended(&mut self) -> Vec<EndReason> {
            let mut out = Vec::new();
            while let Ok(e) = self.events.try_recv() {
                if let EventBody::SessionEnd(end) = e.body {
                    out.push(end.reason);
                }
            }
            out
        }
    }

    /// Let every ready task run until all are waiting (the clock does not move).
    async fn settle() {
        for _ in 0..300 {
            tokio::task::yield_now().await;
        }
    }

    /// What the decoy has sent so far that has not been read.
    async fn received(client: &mut DuplexStream) -> Vec<u8> {
        settle().await;
        let mut out = Vec::new();
        let mut buf = [0u8; 4096];
        loop {
            tokio::select! {
                biased;
                r = client.read(&mut buf) => match r {
                    Ok(0) | Err(_) => break,
                    Ok(n) => out.extend_from_slice(&buf[..n]),
                },
                () = std::future::ready(()) => break,
            }
        }
        out
    }

    /// The session task ends by itself (on the paused clock, a task that never does makes this fail after 10 minutes).
    async fn ended(task: tokio::task::JoinHandle<()>) {
        tokio::time::timeout(Duration::from_secs(600), task)
            .await
            .expect("the session ends")
            .expect("the session task does not panic");
    }

    /// The client's identification line and a key exchange offer the decoy can agree to.
    fn offer() -> Vec<u8> {
        let mut p = CLIENT_ID.to_vec();
        p.extend_from_slice(&kexinit_packet([
            "curve25519-sha256",
            "ssh-ed25519",
            "aes256-ctr",
            "aes256-ctr",
            "hmac-sha2-256",
            "hmac-sha2-256",
            "none",
            "none",
            "",
            "",
        ]));
        p
    }

    const CLIENT_ID: &[u8] = b"SSH-2.0-Synthetic_1.0\r\n";

    /// A client key exchange message (`SSH_MSG_KEX_ECDH_INIT`) with a synthetic X25519 public key.
    fn kex_message() -> Vec<u8> {
        let mut payload = vec![30u8];
        payload.extend_from_slice(&32u32.to_be_bytes());
        payload.extend_from_slice(&[0x42u8; 32]);
        let padding = 4 + (8 - (5 + payload.len() + 4) % 8) % 8;
        let mut p = u32::try_from(1 + payload.len() + padding)
            .unwrap()
            .to_be_bytes()
            .to_vec();
        p.push(u8::try_from(padding).unwrap());
        p.extend_from_slice(&payload);
        p.extend(std::iter::repeat_n(0u8, padding));
        p
    }

    const SLOT_MS: u64 = 1000;

    #[tokio::test(start_paused = true)]
    async fn the_reply_gives_back_both_permits_and_the_session_goes_on() {
        let mut rig = rig(config(8, 2, SLOT_MS));
        let started = Instant::now();
        let mut conn = rig.open("192.0.2.10");
        conn.client.write_all(&offer()).await.unwrap();
        let hello = received(&mut conn.client).await;
        assert!(!hello.is_empty());
        // No slot yet: nothing is held, and no reply has been sent.
        assert!(rig.all_free(&["192.0.2.10"]));
        conn.client.write_all(&kex_message()).await.unwrap();
        // The reply is out and both permits are back at once, long before the slot time.
        assert!(!received(&mut conn.client).await.is_empty(), "no reply");
        assert!(rig.all_free(&["192.0.2.10"]));
        assert!(started.elapsed() < Duration::from_millis(SLOT_MS / 2));
        // The client goes silent: the session is still open and the permits stay free until its own timers end it.
        tokio::time::advance(Duration::from_secs(30)).await;
        settle().await;
        assert!(!conn.task.is_finished());
        assert!(rig.all_free(&["192.0.2.10"]));
        tokio::time::advance(Duration::from_secs(31)).await;
        ended(conn.task).await;
        assert_eq!(rig.ended(), vec![EndReason::IdleTimeout]);
        assert!(rig.all_free(&["192.0.2.10"]));
    }

    #[tokio::test(start_paused = true)]
    async fn a_session_waits_for_a_free_slot_and_gives_it_back_at_the_reply() {
        let mut rig = rig(config(8, 2, SLOT_MS));
        // Every global slot is held (by 8 sources, so no source limit is reached).
        let mut held = Vec::new();
        for n in 1..=8 {
            held.push(rig.take(&format!("192.0.2.{n}")).await);
        }
        assert_eq!(rig.global_free(), 0);
        let mut conn = rig.open("192.0.2.100");
        conn.client.write_all(&offer()).await.unwrap();
        let _ = received(&mut conn.client).await;
        conn.client.write_all(&kex_message()).await.unwrap();
        // The key exchange message is held back while no slot is free, however long it takes.
        tokio::time::advance(Duration::from_secs(20)).await;
        assert!(received(&mut conn.client).await.is_empty());
        // One slot comes free: the message is passed on, the reply is written, and the slot is back at once.
        drop(held.pop());
        assert!(!received(&mut conn.client).await.is_empty(), "no reply");
        assert_eq!(rig.global_free(), 1);
        assert_eq!(rig.source_free("192.0.2.100"), 2);
        drop(held);
        drop(conn.client);
        ended(conn.task).await;
        assert_eq!(rig.ended(), vec![EndReason::ClientClosed]);
        assert!(rig.all_free(&["192.0.2.100"]));
    }

    #[tokio::test(start_paused = true)]
    async fn the_first_write_after_the_grant_is_the_reply() {
        let rig = rig(config(8, 2, SLOT_MS));
        let ctx = new_ctx(&rig.decoy, endpoint("192.0.2.20"), endpoint("192.0.2.1"));
        let (mut client, server) = tokio::io::duplex(1 << 16);
        let mut tap = Tap {
            inner: server,
            ctx: Arc::clone(&ctx),
            pending: Vec::new(),
            fed: 0,
            gate: Gate::Closed,
            reply_noted: false,
        };
        let signalled = |ctx: &Arc<Ctx>| {
            let ctx = Arc::clone(ctx);
            async move {
                tokio::select! {
                    biased;
                    () = ctx.reply_sent.notified() => true,
                    () = std::future::ready(()) => false,
                }
            }
        };
        // What the decoy writes before the slot is granted (its identification line and key exchange offer).
        tap.write_all(b"SSH-2.0-test\r\n").await.unwrap();
        tap.flush().await.unwrap();
        assert!(!signalled(&ctx).await);
        // A slot being waited for is not a grant either.
        tap.gate = Gate::Waiting(Box::pin(async { None }));
        tap.write_all(b"more").await.unwrap();
        assert!(!signalled(&ctx).await);
        // The first write after the grant is the reply: signalled once.
        tap.gate = Gate::Open;
        tap.write_all(b"reply").await.unwrap();
        assert!(signalled(&ctx).await);
        tap.write_all(b"later").await.unwrap();
        assert!(!signalled(&ctx).await);
        let mut got = [0u8; 28];
        client.read_exact(&mut got).await.unwrap();
        assert_eq!(&got, b"SSH-2.0-test\r\nmorereplylater");
    }

    /// Hold every slot of `ips` (two per source) with the real release task, on a clock the test controls.
    async fn saturate(rig: &Rig, ips: &[&str]) -> Vec<Arc<Ctx>> {
        let mut ctxs = Vec::new();
        for ip in ips {
            for _ in 0..2 {
                ctxs.push(rig.take_and_release_by_the_session_rules(ip).await);
            }
        }
        ctxs
    }

    /// A slot request that is not granted yet (`None`), or is (`Some`).
    async fn granted(wait: &mut SlotFuture) -> Option<HandshakeSlot> {
        tokio::select! {
            biased;
            r = wait => r,
            () = std::future::ready(()) => None,
        }
    }

    async fn caps_hold_and_recover_after(slot_ms: u64) {
        let rig = rig(config(8, 2, slot_ms));
        let sources = ["192.0.2.1", "192.0.2.2", "192.0.2.3", "192.0.2.4"];
        let _held = saturate(&rig, &sources).await;
        assert_eq!(rig.global_free(), 0);
        // A ninth source has to wait, for the whole slot time and not a moment less.
        let mut wait = Arc::clone(&rig.decoy).acquire_handshake_slot("192.0.2.9".parse().unwrap());
        settle().await;
        assert!(granted(&mut wait).await.is_none());
        tokio::time::advance(Duration::from_millis(slot_ms - 1)).await;
        settle().await;
        assert!(granted(&mut wait).await.is_none(), "{slot_ms} ms");
        tokio::time::advance(Duration::from_millis(1)).await;
        settle().await;
        let slot = granted(&mut wait).await;
        assert!(slot.is_some(), "not granted after {slot_ms} ms");
        // All the others came back too; only the ninth source's slot is out.
        assert_eq!(rig.global_free(), 7);
        drop(slot);
        settle().await;
        assert!(rig.all_free(&sources));
        assert!(rig.all_free(&["192.0.2.9"]));
    }

    #[tokio::test(start_paused = true)]
    async fn caps_hold_and_recover_after_the_shortest_slot_time() {
        caps_hold_and_recover_after(100).await;
    }

    #[tokio::test(start_paused = true)]
    async fn caps_hold_and_recover_after_the_default_slot_time() {
        caps_hold_and_recover_after(SLOT_MS).await;
    }

    #[tokio::test(start_paused = true)]
    async fn caps_hold_and_recover_after_the_longest_slot_time() {
        caps_hold_and_recover_after(5000).await;
    }

    #[tokio::test(start_paused = true)]
    async fn one_source_cannot_hold_more_than_its_share() {
        let rig = rig(config(8, 2, SLOT_MS));
        let _held = saturate(&rig, &["192.0.2.1"]).await;
        assert_eq!(rig.source_free("192.0.2.1"), 0);
        assert_eq!(rig.global_free(), 6);
        // A third slot for the same source waits although the global cap is far off; another source is served.
        let mut third = Arc::clone(&rig.decoy).acquire_handshake_slot("192.0.2.1".parse().unwrap());
        settle().await;
        assert!(granted(&mut third).await.is_none());
        let other = rig.take("192.0.2.2").await;
        drop(other);
        tokio::time::advance(Duration::from_millis(SLOT_MS)).await;
        settle().await;
        assert!(granted(&mut third).await.is_some());
    }

    #[tokio::test(start_paused = true)]
    async fn sources_in_one_ipv6_prefix_share_their_slots() {
        let rig = rig(config(8, 2, SLOT_MS));
        let _held = saturate(&rig, &["2001:db8:1:2::1"]).await;
        let mut same =
            Arc::clone(&rig.decoy).acquire_handshake_slot("2001:db8:1:2:ffff::9".parse().unwrap());
        settle().await;
        assert!(granted(&mut same).await.is_none());
        // Another prefix is another source.
        let other = rig.take("2001:db8:1:3::1").await;
        drop(other);
    }

    #[tokio::test(start_paused = true)]
    async fn a_client_that_leaves_before_its_key_exchange_message_is_whole_holds_nothing() {
        let mut rig = rig(config(8, 2, SLOT_MS));
        let mut conn = rig.open("192.0.2.30");
        let kex = kex_message();
        conn.client.write_all(&offer()).await.unwrap();
        conn.client.write_all(&kex[..10]).await.unwrap();
        settle().await;
        assert!(rig.all_free(&["192.0.2.30"]));
        drop(conn.client);
        ended(conn.task).await;
        assert_eq!(rig.ended(), vec![EndReason::ClientClosed]);
        assert!(rig.all_free(&["192.0.2.30"]));
    }

    #[tokio::test(start_paused = true)]
    async fn a_key_exchange_message_in_two_reads_is_passed_on_once_whole() {
        let mut rig = rig(config(8, 2, SLOT_MS));
        let mut conn = rig.open("192.0.2.31");
        let kex = kex_message();
        conn.client.write_all(&offer()).await.unwrap();
        let _ = received(&mut conn.client).await;
        conn.client.write_all(&kex[..3]).await.unwrap();
        assert!(received(&mut conn.client).await.is_empty());
        conn.client.write_all(&kex[3..kex.len() - 1]).await.unwrap();
        assert!(received(&mut conn.client).await.is_empty());
        conn.client.write_all(&kex[kex.len() - 1..]).await.unwrap();
        assert!(!received(&mut conn.client).await.is_empty(), "no reply");
        assert!(rig.all_free(&["192.0.2.31"]));
        drop(conn.client);
        ended(conn.task).await;
        assert_eq!(rig.ended(), vec![EndReason::ClientClosed]);
        assert!(rig.all_free(&["192.0.2.31"]));
    }

    #[tokio::test(start_paused = true)]
    async fn a_key_exchange_message_with_bytes_behind_it_in_one_read() {
        let mut rig = rig(config(8, 2, SLOT_MS));
        let mut conn = rig.open("192.0.2.32");
        let mut all = offer();
        all.extend_from_slice(&kex_message());
        // What follows the key exchange message in the same read is not what the exchange expects next.
        all.extend_from_slice(&[0x55; 40]);
        conn.client.write_all(&all).await.unwrap();
        assert!(!received(&mut conn.client).await.is_empty(), "no reply");
        assert!(rig.all_free(&["192.0.2.32"]));
        ended(conn.task).await;
        assert_eq!(rig.ended(), vec![EndReason::ProtocolError]);
        assert!(rig.all_free(&["192.0.2.32"]));
    }

    #[tokio::test(start_paused = true)]
    async fn an_oversized_key_exchange_message_is_refused_without_taking_a_slot() {
        let mut rig = rig(config(8, 2, SLOT_MS));
        // Every slot is held: a session that asked for one would wait, so ending at once shows it never asked.
        let mut held = Vec::new();
        for n in 1..=8 {
            held.push(rig.take(&format!("192.0.2.{n}")).await);
        }
        let started = Instant::now();
        let mut conn = rig.open("192.0.2.33");
        conn.client.write_all(&offer()).await.unwrap();
        let _ = received(&mut conn.client).await;
        let declared = u32::try_from(MAX_KEX_MESSAGE_BYTES + 1).unwrap();
        conn.client
            .write_all(&declared.to_be_bytes())
            .await
            .unwrap();
        settle().await;
        assert!(conn.task.is_finished(), "the session goes on");
        assert_eq!(started.elapsed(), Duration::ZERO);
        ended(conn.task).await;
        assert_eq!(rig.ended(), vec![EndReason::ProtocolError]);
        assert_eq!(rig.global_free(), 0);
        assert_eq!(rig.source_free("192.0.2.33"), 2);
        // No reply was written for it.
        assert!(received(&mut conn.client).await.is_empty());
        drop(held);
        assert!(rig.all_free(&["192.0.2.33"]));
    }

    #[tokio::test(start_paused = true)]
    async fn an_over_rate_session_ends_at_once_without_a_slot_while_every_global_slot_is_held() {
        let mut cfg = config(8, 2, SLOT_MS);
        // One start, then the next is over the rate. The per-prefix burst stays above it.
        cfg.handshake_start_burst = 1;
        let mut rig = rig(cfg);
        // Spend that one start while slots are free, through a real key exchange.
        let mut first = rig.open("192.0.2.40");
        first.client.write_all(&offer()).await.unwrap();
        let _ = received(&mut first.client).await;
        first.client.write_all(&kex_message()).await.unwrap();
        assert!(
            !received(&mut first.client).await.is_empty(),
            "the allowed start gets a reply"
        );
        assert!(rig.all_free(&["192.0.2.40"]));

        // Every global slot is held by other sources. A session that asked for one would wait.
        let mut held = Vec::new();
        for n in 1..=8 {
            held.push(rig.take(&format!("192.0.2.{n}")).await);
        }
        assert_eq!(rig.global_free(), 0);
        assert_eq!(rig.source_free("192.0.2.40"), 2);

        let started = Instant::now();
        let mut conn = rig.open("192.0.2.40");
        conn.client.write_all(&offer()).await.unwrap();
        let _ = received(&mut conn.client).await;
        conn.client.write_all(&kex_message()).await.unwrap();
        settle().await;
        assert!(conn.task.is_finished(), "the session goes on");
        assert_eq!(started.elapsed(), Duration::ZERO);
        ended(conn.task).await;
        assert_eq!(rig.ended(), vec![EndReason::RateLimited]);
        // Still every global slot held, and this source never took one of its own.
        assert_eq!(rig.global_free(), 0);
        assert_eq!(rig.source_free("192.0.2.40"), 2);
        assert!(received(&mut conn.client).await.is_empty());

        // The default refill is 15 tokens a minute, so one token takes 4 s. A moment early it is
        // still refused, even after a slot is free.
        tokio::time::advance(Duration::from_millis(3999)).await;
        drop(held.pop());
        assert_eq!(rig.global_free(), 1);
        let mut early = rig.open("192.0.2.40");
        early.client.write_all(&offer()).await.unwrap();
        let _ = received(&mut early.client).await;
        early.client.write_all(&kex_message()).await.unwrap();
        settle().await;
        assert!(early.task.is_finished(), "still over the rate");
        ended(early.task).await;
        assert_eq!(rig.ended(), vec![EndReason::RateLimited]);
        assert_eq!(rig.global_free(), 1, "the freed slot was not taken");
        assert_eq!(rig.source_free("192.0.2.40"), 2);

        // The token is back, and the free slot lets the next handshake in. The reply gives the slot back.
        tokio::time::advance(Duration::from_millis(1)).await;
        let resumed = Instant::now();
        let mut again = rig.open("192.0.2.40");
        again.client.write_all(&offer()).await.unwrap();
        let _ = received(&mut again.client).await;
        again.client.write_all(&kex_message()).await.unwrap();
        assert!(
            !received(&mut again.client).await.is_empty(),
            "admission resumes after the refill"
        );
        assert_eq!(resumed.elapsed(), Duration::ZERO);
        assert_eq!(rig.global_free(), 1);
        assert_eq!(rig.source_free("192.0.2.40"), 2);
        drop(held);
        again.task.abort();
        first.task.abort();
    }

    /// One address may start `burst` key exchanges; one IPv6 prefix may start `per_prefix`. Refill is one a minute,
    /// and these tests do not advance the clock, so a used bucket stays empty.
    fn rate_config(burst: u32, per_prefix: u32) -> SshConfig {
        SshConfig {
            handshake_start_burst: burst,
            handshake_starts_per_minute: 1,
            handshake_start_burst_per_prefix: per_prefix,
            handshake_starts_per_minute_per_prefix: 1,
            ..config(8, 2, SLOT_MS)
        }
    }

    /// Identification line and key exchange offer, with the server's banner already read.
    async fn offered(rig: &Rig, ip: &str) -> Conn {
        let mut conn = rig.open(ip);
        conn.client.write_all(&offer()).await.unwrap();
        let _ = received(&mut conn.client).await;
        conn
    }

    /// The client's key exchange message. `true` when the decoy answers (the start was allowed).
    async fn kex_answered(conn: &mut Conn) -> bool {
        conn.client.write_all(&kex_message()).await.unwrap();
        !received(&mut conn.client).await.is_empty()
    }

    #[tokio::test(start_paused = true)]
    async fn a_key_exchange_over_the_address_rate_ends_rate_limited_without_a_slot() {
        let mut rig = rig(rate_config(1, 10));
        let mut first = offered(&rig, "192.0.2.40").await;
        assert!(
            kex_answered(&mut first).await,
            "the first key exchange is allowed"
        );
        assert!(!first.task.is_finished());
        assert!(rig.all_free(&["192.0.2.40"]));
        let mut second = offered(&rig, "192.0.2.40").await;
        assert!(
            !kex_answered(&mut second).await,
            "the address's next key exchange is answered"
        );
        assert!(
            second.task.is_finished(),
            "the refused session ends at once"
        );
        ended(second.task).await;
        assert!(rig.all_free(&["192.0.2.40"]), "a refusal takes no slot");
        let mut other = offered(&rig, "192.0.2.41").await;
        assert!(
            kex_answered(&mut other).await,
            "another address is unaffected"
        );
        drop(first.client);
        drop(other.client);
        ended(first.task).await;
        ended(other.task).await;
        let reasons = rig.ended();
        assert_eq!(
            reasons
                .iter()
                .filter(|r| **r == EndReason::RateLimited)
                .count(),
            1
        );
        assert!(reasons.iter().all(|r| *r != EndReason::MaxAttempts));
    }

    #[tokio::test(start_paused = true)]
    async fn a_key_exchange_over_the_prefix_rate_ends_rate_limited() {
        let mut rig = rig(rate_config(1, 1));
        let mut first = offered(&rig, "2001:db8:1:2::1").await;
        assert!(
            kex_answered(&mut first).await,
            "the first address of the prefix is allowed"
        );
        assert!(rig.all_free(&["2001:db8:1:2::1"]));
        let mut second = offered(&rig, "2001:db8:1:2::2").await;
        assert!(
            !kex_answered(&mut second).await,
            "another address of the same prefix is answered"
        );
        assert!(
            second.task.is_finished(),
            "the refused session ends at once"
        );
        ended(second.task).await;
        assert!(
            rig.all_free(&["2001:db8:1:2::2"]),
            "a prefix refusal takes no slot"
        );
        let mut other = offered(&rig, "2001:db8:1:3::1").await;
        assert!(
            kex_answered(&mut other).await,
            "a neighbouring prefix is unaffected"
        );
        drop(first.client);
        drop(other.client);
        ended(first.task).await;
        ended(other.task).await;
        let reasons = rig.ended();
        assert_eq!(
            reasons
                .iter()
                .filter(|r| **r == EndReason::RateLimited)
                .count(),
            1
        );
        assert!(reasons.iter().all(|r| *r != EndReason::MaxAttempts));
    }

    /// How [`TestStream`] treats writes.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    enum WriteMode {
        Normal,
        /// Never completes.
        Pending,
        /// At most one byte per write.
        OneByte,
        /// Completes without moving any byte.
        Zero,
        Fail,
        Panic,
    }

    /// An in-memory stream whose writes behave as its mode says.
    struct TestStream {
        inner: DuplexStream,
        mode: Arc<Mutex<WriteMode>>,
    }

    impl AsyncRead for TestStream {
        fn poll_read(
            mut self: Pin<&mut Self>,
            cx: &mut TaskContext<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<std::io::Result<()>> {
            Pin::new(&mut self.inner).poll_read(cx, buf)
        }
    }

    impl AsyncWrite for TestStream {
        fn poll_write(
            mut self: Pin<&mut Self>,
            cx: &mut TaskContext<'_>,
            data: &[u8],
        ) -> Poll<std::io::Result<usize>> {
            let mode = *self.mode.lock().unwrap();
            match mode {
                WriteMode::Normal => Pin::new(&mut self.inner).poll_write(cx, data),
                WriteMode::Pending => Poll::Pending,
                WriteMode::OneByte => {
                    let one = data.len().min(1);
                    Pin::new(&mut self.inner).poll_write(cx, &data[..one])
                }
                WriteMode::Zero => Poll::Ready(Ok(0)),
                WriteMode::Fail => Poll::Ready(Err(std::io::Error::new(
                    std::io::ErrorKind::ConnectionReset,
                    "test: the write fails",
                ))),
                #[allow(clippy::panic)]
                WriteMode::Panic => panic!("test: the stream fails"),
            }
        }

        fn poll_flush(
            mut self: Pin<&mut Self>,
            cx: &mut TaskContext<'_>,
        ) -> Poll<std::io::Result<()>> {
            Pin::new(&mut self.inner).poll_flush(cx)
        }

        fn poll_shutdown(
            mut self: Pin<&mut Self>,
            cx: &mut TaskContext<'_>,
        ) -> Poll<std::io::Result<()>> {
            Pin::new(&mut self.inner).poll_shutdown(cx)
        }
    }

    impl Rig {
        /// [`Rig::open`] over a [`TestStream`]; the returned handle changes its write mode.
        fn open_with(&self, ip: &str, mode: WriteMode) -> (Conn, Arc<Mutex<WriteMode>>) {
            let (client, server) = tokio::io::duplex(1 << 20);
            let mode = Arc::new(Mutex::new(mode));
            let stream = TestStream {
                inner: server,
                mode: Arc::clone(&mode),
            };
            let task = tokio::spawn(run_session(
                Arc::clone(&self.decoy),
                stream,
                endpoint(ip),
                endpoint("192.0.2.1"),
                self.stop.subscribe(),
            ));
            (Conn { client, task }, mode)
        }
    }

    /// Poll one write of `data` once and return the result, without waiting.
    async fn write_once<S: AsyncRead + AsyncWrite + Unpin>(
        tap: &mut Tap<S>,
        data: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        std::future::poll_fn(|cx| Poll::Ready(Pin::new(&mut *tap).poll_write(cx, data))).await
    }

    #[tokio::test(start_paused = true)]
    async fn only_a_write_that_completes_after_the_grant_counts_as_the_reply() {
        let rig = rig(config(8, 2, SLOT_MS));
        let ctx = new_ctx(&rig.decoy, endpoint("192.0.2.21"), endpoint("192.0.2.1"));
        let (_client, server) = tokio::io::duplex(1 << 16);
        let mode = Arc::new(Mutex::new(WriteMode::Pending));
        let mut tap = Tap {
            inner: TestStream {
                inner: server,
                mode: Arc::clone(&mode),
            },
            ctx: Arc::clone(&ctx),
            pending: Vec::new(),
            fed: 0,
            gate: Gate::Open,
            reply_noted: false,
        };
        let signalled = || async {
            tokio::select! {
                biased;
                () = ctx.reply_sent.notified() => true,
                () = std::future::ready(()) => false,
            }
        };
        // A write that does not complete is not the reply.
        assert!(write_once(&mut tap, b"reply").await.is_pending());
        assert!(!signalled().await);
        // Nor is one that fails.
        *mode.lock().unwrap() = WriteMode::Fail;
        assert!(matches!(
            write_once(&mut tap, b"reply").await,
            Poll::Ready(Err(_))
        ));
        assert!(!signalled().await);
        // A completed write that moves no byte is not the reply either.
        *mode.lock().unwrap() = WriteMode::Zero;
        assert!(matches!(
            write_once(&mut tap, b"reply").await,
            Poll::Ready(Ok(0))
        ));
        assert!(!signalled().await);
        // Part of it written is enough: the reply exists by then.
        *mode.lock().unwrap() = WriteMode::OneByte;
        assert!(matches!(
            write_once(&mut tap, b"reply").await,
            Poll::Ready(Ok(1))
        ));
        assert!(signalled().await);
    }

    #[tokio::test(start_paused = true)]
    async fn a_reply_write_that_does_not_complete_keeps_the_slot_until_the_slot_time() {
        let rig = rig(config(8, 2, SLOT_MS));
        let (mut conn, mode) = rig.open_with("192.0.2.22", WriteMode::Normal);
        conn.client.write_all(&offer()).await.unwrap();
        let _ = received(&mut conn.client).await;
        *mode.lock().unwrap() = WriteMode::Pending;
        conn.client.write_all(&kex_message()).await.unwrap();
        settle().await;
        assert_eq!(rig.global_free(), 7);
        tokio::time::advance(Duration::from_millis(SLOT_MS - 1)).await;
        settle().await;
        assert_eq!(rig.global_free(), 7);
        tokio::time::advance(Duration::from_millis(1)).await;
        settle().await;
        assert!(rig.all_free(&["192.0.2.22"]));
        conn.task.abort();
    }

    #[tokio::test(start_paused = true)]
    async fn a_reply_written_in_parts_gives_the_slot_back() {
        let rig = rig(config(8, 2, SLOT_MS));
        let started = Instant::now();
        let (mut conn, _mode) = rig.open_with("192.0.2.23", WriteMode::OneByte);
        conn.client.write_all(&offer()).await.unwrap();
        let _ = received(&mut conn.client).await;
        conn.client.write_all(&kex_message()).await.unwrap();
        assert!(!received(&mut conn.client).await.is_empty(), "no reply");
        assert!(rig.all_free(&["192.0.2.23"]));
        assert_eq!(started.elapsed(), Duration::ZERO);
        conn.task.abort();
    }

    #[tokio::test(start_paused = true)]
    async fn a_failing_reply_write_ends_the_session_and_gives_the_slot_back_at_once() {
        let mut rig = rig(config(8, 2, SLOT_MS));
        let started = Instant::now();
        let (mut conn, mode) = rig.open_with("192.0.2.24", WriteMode::Normal);
        conn.client.write_all(&offer()).await.unwrap();
        let _ = received(&mut conn.client).await;
        *mode.lock().unwrap() = WriteMode::Fail;
        conn.client.write_all(&kex_message()).await.unwrap();
        settle().await;
        assert!(rig.all_free(&["192.0.2.24"]));
        assert!(started.elapsed() < Duration::from_millis(SLOT_MS));
        ended(conn.task).await;
        assert_eq!(rig.ended().len(), 1);
    }

    #[tokio::test(start_paused = true)]
    async fn the_session_task_gives_its_slot_back_however_it_stops() {
        // Cancelled while the slot is held (the reply cannot be written): the session task's own guard gives it back
        // at once, not at the slot time.
        let rig = rig(config(8, 2, 5000));
        let started = Instant::now();
        let (mut conn, mode) = rig.open_with("192.0.2.25", WriteMode::Normal);
        conn.client.write_all(&offer()).await.unwrap();
        let _ = received(&mut conn.client).await;
        *mode.lock().unwrap() = WriteMode::Pending;
        conn.client.write_all(&kex_message()).await.unwrap();
        settle().await;
        assert_eq!(rig.global_free(), 7);
        conn.task.abort();
        settle().await;
        assert!(rig.all_free(&["192.0.2.25"]));
        assert_eq!(started.elapsed(), Duration::ZERO);

        // A panic while the reply is written: the slot is back at once too.
        let (mut conn, mode) = rig.open_with("192.0.2.26", WriteMode::Normal);
        conn.client.write_all(&offer()).await.unwrap();
        let _ = received(&mut conn.client).await;
        *mode.lock().unwrap() = WriteMode::Panic;
        conn.client.write_all(&kex_message()).await.unwrap();
        settle().await;
        assert!(rig.all_free(&["192.0.2.26"]));
        assert_eq!(started.elapsed(), Duration::ZERO);
        let _ = tokio::time::timeout(Duration::from_secs(600), conn.task).await;
    }

    /// A client binary packet with `payload` (block size 8, at least 4 bytes of padding, no MAC).
    fn packet(payload: &[u8]) -> Vec<u8> {
        let padding = 4 + (8 - (5 + payload.len() + 4) % 8) % 8;
        let mut p = u32::try_from(1 + payload.len() + padding)
            .unwrap()
            .to_be_bytes()
            .to_vec();
        p.push(u8::try_from(padding).unwrap());
        p.extend_from_slice(payload);
        p.extend(std::iter::repeat_n(0u8, padding));
        p
    }

    /// [`offer`] with `first_kex_packet_follows` set.
    fn offer_with_a_guess() -> Vec<u8> {
        let mut p = offer();
        let padding = usize::from(p[CLIENT_ID.len() + 4]);
        let at = p.len() - padding - 5;
        assert_eq!(p[at], 0);
        p[at] = 1;
        p
    }

    /// With every slot held by other sources, send `first` and then `next`: the session must end at once as a
    /// protocol error, without a reply and without asking for a slot (it would have to wait for one).
    async fn refused_at_once_without_a_slot(first: &[u8], next: &[u8]) {
        let mut rig = rig(config(8, 2, SLOT_MS));
        let mut held = Vec::new();
        for n in 1..=8 {
            held.push(rig.take(&format!("192.0.2.{n}")).await);
        }
        let started = Instant::now();
        let mut conn = rig.open("192.0.2.70");
        conn.client.write_all(first).await.unwrap();
        let _ = received(&mut conn.client).await;
        let _ = conn.client.write_all(next).await;
        settle().await;
        assert!(conn.task.is_finished(), "the session goes on");
        assert_eq!(started.elapsed(), Duration::ZERO);
        ended(conn.task).await;
        assert_eq!(rig.ended(), vec![EndReason::ProtocolError]);
        assert_eq!(rig.global_free(), 0);
        assert_eq!(rig.source_free("192.0.2.70"), 2);
        assert!(received(&mut conn.client).await.is_empty(), "a reply");
        drop(held);
        assert!(rig.all_free(&["192.0.2.70"]));
    }

    #[tokio::test(start_paused = true)]
    async fn ignore_debug_and_unimplemented_before_the_key_exchange_message_are_refused_without_a_slot()
     {
        // SSH_MSG_IGNORE, SSH_MSG_UNIMPLEMENTED, SSH_MSG_DEBUG.
        for ty in [2u8, 3, 4] {
            refused_at_once_without_a_slot(&offer(), &packet(&[ty, 0, 0, 0, 0])).await;
        }
    }

    #[tokio::test(start_paused = true)]
    async fn other_packets_before_the_key_exchange_message_are_refused_without_a_slot() {
        // SSH_MSG_NEWKEYS, a second SSH_MSG_KEXINIT, an authentication request, and a packet with no payload.
        let empty = vec![0, 0, 0, 12, 11, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
        for next in [
            packet(&[21]),
            packet(&[MSG_KEXINIT; 40]),
            packet(&[50, 0, 0, 0, 0]),
            empty.clone(),
        ] {
            refused_at_once_without_a_slot(&offer(), &next).await;
        }
        assert_eq!(packet_type(&empty), None);
        assert_eq!(packet_type(&[0, 0, 0, 1, 0]), None);
        assert_eq!(packet_type(&kex_message()), Some(MSG_KEX_ECDH_INIT));
    }

    #[tokio::test(start_paused = true)]
    async fn an_offer_with_a_guessed_key_exchange_packet_is_refused_without_a_slot() {
        refused_at_once_without_a_slot(&offer_with_a_guess(), &kex_message()).await;
    }

    #[tokio::test(start_paused = true)]
    async fn an_offer_the_decoy_cannot_read_is_refused_without_a_slot() {
        let mut bad = CLIENT_ID.to_vec();
        bad.extend_from_slice(&kexinit_packet([
            "curve25519-sha256 x",
            "ssh-ed25519",
            "aes256-ctr",
            "aes256-ctr",
            "hmac-sha2-256",
            "hmac-sha2-256",
            "none",
            "none",
            "",
            "",
        ]));
        refused_at_once_without_a_slot(&bad, &kex_message()).await;
    }

    #[test]
    fn the_guess_flag_is_read_from_the_offer() {
        let mut d = ClientDecoder::new();
        assert_eq!(d.push(&offer()), Progress::Done);
        assert!(!d.first_kex_packet_follows);
        let mut d = ClientDecoder::new();
        assert_eq!(d.push(&offer_with_a_guess()), Progress::Done);
        assert!(d.first_kex_packet_follows);
        assert!(d.kexinit.is_some());
    }

    #[tokio::test(start_paused = true)]
    async fn real_clients_with_strict_key_exchange_are_served_with_each_offered_exchange() {
        for kex in [kex::MLKEM768X25519_SHA256, kex::CURVE25519] {
            let mut rig = rig(config(8, 2, SLOT_MS));
            let conn = rig.open("192.0.2.61");
            // russh 0.67 marks `client::Config` `#[non_exhaustive]` as well.
            let mut config = russh::client::Config::default();
            config.preferred = russh::Preferred {
                kex: std::borrow::Cow::Owned(vec![
                    kex,
                    kex::EXTENSION_OPENSSH_STRICT_KEX_AS_CLIENT,
                ]),
                ..russh::Preferred::DEFAULT
            };
            let mut client =
                russh::client::connect_stream(Arc::new(config), conn.client, TestClient)
                    .await
                    .unwrap();
            assert!(rig.all_free(&["192.0.2.61"]));
            let result = client
                .authenticate_password("root", "synthetic")
                .await
                .unwrap();
            assert!(!result.success());
            client
                .disconnect(russh::Disconnect::ByApplication, "", "en")
                .await
                .unwrap();
            ended(conn.task).await;
            assert_eq!(rig.ended(), vec![EndReason::ClientClosed], "{kex:?}");
            assert!(rig.all_free(&["192.0.2.61"]));
        }
    }

    #[tokio::test(start_paused = true)]
    async fn a_hold_ended_by_the_slot_time_ends_the_session_on_its_next_read() {
        let rig = rig(config(8, 2, SLOT_MS));
        let slot = rig.take("192.0.2.71").await;
        let ctx = new_ctx(&rig.decoy, endpoint("192.0.2.71"), endpoint("192.0.2.1"));
        tokio::spawn(release_handshake_slot(slot, Arc::clone(&ctx)));
        settle().await;
        tokio::time::advance(Duration::from_millis(SLOT_MS)).await;
        settle().await;
        assert!(rig.all_free(&["192.0.2.71"]));
        assert_eq!(ctx.lock().end, Some(EndReason::IdleTimeout));
        // Whatever the client sends next is not passed on.
        let (mut client, server) = tokio::io::duplex(1 << 16);
        let mut tap = Tap {
            inner: server,
            ctx: Arc::clone(&ctx),
            pending: Vec::new(),
            fed: 0,
            gate: Gate::Open,
            reply_noted: false,
        };
        client.write_all(&kex_message()).await.unwrap();
        let mut buf = [0u8; 64];
        assert!(tap.read(&mut buf).await.is_err());
        // A hold that ends by the reply does not end the session.
        let slot = rig.take("192.0.2.72").await;
        let ctx = new_ctx(&rig.decoy, endpoint("192.0.2.72"), endpoint("192.0.2.1"));
        tokio::spawn(release_handshake_slot(slot, Arc::clone(&ctx)));
        ctx.reply_sent.notify_one();
        settle().await;
        assert!(rig.all_free(&["192.0.2.72"]));
        assert_eq!(ctx.lock().end, None);
    }

    #[tokio::test(start_paused = true)]
    async fn an_impossible_packet_length_ends_the_session_and_leaves_nothing_held() {
        let mut rig = rig(config(8, 2, SLOT_MS));
        let mut conn = rig.open("192.0.2.35");
        conn.client.write_all(&offer()).await.unwrap();
        conn.client.write_all(&[0xff; 8]).await.unwrap();
        ended(conn.task).await;
        assert_eq!(rig.ended(), vec![EndReason::ProtocolError]);
        assert!(rig.all_free(&["192.0.2.35"]));
    }

    #[tokio::test(start_paused = true)]
    async fn a_client_that_leaves_after_the_reply_leaves_nothing_held() {
        let mut rig = rig(config(8, 2, SLOT_MS));
        let mut conn = rig.open("192.0.2.34");
        conn.client.write_all(&offer()).await.unwrap();
        conn.client.write_all(&kex_message()).await.unwrap();
        assert!(!received(&mut conn.client).await.is_empty());
        drop(conn.client);
        ended(conn.task).await;
        assert_eq!(rig.ended(), vec![EndReason::ClientClosed]);
        assert!(rig.all_free(&["192.0.2.34"]));
    }

    #[tokio::test(start_paused = true)]
    async fn a_session_that_times_out_while_waiting_for_a_slot_leaves_no_claim_on_one() {
        let mut rig = rig(SshConfig {
            idle_timeout_secs: 5,
            ..config(8, 2, SLOT_MS)
        });
        let mut held = Vec::new();
        for n in 1..=8 {
            held.push(rig.take(&format!("192.0.2.{n}")).await);
        }
        let mut conn = rig.open("192.0.2.40");
        conn.client.write_all(&offer()).await.unwrap();
        conn.client.write_all(&kex_message()).await.unwrap();
        settle().await;
        tokio::time::advance(Duration::from_secs(6)).await;
        ended(conn.task).await;
        assert_eq!(rig.ended(), vec![EndReason::IdleTimeout]);
        // The dead session does not take a slot when the others come free.
        drop(held);
        settle().await;
        assert!(rig.all_free(&["192.0.2.40", "192.0.2.1"]));
    }

    #[tokio::test(start_paused = true)]
    async fn a_session_that_reaches_its_time_limit_while_waiting_for_a_slot_leaves_no_claim_on_one()
    {
        let mut rig = rig(SshConfig {
            session_timeout_secs: 2,
            ..config(8, 2, SLOT_MS)
        });
        let mut held = Vec::new();
        for n in 1..=8 {
            held.push(rig.take(&format!("192.0.2.{n}")).await);
        }
        let mut conn = rig.open("192.0.2.41");
        conn.client.write_all(&offer()).await.unwrap();
        conn.client.write_all(&kex_message()).await.unwrap();
        settle().await;
        tokio::time::advance(Duration::from_secs(3)).await;
        ended(conn.task).await;
        assert_eq!(rig.ended(), vec![EndReason::SessionTimeout]);
        drop(held);
        settle().await;
        assert!(rig.all_free(&["192.0.2.41"]));
    }

    #[tokio::test(start_paused = true)]
    async fn a_session_task_that_panics_still_gives_its_slot_back_at_once() {
        let rig = rig(config(8, 2, 5000));
        let started = Instant::now();
        let slot = rig.take("192.0.2.50").await;
        let ctx = new_ctx(&rig.decoy, endpoint("192.0.2.50"), endpoint("192.0.2.1"));
        tokio::spawn(release_handshake_slot(slot, Arc::clone(&ctx)));
        settle().await;
        assert_eq!(rig.global_free(), 7);
        let crashing = tokio::spawn({
            let ctx = Arc::clone(&ctx);
            async move {
                let _guard = HandshakeOverGuard(ctx);
                #[allow(clippy::panic)]
                {
                    panic!("test: the session task fails");
                }
            }
        });
        assert!(crashing.await.unwrap_err().is_panic());
        settle().await;
        assert!(rig.all_free(&["192.0.2.50"]));
        assert!(started.elapsed() < Duration::from_millis(100));
    }

    #[derive(Clone)]
    struct TestClient;

    impl russh::client::Handler for TestClient {
        type Error = russh::Error;

        async fn check_server_key(
            &mut self,
            _key: &russh::keys::PublicKeyOrCertificate,
        ) -> Result<bool, Self::Error> {
            Ok(true)
        }
    }

    #[tokio::test(start_paused = true)]
    async fn a_failed_login_through_a_real_client_leaves_nothing_held() {
        let mut rig = rig(config(8, 2, SLOT_MS));
        let conn = rig.open("192.0.2.60");
        let mut client = russh::client::connect_stream(
            Arc::new(russh::client::Config::default()),
            conn.client,
            TestClient,
        )
        .await
        .unwrap();
        // The key exchange is done: the slot is back before any login.
        assert!(rig.all_free(&["192.0.2.60"]));
        let result = client
            .authenticate_password("root", "synthetic")
            .await
            .unwrap();
        assert!(!result.success());
        assert!(rig.all_free(&["192.0.2.60"]));
        client
            .disconnect(russh::Disconnect::ByApplication, "", "en")
            .await
            .unwrap();
        ended(conn.task).await;
        assert_eq!(rig.ended(), vec![EndReason::ClientClosed]);
        assert!(rig.all_free(&["192.0.2.60"]));
    }

    #[tokio::test(start_paused = true)]
    async fn a_burst_of_sessions_from_many_sources_all_get_their_replies_and_free_every_slot() {
        let mut rig = rig(config(8, 2, SLOT_MS));
        let ips: Vec<String> = (0..24).map(|n| format!("198.51.100.{}", n + 1)).collect();
        let mut conns: Vec<Conn> = ips.iter().map(|ip| rig.open(ip)).collect();
        for c in &mut conns {
            c.client.write_all(&offer()).await.unwrap();
            c.client.write_all(&kex_message()).await.unwrap();
        }
        // Three times the global cap, all with a complete key exchange message and then silent: every one is
        // answered in turn, with no wait for the slot time.
        let started = Instant::now();
        for c in &mut conns {
            assert!(!received(&mut c.client).await.is_empty(), "no reply");
        }
        assert!(started.elapsed() < Duration::from_millis(SLOT_MS / 2));
        let refs: Vec<&str> = ips.iter().map(String::as_str).collect();
        assert!(rig.all_free(&refs));
        for c in conns {
            drop(c.client);
            ended(c.task).await;
        }
        assert_eq!(rig.ended().len(), 24);
    }

    #[tokio::test(start_paused = true)]
    async fn the_slot_time_is_the_most_a_slot_is_held_when_no_reply_is_written() {
        for ms in [100u64, 1000, 5000] {
            let (over, reply) = (Notify::new(), Notify::new());
            let started = Instant::now();
            assert!(!hold_slot(Duration::from_millis(ms), &over, &reply).await);
            assert_eq!(started.elapsed(), Duration::from_millis(ms));
        }
    }

    #[tokio::test(start_paused = true)]
    async fn a_reply_or_the_end_of_the_session_ends_the_hold_when_it_happens() {
        let (over, reply) = (Arc::new(Notify::new()), Arc::new(Notify::new()));
        for signal in [Arc::clone(&over), Arc::clone(&reply)] {
            let (o, r) = (Arc::clone(&over), Arc::clone(&reply));
            let started = Instant::now();
            let hold = tokio::spawn(async move {
                assert!(hold_slot(Duration::from_secs(5), &o, &r).await);
                Instant::now()
            });
            tokio::time::sleep(Duration::from_millis(40)).await;
            signal.notify_one();
            let done = hold.await.unwrap();
            assert_eq!(done.duration_since(started), Duration::from_millis(40));
        }
        // A signal that came before the wait began is not lost.
        reply.notify_one();
        let started = Instant::now();
        assert!(hold_slot(Duration::from_secs(5), &over, &reply).await);
        assert_eq!(started.elapsed(), Duration::ZERO);
    }

    #[test]
    fn a_slot_is_asked_for_only_once_the_next_packet_is_complete() {
        assert_eq!(next_packet(&[]), NextPacket::Incomplete);
        assert_eq!(next_packet(&[0, 0, 1]), NextPacket::Incomplete);
        // A 44-byte packet: incomplete until all 4 + 44 bytes are in.
        let mut held = vec![0, 0, 0, 44];
        assert_eq!(next_packet(&held), NextPacket::Incomplete);
        held.extend_from_slice(&[0u8; 43]);
        assert_eq!(next_packet(&held), NextPacket::Incomplete);
        held.push(0);
        assert_eq!(next_packet(&held), NextPacket::Whole);
        // The largest accepted length is waited for; one more is refused at once.
        let max = u32::try_from(MAX_KEX_MESSAGE_BYTES).unwrap().to_be_bytes();
        assert_eq!(next_packet(&max), NextPacket::Incomplete);
        let over = u32::try_from(MAX_KEX_MESSAGE_BYTES + 1)
            .unwrap()
            .to_be_bytes();
        assert_eq!(next_packet(&over), NextPacket::Oversized);
        assert_eq!(
            next_packet(&[0xff, 0xff, 0xff, 0xff]),
            NextPacket::Oversized
        );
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
