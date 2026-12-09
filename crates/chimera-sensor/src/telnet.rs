//! Low-interaction Telnet decoy.
//!
//! It presents a `login:` / `Password:` exchange, records every credential pair, and always answers
//! `Login incorrect`. It never grants a session, never echoes attacker input back, never executes anything and opens
//! no outbound connections. Every session is bounded in time, bytes, line length and attempts.

use std::sync::Arc;

use chimera_event::{
    AuthAttempt, EndReason, Endpoint, EventBody, MAX_COMMANDS_PER_SESSION, SensorInfo, SessionEnd,
    SessionStart, TelnetCommand, TelnetFingerprint, TelnetOption, Transport,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;
use tokio::time::Instant;
use uuid::Uuid;

use crate::admission::Admission;
use crate::capture::{self, KeyedDigest, LineMac, PasswordPolicy, RawRecorder};
use crate::command;
use crate::config::{TelnetConfig, TelnetPersona};
use crate::server::{self, Common, Decoy, io_end_reason, pause_until, stopped, write_bounded};
use crate::sink::EventSink;

/// Maximum option negotiations recorded per session for the fingerprint.
const MAX_RECORDED_OPTIONS: usize = 64;
/// Maximum bytes of one subnegotiation that are skipped before the decoder stops tracking it as such.
const MAX_SUBNEG_BYTES: usize = 512;

const IAC: u8 = 255;
const DONT: u8 = 254;
const DO: u8 = 253;
const WONT: u8 = 252;
const WILL: u8 = 251;
const SB: u8 = 250;
const SE: u8 = 240;
const OPT_SGA: u8 = 3;
const OPT_NAWS: u8 = 31;

/// Sent once at connection start, as typical embedded `telnetd`s do: offer to suppress go-ahead, ask for the window
/// size. The client's replies form part of its fingerprint. The decoy never answers negotiations, so no negotiation
/// loop is possible.
const GREETING_NEGOTIATION: [u8; 6] = [IAC, WILL, OPT_SGA, IAC, DO, OPT_NAWS];

// ---------------------------------------------------------------------------------------------------------------
// Protocol decoding (pure, bounded)
// ---------------------------------------------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DecodeState {
    Data,
    Iac,
    Negotiation(TelnetCommand),
    SubnegOption,
    Subneg { len: usize },
    SubnegIac { len: usize },
}

/// Separates Telnet commands from data. Data bytes are returned; negotiations are recorded for the fingerprint.
#[derive(Debug)]
pub struct TelnetDecoder {
    state: DecodeState,
    fingerprint: TelnetFingerprint,
}

impl Default for TelnetDecoder {
    fn default() -> Self {
        Self::new()
    }
}

impl TelnetDecoder {
    pub fn new() -> Self {
        Self {
            state: DecodeState::Data,
            fingerprint: TelnetFingerprint::default(),
        }
    }

    fn record(&mut self, command: TelnetCommand, option: u8) {
        if self.fingerprint.options.len() < MAX_RECORDED_OPTIONS {
            self.fingerprint
                .options
                .push(TelnetOption { command, option });
        } else {
            self.fingerprint.options_truncated = true;
        }
    }

    /// Decode `input`, appending data bytes to `out`.
    pub fn decode(&mut self, input: &[u8], out: &mut Vec<u8>) {
        for &b in input {
            self.state = match self.state {
                DecodeState::Data => {
                    if b == IAC {
                        DecodeState::Iac
                    } else {
                        out.push(b);
                        DecodeState::Data
                    }
                }
                DecodeState::Iac => match b {
                    IAC => {
                        out.push(IAC);
                        DecodeState::Data
                    }
                    WILL => DecodeState::Negotiation(TelnetCommand::Will),
                    WONT => DecodeState::Negotiation(TelnetCommand::Wont),
                    DO => DecodeState::Negotiation(TelnetCommand::Do),
                    DONT => DecodeState::Negotiation(TelnetCommand::Dont),
                    SB => DecodeState::SubnegOption,
                    // NOP, DM, BRK, IP, AO, AYT, EC, EL, GA, stray SE: two-byte commands, ignored.
                    _ => DecodeState::Data,
                },
                DecodeState::Negotiation(cmd) => {
                    self.record(cmd, b);
                    DecodeState::Data
                }
                DecodeState::SubnegOption => {
                    self.record(TelnetCommand::Sb, b);
                    DecodeState::Subneg { len: 0 }
                }
                DecodeState::Subneg { len } => {
                    if b == IAC {
                        DecodeState::SubnegIac { len }
                    } else if len >= MAX_SUBNEG_BYTES {
                        // Unterminated subnegotiation: stop swallowing input as framing.
                        DecodeState::Data
                    } else {
                        DecodeState::Subneg { len: len + 1 }
                    }
                }
                DecodeState::SubnegIac { len } => match b {
                    SE => DecodeState::Data,
                    // `IAC IAC` and stray `IAC x` pairs count towards the bound too (#20): otherwise a stream of them
                    // would be swallowed as framing for the whole session.
                    _ if len >= MAX_SUBNEG_BYTES => DecodeState::Data,
                    _ => DecodeState::Subneg { len: len + 1 },
                },
            };
        }
    }

    pub fn into_fingerprint(self) -> TelnetFingerprint {
        self.fingerprint
    }
}

/// A complete input line. `length` counts every byte received for the line, including any that were cut off.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Line {
    pub bytes: Vec<u8>,
    pub length: u64,
    pub truncated: bool,
    /// Keyed hash (HMAC-SHA256) of every byte counted in `length` (kept or not), when the assembler was built
    /// [`LineAssembler::with_digest`].
    pub digest: Option<KeyedDigest>,
}

/// Splits decoded data into lines. CR LF, CR NUL, bare CR and bare LF all end a line. Lines longer than the limit are
/// cut; NUL bytes inside a line are discarded.
#[derive(Debug)]
pub struct LineAssembler {
    current: Vec<u8>,
    length: u64,
    max: usize,
    after_cr: bool,
    /// Running keyed hash of the bytes of the current line, when turned on. Only the hash covers bytes past `max`.
    mac: Option<LineMac>,
}

impl LineAssembler {
    pub fn new(max: usize) -> Self {
        Self {
            current: Vec::new(),
            length: 0,
            max,
            after_cr: false,
            mac: None,
        }
    }

    /// Also compute the keyed hash (HMAC-SHA256) of every byte of each line, including the bytes that are cut off
    /// (#58 phase 1). The bytes themselves are still dropped past the limit; only the hash covers them.
    pub fn with_digest(mut self, mac: LineMac) -> Self {
        self.mac = Some(mac);
        self
    }

    pub fn push(&mut self, data: &[u8], lines: &mut Vec<Line>) {
        for &b in data {
            if self.after_cr {
                self.after_cr = false;
                if b == b'\n' || b == 0 {
                    continue;
                }
            }
            match b {
                b'\r' => {
                    self.after_cr = true;
                    lines.push(self.take());
                }
                b'\n' => lines.push(self.take()),
                0 => {}
                _ => {
                    self.length += 1;
                    if let Some(mac) = &mut self.mac {
                        mac.update(&[b]);
                    }
                    if self.current.len() < self.max {
                        self.current.push(b);
                    }
                }
            }
        }
    }

    fn take(&mut self) -> Line {
        let length = std::mem::take(&mut self.length);
        let bytes = std::mem::take(&mut self.current);
        let digest = self.mac.as_mut().map(LineMac::finish_line);
        Line {
            truncated: length > bytes.len() as u64,
            bytes,
            length,
            digest,
        }
    }
}

// ---------------------------------------------------------------------------------------------------------------
// Server
// ---------------------------------------------------------------------------------------------------------------

/// Everything a Telnet session needs. Shared by all sessions of one listener.
pub struct TelnetDecoy {
    pub config: TelnetConfig,
    pub policy: PasswordPolicy,
    pub raw_input_max_bytes: usize,
    /// The effective persona (#23), resolved once from the configuration.
    pub persona: TelnetPersona,
    common: Common,
}

impl TelnetDecoy {
    pub fn new(
        config: TelnetConfig,
        tenant: String,
        mut sensor: SensorInfo,
        policy: PasswordPolicy,
        raw_input_max_bytes: usize,
        sink: EventSink,
    ) -> Self {
        sensor.decoy = "telnet".into();
        sensor.profile = config.profile.clone();
        let common = Common::new(
            tenant,
            sensor,
            sink,
            config.max_sessions,
            config.max_sessions_per_source,
        );
        Self {
            persona: config.persona(),
            config,
            policy,
            raw_input_max_bytes,
            common,
        }
    }

    /// Share the sensor-wide per-source admission controller (#16) with the other decoys. Without this call the
    /// decoy uses a private one with the default limits.
    pub fn with_admission(mut self, admission: Arc<Admission>) -> Self {
        self.common.set_admission(admission);
        self
    }

    /// Accept connections until `shutdown` becomes `true`, then wait for open sessions to finish (they end promptly
    /// with reason `sensor_shutdown`).
    pub async fn serve(self: Arc<Self>, listener: TcpListener, shutdown: watch::Receiver<bool>) {
        server::serve(self, listener, shutdown).await;
    }
}

impl Decoy for TelnetDecoy {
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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Prompt {
    Username,
    Password,
}

struct Session<'a> {
    decoy: &'a TelnetDecoy,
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
    /// `command.attempt` events emitted (#103), at most [`MAX_COMMANDS_PER_SESSION`].
    commands: u32,
}

/// Result of handling input: keep going, or end the session for a reason.
type Step = Result<(), EndReason>;

impl<'a> Session<'a> {
    fn new(
        decoy: &'a TelnetDecoy,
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
            commands: 0,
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

    async fn send_login_prompt(&mut self, stream: &mut TcpStream) -> Step {
        let decoy: &'a TelnetDecoy = self.decoy;
        self.send(stream, decoy.persona.login_prompt.as_bytes())
            .await
    }

    async fn run(mut self, mut stream: TcpStream, mut shutdown: watch::Receiver<bool>) {
        let decoy: &'a TelnetDecoy = self.decoy;
        let cfg = &decoy.config;
        let started = Instant::now();
        let deadline = self.deadline;
        tracing::info!(decoy = "telnet", src = %self.src.ip, src_port = self.src.port, session_id = %self.id, "telnet: session start");
        self.emit(EventBody::SessionStart(SessionStart {
            transport: Transport::Tcp,
        }));

        let mut decoder = TelnetDecoder::new();
        let mut assembler = LineAssembler::new(cfg.max_line_bytes);
        if cfg.command_events
            && cfg.command_digest
            && let Some(mac) = decoy.policy.line_mac()
        {
            assembler = assembler.with_digest(mac);
        }
        // The raw input contains every password typed: the policy keeps raw bytes (and an unkeyed hash) only under
        // `plain`.
        let mut raw = decoy.policy.raw_recorder(decoy.raw_input_max_bytes);

        let reason = self
            .converse(
                &mut stream,
                &mut shutdown,
                deadline,
                &mut decoder,
                &mut assembler,
                &mut raw,
            )
            .await
            .err()
            .unwrap_or(EndReason::ClientClosed);

        let _ = stream.shutdown().await;
        let duration_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
        tracing::info!(
            decoy = "telnet", src = %self.src.ip, session_id = %self.id, ?reason, attempts = self.attempts,
            bytes_in = raw.total(), "telnet: session end"
        );
        let bytes_in = raw.total();
        let attempts = self.attempts;
        let bytes_out = self.bytes_out;
        self.emit(EventBody::SessionEnd(SessionEnd {
            reason,
            duration_ms,
            bytes_in,
            bytes_out,
            auth_attempts: attempts,
            raw_input: raw.finish(),
            telnet: Some(decoder.into_fingerprint()),
            http: None,
            ssh: None,
            // Filled in by the spool writer (#86).
            events_dropped_oversized: None,
        }));
    }

    /// The conversation. Returns `Err(reason)` when the session should end.
    async fn converse(
        &mut self,
        stream: &mut TcpStream,
        shutdown: &mut watch::Receiver<bool>,
        deadline: Instant,
        decoder: &mut TelnetDecoder,
        assembler: &mut LineAssembler,
        raw: &mut RawRecorder,
    ) -> Step {
        let decoy: &'a TelnetDecoy = self.decoy;
        let cfg = &decoy.config;
        self.send(stream, &GREETING_NEGOTIATION).await?;
        if !decoy.persona.banner.is_empty() {
            let banner = decoy.persona.banner.replace('\n', "\r\n");
            self.send(stream, banner.as_bytes()).await?;
            self.send(stream, b"\r\n").await?;
        }
        self.send_login_prompt(stream).await?;

        let mut prompt = Prompt::Username;
        let mut username: Option<Line> = None;
        let mut buf = [0u8; 1024];
        let mut data = Vec::with_capacity(1024);
        let mut lines = Vec::new();

        loop {
            let now = Instant::now();
            if now >= deadline {
                return Err(EndReason::SessionTimeout);
            }
            let wait = cfg.idle_timeout().min(deadline - now);
            let n = tokio::select! {
                () = stopped(shutdown) => return Err(EndReason::SensorShutdown),
                read = tokio::time::timeout(wait, stream.read(&mut buf)) => match read {
                    Err(_) if Instant::now() >= deadline => return Err(EndReason::SessionTimeout),
                    Err(_) => return Err(EndReason::IdleTimeout),
                    Ok(Err(e)) => return Err(io_end_reason(&e)),
                    Ok(Ok(0)) => return Err(EndReason::ClientClosed),
                    Ok(Ok(n)) => n,
                },
            };

            // Never accept more than the session byte budget, even from a single read.
            let budget = cfg.max_session_bytes.saturating_sub(raw.total());
            let take = n.min(usize::try_from(budget).unwrap_or(usize::MAX));
            raw.record(&buf[..take]);
            data.clear();
            decoder.decode(&buf[..take], &mut data);
            assembler.push(&data, &mut lines);

            for line in lines.drain(..) {
                match prompt {
                    Prompt::Username => {
                        self.record_command(&line);
                        username = Some(line);
                        prompt = Prompt::Password;
                        self.send(stream, decoy.persona.password_prompt.as_bytes())
                            .await?;
                    }
                    Prompt::Password => {
                        let user = username.take().unwrap_or(Line {
                            bytes: Vec::new(),
                            length: 0,
                            truncated: false,
                            digest: None,
                        });
                        self.record_attempt(&user, &line);
                        pause_until(
                            (Instant::now() + cfg.failure_delay()).min(deadline),
                            shutdown,
                        )
                        .await?;
                        let failure = format!("\r\n{}\r\n", decoy.persona.failure);
                        self.send(stream, failure.as_bytes()).await?;
                        if self.attempts >= cfg.max_attempts {
                            return Err(EndReason::MaxAttempts);
                        }
                        prompt = Prompt::Username;
                        self.send_login_prompt(stream).await?;
                    }
                }
            }

            if take < n || raw.total() >= cfg.max_session_bytes {
                return Err(EndReason::ByteLimit);
            }
        }
    }

    /// A `command.attempt` for a username line that looks like a shell command, when turned on (#103). Never for a
    /// password line: passwords are never recorded as commands.
    fn record_command(&mut self, line: &Line) {
        if !self.decoy.config.command_events || self.commands >= MAX_COMMANDS_PER_SESSION {
            return;
        }
        let Some(number) = std::num::NonZeroU32::new(self.commands + 1) else {
            return;
        };
        let digest = line.digest.clone().map(|d| (line.length, d));
        if let Some(body) =
            command::telnet_login_with_digest(&line.bytes, line.truncated, number, digest)
        {
            self.commands += 1;
            tracing::info!(
                decoy = "telnet", src = %self.src.ip, session_id = %self.id, command = self.commands,
                urls = body.urls.as_ref().map_or(0, Vec::len), "telnet: command attempt"
            );
            self.emit(EventBody::CommandAttempt(body));
        }
    }

    fn record_attempt(&mut self, user: &Line, pass: &Line) {
        self.attempts += 1;
        let username = capture::text(&user.bytes, user.truncated);
        tracing::info!(
            decoy = "telnet", src = %self.src.ip, session_id = %self.id, attempt = self.attempts,
            username = ?username.text, "telnet: login attempt"
        );
        let password = self
            .decoy
            .policy
            .password(&pass.bytes, pass.length, pass.truncated);
        let attempt = self.attempts;
        self.emit(EventBody::AuthAttempt(AuthAttempt {
            attempt,
            method: "telnet_login".into(),
            username,
            password,
            success: false,
        }));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn decode(input: &[u8]) -> (Vec<u8>, TelnetFingerprint) {
        let mut d = TelnetDecoder::new();
        let mut out = Vec::new();
        d.decode(input, &mut out);
        (out, d.into_fingerprint())
    }

    #[test]
    fn strips_negotiations_and_records_them() {
        let (data, fp) = decode(&[IAC, DO, 1, b'r', IAC, WILL, 31, b'o', IAC, IAC, b'x']);
        assert_eq!(data, vec![b'r', b'o', IAC, b'x']);
        assert_eq!(
            fp.options,
            vec![
                TelnetOption {
                    command: TelnetCommand::Do,
                    option: 1
                },
                TelnetOption {
                    command: TelnetCommand::Will,
                    option: 31
                },
            ]
        );
    }

    #[test]
    fn skips_subnegotiation_payload() {
        // IAC SB NAWS 0 80 0 24 IAC SE, then data.
        let (data, fp) = decode(&[IAC, SB, 31, 0, 80, 0, 24, IAC, SE, b'a']);
        assert_eq!(data, b"a");
        assert_eq!(fp.options[0].command, TelnetCommand::Sb);
        assert_eq!(fp.options[0].option, 31);
    }

    #[test]
    fn decoder_state_survives_split_reads() {
        let mut d = TelnetDecoder::new();
        let mut out = Vec::new();
        d.decode(&[b'a', IAC], &mut out);
        d.decode(&[DO], &mut out);
        d.decode(&[24, b'b'], &mut out);
        assert_eq!(out, b"ab");
        assert_eq!(d.into_fingerprint().options.len(), 1);
    }

    #[test]
    fn unterminated_subnegotiation_is_bounded() {
        let mut input = vec![IAC, SB, 24];
        input.extend(std::iter::repeat_n(b'z', MAX_SUBNEG_BYTES + 10));
        let (data, _) = decode(&input);
        assert!(
            !data.is_empty(),
            "decoder must fall back to data after the bound"
        );
    }

    #[test]
    fn escaped_iac_pairs_in_subnegotiation_are_bounded() {
        // #20: `IAC IAC` pairs inside a subnegotiation count towards the bound like any other byte.
        let mut input = vec![IAC, SB, 24];
        for _ in 0..MAX_SUBNEG_BYTES + 50 {
            input.extend_from_slice(&[IAC, IAC]);
        }
        input.extend_from_slice(b"root");
        let (data, _) = decode(&input);
        assert!(
            data.ends_with(b"root"),
            "decoder must fall back to data after the bound"
        );
        assert!(data.len() < 100, "{} bytes", data.len());
    }

    #[test]
    fn decoder_completes_every_state_on_every_byte() {
        // Every byte value from every state: no panic, and data always resumes once framing is closed.
        for first in 0..=255u8 {
            for second in 0..=255u8 {
                let mut d = TelnetDecoder::new();
                let mut out = Vec::new();
                d.decode(&[IAC, first, second, IAC, SE], &mut out);
                d.decode(&[IAC, SE], &mut out);
                out.clear();
                d.decode(b"ok", &mut out);
                // After `IAC SB opt ... IAC SE` or any command, plain bytes are data again.
                assert_eq!(out, b"ok", "IAC {first} {second}");
            }
        }
    }

    #[test]
    fn option_records_are_bounded() {
        let input: Vec<u8> = (0..200).flat_map(|i| [IAC, WILL, i as u8]).collect();
        let (_, fp) = decode(&input);
        assert_eq!(fp.options.len(), MAX_RECORDED_OPTIONS);
        assert!(fp.options_truncated);
    }

    fn lines(max: usize, chunks: &[&[u8]]) -> Vec<Line> {
        let mut a = LineAssembler::new(max);
        let mut out = Vec::new();
        for c in chunks {
            a.push(c, &mut out);
        }
        out
    }

    #[test]
    fn line_endings() {
        let got = lines(64, &[b"a\r\nb\r\0c\nd\re"]);
        let texts: Vec<_> = got.iter().map(|l| l.bytes.clone()).collect();
        assert_eq!(
            texts,
            vec![b"a".to_vec(), b"b".to_vec(), b"c".to_vec(), b"d".to_vec()]
        );
    }

    #[test]
    fn crlf_split_across_reads_is_one_line_ending() {
        let got = lines(64, &[b"root\r", b"\nadmin\r\n"]);
        assert_eq!(got.len(), 2);
        assert_eq!(got[1].bytes, b"admin");
    }

    #[test]
    fn long_lines_are_truncated_and_measured() {
        let got = lines(4, &[b"abcdefgh\n"]);
        assert_eq!(got[0].bytes, b"abcd");
        assert_eq!(got[0].length, 8);
        assert!(got[0].truncated);
    }

    /// A line hasher under a TEST-ONLY key (bytes 0x00..=0x1f, labelled `test-only-k1`); never a deployment key.
    fn test_mac() -> (Vec<u8>, LineMac) {
        let key: Vec<u8> = (0u8..32).collect();
        let capture_key = capture::CaptureKey::new(
            "test-only-k1".to_owned(),
            zeroize::Zeroizing::new(key.clone()),
        )
        .unwrap();
        let policy = PasswordPolicy::HmacSha256(Arc::new(capture_key));
        (
            key,
            policy.line_mac().expect("hmac_sha256 has a line hasher"),
        )
    }

    #[test]
    fn the_keyed_hash_covers_every_byte_of_a_cut_line_but_keeps_only_the_limit() {
        let (key, mac) = test_mac();
        let mut a = LineAssembler::new(4).with_digest(mac);
        let mut out = Vec::new();
        a.push(b"abcd", &mut out);
        a.push(b"efgh\0ij\r\nk\n", &mut out);
        assert_eq!(out[0].bytes, b"abcd");
        assert_eq!(out[0].length, 10);
        // HMAC-SHA256 under the key of every counted byte (the NUL and the terminators are not counted); never a plain
        // SHA-256.
        let d = out[0].digest.as_ref().unwrap();
        assert_eq!(d.hmac_sha256, capture::hmac_sha256_hex(&key, b"abcdefghij"));
        assert_ne!(d.hmac_sha256, capture::sha256_hex(b"abcdefghij"));
        assert_eq!(d.key_id, "test-only-k1");
        // The hash restarts for each line.
        let d = out[1].digest.as_ref().unwrap();
        assert_eq!(d.hmac_sha256, capture::hmac_sha256_hex(&key, b"k"));
        // Without `with_digest` nothing is computed.
        assert!(lines(4, &[b"abcdef\n"])[0].digest.is_none());
    }
}
