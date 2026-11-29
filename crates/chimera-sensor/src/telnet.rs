//! Low-interaction Telnet decoy.
//!
//! It presents a `login:` / `Password:` exchange, records every credential pair, and always answers
//! `Login incorrect`. It never grants a session, never echoes attacker input back, never executes anything and opens
//! no outbound connections. Every session is bounded in time, bytes, line length and attempts.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use chimera_event::{
    AuthAttempt, EndReason, Endpoint, Event, EventBody, PasswordMode, SensorInfo, SessionEnd,
    SessionRejected, SessionStart, TelnetCommand, TelnetFingerprint, TelnetOption, Transport,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;
use tokio::task::JoinSet;
use tokio::time::Instant;
use uuid::Uuid;

use crate::capture::{self, RawRecorder};
use crate::config::TelnetConfig;
use crate::limits::ConnectionLimiter;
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
}

/// Splits decoded data into lines. CR LF, CR NUL, bare CR and bare LF all end a line. Lines longer than the limit are
/// cut; NUL bytes inside a line are discarded.
#[derive(Debug)]
pub struct LineAssembler {
    current: Vec<u8>,
    length: u64,
    max: usize,
    after_cr: bool,
}

impl LineAssembler {
    pub fn new(max: usize) -> Self {
        Self {
            current: Vec::new(),
            length: 0,
            max,
            after_cr: false,
        }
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
        Line {
            truncated: length > bytes.len() as u64,
            bytes,
            length,
        }
    }
}

// ---------------------------------------------------------------------------------------------------------------
// Server
// ---------------------------------------------------------------------------------------------------------------

/// Everything a Telnet session needs. Shared by all sessions of one listener.
pub struct TelnetDecoy {
    pub config: TelnetConfig,
    pub sensor: SensorInfo,
    pub password_mode: PasswordMode,
    pub raw_input_max_bytes: usize,
    pub sink: EventSink,
    limiter: ConnectionLimiter,
}

impl TelnetDecoy {
    pub fn new(
        config: TelnetConfig,
        mut sensor: SensorInfo,
        password_mode: PasswordMode,
        raw_input_max_bytes: usize,
        sink: EventSink,
    ) -> Self {
        sensor.decoy = "telnet".into();
        sensor.profile = config.profile.clone();
        let limiter = ConnectionLimiter::new(config.max_sessions, config.max_sessions_per_source);
        // The raw input contains every password typed. When passwords are not to be stored in the clear, keep no raw
        // bytes at all (the hash and byte counts are still recorded).
        let raw_input_max_bytes = match password_mode {
            PasswordMode::Plain => raw_input_max_bytes,
            PasswordMode::Sha256 | PasswordMode::Omit => 0,
        };
        Self {
            config,
            sensor,
            password_mode,
            raw_input_max_bytes,
            sink,
            limiter,
        }
    }

    /// Accept connections until `shutdown` becomes `true`, then wait for open sessions to finish (they end promptly
    /// with reason `sensor_shutdown`).
    pub async fn serve(
        self: Arc<Self>,
        listener: TcpListener,
        mut shutdown: watch::Receiver<bool>,
    ) {
        let mut sessions = JoinSet::new();
        let session_shutdown = shutdown.clone();
        loop {
            tokio::select! {
                () = stopped(&mut shutdown) => break,
                accepted = listener.accept() => match accepted {
                    Ok((stream, peer)) => self.admit(stream, peer, &session_shutdown, &mut sessions),
                    Err(e) => {
                        // Typically resource exhaustion (EMFILE); back off rather than spin.
                        tracing::warn!(error = %e, "telnet: accept failed");
                        tokio::time::sleep(Duration::from_millis(100)).await;
                    }
                },
                Some(_) = sessions.join_next(), if !sessions.is_empty() => {}
            }
        }
        while sessions.join_next().await.is_some() {}
    }

    fn admit(
        self: &Arc<Self>,
        stream: TcpStream,
        peer: SocketAddr,
        shutdown: &watch::Receiver<bool>,
        sessions: &mut JoinSet<()>,
    ) {
        let src = Endpoint::from(peer);
        let dst = stream
            .local_addr()
            .map(Endpoint::from)
            .unwrap_or_else(|_| Endpoint::from(self.config.listen));
        match self.limiter.try_acquire(src.ip) {
            Ok(guard) => {
                let decoy = Arc::clone(self);
                let shutdown = shutdown.clone();
                sessions.spawn(async move {
                    let _guard = guard;
                    Session::new(&decoy, src, dst).run(stream, shutdown).await;
                });
            }
            Err(reason) => {
                tracing::debug!(src = %src.ip, ?reason, "telnet: connection rejected");
                self.sink.emit(Event::new(
                    self.sensor.clone(),
                    Uuid::now_v7(),
                    0,
                    src,
                    dst,
                    EventBody::SessionRejected(SessionRejected { reason }),
                ));
                drop(stream);
            }
        }
    }
}

/// Resolves once shutdown is requested (or the controller has gone away).
async fn stopped(shutdown: &mut watch::Receiver<bool>) {
    // The returned guard is not `Send`; drop it here rather than hold it across an await point.
    let _ = shutdown.wait_for(|stop| *stop).await.map(drop);
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Prompt {
    Username,
    Password,
}

struct Session<'a> {
    decoy: &'a TelnetDecoy,
    id: Uuid,
    seq: u32,
    src: Endpoint,
    dst: Endpoint,
    bytes_out: u64,
    attempts: u32,
}

/// Result of handling input: keep going, or end the session for a reason.
type Step = Result<(), EndReason>;

impl<'a> Session<'a> {
    fn new(decoy: &'a TelnetDecoy, src: Endpoint, dst: Endpoint) -> Self {
        Self {
            decoy,
            id: Uuid::now_v7(),
            seq: 0,
            src,
            dst,
            bytes_out: 0,
            attempts: 0,
        }
    }

    fn emit(&mut self, body: EventBody) {
        let event = Event::new(
            self.decoy.sensor.clone(),
            self.id,
            self.seq,
            self.src,
            self.dst,
            body,
        );
        self.seq += 1;
        self.decoy.sink.emit(event);
    }

    async fn send(&mut self, stream: &mut TcpStream, bytes: &[u8]) -> Step {
        stream
            .write_all(bytes)
            .await
            .map_err(|_| EndReason::IoError)?;
        self.bytes_out += bytes.len() as u64;
        Ok(())
    }

    async fn send_login_prompt(&mut self, stream: &mut TcpStream) -> Step {
        let prompt = format!("{} login: ", self.decoy.config.hostname);
        self.send(stream, prompt.as_bytes()).await
    }

    async fn run(mut self, mut stream: TcpStream, mut shutdown: watch::Receiver<bool>) {
        let decoy: &'a TelnetDecoy = self.decoy;
        let cfg = &decoy.config;
        let started = Instant::now();
        let deadline = started + cfg.session_timeout();
        tracing::info!(src = %self.src.ip, port = self.src.port, session = %self.id, "telnet: session start");
        self.emit(EventBody::SessionStart(SessionStart {
            transport: Transport::Tcp,
        }));

        let mut decoder = TelnetDecoder::new();
        let mut assembler = LineAssembler::new(cfg.max_line_bytes);
        let mut raw = RawRecorder::new(decoy.raw_input_max_bytes);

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
            src = %self.src.ip, session = %self.id, ?reason, attempts = self.attempts,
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
        if !cfg.banner.is_empty() {
            let banner = cfg.banner.replace('\n', "\r\n");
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
                    Ok(Err(_)) => return Err(EndReason::IoError),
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
                        username = Some(line);
                        prompt = Prompt::Password;
                        self.send(stream, b"Password: ").await?;
                    }
                    Prompt::Password => {
                        let user = username.take().unwrap_or(Line {
                            bytes: Vec::new(),
                            length: 0,
                            truncated: false,
                        });
                        self.record_attempt(&user, &line);
                        tokio::time::sleep_until(
                            (Instant::now() + cfg.failure_delay()).min(deadline),
                        )
                        .await;
                        self.send(stream, b"\r\nLogin incorrect\r\n").await?;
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

    fn record_attempt(&mut self, user: &Line, pass: &Line) {
        self.attempts += 1;
        let username = capture::text(&user.bytes, user.truncated);
        tracing::info!(
            src = %self.src.ip, session = %self.id, attempt = self.attempts,
            username = ?username.text, "telnet: login attempt"
        );
        let password = capture::password(
            &pass.bytes,
            pass.length,
            pass.truncated,
            self.decoy.password_mode,
        );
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
}
