//! Turning one intake line into signed `chimera.event/1` records.

use std::collections::{HashMap, VecDeque};
use std::net::SocketAddr;
use std::num::NonZeroU32;

use chimera_event::{
    AuthAttempt, EndReason, Endpoint, Environment, Event, EventBody, MAX_EVENT_BYTES, RawCapture,
    SensorHealth, SensorInfo, SessionEnd, SessionStart, SshHandshake, SshStage, Transport,
};
use serde_json::Value;
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::capture::{self, MAX_USERNAME_BYTES, PasswordPolicy};
use crate::spool::{Spool, Written};
use crate::state::NodeSigner;

/// Most open source sessions tracked; the oldest is forgotten when a new one would exceed it.
pub const MAX_SESSIONS: usize = 4096;
/// Most `auth.attempt` events per source session.
pub const MAX_ATTEMPTS_PER_SESSION: u32 = 64;

/// What a mapper made of one source event. One source event can give several (a Heralding session record gives a
/// start, its attempts and an end).
#[derive(Debug)]
pub enum Mapped {
    Start {
        session: String,
        src: SocketAddr,
        dst: SocketAddr,
        /// `sensor.decoy`: an existing value only (`ssh`, `telnet`, `http`).
        decoy: &'static str,
        /// `sensor.profile`: the honeypot (`cowrie`, `heralding`, `opencanary`).
        profile: &'static str,
    },
    Auth {
        session: String,
        /// An existing `auth.attempt` method; `None` for the decoy's default (`ssh_password` or `telnet_login`).
        method: Option<&'static str>,
        username: String,
        password: Zeroizing<String>,
    },
    /// The client's SSH identification string (kept until the key exchange offer or the end of the session).
    SshVersion {
        session: String,
        version: String,
    },
    /// The client's key exchange offer: HASSH and the algorithm list it is computed from.
    SshKex {
        session: String,
        hassh: String,
        algorithms: String,
    },
    End {
        session: String,
        duration_ms: u64,
    },
}

/// Why a source event produced nothing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Skip {
    /// Not JSON, not an object, or a required member is missing or has the wrong type.
    Malformed,
    /// A source or event type the bridge does not map (counted, never guessed).
    Unknown,
    /// A protocol with no agreed `sensor.decoy` or `auth.attempt` method value yet (proposals in #226).
    UnmappedProtocol,
    /// A successful login reported by the honeypot (should not happen with deny-all; never recorded as success).
    LoginSuccess,
}

/// Counters (no content). Shown in logs at shutdown and partly reported in `sensor.health`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Counters {
    pub lines: u64,
    pub lines_too_long: u64,
    pub lines_malformed: u64,
    pub lines_unknown: u64,
    /// Source events of a protocol with no agreed `chimera.event/1` value yet (listed for #226), skipped whole.
    pub lines_unmapped_protocol: u64,
    pub logins_success_ignored: u64,
    pub events_orphan: u64,
    pub events_over_session_limit: u64,
    pub sessions_evicted: u64,
    pub events_written: u64,
    pub events_dropped_daily_cap: u64,
    pub events_dropped_error: u64,
    pub events_dropped_oversized: u64,
    /// Dropped: the spool reached its total size cap and no removable earlier day file could free enough space.
    pub events_dropped_total_cap: u64,
    /// Events in day files removed by spool retention (age or total size cap).
    pub events_pruned: u64,
    /// Day files removed by spool retention.
    pub spool_files_pruned: u64,
    pub connections_refused: u64,
    /// Intake connections closed after sending nothing for `intake.read_timeout_secs`.
    pub connections_timed_out: u64,
}

struct Session {
    id: Uuid,
    next_seq: u32,
    src: Endpoint,
    dst: Endpoint,
    decoy: &'static str,
    profile: &'static str,
    attempts: u32,
    /// The SSH identification string, until an `ssh.handshake` is written (at most one per session).
    ssh_version: Option<String>,
    handshake_written: bool,
}

pub struct Bridge {
    tenant: String,
    sensor: SensorInfo,
    policy: PasswordPolicy,
    signer: NodeSigner,
    spool: Spool,
    sessions: HashMap<String, Session>,
    order: VecDeque<String>,
    run_id: Uuid,
    run_seq: u32,
    pub counters: Counters,
}

impl Bridge {
    pub fn new(
        tenant: String,
        deployment_id: String,
        display_name: Option<String>,
        policy: PasswordPolicy,
        signer: NodeSigner,
        spool: Spool,
    ) -> Self {
        let sensor = SensorInfo {
            sensor_id: signer.sensor_id().hyphenated().to_string(),
            display_name,
            deployment_id,
            environment: Environment::Lab,
            decoy: String::new(),
            profile: String::new(),
            software: concat!("bumble-bee-bridge ", env!("CARGO_PKG_VERSION")).to_owned(),
        };
        Self {
            tenant,
            sensor,
            policy,
            signer,
            spool,
            sessions: HashMap::new(),
            order: VecDeque::new(),
            run_id: Uuid::now_v7(),
            run_seq: 0,
            counters: Counters::default(),
        }
    }

    /// Handle one complete line (newline removed). Never logs or stores the line itself.
    pub fn handle_line(&mut self, line: &[u8]) {
        self.counters.lines += 1;
        let line = line.strip_suffix(b"\r").unwrap_or(line);
        if line.iter().all(u8::is_ascii_whitespace) {
            return;
        }
        let mapped = match serde_json::from_slice::<Value>(line) {
            Ok(Value::Object(mut obj)) => {
                // Take the password out first, so nothing below can copy it from the parsed object.
                let password = match obj.remove("password") {
                    Some(Value::String(p)) => Some(Zeroizing::new(p)),
                    Some(_) => None,
                    None => None,
                };
                crate::sources::map(&mut obj, password)
            }
            _ => Err(Skip::Malformed),
        };
        match mapped {
            Ok(all) => {
                for m in all {
                    self.apply(m);
                }
            }
            Err(Skip::Malformed) => self.counters.lines_malformed += 1,
            Err(Skip::Unknown) => self.counters.lines_unknown += 1,
            Err(Skip::UnmappedProtocol) => self.counters.lines_unmapped_protocol += 1,
            Err(Skip::LoginSuccess) => {
                self.counters.logins_success_ignored += 1;
                tracing::warn!(
                    "a honeypot reported a successful login; it is not recorded. Configure it to deny every login"
                );
            }
        }
    }

    fn apply(&mut self, mapped: Mapped) {
        match mapped {
            Mapped::Start {
                session,
                src,
                dst,
                decoy,
                profile,
            } => {
                if self.sessions.contains_key(&session) {
                    self.counters.lines_malformed += 1;
                    return;
                }
                while self.sessions.len() >= MAX_SESSIONS {
                    if let Some(old) = self.order.pop_front() {
                        if self.sessions.remove(&old).is_some() {
                            self.counters.sessions_evicted += 1;
                        }
                    } else {
                        break;
                    }
                }
                self.order.push_back(session.clone());
                self.sessions.insert(
                    session.clone(),
                    Session {
                        id: Uuid::now_v7(),
                        next_seq: 0,
                        src: Endpoint::from(src),
                        dst: Endpoint::from(dst),
                        decoy,
                        profile,
                        attempts: 0,
                        ssh_version: None,
                        handshake_written: false,
                    },
                );
                self.emit_session(
                    &session,
                    EventBody::SessionStart(SessionStart {
                        transport: Transport::Tcp,
                    }),
                );
            }
            Mapped::Auth {
                session,
                method,
                username,
                password,
            } => {
                let Some(s) = self.sessions.get_mut(&session) else {
                    self.counters.events_orphan += 1;
                    return;
                };
                if s.attempts >= MAX_ATTEMPTS_PER_SESSION {
                    self.counters.events_over_session_limit += 1;
                    return;
                }
                s.attempts += 1;
                let method = method.unwrap_or(if s.decoy == "ssh" {
                    chimera_event::SSH_PASSWORD_METHOD
                } else {
                    "telnet_login"
                });
                let body = EventBody::AuthAttempt(AuthAttempt {
                    attempt: s.attempts,
                    method: method.to_owned(),
                    username: capture::text(&username, MAX_USERNAME_BYTES),
                    password: self.policy.capture(password.as_bytes()),
                    success: false,
                });
                drop(password);
                self.emit_session(&session, body);
            }
            Mapped::SshVersion { session, version } => {
                let Some(s) = self.sessions.get_mut(&session) else {
                    self.counters.events_orphan += 1;
                    return;
                };
                if s.decoy != "ssh" || s.handshake_written || s.ssh_version.is_some() {
                    self.counters.lines_malformed += 1;
                    return;
                }
                s.ssh_version = Some(version);
            }
            Mapped::SshKex {
                session,
                hassh,
                algorithms,
            } => {
                let Some(s) = self.sessions.get_mut(&session) else {
                    self.counters.events_orphan += 1;
                    return;
                };
                if s.handshake_written {
                    return;
                }
                let Some(version) = s.ssh_version.take() else {
                    // ssh.handshake needs the identification string, which Cowrie sends first.
                    self.counters.lines_malformed += 1;
                    return;
                };
                s.handshake_written = true;
                self.emit_handshake(&session, version, Some((hassh, algorithms)));
            }
            Mapped::End {
                session,
                duration_ms,
            } => {
                let Some(s) = self.sessions.get_mut(&session) else {
                    self.counters.events_orphan += 1;
                    return;
                };
                let attempts = s.attempts;
                if let Some(version) = s.ssh_version.take() {
                    s.handshake_written = true;
                    self.emit_handshake(&session, version, None);
                }
                self.emit_session(
                    &session,
                    EventBody::SessionEnd(SessionEnd {
                        reason: EndReason::ClientClosed,
                        duration_ms,
                        bytes_in: 0,
                        bytes_out: 0,
                        auth_attempts: attempts,
                        raw_input: RawCapture {
                            b64: String::new(),
                            captured_bytes: 0,
                            total_bytes: 0,
                            sha256: String::new(),
                            hmac_sha256: None,
                            key_id: None,
                        },
                        telnet: None,
                        http: None,
                        ssh: None,
                        events_dropped_oversized: None,
                    }),
                );
                self.sessions.remove(&session);
                self.order.retain(|k| k != &session);
            }
        }
    }

    fn emit_session(&mut self, key: &str, body: EventBody) {
        let Some(s) = self.sessions.get_mut(key) else {
            return;
        };
        let mut sensor = self.sensor.clone();
        s.decoy.clone_into(&mut sensor.decoy);
        s.profile.clone_into(&mut sensor.profile);
        let seq = s.next_seq;
        s.next_seq = s.next_seq.saturating_add(1);
        let (id, src, dst) = (s.id, s.src, s.dst);
        match Event::new(self.tenant.clone(), sensor, id, seq, src, dst, body) {
            Ok(event) => self.write(&event),
            Err(_) => self.counters.events_dropped_error += 1,
        }
    }

    fn emit_handshake(&mut self, key: &str, version: String, kex: Option<(String, String)>) {
        let (stage, hassh, algorithms, truncated) = match kex {
            Some((hassh, mut algorithms)) => {
                let truncated = algorithms.len() > chimera_event::MAX_SSH_HASSH_ALGORITHMS_BYTES;
                algorithms.truncate(chimera_event::MAX_SSH_HASSH_ALGORITHMS_BYTES);
                (SshStage::Kexinit, Some(hassh), Some(algorithms), truncated)
            }
            None => (SshStage::Version, None, None, false),
        };
        let mut client_version = version;
        let version_truncated = client_version.len() > chimera_event::MAX_SSH_CLIENT_VERSION_BYTES;
        let mut end = client_version
            .len()
            .min(chimera_event::MAX_SSH_CLIENT_VERSION_BYTES);
        while !client_version.is_char_boundary(end) {
            end -= 1;
        }
        client_version.truncate(end);
        let body = SshHandshake {
            stage,
            client_version,
            client_version_truncated: version_truncated,
            hassh,
            hassh_algorithms: algorithms,
            hassh_algorithms_truncated: truncated,
            server_host_key_algorithms: None,
            server_host_key_algorithms_truncated: false,
        };
        if body.check().is_err() {
            self.counters.lines_malformed += 1;
            return;
        }
        self.emit_session(key, EventBody::SshHandshake(body));
    }

    /// Write a `sensor.heartbeat` with the configured period.
    pub fn heartbeat(&mut self, interval_secs: u32) {
        let seq = self.next_run_seq();
        match Event::sensor_heartbeat(
            self.tenant.clone(),
            self.sensor.clone(),
            self.run_id,
            seq,
            interval_secs,
        ) {
            Ok(event) => self.write(&event),
            Err(_) => self.counters.events_dropped_error += 1,
        }
    }

    /// Write a `sensor.health` if any event was dropped for a reason it reports. Returns whether one was written.
    pub fn health(&mut self) -> bool {
        let nz = |n: u64| NonZeroU32::new(u32::try_from(n).unwrap_or(u32::MAX));
        let body = SensorHealth {
            events_dropped_queue_full: None,
            events_dropped_daily_cap: nz(self.counters.events_dropped_daily_cap),
            events_dropped_error: nz(self.counters.events_dropped_error),
            events_dropped_oversized_unreported: nz(self.counters.events_dropped_oversized),
            events_dropped_budget: None,
        };
        let seq = self.next_run_seq();
        match Event::sensor_health(
            self.tenant.clone(),
            self.sensor.clone(),
            self.run_id,
            seq,
            body,
        ) {
            Ok(event) => {
                self.write(&event);
                true
            }
            Err(_) => false,
        }
    }

    fn next_run_seq(&mut self) -> u32 {
        let seq = self.run_seq;
        self.run_seq = self.run_seq.saturating_add(1);
        seq
    }

    fn write(&mut self, event: &Event) {
        let line = match self.signer.sign_line(event) {
            Ok(line) => line,
            Err(_) => {
                self.counters.events_dropped_error += 1;
                return;
            }
        };
        if line.len() > MAX_EVENT_BYTES {
            self.counters.events_dropped_oversized += 1;
            return;
        }
        match self.spool.write(&line) {
            Ok(Written::Yes) => self.counters.events_written += 1,
            Ok(Written::DailyCap) => self.counters.events_dropped_daily_cap += 1,
            Ok(Written::TotalCap) => self.counters.events_dropped_total_cap += 1,
            Err(e) => {
                self.counters.events_dropped_error += 1;
                tracing::error!("spool write failed: {e:#}");
            }
        }
        let pruned = self.spool.pruned();
        self.counters.events_pruned = pruned.events;
        self.counters.spool_files_pruned = pruned.files;
    }
}
