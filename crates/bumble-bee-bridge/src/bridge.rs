//! Turning one intake line into signed `chimera.event/1` records.

use std::collections::{HashMap, VecDeque};
use std::net::SocketAddr;
use std::num::NonZeroU32;

use chimera_event::{
    AuthAttempt, EndReason, Endpoint, Environment, Event, EventBody, MAX_EVENT_BYTES, RawCapture,
    SensorHealth, SensorInfo, SessionEnd, SessionStart, Transport,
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
/// `sensor.profile` for events mapped from Cowrie.
const COWRIE_PROFILE: &str = "cowrie";

/// What a mapper made of one source event.
#[derive(Debug)]
pub enum Mapped {
    Start {
        session: String,
        src: SocketAddr,
        dst: SocketAddr,
        decoy: &'static str,
    },
    Auth {
        session: String,
        username: String,
        password: Zeroizing<String>,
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
    pub logins_success_ignored: u64,
    pub events_orphan: u64,
    pub events_over_session_limit: u64,
    pub sessions_evicted: u64,
    pub events_written: u64,
    pub events_dropped_daily_cap: u64,
    pub events_dropped_error: u64,
    pub events_dropped_oversized: u64,
    pub connections_refused: u64,
}

struct Session {
    id: Uuid,
    next_seq: u32,
    src: Endpoint,
    dst: Endpoint,
    decoy: &'static str,
    attempts: u32,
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
                let source = obj.get("eventid").and_then(Value::as_str).unwrap_or("");
                if source.starts_with("cowrie.") {
                    crate::cowrie::map(&obj, password)
                } else {
                    Err(Skip::Unknown)
                }
            }
            _ => Err(Skip::Malformed),
        };
        match mapped {
            Ok(m) => self.apply(m),
            Err(Skip::Malformed) => self.counters.lines_malformed += 1,
            Err(Skip::Unknown) => self.counters.lines_unknown += 1,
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
                        attempts: 0,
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
                let method = if s.decoy == "ssh" {
                    chimera_event::SSH_PASSWORD_METHOD
                } else {
                    "telnet_login"
                };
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
            Mapped::End {
                session,
                duration_ms,
            } => {
                let Some(attempts) = self.sessions.get(&session).map(|s| s.attempts) else {
                    self.counters.events_orphan += 1;
                    return;
                };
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
        COWRIE_PROFILE.clone_into(&mut sensor.profile);
        let seq = s.next_seq;
        s.next_seq = s.next_seq.saturating_add(1);
        let (id, src, dst) = (s.id, s.src, s.dst);
        match Event::new(self.tenant.clone(), sensor, id, seq, src, dst, body) {
            Ok(event) => self.write(&event),
            Err(_) => self.counters.events_dropped_error += 1,
        }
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
            Err(e) => {
                self.counters.events_dropped_error += 1;
                tracing::error!("spool write failed: {e:#}");
            }
        }
    }
}
