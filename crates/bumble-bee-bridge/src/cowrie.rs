//! Cowrie mapper (first source; Heralding and OpenCanary follow in #219).
//!
//! Cowrie sends one JSON object per line through `[output_socketlog]`. Only these event types are mapped; every
//! other type is counted and skipped, never guessed:
//!
//! | Cowrie `eventid` | Mapped to |
//! | --- | --- |
//! | `cowrie.session.connect` | `session.start` (opens the session: addresses and `protocol`) |
//! | `cowrie.client.version` | kept, then `ssh.handshake` (stage `version`, or `kexinit` with the next row) |
//! | `cowrie.client.kex` | `ssh.handshake` stage `kexinit` (`hassh`, `hassh_algorithms`) |
//! | `cowrie.login.failed` | `auth.attempt` (`ssh_password` for SSH, `telnet_login` for Telnet) |
//! | `cowrie.session.closed` | `session.end` (`duration_ms`) |
//! | `cowrie.login.success` | nothing: counted (Cowrie is configured to deny every login; `success` is always `false`) |
//!
//! Other Cowrie types (commands, downloads, public keys, and so on) are counted and skipped: commands do not arise
//! with deny-all, and downloads are off on a node.

use std::net::{IpAddr, SocketAddr};

use serde_json::{Map, Value};
use zeroize::Zeroizing;

use crate::bridge::{Mapped, Skip};

/// Longest Cowrie session key accepted.
const MAX_SESSION_KEY_BYTES: usize = 64;

/// Map one Cowrie event. `password` is the `password` member, already removed from `obj`.
pub fn map(obj: &Map<String, Value>, password: Option<Zeroizing<String>>) -> Result<Mapped, Skip> {
    let eventid = obj
        .get("eventid")
        .and_then(Value::as_str)
        .ok_or(Skip::Malformed)?;
    let session = session_key(obj)?;
    match eventid {
        "cowrie.session.connect" => {
            let decoy = match obj.get("protocol").and_then(Value::as_str) {
                Some("ssh") => Decoy::Ssh,
                Some("telnet") => Decoy::Telnet,
                _ => return Err(Skip::Malformed),
            };
            let src = endpoint(obj, "src_ip", "src_port")?;
            let dst = endpoint(obj, "dst_ip", "dst_port")?;
            Ok(Mapped::Start {
                session,
                src,
                dst,
                decoy: decoy.name(),
                profile: "cowrie",
            })
        }
        "cowrie.login.failed" => {
            let username = obj
                .get("username")
                .and_then(Value::as_str)
                .ok_or(Skip::Malformed)?
                .to_owned();
            let password = password.ok_or(Skip::Malformed)?;
            Ok(Mapped::Auth {
                session,
                method: None,
                username,
                password,
            })
        }
        "cowrie.session.closed" => {
            let duration_ms = match obj.get("duration") {
                Some(Value::Number(n)) => n
                    .as_f64()
                    .filter(|d| d.is_finite() && *d >= 0.0 && *d < 1e9)
                    .map(|d| (d * 1000.0) as u64)
                    .ok_or(Skip::Malformed)?,
                // Older Cowrie versions write the duration as a string.
                Some(Value::String(s)) => s
                    .parse::<f64>()
                    .ok()
                    .filter(|d| d.is_finite() && *d >= 0.0 && *d < 1e9)
                    .map(|d| (d * 1000.0) as u64)
                    .ok_or(Skip::Malformed)?,
                None => 0,
                _ => return Err(Skip::Malformed),
            };
            Ok(Mapped::End {
                session,
                duration_ms,
            })
        }
        "cowrie.client.version" => {
            let version = obj
                .get("version")
                .and_then(Value::as_str)
                .filter(|v| v.starts_with("SSH-"))
                .ok_or(Skip::Malformed)?
                .to_owned();
            Ok(Mapped::SshVersion { session, version })
        }
        "cowrie.client.kex" => {
            let hassh = obj
                .get("hassh")
                .and_then(Value::as_str)
                .filter(|h| {
                    h.len() == 32 && h.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
                })
                .ok_or(Skip::Malformed)?
                .to_owned();
            let algorithms = obj
                .get("hasshAlgorithms")
                .and_then(Value::as_str)
                .filter(|a| !a.is_empty() && a.bytes().all(|b| (b'!'..=b'~').contains(&b)))
                .ok_or(Skip::Malformed)?
                .to_owned();
            Ok(Mapped::SshKex {
                session,
                hassh,
                algorithms,
            })
        }
        "cowrie.login.success" => Err(Skip::LoginSuccess),
        _ => Err(Skip::Unknown),
    }
}

#[derive(Debug, Clone, Copy)]
enum Decoy {
    Ssh,
    Telnet,
}

impl Decoy {
    fn name(self) -> &'static str {
        match self {
            Self::Ssh => "ssh",
            Self::Telnet => "telnet",
        }
    }
}

fn session_key(obj: &Map<String, Value>) -> Result<String, Skip> {
    let s = obj
        .get("session")
        .and_then(Value::as_str)
        .ok_or(Skip::Malformed)?;
    if s.is_empty() || s.len() > MAX_SESSION_KEY_BYTES || !s.bytes().all(|b| b.is_ascii_graphic()) {
        return Err(Skip::Malformed);
    }
    Ok(format!("cowrie:{s}"))
}

fn endpoint(obj: &Map<String, Value>, ip: &str, port: &str) -> Result<SocketAddr, Skip> {
    let ip: IpAddr = obj
        .get(ip)
        .and_then(Value::as_str)
        .and_then(|s| s.parse().ok())
        .ok_or(Skip::Malformed)?;
    let port = obj
        .get(port)
        .and_then(Value::as_u64)
        .and_then(|p| u16::try_from(p).ok())
        .ok_or(Skip::Malformed)?;
    Ok(SocketAddr::new(ip, port))
}
