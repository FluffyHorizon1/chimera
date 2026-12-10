//! Heralding mapper (#219). Heralding writes one record per session when it ends, with every login attempt in
//! `auth_attempts`. A record becomes `session.start`, one `auth.attempt` per entry and `session.end`.
//!
//! Only protocols with an agreed `chimera.event/1` value are mapped:
//!
//! | Heralding `protocol` | `sensor.decoy` | `auth.attempt` `method` |
//! | --- | --- | --- |
//! | `ssh` | `ssh` | `ssh_password` |
//! | `telnet` | `telnet` | `telnet_login` |
//! | `http`, `https` | `http` | `http_basic` |
//!
//! Records of any other protocol (FTP, POP3, IMAP, SMTP, VNC, PostgreSQL, MySQL, SOCKS5, ...) are skipped whole and
//! counted: their values are proposals for agreement with the SIEM (#226), not added here. Passwords are taken out of
//! every attempt first, and dropped zeroized, whether the record is mapped or not.

use std::net::{IpAddr, SocketAddr};

use serde_json::{Map, Value};
use zeroize::Zeroizing;

use crate::bridge::{MAX_ATTEMPTS_PER_SESSION, Mapped, Skip};
use crate::sources::take_password;

const MAX_SESSION_KEY_BYTES: usize = 64;

pub fn map(obj: &mut Map<String, Value>) -> Result<Vec<Mapped>, Skip> {
    // Passwords out first, before anything can fail.
    let mut attempts: Vec<(Option<String>, Option<Zeroizing<String>>)> = Vec::new();
    if let Some(Value::Array(list)) = obj.get_mut("auth_attempts") {
        for entry in list.iter_mut() {
            match entry {
                Value::Object(a) => {
                    let password = take_password(a, "password");
                    let username = a.get("username").and_then(Value::as_str).map(str::to_owned);
                    attempts.push((username, password));
                }
                _ => attempts.push((None, None)),
            }
        }
    }
    let (decoy, method) = match obj.get("protocol").and_then(Value::as_str) {
        Some("ssh") => ("ssh", chimera_event::SSH_PASSWORD_METHOD),
        Some("telnet") => ("telnet", "telnet_login"),
        Some("http" | "https") => ("http", "http_basic"),
        Some(_) => return Err(Skip::UnmappedProtocol),
        None => return Err(Skip::Malformed),
    };
    let id = obj
        .get("session_id")
        .and_then(Value::as_str)
        .filter(|s| {
            !s.is_empty()
                && s.len() <= MAX_SESSION_KEY_BYTES
                && s.bytes().all(|b| b.is_ascii_graphic())
        })
        .ok_or(Skip::Malformed)?;
    let session = format!("heralding:{id}");
    let src = endpoint(obj, "source_ip", "source_port")?;
    let dst = endpoint(obj, "destination_ip", "destination_port")?;
    let duration_ms = match obj.get("duration") {
        Some(v) => v
            .as_f64()
            .filter(|d| d.is_finite() && *d >= 0.0 && *d < 1e9)
            .map(|d| (d * 1000.0) as u64)
            .ok_or(Skip::Malformed)?,
        None => 0,
    };
    let mut out = vec![Mapped::Start {
        session: session.clone(),
        src,
        dst,
        decoy,
        profile: "heralding",
    }];
    for (username, password) in attempts.into_iter().take(MAX_ATTEMPTS_PER_SESSION as usize) {
        // An entry without a username or password is not a credential attempt the schema can carry; skip it.
        if let (Some(username), Some(password)) = (username, password) {
            out.push(Mapped::Auth {
                session: session.clone(),
                method: Some(method),
                username,
                password,
            });
        }
    }
    out.push(Mapped::End {
        session,
        duration_ms,
    });
    Ok(out)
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
