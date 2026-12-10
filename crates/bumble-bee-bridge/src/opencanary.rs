//! OpenCanary mapper (#219; OpenCanary runs on larger nodes only). OpenCanary reports single events with no session,
//! so each login attempt becomes a one-attempt session: `session.start`, `auth.attempt` and `session.end`.
//!
//! | `logtype` | Meaning | Mapped to |
//! | --- | --- | --- |
//! | 4002 | SSH login attempt | `sensor.decoy` `ssh`, `ssh_password` |
//! | 6001 | Telnet login attempt | `sensor.decoy` `telnet`, `telnet_login` |
//! | 3001 | HTTP login form submitted | `sensor.decoy` `http`, `http_form` |
//! | 2000 (FTP), 14001 (RDP), 5000 (SMB), 5001-5005 (port scans) | no agreed value yet (#226) | skipped, counted |
//!
//! Every other `logtype` (including OpenCanary's own start-up messages) is counted and skipped. `logdata.PASSWORD` is
//! taken out first and dropped zeroized in every case.

use std::net::{IpAddr, SocketAddr};

use serde_json::{Map, Value};

use crate::bridge::{Mapped, Skip};
use crate::sources::take_password;

pub fn map(obj: &mut Map<String, Value>) -> Result<Vec<Mapped>, Skip> {
    let password = match obj.get_mut("logdata") {
        Some(Value::Object(d)) => take_password(d, "PASSWORD"),
        _ => None,
    };
    let logtype = obj
        .get("logtype")
        .and_then(Value::as_u64)
        .ok_or(Skip::Malformed)?;
    let (decoy, method) = match logtype {
        4002 => ("ssh", chimera_event::SSH_PASSWORD_METHOD),
        6001 => ("telnet", "telnet_login"),
        3001 => ("http", "http_form"),
        2000 | 14001 | 5000..=5005 => return Err(Skip::UnmappedProtocol),
        _ => return Err(Skip::Unknown),
    };
    let username = obj
        .get("logdata")
        .and_then(|d| d.get("USERNAME"))
        .and_then(Value::as_str)
        .ok_or(Skip::Malformed)?
        .to_owned();
    let password = password.ok_or(Skip::Malformed)?;
    let src = endpoint(obj, "src_host", "src_port")?;
    let dst = endpoint(obj, "dst_host", "dst_port")?;
    let session = format!("opencanary:{}", uuid::Uuid::now_v7().simple());
    Ok(vec![
        Mapped::Start {
            session: session.clone(),
            src,
            dst,
            decoy,
            profile: "opencanary",
        },
        Mapped::Auth {
            session: session.clone(),
            method: Some(method),
            username,
            password,
        },
        Mapped::End {
            session,
            duration_ms: 0,
        },
    ])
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
