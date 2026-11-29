//! Listener address policy (issue #15): decoys listen on loopback unless the operator explicitly opts in.
//!
//! A listener's `listen` value must be an IP literal with a port. Hostnames are rejected, so the address that is
//! validated is exactly the address that is bound (no name resolution at startup, and no resolver answer that can
//! change between validation and bind). Any address that is not loopback (unspecified `0.0.0.0` / `::`, link-local,
//! private, public, and IPv4-mapped IPv6 forms of those) needs `expose = true` on the same listener, and every
//! exposed listener is named in a warning at startup.

use std::fmt;
use std::net::{IpAddr, SocketAddr};

use anyhow::{Result, bail};
use serde::{Deserialize, Deserializer};

/// How far a listen address reaches, after IPv4-mapped IPv6 addresses (`::ffff:a.b.c.d`) are reduced to IPv4.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BindScope {
    /// `127.0.0.0/8` or `::1`: only this host can connect.
    Loopback,
    /// `0.0.0.0` or `::`: every interface of the host.
    AllInterfaces,
    /// `169.254.0.0/16` or `fe80::/10`: the directly attached network segment.
    LinkLocal,
    /// Any other unicast address (private or public): whatever network that interface is on.
    Network,
}

impl BindScope {
    pub fn is_loopback(self) -> bool {
        self == Self::Loopback
    }
}

impl fmt::Display for BindScope {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Loopback => "loopback only",
            Self::AllInterfaces => "ALL network interfaces",
            Self::LinkLocal => "the link-local network segment",
            Self::Network => "the network of that interface",
        })
    }
}

/// Classifies a listen address. Multicast and broadcast addresses cannot carry a TCP listener and are rejected.
pub fn classify(ip: IpAddr) -> Result<BindScope> {
    let ip = ip.to_canonical();
    let scope = match ip {
        IpAddr::V4(v4) => {
            if v4.is_multicast() || v4.is_broadcast() {
                bail!("{ip} is a multicast or broadcast address, which a TCP listener cannot use");
            }
            if v4.is_loopback() {
                BindScope::Loopback
            } else if v4.is_unspecified() {
                BindScope::AllInterfaces
            } else if v4.is_link_local() {
                BindScope::LinkLocal
            } else {
                BindScope::Network
            }
        }
        IpAddr::V6(v6) => {
            if v6.is_multicast() {
                bail!("{ip} is a multicast address, which a TCP listener cannot use");
            }
            if v6.is_loopback() {
                BindScope::Loopback
            } else if v6.is_unspecified() {
                BindScope::AllInterfaces
            } else if v6.is_unicast_link_local() {
                BindScope::LinkLocal
            } else {
                BindScope::Network
            }
        }
    };
    Ok(scope)
}

/// Checks one listener's address against its `expose` flag. `name` is the config table (`telnet`, `http`).
pub fn check_listener(name: &str, listen: SocketAddr, expose: bool) -> Result<BindScope> {
    let scope = match classify(listen.ip()) {
        Ok(scope) => scope,
        Err(e) => bail!("{name}.listen = \"{listen}\": {e}"),
    };
    if scope.is_loopback() {
        if expose {
            bail!(
                "{name}.expose = true but {name}.listen = \"{listen}\" is a loopback address; remove {name}.expose \
                 (it is only for non-loopback addresses)"
            );
        }
    } else if !expose {
        bail!(
            "{name}.listen = \"{listen}\" is not a loopback address (it reaches {scope}). Exposing a decoy is an \
             explicit decision: set {name}.expose = true in the [{name}] table to allow it, after reading the \
             exposure guidance in README.md, or use a loopback address such as \"127.0.0.1:{port}\"",
            port = listen.port()
        );
    }
    Ok(scope)
}

/// A decoy listener that the configuration exposes beyond loopback.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExposedListener {
    pub decoy: &'static str,
    pub listen: SocketAddr,
    pub scope: BindScope,
}

impl ExposedListener {
    /// The startup warning for this listener.
    pub fn warning(&self) -> String {
        format!(
            "DECOY EXPOSED: {decoy} decoy listens on {listen}, reachable from {scope} ({decoy}.expose = true). \
             Hostile traffic is expected: run as an unprivileged user on an isolated host with default-deny egress",
            decoy = self.decoy,
            listen = self.listen,
            scope = self.scope,
        )
    }
}

/// Deserializes a listen address, accepting only an IP literal with a port (`"127.0.0.1:2323"`, `"[::1]:2323"`).
pub fn deserialize_listen<'de, D: Deserializer<'de>>(
    deserializer: D,
) -> Result<SocketAddr, D::Error> {
    let text = String::deserialize(deserializer)?;
    text.parse::<SocketAddr>().map_err(|_| {
        serde::de::Error::custom(format!(
            "invalid listen address {text:?}: use an IP address literal with a port, such as \"127.0.0.1:2323\" \
             or \"[::1]:2323\"; hostnames are not accepted"
        ))
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scope(s: &str) -> BindScope {
        classify(s.parse().unwrap()).unwrap()
    }

    #[test]
    fn classifies_ipv4_ipv6_and_mapped_addresses() {
        for (ip, want) in [
            ("127.0.0.1", BindScope::Loopback),
            ("127.1.2.3", BindScope::Loopback),
            ("::1", BindScope::Loopback),
            ("::ffff:127.0.0.1", BindScope::Loopback),
            ("0.0.0.0", BindScope::AllInterfaces),
            ("::", BindScope::AllInterfaces),
            ("::ffff:0.0.0.0", BindScope::AllInterfaces),
            ("169.254.10.1", BindScope::LinkLocal),
            ("fe80::1", BindScope::LinkLocal),
            ("::ffff:169.254.10.1", BindScope::LinkLocal),
            ("192.0.2.10", BindScope::Network),
            ("10.0.0.5", BindScope::Network),
            ("2001:db8::10", BindScope::Network),
            ("fd00::1", BindScope::Network),
            ("::ffff:192.0.2.10", BindScope::Network),
            // IPv4-compatible (deprecated) form is not treated as loopback.
            ("::127.0.0.1", BindScope::Network),
        ] {
            assert_eq!(scope(ip), want, "{ip}");
        }
    }

    #[test]
    fn rejects_multicast_and_broadcast() {
        for ip in [
            "224.0.0.1",
            "255.255.255.255",
            "ff02::1",
            "::ffff:239.1.1.1",
        ] {
            assert!(classify(ip.parse().unwrap()).is_err(), "{ip}");
        }
    }
}
