//! Built-in decoy profiles (issue #23): the text a decoy presents, selected by the decoy's `profile` setting.
//!
//! Profiles are generic. They imitate a class of device, never a vendor or product, and contain no trademarks.
//! Explicit settings in the configuration (`telnet.hostname`, `telnet.banner`, `http.server_header`, `http.title`,
//! `ssh.server_version`) always win over the profile. A `profile` name that is not in the catalogue is a custom
//! persona: it is recorded in events as configured and uses the default profile's text unless the settings above are
//! given.
//!
//! Profile names, hostnames, banners, titles and server headers pass the same persona checks as configured text
//! (issue #19): see the tests below.

/// Placeholder in [`TelnetProfile::login_prompt`] replaced by the effective hostname.
pub const HOSTNAME: &str = "{hostname}";

/// What a Telnet decoy presents.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TelnetProfile {
    pub name: &'static str,
    pub hostname: &'static str,
    /// Sent before the first prompt; `\n` is sent as CR LF. Empty for none.
    pub banner: &'static str,
    /// The username prompt; [`HOSTNAME`] is replaced by the effective hostname.
    pub login_prompt: &'static str,
    pub password_prompt: &'static str,
    /// Sent (on its own line) after every login attempt. Every attempt fails.
    pub failure: &'static str,
}

/// What an HTTP decoy presents.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HttpProfile {
    pub name: &'static str,
    /// `Server` response header.
    pub server_header: &'static str,
    /// Login page title and Basic-auth realm.
    pub title: &'static str,
}

/// What an SSH decoy presents (#22 phase 1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SshProfile {
    pub name: &'static str,
    /// The server identification string, without CR LF (RFC 4253 section 4.2).
    pub server_version: &'static str,
}

/// Default Telnet profile.
pub const DEFAULT_TELNET: &str = "generic-router";
/// Default HTTP profile.
pub const DEFAULT_HTTP: &str = "generic-router-admin";
/// Default SSH profile.
pub const DEFAULT_SSH: &str = "generic-linux-server";

/// The Telnet catalogue. The first entry is the default.
pub const TELNET: &[TelnetProfile] = &[
    TelnetProfile {
        name: DEFAULT_TELNET,
        hostname: "router",
        banner: "",
        login_prompt: "{hostname} login: ",
        password_prompt: "Password: ",
        failure: "Login incorrect",
    },
    TelnetProfile {
        name: "generic-switch",
        hostname: "switch",
        banner: "Network switch management console\nUnauthorized access is prohibited.",
        login_prompt: "Username: ",
        password_prompt: "Password: ",
        failure: "Authentication failed",
    },
    TelnetProfile {
        name: "generic-camera",
        hostname: "ipcam",
        banner: "",
        login_prompt: "{hostname} login: ",
        password_prompt: "Password: ",
        failure: "Login incorrect",
    },
    TelnetProfile {
        name: "generic-linux-server",
        hostname: "server01",
        banner: "Authorized access only. Activity may be monitored.",
        login_prompt: "{hostname} login: ",
        password_prompt: "Password: ",
        failure: "Login incorrect",
    },
];

/// The HTTP catalogue. The first entry is the default.
pub const HTTP: &[HttpProfile] = &[
    HttpProfile {
        name: DEFAULT_HTTP,
        server_header: "httpd",
        title: "Router Login",
    },
    HttpProfile {
        name: "generic-camera-web",
        server_header: "WebServer",
        title: "Network Camera",
    },
    HttpProfile {
        name: "generic-nas-web",
        server_header: "HTTP Server",
        title: "Storage Manager",
    },
    HttpProfile {
        name: "generic-printer-web",
        server_header: "Embedded Web Server",
        title: "Printer Status",
    },
];

/// The SSH catalogue. The first entry is the default.
pub const SSH: &[SshProfile] = &[
    SshProfile {
        name: DEFAULT_SSH,
        server_version: "SSH-2.0-sshd",
    },
    SshProfile {
        name: "generic-router",
        server_version: "SSH-2.0-sshd_embedded",
    },
    SshProfile {
        name: "generic-camera",
        server_version: "SSH-2.0-ipcam_sshd",
    },
];

/// The SSH profile for `name`, or `None` for a custom persona.
pub fn ssh(name: &str) -> Option<&'static SshProfile> {
    SSH.iter().find(|p| p.name == name)
}

/// The profile for `name`, falling back to the default for a custom persona.
pub fn ssh_or_default(name: &str) -> &'static SshProfile {
    ssh(name).unwrap_or(&SSH[0])
}

/// The Telnet profile for `name`, or `None` for a custom persona.
pub fn telnet(name: &str) -> Option<&'static TelnetProfile> {
    TELNET.iter().find(|p| p.name == name)
}

/// The HTTP profile for `name`, or `None` for a custom persona.
pub fn http(name: &str) -> Option<&'static HttpProfile> {
    HTTP.iter().find(|p| p.name == name)
}

/// The profile for `name`, falling back to the default for a custom persona.
pub fn telnet_or_default(name: &str) -> &'static TelnetProfile {
    telnet(name).unwrap_or(&TELNET[0])
}

/// The profile for `name`, falling back to the default for a custom persona.
pub fn http_or_default(name: &str) -> &'static HttpProfile {
    http(name).unwrap_or(&HTTP[0])
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::persona::credential_like;
    use std::collections::HashSet;

    /// Words that would tie a profile to a vendor or product. Profiles are generic (#23).
    const VENDORISH: &[&str] = &[
        "cisco",
        "juniper",
        "mikrotik",
        "routeros",
        "huawei",
        "zyxel",
        "netgear",
        "tp-link",
        "tplink",
        "d-link",
        "dlink",
        "linksys",
        "asus",
        "ubiquiti",
        "hikvision",
        "dahua",
        "axis",
        "synology",
        "qnap",
        "hp",
        "hewlett",
        "brother",
        "canon",
        "epson",
        "xerox",
        "ubuntu",
        "debian",
        "centos",
        "red hat",
        "busybox",
        "apache",
        "nginx",
        "lighttpd",
        "goahead",
        "boa",
        "iis",
        "microsoft",
        "openssh",
        "dropbear",
        "ios",
        "junos",
    ];

    fn words(text: &str) -> Vec<String> {
        text.to_ascii_lowercase()
            .split(|c: char| !c.is_ascii_alphanumeric() && c != '-')
            .filter(|w| !w.is_empty())
            .map(str::to_owned)
            .collect()
    }

    fn assert_generic(text: &str, persona_text: bool) {
        let lower = text.to_ascii_lowercase();
        let ws = words(text);
        for v in VENDORISH {
            let hit = if v.contains(' ') {
                lower.contains(v)
            } else {
                ws.iter().any(|w| w == v)
            };
            assert!(!hit, "profile text names {v:?}");
        }
        if persona_text {
            assert_eq!(
                credential_like(text),
                None,
                "profile text carries a credential"
            );
        }
    }

    #[test]
    fn at_least_three_profiles_per_decoy_with_unique_names() {
        assert!(TELNET.len() >= 3 && HTTP.len() >= 3);
        let t: HashSet<_> = TELNET.iter().map(|p| p.name).collect();
        let h: HashSet<_> = HTTP.iter().map(|p| p.name).collect();
        assert_eq!(t.len(), TELNET.len());
        assert_eq!(h.len(), HTTP.len());
        assert_eq!(TELNET[0].name, DEFAULT_TELNET);
        assert_eq!(HTTP[0].name, DEFAULT_HTTP);
        let s: HashSet<_> = SSH.iter().map(|p| p.name).collect();
        assert!(SSH.len() >= 3);
        assert_eq!(s.len(), SSH.len());
        assert_eq!(SSH[0].name, DEFAULT_SSH);
    }

    #[test]
    fn profiles_are_generic_and_never_carry_credentials() {
        for p in TELNET {
            for text in [p.name, p.hostname, p.banner] {
                assert_generic(text, true);
            }
            // The fixed prompts name the password by design; they are checked for vendor names only.
            for text in [p.login_prompt, p.password_prompt, p.failure] {
                assert_generic(text, false);
            }
        }
        for p in HTTP {
            for text in [p.name, p.server_header, p.title] {
                assert_generic(text, true);
            }
        }
        for p in SSH {
            for text in [p.name, p.server_version] {
                assert_generic(text, true);
            }
        }
    }

    #[test]
    fn profiles_pass_the_configuration_rules() {
        use crate::config::{HttpConfig, TelnetConfig};
        for p in TELNET {
            let cfg = TelnetConfig {
                profile: p.name.into(),
                ..TelnetConfig::default()
            };
            cfg.validate().unwrap();
            assert_eq!(cfg.persona().hostname, p.hostname);
            assert!(p.login_prompt.ends_with(": ") && p.password_prompt.ends_with(": "));
            assert!(!p.failure.is_empty() && p.failure.bytes().all(|b| (b' '..=b'~').contains(&b)));
        }
        for p in HTTP {
            let cfg = HttpConfig {
                profile: p.name.into(),
                ..HttpConfig::default()
            };
            cfg.validate().unwrap();
            assert_eq!(cfg.server_header(), p.server_header);
            assert_eq!(cfg.title(), p.title);
        }
        for p in SSH {
            let cfg = crate::config::SshConfig {
                profile: p.name.into(),
                ..crate::config::SshConfig::default()
            };
            cfg.validate().unwrap();
            assert_eq!(cfg.server_version(), p.server_version);
        }
    }

    #[test]
    fn unknown_names_fall_back_to_the_default() {
        assert_eq!(telnet("lab-persona"), None);
        assert_eq!(telnet_or_default("lab-persona").name, DEFAULT_TELNET);
        assert_eq!(http_or_default("lab-persona").name, DEFAULT_HTTP);
        assert_eq!(ssh_or_default("lab-persona").name, DEFAULT_SSH);
    }
}
