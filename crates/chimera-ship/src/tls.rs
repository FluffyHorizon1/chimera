//! Mutual TLS client configuration (rustls with the `ring` provider; no OpenSSL).
//!
//! Matches the SIEM agent's TLS settings (`client/src/client.cpp`): TLS 1.2 or 1.3, ECDHE with AES-GCM or
//! ChaCha20-Poly1305 only (rustls offers nothing weaker), the server certificate verified against the configured CA,
//! a client certificate presented for mutual authentication, and an optional SHA-256 certificate pin. Unlike the C++
//! agent, the server certificate's name is also checked (`siem.server_name`, default `siem.host`).

use std::sync::Arc;

use anyhow::{Context, Result, bail};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::{ClientConfig, RootCertStore};
use sha2::{Digest, Sha256};

use crate::config::SiemConfig;

/// The crypto provider used for every TLS session (explicit, so no process-wide default is needed).
pub fn provider() -> Arc<rustls::crypto::CryptoProvider> {
    Arc::new(rustls::crypto::ring::default_provider())
}

/// Build the client configuration from the PEM files named in `[siem]`.
pub fn client_config(siem: &SiemConfig) -> Result<Arc<ClientConfig>> {
    let mut roots = RootCertStore::empty();
    let cas: Vec<CertificateDer<'static>> = CertificateDer::pem_file_iter(&siem.ca_file)
        .with_context(|| format!("reading CA file {}", siem.ca_file.display()))?
        .collect::<Result<_, _>>()
        .with_context(|| format!("parsing CA file {}", siem.ca_file.display()))?;
    if cas.is_empty() {
        bail!("no certificates in CA file {}", siem.ca_file.display());
    }
    for ca in cas {
        roots.add(ca).context("adding CA certificate")?;
    }
    let chain: Vec<CertificateDer<'static>> = CertificateDer::pem_file_iter(&siem.client_cert_file)
        .with_context(|| {
            format!(
                "reading client certificate {}",
                siem.client_cert_file.display()
            )
        })?
        .collect::<Result<_, _>>()
        .with_context(|| {
            format!(
                "parsing client certificate {}",
                siem.client_cert_file.display()
            )
        })?;
    if chain.is_empty() {
        bail!("no certificates in {}", siem.client_cert_file.display());
    }
    let key = PrivateKeyDer::from_pem_file(&siem.client_key_file)
        .with_context(|| format!("reading client key {}", siem.client_key_file.display()))?;
    let config = ClientConfig::builder_with_provider(provider())
        .with_protocol_versions(&[&rustls::version::TLS13, &rustls::version::TLS12])
        .context("TLS protocol versions")?
        .with_root_certificates(roots)
        .with_client_auth_cert(chain, key)
        .context("client certificate and key do not match")?;
    Ok(Arc::new(config))
}

/// Parse a SHA-256 pin written as 64 hex digits, optionally separated by colons (the SIEM agent's format).
pub fn parse_pin(pin: &str) -> Result<[u8; 32]> {
    let hex: String = pin.chars().filter(|c| *c != ':').collect();
    if hex.len() != 64 || !hex.chars().all(|c| c.is_ascii_hexdigit()) {
        bail!("siem.cert_pin_sha256 must be 32 bytes of hex (colons optional)");
    }
    let mut out = [0u8; 32];
    for (i, byte) in out.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).context("pin hex")?;
    }
    Ok(out)
}

/// SHA-256 of a DER certificate.
pub fn fingerprint(cert: &CertificateDer<'_>) -> [u8; 32] {
    Sha256::digest(cert.as_ref()).into()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pins_parse_with_or_without_colons() {
        let plain = "ab".repeat(32);
        let colons = vec!["AB"; 32].join(":");
        assert_eq!(parse_pin(&plain).unwrap(), [0xAB; 32]);
        assert_eq!(parse_pin(&colons).unwrap(), [0xAB; 32]);
        assert!(parse_pin("abcd").is_err());
        assert!(parse_pin(&"zz".repeat(32)).is_err());
    }
}
