//! Mutual TLS client configuration (rustls with the `ring` provider; no OpenSSL).
//!
//! Matches the SIEM agent's TLS settings (`client/src/client.cpp`): TLS 1.2 or 1.3, ECDHE with AES-GCM or
//! ChaCha20-Poly1305 only (rustls offers nothing weaker), the server certificate verified against the configured CA,
//! a client certificate presented for mutual authentication, and an optional SHA-256 certificate pin. Unlike the C++
//! agent, the server certificate's name is also checked (`siem.server_name`, default `siem.host`). With
//! `siem.crl_file`, the chain is also checked for revocation, fail-closed (#63; docs/adr/0004-shipper-revocation.md).

use std::sync::Arc;

use anyhow::{Context, Result, bail};
use rustls::client::WebPkiServerVerifier;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, CertificateRevocationListDer, PrivateKeyDer};
use rustls::{ClientConfig, RootCertStore};
use sha2::{Digest, Sha256};

use crate::config::SiemConfig;

/// The crypto provider used for every TLS session (explicit, so no process-wide default is needed).
///
/// rustls 0.23.48 marks the *ring* provider deprecated because it has no post-quantum key exchange. It is still
/// supported and is the provider this crate is built and reviewed with; moving to a provider with hybrid
/// post-quantum key exchange would add a dependency and needs the SIEM side to offer such a group, so it is a
/// separate decision.
#[allow(deprecated)]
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
    check_key_permissions(&siem.client_key_file)?;
    let key = PrivateKeyDer::from_pem_file(&siem.client_key_file)
        .with_context(|| format!("reading client key {}", siem.client_key_file.display()))?;
    let builder = ClientConfig::builder_with_provider(provider())
        .with_protocol_versions(&[&rustls::version::TLS13, &rustls::version::TLS12])
        .context("TLS protocol versions")?;
    let builder = match &siem.crl_file {
        None => builder.with_root_certificates(roots),
        Some(path) => {
            let crls = load_crls(path)?;
            // Fail closed: unknown revocation status (no CRL from a chain certificate's issuer) and expired CRLs
            // are errors, as in the SIEM's own CRL checking.
            let verifier = WebPkiServerVerifier::builder_with_provider(Arc::new(roots), provider())
                .with_crls(crls)
                .enforce_revocation_expiration()
                .build()
                .with_context(|| format!("using the CRLs in {}", path.display()))?;
            builder.with_webpki_verifier(verifier)
        }
    };
    let config = builder
        .with_client_auth_cert(chain, key)
        .context("client certificate and key do not match")?;
    Ok(Arc::new(config))
}

/// Refuse a client key that other users can read or change. On Unix that is any group or other permission bit, as for
/// the sensor's capture key. On Windows the check is on the file's access control list (docs/DEPLOYMENT.md).
#[cfg(unix)]
fn check_key_permissions(path: &std::path::Path) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    let meta = std::fs::metadata(path)
        .with_context(|| format!("reading client key {}", path.display()))?;
    let mode = meta.permissions().mode() & 0o777;
    if mode & 0o077 != 0 {
        bail!(
            "siem.client_key_file {} has permissions {mode:04o}, so other users can read or change it; it must be \
             accessible by its owner only: run `chmod 600 {}`",
            path.display(),
            path.display()
        );
    }
    Ok(())
}

#[cfg(not(unix))]
fn check_key_permissions(path: &std::path::Path) -> Result<()> {
    // Windows: the access control list must grant nobody but the running account, SYSTEM and Administrators (a no-op
    // on other platforms).
    chimera_event::fs_perm::check_private_file(path).map_err(|e| {
        anyhow::anyhow!(
            "siem.client_key_file {} can be read or changed by other accounts: {e}",
            path.display()
        )
    })
}

/// Read every CRL in a PEM file (`-----BEGIN X509 CRL-----`); an empty or unreadable file is an error.
pub fn load_crls(path: &std::path::Path) -> Result<Vec<CertificateRevocationListDer<'static>>> {
    let crls: Vec<CertificateRevocationListDer<'static>> =
        CertificateRevocationListDer::pem_file_iter(path)
            .with_context(|| format!("reading CRL file {}", path.display()))?
            .collect::<Result<_, _>>()
            .with_context(|| format!("parsing CRL file {}", path.display()))?;
    if crls.is_empty() {
        bail!("no CRLs in {}", path.display());
    }
    Ok(crls)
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
