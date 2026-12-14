//! Test-only helpers: an in-process mock of the SecureSeaHorse agent port and throwaway PKI.
//!
//! The mock follows `handle_client_ssl` in the SIEM's `server/src/server.cpp`: mutual TLS with a required client
//! certificate, a session HMAC key from the TLS exporter (label `SEAHORSE_SIEM_HMAC_V1` plus NUL, no context),
//! frames read strictly in order, payloads over 1 MiB drop the connection, a payload whose HMAC fails is dropped
//! and the stream continues, heartbeat pings are answered with the payload echoed in a signed pong. On top of that
//! it parses `MSG_DECEPTION` batches and checks the SIEM's limits (64 KiB per record, 256 KiB and 32 records per
//! batch). All certificates and keys are generated at test time and exist only in a temporary directory.
#![allow(dead_code, clippy::unwrap_used)]

mod fixtures;

use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use chimera_ship::batch;
use chimera_ship::config::{Config, ShipConfig, SiemConfig};
use chimera_ship::frame::{
    self, HEADER_LEN, MSG_DECEPTION, MSG_HEARTBEAT_PING, MSG_HEARTBEAT_PONG, SessionKey,
};
use rcgen::{
    BasicConstraints, CertificateParams, CertificateRevocationListParams, CertifiedIssuer, DnType,
    ExtendedKeyUsagePurpose, IsCa, KeyIdMethod, KeyPair, KeyUsagePurpose, RevocationReason,
    RevokedCertParams, SerialNumber,
};
use rustls::RootCertStore;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::server::WebPkiClientVerifier;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;

pub const SERVER_NAME: &str = "siem.test";
/// The `sensor_id` of the published examples and test vectors; the mock sensor's identity.
pub const TEST_SENSOR_ID: &str = "3f6c2a1e-8b4d-4e7a-9c15-2d8e6f0a7b93";
/// Another sensor's identity, for records that must not be shipped.
pub const OTHER_SENSOR_ID: &str = "0b0e5c43-6a8d-4f1e-8a3b-5c7d9e1f2a4b";

/// The SIEM device_id derived from [`TEST_SENSOR_ID`].
pub fn device_id() -> i32 {
    chimera_event::identity::siem_device_id(&TEST_SENSOR_ID.parse().unwrap())
}

/// Write `content` as the sensor identity file in `dir` (what `chimera-sensor` persists).
pub fn write_sensor_id(dir: &std::path::Path, content: &str) {
    std::fs::create_dir_all(dir).unwrap();
    std::fs::write(chimera_event::identity::sensor_id_path(dir), content).unwrap();
}

/// Write a private key file readable by its owner only, as the shipper requires.
pub fn write_key(path: &std::path::Path, key: impl AsRef<[u8]>) {
    std::fs::write(path, key).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).unwrap();
    }
    #[cfg(windows)]
    chimera_event::fs_perm::restrict_file(path).unwrap();
}

/// A throwaway CA with one server and one client certificate, written as PEM files. TEST-ONLY material.
pub struct Pki {
    pub dir: tempfile::TempDir,
    pub ca_file: PathBuf,
    pub server_cert_pem: String,
    pub server_key_pem: String,
    pub client_cert_file: PathBuf,
    pub client_key_file: PathBuf,
    /// A sensor state directory holding [`TEST_SENSOR_ID`].
    pub sensor_state_dir: PathBuf,
    /// The CA, kept to sign CRLs (#63).
    pub ca: CertifiedIssuer<'static, KeyPair>,
}

/// Serial number of the mock SIEM's server certificate.
pub const SERVER_SERIAL: u64 = 0x5e_a4_05_e1;

fn ca() -> CertifiedIssuer<'static, KeyPair> {
    let mut params = CertificateParams::new(Vec::<String>::new()).unwrap();
    params
        .distinguished_name
        .push(DnType::CommonName, "chimera test-only CA");
    params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    CertifiedIssuer::self_signed(params, KeyPair::generate().unwrap()).unwrap()
}

fn leaf(
    ca: &CertifiedIssuer<'static, KeyPair>,
    names: Vec<String>,
    cn: &str,
    eku: ExtendedKeyUsagePurpose,
) -> (String, String) {
    leaf_with_serial(ca, names, cn, eku, None)
}

fn leaf_with_serial(
    ca: &CertifiedIssuer<'static, KeyPair>,
    names: Vec<String>,
    cn: &str,
    eku: ExtendedKeyUsagePurpose,
    serial: Option<u64>,
) -> (String, String) {
    let mut params = CertificateParams::new(names).unwrap();
    params.serial_number = serial.map(SerialNumber::from);
    params.distinguished_name.push(DnType::CommonName, cn);
    params.extended_key_usages = vec![eku];
    let key = KeyPair::generate().unwrap();
    let cert = params.signed_by(&key, ca).unwrap();
    (cert.pem(), key.serialize_pem())
}

impl Pki {
    pub fn generate() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let ca = ca();
        let (server_cert_pem, server_key_pem) = leaf_with_serial(
            &ca,
            vec![SERVER_NAME.into()],
            "test-only SIEM server",
            ExtendedKeyUsagePurpose::ServerAuth,
            Some(SERVER_SERIAL),
        );
        let (client_pem, client_key) = leaf(
            &ca,
            vec![],
            "test-only chimera-ship",
            ExtendedKeyUsagePurpose::ClientAuth,
        );
        let ca_file = dir.path().join("test-only-ca.pem");
        let client_cert_file = dir.path().join("test-only-client.pem");
        let client_key_file = dir.path().join("test-only-client.key");
        std::fs::write(&ca_file, ca.pem()).unwrap();
        std::fs::write(&client_cert_file, client_pem).unwrap();
        write_key(&client_key_file, client_key);
        let sensor_state_dir = dir.path().join("sensor-state");
        write_sensor_id(&sensor_state_dir, &format!("{TEST_SENSOR_ID}\n"));
        Self {
            dir,
            ca_file,
            server_cert_pem,
            server_key_pem,
            client_cert_file,
            client_key_file,
            sensor_state_dir,
            ca,
        }
    }

    /// Write a CRL signed by this CA (or, with `foreign`, by an unrelated CA) to `name`, revoking the server
    /// certificate when `revoke_server`, valid from `this_update_days` to `next_update_days` relative to now.
    pub fn write_crl(
        &self,
        name: &str,
        revoke_server: bool,
        this_update_days: i64,
        next_update_days: i64,
        foreign: bool,
    ) -> PathBuf {
        let now = time::OffsetDateTime::now_utc();
        let params = CertificateRevocationListParams {
            this_update: now + time::Duration::days(this_update_days),
            next_update: now + time::Duration::days(next_update_days),
            crl_number: SerialNumber::from(1u64),
            issuing_distribution_point: None,
            revoked_certs: if revoke_server {
                vec![RevokedCertParams {
                    serial_number: SerialNumber::from(SERVER_SERIAL),
                    revocation_time: now - time::Duration::hours(1),
                    reason_code: Some(RevocationReason::KeyCompromise),
                    invalidity_date: None,
                }]
            } else {
                Vec::new()
            },
            key_identifier_method: KeyIdMethod::Sha256,
        };
        let crl = if foreign {
            params.signed_by(&ca()).unwrap()
        } else {
            params.signed_by(&self.ca).unwrap()
        };
        let path = self.dir.path().join(name);
        std::fs::write(&path, crl.pem().unwrap()).unwrap();
        path
    }

    /// A client certificate from an unrelated CA, for refusal tests. Returns (cert file, key file).
    pub fn foreign_client(&self) -> (PathBuf, PathBuf) {
        let other = ca();
        let (pem, key) = leaf(
            &other,
            vec![],
            "test-only stranger",
            ExtendedKeyUsagePurpose::ClientAuth,
        );
        let c = self.dir.path().join("test-only-foreign.pem");
        let k = self.dir.path().join("test-only-foreign.key");
        std::fs::write(&c, pem).unwrap();
        write_key(&k, key);
        (c, k)
    }
}

#[derive(Default)]
pub struct Behaviour {
    /// Accept TCP and close it at once, this many times.
    pub reject_connections: usize,
    /// After reading a batch, close the connection without answering the following ping, this many times.
    pub drop_after_batch: usize,
    /// Sign pongs with an all-zero key, as a SIEM with HMAC disabled or failed key derivation does.
    pub zero_key: bool,
    /// After reading a batch, keep the connection open but never answer the following ping (a SIEM that read the
    /// batch and then stalled), this many times.
    pub silent_after_batch: usize,
    /// Event ids the mock SIEM "rejects": a record containing one of them is skipped on its own (listed in
    /// `MockState::rejected`, not in `accepted`) and the batch is still confirmed, as the SIEM does for a bad
    /// record inside a valid batch (the protocol has no per-record answer).
    pub skip_ids: Vec<String>,
    /// Answer the next pings with a signed frame of an unexpected type (an error-like reply) instead of a pong.
    pub error_frame_instead_of_pong: usize,
    /// Answer the next pings with a correctly signed pong whose payload is not the ping's.
    pub wrong_pong_payload: usize,
}

#[derive(Debug, Clone)]
pub struct ReceivedBatch {
    pub device_id: i32,
    pub batch_seq: u64,
    pub records: Vec<String>,
    pub payload_len: usize,
    /// When the mock read this batch, so a test can check the gap before the next attempt.
    pub received_at: Instant,
}

#[derive(Default)]
pub struct MockState {
    pub behaviour: Mutex<Behaviour>,
    pub batches: Mutex<Vec<ReceivedBatch>>,
    /// Records the mock SIEM kept / skipped under `Behaviour::skip_ids` (a resent record is listed again).
    pub accepted: Mutex<Vec<String>>,
    pub rejected: Mutex<Vec<String>>,
    /// Source addresses of every TCP connection the mock accepted.
    pub peers: Mutex<Vec<std::net::IpAddr>>,
    pub tcp_accepts: AtomicUsize,
    pub tls_sessions: AtomicUsize,
    pub hmac_failures: AtomicUsize,
    pub limit_violations: AtomicUsize,
}

impl MockState {
    pub fn records(&self) -> Vec<String> {
        self.batches
            .lock()
            .unwrap()
            .iter()
            .flat_map(|b| b.records.clone())
            .collect()
    }
}

pub struct MockSiem {
    pub port: u16,
    pub state: Arc<MockState>,
}

impl MockSiem {
    pub async fn start(pki: &Pki) -> Self {
        // The same provider as the shipper (see `chimera_ship::tls::provider`).
        let provider = chimera_ship::tls::provider();
        let mut roots = RootCertStore::empty();
        for c in CertificateDer::pem_file_iter(&pki.ca_file).unwrap() {
            roots.add(c.unwrap()).unwrap();
        }
        let verifier =
            WebPkiClientVerifier::builder_with_provider(Arc::new(roots), provider.clone())
                .build()
                .unwrap();
        let chain = vec![CertificateDer::from_pem_slice(pki.server_cert_pem.as_bytes()).unwrap()];
        let key = PrivateKeyDer::from_pem_slice(pki.server_key_pem.as_bytes()).unwrap();
        let config = rustls::ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_client_cert_verifier(verifier)
            .with_single_cert(chain, key)
            .unwrap();
        let acceptor = TlsAcceptor::from(Arc::new(config));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let state = Arc::new(MockState::default());
        let st = state.clone();
        tokio::spawn(async move {
            loop {
                let Ok((tcp, peer)) = listener.accept().await else {
                    return;
                };
                st.peers.lock().unwrap().push(peer.ip());
                st.tcp_accepts.fetch_add(1, Ordering::SeqCst);
                {
                    let mut b = st.behaviour.lock().unwrap();
                    if b.reject_connections > 0 {
                        b.reject_connections -= 1;
                        drop(tcp);
                        continue;
                    }
                }
                let acceptor = acceptor.clone();
                let st = st.clone();
                tokio::spawn(async move {
                    let _ = serve(acceptor, tcp, st).await;
                });
            }
        });
        Self { port, state }
    }

    pub fn config(&self, pki: &Pki, spool_dir: PathBuf, state_dir: PathBuf) -> Config {
        Config {
            metrics: Default::default(),
            sandbox: Default::default(),
            ship: ShipConfig {
                enabled: true,
                spool_dir,
                state_dir,
                sensor_state_dir: pki.sensor_state_dir.clone(),
                poll_interval_ms: 20,
                connect_timeout_secs: 5,
                ack_timeout_secs: 5,
                backoff_initial_ms: 10,
                backoff_max_ms: 50,
                ..ShipConfig::default()
            },
            siem: Some(SiemConfig {
                host: "127.0.0.1".into(),
                port: self.port,
                server_name: Some(SERVER_NAME.into()),
                ca_file: pki.ca_file.clone(),
                client_cert_file: pki.client_cert_file.clone(),
                client_key_file: pki.client_key_file.clone(),
                cert_pin_sha256: None,
                crl_file: None,
            }),
        }
    }
}

async fn serve(
    acceptor: TlsAcceptor,
    tcp: tokio::net::TcpStream,
    st: Arc<MockState>,
) -> std::io::Result<()> {
    let mut tls = acceptor.accept(tcp).await?;
    st.tls_sessions.fetch_add(1, Ordering::SeqCst);
    let derived = tls
        .get_ref()
        .1
        .export_keying_material([0u8; 32], frame::EKM_LABEL, None)
        .map_err(std::io::Error::other)?;
    let verify_key = SessionKey::new(derived);
    let pong_key = if st.behaviour.lock().unwrap().zero_key {
        SessionKey::new(fixtures::ZERO_SESSION_KEY)
    } else {
        SessionKey::new(derived)
    };
    let mut drop_next_ping = false;
    let mut silent_next_ping = false;
    loop {
        let mut head = [0u8; HEADER_LEN];
        tls.read_exact(&mut head).await?;
        let Ok(header) = frame::decode_header(&head) else {
            return Ok(()); // bad magic / version / oversize: the SIEM drops the client
        };
        let mut payload = vec![0u8; header.payload_len as usize];
        tls.read_exact(&mut payload).await?;
        let zero = st.behaviour.lock().unwrap().zero_key;
        if !payload.is_empty() && !zero && !frame::verify(&verify_key, &header, &payload) {
            st.hmac_failures.fetch_add(1, Ordering::SeqCst);
            continue;
        }
        match header.msg_type {
            MSG_DECEPTION => {
                match batch::decode(&payload) {
                    Ok(b) => {
                        {
                            let skip = st.behaviour.lock().unwrap().skip_ids.clone();
                            for r in &b.records {
                                if skip.iter().any(|id| r.contains(id.as_str())) {
                                    st.rejected.lock().unwrap().push(r.clone());
                                } else {
                                    st.accepted.lock().unwrap().push(r.clone());
                                }
                            }
                        }
                        if b.records.len() > 32
                            || payload.len() > 256 * 1024
                            || b.records.iter().any(|r| r.len() > 64 * 1024)
                        {
                            st.limit_violations.fetch_add(1, Ordering::SeqCst);
                        }
                        st.batches.lock().unwrap().push(ReceivedBatch {
                            device_id: b.header.device_id,
                            batch_seq: b.header.batch_seq,
                            records: b.records,
                            payload_len: payload.len(),
                            received_at: Instant::now(),
                        });
                    }
                    Err(_) => {
                        st.limit_violations.fetch_add(1, Ordering::SeqCst);
                    }
                }
                let mut b = st.behaviour.lock().unwrap();
                if b.drop_after_batch > 0 {
                    b.drop_after_batch -= 1;
                    drop_next_ping = true;
                } else if b.silent_after_batch > 0 {
                    b.silent_after_batch -= 1;
                    silent_next_ping = true;
                }
            }
            MSG_HEARTBEAT_PING => {
                if drop_next_ping {
                    return Ok(()); // connection lost after the batch was read, before the pong
                }
                if silent_next_ping {
                    silent_next_ping = false;
                    continue; // read, but never confirmed: the shipper's ack timeout must fire
                }
                if payload.len() >= frame::HEARTBEAT_LEN {
                    let (msg_type, body) = {
                        let mut b = st.behaviour.lock().unwrap();
                        if b.error_frame_instead_of_pong > 0 {
                            b.error_frame_instead_of_pong -= 1;
                            (0x7E, payload.clone())
                        } else if b.wrong_pong_payload > 0 {
                            b.wrong_pong_payload -= 1;
                            let mut other = payload.clone();
                            other[0] ^= 0xFF;
                            (MSG_HEARTBEAT_PONG, other)
                        } else {
                            (MSG_HEARTBEAT_PONG, payload.clone())
                        }
                    };
                    let pong =
                        frame::encode(&pong_key, msg_type, &body).map_err(std::io::Error::other)?;
                    tls.write_all(&pong).await?;
                    tls.flush().await?;
                }
            }
            _ => {} // "Unknown v2 msg_type": skipped, stream stays in sync
        }
    }
}

/// A valid `chimera.event/1` record (from the published example) with a fresh `event_id`, as one compact line.
pub fn event_line(seq: u32) -> String {
    let mut v: serde_json::Value = serde_json::from_str(include_str!(
        "../../../../schemas/examples/auth.attempt.json"
    ))
    .unwrap();
    v["event_id"] = uuid::Uuid::now_v7().to_string().into();
    // The example is signed; changing event_id would leave a stale signature, so send it unsigned.
    v.as_object_mut().unwrap().remove("sig");
    v["seq"] = seq.into();
    serde_json::to_string(&v).unwrap()
}

/// [`event_line`] as written by another sensor.
pub fn foreign_event_line(seq: u32) -> String {
    let mut v: serde_json::Value = serde_json::from_str(&event_line(seq)).unwrap();
    v["sensor"]["sensor_id"] = OTHER_SENSOR_ID.into();
    serde_json::to_string(&v).unwrap()
}

pub fn append(spool: &std::path::Path, file: &str, lines: &[String]) {
    use std::io::Write;
    std::fs::create_dir_all(spool).unwrap();
    let mut f = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(spool.join(file))
        .unwrap();
    for l in lines {
        f.write_all(l.as_bytes()).unwrap();
        f.write_all(b"\n").unwrap();
    }
}

/// Poll `cond` until it holds or `secs` pass.
pub async fn wait_until(secs: u64, mut cond: impl FnMut() -> bool) -> bool {
    let deadline = Instant::now() + Duration::from_secs(secs);
    while Instant::now() < deadline {
        if cond() {
            return true;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    cond()
}
