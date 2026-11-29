//! The delivery seam and its SecureSeaHorse implementation.
//!
//! [`Connector`] and [`Session`] are the boundary between the shipping loop (spool, cursor, batching, backoff) and
//! the wire. [`SiemConnector`] speaks the SIEM agent protocol v2 over mutual TLS; tests substitute their own
//! implementations, and a future collector transport (DESIGN §3) would be another implementation.
//!
//! The SIEM has no application-level acknowledgement for `MSG_DECEPTION` (as for `MSG_LOG_BATCH`). A batch counts
//! as delivered only when:
//!
//! 1. the 0x0D frame has been written and flushed to the TLS stream, and
//! 2. a heartbeat ping sent *behind it on the same connection* has come back as a pong carrying the same payload and
//!    a valid HMAC under the session key.
//!
//! The SIEM reads each connection strictly in order and answers a ping only after it has read and dispatched every
//! frame before it (`handle_client_ssl` in `server/src/server.cpp`), so (2) shows the batch left the network and was
//! read by the SIEM, not just buffered locally. A valid pong HMAC also shows both ends derived the same session key,
//! so the SIEM verified the batch's HMAC too; a server with HMAC disabled or failed key derivation signs its pong
//! with an all-zero key and is rejected here. Only after (1) and (2) does the shipper advance its cursor.

use std::future::Future;
use std::time::Duration;

use anyhow::{Context, Result, bail};
use rustls::pki_types::ServerName;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::time::timeout;
use tokio_rustls::TlsConnector;
use tokio_rustls::client::TlsStream;

use crate::config::Config;
use crate::frame::{
    self, EKM_LABEL, HEADER_LEN, HMAC_KEY_LEN, Heartbeat, MSG_DECEPTION, MSG_HEARTBEAT_PING,
    MSG_HEARTBEAT_PONG, SessionKey,
};

/// Opens sessions to the one configured endpoint.
pub trait Connector: Send + Sync {
    type Session: Session;
    fn connect(&self) -> impl Future<Output = Result<Self::Session>> + Send;
}

/// One connection. `deliver` returns `Ok` only once the batch is known to have reached the receiver; on `Err` the
/// shipper drops the session, reconnects and sends the same batch again.
pub trait Session: Send {
    fn deliver(&mut self, payload: &[u8]) -> impl Future<Output = Result<()>> + Send;
}

/// Connects to the SecureSeaHorse SIEM agent port.
pub struct SiemConnector {
    host: String,
    port: u16,
    server_name: ServerName<'static>,
    tls: TlsConnector,
    pin: Option<[u8; 32]>,
    /// With `siem.crl_file`, the TLS configuration is rebuilt on every connection so a refreshed CRL takes effect.
    reload: Option<crate::config::SiemConfig>,
    device_id: i32,
    connect_timeout: Duration,
    ack_timeout: Duration,
}

impl SiemConnector {
    /// A connector that reports `identity`'s `device_id` (see [`crate::identity::resolve`]).
    pub fn new(config: &Config, identity: &crate::identity::DeviceIdentity) -> Result<Self> {
        let siem = config.siem.as_ref().context("[siem] is not configured")?;
        let server_name = ServerName::try_from(siem.server_name().to_owned())
            .context("siem.server_name is not a valid DNS name or IP address")?;
        let pin = siem
            .cert_pin_sha256
            .as_deref()
            .map(crate::tls::parse_pin)
            .transpose()?;
        Ok(Self {
            host: siem.host.clone(),
            port: siem.port,
            server_name,
            tls: TlsConnector::from(crate::tls::client_config(siem)?),
            pin,
            reload: siem.crl_file.is_some().then(|| siem.clone()),
            device_id: identity.device_id,
            connect_timeout: config.ship.connect_timeout(),
            ack_timeout: config.ship.ack_timeout(),
        })
    }
}

impl Connector for SiemConnector {
    type Session = SiemSession;

    async fn connect(&self) -> Result<SiemSession> {
        let tcp = timeout(
            self.connect_timeout,
            TcpStream::connect((self.host.as_str(), self.port)),
        )
        .await
        .context("connecting to the SIEM timed out")?
        .with_context(|| format!("connecting to {}:{}", self.host, self.port))?;
        tcp.set_nodelay(true)?;
        let tls = match &self.reload {
            Some(siem) => TlsConnector::from(
                crate::tls::client_config(siem).context("reloading the TLS configuration (CRL)")?,
            ),
            None => self.tls.clone(),
        };
        let stream = timeout(
            self.connect_timeout,
            tls.connect(self.server_name.clone(), tcp),
        )
        .await
        .context("TLS handshake with the SIEM timed out")?
        .context("TLS handshake with the SIEM failed")?;
        let (_, conn) = stream.get_ref();
        if let Some(pin) = self.pin {
            let cert = conn
                .peer_certificates()
                .and_then(|c| c.first())
                .context("SIEM presented no certificate")?;
            if crate::tls::fingerprint(cert) != pin {
                bail!("SIEM certificate does not match siem.cert_pin_sha256");
            }
        }
        // RFC 5705 exporter, label with its NUL terminator, no context: `derive_hmac_key` in crypto_utils.h.
        let key = conn
            .export_keying_material([0u8; HMAC_KEY_LEN], EKM_LABEL, None)
            .context("deriving the session HMAC key (TLS exporter)")?;
        Ok(SiemSession {
            stream,
            key: SessionKey::new(key),
            device_id: self.device_id,
            ping_seq: 0,
            ack_timeout: self.ack_timeout,
        })
    }
}

/// An HMAC-verified protocol v2 session.
pub struct SiemSession {
    stream: TlsStream<TcpStream>,
    key: SessionKey,
    device_id: i32,
    ping_seq: u32,
    ack_timeout: Duration,
}

impl SiemSession {
    async fn wait_pong(&mut self, expected: &[u8]) -> Result<()> {
        loop {
            let mut head = [0u8; HEADER_LEN];
            self.stream
                .read_exact(&mut head)
                .await
                .context("SIEM closed the connection before confirming the batch")?;
            let header = frame::decode_header(&head)?;
            let mut payload = vec![0u8; header.payload_len as usize];
            self.stream.read_exact(&mut payload).await?;
            if header.msg_type != MSG_HEARTBEAT_PONG {
                continue; // nothing else is expected; skip it, as the SIEM agent does
            }
            if !frame::verify(&self.key, &header, &payload) {
                bail!(
                    "heartbeat pong failed HMAC verification: the SIEM session is not HMAC-verified"
                );
            }
            if payload == expected {
                return Ok(());
            }
        }
    }
}

impl Session for SiemSession {
    async fn deliver(&mut self, payload: &[u8]) -> Result<()> {
        let seq = self.ping_seq;
        self.ping_seq = self.ping_seq.wrapping_add(1);
        let ping = Heartbeat {
            timestamp_ms: chimera_event::timestamp::unix_millis_now(),
            device_id: self.device_id,
            seq,
        }
        .to_bytes();
        let mut out = frame::encode(&self.key, MSG_DECEPTION, payload)?;
        out.extend_from_slice(&frame::encode(&self.key, MSG_HEARTBEAT_PING, &ping)?);
        let ack_timeout = self.ack_timeout;
        timeout(ack_timeout, async {
            self.stream.write_all(&out).await.context("writing batch")?;
            self.stream.flush().await.context("flushing batch")?;
            self.wait_pong(&ping).await
        })
        .await
        .context("timed out waiting for the SIEM to confirm the batch")?
    }
}
