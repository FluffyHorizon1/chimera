//! SecureSeaHorse agent protocol v2 framing, matched to the SIEM's C++ implementation (read-only reference:
//! FluffyHorizon1/SecureSeaHorseSIEM `client/src/crypto_utils.h` and `server/src/crypto_utils.h`, `PacketHeaderV2`
//! and `build_v2_header`; receive loop in `server/src/server.cpp` `handle_client_ssl`).
//!
//! A frame is a 44-byte header followed by `payload_len` payload bytes. All integers are big-endian (network order):
//!
//! | offset | size | field                                                              |
//! |-------:|-----:|--------------------------------------------------------------------|
//! | 0      | 4    | magic `0xDEADBEEF`                                                 |
//! | 4      | 2    | version, `2`                                                       |
//! | 6      | 1    | `msg_type`                                                         |
//! | 7      | 4    | `payload_len`                                                      |
//! | 11     | 32   | HMAC-SHA256 of the payload (of header bytes 0..11 if it is empty)  |
//! | 43     | 1    | reserved, `0`                                                      |
//!
//! The HMAC key is 32 bytes of TLS exported keying material (RFC 5705) with the label [`EKM_LABEL`] and no context.

use hmac::{Hmac, Mac};
use sha2::Sha256;
use zeroize::Zeroize;

pub use chimera_event::MSG_DECEPTION;

/// `PROTOCOL_MAGIC` (`server/src/server_protocol.h`).
pub const MAGIC: u32 = 0xDEAD_BEEF;
/// Protocol version carried by HMAC-signed frames.
pub const VERSION_V2: u16 = 2;
/// `sizeof(PacketHeaderV2)`.
pub const HEADER_LEN: usize = 44;
/// HMAC-SHA256 output length (`HMAC_DIGEST_LEN`).
pub const HMAC_LEN: usize = 32;
/// HMAC key length (`HMAC_KEY_LEN`).
pub const HMAC_KEY_LEN: usize = 32;
/// The server drops the connection when a v2 `payload_len` exceeds this (`plen > 1048576` in `handle_client_ssl`).
pub const MAX_FRAME_PAYLOAD: usize = 1_048_576;

/// `MSG_HEARTBEAT_PING`: client to server keep-alive. The server echoes the payload in a pong.
pub const MSG_HEARTBEAT_PING: u8 = 0x01;
/// `MSG_HEARTBEAT_PONG`: server to client, the ping payload echoed and signed with the session key.
pub const MSG_HEARTBEAT_PONG: u8 = 0x02;

/// RFC 5705 exporter label for the session HMAC key.
///
/// The SIEM passes `EKM_LABEL` with `EKM_LABEL_LEN = 22`, which is `strlen("SEAHORSE_SIEM_HMAC_V1") + 1`: the label
/// bytes on the wire include the terminating NUL. Using the 21-byte string would derive a different key.
pub const EKM_LABEL: &[u8] = b"SEAHORSE_SIEM_HMAC_V1\0";

/// Length of a heartbeat payload (`sizeof(HeartbeatPayload)`, packed: `int64 timestamp_ms`, `int32 device_id`,
/// `uint32 seq`, each big-endian).
pub const HEARTBEAT_LEN: usize = 16;

type HmacSha256 = Hmac<Sha256>;

/// A per-session HMAC key. Wiped on drop; never logged.
pub struct SessionKey([u8; HMAC_KEY_LEN]);

impl SessionKey {
    pub fn new(bytes: [u8; HMAC_KEY_LEN]) -> Self {
        Self(bytes)
    }

    fn mac(&self) -> HmacSha256 {
        // HMAC accepts keys of any length, so this cannot fail.
        <HmacSha256 as Mac>::new_from_slice(&self.0).unwrap_or_else(|_| unreachable!())
    }
}

impl Drop for SessionKey {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

impl std::fmt::Debug for SessionKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("SessionKey(..)")
    }
}

/// A decoded frame header.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Header {
    pub msg_type: u8,
    pub payload_len: u32,
    pub hmac: [u8; HMAC_LEN],
}

/// Why a frame could not be built or read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FrameError {
    BadMagic(u32),
    UnsupportedVersion(u16),
    PayloadTooLarge(usize),
}

impl std::fmt::Display for FrameError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::BadMagic(m) => write!(f, "bad frame magic {m:#010x}"),
            Self::UnsupportedVersion(v) => write!(f, "unsupported protocol version {v}"),
            Self::PayloadTooLarge(n) => {
                write!(f, "frame payload of {n} bytes exceeds {MAX_FRAME_PAYLOAD}")
            }
        }
    }
}

impl std::error::Error for FrameError {}

fn prefix(msg_type: u8, payload_len: u32) -> [u8; 11] {
    let mut p = [0u8; 11];
    p[0..4].copy_from_slice(&MAGIC.to_be_bytes());
    p[4..6].copy_from_slice(&VERSION_V2.to_be_bytes());
    p[6] = msg_type;
    p[7..11].copy_from_slice(&payload_len.to_be_bytes());
    p
}

/// The HMAC `build_v2_header` puts in a header: over the payload, or over the 11 header bytes before the HMAC when
/// the payload is empty.
pub fn sign(key: &SessionKey, msg_type: u8, payload: &[u8]) -> Result<[u8; HMAC_LEN], FrameError> {
    let len =
        u32::try_from(payload.len()).map_err(|_| FrameError::PayloadTooLarge(payload.len()))?;
    let mut mac = key.mac();
    if payload.is_empty() {
        mac.update(&prefix(msg_type, len));
    } else {
        mac.update(payload);
    }
    Ok(mac.finalize().into_bytes().into())
}

/// Constant-time check of a received frame's HMAC (same rule as [`sign`]).
pub fn verify(key: &SessionKey, header: &Header, payload: &[u8]) -> bool {
    let mut mac = key.mac();
    if payload.is_empty() {
        mac.update(&prefix(header.msg_type, header.payload_len));
    } else {
        mac.update(payload);
    }
    mac.verify_slice(&header.hmac).is_ok()
}

/// Build one signed v2 frame (header and payload).
pub fn encode(key: &SessionKey, msg_type: u8, payload: &[u8]) -> Result<Vec<u8>, FrameError> {
    if payload.len() > MAX_FRAME_PAYLOAD {
        return Err(FrameError::PayloadTooLarge(payload.len()));
    }
    let hmac = sign(key, msg_type, payload)?;
    let len =
        u32::try_from(payload.len()).map_err(|_| FrameError::PayloadTooLarge(payload.len()))?;
    let mut out = Vec::with_capacity(HEADER_LEN + payload.len());
    out.extend_from_slice(&prefix(msg_type, len));
    out.extend_from_slice(&hmac);
    out.push(0); // reserved
    out.extend_from_slice(payload);
    Ok(out)
}

/// Decode a v2 header. The reserved byte is ignored, as the SIEM does.
pub fn decode_header(bytes: &[u8; HEADER_LEN]) -> Result<Header, FrameError> {
    let magic = u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
    if magic != MAGIC {
        return Err(FrameError::BadMagic(magic));
    }
    let version = u16::from_be_bytes([bytes[4], bytes[5]]);
    if version != VERSION_V2 {
        return Err(FrameError::UnsupportedVersion(version));
    }
    let payload_len = u32::from_be_bytes([bytes[7], bytes[8], bytes[9], bytes[10]]);
    if payload_len as usize > MAX_FRAME_PAYLOAD {
        return Err(FrameError::PayloadTooLarge(payload_len as usize));
    }
    let mut hmac = [0u8; HMAC_LEN];
    hmac.copy_from_slice(&bytes[11..43]);
    Ok(Header {
        msg_type: bytes[6],
        payload_len,
        hmac,
    })
}

/// `HeartbeatPayload`, in the byte order the SIEM agent sends it (`send_heartbeat_ping` in `client/src/client.cpp`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Heartbeat {
    pub timestamp_ms: i64,
    pub device_id: i32,
    pub seq: u32,
}

impl Heartbeat {
    pub fn to_bytes(self) -> [u8; HEARTBEAT_LEN] {
        let mut b = [0u8; HEARTBEAT_LEN];
        b[0..8].copy_from_slice(&self.timestamp_ms.to_be_bytes());
        b[8..12].copy_from_slice(&self.device_id.to_be_bytes());
        b[12..16].copy_from_slice(&self.seq.to_be_bytes());
        b
    }

    pub fn from_bytes(b: &[u8]) -> Option<Self> {
        if b.len() < HEARTBEAT_LEN {
            return None;
        }
        Some(Self {
            timestamp_ms: i64::from_be_bytes(b[0..8].try_into().ok()?),
            device_id: i32::from_be_bytes(b[8..12].try_into().ok()?),
            seq: u32::from_be_bytes(b[12..16].try_into().ok()?),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key() -> SessionKey {
        SessionKey::new([7u8; HMAC_KEY_LEN])
    }

    fn hex(b: &[u8]) -> String {
        b.iter().map(|x| format!("{x:02x}")).collect()
    }

    #[test]
    fn ekm_label_matches_siem_length_including_nul() {
        // EKM_LABEL_LEN = 22 in the SIEM's crypto_utils.h.
        assert_eq!(EKM_LABEL.len(), 22);
        assert_eq!(EKM_LABEL.last(), Some(&0));
        assert_eq!(&EKM_LABEL[..21], b"SEAHORSE_SIEM_HMAC_V1");
    }

    #[test]
    fn hmac_is_plain_hmac_sha256() {
        // RFC 4231 test case 2.
        let mut mac = <HmacSha256 as Mac>::new_from_slice(b"Jefe").unwrap();
        mac.update(b"what do ya want for nothing?");
        assert_eq!(
            hex(&mac.finalize().into_bytes()),
            "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
        );
    }

    #[test]
    fn header_layout_matches_packet_header_v2() {
        let frame = encode(&key(), MSG_DECEPTION, b"abc").unwrap();
        assert_eq!(frame.len(), HEADER_LEN + 3);
        assert_eq!(&frame[0..4], &[0xDE, 0xAD, 0xBE, 0xEF]);
        assert_eq!(&frame[4..6], &[0x00, 0x02]);
        assert_eq!(frame[6], 0x0D);
        assert_eq!(&frame[7..11], &[0, 0, 0, 3]);
        let mut mac = key().mac();
        mac.update(b"abc");
        assert_eq!(&frame[11..43], mac.finalize().into_bytes().as_slice());
        assert_eq!(frame[43], 0);
        assert_eq!(&frame[44..], b"abc");
    }

    #[test]
    fn empty_payload_signs_the_header_prefix() {
        let frame = encode(&key(), MSG_HEARTBEAT_PING, b"").unwrap();
        let mut mac = key().mac();
        mac.update(&frame[0..11]);
        assert_eq!(&frame[11..43], mac.finalize().into_bytes().as_slice());
    }

    #[test]
    fn decode_round_trips_and_verifies() {
        let frame = encode(&key(), MSG_DECEPTION, b"payload").unwrap();
        let header = decode_header(frame[..HEADER_LEN].try_into().unwrap()).unwrap();
        assert_eq!(header.msg_type, MSG_DECEPTION);
        assert_eq!(header.payload_len, 7);
        assert!(verify(&key(), &header, &frame[HEADER_LEN..]));
        assert!(!verify(
            &SessionKey::new([8u8; 32]),
            &header,
            &frame[HEADER_LEN..]
        ));
        assert!(!verify(&key(), &header, b"pAyload"));
    }

    #[test]
    fn decode_rejects_bad_magic_version_and_size() {
        let frame = encode(&key(), MSG_DECEPTION, b"x").unwrap();
        let mut h: [u8; HEADER_LEN] = frame[..HEADER_LEN].try_into().unwrap();
        h[0] = 0;
        assert!(matches!(decode_header(&h), Err(FrameError::BadMagic(_))));
        let mut h: [u8; HEADER_LEN] = frame[..HEADER_LEN].try_into().unwrap();
        h[5] = 1;
        assert_eq!(decode_header(&h), Err(FrameError::UnsupportedVersion(1)));
        let mut h: [u8; HEADER_LEN] = frame[..HEADER_LEN].try_into().unwrap();
        h[7..11].copy_from_slice(&((MAX_FRAME_PAYLOAD as u32) + 1).to_be_bytes());
        assert!(matches!(
            decode_header(&h),
            Err(FrameError::PayloadTooLarge(_))
        ));
        assert!(encode(&key(), MSG_DECEPTION, &vec![0u8; MAX_FRAME_PAYLOAD + 1]).is_err());
    }

    #[test]
    fn heartbeat_is_big_endian_packed() {
        let hb = Heartbeat {
            timestamp_ms: 0x0102_0304_0506_0708,
            device_id: 1_988_090_721,
            seq: 5,
        };
        let b = hb.to_bytes();
        assert_eq!(&b[0..8], &[1, 2, 3, 4, 5, 6, 7, 8]);
        assert_eq!(&b[8..12], &1_988_090_721i32.to_be_bytes());
        assert_eq!(&b[12..16], &[0, 0, 0, 5]);
        assert_eq!(Heartbeat::from_bytes(&b), Some(hb));
        assert_eq!(Heartbeat::from_bytes(&b[..15]), None);
    }
}
