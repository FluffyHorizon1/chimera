//! The `MSG_DECEPTION` (0x0D) batch payload, `CHIMERA-DECEPTION/1`. The format is agreed with the SIEM side (#10,
//! confirmed on #75); the SIEM's handler is SecureSeaHorseSIEM#28.
//!
//! Modelled on the SIEM's `MSG_LOG_BATCH` payload (`SSH-LOGBATCH/1`, `server/src/log_batch.h`): a short text header of
//! `key=value` lines ended by an empty line, then the records. Each record is one compact `chimera.event/1` JSON
//! object on its own line, exactly as it appears in the sensor's spool (JSON never contains a raw newline):
//!
//! ```text
//! CHIMERA-DECEPTION/1
//! device_id=1988090721
//! batch_seq=42
//! timestamp_ms=1795891526014
//! record_count=2
//!
//! {"schema":"chimera.event/1",...}
//! {"schema":"chimera.event/1",...}
//! ```
//!
//! The SIEM enforces three limits (answers on chimera#8, SecureSeaHorseSIEM#28): one record is at most
//! [`chimera_event::MAX_EVENT_BYTES`] (64 KiB), the whole payload at most [`MAX_BATCH_BYTES`] (256 KiB, the same cap as
//! `MSG_LOG_BATCH`'s `kLogBatchMaxBytes`) and 1 to [`MAX_BATCH_RECORDS`] (32, as `kLogBatchMaxRecords`) records. A
//! corrupt envelope drops the whole batch on the SIEM side; a bad record inside a valid batch is skipped on its own.
//!
//! The SIEM's parser is strict (#75), and so are [`encode`] (for the header values) and [`decode`]: the four header
//! keys each appear exactly once and **unknown keys are rejected** (a new key means `CHIMERA-DECEPTION/2`); numbers are
//! plain decimal (`0` or `[1-9][0-9]*`); `device_id` is a derived ID in `2^30..=2^31 - 1`; `batch_seq` is at most
//! `2^63 - 1`; `timestamp_ms` is non-negative; lines end in LF only and a CR anywhere is rejected; exactly one LF
//! follows the last record.
//!
//! `batch_seq` increases by one for every batch the shipper commits; a batch resent after a failure or restart
//! carries the same `batch_seq` and starts at the same record; it goes back to 0 when the shipper's state is reset
//! (the state file is missing), and the spool is then shipped again. Receivers deduplicate records on `event_id`.

/// First line of every payload.
pub const BATCH_MAGIC: &str = "CHIMERA-DECEPTION/1";
/// Hard cap on one payload, header included (`kLogBatchMaxBytes` in the SIEM's `log_batch.h`).
pub const MAX_BATCH_BYTES: usize = 256 * 1024;
/// Hard cap on records in one payload, enforced by the SIEM (`kLogBatchMaxRecords` is the same value).
pub const MAX_BATCH_RECORDS: usize = 32;
/// Upper bound on the header length for any values (all numbers at their widest), used for budgeting.
pub const MAX_HEADER_BYTES: usize = 128;

/// Largest `batch_seq` the SIEM accepts (it is stored in a signed 64-bit column).
pub const MAX_BATCH_SEQ: u64 = i64::MAX as u64;

/// Header fields of a batch.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BatchHeader {
    pub device_id: i32,
    pub batch_seq: u64,
    pub timestamp_ms: i64,
}

/// A decoded batch (used by tests and by any receiver written in Rust).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Batch {
    pub header: BatchHeader,
    pub records: Vec<String>,
}

/// Why a payload is not a valid batch.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BatchError {
    TooLarge(usize),
    TooManyRecords(usize),
    RecordTooLarge(usize),
    RecordContainsNewline,
    /// The batch has no records (the SIEM requires 1 to [`MAX_BATCH_RECORDS`]).
    Empty,
    /// A header value outside the range the SIEM accepts (which field).
    BadHeader(&'static str),
    Malformed(&'static str),
}

impl std::fmt::Display for BatchError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::TooLarge(n) => write!(f, "batch of {n} bytes exceeds {MAX_BATCH_BYTES}"),
            Self::TooManyRecords(n) => {
                write!(f, "batch of {n} records exceeds {MAX_BATCH_RECORDS}")
            }
            Self::RecordTooLarge(n) => {
                write!(
                    f,
                    "record of {n} bytes exceeds {}",
                    chimera_event::MAX_EVENT_BYTES
                )
            }
            Self::RecordContainsNewline => f.write_str("record contains a newline"),
            Self::Empty => f.write_str("batch has no records"),
            Self::BadHeader(field) => write!(f, "batch header {field} is out of range"),
            Self::Malformed(why) => write!(f, "malformed batch: {why}"),
        }
    }
}

impl std::error::Error for BatchError {}

fn header_text(header: &BatchHeader, count: usize) -> String {
    format!(
        "{BATCH_MAGIC}\ndevice_id={}\nbatch_seq={}\ntimestamp_ms={}\nrecord_count={count}\n\n",
        header.device_id, header.batch_seq, header.timestamp_ms
    )
}

/// Check header values against the ranges the SIEM accepts (#75).
fn check_header(header: &BatchHeader) -> Result<(), BatchError> {
    if header.device_id < chimera_event::identity::SIEM_DEVICE_ID_MIN {
        return Err(BatchError::BadHeader("device_id"));
    }
    if header.batch_seq > MAX_BATCH_SEQ {
        return Err(BatchError::BadHeader("batch_seq"));
    }
    if header.timestamp_ms < 0 {
        return Err(BatchError::BadHeader("timestamp_ms"));
    }
    Ok(())
}

/// Serialise a batch. Records must not contain `\n` or `\r`; header values must be in the SIEM's ranges.
pub fn encode<R: AsRef<[u8]>>(header: &BatchHeader, records: &[R]) -> Result<Vec<u8>, BatchError> {
    check_header(header)?;
    if records.is_empty() {
        return Err(BatchError::Empty);
    }
    if records.len() > MAX_BATCH_RECORDS {
        return Err(BatchError::TooManyRecords(records.len()));
    }
    let head = header_text(header, records.len());
    let len = head.len() + records.iter().map(|r| r.as_ref().len() + 1).sum::<usize>();
    if len > MAX_BATCH_BYTES {
        return Err(BatchError::TooLarge(len));
    }
    let mut out = Vec::with_capacity(len);
    out.extend_from_slice(head.as_bytes());
    for r in records {
        let r = r.as_ref();
        if r.len() > chimera_event::MAX_EVENT_BYTES {
            return Err(BatchError::RecordTooLarge(r.len()));
        }
        if r.contains(&b'\n') || r.contains(&b'\r') {
            return Err(BatchError::RecordContainsNewline);
        }
        out.extend_from_slice(r);
        out.push(b'\n');
    }
    Ok(out)
}

/// Plain decimal: `0` or `[1-9][0-9]*` (no sign, no leading zeros, no whitespace), as the SIEM parses it.
fn parse_decimal<T: std::str::FromStr>(v: &str) -> Option<T> {
    let plain =
        !v.is_empty() && v.bytes().all(|b| b.is_ascii_digit()) && (v == "0" || !v.starts_with('0'));
    if plain { v.parse().ok() } else { None }
}

/// A header value: missing, present but not a plain decimal in the type's range, or the value.
fn field<T>(v: Option<Option<T>>) -> Result<T, BatchError> {
    match v {
        None => Err(BatchError::Malformed("missing header field")),
        Some(None) => Err(BatchError::Malformed("bad header value")),
        Some(Some(x)) => Ok(x),
    }
}

/// Parse a batch payload with the SIEM's rules (#75): magic, exactly the four known header keys once each, plain
/// decimal values in range, 1 to [`MAX_BATCH_RECORDS`] records matching `record_count`, the size caps, no CR, and
/// exactly one LF after the last record.
pub fn decode(payload: &[u8]) -> Result<Batch, BatchError> {
    if payload.len() > MAX_BATCH_BYTES {
        return Err(BatchError::TooLarge(payload.len()));
    }
    let text = std::str::from_utf8(payload).map_err(|_| BatchError::Malformed("not UTF-8"))?;
    if text.contains('\r') {
        return Err(BatchError::Malformed("CR in payload"));
    }
    let mut lines = text.split('\n');
    if lines.next() != Some(BATCH_MAGIC) {
        return Err(BatchError::Malformed("missing CHIMERA-DECEPTION/1 magic"));
    }
    let (mut device_id, mut batch_seq, mut timestamp_ms, mut count) = (None, None, None, None);
    loop {
        let line = lines
            .next()
            .ok_or(BatchError::Malformed("header not terminated"))?;
        if line.is_empty() {
            break;
        }
        let (k, v) = line
            .split_once('=')
            .ok_or(BatchError::Malformed("header line without '='"))?;
        let slot_was_set = match k {
            "device_id" => device_id.replace(parse_decimal::<i32>(v)).is_some(),
            "batch_seq" => batch_seq.replace(parse_decimal::<u64>(v)).is_some(),
            "timestamp_ms" => timestamp_ms.replace(parse_decimal::<i64>(v)).is_some(),
            "record_count" => count.replace(parse_decimal::<usize>(v)).is_some(),
            // The `/1` key set is closed: a new key means `CHIMERA-DECEPTION/2`.
            _ => return Err(BatchError::Malformed("unknown header key")),
        };
        if slot_was_set {
            return Err(BatchError::Malformed("duplicate header key"));
        }
    }
    let header = BatchHeader {
        device_id: field(device_id)?,
        batch_seq: field(batch_seq)?,
        timestamp_ms: field(timestamp_ms)?,
    };
    let count: usize = field(count)?;
    check_header(&header)?;
    if count == 0 {
        return Err(BatchError::Empty);
    }
    if count > MAX_BATCH_RECORDS {
        return Err(BatchError::TooManyRecords(count));
    }
    let mut records = Vec::with_capacity(count);
    for _ in 0..count {
        let line = lines
            .next()
            .ok_or(BatchError::Malformed("fewer records than record_count"))?;
        if line.len() > chimera_event::MAX_EVENT_BYTES {
            return Err(BatchError::RecordTooLarge(line.len()));
        }
        records.push(line.to_owned());
    }
    // After the last record's newline only the empty remainder may follow.
    if lines.next() != Some("") || lines.next().is_some() {
        return Err(BatchError::Malformed("trailing data after records"));
    }
    Ok(Batch { header, records })
}

/// Bytes available for records (each record plus its newline) in a payload capped at `max_bytes`.
pub fn record_budget(max_bytes: usize) -> usize {
    max_bytes
        .min(MAX_BATCH_BYTES)
        .saturating_sub(MAX_HEADER_BYTES)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `device_id` derived from the published `sensor_id` vector (`3f6c2a1e-...-2d8e6f0a7b93`).
    const H: BatchHeader = BatchHeader {
        device_id: 1_988_090_721,
        batch_seq: 42,
        timestamp_ms: 1_795_891_526_014,
    };

    #[test]
    fn round_trips() {
        let records = [r#"{"a":1}"#, r#"{"b":2}"#];
        let bytes = encode(&H, &records).unwrap();
        let text = std::str::from_utf8(&bytes).unwrap();
        assert!(text.starts_with(
            "CHIMERA-DECEPTION/1\ndevice_id=1988090721\nbatch_seq=42\ntimestamp_ms=1795891526014\nrecord_count=2\n\n"
        ));
        assert!(text.ends_with("{\"a\":1}\n{\"b\":2}\n"));
        let batch = decode(&bytes).unwrap();
        assert_eq!(batch.header, H);
        assert_eq!(batch.records, records);
    }

    #[test]
    fn empty_batches_are_refused() {
        assert_eq!(encode::<&str>(&H, &[]), Err(BatchError::Empty));
        let empty = "CHIMERA-DECEPTION/1\ndevice_id=1988090721\nbatch_seq=0\ntimestamp_ms=0\nrecord_count=0\n\n";
        assert_eq!(decode(empty.as_bytes()), Err(BatchError::Empty));
    }

    #[test]
    fn header_values_outside_the_siem_ranges_are_refused() {
        let with = |f: fn(&mut BatchHeader)| {
            let mut h = H;
            f(&mut h);
            encode(&h, &["{}"])
        };
        assert_eq!(
            with(|h| h.device_id = 7001),
            Err(BatchError::BadHeader("device_id"))
        );
        assert_eq!(
            with(|h| h.device_id = (1 << 30) - 1),
            Err(BatchError::BadHeader("device_id"))
        );
        assert!(with(|h| h.device_id = 1 << 30).is_ok());
        assert!(with(|h| h.device_id = i32::MAX).is_ok());
        assert!(with(|h| h.batch_seq = MAX_BATCH_SEQ).is_ok());
        assert_eq!(
            with(|h| h.batch_seq = MAX_BATCH_SEQ + 1),
            Err(BatchError::BadHeader("batch_seq"))
        );
        assert!(with(|h| h.timestamp_ms = 0).is_ok());
        assert_eq!(
            with(|h| h.timestamp_ms = -1),
            Err(BatchError::BadHeader("timestamp_ms"))
        );
    }

    #[test]
    fn header_bound_holds_for_widest_values() {
        let wide = BatchHeader {
            device_id: i32::MIN,
            batch_seq: u64::MAX,
            timestamp_ms: i64::MIN,
        };
        assert!(header_text(&wide, MAX_BATCH_RECORDS).len() <= MAX_HEADER_BYTES);
    }

    #[test]
    fn caps_are_enforced() {
        let big = "x".repeat(MAX_BATCH_BYTES);
        assert!(matches!(encode(&H, &[big]), Err(BatchError::TooLarge(_))));
        let many = vec!["{}"; MAX_BATCH_RECORDS + 1];
        assert!(matches!(
            encode(&H, &many),
            Err(BatchError::TooManyRecords(_))
        ));
        assert_eq!(
            encode(&H, &["a\nb"]),
            Err(BatchError::RecordContainsNewline)
        );
        let max_record = "x".repeat(chimera_event::MAX_EVENT_BYTES);
        assert!(encode(&H, &[max_record.as_str()]).is_ok());
        let over = "x".repeat(chimera_event::MAX_EVENT_BYTES + 1);
        assert!(matches!(
            encode(&H, &[over]),
            Err(BatchError::RecordTooLarge(_))
        ));
        // Fill the record budget exactly with 64 KiB records plus one smaller one.
        let budget = record_budget(MAX_BATCH_BYTES);
        let mut records = vec![max_record.clone(); budget / (max_record.len() + 1)];
        let used: usize = records.iter().map(|r| r.len() + 1).sum();
        records.push("y".repeat(budget - used - 1));
        assert!(encode(&H, &records).unwrap().len() <= MAX_BATCH_BYTES);
        let full = vec!["{}"; MAX_BATCH_RECORDS];
        assert!(encode(&H, &full).is_ok());
    }

    #[test]
    fn decode_is_strict() {
        let good = String::from_utf8(encode(&H, &["{}"]).unwrap()).unwrap();
        assert!(decode(good.as_bytes()).is_ok());
        let bad = |from: &str, to: &str| {
            let text = good.replacen(from, to, 1);
            assert_ne!(text, good, "{from} -> {to}");
            decode(text.as_bytes())
        };
        assert!(bad("record_count=1", "record_count=2").is_err());
        assert!(decode(format!("{good}extra\n").as_bytes()).is_err());
        assert!(decode(format!("{good}\n").as_bytes()).is_err());
        assert!(decode(good.trim_end_matches('\n').as_bytes()).is_err());
        assert!(decode(b"SSH-LOGBATCH/1\n\n").is_err());
        // Unknown keys are rejected (#75): the `/1` key set is closed.
        assert_eq!(
            bad("\n\n", "\nfuture=1\n\n"),
            Err(BatchError::Malformed("unknown header key"))
        );
        // Each key exactly once.
        assert_eq!(
            bad("batch_seq=42\n", "batch_seq=42\nbatch_seq=43\n"),
            Err(BatchError::Malformed("duplicate header key"))
        );
        assert_eq!(
            bad("batch_seq=42\n", ""),
            Err(BatchError::Malformed("missing header field"))
        );
        // Plain decimal only.
        for (from, to) in [
            ("batch_seq=42", "batch_seq=+42"),
            ("batch_seq=42", "batch_seq=042"),
            ("batch_seq=42", "batch_seq= 42"),
            ("batch_seq=42", "batch_seq=-0"),
            ("batch_seq=42", "batch_seq="),
            ("record_count=1", "record_count=01"),
            ("device_id=1988090721", "device_id=1988090721 "),
        ] {
            assert_eq!(
                bad(from, to),
                Err(BatchError::Malformed("bad header value")),
                "{to}"
            );
        }
        // Ranges.
        assert_eq!(
            bad("device_id=1988090721", "device_id=7001"),
            Err(BatchError::BadHeader("device_id"))
        );
        assert_eq!(
            bad("batch_seq=42", "batch_seq=9223372036854775808"),
            Err(BatchError::BadHeader("batch_seq"))
        );
        assert!(bad("batch_seq=42", "batch_seq=9223372036854775807").is_ok());
        assert!(bad("batch_seq=42", "batch_seq=0").is_ok());
        // LF only: a CR anywhere is rejected, not stripped.
        assert!(bad("\n\n", "\r\n\r\n").is_err());
        assert!(bad("{}", "{\"a\":\"\r\"}").is_err());
        assert_eq!(
            encode(&H, &["{}\r"]),
            Err(BatchError::RecordContainsNewline)
        );
    }
}
