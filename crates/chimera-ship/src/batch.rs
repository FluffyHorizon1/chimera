//! The `MSG_DECEPTION` (0x0D) batch payload. PROVISIONAL until the SIEM handler (SecureSeaHorseSIEM#28) ships.
//!
//! Modelled on the SIEM's `MSG_LOG_BATCH` payload (`SSH-LOGBATCH/1`, `server/src/log_batch.h`): a short text header of
//! `key=value` lines ended by an empty line, then the records. Each record is one compact `chimera.event/1` JSON
//! object on its own line, exactly as it appears in the sensor's spool (JSON never contains a raw newline):
//!
//! ```text
//! CHIMERA-DECEPTION/1
//! device_id=7001
//! batch_seq=42
//! timestamp_ms=1764355526014
//! record_count=2
//!
//! {"schema":"chimera.event/1",...}
//! {"schema":"chimera.event/1",...}
//! ```
//!
//! The SIEM enforces three limits (answers on chimera#8, SecureSeaHorseSIEM#28): one record is at most
//! [`chimera_event::MAX_EVENT_BYTES`] (64 KiB), the whole payload at most [`MAX_BATCH_BYTES`] (256 KiB, the same cap as
//! `MSG_LOG_BATCH`'s `kLogBatchMaxBytes`) and at most [`MAX_BATCH_RECORDS`] (32, as `kLogBatchMaxRecords`) records. A
//! corrupt envelope drops the whole batch on the SIEM side; a bad record inside a valid batch is skipped on its own. `batch_seq` increases by one for every batch the
//! shipper commits; a batch resent after a failure or restart carries the same `batch_seq` and starts at the same
//! record. Receivers deduplicate records on `event_id`.

/// First line of every payload.
pub const BATCH_MAGIC: &str = "CHIMERA-DECEPTION/1";
/// Hard cap on one payload, header included (`kLogBatchMaxBytes` in the SIEM's `log_batch.h`).
pub const MAX_BATCH_BYTES: usize = 256 * 1024;
/// Hard cap on records in one payload, enforced by the SIEM (`kLogBatchMaxRecords` is the same value).
pub const MAX_BATCH_RECORDS: usize = 32;
/// Upper bound on the header length for any values (all numbers at their widest), used for budgeting.
pub const MAX_HEADER_BYTES: usize = 128;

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

/// Serialise a batch. Records must not contain `\n`.
pub fn encode<R: AsRef<[u8]>>(header: &BatchHeader, records: &[R]) -> Result<Vec<u8>, BatchError> {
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
        if r.contains(&b'\n') {
            return Err(BatchError::RecordContainsNewline);
        }
        out.extend_from_slice(r);
        out.push(b'\n');
    }
    Ok(out)
}

/// Parse a batch payload strictly (magic, known header keys, `record_count` matches, caps).
pub fn decode(payload: &[u8]) -> Result<Batch, BatchError> {
    if payload.len() > MAX_BATCH_BYTES {
        return Err(BatchError::TooLarge(payload.len()));
    }
    let text = std::str::from_utf8(payload).map_err(|_| BatchError::Malformed("not UTF-8"))?;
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
        let bad = BatchError::Malformed("bad header value");
        match k {
            "device_id" => device_id = Some(v.parse::<i32>().map_err(|_| bad)?),
            "batch_seq" => batch_seq = Some(v.parse::<u64>().map_err(|_| bad)?),
            "timestamp_ms" => timestamp_ms = Some(v.parse::<i64>().map_err(|_| bad)?),
            "record_count" => count = Some(v.parse::<usize>().map_err(|_| bad)?),
            _ => {} // unknown header keys are ignored (forward compatibility)
        }
    }
    let missing = BatchError::Malformed("missing header field");
    let header = BatchHeader {
        device_id: device_id.ok_or(missing.clone())?,
        batch_seq: batch_seq.ok_or(missing.clone())?,
        timestamp_ms: timestamp_ms.ok_or(missing.clone())?,
    };
    let count = count.ok_or(missing)?;
    if count > MAX_BATCH_RECORDS {
        return Err(BatchError::TooManyRecords(count));
    }
    let mut records = Vec::with_capacity(count);
    for _ in 0..count {
        let line = lines
            .next()
            .ok_or(BatchError::Malformed("fewer records than record_count"))?;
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

    const H: BatchHeader = BatchHeader {
        device_id: 7001,
        batch_seq: 42,
        timestamp_ms: 1_764_355_526_014,
    };

    #[test]
    fn round_trips() {
        let records = [r#"{"a":1}"#, r#"{"b":2}"#];
        let bytes = encode(&H, &records).unwrap();
        let text = std::str::from_utf8(&bytes).unwrap();
        assert!(text.starts_with(
            "CHIMERA-DECEPTION/1\ndevice_id=7001\nbatch_seq=42\ntimestamp_ms=1764355526014\nrecord_count=2\n\n"
        ));
        assert!(text.ends_with("{\"a\":1}\n{\"b\":2}\n"));
        let batch = decode(&bytes).unwrap();
        assert_eq!(batch.header, H);
        assert_eq!(batch.records, records);
    }

    #[test]
    fn empty_batch_round_trips() {
        let bytes = encode::<&str>(&H, &[]).unwrap();
        assert_eq!(decode(&bytes).unwrap().records.len(), 0);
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
        let good = encode(&H, &["{}"]).unwrap();
        let mut wrong_count = String::from_utf8(good.clone()).unwrap();
        wrong_count = wrong_count.replace("record_count=1", "record_count=2");
        assert!(decode(wrong_count.as_bytes()).is_err());
        let mut trailing = good.clone();
        trailing.extend_from_slice(b"extra\n");
        assert!(decode(&trailing).is_err());
        assert!(decode(b"SSH-LOGBATCH/1\n\n").is_err());
        let unknown_key = String::from_utf8(good)
            .unwrap()
            .replace("\n\n", "\nfuture=1\n\n");
        assert!(decode(unknown_key.as_bytes()).is_ok());
    }
}
