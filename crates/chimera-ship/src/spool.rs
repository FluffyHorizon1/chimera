//! Reading the sensor's JSON Lines spool (`events-YYYY-MM-DD.jsonl`, written by `chimera-sensor`).
//!
//! The spool stays the source of truth: the shipper never modifies or deletes spool files. It reads complete lines
//! from a [`Position`] (file name and byte offset of the next unshipped byte) and hands back a [`Chunk`] of records
//! that fits one batch, plus the position just after the last line it consumed.
//!
//! Records are forwarded as the JSON values the sensor wrote, byte for byte. The shipper checks only that a line is a
//! JSON object whose `schema` is `chimera.event/1`; it does not build or re-serialise records field by field, so
//! fields added to the schema later (for example a tenant or a per-event signature) pass through untouched. The one
//! exception is the legacy password mode `omit`, which the SIEM rejects: an *unsigned* such record is rewritten with
//! mode `none` (legacy records only; nothing current produces `omit`). A *signed* record is never modified, because
//! any change would invalidate its signature (#57): a signed record with `omit` cannot be repaired, so it is skipped
//! and counted as invalid. Signing sensors never write `omit`.
//!
//! Only signed records go to production ingest (#14): a record whose `sensor.environment` is `production` and that has
//! no `sig`, or a `sig` that is not well formed (unknown `alg`, invalid `key_id`, `value` not a 64-byte base64url
//! signature), is skipped and counted. The shipper checks the format only; the SIEM verifies the signature against
//! the enrolled key. `lab` records may be unsigned.
//!
//! The shipper forwards only this sensor's records: a record whose `sensor.sensor_id` is not the identity the
//! shipper reports to the SIEM (see [`crate::identity`]), or has none, is skipped and counted (#74). Sending it under
//! this sensor's `device_id` would attribute another sensor's events to this one.
//!
//! Lines are consumed only when complete (newline-terminated), so a line the sensor is still writing is left for the
//! next read. A partial last line in an *older* file (a crash mid-write) is skipped once a newer file exists.

use std::fs::File;
use std::io::{self, BufRead, BufReader, Seek, SeekFrom};
use std::path::Path;

use chimera_event::{MAX_EVENT_BYTES, SCHEMA_VERSION};

/// Where the next unshipped byte is (shared with the sensor's retention, which reads the committed cursor).
pub use chimera_event::spool::cursor::Position;

/// Bounds for one chunk.
#[derive(Debug, Clone, Copy)]
pub struct Limits {
    /// At most this many records.
    pub max_records: usize,
    /// Records longer than this (bytes, without the newline) are skipped.
    pub max_record_bytes: usize,
    /// Sum of record lengths plus one newline each must not exceed this.
    pub record_budget: usize,
    /// When set, only records whose `sensor.sensor_id` is this identity are shipped; the others (including records
    /// without a `sensor_id`) are skipped and counted in [`Skipped::foreign_sensor`]. The shipper always sets it.
    pub sensor_id: Option<uuid::Uuid>,
}

/// Lines consumed without producing a record.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct Skipped {
    /// Not a JSON object with `schema` = `chimera.event/1`.
    pub invalid: u64,
    /// Longer than [`Limits::max_record_bytes`] (64 KiB): the SIEM would reject it.
    pub oversized: u64,
    /// A partial last line in a file the sensor has finished with.
    pub truncated: u64,
    /// A record of another sensor: `sensor.sensor_id` missing or not [`Limits::sensor_id`].
    pub foreign_sensor: u64,
    /// A `production` record without a well-formed `sig` (#14): the SIEM does not ingest those as production data.
    pub unsigned_production: u64,
    /// The file at the saved position disappeared (retention) before it was fully shipped.
    pub missing_files: u64,
}

/// One batch worth of records.
#[derive(Debug, Default)]
pub struct Chunk {
    /// Records to send, each one JSON object without the trailing newline.
    pub records: Vec<Vec<u8>>,
    /// Position after the last consumed line. Equal to the start position when nothing was consumed.
    pub end: Option<Position>,
    pub skipped: Skipped,
    /// Records rewritten from password mode `omit` to `none`.
    pub normalised: u64,
}

/// The canonical spool file names in `dir`, oldest first. A missing directory has no files.
pub fn list_files(dir: &Path) -> io::Result<Vec<String>> {
    let entries = match std::fs::read_dir(dir) {
        Ok(entries) => entries,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(e),
    };
    let mut names = Vec::new();
    for entry in entries {
        let entry = entry?;
        if !entry.file_type()?.is_file() {
            continue;
        }
        let Ok(name) = entry.file_name().into_string() else {
            continue;
        };
        // Only canonical names, so that lexical order is date order.
        if chimera_event::spool::is_canonical_file_name(&name) {
            names.push(name);
        }
    }
    names.sort();
    Ok(names)
}

/// Spool data after a cursor position: what the shipper has not yet had confirmed by the SIEM (#130).
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct Backlog {
    /// Bytes after the position, over every canonical spool file (including a line the sensor is still writing).
    pub bytes: u64,
    /// Spool files with unshipped bytes.
    pub files: u64,
}

/// The [`Backlog`] of `dir` from `position` (`None`: nothing shipped yet). A file at the position that no longer
/// exists counts from the next file; a file shorter than the saved offset counts in full, as [`read_chunk`] re-reads
/// it. Metadata only: no spool content is read.
pub fn backlog(dir: &Path, position: Option<&Position>) -> io::Result<Backlog> {
    let files = list_files(dir)?;
    let (first, offset) = match position {
        None => (0, 0),
        Some(p) => match files.binary_search(&p.file) {
            Ok(i) => (i, p.offset),
            Err(i) => (i, 0),
        },
    };
    let mut b = Backlog::default();
    for (n, name) in files.iter().enumerate().skip(first) {
        let len = match std::fs::metadata(dir.join(name)) {
            Ok(m) => m.len(),
            Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
            Err(e) => return Err(e),
        };
        let from = if n == first && offset <= len {
            offset
        } else {
            0
        };
        let rest = len - from;
        if rest > 0 {
            b.bytes = b.bytes.saturating_add(rest);
            b.files += 1;
        }
    }
    Ok(b)
}

enum Line {
    Complete {
        bytes: Vec<u8>,
        consumed: u64,
    },
    Oversized {
        consumed: u64,
    },
    /// End of file before a newline; `len` bytes of an unfinished line.
    Partial {
        len: u64,
    },
}

/// Read one line, keeping at most `max` bytes of it in memory.
fn next_line<R: BufRead>(r: &mut R, max: usize) -> io::Result<Line> {
    let mut buf = Vec::new();
    let mut consumed = 0u64;
    let mut over = false;
    loop {
        let avail = r.fill_buf()?;
        if avail.is_empty() {
            return Ok(Line::Partial { len: consumed });
        }
        let (take, done) = match avail.iter().position(|&b| b == b'\n') {
            Some(i) => (i, true),
            None => (avail.len(), false),
        };
        if !over {
            if buf.len() + take > max {
                over = true;
                buf = Vec::new();
            } else {
                buf.extend_from_slice(&avail[..take]);
            }
        }
        let used = take + usize::from(done);
        r.consume(used);
        consumed += used as u64;
        if done {
            return Ok(if over {
                Line::Oversized { consumed }
            } else {
                Line::Complete {
                    bytes: buf,
                    consumed,
                }
            });
        }
    }
}

enum Prepared {
    Blank,
    Invalid,
    Oversized,
    Foreign,
    UnsignedProduction,
    Record { bytes: Vec<u8>, normalised: bool },
}

/// Check a spool line and apply the `omit` -> `none` normalisation. Everything else passes through unchanged.
fn prepare(mut line: Vec<u8>, max: usize, sensor_id: Option<&str>) -> Prepared {
    if line.last() == Some(&b'\r') {
        line.pop();
    }
    if line.iter().all(u8::is_ascii_whitespace) {
        return Prepared::Blank;
    }
    // The SIEM rejects a whole batch with a CR anywhere (#75). Compact JSON never contains one, but JSON whitespace
    // may: skip such a record rather than send it.
    if line.contains(&b'\r') {
        return Prepared::Invalid;
    }
    let Ok(mut value) = serde_json::from_slice::<serde_json::Value>(&line) else {
        return Prepared::Invalid;
    };
    if value.get("schema").and_then(|s| s.as_str()) != Some(SCHEMA_VERSION) {
        return Prepared::Invalid;
    }
    if let Some(expected) = sensor_id
        && value
            .get("sensor")
            .and_then(|s| s.get("sensor_id"))
            .and_then(|s| s.as_str())
            != Some(expected)
    {
        return Prepared::Foreign;
    }
    let production = value
        .get("sensor")
        .and_then(|s| s.get("environment"))
        .and_then(|e| e.as_str())
        == Some("production");
    if production
        && value
            .get("sig")
            .is_none_or(|sig| chimera_event::signing::check_sig_format(sig).is_err())
    {
        return Prepared::UnsignedProduction;
    }
    let signed = value.get("sig").is_some();
    let mode = value
        .get_mut("data")
        .and_then(|d| d.get_mut("password"))
        .and_then(|p| p.get_mut("mode"));
    match mode {
        // Rewriting would break the signature, and the SIEM rejects `omit`: skip it (never produced by a signing sensor).
        Some(m) if m.as_str() == Some("omit") && signed => Prepared::Invalid,
        Some(m) if m.as_str() == Some("omit") => {
            *m = serde_json::Value::from("none");
            match serde_json::to_vec(&value) {
                Ok(bytes) if bytes.len() <= max => Prepared::Record {
                    bytes,
                    normalised: true,
                },
                Ok(_) => Prepared::Oversized,
                Err(_) => Prepared::Invalid,
            }
        }
        _ => Prepared::Record {
            bytes: line,
            normalised: false,
        },
    }
}

/// Read the next chunk starting at `start` (`None`: the beginning of the oldest spool file).
pub fn read_chunk(dir: &Path, start: Option<&Position>, limits: Limits) -> io::Result<Chunk> {
    let files = list_files(dir)?;
    let mut chunk = Chunk {
        end: start.cloned(),
        ..Chunk::default()
    };
    if files.is_empty() {
        return Ok(chunk);
    }
    let (mut idx, mut offset) = match start {
        None => (0, 0),
        Some(p) => match files.binary_search(&p.file) {
            Ok(i) => (i, p.offset),
            Err(i) if i < files.len() => {
                tracing::warn!(
                    missing = %p.file,
                    next = %files[i],
                    "spool file at the saved position no longer exists (retention?); continuing with the next file"
                );
                chunk.skipped.missing_files += 1;
                chunk.end = Some(Position {
                    file: files[i].clone(),
                    offset: 0,
                });
                (i, 0)
            }
            Err(_) => return Ok(chunk),
        },
    };
    let mut used = 0usize;
    let expected = limits.sensor_id.map(|id| id.hyphenated().to_string());

    'files: loop {
        let name = files[idx].clone();
        let mut file = match File::open(dir.join(&name)) {
            Ok(f) => f,
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                if idx + 1 < files.len() {
                    chunk.skipped.missing_files += 1;
                    idx += 1;
                    offset = 0;
                    chunk.end = Some(Position {
                        file: files[idx].clone(),
                        offset: 0,
                    });
                    continue 'files;
                }
                return Ok(chunk);
            }
            Err(e) => return Err(e),
        };
        let len = file.metadata()?.len();
        if offset > len {
            // Spool files only grow. If one shrank, re-read it from the start: duplicates, not loss.
            tracing::warn!(file = %name, offset, len, "spool file is shorter than the saved offset; re-reading it");
            offset = 0;
        }
        file.seek(SeekFrom::Start(offset))?;
        let mut reader = BufReader::with_capacity(64 * 1024, file);
        loop {
            if chunk.records.len() >= limits.max_records {
                return Ok(chunk);
            }
            match next_line(&mut reader, limits.max_record_bytes)? {
                Line::Complete { bytes, consumed } => {
                    match prepare(bytes, limits.max_record_bytes, expected.as_deref()) {
                        Prepared::Blank => {}
                        Prepared::Invalid => {
                            tracing::warn!(file = %name, offset, "skipping spool line that is not a chimera.event/1 record");
                            chunk.skipped.invalid += 1;
                        }
                        Prepared::Oversized => {
                            tracing::warn!(file = %name, offset, "skipping spool record over the 64 KiB event limit");
                            chunk.skipped.oversized += 1;
                        }
                        Prepared::UnsignedProduction => {
                            tracing::warn!(file = %name, offset, "skipping production spool record without a well-formed signature");
                            chunk.skipped.unsigned_production += 1;
                        }
                        Prepared::Foreign => {
                            tracing::warn!(file = %name, offset, "skipping spool record whose sensor.sensor_id is not this sensor's identity");
                            chunk.skipped.foreign_sensor += 1;
                        }
                        Prepared::Record { bytes, normalised } => {
                            if used + bytes.len() + 1 > limits.record_budget {
                                // Does not fit: leave it for the next chunk.
                                return Ok(chunk);
                            }
                            used += bytes.len() + 1;
                            chunk.records.push(bytes);
                            chunk.normalised += u64::from(normalised);
                        }
                    }
                    offset += consumed;
                }
                Line::Oversized { consumed } => {
                    tracing::warn!(file = %name, offset, "skipping spool record over the 64 KiB event limit");
                    chunk.skipped.oversized += 1;
                    offset += consumed;
                }
                Line::Partial { len } => {
                    if idx + 1 < files.len() {
                        if len > 0 {
                            tracing::warn!(file = %name, offset, "skipping unterminated last line of a finished spool file");
                            chunk.skipped.truncated += 1;
                        }
                        idx += 1;
                        offset = 0;
                        chunk.end = Some(Position {
                            file: files[idx].clone(),
                            offset: 0,
                        });
                        continue 'files;
                    }
                    return Ok(chunk);
                }
            }
            chunk.end = Some(Position {
                file: name.clone(),
                offset,
            });
        }
    }
}

/// Limits matching the SIEM's caps for a batch payload of at most `max_batch_bytes`.
pub fn limits(max_records: usize, max_batch_bytes: usize) -> Limits {
    Limits {
        max_records: max_records.min(crate::batch::MAX_BATCH_RECORDS),
        max_record_bytes: MAX_EVENT_BYTES,
        record_budget: crate::batch::record_budget(max_batch_bytes),
        sensor_id: None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    fn rec(n: usize) -> String {
        format!(r#"{{"schema":"chimera.event/1","kind":"session.start","n":{n}}}"#)
    }

    fn write(dir: &Path, name: &str, content: &str) {
        std::fs::write(dir.join(name), content).unwrap();
    }

    fn lim() -> Limits {
        limits(32, crate::batch::MAX_BATCH_BYTES)
    }

    fn strs(c: &Chunk) -> Vec<String> {
        c.records
            .iter()
            .map(|r| String::from_utf8(r.clone()).unwrap())
            .collect()
    }

    #[test]
    fn reads_complete_lines_and_leaves_partial_line() {
        let d = tempfile::tempdir().unwrap();
        write(
            d.path(),
            "events-2026-11-28.jsonl",
            &format!("{}\n{}\n{{\"sch", rec(1), rec(2)),
        );
        let c = read_chunk(d.path(), None, lim()).unwrap();
        assert_eq!(strs(&c), [rec(1), rec(2)]);
        let end = c.end.unwrap();
        assert_eq!(end.offset as usize, rec(1).len() + rec(2).len() + 2);
        // Nothing more until the line is finished.
        let c2 = read_chunk(d.path(), Some(&end), lim()).unwrap();
        assert!(c2.records.is_empty());
        assert_eq!(c2.end.as_ref(), Some(&end));
        let mut f = std::fs::OpenOptions::new()
            .append(true)
            .open(d.path().join("events-2026-11-28.jsonl"))
            .unwrap();
        f.write_all(b"ema\":\"chimera.event/1\"}\n").unwrap();
        let c3 = read_chunk(d.path(), Some(&end), lim()).unwrap();
        assert_eq!(strs(&c3), [r#"{"schema":"chimera.event/1"}"#]);
    }

    #[test]
    fn records_pass_through_byte_for_byte_including_unknown_fields() {
        let d = tempfile::tempdir().unwrap();
        let line = r#"{"schema":"chimera.event/1","tenant":"t-1","sig":{"alg":"ed25519","key_id":"k","value":"AA=="},"kind":"future.kind","z":1,"a":2}"#;
        write(d.path(), "events-2026-11-28.jsonl", &format!("{line}\n"));
        let c = read_chunk(d.path(), None, lim()).unwrap();
        assert_eq!(strs(&c), [line]);
    }

    #[test]
    fn chunks_at_32_records() {
        let d = tempfile::tempdir().unwrap();
        let body: String = (0..70).map(|i| rec(i) + "\n").collect();
        write(d.path(), "events-2026-11-28.jsonl", &body);
        let mut pos = None;
        let mut sizes = Vec::new();
        loop {
            let c = read_chunk(d.path(), pos.as_ref(), lim()).unwrap();
            if c.records.is_empty() {
                break;
            }
            sizes.push(c.records.len());
            pos = c.end;
        }
        assert_eq!(sizes, [32, 32, 6]);
        // A configured lower cap is honoured; a higher one is clamped to the SIEM's 32.
        assert_eq!(
            read_chunk(d.path(), None, limits(5, 1 << 20))
                .unwrap()
                .records
                .len(),
            5
        );
        assert_eq!(
            read_chunk(d.path(), None, limits(100, 1 << 20))
                .unwrap()
                .records
                .len(),
            32
        );
    }

    fn padded(n: usize, len: usize) -> String {
        let base = rec(n);
        let pad = len - base.len() - r#","p":"""#.len();
        let s = format!(r#"{},"p":"{}"}}"#, &base[..base.len() - 1], "x".repeat(pad));
        assert_eq!(s.len(), len);
        s
    }

    #[test]
    fn chunks_at_the_byte_budget_and_accepts_exactly_64_kib_records() {
        let d = tempfile::tempdir().unwrap();
        let big = MAX_EVENT_BYTES; // exactly at the limit: shippable
        let body: String = (0..5).map(|i| padded(i, big) + "\n").collect();
        write(d.path(), "events-2026-11-28.jsonl", &body);
        let l = lim();
        let c = read_chunk(d.path(), None, l).unwrap();
        // 256 KiB minus the header budget holds three 64 KiB records plus newlines, not four.
        assert_eq!(c.records.len(), 3);
        assert!(c.records.iter().map(|r| r.len() + 1).sum::<usize>() <= l.record_budget);
        let payload = crate::batch::encode(
            &crate::batch::BatchHeader {
                device_id: i32::MAX,
                batch_seq: crate::batch::MAX_BATCH_SEQ,
                timestamp_ms: i64::MAX,
            },
            &c.records,
        )
        .unwrap();
        assert!(payload.len() <= crate::batch::MAX_BATCH_BYTES);
        let c2 = read_chunk(d.path(), c.end.as_ref(), l).unwrap();
        assert_eq!(c2.records.len(), 2);
    }

    #[test]
    fn skips_and_counts_records_over_64_kib_without_blocking() {
        let d = tempfile::tempdir().unwrap();
        let over = padded(1, MAX_EVENT_BYTES + 1);
        write(
            d.path(),
            "events-2026-11-28.jsonl",
            &format!("{}\n{over}\n{}\n", rec(0), rec(2)),
        );
        let c = read_chunk(d.path(), None, lim()).unwrap();
        assert_eq!(strs(&c), [rec(0), rec(2)]);
        assert_eq!(c.skipped.oversized, 1);
    }

    #[test]
    fn skips_invalid_and_blank_lines() {
        let d = tempfile::tempdir().unwrap();
        write(
            d.path(),
            "events-2026-11-28.jsonl",
            &format!(
                "not json\n\n{{\"schema\":\"chimera.event/2\"}}\n[1]\n{}\n",
                rec(1)
            ),
        );
        let c = read_chunk(d.path(), None, lim()).unwrap();
        assert_eq!(strs(&c), [rec(1)]);
        assert_eq!(c.skipped.invalid, 3);
    }

    #[test]
    fn normalises_legacy_omit_to_none() {
        let d = tempfile::tempdir().unwrap();
        let legacy = r#"{"schema":"chimera.event/1","kind":"auth.attempt","data":{"password":{"mode":"omit","length":6}}}"#;
        write(
            d.path(),
            "events-2026-11-28.jsonl",
            &format!("{legacy}\n{}\n", rec(1)),
        );
        let c = read_chunk(d.path(), None, lim()).unwrap();
        assert_eq!(c.normalised, 1);
        let v: serde_json::Value = serde_json::from_slice(&c.records[0]).unwrap();
        assert_eq!(v["data"]["password"]["mode"], "none");
        assert_eq!(v["data"]["password"]["length"], 6);
        assert!(
            !String::from_utf8(c.records[0].clone())
                .unwrap()
                .contains("omit")
        );
        assert_eq!(strs(&c)[1], rec(1));
    }

    #[test]
    fn signed_records_pass_byte_for_byte_and_are_never_rewritten() {
        let d = tempfile::tempdir().unwrap();
        let vectors: serde_json::Value = serde_json::from_str(include_str!(
            "../../../schemas/test-vectors/chimera.event.v1.sig.json"
        ))
        .unwrap();
        let lines: Vec<&str> = vectors["vectors"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v["signed_event_line"].as_str().unwrap())
            .collect();
        // A signed record with the legacy `omit` mode cannot be rewritten without breaking its signature.
        let signed_omit = r#"{"schema":"chimera.event/1","kind":"auth.attempt","data":{"password":{"mode":"omit","length":6}},"sig":{"alg":"ed25519","key_id":"k","value":"x"}}"#;
        write(
            d.path(),
            "events-2026-11-28.jsonl",
            &format!("{}\n{signed_omit}\n{}\n", lines[0], lines[1]),
        );
        let c = read_chunk(d.path(), None, lim()).unwrap();
        assert_eq!(strs(&c), lines);
        assert_eq!(c.normalised, 0);
        assert_eq!(c.skipped.invalid, 1);
    }

    #[test]
    fn crosses_files_and_skips_truncated_tail_of_finished_file() {
        let d = tempfile::tempdir().unwrap();
        write(
            d.path(),
            "events-2026-11-27.jsonl",
            &format!("{}\n{{\"half", rec(1)),
        );
        write(
            d.path(),
            "events-2026-11-28.jsonl",
            &format!("{}\n", rec(2)),
        );
        write(d.path(), "notes.jsonl", &format!("{}\n", rec(9)));
        write(d.path(), "events-2026-1-1.jsonl", &format!("{}\n", rec(9)));
        let c = read_chunk(d.path(), None, lim()).unwrap();
        assert_eq!(strs(&c), [rec(1), rec(2)]);
        assert_eq!(c.skipped.truncated, 1);
        assert_eq!(c.end.unwrap().file, "events-2026-11-28.jsonl");
    }

    #[test]
    fn missing_position_file_moves_to_the_next_file() {
        let d = tempfile::tempdir().unwrap();
        write(
            d.path(),
            "events-2026-11-28.jsonl",
            &format!("{}\n", rec(2)),
        );
        let gone = Position {
            file: "events-2026-11-20.jsonl".into(),
            offset: 99,
        };
        let c = read_chunk(d.path(), Some(&gone), lim()).unwrap();
        assert_eq!(strs(&c), [rec(2)]);
        assert_eq!(c.skipped.missing_files, 1);
        // A position newer than every file reads nothing and keeps the position.
        let ahead = Position {
            file: "events-2026-12-01.jsonl".into(),
            offset: 0,
        };
        let c = read_chunk(d.path(), Some(&ahead), lim()).unwrap();
        assert!(c.records.is_empty());
        assert_eq!(c.end, Some(ahead));
    }

    #[test]
    fn missing_directory_is_empty() {
        let d = tempfile::tempdir().unwrap();
        let c = read_chunk(&d.path().join("nope"), None, lim()).unwrap();
        assert!(c.records.is_empty() && c.end.is_none());
    }

    #[test]
    fn skips_and_counts_records_of_other_sensors() {
        let d = tempfile::tempdir().unwrap();
        let own = "3f6c2a1e-8b4d-4e7a-9c15-2d8e6f0a7b93";
        let other = "0b0e5c43-6a8d-4f1e-8a3b-5c7d9e1f2a4b";
        let with = |id: &str, n: usize| {
            format!(
                r#"{{"schema":"chimera.event/1","kind":"session.start","n":{n},"sensor":{{"sensor_id":"{id}"}}}}"#
            )
        };
        let body = [
            with(own, 0),
            with(other, 1),
            rec(2),                       // no sensor at all
            with(&own.to_uppercase(), 3), // not the canonical form
            r#"{"schema":"chimera.event/1","sensor":{"sensor_id":7}}"#.to_owned(),
            with(own, 5),
        ]
        .join("\n")
            + "\n";
        write(d.path(), "events-2026-11-28.jsonl", &body);
        let l = Limits {
            sensor_id: Some(own.parse().unwrap()),
            ..lim()
        };
        let c = read_chunk(d.path(), None, l).unwrap();
        assert_eq!(strs(&c), [with(own, 0), with(own, 5)]);
        assert_eq!(c.skipped.foreign_sensor, 4);
        assert_eq!(c.skipped.invalid, 0);
        assert_eq!(c.end.unwrap().offset, body.len() as u64);
        // Without an expected identity (unit tests only) nothing is filtered.
        assert_eq!(read_chunk(d.path(), None, lim()).unwrap().records.len(), 6);
    }

    #[test]
    fn skips_and_counts_production_records_without_a_well_formed_sig() {
        let d = tempfile::tempdir().unwrap();
        let sig = |key_id: &str, value: &str| {
            format!(r#","sig":{{"alg":"ed25519","key_id":"{key_id}","value":"{value}"}}"#)
        };
        let good_sig = sig("ed25519:00112233445566778899aabbccddeeff", &"A".repeat(86));
        let rec = |env: &str, n: usize, extra: &str| {
            format!(
                r#"{{"schema":"chimera.event/1","kind":"session.start","n":{n},"sensor":{{"environment":"{env}"}}{extra}}}"#
            )
        };
        let shipped = [
            rec("lab", 0, ""),        // lab may be unsigned
            rec("lab", 1, &good_sig), // and may be signed
            rec("production", 2, &good_sig),
        ];
        let body = [
            shipped[0].clone(),
            rec("production", 10, ""),
            shipped[1].clone(),
            rec("production", 11, r#","sig":null"#),
            rec("production", 12, &sig("bad key", &"A".repeat(86))),
            rec("production", 13, &sig("k", &"A".repeat(85))),
            rec("production", 14, &sig("k", &format!("{}=", "A".repeat(85)))),
            rec(
                "production",
                15,
                r#","sig":{"alg":"rsa","key_id":"k","value":"x"}"#,
            ),
            shipped[2].clone(),
        ]
        .join("\n")
            + "\n";
        write(d.path(), "events-2026-11-28.jsonl", &body);
        let c = read_chunk(d.path(), None, lim()).unwrap();
        assert_eq!(strs(&c), shipped);
        assert_eq!(c.skipped.unsigned_production, 6);
        assert_eq!(c.skipped.invalid, 0);
        assert_eq!(c.end.unwrap().offset, body.len() as u64);
    }

    #[test]
    fn records_with_a_cr_inside_are_skipped_as_invalid_but_crlf_endings_are_fine() {
        let d = tempfile::tempdir().unwrap();
        let body = format!(
            "{}\r\n{}\n{}\n",
            rec(1),
            r#"{"schema":"chimera.event/1",\r"n":2}"#,
            rec(3)
        );
        write(d.path(), "events-2026-11-28.jsonl", &body);
        let c = read_chunk(d.path(), None, lim()).unwrap();
        assert_eq!(strs(&c), [rec(1), rec(3)]);
        assert_eq!(c.skipped.invalid, 1);
        crate::batch::encode(
            &crate::batch::BatchHeader {
                device_id: 1 << 30,
                batch_seq: 0,
                timestamp_ms: 0,
            },
            &c.records,
        )
        .unwrap();
    }

    #[test]
    fn backlog_counts_bytes_after_the_cursor() {
        let d = tempfile::tempdir().unwrap();
        assert_eq!(backlog(d.path(), None).unwrap(), Backlog::default());
        write(d.path(), "events-2026-11-27.jsonl", "aaaa\n");
        write(d.path(), "events-2026-11-28.jsonl", "bbbbbbbbb\n");
        write(d.path(), "not-a-spool-file.txt", "ignored\n");
        assert_eq!(
            backlog(d.path(), None).unwrap(),
            Backlog {
                bytes: 15,
                files: 2
            }
        );
        let at = |file: &str, offset| Position {
            file: file.to_owned(),
            offset,
        };
        assert_eq!(
            backlog(d.path(), Some(&at("events-2026-11-27.jsonl", 5))).unwrap(),
            Backlog {
                bytes: 10,
                files: 1
            }
        );
        assert_eq!(
            backlog(d.path(), Some(&at("events-2026-11-28.jsonl", 4))).unwrap(),
            Backlog { bytes: 6, files: 1 }
        );
        assert_eq!(
            backlog(d.path(), Some(&at("events-2026-11-28.jsonl", 10))).unwrap(),
            Backlog::default()
        );
        // The cursor's file was deleted: count from the next one.
        assert_eq!(
            backlog(d.path(), Some(&at("events-2026-11-26.jsonl", 3))).unwrap(),
            Backlog {
                bytes: 15,
                files: 2
            }
        );
        // A file shorter than the saved offset is re-read in full.
        assert_eq!(
            backlog(d.path(), Some(&at("events-2026-11-28.jsonl", 99))).unwrap(),
            Backlog {
                bytes: 10,
                files: 1
            }
        );
        // Past the newest file: nothing left.
        assert_eq!(
            backlog(d.path(), Some(&at("events-2026-11-29.jsonl", 0))).unwrap(),
            Backlog::default()
        );
    }
}
