//! Property tests (#32): capture bounding and UTF-8 handling, the connection limiter's accounting, spool file naming
//! across days, and age-based retention.

#![allow(clippy::unwrap_used)]

use std::net::{IpAddr, Ipv4Addr};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use chimera_event::RejectReason;
use chimera_sensor::capture::{json_len, text, text_within};
use chimera_sensor::limits::ConnectionLimiter;
use chimera_sensor::spool::{RetentionPolicy, file_name, prune};
use proptest::prelude::*;
use time::{Date, Duration};

/// Bytes biased towards the awkward cases: ASCII, control characters, quotes, backslashes and multi-byte UTF-8,
/// sometimes broken.
fn awkward_bytes(max: usize) -> impl Strategy<Value = Vec<u8>> {
    prop_oneof![
        proptest::collection::vec(any::<u8>(), 0..max),
        ".{0,64}".prop_map(String::into_bytes),
        proptest::collection::vec(
            prop_oneof![
                Just(b"\"".to_vec()),
                Just(b"\\".to_vec()),
                Just(vec![0u8]),
                Just(vec![0x1b]),
                Just("é".as_bytes().to_vec()),
                Just("€".as_bytes().to_vec()),
                Just("😀".as_bytes().to_vec()),
                Just(vec![0xf0, 0x9f]),
                Just(vec![0xff]),
                Just(b"a".to_vec()),
            ],
            0..max / 4
        )
        .prop_map(|parts| parts.concat()),
    ]
}

fn date(days_from_2000: i32) -> Date {
    Date::from_calendar_date(2000, time::Month::January, 1).unwrap()
        + Duration::days(i64::from(days_from_2000))
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 512, ..ProptestConfig::default() })]

    /// `text` always yields valid UTF-8 text; `raw_b64` is present exactly when the input was not UTF-8 and then
    /// holds the exact input; `truncated` is passed through.
    #[test]
    fn captured_text_keeps_the_bytes(bytes in awkward_bytes(256), truncated in any::<bool>()) {
        let t = text(&bytes, truncated);
        prop_assert_eq!(t.truncated, truncated);
        match std::str::from_utf8(&bytes) {
            Ok(s) => {
                prop_assert_eq!(&t.text, s);
                prop_assert!(t.raw_b64.is_none());
            }
            Err(_) => {
                let raw = B64.decode(t.raw_b64.as_deref().unwrap()).unwrap();
                prop_assert_eq!(raw, bytes);
            }
        }
    }

    /// `text_within` never exceeds its JSON budget, keeps a prefix of the input, and only marks `truncated` when it
    /// cut something (or the caller said so).
    #[test]
    fn bounded_text_fits_and_is_a_prefix(
        bytes in awkward_bytes(512),
        truncated in any::<bool>(),
        max_json in 64usize..2048,
    ) {
        let t = text_within(&bytes, truncated, max_json);
        prop_assert!(json_len(&t) <= max_json, "{} > {max_json}", json_len(&t));
        let kept = match &t.raw_b64 {
            Some(b64) => B64.decode(b64).unwrap(),
            None => t.text.clone().into_bytes(),
        };
        prop_assert!(bytes.starts_with(&kept));
        if kept.len() < bytes.len() {
            prop_assert!(t.truncated);
        } else {
            prop_assert_eq!(t.truncated, truncated);
        }
        // The whole input is kept whenever it fits.
        if json_len(&text(&bytes, truncated)) <= max_json {
            prop_assert_eq!(kept.len(), bytes.len());
        }
    }

    /// The limiter matches a simple model under any sequence of acquires and releases: no more than `max` sessions
    /// overall, no more than `per_source` per address, the right rejection reason, and every slot comes back.
    #[test]
    fn limiter_accounting_matches_a_model(
        max in 1usize..8,
        per_source in 1usize..5,
        ops in proptest::collection::vec((any::<bool>(), 0u8..4, any::<prop::sample::Index>()), 0..200),
    ) {
        let limiter = ConnectionLimiter::new(max, per_source);
        let mut held: Vec<(u8, chimera_sensor::limits::SessionGuard)> = Vec::new();
        for (acquire, source, pick) in ops {
            if acquire || held.is_empty() {
                let ip = IpAddr::V4(Ipv4Addr::new(192, 0, 2, source));
                let of_source = held.iter().filter(|(s, _)| *s == source).count();
                match limiter.try_acquire(ip) {
                    Ok(guard) => {
                        prop_assert!(held.len() < max && of_source < per_source);
                        held.push((source, guard));
                    }
                    Err(RejectReason::GlobalLimit) => prop_assert_eq!(held.len(), max),
                    Err(RejectReason::PerSourceLimit) => {
                        prop_assert!(held.len() < max);
                        prop_assert_eq!(of_source, per_source);
                    }
                    Err(other) => prop_assert!(false, "unexpected rejection {other:?}"),
                }
            } else {
                held.swap_remove(pick.index(held.len()));
            }
        }
        held.clear();
        // Everything was released: the full capacity is available again.
        let mut again = Vec::new();
        for i in 0..max {
            let source = u8::try_from(i / per_source).unwrap();
            again.push(limiter.try_acquire(IpAddr::V4(Ipv4Addr::new(192, 0, 2, source))).unwrap());
        }
        prop_assert!(limiter.try_acquire(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1))).is_err());
    }

    /// Spool file names round-trip through their date, and lexical order is date order (the shipper relies on it
    /// across a day rollover).
    #[test]
    fn spool_file_names_order_by_day(a in -3650i32..36500, b in -3650i32..36500) {
        let (da, db) = (date(a), date(b));
        let (na, nb) = (file_name(da), file_name(db));
        prop_assert_eq!(chimera_event::spool::parse_file_name(&na), Some(da));
        prop_assert!(chimera_event::spool::is_canonical_file_name(&na));
        prop_assert_eq!(na.cmp(&nb), da.cmp(&db));
    }

    /// Age-based retention deletes exactly the files dated more than `retention_days` before today, and never
    /// today's, a future one or a file outside the naming scheme.
    #[test]
    fn age_retention_deletes_exactly_the_old_files(
        offsets in proptest::collection::btree_set(-60i32..5, 0..20),
        retention_days in 0u32..40,
    ) {
        let dir = tempfile::tempdir().unwrap();
        let today = date(9000);
        for o in &offsets {
            std::fs::write(dir.path().join(file_name(today + Duration::days(i64::from(*o)))), b"{}\n").unwrap();
        }
        std::fs::write(dir.path().join("notes.txt"), b"keep").unwrap();
        std::fs::write(dir.path().join("events-old.jsonl"), b"keep").unwrap();
        let policy = RetentionPolicy { retention_days, ship: None };
        let report = prune(dir.path(), today, &policy).unwrap();
        prop_assert!(report.failed.is_empty());
        let cutoff = -i32::try_from(retention_days).unwrap();
        for o in &offsets {
            let path = dir.path().join(file_name(today + Duration::days(i64::from(*o))));
            prop_assert_eq!(path.exists(), *o >= cutoff, "offset {} retention {}", o, retention_days);
        }
        prop_assert!(dir.path().join("notes.txt").exists());
        prop_assert!(dir.path().join("events-old.jsonl").exists());
        prop_assert_eq!(report.deleted.len(), offsets.iter().filter(|o| **o < cutoff).count());
    }
}
