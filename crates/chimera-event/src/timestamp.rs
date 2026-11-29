//! Wall-clock time for `chimera.event/1` (#51): the `ts` wire format, spool file dates and the HTTP `Date` header.
//!
//! Built on the `time` crate (already in the dependency tree through `rcgen`), with the formatting written out here so
//! the bytes on the wire are fixed by this module, not by a library's formatting defaults:
//!
//! - `ts` is written as `YYYY-MM-DDTHH:MM:SS.mmmZ`: RFC 3339, UTC, exactly millisecond precision (24 bytes);
//! - readers accept any RFC 3339 timestamp (any fractional precision up to nanoseconds, any offset) and convert it to
//!   UTC; re-serialising writes milliseconds, truncating finer precision, as before.

use std::time::{SystemTime, UNIX_EPOCH};

use time::format_description::well_known::Rfc3339;
use time::{Date, Month, OffsetDateTime, UtcOffset, Weekday};

/// A UTC timestamp. `time`'s type, re-exported so users of `chimera_event` need no direct dependency.
pub type Timestamp = OffsetDateTime;
/// A calendar date (spool files are per UTC date).
pub use time::Date as CalendarDate;

/// Now, in UTC, truncated to whole milliseconds (the precision producers write).
pub fn now_millis() -> Timestamp {
    truncate_to_millis(OffsetDateTime::now_utc())
}

/// `t` in UTC with its sub-millisecond part dropped.
pub fn truncate_to_millis(t: Timestamp) -> Timestamp {
    let t = t.to_offset(UtcOffset::UTC);
    // Always in range: the nanosecond rounded down to a whole millisecond.
    t.replace_nanosecond(t.nanosecond() / 1_000_000 * 1_000_000)
        .unwrap_or(t)
}

/// Today's date in UTC.
pub fn today_utc() -> Date {
    OffsetDateTime::now_utc().date()
}

/// Milliseconds since the Unix epoch, now (for the SIEM frame and heartbeat fields).
pub fn unix_millis_now() -> i64 {
    match SystemTime::now().duration_since(UNIX_EPOCH) {
        Ok(d) => i64::try_from(d.as_millis()).unwrap_or(i64::MAX),
        // A clock before 1970: negative milliseconds.
        Err(e) => -i64::try_from(e.duration().as_millis()).unwrap_or(i64::MAX),
    }
}

/// `YYYY-MM-DDTHH:MM:SS.mmmZ`: the `ts` wire form (RFC 3339, UTC, milliseconds).
pub fn format_rfc3339_millis(t: Timestamp) -> String {
    let t = t.to_offset(UtcOffset::UTC);
    format!(
        "{}T{:02}:{:02}:{:02}.{:03}Z",
        format_date(t.date()),
        t.hour(),
        t.minute(),
        t.second(),
        t.millisecond()
    )
}

/// Parse an RFC 3339 timestamp (any precision, any offset) and convert it to UTC. The UTC equivalent must be in
/// years 0000 to 9999, the range RFC 3339 can write, so that every accepted timestamp re-serialises as a valid `ts`:
/// `9999-12-31T23:59:59-01:00` (year 10000 in UTC) and `0000-01-01T00:00:00+01:00` (year -1) are errors, never a
/// panic or an invalid re-serialisation (both found by fuzzing, #29).
pub fn parse_rfc3339(text: &str) -> Result<Timestamp, time::error::Parse> {
    let invalid = |what| {
        time::error::Parse::ParseFromDescription(
            time::error::ParseFromDescription::InvalidComponent(what),
        )
    };
    let t = OffsetDateTime::parse(text, &Rfc3339)?
        .checked_to_offset(UtcOffset::UTC)
        .ok_or(invalid("offset"))?;
    if !(0..=9999).contains(&t.year()) {
        return Err(invalid("year"));
    }
    Ok(t)
}

/// `YYYY-MM-DD`.
pub fn format_date(d: Date) -> String {
    format!("{:04}-{:02}-{:02}", d.year(), u8::from(d.month()), d.day())
}

/// Parse exactly `YYYY-MM-DD` (four-digit year, two-digit month and day). Anything else is `None`.
pub fn parse_date(text: &str) -> Option<Date> {
    let b = text.as_bytes();
    if b.len() != 10 || b[4] != b'-' || b[7] != b'-' {
        return None;
    }
    let num = |r: std::ops::Range<usize>| -> Option<u32> {
        let s = text.get(r)?;
        s.bytes()
            .all(|c| c.is_ascii_digit())
            .then(|| s.parse().ok())
            .flatten()
    };
    let year = i32::try_from(num(0..4)?).ok()?;
    let month = Month::try_from(u8::try_from(num(5..7)?).ok()?).ok()?;
    let day = u8::try_from(num(8..10)?).ok()?;
    Date::from_calendar_date(year, month, day).ok()
}

/// `Sun, 06 Nov 1994 08:49:37 GMT`: the HTTP `Date` header form (RFC 9110 IMF-fixdate).
pub fn format_http_date(t: Timestamp) -> String {
    let t = t.to_offset(UtcOffset::UTC);
    let day = match t.weekday() {
        Weekday::Monday => "Mon",
        Weekday::Tuesday => "Tue",
        Weekday::Wednesday => "Wed",
        Weekday::Thursday => "Thu",
        Weekday::Friday => "Fri",
        Weekday::Saturday => "Sat",
        Weekday::Sunday => "Sun",
    };
    let month = match t.month() {
        Month::January => "Jan",
        Month::February => "Feb",
        Month::March => "Mar",
        Month::April => "Apr",
        Month::May => "May",
        Month::June => "Jun",
        Month::July => "Jul",
        Month::August => "Aug",
        Month::September => "Sep",
        Month::October => "Oct",
        Month::November => "Nov",
        Month::December => "Dec",
    };
    format!(
        "{day}, {:02} {month} {:04} {:02}:{:02}:{:02} GMT",
        t.day(),
        t.year(),
        t.hour(),
        t.minute(),
        t.second()
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Regression (fuzzing, #29): an offset that moves the UTC equivalent out of range used to panic.
    #[test]
    fn out_of_range_utc_equivalents_are_errors_not_panics() {
        for text in [
            "9999-12-31T23:59:50-08:50",
            "9999-12-31T23:59:59-00:01",
            "9999-12-31T12:00:00.000-23:59",
            // Year -1 in UTC: not writable as RFC 3339.
            "0000-01-01T00:00:26+01:00",
            "0000-01-01T00:00:00.000+00:01",
        ] {
            assert!(parse_rfc3339(text).is_err(), "{text}");
        }
        // The extremes themselves still parse.
        assert_eq!(
            format_rfc3339_millis(ts("9999-12-31T23:59:59.999Z")),
            "9999-12-31T23:59:59.999Z"
        );
        assert_eq!(
            format_rfc3339_millis(ts("9999-12-31T23:59:59+00:00")),
            "9999-12-31T23:59:59.000Z"
        );
        assert_eq!(
            format_rfc3339_millis(ts("0000-01-01T00:00:00Z")),
            "0000-01-01T00:00:00.000Z"
        );
    }

    fn ts(s: &str) -> Timestamp {
        parse_rfc3339(s).unwrap()
    }

    #[test]
    fn ts_wire_form_is_unchanged() {
        // The published example and test-vector timestamp round-trips byte for byte.
        assert_eq!(
            format_rfc3339_millis(ts("2026-11-28T18:45:26.014Z")),
            "2026-11-28T18:45:26.014Z"
        );
        // Whole seconds still carry `.000`; finer precision is truncated (not rounded); offsets become UTC.
        assert_eq!(
            format_rfc3339_millis(ts("2026-11-28T18:45:26Z")),
            "2026-11-28T18:45:26.000Z"
        );
        assert_eq!(
            format_rfc3339_millis(ts("2026-11-28T18:45:26.0149999Z")),
            "2026-11-28T18:45:26.014Z"
        );
        assert_eq!(
            format_rfc3339_millis(ts("2026-11-28T19:45:26.014+01:00")),
            "2026-11-28T18:45:26.014Z"
        );
        assert_eq!(
            format_rfc3339_millis(ts("2026-11-28T18:45:26.123456789Z")),
            "2026-11-28T18:45:26.123Z"
        );
        assert_eq!(
            format_rfc3339_millis(ts("0001-01-01T00:00:00Z")),
            "0001-01-01T00:00:00.000Z"
        );
        let now = format_rfc3339_millis(now_millis());
        assert_eq!(now.len(), 24, "{now}");
        assert_eq!(parse_rfc3339(&now).map(format_rfc3339_millis).unwrap(), now);
        for bad in [
            "yesterday",
            "2026-11-28",
            "2026-11-28T18:45:26",
            "2026-13-01T00:00:00Z",
            "",
        ] {
            assert!(parse_rfc3339(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn dates_are_strict_yyyy_mm_dd() {
        let d = parse_date("2026-11-28").unwrap();
        assert_eq!(format_date(d), "2026-11-28");
        assert_eq!(format_date(parse_date("0999-02-28").unwrap()), "0999-02-28");
        assert_eq!(
            parse_date("2028-02-29").map(format_date).as_deref(),
            Some("2028-02-29")
        );
        for bad in [
            "2026-13-01",
            "2026-02-30",
            "2026-1-01",
            "2026-01-1",
            "+2026-01-01",
            "2026/01/01",
            "26-01-01",
            "2026-01-01x",
            "２０２６-01-01",
            "",
        ] {
            assert_eq!(parse_date(bad), None, "{bad}");
        }
    }

    #[test]
    fn http_date_is_imf_fixdate() {
        assert_eq!(
            format_http_date(ts("1994-11-06T08:49:37Z")),
            "Sun, 06 Nov 1994 08:49:37 GMT"
        );
        assert_eq!(
            format_http_date(ts("2026-11-29T01:02:03.999+02:00")),
            "Sat, 28 Nov 2026 23:02:03 GMT"
        );
    }

    #[test]
    fn unix_millis_matches_the_clock() {
        let before = OffsetDateTime::now_utc();
        let ms = unix_millis_now();
        let after = OffsetDateTime::now_utc();
        let to_ms =
            |t: OffsetDateTime| i64::try_from(t.unix_timestamp_nanos() / 1_000_000).unwrap();
        assert!(to_ms(before) <= ms && ms <= to_ms(after));
    }
}
