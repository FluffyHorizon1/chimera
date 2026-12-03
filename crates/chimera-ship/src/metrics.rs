//! The shipper's runtime metrics (#25), as Prometheus text for the optional local endpoint (`[metrics] listen`) and
//! for periodic logs (`[metrics] log_interval_secs`). Counters, plus the backlog gauges (#130). See `docs/METRICS.md`.

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use chimera_event::metrics::{Family, Sample, compact, render};

use crate::shipper::ShipStats;

fn get(c: &AtomicU64) -> u64 {
    c.load(Ordering::Relaxed)
}

/// Every metric family of `s`, in a fixed order.
pub fn families(s: &ShipStats) -> Vec<Family> {
    vec![
        Family::counter(
            "chimera_ship_batches_delivered_total",
            "Batches the SIEM confirmed.",
            vec![Sample::plain(get(&s.batches_delivered))],
        ),
        Family::counter(
            "chimera_ship_records_delivered_total",
            "Records in batches the SIEM confirmed.",
            vec![Sample::plain(get(&s.records_delivered))],
        ),
        Family::counter(
            "chimera_ship_delivery_failures_total",
            "Batches that were not confirmed (resent after reconnecting).",
            vec![Sample::plain(get(&s.delivery_failures))],
        ),
        Family::counter(
            "chimera_ship_connect_failures_total",
            "Failed connection attempts to the SIEM.",
            vec![Sample::plain(get(&s.connect_failures))],
        ),
        Family::counter(
            "chimera_ship_records_skipped_total",
            "Spool records not sent, by reason.",
            vec![
                Sample::labelled("reason", "invalid", get(&s.skipped_invalid)),
                Sample::labelled("reason", "oversized", get(&s.skipped_oversized)),
                Sample::labelled("reason", "truncated", get(&s.skipped_truncated)),
                Sample::labelled("reason", "foreign_sensor", get(&s.skipped_foreign_sensor)),
                Sample::labelled(
                    "reason",
                    "unsigned_production",
                    get(&s.skipped_unsigned_production),
                ),
            ],
        ),
        Family::counter(
            "chimera_ship_missing_files_total",
            "Spool files deleted (retention) before they were fully shipped; their remaining records never reached the SIEM.",
            vec![Sample::plain(get(&s.missing_files))],
        ),
        Family::counter(
            "chimera_ship_normalised_omit_total",
            "Records sent with password mode omit rewritten to none.",
            vec![Sample::plain(get(&s.normalised_omit))],
        ),
        Family::gauge(
            "chimera_ship_backlog_bytes",
            "Spool bytes after the committed shipper cursor, not yet confirmed by the SIEM.",
            vec![Sample::plain(get(&s.backlog_bytes))],
        ),
        Family::gauge(
            "chimera_ship_backlog_files",
            "Spool files with bytes after the committed shipper cursor.",
            vec![Sample::plain(get(&s.backlog_files))],
        ),
    ]
}

/// Prometheus text exposition of `s`.
pub fn render_stats(s: &Arc<ShipStats>) -> String {
    render(&families(s))
}

/// Non-zero samples on one line, for logs.
pub fn compact_stats(s: &ShipStats) -> String {
    compact(&families(s))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_counter_is_exposed() {
        let s = Arc::new(ShipStats::default());
        s.skipped_foreign_sensor.fetch_add(2, Ordering::Relaxed);
        s.skipped_unsigned_production
            .fetch_add(1, Ordering::Relaxed);
        s.batches_delivered.fetch_add(5, Ordering::Relaxed);
        s.backlog_bytes.store(4096, Ordering::Relaxed);
        let text = render_stats(&s);
        assert!(text.contains("chimera_ship_records_skipped_total{reason=\"foreign_sensor\"} 2\n"));
        assert!(
            text.contains("chimera_ship_records_skipped_total{reason=\"unsigned_production\"} 1\n")
        );
        assert!(text.contains("chimera_ship_batches_delivered_total 5\n"));
        assert!(text.contains(
            "# TYPE chimera_ship_backlog_bytes gauge\nchimera_ship_backlog_bytes 4096\n"
        ));
        assert!(text.contains("chimera_ship_backlog_files 0\n"));
        let samples: usize = families(&s).iter().map(|f| f.samples.len()).sum();
        // 11 counter samples and 2 gauges in ShipStats, all exposed.
        assert_eq!(samples, 13);
        assert_eq!(
            compact_stats(&s),
            "chimera_ship_batches_delivered_total=5 chimera_ship_records_skipped_total{reason=\"foreign_sensor\"}=2 \
             chimera_ship_records_skipped_total{reason=\"unsigned_production\"}=1 chimera_ship_backlog_bytes=4096"
        );
    }
}
