//! The sensor's runtime metrics (#25): every counter the sensor keeps, as Prometheus text for the optional local
//! endpoint (`[metrics] listen`) and for periodic logs (`[metrics] log_interval_secs`). See `docs/METRICS.md`.
//!
//! Counters only: no event content, addresses or credentials. Nothing here connects anywhere (#18).

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use chimera_event::metrics::{Family, Sample, compact, render};

use crate::admission::Admission;
use crate::sink::QueueProbe;
use crate::spool::SpoolStats;

/// Everything the metrics read. Cheap to clone; reading never blocks the decoys.
#[derive(Clone)]
pub struct SensorMetrics {
    spool: Arc<SpoolStats>,
    admission: Arc<Admission>,
    queue: QueueProbe,
    started_unix_secs: u64,
}

fn get(c: &AtomicU64) -> u64 {
    c.load(Ordering::Relaxed)
}

impl SensorMetrics {
    pub fn new(spool: Arc<SpoolStats>, admission: Arc<Admission>, queue: QueueProbe) -> Self {
        Self {
            spool,
            admission,
            queue,
            started_unix_secs: SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_or(0, |d| d.as_secs()),
        }
    }

    /// Every metric family, in a fixed order.
    pub fn families(&self) -> Vec<Family> {
        let s = &self.spool;
        let a = self.admission.stats();
        let written: Vec<Sample> = s
            .written_by()
            .into_iter()
            .map(|((decoy, kind), n)| Sample {
                labels: vec![("decoy", decoy), ("kind", kind.to_owned())],
                value: n,
            })
            .collect();
        vec![
            Family::gauge(
                "chimera_sensor_start_time_seconds",
                "Unix time the sensor started.",
                vec![Sample::plain(self.started_unix_secs)],
            ),
            Family::counter(
                "chimera_sensor_events_written_total",
                "Events written to the spool, by decoy and kind (sensor-wide events have decoy \"sensor\").",
                written,
            ),
            Family::counter(
                "chimera_sensor_events_dropped_total",
                "Events dropped before reaching the spool, by reason.",
                vec![
                    Sample::labelled("reason", "queue_full", self.queue.dropped()),
                    Sample::labelled("reason", "daily_cap", get(&s.dropped_cap)),
                    Sample::labelled("reason", "error", get(&s.dropped_error)),
                    Sample::labelled("reason", "oversized", get(&s.dropped_oversized)),
                    Sample::labelled("reason", "budget", get(&a.events_dropped_budget)),
                ],
            ),
            Family::counter(
                "chimera_sensor_events_dropped_oversized_unreported_total",
                "Oversized drops no session.end reports (reported by sensor.health when it is on).",
                vec![Sample::plain(get(&s.oversized_unreported))],
            ),
            Family::counter(
                "chimera_sensor_sign_failures_total",
                "Events that could not be signed (also in events_dropped_total{reason=\"error\"}).",
                vec![Sample::plain(get(&s.sign_failures))],
            ),
            Family::counter(
                "chimera_sensor_connections_rejected_total",
                "Connections refused by the sensor-wide or a decoy's own limits, by reason.",
                vec![
                    Sample::labelled("reason", "rate_limit", get(&a.rejected_rate_limit)),
                    Sample::labelled("reason", "event_budget", get(&a.rejected_event_budget)),
                    Sample::labelled("reason", "per_source_limit", get(&a.rejected_per_source)),
                    Sample::labelled("reason", "global_limit", get(&a.rejected_global)),
                    Sample::labelled("reason", "decoy_limit", get(&a.rejected_decoy_limit)),
                ],
            ),
            Family::counter(
                "chimera_sensor_reject_reports_suppressed_total",
                "session.rejected reports withheld by the sensor-wide report cap.",
                vec![Sample::plain(get(&a.reports_capped))],
            ),
            Family::counter(
                "chimera_sensor_sources_evicted_total",
                "Source records evicted because the admission table was full.",
                vec![Sample::plain(get(&a.sources_evicted))],
            ),
            Family::gauge(
                "chimera_sensor_sources_tracked",
                "Source records the admission table holds.",
                vec![Sample::plain(self.admission.tracked_sources() as u64)],
            ),
            Family::gauge(
                "chimera_sensor_queue_depth",
                "Events waiting for the spool writer.",
                vec![Sample::plain(self.queue.depth() as u64)],
            ),
            Family::gauge(
                "chimera_sensor_queue_capacity",
                "Capacity of the queue to the spool writer (sensor.queue_capacity).",
                vec![Sample::plain(self.queue.capacity() as u64)],
            ),
            Family::counter(
                "chimera_sensor_spool_bytes_written_total",
                "Bytes appended to spool files.",
                vec![Sample::plain(get(&s.bytes_written))],
            ),
            Family::gauge(
                "chimera_sensor_spool_today_bytes",
                "Size of the current day's spool file.",
                vec![Sample::plain(get(&s.today_bytes))],
            ),
            Family::counter(
                "chimera_sensor_retention_deleted_files_total",
                "Spool files deleted by retention.",
                vec![Sample::plain(get(&s.retention_deleted_files))],
            ),
            Family::counter(
                "chimera_sensor_retention_pruned_unshipped_files_total",
                "Unshipped spool files deleted by the hard ceiling; their records never reached the SIEM.",
                vec![Sample::plain(get(&s.pruned_unshipped_files))],
            ),
            Family::counter(
                "chimera_sensor_retention_pruned_unshipped_bytes_total",
                "Bytes of unshipped spool files deleted by the hard ceiling.",
                vec![Sample::plain(get(&s.pruned_unshipped_bytes))],
            ),
            Family::gauge(
                "chimera_sensor_retention_held_files",
                "Spool files past retention_days kept because they are not shipped yet.",
                vec![Sample::plain(get(&s.retention_held_files))],
            ),
            Family::counter(
                "chimera_sensor_ship_cursor_errors_total",
                "Retention runs that could not read the shipper cursor.",
                vec![Sample::plain(get(&s.ship_cursor_errors))],
            ),
        ]
    }

    /// Prometheus text exposition.
    pub fn render(&self) -> String {
        render(&self.families())
    }

    /// Non-zero samples on one line, for logs.
    pub fn compact(&self) -> String {
        compact(&self.families())
    }
}
