# Runtime metrics

Both binaries keep counters (#25). Operators can read them in three ways:

- **A local endpoint** (`[metrics] listen`): Prometheus text format 0.0.4 at `GET /metrics` (`HEAD` too). Off by
  default. It must be a loopback address unless `[metrics] expose = true`, the same explicit opt-in as the decoys
  (#15). An exposed endpoint is named in a warning at startup (and, for the sensor, by `check-config`). It answers one scrape at a time,
  reads at most 8 KiB of request with a 5 s timeout, and serves no other path than `/metrics` and `/healthz`.
- **Liveness** (#27): `GET /healthz` (`HEAD` too) on the same endpoint answers `200` with the body `ok` while the
  process is running. It carries no state and is meant for a local supervisor or container health check. It is not a
  readiness check: decoys log `decoy listening` once they accept connections.
- **Periodic logs** (`[metrics] log_interval_secs`, 10 to 86400, 0 = off, the default): one `info` line with target
  `chimera::metrics` and a `metrics` field holding every non-zero sample (`name{label="v"}=value`).
- **Shutdown totals**: the sensor logs its counters when it stops, as before; the shipper logs them once more
  (the same `metrics` line) when it stops.

Metrics carry counters and gauges only: never event content, addresses, user names or keys. Nothing in either binary
connects anywhere to deliver them (#18); something on the host has to scrape the endpoint or read the logs.

Counters restart from 0 when a process restarts (`chimera_sensor_start_time_seconds` shows when). Use Prometheus
`rate()` and `increase()`, which handle resets.

## Sensor (`chimera-sensor`, `chimera.toml`)

```toml
[metrics]
listen = "127.0.0.1:9464"
log_interval_secs = 300
```

`metrics.listen` must differ from every decoy's listen address.

| Metric | Type | Labels | Meaning |
| --- | --- | --- | --- |
| `chimera_sensor_start_time_seconds` | gauge | | Unix time the sensor started |
| `chimera_sensor_events_written_total` | counter | `decoy`, `kind` | Events written to the spool. Sessions started, rejections reported and auth attempts per decoy are the `session.start`, `session.rejected` and `auth.attempt` series. Sensor-wide events have `decoy="sensor"`. |
| `chimera_sensor_events_dropped_total` | counter | `reason` | Events that never reached the spool: `queue_full` (the writer fell behind), `daily_cap` (`spool.max_daily_bytes`), `error` (could not be serialised, signed or written), `oversized` (over 64 KiB, #71), `budget` (the source's event budget, #16) |
| `chimera_sensor_events_dropped_oversized_unreported_total` | counter | | Oversized drops no `session.end` reports (#86); `sensor.health` reports them when it is on |
| `chimera_sensor_sign_failures_total` | counter | | Events that could not be signed (also in `reason="error"`) |
| `chimera_sensor_connections_rejected_total` | counter | `reason` | Connections refused: `rate_limit`, `event_budget`, `per_source_limit`, `global_limit` (sensor-wide limits, #16) and `decoy_limit` (a decoy's own `max_sessions` or `max_sessions_per_source`) |
| `chimera_sensor_reject_reports_suppressed_total` | counter | | `session.rejected` reports withheld by the sensor-wide report cap (the source's next report counts them in `suppressed`) |
| `chimera_sensor_sources_evicted_total` | counter | | Source records evicted because the admission table was full |
| `chimera_sensor_sources_tracked` | gauge | | Source records the admission table holds |
| `chimera_sensor_queue_depth` | gauge | | Events waiting for the spool writer |
| `chimera_sensor_queue_capacity` | gauge | | `sensor.queue_capacity` |
| `chimera_sensor_spool_bytes_written_total` | counter | | Bytes appended to spool files |
| `chimera_sensor_spool_today_bytes` | gauge | | Size of the current day's spool file |
| `chimera_sensor_retention_deleted_files_total` | counter | | Spool files deleted by retention |
| `chimera_sensor_retention_pruned_unshipped_files_total` | counter | | Unshipped spool files deleted by the hard ceiling: their records never reached the SIEM |
| `chimera_sensor_retention_pruned_unshipped_bytes_total` | counter | | Bytes of those files |
| `chimera_sensor_retention_held_files` | gauge | | Files past `retention_days` kept because they are not shipped yet |
| `chimera_sensor_ship_cursor_errors_total` | counter | | Retention runs that could not read the shipper cursor |

Alert on any increase of `events_dropped_total` with `reason` `error` or `oversized`, of `sign_failures_total`, and
of `retention_pruned_unshipped_files_total`; `queue_full` and `daily_cap` drops mean the sensor is overloaded or the
cap is too small.

### The `sensor.health` event

With `[health] event_interval_secs` (60 to 86400; **on by default every 300 s**, 0 turns it off; #123, agreed with
the SIEM), the sensor also reports lost events in its own event stream as `sensor.health` events, which reach the SIEM like any
other event. Each one carries the drops since the previous report: queue full, daily cap, errors, oversized drops no
`session.end` reports, and budget drops. The SIEM has agreed the mapping (`low`, `deception.sensor.health`, health
view only, never correlation, alerts or response) and the counter set (field rev 1). See EVENT_SCHEMA.md for the format and SIEM_MAPPING.md for the strict parse rules.

## Shipper (`chimera-ship`, `chimera-ship.toml`)

```toml
[metrics]
listen = "127.0.0.1:9465"
log_interval_secs = 300
```

The endpoint and the logs run only while shipping is enabled.

| Metric | Type | Labels | Meaning |
| --- | --- | --- | --- |
| `chimera_ship_batches_delivered_total` | counter | | Batches the SIEM confirmed |
| `chimera_ship_records_delivered_total` | counter | | Records in those batches |
| `chimera_ship_delivery_failures_total` | counter | | Batches not confirmed (resent after reconnecting) |
| `chimera_ship_connect_failures_total` | counter | | Failed connection attempts to the SIEM |
| `chimera_ship_records_skipped_total` | counter | `reason` | Spool records not sent: `invalid`, `oversized`, `truncated`, `foreign_sensor` (another sensor's record), `unsigned_production` |
| `chimera_ship_missing_files_total` | counter | | Spool files deleted before they were fully shipped |
| `chimera_ship_normalised_omit_total` | counter | | Records sent with password mode `omit` rewritten to `none` |
| `chimera_ship_backlog_bytes` | gauge | | Spool bytes after the committed cursor, not yet confirmed by the SIEM (#130) |
| `chimera_ship_backlog_files` | gauge | | Spool files with bytes after the committed cursor |

Alert on any increase of `records_skipped_total` with `reason` `foreign_sensor` or `unsigned_production`, and of
`missing_files_total`.

The backlog gauges are measured from file sizes (no spool content is read) each time the shipper reads the spool,
that is every `poll_interval_ms` when idle and before each batch. They include a line the sensor is still writing,
so a small non-zero value is normal. A backlog that keeps growing while `records_delivered_total` stays flat means
the shipper cannot deliver (check `connect_failures_total` and `delivery_failures_total`); left alone, sensor
retention will eventually delete unshipped files (`missing_files_total`).
