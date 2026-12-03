//! The shipper's metrics endpoint (#25): off by default, loopback, every `ShipStats` counter. Local only.

#![allow(clippy::unwrap_used)]

use std::io::{Read, Write};
use std::sync::Arc;
use std::sync::atomic::Ordering;

use chimera_ship::config::{Config, MetricsConfig};
use chimera_ship::shipper::ShipStats;

fn scrape(addr: std::net::SocketAddr) -> String {
    let mut s = std::net::TcpStream::connect(addr).unwrap();
    s.write_all(b"GET /metrics HTTP/1.1\r\n\r\n").unwrap();
    let mut out = String::new();
    s.read_to_string(&mut out).unwrap();
    assert!(
        out.starts_with("HTTP/1.1 200 OK\r\n"),
        "expected 200 OK from the metrics endpoint"
    );
    out.split_once("\r\n\r\n").unwrap().1.to_owned()
}

#[tokio::test]
async fn metrics_endpoint_serves_the_ship_counters() {
    // Find a free loopback port, then let the shipper bind it.
    let addr = std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap();
    let config = Config::parse(&format!(
        "[metrics]\nlisten = \"{addr}\"\nlog_interval_secs = 10\n"
    ))
    .unwrap();
    let stats = Arc::new(ShipStats::default());
    let _tasks = chimera_ship::start_metrics(&config.metrics, &stats).unwrap();
    stats.records_delivered.fetch_add(64, Ordering::Relaxed);
    stats.skipped_foreign_sensor.fetch_add(3, Ordering::Relaxed);
    stats
        .skipped_unsigned_production
        .fetch_add(1, Ordering::Relaxed);
    let body = tokio::task::spawn_blocking(move || scrape(addr))
        .await
        .unwrap();
    for line in [
        "chimera_ship_records_delivered_total 64",
        "chimera_ship_records_skipped_total{reason=\"foreign_sensor\"} 3",
        "chimera_ship_records_skipped_total{reason=\"unsigned_production\"} 1",
        "chimera_ship_connect_failures_total 0",
    ] {
        assert!(
            body.lines().any(|l| l == line),
            "missing `{line}` in the scraped metrics"
        );
    }
}

#[test]
fn no_endpoint_and_no_logs_by_default() {
    let c = Config::parse("").unwrap();
    assert!(c.metrics.listen.is_none() && c.metrics.log_interval().is_none());
    assert_eq!(c.metrics.listen, MetricsConfig::default().listen);
}
