//! Sensor-wide, per-source admission control and event budgets (issue #16).
//!
//! One [`Admission`] is shared by every decoy of a sensor. It keeps a small state record per *source*, where a source
//! is the peer address aggregated to a configurable prefix (IPv4 `/32` and IPv6 `/64` by default, so that one host
//! with a routed IPv6 prefix counts once), and enforces:
//!
//! - a **new-connection rate** per source (token bucket: `connect_burst_per_source`, refilled at
//!   `connect_per_minute_per_source`);
//! - an **event budget** per source in bytes of serialised events (token bucket: `source_burst_bytes`, refilled at
//!   `source_bytes_per_day`). Events over budget are dropped and counted before they reach the queue, and new
//!   connections from that source are refused while its budget is exhausted, so one source can never take more than
//!   `source_burst_bytes + source_bytes_per_day` of any day's spool budget;
//! - **concurrent sessions** per source and sensor-wide (`max_sessions_per_source`, `max_sessions`), across all
//!   decoys, on top of each decoy's own limits;
//! - **rejection reporting**: at most one `session.rejected` per source per `reject_report_interval_secs`, carrying
//!   the number of rejections (and over-budget events) suppressed since the previous report, and sensor-wide at most
//!   `max_reject_reports_per_minute` reports, so a flood from many sources cannot flood the spool either.
//!
//! Memory is bounded: the table holds at most `max_tracked_sources` records. When it is full, the least recently
//! used record with no open session is evicted (its counters start afresh if the source returns). A record with an
//! open session is never evicted, and `max_tracked_sources` is validated to exceed `max_sessions`, so there is always
//! an evictable record. Every operation is one short critical section: a hash lookup plus an ordered-map update.

use std::collections::{BTreeMap, HashMap};
use std::net::IpAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use chimera_event::RejectReason;
use tokio::time::Instant;

use crate::config::LimitsConfig;
use crate::limits::lock;

/// A source is refused new sessions while its event budget holds less than this many bytes (about one short
/// session's worth of events).
pub const ADMIT_MIN_BUDGET_BYTES: f64 = 2048.0;

/// A peer address aggregated to the configured prefix length. IPv4-mapped IPv6 addresses count as IPv4.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum SourceKey {
    V4(u32),
    V6(u128),
}

impl SourceKey {
    pub fn new(ip: IpAddr, ipv4_prefix_len: u8, ipv6_prefix_len: u8) -> Self {
        match ip.to_canonical() {
            IpAddr::V4(v4) => Self::V4(u32::from(v4) & mask32(ipv4_prefix_len)),
            IpAddr::V6(v6) => Self::V6(u128::from(v6) & mask128(ipv6_prefix_len)),
        }
    }
}

fn mask32(len: u8) -> u32 {
    match len {
        0 => 0,
        l if l >= 32 => u32::MAX,
        l => u32::MAX << (32 - u32::from(l)),
    }
}

fn mask128(len: u8) -> u128 {
    match len {
        0 => 0,
        l if l >= 128 => u128::MAX,
        l => u128::MAX << (128 - u32::from(l)),
    }
}

/// The parameters of an [`Admission`], taken from a validated [`LimitsConfig`].
#[derive(Debug, Clone)]
struct Params {
    max_sessions: usize,
    max_sessions_per_source: usize,
    connect_burst: f64,
    connect_per_sec: f64,
    budget_burst: f64,
    budget_per_sec: f64,
    max_tracked: usize,
    ipv4_prefix_len: u8,
    ipv6_prefix_len: u8,
    report_interval: Duration,
    reports_burst: f64,
    reports_per_sec: f64,
}

impl From<&LimitsConfig> for Params {
    #[allow(clippy::cast_precision_loss)]
    fn from(c: &LimitsConfig) -> Self {
        Self {
            max_sessions: c.max_sessions,
            max_sessions_per_source: c.max_sessions_per_source,
            connect_burst: f64::from(c.connect_burst_per_source),
            connect_per_sec: f64::from(c.connect_per_minute_per_source) / 60.0,
            budget_burst: c.source_burst_bytes as f64,
            budget_per_sec: c.source_bytes_per_day as f64 / 86_400.0,
            max_tracked: c.max_tracked_sources.max(1),
            ipv4_prefix_len: c.ipv4_prefix_len,
            ipv6_prefix_len: c.ipv6_prefix_len,
            report_interval: Duration::from_secs(c.reject_report_interval_secs),
            reports_burst: f64::from(c.max_reject_reports_per_minute),
            reports_per_sec: f64::from(c.max_reject_reports_per_minute) / 60.0,
        }
    }
}

struct Entry {
    /// Open sessions of this source (all decoys).
    active: usize,
    connect_tokens: f64,
    budget_bytes: f64,
    refilled: Instant,
    last_report: Option<Instant>,
    /// Rejections not reported since the previous report.
    suppressed: u64,
    /// Events dropped by the event budget since the previous report.
    events_dropped: u64,
    /// Position in the LRU order.
    seq: u64,
}

struct Table {
    entries: HashMap<SourceKey, Entry>,
    /// LRU order: sequence number of last use -> source.
    lru: BTreeMap<u64, SourceKey>,
    next_seq: u64,
    active_total: usize,
    report_tokens: f64,
    report_refilled: Instant,
}

/// Counters for the metrics issue (#25). All monotonic.
#[derive(Debug, Default)]
pub struct AdmissionStats {
    pub rejected_rate_limit: AtomicU64,
    pub rejected_event_budget: AtomicU64,
    pub rejected_per_source: AtomicU64,
    pub rejected_global: AtomicU64,
    /// Events dropped because their source's event budget was exhausted.
    pub events_dropped_budget: AtomicU64,
    /// `session.rejected` reports withheld by the sensor-wide report cap (counted into the source's `suppressed`).
    pub reports_capped: AtomicU64,
    /// Source records evicted because the table was full.
    pub sources_evicted: AtomicU64,
    /// Connections a decoy's own session limits refused (`max_sessions`, `max_sessions_per_source` of the decoy's
    /// table) after the sensor-wide checks admitted them.
    pub rejected_decoy_limit: AtomicU64,
}

/// What a `session.rejected` event should carry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RejectionReport {
    pub suppressed: u64,
    pub events_dropped: u64,
}

pub struct Admission {
    params: Params,
    table: Mutex<Table>,
    stats: AdmissionStats,
}

/// Held for the lifetime of an admitted session; releases its concurrency slots when dropped.
pub struct AdmissionGuard {
    admission: Arc<Admission>,
    key: SourceKey,
}

impl Drop for AdmissionGuard {
    fn drop(&mut self) {
        let mut t = lock(&self.admission.table);
        t.active_total = t.active_total.saturating_sub(1);
        if let Some(e) = t.entries.get_mut(&self.key) {
            e.active = e.active.saturating_sub(1);
        }
    }
}

impl Admission {
    /// Build from a validated [`LimitsConfig`].
    pub fn new(config: &LimitsConfig) -> Self {
        let params = Params::from(config);
        let now = Instant::now();
        Self {
            table: Mutex::new(Table {
                entries: HashMap::new(),
                lru: BTreeMap::new(),
                next_seq: 0,
                active_total: 0,
                report_tokens: params.reports_burst,
                report_refilled: now,
            }),
            params,
            stats: AdmissionStats::default(),
        }
    }

    pub fn stats(&self) -> &AdmissionStats {
        &self.stats
    }

    /// The aggregated source of `ip`.
    pub fn key(&self, ip: IpAddr) -> SourceKey {
        SourceKey::new(ip, self.params.ipv4_prefix_len, self.params.ipv6_prefix_len)
    }

    /// Source records currently held (never more than `max_tracked_sources`).
    pub fn tracked_sources(&self) -> usize {
        lock(&self.table).entries.len()
    }

    /// Admit a new connection from `ip`, or say why not. Cheap: one critical section, no allocation for a known
    /// source.
    pub fn admit(
        self: &Arc<Self>,
        ip: IpAddr,
        now: Instant,
    ) -> Result<AdmissionGuard, RejectReason> {
        let key = self.key(ip);
        let p = &self.params;
        let mut guard = lock(&self.table);
        let t = &mut *guard;
        let active_total = t.active_total;
        let Some(e) = self.touch(t, key, now) else {
            // Unreachable while max_tracked_sources > max_sessions (validated), but stay safe.
            self.stats.rejected_global.fetch_add(1, Ordering::Relaxed);
            return Err(RejectReason::GlobalLimit);
        };
        let reject = |stat: &AtomicU64, reason| {
            stat.fetch_add(1, Ordering::Relaxed);
            Err(reason)
        };
        if e.connect_tokens < 1.0 {
            return reject(&self.stats.rejected_rate_limit, RejectReason::RateLimit);
        }
        e.connect_tokens -= 1.0;
        if e.budget_bytes < ADMIT_MIN_BUDGET_BYTES.min(p.budget_burst) {
            return reject(&self.stats.rejected_event_budget, RejectReason::EventBudget);
        }
        if e.active >= p.max_sessions_per_source {
            return reject(
                &self.stats.rejected_per_source,
                RejectReason::PerSourceLimit,
            );
        }
        if active_total >= p.max_sessions {
            return reject(&self.stats.rejected_global, RejectReason::GlobalLimit);
        }
        e.active += 1;
        t.active_total += 1;
        Ok(AdmissionGuard {
            admission: Arc::clone(self),
            key,
        })
    }

    /// Charge an event of `bytes` (serialised, with its newline) to the budget of `ip`. Returns `false` when the
    /// event must be dropped because the source's budget is exhausted (the drop is counted).
    pub fn charge_event(&self, ip: IpAddr, bytes: usize, now: Instant) -> bool {
        let key = self.key(ip);
        let mut guard = lock(&self.table);
        let Some(e) = self.touch(&mut guard, key, now) else {
            return true;
        };
        #[allow(clippy::cast_precision_loss)]
        let cost = bytes as f64;
        if e.budget_bytes >= cost {
            e.budget_bytes -= cost;
            true
        } else {
            e.events_dropped += 1;
            self.stats
                .events_dropped_budget
                .fetch_add(1, Ordering::Relaxed);
            false
        }
    }

    /// Record a rejected connection from `ip`. Returns the report to emit now, or `None` when this rejection is
    /// suppressed (counted, and carried by the source's next report).
    pub fn record_rejection(&self, ip: IpAddr, now: Instant) -> Option<RejectionReport> {
        let key = self.key(ip);
        let p = &self.params;
        let mut guard = lock(&self.table);
        let t = &mut *guard;
        // Sensor-wide report bucket.
        let elapsed = now
            .saturating_duration_since(t.report_refilled)
            .as_secs_f64();
        t.report_tokens = (t.report_tokens + elapsed * p.reports_per_sec).min(p.reports_burst);
        t.report_refilled = now;
        let mut report_tokens = t.report_tokens;
        let e = self.touch(t, key, now)?;
        if e.last_report
            .is_some_and(|last| now.saturating_duration_since(last) < p.report_interval)
        {
            e.suppressed += 1;
            return None;
        }
        if report_tokens < 1.0 {
            e.suppressed += 1;
            self.stats.reports_capped.fetch_add(1, Ordering::Relaxed);
            return None;
        }
        report_tokens -= 1.0;
        e.last_report = Some(now);
        let report = RejectionReport {
            suppressed: std::mem::take(&mut e.suppressed),
            events_dropped: std::mem::take(&mut e.events_dropped),
        };
        t.report_tokens = report_tokens;
        Some(report)
    }

    /// Find or create the record for `key`, refill its buckets and mark it most recently used. Evicts the least
    /// recently used idle record when the table is full. `None` only if every record has an open session.
    fn touch<'t>(&self, t: &'t mut Table, key: SourceKey, now: Instant) -> Option<&'t mut Entry> {
        let p = &self.params;
        let seq = t.next_seq;
        t.next_seq += 1;
        if let Some(old) = t.entries.get(&key).map(|e| e.seq) {
            t.lru.remove(&old);
        } else {
            if t.entries.len() >= p.max_tracked {
                let victim = t
                    .lru
                    .iter()
                    .find(|(_, k)| t.entries.get(*k).is_none_or(|e| e.active == 0))
                    .map(|(s, k)| (*s, *k));
                let (vseq, vkey) = victim?;
                t.lru.remove(&vseq);
                t.entries.remove(&vkey);
                self.stats.sources_evicted.fetch_add(1, Ordering::Relaxed);
            }
            t.entries.insert(
                key,
                Entry {
                    active: 0,
                    connect_tokens: p.connect_burst,
                    budget_bytes: p.budget_burst,
                    refilled: now,
                    last_report: None,
                    suppressed: 0,
                    events_dropped: 0,
                    seq,
                },
            );
        }
        t.lru.insert(seq, key);
        let e = t.entries.get_mut(&key)?;
        e.seq = seq;
        let elapsed = now.saturating_duration_since(e.refilled).as_secs_f64();
        e.connect_tokens = (e.connect_tokens + elapsed * p.connect_per_sec).min(p.connect_burst);
        e.budget_bytes = (e.budget_bytes + elapsed * p.budget_per_sec).min(p.budget_burst);
        e.refilled = now;
        Some(e)
    }
}

/// Serialised size of `value` as one JSON Lines record (including the newline), without allocating.
pub fn json_line_len<T: serde::Serialize>(value: &T) -> usize {
    struct Counter(usize);
    impl std::io::Write for Counter {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.0 += buf.len();
            Ok(buf.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    let mut c = Counter(0);
    match serde_json::to_writer(&mut c, value) {
        Ok(()) => c.0 + 1,
        // Unserialisable events are dropped by the spool writer anyway; charge nothing.
        Err(_) => 0,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, Ipv6Addr};

    const A: IpAddr = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 1));
    const B: IpAddr = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 2));

    fn limits() -> LimitsConfig {
        LimitsConfig {
            max_sessions: 4,
            max_sessions_per_source: 2,
            connect_burst_per_source: 3,
            connect_per_minute_per_source: 60,
            source_burst_bytes: 64 * 1024,
            source_bytes_per_day: 86_400 * 1024,
            max_tracked_sources: 8,
            reject_report_interval_secs: 60,
            max_reject_reports_per_minute: 1000,
            ..LimitsConfig::default()
        }
    }

    fn adm(c: &LimitsConfig) -> Arc<Admission> {
        Arc::new(Admission::new(c))
    }

    fn secs(s: f64) -> Duration {
        Duration::from_secs_f64(s)
    }

    #[test]
    fn burst_limit_then_recovery_after_refill() {
        let a = adm(&limits());
        let t0 = Instant::now();
        for _ in 0..3 {
            drop(a.admit(A, t0).unwrap());
        }
        assert_eq!(a.admit(A, t0).err(), Some(RejectReason::RateLimit));
        assert_eq!(
            a.admit(A, t0 + secs(0.5)).err(),
            Some(RejectReason::RateLimit)
        );
        // Other sources are unaffected.
        drop(a.admit(B, t0).unwrap());
        // One token per second refills: a legitimate session gets through after the window.
        drop(a.admit(A, t0 + secs(1.01)).unwrap());
        assert_eq!(
            a.admit(A, t0 + secs(1.02)).err(),
            Some(RejectReason::RateLimit)
        );
        // Never more than the burst after a long idle period.
        let later = t0 + secs(3600.0);
        for _ in 0..3 {
            drop(a.admit(A, later).unwrap());
        }
        assert_eq!(a.admit(A, later).err(), Some(RejectReason::RateLimit));
        assert_eq!(a.stats().rejected_rate_limit.load(Ordering::Relaxed), 4);
    }

    #[test]
    fn concurrent_cap_per_source() {
        let c = LimitsConfig {
            connect_burst_per_source: 100,
            ..limits()
        };
        let a = adm(&c);
        let t0 = Instant::now();
        let g1 = a.admit(A, t0).unwrap();
        let _g2 = a.admit(A, t0).unwrap();
        assert_eq!(a.admit(A, t0).err(), Some(RejectReason::PerSourceLimit));
        drop(g1);
        let _g3 = a.admit(A, t0).unwrap();
    }

    #[test]
    fn global_cap_across_sources() {
        let c = LimitsConfig {
            connect_burst_per_source: 100,
            ..limits()
        };
        let a = adm(&c);
        let t0 = Instant::now();
        let ip = |i: u8| IpAddr::V4(Ipv4Addr::new(198, 51, 100, i));
        let guards: Vec<_> = (1..=4).map(|i| a.admit(ip(i), t0).unwrap()).collect();
        assert_eq!(a.admit(ip(5), t0).err(), Some(RejectReason::GlobalLimit));
        drop(guards);
        let _g = a.admit(ip(5), t0).unwrap();
    }

    #[test]
    fn entry_cap_evicts_lru_idle_sources_but_never_open_sessions() {
        let c = LimitsConfig {
            connect_burst_per_source: 1,
            ..limits()
        };
        let a = adm(&c);
        let t0 = Instant::now();
        let held = a.admit(A, t0).unwrap();
        // Spray many distinct sources: the table stays bounded.
        for i in 0..10_000u32 {
            let ip = IpAddr::V4(Ipv4Addr::from(0xC633_0000 + i));
            let _ = a.admit(ip, t0);
            assert!(a.tracked_sources() <= 8);
        }
        assert!(a.stats().sources_evicted.load(Ordering::Relaxed) >= 9_000);
        // A's record (open session) survived: its spent token is still spent, and its slot is still held.
        assert_eq!(a.admit(A, t0).err(), Some(RejectReason::RateLimit));
        drop(held);
        let t = lock(&a.table);
        assert_eq!(t.active_total, 0);
        assert_eq!(t.entries.len(), t.lru.len());
    }

    #[test]
    fn recently_used_source_is_not_evicted_by_a_spray() {
        let c = LimitsConfig {
            connect_burst_per_source: 1,
            ..limits()
        };
        let a = adm(&c);
        let t0 = Instant::now();
        drop(a.admit(A, t0).unwrap());
        for i in 0..100u32 {
            let ip = IpAddr::V4(Ipv4Addr::from(0xC633_0000 + i));
            let _ = a.admit(ip, t0);
            // A keeps knocking, so it stays recently used and keeps its (empty) bucket.
            assert_eq!(a.admit(A, t0).err(), Some(RejectReason::RateLimit));
        }
    }

    #[test]
    fn rejection_reports_are_aggregated_per_source_per_interval() {
        let a = adm(&limits());
        let t0 = Instant::now();
        let r = |s, d| {
            Some(RejectionReport {
                suppressed: s,
                events_dropped: d,
            })
        };
        assert_eq!(a.record_rejection(A, t0), r(0, 0));
        assert_eq!(a.record_rejection(A, t0 + secs(1.0)), None);
        assert_eq!(a.record_rejection(A, t0 + secs(2.0)), None);
        assert_eq!(a.record_rejection(B, t0 + secs(2.0)), r(0, 0));
        assert_eq!(a.record_rejection(A, t0 + secs(61.0)), r(2, 0));
        assert_eq!(a.record_rejection(A, t0 + secs(62.0)), None);
    }

    #[test]
    fn sensor_wide_report_cap_folds_into_suppressed() {
        let c = LimitsConfig {
            max_reject_reports_per_minute: 2,
            max_tracked_sources: 64,
            ..limits()
        };
        let a = adm(&c);
        let t0 = Instant::now();
        let ip = |i: u8| IpAddr::V4(Ipv4Addr::new(198, 51, 100, i));
        let reports = (1..=20)
            .filter(|i| a.record_rejection(ip(*i), t0).is_some())
            .count();
        assert_eq!(reports, 2, "at most the sensor-wide cap is reported");
        assert_eq!(a.stats().reports_capped.load(Ordering::Relaxed), 18);
        // The capped source is reported once the cap refills, carrying its suppressed count.
        assert_eq!(
            a.record_rejection(ip(3), t0 + secs(30.0)),
            Some(RejectionReport {
                suppressed: 1,
                events_dropped: 0
            })
        );
    }

    #[test]
    fn ipv6_sources_aggregate_to_the_configured_prefix() {
        let c = LimitsConfig {
            connect_burst_per_source: 2,
            ..limits()
        };
        let a = adm(&c);
        let t0 = Instant::now();
        let v6 = |s: &str| IpAddr::V6(s.parse::<Ipv6Addr>().unwrap());
        drop(a.admit(v6("2001:db8:1:2::1"), t0).unwrap());
        drop(a.admit(v6("2001:db8:1:2:ffff::9"), t0).unwrap());
        // Same /64: same bucket.
        assert_eq!(
            a.admit(v6("2001:db8:1:2:abcd::1"), t0).err(),
            Some(RejectReason::RateLimit)
        );
        // Neighbouring /64: its own bucket.
        drop(a.admit(v6("2001:db8:1:3::1"), t0).unwrap());

        // With /128, each address is its own source.
        let per_addr = adm(&LimitsConfig {
            ipv6_prefix_len: 128,
            ..c.clone()
        });
        for i in 0..5u16 {
            let ip = IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 1, 2, 0, 0, 0, i));
            drop(per_addr.admit(ip, t0).unwrap());
        }
        // IPv4 aggregation is configurable too.
        let v4_24 = adm(&LimitsConfig {
            ipv4_prefix_len: 24,
            ..c
        });
        drop(v4_24.admit(A, t0).unwrap());
        drop(v4_24.admit(B, t0).unwrap());
        assert_eq!(v4_24.admit(A, t0).err(), Some(RejectReason::RateLimit));
    }

    #[test]
    fn ipv4_mapped_ipv6_counts_as_ipv4() {
        let mapped = IpAddr::V6(Ipv4Addr::new(203, 0, 113, 1).to_ipv6_mapped());
        assert_eq!(SourceKey::new(mapped, 32, 64), SourceKey::new(A, 32, 64));
        assert_eq!(
            SourceKey::new("2001:db8::1".parse().unwrap(), 32, 64),
            SourceKey::new("2001:db8::ffff:1".parse().unwrap(), 32, 64)
        );
        assert_eq!(mask32(0), 0);
        assert_eq!(mask128(128), u128::MAX);
    }

    #[test]
    fn event_budget_drops_events_and_refuses_sessions_until_refilled() {
        let a = adm(&limits()); // 64 KiB burst, 1 KiB/s refill
        let t0 = Instant::now();
        let mut sent = 0;
        while a.charge_event(A, 1000, t0) {
            sent += 1;
        }
        assert_eq!(sent, 65);
        assert!(!a.charge_event(A, 1000, t0));
        // Another source has its own budget.
        assert!(a.charge_event(B, 1000, t0));
        assert_eq!(a.admit(A, t0).err(), Some(RejectReason::EventBudget));
        // The next report carries the dropped-event count.
        assert_eq!(
            a.record_rejection(A, t0),
            Some(RejectionReport {
                suppressed: 0,
                events_dropped: 2
            })
        );
        // After the budget refills, sessions and events get through again.
        let later = t0 + secs(3.0);
        drop(a.admit(A, later).unwrap());
        assert!(a.charge_event(A, 1000, later));
    }

    #[test]
    fn json_line_len_matches_serialisation() {
        let v = serde_json::json!({"a": "b\u{1}", "n": [1, 2, 3]});
        assert_eq!(json_line_len(&v), serde_json::to_vec(&v).unwrap().len() + 1);
    }
}
