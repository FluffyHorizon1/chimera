//! How often one source may start a new SSH key exchange (#270).
//!
//! The key exchange is the only expensive step of an SSH session. [`crate::ssh`] already caps how many run at once
//! (`ssh.handshake_slots`, `ssh.handshake_slots_per_source`); this caps how often a source may *start* one, so a
//! source that reconnects over and over cannot keep the slots busy either.
//!
//! Two token-bucket limits apply to every key exchange, at the moment the decoy would ask for a slot:
//!
//! - **per address**: one IPv4 address (IPv4-mapped IPv6 counts as IPv4) or one whole IPv6 address
//!   (`ssh.handshake_start_burst`, refilled at `ssh.handshake_starts_per_minute`);
//! - **per IPv6 prefix**: every IPv6 address sharing the first `ssh.handshake_ipv6_prefix` bits (a /64 by default)
//!   together (`ssh.handshake_start_burst_per_prefix`, refilled at `ssh.handshake_starts_per_minute_per_prefix`).
//!   IPv4 sources are counted per address only.
//!
//! A key exchange is allowed only if both buckets hold a token, and then takes one from each, so a refusal by one
//! limit never uses up the other. A refused session ends before its key exchange, with `session.end` reason
//! `rate_limited` ([`chimera_event::EndReason::RateLimited`]).
//!
//! Memory is bounded: each of the two tables holds at most `ssh.handshake_rate_max_tracked` buckets. When a new
//! source needs room, the least recently seen bucket is forgotten (that source starts afresh with a full bucket if it
//! returns). A refused attempt also counts as being seen, so a source that keeps being refused stays tracked. Every
//! operation is one short critical section: two hash lookups and two ordered-map updates.

use std::collections::{BTreeMap, HashMap};
use std::net::IpAddr;
use std::sync::Mutex;

use tokio::time::Instant;

use crate::admission::SourceKey;
use crate::config::SshConfig;
use crate::limits::lock;

/// Default for `ssh.handshake_start_burst`: key exchanges one address may start back to back.
pub const DEFAULT_START_BURST: u32 = 10;
/// Default for `ssh.handshake_starts_per_minute`: the rate one address's bucket refills at.
pub const DEFAULT_STARTS_PER_MINUTE: u32 = 15;
/// Default for `ssh.handshake_start_burst_per_prefix`: key exchanges one IPv6 prefix may start back to back.
pub const DEFAULT_START_BURST_PER_PREFIX: u32 = 20;
/// Default for `ssh.handshake_starts_per_minute_per_prefix`: the rate one IPv6 prefix's bucket refills at.
pub const DEFAULT_STARTS_PER_MINUTE_PER_PREFIX: u32 = 30;
/// Default for `ssh.handshake_rate_max_tracked`: buckets kept in each of the two tables.
pub const DEFAULT_MAX_TRACKED: usize = 16_384;

/// A token bucket's size and refill rate.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Rate {
    burst: f64,
    per_sec: f64,
}

impl Rate {
    /// A bucket of `burst` tokens, refilled at `per_minute` tokens a minute.
    pub fn per_minute(burst: u32, per_minute: u32) -> Self {
        Self {
            burst: f64::from(burst),
            per_sec: f64::from(per_minute) / 60.0,
        }
    }
}

#[derive(Debug, Clone, Copy)]
struct Bucket {
    /// Tokens at `at`.
    tokens: f64,
    at: Instant,
    /// Position in [`Table::lru`].
    seq: u64,
}

/// Token buckets keyed by source, at most `cap` of them.
#[derive(Debug)]
struct Table {
    rate: Rate,
    cap: usize,
    buckets: HashMap<SourceKey, Bucket>,
    /// Buckets by when they were last seen, oldest first.
    lru: BTreeMap<u64, SourceKey>,
    next_seq: u64,
}

impl Table {
    fn new(rate: Rate, cap: usize) -> Self {
        Self {
            rate,
            cap: cap.max(1),
            buckets: HashMap::new(),
            lru: BTreeMap::new(),
            next_seq: 0,
        }
    }

    /// Tokens `key` holds at `now` (a full bucket for a source not tracked).
    fn level(&self, key: SourceKey, now: Instant) -> f64 {
        self.buckets.get(&key).map_or(self.rate.burst, |b| {
            let secs = now.saturating_duration_since(b.at).as_secs_f64();
            (b.tokens + secs * self.rate.per_sec).min(self.rate.burst)
        })
    }

    /// Set `key`'s bucket to `tokens` at `now` and mark it the most recently seen, forgetting the least recently seen
    /// bucket first if a new one needs room.
    fn set(&mut self, key: SourceKey, tokens: f64, now: Instant) {
        let seq = self.next_seq;
        self.next_seq += 1;
        if let Some(b) = self.buckets.get_mut(&key) {
            self.lru.remove(&b.seq);
            *b = Bucket {
                tokens,
                at: now,
                seq,
            };
        } else {
            while self.buckets.len() >= self.cap {
                let Some((_, old)) = self.lru.pop_first() else {
                    break;
                };
                self.buckets.remove(&old);
            }
            self.buckets.insert(
                key,
                Bucket {
                    tokens,
                    at: now,
                    seq,
                },
            );
        }
        self.lru.insert(seq, key);
    }

    fn len(&self) -> usize {
        self.buckets.len()
    }
}

/// Which limit refused a key exchange.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Limited {
    /// The address's own bucket is empty.
    Address,
    /// The bucket of the address's IPv6 prefix is empty.
    Prefix,
}

#[derive(Debug)]
struct Tables {
    address: Table,
    prefix: Table,
}

/// The per-address and per-IPv6-prefix key exchange start limits of one SSH decoy.
#[derive(Debug)]
pub struct HandshakeRate {
    ipv6_prefix: u8,
    tables: Mutex<Tables>,
}

impl HandshakeRate {
    /// Limits of `address` per address and `prefix` per IPv6 prefix of `ipv6_prefix` bits, each table holding at most
    /// `max_tracked` buckets.
    pub fn new(address: Rate, prefix: Rate, ipv6_prefix: u8, max_tracked: usize) -> Self {
        Self {
            ipv6_prefix,
            tables: Mutex::new(Tables {
                address: Table::new(address, max_tracked),
                prefix: Table::new(prefix, max_tracked),
            }),
        }
    }

    /// The limits a validated [`SshConfig`] sets.
    pub fn from_config(config: &SshConfig) -> Self {
        Self::new(
            Rate::per_minute(
                config.handshake_start_burst,
                config.handshake_starts_per_minute,
            ),
            Rate::per_minute(
                config.handshake_start_burst_per_prefix,
                config.handshake_starts_per_minute_per_prefix,
            ),
            config.handshake_ipv6_prefix,
            config.handshake_rate_max_tracked,
        )
    }

    /// Whether `ip` may start a key exchange at `now`. If so, it takes one token from its address's bucket and (for
    /// IPv6) one from its prefix's bucket; if not, it takes none and the limit that refused is returned.
    ///
    /// # Errors
    /// [`Limited`] when either bucket is empty.
    pub fn try_start(&self, ip: IpAddr, now: Instant) -> Result<(), Limited> {
        let ip = ip.to_canonical();
        let address_key = SourceKey::new(ip, 32, 128);
        let prefix_key = ip
            .is_ipv6()
            .then(|| SourceKey::new(ip, 32, self.ipv6_prefix));
        let mut t = lock(&self.tables);
        let address = t.address.level(address_key, now);
        let prefix = prefix_key.map(|k| (k, t.prefix.level(k, now)));
        let verdict = if address < 1.0 {
            Err(Limited::Address)
        } else if prefix.is_some_and(|(_, level)| level < 1.0) {
            Err(Limited::Prefix)
        } else {
            Ok(())
        };
        let taken = if verdict.is_ok() { 1.0 } else { 0.0 };
        t.address.set(address_key, address - taken, now);
        if let Some((key, level)) = prefix {
            t.prefix.set(key, level - taken, now);
        }
        verdict
    }

    /// Buckets tracked: (per address, per IPv6 prefix).
    pub fn tracked(&self) -> (usize, usize) {
        let t = lock(&self.tables);
        (t.address.len(), t.prefix.len())
    }
}

#[cfg(test)]
mod tests {
    use std::net::{Ipv4Addr, Ipv6Addr};
    use std::time::Duration;

    use super::*;

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    /// 3 back to back, then one every 10 s, per address; 5 back to back, then one every 5 s, per /64.
    fn limiter(max_tracked: usize) -> HandshakeRate {
        HandshakeRate::new(
            Rate::per_minute(3, 6),
            Rate::per_minute(5, 12),
            64,
            max_tracked,
        )
    }

    #[test]
    fn an_address_gets_its_burst_then_is_refused_until_its_bucket_refills() {
        let r = limiter(64);
        let t0 = Instant::now();
        for _ in 0..3 {
            assert_eq!(r.try_start(ip("192.0.2.1"), t0), Ok(()));
        }
        assert_eq!(r.try_start(ip("192.0.2.1"), t0), Err(Limited::Address));
        // Refusals take nothing: still refused a little later, allowed once a token has refilled (10 s).
        assert_eq!(
            r.try_start(ip("192.0.2.1"), t0 + Duration::from_secs(9)),
            Err(Limited::Address)
        );
        assert_eq!(
            r.try_start(ip("192.0.2.1"), t0 + Duration::from_secs(10)),
            Ok(())
        );
        assert_eq!(
            r.try_start(ip("192.0.2.1"), t0 + Duration::from_secs(10)),
            Err(Limited::Address)
        );
        // After a long quiet spell the bucket is full again, never more than full.
        let later = t0 + Duration::from_secs(3600);
        for _ in 0..3 {
            assert_eq!(r.try_start(ip("192.0.2.1"), later), Ok(()));
        }
        assert_eq!(r.try_start(ip("192.0.2.1"), later), Err(Limited::Address));
    }

    #[test]
    fn other_addresses_are_unaffected_and_ipv4_mapped_counts_as_ipv4() {
        let r = limiter(64);
        let t0 = Instant::now();
        for _ in 0..3 {
            assert_eq!(r.try_start(ip("192.0.2.1"), t0), Ok(()));
        }
        assert_eq!(
            r.try_start(ip("::ffff:192.0.2.1"), t0),
            Err(Limited::Address)
        );
        assert_eq!(r.try_start(ip("192.0.2.2"), t0), Ok(()));
        // IPv4 is never counted per prefix: many addresses of one /24 each get their own burst.
        for n in 0..50u8 {
            let a = IpAddr::V4(Ipv4Addr::new(198, 51, 100, n));
            for _ in 0..3 {
                assert_eq!(r.try_start(a, t0), Ok(()));
            }
        }
        assert_eq!(r.tracked().1, 0);
    }

    #[test]
    fn addresses_of_one_ipv6_prefix_share_its_bucket_and_another_prefix_is_unaffected() {
        let r = limiter(64);
        let t0 = Instant::now();
        // Five distinct /128s of one /64, one key exchange each: the /64's burst.
        for n in 1..=5u16 {
            let a = IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 1, 2, 0, 0, 0, n));
            assert_eq!(r.try_start(a, t0), Ok(()));
        }
        // A sixth address of the same /64, with a full bucket of its own, is refused by the prefix.
        assert_eq!(
            r.try_start(ip("2001:db8:1:2:ffff::1"), t0),
            Err(Limited::Prefix)
        );
        // Another /64 (even the neighbouring one) is not.
        assert_eq!(r.try_start(ip("2001:db8:1:3::1"), t0), Ok(()));
        // A prefix refusal takes no token from the address: once the /64 refills (5 s), the same address goes on.
        assert_eq!(
            r.try_start(ip("2001:db8:1:2:ffff::1"), t0 + Duration::from_secs(5)),
            Ok(())
        );
        // One IPv6 address is still limited by its own bucket first.
        let t1 = t0 + Duration::from_secs(600);
        for _ in 0..3 {
            assert_eq!(r.try_start(ip("2001:db8:9::1"), t1), Ok(()));
        }
        assert_eq!(r.try_start(ip("2001:db8:9::1"), t1), Err(Limited::Address));
    }

    #[test]
    fn an_address_refusal_takes_no_token_from_the_prefix() {
        let r = limiter(64);
        let t0 = Instant::now();
        for _ in 0..3 {
            assert_eq!(r.try_start(ip("2001:db8:5::1"), t0), Ok(()));
        }
        for _ in 0..10 {
            assert_eq!(r.try_start(ip("2001:db8:5::1"), t0), Err(Limited::Address));
        }
        // The /64 has given out 3 of its 5.
        assert_eq!(r.try_start(ip("2001:db8:5::2"), t0), Ok(()));
        assert_eq!(r.try_start(ip("2001:db8:5::3"), t0), Ok(()));
        assert_eq!(r.try_start(ip("2001:db8:5::4"), t0), Err(Limited::Prefix));
    }

    #[test]
    fn state_stays_bounded_under_many_distinct_sources() {
        let cap = 256;
        let r = limiter(cap);
        let t0 = Instant::now();
        // Far more distinct IPv4 addresses, IPv6 addresses and IPv6 prefixes than the tables hold.
        for n in 0..20_000u32 {
            let _ = r.try_start(IpAddr::V4(Ipv4Addr::from(0x0a00_0000 + n)), t0);
            let v6 = (0x2001_0db8_u128 << 96) | (u128::from(n) << 64) | u128::from(n);
            let _ = r.try_start(IpAddr::V6(Ipv6Addr::from(v6)), t0);
            let (address, prefix) = r.tracked();
            assert!(address <= cap && prefix <= cap, "{address} {prefix}");
        }
        assert_eq!(r.tracked(), (cap, cap));
    }

    #[test]
    fn the_least_recently_seen_source_is_forgotten_first() {
        let r = limiter(2);
        let t0 = Instant::now();
        let (a, b, c) = (ip("192.0.2.1"), ip("192.0.2.2"), ip("192.0.2.3"));
        for _ in 0..3 {
            assert_eq!(r.try_start(a, t0), Ok(()));
        }
        assert_eq!(r.try_start(b, t0), Ok(()));
        // `a` is refused, which counts as being seen: `b` is now the oldest and makes room for `c`.
        assert_eq!(r.try_start(a, t0), Err(Limited::Address));
        assert_eq!(r.try_start(c, t0), Ok(()));
        assert_eq!(r.try_start(a, t0), Err(Limited::Address));
        assert_eq!(r.tracked().0, 2);
    }

    #[tokio::test(start_paused = true)]
    async fn refill_follows_the_runtime_clock() {
        let r = limiter(64);
        for _ in 0..3 {
            assert_eq!(r.try_start(ip("192.0.2.9"), Instant::now()), Ok(()));
        }
        assert!(r.try_start(ip("192.0.2.9"), Instant::now()).is_err());
        tokio::time::advance(Duration::from_secs(10)).await;
        assert_eq!(r.try_start(ip("192.0.2.9"), Instant::now()), Ok(()));
    }

    #[test]
    fn the_defaults_are_the_documented_ones() {
        let c = SshConfig::default();
        assert_eq!(c.handshake_start_burst, 10);
        assert_eq!(c.handshake_starts_per_minute, 15);
        assert_eq!(c.handshake_start_burst_per_prefix, 20);
        assert_eq!(c.handshake_starts_per_minute_per_prefix, 30);
        assert_eq!(c.handshake_rate_max_tracked, 16_384);
        c.validate().unwrap();
    }
}
