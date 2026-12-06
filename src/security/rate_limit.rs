use super::hash::{mix64, random_seed};
use std::net::IpAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Instant;

/// Canonicalize IPv4-mapped IPv6 addresses to their IPv4 equivalent.
pub fn canonicalize_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => {
            // Check for IPv4-mapped IPv6 (::ffff:x.x.x.x)
            if let Some(v4) = v6.to_ipv4_mapped() {
                IpAddr::V4(v4)
            } else {
                ip
            }
        }
        _ => ip,
    }
}

/// Per-source rate limiter: a token bucket of `limit` queries per second
/// with a burst capacity of `limit`, per IPv4 address and per IPv6 /64.
///
/// The state is a fixed-size, lock-free table: no per-source allocation,
/// no eviction scans, bounded memory whatever the number of sources (a
/// spoofed-source or IPv6-rotation flood cannot grow it). Each bucket is
/// one `AtomicU64` holding a 16-bit source tag and the GCRA "theoretical
/// arrival time" (TAT), which encodes exactly the token-bucket state.
///
/// A source hashes (with a per-process random seed) to two candidate
/// slots. It uses the slot carrying its tag; a new source takes the
/// candidate that was least recently active. Collisions therefore fail
/// open: a source whose slot was taken over restarts with a full bucket.
/// An IPv6 /64 is one source because a single host can rotate through
/// its whole /64.
#[derive(Clone)]
pub struct RateLimiter {
    inner: Arc<RateLimiterInner>,
}

struct RateLimiterInner {
    slots: Box<[AtomicU64]>,
    /// Maximum queries per second per source (0 = disabled).
    limit: u32,
    /// Microseconds between tokens.
    interval_us: u64,
    /// Burst tolerance: how far the TAT may run ahead of now.
    tolerance_us: u64,
    epoch: Instant,
    seed_v4: u64,
    seed_v6: u64,
}

/// Number of buckets (power of two). 128 Ki × 8 B = 1 MiB.
const SLOTS: usize = 1 << 17;
const TAT_BITS: u32 = 48;
const TAT_MASK: u64 = (1 << TAT_BITS) - 1;

#[inline]
fn tag_of(v: u64) -> u16 {
    (v >> TAT_BITS) as u16
}

#[inline]
fn tat_of(v: u64) -> u64 {
    v & TAT_MASK
}

impl RateLimiter {
    /// Create a new rate limiter. `limit` is max queries per second per source IP.
    /// A limit of 0 disables rate limiting (all queries allowed).
    pub fn new(limit: u32) -> Self {
        Self::with_slots(limit, SLOTS)
    }

    fn with_slots(limit: u32, slots: usize) -> Self {
        debug_assert!(slots.is_power_of_two());
        let slots = if limit == 0 { 0 } else { slots };
        let interval_us = if limit == 0 {
            0
        } else {
            (1_000_000 / u64::from(limit)).max(1)
        };
        Self {
            inner: Arc::new(RateLimiterInner {
                slots: (0..slots).map(|_| AtomicU64::new(0)).collect(),
                limit,
                interval_us,
                tolerance_us: interval_us * u64::from(limit.saturating_sub(1)),
                epoch: Instant::now(),
                seed_v4: random_seed(),
                seed_v6: random_seed(),
            }),
        }
    }

    /// Check if a query from this IP should be allowed.
    /// Returns `true` if allowed, `false` if rate-limited.
    #[inline]
    pub fn check(&self, ip: IpAddr) -> bool {
        if self.inner.limit == 0 {
            return true;
        }
        let now = self.inner.epoch.elapsed().as_micros() as u64 & TAT_MASK;
        self.check_at(ip, now)
    }

    fn check_at(&self, ip: IpAddr, now: u64) -> bool {
        let inner = &*self.inner;
        let h = match canonicalize_ip(ip) {
            IpAddr::V4(v4) => mix64(u64::from(u32::from(v4)), inner.seed_v4),
            IpAddr::V6(v6) => mix64((u128::from(v6) >> 64) as u64, inner.seed_v6),
        };
        let mask = inner.slots.len() - 1;
        let i1 = h as usize & mask;
        let i2 = (h >> 20) as usize & mask;
        let tag = match (h >> TAT_BITS) as u16 {
            0 => 1,
            t => t,
        };
        let interval = inner.interval_us;
        let tolerance = inner.tolerance_us;

        loop {
            let a = inner.slots[i1].load(Ordering::Relaxed);
            let b = inner.slots[i2].load(Ordering::Relaxed);
            let (idx, cur, ours) = if tag_of(a) == tag {
                (i1, a, true)
            } else if tag_of(b) == tag {
                (i2, b, true)
            } else if tat_of(a) <= tat_of(b) {
                // New source: take the less recently active candidate.
                (i1, a, false)
            } else {
                (i2, b, false)
            };

            // GCRA: the bucket is empty once the TAT runs more than the
            // burst tolerance ahead of now. A TAT implausibly far ahead
            // (clock wrap after ~8.9 years) is treated as idle.
            let stored = tat_of(cur);
            let base = if ours && stored.saturating_sub(now) <= tolerance + interval {
                stored.max(now)
            } else {
                now
            };
            if base - now > tolerance {
                return false;
            }
            let new = (u64::from(tag) << TAT_BITS) | ((base + interval) & TAT_MASK);
            if inner.slots[idx]
                .compare_exchange_weak(cur, new, Ordering::Relaxed, Ordering::Relaxed)
                .is_ok()
            {
                return true;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, Ipv6Addr};

    #[test]
    fn test_rate_limiter_allows_within_limit() {
        let limiter = RateLimiter::new(10);
        let ip = IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1));

        // First 10 should be allowed (burst capacity)
        for _ in 0..10 {
            assert!(limiter.check(ip));
        }
        // 11th should be denied
        assert!(!limiter.check(ip));
    }

    #[test]
    fn test_rate_limiter_disabled_when_zero() {
        let limiter = RateLimiter::new(0);
        let ip = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1));

        for _ in 0..10000 {
            assert!(limiter.check(ip));
        }
    }

    #[test]
    fn test_rate_limiter_different_ips_independent() {
        let limiter = RateLimiter::new(2);
        let ip1 = IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1));
        let ip2 = IpAddr::V4(Ipv4Addr::new(2, 2, 2, 2));

        assert!(limiter.check(ip1));
        assert!(limiter.check(ip1));
        assert!(!limiter.check(ip1)); // ip1 exhausted

        assert!(limiter.check(ip2)); // ip2 still has tokens
        assert!(limiter.check(ip2));
        assert!(!limiter.check(ip2)); // ip2 exhausted
    }

    #[test]
    fn refills_at_the_configured_rate() {
        let limiter = RateLimiter::new(10); // one token per 100 ms
        let ip = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 7));
        let t0 = 1_000_000;
        for _ in 0..10 {
            assert!(limiter.check_at(ip, t0));
        }
        assert!(!limiter.check_at(ip, t0));
        assert!(!limiter.check_at(ip, t0 + 99_000));
        assert!(limiter.check_at(ip, t0 + 100_000));
        assert!(!limiter.check_at(ip, t0 + 100_000));
        // A full second later the burst is back.
        let t1 = t0 + 1_100_000;
        for _ in 0..10 {
            assert!(limiter.check_at(ip, t1));
        }
        assert!(!limiter.check_at(ip, t1));
    }

    #[test]
    fn ipv4_mapped_shares_the_ipv4_bucket() {
        let limiter = RateLimiter::new(2);
        let v4 = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1));
        let mapped = IpAddr::V6(Ipv4Addr::new(198, 51, 100, 1).to_ipv6_mapped());
        assert!(limiter.check(v4));
        assert!(limiter.check(mapped));
        assert!(!limiter.check(v4));
    }

    #[test]
    fn ipv6_is_limited_per_64() {
        let limiter = RateLimiter::new(2);
        let a: IpAddr = "2001:db8:1:2::1".parse().unwrap();
        let b: IpAddr = "2001:db8:1:2:ffff::9".parse().unwrap();
        let other: IpAddr = "2001:db8:1:3::1".parse().unwrap();
        assert!(limiter.check(a));
        assert!(limiter.check(b));
        assert!(!limiter.check(a)); // same /64 exhausted
        assert!(limiter.check(other)); // different /64 unaffected
    }

    #[test]
    fn spoofed_flood_never_blacks_out_or_grows() {
        // A tiny table so the flood overwhelms it many times over.
        let limiter = RateLimiter::with_slots(5, 1 << 8);
        let t = 5_000_000;
        // Every first query from a never-seen source is allowed.
        for i in 0..200_000u32 {
            let ip = IpAddr::V6(Ipv6Addr::from(u128::from(i) << 64));
            assert!(limiter.check_at(ip, t), "fresh source {i} refused");
        }
        assert_eq!(limiter.inner.slots.len(), 1 << 8);
        // A real heavy source is still limited right after the flood.
        let victim = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1));
        let allowed = (0..50).filter(|_| limiter.check_at(victim, t)).count();
        assert_eq!(allowed, 5);
    }

    #[test]
    fn concurrent_checks_respect_the_limit() {
        let limiter = RateLimiter::new(1000);
        let ip = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 55));
        let t = 9_000_000;
        let allowed: usize = std::thread::scope(|s| {
            let handles: Vec<_> = (0..8)
                .map(|_| {
                    let l = limiter.clone();
                    s.spawn(move || (0..1000).filter(|_| l.check_at(ip, t)).count())
                })
                .collect();
            handles.into_iter().map(|h| h.join().unwrap()).sum()
        });
        assert_eq!(allowed, 1000);
    }
}
