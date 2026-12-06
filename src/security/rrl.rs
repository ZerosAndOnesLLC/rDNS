//! DNS Response Rate Limiting (RRL): throttles identical responses
//! (same question, same rcode) sent to one source prefix, to blunt
//! reflection/amplification attacks that spoof a victim's address.
//!
//! The state is a fixed-size, lock-free table of `AtomicU64` counters
//! indexed by a seeded hash of (source prefix, question, rcode). Each
//! counter packs the one-second window it belongs to and the number of
//! responses sent in it. There is no "table full" state: a key that
//! shares its counter with another key (a hash collision) is only
//! limited slightly more strictly, never refused outright, and no
//! achievable response rate can saturate the table (that would take
//! `limit × SLOTS` distinct responses per second). The random seed keeps
//! an attacker from aiming a flood at a particular victim's counter.

use super::hash::{hash_bytes_ci, mix64, random_seed};
use super::rate_limit::canonicalize_ip;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Instant;

/// Responses to one source are grouped by this IPv4 prefix length.
pub const RRL_IPV4_PREFIX_LEN: u32 = 24;
/// Responses to one source are grouped by this IPv6 prefix length — a
/// typical end-site allocation, so one customer is one bucket without
/// throttling the whole ISP (a /32) with them.
pub const RRL_IPV6_PREFIX_LEN: u32 = 56;

/// Number of counters (power of two). 256 Ki × 8 B = 2 MiB.
const SLOTS: usize = 1 << 18;

pub struct ResponseRateLimiter {
    slots: Box<[AtomicU64]>,
    /// Max identical responses per second per source prefix (0 = off).
    limit: u32,
    epoch: Instant,
    seed: u64,
}

impl ResponseRateLimiter {
    pub fn new(limit: u32) -> Self {
        Self::with_slots(limit, SLOTS)
    }

    fn with_slots(limit: u32, slots: usize) -> Self {
        debug_assert!(slots.is_power_of_two());
        let slots = if limit == 0 { 0 } else { slots };
        Self {
            slots: (0..slots).map(|_| AtomicU64::new(0)).collect(),
            limit,
            epoch: Instant::now(),
            seed: random_seed(),
        }
    }

    /// Whether `response` to `query` may be sent to `src`. `false` means
    /// rate-limited (drop it).
    #[inline]
    pub fn check(&self, src: &SocketAddr, query: &[u8], response: &[u8]) -> bool {
        if self.limit == 0 {
            return true;
        }
        let ip = canonicalize_ip(src.ip());
        // RRL defends against external amplification attacks (a spoofed
        // source gets flooded by our replies). It must NOT throttle
        // trusted LAN traffic: a home or office can legitimately see many
        // devices on the same prefix resolving the same popular name
        // within the same second. Skip loopback and RFC 1918 / ULA
        // sources; keep it for public sources where amplification matters.
        if is_trusted(ip) {
            return true;
        }
        let rcode = if response.len() >= 4 {
            response[3] & 0x0F
        } else {
            0
        };
        // Whole seconds since the epoch, offset by one so an untouched
        // (zero) counter never looks current.
        let second = self.epoch.elapsed().as_secs().wrapping_add(1) as u32;
        self.check_at(ip, query, rcode, second)
    }

    fn check_at(&self, ip: IpAddr, query: &[u8], rcode: u8, second: u32) -> bool {
        let prefix = match ip {
            IpAddr::V4(v4) => {
                let mask = u32::MAX << (32 - RRL_IPV4_PREFIX_LEN);
                u64::from(u32::from(v4) & mask)
            }
            IpAddr::V6(v6) => (u128::from(v6) >> (128 - RRL_IPV6_PREFIX_LEN)) as u64 | (1 << 63),
        };
        let h = mix64(prefix, self.seed);
        let h = mix64(h ^ question_hash(query, self.seed), self.seed);
        let h = mix64(h ^ u64::from(rcode), self.seed);
        let slot = &self.slots[h as usize & (self.slots.len() - 1)];

        loop {
            let cur = slot.load(Ordering::Relaxed);
            let new = if (cur >> 32) as u32 != second {
                // First response of a new window.
                (u64::from(second) << 32) | 1
            } else {
                let count = cur as u32;
                if count >= self.limit {
                    return false;
                }
                cur + 1
            };
            if slot
                .compare_exchange_weak(cur, new, Ordering::Relaxed, Ordering::Relaxed)
                .is_ok()
            {
                return true;
            }
        }
    }
}

fn is_trusted(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => v4.is_loopback() || v4.is_private(),
        IpAddr::V6(v6) => v6.is_loopback() || (v6.segments()[0] & 0xfe00) == 0xfc00,
    }
}

/// Case-insensitive hash of the query's question (QNAME, QTYPE, QCLASS),
/// so 0x20 case randomisation does not split one name into many buckets.
/// A question that cannot be walked hashes the first bytes after the
/// header instead.
fn question_hash(query: &[u8], seed: u64) -> u64 {
    const HEADER: usize = 12;
    if query.len() <= HEADER {
        return 0;
    }
    let mut pos = HEADER;
    let name_end = loop {
        let Some(&len) = query.get(pos) else {
            break None;
        };
        if len == 0 {
            break Some(pos + 1);
        }
        if len & 0xC0 == 0xC0 {
            break (pos + 2 <= query.len()).then_some(pos + 2);
        }
        if len & 0xC0 != 0 {
            break None;
        }
        pos += 1 + len as usize;
    };
    match name_end {
        Some(end) if end + 4 <= query.len() => {
            let tc =
                u32::from_be_bytes([query[end], query[end + 1], query[end + 2], query[end + 3]]);
            hash_bytes_ci(&query[HEADER..end], seed) ^ u64::from(tc)
        }
        _ => hash_bytes_ci(&query[HEADER..query.len().min(128)], seed),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn query(name: &str, qtype: u16) -> Vec<u8> {
        let mut q = vec![0u8; 12];
        q[5] = 1;
        for label in name.split('.').filter(|l| !l.is_empty()) {
            q.push(label.len() as u8);
            q.extend_from_slice(label.as_bytes());
        }
        q.push(0);
        q.extend_from_slice(&qtype.to_be_bytes());
        q.extend_from_slice(&1u16.to_be_bytes());
        q
    }

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    #[test]
    fn limits_identical_responses_per_second() {
        let rrl = ResponseRateLimiter::new(3);
        let q = query("example.com", 1);
        let src = ip("203.0.113.9");
        for _ in 0..3 {
            assert!(rrl.check_at(src, &q, 0, 10));
        }
        assert!(!rrl.check_at(src, &q, 0, 10));
        // Next second: a fresh window.
        assert!(rrl.check_at(src, &q, 0, 11));
    }

    #[test]
    fn ipv4_grouped_by_24() {
        let rrl = ResponseRateLimiter::new(2);
        let q = query("example.com", 1);
        assert!(rrl.check_at(ip("203.0.113.1"), &q, 0, 1));
        assert!(rrl.check_at(ip("203.0.113.200"), &q, 0, 1));
        assert!(!rrl.check_at(ip("203.0.113.77"), &q, 0, 1));
        assert!(rrl.check_at(ip("203.0.114.1"), &q, 0, 1));
    }

    #[test]
    fn ipv6_grouped_by_56() {
        let rrl = ResponseRateLimiter::new(2);
        let q = query("example.com", 1);
        // Same /56 (2001:db8:aa:bb00::/56).
        assert!(rrl.check_at(ip("2001:db8:aa:bb01::1"), &q, 0, 1));
        assert!(rrl.check_at(ip("2001:db8:aa:bbff::2"), &q, 0, 1));
        assert!(!rrl.check_at(ip("2001:db8:aa:bb10::3"), &q, 0, 1));
        // Another /56 under the same /32 and /48 is independent.
        assert!(rrl.check_at(ip("2001:db8:aa:cc00::1"), &q, 0, 1));
        assert!(rrl.check_at(ip("2001:db8:aa:cc00::1"), &q, 0, 1));
    }

    #[test]
    fn ipv4_mapped_is_treated_as_ipv4() {
        let rrl = ResponseRateLimiter::new(1);
        let q = query("example.com", 1);
        let resp = [0u8; 12];
        let v4: SocketAddr = "203.0.113.5:53".parse().unwrap();
        let mapped: SocketAddr = "[::ffff:203.0.113.6]:53".parse().unwrap();
        assert!(rrl.check(&v4, &q, &resp));
        assert!(!rrl.check(&mapped, &q, &resp));
        // A mapped private address is trusted, like its IPv4 form.
        let private: SocketAddr = "[::ffff:10.0.0.1]:53".parse().unwrap();
        for _ in 0..10 {
            assert!(rrl.check(&private, &q, &resp));
        }
    }

    #[test]
    fn keyed_by_question_and_rcode_case_insensitively() {
        let rrl = ResponseRateLimiter::new(1);
        let src = ip("198.51.100.1");
        assert!(rrl.check_at(src, &query("Example.COM", 1), 0, 1));
        assert!(!rrl.check_at(src, &query("example.com", 1), 0, 1));
        assert!(rrl.check_at(src, &query("example.com", 28), 0, 1));
        assert!(rrl.check_at(src, &query("example.com", 1), 3, 1));
        assert!(rrl.check_at(src, &query("example.org", 1), 0, 1));
    }

    #[test]
    fn disabled_and_trusted_sources_pass() {
        let off = ResponseRateLimiter::new(0);
        let q = query("example.com", 1);
        let resp = [0u8; 12];
        let public: SocketAddr = "203.0.113.1:53".parse().unwrap();
        for _ in 0..1000 {
            assert!(off.check(&public, &q, &resp));
        }
        let rrl = ResponseRateLimiter::new(1);
        for src in ["127.0.0.1:1", "192.168.1.2:1", "[fd00::1]:1", "[::1]:1"] {
            let src: SocketAddr = src.parse().unwrap();
            for _ in 0..100 {
                assert!(rrl.check(&src, &q, &resp));
            }
        }
    }

    #[test]
    fn many_distinct_keys_never_black_out_a_new_one() {
        // A tiny table flooded far past its size: there is no "full"
        // state, so a key seen for the first time in a new second is
        // always answered, and the flood itself is never refused for
        // being new.
        let rrl = ResponseRateLimiter::with_slots(100, 1 << 6);
        let q = query("victim.example", 1);
        for i in 0..100_000u32 {
            let src = IpAddr::V4(std::net::Ipv4Addr::from(i << 8));
            rrl.check_at(src, &q, 0, 1);
        }
        assert!(rrl.check_at(ip("192.0.2.1"), &q, 0, 2));
        assert_eq!(rrl.slots.len(), 1 << 6);
    }
}
