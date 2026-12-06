//! Infrastructure cache: what the resolver has learnt about each upstream
//! server it talks to — smoothed round-trip time, its variance, and
//! recent failures. Used to order a zone's servers (fastest first,
//! unmeasured ones probed) and to size each attempt's timeout from the
//! server's RTT (RFC 6298-style RTO with exponential backoff), so one lost
//! packet or one dead nameserver costs a few hundred milliseconds instead
//! of the full query timeout.
//!
//! Bounded (sharded maps, an eighth of a shard evicted when it is full)
//! and cheap to share: a lookup or update takes one shard's
//! `parking_lot` mutex for a hash-map operation, never across an await.

use parking_lot::Mutex;
use std::collections::HashMap;
use std::hash::BuildHasher;
use std::net::SocketAddr;
use std::time::{Duration, Instant};

/// Independent locks; servers spread over them by hash.
const SHARDS: usize = 16;
/// Servers remembered per shard (16 Ki in all).
const MAX_PER_SHARD: usize = 1024;
/// Timeout of the first attempt to a server never measured.
pub const INITIAL_RTO: Duration = Duration::from_millis(400);
/// Default floor of an attempt timeout, however fast the server: below
/// it, scheduling jitter alone would cause spurious retransmits.
pub const DEFAULT_MIN_RTO: Duration = Duration::from_millis(100);
/// Ceiling of an attempt timeout, backoff included.
pub const MAX_RTO: Duration = Duration::from_secs(3);
/// After this long without news a server's record is forgotten: it is
/// measured afresh (a server that was dead gets another chance).
const ENTRY_TTL: Duration = Duration::from_secs(600);
/// Consecutive failures after which a server counts as down.
const DOWN_AFTER_FAILURES: u8 = 3;
/// How long a down server is skipped where an alternative exists; then
/// one query probes it again.
const DOWN_HOLD: Duration = Duration::from_secs(60);
/// Cap on the backoff exponent (the RTO is capped at [`MAX_RTO`] anyway).
const MAX_BACKOFF: u8 = 6;
/// Servers whose score is within this of the best one's (plus an eighth
/// of it) are tried in random order, spreading load among equals.
const TIE_BAND_US: u64 = 2_000;

#[derive(Debug, Clone, Copy)]
struct ServerStats {
    /// Smoothed RTT in µs; `None` until the first answer.
    srtt_us: Option<u32>,
    /// RTT variance in µs.
    rttvar_us: u32,
    /// Consecutive failures (timeouts, unreachable): the backoff exponent.
    failures: u8,
    /// Last update of any kind.
    updated: Instant,
}

impl ServerStats {
    fn new(now: Instant) -> Self {
        Self {
            srtt_us: None,
            rttvar_us: 0,
            failures: 0,
            updated: now,
        }
    }

    /// The RTO before backoff.
    fn base_rto(&self, min_rto: Duration) -> Duration {
        match self.srtt_us {
            None => INITIAL_RTO.max(min_rto),
            Some(srtt) => {
                let us = u64::from(srtt) + 4 * u64::from(self.rttvar_us);
                Duration::from_micros(us).clamp(min_rto, MAX_RTO)
            }
        }
    }

    fn rto(&self, min_rto: Duration) -> Duration {
        let base = self.base_rto(min_rto);
        base.saturating_mul(1 << self.failures.min(MAX_BACKOFF))
            .min(MAX_RTO)
    }

    /// Ordering key (lower is tried first): class, then µs within it.
    fn score(&self, min_rto: Duration) -> Score {
        if self.failures > 0 {
            (
                Class::Failing,
                u64::from(self.failures) << 32 | self.rto(min_rto).as_micros() as u64,
            )
        } else {
            match self.srtt_us {
                Some(srtt) => (Class::Measured, u64::from(srtt)),
                None => (Class::Unmeasured, 0),
            }
        }
    }
}

/// Server classes, in the order they are tried. Unmeasured servers go
/// first so every server gets measured (as PowerDNS does); failing ones
/// go after every healthy server, fewest failures first.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Class {
    Unmeasured,
    Measured,
    Failing,
}

type Score = (Class, u64);

/// Per-server RTT and failure memory, shared by every query.
pub struct InfraCache {
    shards: Box<[Mutex<HashMap<SocketAddr, ServerStats>>]>,
    hasher: std::collections::hash_map::RandomState,
    min_rto: Duration,
}

impl Default for InfraCache {
    fn default() -> Self {
        Self::new()
    }
}

impl InfraCache {
    pub fn new() -> Self {
        Self::with_min_rto(DEFAULT_MIN_RTO)
    }

    /// A cache whose attempt timeouts never go below `min_rto` (tests use
    /// a high floor so loaded CI machines don't retransmit spuriously).
    pub fn with_min_rto(min_rto: Duration) -> Self {
        Self {
            shards: (0..SHARDS).map(|_| Mutex::new(HashMap::new())).collect(),
            hasher: Default::default(),
            min_rto: min_rto.min(MAX_RTO),
        }
    }

    fn shard(&self, server: &SocketAddr) -> &Mutex<HashMap<SocketAddr, ServerStats>> {
        let h = self.hasher.hash_one(server) as usize;
        &self.shards[h % SHARDS]
    }

    /// The server's live record, if any.
    fn get(&self, server: &SocketAddr, now: Instant) -> Option<ServerStats> {
        self.shard(server)
            .lock()
            .get(server)
            .copied()
            .filter(|s| now.duration_since(s.updated) < ENTRY_TTL)
    }

    /// Apply `f` to the server's record (a fresh one if missing or stale).
    fn update(&self, server: SocketAddr, f: impl FnOnce(&mut ServerStats)) {
        let now = Instant::now();
        let mut map = self.shard(&server).lock();
        if map.len() >= MAX_PER_SHARD && !map.contains_key(&server) {
            map.retain(|_, s| now.duration_since(s.updated) < ENTRY_TTL);
            if map.len() >= MAX_PER_SHARD {
                // Full of live entries: drop an arbitrary eighth (HashMap
                // order is randomly seeded), so the scan runs at most once
                // per MAX/8 inserts.
                let victims: Vec<SocketAddr> =
                    map.keys().take(MAX_PER_SHARD / 8).copied().collect();
                for v in victims {
                    map.remove(&v);
                }
            }
        }
        let stats = map.entry(server).or_insert_with(|| ServerStats::new(now));
        if now.duration_since(stats.updated) >= ENTRY_TTL {
            *stats = ServerStats::new(now);
        }
        f(stats);
        stats.updated = now;
    }

    /// Timeout for the next attempt to `server`: its RTO, doubled per
    /// consecutive failure, within [min RTO, [`MAX_RTO`]].
    pub fn timeout(&self, server: SocketAddr) -> Duration {
        self.get(&server, Instant::now())
            .map_or(INITIAL_RTO.max(self.min_rto), |s| s.rto(self.min_rto))
    }

    /// An answer arrived after `rtt` (RFC 6298 §2 smoothing); clears the
    /// server's failures.
    pub fn record_rtt(&self, server: SocketAddr, rtt: Duration) {
        let r = u32::try_from(rtt.as_micros()).unwrap_or(u32::MAX);
        self.update(server, |s| {
            match s.srtt_us {
                None => {
                    s.srtt_us = Some(r);
                    s.rttvar_us = r / 2;
                }
                Some(srtt) => {
                    let delta = srtt.abs_diff(r);
                    s.rttvar_us = ((3 * u64::from(s.rttvar_us) + u64::from(delta)) / 4) as u32;
                    s.srtt_us = Some(((7 * u64::from(srtt) + u64::from(r)) / 8) as u32);
                }
            }
            s.failures = 0;
        });
    }

    /// The server did not answer in time, or could not be reached.
    pub fn record_failure(&self, server: SocketAddr) {
        self.update(server, |s| s.failures = s.failures.saturating_add(1));
    }

    /// Whether `server` failed repeatedly just now: worth skipping when
    /// another server can be asked instead.
    pub fn is_down(&self, server: SocketAddr) -> bool {
        let now = Instant::now();
        self.get(&server, now).is_some_and(|s| {
            s.failures >= DOWN_AFTER_FAILURES && now.duration_since(s.updated) < DOWN_HOLD
        })
    }

    /// `servers` in the order to try them: unmeasured first (to measure
    /// them), then by smoothed RTT, failing servers last. Servers within a
    /// small band of the best score are shuffled, spreading load among
    /// equally good servers.
    pub fn order(&self, servers: &[SocketAddr]) -> Vec<SocketAddr> {
        let now = Instant::now();
        let mut scored: Vec<(Score, SocketAddr)> = servers
            .iter()
            .map(|s| {
                let score = self
                    .get(s, now)
                    .map_or((Class::Unmeasured, 0), |st| st.score(self.min_rto));
                (score, *s)
            })
            .collect();
        scored.sort_by_key(|(score, _)| *score);
        if let Some(&((class, best), _)) = scored.first()
            && class != Class::Failing
        {
            let band = best + best / 8 + TIE_BAND_US;
            let ties = scored
                .iter()
                .take_while(|((c, s), _)| *c == class && *s <= band)
                .count();
            shuffle(&mut scored[..ties]);
        }
        scored.into_iter().map(|(_, s)| s).collect()
    }
}

/// Fisher–Yates shuffle from the resolver's query-ID randomness.
fn shuffle<T>(items: &mut [T]) {
    for i in (1..items.len()).rev() {
        let j = usize::from(super::iterator::rand_id()) % (i + 1);
        items.swap(i, j);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn addr(port: u16) -> SocketAddr {
        SocketAddr::from(([192, 0, 2, 1], port))
    }

    #[test]
    fn unknown_server_gets_initial_rto() {
        let c = InfraCache::new();
        assert_eq!(c.timeout(addr(1)), INITIAL_RTO);
        let c = InfraCache::with_min_rto(Duration::from_millis(500));
        assert_eq!(c.timeout(addr(1)), Duration::from_millis(500));
    }

    #[test]
    fn rto_follows_rtt_with_floor_and_ceiling() {
        let c = InfraCache::new();
        for _ in 0..20 {
            c.record_rtt(addr(1), Duration::from_millis(5));
        }
        assert_eq!(c.timeout(addr(1)), DEFAULT_MIN_RTO);
        for _ in 0..20 {
            c.record_rtt(addr(2), Duration::from_millis(250));
        }
        let t = c.timeout(addr(2));
        assert!(
            t >= Duration::from_millis(250) && t < Duration::from_millis(400),
            "{t:?}"
        );
        c.record_rtt(addr(3), Duration::from_secs(10));
        assert_eq!(c.timeout(addr(3)), MAX_RTO);
    }

    #[test]
    fn failures_back_off_and_success_resets() {
        let c = InfraCache::new();
        c.record_failure(addr(1));
        assert_eq!(c.timeout(addr(1)), INITIAL_RTO * 2);
        c.record_failure(addr(1));
        assert_eq!(c.timeout(addr(1)), INITIAL_RTO * 4);
        assert!(!c.is_down(addr(1)));
        for _ in 0..10 {
            c.record_failure(addr(1));
        }
        assert_eq!(c.timeout(addr(1)), MAX_RTO);
        assert!(c.is_down(addr(1)));
        c.record_rtt(addr(1), Duration::from_millis(20));
        assert!(!c.is_down(addr(1)));
        assert_eq!(c.timeout(addr(1)), DEFAULT_MIN_RTO);
    }

    #[test]
    fn order_prefers_fast_then_slow_then_failing() {
        let c = InfraCache::new();
        let (fast, slow, dead, fresh) = (addr(1), addr(2), addr(3), addr(4));
        c.record_rtt(fast, Duration::from_millis(10));
        c.record_rtt(slow, Duration::from_millis(200));
        c.record_failure(dead);
        for _ in 0..50 {
            // The unmeasured server is probed first.
            assert_eq!(
                c.order(&[dead, slow, fast, fresh]),
                vec![fresh, fast, slow, dead]
            );
        }
        c.record_rtt(fresh, Duration::from_millis(300));
        assert_eq!(
            c.order(&[dead, slow, fast, fresh]),
            vec![fast, slow, fresh, dead]
        );
    }

    #[test]
    fn near_equal_servers_are_shuffled() {
        let c = InfraCache::new();
        let servers: Vec<SocketAddr> = (1..=4).map(addr).collect();
        let mut firsts = std::collections::HashSet::new();
        for _ in 0..200 {
            firsts.insert(c.order(&servers)[0]);
        }
        assert!(
            firsts.len() > 1,
            "unmeasured servers must not always go in list order"
        );
    }

    #[test]
    fn stays_bounded() {
        let c = InfraCache::new();
        for i in 0..(SHARDS * MAX_PER_SHARD * 2) {
            let ip = std::net::Ipv4Addr::from(0x0a00_0000 + i as u32);
            c.record_rtt(SocketAddr::new(ip.into(), 53), Duration::from_millis(1));
        }
        let total: usize = c.shards.iter().map(|s| s.lock().len()).sum();
        assert!(total <= SHARDS * MAX_PER_SHARD, "{total}");
    }
}
