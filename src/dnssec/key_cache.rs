//! What the chain-of-trust walk has learnt about each name: a secure zone
//! with its validated, pre-parsed keys; an insecure zone; a zone whose
//! chain is Bogus; or a name proven not to be a zone cut. Cached-answer
//! hits never touch this; misses that reach a known zone do no crypto for
//! the chain.

use super::verify::ZoneKeys;
use crate::protocol::name::DnsName;
use parking_lot::RwLock;
use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

/// Upper bound on cached names.
const MAX_ENTRIES: usize = 65_536;
/// Cap on any entry's lifetime.
const MAX_TTL: u32 = 86_400;
/// Cap on a "not a zone cut" entry's lifetime.
const MAX_NOT_A_CUT_TTL: u32 = 3_600;
/// Minimum gap between forced DNSKEY re-fetches for one zone after a
/// signature failure (plan H5) — a broken zone must not turn every query
/// into a DNSKEY fetch.
pub const REFETCH_INTERVAL: Duration = Duration::from_secs(60);
/// Upper bound on zones remembered for the re-fetch rate limit.
const MAX_REFETCH_ENTRIES: usize = 16_384;

/// Trust learnt for a name.
#[derive(Debug, Clone)]
pub enum ZoneTrust {
    /// A secure zone apex and its validated keys.
    Secure(Arc<ZoneKeys>),
    /// An insecure zone apex (proven unsigned delegation, or every DS
    /// unsupported): everything at or below it is Insecure. The EDE info
    /// code, if any, says why (27: NSEC3 iterations over the limit).
    Insecure(Option<u16>),
    /// The chain to this zone failed; the EDE info code says why.
    Bogus(u16),
    /// Proven to be an ordinary name (or empty non-terminal) inside its
    /// parent zone, not a zone cut.
    NotACut,
}

struct Entry {
    trust: ZoneTrust,
    expires: Instant,
}

#[derive(Default)]
pub struct KeyCache {
    entries: RwLock<HashMap<DnsName, Entry>>,
    refetched: RwLock<HashMap<DnsName, Instant>>,
    hits: AtomicU64,
    misses: AtomicU64,
}

impl KeyCache {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn get(&self, name: &DnsName) -> Option<ZoneTrust> {
        let found = {
            let entries = self.entries.read();
            entries
                .get(name)
                .filter(|e| e.expires > Instant::now())
                .map(|e| e.trust.clone())
        };
        let counter = if found.is_some() {
            &self.hits
        } else {
            &self.misses
        };
        counter.fetch_add(1, Ordering::Relaxed);
        found
    }

    /// Drop everything learnt (`rdns-control flush-dnssec`). Returns how
    /// many entries there were.
    pub fn clear(&self) -> usize {
        self.refetched.write().clear();
        let mut entries = self.entries.write();
        let n = entries.len();
        entries.clear();
        n
    }

    /// Entries, hits and misses, for metrics.
    pub fn stats(&self) -> crate::resolver::metrics::KeyCacheStats {
        crate::resolver::metrics::KeyCacheStats {
            entries: self.entries.read().len() as u64,
            hits: self.hits.load(Ordering::Relaxed),
            misses: self.misses.load(Ordering::Relaxed),
        }
    }

    pub fn insert(&self, name: DnsName, trust: ZoneTrust, ttl: u32) {
        if ttl == 0 {
            return;
        }
        // "Not a cut" entries are cheap to re-learn and an attacker can mint
        // them freely (one per name in a zone they own): keep them short.
        let cap = if matches!(trust, ZoneTrust::NotACut) {
            MAX_NOT_A_CUT_TTL
        } else {
            MAX_TTL
        };
        let expires = Instant::now() + Duration::from_secs(u64::from(ttl.min(cap)));
        let mut entries = self.entries.write();
        if entries.len() >= MAX_ENTRIES && !entries.contains_key(&name) {
            let now = Instant::now();
            entries.retain(|_, e| e.expires > now);
            if entries.len() >= MAX_ENTRIES {
                // Full of live entries: evict an eighth, "not a cut"
                // entries first, then arbitrary ones (HashMap order is
                // randomly seeded), so real zones are never locked out and
                // the full scan runs at most once per MAX/8 inserts
                // (review C5).
                let mut victims: Vec<DnsName> = entries
                    .iter()
                    .filter(|(_, e)| matches!(e.trust, ZoneTrust::NotACut))
                    .map(|(k, _)| k.clone())
                    .take(MAX_ENTRIES / 8)
                    .collect();
                if victims.len() < MAX_ENTRIES / 8 {
                    let more = MAX_ENTRIES / 8 - victims.len();
                    victims.extend(
                        entries
                            .iter()
                            .filter(|(_, e)| !matches!(e.trust, ZoneTrust::NotACut))
                            .map(|(k, _)| k.clone())
                            .take(more),
                    );
                }
                for v in victims {
                    entries.remove(&v);
                }
            }
        }
        entries.insert(name, Entry { trust, expires });
    }

    pub fn remove(&self, name: &DnsName) {
        self.entries.write().remove(name);
    }

    /// Whether a forced DNSKEY re-fetch for `zone` is allowed now (at most
    /// one per [`REFETCH_INTERVAL`]); records the attempt when it is.
    pub fn allow_refetch(&self, zone: &DnsName) -> bool {
        let now = Instant::now();
        let mut refetched = self.refetched.write();
        if refetched
            .get(zone)
            .is_some_and(|at| now.duration_since(*at) < REFETCH_INTERVAL)
        {
            return false;
        }
        if refetched.len() >= MAX_REFETCH_ENTRIES && !refetched.contains_key(zone) {
            // Entries older than the interval no longer limit anything.
            refetched.retain(|_, at| now.duration_since(*at) < REFETCH_INTERVAL);
            if refetched.len() >= MAX_REFETCH_ENTRIES {
                // Full of live entries (many broken zones within a
                // minute): forget an arbitrary eighth, as the entries map
                // does, so the map stays bounded and the full scan runs at
                // most once per MAX/8 inserts. A forgotten zone may be
                // re-fetched early, which is only a little extra work.
                let victims: Vec<DnsName> = refetched
                    .keys()
                    .take(MAX_REFETCH_ENTRIES / 8)
                    .cloned()
                    .collect();
                for v in victims {
                    refetched.remove(&v);
                }
            }
        }
        refetched.insert(zone.clone(), now);
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn n(s: &str) -> DnsName {
        DnsName::from_str(s).unwrap()
    }

    /// Regression (review C5): an attacker filling the cache with "not a
    /// cut" entries must not lock real zones out.
    #[test]
    fn full_cache_evicts_not_a_cut_first() {
        let c = KeyCache::new();
        c.insert(n("real.example"), ZoneTrust::Insecure(None), 86_400);
        for i in 1..MAX_ENTRIES {
            c.insert(n(&format!("r{i}.evil.example")), ZoneTrust::NotACut, 86_400);
        }
        assert_eq!(c.entries.read().len(), MAX_ENTRIES);
        c.insert(n("popular.example"), ZoneTrust::Insecure(None), 86_400);
        assert!(c.get(&n("popular.example")).is_some());
        assert!(
            c.get(&n("real.example")).is_some(),
            "real zones evicted last"
        );
        // NotACut lifetime is capped at an hour. (Check survivors: which
        // NotACut entries were evicted is random.)
        let entries = c.entries.read();
        let survivors: Vec<_> = entries
            .values()
            .filter(|e| matches!(e.trust, ZoneTrust::NotACut))
            .collect();
        assert!(!survivors.is_empty());
        for e in survivors {
            let left = e.expires.saturating_duration_since(Instant::now());
            assert!(left <= Duration::from_secs(u64::from(MAX_NOT_A_CUT_TTL)));
        }
    }

    #[test]
    fn insert_get_expire_remove() {
        let c = KeyCache::new();
        assert!(c.get(&n("test")).is_none());
        c.insert(n("test"), ZoneTrust::Insecure(None), 300);
        assert!(matches!(c.get(&n("TEST")), Some(ZoneTrust::Insecure(_))));
        c.insert(n("zero.test"), ZoneTrust::NotACut, 0);
        assert!(c.get(&n("zero.test")).is_none());
        c.entries.write().get_mut(&n("test")).unwrap().expires = Instant::now();
        assert!(c.get(&n("test")).is_none());
        c.insert(n("b.test"), ZoneTrust::Bogus(6), 60);
        c.remove(&n("b.test"));
        assert!(c.get(&n("b.test")).is_none());
    }

    #[test]
    fn refetch_is_rate_limited_per_zone() {
        let c = KeyCache::new();
        assert!(c.allow_refetch(&n("example.test")));
        assert!(!c.allow_refetch(&n("example.test")));
        assert!(c.allow_refetch(&n("other.test")));
        *c.refetched.write().get_mut(&n("example.test")).unwrap() =
            Instant::now() - REFETCH_INTERVAL;
        assert!(c.allow_refetch(&n("example.test")));
    }

    /// Regression (P36): the re-fetch map used to grow past its cap when
    /// every entry was recent, then rescan itself on every call.
    #[test]
    fn refetch_map_stays_bounded() {
        let c = KeyCache::new();
        let started = Instant::now();
        for i in 0..MAX_REFETCH_ENTRIES * 3 {
            assert!(c.allow_refetch(&n(&format!("z{i}.broken.example"))));
            assert!(c.refetched.read().len() <= MAX_REFETCH_ENTRIES);
        }
        assert!(
            started.elapsed() < Duration::from_secs(10),
            "{:?}",
            started.elapsed()
        );
        // The most recent zone is still rate limited.
        let last = n(&format!("z{}.broken.example", MAX_REFETCH_ENTRIES * 3 - 1));
        assert!(!c.allow_refetch(&last));
    }
}
