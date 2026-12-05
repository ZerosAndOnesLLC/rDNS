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
/// Minimum gap between forced DNSKEY re-fetches for one zone after a
/// signature failure (plan H5) — a broken zone must not turn every query
/// into a DNSKEY fetch.
pub const REFETCH_INTERVAL: Duration = Duration::from_secs(60);

/// Trust learnt for a name.
#[derive(Debug, Clone)]
pub enum ZoneTrust {
    /// A secure zone apex and its validated keys.
    Secure(Arc<ZoneKeys>),
    /// An insecure zone apex (proven unsigned delegation, or every DS
    /// unsupported): everything at or below it is Insecure.
    Insecure,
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
        let expires = Instant::now() + Duration::from_secs(u64::from(ttl.min(MAX_TTL)));
        let mut entries = self.entries.write();
        if entries.len() >= MAX_ENTRIES && !entries.contains_key(&name) {
            let now = Instant::now();
            entries.retain(|_, e| e.expires > now);
            if entries.len() >= MAX_ENTRIES {
                return;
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
        if refetched.len() >= MAX_ENTRIES {
            refetched.retain(|_, at| now.duration_since(*at) < REFETCH_INTERVAL);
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

    #[test]
    fn insert_get_expire_remove() {
        let c = KeyCache::new();
        assert!(c.get(&n("test")).is_none());
        c.insert(n("test"), ZoneTrust::Insecure, 300);
        assert!(matches!(c.get(&n("TEST")), Some(ZoneTrust::Insecure)));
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
}
