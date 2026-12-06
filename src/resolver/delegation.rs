//! Delegation cache: zone cut → nameserver addresses learnt from referrals,
//! so iterative lookups start at the closest known zone instead of the root
//! servers every time.
//!
//! Only data the iterator already accepted is stored: a referral that
//! descends towards the query name, from a server for the parent zone. The
//! glue addresses are kept only as "where to send queries for this zone",
//! never as A/AAAA answers, so out-of-zone glue cannot poison answers.

use crate::protocol::name::DnsName;
use parking_lot::RwLock;
use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

/// Upper bound on cached zone cuts.
const MAX_DELEGATIONS: usize = 65_536;
/// Delegation lifetime cap; parents commonly publish NS TTLs of 2 days.
const MAX_DELEGATION_TTL: u32 = 86_400;

#[derive(Clone)]
struct Delegation {
    servers: Arc<[SocketAddr]>,
    expires: Instant,
}

/// A cached zone cut and the servers to ask for names below it.
pub struct ZoneServers {
    pub zone: DnsName,
    pub servers: Arc<[SocketAddr]>,
}

#[derive(Default)]
pub struct DelegationCache {
    map: RwLock<HashMap<DnsName, Delegation>>,
}

impl DelegationCache {
    pub fn new() -> Self {
        Self::default()
    }

    /// The deepest unexpired cached zone that encloses `name` (the root is
    /// never cached: root hints cover it).
    pub fn closest(&self, name: &DnsName) -> Option<ZoneServers> {
        let map = self.map.read();
        if map.is_empty() {
            return None;
        }
        let now = Instant::now();
        (0..name.label_count()).find_map(|skip| {
            let zone = name.trim_left(skip)?;
            let d = map.get(&zone).filter(|d| d.expires > now)?;
            Some(ZoneServers {
                zone,
                servers: d.servers.clone(),
            })
        })
    }

    /// Remember the servers for `zone` for `ttl` seconds (capped).
    pub fn insert(&self, zone: DnsName, servers: Vec<SocketAddr>, ttl: u32) {
        if zone.is_root() || servers.is_empty() || ttl == 0 {
            return;
        }
        let expires = Instant::now() + Duration::from_secs(u64::from(ttl.min(MAX_DELEGATION_TTL)));
        let mut map = self.map.write();
        if map.len() >= MAX_DELEGATIONS && !map.contains_key(&zone) {
            let now = Instant::now();
            map.retain(|_, d| d.expires > now);
            if map.len() >= MAX_DELEGATIONS {
                // Full of live entries (possibly an attacker's referrals):
                // evict an arbitrary eighth — HashMap order is randomly
                // seeded — so new zones still get in and the full scan runs
                // at most once per MAX/8 inserts (review C8).
                let victims: Vec<DnsName> = map.keys().take(MAX_DELEGATIONS / 8).cloned().collect();
                for v in victims {
                    map.remove(&v);
                }
            }
        }
        map.insert(
            zone,
            Delegation {
                servers: servers.into(),
                expires,
            },
        );
    }

    /// Drop a delegation whose servers all failed (lame / renumbered).
    pub fn remove(&self, zone: &DnsName) {
        self.map.write().remove(zone);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Regression (review C8): a cache full of live entries used to
    /// refuse every new zone (and rescan the whole map on each attempt).
    #[test]
    fn full_cache_still_admits_new_zones() {
        let c = DelegationCache::new();
        for i in 0..MAX_DELEGATIONS {
            c.insert(n(&format!("z{i}.evil.example")), vec![addr(53)], 86_400);
        }
        c.insert(n("example.com"), vec![addr(54)], 3600);
        assert!(
            c.closest(&n("www.example.com"))
                .is_some_and(|z| z.zone == n("example.com"))
        );
        assert!(c.map.read().len() <= MAX_DELEGATIONS);
    }

    fn n(s: &str) -> DnsName {
        DnsName::from_str(s).unwrap()
    }

    fn addr(port: u16) -> SocketAddr {
        SocketAddr::from(([192, 0, 2, 1], port))
    }

    #[test]
    fn closest_prefers_deepest_zone() {
        let c = DelegationCache::new();
        assert!(c.closest(&n("www.example.com")).is_none());
        c.insert(n("com"), vec![addr(1)], 300);
        c.insert(n("example.com"), vec![addr(2)], 300);
        let z = c.closest(&n("www.Example.com")).unwrap();
        assert_eq!(z.zone, n("example.com"));
        assert_eq!(&*z.servers, &[addr(2)]);
        let z = c.closest(&n("other.com")).unwrap();
        assert_eq!(z.zone, n("com"));
        // The zone itself is enclosed by its own delegation.
        assert_eq!(c.closest(&n("example.com")).unwrap().zone, n("example.com"));
        assert!(c.closest(&n("example.net")).is_none());
    }

    #[test]
    fn remove_falls_back_to_parent() {
        let c = DelegationCache::new();
        c.insert(n("com"), vec![addr(1)], 300);
        c.insert(n("example.com"), vec![addr(2)], 300);
        c.remove(&n("example.com"));
        assert_eq!(c.closest(&n("www.example.com")).unwrap().zone, n("com"));
    }

    #[test]
    fn root_empty_and_zero_ttl_are_not_cached() {
        let c = DelegationCache::new();
        c.insert(DnsName::root(), vec![addr(1)], 300);
        c.insert(n("com"), vec![], 300);
        c.insert(n("net"), vec![addr(1)], 0);
        assert!(c.closest(&n("a.com")).is_none());
        assert!(c.closest(&n("a.net")).is_none());
    }

    #[test]
    fn expired_delegation_is_ignored() {
        let c = DelegationCache::new();
        c.insert(n("com"), vec![addr(1)], 300);
        c.map.write().get_mut(&n("com")).unwrap().expires = Instant::now();
        assert!(c.closest(&n("a.com")).is_none());
    }
}
