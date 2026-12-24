use super::zone::Zone;
use super::zone_parser;
use super::zone_tree::ZoneTree;
use crate::protocol::name::DnsName;
use crate::protocol::record::RecordType;
use arc_swap::ArcSwap;
use parking_lot::Mutex;
use std::path::Path;
use std::sync::Arc;

/// Manages all loaded zones.
///
/// Reads are lock-free: the zone tree is published through an `ArcSwap`
/// and every query just loads the current snapshot. Writes (zone load,
/// reload, removal — rare control-plane events) copy the tree (a map of
/// `Arc<Zone>`, so no record data is copied), modify the copy and publish
/// it. Writers are serialized so concurrent updates never lose each other.
#[derive(Clone)]
pub struct ZoneCatalog {
    inner: Arc<ArcSwap<ZoneTree>>,
    write_lock: Arc<Mutex<()>>,
}

impl Default for ZoneCatalog {
    fn default() -> Self {
        Self::new()
    }
}

impl ZoneCatalog {
    pub fn new() -> Self {
        Self {
            inner: Arc::new(ArcSwap::from_pointee(ZoneTree::new())),
            write_lock: Arc::new(Mutex::new(())),
        }
    }

    /// Copy-on-write update of the published tree.
    fn update<R>(&self, f: impl FnOnce(&mut ZoneTree) -> R) -> R {
        let _guard = self.write_lock.lock();
        let mut tree = ZoneTree::clone(&self.inner.load());
        let out = f(&mut tree);
        self.inner.store(Arc::new(tree));
        out
    }

    /// Load all zone files from a directory.
    /// Expects files named like "example.com.zone".
    pub fn load_directory(&self, dir: &Path) -> anyhow::Result<usize> {
        let mut count = 0;

        if !dir.exists() {
            tracing::warn!(path = %dir.display(), "Zone directory does not exist");
            return Ok(0);
        }

        for entry in std::fs::read_dir(dir)? {
            let entry = entry?;
            let path = entry.path();

            if path.extension().and_then(|e| e.to_str()) != Some("zone") {
                continue;
            }

            // Derive origin from filename: "example.com.zone" -> "example.com"
            let origin_str = path
                .file_stem()
                .and_then(|s| s.to_str())
                .ok_or_else(|| anyhow::anyhow!("Invalid zone filename: {}", path.display()))?;

            let origin = DnsName::from_str(origin_str)
                .map_err(|e| anyhow::anyhow!("Invalid zone name '{}': {}", origin_str, e))?;

            match zone_parser::parse_zone_file(&path, &origin) {
                Ok(zone) => {
                    tracing::info!(
                        zone = %origin,
                        records = zone.record_count(),
                        "Loaded zone"
                    );
                    self.insert(zone);
                    count += 1;
                }
                Err(e) => {
                    tracing::error!(
                        zone = %origin,
                        path = %path.display(),
                        error = %e,
                        "Failed to load zone"
                    );
                }
            }
        }

        Ok(count)
    }

    /// Insert or replace a zone.
    pub fn insert(&self, zone: Zone) {
        let zone = Arc::new(zone);
        self.update(|tree| tree.insert(zone));
    }

    /// Remove a zone by origin.
    pub fn remove(&self, origin: &DnsName) -> Option<Arc<Zone>> {
        self.update(|tree| tree.remove(origin))
    }

    /// Reload a specific zone from its file.
    pub fn reload_zone(&self, dir: &Path, origin: &DnsName) -> anyhow::Result<()> {
        let filename = format!("{}.zone", origin.to_dotted().trim_end_matches('.'));
        let path = dir.join(filename);

        let zone = zone_parser::parse_zone_file(&path, origin)?;
        self.insert(zone);

        tracing::info!(zone = %origin, "Reloaded zone");
        Ok(())
    }

    /// Find the zone that is authoritative for a given name. Returns a
    /// shared handle to the loaded zone (no copy of its records).
    pub fn find_zone(&self, name: &DnsName) -> Option<Arc<Zone>> {
        self.inner.load().find_zone(name).cloned()
    }

    /// Run `f` on the zone authoritative for `name`, if any, without
    /// touching the zone's reference count — the query hot path. Loading
    /// the snapshot is lock-free.
    pub fn with_zone<R>(&self, name: &DnsName, f: impl FnOnce(&Zone) -> R) -> Option<R> {
        let tree = self.inner.load();
        tree.find_zone(name).map(|zone| f(zone))
    }

    /// Like [`Self::with_zone`], for a query of type `rtype`. DS records are
    /// in the parent zone, so a DS query at a zone's apex goes to the zone
    /// above if we have one that delegates it.
    pub fn with_zone_for<R>(
        &self,
        name: &DnsName,
        rtype: RecordType,
        f: impl FnOnce(&Zone) -> R,
    ) -> Option<R> {
        let tree = self.inner.load();
        let zone = tree.find_zone(name)?;
        if rtype == RecordType::DS
            && zone.origin == *name
            && let Some(above) = name.trim_left(1).filter(|_| !name.labels().is_empty())
            && let Some(parent) = tree.find_zone(&above)
            && parent.lookup(name, RecordType::NS).is_some()
        {
            return Some(f(parent));
        }
        Some(f(zone))
    }

    /// List all zone origins.
    pub fn zone_names(&self) -> Vec<DnsName> {
        self.inner
            .load()
            .zone_names()
            .into_iter()
            .cloned()
            .collect()
    }

    /// Number of loaded zones.
    pub fn zone_count(&self) -> usize {
        self.inner.load().len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol::rdata::SoaData;

    fn soa() -> SoaData {
        SoaData {
            mname: DnsName::from_str("ns1.example.com").unwrap(),
            rname: DnsName::from_str("admin.example.com").unwrap(),
            serial: 1,
            refresh: 3600,
            retry: 900,
            expire: 604800,
            minimum: 300,
        }
    }

    #[test]
    fn test_catalog_insert_find() {
        let catalog = ZoneCatalog::new();

        let origin = DnsName::from_str("example.com").unwrap();
        let zone = Zone::new(origin.clone(), soa(), 3600);

        catalog.insert(zone);
        assert_eq!(catalog.zone_count(), 1);

        let found = catalog.find_zone(&DnsName::from_str("www.example.com").unwrap());
        assert!(found.is_some());
        assert_eq!(found.unwrap().origin, origin);
    }

    /// find_zone must hand out the loaded zone itself, not a deep copy.
    #[test]
    fn test_find_zone_shares_the_loaded_zone() {
        let catalog = ZoneCatalog::new();
        catalog.insert(Zone::new(
            DnsName::from_str("example.com").unwrap(),
            soa(),
            3600,
        ));
        let q = DnsName::from_str("www.example.com").unwrap();
        let a = catalog.find_zone(&q).unwrap();
        let b = catalog.find_zone(&q).unwrap();
        assert!(Arc::ptr_eq(&a, &b), "find_zone must not copy the zone");
        let via_with = catalog.with_zone(&q, |z| z as *const Zone).unwrap();
        assert!(std::ptr::eq(via_with, Arc::as_ptr(&a)));
    }

    #[test]
    fn test_replace_and_remove_publish_new_snapshot() {
        let catalog = ZoneCatalog::new();
        let origin = DnsName::from_str("example.com").unwrap();
        catalog.insert(Zone::new(origin.clone(), soa(), 3600));
        let old = catalog.find_zone(&origin).unwrap();

        let mut s = soa();
        s.serial = 2;
        catalog.insert(Zone::new(origin.clone(), s, 3600));
        let new = catalog.find_zone(&origin).unwrap();
        assert_eq!(new.soa.serial, 2);
        // A reader holding the old snapshot keeps a consistent view.
        assert_eq!(old.soa.serial, 1);
        assert_eq!(catalog.zone_count(), 1);

        let removed = catalog.remove(&origin).unwrap();
        assert!(Arc::ptr_eq(&removed, &new));
        assert!(catalog.find_zone(&origin).is_none());
        assert_eq!(catalog.zone_count(), 0);
        assert!(catalog.with_zone(&origin, |_| ()).is_none());
    }

    #[test]
    fn test_concurrent_inserts_are_not_lost() {
        let catalog = ZoneCatalog::new();
        let handles: Vec<_> = (0..8)
            .map(|t| {
                let c = catalog.clone();
                std::thread::spawn(move || {
                    for i in 0..25 {
                        let name = DnsName::from_str(&format!("z{t}-{i}.test")).unwrap();
                        c.insert(Zone::new(name, soa(), 60));
                    }
                })
            })
            .collect();
        for h in handles {
            h.join().unwrap();
        }
        assert_eq!(catalog.zone_count(), 200);
    }
}
