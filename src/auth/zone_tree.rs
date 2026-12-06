use super::name_key::{LabelView, Labels, NameKey};
use super::zone::Zone;
use crate::protocol::name::DnsName;
use std::collections::HashMap;
use std::sync::Arc;

/// A set of zones indexed by origin name for fast zone lookup.
/// Supports finding the most specific (longest matching) zone for a query name.
///
/// Zones are held as `Arc<Zone>` so the catalog can hand them out (and
/// copy the tree on writes) without deep-copying their record sets.
#[derive(Debug, Default, Clone)]
pub struct ZoneTree {
    zones: HashMap<NameKey, Arc<Zone>>,
    /// Bit `n` set ⇔ some zone origin has exactly `n` labels. A name has at
    /// most 127 labels, so 128 bits cover every depth. Lets `find_zone`
    /// probe only the suffix lengths that can possibly match — one hash
    /// probe for a single-zone server.
    depth_mask: u128,
}

impl ZoneTree {
    pub fn new() -> Self {
        Self::default()
    }

    fn rebuild_depth_mask(&mut self) {
        self.depth_mask = self
            .zones
            .keys()
            .fold(0u128, |m, k| m | depth_bit(k.0.labels().len()));
    }

    /// Insert a zone into the tree, replacing any zone with the same origin.
    pub fn insert(&mut self, zone: Arc<Zone>) -> Option<Arc<Zone>> {
        self.depth_mask |= depth_bit(zone.origin.labels().len());
        self.zones.insert(NameKey(zone.origin.clone()), zone)
    }

    /// Remove a zone by origin name.
    pub fn remove(&mut self, origin: &DnsName) -> Option<Arc<Zone>> {
        let removed = self
            .zones
            .remove(&Labels(origin.labels()) as &dyn LabelView);
        if removed.is_some() {
            self.rebuild_depth_mask();
        }
        removed
    }

    /// Find the best matching zone for a query name: the zone with the
    /// longest origin that is a suffix of `name` (the root zone last).
    /// Allocation-free: suffixes are probed as borrowed label slices.
    pub fn find_zone(&self, name: &DnsName) -> Option<&Arc<Zone>> {
        if self.depth_mask == 0 {
            return None;
        }
        let labels = name.labels();
        // i = labels.len() is the root suffix.
        for i in 0..=labels.len() {
            if self.depth_mask & depth_bit(labels.len() - i) == 0 {
                continue;
            }
            if let Some(zone) = self.zones.get(&Labels(labels.suffix(i)) as &dyn LabelView) {
                return Some(zone);
            }
        }
        None
    }

    /// Find a zone by exact origin name.
    pub fn get_zone(&self, origin: &DnsName) -> Option<&Arc<Zone>> {
        self.zones.get(&Labels(origin.labels()) as &dyn LabelView)
    }

    /// List all zone origins.
    pub fn zone_names(&self) -> Vec<&DnsName> {
        self.zones.keys().map(|k| &k.0).collect()
    }

    /// Number of zones.
    pub fn len(&self) -> usize {
        self.zones.len()
    }

    pub fn is_empty(&self) -> bool {
        self.zones.is_empty()
    }
}

#[inline]
fn depth_bit(labels: usize) -> u128 {
    if labels < 128 { 1u128 << labels } else { 0 }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol::rdata::SoaData;

    fn make_zone(origin: &str) -> Arc<Zone> {
        let origin = DnsName::from_str(origin).unwrap();
        Arc::new(Zone::new(
            origin.clone(),
            SoaData {
                mname: DnsName::from_str("ns1.example.com").unwrap(),
                rname: DnsName::from_str("admin.example.com").unwrap(),
                serial: 1,
                refresh: 3600,
                retry: 900,
                expire: 604800,
                minimum: 300,
            },
            3600,
        ))
    }

    #[test]
    fn test_zone_tree_find() {
        let mut tree = ZoneTree::new();
        tree.insert(make_zone("example.com"));
        tree.insert(make_zone("sub.example.com"));

        // Should find sub.example.com for www.sub.example.com
        let zone = tree.find_zone(&DnsName::from_str("www.sub.example.com").unwrap());
        assert!(zone.is_some());
        assert_eq!(zone.unwrap().origin.to_dotted(), "sub.example.com.");

        // Should find example.com for www.example.com
        let zone = tree.find_zone(&DnsName::from_str("www.example.com").unwrap());
        assert!(zone.is_some());
        assert_eq!(zone.unwrap().origin.to_dotted(), "example.com.");

        // Should return None for unrelated domain
        let zone = tree.find_zone(&DnsName::from_str("www.other.com").unwrap());
        assert!(zone.is_none());
    }

    #[test]
    fn test_zone_tree_insert_remove() {
        let mut tree = ZoneTree::new();
        tree.insert(make_zone("example.com"));
        assert_eq!(tree.len(), 1);

        tree.remove(&DnsName::from_str("example.com").unwrap());
        assert_eq!(tree.len(), 0);
    }

    #[test]
    fn test_zone_tree_empty_short_circuits() {
        let tree = ZoneTree::new();
        assert!(tree.is_empty());
        assert!(
            tree.find_zone(&DnsName::from_str("www.example.com").unwrap())
                .is_none()
        );
        assert!(tree.find_zone(&DnsName::root()).is_none());
    }

    #[test]
    fn test_zone_tree_root_zone_and_exact_apex() {
        let mut tree = ZoneTree::new();
        tree.insert(make_zone("."));
        tree.insert(make_zone("example.com"));

        let z = tree.find_zone(&DnsName::from_str("example.com").unwrap());
        assert_eq!(z.unwrap().origin.to_dotted(), "example.com.");
        let z = tree.find_zone(&DnsName::from_str("www.other.org").unwrap());
        assert_eq!(z.unwrap().origin, DnsName::root());
        let z = tree.find_zone(&DnsName::root());
        assert_eq!(z.unwrap().origin, DnsName::root());
    }

    #[test]
    fn test_zone_tree_case_insensitive_and_remove_updates_depths() {
        let mut tree = ZoneTree::new();
        tree.insert(make_zone("example.com"));
        tree.insert(make_zone("a.b.example.com"));
        let raw =
            DnsName::from_labels(&[b"WWW".as_slice(), b"A", b"B", b"Example", b"COM"]).unwrap();
        assert_eq!(
            tree.find_zone(&raw).unwrap().origin.to_dotted(),
            "a.b.example.com."
        );

        tree.remove(&DnsName::from_str("a.b.example.com").unwrap());
        assert_eq!(
            tree.find_zone(&raw).unwrap().origin.to_dotted(),
            "example.com."
        );
        tree.remove(&DnsName::from_str("example.com").unwrap());
        assert!(tree.find_zone(&raw).is_none());
        assert_eq!(tree.depth_mask, 0);
    }

    #[test]
    fn test_zone_tree_find_returns_shared_zone() {
        let mut tree = ZoneTree::new();
        let zone = make_zone("example.com");
        tree.insert(zone.clone());
        let q = DnsName::from_str("www.example.com").unwrap();
        assert!(Arc::ptr_eq(tree.find_zone(&q).unwrap(), &zone));
    }
}
