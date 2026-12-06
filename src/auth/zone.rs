use super::name_key::{LabelView, Labels, NameKey, WildcardLabels};
use super::wire::{AnswerWire, NegativeWire};
use crate::protocol::name::DnsName;
use crate::protocol::rdata::SoaData;
use crate::protocol::record::{RecordClass, RecordType, ResourceRecord};
use std::collections::HashMap;
use std::sync::OnceLock;
use std::sync::atomic::{AtomicBool, Ordering};

const MAX_RECORDS_PER_ZONE: usize = 1_000_000;
const MAX_RECORDS_PER_RRSET: usize = 1_000;

/// A DNS zone containing all records for a domain.
///
/// Records are indexed by owner name: one hash probe finds every RRset at
/// a name, so exact lookups, NODATA / NXDOMAIN decisions and wildcard
/// checks cost O(1) per probed name regardless of zone size.
#[derive(Debug, Clone)]
pub struct Zone {
    /// Zone origin (e.g., "example.com.")
    pub origin: DnsName,
    /// SOA record for this zone
    pub soa: SoaData,
    /// SOA TTL
    pub soa_ttl: u32,
    /// Owner name -> the RRsets at that name. Only names that own at least
    /// one record are present.
    nodes: HashMap<NameKey, Node>,
    /// Total records across all RRsets (kept current by `add_record`).
    record_count: usize,
    /// Owner names whose leftmost label is `*`. Zero lets queries skip the
    /// wildcard search entirely.
    wildcard_names: usize,
    /// NS RRsets below the apex. Zero lets queries skip the delegation
    /// search entirely.
    delegation_rrsets: usize,
    /// Memoized SOA authority section of NXDOMAIN / NODATA answers
    /// (`None` if it could not be captured; the message path is used then).
    negative_wire: OnceLock<Option<NegativeWire>>,
    /// Set once any RRset's answer wire has been memoized, so `add_record`
    /// only pays for invalidation when there is something to invalidate.
    answer_wires_built: MemoFlag,
}

/// An `AtomicBool` that clones by value (for `#[derive(Clone)]`).
#[derive(Debug, Default)]
struct MemoFlag(AtomicBool);

impl Clone for MemoFlag {
    fn clone(&self) -> Self {
        Self(AtomicBool::new(self.0.load(Ordering::Relaxed)))
    }
}

/// All RRsets owned by one name, sorted by record type.
#[derive(Debug, Clone, Default)]
struct Node {
    rrsets: Vec<RRSet>,
}

impl Node {
    fn position(&self, rtype: RecordType) -> Result<usize, usize> {
        let t = u16::from(rtype);
        self.rrsets
            .binary_search_by_key(&t, |rs| u16::from(rs.rtype))
    }

    fn get(&self, rtype: RecordType) -> Option<&RRSet> {
        self.position(rtype).ok().map(|i| &self.rrsets[i])
    }
}

/// A set of resource records with the same name and type.
#[derive(Debug, Clone)]
pub struct RRSet {
    pub name: DnsName,
    pub rtype: RecordType,
    pub rclass: RecordClass,
    pub ttl: u32,
    pub records: Vec<ResourceRecord>,
    /// Memoized response body answering with this RRset at its owner name.
    wire: OnceLock<AnswerWire>,
}

impl Zone {
    pub fn new(origin: DnsName, soa: SoaData, soa_ttl: u32) -> Self {
        Self {
            origin,
            soa,
            soa_ttl,
            nodes: HashMap::new(),
            record_count: 0,
            wildcard_names: 0,
            delegation_rrsets: 0,
            negative_wire: OnceLock::new(),
            answer_wires_built: MemoFlag::default(),
        }
    }

    fn node(&self, name: &dyn LabelView) -> Option<&Node> {
        self.nodes.get(name)
    }

    /// Add a resource record to this zone.
    /// Returns false if the zone or RRSet record limit has been reached.
    pub fn add_record(&mut self, rr: ResourceRecord) -> bool {
        // Enforce zone size limits
        if self.record_count >= MAX_RECORDS_PER_ZONE {
            tracing::warn!(zone = %self.origin, "Zone record limit reached ({})", MAX_RECORDS_PER_ZONE);
            return false;
        }

        let probe = Labels(rr.name.labels());
        if !self.nodes.contains_key(&probe as &dyn LabelView) {
            if rr.name.labels().first().is_some_and(|l| l == b"*") {
                self.wildcard_names += 1;
            }
            self.nodes.insert(NameKey(rr.name.clone()), Node::default());
        }
        let node = self
            .nodes
            .get_mut(&probe as &dyn LabelView)
            .expect("node inserted above");

        let idx = match node.position(rr.rtype) {
            Ok(i) => i,
            Err(i) => {
                if rr.rtype == RecordType::NS && rr.name != self.origin {
                    self.delegation_rrsets += 1;
                }
                node.rrsets.insert(
                    i,
                    RRSet {
                        name: rr.name.clone(),
                        rtype: rr.rtype,
                        rclass: rr.rclass,
                        ttl: rr.ttl,
                        records: Vec::new(),
                        wire: OnceLock::new(),
                    },
                );
                i
            }
        };
        let rrset = &mut node.rrsets[idx];

        if rrset.records.len() >= MAX_RECORDS_PER_RRSET {
            tracing::warn!(name = %rr.name, rtype = %rr.rtype, "RRSet record limit reached ({})", MAX_RECORDS_PER_RRSET);
            return false;
        }

        let apex_ns = rr.rtype == RecordType::NS && rr.name == self.origin;
        rrset.records.push(rr);
        // Zones are normally complete before they answer anything, but keep
        // memoized answers exact if records are added afterwards: this
        // RRset's answer changed, and every answer carries the apex NS.
        rrset.wire.take();
        if apex_ns && self.answer_wires_built.0.swap(false, Ordering::Relaxed) {
            for node in self.nodes.values_mut() {
                for rs in &mut node.rrsets {
                    rs.wire.take();
                }
            }
        }
        self.record_count += 1;
        true
    }

    /// The memoized answer body for `rrset` (an RRset of this zone), built
    /// by `build` on first use.
    pub(super) fn answer_wire<'a>(
        &self,
        rrset: &'a RRSet,
        build: impl FnOnce() -> AnswerWire,
    ) -> &'a AnswerWire {
        rrset.wire.get_or_init(|| {
            self.answer_wires_built.0.store(true, Ordering::Relaxed);
            build()
        })
    }

    /// The memoized negative-answer authority section, built by `build` on
    /// first use. It depends only on the origin and SOA, which `add_record`
    /// never changes.
    pub(super) fn negative_wire(
        &self,
        build: impl FnOnce() -> Option<NegativeWire>,
    ) -> Option<&NegativeWire> {
        self.negative_wire.get_or_init(build).as_ref()
    }

    /// Total number of records in the zone (excluding the synthesized SOA
    /// unless it was added explicitly).
    pub fn record_count(&self) -> usize {
        self.record_count
    }

    /// Iterate over every RRset in the zone (no particular order).
    pub fn rrsets(&self) -> impl Iterator<Item = &RRSet> {
        self.nodes.values().flat_map(|n| n.rrsets.iter())
    }

    /// Look up records by name and type.
    pub fn lookup(&self, name: &DnsName, rtype: RecordType) -> Option<&RRSet> {
        self.node(&Labels(name.labels()))?.get(rtype)
    }

    /// Look up any records for a name (any type).
    pub fn lookup_any(&self, name: &DnsName) -> &[RRSet] {
        self.node(&Labels(name.labels()))
            .map_or(&[], |n| n.rrsets.as_slice())
    }

    /// Check if a name exists in the zone (has any records).
    pub fn name_exists(&self, name: &DnsName) -> bool {
        self.nodes
            .contains_key(&Labels(name.labels()) as &dyn LabelView)
    }

    /// Whether any owner name in the zone is a wildcard (`*.<name>`).
    pub fn has_wildcards(&self) -> bool {
        self.wildcard_names > 0
    }

    /// Check if a name is within this zone (is a subdomain of the origin or equal).
    pub fn contains_name(&self, name: &DnsName) -> bool {
        name.is_subdomain_of(&self.origin)
    }

    /// Find NS records for a delegation point (if any) between the query name and the zone origin.
    pub fn find_delegation(&self, name: &DnsName) -> Option<&RRSet> {
        if self.delegation_rrsets == 0 {
            return None;
        }
        let origin_len = self.origin.labels().len();
        let name_labels = name.labels();

        // Walk from zone origin down to the query name looking for NS records
        // Skip the zone apex (that's not a delegation)
        for i in (origin_len + 1)..=name_labels.len() {
            let candidate = Labels(name_labels.suffix(name_labels.len() - i));
            if let Some(ns_rrset) = self.node(&candidate).and_then(|n| n.get(RecordType::NS)) {
                return Some(ns_rrset);
            }
        }
        None
    }

    /// Find wildcard match for a name (e.g., *.example.com matches foo.example.com).
    /// Returns the wildcard's RRset of the requested type when it has one,
    /// otherwise one of its other RRsets (the caller then answers NODATA).
    pub fn find_wildcard(&self, name: &DnsName, rtype: RecordType) -> Option<&RRSet> {
        if self.wildcard_names == 0 {
            return None;
        }
        let name_labels = name.labels();
        let origin_len = self.origin.labels().len();

        if name_labels.len() <= origin_len {
            return None;
        }

        // Try wildcard at the closest enclosing name
        // e.g., for "foo.bar.example.com", try "*.bar.example.com", then "*.example.com"
        for i in 1..=(name_labels.len() - origin_len) {
            let Some(node) = self.node(&WildcardLabels(name_labels.suffix(i))) else {
                continue;
            };
            if let Some(rrset) = node.get(rtype) {
                return Some(rrset);
            }
            if let Some(first) = node.rrsets.first() {
                return Some(first);
            }
        }

        None
    }

    /// Get the SOA record as a ResourceRecord.
    pub fn soa_record(&self) -> ResourceRecord {
        use crate::protocol::rdata::RData;
        ResourceRecord {
            name: self.origin.clone(),
            rtype: RecordType::SOA,
            rclass: RecordClass::IN,
            ttl: self.soa_ttl,
            rdata: RData::SOA(self.soa.clone()),
        }
    }

    /// Get NS records at the zone apex.
    pub fn apex_ns(&self) -> Option<&RRSet> {
        self.lookup(&self.origin, RecordType::NS)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol::rdata::RData;
    use std::net::Ipv4Addr;

    fn test_zone() -> Zone {
        let origin = DnsName::from_str("example.com").unwrap();
        let soa = SoaData {
            mname: DnsName::from_str("ns1.example.com").unwrap(),
            rname: DnsName::from_str("admin.example.com").unwrap(),
            serial: 2024010101,
            refresh: 3600,
            retry: 900,
            expire: 604800,
            minimum: 300,
        };
        let mut zone = Zone::new(origin.clone(), soa, 3600);

        // Add some records
        zone.add_record(ResourceRecord {
            name: origin.clone(),
            rtype: RecordType::A,
            rclass: RecordClass::IN,
            ttl: 300,
            rdata: RData::A(Ipv4Addr::new(93, 184, 216, 34)),
        });

        zone.add_record(ResourceRecord {
            name: DnsName::from_str("www.example.com").unwrap(),
            rtype: RecordType::A,
            rclass: RecordClass::IN,
            ttl: 300,
            rdata: RData::A(Ipv4Addr::new(93, 184, 216, 34)),
        });

        zone
    }

    #[test]
    fn test_zone_lookup() {
        let zone = test_zone();
        let result = zone.lookup(
            &DnsName::from_str("www.example.com").unwrap(),
            RecordType::A,
        );
        assert!(result.is_some());
        assert_eq!(result.unwrap().records.len(), 1);
    }

    #[test]
    fn test_zone_lookup_miss() {
        let zone = test_zone();
        let result = zone.lookup(
            &DnsName::from_str("missing.example.com").unwrap(),
            RecordType::A,
        );
        assert!(result.is_none());
    }

    #[test]
    fn test_zone_contains_name() {
        let zone = test_zone();
        assert!(zone.contains_name(&DnsName::from_str("example.com").unwrap()));
        assert!(zone.contains_name(&DnsName::from_str("www.example.com").unwrap()));
        assert!(zone.contains_name(&DnsName::from_str("deep.sub.example.com").unwrap()));
        assert!(!zone.contains_name(&DnsName::from_str("other.com").unwrap()));
    }

    #[test]
    fn test_zone_name_exists() {
        let zone = test_zone();
        assert!(zone.name_exists(&DnsName::from_str("example.com").unwrap()));
        assert!(zone.name_exists(&DnsName::from_str("www.example.com").unwrap()));
        assert!(!zone.name_exists(&DnsName::from_str("missing.example.com").unwrap()));
        // Empty non-terminals are not "existing" names (unchanged behaviour):
        // "example.com" and "www.example.com" own records, "com" does not.
        assert!(!zone.name_exists(&DnsName::from_str("com").unwrap()));
    }

    fn a(name: &str, ip: [u8; 4]) -> ResourceRecord {
        ResourceRecord {
            name: DnsName::from_str(name).unwrap(),
            rtype: RecordType::A,
            rclass: RecordClass::IN,
            ttl: 300,
            rdata: RData::A(Ipv4Addr::from(ip)),
        }
    }

    #[test]
    fn test_record_count_is_maintained() {
        let mut zone = test_zone();
        assert_eq!(zone.record_count(), 2);
        assert!(zone.add_record(a("www.example.com", [1, 1, 1, 1])));
        assert!(zone.add_record(a("x.example.com", [1, 1, 1, 2])));
        assert_eq!(zone.record_count(), 4);
        assert_eq!(
            zone.rrsets().map(|rs| rs.records.len()).sum::<usize>(),
            zone.record_count()
        );
    }

    #[test]
    fn test_rrset_limit_rejects_and_does_not_count() {
        let mut zone = test_zone();
        for i in 0..MAX_RECORDS_PER_RRSET {
            let ip = (i as u32).to_be_bytes();
            assert!(zone.add_record(a("big.example.com", ip)));
        }
        let before = zone.record_count();
        assert!(!zone.add_record(a("big.example.com", [9, 9, 9, 9])));
        assert_eq!(zone.record_count(), before);
    }

    #[test]
    fn test_lookup_any_and_case_insensitive_lookup() {
        let mut zone = test_zone();
        zone.add_record(ResourceRecord {
            name: DnsName::from_str("www.example.com").unwrap(),
            rtype: RecordType::TXT,
            rclass: RecordClass::IN,
            ttl: 300,
            rdata: RData::TXT(vec![b"hi".to_vec()]),
        });
        let www = DnsName::from_str("www.example.com").unwrap();
        let types: Vec<_> = zone.lookup_any(&www).iter().map(|r| r.rtype).collect();
        assert_eq!(types.len(), 2);
        assert!(types.contains(&RecordType::A) && types.contains(&RecordType::TXT));
        assert!(
            zone.lookup_any(&DnsName::from_str("nope.example.com").unwrap())
                .is_empty()
        );

        let upper = DnsName::from_labels(&[b"WWW".as_slice(), b"Example", b"COM"]).unwrap();
        assert!(zone.lookup(&upper, RecordType::A).is_some());
    }

    #[test]
    fn test_wildcard_lookup() {
        let mut zone = test_zone();
        assert!(!zone.has_wildcards());
        let q = DnsName::from_str("foo.bar.example.com").unwrap();
        assert!(zone.find_wildcard(&q, RecordType::A).is_none());

        zone.add_record(a("*.example.com", [10, 0, 0, 1]));
        zone.add_record(ResourceRecord {
            name: DnsName::from_str("*.bar.example.com").unwrap(),
            rtype: RecordType::TXT,
            rclass: RecordClass::IN,
            ttl: 300,
            rdata: RData::TXT(vec![b"w".to_vec()]),
        });
        assert!(zone.has_wildcards());

        // Closest wildcard first; it lacks A, so its other RRset comes back.
        let rs = zone.find_wildcard(&q, RecordType::A).unwrap();
        assert_eq!(rs.rtype, RecordType::TXT);
        assert_eq!(rs.name.to_dotted(), "*.bar.example.com.");

        let rs = zone
            .find_wildcard(&DnsName::from_str("x.example.com").unwrap(), RecordType::A)
            .unwrap();
        assert_eq!(rs.rtype, RecordType::A);

        // The apex itself never matches a wildcard.
        assert!(
            zone.find_wildcard(&DnsName::from_str("example.com").unwrap(), RecordType::A)
                .is_none()
        );
    }

    #[test]
    fn test_delegation_lookup() {
        let mut zone = test_zone();
        let q = DnsName::from_str("www.sub.example.com").unwrap();
        // Apex NS is not a delegation.
        zone.add_record(ResourceRecord {
            name: DnsName::from_str("example.com").unwrap(),
            rtype: RecordType::NS,
            rclass: RecordClass::IN,
            ttl: 300,
            rdata: RData::NS(DnsName::from_str("ns1.example.com").unwrap()),
        });
        assert!(zone.find_delegation(&q).is_none());

        zone.add_record(ResourceRecord {
            name: DnsName::from_str("sub.example.com").unwrap(),
            rtype: RecordType::NS,
            rclass: RecordClass::IN,
            ttl: 300,
            rdata: RData::NS(DnsName::from_str("ns.sub.example.com").unwrap()),
        });
        let ns = zone.find_delegation(&q).unwrap();
        assert_eq!(ns.name.to_dotted(), "sub.example.com.");
        assert!(
            zone.find_delegation(&DnsName::from_str("sub.example.com").unwrap())
                .is_some()
        );
        assert!(
            zone.find_delegation(&DnsName::from_str("www.example.com").unwrap())
                .is_none()
        );
    }

    fn big_zone(n: usize) -> Zone {
        let mut zone = test_zone();
        for i in 0..n {
            let ip = (i as u32).to_be_bytes();
            assert!(zone.add_record(a(&format!("host{i}.example.com"), ip)));
        }
        zone
    }

    /// Zone load must be linear: 100k inserts used to re-sum every RRset per
    /// insert (O(n^2), minutes); now a running count makes it well under a
    /// second even in debug builds.
    #[test]
    fn test_large_zone_load_is_linear() {
        let start = std::time::Instant::now();
        let zone = big_zone(100_000);
        let elapsed = start.elapsed();
        assert_eq!(zone.record_count(), 100_002);
        assert!(
            elapsed < std::time::Duration::from_secs(10),
            "100k-record zone load took {elapsed:?}"
        );
    }

    /// Negative lookups must not scan the zone: 10k misses against a
    /// 100k-name zone with a wildcard used to cost 10k * O(zone).
    #[test]
    fn test_negative_lookups_do_not_scan_the_zone() {
        let mut zone = big_zone(100_000);
        zone.add_record(a("*.wild.example.com", [1, 2, 3, 4]));
        let names: Vec<_> = (0..10_000)
            .map(|i| DnsName::from_str(&format!("r{i}.deep.sub.example.com")).unwrap())
            .collect();
        let start = std::time::Instant::now();
        for n in &names {
            assert!(!zone.name_exists(n));
            assert!(zone.lookup(n, RecordType::A).is_none());
            assert!(zone.find_wildcard(n, RecordType::A).is_none());
            assert!(zone.find_delegation(n).is_none());
        }
        let elapsed = start.elapsed();
        assert!(
            elapsed < std::time::Duration::from_secs(2),
            "10k negative lookups took {elapsed:?}"
        );
    }

    /// A memoized answer must not survive a change to the records it was
    /// built from (the RRset itself, or the apex NS every answer carries).
    #[test]
    fn test_add_record_invalidates_memoized_answers() {
        let mut zone = test_zone();
        let www = DnsName::from_str("www.example.com").unwrap();
        let apex = DnsName::from_str("example.com").unwrap();
        let build = |zone: &Zone, name: &DnsName| {
            let rs = zone.lookup(name, RecordType::A).unwrap();
            zone.answer_wire(rs, || {
                let mut msg = crate::protocol::message::Message::formerr(0);
                msg.answers = rs.records.clone();
                AnswerWire::from_message(&msg, name)
            });
        };
        let built = |zone: &Zone, name: &DnsName| {
            zone.lookup(name, RecordType::A)
                .unwrap()
                .wire
                .get()
                .is_some()
        };

        build(&zone, &www);
        build(&zone, &apex);
        zone.add_record(a("www.example.com", [5, 5, 5, 5]));
        assert!(!built(&zone, &www), "changed RRset keeps a stale answer");
        assert!(built(&zone, &apex), "unrelated RRset needlessly dropped");

        build(&zone, &www);
        zone.add_record(ResourceRecord {
            name: apex.clone(),
            rtype: RecordType::NS,
            rclass: RecordClass::IN,
            ttl: 300,
            rdata: RData::NS(DnsName::from_str("ns1.example.com").unwrap()),
        });
        assert!(!built(&zone, &www) && !built(&zone, &apex));
    }
}
