use super::clock;
use crate::dnssec::ValidationStatus;
use crate::protocol::name::{CompressionMap, DnsName};
use crate::protocol::rcode::Rcode;
use crate::protocol::rdata::RData;
use crate::protocol::record::{RecordClass, RecordType, ResourceRecord};
use std::sync::OnceLock;

/// Precomputed wire form of a cached response body: the question section
/// followed by the answer and (for negative entries) authority records,
/// per minimal-responses. Label compression is already resolved against the
/// canonical layout — a 12-byte header with the question starting at byte 12
/// — so the compression pointers inside are valid whenever this blob is
/// placed at buffer offset 12.
///
/// Built once, on the first cache hit for an entry, and reused for every
/// subsequent hit. Only the response header and the record TTLs change
/// between hits, so hits memcpy this blob and patch the TTL fields rather
/// than re-encoding and re-compressing every record from scratch (which
/// profiling showed was ~20% of the cached hot path's CPU).
#[derive(Debug, Clone)]
pub struct CachedWire {
    /// Body bytes: question + answer RRs + authority RRs. TTL fields are
    /// zero placeholders — the sender patches them per hit.
    pub body: Box<[u8]>,
    /// Body-relative offsets of each 4-byte TTL field to patch per hit.
    pub ttl_offsets: Box<[u32]>,
    /// Answer record count baked into `body`.
    pub an_count: u16,
    /// Authority record count baked into `body` (0 unless kept).
    pub ns_count: u16,
}

/// A cached DNS response entry.
#[derive(Debug, Clone)]
pub struct CacheEntry {
    /// The answer records
    pub answers: Vec<ResourceRecord>,
    /// Authority section records
    pub authority: Vec<ResourceRecord>,
    /// Additional section records
    pub additional: Vec<ResourceRecord>,
    /// Whether this is a negative cache entry (NXDOMAIN or NODATA)
    pub negative: bool,
    /// Original rcode for negative entries (NxDomain vs NoError/NODATA)
    pub negative_rcode: Rcode,
    /// Original TTL in seconds (as received; clamped on cache insert)
    pub original_ttl: u32,
    /// When this entry was created, in coarse-clock seconds
    /// ([`clock::now_secs`]). With `original_ttl` it fixes the absolute
    /// expiry ([`CacheEntry::expires_at`]).
    pub inserted_at: u32,
    /// DNSSEC validation status of the cached data.
    pub status: ValidationStatus,
    /// Extended DNS Error (RFC 8914) info code returned with this entry —
    /// set on Bogus entries, which hold no data, only SERVFAIL + EDE.
    pub ede: Option<u16>,
    /// Hard TTL ceiling applied after the cache's `min_ttl` floor: the
    /// earliest RRSIG expiration (RFC 4035 §5.3.3), so neither `min_ttl`
    /// nor the TTL of the records can keep signed data past the moment its
    /// signatures expire.
    pub ttl_ceiling: Option<u32>,
    /// Lazily-built precomputed wire response body (see [`CachedWire`])
    /// for clients without DO: DNSSEC records left out. Interior-mutable
    /// so it can fill on the first hit while the entry is shared
    /// read-only behind an `Arc`.
    pub wire: OnceLock<CachedWire>,
    /// The same for DO clients: RRSIGs, and the NSEC / NSEC3 records of
    /// negative and wildcard answers (plan M2). Built only on the first
    /// DO hit, and boxed so entries no DO client asks for pay one pointer
    /// for it rather than a whole inline `CachedWire`.
    pub wire_do: OnceLock<Box<CachedWire>>,
    /// Bytes the cache charged for this entry ([`CacheEntry::approx_bytes`]
    /// at insert); 0 until inserted. Kept here, not in the cache's map
    /// item, so the map bucket stays small.
    pub charged_bytes: u32,
}

/// Cache lookup key: (name, type, class)
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct CacheKey {
    pub name: DnsName,
    pub rtype: RecordType,
    pub rclass: RecordClass,
}

impl CacheKey {
    pub fn new(name: DnsName, rtype: RecordType, rclass: RecordClass) -> Self {
        Self {
            name,
            rtype,
            rclass,
        }
    }
}

impl CacheEntry {
    pub fn new(
        answers: Vec<ResourceRecord>,
        authority: Vec<ResourceRecord>,
        additional: Vec<ResourceRecord>,
        ttl: u32,
        negative: bool,
        negative_rcode: Rcode,
    ) -> Self {
        Self {
            answers,
            authority,
            additional,
            negative,
            negative_rcode,
            original_ttl: ttl,
            inserted_at: clock::now_secs(),
            status: ValidationStatus::Insecure,
            ede: None,
            ttl_ceiling: None,
            wire: OnceLock::new(),
            wire_do: OnceLock::new(),
            charged_bytes: 0,
        }
    }

    /// Approximate heap + inline bytes this entry holds once cached under
    /// `qname`, for the cache's byte budget: the entry itself, each
    /// record's parsed form counted allocation by allocation (so
    /// adversarial rdata such as a TXT of thousands of empty strings is
    /// charged what it really holds), and the two lazily-built wire forms
    /// ([`CacheEntry::wire`], [`CacheEntry::wire_do`]) a hit can fill in.
    /// The wire forms are measured by encoding the question and records the
    /// way they are built (label compression included), so names that
    /// compress well on the wire aren't over-charged, and long query names
    /// on record-less entries aren't under-charged.
    pub fn approx_bytes(&self, qname: &DnsName) -> usize {
        let sections = [&self.answers, &self.authority, &self.additional];
        let vec_slots: usize = sections
            .iter()
            .map(|v| heap(v.capacity() * std::mem::size_of::<ResourceRecord>()))
            .sum();
        let parsed: usize = sections
            .iter()
            .flat_map(|v| v.iter())
            .map(|rr| name_heap(&rr.name) + rdata_heap(&rr.rdata))
            .sum();
        std::mem::size_of::<CacheEntry>() + vec_slots + parsed + self.wire_charge(qname)
    }

    /// The part of [`approx_bytes`](Self::approx_bytes) for the two
    /// lazily-built wire forms. Each holds the question plus (at most) every
    /// answer and authority record, and a u32 TTL offset per record;
    /// `wire` sits inline in the entry, `wire_do` is boxed.
    ///
    /// Not a strict upper bound in one pathological shape: when a record
    /// only the DO form keeps (an RRSIG) wrote a long name below the 16 KiB
    /// compression-pointer limit, the non-DO form may have to repeat that
    /// name uncompressed past it. Measured worst case is ~1.5x under the
    /// real total, which stays inside the budget's design margin (parsed
    /// names are always charged in full).
    pub(crate) fn wire_charge(&self, qname: &DnsName) -> usize {
        let mut buf = vec![0u8; WIRE_HEADER_LEN];
        let mut map = CompressionMap::default();
        qname.encode_compressed(&mut buf, &mut map);
        buf.extend_from_slice(&[0; 4]); // qtype + qclass
        let mut wire_records = 0;
        for rr in self.answers.iter().chain(&self.authority) {
            rr.encode_compressed(&mut buf, &mut map);
            wire_records += 1;
        }
        let one_form = heap(buf.len() - WIRE_HEADER_LEN) + heap(wire_records * 4);
        heap(std::mem::size_of::<CachedWire>()) + 2 * one_form
    }

    /// Record the validation status of the data.
    pub fn with_status(mut self, status: ValidationStatus) -> Self {
        self.status = status;
        self
    }

    /// Cap the entry's lifetime regardless of `min_ttl` (see
    /// [`CacheEntry::ttl_ceiling`]).
    pub fn with_ttl_ceiling(mut self, ceiling: Option<u32>) -> Self {
        self.ttl_ceiling = ceiling;
        self
    }

    /// A Bogus entry: no data, answered as SERVFAIL with `ede`. Never
    /// served stale, and bypassed by CD=1 queries (plan H3).
    pub fn bogus(ttl: u32, ede: u16) -> Self {
        let mut entry = Self::new(vec![], vec![], vec![], ttl, true, Rcode::ServFail);
        entry.status = ValidationStatus::Bogus;
        entry.ede = Some(ede);
        entry
    }

    /// Test helper: pretend the entry was created `secs` seconds earlier.
    #[cfg(test)]
    pub fn backdate(&mut self, secs: u32) {
        self.inserted_at = self.inserted_at.saturating_sub(secs);
    }

    pub fn is_bogus(&self) -> bool {
        self.status == ValidationStatus::Bogus
    }

    /// Absolute coarse-clock second at which the original TTL runs out.
    #[inline]
    pub fn expires_at(&self) -> u32 {
        self.inserted_at.saturating_add(self.original_ttl)
    }

    #[inline]
    fn elapsed_at(&self, now: u32) -> u32 {
        now.saturating_sub(self.inserted_at)
    }

    /// Remaining TTL in seconds. Returns 0 if expired.
    #[inline]
    pub fn remaining_ttl(&self) -> u32 {
        self.remaining_ttl_at(clock::now_secs())
    }

    /// [`remaining_ttl`](Self::remaining_ttl) at coarse time `now`.
    #[inline]
    pub fn remaining_ttl_at(&self, now: u32) -> u32 {
        // Clamped so a (never expected) `now` before `inserted_at` cannot
        // report more than the original TTL.
        self.expires_at().saturating_sub(now).min(self.original_ttl)
    }

    /// Whether this entry has expired (past its original TTL).
    #[inline]
    #[cfg(test)]
    pub fn is_expired(&self) -> bool {
        self.is_expired_at(clock::now_secs())
    }

    /// [`is_expired`](Self::is_expired) at coarse time `now`.
    #[inline]
    pub fn is_expired_at(&self, now: u32) -> bool {
        self.remaining_ttl_at(now) == 0
    }

    /// Seconds elapsed since this entry's original TTL ran out. Zero if the
    /// entry is still fresh. Used by the serve-stale path to decide whether
    /// an expired entry is still within the operator-configured grace
    /// window (RFC 8767).
    pub fn staleness_secs(&self) -> u32 {
        self.staleness_secs_at(clock::now_secs())
    }

    /// [`staleness_secs`](Self::staleness_secs) at coarse time `now`.
    #[inline]
    pub fn staleness_secs_at(&self, now: u32) -> u32 {
        self.elapsed_at(now).saturating_sub(self.original_ttl)
    }

    /// True when the entry is expired but still within `stale_window_secs`
    /// of its original TTL. `stale_window_secs == 0` disables serve-stale.
    /// Bogus entries are never served stale, and signed data only until
    /// its signatures expire (`ttl_ceiling`): stale must not extend it
    /// (plan H3).
    #[cfg(test)]
    pub fn is_stale_usable(&self, stale_window_secs: u32) -> bool {
        self.is_stale_usable_at(stale_window_secs, clock::now_secs())
    }

    /// [`is_stale_usable`](Self::is_stale_usable) at coarse time `now`.
    pub fn is_stale_usable_at(&self, stale_window_secs: u32, now: u32) -> bool {
        stale_window_secs > 0
            && !self.is_bogus()
            && self.ttl_ceiling.is_none_or(|c| self.elapsed_at(now) < c)
            && self.is_expired_at(now)
            && self.staleness_secs_at(now) <= stale_window_secs
    }

    /// True when the entry is past `original_ttl + stale_window_secs` and
    /// should no longer be kept, even for serve-stale. Also true whenever
    /// the entry is simply expired and stale is disabled.
    #[cfg(test)]
    pub fn is_past_stale_window(&self, stale_window_secs: u32) -> bool {
        self.is_past_stale_window_at(stale_window_secs, clock::now_secs())
    }

    /// [`is_past_stale_window`](Self::is_past_stale_window) at coarse time
    /// `now`.
    #[inline]
    pub fn is_past_stale_window_at(&self, stale_window_secs: u32, now: u32) -> bool {
        if !self.is_expired_at(now) {
            return false;
        }
        stale_window_secs == 0 || self.staleness_secs_at(now) > stale_window_secs
    }

    /// Get the answer records with TTLs adjusted to remaining time.
    pub fn answers_with_adjusted_ttl(&self) -> Vec<ResourceRecord> {
        let remaining = self.remaining_ttl();
        self.answers
            .iter()
            .map(|rr| ResourceRecord {
                name: rr.name.clone(),
                rtype: rr.rtype,
                rclass: rr.rclass,
                ttl: remaining,
                rdata: rr.rdata.clone(),
            })
            .collect()
    }

    /// Get the authority records with TTLs adjusted to remaining time.
    pub fn authority_with_adjusted_ttl(&self) -> Vec<ResourceRecord> {
        let remaining = self.remaining_ttl();
        self.authority
            .iter()
            .map(|rr| ResourceRecord {
                name: rr.name.clone(),
                rtype: rr.rtype,
                rclass: rr.rclass,
                ttl: remaining,
                rdata: rr.rdata.clone(),
            })
            .collect()
    }

    /// Get the additional records with TTLs adjusted to remaining time.
    ///
    /// Currently unused — minimal-responses (RFC-ish: Unbound default)
    /// strips the additional section before sending. Kept symmetric with
    /// its siblings so flipping the policy off remains a one-line change.
    #[allow(dead_code)]
    pub fn additional_with_adjusted_ttl(&self) -> Vec<ResourceRecord> {
        let remaining = self.remaining_ttl();
        self.additional
            .iter()
            .map(|rr| ResourceRecord {
                name: rr.name.clone(),
                rtype: rr.rtype,
                rclass: rr.rclass,
                ttl: remaining,
                rdata: rr.rdata.clone(),
            })
            .collect()
    }
}

/// DNS header length: wire forms are compressed against a message whose
/// question starts after it.
const WIRE_HEADER_LEN: usize = 12;

/// Bookkeeping charged per heap allocation on top of its payload (a
/// conservative figure for the allocator's header and rounding).
pub const ALLOC_OVERHEAD: usize = 16;

/// Bytes charged for one heap allocation of `n` payload bytes (none if
/// empty: an empty `Vec` does not allocate).
#[inline]
fn heap(n: usize) -> usize {
    if n == 0 { 0 } else { n + ALLOC_OVERHEAD }
}

/// Heap bytes behind a name (its boxed wire labels).
#[inline]
pub fn name_heap(name: &DnsName) -> usize {
    heap(name.wire_len())
}

/// Heap bytes behind parsed rdata, allocation by allocation.
fn rdata_heap(rdata: &RData) -> usize {
    match rdata {
        RData::A(_) | RData::AAAA(_) => 0,
        RData::NS(n) | RData::CNAME(n) | RData::DNAME(n) | RData::PTR(n) => name_heap(n),
        RData::MX { exchange, .. } => name_heap(exchange),
        RData::SOA(soa) => name_heap(&soa.mname) + name_heap(&soa.rname),
        RData::TXT(strings) => {
            heap(strings.capacity() * std::mem::size_of::<Vec<u8>>())
                + strings.iter().map(|s| heap(s.capacity())).sum::<usize>()
        }
        RData::SRV(srv) => name_heap(&srv.target),
        RData::CAA(caa) => heap(caa.tag.capacity()) + heap(caa.value.capacity()),
        RData::HINFO { cpu, os } => heap(cpu.capacity()) + heap(os.capacity()),
        RData::SVCB(svcb) | RData::HTTPS(svcb) => {
            name_heap(&svcb.target) + heap(svcb.params.capacity())
        }
        RData::Raw { data, .. } => heap(data.capacity()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol::rdata::RData;
    use std::net::Ipv4Addr;

    fn make_a_record(name: &str, ip: Ipv4Addr, ttl: u32) -> ResourceRecord {
        ResourceRecord {
            name: DnsName::from_str(name).unwrap(),
            rtype: RecordType::A,
            rclass: RecordClass::IN,
            ttl,
            rdata: RData::A(ip),
        }
    }

    #[test]
    fn test_cache_entry_ttl() {
        let rr = make_a_record("example.com", Ipv4Addr::new(1, 2, 3, 4), 300);
        let entry = CacheEntry::new(vec![rr], vec![], vec![], 300, false, Rcode::NoError);

        assert!(!entry.is_expired());
        assert!(entry.remaining_ttl() <= 300);
        assert!(entry.remaining_ttl() > 295); // should still be close to 300
    }

    #[test]
    fn ttl_counts_down_with_coarse_clock() {
        let rr = make_a_record("example.com", Ipv4Addr::new(1, 2, 3, 4), 300);
        let entry = CacheEntry::new(vec![rr], vec![], vec![], 300, false, Rcode::NoError);
        let start = entry.remaining_ttl();
        std::thread::sleep(std::time::Duration::from_millis(1300));
        let later = entry.remaining_ttl();
        assert!(
            (1..=2).contains(&(start - later)),
            "TTL {start} -> {later} after 1.3 s"
        );
    }

    #[test]
    fn deadline_arithmetic() {
        let rr = make_a_record("example.com", Ipv4Addr::new(1, 2, 3, 4), 300);
        let entry = CacheEntry::new(vec![rr], vec![], vec![], 300, false, Rcode::NoError);
        let t0 = entry.inserted_at;
        assert_eq!(entry.expires_at(), t0 + 300);
        assert_eq!(entry.remaining_ttl_at(t0), 300);
        assert_eq!(entry.remaining_ttl_at(t0 + 100), 200);
        assert!(!entry.is_expired_at(t0 + 299));
        assert!(entry.is_expired_at(t0 + 300));
        assert_eq!(entry.staleness_secs_at(t0 + 310), 10);
        assert!(entry.is_stale_usable_at(10, t0 + 310));
        assert!(!entry.is_stale_usable_at(9, t0 + 310));
        assert!(entry.is_past_stale_window_at(9, t0 + 310));
        assert!(!entry.is_past_stale_window_at(10, t0 + 310));
        // A clock reading before insertion never inflates the TTL.
        assert_eq!(entry.remaining_ttl_at(t0 - 5), 300);
    }

    #[test]
    fn test_cache_entry_adjusted_ttl() {
        let rr = make_a_record("example.com", Ipv4Addr::new(1, 2, 3, 4), 300);
        let entry = CacheEntry::new(vec![rr], vec![], vec![], 300, false, Rcode::NoError);

        let adjusted = entry.answers_with_adjusted_ttl();
        assert_eq!(adjusted.len(), 1);
        assert!(adjusted[0].ttl <= 300);
    }

    #[test]
    fn stale_disabled_evicts_immediately_on_expiry() {
        let rr = make_a_record("example.com", Ipv4Addr::new(1, 2, 3, 4), 300);
        let mut entry = CacheEntry::new(vec![rr], vec![], vec![], 300, false, Rcode::NoError);
        // Back-date so the entry is definitely expired.
        entry.backdate(400);
        assert!(entry.is_expired());
        assert!(!entry.is_stale_usable(0));
        assert!(
            entry.is_past_stale_window(0),
            "stale disabled: past-expiry ⇒ past window"
        );
    }

    #[test]
    fn stale_window_keeps_recently_expired() {
        let rr = make_a_record("example.com", Ipv4Addr::new(1, 2, 3, 4), 300);
        let mut entry = CacheEntry::new(vec![rr], vec![], vec![], 300, false, Rcode::NoError);
        // 10 seconds past expiry.
        entry.backdate(310);
        assert!(entry.is_expired());
        assert!(entry.is_stale_usable(86400));
        assert!(!entry.is_past_stale_window(86400));
    }

    #[test]
    fn stale_window_drops_entries_past_cap() {
        let rr = make_a_record("example.com", Ipv4Addr::new(1, 2, 3, 4), 300);
        let mut entry = CacheEntry::new(vec![rr], vec![], vec![], 300, false, Rcode::NoError);
        // Two days past expiry; cap is one day.
        entry.backdate(300 + 2 * 86400);
        assert!(entry.is_expired());
        assert!(!entry.is_stale_usable(86400));
        assert!(entry.is_past_stale_window(86400));
    }

    #[test]
    fn fresh_entry_never_stale() {
        let rr = make_a_record("example.com", Ipv4Addr::new(1, 2, 3, 4), 300);
        let entry = CacheEntry::new(vec![rr], vec![], vec![], 300, false, Rcode::NoError);
        assert!(!entry.is_expired());
        assert!(!entry.is_stale_usable(86400));
        assert!(!entry.is_past_stale_window(86400));
    }

    #[test]
    fn bogus_entry_shape() {
        let e = CacheEntry::bogus(60, 6);
        assert!(e.is_bogus());
        assert!(e.negative);
        assert_eq!(e.negative_rcode, Rcode::ServFail);
        assert_eq!(e.ede, Some(6));
        assert!(e.answers.is_empty());
    }

    #[test]
    fn bogus_and_signed_entries_are_never_stale_usable() {
        let rr = make_a_record("example.com", Ipv4Addr::new(1, 2, 3, 4), 300);

        let mut bogus = CacheEntry::bogus(300, 6);
        bogus.backdate(310);
        assert!(!bogus.is_stale_usable(86400));

        // Signatures expired at 300 s: no stale service after that...
        let mut signed =
            CacheEntry::new(vec![rr.clone()], vec![], vec![], 300, false, Rcode::NoError)
                .with_ttl_ceiling(Some(300));
        signed.backdate(310);
        assert!(!signed.is_stale_usable(86400));

        // ...but data whose TTL ran out before its signatures did may be.
        let mut signed = CacheEntry::new(vec![rr], vec![], vec![], 300, false, Rcode::NoError)
            .with_ttl_ceiling(Some(3600));
        signed.backdate(310);
        assert!(signed.is_stale_usable(86400));
    }

    #[test]
    fn test_cache_key_equality() {
        let k1 = CacheKey::new(
            DnsName::from_str("example.com").unwrap(),
            RecordType::A,
            RecordClass::IN,
        );
        let k2 = CacheKey::new(
            DnsName::from_str("EXAMPLE.COM").unwrap(),
            RecordType::A,
            RecordClass::IN,
        );
        assert_eq!(k1, k2); // Case insensitive due to DnsName normalization
    }

    /// Memory regression guard (review P35): was 248 bytes before the
    /// coarse clock, the dropped hit counter and the boxed DO wire form.
    /// 160 → 168 for `charged_bytes`, which the cache's byte budget needs
    /// (GHSA-6rjh-4cjj-wrmh).
    #[test]
    fn entry_stays_compact() {
        assert!(std::mem::size_of::<CacheEntry>() <= 168);
        assert!(std::mem::size_of::<CachedWire>() <= 40);
    }

    fn one(rdata: RData, rtype: RecordType) -> CacheEntry {
        let rr = ResourceRecord {
            name: DnsName::from_str("www.example.test").unwrap(),
            rtype,
            rclass: RecordClass::IN,
            ttl: 300,
            rdata,
        };
        CacheEntry::new(vec![rr], vec![], vec![], 300, false, Rcode::NoError)
    }

    fn long_name(tag: &str) -> DnsName {
        // ~200 octets sharing no suffix but the root with the query name
        // or with each other (distinct tags), so nothing compresses.
        let label = tag.repeat(60);
        DnsName::from_str(&format!("{label}.{label}.{label}.{tag}")).unwrap()
    }

    /// Every rdata variant is charged its payload in the parsed form and
    /// in both wire forms: dropping a variant's term from the estimate
    /// fails here.
    #[test]
    fn every_rdata_variant_is_charged_its_payload() {
        use crate::protocol::rdata::{CaaData, SoaData, SrvData, SvcbData};
        let q = DnsName::from_str("www.example.test").unwrap();
        let base = one(RData::A(Ipv4Addr::new(192, 0, 2, 1)), RecordType::A).approx_bytes(&q);
        let blob = vec![7u8; 1000];
        let n = long_name("n");
        let cases: Vec<(&str, CacheEntry, usize)> = vec![
            (
                "NS",
                one(RData::NS(n.clone()), RecordType::NS),
                n.wire_len(),
            ),
            (
                "CNAME",
                one(RData::CNAME(n.clone()), RecordType::CNAME),
                n.wire_len(),
            ),
            (
                "DNAME",
                one(RData::DNAME(n.clone()), RecordType::DNAME),
                n.wire_len(),
            ),
            (
                "PTR",
                one(RData::PTR(n.clone()), RecordType::PTR),
                n.wire_len(),
            ),
            (
                "MX",
                one(
                    RData::MX {
                        preference: 10,
                        exchange: n.clone(),
                    },
                    RecordType::MX,
                ),
                n.wire_len(),
            ),
            (
                "SOA",
                one(
                    RData::SOA(SoaData {
                        mname: long_name("m"),
                        rname: long_name("r"),
                        serial: 1,
                        refresh: 1,
                        retry: 1,
                        expire: 1,
                        minimum: 1,
                    }),
                    RecordType::SOA,
                ),
                long_name("m").wire_len() + long_name("r").wire_len(),
            ),
            (
                "TXT",
                one(RData::TXT(vec![blob[..250].to_vec(); 4]), RecordType::TXT),
                1000,
            ),
            (
                "SRV",
                one(
                    RData::SRV(SrvData {
                        priority: 1,
                        weight: 1,
                        port: 53,
                        target: n.clone(),
                    }),
                    RecordType::SRV,
                ),
                n.wire_len(),
            ),
            (
                "CAA",
                one(
                    RData::CAA(CaaData {
                        flags: 0,
                        tag: "issue".into(),
                        value: blob.clone(),
                    }),
                    RecordType::CAA,
                ),
                1000,
            ),
            (
                "HINFO",
                one(
                    RData::HINFO {
                        cpu: blob[..200].to_vec(),
                        os: blob[..200].to_vec(),
                    },
                    RecordType::HINFO,
                ),
                400,
            ),
            (
                "SVCB",
                one(
                    RData::SVCB(SvcbData {
                        priority: 1,
                        target: n.clone(),
                        params: blob.clone(),
                    }),
                    RecordType::SVCB,
                ),
                n.wire_len() + 1000,
            ),
            (
                "Raw (RRSIG/DNSKEY/NSEC...)",
                one(
                    RData::Raw {
                        type_code: 48,
                        data: blob.clone(),
                    },
                    RecordType::from(48),
                ),
                1000,
            ),
        ];
        for (what, entry, payload) in cases {
            let extra = entry.approx_bytes(&q).saturating_sub(base);
            assert!(
                extra >= 3 * payload,
                "{what}: charged {extra} over base for {payload} payload"
            );
        }
    }

    /// The cached wire forms hold the question: a record-less entry for a
    /// long query name is charged that name twice.
    #[test]
    fn record_less_entry_charges_the_question() {
        let short = DnsName::from_str("a.test").unwrap();
        let long = long_name("q");
        let entry = CacheEntry::new(vec![], vec![], vec![], 300, true, Rcode::NoError);
        let extra = entry.approx_bytes(&long) - entry.approx_bytes(&short);
        assert!(extra >= 2 * (long.wire_len() - short.wire_len()), "{extra}");
    }

    /// Names that compress on the wire are charged at their compressed
    /// size, not once per record: 150 NS pointing at one long name.
    #[test]
    fn wire_forms_are_charged_compressed() {
        let q = DnsName::from_str("www.example.test").unwrap();
        let target = long_name("t");
        let rr = ResourceRecord {
            name: q.clone(),
            rtype: RecordType::NS,
            rclass: RecordClass::IN,
            ttl: 300,
            rdata: RData::NS(target.clone()),
        };
        let entry = CacheEntry::new(vec![rr; 150], vec![], vec![], 300, false, Rcode::NoError);
        let parsed_names = 150 * (target.wire_len() + ALLOC_OVERHEAD);
        let charge = entry.approx_bytes(&q);
        // Parsed names are real memory; the wire forms add only a little.
        assert!(charge >= parsed_names);
        assert!(
            charge < parsed_names + 150 * 120 + 150 * 2 * 40 + 4096,
            "{charge}"
        );
    }

    /// Record vectors are charged at capacity, not length: a decoder that
    /// over-allocates holds that memory.
    #[test]
    fn record_vectors_are_charged_at_capacity() {
        let q = DnsName::from_str("www.example.test").unwrap();
        let tight = one(RData::A(Ipv4Addr::new(192, 0, 2, 1)), RecordType::A);
        let mut answers = Vec::with_capacity(256);
        answers.extend(tight.answers.iter().cloned());
        let roomy = CacheEntry::new(answers, vec![], vec![], 300, false, Rcode::NoError);
        let extra = roomy.approx_bytes(&q) - tight.approx_bytes(&q);
        assert!(
            extra >= 255 * std::mem::size_of::<ResourceRecord>(),
            "{extra}"
        );
    }
}
