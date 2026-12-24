//! The synchronous cache-hit path: parse just the question, and answer
//! from a cache entry's precomputed wire form (DO and non-DO variants).

use super::*;
use crate::cache::CacheStore;
use crate::dnssec::response::ClientDnssec;
use crate::protocol::edns::EdnsOpt;
use crate::protocol::header::{HEADER_SIZE, Header};
use crate::protocol::name::DnsName;
use crate::protocol::rcode::Rcode;
use crate::protocol::record::{RecordClass, RecordType};
use crate::resolver::Resolver;
use crate::resolver::context::ClientFlags;

/// The question and the header fields the fast path needs.
pub(crate) struct FastQuery {
    pub name: DnsName,
    pub qtype: RecordType,
    pub qclass: RecordClass,
    pub id: u16,
    pub rd: bool,
    /// Checking Disabled (RFC 4035 §3.2.2).
    pub cd: bool,
    /// Authentic Data in the query (RFC 6840 §5.7).
    pub ad: bool,
}

impl FastQuery {
    /// The client's DNSSEC-relevant flags: CD and AD from the header, DO
    /// from its OPT.
    pub fn client_flags(&self, client_edns: Option<&EdnsOpt>) -> ClientFlags {
        ClientFlags {
            cd: self.cd,
            dnssec: ClientDnssec {
                dnssec_ok: client_edns.is_some_and(|o| o.dnssec_ok),
                ad: self.ad,
            },
        }
    }
}

/// The client's DO bit.
pub(crate) fn client_do(client_edns: Option<&EdnsOpt>) -> bool {
    client_edns.is_some_and(|o| o.dnssec_ok)
}

/// Fast-path: extract query name and type from raw wire format without full decode.
/// Returns `None` if parse fails (or the message is not a one-question
/// standard query).
pub(crate) fn parse_query_fast(buf: &[u8]) -> Option<FastQuery> {
    if buf.len() < HEADER_SIZE + 5 {
        return None;
    }

    let id = u16::from_be_bytes([buf[0], buf[1]]);
    let flags = u16::from_be_bytes([buf[2], buf[3]]);
    let qr = (flags >> 15) & 1 == 1;
    if qr {
        return None; // This is a response, not a query
    }
    if (flags >> 11) & 0xF != 0 {
        return None; // Another opcode (NOTIFY, UPDATE, ...)
    }
    let rd = (flags >> 8) & 1 == 1;
    let ad = (flags >> 5) & 1 == 1;
    let cd = (flags >> 4) & 1 == 1;
    let qd_count = u16::from_be_bytes([buf[4], buf[5]]);
    if qd_count != 1 {
        return None; // Multi-question queries are rare, fall back to full parse
    }

    let (name, name_len) = DnsName::decode(buf, HEADER_SIZE).ok()?;
    let pos = HEADER_SIZE + name_len;
    if pos + 4 > buf.len() {
        return None;
    }

    let qtype = RecordType::from(u16::from_be_bytes([buf[pos], buf[pos + 1]]));
    let qclass = RecordClass::from(u16::from_be_bytes([buf[pos + 2], buf[pos + 3]]));

    Some(FastQuery {
        name,
        qtype,
        qclass,
        id,
        rd,
        cd,
        ad,
    })
}

/// Build a cached response directly into wire format, avoiding full Message construction.
/// When `client_edns` is `Some`, appends our server OPT as the final
/// additional record and bumps ar_count accordingly (RFC 6891 §6.1.1).
///
/// DNSSEC (plan Phase 5): DO clients get the variant with RRSIGs and
/// denial records, others the one without; AD only for Secure entries and
/// clients that sent DO or AD; CD echoed.
#[allow(clippy::too_many_arguments)]
fn build_cached_response_fast(
    entry: &crate::cache::entry::CacheEntry,
    id: u16,
    rd: bool,
    qname: &DnsName,
    qtype: RecordType,
    qclass: RecordClass,
    client_edns: Option<&EdnsOpt>,
    client: ClientFlags,
) -> Vec<u8> {
    // The response body (question + answers + authority, compression
    // resolved) is identical for every hit on this entry — the entry is
    // keyed by exactly this (qname, qtype, qclass), so build it once and
    // reuse. Only the header and the record TTLs vary per hit.
    let dnssec_ok = client.dnssec.dnssec_ok;
    let wire: &crate::cache::entry::CachedWire = if dnssec_ok {
        entry
            .wire_do
            .get_or_init(|| Box::new(encode_cached_wire(entry, qname, qtype, qclass, true)))
    } else {
        entry
            .wire
            .get_or_init(|| encode_cached_wire(entry, qname, qtype, qclass, false))
    };

    let rcode = if entry.negative {
        entry.negative_rcode
    } else {
        Rcode::NoError
    };
    let remaining_ttl = entry.remaining_ttl();
    let extra_ar = if client_edns.is_some() { 1 } else { 0 };

    let header = Header {
        id,
        qr: true,
        opcode: crate::protocol::Opcode::from(0),
        aa: false,
        tc: false,
        rd,
        ra: true,
        ad: crate::dnssec::response::ad_bit(entry.status, client.dnssec),
        cd: client.cd,
        rcode,
        qd_count: 1,
        an_count: wire.an_count,
        ns_count: wire.ns_count,
        ar_count: extra_ar,
    };

    let mut buf = Vec::with_capacity(HEADER_LEN + wire.body.len() + OPT_RR_LEN);
    header.encode(&mut buf);
    debug_assert_eq!(buf.len(), HEADER_LEN, "header must encode to 12 bytes");

    // Copy the precomputed body; its compression pointers are absolute
    // offsets valid because the body sits right after the 12-byte header.
    buf.extend_from_slice(&wire.body);

    // Patch each RR's TTL to the entry's current remaining TTL.
    let remaining = remaining_ttl.to_be_bytes();
    for &off in &wire.ttl_offsets {
        let pos = HEADER_LEN + off as usize;
        buf[pos..pos + 4].copy_from_slice(&remaining);
    }

    // OPT is always owner-name "." with no compressible rdata.
    if client_edns.is_some() {
        let mut opt = server_edns_opt(dnssec_ok);
        if let Some(code) = entry.ede {
            opt.options
                .push(crate::protocol::edns::EdnsOption::extended_error(code));
        }
        opt.encode_rr(&mut buf);
    }

    buf
}

/// RPZ policy for the names an answer's CNAME chain leads to (see
/// [`RpzEngine::check_chain`]). `Some(empty)` means drop (send nothing),
/// `Some(response)` is the rewritten answer, `None` means serve the
/// answer as is. The query name itself must already have been checked.
pub(crate) fn rpz_chain_response(
    rpz: &crate::rpz::RpzEngine,
    fq: &FastQuery,
    answers: &[crate::protocol::record::ResourceRecord],
    client_edns: Option<&EdnsOpt>,
) -> Option<Vec<u8>> {
    let action = rpz.check_chain(&fq.name, fq.qtype, answers)?;
    if action == crate::rpz::policy::PolicyAction::Drop {
        return Some(Vec::new());
    }
    // Rewritten answers are never AD (the builder's own records).
    let server_opt = client_edns
        .is_some()
        .then(|| server_edns_opt(client_do(client_edns)));
    crate::rpz::build_response_wire(
        &action,
        fq.id,
        fq.rd,
        &fq.name,
        fq.qtype,
        fq.qclass,
        server_opt.as_ref(),
    )
}

/// Answer from the cache, if the entry may serve this client. A CD=1
/// client gets past a Bogus SERVFAIL entry to the data, which only the
/// resolver can fetch (plan H3) — so with a resolver, such a hit is a miss.
/// So is an entry DNS64 has yet to synthesize AAAA records for (#138).
/// RPZ policy is applied to the entry's CNAME chain.
pub(crate) fn cached_answer(
    cache: &CacheStore,
    rpz: &crate::rpz::RpzEngine,
    fq: &FastQuery,
    client_edns: Option<&EdnsOpt>,
    resolver: Option<&Resolver>,
) -> Option<Vec<u8>> {
    // Borrowed-parts lookup: no qname clone / CacheKey allocation per hit.
    let entry = cache.lookup_parts(&fq.name, fq.qtype, fq.qclass)?;
    if let Some(resolver) = resolver
        && ((fq.cd && entry.is_bogus()) || resolver.needs_dns64(fq.qtype, &entry))
    {
        return None;
    }
    if let Some(response) = rpz_chain_response(rpz, fq, &entry.answers, client_edns) {
        return Some(response);
    }
    Some(build_cached_response_fast(
        &entry,
        fq.id,
        fq.rd,
        &fq.name,
        fq.qtype,
        fq.qclass,
        client_edns,
        fq.client_flags(client_edns),
    ))
}

/// DNS message header length in bytes.
const HEADER_LEN: usize = 12;
/// Wire length of the server's fixed EDNS OPT record (owner "." + fixed
/// fields); used only to size the response buffer.
const OPT_RR_LEN: usize = 11;

/// Encode a cache entry's response body once: question section + answer
/// records + (for negative entries) authority records, per minimal
/// responses. Compression is resolved against the canonical layout (a
/// 12-byte header, so the question starts at offset 12) by encoding into a
/// buffer seeded with a 12-byte placeholder that is then stripped. TTL
/// fields are written as zero and their offsets recorded so the sender can
/// patch them per hit. See [`crate::cache::entry::CachedWire`].
///
/// Without `dnssec_ok`, RRSIG / NSEC / NSEC3 are left out (unless asked
/// for). With it, they stay, and a positive entry also carries its denial
/// records (a wildcard expansion's proof, RFC 4035 §3.1.3.3).
fn encode_cached_wire(
    entry: &crate::cache::entry::CacheEntry,
    qname: &DnsName,
    qtype: RecordType,
    qclass: RecordClass,
    dnssec_ok: bool,
) -> crate::cache::entry::CachedWire {
    use crate::dnssec::response::{is_denial_record, is_dnssec_only};
    let shown = |rr: &&crate::protocol::record::ResourceRecord| {
        dnssec_ok || !is_dnssec_only(rr.rtype, qtype)
    };
    let answers: Vec<_> = entry.answers.iter().filter(shown).cloned().collect();
    let authority: Vec<_> = entry
        .authority
        .iter()
        .filter(shown)
        .filter(|rr| minimal_keep_authority(entry.negative) || is_denial_record(rr))
        .cloned()
        .collect();

    // Seed with a 12-byte placeholder header so recorded offsets and
    // compression pointers are message-absolute (matching the real layout).
    let mut buf = vec![0u8; HEADER_LEN];
    let mut map = crate::protocol::name::CompressionMap::default();

    // Question (seeds the compression map with the qname).
    qname.encode_compressed(&mut buf, &mut map);
    buf.extend_from_slice(&u16::from(qtype).to_be_bytes());
    buf.extend_from_slice(&u16::from(qclass).to_be_bytes());

    let mut ttl_offsets = Vec::new();
    encode_records_collect_ttl(&mut buf, &mut map, &answers, &mut ttl_offsets);
    encode_records_collect_ttl(&mut buf, &mut map, &authority, &mut ttl_offsets);
    let an_count = answers.len() as u16;
    let ns_count = authority.len() as u16;

    // Strip the placeholder header; rebase TTL offsets to body-relative.
    let body = buf[HEADER_LEN..].into();
    let ttl_offsets = ttl_offsets
        .into_iter()
        .map(|o| o - HEADER_LEN as u32)
        .collect();

    crate::cache::entry::CachedWire {
        body,
        ttl_offsets,
        an_count,
        ns_count,
    }
}

/// Encode resource records with RFC 1035 §4.1.4 label compression, writing a
/// zero placeholder for each TTL and recording the absolute buffer offset of
/// that 4-byte TTL field into `ttl_offsets` for later patching.
fn encode_records_collect_ttl(
    buf: &mut Vec<u8>,
    map: &mut crate::protocol::name::CompressionMap,
    records: &[crate::protocol::record::ResourceRecord],
    ttl_offsets: &mut Vec<u32>,
) {
    for rr in records {
        rr.name.encode_compressed(buf, map);
        buf.extend_from_slice(&u16::from(rr.rtype).to_be_bytes());
        buf.extend_from_slice(&u16::from(rr.rclass).to_be_bytes());
        ttl_offsets.push(buf.len() as u32);
        buf.extend_from_slice(&0u32.to_be_bytes()); // TTL placeholder, patched per hit

        // Reserve rdlength, encode rdata in place so any compression
        // pointers inside resolve against absolute buffer offsets, then
        // back-patch the length.
        let rdata_len_pos = buf.len();
        buf.extend_from_slice(&[0, 0]);
        let rdata_start = buf.len();
        rr.rdata.encode_compressed(buf, map);
        let rdata_len = (buf.len() - rdata_start) as u16;
        buf[rdata_len_pos..rdata_len_pos + 2].copy_from_slice(&rdata_len.to_be_bytes());
    }
}

/// Fix D: the precomputed-wire cache-hit path must produce byte-valid,
/// correctly-compressed responses with per-hit TTLs.
#[cfg(test)]
mod cached_wire_tests {
    use super::*;
    use crate::cache::entry::CacheEntry;
    use crate::protocol::message::Message;
    use crate::protocol::rdata::RData;
    use crate::protocol::record::ResourceRecord;
    use std::net::Ipv4Addr;

    fn rr(name: &str, rtype: RecordType, rdata: RData) -> ResourceRecord {
        ResourceRecord {
            name: DnsName::from_str(name).unwrap(),
            rtype,
            rclass: RecordClass::IN,
            ttl: 0,
            rdata,
        }
    }

    /// A CNAME chain exercises compression in both owner names (answer[1]
    /// owner == answer[0] rdata target) and rdata names (the CNAME target
    /// shares the "example.com" suffix with the qname). If the precomputed
    /// compression offsets were wrong, decode would yield wrong names or fail.
    #[test]
    fn cached_response_roundtrips_with_compression_and_ttl() {
        let qname = DnsName::from_str("www.example.com").unwrap();
        let cdn = DnsName::from_str("cdn.example.com").unwrap();
        let answers = vec![
            rr(
                "www.example.com",
                RecordType::CNAME,
                RData::CNAME(cdn.clone()),
            ),
            rr(
                "cdn.example.com",
                RecordType::A,
                RData::A(Ipv4Addr::new(1, 2, 3, 4)),
            ),
        ];
        let entry = CacheEntry::new(answers, vec![], vec![], 300, false, Rcode::NoError);

        let resp = build_cached_response_fast(
            &entry,
            0xBEEF,
            true,
            &qname,
            RecordType::A,
            RecordClass::IN,
            None,
            ClientFlags::default(),
        );
        let msg = Message::decode(&resp).expect("cached response must parse");

        assert_eq!(msg.header.id, 0xBEEF);
        assert!(msg.header.qr);
        assert_eq!(msg.questions.len(), 1);
        assert_eq!(msg.questions[0].name, qname);
        assert_eq!(msg.answers.len(), 2);
        assert_eq!(msg.answers[0].name, qname);
        assert_eq!(msg.answers[1].name, cdn);
        match &msg.answers[0].rdata {
            RData::CNAME(n) => assert_eq!(*n, cdn),
            other => panic!("expected CNAME, got {other:?}"),
        }
        match &msg.answers[1].rdata {
            RData::A(ip) => assert_eq!(*ip, Ipv4Addr::new(1, 2, 3, 4)),
            other => panic!("expected A, got {other:?}"),
        }
        assert!(msg.answers[0].ttl <= 300 && msg.answers[0].ttl > 295);
        assert_eq!(
            msg.answers[0].ttl, msg.answers[1].ttl,
            "RRs share remaining TTL"
        );
    }

    /// Negative (NXDOMAIN) entries keep the SOA in authority; the precompute
    /// must carry it and patch its TTL too.
    #[test]
    fn negative_entry_keeps_authority() {
        use crate::protocol::rdata::SoaData;
        let qname = DnsName::from_str("nope.example.com").unwrap();
        let soa = RData::SOA(SoaData {
            mname: DnsName::from_str("ns.example.com").unwrap(),
            rname: DnsName::from_str("hostmaster.example.com").unwrap(),
            serial: 1,
            refresh: 3600,
            retry: 600,
            expire: 604800,
            minimum: 300,
        });
        let authority = vec![rr("example.com", RecordType::SOA, soa)];
        let entry = CacheEntry::new(vec![], authority, vec![], 300, true, Rcode::NxDomain);

        let resp = build_cached_response_fast(
            &entry,
            7,
            true,
            &qname,
            RecordType::A,
            RecordClass::IN,
            None,
            ClientFlags::default(),
        );
        let msg = Message::decode(&resp).expect("negative response must parse");
        assert_eq!(msg.header.rcode, Rcode::NxDomain);
        assert!(msg.answers.is_empty());
        assert_eq!(msg.authority.len(), 1, "SOA must be kept in authority");
        assert_eq!(
            msg.authority[0].name,
            DnsName::from_str("example.com").unwrap()
        );
    }

    /// Third review (GHSA-6rjh-4cjj-wrmh): the cache's charge for the two
    /// wire forms covers what building them really holds — for positive,
    /// CNAME-chain, signed and negative entries (whose authority section,
    /// SOA + NSEC + RRSIGs, the DO form keeps).
    #[test]
    fn wire_charge_covers_both_built_forms() {
        use crate::dnssec::response::ClientDnssec;
        let qname = DnsName::from_str("www.example.com").unwrap();
        let raw = |t: u16, n: usize| RData::Raw {
            type_code: t,
            data: vec![0xab; n],
        };
        let soa = RData::SOA(crate::protocol::rdata::SoaData {
            mname: DnsName::from_str("ns1.example.com").unwrap(),
            rname: DnsName::from_str("hostmaster.example.com").unwrap(),
            serial: 1,
            refresh: 3600,
            retry: 600,
            expire: 604800,
            minimum: 300,
        });
        let a = |n: &str| rr(n, RecordType::A, RData::A(Ipv4Addr::new(192, 0, 2, 1)));
        let entries = [
            (
                "positive",
                CacheEntry::new(
                    vec![a("www.example.com")],
                    vec![],
                    vec![],
                    300,
                    false,
                    Rcode::NoError,
                ),
            ),
            (
                "cname chain",
                CacheEntry::new(
                    vec![
                        rr(
                            "www.example.com",
                            RecordType::CNAME,
                            RData::CNAME(DnsName::from_str("edge.cdn.example.net").unwrap()),
                        ),
                        a("edge.cdn.example.net"),
                    ],
                    vec![],
                    vec![],
                    300,
                    false,
                    Rcode::NoError,
                ),
            ),
            (
                "signed positive",
                CacheEntry::new(
                    vec![
                        a("www.example.com"),
                        rr("www.example.com", RecordType::RRSIG, raw(46, 300)),
                    ],
                    vec![],
                    vec![],
                    300,
                    false,
                    Rcode::NoError,
                ),
            ),
            (
                "negative with denial",
                CacheEntry::new(
                    vec![],
                    vec![
                        rr("example.com", RecordType::SOA, soa),
                        rr("example.com", RecordType::RRSIG, raw(46, 300)),
                        rr("example.com", RecordType::NSEC, raw(47, 60)),
                        rr("example.com", RecordType::RRSIG, raw(46, 300)),
                    ],
                    vec![],
                    300,
                    true,
                    Rcode::NxDomain,
                ),
            ),
        ];
        let do_opt = EdnsOpt {
            udp_payload_size: 1232,
            extended_rcode: 0,
            version: 0,
            dnssec_ok: true,
            z: 0,
            options: Vec::new(),
        };
        let do_client = ClientFlags {
            cd: false,
            dnssec: ClientDnssec {
                dnssec_ok: true,
                ad: false,
            },
        };
        let heap = |n: usize| {
            if n == 0 {
                0
            } else {
                n + crate::cache::entry::ALLOC_OVERHEAD
            }
        };
        for (what, entry) in entries {
            for (edns, client) in [(None, ClientFlags::default()), (Some(&do_opt), do_client)] {
                build_cached_response_fast(
                    &entry,
                    1,
                    true,
                    &qname,
                    RecordType::A,
                    RecordClass::IN,
                    edns,
                    client,
                );
            }
            let wire = entry.wire.get().expect("non-DO form built");
            let wire_do = entry.wire_do.get().expect("DO form built");
            let real = heap(wire.body.len())
                + heap(wire.ttl_offsets.len() * 4)
                + heap(std::mem::size_of::<crate::cache::entry::CachedWire>())
                + heap(wire_do.body.len())
                + heap(wire_do.ttl_offsets.len() * 4);
            let charged = entry.wire_charge(&qname);
            assert!(charged >= real, "{what}: charged {charged} < real {real}");
        }
    }

    /// The blob is memoized on first hit; a second hit at the same instant is
    /// byte-identical, and aging the entry patches a smaller TTL.
    #[test]
    fn memoized_then_ttl_patched_per_hit() {
        let qname = DnsName::from_str("example.com").unwrap();
        let answers = vec![rr(
            "example.com",
            RecordType::A,
            RData::A(Ipv4Addr::new(9, 9, 9, 9)),
        )];
        let mut entry = CacheEntry::new(answers, vec![], vec![], 300, false, Rcode::NoError);
        // Back-date to a stable, non-boundary elapsed so both builds see the
        // same remaining-TTL second.
        entry.backdate(50);

        let first = build_cached_response_fast(
            &entry,
            1,
            true,
            &qname,
            RecordType::A,
            RecordClass::IN,
            None,
            ClientFlags::default(),
        );
        assert!(
            entry.wire.get().is_some(),
            "first hit must memoize the blob"
        );
        let second = build_cached_response_fast(
            &entry,
            1,
            true,
            &qname,
            RecordType::A,
            RecordClass::IN,
            None,
            ClientFlags::default(),
        );
        assert_eq!(first, second, "memoized rebuild must be byte-identical");
        let m = Message::decode(&first).unwrap();
        assert!(m.answers[0].ttl <= 250 && m.answers[0].ttl > 245);

        entry.backdate(150);
        let aged = build_cached_response_fast(
            &entry,
            1,
            true,
            &qname,
            RecordType::A,
            RecordClass::IN,
            None,
            ClientFlags::default(),
        );
        let aged_msg = Message::decode(&aged).unwrap();
        assert!(
            aged_msg.answers[0].ttl <= 100 && aged_msg.answers[0].ttl > 95,
            "ttl should reflect ~100 remaining, got {}",
            aged_msg.answers[0].ttl
        );
    }

    #[test]
    fn cached_bogus_entry_is_servfail_with_ede() {
        let qname = DnsName::from_str("forged.example").unwrap();
        let entry = CacheEntry::bogus(60, crate::protocol::edns::ede::DNSSEC_BOGUS);
        let client = server_edns_opt(false);

        let resp = build_cached_response_fast(
            &entry,
            7,
            true,
            &qname,
            RecordType::A,
            RecordClass::IN,
            Some(&client),
            ClientFlags::default(),
        );
        let msg = Message::decode(&resp).expect("must parse");
        assert_eq!(msg.header.rcode, Rcode::ServFail);
        assert!(msg.answers.is_empty());
        assert!(!msg.header.ad);
        let opt = msg.edns.expect("EDNS client gets an OPT");
        assert_eq!(
            opt.options,
            vec![crate::protocol::edns::EdnsOption::extended_error(6)]
        );

        // Non-EDNS client: plain SERVFAIL, no OPT.
        let resp = build_cached_response_fast(
            &entry,
            7,
            true,
            &qname,
            RecordType::A,
            RecordClass::IN,
            None,
            ClientFlags::default(),
        );
        let msg = Message::decode(&resp).unwrap();
        assert_eq!(msg.header.rcode, Rcode::ServFail);
        assert!(msg.edns.is_none());
    }

    /// Other opcodes are not queries: not resolved, nor logged as queries.
    #[test]
    fn parse_query_fast_accepts_only_opcode_query() {
        use crate::listener::query::opcode_tests::message;
        assert!(parse_query_fast(&message(0x0100, 1)).is_some());
        for opcode in 1..16u16 {
            assert!(parse_query_fast(&message(opcode << 11, 1)).is_none());
        }
    }

    #[test]
    fn parse_query_fast_reads_cd() {
        let mut q = crate::resolver::transport::build_query(
            9,
            &DnsName::from_str("example.com").unwrap(),
            RecordType::A,
            Default::default(),
        )
        .encode();
        assert!(!parse_query_fast(&q).unwrap().cd);
        q[3] |= 0x10; // CD
        let fq = parse_query_fast(&q).unwrap();
        assert!(fq.cd);
        assert_eq!(fq.id, 9);
    }
}
