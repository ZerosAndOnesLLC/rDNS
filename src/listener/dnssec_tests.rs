//! Client-side DNSSEC semantics (plan Phase 5), end to end through
//! `handle_query` and the cached-wire fast path, against the signed lab:
//! the DO / AD / CD matrix, DNSSEC records only for DO clients, Bogus data
//! never reaching a second client, the reporter's forged-forwarder PoC,
//! DNS64 and RPZ never AD.

use super::*;
use crate::cache::CacheStore;
use crate::cache::entry::CacheKey;
use crate::dnssec::lab::{Lab, LabBuilder};
use crate::protocol::edns::ede;
use crate::protocol::rdata::RData;
use crate::resolver::transport::{QueryFlags, build_query};
use crate::rpz::RpzEngine;

fn n(s: &str) -> DnsName {
    DnsName::from_str(s).unwrap()
}

/// How a client asks.
#[derive(Debug, Clone, Copy, Default)]
struct Ask {
    edns: bool,
    dnssec_ok: bool,
    ad: bool,
    cd: bool,
}

const PLAIN: Ask = Ask {
    edns: false,
    dnssec_ok: false,
    ad: false,
    cd: false,
};
const EDNS: Ask = Ask {
    edns: true,
    ..PLAIN
};
const DO: Ask = Ask {
    edns: true,
    dnssec_ok: true,
    ..PLAIN
};
const DO_CD: Ask = Ask { cd: true, ..DO };
const CD: Ask = Ask { cd: true, ..EDNS };

fn query_wire(name: &str, rtype: RecordType, ask: Ask) -> Vec<u8> {
    let mut q = build_query(
        0x4242,
        &n(name),
        rtype,
        QueryFlags {
            rd: true,
            dnssec_ok: ask.dnssec_ok,
            cd: ask.cd,
        },
    );
    q.header.ad = ask.ad;
    if !ask.edns {
        q.edns = None;
    }
    q.encode()
}

fn new_cache() -> CacheStore {
    CacheStore::new(10_000, 0, 86_400, 300)
}

/// Through `handle_query` (resolver path; cached entries go through the
/// resolver's cache lookup).
async fn ask(cache: &CacheStore, r: &Resolver, name: &str, rtype: RecordType, a: Ask) -> Message {
    let wire = query_wire(name, rtype, a);
    let resp = handle_query(
        &wire,
        cache,
        &Some(r.clone()),
        &None,
        &RpzEngine::new(),
        true,
    )
    .await;
    Message::decode(&resp).expect("response parses")
}

/// Through the cached-wire fast path the UDP listener uses.
fn ask_fast(
    cache: &CacheStore,
    r: &Resolver,
    name: &str,
    rtype: RecordType,
    a: Ask,
) -> Option<Message> {
    let wire = query_wire(name, rtype, a);
    let fq = parse_query_fast(&wire).unwrap();
    let edns = parse_edns_from_query(&wire);
    cached_answer(
        cache,
        &crate::rpz::RpzEngine::new(),
        &fq,
        edns.as_ref(),
        Some(r),
    )
    .map(|r| Message::decode(&r).unwrap())
}

fn has(m: &Message, rtype: RecordType) -> bool {
    m.answers
        .iter()
        .chain(&m.authority)
        .chain(&m.additional)
        .any(|r| r.rtype == rtype)
}

fn ede_codes(m: &Message) -> Vec<u16> {
    m.edns
        .iter()
        .flat_map(|o| &o.options)
        .filter(|o| o.code == edns::opt_code::EXTENDED_ERROR && o.data.len() >= 2)
        .map(|o| u16::from_be_bytes([o.data[0], o.data[1]]))
        .collect()
}

/// root → test → example.test (signed, NSEC) with a wildcard, plus an
/// unsigned zone.
async fn lab() -> Lab {
    let mut b = LabBuilder::new();
    b.zone("test");
    b.zone("example.test")
        .a("www.example.test", 1)
        .a("v4only.example.test", 2)
        .a("*.wild.example.test", 9);
    b.unsigned_zone("unsigned.test").a("host.unsigned.test", 6);
    b.build().await
}

/// Check one response against what a client asking `a` must get for
/// Secure (or not) positive data.
#[track_caller]
fn check_positive(m: &Message, a: Ask, secure: bool, path: &str) {
    let ctx = format!("{path} {a:?}");
    assert_eq!(m.header.rcode, Rcode::NoError, "{ctx}");
    assert!(m.answers.iter().any(|r| r.rtype == RecordType::A), "{ctx}");
    assert_eq!(m.header.ad, secure && (a.dnssec_ok || a.ad), "AD {ctx}");
    assert_eq!(m.header.cd, a.cd, "CD echoed {ctx}");
    assert_eq!(
        has(m, RecordType::RRSIG),
        a.dnssec_ok && secure,
        "RRSIGs {ctx}"
    );
    match &m.edns {
        Some(opt) => {
            assert!(a.edns, "OPT only for EDNS clients {ctx}");
            assert_eq!(opt.dnssec_ok, a.dnssec_ok, "DO echoed {ctx}");
        }
        None => assert!(!a.edns, "OPT missing {ctx}"),
    }
}

// ------------------------------------------------------- DO / AD / CD

#[tokio::test]
async fn do_ad_cd_matrix() {
    let lab = lab().await;
    let ad_only = Ask { ad: true, ..PLAIN };
    let edns_ad = Ask { ad: true, ..EDNS };
    for a in [PLAIN, EDNS, ad_only, edns_ad, DO, DO_CD, CD] {
        for (name, secure) in [("www.example.test", true), ("host.unsigned.test", false)] {
            let cache = new_cache();
            let r = lab.resolver_with_cache(cache.clone());
            let fresh = ask(&cache, &r, name, RecordType::A, a).await;
            check_positive(&fresh, a, secure, "fresh");
            let cached = ask(&cache, &r, name, RecordType::A, a).await;
            check_positive(&cached, a, secure, "cached");
            let fast = ask_fast(&cache, &r, name, RecordType::A, a).expect("cache hit");
            check_positive(&fast, a, secure, "fast path");
        }
    }
}

#[tokio::test]
async fn fast_path_keeps_do_and_non_do_wire_forms_apart() {
    let lab = lab().await;
    let cache = new_cache();
    let r = lab.resolver_with_cache(cache.clone());
    ask(&cache, &r, "www.example.test", RecordType::A, EDNS).await;
    // Alternate: each variant is built once and never leaks into the other.
    for _ in 0..2 {
        assert!(!has(
            &ask_fast(&cache, &r, "www.example.test", RecordType::A, EDNS).unwrap(),
            RecordType::RRSIG
        ));
        assert!(has(
            &ask_fast(&cache, &r, "www.example.test", RecordType::A, DO).unwrap(),
            RecordType::RRSIG
        ));
    }
    let key = CacheKey::new(n("www.example.test"), RecordType::A, RecordClass::IN);
    let entry = cache.lookup(&key).unwrap();
    assert!(entry.wire.get().is_some() && entry.wire_do.get().is_some());
}

// --------------------------------------------- denial records and DO

#[tokio::test]
async fn denial_records_only_for_do_clients() {
    let lab = lab().await;
    let cache = new_cache();
    let r = lab.resolver_with_cache(cache.clone());
    for round in ["fresh", "cached"] {
        // NXDOMAIN: SOA for everyone, NSEC + RRSIGs only with DO.
        let m = ask(&cache, &r, "nope.example.test", RecordType::A, DO).await;
        assert_eq!(m.header.rcode, Rcode::NxDomain, "{round}");
        assert!(
            m.header.ad && has(&m, RecordType::NSEC) && has(&m, RecordType::RRSIG),
            "{round}"
        );
        let m = ask(&cache, &r, "nope.example.test", RecordType::A, EDNS).await;
        assert_eq!(m.header.rcode, Rcode::NxDomain);
        assert!(has(&m, RecordType::SOA), "{round}");
        assert!(
            !has(&m, RecordType::NSEC) && !has(&m, RecordType::RRSIG),
            "{round}"
        );

        // Wildcard expansion: a DO client gets the no-closer-match proof
        // with the positive answer (RFC 4035 §3.1.3.3).
        let m = ask(&cache, &r, "foo.wild.example.test", RecordType::A, DO).await;
        assert!(m.header.ad, "{round}");
        assert!(
            m.authority.iter().any(|x| x.rtype == RecordType::NSEC),
            "{round}: {m:?}"
        );
        let m = ask(&cache, &r, "foo.wild.example.test", RecordType::A, EDNS).await;
        assert!(
            m.authority.is_empty() && !has(&m, RecordType::RRSIG),
            "{round}"
        );
    }
    let m = ask_fast(&cache, &r, "foo.wild.example.test", RecordType::A, DO).unwrap();
    assert!(m.authority.iter().any(|x| x.rtype == RecordType::NSEC));
    let m = ask_fast(&cache, &r, "foo.wild.example.test", RecordType::A, EDNS).unwrap();
    assert!(m.authority.is_empty() && !has(&m, RecordType::RRSIG));
    let m = ask_fast(&cache, &r, "nope.example.test", RecordType::A, DO).unwrap();
    assert!(has(&m, RecordType::NSEC) && m.header.ad);
    let m = ask_fast(&cache, &r, "nope.example.test", RecordType::A, PLAIN).unwrap();
    assert!(has(&m, RecordType::SOA) && !has(&m, RecordType::NSEC) && !m.header.ad);

    // Asked for explicitly, a DNSSEC type is never stripped.
    let m = ask(&cache, &r, "www.example.test", RecordType::NSEC, EDNS).await;
    assert!(m.answers.iter().any(|x| x.rtype == RecordType::NSEC));
}

// ------------------------------------------------------- Bogus data

#[tokio::test]
async fn bogus_data_never_reaches_a_second_client() {
    let lab = lab().await;
    lab.update("example.test", |z| z.corrupt_sigs = true);
    let cache = new_cache();
    let r = lab.resolver_with_cache(cache.clone());

    // A CD client validates itself: it gets the data, never AD.
    let m = ask(&cache, &r, "www.example.test", RecordType::A, DO_CD).await;
    assert_eq!(m.header.rcode, Rcode::NoError);
    assert!(!m.answers.is_empty() && !m.header.ad);

    // Everyone else: SERVFAIL + EDE, on every path.
    for a in [PLAIN, EDNS, DO] {
        let m = ask(&cache, &r, "www.example.test", RecordType::A, a).await;
        assert_eq!(m.header.rcode, Rcode::ServFail, "{a:?}");
        assert!(m.answers.is_empty(), "{a:?}");
        let m = ask_fast(&cache, &r, "www.example.test", RecordType::A, a).unwrap();
        assert_eq!(m.header.rcode, Rcode::ServFail, "{a:?}");
        assert!(m.answers.is_empty(), "{a:?}");
        if a.edns {
            assert_eq!(ede_codes(&m), vec![ede::DNSSEC_BOGUS]);
        }
    }
    // The fast path hands CD clients to the resolver, which still gives
    // them the data.
    assert!(ask_fast(&cache, &r, "www.example.test", RecordType::A, CD).is_none());
    let m = ask(&cache, &r, "www.example.test", RecordType::A, CD).await;
    assert!(!m.answers.is_empty() && !m.header.ad);
}

/// The security report (GHSA-8mhm-x3xp-jjxj): an upstream forwarder (or
/// the path to it) forging, or stripping signatures from, an answer in a
/// signed zone. Validating, rDNS answers SERVFAIL and caches no data.
#[tokio::test]
async fn reporters_forged_forwarder_poc_is_servfail() {
    let lab = lab().await;
    let www = n("www.example.test");
    let forge = |www: DnsName| {
        move |m: &mut Message| {
            if m.questions[0].name == www && m.questions[0].qtype == RecordType::A {
                for rr in &mut m.answers {
                    if let RData::A(ip) = &mut rr.rdata {
                        *ip = std::net::Ipv4Addr::new(203, 0, 113, 66);
                    }
                }
            }
        }
    };
    let strip = |www: DnsName| {
        move |m: &mut Message| {
            if m.questions[0].name == www {
                m.answers.retain(|r| r.rtype != RecordType::RRSIG);
            }
        }
    };

    let forged = lab.forwarder(forge(www.clone())).await;
    let stripped = lab.forwarder(strip(www.clone())).await;
    for (fwd, want_ede) in [
        (&forged, ede::DNSSEC_BOGUS),
        (&stripped, ede::RRSIGS_MISSING),
    ] {
        let cache = new_cache();
        let r = lab.forwarding_resolver(fwd.addr, cache.clone());
        for a in [PLAIN, EDNS, DO] {
            let m = ask(&cache, &r, "www.example.test", RecordType::A, a).await;
            assert_eq!(m.header.rcode, Rcode::ServFail, "{a:?}");
            assert!(m.answers.is_empty(), "forged data reached the client");
            if a.edns {
                assert_eq!(ede_codes(&m), vec![want_ede]);
            }
            let m = ask_fast(&cache, &r, "www.example.test", RecordType::A, a).unwrap();
            assert_eq!(m.header.rcode, Rcode::ServFail);
        }
    }

    // The same forwarder, untampered: Secure.
    let honest = lab.forwarder(|_| {}).await;
    let cache = new_cache();
    let r = lab.forwarding_resolver(honest.addr, cache.clone());
    let m = ask(&cache, &r, "www.example.test", RecordType::A, DO).await;
    check_positive(&m, DO, true, "forwarded");
}

// ------------------------------------------------------- DNS64 / RPZ

#[tokio::test]
async fn dns64_answers_are_never_ad() {
    let prefix: std::net::Ipv6Addr = "64:ff9b::".parse().unwrap();
    let lab = lab().await;
    let cache = new_cache();
    let r = lab.resolver_with_cache(cache.clone()).with_dns64(prefix);

    // The AAAA NODATA validates; the synthesized AAAA is not AD.
    let m = ask(&cache, &r, "v4only.example.test", RecordType::AAAA, DO).await;
    assert_eq!(m.header.rcode, Rcode::NoError);
    assert!(m.answers.iter().any(|x| x.rtype == RecordType::AAAA));
    assert!(!m.header.ad && !has(&m, RecordType::RRSIG));
    let m = ask_fast(&cache, &r, "v4only.example.test", RecordType::AAAA, DO).unwrap();
    assert!(m.answers.iter().any(|x| x.rtype == RecordType::AAAA) && !m.header.ad);

    // CD + DO: the client validates and synthesizes itself (RFC 6147
    // §5.5): it gets the real, empty answer.
    let cache = new_cache();
    let r = lab.resolver_with_cache(cache.clone()).with_dns64(prefix);
    let m = ask(&cache, &r, "v4only.example.test", RecordType::AAAA, DO_CD).await;
    assert_eq!(m.header.rcode, Rcode::NoError);
    assert!(!m.answers.iter().any(|x| x.rtype == RecordType::AAAA));

    // Not validating: no §5.5 special case, CD + DO clients are
    // synthesized for as in 1.19.
    let cache = new_cache();
    let r = lab
        .resolver_with(crate::dnssec::DnssecValidator::new(false))
        .with_dns64(prefix);
    let m = ask(&cache, &r, "v4only.example.test", RecordType::AAAA, DO_CD).await;
    assert!(m.answers.iter().any(|x| x.rtype == RecordType::AAAA));
    assert!(!m.header.ad);

    // Regression (review C3): a CD client without DO gets a synthesis
    // from Bogus A data — for itself only. The next client must not get
    // it from the cache.
    lab.update("example.test", |z| z.corrupt_types = vec![RecordType::A]);
    let cache = new_cache();
    let r = lab.resolver_with_cache(cache.clone()).with_dns64(prefix);
    let m = ask(&cache, &r, "v4only.example.test", RecordType::AAAA, CD).await;
    assert!(!m.header.ad);
    for a in [PLAIN, DO] {
        let m = ask(&cache, &r, "v4only.example.test", RecordType::AAAA, a).await;
        assert!(
            !m.answers.iter().any(|x| x.rtype == RecordType::AAAA),
            "Bogus-derived synthesis reached a second client: {m:?}"
        );
    }
    lab.update("example.test", |z| z.corrupt_types = Vec::new());

    // A Bogus A answer is SERVFAIL, not a fallback to the NODATA.
    lab.update("example.test", |z| z.corrupt_types = vec![RecordType::A]);
    let cache = new_cache();
    let r = lab.resolver_with_cache(cache.clone()).with_dns64(prefix);
    let m = ask(&cache, &r, "v4only.example.test", RecordType::AAAA, DO).await;
    assert_eq!(m.header.rcode, Rcode::ServFail, "{m:?}");
    assert_eq!(ede_codes(&m), vec![ede::DNSSEC_BOGUS]);
}

/// #138: a cached AAAA NODATA is not the final answer under DNS64, on any
/// path. RD=0 gets a synthesis from cached A data, never an upstream query.
#[tokio::test]
async fn cached_nodata_does_not_hide_dns64() {
    const V4: &str = "v4only.example.test";
    let lab = lab().await;
    let cache = new_cache();
    let r = lab
        .resolver_with_cache(cache.clone())
        .with_dns64("64:ff9b::".parse().unwrap());
    let norec = async |a: Ask| {
        let mut wire = query_wire(V4, RecordType::AAAA, a);
        wire[2] &= !1; // RD
        let resolver = Some(r.clone());
        let resp = handle_query(&wire, &cache, &resolver, &None, &RpzEngine::new(), true).await;
        Message::decode(&resp).unwrap()
    };
    let synthesized = |m: &Message| {
        assert_eq!(m.header.rcode, Rcode::NoError);
        assert!(!m.header.ad && !m.header.aa && m.header.ra);
        assert!(!has(m, RecordType::SOA), "a positive answer");
        m.answers.iter().any(|x| x.rtype == RecordType::AAAA)
    };

    // A self-validating client leaves the bare NODATA in the cache.
    let m = ask(&cache, &r, V4, RecordType::AAAA, DO_CD).await;
    assert!(m.answers.is_empty());
    assert!(ask_fast(&cache, &r, V4, RecordType::AAAA, PLAIN).is_none());

    // The A records aren't known yet: RD=0 can't be answered honestly,
    // except to that client, which gets the NODATA with its proof.
    let before = lab.total_queries();
    assert_eq!(norec(PLAIN).await.header.rcode, Rcode::Refused);
    let m = norec(DO_CD).await;
    assert_eq!(m.header.rcode, Rcode::NoError);
    assert!(m.answers.is_empty() && has(&m, RecordType::NSEC));
    assert_eq!(lab.total_queries(), before);

    // With them cached, RD=0 gets the synthesis.
    ask(&cache, &r, V4, RecordType::A, PLAIN).await;
    let before = lab.total_queries();
    for a in [PLAIN, DO] {
        assert!(synthesized(&norec(a).await));
    }
    assert_eq!(lab.total_queries(), before);

    // RD=1 synthesizes, and the cached result is then a plain hit.
    assert!(synthesized(
        &ask(&cache, &r, V4, RecordType::AAAA, PLAIN).await
    ));
    let m = ask_fast(&cache, &r, V4, RecordType::AAAA, PLAIN).expect("cached");
    assert!(synthesized(&m));
}

#[tokio::test]
async fn rpz_rewrites_are_never_ad() {
    let lab = lab().await;
    let cache = new_cache();
    let r = lab.resolver_with_cache(cache.clone());
    let rpz = RpzEngine::new();
    rpz.load_zone_str(
        "$TTL 300\n@ SOA localhost. admin.localhost. 1 3600 900 604800 300\n@ NS localhost.\n\
         www.example.test A 192.0.2.99\n",
        &n("rpz.local"),
    )
    .unwrap();
    // Warm the cache with the Secure answer first.
    ask(&cache, &r, "www.example.test", RecordType::A, DO).await;
    let wire = query_wire("www.example.test", RecordType::A, Ask { ad: true, ..DO });
    let resp = handle_query(&wire, &cache, &Some(r), &None, &rpz, true).await;
    let m = Message::decode(&resp).unwrap();
    assert!(
        m.answers
            .iter()
            .any(|x| x.rdata == RData::A(std::net::Ipv4Addr::new(192, 0, 2, 99)))
    );
    assert!(!m.header.ad && !has(&m, RecordType::RRSIG));
}

/// Regression (review C17): CD is echoed on every reply, not only on
/// answers — REFUSED, RPZ rewrites and resolver SERVFAILs too.
#[tokio::test]
async fn cd_is_echoed_on_every_path() {
    let lab = lab().await;
    let cache = new_cache();
    let r = lab.resolver_with_cache(cache.clone());
    let wire = query_wire("www.example.test", RecordType::A, DO_CD);
    let decode = |b: Vec<u8>| Message::decode(&b).unwrap();

    // REFUSED (recursion not allowed for this client).
    let m = decode(
        handle_query(
            &wire,
            &cache,
            &Some(r.clone()),
            &None,
            &RpzEngine::new(),
            false,
        )
        .await,
    );
    assert_eq!(m.header.rcode, Rcode::Refused);
    assert!(m.header.cd);

    // RPZ rewrite.
    let rpz = RpzEngine::new();
    rpz.load_zone_str(
        "$TTL 300\n@ SOA localhost. admin.localhost. 1 3600 900 604800 300\n@ NS localhost.\n\
         www.example.test CNAME .\n",
        &n("rpz.local"),
    )
    .unwrap();
    let m = decode(handle_query(&wire, &cache, &Some(r.clone()), &None, &rpz, true).await);
    assert_eq!(m.header.rcode, Rcode::NxDomain);
    assert!(m.header.cd);

    // Resolver SERVFAIL (the upstream never answers).
    let silent =
        crate::resolver::transport::test_server::start(std::sync::Arc::new(|_, _| None)).await;
    let dead = crate::resolver::Resolver::lab(
        new_cache(),
        vec![silent.addr],
        std::collections::HashMap::new(),
        lab.validator(),
    );
    let m = decode(handle_query(&wire, &cache, &Some(dead), &None, &RpzEngine::new(), true).await);
    assert_eq!(m.header.rcode, Rcode::ServFail);
    assert!(m.header.cd);

    // No-resolver SERVFAIL, and CD clear stays clear.
    let m = decode(handle_query(&wire, &new_cache(), &None, &None, &RpzEngine::new(), true).await);
    assert!(m.header.cd);
    let plain = query_wire("www.example.test", RecordType::A, DO);
    let m = decode(handle_query(&plain, &new_cache(), &None, &None, &RpzEngine::new(), true).await);
    assert!(!m.header.cd);
}

/// EDE 27 on an answer that is Insecure because of the NSEC3 iteration
/// limit (RFC 9276 §3.2) — on every path, including the UDP cached wire.
#[tokio::test]
async fn iteration_limited_insecure_answers_carry_ede_27() {
    let mut b = LabBuilder::new();
    b.zone("test");
    b.zone("example.test").a("www.example.test", 1).denial = crate::dnssec::lab::Denial::Nsec3 {
        iterations: crate::dnssec::denial::NSEC3_INSECURE_ITERATIONS + 50,
        opt_out: false,
    };
    let lab = b.build().await;
    let cache = new_cache();
    let r = lab.resolver_with_cache(cache.clone());
    for a in [EDNS, DO] {
        let m = ask(&cache, &r, "nope.example.test", RecordType::A, a).await;
        assert_eq!(m.header.rcode, Rcode::NxDomain);
        assert!(!m.header.ad);
        assert_eq!(
            ede_codes(&m),
            vec![ede::UNSUPPORTED_NSEC3_ITERATIONS],
            "{a:?}"
        );
        let m = ask_fast(&cache, &r, "nope.example.test", RecordType::A, a).unwrap();
        assert_eq!(
            ede_codes(&m),
            vec![ede::UNSUPPORTED_NSEC3_ITERATIONS],
            "fast {a:?}"
        );
    }
    // A client without EDNS gets no OPT at all.
    let m = ask_fast(&cache, &r, "nope.example.test", RecordType::A, PLAIN).unwrap();
    assert!(m.edns.is_none());
}
