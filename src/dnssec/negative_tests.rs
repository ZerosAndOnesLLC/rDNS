//! Tests for the answer denial proofs, including the RFC 4035 Appendix B
//! and RFC 5155 Appendix B responses (moved here from Phase 1).

use super::*;
use crate::dnssec::lab::{nsec3_chain, nsec3_chain_salted};
use crate::dnssec::nsec3;
use crate::dnssec::records::TypeBitmap;
use std::cell::Cell;

use RecordType::{A, AAAA, CNAME, DNAME, DNSKEY, DS, HINFO, MX, NS, NSEC, RRSIG, SOA};

fn n(s: &str) -> DnsName {
    DnsName::from_str(s).unwrap()
}

fn nsec(owner: &str, next: &str, types: &[RecordType]) -> (DnsName, Nsec) {
    (
        n(owner),
        Nsec {
            next: n(next),
            types: TypeBitmap::from_types(types),
        },
    )
}

fn unlimited() -> impl Fn() -> bool {
    || true
}

fn nsec_denial<'a>(
    zone: &'a DnsName,
    nsecs: &'a [(DnsName, Nsec)],
    take: &'a dyn Fn() -> bool,
) -> Denial<'a> {
    Denial {
        zone,
        nsecs,
        nsec3s: &[],
        take_hash: take,
    }
}

fn nsec3_denial<'a>(
    zone: &'a DnsName,
    nsec3s: &'a [(DnsName, Nsec3)],
    take: &'a dyn Fn() -> bool,
) -> Denial<'a> {
    Denial {
        zone,
        nsecs: &[],
        nsec3s,
        take_hash: take,
    }
}

// ------------------------------------------------- RFC 4035 Appendix B

/// The NSEC chain of the RFC 4035 Appendix A zone `example.`.
fn rfc4035_chain() -> Vec<(DnsName, Nsec)> {
    vec![
        nsec("example", "a.example", &[NS, SOA, MX, RRSIG, NSEC, DNSKEY]),
        nsec("a.example", "ai.example", &[NS, DS, RRSIG, NSEC]),
        nsec("ai.example", "b.example", &[A, HINFO, AAAA, RRSIG, NSEC]),
        nsec("b.example", "ns1.example", &[NS, RRSIG, NSEC]),
        nsec("ns1.example", "ns2.example", &[A, RRSIG, NSEC]),
        nsec("ns2.example", "*.w.example", &[A, RRSIG, NSEC]),
        nsec("*.w.example", "x.p.w.example", &[MX, RRSIG, NSEC]),
        nsec("x.p.w.example", "x.w.example", &[MX, RRSIG, NSEC]),
        nsec("x.w.example", "x.y.w.example", &[MX, RRSIG, NSEC]),
        nsec("x.y.w.example", "xx.example", &[MX, RRSIG, NSEC]),
        nsec("xx.example", "example", &[A, HINFO, AAAA, RRSIG, NSEC]),
    ]
}

/// Only the records of `chain` owned by `owners` (what a response
/// carries).
fn pick(chain: &[(DnsName, Nsec)], owners: &[&str]) -> Vec<(DnsName, Nsec)> {
    chain
        .iter()
        .filter(|(o, _)| owners.iter().any(|w| n(w) == *o))
        .cloned()
        .collect()
}

#[test]
fn rfc4035_b2_name_error() {
    // ml.example A: NSEC b → ns1 covers the name, NSEC example → a covers
    // the wildcard *.example.
    let zone = n("example");
    let records = pick(&rfc4035_chain(), &["b.example", "example"]);
    let take = unlimited();
    let d = nsec_denial(&zone, &records, &take);
    assert_eq!(d.nxdomain(&n("ml.example")), Proof::Proven);
    // Without the wildcard denial, the proof is incomplete.
    let records = pick(&rfc4035_chain(), &["b.example"]);
    let d = nsec_denial(&zone, &records, &take);
    assert_eq!(d.nxdomain(&n("ml.example")), Proof::NotProven);
}

#[test]
fn rfc4035_b3_no_data() {
    let zone = n("example");
    let records = pick(&rfc4035_chain(), &["ns1.example"]);
    let take = unlimited();
    let d = nsec_denial(&zone, &records, &take);
    assert_eq!(d.nodata(&n("ns1.example"), MX), Proof::Proven);
    // The bitmap has A: no NODATA for A.
    assert_eq!(d.nodata(&n("ns1.example"), A), Proof::NotProven);
}

#[test]
fn rfc4035_b5_referral_to_unsigned_zone() {
    let zone = n("example");
    let records = pick(&rfc4035_chain(), &["b.example"]);
    assert_eq!(
        denial::prove_no_ds(&n("b.example"), &zone, &records, &[], &unlimited()),
        denial::DsProof::NoDs { delegation: true }
    );
    let take = unlimited();
    let d = nsec_denial(&zone, &records, &take);
    assert_eq!(d.nodata(&n("b.example"), DS), Proof::Proven);
    // The parent's NSEC at a cut says nothing about the child's data.
    assert_eq!(d.nodata(&n("b.example"), A), Proof::NotProven);
}

#[test]
fn rfc4035_b6_wildcard_expansion() {
    // a.z.w.example MX from *.w.example: NSEC x.y.w → xx proves no closer
    // match.
    let zone = n("example");
    let records = pick(&rfc4035_chain(), &["x.y.w.example"]);
    let take = unlimited();
    let d = nsec_denial(&zone, &records, &take);
    assert_eq!(
        d.wildcard_answer(&n("a.z.w.example"), &n("w.example")),
        Proof::Proven
    );
    // The same NSEC does not support an expansion of *.example: a closer
    // encloser (w.example) exists.
    assert_eq!(
        d.wildcard_answer(&n("a.z.w.example"), &n("example")),
        Proof::NotProven
    );
}

#[test]
fn rfc4035_b7_wildcard_no_data() {
    let zone = n("example");
    let records = pick(&rfc4035_chain(), &["x.y.w.example", "*.w.example"]);
    let take = unlimited();
    let d = nsec_denial(&zone, &records, &take);
    assert_eq!(d.nodata(&n("a.z.w.example"), AAAA), Proof::Proven);
    // The wildcard has MX.
    assert_eq!(d.nodata(&n("a.z.w.example"), MX), Proof::NotProven);
}

#[test]
fn rfc4035_zone_rejects_false_denials() {
    let zone = n("example");
    let chain = rfc4035_chain();
    let take = unlimited();
    let d = nsec_denial(&zone, &chain, &take);
    // Existing names, and names the wildcard would match, are not NXDOMAIN.
    assert_eq!(d.nxdomain(&n("ai.example")), Proof::NotProven);
    assert_eq!(d.nxdomain(&n("q.w.example")), Proof::NotProven);
    // p.w.example is an empty non-terminal (x.p.w.example exists).
    assert_eq!(d.nxdomain(&n("p.w.example")), Proof::NotProven);
    assert_eq!(d.nodata(&n("p.w.example"), A), Proof::Proven);
    // A wildcard signature replayed for an existing name: no NSEC covers
    // x.w.example.
    assert_eq!(
        d.wildcard_answer(&n("x.w.example"), &n("w.example")),
        Proof::NotProven
    );
    // Names below the delegations a.example / b.example belong to the
    // child zones: the parent's NSECs can't deny them.
    assert_eq!(d.nxdomain(&n("www.a.example")), Proof::NotProven);
    assert_eq!(d.nxdomain(&n("www.b.example")), Proof::NotProven);
    assert_eq!(d.nodata(&n("www.b.example"), A), Proof::NotProven);
}

// ------------------------------------------------- RFC 5155 Appendix B

const RFC5155_SALT: &[u8] = &[0xAA, 0xBB, 0xCC, 0xDD];

/// The NSEC3 chain of the RFC 5155 Appendix A zone (salt aabbccdd, 12
/// iterations, opt-out on every record; c.example is an unsigned
/// delegation in an opt-out span, so it has no NSEC3).
fn rfc5155_chain(opt_out: bool) -> Vec<(DnsName, Nsec3)> {
    let mut names: Vec<(&str, &[RecordType])> = vec![
        (
            "example",
            &[MX, DNSKEY, NS, SOA, RecordType::NSEC3PARAM, RRSIG],
        ),
        ("a.example", &[NS, DS, RRSIG]),
        ("ai.example", &[A, HINFO, AAAA, RRSIG]),
        ("ns1.example", &[A, RRSIG]),
        ("ns2.example", &[A, RRSIG]),
        ("w.example", &[]),
        ("*.w.example", &[MX, RRSIG]),
        ("x.w.example", &[MX, RRSIG]),
        ("y.w.example", &[]),
        ("x.y.w.example", &[MX, RRSIG]),
        ("xx.example", &[A, HINFO, AAAA, RRSIG]),
    ];
    if !opt_out {
        names.push(("c.example", &[NS]));
    }
    nsec3_chain_salted(&n("example"), &names, RFC5155_SALT, 12, opt_out)
}

#[test]
fn rfc5155_chain_matches_the_published_hashes() {
    let mut owners: Vec<String> = rfc5155_chain(true)
        .iter()
        .map(|(o, _)| nsec3::base32hex_encode(&nsec3::owner_hash(o).unwrap()))
        .collect();
    owners.sort();
    assert_eq!(
        owners,
        [
            "0p9mhaveqvm6t7vbl5lop2u3t2rp3tom",
            "2t7b4g4vsa5smi47k61mv5bv1a22bojr",
            "2vptu5timamqttgl4luu9kg21e0aor3s",
            "35mthgpgcu1qg68fab165klnsnk3dpvl",
            "b4um86eghhds6nea196smvmlo4ors995",
            "gjeqe526plbf1g8mklp59enfd789njgi",
            "ji6neoaepv8b5o6k4ev33abha8ht9fgc",
            "k8udemvp1j2f7eg6jebps17vp3n8i58h",
            "q04jkcevqvmu85r014c7dkba38o0ji5r",
            "r53bq7cc2uvmubfu5ocmm6pers9tk9en",
            "t644ebqk9bibcna874givr6joj62mlhv",
        ]
    );
}

#[test]
fn rfc5155_appendix_b_responses() {
    let zone = n("example");
    let chain = rfc5155_chain(true);
    let take = unlimited();
    let d = nsec3_denial(&zone, &chain, &take);
    // B.1 name error: closest encloser x.w.example, next closer
    // c.x.w.example and wildcard *.x.w.example covered. Every span is
    // opt-out, so the answer can't be Secure (RFC 5155 §9.2).
    assert_eq!(d.nxdomain(&n("a.c.x.w.example")), Proof::OptOut);
    // B.2 no data, and B.2.1 at an empty non-terminal.
    assert_eq!(d.nodata(&n("ns1.example"), MX), Proof::Proven);
    assert_eq!(d.nodata(&n("y.w.example"), A), Proof::Proven);
    // B.3 referral to the unsigned c.example through an opt-out span.
    assert_eq!(
        denial::prove_no_ds(&n("c.example"), &zone, &[], &chain, &unlimited()),
        denial::DsProof::OptOut
    );
    assert_eq!(d.nodata(&n("c.example"), DS), Proof::OptOut);
    // B.4 wildcard expansion and B.5 wildcard no data.
    assert_eq!(
        d.wildcard_answer(&n("a.z.w.example"), &n("w.example")),
        Proof::OptOut
    );
    assert_eq!(d.nodata(&n("a.z.w.example"), AAAA), Proof::OptOut);
    // B.6 DS no data from the child apex: valid as a child-zone response,
    // but the apex record (SOA bit) can't deny a DS (RFC 6840 §4.4).
    assert_eq!(d.nodata(&n("example"), DS), Proof::NotProven);
}

#[test]
fn rfc5155_zone_without_opt_out_is_secure() {
    let zone = n("example");
    let chain = rfc5155_chain(false);
    let take = unlimited();
    let d = nsec3_denial(&zone, &chain, &take);
    assert_eq!(d.nxdomain(&n("a.c.x.w.example")), Proof::Proven);
    assert_eq!(
        d.wildcard_answer(&n("a.z.w.example"), &n("w.example")),
        Proof::Proven
    );
    assert_eq!(d.nodata(&n("a.z.w.example"), AAAA), Proof::Proven);
    assert_eq!(d.nodata(&n("c.example"), DS), Proof::Proven);
    // False claims.
    assert_eq!(d.nxdomain(&n("ai.example")), Proof::NotProven);
    assert_eq!(
        d.nxdomain(&n("q.w.example")),
        Proof::NotProven,
        "wildcard exists"
    );
    assert_eq!(
        d.nxdomain(&n("y.w.example")),
        Proof::NotProven,
        "ENT exists"
    );
    assert_eq!(d.nodata(&n("ai.example"), A), Proof::NotProven);
    assert_eq!(d.nodata(&n("a.z.w.example"), MX), Proof::NotProven);
    assert_eq!(
        d.wildcard_answer(&n("x.w.example"), &n("w.example")),
        Proof::NotProven,
        "wildcard replayed for an existing name"
    );
    // Below a delegation, the parent's records prove nothing.
    assert_eq!(d.nxdomain(&n("www.a.example")), Proof::NotProven);
    assert_eq!(d.nxdomain(&n("www.c.example")), Proof::NotProven);
}

// ------------------------------------------------------ RFC 6840 rules

#[test]
fn cname_bit_blocks_nodata() {
    let zone = n("example.test");
    let take = unlimited();
    let records = vec![nsec(
        "www.example.test",
        "z.example.test",
        &[CNAME, RRSIG, NSEC],
    )];
    let d = nsec_denial(&zone, &records, &take);
    assert_eq!(d.nodata(&n("www.example.test"), A), Proof::NotProven);
    // NODATA for the CNAME type itself can't be claimed either.
    assert_eq!(d.nodata(&n("www.example.test"), CNAME), Proof::NotProven);

    let chain = nsec3_chain(
        &zone,
        &[("example.test", &[SOA, NS]), ("www.example.test", &[CNAME])],
        0,
        false,
    );
    let d = nsec3_denial(&zone, &chain, &take);
    assert_eq!(d.nodata(&n("www.example.test"), A), Proof::NotProven);
}

#[test]
fn delegation_records_speak_only_for_ds() {
    let zone = n("test");
    let take = unlimited();
    let records = vec![nsec("example.test", "z.test", &[NS, RRSIG, NSEC])];
    let d = nsec_denial(&zone, &records, &take);
    assert_eq!(d.nodata(&n("example.test"), DS), Proof::Proven);
    assert_eq!(d.nodata(&n("example.test"), A), Proof::NotProven);
    // Child apex record: not a DS denial.
    let records = vec![nsec("example.test", "z.test", &[NS, SOA, RRSIG, NSEC])];
    let child = n("example.test");
    let d = nsec_denial(&child, &records, &take);
    assert_eq!(d.nodata(&child, DS), Proof::NotProven);
}

#[test]
fn ancestor_delegation_and_dname_cannot_deny_below() {
    let zone = n("example.test");
    let take = unlimited();
    for types in [&[NS, RRSIG, NSEC][..], &[DNAME, RRSIG, NSEC][..]] {
        let records = vec![
            nsec("sub.example.test", "z.example.test", types),
            nsec("example.test", "sub.example.test", &[SOA, NS, RRSIG, NSEC]),
        ];
        let d = nsec_denial(&zone, &records, &take);
        assert_eq!(
            d.nxdomain(&n("a.sub.example.test")),
            Proof::NotProven,
            "{types:?}"
        );
        assert_eq!(
            d.nodata(&n("a.sub.example.test"), A),
            Proof::NotProven,
            "{types:?}"
        );
    }
    // NSEC3: closest encloser at a delegation.
    let chain = nsec3_chain(
        &zone,
        &[("example.test", &[SOA, NS]), ("sub.example.test", &[NS])],
        0,
        false,
    );
    let d = nsec3_denial(&zone, &chain, &take);
    assert_eq!(d.nxdomain(&n("a.sub.example.test")), Proof::NotProven);
}

#[test]
fn records_outside_the_zone_are_ignored() {
    let take = unlimited();
    let records = vec![
        nsec("b.other", "n.other", &[A, RRSIG, NSEC]),
        nsec("other", "a.other", &[SOA, NS, RRSIG, NSEC]),
    ];
    let zone = n("example.test");
    let d = nsec_denial(&zone, &records, &take);
    assert_eq!(d.nxdomain(&n("m.other")), Proof::NotProven);
}

// ------------------------------------------------------- NSEC3 limits

#[test]
fn nsec3_iteration_limits_apply_to_answers() {
    let zone = n("test");
    let take = unlimited();
    for (iterations, want) in [
        (
            denial::NSEC3_INSECURE_ITERATIONS + 1,
            Proof::TooManyIterations { servfail: false },
        ),
        (
            denial::NSEC3_SERVFAIL_ITERATIONS + 1,
            Proof::TooManyIterations { servfail: true },
        ),
    ] {
        let chain = nsec3_chain(&zone, &[("test", &[SOA, NS])], iterations, false);
        let d = nsec3_denial(&zone, &chain, &take);
        assert_eq!(d.nxdomain(&n("x.test")), want);
        assert_eq!(d.nodata(&n("test"), A), want);
    }
}

#[test]
fn nsec3_hash_budget_bounds_deep_names() {
    let zone = n("test");
    let chain = nsec3_chain(&zone, &[("test", &[SOA, NS])], 0, false);
    let deep = "a.".repeat(120) + "test";
    let count = Cell::new(0u32);
    let take = || {
        count.set(count.get() + 1);
        count.get() <= 64
    };
    let d = nsec3_denial(&zone, &chain, &take);
    assert_eq!(d.nxdomain(&n(&deep)), Proof::NotProven);
    assert_eq!(count.get(), 65, "stops at the first refused hash");
}

#[test]
fn nsec3_unknown_flags_are_ignored_for_answers() {
    let zone = n("test");
    let mut chain = nsec3_chain(&zone, &[("test", &[SOA, NS])], 0, false);
    for (_, r) in &mut chain {
        r.flags |= 0x02;
    }
    let take = unlimited();
    let d = nsec3_denial(&zone, &chain, &take);
    assert_eq!(d.nxdomain(&n("x.test")), Proof::NotProven);
}

#[test]
fn wildcard_of_builds_the_name() {
    assert_eq!(wildcard_of(&n("w.example")), Some(n("*.w.example")));
    assert_eq!(wildcard_of(&DnsName::root()), Some(n("*")));
}
