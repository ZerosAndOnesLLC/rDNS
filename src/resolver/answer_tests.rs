//! Answer validation tests against the signed lab (plan Phase 4): denial
//! of existence, wildcards and CNAME / DNAME chains, end to end through
//! an iterating, validating resolver.

use super::chain::Verdict;
use super::*;
use crate::dnssec::denial::{NSEC3_INSECURE_ITERATIONS, NSEC3_SERVFAIL_ITERATIONS};
use crate::dnssec::lab::{Denial, Lab, LabBuilder};
use crate::protocol::edns::ede;
use crate::protocol::rdata::RData;
use crate::protocol::record::ResourceRecord;

fn n(s: &str) -> DnsName {
    DnsName::from_str(s).unwrap()
}

async fn query(r: &Resolver, name: &str, rtype: RecordType) -> Message {
    r.resolve(&n(name), rtype, RecordClass::IN, ClientFlags::with_do())
        .await
}

async fn a(r: &Resolver, name: &str) -> Message {
    query(r, name, RecordType::A).await
}

fn ede_codes(m: &Message) -> Vec<u16> {
    m.edns
        .iter()
        .flat_map(|o| &o.options)
        .filter(|o| o.code == edns::opt_code::EXTENDED_ERROR && o.data.len() >= 2)
        .map(|o| u16::from_be_bytes([o.data[0], o.data[1]]))
        .collect()
}

#[track_caller]
fn assert_rcode_ad(m: &Message, rcode: Rcode, ad: bool) {
    assert_eq!(m.header.rcode, rcode, "{m:?}");
    assert_eq!(m.header.ad, ad, "AD: {m:?}");
}

#[track_caller]
fn assert_bogus(m: &Message, ede: u16) {
    assert_eq!(m.header.rcode, Rcode::ServFail, "{m:?}");
    assert!(m.answers.is_empty(), "Bogus data reached the client");
    assert!(!m.header.ad);
    assert_eq!(ede_codes(m), vec![ede]);
}

/// Addresses in the answer for `owner`.
fn addresses(m: &Message, owner: &str) -> Vec<std::net::Ipv4Addr> {
    m.answers
        .iter()
        .filter(|r| r.name == n(owner))
        .filter_map(|r| match r.rdata {
            RData::A(ip) => Some(ip),
            _ => None,
        })
        .collect()
}

/// root → test → example.test / other.test signed, unsigned.test not, all
/// with the same denial. example.test has an empty non-terminal
/// (sub.example.test), a wildcard, CNAMEs into its own zone, a signed
/// zone, an unsigned zone and a missing name, and a DNAME to other.test.
async fn lab(denial: Denial) -> Lab {
    let mut b = LabBuilder::new();
    b.zone("test").denial = denial;
    b.zone("example.test")
        .a("www.example.test", 1)
        .a("www.sub.example.test", 3)
        .a("*.wild.example.test", 9)
        .cname("alias.example.test", "www.example.test")
        .cname("far.example.test", "host.other.test")
        .cname("dead.example.test", "nothing.other.test")
        .cname("plain.example.test", "host.unsigned.test")
        .dname("old.example.test", "other.test")
        .denial = denial;
    b.zone("other.test")
        .a("host.other.test", 4)
        .a("www.other.test", 5)
        .denial = denial;
    b.unsigned_zone("unsigned.test").a("host.unsigned.test", 6);
    b.build().await
}

const NSEC: Denial = Denial::Nsec;
const NSEC3: Denial = Denial::Nsec3 {
    iterations: 0,
    opt_out: false,
};
const NSEC3_OPT_OUT: Denial = Denial::Nsec3 {
    iterations: 0,
    opt_out: true,
};

// ------------------------------------------------- denial of existence

#[tokio::test]
async fn nxdomain_and_nodata_are_secure() {
    for denial in [NSEC, NSEC3] {
        let lab = lab(denial).await;
        let r = lab.resolver();
        for _ in 0..2 {
            // Second round: from the cache, still AD.
            let m = a(&r, "nope.example.test").await;
            assert_rcode_ad(&m, Rcode::NxDomain, true);
            let m = query(&r, "www.example.test", RecordType::AAAA).await;
            assert_rcode_ad(&m, Rcode::NoError, true);
            assert!(m.answers.is_empty());
        }
        // Empty non-terminal.
        let m = a(&r, "sub.example.test").await;
        assert_rcode_ad(&m, Rcode::NoError, true);
        assert!(m.answers.is_empty(), "{denial:?}");
        // A name below the ENT that doesn't exist.
        let m = a(&r, "nope.sub.example.test").await;
        assert_rcode_ad(&m, Rcode::NxDomain, true);
    }
}

#[tokio::test]
async fn ds_nodata_is_secure() {
    for denial in [NSEC, NSEC3] {
        let lab = lab(denial).await;
        let r = lab.resolver();
        // Not a zone cut, and an insecure delegation: both proven by the
        // parent side.
        let m = query(&r, "www.example.test", RecordType::DS).await;
        assert_rcode_ad(&m, Rcode::NoError, true);
        let m = query(&r, "unsigned.test", RecordType::DS).await;
        assert_rcode_ad(&m, Rcode::NoError, true);
        assert!(m.answers.is_empty(), "{denial:?}");
    }
}

#[tokio::test]
async fn opt_out_answers_never_get_ad() {
    let lab = lab(NSEC3_OPT_OUT).await;
    let r = lab.resolver();
    // The next closer name falls in an opt-out span.
    let m = a(&r, "nope.example.test").await;
    assert_rcode_ad(&m, Rcode::NxDomain, false);
    let m = a(&r, "foo.wild.example.test").await;
    assert_rcode_ad(&m, Rcode::NoError, false);
    assert_eq!(addresses(&m, "foo.wild.example.test").len(), 1);
    // An exact NODATA match doesn't rely on opt-out.
    let m = query(&r, "www.example.test", RecordType::AAAA).await;
    assert_rcode_ad(&m, Rcode::NoError, true);
}

#[tokio::test]
async fn unsigned_zone_negative_answers_are_insecure() {
    let lab = lab(NSEC).await;
    let r = lab.resolver();
    let m = a(&r, "nope.unsigned.test").await;
    assert_rcode_ad(&m, Rcode::NxDomain, false);
    let m = query(&r, "host.unsigned.test", RecordType::AAAA).await;
    assert_rcode_ad(&m, Rcode::NoError, false);
}

#[tokio::test]
async fn stripped_denial_is_bogus() {
    for denial in [NSEC, NSEC3] {
        let lab = lab(denial).await;
        lab.update("example.test", |z| z.omit_denial = true);
        let r = lab.resolver();
        assert_bogus(&a(&r, "nope.example.test").await, ede::NSEC_MISSING);
        assert_bogus(
            &query(&r, "www.example.test", RecordType::AAAA).await,
            ede::NSEC_MISSING,
        );
        // A wildcard expansion without its no-closer-match proof.
        assert_bogus(&a(&r, "foo.wild.example.test").await, ede::NSEC_MISSING);
    }
}

#[tokio::test]
async fn forged_or_expired_denial_is_bogus() {
    for denial in [NSEC, NSEC3] {
        let lab = lab(denial).await;
        let covered = match denial {
            Denial::Nsec => RecordType::NSEC,
            Denial::Nsec3 { .. } => RecordType::NSEC3,
        };
        lab.update("example.test", |z| z.corrupt_types = vec![covered]);
        let r = lab.resolver();
        assert_bogus(&a(&r, "nope.example.test").await, ede::DNSSEC_BOGUS);
        // Positive answers in the zone are unaffected.
        assert_rcode_ad(&a(&r, "www.example.test").await, Rcode::NoError, true);
    }

    let lab = lab(NSEC).await;
    lab.update("example.test", |z| {
        z.inception = -7200;
        z.expiration = -3600;
    });
    assert_bogus(
        &a(&lab.resolver(), "nope.example.test").await,
        ede::SIGNATURE_EXPIRED,
    );
}

#[tokio::test]
async fn nsec3_iterations_are_checked_after_the_signature() {
    let high = Denial::Nsec3 {
        iterations: NSEC3_INSECURE_ITERATIONS + 50,
        opt_out: false,
    };
    // Genuine: Insecure (RFC 9276 §3.2), the answer passes without AD and
    // with EDE 27 saying why — fresh and from the cache.
    let lab = lab(high).await;
    let r = lab.resolver();
    for _ in 0..2 {
        let m = a(&r, "nope.example.test").await;
        assert_rcode_ad(&m, Rcode::NxDomain, false);
        assert_eq!(ede_codes(&m), vec![ede::UNSUPPORTED_NSEC3_ITERATIONS]);
    }

    // Forged high-iteration NSEC3: the signature fails first — Bogus, not
    // a downgrade to Insecure.
    let lab = self::lab(high).await;
    lab.update("example.test", |z| {
        z.corrupt_types = vec![RecordType::NSEC3]
    });
    assert_bogus(
        &a(&lab.resolver(), "nope.example.test").await,
        ede::DNSSEC_BOGUS,
    );

    // Far above the limit: SERVFAIL.
    let lab = self::lab(Denial::Nsec3 {
        iterations: NSEC3_SERVFAIL_ITERATIONS + 1,
        opt_out: false,
    })
    .await;
    assert_bogus(
        &a(&lab.resolver(), "nope.example.test").await,
        ede::UNSUPPORTED_NSEC3_ITERATIONS,
    );
}

// ------------------------------------------------------------ wildcards

#[tokio::test]
async fn wildcard_answers_are_secure_with_proof() {
    for denial in [NSEC, NSEC3] {
        let lab = lab(denial).await;
        let r = lab.resolver();
        for name in ["foo.wild.example.test", "a.b.wild.example.test"] {
            let m = a(&r, name).await;
            assert_rcode_ad(&m, Rcode::NoError, true);
            assert_eq!(
                addresses(&m, name),
                vec![std::net::Ipv4Addr::new(198, 51, 100, 9)]
            );
        }
        // Wildcard NODATA.
        let m = query(&r, "foo.wild.example.test", RecordType::AAAA).await;
        assert_rcode_ad(&m, Rcode::NoError, true);
        assert!(m.answers.is_empty(), "{denial:?}");
    }
}

#[tokio::test]
async fn wildcard_replayed_for_an_existing_name_is_bogus() {
    // www.example.test has its own data; an attacker answers it with the
    // wildcard's signed data (relabelled). No proof can show that
    // www.example.test doesn't exist.
    let mut b = LabBuilder::new();
    b.zone("test");
    b.zone("example.test")
        .a("www.example.test", 1)
        .a("*.example.test", 66)
        .replay_wildcard = Some(n("www.example.test"));
    let lab = b.build().await;
    assert_bogus(
        &a(&lab.resolver(), "www.example.test").await,
        ede::DNSSEC_BOGUS,
    );

    let mut b = LabBuilder::new();
    b.zone("test");
    let z = b
        .zone("example.test")
        .a("www.example.test", 1)
        .a("*.example.test", 66);
    z.replay_wildcard = Some(n("www.example.test"));
    z.denial = NSEC3;
    let lab = b.build().await;
    // No NSEC3 covers an existing name: nothing to prove with.
    assert_bogus(
        &a(&lab.resolver(), "www.example.test").await,
        ede::NSEC_MISSING,
    );
}

// --------------------------------------------------------- CNAME / DNAME

#[tokio::test]
async fn cname_chains_validate_every_link() {
    for denial in [NSEC, NSEC3] {
        let lab = lab(denial).await;
        let r = lab.resolver();

        // In-zone and cross-zone chains: Secure end to end.
        let m = a(&r, "alias.example.test").await;
        assert_rcode_ad(&m, Rcode::NoError, true);
        assert_eq!(addresses(&m, "www.example.test").len(), 1);
        let m = a(&r, "far.example.test").await;
        assert_rcode_ad(&m, Rcode::NoError, true);
        assert_eq!(addresses(&m, "host.other.test").len(), 1);

        // A chain ending in a proven NXDOMAIN in another zone (RFC 6604:
        // the rcode is the chain end's).
        let m = a(&r, "dead.example.test").await;
        assert_rcode_ad(&m, Rcode::NxDomain, true);
        assert!(m.answers.iter().any(|x| x.rtype == RecordType::CNAME));

        // A chain into an unsigned zone: the data, without AD.
        let m = a(&r, "plain.example.test").await;
        assert_rcode_ad(&m, Rcode::NoError, false);
        assert_eq!(addresses(&m, "host.unsigned.test").len(), 1);

        // The CNAME itself, asked for.
        let m = query(&r, "far.example.test", RecordType::CNAME).await;
        assert_rcode_ad(&m, Rcode::NoError, true);
    }
}

#[tokio::test]
async fn forged_link_in_another_zone_makes_the_chain_bogus() {
    let lab = lab(NSEC).await;
    lab.update("other.test", |z| z.corrupt_sigs = true);
    let r = lab.resolver();
    assert_bogus(&a(&r, "far.example.test").await, ede::DNSSEC_BOGUS);
    // The first link alone is fine.
    let m = query(&r, "far.example.test", RecordType::CNAME).await;
    assert_rcode_ad(&m, Rcode::NoError, true);
}

#[tokio::test]
async fn dname_redirects_validate() {
    for denial in [NSEC, NSEC3] {
        let lab = lab(denial).await;
        let r = lab.resolver();
        let m = a(&r, "www.old.example.test").await;
        assert_rcode_ad(&m, Rcode::NoError, true);
        assert!(m.answers.iter().any(|x| x.rtype == RecordType::DNAME));
        assert!(
            m.answers
                .iter()
                .any(|x| x.rtype == RecordType::CNAME && x.name == n("www.old.example.test"))
        );
        assert_eq!(addresses(&m, "www.other.test").len(), 1);
        // Cached: the DNAME chain is kept whole.
        let m = a(&r, "www.old.example.test").await;
        assert_rcode_ad(&m, Rcode::NoError, true);
        assert_eq!(addresses(&m, "www.other.test").len(), 1);
        // A redirect to a missing name.
        let m = a(&r, "nope.old.example.test").await;
        assert_rcode_ad(&m, Rcode::NxDomain, true);
    }
}

/// A forged synthesized CNAME under a validated DNAME is rebuilt from the
/// DNAME (as Unbound does, differential test finding 2): the client gets
/// the real target, Secure — never the forged one.
#[tokio::test]
async fn forged_dname_synthesis_is_rebuilt() {
    let lab = lab(NSEC).await;
    lab.update("example.test", |z| z.forge_dname_cname = true);
    let m = a(&lab.resolver(), "www.old.example.test").await;
    assert_rcode_ad(&m, Rcode::NoError, true);
    let cnames: Vec<_> = m
        .answers
        .iter()
        .filter_map(|x| match &x.rdata {
            RData::CNAME(t) => Some(t.clone()),
            _ => None,
        })
        .collect();
    assert_eq!(cnames, vec![n("www.other.test")]);
    assert_eq!(addresses(&m, "www.other.test").len(), 1);
    assert!(!m.answers.iter().any(|x| x.name == n("forged.invalid")));
}

// ------------------------------------------- tampered complete responses

/// A validated upstream response for `(name, A)`, as the resolver got it
/// (RRSIGs included), from a fresh resolver.
async fn upstream_response(lab: &Lab, name: &str) -> (Resolver, Message) {
    let r = lab.resolver();
    let ctx = QueryCtx::new(ClientFlags::default());
    let resolved = r
        .resolve_validated(&ctx, &n(name), RecordType::A, RecordClass::IN)
        .await
        .unwrap();
    assert_eq!(resolved.status, ValidationStatus::Secure);
    (r, resolved.message)
}

async fn revalidate(r: &Resolver, name: &str, m: &mut Message) -> Verdict {
    let ctx = QueryCtx::new(ClientFlags::default());
    r.validate_answer(&ctx, &n(name), RecordType::A, RecordClass::IN, m)
        .await
        .unwrap()
}

#[tokio::test]
async fn synthesized_cname_is_rebuilt_from_the_dname() {
    let lab = lab(NSEC).await;
    let (r, mut m) = upstream_response(&lab, "www.old.example.test").await;
    // Everything signed stays intact; only the unsigned synthesized CNAME
    // is pointed elsewhere.
    for rr in &mut m.answers {
        if rr.rtype == RecordType::CNAME {
            rr.rdata = RData::CNAME(n("host.other.test"));
        }
    }
    let v = revalidate(&r, "www.old.example.test", &mut m).await;
    // Rebuilt from the validated DNAME, not trusted and not fatal.
    assert_eq!(v.status, ValidationStatus::Secure);
    let cname = m
        .answers
        .iter()
        .find(|x| x.rtype == RecordType::CNAME)
        .expect("synthesized CNAME");
    assert_eq!(cname.rdata, RData::CNAME(n("www.other.test")));
    assert_eq!(
        m.answers
            .iter()
            .filter(|x| x.rtype == RecordType::CNAME)
            .count(),
        1
    );

    // And a missing synthesized CNAME is supplied.
    let (r, mut m) = upstream_response(&lab, "www.old.example.test").await;
    m.answers.retain(|x| x.rtype != RecordType::CNAME);
    let v = revalidate(&r, "www.old.example.test", &mut m).await;
    assert_eq!(v.status, ValidationStatus::Secure);
    assert!(
        m.answers
            .iter()
            .any(|x| x.rdata == RData::CNAME(n("www.other.test")))
    );
}

#[tokio::test]
async fn nxdomain_rcode_on_signed_data_is_bogus() {
    let lab = lab(NSEC).await;
    let (r, mut m) = upstream_response(&lab, "www.example.test").await;
    m.header.rcode = Rcode::NxDomain;
    let v = revalidate(&r, "www.example.test", &mut m).await;
    assert_eq!(v.status, ValidationStatus::Bogus);
}

#[tokio::test]
async fn secure_answers_carry_only_validated_records() {
    let lab = lab(NSEC).await;
    let (r, mut m) = upstream_response(&lab, "alias.example.test").await;
    let signed = m.answers.len();
    // Unsigned extras an attacker (or a sloppy server) slipped in: at an
    // ancestor of the name, and off the chain entirely.
    for owner in ["example.test", "evil.example.test"] {
        m.answers.push(ResourceRecord {
            name: n(owner),
            rtype: RecordType::A,
            rclass: RecordClass::IN,
            ttl: 300,
            rdata: RData::A(std::net::Ipv4Addr::new(203, 0, 113, 66)),
        });
    }
    let v = revalidate(&r, "alias.example.test", &mut m).await;
    assert_eq!(v.status, ValidationStatus::Secure);
    assert_eq!(m.answers.len(), signed, "{:?}", m.answers);
    assert!(addresses(&m, "example.test").is_empty());
}

/// Regression (review C6): a validation cut short by one query's budget
/// says nothing about the data. It used to be cached as a Bogus SERVFAIL
/// for every client; now only that query fails.
#[tokio::test]
async fn incomplete_validation_is_not_cached_as_bogus() {
    let lab = lab(NSEC).await;
    let r = lab.resolver();
    // Enough upstream queries to fetch the answer (root, test,
    // example.test) but not the DS / DNSKEY chain behind it.
    let tight = QueryCtx::with_limits(
        ClientFlags::with_do(),
        std::time::Duration::from_secs(10),
        3,
    );
    let res = r
        .resolve_validated(
            &tight,
            &n("www.example.test"),
            RecordType::A,
            RecordClass::IN,
        )
        .await;
    let err = res.err().expect("validation can't complete on this budget");
    assert!(
        err.downcast_ref::<super::answer::ValidationIncomplete>()
            .is_some(),
        "{err:#}"
    );
    let key =
        crate::cache::entry::CacheKey::new(n("www.example.test"), RecordType::A, RecordClass::IN);
    assert!(r.inner.cache.lookup(&key).is_none(), "nothing cached");
    // The next client validates normally.
    let m = a(&r, "www.example.test").await;
    assert_rcode_ad(&m, Rcode::NoError, true);
}

/// Regression (review C7): with an island trust anchor at example.test
/// (no anchor above it), a forged answer whose RRSIG names `test.` as
/// signer used to be judged by `test.`'s trust — no anchor, so Insecure —
/// and served. The signer must sit at or below the owner's anchor.
#[tokio::test]
async fn signer_above_the_island_anchor_is_bogus() {
    use crate::dnssec::lab::rrsig_to_record;
    use crate::dnssec::records::Rrsig;
    use crate::dnssec::trust_anchor::{TrustAnchor, TrustAnchors};

    let mut b = LabBuilder::new();
    b.zone("test");
    let z = b.zone("example.test").a("www.example.test", 1);
    let ksk = z.ksks().next().unwrap().clone();
    let lab = b.build().await;
    let mut settings = lab.settings();
    settings.anchors = TrustAnchors::new(vec![TrustAnchor {
        owner: n("example.test"),
        ds: ksk.ds(
            &n("example.test"),
            crate::dnssec::algorithms::DigestType::Sha256,
        ),
    }]);
    let resolver = |fwd: std::net::SocketAddr| {
        Resolver::new(
            CacheStore::new(1000, 0, 86_400, 300),
            vec![fwd],
            10,
            crate::dnssec::DnssecValidator::with_settings(settings.clone()),
            false,
            30,
        )
    };

    // Genuine: Secure through the island anchor.
    let honest = lab.forwarder(|_| {}).await;
    let m = a(&resolver(honest.addr), "www.example.test").await;
    assert_rcode_ad(&m, Rcode::NoError, true);

    // Forged data, RRSIG re-labelled as signed by `test.`.
    let forged = lab
        .forwarder(|m| {
            if m.questions[0].name != n("www.example.test") {
                return;
            }
            for rr in &mut m.answers {
                match &mut rr.rdata {
                    RData::A(ip) => *ip = std::net::Ipv4Addr::new(203, 0, 113, 66),
                    RData::Raw { data, .. } if rr.rtype == RecordType::RRSIG => {
                        let mut sig = Rrsig::parse(data).unwrap();
                        sig.signer = n("test");
                        *rr = rrsig_to_record(&rr.name, rr.ttl, &sig);
                    }
                    _ => {}
                }
            }
        })
        .await;
    let m = a(&resolver(forged.addr), "www.example.test").await;
    assert_eq!(m.header.rcode, Rcode::ServFail, "{m:?}");
    assert!(m.answers.is_empty());
}

/// Regression (review C13): a wildcard CNAME in a signed zone pointing
/// into an insecure child; the end of the chain is an unsigned NODATA
/// from the child. The earlier hop's NSEC (signed by the parent) used to
/// be taken as the denial's signer, making a correct answer Bogus.
#[tokio::test]
async fn wildcard_cname_into_insecure_child_ends_insecure() {
    let mut b = LabBuilder::new();
    b.zone("test");
    b.zone("example.test")
        .a("www.example.test", 1)
        .cname("*.wild.example.test", "x.cdn.example.test");
    b.unsigned_zone("cdn.example.test")
        .a("x.cdn.example.test", 7);
    let lab = b.build().await;
    let r = lab.resolver();
    // Positive: the A at the insecure end.
    let m = a(&r, "foo.wild.example.test").await;
    assert_rcode_ad(&m, Rcode::NoError, false);
    assert!(m.answers.iter().any(|x| x.rtype == RecordType::A));
    // Negative at the insecure end: NODATA, not SERVFAIL.
    let m = query(&r, "foo.wild.example.test", RecordType::AAAA).await;
    assert_rcode_ad(&m, Rcode::NoError, false);
}

/// Regression (review C14): asking for the CNAME itself must not chase
/// it — the dangling target's NXDOMAIN used to come back as the answer.
#[tokio::test]
async fn cname_query_is_not_chased() {
    for validator in [true, false] {
        let lab = lab(NSEC).await;
        let r = lab.resolver_with(crate::dnssec::DnssecValidator::with_settings(
            crate::dnssec::validator::ValidatorSettings {
                enabled: validator,
                ..lab.settings()
            },
        ));
        let m = query(&r, "dead.example.test", RecordType::CNAME).await;
        assert_rcode_ad(&m, Rcode::NoError, validator);
        assert!(m.answers.iter().any(|x| x.rtype == RecordType::CNAME));
        assert!(!m.answers.iter().any(|x| x.name == n("nothing.other.test")));
    }
}

/// Regression (PR #110 review R4): a CNAME query for a name below a signed
/// DNAME is answered with the DNAME and its synthesized CNAME, Secure —
/// the unsigned synthesized CNAME is not judged as signed answer data.
#[tokio::test]
async fn cname_query_below_a_dname_is_secure() {
    for denial in [NSEC, NSEC3] {
        let lab = lab(denial).await;
        let m = query(&lab.resolver(), "www.old.example.test", RecordType::CNAME).await;
        assert_rcode_ad(&m, Rcode::NoError, true);
        assert!(m.answers.iter().any(|x| x.rtype == RecordType::DNAME));
        assert!(m
            .answers
            .iter()
            .any(|x| x.name == n("www.old.example.test") && x.rdata == RData::CNAME(n("www.other.test"))));
    }
}
