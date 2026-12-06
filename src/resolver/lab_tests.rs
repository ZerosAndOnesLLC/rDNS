//! Resolver lab tests: a `Resolver` iterating against mock authoritative
//! servers on 127.0.0.1, with fake glue IPs (192.0.2.x) mapped to them.
//! Child module of `recursive`, so private resolver internals are in reach.

use super::*;
use crate::protocol::rdata::RData;
use crate::protocol::record::ResourceRecord;
use crate::resolver::context::MAX_NESTING;
use crate::resolver::transport::test_server::{self, MockServer, Via};
use std::net::Ipv4Addr;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

fn name(s: &str) -> DnsName {
    DnsName::from_str(s).unwrap()
}

fn rr(owner: &str, rtype: RecordType, rdata: RData) -> ResourceRecord {
    ResourceRecord {
        name: name(owner),
        rtype,
        rclass: RecordClass::IN,
        ttl: 300,
        rdata,
    }
}

fn a(owner: &str, last: u8) -> ResourceRecord {
    rr(
        owner,
        RecordType::A,
        RData::A(Ipv4Addr::new(192, 0, 2, last)),
    )
}

fn ns(owner: &str, target: &str) -> ResourceRecord {
    rr(owner, RecordType::NS, RData::NS(name(target)))
}

/// Referral to `cut` served by `targets`, with optional glue.
fn referral(q: &Message, cut: &str, targets: &[&str], glue: Vec<ResourceRecord>) -> Message {
    let mut resp = test_server::reply_to(q);
    resp.authority = targets.iter().map(|t| ns(cut, t)).collect();
    resp.additional = glue;
    resp
}

/// Authoritative answer.
fn answer(q: &Message, answers: Vec<ResourceRecord>) -> Message {
    let mut resp = test_server::reply_to(q);
    resp.header.aa = true;
    resp.answers = answers;
    resp
}

fn qname(q: &Message) -> String {
    q.questions[0].name.to_dotted().to_lowercase()
}

/// Authoritative answer with one A record for whatever was asked.
fn answer_any(q: &Message, last: u8) -> Message {
    let owner = qname(q);
    answer(q, vec![a(&owner, last)])
}

async fn mock(f: impl Fn(&Message, &str) -> Option<Message> + Send + Sync + 'static) -> MockServer {
    test_server::start(Arc::new(move |q, _| f(q, &qname(q)))).await
}

async fn mock_delayed(
    delay: Duration,
    f: impl Fn(&Message, &str) -> Option<Message> + Send + Sync + 'static,
) -> MockServer {
    test_server::start_delayed(Arc::new(move |q, _| f(q, &qname(q))), delay).await
}

fn lab_map(entries: &[(u8, &MockServer)]) -> HashMap<IpAddr, SocketAddr> {
    entries
        .iter()
        .map(|(last, m)| (IpAddr::V4(Ipv4Addr::new(192, 0, 2, *last)), m.addr))
        .collect()
}

fn cache() -> CacheStore {
    CacheStore::new(10_000, 0, 86_400, 300)
}

fn lab(root: &MockServer, map: HashMap<IpAddr, SocketAddr>) -> Resolver {
    lab_with(root, map, DnssecValidator::new(false))
}

fn lab_with(root: &MockServer, map: HashMap<IpAddr, SocketAddr>, v: DnssecValidator) -> Resolver {
    Resolver::lab(cache(), vec![root.addr], map, v)
}

async fn resolve(r: &Resolver, n: &str) -> Message {
    r.resolve(
        &name(n),
        RecordType::A,
        RecordClass::IN,
        ClientFlags::with_do(),
    )
    .await
}

fn ede_codes(m: &Message) -> Vec<u16> {
    m.edns
        .iter()
        .flat_map(|o| &o.options)
        .filter(|o| o.code == edns::opt_code::EXTENDED_ERROR && o.data.len() >= 2)
        .map(|o| u16::from_be_bytes([o.data[0], o.data[1]]))
        .collect()
}

// ------------------------------------------------------------- referrals

#[tokio::test]
async fn follows_referral_with_glue() {
    let zone = mock(|q, n| match n {
        "www.example.test." => Some(answer(q, vec![a("www.example.test", 80)])),
        _ => None,
    })
    .await;
    let root = mock(|q, _| {
        Some(referral(
            q,
            "example.test",
            &["ns.example.test"],
            vec![a("ns.example.test", 3)],
        ))
    })
    .await;
    let r = lab(&root, lab_map(&[(3, &zone)]));

    let resp = resolve(&r, "www.example.test").await;
    assert_eq!(resp.header.rcode, Rcode::NoError);
    assert_eq!(resp.answers, vec![a("www.example.test", 80)]);
}

#[tokio::test]
async fn follows_glueless_referral_through_the_resolver() {
    // example.test is served by ns.glue.test, whose address the root
    // referral doesn't carry: it is resolved as an ordinary lookup.
    let example = mock(|q, n| n.ends_with("example.test.").then(|| answer_any(q, 80))).await;
    let glue = mock(|q, n| match n {
        "ns.glue.test." => Some(answer(q, vec![a("ns.glue.test", 3)])),
        _ => None,
    })
    .await;
    let root = mock(|q, n| {
        if n.ends_with("example.test.") {
            Some(referral(q, "example.test", &["ns.glue.test"], vec![]))
        } else if n.ends_with("glue.test.") {
            Some(referral(
                q,
                "glue.test",
                &["ns1.glue.test"],
                vec![a("ns1.glue.test", 2)],
            ))
        } else {
            None
        }
    })
    .await;
    let r = lab(&root, lab_map(&[(2, &glue), (3, &example)]));

    let resp = resolve(&r, "www.example.test").await;
    assert_eq!(resp.answers, vec![a("www.example.test", 80)]);
    assert_eq!(root.udp_count(), 2, "www.example.test + ns.glue.test");
    assert_eq!(glue.udp_count(), 1);

    // The NS address went through the normal path, so it is cached.
    let key = CacheKey::new(name("ns.glue.test"), RecordType::A, RecordClass::IN);
    assert!(r.inner.cache.lookup(&key).is_some());

    // Delegation cache: another name in example.test goes straight to the
    // zone's server — no root, no NS lookup.
    let resp = resolve(&r, "mail.example.test").await;
    assert_eq!(resp.answers, vec![a("mail.example.test", 80)]);
    assert_eq!(root.udp_count(), 2);
    assert_eq!(glue.udp_count(), 1);
    assert_eq!(example.udp_count(), 2);
}

#[tokio::test]
async fn cyclic_glueless_referral_fails_fast() {
    // a.test is served by ns.b.test, b.test by ns.a.test, no glue:
    // resolution can never finish and must not loop or hang.
    let root = mock(|q, n| {
        if n.ends_with("a.test.") {
            Some(referral(q, "a.test", &["ns.b.test"], vec![]))
        } else if n.ends_with("b.test.") {
            Some(referral(q, "b.test", &["ns.a.test"], vec![]))
        } else {
            None
        }
    })
    .await;
    let r = lab(&root, HashMap::new());

    let resp = tokio::time::timeout(Duration::from_secs(5), resolve(&r, "www.a.test"))
        .await
        .expect("cyclic glueless referral must not hang");
    assert_eq!(resp.header.rcode, Rcode::ServFail);
    // www.a.test, ns.b.test, ns.a.test — then the cycle is detected.
    assert!(
        root.udp_count() <= 3,
        "root queried {} times",
        root.udp_count()
    );
}

#[tokio::test]
async fn endless_glueless_chain_is_bounded() {
    // Every NS name lives in a fresh zone that is itself glueless:
    // n0.test -> ns.n1.test, n1.test -> ns.n2.test, ... forever.
    let root = mock(|q, n| {
        let label = n.split('.').rev().nth(2)?; // "nK" in [..].nK.test.
        let k: u32 = label.strip_prefix('n')?.parse().ok()?;
        let target = format!("ns.n{}.test", k + 1);
        Some(referral(
            q,
            &format!("n{k}.test"),
            &[target.as_str()],
            vec![],
        ))
    })
    .await;
    let r = lab(&root, HashMap::new());
    let resp = resolve(&r, "www.n0.test").await;
    assert_eq!(resp.header.rcode, Rcode::ServFail);
    assert!(
        root.udp_count() <= MAX_NESTING + 1,
        "root queried {} times",
        root.udp_count()
    );
}

#[tokio::test]
async fn non_descending_referral_is_rejected() {
    // The "test" servers refer back to "test" (lame / upward referral).
    let lame = mock(|q, _| Some(referral(q, "test", &["ns.test"], vec![a("ns.test", 4)]))).await;
    let root = mock(|q, _| Some(referral(q, "test", &["ns.test"], vec![a("ns.test", 4)]))).await;
    let r = lab(&root, lab_map(&[(4, &lame)]));

    let ctx = QueryCtx::new(ClientFlags::default());
    let err = r
        .resolve_validated(
            &ctx,
            &name("www.example.test"),
            RecordType::A,
            RecordClass::IN,
        )
        .await
        .err()
        .expect("must fail");
    assert!(err.to_string().contains("does not descend"), "{err}");
    assert_eq!(lame.udp_count(), 1);
}

#[tokio::test]
async fn truncated_referral_is_retried_over_tcp() {
    let zone = mock(|q, _| Some(answer_any(q, 80))).await;
    let root = test_server::start(Arc::new(|q, via| {
        let mut resp = referral(
            q,
            "example.test",
            &["ns.example.test"],
            vec![a("ns.example.test", 3)],
        );
        if via == Via::Udp {
            resp.authority.clear();
            resp.additional.clear();
            resp.header.tc = true;
        }
        Some(resp)
    }))
    .await;
    let r = lab(&root, lab_map(&[(3, &zone)]));

    let resp = resolve(&r, "www.example.test").await;
    assert_eq!(resp.answers.len(), 1);
    assert_eq!(root.tcp_count(), 1);
}

// ------------------------------------------------------ delegation cache

#[tokio::test]
async fn lame_cached_delegation_restarts_from_roots() {
    let alive = Arc::new(AtomicBool::new(true));
    let a_alive = alive.clone();
    let old = mock(move |q, _| a_alive.load(Ordering::SeqCst).then(|| answer_any(q, 80))).await;
    let new = mock(|q, _| Some(answer_any(q, 81))).await;
    // First referral points at the old server, later ones at the new.
    let referrals = Arc::new(AtomicUsize::new(0));
    let root = mock(move |q, _| {
        let glue = if referrals.fetch_add(1, Ordering::SeqCst) == 0 {
            3
        } else {
            4
        };
        Some(referral(
            q,
            "example.test",
            &["ns.example.test"],
            vec![a("ns.example.test", glue)],
        ))
    })
    .await;
    let r = lab(&root, lab_map(&[(3, &old), (4, &new)]));

    assert_eq!(
        resolve(&r, "www.example.test").await.answers,
        vec![a("www.example.test", 80)]
    );
    alive.store(false, Ordering::SeqCst);

    // The cached delegation's only server is now dead: forget it and go
    // back to the root, which hands out the new server.
    let resp = resolve(&r, "mail.example.test").await;
    assert_eq!(resp.answers, vec![a("mail.example.test", 81)]);
    assert_eq!(root.udp_count(), 2);
}

/// Regression (review C9): the zone moved providers; the old provider now
/// answers REFUSED (as hosted DNS does for zones it no longer serves). The
/// cached delegation must be dropped, not pin REFUSED for a day.
#[tokio::test]
async fn refusing_cached_delegation_restarts_from_roots() {
    let serving = Arc::new(AtomicBool::new(true));
    let s = serving.clone();
    let old = mock(move |q, _| {
        Some(if s.load(Ordering::SeqCst) {
            answer_any(q, 80)
        } else {
            let mut r = test_server::reply_to(q);
            r.header.rcode = Rcode::Refused;
            r
        })
    })
    .await;
    let new = mock(|q, _| Some(answer_any(q, 81))).await;
    let referrals = Arc::new(AtomicUsize::new(0));
    let root = mock(move |q, _| {
        let glue = if referrals.fetch_add(1, Ordering::SeqCst) == 0 {
            3
        } else {
            4
        };
        Some(referral(
            q,
            "example.test",
            &["ns.example.test"],
            vec![a("ns.example.test", glue)],
        ))
    })
    .await;
    let r = lab(&root, lab_map(&[(3, &old), (4, &new)]));
    assert_eq!(
        resolve(&r, "www.example.test").await.answers,
        vec![a("www.example.test", 80)]
    );
    serving.store(false, Ordering::SeqCst);
    let resp = resolve(&r, "mail.example.test").await;
    assert_eq!(resp.header.rcode, Rcode::NoError);
    assert_eq!(resp.answers, vec![a("mail.example.test", 81)]);
}

/// A refusing server is skipped in favour of the next one; if all refuse
/// (no cached delegation involved), the refusal is the answer.
#[tokio::test]
async fn refusing_server_is_skipped() {
    let refusing = mock(|q, _| {
        let mut r = test_server::reply_to(q);
        r.header.rcode = Rcode::ServFail;
        Some(r)
    })
    .await;
    let good = mock(|q, _| Some(answer_any(q, 82))).await;
    let root = mock(|q, _| {
        Some(referral(
            q,
            "example.test",
            &["ns1.example.test", "ns2.example.test"],
            vec![a("ns1.example.test", 3), a("ns2.example.test", 4)],
        ))
    })
    .await;
    let r = lab(&root, lab_map(&[(3, &refusing), (4, &good)]));
    assert_eq!(
        resolve(&r, "www.example.test").await.answers,
        vec![a("www.example.test", 82)]
    );

    let root = mock(|q, _| {
        let mut r = test_server::reply_to(q);
        r.header.rcode = Rcode::Refused;
        Some(r)
    })
    .await;
    let r = lab(&root, HashMap::new());
    assert_eq!(resolve(&r, "x.test").await.header.rcode, Rcode::Refused);
}

#[tokio::test]
async fn ds_is_asked_at_the_parent_even_with_a_cached_child_delegation() {
    let ds = rr(
        "example.test",
        RecordType::DS,
        RData::Raw {
            type_code: u16::from(RecordType::DS),
            data: vec![0x12, 0x34, 13, 2, 0xAA, 0xBB],
        },
    );
    let child_ds_queries = Arc::new(AtomicUsize::new(0));
    let seen = child_ds_queries.clone();
    let child = mock(move |q, _| {
        if q.questions[0].qtype == RecordType::DS {
            seen.fetch_add(1, Ordering::SeqCst);
        }
        Some(answer_any(q, 80))
    })
    .await;
    let parent_ds = ds.clone();
    let root = mock(move |q, n| {
        if q.questions[0].qtype == RecordType::DS && n == "example.test." {
            Some(answer(q, vec![parent_ds.clone()]))
        } else {
            Some(referral(
                q,
                "example.test",
                &["ns.example.test"],
                vec![a("ns.example.test", 3)],
            ))
        }
    })
    .await;
    let r = lab(&root, lab_map(&[(3, &child)]));

    resolve(&r, "www.example.test").await; // caches the example.test cut
    let resp = r
        .resolve(
            &name("example.test"),
            RecordType::DS,
            RecordClass::IN,
            ClientFlags::default(),
        )
        .await;
    assert_eq!(resp.answers, vec![ds]);
    assert_eq!(child_ds_queries.load(Ordering::SeqCst), 0);
}

// ----------------------------------------------- context and coalescing

#[tokio::test]
async fn concurrent_identical_lookups_share_one_fetch() {
    let root = mock_delayed(Duration::from_millis(200), |q, _| Some(answer_any(q, 7))).await;
    let r = lab(&root, HashMap::new());

    let tasks: Vec<_> = (0..20)
        .map(|_| {
            let r = r.clone();
            tokio::spawn(async move { resolve(&r, "popular.test").await })
        })
        .collect();
    for t in tasks {
        let resp = t.await.unwrap();
        assert_eq!(resp.answers, vec![a("popular.test", 7)]);
    }
    assert_eq!(root.udp_count(), 1, "one upstream query for 20 clients");
}

#[tokio::test]
async fn cross_query_wait_cycle_does_not_deadlock() {
    // Client 1 resolves ns.b.test (needs ns.a.test), client 2 resolves
    // ns.a.test (needs ns.b.test), concurrently. Each owns the fetch the
    // other wants: joining blindly would deadlock until the deadline.
    let root = mock_delayed(Duration::from_millis(100), |q, n| {
        if n.ends_with("a.test.") {
            Some(referral(q, "a.test", &["ns.b.test"], vec![]))
        } else if n.ends_with("b.test.") {
            Some(referral(q, "b.test", &["ns.a.test"], vec![]))
        } else {
            None
        }
    })
    .await;
    let r = lab(&root, HashMap::new());

    let (r1, r2) = (r.clone(), r.clone());
    let both = async move {
        let t1 = tokio::spawn(async move { resolve(&r1, "ns.b.test").await });
        let t2 = tokio::spawn(async move { resolve(&r2, "ns.a.test").await });
        (t1.await.unwrap(), t2.await.unwrap())
    };
    let (m1, m2) = tokio::time::timeout(Duration::from_secs(5), both)
        .await
        .expect("wait-for cycle must be detected, not sat out until the deadline");
    assert_eq!(m1.header.rcode, Rcode::ServFail);
    assert_eq!(m2.header.rcode, Rcode::ServFail);
}

#[tokio::test]
async fn upstream_budget_exhaustion_fails_the_query() {
    // Three referrals deep: needs 4 upstream queries.
    let m3 = mock(|q, _| Some(answer_any(q, 80))).await;
    let m2 = mock(|q, _| {
        Some(referral(
            q,
            "l3.l2.l1.test",
            &["ns.l3"],
            vec![a("ns.l3", 13)],
        ))
    })
    .await;
    let m1 = mock(|q, _| Some(referral(q, "l2.l1.test", &["ns.l2"], vec![a("ns.l2", 12)]))).await;
    let root = mock(|q, _| Some(referral(q, "l1.test", &["ns.l1"], vec![a("ns.l1", 11)]))).await;
    let map = lab_map(&[(11, &m1), (12, &m2), (13, &m3)]);
    let r = lab(&root, map);
    let qn = name("www.l3.l2.l1.test");

    let tight = QueryCtx::with_limits(ClientFlags::default(), Duration::from_secs(10), 2);
    let err = r
        .resolve_validated(&tight, &qn, RecordType::A, RecordClass::IN)
        .await
        .err()
        .expect("budget of 2 must not suffice");
    assert!(err.to_string().contains("budget"), "{err}");
    assert_eq!(m3.udp_count(), 0);

    // Normal budget succeeds (and the delegations learnt are reused).
    let resp = resolve(&r, "www.l3.l2.l1.test").await;
    assert_eq!(resp.answers, vec![a("www.l3.l2.l1.test", 80)]);
}

// ---------------------------------------------------- validation status

#[tokio::test]
async fn bogus_answer_is_servfail_with_ede_and_cached_without_data() {
    let root = mock(|q, _| Some(answer_any(q, 66))).await;
    let r = lab_with(
        &root,
        HashMap::new(),
        DnssecValidator::forced(ValidationStatus::Bogus),
    );

    let resp = resolve(&r, "forged.test").await;
    assert_eq!(resp.header.rcode, Rcode::ServFail);
    assert!(resp.answers.is_empty());
    assert!(!resp.header.ad);
    assert_eq!(ede_codes(&resp), vec![edns::ede::DNSSEC_BOGUS]);

    // Cached as SERVFAIL + EDE only: no data, no new upstream query.
    let key = CacheKey::new(name("forged.test"), RecordType::A, RecordClass::IN);
    let entry = r.inner.cache.lookup(&key).unwrap();
    assert!(entry.is_bogus() && entry.answers.is_empty());
    let resp = resolve(&r, "forged.test").await;
    assert_eq!(resp.header.rcode, Rcode::ServFail);
    assert_eq!(ede_codes(&resp), vec![edns::ede::DNSSEC_BOGUS]);
    assert_eq!(root.udp_count(), 1);

    // CD=1 bypasses the Bogus entry and gets the data (never AD).
    let resp = r
        .resolve(
            &name("forged.test"),
            RecordType::A,
            RecordClass::IN,
            ClientFlags {
                cd: true,
                ..Default::default()
            },
        )
        .await;
    assert_eq!(resp.header.rcode, Rcode::NoError);
    assert_eq!(resp.answers, vec![a("forged.test", 66)]);
    assert!(!resp.header.ad);
    assert_eq!(root.udp_count(), 2);

    // ...without turning the data into a cache entry for everyone else.
    let resp = resolve(&r, "forged.test").await;
    assert_eq!(resp.header.rcode, Rcode::ServFail);
}

#[tokio::test]
async fn bogus_is_not_rescued_by_serve_stale() {
    let up = Arc::new(AtomicBool::new(true));
    let u = up.clone();
    let root = mock(move |q, _| u.load(Ordering::SeqCst).then(|| answer_any(q, 66))).await;
    let r = lab_with(
        &root,
        HashMap::new(),
        DnssecValidator::forced(ValidationStatus::Bogus),
    );
    r.inner.cache.set_stale_window(86_400);
    let key = CacheKey::new(name("flip.test"), RecordType::A, RecordClass::IN);

    // An older good answer, expired but inside the stale window. The
    // refresh comes back Bogus: that is a verdict, not an upstream
    // failure, so the old data must not be served in its place.
    let mut good = CacheEntry::new(
        vec![a("flip.test", 1)],
        vec![],
        vec![],
        300,
        false,
        Rcode::NoError,
    );
    good.backdate(400);
    r.inner.cache.insert(key.clone(), good);
    let resp = resolve(&r, "flip.test").await;
    assert_eq!(resp.header.rcode, Rcode::ServFail);
    assert!(resp.answers.is_empty());
    assert_eq!(ede_codes(&resp), vec![edns::ede::DNSSEC_BOGUS]);

    // An expired Bogus entry with upstream down: serve-stale skips it.
    let mut bogus = CacheEntry::bogus(60, edns::ede::DNSSEC_BOGUS);
    bogus.backdate(400);
    r.inner.cache.insert(key, bogus);
    up.store(false, Ordering::SeqCst);
    let resp = resolve(&r, "flip.test").await;
    assert_eq!(resp.header.rcode, Rcode::ServFail);
    assert!(resp.answers.is_empty());
}

#[tokio::test]
async fn secure_status_sets_ad_fresh_and_cached() {
    let root = mock(|q, _| Some(answer_any(q, 1))).await;
    let r = lab_with(
        &root,
        HashMap::new(),
        DnssecValidator::forced(ValidationStatus::Secure),
    );
    assert!(resolve(&r, "signed.test").await.header.ad);
    assert!(resolve(&r, "signed.test").await.header.ad);
    assert_eq!(root.udp_count(), 1);
}

#[tokio::test]
async fn unvalidated_answers_never_get_ad() {
    let root = mock(|q, _| Some(answer_any(q, 1))).await;
    let r = lab(&root, HashMap::new());
    let resp = resolve(&r, "plain.test").await;
    assert_eq!(resp.header.rcode, Rcode::NoError);
    assert!(!resp.header.ad);
    assert!(resp.edns.is_none(), "upstream OPT must not be relayed");
}

// ------------------------------------------------------- TTL ceiling

fn rrsig(owner: &str, original_ttl: u32, expires_in: i64) -> ResourceRecord {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;
    let mut data = Vec::new();
    data.extend_from_slice(&u16::from(RecordType::A).to_be_bytes());
    data.push(13); // ECDSAP256SHA256
    data.push(2);
    data.extend_from_slice(&original_ttl.to_be_bytes());
    data.extend_from_slice(&((now + expires_in) as u32).to_be_bytes());
    data.extend_from_slice(&((now - 3600) as u32).to_be_bytes());
    data.extend_from_slice(&1234u16.to_be_bytes());
    name("test").encode(&mut data);
    data.extend_from_slice(&[7u8; 64]);
    rr(
        owner,
        RecordType::RRSIG,
        RData::Raw {
            type_code: u16::from(RecordType::RRSIG),
            data,
        },
    )
}

fn cached_ttl(r: &Resolver, answers: Vec<ResourceRecord>) -> Option<u32> {
    r.inner.cache.flush();
    let key = CacheKey::new(name("s.test"), RecordType::A, RecordClass::IN);
    let q =
        crate::resolver::transport::build_query(1, &key.name, RecordType::A, QueryFlags::default());
    let mut msg = answer(&q, answers);
    msg.header.qr = true;
    r.cache_response(&key, &msg, ValidationStatus::Secure);
    r.inner.cache.lookup(&key).map(|e| e.original_ttl)
}

#[tokio::test]
async fn cached_ttl_is_capped_at_signature_expiry() {
    let root = mock(|_, _| None).await;
    // min_ttl 600 would lift everything; the signature expiry must win.
    let r = Resolver::lab(
        CacheStore::new(1000, 600, 86_400, 300),
        vec![root.addr],
        HashMap::new(),
        DnssecValidator::new(false),
    );
    let mut rec = a("s.test", 1);
    rec.ttl = 3600;

    let ttl = cached_ttl(&r, vec![rec.clone(), rrsig("s.test", 3600, 100)]).unwrap();
    assert!(ttl <= 100, "ttl {ttl}");
    // RRSIG original TTL caps too (RFC 4035 §5.3.3).
    let ttl = cached_ttl(&r, vec![rec.clone(), rrsig("s.test", 50, 86_400)]).unwrap();
    assert!(ttl <= 50, "ttl {ttl}");
    // Expired signatures: nothing cached.
    assert!(cached_ttl(&r, vec![rec.clone(), rrsig("s.test", 3600, -10)]).is_none());
    // Unsigned data: min_ttl applies as before.
    assert_eq!(cached_ttl(&r, vec![rec]).unwrap(), 3600);
}

// ------------------------------------- server selection and retransmits

/// The resolver with production timeouts (5 s per exchange, default RTO
/// floor) instead of the lab's short ones.
fn with_production_timeouts(mut r: Resolver) -> Resolver {
    let inner = Arc::get_mut(&mut r.inner).expect("fresh resolver");
    inner.query_timeout = Duration::from_secs(5);
    inner.infra = InfraCache::new();
    r
}

/// Root referral for example.test to one NS per glue address.
async fn two_server_root(first: u8, second: u8) -> MockServer {
    mock(move |q, _| {
        Some(referral(
            q,
            "example.test",
            &["ns1.example.test", "ns2.example.test"],
            vec![a("ns1.example.test", first), a("ns2.example.test", second)],
        ))
    })
    .await
}

/// P8/P12: a dead nameserver costs one RTO-sized attempt, not the whole
/// 5 s exchange timeout, and once it has failed it goes last.
#[tokio::test]
async fn dead_server_costs_an_rto_not_the_full_timeout() {
    let dead = mock(|_, _| None).await;
    let live = mock(|q, _| Some(answer_any(q, 80))).await;
    let root = two_server_root(3, 4).await;
    let r = with_production_timeouts(lab(&root, lab_map(&[(3, &dead), (4, &live)])));

    // Unmeasured servers are probed first, so within two lookups the
    // dead one is tried (and times out) at least once.
    for n in ["a.example.test", "b.example.test"] {
        let started = std::time::Instant::now();
        let resp = resolve(&r, n).await;
        assert_eq!(resp.answers, vec![a(n, 80)]);
        assert!(
            started.elapsed() < Duration::from_secs(1),
            "{n}: {:?}",
            started.elapsed()
        );
    }
    assert!(dead.udp_count() >= 1);

    // Now known dead: asked last, so not at all while the live one answers.
    let before = dead.udp_count();
    for n in ["c.example.test", "d.example.test", "e.example.test"] {
        let started = std::time::Instant::now();
        assert_eq!(resolve(&r, n).await.answers, vec![a(n, 80)]);
        assert!(started.elapsed() < Duration::from_millis(300));
    }
    assert_eq!(dead.udp_count(), before);
}

/// P8: one lost packet to a zone's only server is retransmitted after
/// the RTO instead of failing the lookup (or waiting 5 s).
#[tokio::test]
async fn lost_packet_is_retransmitted() {
    let seen = Arc::new(AtomicUsize::new(0));
    let s = seen.clone();
    let zone =
        mock(move |q, _| (s.fetch_add(1, Ordering::SeqCst) > 0).then(|| answer_any(q, 80))).await;
    let root = mock(|q, _| {
        Some(referral(
            q,
            "example.test",
            &["ns.example.test"],
            vec![a("ns.example.test", 3)],
        ))
    })
    .await;
    let r = with_production_timeouts(lab(&root, lab_map(&[(3, &zone)])));
    let started = std::time::Instant::now();
    let resp = resolve(&r, "www.example.test").await;
    assert_eq!(resp.answers, vec![a("www.example.test", 80)]);
    assert!(
        started.elapsed() < Duration::from_millis(1500),
        "{:?}",
        started.elapsed()
    );
    assert_eq!(zone.udp_count(), 2);
}

/// P12: after learning RTTs, the fast server of a zone gets the queries.
#[tokio::test]
async fn rtt_ordering_prefers_the_fast_server() {
    let fast = mock(|q, _| Some(answer_any(q, 80))).await;
    let slow = mock_delayed(Duration::from_millis(150), |q, _| Some(answer_any(q, 80))).await;
    let root = two_server_root(3, 4).await;
    let r = lab(&root, lab_map(&[(3, &fast), (4, &slow)]));

    // Learning: unmeasured servers are probed first, so two lookups
    // measure both.
    for n in ["w1.example.test", "w2.example.test"] {
        assert_eq!(resolve(&r, n).await.answers, vec![a(n, 80)]);
    }
    assert_eq!(fast.udp_count(), 1);
    assert_eq!(slow.udp_count(), 1);

    for i in 0..10 {
        let n = format!("q{i}.example.test");
        assert_eq!(resolve(&r, &n).await.answers, vec![a(&n, 80)]);
    }
    assert_eq!(
        slow.udp_count(),
        1,
        "the slow server must not be asked again"
    );
    assert_eq!(fast.udp_count(), 11);
}

/// P11: an answer with more records than we process is a failure of
/// that server: the next one is asked.
#[tokio::test]
async fn oversized_answer_moves_on_to_the_next_server() {
    let bloated = test_server::start(Arc::new(|q, via| {
        let owner = qname(q);
        let mut resp = answer(q, vec![]);
        match via {
            Via::Udp => resp.header.tc = true,
            Via::Tcp => {
                resp.answers = (0..600).map(|i| a(&owner, (i % 250) as u8)).collect();
            }
        }
        Some(resp)
    }))
    .await;
    let good = mock(|q, _| Some(answer_any(q, 81))).await;
    let root = two_server_root(3, 4).await;
    let r = lab(&root, lab_map(&[(3, &bloated), (4, &good)]));
    // Make the bloated server the preferred one.
    r.inner
        .infra
        .record_rtt(bloated.addr, Duration::from_millis(1));
    r.inner
        .infra
        .record_rtt(good.addr, Duration::from_millis(50));

    let resp = resolve(&r, "www.example.test").await;
    assert_eq!(resp.answers, vec![a("www.example.test", 81)]);
    assert_eq!(bloated.tcp_count(), 1);
    assert_eq!(good.udp_count(), 1);
}

/// A forwarding resolver (pool to the first forwarder) with the given
/// per-exchange timeout.
fn forwarding(forwarders: Vec<SocketAddr>, timeout: Duration) -> Resolver {
    let mut r = Resolver::new(
        cache(),
        forwarders,
        10,
        DnssecValidator::new(false),
        false,
        30,
    );
    Arc::get_mut(&mut r.inner)
        .expect("fresh resolver")
        .query_timeout = timeout;
    r
}

/// P22: a dead primary forwarder is not asked again single-shot after
/// the pool gave up on it, and once known down it is skipped.
#[tokio::test]
async fn dead_primary_forwarder_is_not_asked_twice() {
    let dead = mock(|_, _| None).await;
    let good = mock(|q, _| Some(answer_any(q, 90))).await;
    // One pool attempt fits in the window: exactly one query per lookup.
    let r = forwarding(vec![dead.addr, good.addr], Duration::from_millis(300));

    for i in 1..=3 {
        let n = format!("f{i}.test");
        assert_eq!(resolve(&r, &n).await.answers, vec![a(&n, 90)]);
        assert_eq!(
            dead.udp_count(),
            i,
            "one attempt per lookup, no fallback re-ask"
        );
    }
    // Three failures in a row: down, skipped while the others answer.
    let started = std::time::Instant::now();
    assert_eq!(resolve(&r, "f4.test").await.answers, vec![a("f4.test", 90)]);
    assert!(started.elapsed() < Duration::from_millis(200));
    assert_eq!(dead.udp_count(), 3);
    assert_eq!(good.udp_count(), 4);
}

/// P22: with a single forwarder, a lost packet is retransmitted after
/// the RTO rather than failing (or costing the whole timeout).
#[tokio::test]
async fn pooled_forwarder_retransmits_a_lost_packet() {
    let seen = Arc::new(AtomicUsize::new(0));
    let s = seen.clone();
    let fwd =
        mock(move |q, _| (s.fetch_add(1, Ordering::SeqCst) > 0).then(|| answer_any(q, 91))).await;
    let r = forwarding(vec![fwd.addr], Duration::from_secs(5));
    let started = std::time::Instant::now();
    assert_eq!(
        resolve(&r, "lost.test").await.answers,
        vec![a("lost.test", 91)]
    );
    assert!(
        started.elapsed() < Duration::from_millis(1500),
        "{:?}",
        started.elapsed()
    );
    assert_eq!(fwd.udp_count(), 2);
}

/// P11: the per-response passes stay linear: a 50k-record message (which
/// can't come off the wire, but nothing past the caps should rely on
/// that) is processed in well under a second.
#[test]
fn huge_message_processing_is_linear() {
    let r = Resolver::lab(cache(), vec![], HashMap::new(), DnssecValidator::new(false));
    let q = crate::resolver::transport::build_query(
        1,
        &name("www.example.test"),
        RecordType::A,
        QueryFlags::default(),
    );
    let mut msg = test_server::reply_to(&q);
    let n = 50_000;
    msg.answers = (0..n)
        .map(|i| a(&format!("h{i}.www.example.test"), (i % 250) as u8))
        .collect();
    msg.authority = (0..n)
        .map(|i| ns("example.test", &format!("ns{i}.example.test")))
        .collect();
    msg.additional = (0..n)
        .map(|i| a(&format!("ns{i}.example.test"), (i % 250) as u8))
        .collect();

    let started = std::time::Instant::now();
    let key = CacheKey::new(name("www.example.test"), RecordType::A, RecordClass::IN);
    r.cache_response(&key, &msg, ValidationStatus::Insecure);
    let sets = crate::dnssec::verify::rrsets_with_sigs(&msg.answers);
    assert_eq!(sets.len(), n);
    let mut merged = msg.answers.clone();
    extend_unique(&mut merged, msg.answers.clone());
    assert_eq!(merged.len(), n);
    assert!(
        started.elapsed() < Duration::from_secs(2),
        "{:?}",
        started.elapsed()
    );
}

// ------------------------------------------- forwarder chains (PR #110 review)

fn soa(zone: &str) -> ResourceRecord {
    rr(
        zone,
        RecordType::SOA,
        RData::SOA(crate::protocol::rdata::SoaData {
            mname: name("ns.invalid"),
            rname: name("hostmaster.invalid"),
            serial: 1,
            refresh: 3600,
            retry: 600,
            expire: 86_400,
            minimum: 300,
        }),
    )
}

fn forwarding_resolver(fwd: &MockServer) -> Resolver {
    Resolver::new(
        cache(),
        vec![fwd.addr],
        10,
        DnssecValidator::new(false),
        false,
        30,
    )
}

async fn query_type(r: &Resolver, n: &str, rtype: RecordType) -> Message {
    r.resolve(&name(n), rtype, RecordClass::IN, ClientFlags::default())
        .await
}

/// Regression (PR #110 review R1): a recursive forwarder that already
/// chased the chain answers CNAME + NODATA (SOA in authority). That answer
/// is complete: it must not be re-asked for the chain's end. Validation off
/// (the default config).
#[tokio::test]
async fn complete_forwarder_nodata_chain_is_not_requeried() {
    let fwd = mock(|q, qn| {
        let mut resp = test_server::reply_to(q);
        resp.header.ra = true;
        if qn == "www.example.test." {
            resp.answers = vec![rr(
                "www.example.test",
                RecordType::CNAME,
                RData::CNAME(name("edge.cdn.test")),
            )];
        }
        resp.authority = vec![soa("cdn.test")];
        Some(resp)
    })
    .await;
    let r = forwarding_resolver(&fwd);
    let m = query_type(&r, "www.example.test", RecordType::AAAA).await;
    assert_eq!(m.header.rcode, Rcode::NoError);
    assert_eq!(m.answers.len(), 1, "the CNAME");
    assert_eq!(
        fwd.udp_count(),
        1,
        "one upstream query, not a second for the chain end"
    );

    // ANY is never chased either.
    let m = query_type(&r, "www.example.test", RecordType::ANY).await;
    assert_eq!(m.header.rcode, Rcode::NoError);
    assert_eq!(fwd.udp_count(), 2);
}

/// A forwarder that does NOT chase (only the first link, no SOA) still
/// gets the chain completed.
#[tokio::test]
async fn incomplete_forwarder_chain_is_completed() {
    let fwd = mock(|q, qn| {
        let mut resp = test_server::reply_to(q);
        resp.header.ra = true;
        match qn {
            "www.example.test." => {
                resp.answers = vec![rr(
                    "www.example.test",
                    RecordType::CNAME,
                    RData::CNAME(name("host.other.test")),
                )]
            }
            _ => resp.answers = vec![a(qn.trim_end_matches('.'), 7)],
        }
        Some(resp)
    })
    .await;
    let r = forwarding_resolver(&fwd);
    let m = query_type(&r, "www.example.test", RecordType::A).await;
    assert_eq!(m.header.rcode, Rcode::NoError);
    assert!(m.answers.contains(&a("host.other.test", 7)), "{m:?}");
    assert_eq!(fwd.udp_count(), 2);
}

/// Regression (PR #110 review R2): a chain hop that fails (SERVFAIL) must
/// not be cached as a positive CNAME-only NOERROR answer — the next client
/// must get a fresh attempt, which succeeds once the upstream recovers.
#[tokio::test]
async fn failed_chain_hop_is_not_cached() {
    let failing = Arc::new(AtomicBool::new(true));
    let f = failing.clone();
    let fwd = mock(move |q, qn| {
        let mut resp = test_server::reply_to(q);
        resp.header.ra = true;
        match qn {
            "www.example.test." => {
                resp.answers = vec![rr(
                    "www.example.test",
                    RecordType::CNAME,
                    RData::CNAME(name("app.provider.test")),
                )]
            }
            _ if f.load(Ordering::SeqCst) => resp.header.rcode = Rcode::ServFail,
            _ => resp.answers = vec![a(qn.trim_end_matches('.'), 9)],
        }
        Some(resp)
    })
    .await;
    let r = forwarding_resolver(&fwd);
    let m = query_type(&r, "www.example.test", RecordType::A).await;
    assert_eq!(m.header.rcode, Rcode::ServFail, "{m:?}");

    failing.store(false, Ordering::SeqCst);
    let m = query_type(&r, "www.example.test", RecordType::A).await;
    assert_eq!(m.header.rcode, Rcode::NoError, "failure was cached: {m:?}");
    assert!(m.answers.contains(&a("app.provider.test", 9)));

    // A plain upstream SERVFAIL isn't cached as an empty NOERROR either.
    let down = mock(|q, _| {
        let mut resp = test_server::reply_to(q);
        resp.header.rcode = Rcode::ServFail;
        Some(resp)
    })
    .await;
    let r = forwarding_resolver(&down);
    for _ in 0..2 {
        let m = query_type(&r, "x.example.test", RecordType::A).await;
        assert_eq!(m.header.rcode, Rcode::ServFail);
    }
}
