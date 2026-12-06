//! Live DNSSEC differential tests: resolve real signed / unsigned / broken
//! names on the internet with the rDNS validator (iterating from the real
//! root hints, built-in IANA root anchors) and record the verdict, so it
//! can be compared with independent validators (BIND `delv`, Unbound).
//!
//! Every test is `#[ignore]`: `cargo test` stays offline. Run with
//!
//! ```text
//! cargo test live_ -- --ignored --nocapture --test-threads=4
//! ```
//!
//! `live_differential_report` prints one tab-separated `LIVE` row per
//! (name, type) — name, type, verdict, rcode, AD, EDE, answer count, cold
//! latency, note — and, with `RDNS_LIVE_OUT=<file>`, writes the rows there.
//! `RDNS_LIVE_LIST=<file>` replaces the built-in list (one `name type` per
//! line, `#` comments); `RDNS_LIVE_ALLOW_SHA1=0` treats algorithms 5 and
//! 7 as unsupported instead of validating them (the default). The other `live_*`
//! tests pin the verdicts of zones whose state is stable and assert them.

use crate::cache::CacheStore;
use crate::dnssec::validator::ValidatorSettings;
use crate::dnssec::{DnssecValidator, ValidationStatus};
use crate::protocol::edns;
use crate::protocol::message::Message;
use crate::protocol::name::DnsName;
use crate::protocol::rcode::Rcode;
use crate::protocol::record::{RecordClass, RecordType};
use crate::resolver::Resolver;
use crate::resolver::context::{ClientFlags, QueryCtx};
use std::sync::Arc;
use std::time::{Duration, Instant};

/// The built-in list: (name, type). Grouped by what each entry exercises;
/// the comments say what the zone is (as checked against Unbound / delv).
const CASES: &[(&str, &str)] = &[
    // --- Secure, various algorithms / denial types
    ("isc.org", "A"),                    // alg 13, NSEC
    ("isc.org", "AAAA"),                 // alg 13
    ("ietf.org", "A"),                   // alg 13, Cloudflare (compact denial)
    ("cloudflare.com", "A"),             // alg 13, Cloudflare
    ("nlnetlabs.nl", "A"),               // alg 8, NSEC
    ("internetsociety.org", "A"),        // alg 13
    ("verisign.com", "A"),               // alg 8, NSEC3 (salted)
    ("iis.se", "A"),                     // .se: alg 8 TLD, alg 13 zone
    ("sidn.nl", "A"),                    // .nl NSEC3 TLD, alg 13 zone
    ("nic.cz", "A"),                     // .cz salted NSEC3 TLD, alg 13
    ("ed25519.nl", "A"),                 // alg 15 (Ed25519)
    ("berkeley.edu", "A"),               // alg 10 (RSA/SHA-512)
    ("debian.org", "A"),                 // mixed alg 8 + 13 DNSKEY set
    ("afrinic.net", "A"),                // NSEC3, 100 iterations
    ("nasa.gov", "A"),                   // NSEC3, 10 iterations + salt
    ("dnssec-tools.org", "A"),           // alg 13
    ("sigok.verteiltesysteme.net", "A"), // alg 8 test zone, good
    ("extended-dns-errors.com", "A"),    // test-suite parent, alg 13
    // --- Infrastructure records
    (".", "DNSKEY"),
    (".", "SOA"),
    ("org", "DS"),
    ("org", "DNSKEY"),
    ("isc.org", "DS"),
    ("isc.org", "DNSKEY"),
    ("com", "DNSKEY"),
    ("google.com", "DS"), // NODATA via .com NSEC3 opt-out: Insecure (RFC 5155 §9.2)
    // --- Unsigned
    ("google.com", "A"),
    ("amazon.com", "A"),
    ("microsoft.com", "A"),
    ("facebook.com", "AAAA"),
    ("unsigned.extended-dns-errors.com", "A"),
    // --- Negative answers in signed zones
    ("zz-nx-41793.isc.org", "A"),          // NSEC NXDOMAIN
    ("isc.org", "SRV"),                    // NSEC NODATA
    ("isc.org", "CAA"),                    // NSEC NODATA (or data)
    ("zz-nx-41793.nlnetlabs.nl", "A"),     // NSEC NXDOMAIN, alg 8
    ("zz-nx-41793.verisign.com", "A"),     // NSEC3 NXDOMAIN
    ("zz-nx-41793.nic.cz", "A"),           // NSEC3 NXDOMAIN, alg 13
    ("zz-nx-41793.nasa.gov", "A"),         // NSEC3 NXDOMAIN, 10 iterations
    ("zz-nx-41793.afrinic.net", "A"),      // NSEC3 NXDOMAIN, 100 iterations
    ("zz-nx-41793.ed25519.nl", "A"),       // NSEC NXDOMAIN, alg 15
    ("zz-nx-41793-unsigned-tld.com", "A"), // NSEC3 opt-out NXDOMAIN at .com
    ("zz-nx-41793.lv", "A"),               // TLD NSEC3, 10 iterations + salt
    ("zz-nx-41793-no-such-tld", "A"),      // root NSEC NXDOMAIN
    ("zz-nx-41793.cloudflare.com", "A"),   // Cloudflare black lies (NODATA)
    ("cloudflare.com", "SRV"),             // Cloudflare NODATA
    ("verisign.com", "SRV"),               // NSEC3 NODATA
    ("nic.cz", "SRV"),                     // NSEC3 NODATA
    // --- CNAME chains
    ("www.sidn.nl", "A"),   // in-zone CNAME
    ("www.iana.org", "A"),  // signed -> signed (cloudflare.net)
    ("www.icann.org", "A"), // signed -> signed
    ("www.nasa.gov", "A"),  // signed -> other zone
    ("www.ripe.net", "A"),  // signed -> unsigned (Akamai)
    ("www.ietf.org", "A"),
    ("www.cloudflare.com", "A"),
    ("zzwild-q7.herokuapp.com", "A"), // online-signed synthesized CNAME (Route 53)
    // --- Policy and rarer algorithms: SHA-1, Ed448, DSA, unknown, high iterations
    ("pir.org", "A"),                       // alg 5 (RSA/SHA-1)
    ("defense.gov", "A"),                   // alg 7
    ("cmu.edu", "A"),                       // alg 7
    ("ed448.nl", "A"),                      // alg 16 (Ed448)
    ("ed448.extended-dns-errors.com", "A"), // alg 16
    ("dsa.extended-dns-errors.com", "A"),   // alg 3 (DSA)
    ("ds-reserved-key-algo.extended-dns-errors.com", "A"),
    ("ds-unassigned-key-algo.extended-dns-errors.com", "A"),
    ("ds-unassigned-digest-algo.extended-dns-errors.com", "A"),
    ("nsec3-iter-200.extended-dns-errors.com", "A"), // positive, 200 iterations
    ("zz-nx-1.nsec3-iter-200.extended-dns-errors.com", "A"), // NXDOMAIN, 200 iterations
    ("zz-nx-1.nsec3-iter-150.extended-dns-errors.com", "A"), // at the 150 limit
    ("zz-nx-1.nsec3-iter-1.extended-dns-errors.com", "A"), // 1 iteration
    ("ds-bad-key-algo.extended-dns-errors.com", "A"), // DS alg 7 for an alg 8 key
    // --- Deliberately broken
    ("dnssec-failed.org", "A"),
    ("www.dnssec-failed.org", "A"),
    ("sigfail.verteiltesysteme.net", "A"),
    ("rhybar.cz", "A"),
    ("www.rhybar.cz", "A"),
    ("dnssec.fail", "A"),
    ("expired.dnssec.fail", "A"),
    ("rrsig-exp-a.extended-dns-errors.com", "A"),
    ("rrsig-exp-all.extended-dns-errors.com", "A"),
    ("rrsig-exp-before-a.extended-dns-errors.com", "A"),
    ("rrsig-exp-before-all.extended-dns-errors.com", "A"),
    ("rrsig-not-yet-a.extended-dns-errors.com", "A"),
    ("rrsig-not-yet-all.extended-dns-errors.com", "A"),
    ("no-zsk.extended-dns-errors.com", "A"),
    ("no-ksk.extended-dns-errors.com", "A"),
    ("no-dnskey-256.extended-dns-errors.com", "A"),
    ("no-dnskey-256-257.extended-dns-errors.com", "A"),
    ("no-dnskey-257.extended-dns-errors.com", "A"),
    ("unassigned-zsk-algo.extended-dns-errors.com", "A"),
    ("reserved-zsk-algo.extended-dns-errors.com", "A"),
    ("no-nsec3param-nsec3.extended-dns-errors.com", "A"),
    ("zz-nx-1.bad-nsec3-hash.extended-dns-errors.com", "A"),
    ("zz-nx-1.bad-nsec3-next.extended-dns-errors.com", "A"),
    ("zz-nx-1.bad-nsec3-rrsig.extended-dns-errors.com", "A"),
    ("zz-nx-1.bad-nsec3param-salt.extended-dns-errors.com", "A"),
    ("bad-zsk.extended-dns-errors.com", "A"),
    ("bad-zsk-algo.extended-dns-errors.com", "A"),
    ("ds-bad-tag.extended-dns-errors.com", "A"),
];

/// Record types the list may name.
const TYPES: &[RecordType] = &[
    RecordType::A,
    RecordType::AAAA,
    RecordType::MX,
    RecordType::TXT,
    RecordType::NS,
    RecordType::SOA,
    RecordType::DS,
    RecordType::DNSKEY,
    RecordType::CNAME,
    RecordType::SRV,
    RecordType::CAA,
    RecordType::HTTPS,
    RecordType::NSEC3PARAM,
    RecordType::PTR,
];

fn rtype(s: &str) -> RecordType {
    TYPES
        .iter()
        .copied()
        .find(|t| t.to_string().eq_ignore_ascii_case(s))
        .unwrap_or_else(|| panic!("unknown record type {s:?}"))
}

/// A fresh, cold resolver: iterates from the real root hints with the
/// built-in IANA root anchors and default limits, SHA-1 algorithms 5 and
/// 7 validated (the default). `RDNS_LIVE_ALLOW_SHA1=0` turns
/// `dnssec_allow_sha1` off.
fn live_resolver() -> Resolver {
    let settings = ValidatorSettings {
        allow_sha1: std::env::var("RDNS_LIVE_ALLOW_SHA1").map_or(true, |v| v != "0"),
        ..ValidatorSettings::enabled()
    };
    Resolver::new(
        CacheStore::new(10_000, 0, 86_400, 300),
        vec![],
        30,
        DnssecValidator::with_settings(settings),
        true,
        30,
    )
}

/// What rDNS said about one (name, type).
#[derive(Debug, Clone)]
struct Outcome {
    name: String,
    rtype: String,
    /// Secure / Insecure / Bogus / Indeterminate, or `Error` when the
    /// resolution failed outside validation.
    verdict: String,
    rcode: Rcode,
    ad: bool,
    ede: Option<u16>,
    answers: usize,
    /// Cold latency of the client-facing `resolve`.
    elapsed: Duration,
    note: String,
}

impl Outcome {
    fn row(&self) -> String {
        format!(
            "LIVE\t{}\t{}\t{}\t{:?}\t{}\t{}\t{}\t{}\t{}",
            self.name,
            self.rtype,
            self.verdict,
            self.rcode,
            if self.ad { "AD" } else { "-" },
            self.ede.map_or("-".to_string(), |c| c.to_string()),
            self.answers,
            self.elapsed.as_millis(),
            self.note
        )
    }
}

fn ede_of(m: &Message) -> Option<u16> {
    m.edns
        .iter()
        .flat_map(|o| &o.options)
        .find(|o| o.code == edns::opt_code::EXTENDED_ERROR && o.data.len() >= 2)
        .map(|o| u16::from_be_bytes([o.data[0], o.data[1]]))
}

/// Resolve one (name, type) on a fresh resolver: the client view (rcode,
/// AD, EDE, timed) from `resolve` with DO set, then the validation status
/// from `resolve_validated` (a cache hit unless the first lookup failed).
async fn run_one(name: &str, ty: &str) -> Outcome {
    let qname = DnsName::from_str(name).expect("valid name");
    let rt = rtype(ty);
    let resolver = live_resolver();

    let start = Instant::now();
    let msg = resolver
        .resolve(&qname, rt, RecordClass::IN, ClientFlags::with_do())
        .await;
    let elapsed = start.elapsed();

    let ctx = QueryCtx::new(ClientFlags::with_do());
    let (verdict, note) = match resolver
        .resolve_validated(&ctx, &qname, rt, RecordClass::IN)
        .await
    {
        Ok(r) => (format!("{:?}", r.status), String::new()),
        Err(e) => {
            let s = format!("{e:#}");
            let verdict = if ede_of(&msg) == Some(edns::ede::DNSSEC_INDETERMINATE) {
                "Indeterminate"
            } else {
                "Error"
            };
            (verdict.to_string(), s.replace(['\t', '\n'], " "))
        }
    };
    Outcome {
        name: name.to_string(),
        rtype: ty.to_string(),
        verdict,
        rcode: msg.header.rcode,
        ad: msg.header.ad,
        ede: ede_of(&msg),
        answers: msg.answers.len(),
        elapsed,
        note,
    }
}

/// The list to run: `RDNS_LIVE_LIST` or the built-in one.
fn case_list() -> Vec<(String, String)> {
    if let Ok(path) = std::env::var("RDNS_LIVE_LIST") {
        let text = std::fs::read_to_string(&path).expect("RDNS_LIVE_LIST readable");
        return text
            .lines()
            .map(|l| l.split('#').next().unwrap_or("").trim())
            .filter(|l| !l.is_empty())
            .map(|l| {
                let mut it = l.split_whitespace();
                let n = it.next().unwrap_or_default().to_string();
                let t = it.next().unwrap_or("A").to_string();
                (n, t)
            })
            .collect();
    }
    CASES
        .iter()
        .map(|(n, t)| (n.to_string(), t.to_string()))
        .collect()
}

/// Resolve every listed (name, type), a few at a time, each on its own
/// cold resolver; print and optionally save one row per entry.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "live: needs internet access"]
async fn live_differential_report() {
    if std::env::var("RDNS_LIVE_LOG").is_ok() {
        // e.g. RDNS_LIVE_LOG=1 RUST_LOG=rdns=debug: why a lookup is slow.
        let _ = tracing_subscriber::fmt()
            .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
            .with_test_writer()
            .try_init();
    }
    let cases = case_list();
    let parallel = std::env::var("RDNS_LIVE_PARALLEL")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(6);
    let limit = Arc::new(tokio::sync::Semaphore::new(parallel));
    let mut set = tokio::task::JoinSet::new();
    for (i, (name, ty)) in cases.into_iter().enumerate() {
        let limit = limit.clone();
        set.spawn(async move {
            let _permit = limit.acquire_owned().await.expect("semaphore open");
            (i, run_one(&name, &ty).await)
        });
    }
    let mut rows: Vec<(usize, Outcome)> = Vec::new();
    while let Some(r) = set.join_next().await {
        rows.push(r.expect("task completed"));
    }
    rows.sort_by_key(|(i, _)| *i);

    let text: Vec<String> = rows.iter().map(|(_, o)| o.row()).collect();
    for line in &text {
        println!("{line}");
    }
    if let Ok(path) = std::env::var("RDNS_LIVE_OUT") {
        std::fs::write(&path, text.join("\n") + "\n").expect("RDNS_LIVE_OUT writable");
    }
}

async fn assert_verdict(name: &str, ty: &str, status: ValidationStatus, rcode: Rcode) {
    let o = run_one(name, ty).await;
    assert_eq!(
        (o.verdict.as_str(), o.rcode),
        (format!("{status:?}").as_str(), rcode),
        "{}",
        o.row()
    );
    assert_eq!(o.ad, status == ValidationStatus::Secure, "{}", o.row());
}

#[tokio::test]
#[ignore = "live: needs internet access"]
async fn live_secure_signed_zones() {
    for (name, ty) in [
        ("isc.org", "A"),
        ("nlnetlabs.nl", "A"),
        ("verisign.com", "A"),
        ("ed25519.nl", "A"),
        (".", "DNSKEY"),
        ("org", "DS"),
    ] {
        assert_verdict(name, ty, ValidationStatus::Secure, Rcode::NoError).await;
    }
}

#[tokio::test]
#[ignore = "live: needs internet access"]
async fn live_secure_denial() {
    assert_verdict(
        "zz-nx-41793.isc.org",
        "A",
        ValidationStatus::Secure,
        Rcode::NxDomain,
    )
    .await;
    assert_verdict(
        "zz-nx-41793.verisign.com",
        "A",
        ValidationStatus::Secure,
        Rcode::NxDomain,
    )
    .await;
    // Opt-out proof: no AD (RFC 5155 §9.2), like Unbound.
    assert_verdict(
        "google.com",
        "DS",
        ValidationStatus::Insecure,
        Rcode::NoError,
    )
    .await;
}

#[tokio::test]
#[ignore = "live: needs internet access"]
async fn live_insecure_unsigned_zones() {
    for name in ["google.com", "amazon.com"] {
        assert_verdict(name, "A", ValidationStatus::Insecure, Rcode::NoError).await;
    }
}

#[tokio::test]
#[ignore = "live: needs internet access"]
async fn live_bogus_broken_zones() {
    for name in [
        "dnssec-failed.org",
        "sigfail.verteiltesysteme.net",
        "rrsig-exp-all.extended-dns-errors.com",
    ] {
        let o = run_one(name, "A").await;
        assert_eq!(
            (o.verdict.as_str(), o.rcode, o.ad),
            ("Bogus", Rcode::ServFail, false),
            "{}",
            o.row()
        );
        assert!(o.ede.is_some(), "Bogus without EDE: {}", o.row());
    }
}
