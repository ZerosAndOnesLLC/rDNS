//! Operations (plan Phase 6): metrics, forward zones and DNSSEC, flushing.

use super::*;
use crate::config::ForwardZoneConfig;
use crate::dnssec::lab::{Denial, Lab, LabBuilder};
use crate::dnssec::validator::ValidatorSettings;
use crate::protocol::rdata::RData;
use std::sync::atomic::{AtomicBool, Ordering};

fn n(s: &str) -> DnsName {
    DnsName::from_str(s).unwrap()
}

fn cache() -> CacheStore {
    CacheStore::new(10_000, 0, 86_400, 300)
}

async fn a(r: &Resolver, name: &str) -> Message {
    r.resolve(
        &n(name),
        RecordType::A,
        RecordClass::IN,
        ClientFlags::with_do(),
    )
    .await
}

fn metric(text: &str, line_prefix: &str) -> u64 {
    text.lines()
        .find_map(|l| l.strip_prefix(line_prefix)?.trim().parse().ok())
        .unwrap_or_else(|| panic!("no {line_prefix} in\n{text}"))
}

async fn lab(denial: Denial) -> Lab {
    let mut b = LabBuilder::new();
    b.zone("test").denial = denial;
    b.zone("example.test").a("www.example.test", 1).denial = denial;
    b.build().await
}

#[tokio::test]
async fn validation_metrics_follow_results() {
    let lab = lab(Denial::Nsec3 {
        iterations: 0,
        opt_out: false,
    })
    .await;
    let r = lab.resolver();
    assert!(a(&r, "www.example.test").await.header.ad);
    // A 120-label missing name: its closest-encloser proof needs more
    // NSEC3 hashes than one query may spend → Bogus, budget counted.
    let deep = "a.".repeat(120) + "example.test";
    let m = a(&r, &deep).await;
    assert_eq!(m.header.rcode, Rcode::ServFail);

    let text = r.metrics_text();
    assert_eq!(metric(&text, "rdns_dnssec_enabled "), 1);
    assert_eq!(
        metric(&text, "rdns_dnssec_validations_total{status=\"secure\"} "),
        1
    );
    assert_eq!(
        metric(&text, "rdns_dnssec_validations_total{status=\"bogus\"} "),
        1
    );
    assert_eq!(metric(&text, "rdns_dnssec_bogus_total{ede=\"6\"} "), 1);
    assert_eq!(metric(&text, "rdns_dnssec_validation_seconds_count "), 2);
    assert!(metric(&text, "rdns_dnssec_key_cache_entries ") >= 3);
    assert!(metric(&text, "rdns_dnssec_key_cache_hits_total ") > 0);
    assert_eq!(
        metric(
            &text,
            "rdns_resolver_budget_exhausted_total{budget=\"nsec3_hashes\"} "
        ),
        1
    );
    // Cache hits don't validate again.
    a(&r, "www.example.test").await;
    let text = r.metrics_text();
    assert_eq!(metric(&text, "rdns_dnssec_validation_seconds_count "), 2);

    let st = r.dnssec_status();
    assert!(st.enabled);
    assert_eq!(st.trust_anchors.len(), 1);
    assert!(st.trust_anchors[0].starts_with(". DS "));
}

#[tokio::test]
async fn validation_off_records_nothing() {
    let lab = lab(Denial::Nsec).await;
    let r = lab.resolver_with(crate::dnssec::DnssecValidator::new(false));
    a(&r, "www.example.test").await;
    let text = r.metrics_text();
    assert_eq!(metric(&text, "rdns_dnssec_enabled "), 0);
    assert_eq!(metric(&text, "rdns_dnssec_validation_seconds_count "), 0);
}

#[tokio::test]
async fn flush_dnssec_forgets_keys_and_bogus_answers() {
    let lab = lab(Denial::Nsec).await;
    lab.update("example.test", |z| z.corrupt_sigs = true);
    let r = lab.resolver();
    assert_eq!(
        a(&r, "www.example.test").await.header.rcode,
        Rcode::ServFail
    );
    // The zone is fixed; without a flush the Bogus entry would linger.
    lab.update("example.test", |z| z.corrupt_sigs = false);
    let (keys, bogus) = r.flush_dnssec();
    assert!(keys >= 3, "{keys}");
    assert_eq!(bogus, 1);
    assert!(a(&r, "www.example.test").await.header.ad);
}

/// A resolver forwarding everything to `honest`, and `example.test` to
/// `zone_server` as a forward zone with the given `dnssec` switch (the
/// NTA it implies is applied as `ValidatorSettings::from_config` would).
fn forwarding(lab: &Lab, honest: SocketAddr, zone_server: SocketAddr, dnssec: bool) -> Resolver {
    let mut settings = lab.settings();
    if !dnssec {
        settings.insecure_domains.push(n("example.test"));
    }
    Resolver::with_forward_zones(
        cache(),
        vec![honest],
        10,
        crate::dnssec::DnssecValidator::with_settings(settings),
        false,
        30,
        &[ForwardZoneConfig {
            name: "example.test".to_string(),
            forwarders: vec![zone_server.to_string()],
            dnssec,
        }],
    )
}

fn forge_www(m: &mut Message) {
    if m.questions[0].name == n("www.example.test") {
        for rr in &mut m.answers {
            if let RData::A(ip) = &mut rr.rdata {
                *ip = std::net::Ipv4Addr::new(203, 0, 113, 66);
            }
        }
    }
}

#[tokio::test]
async fn bogus_forward_zone_is_counted() {
    let lab = lab(Denial::Nsec).await;
    let honest = lab.forwarder(|_| {}).await;
    let forged = lab.forwarder(forge_www).await;
    let r = forwarding(&lab, honest.addr, forged.addr, true);
    assert_eq!(
        a(&r, "www.example.test").await.header.rcode,
        Rcode::ServFail
    );
    let text = r.metrics_text();
    assert_eq!(metric(&text, "rdns_dnssec_forward_zone_bogus_total "), 1);
    // Bogus outside a forward zone is not attributed to one.
    let r = Resolver::new(cache(), vec![forged.addr], 10, lab.validator(), false, 30);
    assert_eq!(
        a(&r, "www.example.test").await.header.rcode,
        Rcode::ServFail
    );
    assert_eq!(
        metric(&r.metrics_text(), "rdns_dnssec_forward_zone_bogus_total "),
        0
    );
}

#[tokio::test]
async fn forward_zone_without_dnssec_is_not_validated_or_asked_for_do() {
    let lab = lab(Denial::Nsec).await;
    let honest = lab.forwarder(|_| {}).await;
    // A private server that knows nothing of EDNS: no OPT in its answers.
    let saw_do = Arc::new(AtomicBool::new(false));
    let seen = saw_do.clone();
    let plain = lab
        .forwarder(move |m| {
            if m.edns.as_ref().is_some_and(|o| o.dnssec_ok) {
                seen.store(true, Ordering::SeqCst);
            }
            m.edns = None;
        })
        .await;

    // Validated (the default): the server can't echo DO, so it is treated
    // as stripping DNSSEC and nothing is answered.
    let r = forwarding(&lab, honest.addr, plain.addr, true);
    assert_eq!(
        a(&r, "www.example.test").await.header.rcode,
        Rcode::ServFail
    );
    assert!(saw_do.swap(false, Ordering::SeqCst));

    // dnssec = false: asked without DO, answered, never AD.
    let r = forwarding(&lab, honest.addr, plain.addr, false);
    let m = a(&r, "www.example.test").await;
    assert_eq!(m.header.rcode, Rcode::NoError);
    assert!(!m.answers.is_empty() && !m.header.ad);
    assert!(
        !saw_do.load(Ordering::SeqCst),
        "DO sent to an opted-out zone"
    );
}

#[tokio::test]
async fn forward_zones_match_whole_labels() {
    let addr: SocketAddr = "192.0.2.53:53".parse().unwrap();
    let r = Resolver::with_forward_zones(
        cache(),
        vec![],
        10,
        crate::dnssec::DnssecValidator::with_settings(ValidatorSettings::disabled()),
        false,
        30,
        &[
            ForwardZoneConfig {
                name: "corp.example".to_string(),
                forwarders: vec![addr.to_string()],
                dnssec: true,
            },
            ForwardZoneConfig {
                name: "eu.corp.example.".to_string(),
                forwarders: vec!["192.0.2.54".to_string()],
                dnssec: true,
            },
        ],
    );
    assert_eq!(r.match_forward_zone(&n("corp.example")), Some(&[addr][..]));
    assert_eq!(
        r.match_forward_zone(&n("DB.Corp.Example")),
        Some(&[addr][..])
    );
    assert_eq!(r.match_forward_zone(&n("notcorp.example")), None);
    assert_eq!(r.match_forward_zone(&n("example")), None);
    let eu: SocketAddr = "192.0.2.54:53".parse().unwrap();
    assert_eq!(
        r.match_forward_zone(&n("x.eu.corp.example")),
        Some(&[eu][..])
    );
}
