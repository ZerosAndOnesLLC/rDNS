//! Chain-of-trust tests against the signed lab (plan Phase 3).

use super::*;
use crate::dnssec::algorithms::{Algorithm, DigestType};
use crate::dnssec::key_cache::ZoneTrust;
use crate::dnssec::lab::{Denial, DsPolicy, KeyAlg, Lab, LabBuilder, LabKey};
use crate::dnssec::records::Ds;
use crate::dnssec::trust_anchor::{TrustAnchor, TrustAnchors};
use crate::dnssec::validator::ValidatorSettings;
use crate::protocol::edns::ede;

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
fn assert_secure(m: &Message) {
    assert_eq!(m.header.rcode, Rcode::NoError, "{m:?}");
    assert!(!m.answers.is_empty());
    assert!(m.header.ad, "expected AD");
}

#[track_caller]
fn assert_insecure(m: &Message) {
    assert_eq!(m.header.rcode, Rcode::NoError, "{m:?}");
    assert!(!m.answers.is_empty());
    assert!(!m.header.ad, "AD on an insecure answer");
}

#[track_caller]
fn assert_bogus(m: &Message, ede: u16) {
    assert_eq!(m.header.rcode, Rcode::ServFail, "{m:?}");
    assert!(m.answers.is_empty(), "Bogus data reached the client");
    assert!(!m.header.ad);
    assert_eq!(ede_codes(m), vec![ede]);
}

/// root → test → example.test, all signed, NSEC.
async fn basic() -> Lab {
    let mut b = LabBuilder::new();
    b.zone("test");
    b.zone("example.test")
        .a("www.example.test", 1)
        .a("mail.example.test", 2)
        .a("www.sub.example.test", 3);
    b.build().await
}

fn trust(r: &Resolver, zone: &str) -> Option<ZoneTrust> {
    r.inner.dnssec_validator.keys().get(&n(zone))
}

// ---------------------------------------------------------- secure chain

#[tokio::test]
async fn secure_chain_from_the_root_anchor() {
    let lab = basic().await;
    let r = lab.resolver();
    assert_secure(&a(&r, "www.example.test").await);
    assert!(matches!(trust(&r, "."), Some(ZoneTrust::Secure(_))));
    assert!(matches!(trust(&r, "test"), Some(ZoneTrust::Secure(_))));
    assert!(matches!(
        trust(&r, "example.test"),
        Some(ZoneTrust::Secure(_))
    ));

    // Cached answer: still AD, no upstream traffic at all.
    let before = lab.server("example.test").udp_count();
    assert_secure(&a(&r, "www.example.test").await);
    // Another name in the same zone: the key cache serves the chain, so
    // only the answer itself is fetched.
    assert_secure(&a(&r, "mail.example.test").await);
    assert_eq!(lab.server("example.test").udp_count(), before + 1);
}

#[tokio::test]
async fn dnskey_and_ds_answers_are_secure() {
    let lab = basic().await;
    let r = lab.resolver();
    assert_secure(&query(&r, "example.test", RecordType::DNSKEY).await);
    assert_secure(&query(&r, "example.test", RecordType::DS).await);
}

#[tokio::test]
async fn every_signing_algorithm_validates() {
    for alg in KeyAlg::ALL {
        let mut b = LabBuilder::new();
        b.zone("test");
        let z = b.zone("example.test").a("www.example.test", 1);
        z.keys = vec![Arc::new(LabKey::generate(alg, true))];
        let lab = b.build().await;
        assert_secure(&a(&lab.resolver(), "www.example.test").await);
    }
}

#[tokio::test]
async fn nsec3_zones_validate() {
    let mut b = LabBuilder::new();
    b.zone("test").denial = Denial::Nsec3 {
        iterations: 0,
        opt_out: false,
    };
    b.zone("example.test").a("www.example.test", 1).denial = Denial::Nsec3 {
        iterations: 0,
        opt_out: false,
    };
    let lab = b.build().await;
    assert_secure(&a(&lab.resolver(), "www.example.test").await);
}

// ------------------------------------------------------- forged / broken

/// Replaces the Phase 0 guard "forged signature is not validated yet":
/// a forged signed answer is Bogus, answered SERVFAIL + EDE, never AD.
#[tokio::test]
async fn forged_signature_is_bogus() {
    let lab = basic().await;
    lab.update("example.test", |z| z.corrupt_sigs = true);
    let r = lab.resolver();
    assert_bogus(&a(&r, "www.example.test").await, ede::DNSSEC_BOGUS);
    // And it stays Bogus from the cache.
    assert_bogus(&a(&r, "www.example.test").await, ede::DNSSEC_BOGUS);
}

#[tokio::test]
async fn expired_and_not_yet_valid_signatures() {
    let lab = basic().await;
    lab.update("example.test", |z| {
        z.inception = -7200;
        z.expiration = -3600;
    });
    assert_bogus(
        &a(&lab.resolver(), "www.example.test").await,
        ede::SIGNATURE_EXPIRED,
    );

    lab.update("example.test", |z| {
        z.inception = 3600;
        z.expiration = 7200;
    });
    assert_bogus(
        &a(&lab.resolver(), "www.example.test").await,
        ede::SIGNATURE_NOT_YET_VALID,
    );
}

#[tokio::test]
async fn clock_skew_tolerance() {
    let lab = basic().await;
    // Signatures become valid 100 s from now.
    lab.update("example.test", |z| z.inception = 100);
    assert_secure(&a(&lab.resolver(), "www.example.test").await);

    let strict = lab.resolver_with(DnssecValidator::with_settings(ValidatorSettings {
        clock_skew_secs: 0,
        ..lab.settings()
    }));
    assert_bogus(
        &a(&strict, "www.example.test").await,
        ede::SIGNATURE_NOT_YET_VALID,
    );
}

#[tokio::test]
async fn stripped_answer_signatures_are_bogus() {
    // DNSKEYs still signed, answers arrive without RRSIGs (M5).
    let lab = basic().await;
    lab.update("example.test", |z| z.strip_answer_sigs = true);
    let r = lab.resolver();
    assert_bogus(&a(&r, "www.example.test").await, ede::RRSIGS_MISSING);
    // Below an empty non-terminal, the label walk still finds the zone
    // secure: sub.example.test is not a cut.
    assert_bogus(&a(&r, "www.sub.example.test").await, ede::RRSIGS_MISSING);
    assert!(matches!(
        trust(&r, "sub.example.test"),
        Some(ZoneTrust::NotACut)
    ));
}

/// Regression (differential test finding 3): DS in the parent, DNSKEY
/// served but no signatures anywhere — EDE 10 (RRSIGs Missing), as
/// Unbound reports, not EDE 9 (DNSKEY Missing).
#[tokio::test]
async fn zone_without_any_signatures_is_rrsigs_missing() {
    let mut b = LabBuilder::new();
    b.zone("test");
    b.zone("example.test")
        .a("www.example.test", 1)
        .strip_sig_alg = Some(Algorithm::from(13));
    let lab = b.build().await;
    assert_bogus(
        &a(&lab.resolver(), "www.example.test").await,
        ede::RRSIGS_MISSING,
    );
}

#[tokio::test]
async fn stripped_zone_with_ds_in_parent_is_bogus() {
    // The parent publishes DS, the zone answers unsigned: a downgrade.
    let lab = basic().await;
    lab.update("example.test", |z| z.serve_unsigned = true);
    let m = a(&lab.resolver(), "www.example.test").await;
    assert_eq!(m.header.rcode, Rcode::ServFail);
    assert!(m.answers.is_empty());
    assert_eq!(ede_codes(&m), vec![ede::DNSKEY_MISSING]);
}

#[tokio::test]
async fn wrong_trust_anchor_makes_everything_bogus() {
    let lab = basic().await;
    let other = LabKey::generate(KeyAlg::EcdsaP256, true);
    let r = lab.resolver_with(DnssecValidator::with_settings(ValidatorSettings {
        anchors: TrustAnchors::new(vec![TrustAnchor {
            owner: DnsName::root(),
            ds: other.ds(&DnsName::root(), DigestType::Sha256),
        }]),
        ..lab.settings()
    }));
    let m = a(&r, "www.example.test").await;
    assert_eq!(m.header.rcode, Rcode::ServFail);
    assert!(m.answers.is_empty());
}

// ---------------------------------------------------- insecure delegations

#[tokio::test]
async fn insecure_delegation_with_nsec() {
    let mut b = LabBuilder::new();
    b.zone("test");
    b.unsigned_zone("unsigned.test").a("www.unsigned.test", 9);
    let lab = b.build().await;
    let r = lab.resolver();
    assert_insecure(&a(&r, "www.unsigned.test").await);
    assert!(matches!(
        trust(&r, "unsigned.test"),
        Some(ZoneTrust::Insecure(_))
    ));
}

#[tokio::test]
async fn insecure_delegation_with_nsec3_and_opt_out() {
    for opt_out in [false, true] {
        let mut b = LabBuilder::new();
        b.zone("test").denial = Denial::Nsec3 {
            iterations: 0,
            opt_out,
        };
        b.zone("signed.test").a("www.signed.test", 1);
        b.unsigned_zone("unsigned.test").a("www.unsigned.test", 9);
        let lab = b.build().await;
        let r = lab.resolver();
        assert_insecure(&a(&r, "www.unsigned.test").await);
        assert_secure(&a(&r, "www.signed.test").await);
    }
}

#[tokio::test]
async fn nsec3_iteration_limits() {
    for (iterations, servfail) in [(200u16, false), (600, true)] {
        let mut b = LabBuilder::new();
        b.zone("test").denial = Denial::Nsec3 {
            iterations,
            opt_out: false,
        };
        b.unsigned_zone("unsigned.test").a("www.unsigned.test", 9);
        let lab = b.build().await;
        let r = lab.resolver();
        let m = a(&r, "www.unsigned.test").await;
        if servfail {
            assert_bogus(&m, ede::UNSUPPORTED_NSEC3_ITERATIONS);
        } else {
            // Insecure because of the iteration limit: EDE 27 says so
            // (RFC 9276 §3.2), fresh and from the cache.
            assert_insecure(&m);
            assert_eq!(ede_codes(&m), vec![ede::UNSUPPORTED_NSEC3_ITERATIONS]);
            let m = a(&r, "www.unsigned.test").await;
            assert_eq!(ede_codes(&m), vec![ede::UNSUPPORTED_NSEC3_ITERATIONS]);
            // A plain unsigned zone carries no EDE.
            let mut b = LabBuilder::new();
            b.zone("test");
            b.unsigned_zone("unsigned.test").a("www.unsigned.test", 9);
            let plain = b.build().await;
            assert!(ede_codes(&a(&plain.resolver(), "www.unsigned.test").await).is_empty());
        }
    }
}

#[tokio::test]
async fn missing_ds_without_proof_is_bogus() {
    // An attacker drops the DS from a referral / DS answer to downgrade a
    // signed zone to "unsigned": without a signed proof of no DS, Bogus.
    let mut b = LabBuilder::new();
    b.zone("test");
    b.unsigned_zone("unsigned.test").a("www.unsigned.test", 9);
    let lab = b.build().await;
    lab.update("test", |z| z.omit_denial = true);
    assert_bogus(
        &a(&lab.resolver(), "www.unsigned.test").await,
        ede::NSEC_MISSING,
    );
}

#[tokio::test]
async fn signed_zone_without_ds_in_parent_is_insecure() {
    let mut b = LabBuilder::new();
    b.zone("test");
    b.zone("example.test").a("www.example.test", 1).ds = DsPolicy::None;
    let lab = b.build().await;
    assert_insecure(&a(&lab.resolver(), "www.example.test").await);
}

#[tokio::test]
async fn unsupported_algorithm_or_digest_only_ds_is_insecure() {
    for ds in [
        Ds {
            key_tag: 1,
            algorithm: Algorithm::Unknown(253),
            digest_type: DigestType::Sha256,
            digest: vec![0; 32],
        },
        Ds {
            key_tag: 1,
            algorithm: Algorithm::EcdsaP256Sha256,
            digest_type: DigestType::Unknown(99),
            digest: vec![0; 7],
        },
    ] {
        let mut b = LabBuilder::new();
        b.zone("test");
        b.zone("example.test").a("www.example.test", 1).ds = DsPolicy::Custom(vec![ds]);
        let lab = b.build().await;
        assert_insecure(&a(&lab.resolver(), "www.example.test").await);
    }
}

#[tokio::test]
async fn supported_ds_that_matches_no_key_is_bogus() {
    // An unsupported DS next to a supported one does not make the zone
    // Insecure: the supported one must work (downgrade rule, plan C2).
    let mut b = LabBuilder::new();
    b.zone("test");
    let stranger = LabKey::generate(KeyAlg::EcdsaP256, true);
    let z = b.zone("example.test").a("www.example.test", 1);
    z.ds = DsPolicy::Custom(vec![
        stranger.ds(&n("example.test"), DigestType::Sha256),
        Ds {
            key_tag: 1,
            algorithm: Algorithm::Unknown(253),
            digest_type: DigestType::Sha256,
            digest: vec![0; 32],
        },
    ]);
    let lab = b.build().await;
    assert_bogus(
        &a(&lab.resolver(), "www.example.test").await,
        ede::DNSKEY_MISSING,
    );
}

/// A 512-bit RSA/SHA-256 DNSKEY: matches a DS, but too small to use.
fn small_rsa_key() -> crate::dnssec::records::Dnskey {
    let mut public = vec![1, 3]; // exponent length 1, exponent 3
    public.extend(std::iter::repeat_n(0xC5, 64)); // 512-bit modulus
    crate::dnssec::records::Dnskey {
        flags: 257,
        protocol: 3,
        algorithm: Algorithm::from(8),
        public_key: public,
    }
}

fn ds_for(key: &crate::dnssec::records::Dnskey, zone: &str) -> Ds {
    Ds {
        key_tag: key.key_tag(),
        algorithm: key.algorithm,
        digest_type: DigestType::Sha256,
        digest: crate::dnssec::crypto::ds_digest(&n(zone), &key.to_rdata(), DigestType::Sha256)
            .unwrap(),
    }
}

#[tokio::test]
async fn only_undersized_keys_behind_every_ds_is_insecure() {
    let mut b = LabBuilder::new();
    b.zone("test");
    let small = small_rsa_key();
    let z = b.zone("example.test").a("www.example.test", 1);
    z.extra_dnskeys = vec![small.clone()];
    z.ds = DsPolicy::Custom(vec![ds_for(&small, "example.test")]);
    let lab = b.build().await;
    assert_insecure(&a(&lab.resolver(), "www.example.test").await);
}

/// Regression (review C4/C12): DS for an undersized RSA key and for a
/// usable ECDSA key; an attacker trims the DNSKEY answer to the RSA key
/// alone. That must not downgrade the zone to Insecure.
#[tokio::test]
async fn trimmed_dnskey_set_cannot_downgrade_to_insecure() {
    let mut b = LabBuilder::new();
    b.zone("test");
    let small = small_rsa_key();
    let z = b.zone("example.test").a("www.example.test", 1);
    let ksk = z.ksks().next().unwrap().clone();
    z.extra_dnskeys = vec![small.clone()];
    z.ds = DsPolicy::Custom(vec![
        ds_for(&small, "example.test"),
        ksk.ds(&n("example.test"), DigestType::Sha256),
    ]);
    z.serve_dnskey_tags = Some(vec![small.key_tag()]);
    let lab = b.build().await;
    assert_bogus(
        &a(&lab.resolver(), "www.example.test").await,
        ede::DNSKEY_MISSING,
    );

    // Untrimmed, the usable key validates.
    lab.update("example.test", |z| z.serve_dnskey_tags = None);
    assert_secure(&a(&lab.resolver(), "www.example.test").await);
}

/// Regression (review C11): a SHA-256 DS for an algorithm we can't
/// validate (DSA, algorithm 3) must not knock out a SHA-1 DS for one we can.
#[tokio::test]
async fn sha1_ds_kept_when_the_sha256_ds_is_unsupported() {
    let mut b = LabBuilder::new();
    b.zone("test");
    let z = b.zone("example.test").a("www.example.test", 1);
    let ksk = z.ksks().next().unwrap().clone();
    z.ds = DsPolicy::Custom(vec![
        ksk.ds(&n("example.test"), DigestType::Sha1),
        Ds {
            key_tag: 4242,
            algorithm: Algorithm::from(3),
            digest_type: DigestType::Sha256,
            digest: vec![0xAB; 32],
        },
    ]);
    let lab = b.build().await;
    assert_secure(&a(&lab.resolver(), "www.example.test").await);
}

#[tokio::test]
async fn sha1_ds_is_ignored_when_sha256_is_present() {
    let mut b = LabBuilder::new();
    b.zone("test");
    let z = b.zone("example.test").a("www.example.test", 1);
    let ksk = z.ksks().next().unwrap().clone();
    let good_sha1 = ksk.ds(&n("example.test"), DigestType::Sha1);
    let mut bad_sha256 = ksk.ds(&n("example.test"), DigestType::Sha256);
    bad_sha256.digest[0] ^= 0xFF;
    z.ds = DsPolicy::Custom(vec![good_sha1.clone(), bad_sha256]);
    let lab = b.build().await;
    let m = a(&lab.resolver(), "www.example.test").await;
    assert_eq!(
        m.header.rcode,
        Rcode::ServFail,
        "SHA-1 must not rescue a bad SHA-256 DS"
    );

    // SHA-1 alone is still a supported digest.
    let mut b = LabBuilder::new();
    b.zone("test");
    let z = b.zone("example.test").a("www.example.test", 1);
    let ksk = z.ksks().next().unwrap().clone();
    z.ds = DsPolicy::Custom(vec![ksk.ds(&n("example.test"), DigestType::Sha1)]);
    let lab = b.build().await;
    assert_secure(&a(&lab.resolver(), "www.example.test").await);
}

#[tokio::test]
async fn two_algorithms_with_one_stripped_is_secure() {
    // DS for an ECDSA and an Ed25519 key; ECDSA signatures stripped in
    // transit. One valid signature suffices (RFC 6840 §5.11).
    let mut b = LabBuilder::new();
    b.zone("test");
    let z = b.zone("example.test").a("www.example.test", 1);
    z.keys = vec![
        Arc::new(LabKey::generate(KeyAlg::EcdsaP256, true)),
        Arc::new(LabKey::generate(KeyAlg::Ed25519, true)),
    ];
    z.strip_sig_alg = Some(Algorithm::EcdsaP256Sha256);
    let lab = b.build().await;
    assert_secure(&a(&lab.resolver(), "www.example.test").await);
}

// ---------------------------------------------------- rollover, NTAs

#[tokio::test]
async fn zsk_rollover_refetches_dnskey_once() {
    let lab = basic().await;
    let r = lab.resolver();
    assert_secure(&a(&r, "www.example.test").await);

    // New ZSK; the KSK (and so the parent DS) stays.
    lab.update("example.test", |z| {
        z.keys.retain(|k| k.is_ksk());
        z.keys
            .push(Arc::new(LabKey::generate(KeyAlg::EcdsaP256, false)));
    });
    let before = lab.server("example.test").udp_count();
    assert_secure(&a(&r, "mail.example.test").await);
    // The answer, then DNSKEY again (DS comes from the parent).
    assert_eq!(lab.server("example.test").udp_count(), before + 2);

    // A second failure inside the rate-limit window is not re-fetched.
    lab.update("example.test", |z| {
        z.keys.retain(|k| k.is_ksk());
        z.keys
            .push(Arc::new(LabKey::generate(KeyAlg::EcdsaP256, false)));
    });
    let before = lab.server("example.test").udp_count();
    assert_bogus(&a(&r, "www.sub.example.test").await, ede::DNSKEY_MISSING);
    assert_eq!(lab.server("example.test").udp_count(), before + 1);
}

#[tokio::test]
async fn negative_trust_anchor_skips_validation() {
    let lab = basic().await;
    lab.update("example.test", |z| z.corrupt_sigs = true);
    let r = lab.resolver_with(DnssecValidator::with_settings(ValidatorSettings {
        insecure_domains: vec![n("example.test")],
        ..lab.settings()
    }));
    assert_insecure(&a(&r, "www.example.test").await);
    // Outside the NTA validation still applies.
    lab.update("test", |z| z.corrupt_sigs = true);
    let m = query(&r, "test", RecordType::SOA).await;
    assert_eq!(m.header.rcode, Rcode::ServFail);
}

#[tokio::test]
async fn validation_off_never_sets_ad() {
    let lab = basic().await;
    let r = lab.resolver_with(DnssecValidator::new(false));
    assert_insecure(&a(&r, "www.example.test").await);
}

#[tokio::test]
async fn cd_client_gets_bogus_data() {
    let lab = basic().await;
    lab.update("example.test", |z| z.corrupt_sigs = true);
    let r = lab.resolver();
    let m = r
        .resolve(
            &n("www.example.test"),
            RecordType::A,
            RecordClass::IN,
            ClientFlags {
                cd: true,
                ..Default::default()
            },
        )
        .await;
    assert_eq!(m.header.rcode, Rcode::NoError);
    assert!(!m.answers.is_empty());
    assert!(!m.header.ad);
}

/// Regression (PR #110 review R5): a zone publishing a huge DNSKEY set
/// still validates, but at most MAX_ZONE_KEYS keys are parsed and kept —
/// the one that verified the set among them.
#[tokio::test]
async fn huge_dnskey_set_is_bounded() {
    let mut b = LabBuilder::new();
    b.zone("test");
    let z = b.zone("example.test").a("www.example.test", 1);
    z.extra_dnskeys = (0..100)
        .map(|_| LabKey::generate(KeyAlg::EcdsaP256, false).dnskey())
        .collect();
    let lab = b.build().await;
    let r = lab.resolver();
    assert_secure(&a(&r, "www.example.test").await);
    let Some(ZoneTrust::Secure(keys)) = trust(&r, "example.test") else {
        panic!("example.test not Secure");
    };
    assert!(keys.keys.len() <= 32, "{} keys kept", keys.keys.len());
}
