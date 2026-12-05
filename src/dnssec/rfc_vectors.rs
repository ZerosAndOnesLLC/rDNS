//! Published DNSSEC test vectors, run end to end through the primitives:
//! DNSKEY parse → key tag → DS digest → RRSIG parse → canonical signed data
//! → signature verification.
//!
//! Sources: RFC 4034 §5.4, RFC 4509 §2.3, RFC 5702 §6, RFC 6605 §6, and
//! RFC 8080 §6 as corrected by verified erratum 4935: the published RRSIGs
//! omit the algorithm and were signed with labels = 3 (root counted), so
//! they are invalid. The corrected signatures (labels = 2) are used; they
//! match the erratum and are reproducible from the RFC's private seeds,
//! since Ed25519 signing is deterministic.

use super::algorithms::Algorithm;
use super::canonical::signed_data;
use super::crypto::{KeyError, PublicKey, ds_digest, ds_matches};
use super::records::{Dnskey, Ds, Rrsig};
use super::test_util::{base64, hex, rrsig_rdata, rrsig_time};
use crate::protocol::name::DnsName;
use crate::protocol::rdata::RData;
use crate::protocol::record::{RecordClass, RecordType, ResourceRecord};

fn name(s: &str) -> DnsName {
    DnsName::from_str(s).unwrap()
}

fn dnskey(flags: u16, algorithm: u8, key_b64: &str) -> Dnskey {
    let mut rdata = flags.to_be_bytes().to_vec();
    rdata.extend_from_slice(&[3, algorithm]);
    rdata.extend_from_slice(&base64(key_b64));
    Dnskey::parse(&rdata).unwrap()
}

fn ds(key_tag: u16, algorithm: u8, digest_type: u8, digest_hex: &str) -> Ds {
    let mut rdata = key_tag.to_be_bytes().to_vec();
    rdata.extend_from_slice(&[algorithm, digest_type]);
    rdata.extend_from_slice(&hex(digest_hex));
    Ds::parse(&rdata).unwrap()
}

fn record(owner: &str, rdata: RData) -> ResourceRecord {
    let rtype = match &rdata {
        RData::A(_) => RecordType::A,
        RData::MX { .. } => RecordType::MX,
        _ => unreachable!("fixture type"),
    };
    ResourceRecord {
        name: name(owner),
        rtype,
        rclass: RecordClass::IN,
        ttl: 3600,
        rdata,
    }
}

/// Verify `rrsig` over `rrset` with `key`; also check that tampering with
/// the signature or the data makes verification fail.
fn assert_verifies(key: &Dnskey, rrsig: &Rrsig, rrset: &[&ResourceRecord]) {
    assert_eq!(rrsig.key_tag, key.key_tag(), "RRSIG key tag");
    assert_eq!(rrsig.algorithm, key.algorithm, "RRSIG algorithm");
    let public = PublicKey::from_dnskey(key, false).expect("supported key");
    let data = signed_data(rrsig, rrset).unwrap();
    assert!(public.verify(&data, &rrsig.signature), "signature verifies");

    let mut bad_sig = rrsig.signature.clone();
    bad_sig[10] ^= 0x01;
    assert!(
        !public.verify(&data, &bad_sig),
        "corrupted signature rejected"
    );

    let mut bad_data = data.clone();
    *bad_data.last_mut().unwrap() ^= 0x01;
    assert!(
        !public.verify(&bad_data, &rrsig.signature),
        "altered data rejected"
    );

    // A changed original TTL is part of the signed data too.
    let mut ttl_changed = rrsig.clone();
    ttl_changed.original_ttl += 1;
    let data = signed_data(&ttl_changed, rrset).unwrap();
    assert!(
        !public.verify(&data, &rrsig.signature),
        "original TTL is signed"
    );
}

// ------------------------------------------------------------- RFC 5702

#[test]
fn rfc5702_rsasha256_512_bit_key_is_unsupported() {
    // §6.1: a 512-bit key. aws-lc (and RFC 8624 practice) won't verify with
    // keys this small, so it is an unsupported key — never "valid".
    let key = dnskey(
        256,
        8,
        "AwEAAcFcGsaxxdgiuuGmCkVImy4h99CqT7jwY3pexPGcnUFtR2Fh36BponcwtkZ4cAgtvd4Qs8PkxUdp6p/DlUmObdk=",
    );
    assert_eq!(key.key_tag(), 9033);
    assert_eq!(
        PublicKey::from_dnskey(&key, false).err(),
        Some(KeyError::UnsupportedKeySize(512))
    );
}

#[test]
fn rfc5702_rsasha512() {
    // §6.2: 1024-bit RSA/SHA-512 key.
    let key = dnskey(
        256,
        10,
        "AwEAAdHoNTOW+et86KuJOWRDp1pndvwb6Y83nSVXXyLA3DLroROUkN6X0O6pnWnjJQujX/AyhqFD
         xj13tOnD9u/1kTg7cV6rklMrZDtJCQ5PCl/D7QNPsgVsMu1J2Q8gpMpztNFLpPBz1bWXjDtaR7ZQ
         BlZ3PFY12ZTSncorffcGmhOL",
    );
    assert_eq!(key.key_tag(), 3740);
    let rrsig = Rrsig::parse(&rrsig_rdata(
        RecordType::A,
        10,
        3,
        3600,
        rrsig_time("20300101000000"),
        rrsig_time("20000101000000"),
        3740,
        "example.net.",
        "tsb4wnjRUDnB1BUi+t6TMTXThjVnG+eCkWqjvvjhzQL1d0YRoOe0CbxrVDYd0xDtsuJRaeUw1ep9
         4PzEWzr0iGYgZBWm/zpq+9fOuagYJRfDqfReKBzMweOLDiNa8iP5g9vMhpuv6OPlvpXwm9Sa9ZXI
         bNl1MBGk0fthPgxdDLw=",
    ))
    .unwrap();
    let a = record("www.example.net", RData::A([192, 0, 2, 91].into()));
    assert_verifies(&key, &rrsig, &[&a]);
}

// ------------------------------------------------------------- RFC 6605

#[test]
fn rfc6605_ecdsa_p256() {
    let key = dnskey(
        257,
        13,
        "GojIhhXUN/u4v54ZQqGSnyhWJwaubCvTmeexv7bR6edbkrSqQpF64cYbcB7wNcP+e+MAnLr+Wi9xMWyQLc8NAA==",
    );
    assert_eq!(key.key_tag(), 55648);
    let owner = name("example.net");
    let ds = ds(
        55648,
        13,
        2,
        "b4c8c1fe2e7477127b27115656ad6256f424625bf5c1e2770ce6d6e37df61d17",
    );
    assert!(ds_matches(&ds, &owner, &key));
    let rrsig = Rrsig::parse(&rrsig_rdata(
        RecordType::A,
        13,
        3,
        3600,
        rrsig_time("20100909100439"),
        rrsig_time("20100812100439"),
        55648,
        "example.net.",
        "qx6wLYqmh+l9oCKTN6qIc+bw6ya+KJ8oMz0YP107epXAyGmt+3SNruPFKG7tZoLBLlUzGGus7ZwmwWep666VCw==",
    ))
    .unwrap();
    let a = record("www.example.net", RData::A([192, 0, 2, 1].into()));
    assert_verifies(&key, &rrsig, &[&a]);
}

#[test]
fn rfc6605_ecdsa_p384() {
    let key = dnskey(
        257,
        14,
        "xKYaNhWdGOfJ+nPrL8/arkwf2EY3MDJ+SErKivBVSum1w/egsXvSADtNJhyem5RCOpgQ6K8X1DRS
         EkrbYQ+OB+v8/uX45NBwY8rp65F6Glur8I/mlVNgF6W/qTI37m40",
    );
    assert_eq!(key.key_tag(), 10771);
    let owner = name("example.net");
    let ds = ds(
        10771,
        14,
        4,
        "72d7b62976ce06438e9c0bf319013cf801f09ecc84b8d7e9495f27e305c6a9b0563a9b5f4d28
         8405c3008a946df983d6",
    );
    assert!(ds_matches(&ds, &owner, &key));
    let rrsig = Rrsig::parse(&rrsig_rdata(
        RecordType::A,
        14,
        3,
        3600,
        rrsig_time("20100909102025"),
        rrsig_time("20100812102025"),
        10771,
        "example.net.",
        "/L5hDKIvGDyI1fcARX3z65qrmPsVz73QD1Mr5CEqOiLP95hxQouuroGCeZOvzFaxsT8Glr74hbav
         RKayJNuydCuzWTSSPdz7wnqXL5bdcJzusdnI0RSMROxxwGipWcJm",
    ))
    .unwrap();
    let a = record("www.example.net", RData::A([192, 0, 2, 1].into()));
    assert_verifies(&key, &rrsig, &[&a]);
}

// ------------------------------------------------------------- RFC 8080

fn rfc8080_mx() -> ResourceRecord {
    record(
        "example.com",
        RData::MX {
            preference: 10,
            exchange: name("mail.example.com"),
        },
    )
}

#[test]
fn rfc8080_ed25519() {
    for (key_b64, tag, ds_hex, sig_b64) in [
        (
            "l02Woi0iS8Aa25FQkUd9RMzZHJpBoRQwAQEX1SxZJA4=",
            3613,
            "3aa5ab37efce57f737fc1627013fee07bdf241bd10f3b1964ab55c78e79a304b",
            "oL9krJun7xfBOIWcGHi7mag5/hdZrKWw15jPGrHpjQeRAvTdszaPD+QLs3fx8A4M3e23mRZ9VrbpMngwcrqNAg==",
        ),
        (
            "zPnZ/QwEe7S8C5SPz2OfS5RR40ATk2/rYnE9xHIEijs=",
            35217,
            "401781b934e392de492ec77ae2e15d70f6575a1c0bc59c5275c04ebe80c6614c",
            "zXQ0bkYgQTEFyfLyi9QoiY6D8ZdYo4wyUhVioYZXFdT410QPRITQSqJSnzQoSm5poJ7gD7AQR0O7KuI5k2pcBg==",
        ),
    ] {
        let key = dnskey(257, 15, key_b64);
        assert_eq!(key.key_tag(), tag);
        assert!(ds_matches(
            &ds(tag, 15, 2, ds_hex),
            &name("example.com"),
            &key
        ));
        let rrsig = Rrsig::parse(&rrsig_rdata(
            RecordType::MX,
            15,
            2,
            3600,
            1_440_021_600,
            1_438_207_200,
            tag,
            "example.com.",
            sig_b64,
        ))
        .unwrap();
        let mx = rfc8080_mx();
        assert_verifies(&key, &rrsig, &[&mx]);
    }
}

#[test]
fn rfc8080_ed448_is_unsupported_but_its_ds_still_matches() {
    // aws-lc-rs has no Ed448: the key is unsupported, while the DS digest
    // (algorithm-independent) still authenticates the DNSKEY. That
    // combination is what makes a DS set "all unsupported" → Insecure.
    let key = dnskey(
        257,
        16,
        "3kgROaDjrh0H2iuixWBrc8g2EpBBLCdGzHmn+G2MpTPhpj/OiBVHHSfPodx1FYYUcJKm1MDpJtIA",
    );
    assert_eq!(key.key_tag(), 9713);
    assert_eq!(key.algorithm, Algorithm::Unknown(16));
    assert!(ds_matches(
        &ds(
            9713,
            16,
            2,
            "6ccf18d5bc5d7fc2fceb1d59d17321402f2aa8d368048db93dd811f5cb2b19c7"
        ),
        &name("example.com"),
        &key
    ));
    assert_eq!(
        PublicKey::from_dnskey(&key, true).err(),
        Some(KeyError::UnsupportedAlgorithm(16))
    );
}

// ------------------------------------------------- RFC 4034 / RFC 4509 DS

#[test]
fn rfc4034_and_rfc4509_ds_digests() {
    let key = dnskey(
        256,
        5,
        "AQOeiiR0GOMYkDshWoSKz9XzfwJr1AYtsmx3TGkJaNXVbfi/2pHm822aJ5iI9BMzNXxeYCmZDRD9
         9WYwYqUSdjMmmAphXdvxegXd/M5+X7OrzKBaMbCVdFLUUh6DhweJBjEVv5f2wwjM9XzcnOf+EPbt
         G9DMBmADjFDc2w/rljwvFw==",
    );
    assert_eq!(key.key_tag(), 60485);
    let owner = name("dskey.example.com");
    let sha1 = ds(60485, 5, 1, "2BB183AF5F22588179A53B0A98631FAD1A292118");
    let sha256 = ds(
        60485,
        5,
        2,
        "D4B7D520E7BB5F0F67674A0CCEB1E3E0614B93C4F9E99B8383F6A1E4469DA50A",
    );
    assert!(ds_matches(&sha1, &owner, &key));
    assert!(ds_matches(&sha256, &owner, &key));
    // The owner name is part of the digest; case is not.
    assert!(ds_matches(&sha256, &name("DSKEY.Example.COM"), &key));
    assert!(!ds_matches(&sha256, &name("other.example.com"), &key));
    // Key tag and algorithm must agree with the DS too.
    let mut wrong_tag = sha256.clone();
    wrong_tag.key_tag ^= 1;
    assert!(!ds_matches(&wrong_tag, &owner, &key));
    let mut wrong_alg = sha256.clone();
    wrong_alg.algorithm = Algorithm::RsaSha256;
    assert!(!ds_matches(&wrong_alg, &owner, &key));
    assert_eq!(
        ds_digest(&owner, &key.to_rdata(), sha256.digest_type).unwrap(),
        sha256.digest
    );
    // Algorithm 5 is SHA-1: off unless dnssec_allow_sha1 is set.
    assert_eq!(
        PublicKey::from_dnskey(&key, false).err(),
        Some(KeyError::UnsupportedAlgorithm(5))
    );
    assert!(PublicKey::from_dnskey(&key, true).is_ok());
}

// ----------------------------------------------------------- cross-checks

#[test]
fn signature_does_not_transfer_between_keys_or_rrsets() {
    let p256 = dnskey(
        257,
        13,
        "GojIhhXUN/u4v54ZQqGSnyhWJwaubCvTmeexv7bR6edbkrSqQpF64cYbcB7wNcP+e+MAnLr+Wi9xMWyQLc8NAA==",
    );
    let ed25519 = dnskey(257, 15, "l02Woi0iS8Aa25FQkUd9RMzZHJpBoRQwAQEX1SxZJA4=");
    let rrsig = Rrsig::parse(&rrsig_rdata(
        RecordType::MX,
        15,
        2,
        3600,
        1_440_021_600,
        1_438_207_200,
        3613,
        "example.com.",
        "oL9krJun7xfBOIWcGHi7mag5/hdZrKWw15jPGrHpjQeRAvTdszaPD+QLs3fx8A4M3e23mRZ9VrbpMngwcrqNAg==",
    ))
    .unwrap();
    let mx = rfc8080_mx();
    let data = signed_data(&rrsig, &[&mx]).unwrap();
    let wrong_key = PublicKey::from_dnskey(&p256, false).unwrap();
    assert!(!wrong_key.verify(&data, &rrsig.signature));
    // Same key, an extra record in the RRset: no longer the signed RRset.
    let right_key = PublicKey::from_dnskey(&ed25519, false).unwrap();
    let extra = record(
        "example.com",
        RData::MX {
            preference: 20,
            exchange: name("mail2.example.com"),
        },
    );
    let data = signed_data(&rrsig, &[&mx, &extra]).unwrap();
    assert!(!right_key.verify(&data, &rrsig.signature));
    // Owner case and record order don't change the signed data.
    let mut upper = mx.clone();
    upper.name = DnsName::decode_preserving_case(b"\x07EXAMPLE\x03Com\x00", 0)
        .unwrap()
        .0;
    let data = signed_data(&rrsig, &[&upper]).unwrap();
    assert!(right_key.verify(&data, &rrsig.signature));
}
