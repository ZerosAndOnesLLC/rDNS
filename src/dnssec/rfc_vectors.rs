//! Published DNSSEC test vectors, run end to end through the primitives:
//! DNSKEY parse → key tag → DS digest → RRSIG parse → canonical signed data
//! → signature verification.
//!
//! Sources: RFC 4034 §5.4, RFC 4509 §2.3, RFC 5702 §6, RFC 6605 §6, and
//! RFC 8080 §6 as corrected by verified erratum 4935: the published RRSIGs
//! omit the algorithm and were signed with labels = 3 (root counted), so
//! they are invalid. The corrected signatures (labels = 2) are used, for
//! both Ed25519 and Ed448; they match the erratum and are reproducible from
//! the RFC's private seeds, since EdDSA signing is deterministic.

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
fn rfc8080_ed448() {
    // Signatures from erratum 4935 (the printed ones were made with
    // labels = 3). Cross-checked independently with Python `cryptography`
    // (OpenSSL): the erratum signatures verify over labels = 2 signed data,
    // and re-signing with the RFC's private keys reproduces them exactly.
    for (key_b64, tag, ds_hex, sig_b64) in [
        (
            "3kgROaDjrh0H2iuixWBrc8g2EpBBLCdGzHmn+G2MpTPhpj/OiBVHHSfPodx1FYYUcJKm1MDpJtIA",
            9713,
            "6ccf18d5bc5d7fc2fceb1d59d17321402f2aa8d368048db93dd811f5cb2b19c7",
            "3cPAHkmlnxcDHMyg7vFC34l0blBhuG1qpwLmjInI8w1CMB29FkEAIJUA0amxWndkmnBZ6SKiwZSAxGIL
             n/NBtOXft0+Gj7FSvOKxE/07+4RQvE581N3Aj/JtIyaiYVdnYtyMWbSNyGEY2213WKsJlwEA",
        ),
        (
            "kkreGWoccSDmUBGAe7+zsbG6ZAFQp+syPmYUurBRQc3tDjeMCJcVMRDmgcNLp5HlHAMy12VoISsA",
            38353,
            "645ff078b3568f5852b70cb60e8e696cc77b75bfaaffc118cf79cbda1ba28af4",
            "E1/oLjSGIbmLny/4fcgM1z4oL6aqo+izT3urCyHyvEp4Sp8Syg1eI+lJ57CSnZqjJP41O/9l4m0AsQ4f
             7qI1gVnML8vWWiyW2KXhT9kuAICUSxv5OWbf81Rq7Yu60npabODB0QFPb/rkW3kUZmQ0YQUA",
        ),
    ] {
        let key = dnskey(257, 16, key_b64);
        assert_eq!(key.algorithm, Algorithm::Ed448);
        assert_eq!(key.public_key.len(), 57);
        assert_eq!(key.key_tag(), tag);
        assert!(ds_matches(
            &ds(tag, 16, 2, ds_hex),
            &name("example.com"),
            &key
        ));
        let rrsig = Rrsig::parse(&rrsig_rdata(
            RecordType::MX,
            16,
            2,
            3600,
            1_440_021_600,
            1_438_207_200,
            tag,
            "example.com.",
            sig_b64,
        ))
        .unwrap();
        assert_eq!(rrsig.signature.len(), 114);
        let mx = rfc8080_mx();
        assert_verifies(&key, &rrsig, &[&mx]);
    }
}

#[test]
fn rfc8080_ed448_printed_signature_is_invalid() {
    // The RRSIG as printed in RFC 8080 §6.2 (signed over labels = 3) does
    // not verify for the record it claims to sign.
    let key = dnskey(
        257,
        16,
        "3kgROaDjrh0H2iuixWBrc8g2EpBBLCdGzHmn+G2MpTPhpj/OiBVHHSfPodx1FYYUcJKm1MDpJtIA",
    );
    let rrsig = Rrsig::parse(&rrsig_rdata(
        RecordType::MX,
        16,
        2,
        3600,
        1_440_021_600,
        1_438_207_200,
        9713,
        "example.com.",
        "Nmc0rgGKpr3GKYXcB1JmqqS4NYwhmechvJTqVzt3jR+Qy/lSLFoIk1L+9e39GPL+5tVzDPN3f9kAwiu8
         KCuPPjtl227ayaCZtRKZuJax7n9NuYlZJIusX0SOIOKBGzG+yWYtz1/jjbzl5GGkWvREUCUA",
    ))
    .unwrap();
    let mx = rfc8080_mx();
    let data = signed_data(&rrsig, &[&mx]).unwrap();
    let public = PublicKey::from_dnskey(&key, false).unwrap();
    assert!(!public.verify(&data, &rrsig.signature));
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

// ------------------------------------------------- RFC 4035 Appendix A

/// RFC 4035 Appendix A: a complete signed zone (`example.`), algorithm 5
/// (RSA/SHA-1) with ~1024-bit keys, signed 2004-04-09 .. 2004-05-09. An
/// independent fixture: real signatures over SOA, NS, MX, NSEC, DNSKEY,
/// DS, A, HINFO and AAAA RRsets, including raw (unparsed) DNSSEC rdata.
mod rfc4035_zone {
    use super::*;
    use crate::dnssec::records::TypeBitmap;
    use crate::protocol::rdata::SoaData;

    const ZSK: &str = "AQOy1bZVvpPqhg4j7EJoM9rI3ZmyEx2OzDBVrZy/lvI5CQePxXHZS4i8dANH4DX3tbHol61e
                       k8EFMcsGXxKciJFHyhl94C+NwILQdzsUlSFovBZsyl/NX6yEbtw/xN9ZNcrbYvgjjZ/UVPZI
                       ySFNsgEYvh0z2542lzMKR4Dh8uZffQ==";
    const KSK: &str = "AQOeX7+baTmvpVHb2CcLnL1dMRWbuscRvHXlLnXwDzvqp4tZVKp1sZMepFb8MvxhhW3y/0QZ
                       syCjczGJ1qk8vJe52iOhInKROVLRwxGpMfzPRLMlGybr51bOV/1se0ODacj3DomyB4QB5gKT
                       Yot/K9alk5/j8vfd4jWCWD+E1Sze0Q==";

    fn rr(owner: &str, rtype: RecordType, rdata: RData) -> ResourceRecord {
        ResourceRecord {
            name: name(owner),
            rtype,
            rclass: RecordClass::IN,
            ttl: 3600,
            rdata,
        }
    }

    fn raw(owner: &str, rtype: RecordType, data: Vec<u8>) -> ResourceRecord {
        rr(
            owner,
            rtype,
            RData::Raw {
                type_code: rtype.into(),
                data,
            },
        )
    }

    fn nsec(owner: &str, next: &str, types: &[RecordType]) -> ResourceRecord {
        let mut data = Vec::new();
        name(next).encode(&mut data);
        data.extend_from_slice(TypeBitmap::from_types(types).as_wire());
        raw(owner, RecordType::NSEC, data)
    }

    fn sig(covered: RecordType, labels: u8, key_tag: u16, b64: &str) -> Rrsig {
        Rrsig::parse(&rrsig_rdata(
            covered,
            5,
            labels,
            3600,
            rrsig_time("20040509183619"),
            rrsig_time("20040409183619"),
            key_tag,
            "example.",
            b64,
        ))
        .unwrap()
    }

    /// Verify with SHA-1 allowed; without the switch the key is unusable.
    fn check(key: &Dnskey, rrsig: &Rrsig, rrset: &[&ResourceRecord]) {
        assert_eq!(rrsig.key_tag, key.key_tag());
        assert!(
            PublicKey::from_dnskey(key, false).is_err(),
            "SHA-1 off by default"
        );
        let public = PublicKey::from_dnskey(key, true).unwrap();
        let data = signed_data(rrsig, rrset).unwrap();
        assert!(
            public.verify(&data, &rrsig.signature),
            "{}",
            rrsig.type_covered
        );
        let mut bad = rrsig.signature.clone();
        bad[0] ^= 0x80;
        assert!(!public.verify(&data, &bad));
        // Signed in 2004: valid then, expired now.
        let (inception, expiration) = (rrsig.inception as u64, rrsig.expiration as u64);
        assert!(rrsig.is_time_valid((inception + expiration) / 2, 0));
        assert!(!rrsig.is_time_valid(1_800_000_000, 300));
    }

    #[test]
    fn apex_rrsets_verify() {
        let zsk = dnskey(256, 5, ZSK);
        let ksk = dnskey(257, 5, KSK);
        assert_eq!((zsk.key_tag(), ksk.key_tag()), (38519, 9465));

        let soa = rr(
            "example",
            RecordType::SOA,
            RData::SOA(SoaData {
                mname: name("ns1.example"),
                rname: name("bugs.x.w.example"),
                serial: 1081539377,
                refresh: 3600,
                retry: 300,
                expire: 3600000,
                minimum: 3600,
            }),
        );
        check(
            &zsk,
            &sig(
                RecordType::SOA,
                1,
                38519,
                "ONx0k36rcjaxYtcNgq6iQnpNV5+drqYAsC9h7TSJaHCqbhE67Sr6aH2xDUGcqQWu/n0UVzrF
             vkgO9ebarZ0GWDKcuwlM6eNB5SiX2K74l5LWDA7S/Un/IbtDq4Ay8NMNLQI7Dw7n4p8/rjkB
             jV7j86HyQgM5e7+miRAz8V01b0I=",
            ),
            &[&soa],
        );

        let ns1 = rr("example", RecordType::NS, RData::NS(name("ns1.example")));
        let ns2 = rr("example", RecordType::NS, RData::NS(name("ns2.example")));
        let ns_sig = sig(
            RecordType::NS,
            1,
            38519,
            "gl13F00f2U0R+SWiXXLHwsMY+qStYy5k6zfdEuivWc+wd1fmbNCyql0Tk7lHTX6UOxc8AgNf
             4ISFve8XqF4q+o9qlnqIzmppU3LiNeKT4FZ8RO5urFOvoMRTbQxW3U0hXWuggE4g3ZpsHv48
             0HjMeRaZB/FRPGfJPajngcq6Kwg=",
        );
        // RRset order on the wire doesn't matter.
        check(&zsk, &ns_sig, &[&ns2, &ns1]);

        let mx = rr(
            "example",
            RecordType::MX,
            RData::MX {
                preference: 1,
                exchange: name("xx.example"),
            },
        );
        check(
            &zsk,
            &sig(
                RecordType::MX,
                1,
                38519,
                "HyDHYVT5KHSZ7HtO/vypumPmSZQrcOP3tzWB2qaKkHVPfau/DgLgS/IKENkYOGL95G4N+NzE
             VyNU8dcTOckT+ChPcGeVjguQ7a3Ao9Z/ZkUO6gmmUW4b89rz1PUxW4jzUxj66PTwoVtUU/iM
             W6OISukd1EQt7a0kygkg+PEDxdI=",
            ),
            &[&mx],
        );

        use RecordType as T;
        let apex_nsec = nsec(
            "example",
            "a.example",
            &[T::NS, T::SOA, T::MX, T::RRSIG, T::NSEC, T::DNSKEY],
        );
        check(
            &zsk,
            &sig(
                RecordType::NSEC,
                1,
                38519,
                "O0k558jHhyrC97ISHnislm4kLMW48C7U7cBmFTfhke5iVqNRVTB1STLMpgpbDIC9hcryoO0V
             Z9ME5xPzUEhbvGnHd5sfzgFVeGxr5Nyyq4tWSDBgIBiLQUv1ivy29vhXy7WgR62dPrZ0PWvm
             jfFJ5arXf4nPxp/kEowGgBRzY/U=",
            ),
            &[&apex_nsec],
        );

        // The DNSKEY RRset is signed by both keys.
        let keys = [
            raw("example", RecordType::DNSKEY, zsk.to_rdata()),
            raw("example", RecordType::DNSKEY, ksk.to_rdata()),
        ];
        let key_refs: Vec<&ResourceRecord> = keys.iter().collect();
        check(
            &ksk,
            &sig(
                RecordType::DNSKEY,
                1,
                9465,
                "ZxgauAuIj+k1YoVEOSlZfx41fcmKzTFHoweZxYnz99JVQZJ33wFS0Q0jcP7VXKkaElXk9nYJ
             XevO/7nAbo88iWsMkSpSR6jWzYYKwfrBI/L9hjYmyVO9m6FjQ7uwM4dCP/bIuV/DKqOAK9NY
             NC3AHfvCV1Tp4VKDqxqG7R5tTVM=",
            ),
            &key_refs,
        );
        check(
            &zsk,
            &sig(
                RecordType::DNSKEY,
                1,
                38519,
                "eGL0s90glUqcOmloo/2y+bSzyEfKVOQViD9ZDNhLz/Yn9CQZlDVRJffACQDAUhXpU/oP34ri
             bKBpysRXosczFrKqS5Oa0bzMOfXCXup9qHApeFIku28Vqfr8Nt7cigZLxjK+u0Ws/4lIRjKk
             7z5OXogYVaFzHKillDt3HRxHIZM=",
            ),
            &key_refs,
        );
    }

    #[test]
    fn delegation_and_leaf_rrsets_verify() {
        use RecordType as T;
        let zsk = dnskey(256, 5, ZSK);
        let mut ds_rdata = vec![0xE1, 0xFF, 5, 1]; // 57855 5 1
        ds_rdata.extend_from_slice(&hex("B6DCD485719ADCA18E5F3D48A2331627FDD3636B"));
        assert_eq!(Ds::parse(&ds_rdata).unwrap().key_tag, 57855);
        let ds_rr = raw("a.example", T::DS, ds_rdata);
        check(
            &zsk,
            &sig(
                T::DS,
                2,
                38519,
                "oXIKit/QtdG64J/CB+Gi8dOvnwRvqrto1AdQoRkAN15FP3iZ7suB7gvTBmXzCjL7XUgQVcoH
             kdhyCuzp8W9qJHgRUSwKKkczSyuL64nhgjuDEML8l9wlWVsl7PR2VnZduM9bLyBhaaPmRKX/
             Fm+v6ccF2EGNLRiY08kdkz+XHHo=",
            ),
            &[&ds_rr],
        );

        let cut_nsec = nsec(
            "a.example",
            "ai.example",
            &[T::NS, T::DS, T::RRSIG, T::NSEC],
        );
        check(
            &zsk,
            &sig(
                T::NSEC,
                2,
                38519,
                "cOlYgqJLqlRqmBQ3iap2SyIsK4O5aqpKSobaU9fQ5SMApZmHfq3AgLflkrkXRXvgxTQSKkG2
             039/cRUs6Jk/25+fi7Xr5nOVJsb0lq4zsB3IBBdjyGDAHE0F5ROJj87996vJupdm1fbH481g
             sdkOW6Zyqtz3Zos8N0BBkEx+2G4=",
            ),
            &[&cut_nsec],
        );

        let a = rr("ai.example", T::A, RData::A([192, 0, 2, 9].into()));
        check(
            &zsk,
            &sig(
                T::A,
                2,
                38519,
                "pAOtzLP2MU0tDJUwHOKE5FPIIHmdYsCgTb5BERGgpnJluA9ixOyf6xxVCgrEJW0WNZSsJicd
             hBHXfDmAGKUajUUlYSAH8tS4ZnrhyymIvk3uArDu2wfT130e9UHnumaHHMpUTosKe22PblOy
             6zrTpg9FkS0XGVmYRvOTNYx2HvQ=",
            ),
            &[&a],
        );

        let hinfo = rr(
            "ai.example",
            T::HINFO,
            RData::HINFO {
                cpu: b"KLH-10".to_vec(),
                os: b"ITS".to_vec(),
            },
        );
        check(
            &zsk,
            &sig(
                T::HINFO,
                2,
                38519,
                "Iq/RGCbBdKzcYzlGE4ovbr5YcB+ezxbZ9W0le/7WqyvhOO9J16HxhhL7VY/IKmTUY0GGdcfh
             ZEOCkf4lEykZF9NPok1/R/fWrtzNp8jobuY7AZEcZadp1WdDF3jc2/ndCa5XZhLKD3JzOsBw
             FvL8sqlS5QS6FY/ijFEDnI4RkZA=",
            ),
            &[&hinfo],
        );

        let aaaa = rr(
            "ai.example",
            T::AAAA,
            RData::AAAA("2001:db8::f00:baa9".parse().unwrap()),
        );
        check(
            &zsk,
            &sig(
                T::AAAA,
                2,
                38519,
                "nLcpFuXdT35AcE+EoafOUkl69KB+/e56XmFKkewXG2IadYLKAOBIoR5+VoQV3XgTcofTJNsh
             1rnF6Eav2zpZB3byI6yo2bwY8MNkr4A7cL9TcMmDwV/hWFKsbGBsj8xSCN/caEL2CWY/5XP2
             sZM6QjBBLmukH30+w1z3h8PUP2o=",
            ),
            &[&aaaa],
        );
    }
}
