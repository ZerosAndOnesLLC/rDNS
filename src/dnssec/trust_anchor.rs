use super::algorithms::{Algorithm, DigestType};
use super::crypto::ds_matches;
use super::records::{Dnskey, Ds};
use crate::protocol::name::DnsName;

/// Root trust anchors (DS digests), from
/// <https://data.iana.org/root-anchors/root-anchors.xml>.
///
/// Not yet used: rDNS does not perform DNSSEC validation
/// (see `dnssec::VALIDATION_IMPLEMENTED`). RFC 5011 rollover is not
/// implemented either; update this list when IANA publishes a new KSK.
pub fn root_trust_anchors() -> Vec<TrustAnchor> {
    [
        // Root KSK-2017 (Key Tag 20326), valid from 2017-02-02
        (
            20326,
            "E06D44B80B8F1D39A95C0B0D7C65D08458E880409BBC683457104237C7F8EC8D",
        ),
        // Root KSK-2024 (Key Tag 38696), valid from 2024-07-18
        (
            38696,
            "683D2D0ACB8C9B712A1948B27F741219298D0A450D612C483AF444A4C0FB2B16",
        ),
    ]
    .into_iter()
    .map(|(key_tag, hex)| TrustAnchor {
        owner: DnsName::root(),
        ds: Ds {
            key_tag,
            algorithm: Algorithm::RsaSha256,
            digest_type: DigestType::Sha256,
            digest: decode_hex(hex),
        },
    })
    .collect()
}

/// Decode a compile-time hex constant (panics on bad input, which the
/// tests would catch before any build ships).
fn decode_hex(hex: &str) -> Vec<u8> {
    (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).expect("valid hex constant"))
        .collect()
}

/// A trust anchor: a DS record for a zone that is trusted without a parent.
#[derive(Debug, Clone)]
pub struct TrustAnchor {
    pub owner: DnsName,
    pub ds: Ds,
}

impl TrustAnchor {
    /// Whether `key` (published at this anchor's owner) is the key the
    /// anchor names: matching key tag, algorithm and DS digest, and a zone
    /// key that is not revoked.
    pub fn matches_key(&self, key: &Dnskey) -> bool {
        key.protocol == super::algorithms::DNSKEY_PROTOCOL
            && key.is_zone_key()
            && !key.is_revoked()
            && ds_matches(&self.ds, &self.owner, key)
    }
}

/// DNSSEC validation status for a response.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ValidationStatus {
    /// Signatures validated successfully
    Secure,
    /// No DNSSEC records present (unsigned zone)
    Insecure,
    /// Validation attempted but failed
    Bogus,
    /// Validation could not be performed (missing data)
    Indeterminate,
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The root KSKs as published in the root zone (`dig . DNSKEY`).
    const ROOT_KSKS: [&str; 2] = [
        "AwEAAaz/tAm8yTn4Mfeh5eyI96WSVexTBAvkMgJzkKTOiW1vkIbzxeF3+/4RgWOq7HrxRixHlFlExOLAJr5emLvN7SWXgnLh4+B5xQlNVz8Og8kvArMtNROxVQuCaSnIDdD5LKyWbRd2n9WGe2R8PzgCmr3EgVLrjyBxWezF0jLHwVN8efS3rCj/EWgvIWgb9tarpVUDK/b58Da+sqqls3eNbuv7pr+eoZG+SrDK6nWeL3c6H5Apxz7LjVc1uTIdsIXxuOLYA4/ilBmSVIzuDWfdRUfhHdY6+cn8HFRm+2hM8AnXGXws9555KrUB5qihylGa8subX2Nn6UwNR1AkUTV74bU=",
        "AwEAAa96jeuknZlaeSrvyAJj6ZHv28hhOKkx3rLGXVaC6rXTsDc449/cidltpkyGwCJNnOAlFNKF2jBosZBU5eeHspaQWOmOElZsjICMQMC3aeHbGiShvZsx4wMYSjH8e7Vrhbu6irwCzVBApESjbUdpWWmEnhathWu1jo+siFUiRAAxm9qyJNg/wOZqqzL/dL/q8PkcRU5oUKEpUge71M3ej2/7CPqpdVwuMoTvoB+ZOT4YeGyxMvHmbrxlFzGOHOijtzN+u1TQNatX2XBuzZNQ1K+s2CXkPIZo7s6JgZyvaBevYtxPvYLw4z9mR7K2vaF18UYH9Z9GNUUeayffKC73PYc=",
    ];

    fn root_ksk(b64: &str) -> Dnskey {
        Dnskey {
            flags: 257,
            protocol: 3,
            algorithm: Algorithm::RsaSha256,
            public_key: crate::dnssec::test_util::base64(b64),
        }
    }

    #[test]
    fn root_anchors_match_the_published_root_ksks() {
        let anchors = root_trust_anchors();
        let mut tags: Vec<u16> = anchors.iter().map(|a| a.ds.key_tag).collect();
        tags.sort_unstable();
        assert_eq!(tags, [20326, 38696], "KSK-2017 and KSK-2024");
        for b64 in ROOT_KSKS {
            let key = root_ksk(b64);
            let matching: Vec<_> = anchors.iter().filter(|a| a.matches_key(&key)).collect();
            assert_eq!(matching.len(), 1, "key tag {}", key.key_tag());
            assert_eq!(matching[0].ds.key_tag, key.key_tag());
            // The anchors are 2048-bit RSA keys we can actually verify with.
            assert!(crate::dnssec::crypto::PublicKey::from_dnskey(&key, false).is_ok());
        }
    }

    #[test]
    fn anchor_rejects_altered_revoked_or_non_zone_keys() {
        let anchor = &root_trust_anchors()[0];
        let good = root_ksk(ROOT_KSKS[0]);
        let good = if anchor.matches_key(&good) {
            good
        } else {
            root_ksk(ROOT_KSKS[1])
        };
        assert!(anchor.matches_key(&good));
        let mut altered = good.clone();
        *altered.public_key.last_mut().unwrap() ^= 1;
        assert!(!anchor.matches_key(&altered));
        let mut revoked = good.clone();
        revoked.flags |= super::super::algorithms::DNSKEY_FLAG_REVOKE;
        assert!(!anchor.matches_key(&revoked));
        let mut not_zone = good.clone();
        not_zone.flags &= !super::super::algorithms::DNSKEY_FLAG_ZONE_KEY;
        assert!(!anchor.matches_key(&not_zone));
        let mut bad_protocol = good;
        bad_protocol.protocol = 2;
        assert!(!anchor.matches_key(&bad_protocol));
    }
}
