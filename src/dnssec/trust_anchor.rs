use super::algorithms::{Algorithm, DnskeyData};

/// Root trust anchor keys (DS digests), from
/// <https://data.iana.org/root-anchors/root-anchors.xml>.
///
/// Not yet used: rDNS does not perform DNSSEC validation
/// (see `dnssec::VALIDATION_IMPLEMENTED`). RFC 5011 rollover is not
/// implemented either; update this list when IANA publishes a new KSK.
pub fn root_trust_anchors() -> Vec<TrustAnchor> {
    vec![
        // Root KSK-2017 (Key Tag 20326), valid from 2017-02-02
        TrustAnchor {
            key_tag: 20326,
            algorithm: Algorithm::RsaSha256,
            digest_hex: "E06D44B80B8F1D39A95C0B0D7C65D08458E880409BBC683457104237C7F8EC8D"
                .to_string(),
        },
        // Root KSK-2024 (Key Tag 38696), valid from 2024-07-18
        TrustAnchor {
            key_tag: 38696,
            algorithm: Algorithm::RsaSha256,
            digest_hex: "683D2D0ACB8C9B712A1948B27F741219298D0A450D612C483AF444A4C0FB2B16"
                .to_string(),
        },
    ]
}

/// A trust anchor — a known-good DNSKEY or DS digest for the root zone.
#[derive(Debug, Clone)]
pub struct TrustAnchor {
    pub key_tag: u16,
    pub algorithm: Algorithm,
    /// SHA-256 digest of the DNSKEY (hex-encoded)
    pub digest_hex: String,
}

impl TrustAnchor {
    /// Verify that a DNSKEY matches this trust anchor.
    pub fn matches_key(&self, key: &DnskeyData) -> bool {
        if key.key_tag() != self.key_tag {
            return false;
        }
        if key.algorithm != self.algorithm {
            return false;
        }
        // Verify the key is a KSK
        if !key.is_ksk() {
            return false;
        }
        // Verify the public key has reasonable length for the algorithm
        // RSA-2048 keys are ~256 bytes, RSA-4096 are ~512 bytes
        match key.algorithm {
            Algorithm::RsaSha256 | Algorithm::RsaSha512 => {
                if key.public_key.len() < 128 || key.public_key.len() > 1024 {
                    return false;
                }
            }
            Algorithm::EcdsaP256Sha256 => {
                if key.public_key.len() != 64 {
                    return false;
                }
            }
            Algorithm::EcdsaP384Sha384 => {
                if key.public_key.len() != 96 {
                    return false;
                }
            }
            Algorithm::Ed25519 => {
                if key.public_key.len() != 32 {
                    return false;
                }
            }
            _ => return false,
        }
        // NOTE: Full digest verification requires SHA-256 computation.
        // This will be implemented when cryptographic DNSSEC validation is added.
        true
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

    #[test]
    fn test_root_trust_anchors() {
        let anchors = root_trust_anchors();
        let tags: Vec<u16> = anchors.iter().map(|a| a.key_tag).collect();
        // KSK-2017 and KSK-2024 must both be present.
        assert!(tags.contains(&20326), "missing root KSK-2017");
        assert!(tags.contains(&38696), "missing root KSK-2024");
        for a in &anchors {
            assert_eq!(a.algorithm, Algorithm::RsaSha256);
            assert_eq!(a.digest_hex.len(), 64, "SHA-256 digest must be 32 bytes");
            assert!(a.digest_hex.chars().all(|c| c.is_ascii_hexdigit()));
        }
    }
}
