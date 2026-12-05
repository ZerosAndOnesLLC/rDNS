use super::trust_anchor::ValidationStatus;
use crate::protocol::message::Message;
use crate::protocol::record::RecordType;

/// Whether rDNS performs cryptographic DNSSEC validation (RRSIG verification
/// and a chain of trust from the root trust anchors).
///
/// While this is `false`, `resolver.dnssec = true` is rejected at config load
/// and the documentation must not claim validation. Tests enforce both, so
/// flipping this is the single switch that has to accompany a real
/// implementation.
pub const VALIDATION_IMPLEMENTED: bool = false;

/// DNSSEC response validator.
///
/// Not yet a validator: signatures are never verified, so it never returns
/// `Secure` or `Bogus`. See [`VALIDATION_IMPLEMENTED`].
#[derive(Clone)]
pub struct DnssecValidator {
    enabled: bool,
    /// Test-only: every response gets this status, so resolver paths for
    /// Secure / Bogus results can be exercised before the validator can
    /// produce them.
    #[cfg(test)]
    forced: Option<ValidationStatus>,
}

impl DnssecValidator {
    pub fn new(enabled: bool) -> Self {
        Self {
            enabled,
            #[cfg(test)]
            forced: None,
        }
    }

    /// Test-only: a validator that reports `status` for everything.
    #[cfg(test)]
    pub fn forced(status: ValidationStatus) -> Self {
        Self {
            enabled: true,
            forced: Some(status),
        }
    }

    /// Whether validation is switched on (drives DO/CD on upstream queries).
    pub fn is_enabled(&self) -> bool {
        self.enabled
    }

    /// Validate a DNS response.
    /// Returns the validation status and whether the AD (Authenticated Data) bit should be set.
    pub fn validate(&self, response: &Message) -> ValidationStatus {
        #[cfg(test)]
        if let Some(status) = self.forced {
            return status;
        }
        if !self.enabled {
            return ValidationStatus::Insecure;
        }

        // Check if response contains any DNSSEC records
        let has_rrsig = response
            .answers
            .iter()
            .any(|rr| rr.rtype == RecordType::RRSIG);

        if !has_rrsig {
            // No signatures — zone is unsigned or stripped
            return ValidationStatus::Insecure;
        }

        // DNSSEC cryptographic signature verification is not yet implemented.
        // Return Indeterminate for all signed responses to avoid false security.
        tracing::debug!(
            "DNSSEC validation not implemented — treating signed response as Indeterminate"
        );
        ValidationStatus::Indeterminate
    }

    /// Set the AD bit on a response based on validation status.
    pub fn set_ad_bit(response: &mut Message, status: ValidationStatus) {
        response.header.ad = status == ValidationStatus::Secure;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol::header::Header;
    use crate::protocol::name::DnsName;
    use crate::protocol::opcode::Opcode;
    use crate::protocol::rcode::Rcode;
    use crate::protocol::rdata::RData;
    use crate::protocol::record::{RecordClass, ResourceRecord};

    fn empty_response() -> Message {
        Message {
            header: Header {
                id: 1,
                qr: true,
                opcode: Opcode::Query,
                aa: false,
                tc: false,
                rd: true,
                ra: true,
                ad: false,
                cd: false,
                rcode: Rcode::NoError,
                qd_count: 0,
                an_count: 0,
                ns_count: 0,
                ar_count: 0,
            },
            questions: vec![],
            answers: vec![],
            authority: vec![],
            additional: vec![],
            edns: None,
        }
    }

    #[test]
    fn test_disabled_validator() {
        let validator = DnssecValidator::new(false);
        let response = empty_response();
        assert_eq!(validator.validate(&response), ValidationStatus::Insecure);
    }

    #[test]
    fn test_no_rrsig_insecure() {
        let validator = DnssecValidator::new(true);
        let mut response = empty_response();
        response.answers.push(ResourceRecord {
            name: DnsName::from_str("example.com").unwrap(),
            rtype: RecordType::A,
            rclass: RecordClass::IN,
            ttl: 300,
            rdata: RData::A(std::net::Ipv4Addr::new(1, 2, 3, 4)),
        });
        assert_eq!(validator.validate(&response), ValidationStatus::Insecure);
    }

    #[test]
    fn test_ad_bit_setting() {
        let mut response = empty_response();
        DnssecValidator::set_ad_bit(&mut response, ValidationStatus::Secure);
        assert!(response.header.ad);

        DnssecValidator::set_ad_bit(&mut response, ValidationStatus::Insecure);
        assert!(!response.header.ad);
    }

    /// An A record plus an RRSIG that expired in 2001 and carries random
    /// bytes as its signature — the shape of a forged/bogus answer.
    fn forged_signed_response() -> Message {
        let mut response = empty_response();
        let name = DnsName::from_str("www.signed.test").unwrap();
        response.answers.push(ResourceRecord {
            name: name.clone(),
            rtype: RecordType::A,
            rclass: RecordClass::IN,
            ttl: 300,
            rdata: RData::A(std::net::Ipv4Addr::new(192, 0, 2, 66)),
        });
        let mut sig = Vec::new();
        sig.extend_from_slice(&1u16.to_be_bytes()); // type covered: A
        sig.push(13); // algorithm: ECDSAP256SHA256
        sig.push(2); // labels
        sig.extend_from_slice(&300u32.to_be_bytes()); // original TTL
        sig.extend_from_slice(&1_000_000_000u32.to_be_bytes()); // expiration (2001)
        sig.extend_from_slice(&990_000_000u32.to_be_bytes()); // inception
        sig.extend_from_slice(&12345u16.to_be_bytes()); // key tag
        sig.extend_from_slice(b"\x06signed\x04test\x00"); // signer
        sig.extend_from_slice(&[0xAB; 64]); // garbage signature
        response.answers.push(ResourceRecord {
            name,
            rtype: RecordType::RRSIG,
            rclass: RecordClass::IN,
            ttl: 300,
            rdata: RData::Raw {
                type_code: RecordType::RRSIG.into(),
                data: sig,
            },
        });
        response
    }

    /// Regression guard: without real signature verification the validator
    /// must never report `Secure`, and so must never set the AD bit — for an
    /// unsigned answer, a stripped answer, or a forged signed answer.
    #[test]
    fn unverified_responses_never_secure_or_ad() {
        let validator = DnssecValidator::new(true);
        for mut response in [empty_response(), forged_signed_response()] {
            let status = validator.validate(&response);
            assert_ne!(status, ValidationStatus::Secure);
            DnssecValidator::set_ad_bit(&mut response, status);
            assert!(!response.header.ad, "AD set on an unverified response");
        }
    }

    /// When real validation lands, this test must be replaced by one that
    /// asserts the forged response is `Bogus` (and is answered SERVFAIL).
    #[test]
    fn forged_signature_is_not_validated_yet() {
        const {
            assert!(
                !VALIDATION_IMPLEMENTED,
                "DNSSEC validation is marked implemented: replace this test with \
             Bogus/SERVFAIL tests for expired, corrupted and stripped signatures"
            )
        };
        let status = DnssecValidator::new(true).validate(&forged_signed_response());
        assert_eq!(status, ValidationStatus::Indeterminate);
    }

    /// User-facing docs and example configs, checked by
    /// `docs_do_not_claim_validation`.
    const USER_DOCS: &[(&str, &str)] = &[
        ("README.md", include_str!("../../README.md")),
        ("SECURITY.md", include_str!("../../SECURITY.md")),
        ("CONTRIBUTING.md", include_str!("../../CONTRIBUTING.md")),
        ("rdns.toml.example", include_str!("../../rdns.toml.example")),
        ("docs/index.md", include_str!("../../docs/index.md")),
        ("docs/features.md", include_str!("../../docs/features.md")),
        ("docs/use-cases.md", include_str!("../../docs/use-cases.md")),
        ("docs/install.md", include_str!("../../docs/install.md")),
        ("docs/docs.md", include_str!("../../docs/docs.md")),
        ("docs/compare.md", include_str!("../../docs/compare.md")),
        ("docs/_config.yml", include_str!("../../docs/_config.yml")),
        (
            "docs/_data/compare.yml",
            include_str!("../../docs/_data/compare.yml"),
        ),
        (
            "docs/_includes/jsonld/faqpage.html",
            include_str!("../../docs/_includes/jsonld/faqpage.html"),
        ),
    ];

    /// Regression guard for the false-assurance bug: while validation is
    /// unimplemented, no user-facing doc may claim it or show a config that
    /// enables it (such a config would also fail to load).
    #[test]
    fn docs_do_not_claim_validation() {
        if VALIDATION_IMPLEMENTED {
            return;
        }
        const CLAIMS: &[&str] = &[
            "chain of trust verification",
            "verifies the chain",
            "validated by default",
            "full dnssec validation",
            "dnssec validation, and",
            "dnssec validation, caching",
            "dnssec, rpz",
            "dnssec, dot",
            "with dnssec and dot",
            "dnssec validation\n    values: [\"yes\"",
        ];
        let mut problems = Vec::new();
        for (file, text) in USER_DOCS {
            let lower = text.to_lowercase();
            for claim in CLAIMS {
                if lower.contains(claim) {
                    problems.push(format!("{file}: claims DNSSEC validation ({claim:?})"));
                }
            }
            for (n, line) in lower.lines().enumerate() {
                let compact: String = line.chars().filter(|c| !c.is_whitespace()).collect();
                if compact.starts_with("dnssec=true") {
                    problems.push(format!("{file}:{}: enables resolver.dnssec", n + 1));
                }
            }
        }
        assert!(
            problems.is_empty(),
            "docs claim DNSSEC validation, which is not implemented:\n{}",
            problems.join("\n")
        );
    }
}
