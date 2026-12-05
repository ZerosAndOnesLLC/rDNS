use super::key_cache::KeyCache;
use super::trust_anchor::{TrustAnchors, ValidationStatus};
use super::verify::Clock;
use crate::protocol::message::Message;
use crate::protocol::name::DnsName;
use std::sync::Arc;

/// Whether rDNS performs cryptographic DNSSEC validation (RRSIG verification
/// and a chain of trust from the root trust anchors).
///
/// While this is `false`, `resolver.dnssec = true` is rejected at config load
/// and the documentation must not claim validation. Tests enforce both, so
/// flipping this is the single switch that has to accompany a real
/// implementation.
pub const VALIDATION_IMPLEMENTED: bool = false;

/// Default tolerance on RRSIG inception / expiration.
pub const DEFAULT_CLOCK_SKEW_SECS: u64 = 300;

/// Validator configuration.
#[derive(Debug, Clone)]
pub struct ValidatorSettings {
    pub enabled: bool,
    /// Validate RSA/SHA-1 (algorithms 5 and 7); otherwise they count as
    /// unsupported (`dnssec_allow_sha1`).
    pub allow_sha1: bool,
    pub clock_skew_secs: u64,
    pub anchors: TrustAnchors,
    /// Negative trust anchors (RFC 7646): names at or below these are
    /// never validated (answered as Insecure).
    pub insecure_domains: Vec<DnsName>,
}

impl ValidatorSettings {
    #[cfg(test)]
    pub fn disabled() -> Self {
        Self {
            enabled: false,
            allow_sha1: false,
            clock_skew_secs: DEFAULT_CLOCK_SKEW_SECS,
            anchors: TrustAnchors::builtin(),
            insecure_domains: Vec::new(),
        }
    }

    #[cfg(test)]
    pub fn enabled() -> Self {
        Self {
            enabled: true,
            ..Self::disabled()
        }
    }

    /// Settings from the `[resolver]` section.
    pub fn from_config(cfg: &crate::config::ResolverConfig) -> anyhow::Result<Self> {
        let anchors = match &cfg.trust_anchor_file {
            Some(path) => TrustAnchors::from_file(path)?,
            None => TrustAnchors::builtin(),
        };
        let insecure_domains = cfg
            .insecure_domains
            .iter()
            .map(|d| {
                DnsName::from_str(d)
                    .map_err(|e| anyhow::anyhow!("insecure_domains: bad name {d:?}: {e}"))
            })
            .collect::<anyhow::Result<_>>()?;
        Ok(Self {
            enabled: cfg.dnssec,
            allow_sha1: cfg.dnssec_allow_sha1,
            clock_skew_secs: cfg.dnssec_clock_skew_secs,
            anchors,
            insecure_domains,
        })
    }
}

/// DNSSEC validation state shared by the resolver: settings and the key
/// cache. The chain-of-trust walk and answer validation live in
/// `resolver::chain`, because they fetch DS / DNSKEY records.
#[derive(Clone)]
pub struct DnssecValidator {
    inner: Arc<Inner>,
}

struct Inner {
    settings: ValidatorSettings,
    keys: KeyCache,
    /// Test-only: every response gets this status, so resolver paths for
    /// Secure / Bogus results can be exercised without a signed lab.
    #[cfg(test)]
    forced: Option<ValidationStatus>,
}

impl DnssecValidator {
    /// Built-in root anchors and default settings.
    #[cfg(test)]
    pub fn new(enabled: bool) -> Self {
        let settings = if enabled {
            ValidatorSettings::enabled()
        } else {
            ValidatorSettings::disabled()
        };
        Self::with_settings(settings)
    }

    pub fn with_settings(settings: ValidatorSettings) -> Self {
        Self {
            inner: Arc::new(Inner {
                settings,
                keys: KeyCache::new(),
                #[cfg(test)]
                forced: None,
            }),
        }
    }

    /// Test-only: a validator that reports `status` for everything.
    #[cfg(test)]
    pub fn forced(status: ValidationStatus) -> Self {
        Self {
            inner: Arc::new(Inner {
                settings: ValidatorSettings::enabled(),
                keys: KeyCache::new(),
                forced: Some(status),
            }),
        }
    }

    #[cfg(test)]
    pub fn forced_status(&self) -> Option<ValidationStatus> {
        self.inner.forced
    }

    /// Whether validation is switched on (drives DO/CD on upstream queries).
    pub fn is_enabled(&self) -> bool {
        self.inner.settings.enabled
    }

    pub fn allow_sha1(&self) -> bool {
        self.inner.settings.allow_sha1
    }

    pub fn clock(&self) -> Clock {
        Clock::system(self.inner.settings.clock_skew_secs)
    }

    pub fn anchors(&self) -> &TrustAnchors {
        &self.inner.settings.anchors
    }

    pub fn keys(&self) -> &KeyCache {
        &self.inner.keys
    }

    /// Whether `name` is under a negative trust anchor.
    pub fn nta_covers(&self, name: &DnsName) -> bool {
        self.inner
            .settings
            .insecure_domains
            .iter()
            .any(|d| name.is_subdomain_of(d))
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
    use crate::protocol::opcode::Opcode;
    use crate::protocol::rcode::Rcode;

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
    fn test_ad_bit_setting() {
        let mut response = empty_response();
        DnssecValidator::set_ad_bit(&mut response, ValidationStatus::Secure);
        assert!(response.header.ad);
        for status in [
            ValidationStatus::Insecure,
            ValidationStatus::Bogus,
            ValidationStatus::Indeterminate,
        ] {
            DnssecValidator::set_ad_bit(&mut response, status);
            assert!(!response.header.ad);
        }
    }

    #[test]
    fn negative_trust_anchors_cover_subdomains() {
        let v = DnssecValidator::with_settings(ValidatorSettings {
            insecure_domains: vec![DnsName::from_str("corp.example").unwrap()],
            ..ValidatorSettings::enabled()
        });
        let n = |s: &str| DnsName::from_str(s).unwrap();
        assert!(v.nta_covers(&n("corp.example")));
        assert!(v.nta_covers(&n("www.CORP.example")));
        assert!(!v.nta_covers(&n("example")));
        assert!(!v.nta_covers(&n("notcorp.example")));
    }

    #[test]
    fn settings_from_config() {
        let cfg = crate::config::Config::parse_allowing_unreleased_dnssec(
            "[server]\nmode = \"resolver\"\n[resolver]\ndnssec = true\ninsecure_domains = [\"lan\", \"corp.example\"]\n\
             dnssec_clock_skew_secs = 60\ndnssec_allow_sha1 = true\n",
        )
        .unwrap();
        let s = ValidatorSettings::from_config(&cfg.resolver).unwrap();
        assert!(s.enabled && s.allow_sha1);
        assert_eq!(s.clock_skew_secs, 60);
        assert_eq!(s.insecure_domains.len(), 2);
        assert_eq!(s.anchors.closest(&DnsName::root()).unwrap().1.len(), 2);

        let cfg = crate::config::Config::parse_allowing_unreleased_dnssec(
            "[server]\nmode = \"resolver\"\n[resolver]\ntrust_anchor_file = \"/nonexistent/anchors\"\n",
        )
        .unwrap();
        assert!(ValidatorSettings::from_config(&cfg.resolver).is_err());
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
