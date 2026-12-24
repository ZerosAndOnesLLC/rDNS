use super::key_cache::KeyCache;
use super::trust_anchor::TrustAnchors;
#[cfg(test)]
use super::trust_anchor::ValidationStatus;
use super::verify::Clock;
use crate::protocol::name::DnsName;
use std::sync::Arc;

/// Default tolerance on RRSIG inception / expiration.
pub const DEFAULT_CLOCK_SKEW_SECS: u64 = 300;

/// Names that are negative trust anchors by default
/// (`dnssec_builtin_insecure_domains`, plan M3): special-use and private
/// names the public DNS proves nonexistent (or never delegates), which
/// local servers commonly answer. Validating them would turn every such
/// private answer into SERVFAIL. See [`builtin_insecure_domains`] for the
/// full list, which adds the private reverse ranges.
const BUILTIN_INSECURE_NAMES: &[&str] = &[
    // RFC 6761 / 6762 special-use names.
    "local",
    "localhost",
    "invalid",
    "test",
    // RFC 8375 home networks; ICANN's private-use TLD (2024).
    "home.arpa",
    "internal",
    // Never delegated in practice (ICANN name-collision deferral for
    // home / corp / mail; `lan` is the common router default).
    "lan",
    "home",
    "corp",
    "mail",
    // Reverse zones of private and special address space: RFC 1918
    // 10/8 and 192.168/16, RFC 3927 link-local, RFC 4193 ULA (fc00::/7),
    // RFC 4291 link-local (fe80::/10). 172.16/12 and RFC 6598 100.64/10
    // are generated below.
    "10.in-addr.arpa",
    "168.192.in-addr.arpa",
    "254.169.in-addr.arpa",
    "c.f.ip6.arpa",
    "d.f.ip6.arpa",
    "8.e.f.ip6.arpa",
    "9.e.f.ip6.arpa",
    "a.e.f.ip6.arpa",
    "b.e.f.ip6.arpa",
];

/// The built-in negative trust anchors.
pub fn builtin_insecure_domains() -> Vec<String> {
    let mut names: Vec<String> = BUILTIN_INSECURE_NAMES
        .iter()
        .map(|s| (*s).to_string())
        .collect();
    names.extend((16..=31).map(|o| format!("{o}.172.in-addr.arpa")));
    names.extend((64..=127).map(|o| format!("{o}.100.in-addr.arpa")));
    names
}

/// No correct clock reads earlier than this (2026-12-01T00:00:00Z, before
/// this code was written). A clock behind it — typically a board without
/// an RTC before NTP sync — would make every signature look not yet valid.
const EARLIEST_PLAUSIBLE_TIME: u64 = 1_796_083_200;

/// Whether a system clock reading of `now` (Unix seconds) is certainly
/// wrong.
pub fn clock_is_implausible(now: u64) -> bool {
    now < EARLIEST_PLAUSIBLE_TIME
}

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
            allow_sha1: true,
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
        // Configured NTAs, forward zones that opted out of validation,
        // and (unless switched off) the built-in private names.
        let builtin = if cfg.dnssec_builtin_insecure_domains {
            builtin_insecure_domains()
        } else {
            Vec::new()
        };
        let opted_out = cfg
            .forward_zones
            .iter()
            .filter(|z| !z.dnssec)
            .map(|z| z.name.as_str());
        let mut insecure_domains: Vec<DnsName> = Vec::new();
        for d in cfg
            .insecure_domains
            .iter()
            .map(String::as_str)
            .chain(opted_out)
            .chain(builtin.iter().map(String::as_str))
        {
            let name = DnsName::from_str(d)
                .map_err(|e| anyhow::anyhow!("insecure_domains: bad name {d:?}: {e}"))?;
            if !insecure_domains.contains(&name) {
                insecure_domains.push(name);
            }
        }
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

    /// Log loudly at startup when the system clock can't be right: every
    /// signed answer would be Bogus (SERVFAIL), including the NTP server's
    /// name (plan M3).
    pub fn warn_if_clock_wrong(&self) {
        let now = self.clock().now;
        if clock_is_implausible(now) {
            tracing::error!(
                unix_time = now,
                "System clock is set before 2026-12-01: DNSSEC signatures will not validate \
                 and signed names will answer SERVFAIL until the clock is fixed. Give NTP a \
                 static server address or add its domain to insecure_domains."
            );
        }
    }

    /// The negative trust anchors in force.
    pub fn insecure_domains(&self) -> &[DnsName] {
        &self.inner.settings.insecure_domains
    }

    /// Whether `name` is under a negative trust anchor.
    pub fn nta_covers(&self, name: &DnsName) -> bool {
        self.inner
            .settings
            .insecure_domains
            .iter()
            .any(|d| name.is_subdomain_of(d))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn implausible_clock() {
        assert!(clock_is_implausible(0));
        assert!(clock_is_implausible(1_700_000_000));
        assert!(!clock_is_implausible(EARLIEST_PLAUSIBLE_TIME));
        let now = Clock::system(0).now;
        assert!(!clock_is_implausible(now), "this machine's clock: {now}");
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
        let cfg = crate::config::Config::parse(
            "[server]\nmode = \"resolver\"\n[resolver]\ndnssec = true\ninsecure_domains = [\"lan\", \"corp.example\"]\n\
             dnssec_clock_skew_secs = 60\ndnssec_allow_sha1 = false\n",
        )
        .unwrap();
        let s = ValidatorSettings::from_config(&cfg.resolver).unwrap();
        assert!(s.enabled && !s.allow_sha1);
        assert_eq!(s.clock_skew_secs, 60);
        // "lan" is also built in: listed once.
        assert_eq!(
            s.insecure_domains.len(),
            1 + builtin_insecure_domains().len()
        );
        assert_eq!(s.anchors.closest(&DnsName::root()).unwrap().1.len(), 2);
        let v = DnssecValidator::with_settings(s);
        let name = |x: &str| DnsName::from_str(x).unwrap();
        for private in [
            "printer.lan",
            "nas.home.arpa",
            "5.0.168.192.in-addr.arpa",
            "1.0.20.172.in-addr.arpa",
            "9.9.100.100.in-addr.arpa",
            "x.corp.example",
        ] {
            assert!(v.nta_covers(&name(private)), "{private}");
        }
        for public in [
            "example.com",
            "1.0.32.172.in-addr.arpa",
            "1.1.128.100.in-addr.arpa",
            "corp.example.com",
        ] {
            assert!(!v.nta_covers(&name(public)), "{public}");
        }

        // Builtins off; a forward zone opting out of validation.
        let cfg = crate::config::Config::parse(
            "[server]\nmode = \"resolver\"\n[resolver]\ndnssec = true\n\
             dnssec_builtin_insecure_domains = false\n\
             [[resolver.forward_zones]]\nname = \"corp.example.com\"\nforwarders = [\"10.0.0.1\"]\ndnssec = false\n\
             [[resolver.forward_zones]]\nname = \"signed.example.com\"\nforwarders = [\"10.0.0.2\"]\n",
        )
        .unwrap();
        let v =
            DnssecValidator::with_settings(ValidatorSettings::from_config(&cfg.resolver).unwrap());
        assert!(v.nta_covers(&name("db.corp.example.com")));
        assert!(!v.nta_covers(&name("www.signed.example.com")));
        assert!(!v.nta_covers(&name("printer.lan")));

        let cfg = crate::config::Config::parse(
            "[server]\nmode = \"resolver\"\n[resolver]\ntrust_anchor_file = \"/nonexistent/anchors\"\n",
        )
        .unwrap();
        assert!(ValidatorSettings::from_config(&cfg.resolver).is_err());
    }

    /// User-facing docs and example configs, checked by
    /// `docs_describe_validation_as_opt_in`.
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
        ("docs/dnssec.md", include_str!("../../docs/dnssec.md")),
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

    /// Guard against the false-assurance bug (GHSA-wgf7-v5qj-7wmc) coming
    /// back in another form: validation exists but is opt-in in this
    /// release, so no user-facing doc may say it is on by default, the
    /// shipped example config must not turn it on (how-to snippets in the
    /// docs may), and the main docs must call it opt-in.
    #[test]
    fn docs_describe_validation_as_opt_in() {
        const ON_BY_DEFAULT: &[&str] = &[
            "validated by default",
            "validation by default",
            "on by default",
            "enabled by default",
            "defaults to true",
            "default: true",
        ];
        let mut problems = Vec::new();
        for (file, text) in USER_DOCS {
            let lower = text.to_lowercase();
            for (n, line) in lower.lines().enumerate() {
                // Lines about other resolvers (Unbound validates by
                // default) are not claims about rDNS.
                if (line.contains("dnssec") || line.contains("validat"))
                    && !line.contains("unbound")
                {
                    for claim in ON_BY_DEFAULT {
                        if line.contains(claim) && !line.contains("not on by default") {
                            problems.push(format!("{file}:{}: says {claim:?}", n + 1));
                        }
                    }
                }
                let compact: String = line.chars().filter(|c| !c.is_whitespace()).collect();
                if *file == "rdns.toml.example" && compact.starts_with("dnssec=true") {
                    problems.push(format!("{file}:{}: config turns validation on", n + 1));
                }
            }
        }
        for (file, text) in USER_DOCS
            .iter()
            .filter(|(f, _)| ["README.md", "SECURITY.md", "docs/dnssec.md"].contains(f))
        {
            if !text.to_lowercase().contains("opt-in") {
                problems.push(format!("{file}: doesn't describe validation as opt-in"));
            }
        }
        assert!(
            problems.is_empty(),
            "docs must describe DNSSEC validation as opt-in:\n{}",
            problems.join("\n")
        );
    }

    /// The docs must not promise privacy features that don't exist: QNAME
    /// minimization (#134) and encrypted upstream queries.
    #[test]
    fn docs_do_not_claim_missing_privacy_features() {
        for (file, text) in USER_DOCS {
            for (n, line) in text.to_lowercase().lines().enumerate() {
                let at = format!("{file}:{}: {line}", n + 1);
                assert!(
                    !(line.contains("qname") && line.contains("minimi"))
                        || line.contains("not implemented"),
                    "{at}"
                );
                assert!(!line.contains("encrypted queries to upstream"), "{at}");
            }
        }
    }
}
