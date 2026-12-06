use serde::Deserialize;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use tracing_appender::non_blocking::WorkerGuard;
use tracing_subscriber::{EnvFilter, fmt};

#[derive(Debug, Clone, Deserialize)]
pub struct Config {
    pub server: ServerConfig,

    #[serde(default)]
    pub listeners: ListenersConfig,

    #[serde(default)]
    pub cache: CacheConfig,

    #[serde(default)]
    pub resolver: ResolverConfig,

    #[serde(default)]
    pub authoritative: AuthoritativeConfig,

    #[serde(default)]
    pub control: ControlConfig,

    #[serde(default)]
    pub metrics: MetricsConfig,

    #[serde(default)]
    pub logging: LoggingConfig,

    #[serde(default)]
    pub security: SecurityConfig,

    #[serde(default)]
    pub rpz: RpzConfig,

    #[serde(default)]
    pub edns: EdnsConfig,
}

#[derive(Debug, Clone, Deserialize)]
pub struct EdnsConfig {
    /// UDP payload size we advertise on OPT records — both on responses
    /// (telling clients how big an answer they can send us over UDP) and on
    /// outbound recursive queries (telling upstreams how big a response we
    /// can receive). 1232 is the DNS Flag Day 2020 recommendation. Values
    /// below 512 are clamped — RFC 6891 requires an EDNS responder to
    /// accept at least 512.
    #[serde(default = "default_edns_udp_payload_size")]
    pub udp_payload_size: u16,
}

impl Default for EdnsConfig {
    fn default() -> Self {
        Self {
            udp_payload_size: default_edns_udp_payload_size(),
        }
    }
}

fn default_edns_udp_payload_size() -> u16 {
    crate::protocol::edns::DEFAULT_UDP_PAYLOAD_SIZE
}

#[derive(Debug, Clone, Deserialize)]
pub struct ServerConfig {
    pub mode: ServerMode,

    #[serde(default = "default_user")]
    pub user: String,

    #[serde(default = "default_group")]
    pub group: String,

    #[serde(default = "default_pidfile")]
    pub pidfile: PathBuf,
}

#[derive(Debug, Clone, Copy, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum ServerMode {
    Resolver,
    Authoritative,
    Both,
}

#[derive(Debug, Clone, Deserialize)]
pub struct ListenersConfig {
    #[serde(default = "default_udp_addrs")]
    pub udp: Vec<SocketAddr>,

    #[serde(default = "default_tcp_addrs")]
    pub tcp: Vec<SocketAddr>,

    #[serde(default)]
    pub tls: Option<TlsListenerConfig>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct TlsListenerConfig {
    pub addresses: Vec<SocketAddr>,
    pub cert: PathBuf,
    pub key: PathBuf,
}

#[derive(Debug, Clone, Deserialize)]
pub struct CacheConfig {
    #[serde(default = "default_max_entries")]
    pub max_entries: usize,

    #[serde(default = "default_max_ttl")]
    pub max_ttl: u32,

    #[serde(default = "default_min_ttl")]
    pub min_ttl: u32,

    #[serde(default = "default_negative_ttl")]
    pub negative_ttl: u32,

    /// Serve-stale (RFC 8767): when enabled, expired cache entries are
    /// retained for `stale_max_ttl` seconds and returned to clients when
    /// upstream resolution fails.
    #[serde(default = "default_true")]
    pub serve_stale: bool,

    /// How long an expired entry remains eligible for serve-stale. RFC
    /// 8767 suggests 1-3 days.
    #[serde(default = "default_stale_max_ttl")]
    pub stale_max_ttl: u32,

    /// TTL sent to clients on stale answers. Small values (default 30 s,
    /// matching RFC 8767) make clients re-query soon.
    #[serde(default = "default_stale_answer_ttl")]
    pub stale_answer_ttl: u32,
}

#[derive(Debug, Clone, Deserialize)]
pub struct ResolverConfig {
    #[serde(default)]
    pub forwarders: Vec<String>,

    /// Request DNSSEC validation. Off by default, and rejected at load
    /// while validation is not implemented (see
    /// `dnssec::VALIDATION_IMPLEMENTED`): accepting it would promise
    /// protection rDNS does not provide.
    #[serde(default)]
    pub dnssec: bool,

    /// DNSSEC trust anchors (DS and/or DNSKEY records, zone-file syntax).
    /// Replaces the built-in IANA root anchors when set.
    #[serde(default)]
    pub trust_anchor_file: Option<PathBuf>,

    /// Negative trust anchors (RFC 7646): domains (and everything below
    /// them) that are never DNSSEC-validated. Use for private names that
    /// sit under a signed public parent (e.g. `corp.example.com` served
    /// only inside the network): the public parent proves they don't
    /// exist, so validated answers for them would be Bogus (SERVFAIL).
    #[serde(default)]
    pub insecure_domains: Vec<String>,

    /// Also treat the built-in special-use and private names as negative
    /// trust anchors (`dnssec::validator::BUILTIN_INSECURE_DOMAINS`:
    /// `local`, `home.arpa`, `internal`, `lan`, RFC 1918 / ULA reverse
    /// zones, …). The public DNS proves these don't exist, so a private
    /// server answering them would otherwise be Bogus.
    #[serde(default = "default_true")]
    pub dnssec_builtin_insecure_domains: bool,

    /// Tolerance, in seconds, on RRSIG inception / expiration times.
    /// Validation depends on the system clock: a clock that is far off
    /// (e.g. a board without an RTC before NTP sync) makes every signed
    /// answer Bogus — including the NTP server's name, so the clock can't
    /// fix itself through this resolver. Give such hosts a static NTP
    /// address or an insecure_domains entry for the NTP pool's domain.
    #[serde(default = "default_dnssec_clock_skew_secs")]
    pub dnssec_clock_skew_secs: u64,

    /// Validate RSA/SHA-1 signatures (algorithms 5 and 7). Default true,
    /// as in Unbound and BIND (RFC 8624 still requires validators to
    /// support them; zones such as pir.org still sign with them). False:
    /// zones signed only with them are treated as unsigned (Insecure).
    #[serde(default = "default_true")]
    pub dnssec_allow_sha1: bool,

    #[serde(default = "default_true")]
    pub qname_minimization: bool,

    #[serde(default = "default_max_recursion_depth")]
    pub max_recursion_depth: u8,

    /// Per-domain forwarding: queries matching a zone name are forwarded
    /// to zone-specific upstream servers instead of the global forwarders.
    #[serde(default)]
    pub forward_zones: Vec<ForwardZoneConfig>,

    /// DNS64 (RFC 6147): when a AAAA query yields an empty NoError answer,
    /// re-resolve the name for A and synthesize AAAA records by embedding
    /// the IPv4 in `dns64_prefix` (RFC 6052). Pair with a NAT64 translator
    /// configured for the same prefix.
    #[serde(default)]
    pub dns64: bool,

    /// IPv6 prefix used for DNS64 synthesis, `addr` or `addr/96` form.
    /// Default: the well-known prefix `64:ff9b::/96`. Only /96 is supported.
    #[serde(default = "default_dns64_prefix")]
    pub dns64_prefix: String,

    /// Wall-clock ceiling for a single client query's resolution. Applied
    /// uniformly across UDP/TCP/DoT listeners. Zero or unset → built-in
    /// per-transport defaults (UDP 3s, TCP/DoT 30s). Clients that time out
    /// under this ceiling will retry — keep it shorter than the stub
    /// resolver's first retry (5s on glibc/BSD libc) for UDP if you want
    /// the client retry to win over the server's slow answer.
    #[serde(default)]
    pub query_timeout_ms: u64,
}

/// Per-domain forwarding configuration.
#[derive(Debug, Clone, Deserialize)]
pub struct ForwardZoneConfig {
    /// Domain name to match (e.g. "corp.example.com").
    pub name: String,
    /// Upstream DNS servers for this domain (IP or IP:port).
    pub forwarders: Vec<String>,
    /// DNSSEC-validate answers for this zone (when `resolver.dnssec` is
    /// on). Default true. Set false for a private zone whose servers
    /// aren't part of the public chain of trust: the zone then becomes a
    /// negative trust anchor and is queried without DO, so servers that
    /// don't speak EDNS / DNSSEC still work.
    #[serde(default = "default_true")]
    pub dnssec: bool,
}

#[derive(Debug, Clone, Deserialize)]
pub struct AuthoritativeConfig {
    #[serde(default = "default_auth_source")]
    pub source: AuthSource,

    #[serde(default = "default_zone_dir")]
    pub directory: PathBuf,

    #[serde(default)]
    pub database: Option<DatabaseConfig>,
}

#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub enum AuthSource {
    ZoneFiles,
    Database,
    None,
}

#[derive(Debug, Clone, Deserialize)]
pub struct DatabaseConfig {
    pub connection: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct ControlConfig {
    #[serde(default = "default_control_socket")]
    pub socket: PathBuf,
}

#[derive(Debug, Clone, Deserialize)]
pub struct MetricsConfig {
    #[serde(default)]
    pub enabled: bool,

    #[serde(default = "default_metrics_addr")]
    pub address: SocketAddr,
}

#[derive(Debug, Clone, Deserialize)]
pub struct LoggingConfig {
    #[serde(default = "default_log_level")]
    pub level: String,

    #[serde(default = "default_log_format")]
    pub format: LogFormat,

    /// Emit one INFO line per resolved query (source, qname, qtype, rcode,
    /// transport). Off by default — busy resolvers can produce a lot of
    /// volume and operators should opt in.
    #[serde(default)]
    pub query_log: bool,
}

#[derive(Debug, Clone, Copy, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum LogFormat {
    Json,
    Text,
}

#[derive(Debug, Clone, Deserialize)]
pub struct SecurityConfig {
    #[serde(default = "default_true")]
    pub sandbox: bool,

    #[serde(default = "default_rate_limit")]
    pub rate_limit: u32,

    /// CIDR ranges allowed to make recursive queries.
    /// If empty, all sources are allowed (open resolver — not recommended for public-facing servers).
    /// Example: ["127.0.0.0/8", "::1/128", "10.0.0.0/8", "192.168.0.0/16"]
    #[serde(default)]
    pub allow_recursion: Vec<String>,
}

// --- Defaults ---

fn default_user() -> String {
    "rdns".into()
}
fn default_group() -> String {
    "rdns".into()
}
fn default_pidfile() -> PathBuf {
    "/var/run/rdns/rdns.pid".into()
}
fn default_udp_addrs() -> Vec<SocketAddr> {
    vec!["0.0.0.0:53".parse().unwrap(), "[::]:53".parse().unwrap()]
}
fn default_tcp_addrs() -> Vec<SocketAddr> {
    vec!["0.0.0.0:53".parse().unwrap(), "[::]:53".parse().unwrap()]
}
fn default_max_entries() -> usize {
    1_000_000
}
fn default_max_ttl() -> u32 {
    86400
}
fn default_min_ttl() -> u32 {
    60
}
fn default_negative_ttl() -> u32 {
    300
}
fn default_stale_max_ttl() -> u32 {
    86400 // 1 day, RFC 8767 suggests 1-3
}
fn default_stale_answer_ttl() -> u32 {
    30 // RFC 8767 §5
}
fn default_dnssec_clock_skew_secs() -> u64 {
    crate::dnssec::validator::DEFAULT_CLOCK_SKEW_SECS
}

fn default_true() -> bool {
    true
}
fn default_max_recursion_depth() -> u8 {
    30
}
fn default_dns64_prefix() -> String {
    "64:ff9b::/96".to_string() // RFC 6052 well-known prefix
}
fn default_auth_source() -> AuthSource {
    AuthSource::None
}
fn default_zone_dir() -> PathBuf {
    "/etc/rdns/zones".into()
}
fn default_control_socket() -> PathBuf {
    "/var/run/rdns/control.sock".into()
}
fn default_metrics_addr() -> SocketAddr {
    "127.0.0.1:9153".parse().unwrap()
}
fn default_log_level() -> String {
    "info".into()
}
fn default_log_format() -> LogFormat {
    LogFormat::Json
}
fn default_rate_limit() -> u32 {
    1000
}

// --- Default trait impls ---

impl Default for ListenersConfig {
    fn default() -> Self {
        Self {
            udp: default_udp_addrs(),
            tcp: default_tcp_addrs(),
            tls: None,
        }
    }
}

impl Default for CacheConfig {
    fn default() -> Self {
        Self {
            max_entries: default_max_entries(),
            max_ttl: default_max_ttl(),
            min_ttl: default_min_ttl(),
            negative_ttl: default_negative_ttl(),
            serve_stale: true,
            stale_max_ttl: default_stale_max_ttl(),
            stale_answer_ttl: default_stale_answer_ttl(),
        }
    }
}

impl Default for ResolverConfig {
    fn default() -> Self {
        Self {
            forwarders: Vec::new(),
            dnssec: false,
            trust_anchor_file: None,
            insecure_domains: Vec::new(),
            dnssec_builtin_insecure_domains: true,
            dnssec_clock_skew_secs: default_dnssec_clock_skew_secs(),
            dnssec_allow_sha1: true,
            qname_minimization: true,
            max_recursion_depth: 30,
            forward_zones: Vec::new(),
            dns64: false,
            dns64_prefix: default_dns64_prefix(),
            query_timeout_ms: 0,
        }
    }
}

impl Default for AuthoritativeConfig {
    fn default() -> Self {
        Self {
            source: AuthSource::None,
            directory: default_zone_dir(),
            database: None,
        }
    }
}

impl Default for ControlConfig {
    fn default() -> Self {
        Self {
            socket: default_control_socket(),
        }
    }
}

impl Default for MetricsConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            address: default_metrics_addr(),
        }
    }
}

impl Default for LoggingConfig {
    fn default() -> Self {
        Self {
            level: default_log_level(),
            format: LogFormat::Json,
            query_log: false,
        }
    }
}

impl Default for SecurityConfig {
    fn default() -> Self {
        Self {
            sandbox: true,
            rate_limit: default_rate_limit(),
            allow_recursion: Vec::new(),
        }
    }
}

/// Response Policy Zone configuration.
#[derive(Debug, Clone, Deserialize, Default)]
pub struct RpzConfig {
    /// RPZ zone files to load at startup.
    #[serde(default)]
    pub zones: Vec<RpzZoneConfig>,
}

/// A single RPZ zone file reference.
#[derive(Debug, Clone, Deserialize)]
pub struct RpzZoneConfig {
    /// Policy zone name (e.g. "rpz.local").
    pub name: String,
    /// Path to the RPZ zone file.
    pub file: PathBuf,
}

impl Config {
    pub fn load(path: &Path) -> anyhow::Result<Self> {
        let content = std::fs::read_to_string(path)
            .map_err(|e| anyhow::anyhow!("Failed to read config file {}: {}", path.display(), e))?;
        Self::parse(&content)
    }

    /// Parse and validate a config from TOML text.
    pub fn parse(content: &str) -> anyhow::Result<Self> {
        Self::parse_inner(content, false)
    }

    /// Test-only: like [`Config::parse`], but accepts `resolver.dnssec =
    /// true` before validation ships, so tests (e.g. the signed lab
    /// harness) can exercise the validating code paths. Not compiled into
    /// release builds, so users can't bypass the guard.
    #[cfg(test)]
    pub fn parse_allowing_unreleased_dnssec(content: &str) -> anyhow::Result<Self> {
        Self::parse_inner(content, true)
    }

    fn parse_inner(content: &str, allow_unreleased_dnssec: bool) -> anyhow::Result<Self> {
        let config: Config = toml::from_str(content)
            .map_err(|e| anyhow::anyhow!("Failed to parse config: {}", e))?;
        config.validate(allow_unreleased_dnssec)?;
        Ok(config)
    }

    /// Reject settings that would promise behaviour rDNS doesn't provide.
    fn validate(&self, allow_unreleased_dnssec: bool) -> anyhow::Result<()> {
        if self.resolver.dnssec
            && !crate::dnssec::VALIDATION_IMPLEMENTED
            && !allow_unreleased_dnssec
        {
            anyhow::bail!(
                "resolver.dnssec = true is not supported: rDNS does not yet \
                 perform DNSSEC validation and would serve unverified answers. \
                 Remove the setting or set resolver.dnssec = false. If you \
                 need DNSSEC validation, run a validating resolver \
                 (e.g. Unbound or BIND) upstream or in front of rDNS."
            );
        }
        Ok(())
    }
}

/// Initialise the tracing subscriber with a non-blocking writer.
///
/// Every `info!`/`debug!` goes through a bounded MPSC channel drained by a
/// dedicated background thread. When the channel fills, lines are dropped
/// instead of blocking the caller — DNS response paths must never stall on
/// log I/O. The returned `WorkerGuard` keeps the drain thread alive; it
/// must be bound to a `main`-lifetime variable (drop = flush + shutdown).
#[must_use = "drop the returned guard only when the process exits — losing it stops log output"]
pub fn init_logging(cfg: &LoggingConfig) -> WorkerGuard {
    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new(&cfg.level));

    let (writer, guard) = tracing_appender::non_blocking(std::io::stdout());

    match cfg.format {
        LogFormat::Json => {
            fmt()
                .json()
                .with_env_filter(filter)
                .with_writer(writer)
                .init();
        }
        LogFormat::Text => {
            fmt().with_env_filter(filter).with_writer(writer).init();
        }
    }

    guard
}

#[cfg(test)]
mod tests {
    use super::*;

    const MINIMAL: &str = "[server]\nmode = \"resolver\"\n";

    #[test]
    fn dnssec_defaults_off() {
        assert!(!ResolverConfig::default().dnssec);
        let cfg = Config::parse(MINIMAL).unwrap();
        assert!(!cfg.resolver.dnssec);
    }

    #[test]
    fn sha1_algorithms_validated_by_default() {
        assert!(ResolverConfig::default().dnssec_allow_sha1);
        assert!(Config::parse(MINIMAL).unwrap().resolver.dnssec_allow_sha1);
        let off =
            Config::parse(&format!("{MINIMAL}[resolver]\ndnssec_allow_sha1 = false\n")).unwrap();
        assert!(!off.resolver.dnssec_allow_sha1);
    }

    #[test]
    fn dnssec_false_is_accepted() {
        let cfg = Config::parse(&format!("{MINIMAL}[resolver]\ndnssec = false\n")).unwrap();
        assert!(!cfg.resolver.dnssec);
    }

    /// Regression guard: until signatures are actually verified, asking for
    /// DNSSEC validation must fail loudly instead of silently serving
    /// unverified data.
    #[test]
    fn dnssec_true_rejected_until_validation_implemented() {
        let res = Config::parse(&format!("{MINIMAL}[resolver]\ndnssec = true\n"));
        if crate::dnssec::VALIDATION_IMPLEMENTED {
            assert!(res.is_ok());
        } else {
            let err = res.unwrap_err().to_string();
            assert!(err.contains("resolver.dnssec"), "unexpected error: {err}");
        }
    }

    /// Tests can enable validation before it ships; normal parsing can't.
    #[test]
    fn test_only_parse_enables_dnssec() {
        let toml = format!("{MINIMAL}[resolver]\ndnssec = true\n");
        let cfg = Config::parse_allowing_unreleased_dnssec(&toml).unwrap();
        assert!(cfg.resolver.dnssec);
        assert_eq!(
            Config::parse(&toml).is_ok(),
            crate::dnssec::VALIDATION_IMPLEMENTED
        );
    }

    /// The shipped example config must load as-is.
    #[test]
    fn example_config_loads() {
        let example = include_str!("../rdns.toml.example");
        Config::parse(example).unwrap();
    }
}
