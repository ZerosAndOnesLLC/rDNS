use crate::cache::CacheStore;
use crate::cache::entry::{CacheEntry, CacheKey};
use crate::config::ForwardZoneConfig;
use crate::dnssec::{DnssecValidator, ValidationStatus, response};
use crate::protocol::edns::{self, EdnsOpt, EdnsOption};
use crate::protocol::message::Message;
use crate::protocol::name::DnsName;
use crate::protocol::rcode::Rcode;
use crate::protocol::record::{RecordClass, RecordType};
use crate::resolver::context::{ClientFlags, Fetch, LookupKey, QueryCtx, WaitCell};
use crate::resolver::delegation::DelegationCache;
use crate::resolver::forwarder::ForwarderPool;
use crate::resolver::infra::InfraCache;
use crate::resolver::iterator::{IterParams, NsAddressLookup};
use crate::resolver::metrics::ResolverMetrics;
use crate::resolver::transport::QueryFlags;
use std::collections::HashMap;
use std::future::Future;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::{OnceCell, watch};

/// Lifetime of a Bogus SERVFAIL entry (RFC 4035 §4.7 asks for a limit on
/// how long bad data is remembered; short so a fixed zone recovers fast).
const BOGUS_TTL: u32 = 60;

#[path = "answer.rs"]
mod answer;
/// The CNAME / DNAME chain walk the resolver follows, for RPZ to check the
/// same names.
pub(crate) use answer::chain_names;
#[path = "chain.rs"]
mod chain;

/// Longest CNAME chain followed for one query (recursion and DNS64).
const MAX_CNAME_HOPS: usize = 8;

/// Attempts (first send plus retransmits) to the pooled forwarder.
const MAX_POOL_ATTEMPTS: usize = 3;
/// No new attempt to the pooled forwarder with less time than this left:
/// it could not be answered.
const MIN_POOL_ATTEMPT: Duration = Duration::from_millis(50);

/// Apply the client's DNSSEC view to an answer of `status`: AD only for
/// Secure data and clients that sent DO or AD, CD echoed, and no DNSSEC
/// records for clients without DO (RFC 4035 §3.2, RFC 6840 §5.8). Replaces
/// the header flags, so none of the upstream's reach the client.
fn shape_for_client(
    client: ClientFlags,
    message: &mut Message,
    rtype: RecordType,
    status: ValidationStatus,
) {
    use crate::protocol::header::Header;
    use crate::protocol::opcode::Opcode;

    // The header is ours, never the upstream's: an authoritative server's
    // reply has AA set and RA clear (#130). Only the rcode carries over.
    message.header = Header {
        id: 0,
        qr: true,
        opcode: Opcode::Query,
        aa: false,
        tc: false,
        rd: true,
        ra: true,
        ad: response::ad_bit(status, client.dnssec),
        cd: client.cd,
        ..message.header
    };
    if !client.dnssec.dnssec_ok {
        response::strip_for_non_do(message, rtype);
    }
}

/// Minimum gap between "forward zone is Bogus" warnings for one zone.
const FORWARD_ZONE_BOGUS_LOG_INTERVAL: Duration = Duration::from_secs(60);

/// Validation state, for `rdns-control dnssec-status`.
#[derive(Debug, serde::Serialize)]
pub struct DnssecStatus {
    pub enabled: bool,
    pub trust_anchors: Vec<String>,
    pub insecure_domains: Vec<String>,
    pub key_cache: crate::resolver::metrics::KeyCacheStats,
    pub metrics: crate::resolver::metrics::MetricsSnapshot,
}

/// Outcome of DNS64 synthesis.
enum Dns64 {
    Synthesized(Vec<crate::protocol::record::ResourceRecord>),
    /// The A answer is DNSSEC-Bogus (EDE code): answer SERVFAIL.
    Bogus(u16),
    /// Nothing to synthesize from: keep the original answer.
    Nothing,
}

/// A resolution result with its DNSSEC validation status.
#[derive(Clone)]
pub(crate) struct Resolved {
    pub message: Message,
    pub status: ValidationStatus,
    /// Extended DNS Error info code (Bogus results).
    pub ede: Option<u16>,
}

/// What an in-flight fetch publishes to its joiners.
type Shared = Result<Resolved, Arc<str>>;

/// A fetch in progress, shared by every concurrent lookup of its key.
struct InFlight {
    rx: watch::Receiver<Option<Shared>>,
    /// The context running the fetch (for wait-for cycle detection).
    owner: Arc<WaitCell>,
}

type InFlightMap = parking_lot::Mutex<HashMap<LookupKey, Arc<InFlight>>>;

/// Removes the owner's in-flight entry when the fetch ends or is cancelled.
struct InFlightGuard<'a> {
    map: &'a InFlightMap,
    key: &'a LookupKey,
    entry: &'a Arc<InFlight>,
}

impl Drop for InFlightGuard<'_> {
    fn drop(&mut self) {
        let mut map = self.map.lock();
        if map
            .get(self.key)
            .is_some_and(|e| Arc::ptr_eq(e, self.entry))
        {
            map.remove(self.key);
        }
    }
}

/// Clears a context's published wait when the wait ends or is cancelled.
struct WaitingGuard<'a>(&'a Arc<WaitCell>);

impl Drop for WaitingGuard<'_> {
    fn drop(&mut self) {
        *self.0.waiting_on.lock() = None;
    }
}

/// Whether waiting on `target` would close a wait-for cycle back to `me`.
/// Follows owner → key it waits on → that key's owner …; an unexpectedly
/// long chain counts as a cycle (fetching independently is always safe).
fn wait_would_cycle(
    map: &HashMap<LookupKey, Arc<InFlight>>,
    target: &InFlight,
    me: &Arc<WaitCell>,
) -> bool {
    const MAX_CHAIN: usize = 32;
    let mut owner = target.owner.clone();
    for _ in 0..MAX_CHAIN {
        if owner.id == me.id {
            return true;
        }
        let Some(next_key) = owner.waiting_on.lock().clone() else {
            return false;
        };
        let Some(next) = map.get(&next_key) else {
            return false;
        };
        owner = next.owner.clone();
    }
    true
}

/// A parsed forward zone: zone name → upstream servers.
struct ForwardZone {
    /// The zone: it and every name below it (label-wise) are forwarded.
    name: DnsName,
    /// Upstream DNS servers for this zone.
    servers: Vec<SocketAddr>,
}

/// The main recursive resolver.
#[derive(Clone)]
pub struct Resolver {
    inner: Arc<ResolverInner>,
}

struct ResolverInner {
    cache: CacheStore,
    forwarders: Vec<SocketAddr>,
    root_hints: Vec<SocketAddr>,
    max_depth: u8,
    query_timeout: Duration,
    dnssec_validator: DnssecValidator,
    /// TTL sent to clients when we return a stale answer (RFC 8767 §5
    /// recommends a small value — default 30 s — so clients re-query
    /// soon and pick up fresh data once upstream recovers).
    stale_answer_ttl: u32,
    /// Lazily initialized forwarder pool (one per first forwarder)
    forwarder_pool: OnceCell<ForwarderPool>,
    /// Per-domain forwarding rules (most specific zone wins).
    forward_zones: Vec<ForwardZone>,
    /// DNS64 (RFC 6147) synthesis prefix; `None` disables synthesis.
    dns64_prefix: Option<std::net::Ipv6Addr>,
    /// Zone cuts learnt from referrals (iterative mode).
    delegations: DelegationCache,
    /// Per-server RTT and failures: server order and attempt timeouts.
    infra: InfraCache,
    /// Fetches in progress, for coalescing identical lookups.
    inflight: InFlightMap,
    /// Counters for Prometheus / rdns-control.
    metrics: ResolverMetrics,
    /// When each forward zone last logged a Bogus answer (rate limit).
    bogus_zone_logged: parking_lot::Mutex<HashMap<DnsName, std::time::Instant>>,
    /// Test lab: glue IP → mock server (see `IterParams::lab_addrs`).
    #[cfg(test)]
    lab_addrs: Option<HashMap<IpAddr, SocketAddr>>,
}

impl Resolver {
    pub fn new(
        cache: CacheStore,
        forwarders: Vec<SocketAddr>,
        max_depth: u8,
        dnssec_validator: DnssecValidator,
        qname_minimization: bool,
        stale_answer_ttl: u32,
    ) -> Self {
        if qname_minimization {
            tracing::warn!(
                "resolver.qname_minimization = true has no effect: QNAME minimization is not \
                 implemented yet, so upstream servers see full query names"
            );
        }
        Self {
            inner: Arc::new(ResolverInner {
                cache,
                forwarders,
                root_hints: super::iterator::root_hints(),
                max_depth,
                query_timeout: Duration::from_secs(5),
                dnssec_validator,
                stale_answer_ttl,
                forwarder_pool: OnceCell::new(),
                forward_zones: Vec::new(),
                dns64_prefix: None,
                delegations: DelegationCache::new(),
                infra: InfraCache::new(),
                inflight: InFlightMap::default(),
                metrics: ResolverMetrics::default(),
                bogus_zone_logged: parking_lot::Mutex::new(HashMap::new()),
                #[cfg(test)]
                lab_addrs: None,
            }),
        }
    }

    /// Create a resolver with per-domain forward zones.
    pub fn with_forward_zones(
        cache: CacheStore,
        forwarders: Vec<SocketAddr>,
        max_depth: u8,
        dnssec_validator: DnssecValidator,
        qname_minimization: bool,
        stale_answer_ttl: u32,
        zones: &[ForwardZoneConfig],
    ) -> Self {
        let forward_zones: Vec<ForwardZone> = zones
            .iter()
            .filter_map(|z| {
                let servers: Vec<SocketAddr> = z
                    .forwarders
                    .iter()
                    .filter_map(|s| {
                        if s.contains(':') {
                            s.parse().ok()
                        } else {
                            format!("{}:53", s).parse().ok()
                        }
                    })
                    .collect();
                if servers.is_empty() {
                    return None;
                }
                let name = match DnsName::from_str(&z.name) {
                    Ok(name) => name,
                    Err(e) => {
                        tracing::error!(zone = %z.name, error = %e, "Invalid forward zone name; ignored");
                        return None;
                    }
                };
                Some(ForwardZone { name, servers })
            })
            .collect();

        if !forward_zones.is_empty() {
            tracing::info!(count = forward_zones.len(), "Forward zones configured");
        }

        let mut r = Self::new(
            cache,
            forwarders,
            max_depth,
            dnssec_validator,
            qname_minimization,
            stale_answer_ttl,
        );
        Arc::get_mut(&mut r.inner)
            .expect("fresh resolver")
            .forward_zones = forward_zones;
        r
    }

    /// Test lab: iterate from `roots` (mock servers), map glue IPs to mock
    /// servers via `lab_addrs`, short per-query timeout.
    #[cfg(test)]
    pub(crate) fn lab(
        cache: CacheStore,
        roots: Vec<SocketAddr>,
        lab_addrs: HashMap<IpAddr, SocketAddr>,
        validator: DnssecValidator,
    ) -> Self {
        let mut r = Self::new(cache, vec![], 10, validator, false, 30);
        let inner = Arc::get_mut(&mut r.inner).expect("fresh resolver");
        inner.root_hints = roots;
        inner.lab_addrs = Some(lab_addrs);
        inner.query_timeout = Duration::from_millis(500);
        // Attempt timeouts near the old fixed 500 ms: a loaded CI machine
        // must not retransmit spuriously (tests count upstream queries).
        inner.infra = InfraCache::with_min_rto(Duration::from_millis(400));
        r
    }

    /// Resolve the A records for `name` and synthesize AAAA answers from
    /// them. `None` when the A lookup fails or yields no addresses — the
    /// caller then returns the original (empty) AAAA answer unchanged.
    ///
    /// Follows CNAME chains itself (bounded): a forwarded upstream that
    /// doesn't chase — e.g. a plain authoritative server — returns just
    /// the CNAME, and synthesis must still reach the terminal A records.
    /// Each hop goes through `resolve_in`, so it benefits from (and
    /// populates) the per-name A cache; re-entry into synthesis is
    /// impossible because the inner queries have `rtype == A`.
    async fn dns64_synthesize(
        &self,
        ctx: &QueryCtx,
        name: &DnsName,
        rclass: RecordClass,
        prefix: std::net::Ipv6Addr,
    ) -> Dns64 {
        use crate::protocol::rdata::RData;

        let mut chain: Vec<crate::protocol::record::ResourceRecord> = Vec::new();
        let mut qname = name.clone();

        for _ in 0..MAX_CNAME_HOPS {
            let a_resp = Box::pin(self.resolve_in(ctx, &qname, RecordType::A, rclass)).await;
            if a_resp.header.rcode != Rcode::NoError {
                // A SERVFAIL carrying an EDE is a DNSSEC failure.
                if a_resp.header.rcode == Rcode::ServFail
                    && let Some(code) = a_resp
                        .edns
                        .iter()
                        .flat_map(|o| &o.options)
                        .find(|o| o.code == edns::opt_code::EXTENDED_ERROR && o.data.len() >= 2)
                        .map(|o| u16::from_be_bytes([o.data[0], o.data[1]]))
                {
                    return Dns64::Bogus(code);
                }
                return Dns64::Nothing;
            }
            let records = synthesize_aaaa_records(&a_resp.answers, prefix);
            if records.iter().any(|r| r.rtype == RecordType::AAAA) {
                chain.extend(records);
                return Dns64::Synthesized(chain);
            }
            // No A records in this hop — follow the terminal CNAME, if any.
            let Some(target) = a_resp.answers.iter().rev().find_map(|rr| match &rr.rdata {
                RData::CNAME(t) => Some(t.clone()),
                _ => None,
            }) else {
                return Dns64::Nothing;
            };
            // Keep the chain records (CNAMEs) for the final answer section.
            chain.extend(records);
            qname = target;
        }
        Dns64::Nothing
    }

    /// Enable DNS64 synthesis (RFC 6147) with the given /96 prefix.
    /// Builder-style; call right after construction (before any clone).
    pub fn with_dns64(mut self, prefix: std::net::Ipv6Addr) -> Self {
        if let Some(inner) = Arc::get_mut(&mut self.inner) {
            inner.dns64_prefix = Some(prefix);
            tracing::info!(%prefix, "DNS64 synthesis enabled");
        } else {
            tracing::error!("with_dns64 called after the resolver was shared; DNS64 NOT enabled");
        }
        self
    }

    /// Whether a cached `entry` for `rtype` is not the final answer because
    /// DNS64 may synthesize one: a NoError AAAA result without AAAA records.
    pub(crate) fn needs_dns64(&self, rtype: RecordType, entry: &CacheEntry) -> bool {
        self.inner.dns64_prefix.is_some()
            && rtype == RecordType::AAAA
            && !entry.is_bogus()
            && !(entry.negative && entry.negative_rcode != Rcode::NoError)
            && !entry.answers.iter().any(|r| r.rtype == RecordType::AAAA)
    }

    /// Answer an AAAA query that needs DNS64 from cached data alone (the
    /// client doesn't want recursion). `None` unless it is known that there
    /// are no AAAA records and what the A records are.
    pub(crate) fn dns64_from_cache(
        &self,
        name: &DnsName,
        rclass: RecordClass,
        client: ClientFlags,
    ) -> Option<Message> {
        let prefix = self.inner.dns64_prefix?;
        let cache = &self.inner.cache;
        let aaaa = cache.lookup_hit_parts(name, RecordType::AAAA, rclass)?;
        if !self.needs_dns64(RecordType::AAAA, &aaaa) {
            return None;
        }
        let mut message = self.build_cached_response(name, RecordType::AAAA, rclass, &aaaa);
        let mut status = aaaa.status;
        message.edns = aaaa.ede.map(ede_opt);
        if !self.synthesizes_itself(client) {
            let a = cache
                .lookup_hit_parts(name, RecordType::A, rclass)
                .filter(|a| !a.is_bogus())?;
            let records = synthesize_aaaa_records(&a.answers_with_adjusted_ttl(), prefix);
            // Without A records either, the NODATA is the answer.
            if records.iter().any(|r| r.rtype == RecordType::AAAA) {
                message.answers = records;
                message.authority.clear();
                message.edns = None;
                status = ValidationStatus::Insecure;
            }
        }
        shape_for_client(client, &mut message, RecordType::AAAA, status);
        Some(message)
    }

    /// Whether `client` validates, and so does DNS64, itself (CD and DO,
    /// RFC 6147 §5.5): it gets real answers only. Applies when we validate.
    fn synthesizes_itself(&self, client: ClientFlags) -> bool {
        self.inner.dnssec_validator.is_enabled() && client.cd && client.dnssec.dnssec_ok
    }

    /// Upstream servers of the most specific forward zone holding `name`.
    fn match_forward_zone(&self, name: &DnsName) -> Option<&[SocketAddr]> {
        self.forward_zone(name).map(|fz| fz.servers.as_slice())
    }

    /// The most specific forward zone holding `name` (label-wise: a zone
    /// `corp.example` matches `a.corp.example`, not `notcorp.example`).
    fn forward_zone(&self, name: &DnsName) -> Option<&ForwardZone> {
        self.inner
            .forward_zones
            .iter()
            .filter(|fz| name.is_subdomain_of(&fz.name))
            .max_by_key(|fz| fz.name.label_count())
    }

    /// Flags for forwarding a query about `name`: DO and CD only when the
    /// answer will be validated — not under a negative trust anchor (incl.
    /// forward zones with `dnssec = false`), whose servers may not speak
    /// EDNS and would otherwise be rejected as DNSSEC-stripping.
    fn forward_flags(&self, name: &DnsName) -> QueryFlags {
        let v = &self.inner.dnssec_validator;
        QueryFlags::forwarded(v.is_enabled() && !v.nta_covers(name))
    }

    /// Get or create the forwarder pool for the primary forwarder.
    async fn get_forwarder_pool(&self) -> Option<&ForwarderPool> {
        let server = self.inner.forwarders.first()?;
        let server = *server;
        // Try to initialize the pool; if it already failed, return None
        // and let the caller fall back to single-shot forwarding.
        if self.inner.forwarder_pool.get().is_none() {
            match ForwarderPool::new(server).await {
                Ok(pool) => {
                    let _ = self.inner.forwarder_pool.set(pool);
                    tracing::info!(%server, "Forwarder connection pool initialized");
                }
                Err(e) => {
                    tracing::error!(%server, error = %e, "Failed to create forwarder pool, using single-shot");
                    return None;
                }
            }
        }
        self.inner.forwarder_pool.get()
    }

    /// Resolve a client query. Checks the cache, then resolves (forward
    /// zone, forwarders or iteration), validates, caches, and applies DNS64.
    /// Never fails: errors become SERVFAIL (or a stale answer).
    pub async fn resolve(
        &self,
        name: &DnsName,
        rtype: RecordType,
        rclass: RecordClass,
        client: ClientFlags,
    ) -> Message {
        // Cache hit: answered without a query context (no allocations
        // beyond the response itself; review C18). Same answer as the
        // `resolve_in` path gives for an entry. Not for AAAA under DNS64,
        // whose cached NODATA may still need synthesis, and not for a CD
        // client at a Bogus entry, which wants the data.
        if !(self.inner.dns64_prefix.is_some() && rtype == RecordType::AAAA)
            && let Some(entry) = self.inner.cache.lookup_hit_parts(name, rtype, rclass)
            && !(entry.is_bogus() && client.cd)
        {
            if entry.is_bogus() {
                let mut servfail = self.build_servfail(name, rtype, rclass);
                servfail.edns = Some(ede_opt(entry.ede.unwrap_or(edns::ede::DNSSEC_BOGUS)));
                return servfail;
            }
            let mut message = self.build_cached_response(name, rtype, rclass, &entry);
            shape_for_client(client, &mut message, rtype, entry.status);
            // An informational EDE (e.g. 27 on an Insecure answer).
            message.edns = entry.ede.map(ede_opt);
            return message;
        }

        let ctx = QueryCtx::new(client);
        let response = self.resolve_in(&ctx, name, rtype, rclass).await;
        self.inner.metrics.record_budgets(&ctx.exhausted());
        response
    }

    /// A Bogus answer from a forward zone: counted, and logged loudly —
    /// at most once a minute per zone — because the usual cause is a
    /// private zone under a signed public parent (plan M3), which needs
    /// `dnssec = false` on the forward zone or an `insecure_domains` entry.
    fn note_forward_zone_bogus(&self, name: &DnsName, rtype: RecordType, ede: u16) {
        let Some(zone) = self.forward_zone(name) else {
            return;
        };
        self.inner.metrics.record_forward_zone_bogus();
        let now = std::time::Instant::now();
        {
            let mut logged = self.inner.bogus_zone_logged.lock();
            if logged
                .get(&zone.name)
                .is_some_and(|at| now.duration_since(*at) < FORWARD_ZONE_BOGUS_LOG_INTERVAL)
            {
                return;
            }
            logged.insert(zone.name.clone(), now);
        }
        tracing::warn!(
            zone = %zone.name,
            name = %name,
            rtype = %rtype,
            ede,
            "Forward zone answer is DNSSEC-bogus (SERVFAIL). If this is a private zone, \
             set dnssec = false on the forward zone or add it to insecure_domains"
        );
    }

    /// Prometheus text for the resolver's counters and the key cache.
    pub fn metrics_text(&self) -> String {
        let v = &self.inner.dnssec_validator;
        self.inner.metrics.render(v.is_enabled(), v.keys().stats())
    }

    /// Validation state for `rdns-control dnssec-status`.
    pub fn dnssec_status(&self) -> DnssecStatus {
        let v = &self.inner.dnssec_validator;
        DnssecStatus {
            enabled: v.is_enabled(),
            trust_anchors: v.anchors().describe(),
            insecure_domains: v.insecure_domains().iter().map(|d| d.to_string()).collect(),
            key_cache: v.keys().stats(),
            metrics: self.inner.metrics.snapshot(),
        }
    }

    /// Forget everything DNSSEC has learnt: the key cache and the Bogus
    /// SERVFAIL entries in the answer cache (e.g. after fixing a broken
    /// zone or a wrong clock). Returns (key cache entries, Bogus entries).
    pub fn flush_dnssec(&self) -> (usize, usize) {
        let keys = self.inner.dnssec_validator.keys().clear();
        let bogus = self.inner.cache.flush_bogus();
        (keys, bogus)
    }

    /// [`Resolver::resolve`] within an existing client-query context.
    async fn resolve_in(
        &self,
        ctx: &QueryCtx,
        name: &DnsName,
        rtype: RecordType,
        rclass: RecordClass,
    ) -> Message {
        let key = CacheKey::new(name.clone(), rtype, rclass);
        match self.resolve_validated(ctx, name, rtype, rclass).await {
            Ok(Resolved {
                mut message,
                status,
                ede,
            }) => {
                if status == ValidationStatus::Bogus && !ctx.client.cd {
                    // Already answered as SERVFAIL + EDE when it came from
                    // the cache; a fresh Bogus result carries the data,
                    // which must not reach a non-CD client.
                    let mut servfail = self.build_servfail(name, rtype, rclass);
                    servfail.edns = Some(ede_opt(ede.unwrap_or(edns::ede::DNSSEC_BOGUS)));
                    return servfail;
                }

                // DNS64 (RFC 6147): a NoError AAAA answer with no AAAA
                // records is re-resolved as A and synthesized. The gate is
                // "no AAAA present", NOT "answers empty" — a name that
                // CNAMEs to a v4-only target returns the CNAME chain in
                // the answer section (RFC 6147 §5.1.6 still requires
                // synthesis there, and that shape is most CDN-hosted
                // sites). The A re-query follows the same chain, so the
                // synthesized set carries chain + AAAA records. The
                // synthetic answer is cached positively under the AAAA
                // key, replacing the upstream NODATA — otherwise the
                // negative entry would suppress synthesis on every cache
                // hit. NXDOMAIN is never synthesized.
                //
                // DNSSEC (RFC 6147 §5.5): the AAAA NODATA was validated
                // above (Bogus never gets here without CD). When we
                // validate, a client with CD and DO validates itself, so
                // it gets the real answer, unsynthesized. A Bogus A answer
                // is SERVFAIL, not an excuse to return the NODATA.
                // Synthesized records are never AD: they carry no
                // signatures (a deliberate choice over §5.5's "SHOULD set
                // AD").
                if let Some(prefix) = self.inner.dns64_prefix
                    && rtype == RecordType::AAAA
                    && status != ValidationStatus::Bogus
                    && !self.synthesizes_itself(ctx.client)
                    && message.header.rcode == Rcode::NoError
                    && !message.answers.iter().any(|r| r.rtype == RecordType::AAAA)
                {
                    match self.dns64_synthesize(ctx, name, rclass, prefix).await {
                        Dns64::Synthesized(records) => {
                            tracing::debug!(name = %name, count = records.len(), "DNS64 synthesized AAAA");
                            message.answers = records;
                            // Drop the negative-answer SOA — this is a
                            // positive answer now.
                            message.authority.clear();
                            // A CD client's A data skipped validation (it
                            // may be Bogus): the synthesis is for it alone,
                            // never cached for others (review C3).
                            if !ctx.client.cd {
                                self.cache_response(&key, &message, ValidationStatus::Insecure);
                            }
                            shape_for_client(
                                ctx.client,
                                &mut message,
                                rtype,
                                ValidationStatus::Insecure,
                            );
                            message.edns = None;
                            return message;
                        }
                        Dns64::Bogus(ede) => {
                            let mut servfail = self.build_servfail(name, rtype, rclass);
                            servfail.edns = Some(ede_opt(ede));
                            return servfail;
                        }
                        Dns64::Nothing => {}
                    }
                }

                shape_for_client(ctx.client, &mut message, rtype, status);
                // Upstream's OPT (and its options) is not ours to relay; an
                // informational EDE of ours (e.g. 27 on an Insecure answer,
                // RFC 9276 §3.2) is.
                message.edns = ede.map(ede_opt);
                message
            }
            Err(e) => {
                // Serve-stale fallback (RFC 8767). Only activates if the
                // cache has a non-zero stale window — `lookup_stale`
                // returns None otherwise, and never returns Bogus entries
                // or signed data past its signatures' expiry (H3). A Bogus
                // result is not an error, so it never reaches this path.
                if let Some(stale) = self.inner.cache.lookup_stale(&key) {
                    tracing::info!(
                        name = %name,
                        rtype = %rtype,
                        error = %e,
                        staleness_secs = stale.staleness_secs(),
                        "Upstream failed; serving stale answer"
                    );
                    let mut message = self.build_stale_response(name, rtype, rclass, &stale);
                    // Stale data is never AD.
                    shape_for_client(ctx.client, &mut message, rtype, ValidationStatus::Insecure);
                    return message;
                }
                tracing::warn!(name = %name, rtype = %rtype, error = %e, "Resolution failed");
                let mut servfail = self.build_servfail(name, rtype, rclass);
                if e.downcast_ref::<answer::ValidationIncomplete>().is_some() {
                    servfail.edns = Some(ede_opt(edns::ede::DNSSEC_INDETERMINATE));
                }
                servfail
            }
        }
    }

    /// Internal resolution entry point (plan: `resolve_validated`): cache,
    /// then a coalesced upstream fetch, validation and caching. No DNS64
    /// and no RPZ (RPZ lives in the listener). Returns the data together
    /// with its validation status; a Bogus result still carries the data
    /// (for CD=1 clients) but is cached only as SERVFAIL + EDE.
    pub(crate) async fn resolve_validated(
        &self,
        ctx: &QueryCtx,
        name: &DnsName,
        rtype: RecordType,
        rclass: RecordClass,
    ) -> anyhow::Result<Resolved> {
        let lookup: LookupKey = (name.clone(), rtype, rclass, Fetch::Validated);
        let _on_stack = ctx.enter(lookup.clone())?;

        let key = CacheKey::new(name.clone(), rtype, rclass);
        if let Some(entry) = self.inner.cache.lookup(&key)
            // CD=1 bypasses the Bogus SERVFAIL entry to get at the data.
            && !(entry.is_bogus() && ctx.client.cd)
        {
            return Ok(Resolved {
                message: self.build_cached_response(name, rtype, rclass, &entry),
                status: entry.status,
                ede: entry.ede,
            });
        }
        self.coalesced(ctx, lookup).await
    }

    /// Run `fetch` for `key`, sharing one in-flight fetch between all
    /// concurrent lookups of the same key (plan C3). A joiner first checks
    /// the wait-for chain (owner of the in-flight fetch → what it waits on
    /// → its owner …): if it leads back to the joiner, waiting would
    /// deadlock, so the joiner fetches on its own instead (and its own
    /// stack then reports the loop). Waits are bounded by the deadline.
    async fn coalesced(&self, ctx: &QueryCtx, key: LookupKey) -> anyhow::Result<Resolved> {
        enum Role {
            Owner(watch::Sender<Option<Shared>>, Arc<InFlight>),
            Joiner(watch::Receiver<Option<Shared>>),
            Independent,
        }

        let role = {
            let mut map = self.inner.inflight.lock();
            match map.get(&key) {
                Some(f) => {
                    if wait_would_cycle(&map, f, ctx.wait_cell()) {
                        Role::Independent
                    } else {
                        // Published under the map lock, so two contexts
                        // can't both pass the cycle check at once.
                        *ctx.wait_cell().waiting_on.lock() = Some(key.clone());
                        Role::Joiner(f.rx.clone())
                    }
                }
                None => {
                    let (tx, rx) = watch::channel(None);
                    let f = Arc::new(InFlight {
                        rx,
                        owner: ctx.wait_cell().clone(),
                    });
                    map.insert(key.clone(), f.clone());
                    Role::Owner(tx, f)
                }
            }
        };

        match role {
            Role::Owner(tx, f) => {
                let _cleanup = InFlightGuard {
                    map: &self.inner.inflight,
                    key: &key,
                    entry: &f,
                };
                let result = self.fetch(ctx, &key).await;
                let shared = match &result {
                    Ok(r) => Ok(r.clone()),
                    Err(e) => Err(Arc::from(format!("{e:#}"))),
                };
                let _ = tx.send(Some(shared));
                result
            }
            Role::Joiner(mut rx) => {
                let _waiting = WaitingGuard(ctx.wait_cell());
                let deadline = ctx.remaining()?;
                let outcome =
                    match tokio::time::timeout(deadline, rx.wait_for(Option::is_some)).await {
                        Ok(Ok(v)) => (*v).clone(),
                        // Owner went away without an answer (cancelled).
                        Ok(Err(_)) => None,
                        Err(_) => {
                            anyhow::bail!("query deadline exceeded waiting for an in-flight lookup")
                        }
                    };
                drop(_waiting);
                match outcome {
                    Some(Ok(r)) => Ok(r),
                    Some(Err(e)) => Err(anyhow::anyhow!("{e}")),
                    None => self.fetch(ctx, &key).await,
                }
            }
            Role::Independent => {
                tracing::debug!(name = %key.0, rtype = %key.1, "Not joining in-flight lookup: wait-for cycle");
                self.fetch(ctx, &key).await
            }
        }
    }

    /// Upstream fetch for one key; for `Fetch::Validated` also DNSSEC
    /// validation and caching.
    async fn fetch(&self, ctx: &QueryCtx, key: &LookupKey) -> anyhow::Result<Resolved> {
        let (name, rtype, rclass, kind) = key;
        let message = self.fetch_upstream(ctx, name, *rtype).await?;
        if *kind == Fetch::Raw {
            return Ok(Resolved {
                message,
                status: ValidationStatus::Indeterminate,
                ede: None,
            });
        }

        let mut message = message;
        let started = std::time::Instant::now();
        let validated =
            Box::pin(self.validate_answer(ctx, name, *rtype, *rclass, &mut message)).await;
        let verdict = match validated {
            Ok(v) => v,
            Err(e) => {
                // Incomplete, not Bogus: fail this query only, cache nothing.
                self.inner.metrics.record_validation(
                    ValidationStatus::Indeterminate,
                    None,
                    started.elapsed(),
                );
                tracing::debug!(name = %name, rtype = %rtype, error = %e, "DNSSEC validation could not complete");
                return Err(answer::ValidationIncomplete(format!("{e:#}")).into());
            }
        };
        if self.inner.dnssec_validator.is_enabled() {
            self.inner
                .metrics
                .record_validation(verdict.status, verdict.ede, started.elapsed());
        }
        let cache_key = CacheKey::new(name.clone(), *rtype, *rclass);
        if verdict.status == ValidationStatus::Bogus {
            let ede = verdict.ede.unwrap_or(edns::ede::DNSSEC_BOGUS);
            tracing::info!(name = %name, rtype = %rtype, ede, "DNSSEC Bogus answer; caching SERVFAIL");
            self.note_forward_zone_bogus(name, *rtype, ede);
            self.inner
                .cache
                .insert(cache_key, CacheEntry::bogus(BOGUS_TTL, ede));
        } else {
            self.cache_response_with(&cache_key, &message, verdict.status, verdict.ede);
        }
        Ok(Resolved {
            message,
            status: verdict.status,
            ede: verdict.ede,
        })
    }

    /// Ask upstream: forward zone, forwarders, or iteration — and follow
    /// the CNAME / DNAME chain of the answer to its end, one upstream
    /// query per hop, whichever path each hop takes. An upstream that
    /// doesn't chase (an authoritative server behind a forward zone, a
    /// non-recursive forwarder) returns only the first link; the chain is
    /// completed here so it can be validated and answered whole. The end
    /// of the chain decides the rcode and the negative-answer authority
    /// (RFC 6604); denial records of earlier hops stay, since wildcard
    /// links need them for validation. A CNAME query is answered by the
    /// CNAME itself: never chased (RFC 1034 §3.6.2).
    async fn fetch_upstream(
        &self,
        ctx: &QueryCtx,
        name: &DnsName,
        rtype: RecordType,
    ) -> anyhow::Result<Message> {
        let mut merged = self.fetch_upstream_once(ctx, name, rtype).await?;
        // CNAME queries are answered by the CNAME; ANY is never chased.
        if matches!(rtype, RecordType::CNAME | RecordType::ANY) {
            return Ok(merged);
        }
        let mut followed: Vec<DnsName> = Vec::new();
        // Chase only an incomplete answer. An SOA in the authority section
        // is the upstream's own negative answer for the end of the chain (a
        // recursive forwarder that already chased, or an in-zone NODATA):
        // asking again would only repeat it (PR #110 review R1).
        while merged.header.rcode == Rcode::NoError
            && !merged
                .authority
                .iter()
                .any(|rr| rr.rtype == RecordType::SOA)
        {
            let (chain, _) = answer::chain_names(&merged.answers, name);
            let end = chain.last().expect("chain starts at the query name");
            if end == name
                || merged
                    .answers
                    .iter()
                    .any(|rr| rr.name == *end && rr.rtype == rtype)
                || followed.contains(end)
                || followed.len() >= MAX_CNAME_HOPS
            {
                break;
            }
            let target = end.clone();
            tracing::debug!(original = %name, target = %target, "Following CNAME/DNAME chain");
            let next = self.fetch_upstream_once(ctx, &target, rtype).await?;
            followed.push(target);
            extend_unique(&mut merged.answers, next.answers);
            let earlier: Vec<_> = std::mem::take(&mut merged.authority)
                .into_iter()
                .filter(response::is_denial_record)
                .collect();
            merged.authority = next.authority;
            extend_unique(&mut merged.authority, earlier);
            merged.header.rcode = next.header.rcode;
        }
        merged.header.an_count = merged.answers.len() as u16;
        merged.header.ns_count = merged.authority.len() as u16;
        Ok(merged)
    }

    /// One upstream query: forward zone, forwarders, or iteration.
    async fn fetch_upstream_once(
        &self,
        ctx: &QueryCtx,
        name: &DnsName,
        rtype: RecordType,
    ) -> anyhow::Result<Message> {
        if let Some(zone_servers) = self.match_forward_zone(name) {
            tracing::debug!(name = %name, servers = ?zone_servers, "Using forward zone");
            super::forwarder::forward(
                name,
                rtype,
                zone_servers,
                self.forward_flags(name),
                self.inner.query_timeout,
                ctx,
            )
            .await
        } else if self.inner.forwarders.is_empty() {
            let params = self.iter_params();
            super::iterator::iterate(name, rtype, &params, self, ctx).await
        } else {
            self.resolve_forwarded(ctx, name, rtype).await
        }
    }

    fn iter_params(&self) -> IterParams<'_> {
        IterParams {
            roots: &self.inner.root_hints,
            delegations: &self.inner.delegations,
            max_depth: self.inner.max_depth,
            timeout: self.inner.query_timeout,
            flags: QueryFlags::iterative(self.inner.dnssec_validator.is_enabled()),
            infra: &self.inner.infra,
            #[cfg(test)]
            lab_addrs: self.inner.lab_addrs.as_ref(),
        }
    }

    /// Forward to upstream resolvers using the connection pool.
    async fn resolve_forwarded(
        &self,
        ctx: &QueryCtx,
        name: &DnsName,
        rtype: RecordType,
    ) -> anyhow::Result<Message> {
        let forwarders = self.inner.forwarders.as_slice();
        // Try the pooled forwarder (the first one) first: much faster
        // under concurrency.
        if let Some(pool) = self.get_forwarder_pool().await {
            let others = forwarders.get(1..).unwrap_or_default();
            let primary = pool.server();
            if others.is_empty() || !self.inner.infra.is_down(primary) {
                match self.query_pool(ctx, pool, name, rtype).await {
                    Ok(resp) => return Ok(resp),
                    Err(e) if others.is_empty() => return Err(e),
                    Err(e) => {
                        tracing::debug!(%primary, error = %e, "Pooled forwarder failed; trying the others");
                    }
                }
            } else {
                tracing::debug!(%primary, "Primary forwarder is down; trying the others");
            }
            // The primary just failed (or keeps failing): asking it again
            // single-shot would only double the wait.
            return super::forwarder::forward(
                name,
                rtype,
                others,
                self.forward_flags(name),
                self.inner.query_timeout,
                ctx,
            )
            .await;
        }

        // No pool: single-shot forwarding.
        super::forwarder::forward(
            name,
            rtype,
            forwarders,
            self.forward_flags(name),
            self.inner.query_timeout,
            ctx,
        )
        .await
    }

    /// Ask the pooled (primary) forwarder, retransmitting on timeout: each
    /// attempt waits for the server's RTO (infrastructure cache), backing
    /// off, for at most the per-exchange timeout in all. Every attempt is
    /// drawn from the query's upstream budget.
    async fn query_pool(
        &self,
        ctx: &QueryCtx,
        pool: &ForwarderPool,
        name: &DnsName,
        rtype: RecordType,
    ) -> anyhow::Result<Message> {
        let server = pool.server();
        let infra = &self.inner.infra;
        let flags = self.forward_flags(name);
        let window_end = std::time::Instant::now() + self.inner.query_timeout;
        let mut last_error = None;
        for _ in 0..MAX_POOL_ATTEMPTS {
            let left = window_end.saturating_duration_since(std::time::Instant::now());
            if left < MIN_POOL_ATTEMPT {
                break;
            }
            let full = ctx.start_upstream_query(left)?;
            let udp = full.min(infra.timeout(server));
            let started = std::time::Instant::now();
            match pool.query_with(name, rtype, flags, udp, full).await {
                Ok(resp) => {
                    infra.record_rtt(server, started.elapsed());
                    return Ok(resp);
                }
                Err(e) => {
                    infra.record_failure(server);
                    if !super::transport::is_timeout(&e) {
                        return Err(e);
                    }
                    tracing::debug!(%server, error = %e, "Pooled forwarder attempt timed out");
                    last_error = Some(e);
                }
            }
        }
        Err(last_error.unwrap_or_else(|| anyhow::anyhow!("forwarder {server} did not answer")))
    }

    /// Cache a successful DNS response with bailiwick validation.
    fn cache_response(&self, key: &CacheKey, response: &Message, status: ValidationStatus) {
        self.cache_response_with(key, response, status, None);
    }

    /// [`Resolver::cache_response`] with an informational EDE for the entry.
    fn cache_response_with(
        &self,
        key: &CacheKey,
        response: &Message,
        status: ValidationStatus,
        ede: Option<u16>,
    ) {
        // Only answers are cached: an upstream (or chain-hop) SERVFAIL,
        // REFUSED or NOTIMP is not an answer, and caching it — as an empty
        // or CNAME-only NOERROR — would serve the failure for the record's
        // TTL after the upstream recovers (PR #110 review R2).
        if !matches!(response.header.rcode, Rcode::NoError | Rcode::NxDomain) {
            return;
        }
        let ttl = response
            .answers
            .iter()
            .map(|rr| rr.ttl)
            .min()
            .or_else(|| {
                response.authority.iter().find_map(|rr| {
                    if let crate::protocol::rdata::RData::SOA(soa) = &rr.rdata {
                        Some(soa.minimum)
                    } else {
                        None
                    }
                })
            })
            .unwrap_or(300);

        let negative = response.header.rcode == Rcode::NxDomain
            || (response.header.rcode == Rcode::NoError && response.answers.is_empty());

        let negative_rcode = if response.header.rcode == Rcode::NxDomain {
            Rcode::NxDomain
        } else {
            Rcode::NoError // NODATA or positive
        };

        // Bailiwick validation: only cache records that are in-bailiwick
        // for the queried name's zone OR are part of the legitimate CNAME
        // chain starting from the query name.
        //
        // Without the CNAME-chain allowance the cache would drop the chained
        // A/AAAA record (whose owner is the CNAME's target, not the query
        // name) and only keep the CNAME itself. On the next lookup the
        // resolver returns CNAME-only and clients like pkg(8) / libfetch
        // decide there's no address — the symptom we just chased on the
        // build VM ("Address family for host not supported" from
        // pkg.FreeBSD.org despite a perfectly fine upstream reply).
        let query_name = &key.name;
        // The CNAME / DNAME chain from the query name (RFC 6672): its names
        // and the DNAME owners on it. A linear walk, at most one name per
        // hop — never a closure over every DNAME and name, which two
        // self-referencing DNAMEs would blow up exponentially.
        let (chain_names, dname_owners) = answer::chain_names(&response.answers, query_name);
        let answers: Vec<_> = response
            .answers
            .iter()
            .filter(|rr| {
                chain_names.contains(&rr.name)
                    || dname_owners.contains(&rr.name)
                    || is_in_bailiwick(&rr.name, query_name)
            })
            .cloned()
            .collect();
        // Denial records (NSEC / NSEC3 and their RRSIGs) are kept whatever
        // their owner: DO clients get them with negative answers and
        // wildcard expansions (RFC 4035 §3.1.3).
        let authority: Vec<_> = response
            .authority
            .iter()
            .filter(|rr| {
                is_in_bailiwick_authority(&rr.name, query_name) || response::is_denial_record(rr)
            })
            .cloned()
            .collect();
        // Additional records should be glue for NS names in the authority
        // section. A set, not a scan of the authority per record: both
        // sections are upstream-controlled.
        let ns_targets: std::collections::HashSet<&DnsName> = authority
            .iter()
            .filter_map(|auth| match &auth.rdata {
                crate::protocol::rdata::RData::NS(ns_name) => Some(ns_name),
                _ => None,
            })
            .collect();
        let additional: Vec<_> = response
            .additional
            .iter()
            .filter(|rr| ns_targets.contains(&rr.name) || is_in_bailiwick(&rr.name, query_name))
            .cloned()
            .collect();

        let ceiling = signature_ttl_ceiling(answers.iter().chain(&authority));
        let entry = CacheEntry::new(
            answers,
            authority,
            additional,
            ttl,
            negative,
            negative_rcode,
        )
        .with_status(status)
        .with_ttl_ceiling(ceiling);
        let entry = CacheEntry { ede, ..entry };

        self.inner.cache.insert(key.clone(), entry);
    }

    fn build_cached_response(
        &self,
        name: &DnsName,
        rtype: RecordType,
        rclass: RecordClass,
        entry: &CacheEntry,
    ) -> Message {
        use crate::protocol::header::Header;
        use crate::protocol::opcode::Opcode;
        use crate::protocol::record::Question;

        Message {
            header: Header {
                id: 0,
                qr: true,
                opcode: Opcode::Query,
                aa: false,
                tc: false,
                rd: true,
                ra: true,
                ad: false,
                cd: false,
                rcode: if entry.negative {
                    entry.negative_rcode
                } else {
                    Rcode::NoError
                },
                qd_count: 1,
                an_count: entry.answers.len() as u16,
                ns_count: entry.authority.len() as u16,
                ar_count: entry.additional.len() as u16,
            },
            questions: vec![Question {
                name: name.clone(),
                qtype: rtype,
                qclass: rclass,
            }],
            answers: entry.answers_with_adjusted_ttl(),
            // minimal-responses: keep authority only when the client needs
            // SOA for negative caching (or, with DO, the denial records of
            // a wildcard answer); drop additional unconditionally. Records
            // a non-DO client must not see are stripped later.
            authority: entry
                .authority_with_adjusted_ttl()
                .into_iter()
                .filter(|rr| {
                    crate::listener::minimal_keep_authority(entry.negative)
                        || response::is_denial_record(rr)
                })
                .collect(),
            additional: Vec::new(),
            edns: None,
        }
    }

    /// Build a response from a stale cache entry (RFC 8767). Same shape as
    /// `build_cached_response` but every record's TTL is clamped to the
    /// configured stale-answer TTL so clients re-query quickly once upstream
    /// recovers instead of latching the stale data for its original TTL.
    fn build_stale_response(
        &self,
        name: &DnsName,
        rtype: RecordType,
        rclass: RecordClass,
        entry: &CacheEntry,
    ) -> Message {
        use crate::protocol::header::Header;
        use crate::protocol::opcode::Opcode;
        use crate::protocol::record::{Question, ResourceRecord};

        let stale_ttl = self.inner.stale_answer_ttl;
        let with_stale_ttl = |records: &[ResourceRecord]| -> Vec<ResourceRecord> {
            records
                .iter()
                .map(|rr| ResourceRecord {
                    name: rr.name.clone(),
                    rtype: rr.rtype,
                    rclass: rr.rclass,
                    ttl: stale_ttl,
                    rdata: rr.rdata.clone(),
                })
                .collect()
        };

        Message {
            header: Header {
                id: 0,
                qr: true,
                opcode: Opcode::Query,
                aa: false,
                tc: false,
                rd: true,
                ra: true,
                ad: false,
                cd: false,
                rcode: if entry.negative {
                    entry.negative_rcode
                } else {
                    Rcode::NoError
                },
                qd_count: 1,
                an_count: entry.answers.len() as u16,
                ns_count: entry.authority.len() as u16,
                ar_count: entry.additional.len() as u16,
            },
            questions: vec![Question {
                name: name.clone(),
                qtype: rtype,
                qclass: rclass,
            }],
            answers: with_stale_ttl(&entry.answers),
            authority: with_stale_ttl(&entry.authority)
                .into_iter()
                .filter(|rr| {
                    crate::listener::minimal_keep_authority(entry.negative)
                        || response::is_denial_record(rr)
                })
                .collect(),
            additional: Vec::new(),
            edns: None,
        }
    }

    fn build_servfail(&self, name: &DnsName, rtype: RecordType, rclass: RecordClass) -> Message {
        use crate::protocol::header::Header;
        use crate::protocol::opcode::Opcode;
        use crate::protocol::record::Question;

        Message {
            header: Header {
                id: 0,
                qr: true,
                opcode: Opcode::Query,
                aa: false,
                tc: false,
                rd: true,
                ra: true,
                ad: false,
                cd: false,
                rcode: Rcode::ServFail,
                qd_count: 1,
                an_count: 0,
                ns_count: 0,
                ar_count: 0,
            },
            questions: vec![Question {
                name: name.clone(),
                qtype: rtype,
                qclass: rclass,
            }],
            answers: vec![],
            authority: vec![],
            additional: vec![],
            edns: None,
        }
    }
}

impl NsAddressLookup for Resolver {
    /// Nameserver addresses for a glueless referral, through the normal
    /// cache / coalescing / validation path within the client's context.
    fn ns_addresses<'a>(
        &'a self,
        ns: &'a DnsName,
        ctx: &'a QueryCtx,
    ) -> Pin<Box<dyn Future<Output = anyhow::Result<Vec<IpAddr>>> + Send + 'a>> {
        use crate::protocol::rdata::RData;
        Box::pin(async move {
            let r = self
                .resolve_validated(ctx, ns, RecordType::A, RecordClass::IN)
                .await?;
            if r.status == ValidationStatus::Bogus {
                anyhow::bail!("address of nameserver {ns} is DNSSEC-bogus");
            }
            Ok(r.message
                .answers
                .iter()
                .filter(|rr| rr.name == *ns)
                .filter_map(|rr| match &rr.rdata {
                    RData::A(ip) => Some(IpAddr::V4(*ip)),
                    _ => None,
                })
                .collect())
        })
    }
}

/// An OPT carrying just an Extended DNS Error. The listener moves its
/// options into the server OPT it sends (when the client used EDNS).
fn ede_opt(info_code: u16) -> EdnsOpt {
    EdnsOpt {
        udp_payload_size: crate::protocol::edns::runtime().udp_payload_size,
        extended_rcode: 0,
        version: 0,
        dnssec_ok: false,
        z: 0,
        options: vec![EdnsOption::extended_error(info_code)],
    }
}

/// Earliest RRSIG expiry among the records we cache, as seconds from now,
/// further capped by each RRSIG's original TTL (RFC 4035 §5.3.3). `None`
/// when nothing is signed. Saturates at 0 for expired signatures.
fn signature_ttl_ceiling<'a>(
    records: impl Iterator<Item = &'a crate::protocol::record::ResourceRecord>,
) -> Option<u32> {
    use crate::dnssec::records::Rrsig;
    use crate::protocol::rdata::RData;

    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    records
        .filter(|rr| rr.rtype == RecordType::RRSIG)
        .filter_map(|rr| match &rr.rdata {
            RData::Raw { data, .. } => Rrsig::parse(data).ok(),
            _ => None,
        })
        .map(|sig| {
            let (_, expiration) = sig.validity_window(now);
            let left = u32::try_from(expiration.saturating_sub(now)).unwrap_or(u32::MAX);
            left.min(sig.original_ttl)
        })
        .min()
}

/// Append the records of `extra` that `records` does not hold yet (nor an
/// earlier record of `extra`), in order. Candidates are compared only
/// with the records of the same (owner, type), found through an index,
/// instead of a scan of `records` per record.
fn extend_unique(
    records: &mut Vec<crate::protocol::record::ResourceRecord>,
    extra: Vec<crate::protocol::record::ResourceRecord>,
) {
    if extra.is_empty() {
        return;
    }
    let mut index: HashMap<(DnsName, RecordType), Vec<usize>> = HashMap::new();
    for (i, rr) in records.iter().enumerate() {
        index
            .entry((rr.name.clone(), rr.rtype))
            .or_default()
            .push(i);
    }
    for rr in extra {
        let same = index.entry((rr.name.clone(), rr.rtype)).or_default();
        if same.iter().any(|&i| records[i] == rr) {
            continue;
        }
        same.push(records.len());
        records.push(rr);
    }
}

/// Check if a record name is in-bailiwick for the query.
/// A record is in-bailiwick if it's the query name itself, or a parent/ancestor of it.
fn is_in_bailiwick(record_name: &DnsName, query_name: &DnsName) -> bool {
    // Answer records should match the query name (or be in a CNAME chain)
    record_name == query_name || query_name.is_subdomain_of(record_name)
}

/// Check if an authority record name is in-bailiwick.
/// Authority records should be for a parent zone of the query name.
fn is_in_bailiwick_authority(record_name: &DnsName, query_name: &DnsName) -> bool {
    query_name.is_subdomain_of(record_name) || record_name == query_name
}

/// RFC 6052 §2.2: embed an IPv4 address in the low 32 bits of a /96 prefix.
fn dns64_embed(prefix: std::net::Ipv6Addr, v4: std::net::Ipv4Addr) -> std::net::Ipv6Addr {
    let mut octets = prefix.octets();
    octets[12..16].copy_from_slice(&v4.octets());
    std::net::Ipv6Addr::from(octets)
}

/// Transform an A answer set into a DNS64 AAAA answer set (RFC 6147 §5.1):
/// CNAME chain records pass through unchanged, each A becomes a AAAA with
/// the IPv4 embedded in `prefix`, and everything else is dropped. TTLs are
/// preserved per record (the cache applies its usual min/max clamps).
fn synthesize_aaaa_records(
    answers: &[crate::protocol::record::ResourceRecord],
    prefix: std::net::Ipv6Addr,
) -> Vec<crate::protocol::record::ResourceRecord> {
    use crate::protocol::rdata::RData;
    use crate::protocol::record::ResourceRecord;
    answers
        .iter()
        .filter_map(|rr| match &rr.rdata {
            RData::A(v4) => Some(ResourceRecord {
                name: rr.name.clone(),
                rtype: RecordType::AAAA,
                rclass: rr.rclass,
                ttl: rr.ttl,
                rdata: RData::AAAA(dns64_embed(prefix, *v4)),
            }),
            RData::CNAME(_) => Some(rr.clone()),
            _ => None,
        })
        .collect()
}

#[cfg(test)]
#[path = "lab_tests.rs"]
mod lab_tests;

#[cfg(test)]
#[path = "chain_tests.rs"]
mod chain_tests;

#[cfg(test)]
#[path = "answer_tests.rs"]
mod answer_tests;

#[cfg(test)]
#[path = "ops_tests.rs"]
mod ops_tests;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_dns64_embed_well_known_prefix() {
        let prefix: std::net::Ipv6Addr = "64:ff9b::".parse().unwrap();
        assert_eq!(
            dns64_embed(prefix, "192.0.2.33".parse().unwrap()),
            "64:ff9b::c000:221".parse::<std::net::Ipv6Addr>().unwrap()
        );
        assert_eq!(
            dns64_embed(prefix, "10.99.2.2".parse().unwrap()),
            "64:ff9b::a63:202".parse::<std::net::Ipv6Addr>().unwrap()
        );
        // network-specific prefix keeps its upper 96 bits
        let nsp: std::net::Ipv6Addr = "2001:db8:2::".parse().unwrap();
        assert_eq!(
            dns64_embed(nsp, "10.99.1.1".parse().unwrap()),
            "2001:db8:2::a63:101".parse::<std::net::Ipv6Addr>().unwrap()
        );
    }

    #[test]
    fn test_dns64_synthesize_records() {
        use crate::protocol::rdata::RData;
        use crate::protocol::record::ResourceRecord;

        let prefix: std::net::Ipv6Addr = "64:ff9b::".parse().unwrap();
        let name = DnsName::from_str("v4only.example.com").unwrap();
        let cname_target = DnsName::from_str("origin.example.com").unwrap();
        let answers = vec![
            ResourceRecord {
                name: name.clone(),
                rtype: RecordType::CNAME,
                rclass: RecordClass::IN,
                ttl: 120,
                rdata: RData::CNAME(cname_target.clone()),
            },
            ResourceRecord {
                name: cname_target.clone(),
                rtype: RecordType::A,
                rclass: RecordClass::IN,
                ttl: 60,
                rdata: RData::A("192.0.2.7".parse().unwrap()),
            },
            // Non-address record in the answer set must be dropped, not
            // passed through into a AAAA answer.
            ResourceRecord {
                name: cname_target.clone(),
                rtype: RecordType::TXT,
                rclass: RecordClass::IN,
                ttl: 60,
                rdata: RData::TXT(vec![b"x".to_vec()]),
            },
        ];

        let out = synthesize_aaaa_records(&answers, prefix);
        assert_eq!(out.len(), 2, "CNAME passthrough + one synthesized AAAA");
        assert_eq!(out[0].rtype, RecordType::CNAME);
        assert_eq!(out[1].rtype, RecordType::AAAA);
        assert_eq!(out[1].ttl, 60, "AAAA keeps the A record's TTL");
        match &out[1].rdata {
            RData::AAAA(v6) => assert_eq!(
                *v6,
                "64:ff9b::c000:207".parse::<std::net::Ipv6Addr>().unwrap()
            ),
            other => panic!("expected AAAA rdata, got {other:?}"),
        }

        // A CNAME-only answer set synthesizes nothing usable.
        let cname_only = vec![answers[0].clone()];
        let out = synthesize_aaaa_records(&cname_only, prefix);
        assert!(out.iter().all(|r| r.rtype != RecordType::AAAA));
    }

    #[test]
    fn test_resolver_creation() {
        let cache = CacheStore::new(1000, 60, 86400, 300);
        let validator = DnssecValidator::new(true);
        let resolver = Resolver::new(cache, vec![], 30, validator, true, 30);
        assert!(resolver.inner.forwarders.is_empty());
        assert_eq!(resolver.inner.root_hints.len(), 13);
    }

    /// Regression: cache_response was filtering out CNAME-target records via
    /// the bailiwick check, leaving only the CNAME in cache. Subsequent
    /// lookups returned CNAME-only and clients (pkg(8) / libfetch) treated
    /// the host as having no address.
    #[test]
    fn test_cache_response_keeps_cname_chain() {
        use crate::cache::entry::CacheKey;
        use crate::protocol::header::Header;
        use crate::protocol::message::Message;
        use crate::protocol::opcode::Opcode;
        use crate::protocol::rdata::RData;
        use crate::protocol::record::{Question, RecordClass, RecordType, ResourceRecord};
        use std::net::Ipv4Addr;

        let cache = CacheStore::new(1000, 60, 86400, 300);
        let validator = DnssecValidator::new(false);
        let resolver = Resolver::new(cache.clone(), vec![], 30, validator, true, 30);

        let qname = DnsName::from_str("pkg.freebsd.org").unwrap();
        let target = DnsName::from_str("pkgmir.geo.freebsd.org").unwrap();
        let response = Message {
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
                qd_count: 1,
                an_count: 2,
                ns_count: 0,
                ar_count: 0,
            },
            questions: vec![Question {
                name: qname.clone(),
                qtype: RecordType::A,
                qclass: RecordClass::IN,
            }],
            answers: vec![
                ResourceRecord {
                    name: qname.clone(),
                    rtype: RecordType::CNAME,
                    rclass: RecordClass::IN,
                    ttl: 300,
                    rdata: RData::CNAME(target.clone()),
                },
                ResourceRecord {
                    name: target.clone(),
                    rtype: RecordType::A,
                    rclass: RecordClass::IN,
                    ttl: 300,
                    rdata: RData::A(Ipv4Addr::new(163, 237, 194, 42)),
                },
            ],
            authority: vec![],
            additional: vec![],
            edns: None,
        };

        let key = CacheKey::new(qname.clone(), RecordType::A, RecordClass::IN);
        resolver.cache_response(&key, &response, ValidationStatus::Insecure);

        let entry = cache.lookup(&key).expect("entry should be cached");
        assert_eq!(
            entry.answers.len(),
            2,
            "both CNAME and chained A must be cached"
        );
        assert!(
            entry
                .answers
                .iter()
                .any(|rr| matches!(rr.rdata, RData::A(_))),
            "chained A record must survive bailiwick filtering"
        );
    }

    /// Regression (review C1): two DNAMEs pointing below their own owner
    /// made the chain-name loop double every pass — one query pinned a
    /// worker and ate memory, validation on or off.
    #[test]
    fn cache_response_survives_self_referencing_dnames() {
        use crate::cache::entry::CacheKey;
        use crate::protocol::rdata::RData;
        use crate::protocol::record::{RecordClass, RecordType, ResourceRecord};

        let cache = CacheStore::new(1000, 60, 86400, 300);
        let resolver = Resolver::new(
            cache.clone(),
            vec![],
            30,
            DnssecValidator::new(false),
            true,
            30,
        );
        let n = |s: &str| DnsName::from_str(s).unwrap();
        let dname = |target: &str| ResourceRecord {
            name: n("attacker.example"),
            rtype: RecordType::DNAME,
            rclass: RecordClass::IN,
            ttl: 300,
            rdata: RData::DNAME(n(target)),
        };
        let qname = n("w.attacker.example");
        let mut response = crate::resolver::transport::test_server::reply_to(
            &crate::resolver::transport::build_query(
                1,
                &qname,
                RecordType::A,
                crate::resolver::transport::QueryFlags::default(),
            ),
        );
        response.answers = vec![dname("a.attacker.example"), dname("b.attacker.example")];

        let key = CacheKey::new(qname, RecordType::A, RecordClass::IN);
        let started = std::time::Instant::now();
        resolver.cache_response(&key, &response, ValidationStatus::Insecure);
        assert!(started.elapsed() < std::time::Duration::from_secs(1));
        assert_eq!(cache.lookup(&key).unwrap().answers.len(), 2);
    }

    /// Cached positive answers should ship without authority/additional —
    /// stubs never use them and carrying NS / glue fills UDP budget for
    /// nothing.
    #[test]
    fn build_cached_response_drops_authority_and_additional_on_positive() {
        use crate::cache::entry::CacheEntry;
        use crate::protocol::rdata::RData;
        use crate::protocol::record::{RecordClass, RecordType, ResourceRecord};
        use std::net::Ipv4Addr;

        let cache = CacheStore::new(1000, 60, 86400, 300);
        let validator = DnssecValidator::new(false);
        let resolver = Resolver::new(cache, vec![], 30, validator, true, 30);

        let qname = DnsName::from_str("www.example.com").unwrap();
        let entry = CacheEntry {
            answers: vec![ResourceRecord {
                name: qname.clone(),
                rtype: RecordType::A,
                rclass: RecordClass::IN,
                ttl: 300,
                rdata: RData::A(Ipv4Addr::new(93, 184, 216, 34)),
            }],
            authority: vec![ResourceRecord {
                name: DnsName::from_str("example.com").unwrap(),
                rtype: RecordType::NS,
                rclass: RecordClass::IN,
                ttl: 300,
                rdata: RData::NS(DnsName::from_str("ns.example.com").unwrap()),
            }],
            additional: vec![ResourceRecord {
                name: DnsName::from_str("ns.example.com").unwrap(),
                rtype: RecordType::A,
                rclass: RecordClass::IN,
                ttl: 300,
                rdata: RData::A(Ipv4Addr::new(1, 2, 3, 4)),
            }],
            negative: false,
            negative_rcode: Rcode::NoError,
            original_ttl: 300,
            inserted_at: crate::cache::clock::now_secs(),
            status: ValidationStatus::Insecure,
            ede: None,
            ttl_ceiling: None,
            wire: std::sync::OnceLock::new(),
            wire_do: std::sync::OnceLock::new(),
            charged_bytes: 0,
        };

        let msg = resolver.build_cached_response(&qname, RecordType::A, RecordClass::IN, &entry);
        assert_eq!(msg.answers.len(), 1);
        assert!(
            msg.authority.is_empty(),
            "positive response must drop authority"
        );
        assert!(
            msg.additional.is_empty(),
            "positive response must drop additional"
        );
    }

    /// Negative cached responses need the SOA in authority so downstream
    /// stubs can do negative caching per RFC 2308. Additional still gets
    /// dropped.
    #[test]
    fn build_cached_response_keeps_authority_on_negative() {
        use crate::cache::entry::CacheEntry;
        use crate::protocol::rdata::{RData, SoaData};
        use crate::protocol::record::{RecordClass, RecordType, ResourceRecord};

        let cache = CacheStore::new(1000, 60, 86400, 300);
        let validator = DnssecValidator::new(false);
        let resolver = Resolver::new(cache, vec![], 30, validator, true, 30);

        let qname = DnsName::from_str("nope.example.com").unwrap();
        let entry = CacheEntry {
            answers: vec![],
            authority: vec![ResourceRecord {
                name: DnsName::from_str("example.com").unwrap(),
                rtype: RecordType::SOA,
                rclass: RecordClass::IN,
                ttl: 300,
                rdata: RData::SOA(SoaData {
                    mname: DnsName::from_str("ns.example.com").unwrap(),
                    rname: DnsName::from_str("admin.example.com").unwrap(),
                    serial: 1,
                    refresh: 3600,
                    retry: 900,
                    expire: 604800,
                    minimum: 300,
                }),
            }],
            additional: vec![],
            negative: true,
            negative_rcode: Rcode::NxDomain,
            original_ttl: 300,
            inserted_at: crate::cache::clock::now_secs(),
            status: ValidationStatus::Insecure,
            ede: None,
            ttl_ceiling: None,
            wire: std::sync::OnceLock::new(),
            wire_do: std::sync::OnceLock::new(),
            charged_bytes: 0,
        };

        let msg = resolver.build_cached_response(&qname, RecordType::A, RecordClass::IN, &entry);
        assert!(msg.answers.is_empty());
        assert_eq!(
            msg.authority.len(),
            1,
            "negative response must keep SOA for RFC 2308"
        );
        assert!(matches!(msg.authority[0].rdata, RData::SOA(_)));
        assert!(msg.additional.is_empty());
    }
}
