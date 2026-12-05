use super::context::{Fetch, QueryCtx};
use super::delegation::{DelegationCache, ZoneServers};
use super::transport::{self, QueryFlags};
use crate::protocol::message::Message;
use crate::protocol::name::DnsName;
use crate::protocol::rcode::Rcode;
use crate::protocol::rdata::RData;
use crate::protocol::record::{RecordClass, RecordType};
use std::future::Future;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::pin::Pin;
use std::time::Duration;

/// Root DNS server hints (IANA root servers). Built from const IPv4 literals
/// so there is no runtime parsing that could ever panic.
pub fn root_hints() -> Vec<SocketAddr> {
    const ROOT_V4: &[Ipv4Addr] = &[
        Ipv4Addr::new(198, 41, 0, 4),     // a.root-servers.net
        Ipv4Addr::new(199, 9, 14, 201),   // b.root-servers.net
        Ipv4Addr::new(192, 33, 4, 12),    // c.root-servers.net
        Ipv4Addr::new(199, 7, 91, 13),    // d.root-servers.net
        Ipv4Addr::new(192, 203, 230, 10), // e.root-servers.net
        Ipv4Addr::new(192, 5, 5, 241),    // f.root-servers.net
        Ipv4Addr::new(192, 112, 36, 4),   // g.root-servers.net
        Ipv4Addr::new(198, 97, 190, 53),  // h.root-servers.net
        Ipv4Addr::new(192, 36, 148, 17),  // i.root-servers.net
        Ipv4Addr::new(192, 58, 128, 30),  // j.root-servers.net
        Ipv4Addr::new(193, 0, 14, 129),   // k.root-servers.net
        Ipv4Addr::new(199, 7, 83, 42),    // l.root-servers.net
        Ipv4Addr::new(202, 12, 27, 33),   // m.root-servers.net
    ];
    ROOT_V4
        .iter()
        .map(|ip| SocketAddr::new(IpAddr::V4(*ip), 53))
        .collect()
}

/// Fixed inputs to one iterative resolution.
pub struct IterParams<'a> {
    /// Where a resolution starts when no enclosing delegation is cached.
    pub roots: &'a [SocketAddr],
    /// Zone cuts learnt from earlier referrals.
    pub delegations: &'a DelegationCache,
    /// Maximum referrals followed per lookup.
    pub max_depth: u8,
    /// Per-exchange timeout (further capped by the query deadline).
    pub timeout: Duration,
    pub flags: QueryFlags,
    /// Test lab: nameserver IPs learnt from glue / NS lookups are mapped to
    /// mock servers on 127.0.0.1 (one port each), since loopback aliases
    /// like 127.0.0.2 don't exist on macOS / FreeBSD CI runners.
    #[cfg(test)]
    pub lab_addrs: Option<&'a std::collections::HashMap<IpAddr, SocketAddr>>,
}

impl IterParams<'_> {
    /// Where to send queries for a nameserver at `ip`.
    fn ns_addr(&self, ip: IpAddr) -> SocketAddr {
        #[cfg(test)]
        if let Some(addr) = self.lab_addrs.and_then(|m| m.get(&ip)) {
            return *addr;
        }
        SocketAddr::new(ip, 53)
    }
}

/// Resolves nameserver addresses for glueless referrals. Implemented by
/// the resolver, so NS lookups share its cache, coalescing and the
/// client query's [`QueryCtx`].
pub trait NsAddressLookup: Sync {
    fn ns_addresses<'a>(
        &'a self,
        ns: &'a DnsName,
        ctx: &'a QueryCtx,
    ) -> Pin<Box<dyn Future<Output = anyhow::Result<Vec<IpAddr>>> + Send + 'a>>;
}

/// NS names tried per glueless referral before giving up.
const MAX_GLUELESS_NS_TRIED: usize = 3;

/// Send a DNS query to a specific server and wait for a response
/// (UDP, then TCP if truncated).
pub async fn query_server(
    question_name: &DnsName,
    question_type: RecordType,
    server: SocketAddr,
    flags: QueryFlags,
    timeout: Duration,
) -> anyhow::Result<Message> {
    transport::exchange(server, question_name, question_type, flags, timeout).await
}

/// Perform iterative resolution, starting at the closest cached delegation
/// (or the roots). Follows referrals until we get an answer, resolving
/// nameserver addresses through `ns_lookup` when a referral has no glue.
pub async fn iterate(
    question_name: &DnsName,
    question_type: RecordType,
    params: &IterParams<'_>,
    ns_lookup: &dyn NsAddressLookup,
    ctx: &QueryCtx,
) -> anyhow::Result<Message> {
    // DS lives in the parent zone (RFC 4035 §3.1.4.1): start above the
    // cut, or the child's servers would be asked for it.
    let anchor = if question_type == RecordType::DS {
        question_name.trim_left(1).unwrap_or_else(DnsName::root)
    } else {
        question_name.clone()
    };
    if let Some(cached) = params.delegations.closest(&anchor) {
        match follow_referrals(
            question_name,
            question_type,
            params,
            ns_lookup,
            ctx,
            Some(&cached),
        )
        .await
        {
            Err(IterError::StartUnreachable(e)) => {
                // Every cached server failed: the delegation is lame or
                // renumbered. Forget it and start over from the roots.
                tracing::debug!(zone = %cached.zone, error = %e, "Cached delegation unreachable; restarting from roots");
                params.delegations.remove(&cached.zone);
            }
            other => return other.map_err(IterError::into_anyhow),
        }
    }
    follow_referrals(question_name, question_type, params, ns_lookup, ctx, None)
        .await
        .map_err(IterError::into_anyhow)
}

enum IterError {
    /// No server of the starting zone answered.
    StartUnreachable(anyhow::Error),
    Other(anyhow::Error),
}

impl IterError {
    fn into_anyhow(self) -> anyhow::Error {
        match self {
            Self::StartUnreachable(e) | Self::Other(e) => e,
        }
    }
}

impl From<anyhow::Error> for IterError {
    fn from(e: anyhow::Error) -> Self {
        Self::Other(e)
    }
}

async fn follow_referrals(
    question_name: &DnsName,
    question_type: RecordType,
    params: &IterParams<'_>,
    ns_lookup: &dyn NsAddressLookup,
    ctx: &QueryCtx,
    start: Option<&ZoneServers>,
) -> Result<Message, IterError> {
    // `zone` is what the current `servers` are authoritative for. Every
    // referral must move strictly closer to the query name, or a lame /
    // malicious server could bounce us around until max_depth.
    let (mut zone, mut servers) = match start {
        Some(z) => (z.zone.clone(), z.servers.to_vec()),
        None => (DnsName::root(), params.roots.to_vec()),
    };

    for depth in 1..=params.max_depth {
        // Try each server until one gives a usable answer. REFUSED,
        // SERVFAIL and NOTIMP mean "not this server" (lame, or a provider
        // that dropped the zone), so the next one is tried.
        let mut last_error = None;
        let mut response = None;
        let mut lame_response = None;

        for server in &servers {
            let timeout = ctx.start_upstream_query(params.timeout)?;
            match query_server(question_name, question_type, *server, params.flags, timeout).await {
                Ok(resp) if is_lame_rcode(resp.header.rcode) => {
                    tracing::debug!(%server, rcode = ?resp.header.rcode, "Server refused or failed; trying the next");
                    lame_response = Some(resp);
                }
                Ok(resp) => {
                    response = Some(resp);
                    break;
                }
                Err(e) => {
                    tracing::debug!(%server, error = %e, "Query to server failed");
                    last_error = Some(e);
                }
            }
        }

        let resp = match response {
            Some(r) => r,
            // Every server of a cached delegation failed or refused: it is
            // stale (e.g. the zone moved providers). The caller forgets it
            // and re-walks from the roots (review C9).
            None if depth == 1 && start.is_some() => {
                let e = last_error
                    .unwrap_or_else(|| anyhow::anyhow!("every server of {zone} refused or failed"));
                return Err(IterError::StartUnreachable(e));
            }
            // Otherwise a refusal is the answer.
            None if lame_response.is_some() => {
                return Ok(lame_response.expect("checked above"));
            }
            None => {
                let e = last_error.unwrap_or_else(|| anyhow::anyhow!("No servers available"));
                return Err(if depth == 1 {
                    IterError::StartUnreachable(e)
                } else {
                    IterError::Other(e)
                });
            }
        };

        // Anything but NOERROR (NXDOMAIN included) is final.
        if resp.header.rcode != Rcode::NoError {
            return Ok(resp);
        }
        // Answers, or an authoritative NODATA, are final.
        if !resp.answers.is_empty() || resp.header.aa {
            return Ok(resp);
        }

        // No answers but authority NS records — this is a referral
        let Some(cut) = referral_cut(&resp, question_name) else {
            return Ok(resp); // No referral possible, return what we have
        };
        if cut.label_count() <= zone.label_count() || !cut.is_subdomain_of(&zone) {
            let e = anyhow::anyhow!(
                "Referral from {zone} to {cut} does not descend towards {question_name}"
            );
            // From a cached delegation's servers: the delegation is stale.
            return Err(if depth == 1 && start.is_some() {
                IterError::StartUnreachable(e)
            } else {
                IterError::Other(e)
            });
        }

        let mut referral_servers = extract_referral_addresses(&resp, question_name, params);
        if referral_servers.is_empty() {
            let ns_names = extract_ns_names(&resp, &cut);
            tracing::debug!(zone = %cut, ns = ?ns_names, "Glueless referral; resolving NS addresses");
            referral_servers = resolve_ns_addresses(&ns_names, params, ns_lookup, ctx).await?;
        }

        let ns_ttl = resp
            .authority
            .iter()
            .filter(|rr| rr.name == cut && rr.rtype == RecordType::NS)
            .map(|rr| rr.ttl)
            .min()
            .unwrap_or(0);
        params
            .delegations
            .insert(cut.clone(), referral_servers.clone(), ns_ttl);

        tracing::debug!(depth, zone = %cut, servers = ?referral_servers, "Following referral");
        zone = cut;
        servers = referral_servers;
    }

    Err(anyhow::anyhow!("Max recursion depth ({}) exceeded", params.max_depth).into())
}

/// Response codes that disqualify a server rather than answer the
/// question: try another server.
fn is_lame_rcode(rcode: Rcode) -> bool {
    matches!(rcode, Rcode::ServFail | Rcode::Refused | Rcode::NotImp)
}

/// Resolve the addresses of a glueless referral's nameservers. Stops at
/// the first NS that yields addresses. NS names whose own lookup is already
/// in progress in this query are skipped (dependency cycle).
async fn resolve_ns_addresses(
    ns_names: &[DnsName],
    params: &IterParams<'_>,
    ns_lookup: &dyn NsAddressLookup,
    ctx: &QueryCtx,
) -> anyhow::Result<Vec<SocketAddr>> {
    let mut last_error = None;
    for ns in ns_names.iter().take(MAX_GLUELESS_NS_TRIED) {
        if ctx.is_resolving(&(ns.clone(), RecordType::A, RecordClass::IN, Fetch::Validated)) {
            tracing::debug!(ns = %ns, "Skipping NS whose address lookup is already in progress (cycle)");
            continue;
        }
        match ns_lookup.ns_addresses(ns, ctx).await {
            Ok(ips) if !ips.is_empty() => {
                return Ok(ips.into_iter().map(|ip| params.ns_addr(ip)).collect());
            }
            Ok(_) => tracing::debug!(ns = %ns, "NS name has no addresses"),
            Err(e) => {
                tracing::debug!(ns = %ns, error = %e, "NS address lookup failed");
                last_error = Some(e);
            }
        }
    }
    Err(last_error.unwrap_or_else(|| {
        anyhow::anyhow!("No address found for any nameserver of the glueless referral")
    }))
}

/// The zone cut a referral delegates to: the owner of the in-bailiwick NS
/// RRset (the query name must be at or below it). Most specific wins.
fn referral_cut(response: &Message, query_name: &DnsName) -> Option<DnsName> {
    response
        .authority
        .iter()
        .filter(|rr| matches!(rr.rdata, RData::NS(_)) && query_name.is_subdomain_of(&rr.name))
        .map(|rr| &rr.name)
        .max_by_key(|name| name.label_count())
        .cloned()
}

/// Extract IP addresses from the additional section for NS records in the authority section.
///
/// Bailiwick rules applied:
/// - NS records: the owner name must be a parent of (or equal to) the query name
///   (i.e. the parent we just queried is authoritative for that zone cut).
/// - Glue records: the owner name must match one of the NS targets we are about
///   to follow. Sibling-domain glue is legitimate and common — the root zone,
///   for example, answers `com.` delegations with `a.gtld-servers.net.` glue.
///   Rejecting out-of-zone glue breaks real-world recursion from root hints.
fn extract_referral_addresses(
    response: &Message,
    query_name: &DnsName,
    params: &IterParams<'_>,
) -> Vec<SocketAddr> {
    let ns_records: Vec<(&DnsName, &DnsName)> = response
        .authority
        .iter()
        .filter_map(|rr| match &rr.rdata {
            RData::NS(ns_target) => {
                if query_name.is_subdomain_of(&rr.name) {
                    Some((&rr.name, ns_target))
                } else {
                    tracing::debug!(
                        ns_owner = %rr.name,
                        query = %query_name,
                        "Rejected out-of-bailiwick NS record"
                    );
                    None
                }
            }
            _ => None,
        })
        .collect();

    if ns_records.is_empty() {
        return Vec::new();
    }

    let ns_names: Vec<&DnsName> = ns_records.iter().map(|(_, target)| *target).collect();

    let mut addrs = Vec::new();

    for rr in &response.additional {
        let matches_ns = ns_names.iter().any(|ns| **ns == rr.name);
        if !matches_ns {
            continue;
        }
        match &rr.rdata {
            RData::A(ip) => addrs.push(params.ns_addr((*ip).into())),
            RData::AAAA(ip) => addrs.push(params.ns_addr((*ip).into())),
            _ => {}
        }
    }

    addrs
}

/// NS target names of the delegation to `cut` in the authority section.
fn extract_ns_names(response: &Message, cut: &DnsName) -> Vec<DnsName> {
    response
        .authority
        .iter()
        .filter(|rr| rr.name == *cut)
        .filter_map(|rr| match &rr.rdata {
            RData::NS(name) => Some(name.clone()),
            _ => None,
        })
        .collect()
}

/// Follow CNAME chains in a response.
pub fn follow_cnames(
    response: &Message,
    original_name: &DnsName,
    original_type: RecordType,
) -> Option<DnsName> {
    let mut current = original_name.clone();

    for _ in 0..16 {
        // Max CNAME chain length
        let cname_target = response.answers.iter().find_map(|rr| {
            if rr.name == current
                && rr.rtype == RecordType::CNAME
                && let RData::CNAME(target) = &rr.rdata
            {
                return Some(target.clone());
            }
            None
        });

        match cname_target {
            Some(target) => {
                // Check if we have an answer for the CNAME target
                let has_answer = response
                    .answers
                    .iter()
                    .any(|rr| rr.name == target && rr.rtype == original_type);
                if has_answer {
                    return None; // Answer already present, no further resolution needed
                }
                current = target;
            }
            None => {
                if current != *original_name {
                    return Some(current); // Need to resolve this CNAME target
                }
                return None;
            }
        }
    }

    None // Chain too long
}

/// Generate a query ID. Prefers `getrandom`; on entropy-source failure falls
/// back to a time/stack-address mix so we never panic the resolver hot path.
/// The fallback is not cryptographically strong but is unpredictable enough
/// to defeat off-path response spoofing for the window the entropy source
/// remains unavailable. A single warn log is emitted on fallback.
pub(crate) fn rand_id() -> u16 {
    let mut buf = [0u8; 2];
    if getrandom::fill(&mut buf).is_ok() {
        return u16::from_ne_bytes(buf);
    }

    use std::sync::atomic::{AtomicBool, Ordering};
    static WARNED: AtomicBool = AtomicBool::new(false);
    if !WARNED.swap(true, Ordering::Relaxed) {
        tracing::warn!("getrandom unavailable; falling back to degraded query-ID source");
    }

    use std::time::{SystemTime, UNIX_EPOCH};
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.subsec_nanos())
        .unwrap_or(0);
    let stack_addr = &buf as *const _ as usize as u32;
    let mixed = nanos ^ stack_addr;
    (mixed as u16) ^ ((mixed >> 16) as u16)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol::record::ResourceRecord;
    use std::net::Ipv4Addr;

    fn test_params() -> IterParams<'static> {
        static DELEGATIONS: std::sync::LazyLock<DelegationCache> =
            std::sync::LazyLock::new(DelegationCache::new);
        IterParams {
            roots: &[],
            delegations: &DELEGATIONS,
            max_depth: 10,
            timeout: Duration::from_secs(1),
            flags: QueryFlags::default(),
            lab_addrs: None,
        }
    }

    #[test]
    fn test_root_hints() {
        let hints = root_hints();
        assert_eq!(hints.len(), 13);
        assert!(hints.iter().all(|s| s.port() == 53));
        assert!(hints.iter().all(|s| s.is_ipv4()));
    }

    #[test]
    fn test_rand_id_does_not_panic_and_is_distributed() {
        // Calls in the thousands must not panic and must produce more than
        // a handful of distinct values -- guards against a degenerate
        // fallback path returning a constant.
        use std::collections::HashSet;
        let mut seen = HashSet::new();
        for _ in 0..1000 {
            seen.insert(rand_id());
        }
        assert!(
            seen.len() > 100,
            "rand_id distribution too narrow: only {} unique values",
            seen.len()
        );
    }

    #[test]
    fn test_build_query() {
        let name = DnsName::from_str("example.com").unwrap();
        let msg =
            transport::build_query(0x1234, &name, RecordType::A, QueryFlags::iterative(false));

        assert_eq!(msg.header.id, 0x1234);
        assert!(!msg.header.qr);
        assert!(!msg.header.rd);
        assert_eq!(msg.questions.len(), 1);
        assert_eq!(msg.questions[0].qtype, RecordType::A);
    }

    #[test]
    fn test_build_query_includes_outbound_opt() {
        // Phase D: outbound iterative queries must advertise EDNS so
        // upstream servers know we can accept > 512 B responses. Without
        // OPT, every DNSSEC-signed delegation the root hands us gets
        // truncated and we fall back to TCP for no reason.
        let name = DnsName::from_str("com").unwrap();
        let msg = transport::build_query(1, &name, RecordType::NS, QueryFlags::iterative(false));
        let opt = msg.edns.as_ref().expect("outbound query must carry OPT");
        assert_eq!(
            opt.udp_payload_size,
            crate::protocol::edns::runtime().udp_payload_size
        );
        assert_eq!(opt.version, 0);
        assert!(!opt.dnssec_ok);

        // Wire-level sanity: re-encode, re-decode, OPT survives.
        let wire = msg.encode();
        let decoded = crate::protocol::message::Message::decode(&wire).unwrap();
        assert!(decoded.edns.is_some());
    }

    #[test]
    fn test_extract_referral_addresses() {
        let ns_name = DnsName::from_str("ns1.example.com").unwrap();
        let response = Message {
            header: crate::protocol::header::Header {
                id: 1,
                qr: true,
                opcode: crate::protocol::opcode::Opcode::Query,
                aa: false,
                tc: false,
                rd: false,
                ra: false,
                ad: false,
                cd: false,
                rcode: Rcode::NoError,
                qd_count: 0,
                an_count: 0,
                ns_count: 1,
                ar_count: 1,
            },
            questions: vec![],
            answers: vec![],
            authority: vec![ResourceRecord {
                name: DnsName::from_str("example.com").unwrap(),
                rtype: RecordType::NS,
                rclass: RecordClass::IN,
                ttl: 3600,
                rdata: RData::NS(ns_name.clone()),
            }],
            additional: vec![ResourceRecord {
                name: ns_name,
                rtype: RecordType::A,
                rclass: RecordClass::IN,
                ttl: 3600,
                rdata: RData::A(Ipv4Addr::new(192, 0, 2, 1)),
            }],
            edns: None,
        };

        // Query for www.example.com — NS at example.com is in-bailiwick
        let query_name = DnsName::from_str("www.example.com").unwrap();
        let addrs = extract_referral_addresses(&response, &query_name, &test_params());
        assert_eq!(addrs.len(), 1);
        assert_eq!(
            addrs[0],
            SocketAddr::new(Ipv4Addr::new(192, 0, 2, 1).into(), 53)
        );

        // Query for www.other.com — NS at example.com is out-of-bailiwick
        let other_name = DnsName::from_str("www.other.com").unwrap();
        let addrs = extract_referral_addresses(&response, &other_name, &test_params());
        assert_eq!(addrs.len(), 0);
    }

    /// Regression: the root zone delegates `com.` with glue hosted under
    /// `gtld-servers.net.`. That glue is out-of-bailiwick for `com.` but is the
    /// standard and correct way for the root to deliver the delegation. A prior
    /// over-strict filter rejected it and left full recursion from root hints
    /// unable to follow any TLD referral.
    #[test]
    fn test_accepts_sibling_glue_in_delegation() {
        let gtld = DnsName::from_str("a.gtld-servers.net").unwrap();
        let response = Message {
            header: crate::protocol::header::Header {
                id: 1,
                qr: true,
                opcode: crate::protocol::opcode::Opcode::Query,
                aa: false,
                tc: false,
                rd: false,
                ra: false,
                ad: false,
                cd: false,
                rcode: Rcode::NoError,
                qd_count: 0,
                an_count: 0,
                ns_count: 1,
                ar_count: 1,
            },
            questions: vec![],
            answers: vec![],
            authority: vec![ResourceRecord {
                name: DnsName::from_str("com").unwrap(),
                rtype: RecordType::NS,
                rclass: RecordClass::IN,
                ttl: 172800,
                rdata: RData::NS(gtld.clone()),
            }],
            additional: vec![ResourceRecord {
                name: gtld,
                rtype: RecordType::A,
                rclass: RecordClass::IN,
                ttl: 172800,
                rdata: RData::A(Ipv4Addr::new(192, 5, 6, 30)),
            }],
            edns: None,
        };

        let query = DnsName::from_str("google.com").unwrap();
        let addrs = extract_referral_addresses(&response, &query, &test_params());
        assert_eq!(addrs.len(), 1, "sibling glue must be accepted");
        assert_eq!(
            addrs[0],
            SocketAddr::new(Ipv4Addr::new(192, 5, 6, 30).into(), 53)
        );
    }
}
