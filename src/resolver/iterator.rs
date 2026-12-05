use super::transport::{self, QueryFlags};
use crate::protocol::message::Message;
use crate::protocol::name::DnsName;
use crate::protocol::rcode::Rcode;
use crate::protocol::rdata::RData;
use crate::protocol::record::RecordType;
use std::collections::HashSet;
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
    /// Where every resolution (including glueless NS lookups) starts.
    pub roots: &'a [SocketAddr],
    /// Maximum referrals followed per lookup.
    pub max_depth: u8,
    /// Per-exchange timeout.
    pub timeout: Duration,
    pub flags: QueryFlags,
    /// Test lab: nameserver IPs learnt from glue / NS lookups are mapped to
    /// mock servers on 127.0.0.1 (one port each), since loopback aliases
    /// like 127.0.0.2 don't exist on macOS / FreeBSD CI runners.
    #[cfg(test)]
    pub lab_addrs: Option<&'a std::collections::HashMap<IpAddr, SocketAddr>>,
}

impl<'a> IterParams<'a> {
    pub fn new(
        roots: &'a [SocketAddr],
        max_depth: u8,
        timeout: Duration,
        flags: QueryFlags,
    ) -> Self {
        Self {
            roots,
            max_depth,
            timeout,
            flags,
            #[cfg(test)]
            lab_addrs: None,
        }
    }

    /// Where to send queries for a nameserver at `ip`.
    fn ns_addr(&self, ip: IpAddr) -> SocketAddr {
        #[cfg(test)]
        if let Some(addr) = self.lab_addrs.and_then(|m| m.get(&ip)) {
            return *addr;
        }
        SocketAddr::new(ip, 53)
    }
}

/// Nesting limit for glueless NS lookups (an NS lookup that itself needs
/// a glueless NS lookup, ...).
const MAX_GLUE_DEPTH: u8 = 3;
/// Total glueless NS lookups per top-level resolution.
const MAX_GLUE_LOOKUPS: u8 = 8;
/// NS names tried per glueless referral before giving up.
const MAX_GLUELESS_NS_TRIED: usize = 3;

/// Mutable state shared by a resolution and its nested NS lookups.
/// Phase 2b grows this into the per-client-query context.
struct IterState {
    /// Lookups currently on the stack: a repeat is a dependency cycle
    /// (ns1.a. needs ns2.b. needs ns1.a.).
    in_progress: HashSet<(DnsName, RecordType)>,
    glue_lookups_left: u8,
}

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

/// Perform iterative resolution starting from the root servers in
/// `params`. Follows referrals (NS delegations) until we get an answer,
/// resolving nameserver addresses itself when a referral has no glue.
pub async fn iterate(
    question_name: &DnsName,
    question_type: RecordType,
    params: &IterParams<'_>,
) -> anyhow::Result<Message> {
    let mut state = IterState {
        in_progress: HashSet::new(),
        glue_lookups_left: MAX_GLUE_LOOKUPS,
    };
    iterate_inner(question_name, question_type, params, &mut state, 0).await
}

fn iterate_inner<'a>(
    question_name: &'a DnsName,
    question_type: RecordType,
    params: &'a IterParams<'a>,
    state: &'a mut IterState,
    glue_depth: u8,
) -> Pin<Box<dyn Future<Output = anyhow::Result<Message>> + Send + 'a>> {
    Box::pin(async move {
        let key = (question_name.clone(), question_type);
        if !state.in_progress.insert(key.clone()) {
            anyhow::bail!("Resolution loop: {question_name} {question_type} depends on itself");
        }
        let result =
            follow_referrals(question_name, question_type, params, state, glue_depth).await;
        state.in_progress.remove(&key);
        result
    })
}

async fn follow_referrals(
    question_name: &DnsName,
    question_type: RecordType,
    params: &IterParams<'_>,
    state: &mut IterState,
    glue_depth: u8,
) -> anyhow::Result<Message> {
    let mut servers = params.roots.to_vec();
    // The zone the current `servers` are authoritative for. Every referral
    // must move strictly closer to the query name, or a lame / malicious
    // server could bounce us around until max_depth.
    let mut zone = DnsName::root();

    for depth in 1..=params.max_depth {
        // Try each server until one responds
        let mut last_error = None;
        let mut response = None;

        for server in &servers {
            match query_server(
                question_name,
                question_type,
                *server,
                params.flags,
                params.timeout,
            )
            .await
            {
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
            None => {
                return Err(last_error.unwrap_or_else(|| anyhow::anyhow!("No servers available")));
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
            anyhow::bail!("Referral from {zone} to {cut} does not descend towards {question_name}");
        }

        let mut referral_servers = extract_referral_addresses(&resp, question_name, params);
        if referral_servers.is_empty() {
            let ns_names = extract_ns_names(&resp, &cut);
            tracing::debug!(zone = %cut, ns = ?ns_names, "Glueless referral; resolving NS addresses");
            referral_servers = resolve_ns_addresses(&ns_names, params, state, glue_depth).await?;
        }

        tracing::debug!(depth, zone = %cut, servers = ?referral_servers, "Following referral");
        zone = cut;
        servers = referral_servers;
    }

    anyhow::bail!("Max recursion depth ({}) exceeded", params.max_depth)
}

/// Resolve the addresses of a glueless referral's nameservers. Stops at
/// the first NS that yields addresses.
async fn resolve_ns_addresses(
    ns_names: &[DnsName],
    params: &IterParams<'_>,
    state: &mut IterState,
    glue_depth: u8,
) -> anyhow::Result<Vec<SocketAddr>> {
    if glue_depth >= MAX_GLUE_DEPTH {
        anyhow::bail!("Glueless referral nesting exceeds {MAX_GLUE_DEPTH}");
    }
    for ns in ns_names.iter().take(MAX_GLUELESS_NS_TRIED) {
        if state.in_progress.contains(&(ns.clone(), RecordType::A)) {
            tracing::debug!(ns = %ns, "Skipping NS whose address lookup is already in progress (cycle)");
            continue;
        }
        if state.glue_lookups_left == 0 {
            anyhow::bail!("Glueless NS lookup budget ({MAX_GLUE_LOOKUPS}) exhausted");
        }
        state.glue_lookups_left -= 1;

        match iterate_inner(ns, RecordType::A, params, state, glue_depth + 1).await {
            Ok(resp) => {
                let addrs: Vec<SocketAddr> = resp
                    .answers
                    .iter()
                    .filter(|rr| rr.name == *ns)
                    .filter_map(|rr| match &rr.rdata {
                        RData::A(ip) => Some(params.ns_addr((*ip).into())),
                        _ => None,
                    })
                    .collect();
                if !addrs.is_empty() {
                    return Ok(addrs);
                }
                tracing::debug!(ns = %ns, "NS name has no A records");
            }
            Err(e) => tracing::debug!(ns = %ns, error = %e, "NS address lookup failed"),
        }
    }
    anyhow::bail!("No address found for any nameserver of the glueless referral")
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
    use crate::protocol::record::{RecordClass, ResourceRecord};
    use std::net::Ipv4Addr;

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
        let addrs = extract_referral_addresses(&response, &query_name, &test_params(&[]));
        assert_eq!(addrs.len(), 1);
        assert_eq!(
            addrs[0],
            SocketAddr::new(Ipv4Addr::new(192, 0, 2, 1).into(), 53)
        );

        // Query for www.other.com — NS at example.com is out-of-bailiwick
        let other_name = DnsName::from_str("www.other.com").unwrap();
        let addrs = extract_referral_addresses(&response, &other_name, &test_params(&[]));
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
        let addrs = extract_referral_addresses(&response, &query, &test_params(&[]));
        assert_eq!(addrs.len(), 1, "sibling glue must be accepted");
        assert_eq!(
            addrs[0],
            SocketAddr::new(Ipv4Addr::new(192, 5, 6, 30).into(), 53)
        );
    }

    // ---- Lab tests: mock servers on 127.0.0.1, fake glue IPs mapped to them.

    use crate::resolver::transport::test_server::{self, MockServer, Via};
    use std::collections::HashMap;
    use std::sync::Arc;

    fn test_params(roots: &[SocketAddr]) -> IterParams<'_> {
        IterParams::new(
            roots,
            10,
            Duration::from_secs(1),
            QueryFlags::iterative(false),
        )
    }

    fn name(s: &str) -> DnsName {
        DnsName::from_str(s).unwrap()
    }

    fn rr(owner: &str, rtype: RecordType, rdata: RData) -> ResourceRecord {
        ResourceRecord {
            name: name(owner),
            rtype,
            rclass: RecordClass::IN,
            ttl: 300,
            rdata,
        }
    }

    fn a(owner: &str, last: u8) -> ResourceRecord {
        rr(
            owner,
            RecordType::A,
            RData::A(Ipv4Addr::new(192, 0, 2, last)),
        )
    }

    fn ns(owner: &str, target: &str) -> ResourceRecord {
        rr(owner, RecordType::NS, RData::NS(name(target)))
    }

    /// Referral to `cut` served by `targets`, with optional glue.
    fn referral(q: &Message, cut: &str, targets: &[&str], glue: Vec<ResourceRecord>) -> Message {
        let mut resp = test_server::reply_to(q);
        resp.authority = targets.iter().map(|t| ns(cut, t)).collect();
        resp.additional = glue;
        resp
    }

    /// Authoritative answer.
    fn answer(q: &Message, answers: Vec<ResourceRecord>) -> Message {
        let mut resp = test_server::reply_to(q);
        resp.header.aa = true;
        resp.answers = answers;
        resp
    }

    fn qname(q: &Message) -> String {
        q.questions[0].name.to_dotted().to_lowercase()
    }

    async fn mock(
        f: impl Fn(&Message, &str) -> Option<Message> + Send + Sync + 'static,
    ) -> MockServer {
        test_server::start(Arc::new(move |q, _| f(q, &qname(q)))).await
    }

    fn lab_map(entries: &[(u8, &MockServer)]) -> HashMap<IpAddr, SocketAddr> {
        entries
            .iter()
            .map(|(last, m)| (IpAddr::V4(Ipv4Addr::new(192, 0, 2, *last)), m.addr))
            .collect()
    }

    #[tokio::test]
    async fn follows_referral_with_glue() {
        let zone = mock(|q, n| match n {
            "www.example.test." => Some(answer(q, vec![a("www.example.test", 80)])),
            _ => None,
        })
        .await;
        let root = mock(|q, _| {
            Some(referral(
                q,
                "example.test",
                &["ns.example.test"],
                vec![a("ns.example.test", 3)],
            ))
        })
        .await;
        let map = lab_map(&[(3, &zone)]);
        let roots = [root.addr];
        let mut params = test_params(&roots);
        params.lab_addrs = Some(&map);

        let resp = iterate(&name("www.example.test"), RecordType::A, &params)
            .await
            .unwrap();
        assert_eq!(resp.answers, vec![a("www.example.test", 80)]);
    }

    #[tokio::test]
    async fn follows_glueless_referral() {
        // example.test is served by ns.glue.test, whose address the root
        // referral doesn't carry: it must be resolved from the root.
        let example = mock(|q, n| match n {
            "www.example.test." => Some(answer(q, vec![a("www.example.test", 80)])),
            _ => None,
        })
        .await;
        let glue = mock(|q, n| match n {
            "ns.glue.test." => Some(answer(q, vec![a("ns.glue.test", 3)])),
            _ => None,
        })
        .await;
        let root = mock(|q, n| {
            if n.ends_with("example.test.") {
                Some(referral(q, "example.test", &["ns.glue.test"], vec![]))
            } else if n.ends_with("glue.test.") {
                Some(referral(
                    q,
                    "glue.test",
                    &["ns1.glue.test"],
                    vec![a("ns1.glue.test", 2)],
                ))
            } else {
                None
            }
        })
        .await;
        let map = lab_map(&[(2, &glue), (3, &example)]);
        let roots = [root.addr];
        let mut params = test_params(&roots);
        params.lab_addrs = Some(&map);

        let resp = iterate(&name("www.example.test"), RecordType::A, &params)
            .await
            .unwrap();
        assert_eq!(resp.answers, vec![a("www.example.test", 80)]);
        assert_eq!(glue.udp_count(), 1);
        assert_eq!(example.udp_count(), 1);
    }

    #[tokio::test]
    async fn cyclic_glueless_referral_fails_fast() {
        // a.test is served by ns.b.test, b.test by ns.a.test, no glue:
        // resolution can never finish and must not loop or hang.
        let root = mock(|q, n| {
            if n.ends_with("a.test.") {
                Some(referral(q, "a.test", &["ns.b.test"], vec![]))
            } else if n.ends_with("b.test.") {
                Some(referral(q, "b.test", &["ns.a.test"], vec![]))
            } else {
                None
            }
        })
        .await;
        let roots = [root.addr];
        let params = test_params(&roots);

        let res = tokio::time::timeout(
            Duration::from_secs(5),
            iterate(&name("www.a.test"), RecordType::A, &params),
        )
        .await
        .expect("cyclic glueless referral must not hang");
        assert!(res.is_err());
        // www.a.test, ns.b.test, ns.a.test — then the cycle is detected.
        assert!(
            root.udp_count() <= 3,
            "root queried {} times",
            root.udp_count()
        );
    }

    #[tokio::test]
    async fn glueless_lookup_budget_is_bounded() {
        // Every NS name lives in a fresh zone that is itself glueless:
        // n0.test -> ns.n1.test, n1.test -> ns.n2.test, ... forever.
        let root = mock(|q, n| {
            let label = n.split('.').rev().nth(2)?; // "nK" in [..].nK.test.
            let k: u32 = label.strip_prefix('n')?.parse().ok()?;
            let target = format!("ns.n{}.test", k + 1);
            Some(referral(
                q,
                &format!("n{k}.test"),
                &[target.as_str()],
                vec![],
            ))
        })
        .await;
        let roots = [root.addr];
        let params = test_params(&roots);
        let res = iterate(&name("www.n0.test"), RecordType::A, &params).await;
        assert!(res.is_err());
        assert!(
            root.udp_count() <= 1 + usize::from(MAX_GLUE_DEPTH),
            "root queried {} times",
            root.udp_count()
        );
    }

    #[tokio::test]
    async fn non_descending_referral_is_rejected() {
        // The "test" servers refer back to "test" (lame / upward referral).
        let lame =
            mock(|q, _| Some(referral(q, "test", &["ns.test"], vec![a("ns.test", 4)]))).await;
        let root =
            mock(|q, _| Some(referral(q, "test", &["ns.test"], vec![a("ns.test", 4)]))).await;
        let map = lab_map(&[(4, &lame)]);
        let roots = [root.addr];
        let mut params = test_params(&roots);
        params.lab_addrs = Some(&map);

        let err = iterate(&name("www.example.test"), RecordType::A, &params)
            .await
            .unwrap_err();
        assert!(err.to_string().contains("does not descend"), "{err}");
        assert_eq!(lame.udp_count(), 1);
    }

    #[tokio::test]
    async fn truncated_referral_is_retried_over_tcp() {
        let zone = mock(|q, _| Some(answer(q, vec![a("www.example.test", 80)]))).await;
        let root = test_server::start(Arc::new(|q, via| {
            let mut resp = referral(
                q,
                "example.test",
                &["ns.example.test"],
                vec![a("ns.example.test", 3)],
            );
            if via == Via::Udp {
                resp.authority.clear();
                resp.additional.clear();
                resp.header.tc = true;
            }
            Some(resp)
        }))
        .await;
        let map = lab_map(&[(3, &zone)]);
        let roots = [root.addr];
        let mut params = test_params(&roots);
        params.lab_addrs = Some(&map);

        let resp = iterate(&name("www.example.test"), RecordType::A, &params)
            .await
            .unwrap();
        assert_eq!(resp.answers.len(), 1);
        assert_eq!(root.tcp_count(), 1);
    }
}
