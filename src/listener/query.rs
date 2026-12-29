//! Query handling shared by the UDP, TCP and DoT listeners: EDNS
//! negotiation, RPZ / authoritative / resolver dispatch, the small fixed
//! responses (REFUSED, SERVFAIL, BADVERS, NOTIMP), truncation and query logging.

use super::*;
use crate::auth::engine::AuthEngine;
use crate::cache::CacheStore;
use crate::protocol::edns::{self, EdnsOpt, MIN_UDP_PAYLOAD_SIZE};
use crate::protocol::header::{HEADER_SIZE, Header};
use crate::protocol::message::Message;
use crate::protocol::name::DnsName;
use crate::protocol::rcode::Rcode;
use crate::protocol::record::{RecordClass, RecordType};
use crate::resolver::Resolver;
use crate::rpz::RpzEngine;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::Duration;

/// Global flag driving per-query logging. Set once at startup from
/// `[logging].query_log`. Checked on the hot path, so keep this branch
/// predictable and allocation-free when disabled.
static QUERY_LOG_ENABLED: AtomicBool = AtomicBool::new(false);

/// Optional operator-configurable ceiling on a single query's resolution.
/// 0 = unset → listeners fall back to their per-transport defaults. Set
/// once at startup; read once per query via `Ordering::Relaxed` — cheaper
/// than reloading config on every packet.
static QUERY_TIMEOUT_MS: AtomicU64 = AtomicU64::new(0);

pub fn set_query_log_enabled(enabled: bool) {
    QUERY_LOG_ENABLED.store(enabled, Ordering::Relaxed);
}

pub fn set_query_timeout_ms(ms: u64) {
    QUERY_TIMEOUT_MS.store(ms, Ordering::Relaxed);
}

/// Resolve the effective query timeout for a listener, honoring the
/// operator override when set and otherwise returning the transport
/// default. Called once per query — branch-light and allocation-free.
#[inline]
pub(crate) fn effective_query_timeout(default: Duration) -> Duration {
    let override_ms = QUERY_TIMEOUT_MS.load(Ordering::Relaxed);
    if override_ms == 0 {
        default
    } else {
        Duration::from_millis(override_ms)
    }
}

#[inline]
fn query_log_enabled() -> bool {
    QUERY_LOG_ENABLED.load(Ordering::Relaxed)
}

/// Emit one INFO line per resolved query, when `[logging].query_log = true`.
/// Extracts qname/qtype from the raw query and rcode from the first 4 bytes
/// of the response (header flags low nibble). Silent on malformed packets —
/// the listener's FORMERR path already logs those separately at debug.
pub(crate) fn log_query(src: SocketAddr, query: &[u8], response: &[u8], transport: &'static str) {
    if !query_log_enabled() {
        return;
    }
    let Some(FastQuery { name, qtype, .. }) = parse_query_fast(query) else {
        return;
    };
    let rcode = if response.len() >= 4 {
        response[3] & 0x0F
    } else {
        0
    };
    tracing::info!(
        target: "rdns::query",
        %src,
        qname = %name,
        qtype = %qtype,
        rcode = rcode,
        transport = transport,
        "query"
    );
}

/// Maximum UDP response size when the client did not advertise EDNS0 —
/// RFC 1035 §2.3.4.
const LEGACY_UDP_LIMIT: usize = 512;

/// Apply `minimal-responses` semantics (matches Unbound's default): stub
/// resolvers never use the authority/additional sections on positive
/// answers, so shipping them just eats UDP budget and makes truncation
/// more likely. Keep authority only when the client needs SOA for
/// negative caching (RFC 2308). Drop additional unconditionally —
/// clients that want glue can re-query for it.
#[inline]
pub(crate) fn minimal_keep_authority(is_negative: bool) -> bool {
    is_negative
}

/// RFC 6891 §9: BADVERS is extended RCODE 16. Low 4 bits (0) go in the
/// header rcode; high 8 bits (1) go in the OPT TTL's extended-rcode byte.
const BADVERS_EXTENDED_RCODE_HI: u8 = 1;

/// Result of inspecting a query's additional section for EDNS0 OPT records.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum QueryEdns {
    /// No valid OPT record found (or packet is truncated/malformed).
    None,
    /// Exactly one OPT record found.
    One(EdnsOpt),
    /// More than one OPT record found — RFC 6891 §6.1.1 requires FORMERR.
    MultipleOpt,
}

/// Extract the client's OPT pseudo-record from a raw DNS query, detecting
/// duplicate OPT records per RFC 6891 §6.1.1.
///
/// Walks the question and RR sections just enough to inspect every record in
/// additional. Queries in the wild nearly always have qd=1, an=ns=0, and
/// ar∈{0,1} so the walk is short. Malformed/truncated packets yield
/// `QueryEdns::None` and the listener's normal FORMERR / SERVFAIL paths take
/// over if the packet is actually broken.
pub(crate) fn parse_edns_from_query_strict(buf: &[u8]) -> QueryEdns {
    if buf.len() < HEADER_SIZE {
        return QueryEdns::None;
    }
    let qd = u16::from_be_bytes([buf[4], buf[5]]);
    let an = u16::from_be_bytes([buf[6], buf[7]]);
    let ns = u16::from_be_bytes([buf[8], buf[9]]);
    let ar = u16::from_be_bytes([buf[10], buf[11]]);
    if ar == 0 {
        return QueryEdns::None;
    }

    // Names are skipped, not decoded: no allocation on the per-packet path.
    let mut offset = HEADER_SIZE;
    for _ in 0..qd {
        let Some(next) = skip_name_wire(buf, offset).and_then(|o| o.checked_add(4)) else {
            return QueryEdns::None;
        };
        offset = next;
    }
    for _ in 0..(an as u32 + ns as u32) {
        let Some(name_end) = skip_name_wire(buf, offset) else {
            return QueryEdns::None;
        };
        let Some(hdr_end) = name_end.checked_add(10) else {
            return QueryEdns::None;
        };
        if hdr_end > buf.len() {
            return QueryEdns::None;
        }
        let rdlen = u16::from_be_bytes([buf[name_end + 8], buf[name_end + 9]]) as usize;
        let Some(next) = hdr_end.checked_add(rdlen) else {
            return QueryEdns::None;
        };
        offset = next;
    }

    let mut found: Option<EdnsOpt> = None;
    let mut opt_count: usize = 0;
    for _ in 0..ar {
        let Some(name_end) = skip_name_wire(buf, offset) else {
            return QueryEdns::None;
        };
        let Some(rdata_start) = name_end.checked_add(10) else {
            return QueryEdns::None;
        };
        if rdata_start > buf.len() {
            return QueryEdns::None;
        }
        let rtype = u16::from_be_bytes([buf[name_end], buf[name_end + 1]]);
        let class = u16::from_be_bytes([buf[name_end + 2], buf[name_end + 3]]);
        let ttl = u32::from_be_bytes([
            buf[name_end + 4],
            buf[name_end + 5],
            buf[name_end + 6],
            buf[name_end + 7],
        ]);
        let rdlen = u16::from_be_bytes([buf[name_end + 8], buf[name_end + 9]]) as usize;
        let Some(rdata_end) = rdata_start.checked_add(rdlen) else {
            return QueryEdns::None;
        };
        if rdata_end > buf.len() {
            return QueryEdns::None;
        }
        if rtype == u16::from(RecordType::OPT) {
            opt_count += 1;
            if opt_count > 1 {
                return QueryEdns::MultipleOpt;
            }
            found = EdnsOpt::from_rr_fields(class, ttl, &buf[rdata_start..rdata_end]).ok();
        }
        offset = rdata_end;
    }
    match found {
        Some(opt) => QueryEdns::One(opt),
        None => QueryEdns::None,
    }
}

/// Extract the client's OPT pseudo-record from a raw DNS query, if there is
/// a single valid OPT record.
pub(crate) fn parse_edns_from_query(buf: &[u8]) -> Option<EdnsOpt> {
    match parse_edns_from_query_strict(buf) {
        QueryEdns::One(opt) => Some(opt),
        QueryEdns::None | QueryEdns::MultipleOpt => None,
    }
}

/// Build a FORMERR response carrying one server OPT record (RFC 6891 §6.1.1, §7).
pub(crate) fn build_formerr_with_opt(buf: &[u8]) -> Vec<u8> {
    let id = if buf.len() >= 2 {
        u16::from_be_bytes([buf[0], buf[1]])
    } else {
        0
    };
    let mut msg = Message::formerr(id);
    msg.edns = Some(server_edns_opt(false));
    msg.encode()
}

/// Effective UDP response size for this query: honor the client's EDNS
/// advertisement, clamped into [MIN_UDP_PAYLOAD_SIZE, server runtime size].
/// No EDNS ⇒ RFC 1035 legacy 512 B ceiling.
pub(crate) fn effective_udp_response_size(client_edns: Option<&EdnsOpt>) -> usize {
    match client_edns {
        Some(opt) => opt
            .udp_payload_size
            .max(MIN_UDP_PAYLOAD_SIZE)
            .min(edns::runtime().udp_payload_size) as usize,
        None => LEGACY_UDP_LIMIT,
    }
}

/// The OPT record we attach to a response. Emitted only when the query
/// carried OPT — RFC 6891 §6.1.1 forbids introducing an OPT the client
/// did not ask for.
///
/// `dnssec_ok` echoes the client's DO bit (RFC 3225 §3): it tells a DO
/// client that DNSSEC records were not stripped.
pub(crate) fn server_edns_opt(dnssec_ok: bool) -> EdnsOpt {
    EdnsOpt {
        udp_payload_size: edns::runtime().udp_payload_size,
        extended_rcode: 0,
        version: 0,
        dnssec_ok,
        z: 0,
        options: Vec::new(),
    }
}

/// Append `opt` as a pseudo-RR to `buf` and increment the header's AR count.
/// Used by fast-path builders that produce raw wire bytes directly.
fn append_opt_and_bump_ar(buf: &mut Vec<u8>, opt: &EdnsOpt) {
    opt.encode_rr(buf);
    if buf.len() >= HEADER_SIZE {
        let ar = u16::from_be_bytes([buf[10], buf[11]]).saturating_add(1);
        buf[10..12].copy_from_slice(&ar.to_be_bytes());
    }
}

/// Build a REFUSED response. `ra` says whether this client may use
/// recursion; `ede` is the reason to send with it, if the client used EDNS.
fn build_refused(
    fq: &FastQuery,
    ra: bool,
    ede: Option<u16>,
    client_edns: Option<&EdnsOpt>,
) -> Vec<u8> {
    let extra_ar = if client_edns.is_some() { 1 } else { 0 };
    let header = Header {
        id: fq.id,
        qr: true,
        opcode: crate::protocol::Opcode::from(0),
        aa: false,
        tc: false,
        rd: fq.rd,
        ra,
        ad: false,
        cd: false,
        rcode: Rcode::Refused,
        qd_count: 1,
        an_count: 0,
        ns_count: 0,
        ar_count: extra_ar,
    };

    let mut buf = Vec::with_capacity(64);
    header.encode(&mut buf);
    fq.name.encode(&mut buf);
    buf.extend_from_slice(&u16::from(fq.qtype).to_be_bytes());
    buf.extend_from_slice(&u16::from(fq.qclass).to_be_bytes());
    if client_edns.is_some() {
        let mut opt = server_edns_opt(client_do(client_edns));
        opt.options
            .extend(ede.map(edns::EdnsOption::extended_error));
        opt.encode_rr(&mut buf);
    }
    buf
}

/// The REFUSED response for a client not allowed to use recursion.
pub(super) fn refuse_recursion(fq: &FastQuery, client_edns: Option<&EdnsOpt>) -> Vec<u8> {
    build_refused(fq, false, None, client_edns)
}

/// The response to a query that must not be resolved upstream, or `None` if
/// it may be. For queries that local zones and the cache could not answer
/// directly; REFUSED, unless DNS64 can synthesize from cached data:
/// - RD clear: the client asked for local data only (RFC 1034 §4.3.1, #131).
/// - A class other than IN: upstream queries are always IN, so the answer
///   would be for a different question (#133).
#[inline]
pub(super) fn answer_without_upstream(
    resolver: &Resolver,
    rpz: &RpzEngine,
    fq: &FastQuery,
    client_edns: Option<&EdnsOpt>,
) -> Option<Vec<u8>> {
    let ede = if fq.qclass != RecordClass::IN {
        edns::ede::NOT_SUPPORTED
    } else if !fq.rd {
        if fq.qtype == RecordType::AAAA
            && let Some(message) =
                resolver.dns64_from_cache(&fq.name, fq.qclass, fq.client_flags(client_edns))
        {
            return Some(encode_resolved(rpz, fq, message, client_edns));
        }
        edns::ede::NOT_AUTHORITATIVE
    } else {
        return None;
    };
    Some(build_refused(fq, true, Some(ede), client_edns))
}

/// Build a BADVERS response (RFC 6891 §6.1.3) for a query carrying an EDNS
/// version we do not support. Header rcode stays NoError (low 4 bits of
/// extended rcode 16 are 0); OPT TTL carries the extended-rcode high byte
/// = 1 and advertises our highest supported VERSION (0). The client will
/// retry with that lower version.
pub(super) fn build_badvers_fast(
    id: u16,
    name: &DnsName,
    qtype: RecordType,
    qclass: RecordClass,
) -> Vec<u8> {
    let header = Header {
        id,
        qr: true,
        opcode: crate::protocol::Opcode::from(0),
        aa: false,
        tc: false,
        rd: false,
        ra: false,
        ad: false,
        cd: false,
        rcode: Rcode::NoError,
        qd_count: 1,
        an_count: 0,
        ns_count: 0,
        ar_count: 1,
    };
    let mut buf = Vec::with_capacity(64);
    header.encode(&mut buf);
    name.encode(&mut buf);
    buf.extend_from_slice(&u16::from(qtype).to_be_bytes());
    buf.extend_from_slice(&u16::from(qclass).to_be_bytes());
    let opt = EdnsOpt {
        udp_payload_size: edns::runtime().udp_payload_size,
        extended_rcode: BADVERS_EXTENDED_RCODE_HI,
        version: 0,
        dnssec_ok: false,
        z: 0,
        options: Vec::new(),
    };
    opt.encode_rr(&mut buf);
    buf
}

/// Whether the QR bit is set: a response, not a request. These are never
/// answered, not even with an error — the reply would itself be a response,
/// and a peer that also answers responses would keep the exchange going.
#[inline]
pub(super) fn is_response(buf: &[u8]) -> bool {
    buf.get(2).is_some_and(|flags| flags & 0x80 != 0)
}

/// The NOTIMP reply to a request whose opcode is not QUERY (NOTIFY, UPDATE,
/// ...), or `None` for standard queries, responses and anything shorter
/// than a header. The reply is a header with only the ID and opcode copied
/// (other opcodes give the sections and flags their own meaning, RFC 2136
/// §2), plus our OPT if the request had one (RFC 6891 §6.1.1).
#[inline]
pub(super) fn build_notimp(buf: &[u8]) -> Option<Vec<u8>> {
    const QR: u8 = 0x80;
    const OPCODE: u8 = 0x78;
    if buf.len() < HEADER_SIZE || buf[2] & QR != 0 || buf[2] & OPCODE == 0 {
        return None;
    }
    let mut response = vec![0u8; HEADER_SIZE];
    response[..2].copy_from_slice(&buf[..2]);
    response[2] = QR | (buf[2] & OPCODE);
    response[3] = u8::from(Rcode::NotImp);
    if let Some(client) = parse_edns_from_query(buf) {
        append_opt_and_bump_ar(&mut response, &server_edns_opt(client.dnssec_ok));
    }
    Some(response)
}

/// Process an incoming DNS query and produce a response.
/// Uses fast-path for cache hits to minimize allocations.
/// `recursion_allowed` controls whether the source IP is permitted to use the resolver.
/// An empty result means "send nothing" (RPZ Drop, or the message is itself
/// a response, which the listeners normally filter out before this).
pub(crate) async fn handle_query(
    buf: &[u8],
    cache: &CacheStore,
    resolver: &Option<Resolver>,
    auth: &Option<AuthEngine>,
    rpz: &RpzEngine,
    recursion_allowed: bool,
) -> Vec<u8> {
    if is_response(buf) {
        return Vec::new();
    }
    if let Some(response) = build_notimp(buf) {
        return response;
    }
    let mut response = handle_query_inner(buf, cache, resolver, auth, rpz, recursion_allowed).await;
    echo_cd(buf, &mut response);
    response
}

/// Resolve a parsed query with the resolver and encode the response
/// (without the CD echo — callers apply [`echo_cd`]). The resolver checks
/// its cache first.
pub(crate) async fn resolve_encoded(
    resolver: &Resolver,
    rpz: &RpzEngine,
    fq: &FastQuery,
    client_edns: Option<&EdnsOpt>,
) -> Vec<u8> {
    let client = fq.client_flags(client_edns);
    let response = resolver
        .resolve(&fq.name, fq.qtype, fq.qclass, client)
        .await;
    encode_resolved(rpz, fq, response, client_edns)
}

/// Apply RPZ to the resolver's `response` and encode it for the client.
fn encode_resolved(
    rpz: &RpzEngine,
    fq: &FastQuery,
    mut response: Message,
    client_edns: Option<&EdnsOpt>,
) -> Vec<u8> {
    // RPZ on the CNAME chain: the query name was checked before resolving.
    if let Some(rewritten) = rpz_chain_response(rpz, fq, &response.answers, client_edns) {
        return rewritten;
    }
    response.header.id = fq.id;
    response.header.rd = fq.rd;
    // The resolver's OPT carries only options meant for the client (EDE);
    // send them inside our server OPT.
    let options = response.edns.take().map(|o| o.options).unwrap_or_default();
    if client_edns.is_some() {
        let mut opt = server_edns_opt(client_do(client_edns));
        opt.options = options;
        response.edns = Some(opt);
    }
    response.encode()
}

/// Copy the query's CD bit into the response header (RFC 4035 §3.2.2) —
/// on every path: answers, SERVFAIL, REFUSED, RPZ, auth, BADVERS
/// (review C17). Byte 3 of the header holds RA, Z, AD, CD, RCODE.
pub(crate) fn echo_cd(query: &[u8], response: &mut [u8]) {
    const CD: u8 = 0x10;
    if query.len() > 3 && response.len() > 3 {
        response[3] = (response[3] & !CD) | (query[3] & CD);
    }
}

async fn handle_query_inner(
    buf: &[u8],
    cache: &CacheStore,
    resolver: &Option<Resolver>,
    auth: &Option<AuthEngine>,
    rpz: &RpzEngine,
    recursion_allowed: bool,
) -> Vec<u8> {
    let client_edns = match parse_edns_from_query_strict(buf) {
        QueryEdns::None => None,
        QueryEdns::One(opt) => Some(opt),
        QueryEdns::MultipleOpt => return build_formerr_with_opt(buf),
    };

    // BADVERS short-circuit (RFC 6891 §6.1.3): an EDNS version we don't
    // implement is answered only with an OPT that advertises our highest
    // supported version, nothing else.
    if let Some(opt) = &client_edns
        && opt.is_unsupported_version()
        && let Some(FastQuery {
            name,
            qtype,
            qclass,
            id,
            ..
        }) = parse_query_fast(buf)
    {
        return build_badvers_fast(id, &name, qtype, qclass);
    }
    // Fall through to FORMERR if we can't even parse the question.

    let client_edns_ref = client_edns.as_ref();

    // Fast path: parse just the question from wire format
    let dnssec_ok = client_do(client_edns_ref);
    if let Some(fq) = parse_query_fast(buf) {
        let FastQuery {
            ref name,
            qtype,
            qclass,
            id,
            rd,
            ..
        } = fq;
        // RPZ check
        if let Some(action) = rpz.check(name) {
            // Drop action: return empty response (caller must not send anything)
            if action == crate::rpz::policy::PolicyAction::Drop {
                return Vec::new();
            }
            // Rewritten answers are never AD (the builder's own records,
            // built with AD clear).
            let server_opt = client_edns.is_some().then(|| server_edns_opt(dnssec_ok));
            if let Some(response) = crate::rpz::build_response_wire(
                &action,
                id,
                rd,
                name,
                qtype,
                qclass,
                server_opt.as_ref(),
            ) {
                return response;
            }
        }

        // Authoritative check (always allowed regardless of ACL)
        if let Some(auth_engine) = auth {
            let server_opt = client_edns.is_some().then(|| server_edns_opt(dnssec_ok));
            if let Some(response) =
                auth_engine.respond(name, qtype, qclass, id, rd, server_opt.as_ref())
            {
                return response;
            }
        }

        // Resolver — only if source is allowed
        if let Some(resolver) = resolver {
            if recursion_allowed {
                // Cache hit: answer from the entry's precomputed wire form
                // (the UDP fast path's answer) instead of rebuilding the
                // message in the resolver. The listener's cache is the
                // resolver's cache.
                if let Some(response) =
                    cached_answer(cache, rpz, &fq, client_edns_ref, Some(resolver))
                {
                    return response;
                }
                if let Some(response) = answer_without_upstream(resolver, rpz, &fq, client_edns_ref)
                {
                    return response;
                }
                return resolve_encoded(resolver, rpz, &fq, client_edns_ref).await;
            } else {
                // Client wants recursion but is not allowed — return REFUSED
                return refuse_recursion(&fq, client_edns_ref);
            }
        }

        // Direct cache lookup (no resolver mode)
        if let Some(response) = cached_answer(cache, rpz, &fq, client_edns_ref, None) {
            return response;
        }

        // SERVFAIL
        return build_servfail_fast(id, rd, name, qtype, qclass, client_edns_ref);
    }

    // Slow path: full decode for malformed/multi-question queries
    match Message::decode(buf) {
        Ok(query) => Message::servfail(&query).encode(),
        Err(e) => {
            // DEBUG-level: every malformed UDP packet (including unsolicited
            // noise from scanners, mis-routed traffic, and deliberate floods)
            // lands here. WARN was a log-DoS: one attacker flooding garbage
            // could trivially fill disks / overwhelm syslog. A well-formed
            // FORMERR response still goes back to the sender.
            tracing::debug!(error = %e, "Failed to parse query");
            let id = if buf.len() >= 2 {
                u16::from_be_bytes([buf[0], buf[1]])
            } else {
                0
            };
            Message::formerr(id).encode()
        }
    }
}

/// Truncate a UDP response if it exceeds the effective size negotiated with
/// the client. If `server_opt` is `Some`, an OPT is re-appended after the
/// stripped question section so the client still learns our advertised
/// payload size (RFC 6891 §7 recommends keeping OPT on truncated replies).
pub(crate) fn truncate_udp_response(
    response: &mut Vec<u8>,
    effective_size: usize,
    server_opt: Option<&EdnsOpt>,
) {
    if response.len() <= effective_size {
        return;
    }
    if response.len() < HEADER_SIZE {
        return;
    }

    // Reserve the bytes an OPT will consume if we're going to re-append
    // one — a minimal OPT is 11 bytes (root name + type + class + ttl +
    // rdlength + empty rdata).
    const MIN_OPT_SIZE: usize = 11;
    let reserved_opt = if server_opt.is_some() {
        MIN_OPT_SIZE
    } else {
        0
    };
    let budget = effective_size.saturating_sub(reserved_opt);

    // Parse section counts from the current header.
    let qd = u16::from_be_bytes([response[4], response[5]]) as usize;
    let an_count = u16::from_be_bytes([response[6], response[7]]) as usize;

    // Walk past all questions to find where the answer section starts.
    // The walker handles name labels + compression pointers; any parse
    // error falls back to the empty-truncation path below.
    let after_questions: Option<usize> = (|| {
        let mut pos = HEADER_SIZE;
        for _ in 0..qd {
            pos = skip_name_wire(response, pos)?;
            if pos.checked_add(4)? > response.len() {
                return None;
            }
            pos += 4; // QTYPE + QCLASS
        }
        Some(pos)
    })();

    // Walk answer RRs, tracking the largest prefix that fits inside
    // `budget`. Stop as soon as one RR overshoots.
    let mut kept_answers = 0usize;
    let mut kept_end = after_questions.unwrap_or(HEADER_SIZE);

    if let Some(mut pos) = after_questions {
        for _ in 0..an_count {
            let Some(next) = skip_rr_wire(response, pos) else {
                break;
            };
            if next > budget {
                break;
            }
            pos = next;
            kept_end = next;
            kept_answers += 1;
        }
    }

    // Set TC, update header counts, drop authority + additional + any
    // trailing answer bytes that didn't fit.
    response[2] |= 0x02;
    response[6..8].copy_from_slice(&(kept_answers as u16).to_be_bytes());
    response[8..12].fill(0); // NS and AR counts
    response.truncate(kept_end);

    // Re-append OPT last so its AR-count bump applies on top of the
    // zeroed counts above. A minimal OPT is 11 bytes and we reserved
    // its space above, so this never pushes us back over budget.
    if let Some(opt) = server_opt {
        append_opt_and_bump_ar(response, opt);
    }
}

/// Skip one wire-format DNS name starting at `pos` in `buf`. Returns the
/// position just past the end of the name, or `None` if the wire bytes
/// are malformed. Handles both label sequences and 14-bit compression
/// pointers; a pointer always ends the name (2 bytes total).
fn skip_name_wire(buf: &[u8], mut pos: usize) -> Option<usize> {
    loop {
        if pos >= buf.len() {
            return None;
        }
        let len = buf[pos];
        if len == 0 {
            return Some(pos + 1);
        }
        if len & 0xC0 == 0xC0 {
            // Compression pointer: always 2 bytes regardless of target.
            if pos + 2 > buf.len() {
                return None;
            }
            return Some(pos + 2);
        }
        if len & 0xC0 != 0 {
            // Reserved label type — malformed.
            return None;
        }
        let label_len = len as usize;
        pos = pos.checked_add(1)?.checked_add(label_len)?;
        if pos > buf.len() {
            return None;
        }
    }
}

/// Skip one wire-format resource record starting at `pos`. Returns the
/// position just past RDATA, or `None` on malformed input.
fn skip_rr_wire(buf: &[u8], pos: usize) -> Option<usize> {
    let after_name = skip_name_wire(buf, pos)?;
    // TYPE(2) + CLASS(2) + TTL(4) + RDLENGTH(2) = 10 bytes
    if after_name.checked_add(10)? > buf.len() {
        return None;
    }
    let rdlen = u16::from_be_bytes([buf[after_name + 8], buf[after_name + 9]]) as usize;
    let end = after_name.checked_add(10)?.checked_add(rdlen)?;
    if end > buf.len() {
        return None;
    }
    Some(end)
}

/// Validate that a byte slice is either empty (a Drop response) or a
/// syntactically valid DNS reply: parseable header with QR=1 and an
/// rcode in the well-known set. Used by the fuzz-lite tests.
#[cfg(test)]
pub(crate) fn is_valid_response(buf: &[u8]) -> bool {
    if buf.is_empty() {
        return true;
    }
    if buf.len() < HEADER_SIZE {
        return false;
    }
    let flags = u16::from_be_bytes([buf[2], buf[3]]);
    let qr = (flags >> 15) & 1 == 1;
    let rcode = (flags & 0x000F) as u8;
    qr && matches!(rcode, 0..=5)
}

/// Classify an error from `TcpListener::accept()` as recoverable.
///
/// A transient error means the listening socket itself is still healthy —
/// a client aborted mid-handshake, the process was interrupted by a signal,
/// or we are briefly out of file descriptors. The accept loop must continue
/// on these, or a single probe can permanently disable TCP DNS (see #72).
///
/// Fatal errors (e.g. `EBADF`, `EINVAL`) indicate the listener socket is
/// broken and the loop should surface the error to its supervisor.
pub(crate) fn is_transient_accept_error(err: &std::io::Error) -> bool {
    use std::io::ErrorKind;
    if matches!(
        err.kind(),
        ErrorKind::ConnectionAborted
            | ErrorKind::ConnectionReset
            | ErrorKind::Interrupted
            | ErrorKind::TimedOut
    ) {
        return true;
    }
    if let Some(code) = err.raw_os_error() {
        return code == libc::ECONNABORTED
            || code == libc::ECONNRESET
            || code == libc::EINTR
            || code == libc::EMFILE
            || code == libc::ENFILE
            || code == libc::EPROTO
            || code == libc::ETIMEDOUT;
    }
    false
}

/// Per-process / per-system fd exhaustion. The accept loop should back off
/// briefly instead of hot-spinning, since every call will fail until some
/// existing connection closes.
pub(crate) fn is_resource_exhaustion(err: &std::io::Error) -> bool {
    matches!(err.raw_os_error(), Some(libc::EMFILE) | Some(libc::ENFILE))
}

pub(super) fn build_servfail_fast(
    id: u16,
    rd: bool,
    name: &DnsName,
    qtype: RecordType,
    qclass: RecordClass,
    client_edns: Option<&EdnsOpt>,
) -> Vec<u8> {
    let extra_ar = if client_edns.is_some() { 1 } else { 0 };
    let header = Header {
        id,
        qr: true,
        opcode: crate::protocol::Opcode::from(0),
        aa: false,
        tc: false,
        rd,
        ra: true,
        ad: false,
        cd: false,
        rcode: Rcode::ServFail,
        qd_count: 1,
        an_count: 0,
        ns_count: 0,
        ar_count: extra_ar,
    };

    let mut buf = Vec::with_capacity(64);
    header.encode(&mut buf);
    name.encode(&mut buf);
    buf.extend_from_slice(&u16::from(qtype).to_be_bytes());
    buf.extend_from_slice(&u16::from(qclass).to_be_bytes());
    if client_edns.is_some() {
        server_edns_opt(client_do(client_edns)).encode_rr(&mut buf);
    }
    buf
}

#[cfg(test)]
#[path = "dnssec_tests.rs"]
mod dnssec_tests;

#[cfg(test)]
mod accept_error_tests {
    //! Regression tests for #72: a single transient accept() error must not
    //! permanently kill the TCP / DoT listener.

    use super::*;
    use std::io::{Error, ErrorKind};

    #[test]
    fn econnaborted_is_transient() {
        // The exact error observed in production (FreeBSD errno 53).
        let err = Error::from_raw_os_error(libc::ECONNABORTED);
        assert!(is_transient_accept_error(&err));
        assert!(!is_resource_exhaustion(&err));
    }

    #[test]
    fn connection_reset_is_transient() {
        let err = Error::from_raw_os_error(libc::ECONNRESET);
        assert!(is_transient_accept_error(&err));
    }

    #[test]
    fn interrupted_is_transient() {
        let err = Error::from(ErrorKind::Interrupted);
        assert!(is_transient_accept_error(&err));
        let err_raw = Error::from_raw_os_error(libc::EINTR);
        assert!(is_transient_accept_error(&err_raw));
    }

    #[test]
    fn timed_out_is_transient() {
        let err = Error::from(ErrorKind::TimedOut);
        assert!(is_transient_accept_error(&err));
    }

    #[test]
    fn eproto_is_transient() {
        let err = Error::from_raw_os_error(libc::EPROTO);
        assert!(is_transient_accept_error(&err));
    }

    #[test]
    fn emfile_is_transient_and_exhaustion() {
        let err = Error::from_raw_os_error(libc::EMFILE);
        assert!(is_transient_accept_error(&err));
        assert!(is_resource_exhaustion(&err));
    }

    #[test]
    fn enfile_is_transient_and_exhaustion() {
        let err = Error::from_raw_os_error(libc::ENFILE);
        assert!(is_transient_accept_error(&err));
        assert!(is_resource_exhaustion(&err));
    }

    #[test]
    fn permission_denied_is_fatal() {
        let err = Error::from(ErrorKind::PermissionDenied);
        assert!(!is_transient_accept_error(&err));
    }

    #[test]
    fn bad_fd_is_fatal() {
        // EBADF indicates the listener socket itself is broken.
        let err = Error::from_raw_os_error(libc::EBADF);
        assert!(!is_transient_accept_error(&err));
    }

    #[test]
    fn invalid_input_is_fatal() {
        let err = Error::from(ErrorKind::InvalidInput);
        assert!(!is_transient_accept_error(&err));
    }
}

#[cfg(test)]
mod edns_listener_tests {
    //! Phase C: EDNS(0) buffer-size negotiation, BADVERS, OPT on responses.

    use super::*;
    use crate::protocol::edns::{EdnsOpt, EdnsOption};
    use crate::rpz::RpzEngine;

    fn build_query_with_opt(id: u16, qname: &str, opt: &EdnsOpt) -> Vec<u8> {
        let header = Header {
            id,
            qr: false,
            opcode: crate::protocol::opcode::Opcode::Query,
            aa: false,
            tc: false,
            rd: true,
            ra: false,
            ad: false,
            cd: false,
            rcode: Rcode::NoError,
            qd_count: 1,
            an_count: 0,
            ns_count: 0,
            ar_count: 1,
        };
        let mut buf = Vec::with_capacity(64);
        header.encode(&mut buf);
        DnsName::from_str(qname).unwrap().encode(&mut buf);
        buf.extend_from_slice(&u16::from(RecordType::A).to_be_bytes());
        buf.extend_from_slice(&u16::from(RecordClass::IN).to_be_bytes());
        opt.encode_rr(&mut buf);
        buf
    }

    fn build_query_without_opt(id: u16, qname: &str) -> Vec<u8> {
        let header = Header {
            id,
            qr: false,
            opcode: crate::protocol::opcode::Opcode::Query,
            aa: false,
            tc: false,
            rd: true,
            ra: false,
            ad: false,
            cd: false,
            rcode: Rcode::NoError,
            qd_count: 1,
            an_count: 0,
            ns_count: 0,
            ar_count: 0,
        };
        let mut buf = Vec::with_capacity(64);
        header.encode(&mut buf);
        DnsName::from_str(qname).unwrap().encode(&mut buf);
        buf.extend_from_slice(&u16::from(RecordType::A).to_be_bytes());
        buf.extend_from_slice(&u16::from(RecordClass::IN).to_be_bytes());
        buf
    }

    #[test]
    fn parse_edns_extracts_client_opt() {
        let expected = EdnsOpt {
            udp_payload_size: 4096,
            extended_rcode: 0,
            version: 0,
            dnssec_ok: true,
            z: 0,
            options: vec![EdnsOption {
                code: 10,
                data: b"cookie12".to_vec(),
            }],
        };
        let wire = build_query_with_opt(0xAB, "example.com", &expected);
        let got = parse_edns_from_query(&wire).expect("must find OPT");
        assert_eq!(got, expected);
    }

    #[tokio::test]
    async fn multiple_opt_records_return_formerr_with_single_opt() {
        // RFC 6891 §6.1.1: more than one OPT in a request must be rejected with FORMERR.
        let opt = EdnsOpt::default();
        let mut wire = build_query_with_opt(0x4242, "example.com", &opt);
        // Append a second OPT pseudo-RR and bump ARCOUNT from 1 to 2.
        append_opt_and_bump_ar(&mut wire, &opt);

        let cache = CacheStore::new(1000, 60, 86400, 60);
        let rpz = RpzEngine::new();
        let resp = handle_query(&wire, &cache, &None, &None, &rpz, true).await;
        let decoded = Message::decode(&resp).expect("valid DNS response");

        assert_eq!(decoded.header.id, 0x4242);
        assert_eq!(decoded.header.rcode, Rcode::FormErr);
        assert!(
            decoded.edns.is_some(),
            "FORMERR reply should include one server OPT"
        );
        assert_eq!(decoded.header.ar_count, 1);
    }

    #[test]
    fn parse_edns_returns_none_without_opt() {
        let wire = build_query_without_opt(1, "example.com");
        assert!(parse_edns_from_query(&wire).is_none());
    }

    #[test]
    fn effective_size_honors_client_advertisement() {
        let runtime_size = edns::runtime().udp_payload_size;
        let mut opt = EdnsOpt {
            udp_payload_size: 4096,
            ..Default::default()
        };
        // Clamped to the server's configured runtime size.
        assert_eq!(
            effective_udp_response_size(Some(&opt)),
            runtime_size as usize
        );

        opt.udp_payload_size = 768;
        assert_eq!(effective_udp_response_size(Some(&opt)), 768);

        // Buggy client advertises below the 512 floor.
        opt.udp_payload_size = 200;
        assert_eq!(
            effective_udp_response_size(Some(&opt)),
            MIN_UDP_PAYLOAD_SIZE as usize
        );
    }

    #[test]
    fn effective_size_falls_back_to_legacy_without_edns() {
        assert_eq!(effective_udp_response_size(None), LEGACY_UDP_LIMIT);
    }

    #[tokio::test]
    async fn badvers_returned_for_unsupported_version() {
        // EDNS version 1 — we only implement 0.
        let opt = EdnsOpt {
            udp_payload_size: 1232,
            extended_rcode: 0,
            version: 1,
            dnssec_ok: false,
            z: 0,
            options: Vec::new(),
        };
        let wire = build_query_with_opt(0x1234, "example.com", &opt);

        let cache = CacheStore::new(1000, 60, 86400, 60);
        let rpz = RpzEngine::new();
        let resp = handle_query(&wire, &cache, &None, &None, &rpz, true).await;

        // Header id preserved
        assert_eq!(u16::from_be_bytes([resp[0], resp[1]]), 0x1234);
        // QR=1
        assert!(resp[2] & 0x80 != 0);
        // Low 4 bits of rcode = 0 (BADVERS extended-rcode is 16; low nibble is 0)
        assert_eq!(resp[3] & 0x0F, 0);
        // Decode to verify the OPT carries the BADVERS extended-rcode.
        let decoded = Message::decode(&resp).unwrap();
        let reply_opt = decoded.edns.expect("BADVERS reply must carry OPT");
        assert_eq!(reply_opt.extended_rcode, BADVERS_EXTENDED_RCODE_HI);
        assert_eq!(reply_opt.version, 0, "we advertise our highest supported");
    }

    #[tokio::test]
    async fn response_includes_opt_when_client_sent_opt() {
        // SERVFAIL path (no resolver / auth / cache entry) must still carry
        // OPT back because the client asked in EDNS.
        let opt = EdnsOpt {
            udp_payload_size: 2048,
            extended_rcode: 0,
            version: 0,
            dnssec_ok: false,
            z: 0,
            options: Vec::new(),
        };
        let wire = build_query_with_opt(0x55AA, "example.com", &opt);

        let cache = CacheStore::new(1000, 60, 86400, 60);
        let rpz = RpzEngine::new();
        let resp = handle_query(&wire, &cache, &None, &None, &rpz, true).await;

        let decoded = Message::decode(&resp).unwrap();
        assert_eq!(decoded.header.rcode, Rcode::ServFail);
        assert!(
            decoded.edns.is_some(),
            "OPT-on-query implies OPT-on-response"
        );
        assert_eq!(
            decoded.edns.unwrap().udp_payload_size,
            edns::runtime().udp_payload_size,
            "server advertises its own policy, not the client's"
        );
    }

    #[tokio::test]
    async fn response_omits_opt_when_client_did_not_send_opt() {
        let wire = build_query_without_opt(0x33, "example.com");

        let cache = CacheStore::new(1000, 60, 86400, 60);
        let rpz = RpzEngine::new();
        let resp = handle_query(&wire, &cache, &None, &None, &rpz, true).await;

        let decoded = Message::decode(&resp).unwrap();
        assert!(
            decoded.edns.is_none(),
            "must not introduce OPT the client didn't ask for"
        );
    }

    #[test]
    fn truncate_preserves_opt_when_client_had_edns() {
        // Build a synthetic large response: question + enough garbage answers
        // to exceed 512 B. Truncation must strip the answers, set TC, and
        // re-append our OPT so the client still learns the server's size.
        let header = Header {
            id: 1,
            qr: true,
            opcode: crate::protocol::opcode::Opcode::Query,
            aa: false,
            tc: false,
            rd: true,
            ra: true,
            ad: false,
            cd: false,
            rcode: Rcode::NoError,
            qd_count: 1,
            an_count: 0,
            ns_count: 0,
            ar_count: 0,
        };
        let mut buf = Vec::new();
        header.encode(&mut buf);
        DnsName::from_str("example.com").unwrap().encode(&mut buf);
        buf.extend_from_slice(&u16::from(RecordType::A).to_be_bytes());
        buf.extend_from_slice(&u16::from(RecordClass::IN).to_be_bytes());
        // Pad past the 512 B ceiling.
        buf.extend(std::iter::repeat_n(0u8, 600));

        let server_opt = server_edns_opt(false);
        truncate_udp_response(&mut buf, LEGACY_UDP_LIMIT, Some(&server_opt));

        // TC set
        assert!(buf[2] & 0x02 != 0, "TC bit must be set");
        // Fits inside the effective size.
        assert!(buf.len() <= LEGACY_UDP_LIMIT);
        // Reparse — question preserved, OPT re-appended.
        let decoded = Message::decode(&buf).unwrap();
        assert_eq!(decoded.questions.len(), 1);
        assert!(decoded.edns.is_some(), "OPT must survive truncation");
    }

    #[test]
    fn truncate_is_noop_when_response_fits() {
        let mut buf = vec![0u8; 100];
        // Valid-enough header bytes
        buf[0..2].copy_from_slice(&0x1234u16.to_be_bytes());
        buf[2] = 0x80; // qr=1
        buf[3] = 0;
        let before = buf.clone();
        truncate_udp_response(&mut buf, 512, None);
        assert_eq!(buf, before, "fit = no-op");
    }

    /// Build a real 20-A-record response for `example.com`, cap it at
    /// 256 B (well below the natural size), and verify the truncator
    /// keeps as many answers as fit instead of emitting an empty
    /// header+question+TC. The LG-TV regression was exactly this case:
    /// legacy stubs that don't cleanly retry over TCP need *some*
    /// answer bytes to make progress.
    #[test]
    fn truncate_keeps_as_many_answers_as_fit() {
        use crate::protocol::header::Header;
        use crate::protocol::name::DnsName;
        use crate::protocol::rdata::RData;
        use crate::protocol::record::{Question, ResourceRecord};
        use std::net::Ipv4Addr;

        let qname = DnsName::from_str("example.com").unwrap();
        let mut msg = Message {
            header: Header {
                id: 1,
                qr: true,
                opcode: crate::protocol::opcode::Opcode::Query,
                aa: false,
                tc: false,
                rd: true,
                ra: true,
                ad: false,
                cd: false,
                rcode: Rcode::NoError,
                qd_count: 1,
                an_count: 0,
                ns_count: 0,
                ar_count: 0,
            },
            questions: vec![Question {
                name: qname.clone(),
                qtype: RecordType::A,
                qclass: RecordClass::IN,
            }],
            answers: (0..20)
                .map(|i| ResourceRecord {
                    name: qname.clone(),
                    rtype: RecordType::A,
                    rclass: RecordClass::IN,
                    ttl: 300,
                    rdata: RData::A(Ipv4Addr::new(192, 0, 2, i + 1)),
                })
                .collect(),
            authority: Vec::new(),
            additional: Vec::new(),
            edns: None,
        };
        // Pre-truncation this response is much bigger than 256 bytes.
        let mut wire = msg.encode();
        assert!(
            wire.len() > 256,
            "sanity: untruncated response must exceed cap"
        );
        msg.header.tc = false;

        truncate_udp_response(&mut wire, 256, None);

        // TC bit set, fits inside the cap.
        assert!(wire[2] & 0x02 != 0, "TC must be set");
        assert!(wire.len() <= 256);

        // Reparses cleanly: at least one answer kept, ns/ar zeroed.
        let decoded = Message::decode(&wire).expect("truncated response must parse");
        assert_eq!(decoded.questions.len(), 1);
        assert!(
            !decoded.answers.is_empty(),
            "truncator must keep some answers, not empty the section"
        );
        assert!(decoded.authority.is_empty());
        assert!(decoded.additional.is_empty());
        // Every kept answer still carries its IP rdata.
        assert!(
            decoded
                .answers
                .iter()
                .all(|rr| matches!(rr.rdata, RData::A(_)))
        );
    }

    /// Falls back to header+question+TC+OPT when even one answer RR
    /// wouldn't fit. Verifies the legacy safety net still works for
    /// pathological caps.
    #[test]
    fn truncate_falls_back_to_empty_when_no_answer_fits() {
        use crate::protocol::header::Header;
        use crate::protocol::name::DnsName;
        use crate::protocol::rdata::RData;
        use crate::protocol::record::{Question, ResourceRecord};
        use std::net::Ipv4Addr;

        let qname = DnsName::from_str("example.com").unwrap();
        let msg = Message {
            header: Header {
                id: 1,
                qr: true,
                opcode: crate::protocol::opcode::Opcode::Query,
                aa: false,
                tc: false,
                rd: true,
                ra: true,
                ad: false,
                cd: false,
                rcode: Rcode::NoError,
                qd_count: 1,
                an_count: 0,
                ns_count: 0,
                ar_count: 0,
            },
            questions: vec![Question {
                name: qname.clone(),
                qtype: RecordType::A,
                qclass: RecordClass::IN,
            }],
            answers: vec![ResourceRecord {
                name: qname,
                rtype: RecordType::A,
                rclass: RecordClass::IN,
                ttl: 300,
                rdata: RData::A(Ipv4Addr::new(1, 2, 3, 4)),
            }],
            authority: Vec::new(),
            additional: Vec::new(),
            edns: None,
        };
        let mut wire = msg.encode();

        // Cap so small that even header + question barely fits and no
        // answer can land. Picks 40 which is header(12) + question
        // (\x07example\x03com\x00 + 4 = 17) = 29, leaving no room for a
        // single ~27-byte A RR.
        truncate_udp_response(&mut wire, 40, None);

        let decoded = Message::decode(&wire).expect("must parse");
        assert!(decoded.header.tc, "TC set even when no answer fit");
        assert_eq!(decoded.questions.len(), 1);
        assert!(decoded.answers.is_empty());
    }
}

#[cfg(test)]
mod fuzz_lite_tests {
    //! Phase 6: prove `handle_query` cannot panic on malformed input.

    use super::*;
    use crate::cache::CacheStore;
    use crate::rpz::RpzEngine;
    use std::time::Duration;

    fn empty_components() -> (
        CacheStore,
        Option<crate::resolver::Resolver>,
        Option<crate::auth::engine::AuthEngine>,
        RpzEngine,
    ) {
        let cache = CacheStore::new(1000, 60, 86400, 60);
        (cache, None, None, RpzEngine::new())
    }

    async fn drive(buf: &[u8]) -> Vec<u8> {
        let (cache, resolver, auth, rpz) = empty_components();
        let fut = handle_query(buf, &cache, &resolver, &auth, &rpz, true);
        // 100 ms ceiling: with no resolver/auth this must return synchronously.
        tokio::time::timeout(Duration::from_millis(100), fut)
            .await
            .expect("handle_query must return within 100ms for None resolver/auth")
    }

    #[tokio::test]
    async fn empty_input_does_not_panic() {
        let r = drive(&[]).await;
        assert!(is_valid_response(&r));
    }

    #[tokio::test]
    async fn shorter_than_header_does_not_panic() {
        for len in [1usize, 5, 11] {
            let buf = vec![0xABu8; len];
            let r = drive(&buf).await;
            assert!(
                is_valid_response(&r),
                "len {} produced invalid response",
                len
            );
        }
    }

    #[tokio::test]
    async fn header_only_with_zero_two_max_qdcount() {
        for qd in [0u16, 2, 65535] {
            let mut buf = vec![0u8; HEADER_SIZE];
            buf[0] = 0xAA;
            buf[1] = 0xBB;
            buf[4..6].copy_from_slice(&qd.to_be_bytes());
            let r = drive(&buf).await;
            assert!(
                is_valid_response(&r),
                "qd_count {} produced invalid response",
                qd
            );
        }
    }

    #[tokio::test]
    async fn dangling_compression_pointer_does_not_panic() {
        let mut buf = vec![0u8; HEADER_SIZE];
        buf[5] = 1;
        buf.extend_from_slice(&[0xC0, 0xC8]); // pointer to offset 200, past end
        buf.extend_from_slice(&[0x00, 0x01, 0x00, 0x01]);
        let r = drive(&buf).await;
        assert!(is_valid_response(&r));
    }

    #[tokio::test]
    async fn pointer_to_self_does_not_panic() {
        let mut buf = vec![0u8; HEADER_SIZE];
        buf[5] = 1;
        buf.extend_from_slice(&[0xC0, HEADER_SIZE as u8]);
        buf.extend_from_slice(&[0x00, 0x01, 0x00, 0x01]);
        let r = drive(&buf).await;
        assert!(is_valid_response(&r));
    }

    #[tokio::test]
    async fn random_payloads_never_panic() {
        // Deterministic LCG so the test is reproducible without an extra dep.
        let mut state: u64 = 0xDEADBEEFCAFEBABE;
        let mut next = || {
            state = state
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            (state >> 33) as u32
        };
        for _ in 0..100 {
            let len = (next() as usize % 4093) + 4;
            let mut buf = vec![0u8; len];
            for chunk in buf.chunks_mut(4) {
                let v = next();
                for (i, b) in chunk.iter_mut().enumerate() {
                    *b = (v >> (i * 8)) as u8;
                }
            }
            // A standard query, so the parser runs: responses and other
            // opcodes are settled from the header.
            buf[2] &= 0x07;
            let r = drive(&buf).await;
            assert!(
                is_valid_response(&r),
                "random payload produced invalid response"
            );
        }
    }

    #[tokio::test]
    async fn unknown_qtype_does_not_panic() {
        for qtype in [0u16, 65535, 64, 65, 100, 200, 999] {
            let mut buf = vec![0u8; HEADER_SIZE];
            buf[5] = 1;
            buf.extend_from_slice(&[1, b'x', 0]);
            buf.extend_from_slice(&qtype.to_be_bytes());
            buf.extend_from_slice(&1u16.to_be_bytes());
            let r = drive(&buf).await;
            assert!(
                is_valid_response(&r),
                "qtype {} produced invalid response",
                qtype
            );
        }
    }

    #[tokio::test]
    async fn unknown_qclass_does_not_panic() {
        let mut buf = vec![0u8; HEADER_SIZE];
        buf[5] = 1;
        buf.extend_from_slice(&[1, b'x', 0]);
        buf.extend_from_slice(&1u16.to_be_bytes());
        buf.extend_from_slice(&42u16.to_be_bytes());
        let r = drive(&buf).await;
        assert!(is_valid_response(&r));
    }

    #[tokio::test]
    async fn truncated_question_does_not_panic() {
        let mut buf = vec![0u8; HEADER_SIZE];
        buf[5] = 1;
        buf.extend_from_slice(&[1, b'x', 0]);
        let r = drive(&buf).await;
        assert!(is_valid_response(&r));
    }
}

#[cfg(test)]
mod perf_path_tests {
    //! The allocation-free EDNS walk, and the listener's cached-wire answer
    //! for resolver-mode cache hits (TCP / DoT / UDP miss task).

    use super::*;
    use crate::dnssec::lab::LabBuilder;
    use crate::protocol::rdata::RData;
    use crate::protocol::record::ResourceRecord;
    use crate::resolver::transport::{QueryFlags, build_query};

    /// The previous implementation, which decoded every name.
    fn parse_edns_reference(buf: &[u8]) -> Option<EdnsOpt> {
        if buf.len() < HEADER_SIZE {
            return None;
        }
        let qd = u16::from_be_bytes([buf[4], buf[5]]);
        let an = u16::from_be_bytes([buf[6], buf[7]]);
        let ns = u16::from_be_bytes([buf[8], buf[9]]);
        let ar = u16::from_be_bytes([buf[10], buf[11]]);
        if ar == 0 {
            return None;
        }
        let mut offset = HEADER_SIZE;
        for _ in 0..qd {
            let (_, consumed) = DnsName::decode(buf, offset).ok()?;
            offset = offset.checked_add(consumed)?.checked_add(4)?;
        }
        for _ in 0..(an as u32 + ns as u32) {
            let (_, consumed) = DnsName::decode(buf, offset).ok()?;
            offset = offset.checked_add(consumed)?;
            if offset.checked_add(10)? > buf.len() {
                return None;
            }
            let rdlen = u16::from_be_bytes([buf[offset + 8], buf[offset + 9]]) as usize;
            offset = offset.checked_add(10)?.checked_add(rdlen)?;
        }
        for _ in 0..ar {
            let (_, consumed) = DnsName::decode(buf, offset).ok()?;
            offset = offset.checked_add(consumed)?;
            if offset.checked_add(10)? > buf.len() {
                return None;
            }
            let rtype = u16::from_be_bytes([buf[offset], buf[offset + 1]]);
            let class = u16::from_be_bytes([buf[offset + 2], buf[offset + 3]]);
            let ttl = u32::from_be_bytes([
                buf[offset + 4],
                buf[offset + 5],
                buf[offset + 6],
                buf[offset + 7],
            ]);
            let rdlen = u16::from_be_bytes([buf[offset + 8], buf[offset + 9]]) as usize;
            let start = offset + 10;
            let end = start.checked_add(rdlen)?;
            if end > buf.len() {
                return None;
            }
            if rtype == u16::from(RecordType::OPT) {
                return EdnsOpt::from_rr_fields(class, ttl, &buf[start..end]).ok();
            }
            offset = end;
        }
        None
    }

    fn rr(name: &str) -> ResourceRecord {
        ResourceRecord {
            name: DnsName::from_str(name).unwrap(),
            rtype: RecordType::A,
            rclass: RecordClass::IN,
            ttl: 60,
            rdata: RData::A("192.0.2.1".parse().unwrap()),
        }
    }

    /// A query carrying answer, authority and additional records before
    /// its OPT — compressed (via `Message::encode`) or not.
    fn message_with_sections(compress: bool) -> Vec<u8> {
        let mut q = build_query(
            7,
            &DnsName::from_str("www.example.com").unwrap(),
            RecordType::A,
            QueryFlags {
                rd: true,
                dnssec_ok: true,
                cd: false,
            },
        );
        q.answers.push(rr("www.example.com"));
        q.authority.push(rr("ns.example.com"));
        q.additional.push(rr("glue.example.com"));
        if compress {
            return q.encode();
        }
        let mut buf = Vec::new();
        q.header.qd_count = 1;
        q.header.an_count = 1;
        q.header.ns_count = 1;
        q.header.ar_count = 2;
        q.header.encode(&mut buf);
        q.questions[0].name.encode(&mut buf);
        buf.extend_from_slice(&1u16.to_be_bytes());
        buf.extend_from_slice(&1u16.to_be_bytes());
        for r in q.answers.iter().chain(&q.authority).chain(&q.additional) {
            r.name.encode(&mut buf);
            buf.extend_from_slice(&u16::from(r.rtype).to_be_bytes());
            buf.extend_from_slice(&1u16.to_be_bytes());
            buf.extend_from_slice(&60u32.to_be_bytes());
            buf.extend_from_slice(&4u16.to_be_bytes());
            buf.extend_from_slice(&[192, 0, 2, 1]);
        }
        q.edns.as_ref().unwrap().encode_rr(&mut buf);
        buf
    }

    #[test]
    fn edns_walk_matches_decoding_walk() {
        let bases = [message_with_sections(true), message_with_sections(false)];
        for base in &bases {
            let opt = parse_edns_from_query(base).expect("OPT found past an/ns/ar records");
            assert!(opt.dnssec_ok);
        }
        // Every truncation of each case too (malformed ⇒ both None).
        for (i, base) in bases.iter().enumerate() {
            for cut in 0..=base.len() {
                let case = &base[..cut];
                assert_eq!(
                    parse_edns_from_query(case),
                    parse_edns_reference(case),
                    "base {i} cut {cut}"
                );
            }
        }
    }

    fn strip_ttls(m: &mut Message) {
        for r in m
            .answers
            .iter_mut()
            .chain(&mut m.authority)
            .chain(&mut m.additional)
        {
            r.ttl = 0;
        }
    }

    /// A resolver-mode cache hit through `handle_query` (now the
    /// precomputed wire form) answers exactly what the resolver's own
    /// cache path does.
    #[tokio::test]
    async fn cached_hit_wire_path_equals_resolver_path() {
        let mut b = LabBuilder::new();
        b.zone("test");
        b.zone("example.test").a("www.example.test", 1);
        b.unsigned_zone("unsigned.test").a("host.unsigned.test", 6);
        let lab = b.build().await;
        let cache = CacheStore::new(10_000, 0, 86_400, 300);
        let r = lab.resolver_with_cache(cache.clone());
        let resolver = Some(r.clone());
        let rpz = RpzEngine::new();

        for name in [
            "www.example.test",
            "host.unsigned.test",
            "nope.example.test",
        ] {
            for (dnssec_ok, cd, edns) in [
                (false, false, false),
                (false, false, true),
                (true, false, true),
                (true, true, true),
            ] {
                let mut q = build_query(
                    0x1234,
                    &DnsName::from_str(name).unwrap(),
                    RecordType::A,
                    QueryFlags {
                        rd: true,
                        dnssec_ok,
                        cd,
                    },
                );
                if !edns {
                    q.edns = None;
                }
                let wire = q.encode();
                // Warm the cache.
                handle_query(&wire, &cache, &resolver, &None, &rpz, true).await;

                let fq = parse_query_fast(&wire).unwrap();
                let client_edns = parse_edns_from_query(&wire);
                assert!(
                    cached_answer(&cache, &rpz, &fq, client_edns.as_ref(), Some(&r)).is_some(),
                    "{name} cached"
                );
                let wire_path = handle_query(&wire, &cache, &resolver, &None, &rpz, true).await;
                let mut resolver_path = resolve_encoded(&r, &rpz, &fq, client_edns.as_ref()).await;
                echo_cd(&wire, &mut resolver_path);

                let mut a = Message::decode(&wire_path).unwrap();
                let mut b = Message::decode(&resolver_path).unwrap();
                strip_ttls(&mut a);
                strip_ttls(&mut b);
                let ctx = format!("{name} do={dnssec_ok} cd={cd} edns={edns}");
                assert_eq!(a.header.id, b.header.id, "{ctx}");
                assert_eq!(a.header.rcode, b.header.rcode, "{ctx}");
                assert_eq!(a.header.ad, b.header.ad, "{ctx}");
                assert_eq!(a.header.cd, b.header.cd, "{ctx}");
                assert_eq!(a.header.ra, b.header.ra, "{ctx}");
                assert_eq!(a.header.rd, b.header.rd, "{ctx}");
                assert_eq!(a.questions, b.questions, "{ctx}");
                assert_eq!(a.answers, b.answers, "{ctx}");
                assert_eq!(a.authority, b.authority, "{ctx}");
                assert_eq!(a.edns, b.edns, "{ctx}");
            }
        }
    }
}

#[cfg(test)]
mod rpz_cname_chain_tests {
    //! GHSA-wg8q-mghj-jxj2: RPZ must apply to CNAME targets, not only to
    //! the query name.
    use super::*;
    use crate::cache::entry::{CacheEntry, CacheKey};
    use crate::protocol::rdata::RData;
    use crate::protocol::record::ResourceRecord;
    use crate::resolver::transport::{QueryFlags, build_query};
    use crate::rpz::RpzEngine;

    fn n(s: &str) -> DnsName {
        DnsName::from_str(s).unwrap()
    }

    fn query(name: &str) -> Vec<u8> {
        let mut q = build_query(
            0x4242,
            &n(name),
            RecordType::A,
            QueryFlags {
                rd: true,
                dnssec_ok: false,
                cd: false,
            },
        );
        q.edns = None;
        q.encode()
    }

    /// Cache `alias.test CNAME blocked.test; blocked.test A 192.0.2.1`.
    fn cache_with_chain() -> CacheStore {
        let cache = CacheStore::new(1000, 60, 86400, 300);
        let answers = vec![
            ResourceRecord {
                name: n("alias.test"),
                rtype: RecordType::CNAME,
                rclass: RecordClass::IN,
                ttl: 300,
                rdata: RData::CNAME(n("blocked.test")),
            },
            ResourceRecord {
                name: n("blocked.test"),
                rtype: RecordType::A,
                rclass: RecordClass::IN,
                ttl: 300,
                rdata: RData::A(std::net::Ipv4Addr::new(192, 0, 2, 1)),
            },
        ];
        cache.insert(
            CacheKey::new(n("alias.test"), RecordType::A, RecordClass::IN),
            CacheEntry::new(answers, vec![], vec![], 300, false, Rcode::NoError),
        );
        cache
    }

    #[tokio::test]
    async fn cached_cname_to_blocked_name_is_rewritten() {
        let cache = cache_with_chain();
        let rpz = RpzEngine::new();
        rpz.load_zone_str("blocked.test CNAME .\n", &n("rpz.local"))
            .unwrap();

        let resp = handle_query(&query("alias.test"), &cache, &None, &None, &rpz, true).await;
        let msg = Message::decode(&resp).unwrap();
        assert_eq!(msg.header.rcode, Rcode::NxDomain);
        assert!(msg.answers.is_empty(), "blocked A must not leak");
        assert_eq!(msg.header.id, 0x4242);
    }

    #[tokio::test]
    async fn cached_cname_to_dropped_name_sends_nothing() {
        let cache = cache_with_chain();
        let rpz = RpzEngine::new();
        rpz.load_zone_str("blocked.test CNAME rpz-drop.\n", &n("rpz.local"))
            .unwrap();
        let resp = handle_query(&query("alias.test"), &cache, &None, &None, &rpz, true).await;
        assert!(resp.is_empty());
    }

    #[tokio::test]
    async fn unlisted_chain_is_served() {
        let cache = cache_with_chain();
        let rpz = RpzEngine::new();
        rpz.load_zone_str("other.test CNAME .\n", &n("rpz.local"))
            .unwrap();
        let resp = handle_query(&query("alias.test"), &cache, &None, &None, &rpz, true).await;
        let msg = Message::decode(&resp).unwrap();
        assert_eq!(msg.header.rcode, Rcode::NoError);
        assert_eq!(msg.answers.len(), 2);
    }

    fn query_type(name: &str, qtype: RecordType) -> Vec<u8> {
        let mut q = build_query(
            0x4243,
            &n(name),
            qtype,
            QueryFlags {
                rd: true,
                dnssec_ok: false,
                cd: false,
            },
        );
        q.edns = None;
        q.encode()
    }

    async fn ask(
        wire: &[u8],
        cache: &CacheStore,
        resolver: &crate::resolver::recursive::Resolver,
        rpz: &RpzEngine,
    ) -> Message {
        let resp = handle_query(wire, cache, &Some(resolver.clone()), &None, rpz, true).await;
        Message::decode(&resp).unwrap()
    }

    fn rpz_blocking(names: &str) -> RpzEngine {
        let rpz = RpzEngine::new();
        rpz.load_zone_str(names, &n("rpz.local")).unwrap();
        rpz
    }

    /// The fresh-resolution path (resolve_encoded), then the cache hit
    /// the first answer left behind.
    #[tokio::test]
    async fn fresh_and_cached_cname_to_blocked_name_is_rewritten() {
        let mut b = crate::dnssec::lab::LabBuilder::new();
        b.zone("test");
        b.zone("example.test")
            .cname("alias.example.test", "blocked.example.test")
            .a("blocked.example.test", 7)
            .a("www.example.test", 8);
        let lab = b.build().await;
        let cache = CacheStore::new(1000, 0, 86_400, 300);
        let r = lab.resolver_with_cache(cache.clone());
        let rpz = rpz_blocking("blocked.example.test CNAME .\n");

        for pass in ["fresh", "cached"] {
            let m = ask(&query("alias.example.test"), &cache, &r, &rpz).await;
            assert_eq!(m.header.rcode, Rcode::NxDomain, "{pass}");
            assert!(m.answers.is_empty(), "{pass}");
        }
        // Unrelated names still resolve.
        let m = ask(&query("www.example.test"), &cache, &r, &rpz).await;
        assert_eq!(m.header.rcode, Rcode::NoError);
        assert_eq!(m.answers.len(), 1);
    }

    /// The synthesized answer for a blocked chain target must be rewritten
    /// too, both fresh and from the listener's cache fast path.
    #[tokio::test]
    async fn dns64_answer_via_blocked_cname_is_rewritten() {
        let mut b = crate::dnssec::lab::LabBuilder::new();
        b.zone("test");
        b.zone("example.test")
            .cname("alias.example.test", "blocked.example.test")
            .a("blocked.example.test", 7);
        let lab = b.build().await;
        let cache = CacheStore::new(1000, 0, 86_400, 300);
        let r = lab
            .resolver_with_cache(cache.clone())
            .with_dns64("64:ff9b::".parse().unwrap());
        let rpz = rpz_blocking("blocked.example.test CNAME .\n");
        for pass in ["fresh", "cached"] {
            let m = ask(
                &query_type("alias.example.test", RecordType::AAAA),
                &cache,
                &r,
                &rpz,
            )
            .await;
            assert_eq!(m.header.rcode, Rcode::NxDomain, "{pass}");
            assert!(m.answers.is_empty(), "{pass}");
        }
    }

    /// A redirect action on a chain target rewrites the answer to the
    /// policy's data.
    #[tokio::test]
    async fn redirect_on_chain_target_applies() {
        let mut b = crate::dnssec::lab::LabBuilder::new();
        b.zone("test");
        b.zone("example.test")
            .cname("alias.example.test", "blocked.example.test")
            .a("blocked.example.test", 7);
        let lab = b.build().await;
        let cache = CacheStore::new(1000, 0, 86_400, 300);
        let r = lab.resolver_with_cache(cache.clone());
        let rpz = rpz_blocking("blocked.example.test A 192.0.2.53\n");
        let m = ask(&query("alias.example.test"), &cache, &r, &rpz).await;
        assert_eq!(m.header.rcode, Rcode::NoError);
        assert_eq!(m.answers.len(), 1);
        assert_eq!(
            m.answers[0].rdata,
            RData::A(std::net::Ipv4Addr::new(192, 0, 2, 53))
        );
    }

    /// A PASSTHRU query name exempts its answer even if the chain leads to
    /// a listed name.
    #[tokio::test]
    async fn passthru_query_name_is_not_rewritten() {
        let mut b = crate::dnssec::lab::LabBuilder::new();
        b.zone("test");
        b.zone("example.test")
            .cname("alias.example.test", "blocked.example.test")
            .a("blocked.example.test", 7);
        let lab = b.build().await;
        let cache = CacheStore::new(1000, 0, 86_400, 300);
        let r = lab.resolver_with_cache(cache.clone());
        let rpz =
            rpz_blocking("blocked.example.test CNAME .\nalias.example.test CNAME rpz-passthru.\n");
        let m = ask(&query("alias.example.test"), &cache, &r, &rpz).await;
        assert_eq!(m.header.rcode, Rcode::NoError);
        assert_eq!(m.answers.len(), 2);
    }

    /// Review follow-up: with validation off, an upstream that sends a
    /// DNAME with a decoy CNAME must not get the DNAME target's data past
    /// RPZ (the resolver follows the DNAME, so RPZ must too).
    #[tokio::test]
    async fn dname_with_decoy_cname_is_still_rewritten() {
        let mut b = crate::dnssec::lab::LabBuilder::new();
        b.zone("test");
        b.zone("example.test")
            .dname("d.example.test", "tgt.example.test")
            .a("x.tgt.example.test", 8);
        let lab = b.build().await;
        let fwd = lab
            .forwarder(|m: &mut Message| {
                for rr in m.answers.iter_mut() {
                    if let RData::CNAME(t) = &mut rr.rdata {
                        *t = DnsName::from_str("x.forged.invalid").unwrap();
                    }
                }
            })
            .await;
        let cache = CacheStore::new(1000, 0, 86_400, 300);
        let r = crate::resolver::recursive::Resolver::new(
            cache.clone(),
            vec![fwd.addr],
            10,
            crate::dnssec::DnssecValidator::new(false),
            false,
            30,
        );
        let rpz = rpz_blocking("tgt.example.test CNAME .\n*.tgt.example.test CNAME .\n");
        for pass in ["fresh", "cached"] {
            let m = ask(&query("x.d.example.test"), &cache, &r, &rpz).await;
            assert_eq!(m.header.rcode, Rcode::NxDomain, "{pass}: {:?}", m.answers);
            assert!(m.answers.is_empty(), "{pass}");
        }
    }

    /// An explicit CNAME query is answered with the CNAME record: no data
    /// of the target is served, so nothing is rewritten.
    #[tokio::test]
    async fn cname_query_returns_the_alias_record() {
        let mut b = crate::dnssec::lab::LabBuilder::new();
        b.zone("test");
        b.zone("example.test")
            .cname("alias.example.test", "blocked.example.test")
            .a("blocked.example.test", 7);
        let lab = b.build().await;
        let cache = CacheStore::new(1000, 0, 86_400, 300);
        let r = lab.resolver_with_cache(cache.clone());
        let rpz = rpz_blocking("blocked.example.test CNAME .\n");
        let m = ask(
            &query_type("alias.example.test", RecordType::CNAME),
            &cache,
            &r,
            &rpz,
        )
        .await;
        assert_eq!(m.header.rcode, Rcode::NoError);
        assert_eq!(m.answers.len(), 1);
        assert_eq!(m.answers[0].rtype, RecordType::CNAME);
    }

    /// Second review: an exact rule on a DNAME's owner gives the same
    /// answer for a name below it — fresh or cached, with or without DO —
    /// and doesn't block it (signed data keeps the DNAME's RRSIG).
    #[tokio::test]
    async fn exact_rule_on_dname_owner_is_consistent_and_not_applied() {
        let mut b = crate::dnssec::lab::LabBuilder::new();
        b.zone("test");
        b.zone("example.test")
            .dname("d.example.test", "tgt.example.test")
            .a("x.tgt.example.test", 8);
        let lab = b.build().await;
        let rpz = rpz_blocking("d.example.test CNAME .\n");
        for dnssec_ok in [false, true] {
            let cache = CacheStore::new(1000, 0, 86_400, 300);
            let r = lab.resolver_with_cache(cache.clone());
            for pass in ["fresh", "cached"] {
                let mut q = build_query(
                    9,
                    &n("x.d.example.test"),
                    RecordType::A,
                    QueryFlags {
                        rd: true,
                        dnssec_ok,
                        cd: false,
                    },
                );
                if !dnssec_ok {
                    q.edns = None;
                }
                let m = ask(&q.encode(), &cache, &r, &rpz).await;
                assert_eq!(m.header.rcode, Rcode::NoError, "do={dnssec_ok} {pass}");
                assert!(
                    m.answers.iter().any(|rr| rr.rtype == RecordType::A),
                    "do={dnssec_ok} {pass}: {:?}",
                    m.answers
                );
            }
        }
    }
}

#[cfg(test)]
pub(crate) mod opcode_tests {
    //! #119: only standard queries (opcode 0) are implemented; any other
    //! opcode is answered NOTIMP, never as if it were a query.

    use super::*;
    use crate::cache::entry::{CacheEntry, CacheKey};
    use crate::protocol::rdata::RData;
    use crate::protocol::record::ResourceRecord;

    /// "www.test A IN" with the given header flag bytes and QDCOUNT.
    pub(crate) fn message(flags: u16, qd_count: u16) -> Vec<u8> {
        let mut buf = vec![0xAB, 0xCD];
        buf.extend_from_slice(&flags.to_be_bytes());
        buf.extend_from_slice(&qd_count.to_be_bytes());
        buf.extend_from_slice(&[0; 6]);
        for _ in 0..qd_count {
            buf.extend_from_slice(b"\x03www\x04test\x00\x00\x01\x00\x01");
        }
        buf
    }

    /// A cache holding the answer to [`message`]'s question.
    pub(crate) fn primed_cache() -> CacheStore {
        let name = DnsName::from_str("www.test").unwrap();
        let cache = CacheStore::new(100, 0, 86_400, 300);
        cache.insert(
            CacheKey::new(name.clone(), RecordType::A, RecordClass::IN),
            CacheEntry::new(
                vec![ResourceRecord {
                    name,
                    rtype: RecordType::A,
                    rclass: RecordClass::IN,
                    ttl: 300,
                    rdata: RData::A("192.0.2.1".parse().unwrap()),
                }],
                vec![],
                vec![],
                300,
                false,
                Rcode::NoError,
            ),
        );
        cache
    }

    #[tokio::test]
    async fn non_query_opcodes_get_notimp() {
        let cache = primed_cache();
        let rpz = RpzEngine::new();
        let query = handle_query(&message(0x0100, 1), &cache, &None, &None, &rpz, true).await;
        assert_eq!(Header::decode(&query).unwrap().an_count, 1, "primed");

        for opcode in 1..16u16 {
            // One question, several (the full-decode path), and none.
            for qd_count in [1, 2, 0] {
                let msg = message(opcode << 11 | 0x0100, qd_count);
                let resp = handle_query(&msg, &cache, &None, &None, &rpz, true).await;
                assert_eq!(resp.len(), HEADER_SIZE, "opcode {opcode}: no EDNS");
                let h = Header::decode(&resp).unwrap();
                assert_eq!(h.id, 0xABCD);
                assert!(h.qr);
                assert_eq!(u16::from(u8::from(h.opcode)), opcode, "opcode echoed");
                assert_eq!(h.rcode, Rcode::NotImp, "opcode {opcode} qd {qd_count}");
                // Query flags mean nothing here (must be zero in UPDATE).
                assert_eq!(resp[2] & 0x07, 0, "AA, TC, RD clear");
                assert_eq!(resp[3] & 0xF0, 0, "RA, Z, AD, CD clear");
                assert_eq!(
                    (h.qd_count, h.an_count, h.ns_count, h.ar_count),
                    (0, 0, 0, 0)
                );
            }
        }
    }

    /// RFC 6891 §6.1.1: a request with an OPT gets one back.
    #[test]
    fn notimp_carries_an_opt_when_the_request_did() {
        for dnssec_ok in [false, true] {
            let mut msg = message(5 << 11, 1);
            append_opt_and_bump_ar(&mut msg, &server_edns_opt(dnssec_ok));
            let resp = build_notimp(&msg).unwrap();
            assert!(resp.len() <= msg.len(), "no amplification");
            let m = Message::decode(&resp).unwrap();
            assert_eq!(m.header.rcode, Rcode::NotImp);
            let opt = m.edns.expect("OPT in the reply");
            assert_eq!(opt.dnssec_ok, dnssec_ok);
            assert_eq!((opt.version, opt.extended_rcode), (0, 0));
        }
        // Sections that don't parse as records: header only.
        let mut broken = message(5 << 11, 0);
        broken[11] = 1; // ARCOUNT 1, no record
        assert_eq!(build_notimp(&broken).unwrap().len(), HEADER_SIZE);
    }

    /// Messages with the QR bit set get no reply at all, whatever else is
    /// in them: well-formed, unparseable, any opcode, any RCODE.
    #[tokio::test]
    async fn responses_are_never_answered() {
        let cache = primed_cache();
        let rpz = RpzEngine::new();
        for opcode in 0..16u16 {
            for rcode in 0..16u16 {
                for qd_count in [0, 1, 2] {
                    let msg = message(0x8180 | opcode << 11 | rcode, qd_count);
                    let resp = handle_query(&msg, &cache, &None, &None, &rpz, true).await;
                    assert!(resp.is_empty(), "opcode {opcode} rcode {rcode}");
                }
            }
        }
        let mut garbage = message(0x8180, 1);
        garbage.truncate(HEADER_SIZE + 3); // question cut short
        for msg in [&garbage[..], &garbage[..HEADER_SIZE], &garbage[..3]] {
            let resp = handle_query(msg, &cache, &None, &None, &rpz, true).await;
            assert!(resp.is_empty(), "{} bytes", msg.len());
        }
        // Our own replies are responses: feeding one back ends there.
        for flags in [0x0100, 0x2100] {
            for qd_count in [0, 1, 2] {
                let msg = message(flags, qd_count);
                let resp = handle_query(&msg, &cache, &None, &None, &rpz, true).await;
                assert!(!resp.is_empty());
                let again = handle_query(&resp, &cache, &None, &None, &rpz, true).await;
                assert!(again.is_empty(), "flags {flags:04x} qd {qd_count}");
            }
        }
    }

    /// NOTIMP goes only to requests with another opcode.
    #[test]
    fn responses_and_queries_are_not_notimp() {
        assert!(build_notimp(&message(0x8000 | 4 << 11, 1)).is_none());
        assert!(build_notimp(&message(0x0100, 1)).is_none());
        assert!(build_notimp(&message(5 << 11, 1)[..HEADER_SIZE - 1]).is_none());
        assert!(build_notimp(&message(5 << 11, 0)).is_some());
    }
}

#[cfg(test)]
mod local_only_tests {
    //! What reaches the client's header (#130), and which queries may go
    //! upstream (#131, #133).

    use super::*;
    use crate::cache::entry::{CacheEntry, CacheKey};
    use crate::config::ForwardZoneConfig;
    use crate::dnssec::DnssecValidator;
    use crate::dnssec::lab::{Lab, LabBuilder};
    use crate::protocol::edns::{EdnsOption, ede};
    use crate::protocol::rdata::RData;
    use crate::protocol::record::ResourceRecord;
    use crate::resolver::transport::{QueryFlags, build_query};

    async fn lab() -> Lab {
        let mut b = LabBuilder::new();
        b.zone("test");
        b.zone("example.test").a("www.example.test", 1);
        b.build().await
    }

    fn cache() -> CacheStore {
        CacheStore::new(1000, 0, 86_400, 300)
    }

    fn query(name: &str, qtype: RecordType, class: RecordClass, rd: bool) -> Vec<u8> {
        let flags = QueryFlags {
            rd,
            dnssec_ok: false,
            cd: false,
        };
        let mut q = build_query(0x55, &DnsName::from_str(name).unwrap(), qtype, flags);
        q.questions[0].qclass = class;
        q.encode()
    }

    async fn ask(wire: &[u8], cache: &CacheStore, r: &Resolver) -> Message {
        let resp = handle_query(
            wire,
            cache,
            &Some(r.clone()),
            &None,
            &RpzEngine::new(),
            true,
        )
        .await;
        Message::decode(&resp).unwrap()
    }

    /// A cold resolver per way of reaching upstream. All of the lab's
    /// servers here are authoritative: they answer AA=1, RA=0.
    async fn resolvers(lab: &Lab) -> Vec<(&'static str, CacheStore, Resolver)> {
        let zone_server = lab.server("example.test").addr;
        let (iter, fwd, zone) = (cache(), cache(), cache());
        let off = || DnssecValidator::new(false);
        vec![
            ("iterative", iter.clone(), lab.resolver_with_cache(iter)),
            (
                "forwarder",
                fwd.clone(),
                Resolver::new(fwd, vec![zone_server], 10, off(), false, 30),
            ),
            (
                "forward zone",
                zone.clone(),
                Resolver::with_forward_zones(
                    zone,
                    vec![],
                    10,
                    off(),
                    false,
                    30,
                    &[ForwardZoneConfig {
                        name: "example.test".to_string(),
                        forwarders: vec![zone_server.to_string()],
                        dnssec: false,
                    }],
                ),
            ),
        ]
    }

    #[tokio::test]
    async fn resolver_answers_never_carry_upstream_flags() {
        let lab = lab().await;
        for (how, cache, r) in resolvers(&lab).await {
            for (name, rcode) in [
                ("www.example.test", Rcode::NoError),
                ("nope.example.test", Rcode::NxDomain),
            ] {
                for pass in ["fresh", "cached"] {
                    let wire = query(name, RecordType::A, RecordClass::IN, true);
                    let h = ask(&wire, &cache, &r).await.header;
                    let ctx = format!("{how} {name} {pass}");
                    assert_eq!(h.rcode, rcode, "{ctx}");
                    assert!(h.qr && h.rd && h.ra, "{ctx}: {h:?}");
                    assert!(!h.aa && !h.tc, "{ctx}: {h:?}");
                }
            }
        }
    }

    /// REFUSED with RA set (the client may recurse) and the reason.
    fn assert_refused(m: &Message, code: u16, ctx: &str) {
        assert_eq!(m.header.rcode, Rcode::Refused, "{ctx}");
        assert!(m.header.ra && !m.header.aa, "{ctx}");
        assert!(m.answers.is_empty(), "{ctx}");
        let options = &m.edns.as_ref().expect("OPT").options;
        assert_eq!(options, &[EdnsOption::extended_error(code)], "{ctx}");
    }

    #[tokio::test]
    async fn rd_clear_is_answered_from_cache_only() {
        let lab = lab().await;
        for (how, cache, r) in resolvers(&lab).await {
            let before = lab.total_queries();
            let norec = query("www.example.test", RecordType::A, RecordClass::IN, false);
            let m = ask(&norec, &cache, &r).await;
            assert_refused(&m, ede::NOT_AUTHORITATIVE, how);
            assert!(!m.header.rd, "{how}");
            assert_eq!(lab.total_queries(), before, "{how}: sent upstream");

            let rec = query("www.example.test", RecordType::A, RecordClass::IN, true);
            ask(&rec, &cache, &r).await;
            let after = lab.total_queries();
            assert!(after > before, "{how}: the count works");
            let m = ask(&norec, &cache, &r).await;
            assert_eq!(m.header.rcode, Rcode::NoError, "{how}");
            assert_eq!(m.answers.len(), 1, "{how}");
            assert!(!m.header.rd && m.header.ra, "{how}");
            assert_eq!(lab.total_queries(), after, "{how}: cached");
        }
    }

    /// Serve-stale (RFC 8767 §5) is for failed resolutions, and RD=0 never
    /// starts one: an expired entry is a miss.
    #[tokio::test]
    async fn rd_clear_does_not_get_expired_data() {
        // An upstream that never answers, so RD=1 falls back to stale data.
        let blackhole = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let cache = cache();
        cache.set_stale_window(86_400);
        let name = DnsName::from_str("www.example.test").unwrap();
        let mut entry = CacheEntry::new(
            vec![ResourceRecord {
                name: name.clone(),
                rtype: RecordType::A,
                rclass: RecordClass::IN,
                ttl: 60,
                rdata: RData::A("192.0.2.1".parse().unwrap()),
            }],
            vec![],
            vec![],
            60,
            false,
            Rcode::NoError,
        );
        entry.backdate(120);
        cache.insert(CacheKey::new(name, RecordType::A, RecordClass::IN), entry);
        let r = Resolver::new(
            cache.clone(),
            vec![blackhole.local_addr().unwrap()],
            10,
            DnssecValidator::new(false),
            false,
            30,
        );

        let ask_rd = |rd| query("www.example.test", RecordType::A, RecordClass::IN, rd);
        let m = ask(&ask_rd(false), &cache, &r).await;
        assert_refused(&m, ede::NOT_AUTHORITATIVE, "expired");
        blackhole.set_nonblocking(true).unwrap();
        assert!(blackhole.recv(&mut [0; 512]).is_err(), "sent upstream");

        // The entry really was usable as stale data.
        let m = ask(&ask_rd(true), &cache, &r).await;
        assert_eq!(m.header.rcode, Rcode::NoError);
        assert_eq!(m.answers.len(), 1);
    }

    /// A cached Bogus result: RD=0 gets the SERVFAIL and its reason; with CD
    /// it would need the data, which only upstream has.
    #[tokio::test]
    async fn rd_clear_at_a_bogus_entry_stays_local() {
        let lab = lab().await;
        let cache = cache();
        let r = lab.resolver_with_cache(cache.clone());
        let name = DnsName::from_str("www.example.test").unwrap();
        cache.insert(
            CacheKey::new(name, RecordType::A, RecordClass::IN),
            CacheEntry::bogus(60, ede::SIGNATURE_EXPIRED),
        );
        let before = lab.total_queries();
        let mut wire = query("www.example.test", RecordType::A, RecordClass::IN, false);
        let m = ask(&wire, &cache, &r).await;
        assert_eq!(m.header.rcode, Rcode::ServFail);
        assert_eq!(
            m.edns.unwrap().options,
            [EdnsOption::extended_error(ede::SIGNATURE_EXPIRED)]
        );

        wire[3] |= 0x10; // CD
        let m = ask(&wire, &cache, &r).await;
        assert_refused(&m, ede::NOT_AUTHORITATIVE, "CD");
        assert!(m.header.cd);
        assert_eq!(lab.total_queries(), before, "sent upstream");
    }

    /// With neither AAAA nor A cached, DNS64 has nothing to work with.
    #[tokio::test]
    async fn rd_clear_with_dns64_never_asks_upstream() {
        let lab = lab().await;
        let cache = cache();
        let r = lab
            .resolver_with_cache(cache.clone())
            .with_dns64("64:ff9b::".parse().unwrap());
        let aaaa = |rd| query("www.example.test", RecordType::AAAA, RecordClass::IN, rd);
        let before = lab.total_queries();
        let m = ask(&aaaa(false), &cache, &r).await;
        assert_refused(&m, ede::NOT_AUTHORITATIVE, "cold");
        assert_eq!(lab.total_queries(), before);

        assert_eq!(ask(&aaaa(true), &cache, &r).await.answers.len(), 1);
        let after = lab.total_queries();
        assert_eq!(ask(&aaaa(false), &cache, &r).await.answers.len(), 1);
        assert_eq!(lab.total_queries(), after);
    }

    #[tokio::test]
    async fn other_classes_are_refused_not_sent_as_in() {
        let lab = lab().await;
        for (how, cache, r) in resolvers(&lab).await {
            // The IN answer being cached makes no difference.
            let rec = query("www.example.test", RecordType::A, RecordClass::IN, true);
            ask(&rec, &cache, &r).await;
            let before = lab.total_queries();
            for class in [
                RecordClass::CH,
                RecordClass::HS,
                RecordClass::ANY,
                RecordClass::Unknown(42),
            ] {
                for (name, qtype) in [
                    ("version.bind", RecordType::TXT),
                    ("www.example.test", RecordType::A),
                ] {
                    let m = ask(&query(name, qtype, class, true), &cache, &r).await;
                    assert_refused(&m, ede::NOT_SUPPORTED, how);
                    assert_eq!(m.questions[0].qclass, class, "{how}");
                }
            }
            assert_eq!(lab.total_queries(), before, "{how}: sent upstream");
        }
    }

    /// Clients outside the recursion ACL see no recursion offered.
    #[tokio::test]
    async fn acl_refusal_keeps_ra_clear() {
        let lab = lab().await;
        let cache = cache();
        let r = Some(lab.resolver_with_cache(cache.clone()));
        let wire = query("www.example.test", RecordType::A, RecordClass::IN, false);
        let resp = handle_query(&wire, &cache, &r, &None, &RpzEngine::new(), false).await;
        let m = Message::decode(&resp).unwrap();
        assert_eq!(m.header.rcode, Rcode::Refused);
        assert!(!m.header.ra);
        assert!(m.edns.unwrap().options.is_empty());
    }
}
