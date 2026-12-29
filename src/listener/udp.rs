use crate::auth::engine::AuthEngine;
use crate::cache::CacheStore;
use crate::protocol::header::HEADER_SIZE;
use crate::resolver::Resolver;
use crate::rpz::RpzEngine;
use crate::security::acl::RecursionAcl;
use crate::security::rate_limit::RateLimiter;
use crate::security::rrl::ResponseRateLimiter;
use std::net::SocketAddr;
use std::sync::Arc;
use tokio::net::UdpSocket;
use tokio::sync::Semaphore;

const MAX_UDP_RECV: usize = 4096;
const MAX_UDP_INFLIGHT: usize = 4096;
/// Datagrams to drain per `recvmmsg`/`sendmmsg` syscall on Linux. Matches the
/// batch module's internal cap; one reactor wakeup amortizes up to this many
/// packets.
#[cfg(target_os = "linux")]
const UDP_BATCH_SIZE: usize = 64;

/// Hard ceiling on how long a single UDP query's resolution may take before
/// its task is cancelled and its inflight permit released. Without this,
/// recursive resolution (which can legitimately touch multiple upstream
/// servers with 5 s timeouts each, per level, up to `max_recursion_depth`)
/// can hold a permit for minutes on a single slow or adversarial query. A
/// sustained cache-miss flood (classic DNS water torture) then pins every
/// permit and the server appears to hang even though it is alive — the
/// symptom the "hangs after ~15 min" reports describe. 3 s is below the
/// typical DNS stub-resolver first retry (5 s on glibc / BSD libc / dig),
/// so a client that doesn't get an answer in this window will retry before
/// its own deadline rather than timing out on the user.
const UDP_QUERY_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(3);

/// Shared context for all UDP query handlers.
struct QueryContext {
    cache: CacheStore,
    resolver: Option<Resolver>,
    auth: Option<AuthEngine>,
    rpz: RpzEngine,
    rate_limiter: RateLimiter,
    acl: RecursionAcl,
    inflight: Arc<Semaphore>,
    rrl: ResponseRateLimiter,
}

pub async fn serve(
    addr: SocketAddr,
    cache: CacheStore,
    resolver: Option<Resolver>,
    auth: Option<AuthEngine>,
    rpz: RpzEngine,
    rate_limiter: RateLimiter,
    acl: RecursionAcl,
) -> anyhow::Result<()> {
    let ctx = Arc::new(QueryContext {
        cache,
        resolver,
        auth,
        rpz,
        rate_limiter,
        acl,
        inflight: Arc::new(Semaphore::new(MAX_UDP_INFLIGHT)),
        // RRL defends public-facing resolvers against amplification; LAN
        // sources are exempted inside check(). 100/s per public /24 (IPv6 /56) per
        // (qname, rcode) is still tight enough to blunt amplification while
        // leaving legitimate remote clients unaffected — BIND and Unbound
        // default to 0 (disabled) here, so 100 is conservative.
        rrl: ResponseRateLimiter::new(100),
    });

    let num_workers = udp_worker_count();

    // Try SO_REUSEPORT: each worker gets its own socket, kernel distributes
    // packets, zero contention. On Linux each worker drains its socket with
    // recvmmsg/sendmmsg (see recv_loop_batched); elsewhere it falls back to
    // per-datagram recv_from/send_to.
    let mut sockets = Vec::with_capacity(num_workers);
    let mut reuseport = true;

    for _ in 0..num_workers {
        match bind_reuseport(addr) {
            Ok(s) => sockets.push(s),
            Err(_) => {
                reuseport = false;
                break;
            }
        }
    }

    let mut handles = Vec::with_capacity(num_workers);

    if reuseport && sockets.len() == num_workers {
        tracing::info!(%addr, workers = num_workers, "UDP listeners bound (SO_REUSEPORT)");
        for socket in sockets {
            let ctx = ctx.clone();
            handles.push(spawn_recv_worker(Arc::new(socket), ctx));
        }
    } else {
        // Fallback: shared socket with multiple recv tasks
        drop(sockets);
        let socket = Arc::new(UdpSocket::bind(addr).await?);
        tracing::info!(%addr, workers = num_workers, "UDP listener bound (shared)");
        for _ in 0..num_workers {
            let socket = socket.clone();
            let ctx = ctx.clone();
            handles.push(spawn_recv_worker(socket, ctx));
        }
    }

    for h in handles {
        h.await.ok();
    }
    Ok(())
}

/// Spawn one receive worker for `socket`. On Linux this drives batched
/// recvmmsg/sendmmsg; on other platforms it uses the per-datagram loop.
fn spawn_recv_worker(
    socket: Arc<UdpSocket>,
    ctx: Arc<QueryContext>,
) -> tokio::task::JoinHandle<()> {
    #[cfg(target_os = "linux")]
    {
        // Batched recvmmsg/sendmmsg is the default on Linux. RDNS_UDP_BATCH
        // tunes it: "0" forces the per-datagram loop; "N" sets the batch size
        // (clamped to 1..=UDP_BATCH_SIZE); unset uses the default.
        match udp_batch_setting() {
            Some(0) => tokio::spawn(recv_loop(socket, ctx)),
            Some(n) => tokio::spawn(recv_loop_batched(socket, ctx, n)),
            None => tokio::spawn(recv_loop_batched(socket, ctx, UDP_BATCH_SIZE)),
        }
    }
    #[cfg(not(target_os = "linux"))]
    {
        tokio::spawn(recv_loop(socket, ctx))
    }
}

/// Main receive loop — cache hits handled inline, misses spawn a task.
/// On Linux this is superseded by [`recv_loop_batched`]; kept for other
/// platforms and as the shared-socket reference implementation.
#[cfg_attr(target_os = "linux", allow(dead_code))]
async fn recv_loop(socket: Arc<UdpSocket>, ctx: Arc<QueryContext>) {
    let mut buf = [0u8; MAX_UDP_RECV];

    loop {
        let (len, src) = match socket.recv_from(&mut buf).await {
            Ok(v) => v,
            Err(e) => {
                tracing::debug!(error = %e, "UDP recv_from error");
                tokio::time::sleep(std::time::Duration::from_millis(1)).await;
                continue;
            }
        };

        if let Some(response) = process_datagram(&buf[..len], src, &ctx, &socket) {
            let _ = socket.send_to(&response, src).await;
        }
    }
}

/// Handle one received datagram. Returns the response to send now (a
/// synchronous answer that passed RRL); `None` when there is nothing to
/// send now — dropped (rate limit, not a request, RPZ Drop, RRL, at capacity) or handed
/// to a resolution task that sends its own reply.
#[inline]
fn process_datagram(
    buf: &[u8],
    src: SocketAddr,
    ctx: &Arc<QueryContext>,
    socket: &Arc<UdpSocket>,
) -> Option<Vec<u8>> {
    // Rate limit check — drop packet silently if over limit
    if !ctx.rate_limiter.check(src.ip()) {
        return None;
    }

    // Too short to be DNS, or a response rather than a request: never
    // answered.
    if buf.len() < HEADER_SIZE || super::is_response(buf) {
        return None;
    }

    // Not a standard query: NOTIMP, before RPZ, cache and resolver.
    if let Some(response) = super::build_notimp(buf) {
        // Header only: one RRL bucket per source, whatever the body says.
        return ctx
            .rrl
            .check(&src, &buf[..HEADER_SIZE], &response)
            .then_some(response);
    }

    let recursion_allowed = ctx.acl.is_allowed(src.ip());

    // EDNS / buffer-size negotiation — parsed once and reused for the
    // fast path, the resolution task and truncation.
    let client_edns = match super::parse_edns_from_query_strict(buf) {
        super::QueryEdns::None => None,
        super::QueryEdns::One(opt) => Some(opt),
        super::QueryEdns::MultipleOpt => {
            let mut response = super::build_formerr_with_opt(buf);
            super::echo_cd(buf, &mut response);
            if !ctx.rrl.check(&src, buf, &response) {
                return None;
            }
            super::log_query(src, buf, &response, "udp");
            return Some(response);
        }
    };
    let fq = super::parse_query_fast(buf);

    // Sync fast path: cache hit, auth, RPZ — no task spawn
    if let Some(fq) = &fq
        && let Some(mut response) =
            try_handle_sync(buf, fq, ctx, recursion_allowed, client_edns.as_ref())
    {
        // Empty response = RPZ Drop — silently discard
        if response.is_empty() {
            return None;
        }
        finish_udp_response(&mut response, client_edns.as_ref());
        // RRL check before sending
        if !ctx.rrl.check(&src, buf, &response) {
            return None;
        }
        super::log_query(src, buf, &response, "udp");
        return Some(response);
    }

    // Cache miss (or a question the fast parser can't handle) — spawn an
    // async task for resolution; it sends its own reply.
    spawn_resolution(
        socket.clone(),
        ctx.clone(),
        buf.to_vec(),
        fq,
        client_edns,
        recursion_allowed,
        src,
    );
    None
}

/// Truncate a UDP response to the client's negotiated size.
#[inline]
fn finish_udp_response(
    response: &mut Vec<u8>,
    client_edns: Option<&crate::protocol::edns::EdnsOpt>,
) {
    let effective_size = super::effective_udp_response_size(client_edns);
    let server_opt = client_edns.map(|o| super::server_edns_opt(o.dnssec_ok));
    super::truncate_udp_response(response, effective_size, server_opt.as_ref());
}

/// Resolve a query the synchronous path could not answer, in its own
/// task, and send the reply. A query the fast path parsed (`fq`) already
/// had its ACL, BADVERS, RPZ, auth and cache checks done there, so it goes
/// straight to the resolver; anything else takes the full query path.
fn spawn_resolution(
    socket: Arc<UdpSocket>,
    ctx: Arc<QueryContext>,
    query_data: Vec<u8>,
    fq: Option<super::FastQuery>,
    client_edns: Option<crate::protocol::edns::EdnsOpt>,
    recursion_allowed: bool,
    src: SocketAddr,
) {
    let permit = match ctx.inflight.clone().try_acquire_owned() {
        Ok(p) => p,
        Err(_) => return, // At capacity, drop query
    };
    tokio::spawn(async move {
        let _permit = permit;
        let work = async {
            match (&fq, &ctx.resolver) {
                (Some(fq), Some(resolver)) => {
                    let mut resp =
                        super::resolve_encoded(resolver, &ctx.rpz, fq, client_edns.as_ref()).await;
                    super::echo_cd(&query_data, &mut resp);
                    resp
                }
                _ => {
                    super::handle_query(
                        &query_data,
                        &ctx.cache,
                        &ctx.resolver,
                        &ctx.auth,
                        &ctx.rpz,
                        recursion_allowed,
                    )
                    .await
                }
            }
        };
        let mut resp =
            match tokio::time::timeout(super::effective_query_timeout(UDP_QUERY_TIMEOUT), work)
                .await
            {
                Ok(r) => r,
                Err(_) => {
                    // Resolution exceeded the UDP ceiling. Drop silently —
                    // the permit releases as this task returns, the client
                    // will retry, and we avoid pinning permits on slow or
                    // adversarial queries.
                    tracing::debug!("UDP query resolution timed out");
                    return;
                }
            };
        if !resp.is_empty() {
            finish_udp_response(&mut resp, client_edns.as_ref());
            // RRL check before sending
            if ctx.rrl.check(&src, &query_data, &resp) {
                let _ = socket.send_to(&resp, src).await;
                super::log_query(src, &query_data, &resp, "udp");
            }
        }
    });
}

/// Batched receive loop (Linux). One `recvmmsg` drains up to
/// [`UDP_BATCH_SIZE`] datagrams per reactor wakeup; each is run through the
/// same fast path as [`recv_loop`], and every cache-hit response is sent back
/// in a single `sendmmsg`. This amortizes the per-datagram syscall and
/// reactor-wakeup overhead that dominated the profile after the hot-path
/// allocation/hashing fixes. Behaviour per datagram is identical to
/// `recv_loop`; only the I/O is batched.
#[cfg(target_os = "linux")]
async fn recv_loop_batched(socket: Arc<UdpSocket>, ctx: Arc<QueryContext>, batch_size: usize) {
    use super::udp_batch::{self, SendPacket};
    use std::os::fd::AsRawFd;
    use tokio::io::Interest;

    let batch_size = batch_size.clamp(1, UDP_BATCH_SIZE);
    let fd = socket.as_raw_fd();
    // The kernel reports source addresses in the socket's own family; the
    // receive scratch headers are kept per family (see udp_batch).
    let ipv6 = socket.local_addr().map(|a| a.is_ipv6()).unwrap_or(false);
    let mut recv_batch = udp_batch::alloc_recv_batch(batch_size);
    let mut send_batch: Vec<SendPacket> = Vec::with_capacity(batch_size);

    loop {
        // Block (via the reactor) until at least one datagram is ready, then
        // drain up to UDP_BATCH_SIZE of them in one syscall.
        let n = match socket
            .async_io(Interest::READABLE, || {
                udp_batch::recvmmsg_batch(fd, &mut recv_batch, ipv6)
            })
            .await
        {
            Ok(n) => n,
            Err(e) => {
                tracing::debug!(error = %e, "UDP recvmmsg error");
                tokio::time::sleep(std::time::Duration::from_millis(1)).await;
                continue;
            }
        };

        send_batch.clear();
        for pkt in recv_batch.iter().take(n) {
            // Sync answers are queued for the batched send; misses spawn a
            // task that sends inline.
            if let Some(response) = process_datagram(&pkt.buf[..pkt.len], pkt.src, &ctx, &socket) {
                send_batch.push(SendPacket {
                    data: response,
                    dest: pkt.src,
                });
            }
        }

        // Batch-send all queued responses. sendmmsg may send fewer than
        // requested under pressure; loop over the remainder. sendmmsg
        // reports an error only for the first message of a call, so an
        // error means that one destination failed (unreachable, refused,
        // ...): skip it and carry on with the rest of the batch.
        let mut sent = 0;
        while sent < send_batch.len() {
            match socket
                .async_io(Interest::WRITABLE, || {
                    udp_batch::sendmmsg_batch(fd, &send_batch[sent..])
                })
                .await
            {
                Ok(0) => break, // avoid spinning if nothing progressed
                Ok(c) => sent += c,
                Err(e) => {
                    tracing::debug!(error = %e, dest = %send_batch[sent].dest, "UDP sendmmsg error; skipping packet");
                    sent += 1;
                }
            }
        }
    }
}

/// Synchronous fast path for cache hits, auth answers, RPZ blocks.
/// BADVERS (unsupported EDNS version) is also handled here so we avoid the
/// task-spawn cost on obviously-short responses.
#[inline(always)]
fn try_handle_sync(
    buf: &[u8],
    fq: &super::FastQuery,
    ctx: &QueryContext,
    recursion_allowed: bool,
    client_edns: Option<&crate::protocol::edns::EdnsOpt>,
) -> Option<Vec<u8>> {
    let mut response = try_handle_sync_inner(fq, ctx, recursion_allowed, client_edns)?;
    super::echo_cd(buf, &mut response);
    Some(response)
}

#[inline(always)]
fn try_handle_sync_inner(
    fq: &super::FastQuery,
    ctx: &QueryContext,
    recursion_allowed: bool,
    client_edns: Option<&crate::protocol::edns::EdnsOpt>,
) -> Option<Vec<u8>> {
    let dnssec_ok = super::client_do(client_edns);
    let super::FastQuery {
        ref name,
        qtype,
        qclass,
        id,
        rd,
        ..
    } = *fq;

    // BADVERS short-circuit — no point consulting auth / cache / resolver.
    if let Some(opt) = client_edns
        && opt.is_unsupported_version()
    {
        return Some(super::build_badvers_fast(id, name, qtype, qclass));
    }

    // RPZ
    if let Some(action) = ctx.rpz.check(name) {
        // Drop action: return empty vec (caller must not send anything)
        if action == crate::rpz::policy::PolicyAction::Drop {
            return Some(Vec::new());
        }
        let server_opt = client_edns
            .is_some()
            .then(|| super::server_edns_opt(dnssec_ok));
        if let Some(response) = crate::rpz::build_response_wire(
            &action,
            id,
            rd,
            name,
            qtype,
            qclass,
            server_opt.as_ref(),
        ) {
            return Some(response);
        }
    }

    // Authoritative (always allowed)
    if let Some(ref auth_engine) = ctx.auth {
        let server_opt = client_edns.map(|_| super::server_edns_opt(dnssec_ok));
        if let Some(response) =
            auth_engine.respond(name, qtype, qclass, id, rd, server_opt.as_ref())
        {
            return Some(response);
        }
    }

    // If recursion is not allowed, don't check cache from resolver or fall through to resolver
    if !recursion_allowed && ctx.resolver.is_some() {
        return Some(super::refuse_recursion(fq, client_edns));
    }

    // Cache
    if let Some(response) =
        super::cached_answer(&ctx.cache, &ctx.rpz, fq, client_edns, ctx.resolver.as_ref())
    {
        return Some(response);
    }

    let Some(resolver) = &ctx.resolver else {
        return Some(super::build_servfail_fast(
            id,
            rd,
            name,
            qtype,
            qclass,
            client_edns,
        ));
    };

    // Not a plain cache hit: hand it to the resolver, unless it must not
    // cause upstream queries.
    super::answer_without_upstream(resolver, &ctx.rpz, fq, client_edns)
}

/// Bind a UDP socket with SO_REUSEPORT using the safe socket2 wrappers.
fn bind_reuseport(addr: SocketAddr) -> anyhow::Result<UdpSocket> {
    use socket2::{Domain, Protocol, Socket, Type};

    let domain = if addr.is_ipv4() {
        Domain::IPV4
    } else {
        Domain::IPV6
    };
    let socket = Socket::new(domain, Type::DGRAM, Some(Protocol::UDP))
        .map_err(|e| anyhow::anyhow!("socket(): {}", e))?;

    socket
        .set_nonblocking(true)
        .map_err(|e| anyhow::anyhow!("set_nonblocking: {}", e))?;
    // O_CLOEXEC is set by default on Linux by socket2 >= 0.5.

    if let Err(e) = socket.set_reuse_address(true) {
        tracing::warn!("Failed to set SO_REUSEADDR: {}", e);
    }

    socket
        .set_reuse_port(true)
        .map_err(|e| anyhow::anyhow!("SO_REUSEPORT not supported: {}", e))?;

    // Increase receive buffer for burst absorption
    if let Err(e) = socket.set_recv_buffer_size(4 * 1024 * 1024) {
        tracing::debug!("Could not set SO_RCVBUF to 4MB: {}", e);
    }

    socket
        .bind(&addr.into())
        .map_err(|e| anyhow::anyhow!("bind(): {}", e))?;

    let std_socket: std::net::UdpSocket = socket.into();
    Ok(UdpSocket::from_std(std_socket)?)
}

fn num_cpus() -> usize {
    std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(4)
}

/// Parse `RDNS_UDP_BATCH`: `Some(0)` = per-datagram loop, `Some(n)` = batch
/// size n, `None` = use the default batch size. Only consulted on Linux.
#[cfg(target_os = "linux")]
fn udp_batch_setting() -> Option<usize> {
    std::env::var("RDNS_UDP_BATCH")
        .ok()
        .and_then(|v| v.parse::<usize>().ok())
}

/// Number of SO_REUSEPORT recv workers to spawn per UDP listen address.
///
/// Defaults to ~3/4 of the cores. The cached hot path is CPU-bound, so the
/// prior `cores/2` (capped at 16 → 12 on a 24-core box) left throughput on
/// the table; but benchmarking showed one-worker-per-core *regresses* under
/// load — the recv workers then contend with tokio's runtime threads, the
/// cache-miss resolution tasks, and the OS for the last cores. Three quarters
/// is the measured sweet spot: it uses most of the machine while leaving
/// headroom for everything else. Operators can override with
/// `RDNS_UDP_WORKERS` to pin an exact count (e.g. to share a box with other
/// services, or to match a specific core layout).
fn udp_worker_count() -> usize {
    if let Ok(v) = std::env::var("RDNS_UDP_WORKERS")
        && let Ok(n) = v.parse::<usize>()
        && n >= 1
    {
        return n.min(256);
    }
    (num_cpus() * 3 / 4).clamp(2, 32)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dnssec::lab::LabBuilder;
    use crate::protocol::message::Message;
    use crate::protocol::name::DnsName;
    use crate::protocol::record::RecordType;
    use crate::resolver::transport::{QueryFlags, build_query};

    /// A sync-path miss goes to the resolution task with the parsed
    /// question and EDNS, and the reply equals the full query path's.
    #[tokio::test]
    async fn miss_task_answers_like_the_full_path() {
        let mut b = LabBuilder::new();
        b.zone("test");
        b.zone("example.test").a("www.example.test", 1);
        let lab = b.build().await;

        let reference = {
            let cache = CacheStore::new(1000, 0, 86_400, 300);
            let r = lab.resolver_with_cache(cache.clone());
            (cache, r)
        };
        let cache = CacheStore::new(1000, 0, 86_400, 300);
        let ctx = Arc::new(QueryContext {
            cache: cache.clone(),
            resolver: Some(lab.resolver_with_cache(cache)),
            auth: None,
            rpz: RpzEngine::new(),
            rate_limiter: RateLimiter::new(0),
            acl: RecursionAcl::allow_all(),
            inflight: Arc::new(Semaphore::new(8)),
            rrl: ResponseRateLimiter::new(0),
        });
        let server = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let src = client.local_addr().unwrap();

        for (dnssec_ok, cd) in [(false, false), (true, false), (true, true)] {
            let wire = build_query(
                0x77,
                &DnsName::from_str("www.example.test").unwrap(),
                RecordType::A,
                QueryFlags {
                    rd: true,
                    dnssec_ok,
                    cd,
                },
            )
            .encode();
            let (ref_cache, ref_resolver) = &reference;
            let want = super::super::handle_query(
                &wire,
                ref_cache,
                &Some(ref_resolver.clone()),
                &None,
                &RpzEngine::new(),
                true,
            )
            .await;
            ref_cache.flush();
            ctx.cache.flush();

            // Cache miss: nothing to send synchronously.
            assert!(process_datagram(&wire, src, &ctx, &server).is_none());
            let mut buf = [0u8; 4096];
            let (n, _) = tokio::time::timeout(
                std::time::Duration::from_secs(5),
                client.recv_from(&mut buf),
            )
            .await
            .expect("resolution task replied")
            .unwrap();
            let got = Message::decode(&buf[..n]).unwrap();
            let want = Message::decode(&want).unwrap();
            assert_eq!(got.header.id, want.header.id);
            assert_eq!(got.header.rcode, want.header.rcode);
            assert_eq!(got.header.ad, want.header.ad);
            assert_eq!(got.header.cd, want.header.cd);
            assert_eq!(got.answers.len(), want.answers.len());
            assert_eq!(got.edns, want.edns);

            // Now cached: answered synchronously.
            assert!(process_datagram(&wire, src, &ctx, &server).is_some());
        }
    }

    /// GHSA-7x96-93m8-j7wp: with a default config (no allow_recursion) a
    /// non-loopback client gets REFUSED; loopback still recurses.
    #[tokio::test]
    async fn default_config_refuses_non_loopback_recursion() {
        let mut b = LabBuilder::new();
        b.zone("test");
        b.zone("example.test").a("www.example.test", 1);
        let lab = b.build().await;

        let cfg = crate::config::Config::parse("[server]\nmode = \"resolver\"\n").unwrap();
        let cache = CacheStore::new(1000, 0, 86_400, 300);
        let ctx = Arc::new(QueryContext {
            cache: cache.clone(),
            resolver: Some(lab.resolver_with_cache(cache)),
            auth: None,
            rpz: RpzEngine::new(),
            rate_limiter: RateLimiter::new(0),
            acl: crate::server::recursion_acl(&cfg.security.allow_recursion).unwrap(),
            inflight: Arc::new(Semaphore::new(8)),
            rrl: ResponseRateLimiter::new(0),
        });
        let server = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let wire = build_query(
            0x99,
            &DnsName::from_str("www.example.test").unwrap(),
            RecordType::A,
            QueryFlags {
                rd: true,
                dnssec_ok: false,
                cd: false,
            },
        )
        .encode();

        for remote in ["203.0.113.5:5353", "[2001:db8::5]:5353", "10.0.0.5:5353"] {
            let resp = process_datagram(&wire, remote.parse().unwrap(), &ctx, &server)
                .expect("refused synchronously");
            let msg = Message::decode(&resp).unwrap();
            assert_eq!(
                msg.header.rcode,
                crate::protocol::rcode::Rcode::Refused,
                "{remote}"
            );
            assert!(msg.answers.is_empty());
        }
        // Loopback is allowed: a cache miss goes to the resolution task.
        assert!(
            process_datagram(&wire, "127.0.0.1:5353".parse().unwrap(), &ctx, &server).is_none()
        );
    }

    /// #131, #133: a miss with RD clear or in another class is refused on the
    /// synchronous path; it never reaches the resolution task.
    #[tokio::test]
    async fn local_only_misses_are_refused_synchronously() {
        use crate::protocol::rcode::Rcode;
        use crate::protocol::record::RecordClass;

        let mut b = LabBuilder::new();
        b.zone("test");
        let lab = b.build().await;
        let cache = CacheStore::new(1000, 0, 86_400, 300);
        let ctx = Arc::new(QueryContext {
            cache: cache.clone(),
            resolver: Some(lab.resolver_with_cache(cache)),
            auth: None,
            rpz: RpzEngine::new(),
            rate_limiter: RateLimiter::new(0),
            acl: RecursionAcl::allow_all(),
            inflight: Arc::new(Semaphore::new(8)),
            rrl: ResponseRateLimiter::new(0),
        });
        let server = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let src = "127.0.0.1:5353".parse().unwrap();
        for (rd, class, refused) in [
            (false, RecordClass::IN, true),
            (true, RecordClass::CH, true),
            (true, RecordClass::IN, false),
        ] {
            let mut q = build_query(
                0x99,
                &DnsName::from_str("version.bind").unwrap(),
                RecordType::TXT,
                QueryFlags {
                    rd,
                    dnssec_ok: false,
                    cd: false,
                },
            );
            q.questions[0].qclass = class;
            let resp = process_datagram(&q.encode(), src, &ctx, &server);
            assert_eq!(resp.is_some(), refused, "rd {rd} {class:?}");
            if let Some(resp) = resp {
                let h = Message::decode(&resp).unwrap().header;
                assert_eq!(h.rcode, Rcode::Refused);
                assert!(h.ra && h.rd == rd);
            }
        }
    }

    /// #119: NOTIFY / UPDATE for a cached name are answered NOTIMP on the
    /// synchronous path, not from the cache.
    #[tokio::test]
    async fn non_query_opcode_gets_notimp_synchronously() {
        use super::super::query::opcode_tests::{message, primed_cache};
        use crate::protocol::rcode::Rcode;

        let ctx = Arc::new(QueryContext {
            cache: primed_cache(),
            resolver: None,
            auth: None,
            rpz: RpzEngine::new(),
            rate_limiter: RateLimiter::new(0),
            acl: RecursionAcl::allow_all(),
            inflight: Arc::new(Semaphore::new(8)),
            rrl: ResponseRateLimiter::new(0),
        });
        let server = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let src = "127.0.0.1:5353".parse().unwrap();
        for opcode in [1u16, 2, 4, 5, 15] {
            for qd_count in [0, 1, 2] {
                let resp = process_datagram(&message(opcode << 11, qd_count), src, &ctx, &server)
                    .expect("answered synchronously");
                let msg = Message::decode(&resp).unwrap();
                assert_eq!(msg.header.rcode, Rcode::NotImp, "opcode {opcode}");
                assert_eq!(u16::from(u8::from(msg.header.opcode)), opcode);
                assert!(msg.answers.is_empty());
            }
        }
        let resp = process_datagram(&message(0, 1), src, &ctx, &server).unwrap();
        assert_eq!(Message::decode(&resp).unwrap().answers.len(), 1);
    }

    /// A datagram with the QR bit set is dropped without a resolution task.
    #[tokio::test]
    async fn response_datagrams_are_dropped() {
        use super::super::query::opcode_tests::{message, primed_cache};

        let ctx = Arc::new(QueryContext {
            cache: primed_cache(),
            resolver: None,
            auth: None,
            rpz: RpzEngine::new(),
            rate_limiter: RateLimiter::new(0),
            acl: RecursionAcl::allow_all(),
            inflight: Arc::new(Semaphore::new(8)),
            rrl: ResponseRateLimiter::new(0),
        });
        let server = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let src = client.local_addr().unwrap();
        for flags in [0x8180, 0x8182, 0xA000] {
            for qd_count in [0, 1, 2] {
                assert!(process_datagram(&message(flags, qd_count), src, &ctx, &server).is_none());
                assert_eq!(ctx.inflight.available_permits(), 8, "no task spawned");
            }
        }
        // The first datagram to arrive is a marker sent afterwards.
        server.send_to(b"marker", src).await.unwrap();
        let mut buf = [0u8; 512];
        let (n, _) = client.recv_from(&mut buf).await.unwrap();
        assert_eq!(&buf[..n], b"marker", "no reply was sent");
    }

    fn context(rrl_limit: u32) -> Arc<QueryContext> {
        Arc::new(QueryContext {
            cache: CacheStore::new(100, 0, 86_400, 300),
            resolver: None,
            auth: None,
            rpz: RpzEngine::new(),
            rate_limiter: RateLimiter::new(0),
            acl: RecursionAcl::allow_all(),
            inflight: Arc::new(Semaphore::new(8)),
            rrl: ResponseRateLimiter::new(rrl_limit),
        })
    }

    /// Too short to be DNS: a reply would be larger than the datagram.
    #[tokio::test]
    async fn datagrams_shorter_than_a_header_are_dropped() {
        let ctx = context(0);
        let server = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let src = "127.0.0.1:5353".parse().unwrap();
        for len in 0..crate::protocol::header::HEADER_SIZE {
            assert!(process_datagram(&vec![0u8; len], src, &ctx, &server).is_none());
            assert_eq!(ctx.inflight.available_permits(), 8, "{len} bytes: no task");
        }
    }

    /// The response rate limit counts NOTIMP per source, so changing the
    /// message body doesn't get around it.
    #[tokio::test]
    async fn notimp_rate_limit_ignores_the_body() {
        use super::super::query::opcode_tests::message;

        let ctx = context(3);
        let server = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let src = "203.0.113.5:5353".parse().unwrap();
        let sent = (0..100u8)
            .filter(|i| {
                let mut msg = message(5 << 11, 1);
                msg[13] = *i; // first octet of the zone name
                process_datagram(&msg, src, &ctx, &server).is_some()
            })
            .count();
        // One-second windows: at most two are touched.
        assert!((3..=6).contains(&sent), "{sent} replies");
    }
}
