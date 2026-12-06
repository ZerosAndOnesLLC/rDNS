use super::context::QueryCtx;
use super::transport::{self, QueryFlags};
use crate::protocol::message::Message;
use crate::protocol::name::DnsName;
use crate::protocol::record::RecordType;
use parking_lot::Mutex;
use std::collections::HashMap;
use std::collections::hash_map::Entry;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::time::Duration;
use tokio::net::UdpSocket;
use tokio::sync::oneshot;

/// Number of sockets in the forwarder pool for source port diversity.
const POOL_SOCKETS: usize = 4;
/// Query IDs drawn before giving up on finding a free one on a socket.
const MAX_ID_ATTEMPTS: usize = 16;

/// A pool of UDP sockets for forwarding queries to upstream resolvers.
/// Uses multiple sockets for source port diversity and multiplexes queries by ID.
#[derive(Clone)]
pub struct ForwarderPool {
    inner: Arc<ForwarderPoolInner>,
}

/// What the receive loop hands a waiting query.
enum PoolReply {
    Complete(Message),
    /// TC=1 or oversized datagram: retry over TCP.
    Truncated,
    /// The answer can't be used (undecodable, too many records).
    Rejected(String),
}

/// A query awaiting its response.
struct Pending {
    /// Expected question, checked against the response (anti-spoofing).
    name: DnsName,
    rtype: RecordType,
    /// Identifies this registration, so a cancelled query never removes a
    /// later query that reuses its ID.
    token: u64,
    tx: oneshot::Sender<PoolReply>,
}

/// Pending queries of one socket, by query ID.
type PendingMap = Mutex<HashMap<u16, Pending>>;

/// One connected socket and the queries in flight on it. Each socket has
/// its own 16-bit ID space (its own source port), and its own lock, taken
/// briefly for a map operation, never across an await.
struct PoolSocket {
    socket: UdpSocket,
    pending: PendingMap,
}

struct ForwarderPoolInner {
    /// The upstream server (also the TCP fallback target).
    server: SocketAddr,
    sockets: Vec<PoolSocket>,
    /// Round-robin index for socket selection
    next_socket: AtomicUsize,
    /// Source of [`Pending::token`].
    next_token: AtomicU64,
}

/// Removes a query's pending entry when the query ends or is cancelled
/// (unless the receive loop already took it).
struct PendingGuard<'a> {
    pending: &'a PendingMap,
    id: u16,
    token: u64,
}

impl Drop for PendingGuard<'_> {
    fn drop(&mut self) {
        let mut map = self.pending.lock();
        if map.get(&self.id).is_some_and(|p| p.token == self.token) {
            map.remove(&self.id);
        }
    }
}

impl ForwarderPool {
    /// Create a new forwarder pool connected to the given server.
    pub async fn new(server: SocketAddr) -> anyhow::Result<Self> {
        let bind_addr = if server.is_ipv4() {
            "0.0.0.0:0"
        } else {
            "[::]:0"
        };

        let mut sockets = Vec::with_capacity(POOL_SOCKETS);
        for _ in 0..POOL_SOCKETS {
            let s = UdpSocket::bind(bind_addr).await?;
            s.connect(server).await?;
            sockets.push(PoolSocket {
                socket: s,
                pending: Mutex::new(HashMap::new()),
            });
        }

        let pool = Self {
            inner: Arc::new(ForwarderPoolInner {
                server,
                sockets,
                next_socket: AtomicUsize::new(0),
                next_token: AtomicU64::new(0),
            }),
        };

        // Spawn a response receiver loop for each socket
        for i in 0..POOL_SOCKETS {
            let pool_clone = pool.clone();
            tokio::spawn(async move {
                pool_clone.recv_loop(i).await;
            });
        }

        Ok(pool)
    }

    /// The upstream server this pool talks to.
    pub fn server(&self) -> SocketAddr {
        self.inner.server
    }

    /// Register a query on socket `idx` under a free ID drawn from
    /// `next_id`: allocation and insertion under one lock, never
    /// overwriting a query in flight. Fails if no free ID turns up.
    fn register(
        &self,
        idx: usize,
        name: &DnsName,
        rtype: RecordType,
        mut next_id: impl FnMut() -> u16,
    ) -> anyhow::Result<(u16, oneshot::Receiver<PoolReply>, PendingGuard<'_>)> {
        let slot = &self.inner.sockets[idx];
        let token = self.inner.next_token.fetch_add(1, Ordering::Relaxed);
        let (tx, rx) = oneshot::channel();
        let mut pending = slot.pending.lock();
        for _ in 0..MAX_ID_ATTEMPTS {
            let id = next_id();
            if let Entry::Vacant(free) = pending.entry(id) {
                free.insert(Pending {
                    name: name.clone(),
                    rtype,
                    token,
                    tx,
                });
                let guard = PendingGuard {
                    pending: &slot.pending,
                    id,
                    token,
                };
                return Ok((id, rx, guard));
            }
        }
        anyhow::bail!(
            "no free query ID towards forwarder {} ({} queries in flight on the socket)",
            self.inner.server,
            pending.len()
        )
    }

    /// Send a query and wait for the response. A truncated (TC=1 or
    /// oversized) UDP answer is retried over TCP to the same server.
    /// With `flags.dnssec_ok`, a response that drops our DO bit is rejected
    /// (see [`ensure_dnssec_transparent`]).
    #[cfg(test)]
    pub async fn query(
        &self,
        name: &DnsName,
        rtype: RecordType,
        flags: QueryFlags,
        timeout: Duration,
    ) -> anyhow::Result<Message> {
        self.query_with(name, rtype, flags, timeout, timeout).await
    }

    /// [`ForwarderPool::query`] with separate budgets for the UDP wait
    /// (a timeout is a [`transport::Timeout`] error) and the TCP retry.
    pub async fn query_with(
        &self,
        name: &DnsName,
        rtype: RecordType,
        flags: QueryFlags,
        udp_timeout: Duration,
        tcp_timeout: Duration,
    ) -> anyhow::Result<Message> {
        let idx = self.inner.next_socket.fetch_add(1, Ordering::Relaxed) % self.inner.sockets.len();
        let (id, rx, guard) = self.register(idx, name, rtype, super::iterator::rand_id)?;
        let wire = transport::build_query(id, name, rtype, flags).encode();
        self.inner.sockets[idx].socket.send(&wire).await?;

        let server = self.inner.server;
        let reply = tokio::time::timeout(udp_timeout, rx).await;
        drop(guard);
        let response = match reply {
            Ok(Ok(PoolReply::Complete(response))) => response,
            Ok(Ok(PoolReply::Truncated)) => {
                tracing::debug!(%server, name = %name, rtype = %rtype, "Forwarder UDP answer truncated; retrying over TCP");
                transport::exchange_tcp(server, name, rtype, flags, tcp_timeout).await?
            }
            Ok(Ok(PoolReply::Rejected(reason))) => {
                anyhow::bail!("unusable answer from forwarder {server}: {reason}")
            }
            Ok(Err(_)) => anyhow::bail!("Forwarder response channel closed"),
            Err(_) => {
                return Err(anyhow::Error::new(transport::Timeout {
                    server,
                    proto: "UDP",
                }));
            }
        };
        ensure_dnssec_transparent(&response, server, flags)?;
        Ok(response)
    }

    /// Background loop that receives responses and dispatches to waiting queries.
    async fn recv_loop(&self, socket_idx: usize) {
        let slot = &self.inner.sockets[socket_idx];
        let mut buf = vec![0u8; transport::udp_recv_buf_len()];
        loop {
            let len = match slot.socket.recv(&mut buf).await {
                Ok(len) => len,
                Err(e) => {
                    tracing::debug!(error = %e, "Forwarder recv error");
                    tokio::time::sleep(Duration::from_millis(10)).await;
                    continue;
                }
            };

            // Parse just the ID from the first 2 bytes (fast path)
            if len < 2 {
                continue;
            }
            let id = u16::from_be_bytes([buf[0], buf[1]]);
            // No pending query for this ID: a late / duplicate response.
            if !slot.pending.lock().contains_key(&id) {
                continue;
            }

            let wire = &buf[..len];
            // Truncated or larger than we advertised: the waiting query
            // re-asks over TCP (which re-validates the question itself).
            let reply = if transport::wire_truncated(wire) || transport::udp_oversized(len) {
                PoolReply::Truncated
            } else if let Err(e) = transport::check_wire_counts(wire) {
                PoolReply::Rejected(e.to_string())
            } else {
                match Message::decode(wire) {
                    Ok(response) => PoolReply::Complete(response),
                    Err(e) => PoolReply::Rejected(format!("undecodable response: {e}")),
                }
            };

            let mut pending = slot.pending.lock();
            let Some(p) = pending.get(&id) else {
                continue;
            };
            // Validate QNAME/QTYPE match to prevent cache poisoning; a
            // mismatch leaves the query waiting for the real answer.
            if let PoolReply::Complete(response) = &reply
                && transport::check_response(response, id, &p.name, p.rtype).is_err()
            {
                tracing::debug!("Forwarder response QNAME/QTYPE mismatch, dropping");
                continue;
            }
            if let Some(p) = pending.remove(&id) {
                drop(pending);
                let _ = p.tx.send(reply);
            }
        }
    }
}

/// Reject a forwarder answer that shows the forwarder is not passing
/// DNSSEC through: we sent DO=1 and the response has no OPT record, or an
/// OPT without DO (RFC 3225 §3 requires the bit to be copied into the
/// response). Such a forwarder strips RRSIGs, so every signed zone behind
/// it would validate as Bogus — or worse, look unsigned. Treated as a
/// failure of this forwarder (the next one is tried) and logged loudly.
///
/// Answers that echo DO but lack RRSIGs for a zone known to be signed are
/// caught by chain-of-trust validation (Phase 3), which knows which zones
/// are signed.
pub fn ensure_dnssec_transparent(
    resp: &Message,
    server: SocketAddr,
    flags: QueryFlags,
) -> anyhow::Result<()> {
    // Only answers can be stripped. An error reply (REFUSED for a
    // policy-blocked name, FORMERR from a non-EDNS server) may legitimately
    // lack OPT (RFC 6891 §7) and says nothing about DNSSEC (review C15).
    if !flags.dnssec_ok
        || !matches!(
            resp.header.rcode,
            crate::protocol::rcode::Rcode::NoError | crate::protocol::rcode::Rcode::NxDomain
        )
    {
        return Ok(());
    }
    let reason = match &resp.edns {
        None => "response has no EDNS OPT record",
        Some(opt) if !opt.dnssec_ok => "response OPT does not echo the DO bit",
        Some(_) => return Ok(()),
    };
    warn_stripping(server, reason);
    anyhow::bail!("forwarder {server} does not pass DNSSEC data through: {reason}")
}

/// Loud, rate-limited (once a minute, process-wide) error log for a
/// DNSSEC-stripping forwarder: a misconfiguration operators must see, but
/// every query through that forwarder would otherwise log it.
fn warn_stripping(server: SocketAddr, reason: &str) {
    use std::sync::atomic::{AtomicU64, Ordering};
    static LAST: AtomicU64 = AtomicU64::new(0);
    static SUPPRESSED: AtomicU64 = AtomicU64::new(0);
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let last = LAST.load(Ordering::Relaxed);
    if now.saturating_sub(last) >= 60
        && LAST
            .compare_exchange(last, now, Ordering::Relaxed, Ordering::Relaxed)
            .is_ok()
    {
        let suppressed = SUPPRESSED.swap(0, Ordering::Relaxed);
        tracing::error!(
            %server,
            reason,
            suppressed,
            "Forwarder strips DNSSEC data; DNSSEC validation cannot work through it — \
             answers via this forwarder are rejected (SERVFAIL if no other forwarder works)"
        );
    } else {
        SUPPRESSED.fetch_add(1, Ordering::Relaxed);
    }
}

/// Forward a DNS query to each forwarder in turn until one answers.
pub async fn forward(
    question_name: &DnsName,
    question_type: RecordType,
    forwarders: &[SocketAddr],
    flags: QueryFlags,
    timeout: Duration,
    ctx: &QueryCtx,
) -> anyhow::Result<Message> {
    let mut last_error = None;

    for server in forwarders {
        let timeout = ctx.start_upstream_query(timeout)?;
        let result = transport::exchange(*server, question_name, question_type, flags, timeout)
            .await
            .and_then(|resp| {
                ensure_dnssec_transparent(&resp, *server, flags)?;
                Ok(resp)
            });
        match result {
            Ok(resp) => return Ok(resp),
            Err(e) => {
                tracing::debug!(%server, error = %e, "Forwarder query failed");
                last_error = Some(e);
            }
        }
    }

    Err(last_error.unwrap_or_else(|| anyhow::anyhow!("No forwarders configured")))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn test_forward_no_forwarders() {
        let name = DnsName::from_str("example.com").unwrap();
        let result = forward(
            &name,
            RecordType::A,
            &[],
            QueryFlags::forwarded(false),
            Duration::from_secs(2),
            &QueryCtx::new(Default::default()),
        )
        .await;
        assert!(result.is_err());
    }

    use crate::protocol::rdata::RData;
    use crate::protocol::record::{RecordClass, ResourceRecord};
    use crate::resolver::transport::test_server::{self, MockServer, Via};
    use std::net::Ipv4Addr;

    /// How a mock forwarder treats the OPT record of its answers.
    #[derive(Clone, Copy)]
    enum Opt {
        Echo,
        Missing,
        DoCleared,
    }

    async fn forwarder(opt: Opt) -> MockServer {
        test_server::start(Arc::new(move |q, _| {
            let mut resp = test_server::reply_to(q);
            resp.answers = vec![ResourceRecord {
                name: q.questions[0].name.clone(),
                rtype: RecordType::A,
                rclass: RecordClass::IN,
                ttl: 60,
                rdata: RData::A(Ipv4Addr::new(192, 0, 2, 1)),
            }];
            match opt {
                Opt::Echo => {}
                Opt::Missing => resp.edns = None,
                Opt::DoCleared => {
                    if let Some(o) = resp.edns.as_mut() {
                        o.dnssec_ok = false;
                    }
                }
            }
            Some(resp)
        }))
        .await
    }

    fn qname() -> DnsName {
        DnsName::from_str("signed.test").unwrap()
    }

    const T: Duration = Duration::from_secs(2);

    #[tokio::test]
    async fn stripping_forwarder_is_rejected_when_validating() {
        for opt in [Opt::Missing, Opt::DoCleared] {
            let fwd = forwarder(opt).await;
            let res = forward(
                &qname(),
                RecordType::A,
                &[fwd.addr],
                QueryFlags::forwarded(true),
                T,
                &QueryCtx::new(Default::default()),
            )
            .await;
            let err = res.unwrap_err().to_string();
            assert!(err.contains("does not pass DNSSEC"), "{err}");
        }
    }

    /// Regression (review C15): an error reply without OPT is passed on as
    /// the forwarder's answer, not flagged as DNSSEC stripping.
    #[tokio::test]
    async fn error_reply_without_opt_is_not_stripping() {
        let fwd = test_server::start(Arc::new(|q, _| {
            let mut resp = test_server::reply_to(q);
            resp.header.rcode = crate::protocol::rcode::Rcode::Refused;
            resp.edns = None;
            Some(resp)
        }))
        .await;
        let resp = forward(
            &qname(),
            RecordType::A,
            &[fwd.addr],
            QueryFlags::forwarded(true),
            T,
            &QueryCtx::new(Default::default()),
        )
        .await
        .unwrap();
        assert_eq!(resp.header.rcode, crate::protocol::rcode::Rcode::Refused);
    }

    #[tokio::test]
    async fn stripping_forwarder_is_fine_when_not_validating() {
        let fwd = forwarder(Opt::Missing).await;
        let resp = forward(
            &qname(),
            RecordType::A,
            &[fwd.addr],
            QueryFlags::forwarded(false),
            T,
            &QueryCtx::new(Default::default()),
        )
        .await
        .unwrap();
        assert_eq!(resp.answers.len(), 1);
    }

    #[tokio::test]
    async fn stripping_forwarder_is_skipped_for_the_next_one() {
        let bad = forwarder(Opt::DoCleared).await;
        let good = forwarder(Opt::Echo).await;
        let resp = forward(
            &qname(),
            RecordType::A,
            &[bad.addr, good.addr],
            QueryFlags::forwarded(true),
            T,
            &QueryCtx::new(Default::default()),
        )
        .await
        .unwrap();
        assert!(resp.edns.unwrap().dnssec_ok);
        assert_eq!(bad.udp_count(), 1);
        assert_eq!(good.udp_count(), 1);
    }

    #[tokio::test]
    async fn pool_rejects_stripping_forwarder() {
        let fwd = forwarder(Opt::Missing).await;
        let pool = ForwarderPool::new(fwd.addr).await.unwrap();
        assert!(
            pool.query(&qname(), RecordType::A, QueryFlags::forwarded(true), T)
                .await
                .is_err()
        );
        assert!(
            pool.query(&qname(), RecordType::A, QueryFlags::forwarded(false), T)
                .await
                .is_ok()
        );
    }

    #[tokio::test]
    async fn pool_retries_truncated_answer_over_tcp() {
        let fwd = test_server::start(Arc::new(|q, via| {
            let mut resp = test_server::reply_to(q);
            if via == Via::Udp {
                resp.header.tc = true;
            } else {
                resp.answers = (1..=4)
                    .map(|i| ResourceRecord {
                        name: q.questions[0].name.clone(),
                        rtype: RecordType::A,
                        rclass: RecordClass::IN,
                        ttl: 60,
                        rdata: RData::A(Ipv4Addr::new(192, 0, 2, i)),
                    })
                    .collect();
            }
            Some(resp)
        }))
        .await;
        let pool = ForwarderPool::new(fwd.addr).await.unwrap();
        let resp = pool
            .query(&qname(), RecordType::A, QueryFlags::forwarded(true), T)
            .await
            .unwrap();
        assert_eq!(resp.answers.len(), 4);
        assert_eq!(fwd.udp_count(), 1);
        assert_eq!(fwd.tcp_count(), 1);
    }

    fn ids(list: &[u16]) -> impl FnMut() -> u16 + '_ {
        let mut i = 0;
        move || {
            let id = list[i.min(list.len() - 1)];
            i += 1;
            id
        }
    }

    /// P22: an ID collision draws another ID; it never overwrites the
    /// query in flight, and gives up when no free ID turns up.
    #[tokio::test]
    async fn id_collision_never_overwrites_a_pending_query() {
        let fwd = forwarder(Opt::Echo).await;
        let pool = ForwarderPool::new(fwd.addr).await.unwrap();
        let other = DnsName::from_str("other.test").unwrap();

        let (id1, _rx1, g1) = pool
            .register(0, &qname(), RecordType::A, ids(&[7]))
            .unwrap();
        assert_eq!(id1, 7);
        let (id2, _rx2, g2) = pool
            .register(0, &other, RecordType::A, ids(&[7, 7, 9]))
            .unwrap();
        assert_eq!(id2, 9);
        {
            let pending = pool.inner.sockets[0].pending.lock();
            assert_eq!(pending[&7].name, qname());
            assert_eq!(pending[&9].name, other);
        }
        // Every draw collides: refused, nothing replaced.
        assert!(pool.register(0, &other, RecordType::A, ids(&[7])).is_err());
        assert_eq!(pool.inner.sockets[0].pending.lock()[&7].name, qname());
        // Sockets have separate ID spaces.
        let (id3, _rx3, _g3) = pool.register(1, &other, RecordType::A, ids(&[7])).unwrap();
        assert_eq!(id3, 7);

        drop((g1, g2));
        assert!(pool.inner.sockets[0].pending.lock().is_empty());
    }

    /// A finished query's guard must not remove a later query that reuses
    /// its ID.
    #[tokio::test]
    async fn stale_guard_leaves_a_reused_id_alone() {
        let fwd = forwarder(Opt::Echo).await;
        let pool = ForwarderPool::new(fwd.addr).await.unwrap();
        let (_, _rx1, g1) = pool
            .register(0, &qname(), RecordType::A, ids(&[5]))
            .unwrap();
        // The receive loop answered the first query and took its entry.
        pool.inner.sockets[0].pending.lock().remove(&5);
        let (_, _rx2, _g2) = pool
            .register(0, &qname(), RecordType::AAAA, ids(&[5]))
            .unwrap();
        drop(g1);
        assert_eq!(
            pool.inner.sockets[0].pending.lock()[&5].rtype,
            RecordType::AAAA
        );
    }

    /// Cancelled or timed-out queries leave nothing pending behind.
    #[tokio::test]
    async fn timed_out_query_is_unregistered() {
        let silent = test_server::start(Arc::new(|_, _| None)).await;
        let pool = ForwarderPool::new(silent.addr).await.unwrap();
        let err = pool
            .query(
                &qname(),
                RecordType::A,
                QueryFlags::forwarded(false),
                Duration::from_millis(50),
            )
            .await
            .unwrap_err();
        assert!(transport::is_timeout(&err), "{err}");
        assert!(
            pool.inner
                .sockets
                .iter()
                .all(|s| s.pending.lock().is_empty())
        );
    }

    #[tokio::test]
    async fn pool_handles_concurrent_queries() {
        let fwd = forwarder(Opt::Echo).await;
        let pool = ForwarderPool::new(fwd.addr).await.unwrap();
        let tasks: Vec<_> = (0..64)
            .map(|i| {
                let pool = pool.clone();
                tokio::spawn(async move {
                    let n = DnsName::from_str(&format!("q{i}.test")).unwrap();
                    pool.query(&n, RecordType::A, QueryFlags::forwarded(false), T)
                        .await
                        .map(|r| r.questions[0].name == n)
                })
            })
            .collect();
        for t in tasks {
            assert!(t.await.unwrap().unwrap());
        }
        assert!(
            pool.inner
                .sockets
                .iter()
                .all(|s| s.pending.lock().is_empty())
        );
    }
}
