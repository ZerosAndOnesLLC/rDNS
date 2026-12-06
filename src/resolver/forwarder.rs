use super::context::QueryCtx;
use super::transport::{self, QueryFlags};
use crate::protocol::message::Message;
use crate::protocol::name::DnsName;
use crate::protocol::record::RecordType;
use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;
use tokio::net::UdpSocket;
use tokio::sync::{Mutex, oneshot};

/// Number of sockets in the forwarder pool for source port diversity.
const POOL_SOCKETS: usize = 4;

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
}

/// In-flight query awaiting its response: (expected_name, expected_type, sender).
type PendingQuery = (DnsName, RecordType, oneshot::Sender<PoolReply>);

struct ForwarderPoolInner {
    /// The upstream server (also the TCP fallback target).
    server: SocketAddr,
    sockets: Vec<UdpSocket>,
    /// Pending queries waiting for responses, keyed by query ID
    /// Stores (expected_name, expected_type, sender) for QNAME/QTYPE validation
    pending: Mutex<HashMap<u16, PendingQuery>>,
    /// Round-robin index for socket selection
    next_socket: std::sync::atomic::AtomicUsize,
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
            sockets.push(s);
        }

        let pool = Self {
            inner: Arc::new(ForwarderPoolInner {
                server,
                sockets,
                pending: Mutex::new(HashMap::new()),
                next_socket: std::sync::atomic::AtomicUsize::new(0),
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

    /// Send a query and wait for the response. A truncated (TC=1 or
    /// oversized) UDP answer is retried over TCP to the same server.
    /// With `flags.dnssec_ok`, a response that drops our DO bit is rejected
    /// (see [`ensure_dnssec_transparent`]).
    pub async fn query(
        &self,
        name: &DnsName,
        rtype: RecordType,
        flags: QueryFlags,
        timeout: Duration,
    ) -> anyhow::Result<Message> {
        // Generate a unique query ID, avoiding collisions with in-flight queries
        let id = {
            let pending = self.inner.pending.lock().await;
            let mut id = super::iterator::rand_id();
            let mut attempts = 0;
            while pending.contains_key(&id) && attempts < 16 {
                id = super::iterator::rand_id();
                attempts += 1;
            }
            id
        };

        let wire = transport::build_query(id, name, rtype, flags).encode();

        // Register the pending query
        let (tx, rx) = oneshot::channel();
        {
            let mut pending = self.inner.pending.lock().await;
            pending.insert(id, (name.clone(), rtype, tx));
        }

        // Send the query via round-robin socket selection
        let idx = self
            .inner
            .next_socket
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed)
            % self.inner.sockets.len();
        if let Err(e) = self.inner.sockets[idx].send(&wire).await {
            let mut pending = self.inner.pending.lock().await;
            pending.remove(&id);
            return Err(e.into());
        }

        // Wait for the response with timeout
        let response = match tokio::time::timeout(timeout, rx).await {
            Ok(Ok(PoolReply::Complete(response))) => response,
            Ok(Ok(PoolReply::Truncated)) => {
                tracing::debug!(server = %self.inner.server, name = %name, rtype = %rtype, "Forwarder UDP answer truncated; retrying over TCP");
                transport::exchange_tcp(self.inner.server, name, rtype, flags, timeout).await?
            }
            Ok(Err(_)) => {
                anyhow::bail!("Forwarder response channel closed")
            }
            Err(_) => {
                let mut pending = self.inner.pending.lock().await;
                pending.remove(&id);
                anyhow::bail!("Forwarder query timed out")
            }
        };
        ensure_dnssec_transparent(&response, self.inner.server, flags)?;
        Ok(response)
    }

    /// Background loop that receives responses and dispatches to waiting queries.
    async fn recv_loop(&self, socket_idx: usize) {
        let mut buf = vec![0u8; transport::udp_recv_buf_len()];
        loop {
            let len = match self.inner.sockets[socket_idx].recv(&mut buf).await {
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

            // Look up the pending query
            let sender = {
                let mut pending = self.inner.pending.lock().await;
                pending.remove(&id)
            };

            if let Some((expected_name, expected_type, tx)) = sender {
                // Truncated or larger than we advertised: the waiting query
                // re-asks over TCP (which re-validates the question itself).
                if transport::wire_truncated(&buf[..len]) || transport::udp_oversized(len) {
                    let _ = tx.send(PoolReply::Truncated);
                    continue;
                }
                match Message::decode(&buf[..len]) {
                    Ok(response) => {
                        // Validate QNAME/QTYPE match to prevent cache poisoning
                        if transport::check_response(&response, id, &expected_name, expected_type)
                            .is_ok()
                        {
                            let _ = tx.send(PoolReply::Complete(response));
                        } else {
                            tracing::debug!("Forwarder response QNAME/QTYPE mismatch, dropping");
                        }
                    }
                    Err(e) => {
                        tracing::debug!(error = %e, "Failed to decode forwarder response");
                    }
                }
            }
            // If no pending query for this ID, it's a late/duplicate response — drop it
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
}
