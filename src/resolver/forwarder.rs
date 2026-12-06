use super::context::QueryCtx;
use super::transport::{self, QueryFlags};
use crate::protocol::message::Message;
use crate::protocol::name::DnsName;
use crate::protocol::record::RecordType;
use std::net::SocketAddr;
use std::time::Duration;

/// Queries to the primary upstream forwarder.
///
/// Every query goes out on its own fresh, connected UDP socket, so its
/// source port is a random OS-assigned ephemeral port: an off-path
/// spoofer has to guess ~15 bits of port as well as the 16-bit query ID.
/// (This used to multiplex every query over four long-lived sockets —
/// four fixed source ports, which left the query ID as nearly the only
/// defence against spoofed answers.) The connected socket also makes the
/// kernel drop datagrams from any other address and report ICMP
/// unreachable at once. Answers are checked for ID and question, capped in
/// size, and retried over TCP when truncated (see
/// [`transport::exchange_with`]).
#[derive(Clone)]
pub struct ForwarderPool {
    server: SocketAddr,
}

impl ForwarderPool {
    /// A pool for queries to `server`.
    pub async fn new(server: SocketAddr) -> anyhow::Result<Self> {
        Ok(Self { server })
    }

    /// The upstream server this pool talks to.
    pub fn server(&self) -> SocketAddr {
        self.server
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
        let response =
            transport::exchange_with(self.server, name, rtype, flags, udp_timeout, tcp_timeout)
                .await?;
        ensure_dnssec_transparent(&response, self.server, flags)?;
        Ok(response)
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
    use std::sync::Arc;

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
    }

    /// Regression (security): every forwarded query must come from its own
    /// random source port. With the old four-socket pool, 200 queries
    /// arrived from 4 ports, leaving the query ID as almost the only
    /// defence against off-path spoofing.
    #[tokio::test]
    async fn every_query_uses_a_fresh_source_port() {
        let server = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = server.local_addr().unwrap();
        let ports = Arc::new(parking_lot::Mutex::new(std::collections::HashSet::new()));
        let seen = ports.clone();
        tokio::spawn(async move {
            let mut buf = vec![0u8; 4096];
            loop {
                let Ok((len, src)) = server.recv_from(&mut buf).await else {
                    return;
                };
                seen.lock().insert(src.port());
                let q = Message::decode(&buf[..len]).unwrap();
                let resp = test_server::reply_to(&q);
                let _ = server.send_to(&resp.encode(), src).await;
            }
        });

        let pool = ForwarderPool::new(addr).await.unwrap();
        const QUERIES: usize = 200;
        for i in 0..QUERIES {
            let n = DnsName::from_str(&format!("p{i}.test")).unwrap();
            pool.query(&n, RecordType::A, QueryFlags::forwarded(false), T)
                .await
                .unwrap();
        }
        // The OS may reuse an ephemeral port now and then; anything close
        // to one port per query rules out a fixed pool.
        let distinct = ports.lock().len();
        assert!(
            distinct > QUERIES * 9 / 10,
            "{distinct} source ports for {QUERIES} queries"
        );
    }
}
