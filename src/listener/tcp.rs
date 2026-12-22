use super::StreamContext;
use super::stream_context::{
    ConnectionTracker, MAX_CONNECTIONS_PER_SOURCE, StreamConfig, serve_connection,
};
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;
use tokio::net::TcpListener;
use tokio::sync::Semaphore;

/// Maximum concurrent TCP connections.
const MAX_TCP_CONNECTIONS: usize = 4096;

/// Idle timeout for TCP connections waiting for the next query.
const TCP_IDLE_TIMEOUT: Duration = Duration::from_secs(10);

/// Timeout for reading a single DNS query payload after the length prefix.
const TCP_READ_TIMEOUT: Duration = Duration::from_secs(5);

/// Timeout for writing a response back to the client.
const TCP_WRITE_TIMEOUT: Duration = Duration::from_secs(5);

/// Timeout for overall query resolution.
const TCP_QUERY_TIMEOUT: Duration = Duration::from_secs(30);

/// Connection limits for one listener.
pub(crate) struct ConnectionLimits {
    pub total: usize,
    pub per_source: u32,
}

pub async fn serve(addr: SocketAddr, ctx: StreamContext) -> anyhow::Result<()> {
    let listener = TcpListener::bind(addr).await?;
    tracing::info!(%addr, max_connections = MAX_TCP_CONNECTIONS, per_source = MAX_CONNECTIONS_PER_SOURCE, "TCP listener bound");
    serve_listener(
        listener,
        Arc::new(ctx),
        ConnectionLimits {
            total: MAX_TCP_CONNECTIONS,
            per_source: MAX_CONNECTIONS_PER_SOURCE,
        },
    )
    .await
}

pub(crate) async fn serve_listener(
    listener: TcpListener,
    ctx: Arc<StreamContext>,
    limits: ConnectionLimits,
) -> anyhow::Result<()> {
    let addr = listener.local_addr()?;
    let semaphore = Arc::new(Semaphore::new(limits.total));
    let per_source = ConnectionTracker::new(limits.per_source);

    loop {
        let (stream, src) = match listener.accept().await {
            Ok(pair) => pair,
            Err(e) if super::is_resource_exhaustion(&e) => {
                tracing::warn!(%addr, error = %e, "TCP accept() failed: resource exhaustion (EMFILE/ENFILE); backing off");
                tokio::time::sleep(Duration::from_millis(50)).await;
                continue;
            }
            Err(e) if super::is_transient_accept_error(&e) => {
                // Peer aborted before accept(); kernel discards the queued
                // sockaddr, so source IP is unrecoverable here. Use tcpdump
                // on the listening interface if you need to identify the client.
                tracing::debug!(%addr, error = %e, "TCP accept() aborted before peer address available (peer RST mid-handshake)");
                continue;
            }
            Err(e) => return Err(e.into()),
        };
        tracing::debug!(%src, "TCP connection accepted");
        if !ctx.rate_limiter.check(src.ip()) {
            drop(stream);
            continue;
        }

        let permit = match semaphore.clone().try_acquire_owned() {
            Ok(permit) => permit,
            Err(_) => {
                tracing::debug!(%src, "TCP connection rejected: at capacity");
                drop(stream);
                continue;
            }
        };
        let Some(source_slot) = per_source.try_acquire(src.ip()) else {
            tracing::debug!(%src, "TCP connection rejected: per-source connection cap");
            drop(stream);
            continue;
        };

        // Responses are written whole; don't let Nagle hold them back
        // waiting for the client's ACK of the previous segment.
        if let Err(e) = stream.set_nodelay(true) {
            tracing::debug!(%src, error = %e, "TCP_NODELAY failed");
        }

        let ctx = ctx.clone();
        tokio::spawn(async move {
            let _permit = permit; // held until task completes
            let _source_slot = source_slot;
            let (rd, wr) = stream.into_split();
            let cfg = StreamConfig {
                transport: "tcp",
                idle_timeout: TCP_IDLE_TIMEOUT,
                read_timeout: TCP_READ_TIMEOUT,
                write_timeout: TCP_WRITE_TIMEOUT,
                query_timeout: super::effective_query_timeout(TCP_QUERY_TIMEOUT),
            };
            if let Err(e) = serve_connection(rd, wr, ctx, src, &cfg).await {
                tracing::debug!(%src, error = %e, "TCP connection error");
            }
        });
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::cache::CacheStore;
    use crate::cache::entry::{CacheEntry, CacheKey};
    use crate::dnssec::DnssecValidator;
    use crate::protocol::message::Message;
    use crate::protocol::name::DnsName;
    use crate::protocol::rcode::Rcode;
    use crate::protocol::rdata::RData;
    use crate::protocol::record::{RecordClass, RecordType, ResourceRecord};
    use crate::resolver::Resolver;
    use crate::resolver::transport::{QueryFlags, build_query};
    use crate::rpz::RpzEngine;
    use crate::security::acl::RecursionAcl;
    use crate::security::rate_limit::RateLimiter;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpStream;

    fn name(s: &str) -> DnsName {
        DnsName::from_str(s).unwrap()
    }

    /// A listener whose resolver forwards to a server that never answers
    /// (so misses are slow), with `fast.test A` cached.
    async fn start(limits: ConnectionLimits) -> (SocketAddr, std::net::UdpSocket) {
        start_with_acl(limits, RecursionAcl::allow_all()).await
    }

    async fn start_with_acl(
        limits: ConnectionLimits,
        acl: RecursionAcl,
    ) -> (SocketAddr, std::net::UdpSocket) {
        let (ctx, blackhole) = context(acl);
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(serve_listener(listener, ctx, limits));
        (addr, blackhole)
    }

    /// The handles behind [`start`], shared with the DoT tests.
    pub(crate) fn context(acl: RecursionAcl) -> (Arc<StreamContext>, std::net::UdpSocket) {
        // Bound but never read: queries to it go unanswered.
        let blackhole = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let cache = CacheStore::new(1000, 0, 86_400, 300);
        let rr = ResourceRecord {
            name: name("fast.test"),
            rtype: RecordType::A,
            rclass: RecordClass::IN,
            ttl: 300,
            rdata: RData::A("192.0.2.7".parse().unwrap()),
        };
        cache.insert(
            CacheKey::new(name("fast.test"), RecordType::A, RecordClass::IN),
            CacheEntry::new(vec![rr], vec![], vec![], 300, false, Rcode::NoError),
        );
        let resolver = Resolver::new(
            cache.clone(),
            vec![blackhole.local_addr().unwrap()],
            8,
            DnssecValidator::new(false),
            false,
            30,
        );
        let ctx = Arc::new(StreamContext {
            cache,
            resolver: Some(resolver),
            auth: None,
            rpz: RpzEngine::new(),
            rate_limiter: RateLimiter::new(0),
            acl,
        });
        (ctx, blackhole)
    }

    pub(crate) fn frame(id: u16, qname: &str) -> Vec<u8> {
        let q = build_query(
            id,
            &name(qname),
            RecordType::A,
            QueryFlags {
                rd: true,
                dnssec_ok: false,
                cd: false,
            },
        )
        .encode();
        let mut f = (q.len() as u16).to_be_bytes().to_vec();
        f.extend_from_slice(&q);
        f
    }

    async fn read_response(stream: &mut TcpStream) -> Message {
        let len = stream.read_u16().await.unwrap() as usize;
        let mut buf = vec![0u8; len];
        stream.read_exact(&mut buf).await.unwrap();
        Message::decode(&buf).unwrap()
    }

    #[tokio::test]
    async fn slow_query_does_not_block_later_cached_answer() {
        let (addr, _blackhole) = start(ConnectionLimits {
            total: 16,
            per_source: 4,
        })
        .await;
        let mut stream = TcpStream::connect(addr).await.unwrap();
        // Pipelined: a miss (slow) first, then a cache hit.
        let mut both = frame(1, "slow.test");
        both.extend(frame(2, "fast.test"));
        stream.write_all(&both).await.unwrap();

        let m = tokio::time::timeout(Duration::from_secs(2), read_response(&mut stream))
            .await
            .expect("cached answer not held up by the slow query");
        assert_eq!(m.header.id, 2, "answered out of order");
        assert_eq!(m.answers.len(), 1);

        // More cache hits on the same connection keep flowing.
        for id in 3..6 {
            stream.write_all(&frame(id, "fast.test")).await.unwrap();
            let m = tokio::time::timeout(Duration::from_secs(2), read_response(&mut stream))
                .await
                .unwrap();
            assert_eq!(m.header.id, id);
        }
    }

    /// A client that sends a response is misbehaving: the connection is
    /// closed without a reply.
    #[tokio::test]
    async fn response_message_closes_the_connection() {
        let (addr, _blackhole) = start(ConnectionLimits {
            total: 16,
            per_source: 4,
        })
        .await;
        let mut stream = TcpStream::connect(addr).await.unwrap();
        let mut msg = frame(1, "fast.test");
        msg[4] |= 0x80; // QR, after the length prefix and ID
        stream.write_all(&msg).await.unwrap();
        let mut rest = Vec::new();
        tokio::time::timeout(Duration::from_secs(2), stream.read_to_end(&mut rest))
            .await
            .expect("closed promptly")
            .unwrap();
        assert!(rest.is_empty());
    }

    /// Queries sent before the offending message still get their answers.
    #[tokio::test]
    async fn response_message_lets_earlier_queries_finish() {
        let (addr, upstream) = start(ConnectionLimits {
            total: 16,
            per_source: 4,
        })
        .await;
        upstream.set_nonblocking(true).unwrap();
        let upstream = tokio::net::UdpSocket::from_std(upstream).unwrap();
        let mut stream = TcpStream::connect(addr).await.unwrap();
        let mut msgs = frame(1, "slow.test");
        let mut response = frame(2, "fast.test");
        response[4] |= 0x80; // QR
        msgs.extend(response);
        msgs.extend(frame(3, "fast.test")); // after it: not read
        stream.write_all(&msgs).await.unwrap();

        // Answer the slow query upstream only once the server has had the
        // offending message for a while.
        let mut buf = [0u8; 4096];
        let (n, from) = tokio::time::timeout(Duration::from_secs(2), upstream.recv_from(&mut buf))
            .await
            .expect("slow query forwarded")
            .unwrap();
        tokio::time::sleep(Duration::from_millis(50)).await;
        let mut answer = Message::decode(&buf[..n]).unwrap();
        answer.header.qr = true;
        answer.header.ra = true;
        answer.answers.push(ResourceRecord {
            name: name("slow.test"),
            rtype: RecordType::A,
            rclass: RecordClass::IN,
            ttl: 300,
            rdata: RData::A("192.0.2.8".parse().unwrap()),
        });
        upstream.send_to(&answer.encode(), from).await.unwrap();

        let mut rest = Vec::new();
        tokio::time::timeout(Duration::from_secs(2), stream.read_to_end(&mut rest))
            .await
            .expect("closed once drained")
            .unwrap();
        assert!(rest.len() > 2, "the earlier query was answered");
        let len = usize::from(u16::from_be_bytes([rest[0], rest[1]]));
        assert_eq!(rest.len(), 2 + len, "and nothing else was");
        let m = Message::decode(&rest[2..]).unwrap();
        assert_eq!((m.header.id, m.answers.len()), (1, 1));
    }

    /// #119 over a stream: NOTIMP, and the connection stays usable.
    #[tokio::test]
    async fn non_query_opcode_gets_notimp_and_keeps_the_connection() {
        let (addr, _blackhole) = start(ConnectionLimits {
            total: 16,
            per_source: 4,
        })
        .await;
        let mut stream = TcpStream::connect(addr).await.unwrap();
        for (id, opcode) in [(1, 4u8), (2, 5), (3, 15)] {
            let mut msg = frame(id, "fast.test");
            msg[4] |= opcode << 3;
            stream.write_all(&msg).await.unwrap();
            let m = tokio::time::timeout(Duration::from_secs(2), read_response(&mut stream))
                .await
                .unwrap();
            assert_eq!(m.header.id, id);
            assert_eq!(m.header.rcode, Rcode::NotImp);
            assert_eq!(u8::from(m.header.opcode), opcode);
            assert!(m.answers.is_empty());
        }
        stream.write_all(&frame(4, "fast.test")).await.unwrap();
        let m = tokio::time::timeout(Duration::from_secs(2), read_response(&mut stream))
            .await
            .unwrap();
        assert_eq!((m.header.id, m.answers.len()), (4, 1));
    }

    #[tokio::test]
    async fn per_source_connection_cap() {
        let (addr, _blackhole) = start(ConnectionLimits {
            total: 16,
            per_source: 1,
        })
        .await;
        let mut first = TcpStream::connect(addr).await.unwrap();
        first.write_all(&frame(1, "fast.test")).await.unwrap();
        assert_eq!(read_response(&mut first).await.header.id, 1);

        // A second connection from the same source is closed at once.
        let mut second = TcpStream::connect(addr).await.unwrap();
        let mut b = [0u8; 1];
        let n = tokio::time::timeout(Duration::from_secs(2), second.read(&mut b))
            .await
            .expect("over-cap connection closed promptly")
            .unwrap_or(0);
        assert_eq!(n, 0);

        // Once the first closes, the source may connect again.
        drop(first);
        let mut third = None;
        for _ in 0..50 {
            let mut s = TcpStream::connect(addr).await.unwrap();
            s.write_all(&frame(7, "fast.test")).await.unwrap();
            let r = tokio::time::timeout(Duration::from_millis(200), async {
                let len = s.read_u16().await.ok()?;
                let mut buf = vec![0u8; len as usize];
                s.read_exact(&mut buf).await.ok()?;
                Some(buf)
            })
            .await;
            if let Ok(Some(buf)) = r {
                third = Some(Message::decode(&buf).unwrap());
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert_eq!(third.expect("slot released").header.id, 7);
    }

    /// GHSA-7x96-93m8-j7wp: the stream path (shared by TCP and DoT)
    /// applies the recursion ACL — even a cached answer is REFUSED to a
    /// source the ACL doesn't list, and the default ACL serves loopback.
    #[tokio::test]
    async fn stream_path_applies_recursion_acl() {
        let limits = || ConnectionLimits {
            total: 16,
            per_source: 4,
        };
        // Loopback client, ACL without loopback: refused.
        let acl = crate::server::recursion_acl(&["10.0.0.0/8".to_string()]).unwrap();
        let (addr, _bh) = start_with_acl(limits(), acl).await;
        let mut stream = TcpStream::connect(addr).await.unwrap();
        stream.write_all(&frame(7, "fast.test")).await.unwrap();
        let m = read_response(&mut stream).await;
        assert_eq!(m.header.rcode, Rcode::Refused);
        assert!(m.answers.is_empty());

        // Default (unset) ACL: loopback is allowed.
        let acl = crate::server::recursion_acl(&[]).unwrap();
        let (addr, _bh) = start_with_acl(limits(), acl).await;
        let mut stream = TcpStream::connect(addr).await.unwrap();
        stream.write_all(&frame(8, "fast.test")).await.unwrap();
        let m = read_response(&mut stream).await;
        assert_eq!(m.header.rcode, Rcode::NoError);
        assert_eq!(m.answers.len(), 1);
    }
}
