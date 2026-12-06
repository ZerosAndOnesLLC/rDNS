//! Upstream DNS transport shared by the iterator and the forwarders.
//!
//! One exchange is UDP first, then TCP when the answer does not fit:
//! the server set TC=1 (RFC 1035 §4.2.1, RFC 7766 §5), or the datagram was
//! larger than the UDP payload size we advertised. DNSSEC answers (DNSKEY
//! RRsets, NSEC3 proofs) routinely exceed 1232 bytes, so validation cannot
//! work without this.

use crate::protocol::edns;
use crate::protocol::header::Header;
use crate::protocol::message::Message;
use crate::protocol::name::DnsName;
use crate::protocol::opcode::Opcode;
use crate::protocol::rcode::Rcode;
use crate::protocol::record::{Question, RecordClass, RecordType};
use std::net::SocketAddr;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};

/// Header flags and EDNS bits set on an upstream query.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct QueryFlags {
    /// Recursion desired: set towards forwarders, clear when iterating.
    pub rd: bool,
    /// EDNS DO bit (RFC 3225): ask for RRSIG/NSEC/NSEC3/DS/DNSKEY data.
    pub dnssec_ok: bool,
    /// Checking disabled (RFC 4035 §3.2.2): a validating forwarder must hand
    /// us data even when it considers it Bogus, so we validate it ourselves
    /// (RFC 6840 §5.9).
    pub cd: bool,
}

impl QueryFlags {
    /// Flags for iterative queries to authoritative servers.
    pub fn iterative(validating: bool) -> Self {
        Self {
            rd: false,
            dnssec_ok: validating,
            cd: false,
        }
    }

    /// Flags for queries to upstream recursive forwarders.
    pub fn forwarded(validating: bool) -> Self {
        Self {
            rd: true,
            dnssec_ok: validating,
            cd: validating,
        }
    }
}

/// Byte offset of the flags byte holding QR/Opcode/AA/TC/RD.
const FLAGS_HI: usize = 2;
/// TC bit within that byte.
const TC_MASK: u8 = 0x02;

/// Whether the raw wire header has TC set. Checked before decoding so a
/// truncated datagram whose sections don't parse still triggers TCP.
pub fn wire_truncated(buf: &[u8]) -> bool {
    buf.len() > FLAGS_HI && buf[FLAGS_HI] & TC_MASK != 0
}

/// Size of the UDP receive buffer: our advertised payload size plus one
/// byte, so a datagram larger than we advertised is detectable (it fills
/// the buffer) instead of being silently cut by the kernel.
pub fn udp_recv_buf_len() -> usize {
    usize::from(edns::runtime().udp_payload_size) + 1
}

/// Whether a received datagram of `len` bytes overran the payload size we
/// advertised (see [`udp_recv_buf_len`]).
pub fn udp_oversized(len: usize) -> bool {
    len > usize::from(edns::runtime().udp_payload_size)
}

/// Build the OPT we attach to outbound queries. Payload size comes from
/// the shared runtime so operators can retune without caring whether the
/// number affects the listener, the resolver, or both. `dnssec_ok` is set
/// only when this resolver validates: asking for DNSSEC data we don't
/// verify just inflates answers (and invites mis-trusted data). No options
/// yet; ECS / cookies land in later sub-phases of #75.
pub(crate) fn outbound_query_edns(dnssec_ok: bool) -> edns::EdnsOpt {
    edns::EdnsOpt {
        udp_payload_size: edns::runtime().udp_payload_size,
        extended_rcode: 0,
        version: 0,
        dnssec_ok,
        z: 0,
        options: Vec::new(),
    }
}

/// Build an outbound query.
pub fn build_query(id: u16, name: &DnsName, rtype: RecordType, flags: QueryFlags) -> Message {
    Message {
        header: Header {
            id,
            qr: false,
            opcode: Opcode::Query,
            aa: false,
            tc: false,
            rd: flags.rd,
            ra: false,
            ad: false,
            cd: flags.cd,
            rcode: Rcode::NoError,
            qd_count: 1,
            an_count: 0,
            ns_count: 0,
            ar_count: 0,
        },
        questions: vec![Question {
            name: name.clone(),
            qtype: rtype,
            qclass: RecordClass::IN,
        }],
        answers: vec![],
        authority: vec![],
        additional: vec![],
        edns: Some(outbound_query_edns(flags.dnssec_ok)),
    }
}

/// Reject a response whose ID or question does not match what we sent.
/// Matching the question (not just the ID) blocks off-path spoofing that
/// guesses the 16-bit ID, and a server that answers some other question.
pub fn check_response(
    resp: &Message,
    id: u16,
    name: &DnsName,
    rtype: RecordType,
) -> anyhow::Result<()> {
    if !resp.header.qr {
        anyhow::bail!("upstream message is not a response");
    }
    if resp.header.id != id {
        anyhow::bail!(
            "response ID mismatch: expected {id}, got {}",
            resp.header.id
        );
    }
    let matches = resp.questions.len() == 1
        && resp.questions[0].name == *name
        && resp.questions[0].qtype == rtype
        && resp.questions[0].qclass == RecordClass::IN;
    if !matches {
        anyhow::bail!("response question does not match the query");
    }
    Ok(())
}

/// Query `server`: UDP first, TCP when the UDP answer is truncated or
/// larger than our advertised buffer.
pub async fn exchange(
    server: SocketAddr,
    name: &DnsName,
    rtype: RecordType,
    flags: QueryFlags,
    timeout: Duration,
) -> anyhow::Result<Message> {
    match exchange_udp(server, name, rtype, flags, timeout).await? {
        UdpReply::Complete(resp) => Ok(resp),
        UdpReply::Truncated => {
            tracing::debug!(%server, name = %name, rtype = %rtype, "UDP answer truncated; retrying over TCP");
            exchange_tcp(server, name, rtype, flags, timeout).await
        }
    }
}

/// Outcome of a UDP exchange.
pub enum UdpReply {
    Complete(Message),
    /// TC=1 or oversized datagram: the caller must retry over TCP.
    Truncated,
}

/// One UDP query/response exchange.
pub async fn exchange_udp(
    server: SocketAddr,
    name: &DnsName,
    rtype: RecordType,
    flags: QueryFlags,
    timeout: Duration,
) -> anyhow::Result<UdpReply> {
    let socket = UdpSocket::bind(if server.is_ipv4() {
        "0.0.0.0:0"
    } else {
        "[::]:0"
    })
    .await?;

    let id = super::iterator::rand_id();
    let wire = build_query(id, name, rtype, flags).encode();
    socket.send_to(&wire, server).await?;

    let mut buf = vec![0u8; udp_recv_buf_len()];
    tokio::time::timeout(timeout, async {
        loop {
            let (len, src) = socket.recv_from(&mut buf).await?;
            // Only the server we queried, and only our ID; anything else is
            // stray or spoofed — keep waiting for the real answer.
            if src != server || len < 2 || u16::from_be_bytes([buf[0], buf[1]]) != id {
                continue;
            }
            if wire_truncated(&buf[..len]) || udp_oversized(len) {
                return Ok(UdpReply::Truncated);
            }
            let resp = Message::decode(&buf[..len])?;
            check_response(&resp, id, name, rtype)?;
            return Ok(UdpReply::Complete(resp));
        }
    })
    .await
    .map_err(|_| anyhow::anyhow!("UDP query to {server} timed out"))?
}

/// One TCP query/response exchange (RFC 1035 §4.2.2 two-byte framing).
pub async fn exchange_tcp(
    server: SocketAddr,
    name: &DnsName,
    rtype: RecordType,
    flags: QueryFlags,
    timeout: Duration,
) -> anyhow::Result<Message> {
    tokio::time::timeout(timeout, async {
        let mut stream = TcpStream::connect(server).await?;
        let id = super::iterator::rand_id();
        let wire = build_query(id, name, rtype, flags).encode();
        let len = u16::try_from(wire.len())?;
        let mut framed = Vec::with_capacity(wire.len() + 2);
        framed.extend_from_slice(&len.to_be_bytes());
        framed.extend_from_slice(&wire);
        stream.write_all(&framed).await?;

        let resp_len = usize::from(stream.read_u16().await?);
        let mut buf = vec![0u8; resp_len];
        stream.read_exact(&mut buf).await?;
        let resp = Message::decode(&buf)?;
        check_response(&resp, id, name, rtype)?;
        if resp.header.tc {
            // TC over TCP means the server could not fit the answer in
            // 64 KiB; there is no further fallback.
            anyhow::bail!("TCP answer from {server} is truncated");
        }
        Ok(resp)
    })
    .await
    .map_err(|_| anyhow::anyhow!("TCP query to {server} timed out"))?
}

#[cfg(test)]
pub(crate) mod test_server {
    //! Mock upstream server on 127.0.0.1: UDP and TCP on the same port,
    //! answering from a handler closure. Phase 3's signed lab builds on it.

    use super::*;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tokio::net::TcpListener;

    /// Which transport carried a query (handlers can answer differently).
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum Via {
        Udp,
        Tcp,
    }

    pub type Handler = Arc<dyn Fn(&Message, Via) -> Option<Message> + Send + Sync>;

    pub struct MockServer {
        pub addr: SocketAddr,
        pub udp_queries: Arc<AtomicUsize>,
        pub tcp_queries: Arc<AtomicUsize>,
    }

    impl MockServer {
        pub fn udp_count(&self) -> usize {
            self.udp_queries.load(Ordering::SeqCst)
        }
        pub fn tcp_count(&self) -> usize {
            self.tcp_queries.load(Ordering::SeqCst)
        }
    }

    /// Start a mock server; the handler returns `None` to drop a query.
    pub async fn start(handler: Handler) -> MockServer {
        start_delayed(handler, Duration::ZERO).await
    }

    /// Like [`start`], but every UDP answer is sent `delay` after the query
    /// arrives (lets tests overlap concurrent lookups).
    pub async fn start_delayed(handler: Handler, delay: Duration) -> MockServer {
        // UDP and TCP must share a port; retry if the TCP side is taken.
        let (udp, tcp) = loop {
            let udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let addr = udp.local_addr().unwrap();
            if let Ok(tcp) = TcpListener::bind(addr).await {
                break (udp, tcp);
            }
        };
        let addr = udp.local_addr().unwrap();
        let udp_queries = Arc::new(AtomicUsize::new(0));
        let tcp_queries = Arc::new(AtomicUsize::new(0));

        let h = handler.clone();
        let count = udp_queries.clone();
        let udp = Arc::new(udp);
        tokio::spawn(async move {
            let mut buf = vec![0u8; 65535];
            loop {
                let Ok((len, src)) = udp.recv_from(&mut buf).await else {
                    return;
                };
                count.fetch_add(1, Ordering::SeqCst);
                let Ok(q) = Message::decode(&buf[..len]) else {
                    continue;
                };
                if let Some(resp) = h(&q, Via::Udp) {
                    let wire = resp.encode();
                    if delay.is_zero() {
                        let _ = udp.send_to(&wire, src).await;
                    } else {
                        let udp = udp.clone();
                        tokio::spawn(async move {
                            tokio::time::sleep(delay).await;
                            let _ = udp.send_to(&wire, src).await;
                        });
                    }
                }
            }
        });

        let count = tcp_queries.clone();
        tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = tcp.accept().await else {
                    return;
                };
                let h = handler.clone();
                let count = count.clone();
                tokio::spawn(async move {
                    let Ok(len) = stream.read_u16().await else {
                        return;
                    };
                    let mut buf = vec![0u8; usize::from(len)];
                    if stream.read_exact(&mut buf).await.is_err() {
                        return;
                    }
                    count.fetch_add(1, Ordering::SeqCst);
                    let Ok(q) = Message::decode(&buf) else {
                        return;
                    };
                    if let Some(resp) = h(&q, Via::Tcp) {
                        let wire = resp.encode();
                        let mut framed = (wire.len() as u16).to_be_bytes().to_vec();
                        framed.extend_from_slice(&wire);
                        let _ = stream.write_all(&framed).await;
                    }
                });
            }
        });

        MockServer {
            addr,
            udp_queries,
            tcp_queries,
        }
    }

    /// An empty response to `q` (same ID and question, QR=1, echoes DO).
    pub fn reply_to(q: &Message) -> Message {
        let mut header = q.header.clone();
        header.qr = true;
        header.ra = q.header.rd;
        Message {
            header,
            questions: q.questions.clone(),
            answers: vec![],
            authority: vec![],
            additional: vec![],
            edns: q.edns.as_ref().map(|o| edns::EdnsOpt {
                udp_payload_size: 1232,
                extended_rcode: 0,
                version: 0,
                dnssec_ok: o.dnssec_ok,
                z: 0,
                options: vec![],
            }),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::test_server::{self, Via};
    use super::*;
    use crate::protocol::rdata::RData;
    use crate::protocol::record::ResourceRecord;
    use std::net::Ipv4Addr;
    use std::sync::Arc;

    fn a_record(name: &DnsName, i: u8) -> ResourceRecord {
        ResourceRecord {
            name: name.clone(),
            rtype: RecordType::A,
            rclass: RecordClass::IN,
            ttl: 300,
            rdata: RData::A(Ipv4Addr::new(192, 0, 2, i)),
        }
    }

    #[test]
    fn query_flags_per_mode() {
        assert_eq!(
            QueryFlags::iterative(true),
            QueryFlags {
                rd: false,
                dnssec_ok: true,
                cd: false
            }
        );
        assert_eq!(QueryFlags::iterative(false), QueryFlags::default());
        let fwd = QueryFlags::forwarded(true);
        assert!(fwd.rd && fwd.dnssec_ok && fwd.cd);
        let fwd = QueryFlags::forwarded(false);
        assert!(fwd.rd && !fwd.dnssec_ok && !fwd.cd);
    }

    #[test]
    fn build_query_carries_flags() {
        let name = DnsName::from_str("example.com").unwrap();
        let q = build_query(7, &name, RecordType::DNSKEY, QueryFlags::forwarded(true));
        let decoded = Message::decode(&q.encode()).unwrap();
        assert!(decoded.header.rd);
        assert!(decoded.header.cd);
        assert!(decoded.edns.unwrap().dnssec_ok);

        let q = build_query(7, &name, RecordType::A, QueryFlags::iterative(false));
        let decoded = Message::decode(&q.encode()).unwrap();
        assert!(!decoded.header.rd);
        assert!(!decoded.header.cd);
        assert!(!decoded.edns.unwrap().dnssec_ok);
    }

    #[test]
    fn wire_truncated_reads_tc_bit() {
        assert!(!wire_truncated(&[0, 1]));
        assert!(wire_truncated(&[0, 1, 0x82, 0]));
        assert!(!wire_truncated(&[0, 1, 0x80, 0]));
    }

    #[test]
    fn check_response_rejects_mismatches() {
        let name = DnsName::from_str("example.com").unwrap();
        let q = build_query(9, &name, RecordType::A, QueryFlags::default());
        let mut resp = test_server::reply_to(&q);
        assert!(check_response(&resp, 9, &name, RecordType::A).is_ok());
        // DnsName equality is case-insensitive (0x20 randomisation safe).
        let upper = DnsName::from_str("EXAMPLE.com").unwrap();
        assert!(check_response(&resp, 9, &upper, RecordType::A).is_ok());
        assert!(check_response(&resp, 10, &name, RecordType::A).is_err());
        assert!(check_response(&resp, 9, &name, RecordType::AAAA).is_err());
        let other = DnsName::from_str("example.net").unwrap();
        assert!(check_response(&resp, 9, &other, RecordType::A).is_err());
        resp.questions.clear();
        assert!(check_response(&resp, 9, &name, RecordType::A).is_err());
        let mut not_resp = test_server::reply_to(&q);
        not_resp.header.qr = false;
        assert!(check_response(&not_resp, 9, &name, RecordType::A).is_err());
    }

    #[tokio::test]
    async fn truncated_udp_falls_back_to_tcp() {
        let name = DnsName::from_str("big.test").unwrap();
        let n = name.clone();
        let server = test_server::start(Arc::new(move |q, via| {
            let mut resp = test_server::reply_to(q);
            match via {
                Via::Udp => resp.header.tc = true,
                Via::Tcp => resp.answers = (1..=3).map(|i| a_record(&n, i)).collect(),
            }
            Some(resp)
        }))
        .await;

        let resp = exchange(
            server.addr,
            &name,
            RecordType::A,
            QueryFlags::default(),
            Duration::from_secs(2),
        )
        .await
        .unwrap();
        assert_eq!(resp.answers.len(), 3);
        assert!(!resp.header.tc);
        assert_eq!(server.udp_count(), 1);
        assert_eq!(server.tcp_count(), 1);
    }

    #[tokio::test]
    async fn oversized_udp_answer_falls_back_to_tcp() {
        // A server that ignores our advertised payload size and sends a
        // datagram bigger than it: must not be silently cut and parsed.
        let name = DnsName::from_str("huge.test").unwrap();
        let n = name.clone();
        let records = usize::from(edns::runtime().udp_payload_size) / 16 + 8;
        let server = test_server::start(Arc::new(move |q, _| {
            let mut resp = test_server::reply_to(q);
            resp.answers = (0..records).map(|i| a_record(&n, i as u8)).collect();
            Some(resp)
        }))
        .await;

        let resp = exchange(
            server.addr,
            &name,
            RecordType::A,
            QueryFlags::default(),
            Duration::from_secs(2),
        )
        .await
        .unwrap();
        assert_eq!(resp.answers.len(), records);
        assert_eq!(server.tcp_count(), 1);
    }

    #[tokio::test]
    async fn small_udp_answer_does_not_use_tcp() {
        let name = DnsName::from_str("small.test").unwrap();
        let n = name.clone();
        let server = test_server::start(Arc::new(move |q, _| {
            let mut resp = test_server::reply_to(q);
            resp.answers = vec![a_record(&n, 1)];
            Some(resp)
        }))
        .await;
        let resp = exchange(
            server.addr,
            &name,
            RecordType::A,
            QueryFlags::default(),
            Duration::from_secs(2),
        )
        .await
        .unwrap();
        assert_eq!(resp.answers.len(), 1);
        assert_eq!(server.tcp_count(), 0);
    }

    #[tokio::test]
    async fn spoofed_question_is_rejected() {
        let name = DnsName::from_str("victim.test").unwrap();
        let server = test_server::start(Arc::new(|q, _| {
            let mut resp = test_server::reply_to(q);
            resp.questions[0].name = DnsName::from_str("attacker.test").unwrap();
            Some(resp)
        }))
        .await;
        let res = exchange(
            server.addr,
            &name,
            RecordType::A,
            QueryFlags::default(),
            Duration::from_secs(2),
        )
        .await;
        assert!(res.is_err());
    }

    #[tokio::test]
    async fn upstream_query_carries_do_and_cd() {
        let name = DnsName::from_str("signed.test").unwrap();
        let seen = Arc::new(parking_lot::Mutex::new(None));
        let s = seen.clone();
        let server = test_server::start(Arc::new(move |q, _| {
            *s.lock() = Some((
                q.header.rd,
                q.header.cd,
                q.edns.as_ref().is_some_and(|o| o.dnssec_ok),
            ));
            Some(test_server::reply_to(q))
        }))
        .await;
        exchange(
            server.addr,
            &name,
            RecordType::A,
            QueryFlags::forwarded(true),
            Duration::from_secs(2),
        )
        .await
        .unwrap();
        assert_eq!(*seen.lock(), Some((true, true, true)));
    }
}

#[cfg(test)]
mod outbound_edns_tests {
    use super::*;

    #[test]
    fn outbound_edns_matches_runtime() {
        let opt = outbound_query_edns(false);
        assert_eq!(opt.udp_payload_size, edns::runtime().udp_payload_size);
        assert_eq!(opt.version, 0);
        assert!(opt.options.is_empty());
    }

    #[test]
    fn outbound_do_follows_validation() {
        assert!(
            !outbound_query_edns(false).dnssec_ok,
            "DO must stay false when the resolver does not validate"
        );
        assert!(outbound_query_edns(true).dnssec_ok);
    }

    #[test]
    fn release_config_never_sends_do() {
        // Validation is gated off in release builds (Phase 0 guard), so a
        // resolver built from any accepted config must not ask for DNSSEC
        // data upstream.
        let validating = crate::config::ResolverConfig::default().dnssec;
        assert!(!QueryFlags::iterative(validating).dnssec_ok);
        assert!(!QueryFlags::forwarded(validating).dnssec_ok);
    }
}
