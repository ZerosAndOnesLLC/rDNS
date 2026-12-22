//! Shared machinery for the stream listeners (TCP and DNS-over-TLS):
//! the engine handles, the per-source connection cap, and the pipelined
//! connection handler (RFC 7766 §6.2.1.1: queries on one connection are
//! processed concurrently and answered as they complete, possibly out of
//! order).

use crate::auth::AuthEngine;
use crate::cache::CacheStore;
use crate::resolver::Resolver;
use crate::rpz::RpzEngine;
use crate::security::acl::RecursionAcl;
use crate::security::rate_limit::{RateLimiter, canonicalize_ip};
use parking_lot::Mutex;
use std::collections::HashMap;
use std::future::Future;
use std::net::{IpAddr, Ipv6Addr, SocketAddr};
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll, Waker};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::sync::{Semaphore, mpsc};
use tokio::task::JoinSet;

/// Shared handles for the stream (TCP and DNS-over-TLS) listeners. Wrapped
/// in an `Arc` once per listener so each accepted connection clones a single
/// pointer instead of every engine handle.
pub struct StreamContext {
    pub cache: CacheStore,
    pub resolver: Option<Resolver>,
    pub auth: Option<AuthEngine>,
    pub rpz: RpzEngine,
    pub rate_limiter: RateLimiter,
    pub acl: RecursionAcl,
}

/// Maximum concurrent connections from one source (an IPv4 address or an
/// IPv6 /64), per listener.
pub(crate) const MAX_CONNECTIONS_PER_SOURCE: u32 = 64;

/// Queries resolved concurrently on one connection. Further queries wait
/// (the connection stops reading) until one completes.
pub(crate) const MAX_INFLIGHT_PER_CONNECTION: usize = 32;

/// Largest DNS message accepted over a stream.
const MAX_STREAM_QUERY: usize = 16384;

/// Responses coalesced into one write (and, for DoT, one TLS record).
const MAX_WRITE_BATCH: usize = 16 * 1024;

/// Per-transport settings for [`serve_connection`].
pub(crate) struct StreamConfig {
    /// Name used in the query log ("tcp", "tls").
    pub transport: &'static str,
    /// How long to wait for the next query's length prefix.
    pub idle_timeout: Duration,
    /// How long to wait for a query's body after its length prefix.
    pub read_timeout: Duration,
    /// How long one write of responses may take.
    pub write_timeout: Duration,
    /// Ceiling on one query's resolution.
    pub query_timeout: Duration,
}

/// Counts open connections per source to enforce
/// [`MAX_CONNECTIONS_PER_SOURCE`]. Touched once per accept and close, not
/// per query, so a single lock is fine.
pub(crate) struct ConnectionTracker {
    counts: Mutex<HashMap<IpAddr, u32>>,
    per_source: u32,
}

impl ConnectionTracker {
    pub fn new(per_source: u32) -> Arc<Self> {
        Arc::new(Self {
            counts: Mutex::new(HashMap::new()),
            per_source,
        })
    }

    /// Reserve a connection slot for `ip`; `None` when the source is at
    /// its cap. The slot is released when the guard drops.
    pub fn try_acquire(self: &Arc<Self>, ip: IpAddr) -> Option<ConnectionGuard> {
        let key = source_key(ip);
        let mut counts = self.counts.lock();
        let n = counts.entry(key).or_insert(0);
        if *n >= self.per_source {
            return None;
        }
        *n += 1;
        Some(ConnectionGuard {
            tracker: self.clone(),
            key,
        })
    }
}

/// An IPv4 address, or an IPv6 address's /64 (one host can hold a whole
/// /64).
fn source_key(ip: IpAddr) -> IpAddr {
    match canonicalize_ip(ip) {
        IpAddr::V6(v6) => IpAddr::V6(Ipv6Addr::from(u128::from(v6) & !((1u128 << 64) - 1))),
        v4 => v4,
    }
}

pub(crate) struct ConnectionGuard {
    tracker: Arc<ConnectionTracker>,
    key: IpAddr,
}

impl Drop for ConnectionGuard {
    fn drop(&mut self) {
        let mut counts = self.tracker.counts.lock();
        if let Some(n) = counts.get_mut(&self.key) {
            *n -= 1;
            if *n == 0 {
                counts.remove(&self.key);
            }
        }
    }
}

/// What the reader (and the resolution tasks) hand to the writer.
enum Reply {
    /// A response to frame and send; the query is kept for the query log.
    Answer { query: Vec<u8>, response: Vec<u8> },
    /// RPZ Drop: close the connection without answering.
    Close,
}

impl Reply {
    fn new(query: Vec<u8>, response: Vec<u8>) -> Self {
        if response.is_empty() {
            Reply::Close
        } else {
            Reply::Answer { query, response }
        }
    }
}

/// Serve DNS queries on one stream connection until the client closes it,
/// goes idle, misbehaves or is rate-limited.
///
/// The reader answers queries that complete synchronously (cache hits,
/// authoritative answers, RPZ, refusals) inline; a query that has to wait
/// on the resolver runs as its own task (at most
/// [`MAX_INFLIGHT_PER_CONNECTION`] at once), so a slow miss never holds up
/// later answers. All responses go through one writer, which frames each
/// as length + message and writes everything that is ready in a single
/// write.
pub(crate) async fn serve_connection<R, W>(
    rd: R,
    wr: W,
    ctx: Arc<StreamContext>,
    src: SocketAddr,
    cfg: &StreamConfig,
) -> anyhow::Result<()>
where
    R: AsyncRead + Unpin + Send,
    W: AsyncWrite + Unpin + Send,
{
    // The recursion ACL is applied here, once per connection, for every
    // stream transport (TCP and DoT) alike.
    let recursion_allowed = ctx.acl.is_allowed(src.ip());
    let (tx, rx) = mpsc::channel::<Reply>(MAX_INFLIGHT_PER_CONNECTION + 1);
    // Resolution tasks live as long as the connection: dropping the set
    // (the connection ended early) aborts them.
    let mut tasks = JoinSet::new();
    let reader = read_loop(rd, tx, &ctx, recursion_allowed, src, cfg, &mut tasks);
    let writer = write_loop(wr, rx, src, cfg);
    tokio::pin!(reader, writer);

    tokio::select! {
        r = &mut reader => {
            // No more queries; let the writer drain what is in flight
            // (each task is bounded by the query timeout).
            let w = writer.await;
            r.and(w)
        }
        // The writer ends first only on a write error or an RPZ Drop.
        w = &mut writer => w,
    }
}

async fn read_loop<R>(
    rd: R,
    tx: mpsc::Sender<Reply>,
    ctx: &Arc<StreamContext>,
    recursion_allowed: bool,
    src: SocketAddr,
    cfg: &StreamConfig,
    tasks: &mut JoinSet<()>,
) -> anyhow::Result<()>
where
    R: AsyncRead + Unpin + Send,
{
    let mut rd = BufReader::with_capacity(4096, rd);
    let inflight = Arc::new(Semaphore::new(MAX_INFLIGHT_PER_CONNECTION));

    loop {
        // Reap finished resolution tasks.
        while tasks.try_join_next().is_some() {}

        // Per-query rate limit check
        if !ctx.rate_limiter.check(src.ip()) {
            // Rate limited — stop reading (answers in flight still go out)
            return Ok(());
        }

        // Idle timeout: wait for next query length prefix
        let len = match tokio::time::timeout(cfg.idle_timeout, rd.read_u16()).await {
            Ok(Ok(len)) => len as usize,
            Ok(Err(e)) if e.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(()),
            Ok(Err(e)) => return Err(e.into()),
            Err(_) => return Ok(()), // idle timeout — close cleanly
        };

        if len == 0 || len > MAX_STREAM_QUERY {
            return Ok(());
        }

        // Read timeout: don't let a slow client hold the connection
        let mut buf = vec![0u8; len];
        match tokio::time::timeout(cfg.read_timeout, rd.read_exact(&mut buf)).await {
            Ok(Ok(_)) => {}
            Ok(Err(e)) => return Err(e.into()),
            Err(_) => anyhow::bail!("{} read timeout", cfg.transport),
        }

        // A response, not a query: read nothing more from this client, but
        // let the answers it is still owed go out before closing.
        if super::is_response(&buf) {
            return Ok(());
        }

        // Run the query until it first has to wait. Cache hits, auth, RPZ
        // and refusals complete right here; only a real resolution needs a
        // task.
        let task_ctx = ctx.clone();
        let mut query = Box::pin(async move {
            let response = super::handle_query(
                &buf,
                &task_ctx.cache,
                &task_ctx.resolver,
                &task_ctx.auth,
                &task_ctx.rpz,
                recursion_allowed,
            )
            .await;
            (buf, response)
        });
        if let Poll::Ready((buf, response)) = poll_once(query.as_mut()) {
            let close = response.is_empty();
            if tx.send(Reply::new(buf, response)).await.is_err() || close {
                return Ok(());
            }
            continue;
        }

        // Resolution pending: hand it to a task (bounded per connection;
        // waiting here also stops reading — backpressure).
        let Ok(permit) = inflight.clone().acquire_owned().await else {
            return Ok(());
        };
        let tx = tx.clone();
        let query_timeout = cfg.query_timeout;
        tasks.spawn(async move {
            let _permit = permit;
            match tokio::time::timeout(query_timeout, query).await {
                Ok((buf, response)) => {
                    let _ = tx.send(Reply::new(buf, response)).await;
                }
                Err(_) => tracing::debug!(%src, "stream query resolution timed out"),
            }
        });
    }
}

/// Poll a future once. The future is then either complete or moved into
/// a task, whose own waker replaces this no-op one on its next poll (a
/// future must only wake the waker of its most recent poll).
fn poll_once<F: Future>(fut: Pin<&mut F>) -> Poll<F::Output> {
    fut.poll(&mut Context::from_waker(Waker::noop()))
}

async fn write_loop<W>(
    mut wr: W,
    mut rx: mpsc::Receiver<Reply>,
    src: SocketAddr,
    cfg: &StreamConfig,
) -> anyhow::Result<()>
where
    W: AsyncWrite + Unpin + Send,
{
    let mut out: Vec<u8> = Vec::with_capacity(4096);
    let mut written: Vec<(Vec<u8>, Vec<u8>)> = Vec::new();

    while let Some(first) = rx.recv().await {
        out.clear();
        written.clear();
        let mut close = false;
        let mut next = Some(first);
        // Coalesce every response that is ready into one write.
        while let Some(reply) = next.take() {
            match reply {
                Reply::Close => {
                    close = true;
                    break;
                }
                Reply::Answer { query, response } => match u16::try_from(response.len()) {
                    Ok(len) => {
                        out.extend_from_slice(&len.to_be_bytes());
                        out.extend_from_slice(&response);
                        written.push((query, response));
                    }
                    Err(_) => {
                        tracing::debug!(%src, len = response.len(), "response too large for a stream frame; dropped");
                    }
                },
            }
            if out.len() < MAX_WRITE_BATCH {
                next = rx.try_recv().ok();
            }
        }

        if !out.is_empty() {
            match tokio::time::timeout(cfg.write_timeout, async {
                wr.write_all(&out).await?;
                wr.flush().await
            })
            .await
            {
                Ok(Ok(())) => {}
                Ok(Err(e)) => return Err(e.into()),
                Err(_) => anyhow::bail!("{} write timeout", cfg.transport),
            }
            for (query, response) in &written {
                super::log_query(src, query, response, cfg.transport);
            }
        }

        if close {
            return Ok(());
        }
    }
    let _ = wr.shutdown().await;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    #[test]
    fn per_source_cap_and_release() {
        let t = ConnectionTracker::new(2);
        let a: IpAddr = "203.0.113.1".parse().unwrap();
        let g1 = t.try_acquire(a).unwrap();
        let _g2 = t.try_acquire(a).unwrap();
        assert!(t.try_acquire(a).is_none());
        // IPv4-mapped is the same source.
        assert!(
            t.try_acquire("::ffff:203.0.113.1".parse().unwrap())
                .is_none()
        );
        // Others are unaffected.
        assert!(t.try_acquire("203.0.113.2".parse().unwrap()).is_some());
        drop(g1);
        assert!(t.try_acquire(a).is_some());
    }

    #[test]
    fn ipv6_sources_grouped_by_64() {
        let t = ConnectionTracker::new(1);
        let _g = t.try_acquire("2001:db8::1".parse().unwrap()).unwrap();
        assert!(t.try_acquire("2001:db8::ffff:2".parse().unwrap()).is_none());
        assert!(t.try_acquire("2001:db8:0:1::1".parse().unwrap()).is_some());
    }

    #[test]
    fn released_sources_are_forgotten() {
        let t = ConnectionTracker::new(4);
        for i in 0..100u8 {
            let _g = t.try_acquire(IpAddr::from([198, 51, 100, i])).unwrap();
        }
        assert!(t.counts.lock().is_empty());
    }

    /// Records each `poll_write` call.
    struct CountingWriter {
        writes: Arc<Mutex<Vec<Vec<u8>>>>,
        flushes: Arc<AtomicUsize>,
    }

    impl AsyncWrite for CountingWriter {
        fn poll_write(
            self: Pin<&mut Self>,
            _: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<std::io::Result<usize>> {
            self.writes.lock().push(buf.to_vec());
            Poll::Ready(Ok(buf.len()))
        }
        fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<std::io::Result<()>> {
            self.flushes.fetch_add(1, Ordering::Relaxed);
            Poll::Ready(Ok(()))
        }
        fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<std::io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    fn test_cfg() -> StreamConfig {
        StreamConfig {
            transport: "tcp",
            idle_timeout: Duration::from_secs(1),
            read_timeout: Duration::from_secs(1),
            write_timeout: Duration::from_secs(1),
            query_timeout: Duration::from_secs(1),
        }
    }

    #[tokio::test]
    async fn each_response_is_one_framed_write() {
        let writes = Arc::new(Mutex::new(Vec::new()));
        let w = CountingWriter {
            writes: writes.clone(),
            flushes: Arc::new(AtomicUsize::new(0)),
        };
        let (tx, rx) = mpsc::channel(4);
        let src: SocketAddr = "127.0.0.1:1".parse().unwrap();
        let cfg = test_cfg();
        let writer = tokio::spawn(async move { write_loop(w, rx, src, &cfg).await });

        tx.send(Reply::new(vec![1], vec![0xAA; 30])).await.unwrap();
        // Give the writer a chance to write the first one on its own.
        tokio::time::sleep(Duration::from_millis(20)).await;
        drop(tx);
        writer.await.unwrap().unwrap();

        let writes = writes.lock();
        assert_eq!(writes.len(), 1, "length prefix and body in one write");
        assert_eq!(&writes[0][..2], &30u16.to_be_bytes());
        assert_eq!(&writes[0][2..], &[0xAA; 30][..]);
    }

    #[tokio::test]
    async fn ready_responses_are_coalesced_and_close_stops() {
        let writes = Arc::new(Mutex::new(Vec::new()));
        let w = CountingWriter {
            writes: writes.clone(),
            flushes: Arc::new(AtomicUsize::new(0)),
        };
        let (tx, rx) = mpsc::channel(8);
        tx.send(Reply::new(vec![1], vec![1; 10])).await.unwrap();
        tx.send(Reply::new(vec![2], vec![2; 20])).await.unwrap();
        tx.send(Reply::new(vec![3], Vec::new())).await.unwrap(); // RPZ Drop
        tx.send(Reply::new(vec![4], vec![4; 5])).await.unwrap();
        let src: SocketAddr = "127.0.0.1:1".parse().unwrap();
        write_loop(w, rx, src, &test_cfg()).await.unwrap();

        let writes = writes.lock();
        assert_eq!(writes.len(), 1);
        let mut want = vec![0, 10];
        want.extend([1; 10]);
        want.extend([0, 20]);
        want.extend([2; 20]);
        assert_eq!(writes[0], want, "nothing after the Drop is sent");
    }
}
