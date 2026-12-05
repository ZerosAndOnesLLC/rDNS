//! Per-client-query context (plan C3).
//!
//! One `QueryCtx` is created per client query and threaded through every
//! nested lookup it causes — CNAME targets, DNS64 A lookups, glueless NS
//! addresses and (from Phase 3) DS/DNSKEY fetches. It bounds the total work
//! a single client query can cause (upstream queries, wall-clock time) and
//! detects lookups that depend on themselves.

use crate::protocol::name::DnsName;
use crate::protocol::record::{RecordClass, RecordType};
use parking_lot::Mutex;
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use std::time::{Duration, Instant};

/// Upstream queries one client query may cause, across all nested lookups
/// (PowerDNS `max-qperq` is 60; Unbound's comparable cap is similar).
pub const MAX_UPSTREAM_QUERIES: u32 = 64;

/// Wall-clock budget for one client query, nested lookups included.
pub const QUERY_DEADLINE: Duration = Duration::from_secs(15);

/// Nested lookups open at once (a CNAME target needing a glueless NS
/// needing another, ...). Bounds recursion depth independently of the
/// query budget.
pub const MAX_NESTING: usize = 8;

/// A lookup identity: what is being resolved.
pub type LookupKey = (DnsName, RecordType, RecordClass);

/// Flags from the client's query that change how it is answered.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ClientFlags {
    /// Checking disabled (RFC 4035 §3.2.2): the client validates itself and
    /// wants the data even when we consider it Bogus.
    pub cd: bool,
}

/// What a context is currently blocked on, published so other contexts can
/// detect a wait-for cycle before joining a shared in-flight lookup (see
/// `Resolver::coalesced`).
pub struct WaitCell {
    pub id: u64,
    pub waiting_on: Mutex<Option<LookupKey>>,
}

pub struct QueryCtx {
    pub client: ClientFlags,
    deadline: Instant,
    upstream_left: AtomicU32,
    /// Lookups currently being resolved by this context, outermost first.
    stack: Mutex<Vec<LookupKey>>,
    wait: Arc<WaitCell>,
}

impl QueryCtx {
    pub fn new(client: ClientFlags) -> Self {
        Self::with_limits(client, QUERY_DEADLINE, MAX_UPSTREAM_QUERIES)
    }

    pub fn with_limits(client: ClientFlags, deadline: Duration, max_upstream: u32) -> Self {
        static NEXT_ID: AtomicU64 = AtomicU64::new(1);
        Self {
            client,
            deadline: Instant::now() + deadline,
            upstream_left: AtomicU32::new(max_upstream),
            stack: Mutex::new(Vec::new()),
            wait: Arc::new(WaitCell {
                id: NEXT_ID.fetch_add(1, Ordering::Relaxed),
                waiting_on: Mutex::new(None),
            }),
        }
    }

    /// Time left before the deadline; an error once it has passed.
    pub fn remaining(&self) -> anyhow::Result<Duration> {
        let left = self.deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            anyhow::bail!("query deadline exceeded");
        }
        Ok(left)
    }

    /// Account for one upstream query and return the timeout to use for
    /// it: `per_query`, shortened to what is left of the deadline.
    pub fn start_upstream_query(&self, per_query: Duration) -> anyhow::Result<Duration> {
        let left = self.remaining()?;
        let mut n = self.upstream_left.load(Ordering::Relaxed);
        loop {
            if n == 0 {
                anyhow::bail!("upstream query budget exhausted");
            }
            match self.upstream_left.compare_exchange_weak(
                n,
                n - 1,
                Ordering::Relaxed,
                Ordering::Relaxed,
            ) {
                Ok(_) => return Ok(per_query.min(left)),
                Err(current) => n = current,
            }
        }
    }

    /// Mark `key` as being resolved by this context. Fails if it already
    /// is — the lookup depends on itself (e.g. ns1.a. needs ns2.b. needs
    /// ns1.a.) — or if lookups are nested too deeply. The guard un-marks it.
    pub fn enter(&self, key: LookupKey) -> anyhow::Result<StackGuard<'_>> {
        let mut stack = self.stack.lock();
        if stack.len() >= MAX_NESTING {
            anyhow::bail!(
                "lookup nesting exceeds {MAX_NESTING} at {} {}",
                key.0,
                key.1
            );
        }
        if stack.contains(&key) {
            anyhow::bail!("resolution loop: {} {} depends on itself", key.0, key.1);
        }
        stack.push(key);
        Ok(StackGuard { ctx: self })
    }

    /// Whether `key` is being resolved by this context.
    pub fn is_resolving(&self, key: &LookupKey) -> bool {
        self.stack.lock().contains(key)
    }

    /// Number of nested lookups currently open.
    #[cfg(test)]
    pub fn depth(&self) -> usize {
        self.stack.lock().len()
    }

    pub fn wait_cell(&self) -> &Arc<WaitCell> {
        &self.wait
    }
}

/// Pops the innermost lookup when dropped.
pub struct StackGuard<'a> {
    ctx: &'a QueryCtx,
}

impl Drop for StackGuard<'_> {
    fn drop(&mut self) {
        self.ctx.stack.lock().pop();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(n: &str, t: RecordType) -> LookupKey {
        (DnsName::from_str(n).unwrap(), t, RecordClass::IN)
    }

    #[test]
    fn enter_detects_self_dependency() {
        let ctx = QueryCtx::new(ClientFlags::default());
        let a = ctx.enter(key("a.test", RecordType::A)).unwrap();
        let b = ctx.enter(key("b.test", RecordType::A)).unwrap();
        assert!(ctx.enter(key("A.test", RecordType::A)).is_err());
        // Same name, other type: not a loop.
        let aaaa = ctx.enter(key("a.test", RecordType::AAAA)).unwrap();
        assert_eq!(ctx.depth(), 3);
        drop(aaaa);
        drop(b);
        drop(a);
        assert_eq!(ctx.depth(), 0);
        assert!(ctx.enter(key("a.test", RecordType::A)).is_ok());
    }

    #[test]
    fn enter_bounds_nesting() {
        let ctx = QueryCtx::new(ClientFlags::default());
        let guards: Vec<_> = (0..MAX_NESTING)
            .map(|i| {
                ctx.enter(key(&format!("n{i}.test"), RecordType::A))
                    .unwrap()
            })
            .collect();
        assert!(ctx.enter(key("deep.test", RecordType::A)).is_err());
        drop(guards);
        assert!(ctx.enter(key("deep.test", RecordType::A)).is_ok());
    }

    #[test]
    fn upstream_budget_is_enforced() {
        let ctx = QueryCtx::with_limits(ClientFlags::default(), Duration::from_secs(10), 2);
        assert!(ctx.start_upstream_query(Duration::from_secs(1)).is_ok());
        assert!(ctx.start_upstream_query(Duration::from_secs(1)).is_ok());
        let err = ctx
            .start_upstream_query(Duration::from_secs(1))
            .unwrap_err();
        assert!(err.to_string().contains("budget"));
    }

    #[test]
    fn timeout_is_capped_by_deadline() {
        let ctx = QueryCtx::with_limits(ClientFlags::default(), Duration::from_secs(2), 10);
        let t = ctx.start_upstream_query(Duration::from_secs(5)).unwrap();
        assert!(t <= Duration::from_secs(2));
        let t = ctx
            .start_upstream_query(Duration::from_millis(100))
            .unwrap();
        assert_eq!(t, Duration::from_millis(100));
    }

    #[test]
    fn expired_deadline_refuses_work() {
        let ctx = QueryCtx::with_limits(ClientFlags::default(), Duration::ZERO, 10);
        assert!(ctx.remaining().is_err());
        assert!(ctx.start_upstream_query(Duration::from_secs(1)).is_err());
    }
}
