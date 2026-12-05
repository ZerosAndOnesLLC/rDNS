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
use std::sync::atomic::{AtomicU8, AtomicU32, AtomicU64, Ordering};
use std::time::{Duration, Instant};

/// Upstream queries one client query may cause, across all nested lookups
/// (PowerDNS `max-qperq` is 60; Unbound's comparable cap is similar).
pub const MAX_UPSTREAM_QUERIES: u32 = 64;

/// DNSSEC signature verifications one client query may cause (KeyTrap,
/// CVE-2023-50387). Key-cache hits do no crypto; a cold chain costs about
/// two per zone plus one per answer RRset.
pub const MAX_VERIFICATIONS: u32 = 64;

/// NSEC3 hash computations one client query may cause (CVE-2023-50868),
/// on top of the RFC 9276 iteration limit.
pub const MAX_NSEC3_HASHES: u32 = 64;

/// Wall-clock budget for one client query, nested lookups included.
pub const QUERY_DEADLINE: Duration = Duration::from_secs(15);

/// Nested lookups open at once (a CNAME target needing a glueless NS
/// needing another, ...). Bounds recursion depth independently of the
/// query budget.
pub const MAX_NESTING: usize = 8;

/// How a lookup's data is obtained.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Fetch {
    /// Cache, upstream, DNSSEC validation, cache insert: what clients get.
    Validated,
    /// Upstream only, no validation and no cache: the chain-of-trust walker
    /// fetching DS / DNSKEY, which it validates itself. Kept apart so
    /// validating an answer never waits on its own validation.
    Raw,
}

/// A lookup identity: what is being resolved, and how.
pub type LookupKey = (DnsName, RecordType, RecordClass, Fetch);

/// Flags from the client's query that change how it is answered.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ClientFlags {
    /// Checking disabled (RFC 4035 §3.2.2): the client validates itself and
    /// wants the data even when we consider it Bogus.
    pub cd: bool,
    /// DO / AD from the query: which DNSSEC records and whether AD.
    pub dnssec: crate::dnssec::response::ClientDnssec,
}

impl ClientFlags {
    /// A client that sent DO (and so may get AD and DNSSEC records).
    #[cfg(test)]
    pub fn with_do() -> Self {
        Self {
            cd: false,
            dnssec: crate::dnssec::response::ClientDnssec {
                dnssec_ok: true,
                ad: false,
            },
        }
    }
}

/// What a context is currently blocked on, published so other contexts can
/// detect a wait-for cycle before joining a shared in-flight lookup (see
/// `Resolver::coalesced`).
pub struct WaitCell {
    pub id: u64,
    pub waiting_on: Mutex<Option<LookupKey>>,
}

/// A per-client-query budget (plan C3).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Budget {
    UpstreamQueries,
    Verifications,
    Nsec3Hashes,
    Deadline,
}

impl Budget {
    const ALL: [Budget; 4] = [
        Budget::UpstreamQueries,
        Budget::Verifications,
        Budget::Nsec3Hashes,
        Budget::Deadline,
    ];

    fn bit(self) -> u8 {
        1 << (self as u8)
    }
}

pub struct QueryCtx {
    pub client: ClientFlags,
    deadline: Instant,
    /// Budgets that ran out (bit per [`Budget`]), for metrics.
    exhausted: AtomicU8,
    upstream_left: AtomicU32,
    verifications_left: AtomicU32,
    nsec3_hashes_left: AtomicU32,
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
            exhausted: AtomicU8::new(0),
            upstream_left: AtomicU32::new(max_upstream),
            verifications_left: AtomicU32::new(MAX_VERIFICATIONS),
            nsec3_hashes_left: AtomicU32::new(MAX_NSEC3_HASHES),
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
            self.mark(Budget::Deadline);
            anyhow::bail!("query deadline exceeded");
        }
        Ok(left)
    }

    fn mark(&self, budget: Budget) {
        self.exhausted.fetch_or(budget.bit(), Ordering::Relaxed);
    }

    /// The budgets this query ran out of.
    pub fn exhausted(&self) -> Vec<Budget> {
        let bits = self.exhausted.load(Ordering::Relaxed);
        Budget::ALL
            .into_iter()
            .filter(|b| bits & b.bit() != 0)
            .collect()
    }

    /// Draw one unit from `counter`, recording `budget` as exhausted when
    /// it is spent.
    fn take(&self, counter: &AtomicU32, budget: Budget) -> bool {
        let ok = take_one(counter);
        if !ok {
            self.mark(budget);
        }
        ok
    }

    /// Account for one upstream query and return the timeout to use for
    /// it: `per_query`, shortened to what is left of the deadline.
    pub fn start_upstream_query(&self, per_query: Duration) -> anyhow::Result<Duration> {
        let left = self.remaining()?;
        if !self.take(&self.upstream_left, Budget::UpstreamQueries) {
            anyhow::bail!("upstream query budget exhausted");
        }
        Ok(per_query.min(left))
    }

    /// Draw one signature verification from the budget; false once spent.
    pub fn take_verification(&self) -> bool {
        self.take(&self.verifications_left, Budget::Verifications)
    }

    /// Draw one NSEC3 hash from the budget; false once spent.
    pub fn take_nsec3_hash(&self) -> bool {
        self.take(&self.nsec3_hashes_left, Budget::Nsec3Hashes)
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

/// Decrement `counter` if it is non-zero.
fn take_one(counter: &AtomicU32) -> bool {
    let mut n = counter.load(Ordering::Relaxed);
    while n > 0 {
        match counter.compare_exchange_weak(n, n - 1, Ordering::Relaxed, Ordering::Relaxed) {
            Ok(_) => return true,
            Err(current) => n = current,
        }
    }
    false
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
        (
            DnsName::from_str(n).unwrap(),
            t,
            RecordClass::IN,
            Fetch::Validated,
        )
    }

    #[test]
    fn verification_and_hash_budgets() {
        let ctx = QueryCtx::new(ClientFlags::default());
        assert!((0..MAX_VERIFICATIONS).all(|_| ctx.take_verification()));
        assert!(!ctx.take_verification());
        assert!((0..MAX_NSEC3_HASHES).all(|_| ctx.take_nsec3_hash()));
        assert!(!ctx.take_nsec3_hash());
    }

    #[test]
    fn enter_detects_self_dependency() {
        let ctx = QueryCtx::new(ClientFlags::default());
        let a = ctx.enter(key("a.test", RecordType::A)).unwrap();
        let b = ctx.enter(key("b.test", RecordType::A)).unwrap();
        assert!(ctx.enter(key("A.test", RecordType::A)).is_err());
        // Same name and type fetched raw (by the validator): not a loop.
        let raw = ctx
            .enter((
                DnsName::from_str("a.test").unwrap(),
                RecordType::A,
                RecordClass::IN,
                Fetch::Raw,
            ))
            .unwrap();
        drop(raw);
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
