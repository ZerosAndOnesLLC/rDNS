//! Block-event sink shared by the RPZ engine and the control socket.
//!
//! Records every RPZ match in three places:
//!   1. A bounded ring of recent events (for `tail-blocks` replay).
//!   2. A `tokio::sync::broadcast` channel (for live tailing).
//!   3. Bounded "top-N" counter maps keyed by qname (for `top-blocked`).
//!
//! Recording runs on the query hot path, so it is kept cheap:
//!   - The event holds the qname as wire bytes and the zone as a shared
//!     `Arc<str>`; text is produced only when a control client reads.
//!   - The ring is a fixed slot array indexed by an atomic sequence number:
//!     writers lock only their own slot, never a global lock.
//!   - The top-N counters are sharded by qname hash. A hit on a known
//!     qname is a lookup with a stack-encoded key (no allocation); shards
//!     are pruned back to their cap in bulk, amortized O(1) per insert.
//!   - Nothing is broadcast when no one is tailing.

use crate::protocol::name::DnsName;
use parking_lot::Mutex;
use serde::ser::{Serialize, SerializeStruct, Serializer};
use std::collections::HashMap;
use std::hash::{BuildHasher, Hasher};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use tokio::sync::broadcast;

/// Events kept for replay. A power of two so the slot index is a mask.
const RECENT_CAP: usize = 4096;
/// Qnames each top-N shard keeps after a prune.
const TOP_CAP: usize = 1024;
/// A shard is pruned back to `TOP_CAP` when it grows past this.
const TOP_PRUNE_AT: usize = 2 * TOP_CAP;
/// Top-N shards; spreads lock contention across concurrent hits.
const TOP_SHARDS: usize = 16;
/// Longest uncompressed wire name (RFC 1035 §2.3.4).
const MAX_WIRE_NAME: usize = 255;

/// A single RPZ match event. Shared as `Arc<BlockEvent>` between the ring
/// and broadcast subscribers. Serializes as
/// `{"ts":…,"qname":"dotted.name.","action":"…","zone":"…"}`.
#[derive(Debug, Clone)]
pub struct BlockEvent {
    /// Unix milliseconds.
    pub ts: u64,
    /// Query name, uncompressed lowercased wire form.
    qname: Box<[u8]>,
    /// Action taken: "nxdomain" | "nodata" | "redirect" | "drop" | "passthru".
    pub action: &'static str,
    /// Owning RPZ zone.
    pub zone: Arc<str>,
    /// Position in the event stream (orders the ring).
    seq: u64,
}

impl BlockEvent {
    /// Dotted query name (lowercased), e.g. `ads.example.com.`.
    pub fn qname(&self) -> String {
        wire_to_dotted(&self.qname)
    }
}

impl Serialize for BlockEvent {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut s = serializer.serialize_struct("BlockEvent", 4)?;
        s.serialize_field("ts", &self.ts)?;
        s.serialize_field("qname", &self.qname())?;
        s.serialize_field("action", self.action)?;
        s.serialize_field("zone", &*self.zone)?;
        s.end()
    }
}

/// Shared sink. Cheap to clone — internally `Arc`s.
#[derive(Clone)]
pub struct BlockEvents {
    inner: Arc<Inner>,
}

type TopShard = HashMap<Box<[u8]>, u64>;

struct Inner {
    /// Ring slots; event `seq` lives in slot `seq % RECENT_CAP`.
    recent: Box<[Mutex<Option<Arc<BlockEvent>>>]>,
    /// Next sequence number to hand out.
    head: AtomicU64,
    /// Qname → hits, sharded by `shard_hasher`. Each map uses the default
    /// (keyed SipHash) hasher: its keys are attacker-chosen query names.
    top: Box<[Mutex<TopShard>]>,
    shard_hasher: crate::fasthash::FxBuildHasher,
    tx: broadcast::Sender<Arc<BlockEvent>>,
}

impl Default for BlockEvents {
    fn default() -> Self {
        Self::new()
    }
}

impl BlockEvents {
    pub fn new() -> Self {
        let (tx, _) = broadcast::channel(1024);
        Self {
            inner: Arc::new(Inner {
                recent: (0..RECENT_CAP).map(|_| Mutex::new(None)).collect(),
                head: AtomicU64::new(0),
                top: (0..TOP_SHARDS)
                    .map(|_| Mutex::new(HashMap::new()))
                    .collect(),
                shard_hasher: Default::default(),
                tx,
            }),
        }
    }

    /// Record a match. Called from the RPZ engine on every hit.
    pub fn record(&self, ts: u64, qname: &DnsName, action: &'static str, zone: &Arc<str>) {
        let mut buf = [0u8; MAX_WIRE_NAME];
        let wire = encode_lower(qname, &mut buf);

        // 1. Top-N counter: a known qname costs one lookup and no allocation.
        self.bump_top(wire);

        // 2. Ring slot for the next sequence number.
        let seq = self.inner.head.fetch_add(1, Ordering::Relaxed);
        let event = Arc::new(BlockEvent {
            ts,
            qname: wire.into(),
            action,
            zone: zone.clone(),
            seq,
        });
        {
            let mut slot = self.inner.recent[seq as usize % RECENT_CAP].lock();
            // A writer a full lap ahead may already own the slot.
            if slot.as_ref().is_none_or(|old| old.seq < seq) {
                *slot = Some(event.clone());
            }
        }

        // 3. Broadcast (best-effort — slow subscribers lose events).
        if self.inner.tx.receiver_count() > 0 {
            let _ = self.inner.tx.send(event);
        }
    }

    fn bump_top(&self, wire: &[u8]) {
        let mut h = self.inner.shard_hasher.build_hasher();
        h.write(wire);
        let mut shard = self.inner.top[h.finish() as usize % TOP_SHARDS].lock();
        if let Some(count) = shard.get_mut(wire) {
            *count += 1;
            return;
        }
        shard.insert(wire.into(), 1);
        if shard.len() > TOP_PRUNE_AT {
            prune_top(&mut shard);
        }
    }

    /// Snapshot the most recent N events, oldest first.
    pub fn recent(&self, n: usize) -> Vec<Arc<BlockEvent>> {
        let head = self.inner.head.load(Ordering::Acquire);
        let start = head.saturating_sub(n.min(RECENT_CAP) as u64);
        (start..head)
            .filter_map(|seq| {
                let slot = self.inner.recent[seq as usize % RECENT_CAP].lock();
                // Skip a slot not yet written (or already overwritten).
                slot.as_ref().filter(|e| e.seq == seq).cloned()
            })
            .collect()
    }

    /// Subscribe to live block events.
    pub fn subscribe(&self) -> broadcast::Receiver<Arc<BlockEvent>> {
        self.inner.tx.subscribe()
    }

    /// Top-N blocked qnames (dotted) by hit count, descending; ties by name.
    pub fn top_blocked(&self, n: usize) -> Vec<(String, u64)> {
        let mut v: Vec<(Box<[u8]>, u64)> = Vec::new();
        for shard in self.inner.top.iter() {
            v.extend(shard.lock().iter().map(|(k, c)| (k.clone(), *c)));
        }
        let mut v: Vec<(String, u64)> = v
            .into_iter()
            .map(|(k, c)| (wire_to_dotted(&k), c))
            .collect();
        v.sort_unstable_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
        v.truncate(n);
        v
    }

    /// Reset all counters and drop the recent buffer.
    pub fn reset(&self) {
        for slot in self.inner.recent.iter() {
            *slot.lock() = None;
        }
        for shard in self.inner.top.iter() {
            shard.lock().clear();
        }
    }
}

/// Keep the `TOP_CAP` highest counts of a shard (ties broken arbitrarily).
/// Runs once per `TOP_PRUNE_AT - TOP_CAP` new qnames: amortized O(1).
fn prune_top(shard: &mut TopShard) {
    let mut counts: Vec<u64> = shard.values().copied().collect();
    let idx = TOP_CAP - 1;
    counts.select_nth_unstable_by(idx, |a, b| b.cmp(a));
    let threshold = counts[idx];
    let above = counts[..idx].iter().filter(|&&c| c > threshold).count();
    let mut keep_equal = TOP_CAP - above;
    shard.retain(|_, c| {
        if *c > threshold {
            true
        } else if *c == threshold && keep_equal > 0 {
            keep_equal -= 1;
            true
        } else {
            false
        }
    });
}

/// Write `name` as lowercased uncompressed wire bytes into `buf`.
/// Names are at most 255 bytes on the wire; a longer one is truncated
/// (only reachable through a non-validating constructor).
fn encode_lower<'a>(name: &DnsName, buf: &'a mut [u8; MAX_WIRE_NAME]) -> &'a [u8] {
    let mut pos = 0;
    for label in name.labels().iter() {
        if pos + 1 + label.len() + 1 > MAX_WIRE_NAME {
            break;
        }
        buf[pos] = label.len() as u8;
        for (dst, src) in buf[pos + 1..].iter_mut().zip(label) {
            *dst = src.to_ascii_lowercase();
        }
        pos += 1 + label.len();
    }
    buf[pos] = 0;
    &buf[..=pos]
}

fn wire_to_dotted(wire: &[u8]) -> String {
    DnsName::decode(wire, 0)
        .map(|(n, _)| n.to_dotted())
        .unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rec(events: &BlockEvents, name: &str, zone: &str) {
        let zone: Arc<str> = Arc::from(zone);
        events.record(0, &DnsName::from_str(name).unwrap(), "nxdomain", &zone);
    }

    #[test]
    fn ring_caps_and_orders() {
        let events = BlockEvents::new();
        for i in 0..(RECENT_CAP + 10) {
            rec(&events, &format!("d{i}.test"), "z");
        }
        let recent = events.recent(5);
        assert_eq!(recent.len(), 5);
        // Oldest of the snapshot is offset (RECENT_CAP+10-5).
        let expected_first = format!("d{}.test.", RECENT_CAP + 5);
        assert_eq!(recent[0].qname(), expected_first);
        assert_eq!(recent[4].qname(), format!("d{}.test.", RECENT_CAP + 9));
        assert_eq!(events.recent(usize::MAX).len(), RECENT_CAP);
    }

    #[test]
    fn top_blocked_sorted_and_capped() {
        let events = BlockEvents::new();
        for _ in 0..3 {
            rec(&events, "a.test", "z");
        }
        rec(&events, "b.test", "z");
        rec(&events, "c.test", "z");
        rec(&events, "C.Test", "z");

        let top = events.top_blocked(2);
        assert_eq!(top.len(), 2);
        assert_eq!(top[0].0, "a.test.");
        assert_eq!(top[0].1, 3);
        assert_eq!(top[1].0, "c.test.");
        assert_eq!(top[1].1, 2);
    }

    #[test]
    fn top_blocked_keeps_heavy_hitters_under_churn() {
        let events = BlockEvents::new();
        for _ in 0..50 {
            rec(&events, "heavy.test", "z");
        }
        // Far more distinct one-off names than any shard keeps.
        for i in 0..(TOP_SHARDS * TOP_PRUNE_AT * 2) {
            rec(&events, &format!("x{i}.test"), "z");
        }
        let top = events.top_blocked(1);
        assert_eq!(top, vec![("heavy.test.".to_string(), 50)]);
        for shard in events.inner.top.iter() {
            assert!(shard.lock().len() <= TOP_PRUNE_AT);
        }
    }

    #[test]
    fn prune_keeps_top_cap_highest() {
        let mut shard: TopShard = HashMap::new();
        for i in 0..(TOP_PRUNE_AT as u64 + 1) {
            shard.insert(i.to_be_bytes().to_vec().into(), i % 100);
        }
        let mut sorted: Vec<u64> = shard.values().copied().collect();
        sorted.sort_unstable_by(|a, b| b.cmp(a));
        let kept_sum: u64 = sorted[..TOP_CAP].iter().sum();
        prune_top(&mut shard);
        assert_eq!(shard.len(), TOP_CAP);
        assert_eq!(shard.values().min().copied(), Some(sorted[TOP_CAP - 1]));
        assert_eq!(shard.values().sum::<u64>(), kept_sum);
    }

    #[test]
    fn event_serializes_in_control_format() {
        let events = BlockEvents::new();
        let zone: Arc<str> = Arc::from("rpz.local.");
        events.record(
            42,
            &DnsName::from_str("Ads.Example.com").unwrap(),
            "redirect",
            &zone,
        );
        let ev = &events.recent(1)[0];
        assert_eq!(
            serde_json::to_string(&**ev).unwrap(),
            r#"{"ts":42,"qname":"ads.example.com.","action":"redirect","zone":"rpz.local."}"#
        );
    }

    #[test]
    fn reset_clears_ring_and_top() {
        let events = BlockEvents::new();
        rec(&events, "a.test", "z");
        events.reset();
        assert!(events.recent(10).is_empty());
        assert!(events.top_blocked(10).is_empty());
        rec(&events, "b.test", "z");
        assert_eq!(events.recent(10).len(), 1);
    }

    #[tokio::test]
    async fn broadcast_delivers() {
        let events = BlockEvents::new();
        let mut rx = events.subscribe();
        rec(&events, "x.test", "z");
        let got = rx.recv().await.unwrap();
        assert_eq!(got.qname(), "x.test.");
    }
}
