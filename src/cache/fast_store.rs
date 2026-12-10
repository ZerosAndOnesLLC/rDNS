use super::clock;
use super::entry::{CacheEntry, CacheKey};
use crate::fasthash::{HashSeed, U64IdentityBuildHasher};
use crate::protocol::name::DnsName;
use crate::protocol::record::{RecordClass, RecordType};
use parking_lot::RwLock;
use std::collections::HashMap;
use std::collections::hash_map::Entry;
use std::hash::{Hash, Hasher};
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use std::time::Duration;

/// Number of cache shards. Power of 2 for fast modulo.
const NUM_SHARDS: usize = 256;

/// The shard index is taken from bits `SHARD_SHIFT..SHARD_SHIFT+8` of the
/// key hash. The per-shard map (std's hashbrown) uses the low bits for the
/// bucket index and the top 7 bits for its control-byte tag, so these
/// middle bits are unused by it: entries of one shard still spread over
/// every bucket and tag (sharing bits would cluster them).
const SHARD_SHIFT: u32 = 40;

/// When a full shard needs room it frees at least `1/EVICT_DIVISOR` of its
/// capacity in one pass, so the O(shard) scan runs at most once per
/// `capacity / EVICT_DIVISOR` inserts into that shard — O(1) amortised.
const EVICT_DIVISOR: usize = 10;

/// Default total byte budget for cached entries (`cache.max_bytes`).
pub const DEFAULT_MAX_BYTES: usize = 512 * 1024 * 1024;

/// Smallest accepted `cache.max_bytes` (each shard gets 256 KiB).
pub const MIN_MAX_BYTES: usize = 64 * 1024 * 1024;

/// Entries up to this estimated size are always cacheable (if it fits in
/// half a shard), however small `max_bytes` is: ordinary large answers —
/// a dozen NS with glue, a DNSKEY set — must not miss on every query.
const MIN_ENTRY_CUTOFF: usize = 64 * 1024;

/// Map-side bytes charged per entry on top of the entry itself: the hash
/// bucket (`(u64, Slot)`, 48 bytes) and the `Arc`'s two counters.
const PER_ENTRY_OVERHEAD: usize = 64;

/// High-performance sharded DNS cache using parking_lot RwLock.
/// Optimized for read-heavy workloads (cache hits are ~99% of queries).
///
/// Keys are hashed once, with a per-instance random seed (hash-flooding
/// resistance: clients choose the qnames), and that one hash selects the
/// shard and keys the shard's map, so a lookup by borrowed parts
/// ([`lookup_parts`](Self::lookup_parts)) needs no owned [`CacheKey`].
#[derive(Clone)]
pub struct FastCacheStore {
    inner: Arc<FastCacheInner>,
}

/// Read-mostly configuration, padded onto its own cache line(s) so the
/// per-shard counters and locks never false-share with it.
#[repr(align(128))]
struct Config {
    seed: HashSeed,
    max_entries: usize,
    max_per_shard: usize,
    max_bytes: usize,
    /// Byte budget of one shard (`max_bytes / NUM_SHARDS`).
    max_bytes_per_shard: usize,
    /// Entries larger than this are not cached at all, so one answer can
    /// never take more than a slice of its shard's budget.
    max_entry_bytes: usize,
    min_ttl: u32,
    max_ttl: u32,
    negative_ttl: u32,
    /// Seconds past expiry that expired entries remain eligible for
    /// serve-stale (RFC 8767). Zero ⇒ feature disabled; entries evicted
    /// at expiry like a non-serve-stale cache.
    stale_window_secs: AtomicU32,
}

struct FastCacheInner {
    cfg: Config,
    shards: Box<[Shard]>,
}

/// One shard: its lock, map and counters on their own cache line(s), so
/// traffic on one shard never bounces another shard's line.
#[repr(align(128))]
struct Shard {
    map: RwLock<ShardMap>,
    hits: AtomicU64,
    misses: AtomicU64,
    insertions: AtomicU64,
    evictions: AtomicU64,
}

impl Shard {
    #[inline]
    fn count(counter: &AtomicU64, n: usize) {
        if n > 0 {
            counter.fetch_add(n as u64, Ordering::Relaxed);
        }
    }
}

struct Item {
    key: CacheKey,
    entry: Arc<CacheEntry>,
}

impl Item {
    /// Bytes this item is charged to its shard.
    #[inline]
    fn bytes(&self) -> usize {
        self.entry.charged_bytes as usize
    }
}

impl Item {
    #[inline]
    fn matches(&self, name: &DnsName, rtype: RecordType, rclass: RecordClass) -> bool {
        self.key.rtype == rtype && self.key.rclass == rclass && self.key.name == *name
    }
}

/// Entries sharing one 64-bit hash: almost always exactly one. Full
/// collisions (astronomically rare with a random seed) are kept in a list.
enum Slot {
    One(Item),
    Many(Vec<Item>),
}

impl Slot {
    #[inline]
    fn items(&self) -> &[Item] {
        match self {
            Slot::One(item) => std::slice::from_ref(item),
            Slot::Many(items) => items,
        }
    }

    #[inline]
    fn find(&self, name: &DnsName, rtype: RecordType, rclass: RecordClass) -> Option<&Item> {
        self.items().iter().find(|i| i.matches(name, rtype, rclass))
    }
}

/// A shard's map, keyed by the precomputed seeded key hash.
#[derive(Default)]
struct ShardMap {
    map: HashMap<u64, Slot, U64IdentityBuildHasher>,
    /// Number of items (`map.len()` counts slots).
    len: usize,
    /// Sum of the items' [`Item::bytes`].
    bytes: usize,
}

impl ShardMap {
    fn with_capacity(n: usize) -> Self {
        Self {
            map: HashMap::with_capacity_and_hasher(n, U64IdentityBuildHasher::default()),
            len: 0,
            bytes: 0,
        }
    }

    #[inline]
    fn get(
        &self,
        hash: u64,
        name: &DnsName,
        rtype: RecordType,
        rclass: RecordClass,
    ) -> Option<&Arc<CacheEntry>> {
        self.get_item(hash, name, rtype, rclass).map(|i| &i.entry)
    }

    #[inline]
    fn get_item(
        &self,
        hash: u64,
        name: &DnsName,
        rtype: RecordType,
        rclass: RecordClass,
    ) -> Option<&Item> {
        self.map.get(&hash)?.find(name, rtype, rclass)
    }

    /// Insert or replace; true if the key was not present.
    fn insert(&mut self, hash: u64, key: CacheKey, entry: Arc<CacheEntry>) -> bool {
        let bytes = entry.charged_bytes as usize;
        match self.map.entry(hash) {
            Entry::Vacant(v) => {
                v.insert(Slot::One(Item { key, entry }));
            }
            Entry::Occupied(mut o) => {
                let slot = o.get_mut();
                let existing = match slot {
                    Slot::One(item) => (item.key == key).then_some(item),
                    Slot::Many(items) => items.iter_mut().find(|i| i.key == key),
                };
                if let Some(item) = existing {
                    self.bytes = self.bytes - item.bytes() + bytes;
                    item.entry = entry;
                    return false;
                }
                let mut items = match std::mem::replace(slot, Slot::Many(Vec::new())) {
                    Slot::One(item) => vec![item],
                    Slot::Many(items) => items,
                };
                items.push(Item { key, entry });
                *slot = Slot::Many(items);
            }
        }
        self.len += 1;
        self.bytes += bytes;
        true
    }

    /// Remove the entry for the key if `pred` holds for it; true if removed.
    fn remove_if(
        &mut self,
        hash: u64,
        name: &DnsName,
        rtype: RecordType,
        rclass: RecordClass,
        pred: impl Fn(&CacheEntry) -> bool,
    ) -> bool {
        let Entry::Occupied(mut o) = self.map.entry(hash) else {
            return false;
        };
        match o.get_mut() {
            Slot::One(item) => {
                if !item.matches(name, rtype, rclass) || !pred(&item.entry) {
                    return false;
                }
                self.bytes -= item.bytes();
                o.remove();
            }
            Slot::Many(items) => {
                let Some(pos) = items
                    .iter()
                    .position(|i| i.matches(name, rtype, rclass) && pred(&i.entry))
                else {
                    return false;
                };
                self.bytes -= items.swap_remove(pos).bytes();
                if items.is_empty() {
                    o.remove();
                }
            }
        }
        self.len -= 1;
        true
    }

    /// Keep only items for which `keep` holds; returns how many went.
    fn retain(&mut self, mut keep: impl FnMut(&Item) -> bool) -> usize {
        let mut removed = 0;
        let mut freed_bytes = 0;
        let mut keep_counted = |i: &Item| {
            let k = keep(i);
            if !k {
                removed += 1;
                freed_bytes += i.bytes();
            }
            k
        };
        self.map.retain(|_, slot| match slot {
            Slot::One(item) => keep_counted(item),
            Slot::Many(items) => {
                items.retain(|i| keep_counted(i));
                !items.is_empty()
            }
        });
        self.len -= removed;
        self.bytes -= freed_bytes;
        removed
    }

    fn clear(&mut self) -> usize {
        let n = self.len;
        self.map.clear();
        self.len = 0;
        self.bytes = 0;
        n
    }

    /// Free room in a full shard: drop every entry past its stale-serving
    /// window, then — if that freed fewer than `target` entries or
    /// `target_bytes` bytes — the oldest entries by insertion until both
    /// are met. Under memory pressure we favor keeping recently-inserted
    /// entries over serve-stale candidates, as before; freeing a batch
    /// keeps the scan amortised. Returns the number evicted.
    fn make_room(
        &mut self,
        target: usize,
        target_bytes: usize,
        stale_window: u32,
        now: u32,
    ) -> usize {
        let bytes_before = self.bytes;
        let mut freed = self.retain(|i| !i.entry.is_past_stale_window_at(stale_window, now));
        let need = target.saturating_sub(freed).min(self.len);
        let need_bytes = target_bytes.saturating_sub(bytes_before - self.bytes);
        if need == 0 && need_bytes == 0 {
            return freed;
        }
        // Oldest first; take entries until both the count and the byte
        // target are met.
        let mut ages: Vec<(u32, usize)> = self
            .map
            .values()
            .flat_map(Slot::items)
            .map(|i| (i.entry.inserted_at, i.bytes()))
            .collect();
        ages.sort_unstable_by_key(|&(t, _)| t);
        let (mut take, mut take_bytes) = (0, 0);
        for &(_, b) in &ages {
            if take >= need && take_bytes >= need_bytes {
                break;
            }
            take += 1;
            take_bytes += b;
        }
        if take == 0 {
            return freed;
        }
        let cutoff = ages[take - 1].0;
        // Everything older than the cutoff goes. Entries from the cutoff
        // second itself go, in map order, until both targets are actually
        // met: their sizes differ from the ones summed above, so a fixed
        // count could free too few bytes.
        let older = ages.partition_point(|&(t, _)| t < cutoff);
        let older_bytes: usize = ages[..older].iter().map(|&(_, b)| b).sum();
        let (mut removed, mut removed_bytes) = (older, older_bytes);
        freed += self.retain(|i| {
            let t = i.entry.inserted_at;
            if t < cutoff {
                false
            } else if t == cutoff && (removed < need || removed_bytes < need_bytes) {
                removed += 1;
                removed_bytes += i.bytes();
                false
            } else {
                true
            }
        });
        freed
    }
}

impl FastCacheStore {
    /// A cache with the default byte budget ([`DEFAULT_MAX_BYTES`]).
    #[cfg(test)]
    pub fn new(max_entries: usize, min_ttl: u32, max_ttl: u32, negative_ttl: u32) -> Self {
        Self::with_limits(
            max_entries,
            DEFAULT_MAX_BYTES,
            min_ttl,
            max_ttl,
            negative_ttl,
        )
    }

    /// A cache bounded both by entry count and by total bytes
    /// ([`CacheEntry::approx_bytes`]); whichever limit is hit first evicts.
    pub fn with_limits(
        max_entries: usize,
        max_bytes: usize,
        min_ttl: u32,
        max_ttl: u32,
        negative_ttl: u32,
    ) -> Self {
        let max_per_shard = max_entries / NUM_SHARDS + 1;
        let max_bytes_per_shard = max_bytes / NUM_SHARDS + 1;
        // An entry may take 1/10 of its shard, or MIN_ENTRY_CUTOFF if that is
        // more (at most half a shard). Larger answers are served but never
        // cached, so every query for them is resolved upstream again.
        let max_entry_bytes = (max_bytes_per_shard / EVICT_DIVISOR)
            .max(MIN_ENTRY_CUTOFF.min(max_bytes_per_shard / 2));
        let shards = (0..NUM_SHARDS)
            .map(|_| Shard {
                map: RwLock::new(ShardMap::with_capacity(max_per_shard / 4)),
                hits: AtomicU64::new(0),
                misses: AtomicU64::new(0),
                insertions: AtomicU64::new(0),
                evictions: AtomicU64::new(0),
            })
            .collect();

        Self {
            inner: Arc::new(FastCacheInner {
                cfg: Config {
                    seed: HashSeed::random(),
                    max_entries,
                    max_per_shard,
                    max_bytes,
                    max_bytes_per_shard,
                    max_entry_bytes,
                    min_ttl,
                    max_ttl,
                    negative_ttl,
                    stale_window_secs: AtomicU32::new(0),
                },
                shards,
            }),
        }
    }

    /// Configure serve-stale (RFC 8767) grace window. Expired entries
    /// remain in the cache and are returned by [`lookup_stale`] for up to
    /// this many seconds past their original TTL. `0` disables the
    /// feature; eviction then runs exactly at expiry.
    pub fn set_stale_window(&self, secs: u32) {
        self.inner
            .cfg
            .stale_window_secs
            .store(secs, Ordering::Relaxed);
    }

    #[inline]
    fn stale_window(&self) -> u32 {
        self.inner.cfg.stale_window_secs.load(Ordering::Relaxed)
    }

    /// The seeded key hash: computed once per operation, it picks the
    /// shard (middle bits) and keys the shard map (the rest).
    #[inline]
    fn hash_parts(&self, name: &DnsName, rtype: RecordType, rclass: RecordClass) -> u64 {
        let mut h = self.inner.cfg.seed.hasher();
        name.hash(&mut h);
        h.write_u32((u32::from(u16::from(rtype)) << 16) | u32::from(u16::from(rclass)));
        h.finish()
    }

    #[inline]
    fn shard(&self, hash: u64) -> &Shard {
        &self.inner.shards[(hash >> SHARD_SHIFT) as usize & (NUM_SHARDS - 1)]
    }

    /// Look up a fresh cache entry. Uses read lock for maximum concurrency.
    /// Returns `None` if not found or expired. Expired entries are not
    /// returned here even if they're still inside the serve-stale window —
    /// serve-stale is deliberately a resolver-level fallback, never a
    /// fast-path shortcut that skips a fresh resolution attempt.
    ///
    /// When serve-stale is disabled (`stale_window_secs == 0`) an expired
    /// entry found here is opportunistically removed to keep the cache
    /// clean. When enabled, we leave the entry in place so `lookup_stale`
    /// can find it after the fresh attempt fails.
    pub fn lookup(&self, key: &CacheKey) -> Option<Arc<CacheEntry>> {
        self.lookup_parts(&key.name, key.rtype, key.rclass)
    }

    /// [`lookup`](Self::lookup) by borrowed key parts: no allocation.
    pub fn lookup_parts(
        &self,
        name: &DnsName,
        rtype: RecordType,
        rclass: RecordClass,
    ) -> Option<Arc<CacheEntry>> {
        let hash = self.hash_parts(name, rtype, rclass);
        let shard = self.shard(hash);
        let now = clock::now_secs();

        // Fast path: read lock only
        {
            let map = shard.map.read();
            match map.get(hash, name, rtype, rclass) {
                Some(entry) if !entry.is_expired_at(now) => {
                    let entry = entry.clone();
                    drop(map);
                    Shard::count(&shard.hits, 1);
                    return Some(entry);
                }
                // Expired. If stale is enabled, keep the entry in place for
                // lookup_stale; otherwise fall through to opportunistic GC.
                Some(_) if self.stale_window() == 0 => {}
                _ => {
                    drop(map);
                    Shard::count(&shard.misses, 1);
                    return None;
                }
            }
        }

        // Expired and serve-stale is off — remove (unless a fresh entry
        // replaced it in between).
        shard
            .map
            .write()
            .remove_if(hash, name, rtype, rclass, |e| e.is_expired_at(now));
        Shard::count(&shard.misses, 1);
        None
    }

    /// A fresh entry by borrowed key parts, without counting a miss when
    /// there is none: for a first look whose miss is followed (and
    /// counted) by a full [`lookup`](Self::lookup). A hit counts as a hit.
    /// No allocation.
    pub fn lookup_hit_parts(
        &self,
        name: &DnsName,
        rtype: RecordType,
        rclass: RecordClass,
    ) -> Option<Arc<CacheEntry>> {
        let hash = self.hash_parts(name, rtype, rclass);
        let shard = self.shard(hash);
        let now = clock::now_secs();
        let entry = shard
            .map
            .read()
            .get(hash, name, rtype, rclass)
            .filter(|e| !e.is_expired_at(now))?
            .clone();
        Shard::count(&shard.hits, 1);
        Some(entry)
    }

    /// Serve-stale lookup (RFC 8767). Returns an entry that is expired but
    /// still within the configured `stale_window_secs`. The resolver calls
    /// this only after fresh resolution fails, so a successful return here
    /// means "we tried upstream and it didn't answer; here's the last
    /// answer we cached."
    ///
    /// Returns `None` when serve-stale is disabled, when the entry is
    /// absent, when the entry is fresh (caller should have used `lookup`),
    /// or when the entry is past the grace window.
    pub fn lookup_stale(&self, key: &CacheKey) -> Option<Arc<CacheEntry>> {
        let stale_window = self.stale_window();
        if stale_window == 0 {
            return None;
        }
        let hash = self.hash_parts(&key.name, key.rtype, key.rclass);
        let now = clock::now_secs();
        self.shard(hash)
            .map
            .read()
            .get(hash, &key.name, key.rtype, key.rclass)
            .filter(|e| e.is_stale_usable_at(stale_window, now))
            .cloned()
    }

    /// Insert a cache entry with TTL clamping and size enforcement.
    pub fn insert(&self, key: CacheKey, mut entry: CacheEntry) {
        let cfg = &self.inner.cfg;
        let ttl = if entry.negative {
            entry.original_ttl.min(cfg.negative_ttl)
        } else {
            entry.original_ttl.max(cfg.min_ttl).min(cfg.max_ttl)
        };
        // The signature-expiry ceiling wins over the min_ttl floor.
        entry.original_ttl = entry.ttl_ceiling.map_or(ttl, |c| ttl.min(c));
        if entry.ttl_ceiling == Some(0) {
            return; // signatures already expired: nothing worth caching
        }

        // The entry, plus what the map holds for it: the key's name and a
        // fixed share for the hash bucket and the Arc header.
        let bytes = entry.approx_bytes(&key.name)
            + crate::cache::entry::name_heap(&key.name)
            + PER_ENTRY_OVERHEAD;
        if bytes > cfg.max_entry_bytes {
            // Too big to cache without crowding out a slice of its shard:
            // served to the client, never stored.
            tracing::debug!(name = %key.name, rtype = %key.rtype, bytes, "Answer too large to cache");
            return;
        }

        // Fits: max_entry_bytes is a slice of one shard's budget.
        entry.charged_bytes = u32::try_from(bytes).unwrap_or(u32::MAX);

        let hash = self.hash_parts(&key.name, key.rtype, key.rclass);
        let shard = self.shard(hash);
        let entry = Arc::new(entry);
        let mut evicted = 0;
        {
            let mut map = shard.map.write();
            // A replaced entry goes first, so the eviction below is sized on
            // what the shard really holds. (Crediting its bytes instead let
            // make_room evict that same entry and count it twice.)
            let replaced = map.remove_if(hash, &key.name, key.rtype, key.rclass, |_| true);
            let over_count = !replaced && map.len >= cfg.max_per_shard;
            let over_bytes = map.bytes + bytes > cfg.max_bytes_per_shard;
            if over_count || over_bytes {
                let target = if over_count {
                    cfg.max_per_shard / EVICT_DIVISOR + 1
                } else {
                    0
                };
                let target_bytes = if over_bytes {
                    (map.bytes + bytes - cfg.max_bytes_per_shard)
                        .max(cfg.max_bytes_per_shard / EVICT_DIVISOR)
                } else {
                    0
                };
                evicted =
                    map.make_room(target, target_bytes, self.stale_window(), clock::now_secs());
            }
            map.insert(hash, key, entry);
        }
        Shard::count(&shard.evictions, evicted);
        Shard::count(&shard.insertions, 1);
    }

    pub fn flush(&self) {
        for shard in self.inner.shards.iter() {
            let n = shard.map.write().clear();
            Shard::count(&shard.evictions, n);
        }
    }

    /// Drop every DNSSEC-Bogus (SERVFAIL) entry; returns how many.
    pub fn flush_bogus(&self) -> usize {
        let mut total = 0usize;
        for shard in self.inner.shards.iter() {
            let n = shard.map.write().retain(|i| !i.entry.is_bogus());
            Shard::count(&shard.evictions, n);
            total += n;
        }
        total
    }

    pub fn flush_name(&self, name: &DnsName) {
        for shard in self.inner.shards.iter() {
            shard.map.write().retain(|i| &i.key.name != name);
        }
    }

    pub fn stats(&self) -> super::store::CacheStats {
        let mut stats = super::store::CacheStats {
            entries: 0,
            max_entries: self.inner.cfg.max_entries,
            bytes: 0,
            max_bytes: self.inner.cfg.max_bytes,
            hits: 0,
            misses: 0,
            insertions: 0,
            evictions: 0,
        };
        for shard in self.inner.shards.iter() {
            {
                let map = shard.map.read();
                stats.entries += map.len;
                stats.bytes += map.bytes;
            }
            stats.hits += shard.hits.load(Ordering::Relaxed);
            stats.misses += shard.misses.load(Ordering::Relaxed);
            stats.insertions += shard.insertions.load(Ordering::Relaxed);
            stats.evictions += shard.evictions.load(Ordering::Relaxed);
        }
        stats
    }

    /// Evict entries that are past their stale-serving window. When
    /// serve-stale is disabled this reduces to "evict anything expired".
    #[cfg(test)]
    pub fn evict_expired(&self) {
        let stale_window = self.stale_window();
        let now = clock::now_secs();
        for idx in 0..NUM_SHARDS {
            self.evict_expired_shard(idx, stale_window, now);
        }
    }

    /// One shard's share of [`evict_expired`](Self::evict_expired).
    fn evict_expired_shard(&self, idx: usize, stale_window: u32, now: u32) -> usize {
        let shard = &self.inner.shards[idx];
        let n = shard
            .map
            .write()
            .retain(|i| !i.entry.is_past_stale_window_at(stale_window, now));
        Shard::count(&shard.evictions, n);
        n
    }

    /// Periodic expiry sweep. Each run reads the clock once and sweeps
    /// one shard at a time, yielding to the runtime between shards, so no
    /// worker thread is held for the whole sweep and each write lock is
    /// held for one shard's scan only.
    pub fn spawn_expiry_task(self, interval: Duration) -> tokio::task::JoinHandle<()> {
        tokio::spawn(async move {
            let mut ticker = tokio::time::interval(interval);
            loop {
                ticker.tick().await;
                let stale_window = self.stale_window();
                let now = clock::now_secs();
                for idx in 0..NUM_SHARDS {
                    self.evict_expired_shard(idx, stale_window, now);
                    tokio::task::yield_now().await;
                }
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol::name::DnsName;
    use crate::protocol::rdata::RData;
    use crate::protocol::record::{RecordClass, RecordType, ResourceRecord};
    use std::net::Ipv4Addr;

    fn make_key(name: &str) -> CacheKey {
        CacheKey::new(
            DnsName::from_str(name).unwrap(),
            RecordType::A,
            RecordClass::IN,
        )
    }

    fn make_entry(name: &str, ip: Ipv4Addr, ttl: u32) -> CacheEntry {
        let rr = ResourceRecord {
            name: DnsName::from_str(name).unwrap(),
            rtype: RecordType::A,
            rclass: RecordClass::IN,
            ttl,
            rdata: RData::A(ip),
        };
        CacheEntry::new(
            vec![rr],
            vec![],
            vec![],
            ttl,
            false,
            crate::protocol::rcode::Rcode::NoError,
        )
    }

    #[test]
    fn test_fast_cache_insert_lookup() {
        let store = FastCacheStore::new(1000, 60, 86400, 300);
        let key = make_key("example.com");
        let entry = make_entry("example.com", Ipv4Addr::new(1, 2, 3, 4), 300);

        store.insert(key.clone(), entry);

        let result = store.lookup(&key);
        assert!(result.is_some());
        assert_eq!(result.unwrap().answers.len(), 1);
    }

    #[test]
    fn lookup_parts_matches_lookup_and_is_case_insensitive() {
        let store = FastCacheStore::new(1000, 60, 86400, 300);
        store.insert(
            make_key("Example.COM"),
            make_entry("example.com", Ipv4Addr::new(1, 2, 3, 4), 300),
        );
        let name = DnsName::from_str("eXample.com").unwrap();
        assert!(
            store
                .lookup_parts(&name, RecordType::A, RecordClass::IN)
                .is_some()
        );
        assert!(
            store
                .lookup_hit_parts(&name, RecordType::A, RecordClass::IN)
                .is_some()
        );
        assert!(
            store
                .lookup_parts(&name, RecordType::AAAA, RecordClass::IN)
                .is_none()
        );
        assert!(
            store
                .lookup_parts(&name, RecordType::A, RecordClass::CH)
                .is_none()
        );
        let stats = store.stats();
        assert_eq!((stats.hits, stats.misses), (2, 2));
    }

    #[test]
    fn signature_ceiling_beats_min_ttl() {
        // min_ttl 60 would lift a 10 s TTL, but the signatures expire in 5 s.
        let store = FastCacheStore::new(1000, 60, 86400, 300);
        let key = make_key("signed.example");
        let entry =
            make_entry("signed.example", Ipv4Addr::new(1, 2, 3, 4), 10).with_ttl_ceiling(Some(5));
        store.insert(key.clone(), entry);
        assert!(store.lookup(&key).unwrap().original_ttl <= 5);

        // Without a ceiling min_ttl applies as before.
        let key2 = make_key("unsigned.example");
        store.insert(
            key2.clone(),
            make_entry("unsigned.example", Ipv4Addr::new(1, 2, 3, 4), 10),
        );
        assert_eq!(store.lookup(&key2).unwrap().original_ttl, 60);

        // Already-expired signatures: not cached at all.
        let key3 = make_key("expired.example");
        store.insert(
            key3.clone(),
            make_entry("expired.example", Ipv4Addr::new(1, 2, 3, 4), 10).with_ttl_ceiling(Some(0)),
        );
        assert!(store.lookup(&key3).is_none());
    }

    #[test]
    fn bogus_entry_never_served_stale() {
        let store = FastCacheStore::new(1000, 0, 86400, 300);
        store.set_stale_window(86400);
        let key = make_key("bogus.example");
        let mut entry = CacheEntry::bogus(60, 6);
        entry.backdate(120);
        store.insert(key.clone(), entry);
        assert!(store.lookup(&key).is_none());
        assert!(store.lookup_stale(&key).is_none());
    }

    #[test]
    fn test_fast_cache_miss() {
        let store = FastCacheStore::new(1000, 60, 86400, 300);
        assert!(store.lookup(&make_key("nonexistent.com")).is_none());
    }

    #[test]
    fn test_fast_cache_stats() {
        let store = FastCacheStore::new(1000, 60, 86400, 300);
        let key = make_key("example.com");
        let entry = make_entry("example.com", Ipv4Addr::new(1, 2, 3, 4), 300);

        store.insert(key.clone(), entry);
        store.lookup(&key); // hit
        store.lookup(&make_key("miss.com")); // miss

        let stats = store.stats();
        assert_eq!(stats.entries, 1);
        assert_eq!(stats.hits, 1);
        assert_eq!(stats.misses, 1);
        assert_eq!(stats.insertions, 1);
        assert_eq!(stats.evictions, 0);
    }

    #[test]
    fn test_fast_cache_flush() {
        // Room for every key in any shard: 1000 entries over 256 shards is
        // 4 per shard, which a random seed overfills now and then.
        let store = FastCacheStore::new(100_000, 60, 86400, 300);
        for i in 0..100 {
            let name = format!("test{}.com", i);
            store.insert(
                make_key(&name),
                make_entry(&name, Ipv4Addr::new(1, 2, 3, i as u8), 300),
            );
        }
        assert_eq!(store.stats().entries, 100);
        store.flush();
        assert_eq!(store.stats().entries, 0);
        assert_eq!(store.stats().evictions, 100);
    }

    #[test]
    fn flush_name_and_flush_bogus() {
        let store = FastCacheStore::new(1000, 0, 86400, 300);
        let name = DnsName::from_str("gone.example").unwrap();
        for rtype in [RecordType::A, RecordType::AAAA, RecordType::MX] {
            store.insert(
                CacheKey::new(name.clone(), rtype, RecordClass::IN),
                make_entry("gone.example", Ipv4Addr::new(1, 2, 3, 4), 300),
            );
        }
        store.insert(
            make_key("kept.example"),
            make_entry("kept.example", Ipv4Addr::new(1, 2, 3, 4), 300),
        );
        store.insert(make_key("bogus.example"), CacheEntry::bogus(60, 6));
        assert_eq!(store.stats().entries, 5);
        store.flush_name(&name);
        assert_eq!(store.stats().entries, 2);
        assert_eq!(store.flush_bogus(), 1);
        assert_eq!(store.stats().entries, 1);
        assert!(store.lookup(&make_key("kept.example")).is_some());
    }

    #[test]
    fn evict_expired_respects_stale_window() {
        let store = FastCacheStore::new(1000, 0, 86400, 300);
        store.set_stale_window(100);
        let mut in_window = make_entry("a.example", Ipv4Addr::new(1, 2, 3, 4), 60);
        in_window.backdate(120); // 60 s stale: kept
        let mut past = make_entry("b.example", Ipv4Addr::new(1, 2, 3, 4), 60);
        past.backdate(300); // 240 s stale: dropped
        store.insert(make_key("a.example"), in_window);
        store.insert(make_key("b.example"), past);
        store.insert(
            make_key("c.example"),
            make_entry("c.example", Ipv4Addr::new(1, 2, 3, 4), 60),
        );
        store.evict_expired();
        assert_eq!(store.stats().entries, 2);
        assert!(store.lookup_stale(&make_key("a.example")).is_some());
        assert!(store.lookup(&make_key("c.example")).is_some());
    }

    #[test]
    fn test_stale_lookup_disabled_returns_none() {
        let store = FastCacheStore::new(1000, 60, 86400, 300);
        let key = make_key("example.com");
        let mut entry = make_entry("example.com", Ipv4Addr::new(1, 2, 3, 4), 60);
        entry.backdate(120);
        store.insert(key.clone(), entry);
        // stale disabled by default
        assert!(store.lookup_stale(&key).is_none());
        assert!(store.stats().bytes > 0);
        // ...and the expired entry is opportunistically removed.
        assert!(store.lookup(&key).is_none());
        assert_eq!(store.stats().entries, 0);
        assert_eq!(store.stats().bytes, 0, "remove_if releases its bytes");
    }

    #[test]
    fn test_stale_lookup_returns_expired_within_window() {
        let store = FastCacheStore::new(1000, 60, 86400, 300);
        store.set_stale_window(86400);
        let key = make_key("example.com");
        // 10 s past the clamped 60 s TTL.
        let mut entry = make_entry("example.com", Ipv4Addr::new(1, 2, 3, 4), 60);
        entry.backdate(70);
        store.insert(key.clone(), entry);
        // Fresh lookup: none.
        assert!(store.lookup(&key).is_none());
        // Stale lookup: entry returned.
        let stale = store.lookup_stale(&key).expect("entry within stale window");
        assert_eq!(stale.answers.len(), 1);
    }

    #[test]
    fn test_stale_lookup_none_past_window() {
        let store = FastCacheStore::new(1000, 60, 86400, 300);
        store.set_stale_window(120); // 2 minute window
        let key = make_key("example.com");
        let mut entry = make_entry("example.com", Ipv4Addr::new(1, 2, 3, 4), 60);
        // 5 minutes past insertion → 4 minutes past 60 s TTL → beyond 2 min window.
        entry.backdate(300);
        store.insert(key.clone(), entry);
        assert!(store.lookup(&key).is_none());
        assert!(store.lookup_stale(&key).is_none());
    }

    #[test]
    fn test_lookup_does_not_evict_within_stale_window() {
        // Regression: without the "leave-in-place when stale enabled" branch,
        // a miss-that-found-expired would immediately delete the entry and
        // lookup_stale would never see it.
        let store = FastCacheStore::new(1000, 60, 86400, 300);
        store.set_stale_window(86400);
        let key = make_key("example.com");
        let mut entry = make_entry("example.com", Ipv4Addr::new(1, 2, 3, 4), 60);
        entry.backdate(120);
        store.insert(key.clone(), entry);
        let _ = store.lookup(&key); // fresh path — expired, must NOT delete
        let stale = store.lookup_stale(&key);
        assert!(
            stale.is_some(),
            "serve-stale entry must survive prior fresh lookup"
        );
    }

    #[test]
    fn test_fast_cache_ttl_clamping() {
        let store = FastCacheStore::new(1000, 60, 86400, 300);
        let key = make_key("example.com");
        store.insert(
            key.clone(),
            make_entry("example.com", Ipv4Addr::new(1, 2, 3, 4), 10),
        );
        let cached = store.lookup(&key).unwrap();
        assert_eq!(cached.original_ttl, 60); // clamped to min
    }

    /// Filling a cache to twice its capacity stays bounded and fast: each
    /// full-shard event frees a batch, so there is no per-insert rescan.
    #[test]
    fn eviction_at_capacity_is_bounded_and_fast() {
        let cap = 100_000;
        let store = FastCacheStore::new(cap, 0, 86400, 300);
        let entry = make_entry("x.example", Ipv4Addr::new(1, 2, 3, 4), 300);
        let keys: Vec<CacheKey> = (0..2 * cap)
            .map(|i| make_key(&format!("host{i}.example.com")))
            .collect();
        let start = std::time::Instant::now();
        for key in keys {
            store.insert(key, entry.clone());
        }
        let took = start.elapsed();
        let stats = store.stats();
        let max_total = (cap / NUM_SHARDS + 1) * NUM_SHARDS;
        assert!(stats.entries <= max_total, "{} entries", stats.entries);
        assert!(stats.entries >= cap * 8 / 10, "{} entries", stats.entries);
        assert_eq!(stats.insertions, 2 * cap as u64);
        assert_eq!(stats.evictions as usize, 2 * cap - stats.entries);
        assert!(
            took < std::time::Duration::from_secs(5),
            "200k inserts took {took:?}"
        );
    }

    #[test]
    fn hash_seed_differs_per_instance_and_is_stable() {
        let a = FastCacheStore::new(1000, 0, 86400, 300);
        let b = FastCacheStore::new(1000, 0, 86400, 300);
        let name = DnsName::from_str("www.example.com").unwrap();
        let ha = a.hash_parts(&name, RecordType::A, RecordClass::IN);
        assert_eq!(ha, a.hash_parts(&name, RecordType::A, RecordClass::IN));
        assert_ne!(ha, b.hash_parts(&name, RecordType::A, RecordClass::IN));
        // Case-insensitive, like `CacheKey` equality.
        let upper = DnsName::from_str("WWW.Example.COM").unwrap();
        assert_eq!(ha, a.hash_parts(&upper, RecordType::A, RecordClass::IN));
        // A clone shares the instance (and so the seed).
        let a2 = a.clone();
        assert_eq!(ha, a2.hash_parts(&name, RecordType::A, RecordClass::IN));
    }

    #[test]
    fn shard_distribution_is_even() {
        let store = FastCacheStore::new(1_000_000, 0, 86400, 300);
        let entry = make_entry("x.example", Ipv4Addr::new(1, 2, 3, 4), 300);
        let n = 64 * NUM_SHARDS;
        for i in 0..n {
            store.insert(make_key(&format!("a{i}.example.com")), entry.clone());
        }
        let mean = n / NUM_SHARDS;
        for (idx, shard) in store.inner.shards.iter().enumerate() {
            let len = shard.map.read().len;
            assert!(
                (mean / 3..=mean * 2).contains(&len),
                "shard {idx} holds {len}, mean {mean}"
            );
        }
    }

    fn item(name: &str, backdate: u32, ttl: u32) -> (u64, CacheKey, Arc<CacheEntry>) {
        let mut e = make_entry(name, Ipv4Addr::new(1, 2, 3, 4), ttl);
        e.backdate(backdate);
        e.charged_bytes = 100;
        let seed = HashSeed::random();
        (seed.hash_one(name), make_key(name), Arc::new(e))
    }

    #[test]
    fn make_room_prefers_entries_past_stale_window() {
        let mut map = ShardMap::default();
        for i in 0..7 {
            let (h, k, e) = item(&format!("fresh{i}.example"), 1000 + i, 86400);
            map.insert(h, k, e);
        }
        for i in 0..3 {
            let (h, k, e) = item(&format!("dead{i}.example"), 500, 60);
            map.insert(h, k, e);
        }
        assert_eq!(map.len, 10);
        // Target 2, but all 3 dead entries go and no fresh one does.
        assert_eq!(map.make_room(2, 0, 0, clock::now_secs()), 3);
        assert_eq!(map.len, 7);
        assert!(
            map.map
                .values()
                .flat_map(Slot::items)
                .all(|i| !i.entry.is_expired())
        );
    }

    #[test]
    fn make_room_evicts_oldest_when_nothing_is_dead() {
        let mut map = ShardMap::default();
        for i in 0..10u32 {
            let (h, k, e) = item(&format!("n{i}.example"), 100 * i, 86400);
            map.insert(h, k, e);
        }
        // Stale window keeps everything; the 3 oldest (n9, n8, n7) go.
        assert_eq!(map.make_room(3, 0, 3600, clock::now_secs()), 3);
        let mut left: Vec<String> = map
            .map
            .values()
            .flat_map(Slot::items)
            .map(|i| i.key.name.to_string())
            .collect();
        left.sort();
        assert_eq!(left.len(), 7);
        assert!(
            left.iter()
                .all(|n| !["n7", "n8", "n9"].iter().any(|p| n.starts_with(p)))
        );
    }

    #[test]
    fn make_room_with_tied_ages_frees_exactly_target() {
        let mut map = ShardMap::default();
        for i in 0..10u32 {
            let (h, k, e) = item(&format!("t{i}.example"), 50, 86400);
            map.insert(h, k, e);
        }
        assert_eq!(map.make_room(4, 0, 0, clock::now_secs()), 4);
        assert_eq!(map.len, 6);
    }

    #[test]
    fn layout_sizes() {
        // One map bucket: the 8-byte hash plus key and Arc (no extra word
        // for the collision list, which reuses the key's niche).
        assert!(std::mem::size_of::<(u64, Slot)>() <= 48);
        // Lock, map and counters fill exactly one padded unit per shard.
        assert_eq!(std::mem::size_of::<Shard>(), 128);
    }

    /// Full 64-bit hash collisions are handled: distinct keys sharing a
    /// hash coexist and are found, replaced and removed individually.
    #[test]
    fn colliding_hashes_are_kept_apart() {
        let mut map = ShardMap::default();
        let names = ["one.example", "two.example", "three.example"];
        for n in names {
            let (_, k, e) = item(n, 0, 300);
            assert!(map.insert(42, k, e));
        }
        assert_eq!(map.len, 3);
        for n in names {
            let name = DnsName::from_str(n).unwrap();
            assert!(map.get(42, &name, RecordType::A, RecordClass::IN).is_some());
        }
        // Replacement does not add an item.
        let (_, k, e) = item("two.example", 0, 300);
        assert!(!map.insert(42, k, e));
        assert_eq!(map.len, 3);
        let two = DnsName::from_str("two.example").unwrap();
        assert_eq!(map.bytes, 300);
        assert!(map.remove_if(42, &two, RecordType::A, RecordClass::IN, |_| true));
        assert_eq!(
            map.bytes, 200,
            "remove_if (collision list) releases its bytes"
        );
        assert!(!map.remove_if(42, &two, RecordType::A, RecordClass::IN, |_| true));
        assert!(map.get(42, &two, RecordType::A, RecordClass::IN).is_none());
        assert_eq!(map.retain(|i| i.key.name.to_string().starts_with("one")), 1);
        assert_eq!(map.len, 1);
        assert_eq!(map.map.len(), 1);
        assert_eq!(map.bytes, 100);
    }

    /// An answer of `n` TXT records of 255 bytes each (~800 B per record
    /// in the estimate).
    fn big_entry(name: &str, n: usize) -> CacheEntry {
        let rr = ResourceRecord {
            name: DnsName::from_str(name).unwrap(),
            rtype: RecordType::TXT,
            rclass: RecordClass::IN,
            ttl: 3600,
            rdata: RData::TXT(vec![vec![b'x'; 255]]),
        };
        CacheEntry::new(
            vec![rr; n],
            vec![],
            vec![],
            3600,
            false,
            crate::protocol::rcode::Rcode::NoError,
        )
    }

    /// What the store charges for `entry` under `key`.
    fn charged(key: &CacheKey, entry: &CacheEntry) -> usize {
        entry.approx_bytes(&key.name)
            + crate::cache::entry::name_heap(&key.name)
            + PER_ENTRY_OVERHEAD
    }

    fn txt_key(name: &str) -> CacheKey {
        CacheKey::new(
            DnsName::from_str(name).unwrap(),
            RecordType::TXT,
            RecordClass::IN,
        )
    }

    /// GHSA-6rjh-4cjj-wrmh: many large answers under a high entry limit
    /// must stay inside the byte budget.
    #[test]
    fn byte_budget_bounds_memory_under_large_answers() {
        let max_bytes = NUM_SHARDS * 200_000; // 200 KB per shard
        let store = FastCacheStore::with_limits(1_000_000, max_bytes, 60, 86400, 300);
        let per_entry = charged(&txt_key("n0.example"), &big_entry("x.example", 15));
        assert!(per_entry > 10_000 && per_entry <= 20_000, "{per_entry}");
        for i in 0..20_000 {
            store.insert(
                txt_key(&format!("n{i}.example")),
                big_entry("x.example", 15),
            );
        }
        let stats = store.stats();
        assert!(
            stats.bytes <= max_bytes + NUM_SHARDS,
            "{} > {max_bytes}",
            stats.bytes
        );
        assert!(stats.evictions > 0);
        // The count limit alone would have kept all 20,000 (~300 MB).
        assert!(stats.entries < 20_000);
    }

    #[test]
    fn oversized_answer_is_not_cached() {
        // 100 KB per shard: the cutoff is the 64 KiB floor, capped at half
        // a shard (50 KB).
        let max_bytes = NUM_SHARDS * 100_000;
        let store = FastCacheStore::with_limits(1000, max_bytes, 60, 86400, 300);
        assert_eq!(store.inner.cfg.max_entry_bytes, 50_000);
        store.insert(txt_key("big.example"), big_entry("big.example", 80));
        assert!(store.lookup(&txt_key("big.example")).is_none());
        assert_eq!(store.stats().bytes, 0);
        store.insert(txt_key("ok.example"), big_entry("ok.example", 2));
        assert!(store.lookup(&txt_key("ok.example")).is_some());
    }

    #[test]
    fn byte_accounting_tracks_replace_flush_and_expiry() {
        let store = FastCacheStore::new(1000, 0, 86400, 300);
        store.insert(txt_key("a.example"), big_entry("a.example", 2));
        let two = store.stats().bytes;
        let key = txt_key("a.example");
        assert_eq!(two, charged(&key, &big_entry("a.example", 2)));
        // Replacing the same key re-charges, never double-counts.
        store.insert(txt_key("a.example"), big_entry("a.example", 4));
        assert_eq!(
            store.stats().bytes,
            charged(&key, &big_entry("a.example", 4))
        );
        store.insert(txt_key("a.example"), big_entry("a.example", 2));
        assert_eq!(store.stats().bytes, two);

        let mut expired = big_entry("old.example", 1);
        expired.original_ttl = 1;
        expired.backdate(10);
        store.insert(txt_key("old.example"), expired);
        store.evict_expired();
        assert_eq!(store.stats().bytes, two);

        store.flush();
        assert_eq!(store.stats().bytes, 0);
    }

    /// Review follow-up: a TXT of many empty strings is tiny on the wire
    /// but holds a 24-byte Vec header per string; the estimate must count
    /// that, so such an answer is too big to cache at the default budget.
    #[test]
    fn adversarial_txt_is_charged_its_real_size() {
        let strings = vec![Vec::new(); 65_000];
        let rr = ResourceRecord {
            name: DnsName::from_str("evil.example").unwrap(),
            rtype: RecordType::TXT,
            rclass: RecordClass::IN,
            ttl: 3600,
            rdata: RData::TXT(strings),
        };
        let entry = CacheEntry::new(
            vec![rr],
            vec![],
            vec![],
            3600,
            false,
            crate::protocol::rcode::Rcode::NoError,
        );
        let headers = 65_000 * std::mem::size_of::<Vec<u8>>();
        let charge = entry.approx_bytes(&DnsName::from_str("evil.example").unwrap());
        assert!(charge >= headers, "{charge}");

        let store = FastCacheStore::new(1_000_000, 60, 86400, 300);
        store.insert(txt_key("evil.example"), entry);
        assert!(store.lookup(&txt_key("evil.example")).is_none());
        assert_eq!(store.stats().bytes, 0);
    }

    /// Review follow-up: with mixed entry sizes inserted over several
    /// seconds, no insert may leave its shard over its byte budget.
    #[test]
    fn mixed_sizes_never_leave_a_shard_over_budget() {
        let max_bytes = NUM_SHARDS * 200_000;
        let store = FastCacheStore::with_limits(1_000_000, max_bytes, 60, 86400, 300);
        let budget = store.inner.cfg.max_bytes_per_shard;
        for i in 0..150_000u32 {
            let n = if i % 4 == 0 { 15 } else { 1 };
            let mut e = big_entry("x.example", n as usize);
            e.backdate(i % 3);
            let key = txt_key(&format!("m{i}.example"));
            let hash = store.hash_parts(&key.name, key.rtype, key.rclass);
            store.insert(key, e);
            let shard_bytes = store.shard(hash).map.read().bytes;
            assert!(
                shard_bytes <= budget,
                "insert {i}: {shard_bytes} > {budget}"
            );
        }
    }

    /// At the minimum budget an answer bigger than 1/10 of a shard but
    /// under the 64 KiB floor is still cached.
    #[test]
    fn cutoff_floor_keeps_large_answers_cacheable_at_min_budget() {
        let store = FastCacheStore::with_limits(1_000_000, MIN_MAX_BYTES, 60, 86400, 300);
        let shard_tenth = store.inner.cfg.max_bytes_per_shard / EVICT_DIVISOR;
        let key = txt_key("big.example");
        let entry = big_entry("big.example", 40);
        let charge = charged(&key, &entry);
        assert!(
            charge > shard_tenth && charge < 64 * 1024,
            "{charge} vs {shard_tenth}"
        );
        store.insert(key.clone(), entry);
        assert!(store.lookup(&key).is_some());
    }

    /// Third review: at the minimum budget an entry can exceed 1/10 of its
    /// shard (the 64 KiB cutoff floor). Re-inserting a key whose old entry
    /// is the oldest in its shard (so eviction removes it) must still leave
    /// the shard within budget.
    #[test]
    fn replacing_the_oldest_entry_never_leaves_a_shard_over_budget() {
        let store = FastCacheStore::with_limits(1_000_000, MIN_MAX_BYTES, 60, 86400, 300);
        let budget = store.inner.cfg.max_bytes_per_shard;
        let shard_of = |k: &CacheKey| {
            (store.hash_parts(&k.name, k.rtype, k.rclass) >> SHARD_SHIFT) as usize
                & (NUM_SHARDS - 1)
        };
        let target = txt_key("k.example");
        let shard = shard_of(&target);
        let same_shard = (0..)
            .map(|i| txt_key(&format!("f{i}.example")))
            .filter(|k| shard_of(k) == shard);

        // K: a mid-size entry, the oldest in its shard.
        let mut old = big_entry("k.example", 30);
        old.backdate(100);
        store.insert(target.clone(), old);
        // Fill the shard with small fresh entries to just under budget.
        let bytes = || store.inner.shards[shard].map.read().bytes;
        for key in same_shard {
            if bytes() + 2_000 > budget {
                break;
            }
            store.insert(key, big_entry("f.example", 1));
        }
        // Re-insert K, now bigger than 1/10 of the shard but under the cutoff.
        let new = big_entry("k.example", 60);
        assert!(charged(&target, &new) > budget / EVICT_DIVISOR);
        store.insert(target.clone(), new);
        assert!(store.lookup(&target).is_some());
        assert!(bytes() <= budget, "{} > {budget}", bytes());
    }
}
