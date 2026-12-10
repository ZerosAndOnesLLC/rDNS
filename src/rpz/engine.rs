use super::events::BlockEvents;
use super::policy::{PolicyAction, RpzTrigger, action_from_rdata};
use crate::fasthash::FxBuildHasher;
use crate::protocol::name::{DnsName, Labels};
use crate::protocol::rdata::RData;
use arc_swap::{ArcSwap, ArcSwapOption};
use parking_lot::{Mutex, RwLock};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

/// Per-zone hit counter shared across all rules belonging to the zone.
type ZoneCounter = Arc<AtomicU64>;

/// Snapshot of statistics for a single RPZ zone.
#[derive(Debug, Clone, serde::Serialize)]
pub struct ZoneStat {
    pub name: String,
    pub rules: u64,
    pub hits: u64,
}

/// Persistent record of a loaded zone — survives `clear()` and reloads,
/// keyed by zone name. Holds the source path so [`reload_all`] can rebuild.
#[derive(Clone)]
struct ZoneInfo {
    name: String,
    rules: u64,
    counter: ZoneCounter,
    source_path: Option<PathBuf>,
}

/// Rule payload stored alongside each match key.
/// Hot path: match → counter.fetch_add → return action.
#[derive(Clone)]
struct RuleEntry {
    action: PolicyAction,
    counter: ZoneCounter,
    zone_name: Arc<str>,
}

/// RPZ engine. Cheap to clone — internally `Arc`s.
#[derive(Clone)]
pub struct RpzEngine {
    /// Lock-free hot read path via ArcSwap. Writers serialize on `write_lock`.
    inner: Arc<ArcSwap<RpzState>>,
    write_lock: Arc<Mutex<()>>,
    /// Persistent zone registry. Counters in here outlive the rule state.
    zones: Arc<RwLock<HashMap<String, ZoneInfo>>>,
    /// Optional event sink for live block streaming. Read lock-free on
    /// every hit.
    events: Arc<ArcSwapOption<BlockEvents>>,
}

/// Lowercased wire form of a wildcard base name (labels, no root byte).
/// `Box<[u8]>: Borrow<[u8]>`, and a query name's label-aligned suffix is a
/// contiguous slice of its wire form, so suffixes probe the index without
/// allocating.
type WildcardKey = Box<[u8]>;

/// Rule state swapped atomically on load / reload.
///
/// Matching precedence (see [`RpzEngine::check`]):
///   1. An exact QNAME trigger.
///   2. The most specific `*.base` trigger — the one with the longest base.
///   3. For the same trigger name loaded more than once, exact rules keep
///      the last one loaded and wildcard rules the first.
#[derive(Clone)]
struct RpzState {
    /// Exact QName matches for O(1) lookup.
    exact_rules: HashMap<DnsName, RuleEntry, FxBuildHasher>,
    /// Wildcard rules keyed by base domain (`*.example.com` → `example.com`).
    /// A query probes at most one key per proper suffix of its name.
    wildcard_rules: HashMap<WildcardKey, RuleEntry, FxBuildHasher>,
    /// Wildcard rules as loaded, duplicates included (reported rule count).
    wildcard_total: usize,
    /// Label-count range of the wildcard bases; bounds the suffix probes.
    wild_min_labels: usize,
    wild_max_labels: usize,
}

impl Default for RpzState {
    fn default() -> Self {
        Self {
            exact_rules: HashMap::default(),
            wildcard_rules: HashMap::default(),
            wildcard_total: 0,
            wild_min_labels: usize::MAX,
            wild_max_labels: 0,
        }
    }
}

impl RpzState {
    fn insert_exact(&mut self, name: DnsName, entry: RuleEntry) {
        self.exact_rules.insert(name, entry);
    }

    /// Add a `*.base` rule. The first rule for a base wins, as it did when
    /// wildcards were scanned in load order.
    fn insert_wildcard(&mut self, base: &DnsName, entry: RuleEntry) {
        let key: WildcardKey = base.wire_labels().to_ascii_lowercase().into_boxed_slice();
        let n = base.label_count();
        self.wildcard_total += 1;
        self.wildcard_rules.entry(key).or_insert(entry);
        self.wild_min_labels = self.wild_min_labels.min(n);
        self.wild_max_labels = self.wild_max_labels.max(n);
    }

    fn rule_count(&self) -> usize {
        self.exact_rules.len() + self.wildcard_total
    }

    /// Exact match first, then the most specific wildcard.
    fn lookup(&self, qname: &DnsName) -> Option<&RuleEntry> {
        if let Some(entry) = self.exact_rules.get(qname) {
            return Some(entry);
        }
        if self.wildcard_rules.is_empty() {
            return None;
        }
        // Names off the wire are already lowercase; only a mixed-case name
        // (not produced by the listeners) pays for a lowercased copy.
        if qname.wire_labels().iter().any(u8::is_ascii_uppercase) {
            return self.match_wildcard(qname.to_lowercase().labels());
        }
        self.match_wildcard(qname.labels())
    }

    /// Probe the proper suffixes of `labels` (lowercase), longest first,
    /// limited to the label counts some wildcard base actually has.
    fn match_wildcard(&self, labels: Labels<'_>) -> Option<&RuleEntry> {
        let n = labels.len();
        // A `*.base` trigger matches strictly below `base`: k < n labels.
        let hi = n.checked_sub(1)?.min(self.wild_max_labels);
        let lo = self.wild_min_labels;
        if lo > hi {
            return None;
        }
        (lo..=hi)
            .rev()
            .find_map(|k| self.wildcard_rules.get(labels.suffix(n - k).wire()))
    }
}

impl Default for RpzEngine {
    fn default() -> Self {
        Self::new()
    }
}

/// A DNAME record, or an RRSIG covering a DNAME (type covered is the first
/// two octets of RRSIG rdata).
fn is_dname_or_its_rrsig(rr: &crate::protocol::record::ResourceRecord) -> bool {
    use crate::protocol::record::RecordType;
    match (&rr.rtype, &rr.rdata) {
        (RecordType::DNAME, _) => true,
        (RecordType::RRSIG, RData::Raw { data, .. }) if data.len() >= 2 => {
            RecordType::from(u16::from_be_bytes([data[0], data[1]])) == RecordType::DNAME
        }
        _ => false,
    }
}

/// Most CNAME hops [`RpzEngine::check_chain`] follows (the resolver's own
/// chain limit); data past it is still caught by the owner check.
const MAX_CHAIN_HOPS: usize = 16;

impl RpzEngine {
    pub fn new() -> Self {
        Self {
            inner: Arc::new(ArcSwap::from_pointee(RpzState::default())),
            write_lock: Arc::new(Mutex::new(())),
            zones: Arc::new(RwLock::new(HashMap::new())),
            events: Arc::new(ArcSwapOption::empty()),
        }
    }

    /// Install a [`BlockEvents`] sink. Subsequent matches will be recorded.
    pub fn set_event_sink(&self, sink: BlockEvents) {
        self.events.store(Some(Arc::new(sink)));
    }

    /// Look up (or create) the persistent counter for a zone name.
    fn zone_counter(&self, zone_name: &str) -> ZoneCounter {
        let mut zones = self.zones.write();
        zones
            .entry(zone_name.to_string())
            .or_insert_with(|| ZoneInfo {
                name: zone_name.to_string(),
                rules: 0,
                counter: Arc::new(AtomicU64::new(0)),
                source_path: None,
            })
            .counter
            .clone()
    }

    fn set_zone_meta(&self, zone_name: &str, rules: u64, source_path: Option<PathBuf>) {
        let mut zones = self.zones.write();
        if let Some(info) = zones.get_mut(zone_name) {
            info.rules = rules;
            if source_path.is_some() {
                info.source_path = source_path;
            }
        }
    }

    /// Load an RPZ zone file. Records the path so [`reload_all`] can rebuild.
    pub fn load_zone_file(&self, path: &Path, zone_name: &DnsName) -> anyhow::Result<usize> {
        let content = std::fs::read_to_string(path)?;
        let count = self.load_zone_inner(&content, zone_name, Some(path.to_path_buf()))?;
        tracing::info!(
            zone = %zone_name,
            rules = count,
            path = %path.display(),
            "Loaded RPZ zone"
        );
        Ok(count)
    }

    /// Load RPZ rules from a string (no source path tracked — used by tests).
    pub fn load_zone_str(&self, content: &str, zone_name: &DnsName) -> anyhow::Result<usize> {
        self.load_zone_inner(content, zone_name, None)
    }

    fn load_zone_inner(
        &self,
        content: &str,
        zone_name: &DnsName,
        source_path: Option<PathBuf>,
    ) -> anyhow::Result<usize> {
        let zone_name_str = zone_name.to_dotted();
        let counter = self.zone_counter(&zone_name_str);
        let zone_arc: Arc<str> = Arc::from(zone_name_str.as_str());

        let (new_exact, new_wildcards) = parse_rpz(content, zone_name, &counter, &zone_arc);
        let count = new_exact.len() + new_wildcards.len();

        // Serialize writers; copy-on-write the state and atomic-swap.
        let _g = self.write_lock.lock();
        let mut next: RpzState = (**self.inner.load()).clone();
        for (name, entry) in new_exact {
            next.insert_exact(name, entry);
        }
        for (base, entry) in new_wildcards {
            next.insert_wildcard(&base, entry);
        }
        self.inner.store(Arc::new(next));

        self.set_zone_meta(&zone_name_str, count as u64, source_path);
        Ok(count)
    }

    /// Rebuild the entire RPZ state from disk by re-reading every zone whose
    /// `source_path` is known. Counters and zone registry are preserved.
    /// Returns total rule count after reload.
    pub fn reload_all(&self) -> anyhow::Result<usize> {
        let pairs: Vec<(PathBuf, String, ZoneCounter)> = {
            let zones = self.zones.read();
            zones
                .values()
                .filter_map(|z| {
                    z.source_path
                        .clone()
                        .map(|p| (p, z.name.clone(), z.counter.clone()))
                })
                .collect()
        };

        let mut next = RpzState::default();
        let mut totals: Vec<(String, u64)> = Vec::with_capacity(pairs.len());

        for (path, zone_name_str, counter) in pairs {
            let content = match std::fs::read_to_string(&path) {
                Ok(c) => c,
                Err(e) => {
                    tracing::error!(zone = %zone_name_str, path = %path.display(), error = %e, "Reload: failed to read zone file");
                    continue;
                }
            };
            let zone_name = DnsName::from_str(zone_name_str.trim_end_matches('.'))
                .unwrap_or_else(|_| DnsName::root());
            let zone_arc: Arc<str> = Arc::from(zone_name_str.as_str());
            let (exact, wild) = parse_rpz(&content, &zone_name, &counter, &zone_arc);
            let z_total = (exact.len() + wild.len()) as u64;
            for (k, v) in exact {
                next.insert_exact(k, v);
            }
            for (base, entry) in wild {
                next.insert_wildcard(&base, entry);
            }
            totals.push((zone_name_str, z_total));
        }

        let total: usize = next.rule_count();

        let _g = self.write_lock.lock();
        self.inner.store(Arc::new(next));

        // Update per-zone rule counts.
        {
            let mut zones = self.zones.write();
            for z in zones.values_mut() {
                z.rules = 0;
            }
            for (name, n) in totals {
                if let Some(z) = zones.get_mut(&name) {
                    z.rules = n;
                }
            }
        }

        tracing::info!(rules = total, "RPZ state reloaded");
        Ok(total)
    }

    /// Check a query name against all RPZ rules.
    /// On match: bump zone counter, record event, return cloned action.
    ///
    /// Precedence: an exact trigger beats any wildcard; among wildcards the
    /// most specific base wins (`*.sub.example.com` over `*.example.com`
    /// for `a.sub.example.com`), regardless of load order. Cost is one hash
    /// probe for the exact map plus at most one per proper suffix of the
    /// name, independent of the number of rules.
    pub fn check(&self, qname: &DnsName) -> Option<PolicyAction> {
        let state = self.inner.load();
        let entry = state.lookup(qname)?;
        entry.counter.fetch_add(1, Ordering::Relaxed);
        self.notify(qname, &entry.action, &entry.zone_name);
        Some(entry.action.clone())
    }

    /// Apply QNAME policy to the other names an answer leads to (RPZ: a
    /// QNAME trigger matches any name in the CNAME / DNAME chain, not just
    /// the query name). Checks every name on the chain the resolver itself
    /// follows (DNAME-aware, see [`chain_names`]), including a final target
    /// with no data of the queried type, then the owner of every other
    /// answer record, so data for a listed name is never served whatever the
    /// chain records claim. Returns the action of the first listed name,
    /// counted and logged against the query name.
    ///
    /// Not checked: the query name itself (the caller has), and a DNAME and
    /// the RRSIG covering it at their owner — a DNAME's owner sits above the
    /// names the answer is for (other data at that owner is checked). For
    /// CNAME and ANY queries the chain is not followed, as the resolver
    /// doesn't chase them: the answer is the alias record; any target data
    /// it does carry is still caught by the owner check.
    ///
    /// `None` when no rules are loaded, when nothing matches, or when
    /// `qname` itself is PASSTHRU (exempt: its answer is never rewritten).
    /// A PASSTHRU name later in the chain also ends the check.
    ///
    /// Cost on a cache hit: nothing beyond one scan of the answer unless
    /// rules are loaded and the answer has an alias or another owner; then
    /// one rule lookup per distinct name, allocation-free for CNAME chains.
    ///
    /// [`chain_names`]: crate::resolver::recursive::chain_names
    pub fn check_chain(
        &self,
        qname: &DnsName,
        qtype: crate::protocol::record::RecordType,
        answers: &[crate::protocol::record::ResourceRecord],
    ) -> Option<PolicyAction> {
        use crate::protocol::record::RecordType;
        let state = self.inner.load();
        if state.rule_count() == 0 {
            return None;
        }
        // Like the resolver, which never chases CNAME or ANY: their answer
        // is the alias record, not the target's data.
        let follow = !matches!(qtype, RecordType::CNAME | RecordType::ANY);
        let mut has_dname = false;
        let mut leads_elsewhere = false;
        for rr in answers {
            has_dname |= rr.rtype == RecordType::DNAME;
            leads_elsewhere |= rr.name != *qname || (follow && rr.rtype == RecordType::CNAME);
        }
        if !leads_elsewhere {
            return None;
        }
        if state
            .lookup(qname)
            .is_some_and(|e| e.action == PolicyAction::Passthru)
        {
            return None;
        }

        // DNAMEs are rare: follow them exactly as the resolver does (this
        // allocates). Plain CNAME chains are walked by reference.
        let dname_walk = has_dname.then(|| crate::resolver::recursive::chain_names(answers, qname));
        let dname_owners: &[DnsName] = dname_walk.as_ref().map_or(&[], |(_, o)| o.as_slice());
        let mut seen: Vec<&DnsName> = Vec::new();
        let check = |name: &DnsName| state.lookup(name).map(|e| (e, name.clone()));

        let mut found = None;
        if follow {
            match &dname_walk {
                Some((chain, _)) => {
                    for name in chain.iter().skip(1) {
                        if let Some(hit) = check(name) {
                            found = Some(hit);
                            break;
                        }
                    }
                }
                None => {
                    let mut cur = qname;
                    for _ in 0..MAX_CHAIN_HOPS {
                        let Some(target) = answers.iter().find_map(|rr| match &rr.rdata {
                            RData::CNAME(t) if rr.rtype == RecordType::CNAME && rr.name == *cur => {
                                Some(t)
                            }
                            _ => None,
                        }) else {
                            break;
                        };
                        if target == qname || seen.contains(&target) {
                            break; // a loop
                        }
                        if let Some(hit) = check(target) {
                            found = Some(hit);
                            break;
                        }
                        seen.push(target);
                        cur = target;
                    }
                }
            }
        }
        if found.is_none() {
            let mut prev: Option<&DnsName> = None;
            for rr in answers {
                let name = &rr.name;
                if name == qname {
                    continue;
                }
                // At a DNAME owner only the DNAME and its RRSIG are exempt;
                // any other record there is data and is checked.
                if dname_owners.contains(name) && is_dname_or_its_rrsig(rr) {
                    continue;
                }
                // Records of one RRset are adjacent: look each owner up once.
                if prev == Some(name) {
                    continue;
                }
                prev = Some(name);
                if seen.contains(&name) {
                    continue;
                }
                if let Some(hit) = check(name) {
                    found = Some(hit);
                    break;
                }
            }
        }
        let (entry, matched) = found?;
        entry.counter.fetch_add(1, Ordering::Relaxed);
        tracing::debug!(%qname, %matched, "RPZ match on answer chain");
        self.notify(qname, &entry.action, &entry.zone_name);
        Some(entry.action.clone())
    }

    fn notify(&self, qname: &DnsName, action: &PolicyAction, zone: &Arc<str>) {
        let guard = self.events.load();
        let Some(events) = guard.as_ref() else { return };
        let action_str = match action {
            PolicyAction::NxDomain => "nxdomain",
            PolicyAction::NoData => "nodata",
            PolicyAction::Passthru => "passthru",
            PolicyAction::Drop => "drop",
            PolicyAction::RedirectA(_)
            | PolicyAction::RedirectAAAA(_)
            | PolicyAction::RedirectCname(_) => "redirect",
        };
        let ts = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_millis() as u64)
            .unwrap_or(0);
        events.record(ts, qname, action_str, zone);
    }

    pub fn rule_count(&self) -> usize {
        self.inner.load().rule_count()
    }

    pub fn zone_count(&self) -> usize {
        self.zones.read().len()
    }

    pub fn zone_stats(&self) -> Vec<ZoneStat> {
        let zones = self.zones.read();
        let mut out: Vec<ZoneStat> = zones
            .values()
            .map(|z| ZoneStat {
                name: z.name.clone(),
                rules: z.rules,
                hits: z.counter.load(Ordering::Relaxed),
            })
            .collect();
        out.sort_by(|a, b| a.name.cmp(&b.name));
        out
    }

    pub fn total_hits(&self) -> u64 {
        self.zones
            .read()
            .values()
            .map(|z| z.counter.load(Ordering::Relaxed))
            .sum()
    }

    pub fn clear(&self) {
        let _g = self.write_lock.lock();
        self.inner.store(Arc::new(RpzState::default()));
        let mut zones = self.zones.write();
        for z in zones.values_mut() {
            z.rules = 0;
        }
    }

    pub fn reset_counters(&self) {
        for z in self.zones.read().values() {
            z.counter.store(0, Ordering::Relaxed);
        }
    }
}

/// Parsed RPZ rules as (exact, wildcard) lists.
type ParsedRules = (Vec<(DnsName, RuleEntry)>, Vec<(DnsName, RuleEntry)>);

fn parse_rpz(
    content: &str,
    zone_name: &DnsName,
    counter: &ZoneCounter,
    zone_arc: &Arc<str>,
) -> ParsedRules {
    let zone_suffix = format!(".{}", zone_name.to_dotted().trim_end_matches('.'));
    let mut exact = Vec::new();
    let mut wild = Vec::new();

    for line in content.lines() {
        let line = line.split(';').next().unwrap_or("").trim();
        if line.is_empty() || line.starts_with('$') {
            continue;
        }

        let tokens: Vec<&str> = line.split_whitespace().collect();
        if tokens.len() < 3 {
            continue;
        }

        if tokens.iter().any(|t| t.eq_ignore_ascii_case("SOA"))
            || tokens.iter().enumerate().any(|(i, t)| {
                i > 0 && t.eq_ignore_ascii_case("NS") && !tokens[0].eq_ignore_ascii_case("NS")
            })
        {
            continue;
        }

        let owner = tokens[0];
        let (rtype_idx, _rtype) = tokens
            .iter()
            .enumerate()
            .skip(1)
            .find(|(_, t)| matches!(t.to_uppercase().as_str(), "CNAME" | "A" | "AAAA" | "TXT"))
            .unwrap_or((0, &""));

        if rtype_idx == 0 || rtype_idx + 1 >= tokens.len() {
            continue;
        }

        let rtype_str = tokens[rtype_idx].to_uppercase();
        let rdata_str = tokens[rtype_idx + 1];

        let trigger_name = if owner == "@" {
            continue;
        } else if owner.ends_with(&zone_suffix) {
            owner.strip_suffix(&zone_suffix).unwrap_or(owner)
        } else {
            owner
        };

        let trigger = if let Some(stripped) = trigger_name.strip_prefix("*.") {
            let name = DnsName::from_str(stripped)
                .unwrap_or_else(|_| DnsName::from_str("invalid.").unwrap());
            RpzTrigger::QNameWildcard(name)
        } else {
            let name = DnsName::from_str(trigger_name)
                .unwrap_or_else(|_| DnsName::from_str("invalid.").unwrap());
            RpzTrigger::QName(name)
        };

        let action = match rtype_str.as_str() {
            "CNAME" => {
                let target = DnsName::from_str(rdata_str)
                    .unwrap_or_else(|_| DnsName::from_str(".").unwrap());
                action_from_rdata(&RData::CNAME(target))
            }
            "A" => match rdata_str.parse() {
                Ok(ip) => PolicyAction::RedirectA(ip),
                Err(_) => continue,
            },
            "AAAA" => match rdata_str.parse() {
                Ok(ip) => PolicyAction::RedirectAAAA(ip),
                Err(_) => continue,
            },
            _ => continue,
        };

        let entry = RuleEntry {
            action,
            counter: counter.clone(),
            zone_name: zone_arc.clone(),
        };

        match trigger {
            RpzTrigger::QName(name) => exact.push((name, entry)),
            RpzTrigger::QNameWildcard(name) => wild.push((name, entry)),
        }
    }

    (exact, wild)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_rpz_load_and_check() {
        let engine = RpzEngine::new();
        let zone_name = DnsName::from_str("rpz.local").unwrap();

        let rpz_content = r#"
$TTL 300
@   SOA localhost. admin.localhost. 1 3600 900 604800 300
@   NS  localhost.
ads.example.com CNAME .
*.tracking.com CNAME .
malware.com A 127.0.0.1
safe.tracking.com CNAME rpz-passthru.
"#;

        let count = engine.load_zone_str(rpz_content, &zone_name).unwrap();
        assert_eq!(count, 4);

        assert_eq!(
            engine.check(&DnsName::from_str("ads.example.com").unwrap()),
            Some(PolicyAction::NxDomain)
        );
        assert_eq!(
            engine.check(&DnsName::from_str("foo.tracking.com").unwrap()),
            Some(PolicyAction::NxDomain)
        );
        assert_eq!(
            engine.check(&DnsName::from_str("malware.com").unwrap()),
            Some(PolicyAction::RedirectA(std::net::Ipv4Addr::new(
                127, 0, 0, 1
            )))
        );
        assert_eq!(
            engine.check(&DnsName::from_str("safe.tracking.com").unwrap()),
            Some(PolicyAction::Passthru)
        );
        assert_eq!(
            engine.check(&DnsName::from_str("clean.example.com").unwrap()),
            None
        );
    }

    fn n(s: &str) -> DnsName {
        DnsName::from_str(s).unwrap()
    }

    #[test]
    fn test_wildcard_matches_strictly_below_base() {
        let engine = RpzEngine::new();
        engine
            .load_zone_str("*.example.com CNAME .\n", &n("rpz.local"))
            .unwrap();
        assert_eq!(
            engine.check(&n("a.example.com")),
            Some(PolicyAction::NxDomain)
        );
        assert_eq!(
            engine.check(&n("deep.a.b.example.com")),
            Some(PolicyAction::NxDomain)
        );
        assert_eq!(engine.check(&n("example.com")), None);
        assert_eq!(engine.check(&n("com")), None);
        assert_eq!(engine.check(&n(".")), None);
        assert_eq!(engine.check(&n("notexample.com")), None);
        assert_eq!(engine.check(&n("example.com.evil")), None);
    }

    #[test]
    fn test_exact_beats_wildcard_and_passthru() {
        let engine = RpzEngine::new();
        engine
            .load_zone_str(
                "*.tracking.com CNAME .\n\
                 safe.tracking.com CNAME rpz-passthru.\n\
                 *.safe.tracking.com CNAME *.\n",
                &n("rpz.local"),
            )
            .unwrap();
        assert_eq!(
            engine.check(&n("safe.tracking.com")),
            Some(PolicyAction::Passthru)
        );
        assert_eq!(
            engine.check(&n("x.tracking.com")),
            Some(PolicyAction::NxDomain)
        );
        assert_eq!(
            engine.check(&n("x.safe.tracking.com")),
            Some(PolicyAction::NoData)
        );
    }

    /// Most specific wildcard wins, whatever the load order (the old linear
    /// scan returned whichever matching rule was loaded first).
    #[test]
    fn test_most_specific_wildcard_wins() {
        let a = PolicyAction::RedirectA(std::net::Ipv4Addr::new(10, 0, 0, 1));
        for content in [
            "*.example.com CNAME .\n*.sub.example.com A 10.0.0.1\n",
            "*.sub.example.com A 10.0.0.1\n*.example.com CNAME .\n",
        ] {
            let engine = RpzEngine::new();
            engine.load_zone_str(content, &n("rpz.local")).unwrap();
            assert_eq!(engine.check(&n("a.sub.example.com")), Some(a.clone()));
            assert_eq!(engine.check(&n("x.y.sub.example.com")), Some(a.clone()));
            assert_eq!(
                engine.check(&n("sub.example.com")),
                Some(PolicyAction::NxDomain)
            );
            assert_eq!(
                engine.check(&n("other.example.com")),
                Some(PolicyAction::NxDomain)
            );
        }
    }

    #[test]
    fn test_duplicate_triggers_and_zone_order() {
        let engine = RpzEngine::new();
        let first = n("first.local");
        let second = n("second.local");
        engine
            .load_zone_str("*.dup.com CNAME .\nexact.com CNAME .\n", &first)
            .unwrap();
        engine
            .load_zone_str("*.dup.com CNAME *.\nexact.com CNAME *.\n", &second)
            .unwrap();
        // Same wildcard base: the first loaded wins (as with the old scan).
        assert_eq!(engine.check(&n("x.dup.com")), Some(PolicyAction::NxDomain));
        // Same exact name: the last loaded wins (HashMap insert, unchanged).
        assert_eq!(engine.check(&n("exact.com")), Some(PolicyAction::NoData));
        // The hit is attributed to the zone owning the winning rule.
        let stats = engine.zone_stats();
        let hits = |z: &str| stats.iter().find(|s| s.name == z).unwrap().hits;
        assert_eq!(hits("first.local."), 1);
        assert_eq!(hits("second.local."), 1);
        // Duplicates still count as loaded rules.
        assert_eq!(engine.rule_count(), 3);
    }

    #[test]
    fn test_wildcard_match_is_case_insensitive() {
        let engine = RpzEngine::new();
        engine
            .load_zone_str("*.Example.COM CNAME .\nExact.Com CNAME .\n", &n("z.local"))
            .unwrap();
        // Every constructor but this one lowercases; build "WWW.eXample.com".
        let wire = b"\x03WWW\x07eXample\x03com\x00";
        let (mixed, _) = DnsName::decode_preserving_case(wire, 0).unwrap();
        assert_eq!(&mixed.labels()[0], b"WWW");
        assert_eq!(engine.check(&mixed), Some(PolicyAction::NxDomain));
        assert_eq!(engine.check(&n("exact.com")), Some(PolicyAction::NxDomain));
        let (mixed_exact, _) = DnsName::decode_preserving_case(b"\x05EXACT\x03cOm\x00", 0).unwrap();
        assert_eq!(engine.check(&mixed_exact), Some(PolicyAction::NxDomain));
    }

    #[test]
    fn test_root_wildcard_matches_everything_below_root() {
        let engine = RpzEngine::new();
        engine.load_zone_str("*. CNAME .\n", &n("z.local")).unwrap();
        assert_eq!(engine.rule_count(), 1);
        assert_eq!(engine.check(&n("com")), Some(PolicyAction::NxDomain));
        assert_eq!(engine.check(&n("a.b.com")), Some(PolicyAction::NxDomain));
        assert_eq!(engine.check(&n(".")), None);
    }

    /// Without nested wildcard bases, the index agrees with the old linear
    /// scan (exact first, then any wildcard whose base is a proper suffix).
    #[test]
    fn test_index_agrees_with_linear_scan() {
        let mut content = String::new();
        let mut bases = Vec::new();
        let mut exact = Vec::new();
        for i in 0..200 {
            content.push_str(&format!("*.w{i}.example{} CNAME .\n", i % 7));
            bases.push(n(&format!("w{i}.example{}", i % 7)));
            content.push_str(&format!("e{i}.example{} CNAME *.\n", i % 5));
            exact.push(n(&format!("e{i}.example{}", i % 5)));
        }
        let engine = RpzEngine::new();
        engine.load_zone_str(&content, &n("z.local")).unwrap();
        let linear = |q: &DnsName| -> Option<PolicyAction> {
            if exact.contains(q) {
                return Some(PolicyAction::NoData);
            }
            bases
                .iter()
                .any(|b| q.is_subdomain_of(b) && q != b)
                .then_some(PolicyAction::NxDomain)
        };
        for i in 0..250 {
            for q in [
                format!("w{i}.example{}", i % 7),
                format!("x.w{i}.example{}", i % 7),
                format!("x.y.w{i}.example{}", i % 3),
                format!("e{i}.example{}", i % 5),
                format!("sub.e{i}.example{}", i % 5),
                format!("e{i}.example{}", i % 2),
            ] {
                let q = n(&q);
                assert_eq!(engine.check(&q), linear(&q), "{q}");
            }
        }
    }

    /// 100k wildcard rules must not make the no-match path linear.
    #[test]
    fn test_many_wildcards_non_matching_query_is_fast() {
        let mut content = String::with_capacity(100_000 * 32);
        for i in 0..100_000 {
            content.push_str(&format!("*.blocked{i}.example.net CNAME .\n"));
        }
        let engine = RpzEngine::new();
        engine.load_zone_str(&content, &n("big.local")).unwrap();
        assert_eq!(engine.rule_count(), 100_000);

        let miss = n("www.some.clean-domain.example.org");
        let hit = n("ads.blocked99999.example.net");
        let start = std::time::Instant::now();
        for _ in 0..10_000 {
            assert!(engine.check(&miss).is_none());
        }
        let elapsed = start.elapsed();
        assert!(
            elapsed < std::time::Duration::from_millis(500),
            "10k non-matching checks took {elapsed:?}"
        );
        assert_eq!(engine.check(&hit), Some(PolicyAction::NxDomain));
    }

    #[test]
    fn test_per_zone_hit_counters() {
        let engine = RpzEngine::new();
        let ads = DnsName::from_str("ads.local").unwrap();
        let mal = DnsName::from_str("mal.local").unwrap();

        engine
            .load_zone_str("a.example.com CNAME .\n", &ads)
            .unwrap();
        engine
            .load_zone_str("b.example.com CNAME .\n*.tracker.com CNAME .\n", &mal)
            .unwrap();

        engine.check(&DnsName::from_str("a.example.com").unwrap());
        engine.check(&DnsName::from_str("b.example.com").unwrap());
        engine.check(&DnsName::from_str("x.tracker.com").unwrap());
        engine.check(&DnsName::from_str("y.tracker.com").unwrap());
        engine.check(&DnsName::from_str("nope.example.com").unwrap());

        let stats = engine.zone_stats();
        assert_eq!(stats.len(), 2);
        let ads_stat = stats.iter().find(|s| s.name == "ads.local.").unwrap();
        let mal_stat = stats.iter().find(|s| s.name == "mal.local.").unwrap();
        assert_eq!(ads_stat.hits, 1);
        assert_eq!(ads_stat.rules, 1);
        assert_eq!(mal_stat.hits, 3);
        assert_eq!(mal_stat.rules, 2);
        assert_eq!(engine.total_hits(), 4);
    }

    #[test]
    fn test_counters_persist_across_clear() {
        let engine = RpzEngine::new();
        let zone = DnsName::from_str("test.zone").unwrap();
        engine
            .load_zone_str("blocked.com CNAME .\n", &zone)
            .unwrap();
        engine.check(&DnsName::from_str("blocked.com").unwrap());
        engine.check(&DnsName::from_str("blocked.com").unwrap());
        assert_eq!(engine.total_hits(), 2);

        engine.clear();
        assert_eq!(engine.rule_count(), 0);
        let stats = engine.zone_stats();
        assert_eq!(stats.len(), 1);
        assert_eq!(stats[0].rules, 0);
        assert_eq!(stats[0].hits, 2);

        engine
            .load_zone_str("blocked.com CNAME .\n", &zone)
            .unwrap();
        engine.check(&DnsName::from_str("blocked.com").unwrap());
        assert_eq!(engine.total_hits(), 3);
    }

    #[test]
    fn test_reload_all_from_files() {
        let engine = RpzEngine::new();
        let dir = tempdir();
        let zone_path = dir.join("test.rpz");
        std::fs::write(&zone_path, "blocked.com CNAME .\n").unwrap();
        let zone_name = DnsName::from_str("file.test").unwrap();
        engine.load_zone_file(&zone_path, &zone_name).unwrap();
        assert_eq!(engine.rule_count(), 1);

        // Bump counter so we can confirm it survives reload.
        engine.check(&DnsName::from_str("blocked.com").unwrap());
        assert_eq!(engine.total_hits(), 1);

        // Edit on disk → reload → rules update, counters retained.
        std::fs::write(&zone_path, "blocked.com CNAME .\nalso.com CNAME .\n").unwrap();
        let total = engine.reload_all().unwrap();
        assert_eq!(total, 2);
        assert_eq!(engine.total_hits(), 1);
        assert!(
            engine
                .check(&DnsName::from_str("also.com").unwrap())
                .is_some()
        );
        assert_eq!(engine.total_hits(), 2);

        std::fs::remove_dir_all(dir).ok();
    }

    fn tempdir() -> std::path::PathBuf {
        let p = std::env::temp_dir().join(format!(
            "rdns-rpz-test-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&p).unwrap();
        p
    }

    #[test]
    fn test_event_sink_records_block() {
        let engine = RpzEngine::new();
        let sink = BlockEvents::new();
        engine.set_event_sink(sink.clone());
        let z = DnsName::from_str("z.local").unwrap();
        engine.load_zone_str("blocked.com CNAME .\n", &z).unwrap();
        engine.check(&DnsName::from_str("blocked.com").unwrap());
        let recent = sink.recent(10);
        assert_eq!(recent.len(), 1);
        assert_eq!(recent[0].qname(), "blocked.com.");
        assert_eq!(recent[0].action, "nxdomain");
        assert_eq!(&*recent[0].zone, "z.local.");
    }

    fn cname(owner: &str, target: &str) -> crate::protocol::record::ResourceRecord {
        crate::protocol::record::ResourceRecord {
            name: n(owner),
            rtype: crate::protocol::record::RecordType::CNAME,
            rclass: crate::protocol::record::RecordClass::IN,
            ttl: 300,
            rdata: RData::CNAME(n(target)),
        }
    }

    fn a(owner: &str) -> crate::protocol::record::ResourceRecord {
        crate::protocol::record::ResourceRecord {
            name: n(owner),
            rtype: crate::protocol::record::RecordType::A,
            rclass: crate::protocol::record::RecordClass::IN,
            ttl: 300,
            rdata: RData::A(std::net::Ipv4Addr::new(192, 0, 2, 1)),
        }
    }

    /// GHSA-wg8q-mghj-jxj2: a blocked name must not be reachable through a
    /// CNAME from an unlisted one, at any depth of the chain.
    #[test]
    fn check_chain_matches_cname_targets() {
        let engine = RpzEngine::new();
        engine
            .load_zone_str(
                "blocked.test CNAME .\n*.ads.test CNAME *.\nok.test CNAME rpz-passthru.\n",
                &n("rpz.local"),
            )
            .unwrap();

        let direct = [cname("alias.test", "blocked.test"), a("blocked.test")];
        assert_eq!(
            engine.check_chain(&n("alias.test"), A, &direct),
            Some(PolicyAction::NxDomain)
        );

        let deep = [
            cname("a.test", "b.test"),
            cname("b.test", "x.ads.test"),
            a("x.ads.test"),
        ];
        assert_eq!(
            engine.check_chain(&n("a.test"), A, &deep),
            Some(PolicyAction::NoData)
        );

        // Unlisted chain, no CNAME at all, and a loop: no action.
        let clean = [cname("c.test", "d.test"), a("d.test")];
        assert_eq!(engine.check_chain(&n("c.test"), A, &clean), None);
        assert_eq!(
            engine.check_chain(&n("blocked.test"), A, &[a("blocked.test")]),
            None
        );
        let looped = [cname("l1.test", "l2.test"), cname("l2.test", "l1.test")];
        assert_eq!(engine.check_chain(&n("l1.test"), A, &looped), None);

        // A PASSTHRU query name exempts its whole answer.
        let exempt = [cname("ok.test", "blocked.test"), a("blocked.test")];
        assert_eq!(engine.check_chain(&n("ok.test"), A, &exempt), None);
    }

    const A: crate::protocol::record::RecordType = crate::protocol::record::RecordType::A;

    fn rr(owner: &str, rtype: u16, rdata: RData) -> crate::protocol::record::ResourceRecord {
        crate::protocol::record::ResourceRecord {
            name: n(owner),
            rtype: crate::protocol::record::RecordType::from(rtype),
            rclass: crate::protocol::record::RecordClass::IN,
            ttl: 300,
            rdata,
        }
    }

    fn engine_with(rules: &str) -> RpzEngine {
        let engine = RpzEngine::new();
        engine.load_zone_str(rules, &n("rpz.local")).unwrap();
        engine
    }

    /// Second review: an exact rule on a DNAME's owner must not apply to
    /// names below it, whether or not the DNAME's RRSIG is in the answer
    /// (cached signed data keeps it; the fresh non-DO path strips it).
    #[test]
    fn dname_owner_is_not_checked_even_with_its_rrsig() {
        let engine = engine_with("d.example.test CNAME .\n");
        let unsigned = vec![
            rr("d.example.test", 39, RData::DNAME(n("tgt.example.test"))),
            cname("x.d.example.test", "x.tgt.example.test"),
            a("x.tgt.example.test"),
        ];
        let mut signed = unsigned.clone();
        signed.insert(
            1,
            rr(
                "d.example.test",
                46,
                RData::Raw {
                    type_code: 46,
                    data: vec![0, 39, 8, 3],
                },
            ),
        );
        assert_eq!(
            engine.check_chain(&n("x.d.example.test"), A, &unsigned),
            None
        );
        assert_eq!(engine.check_chain(&n("x.d.example.test"), A, &signed), None);
    }

    /// Second review: a chain that reaches a listed name with no data of
    /// the queried type still gets that name's action, like asking for the
    /// listed name directly would. An explicit CNAME query does not: its
    /// answer is the alias record, and no data of the target is served.
    #[test]
    fn chain_end_without_data_gets_the_action() {
        let engine = engine_with("blocked.test A 192.0.2.53\n");
        let nodata = vec![cname("alias.test", "blocked.test")];
        let aaaa = crate::protocol::record::RecordType::AAAA;
        let cname_q = crate::protocol::record::RecordType::CNAME;
        assert_eq!(
            engine.check_chain(&n("alias.test"), aaaa, &nodata),
            Some(PolicyAction::RedirectA(std::net::Ipv4Addr::new(
                192, 0, 2, 53
            )))
        );
        assert_eq!(engine.check_chain(&n("alias.test"), cname_q, &nodata), None);
    }

    /// The owner check alone: a listed name's data served off the chain
    /// (a record the chain doesn't reach) is still caught.
    #[test]
    fn listed_owner_off_the_chain_is_caught() {
        let engine = engine_with("blocked.test CNAME .\n");
        let stray = vec![
            cname("alias.test", "other.test"),
            a("other.test"),
            a("blocked.test"),
        ];
        assert_eq!(
            engine.check_chain(&n("alias.test"), A, &stray),
            Some(PolicyAction::NxDomain)
        );
    }

    /// The chain walk alone: a CNAME chain to a listed name whose data is
    /// owned by a later, unlisted alias target is caught at the listed hop.
    #[test]
    fn listed_name_mid_chain_is_caught() {
        let engine = engine_with("mid.test CNAME .\n");
        // alias -> mid -> end; only "end" owns data, "mid" owns the CNAME.
        let chain = vec![
            cname("alias.test", "mid.test"),
            cname("mid.test", "end.test"),
            a("end.test"),
        ];
        assert_eq!(
            engine.check_chain(&n("alias.test"), A, &chain),
            Some(PolicyAction::NxDomain)
        );
    }

    /// Third review: ANY is not chased by the resolver, like CNAME, so an
    /// ANY answer holding only the alias record is not rewritten; target
    /// data in an ANY answer is still caught by the owner check.
    #[test]
    fn any_query_is_not_followed_but_target_data_is_caught() {
        let engine = engine_with("blocked.test CNAME .\n");
        let any = crate::protocol::record::RecordType::ANY;
        let alias_only = vec![cname("alias.test", "blocked.test")];
        assert_eq!(engine.check_chain(&n("alias.test"), any, &alias_only), None);
        let with_data = vec![cname("alias.test", "blocked.test"), a("blocked.test")];
        assert_eq!(
            engine.check_chain(&n("alias.test"), any, &with_data),
            Some(PolicyAction::NxDomain)
        );
    }

    /// Third review: only the DNAME (and an RRSIG covering it) is exempt at
    /// a DNAME owner; other data owned by a listed DNAME owner is caught.
    #[test]
    fn other_data_at_a_listed_dname_owner_is_caught() {
        let engine = engine_with("d.example.test CNAME .\n");
        let answers = vec![
            rr("d.example.test", 39, RData::DNAME(n("tgt.example.test"))),
            rr(
                "d.example.test",
                46,
                RData::Raw {
                    type_code: 46,
                    data: vec![0, 39, 8, 3],
                },
            ),
            cname("x.d.example.test", "x.tgt.example.test"),
            a("x.tgt.example.test"),
            a("d.example.test"),
        ];
        assert_eq!(
            engine.check_chain(&n("x.d.example.test"), A, &answers),
            Some(PolicyAction::NxDomain)
        );
        // An RRSIG at the owner covering something else is data too.
        let other_sig = vec![
            rr("d.example.test", 39, RData::DNAME(n("tgt.example.test"))),
            cname("x.d.example.test", "x.tgt.example.test"),
            a("x.tgt.example.test"),
            rr(
                "d.example.test",
                46,
                RData::Raw {
                    type_code: 46,
                    data: vec![0, 1, 8, 3],
                },
            ),
        ];
        assert_eq!(
            engine.check_chain(&n("x.d.example.test"), A, &other_sig),
            Some(PolicyAction::NxDomain)
        );
    }
}
