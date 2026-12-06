//! Resolver and DNSSEC counters (plan Phase 6) for the Prometheus endpoint
//! and `rdns-control dnssec-status`. Plain relaxed atomics: recording is a
//! handful of uncontended increments on the miss path, never on cache
//! hits.

use crate::dnssec::ValidationStatus;
use crate::resolver::context::Budget;
use std::fmt::Write;
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
use std::time::Duration;

/// EDE info codes counted individually for Bogus answers (RFC 8914);
/// anything else is counted as "other".
pub const EDE_CODES: [u16; 10] = [1, 2, 5, 6, 7, 8, 9, 10, 12, 27];

/// Upper bounds (seconds) of the validation latency histogram buckets.
const LATENCY_BUCKETS: [f64; 9] = [0.0005, 0.001, 0.005, 0.01, 0.05, 0.1, 0.5, 1.0, 5.0];

const STATUSES: [(ValidationStatus, &str); 4] = [
    (ValidationStatus::Secure, "secure"),
    (ValidationStatus::Insecure, "insecure"),
    (ValidationStatus::Bogus, "bogus"),
    (ValidationStatus::Indeterminate, "indeterminate"),
];

const BUDGETS: [(Budget, &str); 4] = [
    (Budget::UpstreamQueries, "upstream_queries"),
    (Budget::Verifications, "verifications"),
    (Budget::Nsec3Hashes, "nsec3_hashes"),
    (Budget::Deadline, "deadline"),
];

#[derive(Default)]
pub struct ResolverMetrics {
    validations: [AtomicU64; 4],
    bogus_by_ede: [AtomicU64; EDE_CODES.len() + 1],
    latency_buckets: [AtomicU64; LATENCY_BUCKETS.len()],
    latency_count: AtomicU64,
    latency_sum_us: AtomicU64,
    budgets: [AtomicU64; 4],
    forward_zone_bogus: AtomicU64,
}

/// Key cache figures, read from the validator at render time.
#[derive(Debug, Clone, Copy, Default, serde::Serialize)]
pub struct KeyCacheStats {
    pub entries: u64,
    pub hits: u64,
    pub misses: u64,
}

/// A point-in-time copy, for `rdns-control`.
#[derive(Debug, Clone, Default, serde::Serialize)]
pub struct MetricsSnapshot {
    pub validations: Vec<(&'static str, u64)>,
    pub bogus_by_ede: Vec<(String, u64)>,
    pub validation_count: u64,
    pub validation_avg_ms: f64,
    pub budget_exhausted: Vec<(&'static str, u64)>,
    pub forward_zone_bogus: u64,
}

fn status_index(status: ValidationStatus) -> usize {
    STATUSES
        .iter()
        .position(|(s, _)| *s == status)
        .unwrap_or(STATUSES.len() - 1)
}

impl ResolverMetrics {
    /// One fresh answer validated.
    pub fn record_validation(&self, status: ValidationStatus, ede: Option<u16>, took: Duration) {
        self.validations[status_index(status)].fetch_add(1, Relaxed);
        if status == ValidationStatus::Bogus {
            let i = ede
                .and_then(|c| EDE_CODES.iter().position(|&k| k == c))
                .unwrap_or(EDE_CODES.len());
            self.bogus_by_ede[i].fetch_add(1, Relaxed);
        }
        let secs = took.as_secs_f64();
        for (i, bound) in LATENCY_BUCKETS.iter().enumerate() {
            if secs <= *bound {
                self.latency_buckets[i].fetch_add(1, Relaxed);
            }
        }
        self.latency_count.fetch_add(1, Relaxed);
        self.latency_sum_us
            .fetch_add(took.as_micros().min(u128::from(u64::MAX)) as u64, Relaxed);
    }

    /// The budgets one client query ran out of.
    pub fn record_budgets(&self, exhausted: &[Budget]) {
        for b in exhausted {
            if let Some(i) = BUDGETS.iter().position(|(k, _)| k == b) {
                self.budgets[i].fetch_add(1, Relaxed);
            }
        }
    }

    /// A forward zone answered with DNSSEC-Bogus data.
    pub fn record_forward_zone_bogus(&self) {
        self.forward_zone_bogus.fetch_add(1, Relaxed);
    }

    pub fn snapshot(&self) -> MetricsSnapshot {
        let count = self.latency_count.load(Relaxed);
        MetricsSnapshot {
            validations: STATUSES
                .iter()
                .zip(&self.validations)
                .map(|((_, name), c)| (*name, c.load(Relaxed)))
                .collect(),
            bogus_by_ede: self.bogus_by_ede_labels(),
            validation_count: count,
            validation_avg_ms: if count == 0 {
                0.0
            } else {
                self.latency_sum_us.load(Relaxed) as f64 / count as f64 / 1000.0
            },
            budget_exhausted: BUDGETS
                .iter()
                .zip(&self.budgets)
                .map(|((_, name), c)| (*name, c.load(Relaxed)))
                .collect(),
            forward_zone_bogus: self.forward_zone_bogus.load(Relaxed),
        }
    }

    fn bogus_by_ede_labels(&self) -> Vec<(String, u64)> {
        EDE_CODES
            .iter()
            .map(|c| c.to_string())
            .chain(std::iter::once("other".to_string()))
            .zip(&self.bogus_by_ede)
            .map(|(label, c)| (label, c.load(Relaxed)))
            .collect()
    }

    /// Prometheus text exposition of these counters.
    pub fn render(&self, dnssec_enabled: bool, keys: KeyCacheStats) -> String {
        let mut out = String::new();
        let o = &mut out;

        family(
            o,
            "rdns_dnssec_enabled",
            "gauge",
            "Whether DNSSEC validation is on",
        );
        let _ = writeln!(o, "rdns_dnssec_enabled {}", u8::from(dnssec_enabled));

        family(
            o,
            "rdns_dnssec_validations_total",
            "counter",
            "Upstream answers validated, by result",
        );
        for ((_, label), c) in STATUSES.iter().zip(&self.validations) {
            let _ = writeln!(
                o,
                "rdns_dnssec_validations_total{{status=\"{label}\"}} {}",
                c.load(Relaxed)
            );
        }

        family(
            o,
            "rdns_dnssec_bogus_total",
            "counter",
            "Bogus answers, by Extended DNS Error info code",
        );
        for (label, c) in self.bogus_by_ede_labels() {
            let _ = writeln!(o, "rdns_dnssec_bogus_total{{ede=\"{label}\"}} {c}");
        }

        family(
            o,
            "rdns_dnssec_validation_seconds",
            "histogram",
            "Time spent validating an upstream answer (chain walk included)",
        );
        let count = self.latency_count.load(Relaxed);
        for (bound, c) in LATENCY_BUCKETS.iter().zip(&self.latency_buckets) {
            let _ = writeln!(
                o,
                "rdns_dnssec_validation_seconds_bucket{{le=\"{bound}\"}} {}",
                c.load(Relaxed)
            );
        }
        let _ = writeln!(
            o,
            "rdns_dnssec_validation_seconds_bucket{{le=\"+Inf\"}} {count}\n\
             rdns_dnssec_validation_seconds_sum {}\n\
             rdns_dnssec_validation_seconds_count {count}",
            self.latency_sum_us.load(Relaxed) as f64 / 1_000_000.0
        );

        family(
            o,
            "rdns_dnssec_key_cache_entries",
            "gauge",
            "Zones in the DNSSEC key cache",
        );
        let _ = writeln!(o, "rdns_dnssec_key_cache_entries {}", keys.entries);
        family(
            o,
            "rdns_dnssec_key_cache_hits_total",
            "counter",
            "Key cache lookups answered from the cache",
        );
        let _ = writeln!(o, "rdns_dnssec_key_cache_hits_total {}", keys.hits);
        family(
            o,
            "rdns_dnssec_key_cache_misses_total",
            "counter",
            "Key cache lookups that needed DS / DNSKEY fetches",
        );
        let _ = writeln!(o, "rdns_dnssec_key_cache_misses_total {}", keys.misses);

        family(
            o,
            "rdns_dnssec_forward_zone_bogus_total",
            "counter",
            "Bogus answers from forward zones",
        );
        let _ = writeln!(
            o,
            "rdns_dnssec_forward_zone_bogus_total {}",
            self.forward_zone_bogus.load(Relaxed)
        );

        family(
            o,
            "rdns_resolver_budget_exhausted_total",
            "counter",
            "Client queries that ran out of a per-query budget",
        );
        for ((_, label), c) in BUDGETS.iter().zip(&self.budgets) {
            let _ = writeln!(
                o,
                "rdns_resolver_budget_exhausted_total{{budget=\"{label}\"}} {}",
                c.load(Relaxed)
            );
        }
        out
    }
}

/// HELP and TYPE lines of a metric family.
fn family(out: &mut String, name: &str, kind: &str, help: &str) {
    let _ = writeln!(out, "# HELP {name} {help}\n# TYPE {name} {kind}");
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn counts_and_renders() {
        let m = ResolverMetrics::default();
        m.record_validation(ValidationStatus::Secure, None, Duration::from_micros(300));
        m.record_validation(ValidationStatus::Bogus, Some(7), Duration::from_millis(20));
        m.record_validation(ValidationStatus::Bogus, Some(999), Duration::from_secs(9));
        m.record_budgets(&[Budget::Nsec3Hashes, Budget::Deadline]);
        m.record_forward_zone_bogus();
        let text = m.render(
            true,
            KeyCacheStats {
                entries: 3,
                hits: 10,
                misses: 2,
            },
        );
        for line in [
            "rdns_dnssec_enabled 1",
            "rdns_dnssec_validations_total{status=\"secure\"} 1",
            "rdns_dnssec_validations_total{status=\"bogus\"} 2",
            "rdns_dnssec_bogus_total{ede=\"7\"} 1",
            "rdns_dnssec_bogus_total{ede=\"other\"} 1",
            "rdns_dnssec_validation_seconds_bucket{le=\"0.0005\"} 1",
            "rdns_dnssec_validation_seconds_bucket{le=\"0.05\"} 2",
            "rdns_dnssec_validation_seconds_bucket{le=\"5\"} 2",
            "rdns_dnssec_validation_seconds_bucket{le=\"+Inf\"} 3",
            "rdns_dnssec_validation_seconds_count 3",
            "rdns_dnssec_key_cache_entries 3",
            "rdns_dnssec_key_cache_hits_total 10",
            "rdns_dnssec_forward_zone_bogus_total 1",
            "rdns_resolver_budget_exhausted_total{budget=\"nsec3_hashes\"} 1",
            "rdns_resolver_budget_exhausted_total{budget=\"upstream_queries\"} 0",
        ] {
            assert!(
                text.lines().any(|l| l == line),
                "missing {line:?} in\n{text}"
            );
        }
        // Every sample belongs to a declared family.
        for l in text.lines().filter(|l| !l.starts_with('#')) {
            let name = l.split(['{', ' ']).next().unwrap();
            let family = name
                .trim_end_matches("_bucket")
                .trim_end_matches("_sum")
                .trim_end_matches("_count");
            assert!(
                text.contains(&format!("# TYPE {family} ")),
                "{name} has no TYPE line"
            );
        }
        let snap = m.snapshot();
        assert_eq!(snap.validation_count, 3);
        assert!(snap.bogus_by_ede.contains(&("7".to_string(), 1)));
    }
}
