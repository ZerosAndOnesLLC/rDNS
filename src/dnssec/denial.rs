//! Denial-of-existence proofs for DS: is a name a secure delegation, an
//! insecure one, or no delegation at all? (RFC 4035 §5.2, RFC 5155 §8.6,
//! RFC 6840 §4.1/§4.4; plan C2/H4.) The general NXDOMAIN / NODATA /
//! wildcard proofs in `negative.rs` share the helpers here.
//!
//! Every NSEC/NSEC3 passed in must already have had its RRSIG verified
//! against the keys of the zone that holds the name.

use super::canonical::name_cmp;
use super::nsec3::{self, NSEC3_HASH_LEN};
use super::records::{Nsec, Nsec3};
use crate::protocol::name::DnsName;
use crate::protocol::record::RecordType;
use std::cmp::Ordering;

/// NSEC3 iterations above this make a proof Insecure (RFC 9276 §3.2; the
/// value BIND, Knot and Unbound converged on).
pub const NSEC3_INSECURE_ITERATIONS: u16 = 150;
/// NSEC3 iterations above this are not even hashed: SERVFAIL (RFC 9276
/// §3.2, "far above" in the plan).
pub const NSEC3_SERVFAIL_ITERATIONS: u16 = 500;

/// What the denial records say about a DS at a name.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DsProof {
    /// No DS at the name. `delegation`: the name is a zone cut (NS without
    /// SOA), so the child zone is unsigned — Insecure. Otherwise the name
    /// is just a name (or empty non-terminal) in the parent zone.
    NoDs { delegation: bool },
    /// The name falls in an NSEC3 opt-out span: there may be an unsigned
    /// delegation, so everything below is Insecure (RFC 5155 §8.6, §9.2).
    OptOut,
    /// The name does not exist.
    NameMissing,
    /// The NSEC3 chain uses more iterations than we process. `servfail`:
    /// so many that the answer is SERVFAIL rather than Insecure.
    TooManyIterations { servfail: bool },
    /// The records don't prove anything about this name.
    NotProven,
}

/// Prove (or not) that `name` has no DS in `zone`, from verified NSEC and
/// NSEC3 records. `take_hash` draws on the query's NSEC3 hash budget.
pub fn prove_no_ds(
    name: &DnsName,
    zone: &DnsName,
    nsecs: &[(DnsName, Nsec)],
    nsec3s: &[(DnsName, Nsec3)],
    take_hash: &dyn Fn() -> bool,
) -> DsProof {
    if !name.is_subdomain_of(zone) || name == zone {
        return DsProof::NotProven;
    }
    if !nsecs.is_empty() {
        let proof = nsec_no_ds(name, zone, nsecs);
        if proof != DsProof::NotProven {
            return proof;
        }
    }
    nsec3_no_ds(name, zone, nsec3s, take_hash)
}

// ------------------------------------------------------------------ NSEC

fn nsec_no_ds(name: &DnsName, zone: &DnsName, nsecs: &[(DnsName, Nsec)]) -> DsProof {
    // An NSEC at the name itself.
    if let Some((_, nsec)) = nsecs.iter().find(|(owner, _)| owner == name) {
        return nodata_bits(
            nsec.types.contains(RecordType::DS),
            nsec.types.contains(RecordType::SOA),
            nsec.types.contains(RecordType::CNAME),
            nsec.types.contains(RecordType::NS),
        );
    }
    // An NSEC covering the name: it doesn't exist — unless the next name is
    // below it, which makes it an empty non-terminal (RFC 4035 §3.1.3.2).
    for (owner, nsec) in nsecs {
        if !owner.is_subdomain_of(zone) || !covers(owner, &nsec.next, zone, name) {
            continue;
        }
        // An NSEC at a delegation above the name speaks for the parent
        // side of that cut only (RFC 6840 §4.1).
        if is_ancestor_delegation(owner, name, &nsec.types) {
            continue;
        }
        if nsec.next.is_subdomain_of(name) && nsec.next != *name {
            return DsProof::NoDs { delegation: false };
        }
        return DsProof::NameMissing;
    }
    DsProof::NotProven
}

/// Whether the NSEC `owner → next` covers `name` (owner < name < next in
/// canonical order; the last NSEC wraps to the zone apex).
pub(super) fn covers(owner: &DnsName, next: &DnsName, zone: &DnsName, name: &DnsName) -> bool {
    if name_cmp(owner, name) != Ordering::Less {
        return false;
    }
    next == zone || name_cmp(name, next) == Ordering::Less
}

pub(super) fn is_ancestor_delegation(
    owner: &DnsName,
    name: &DnsName,
    types: &super::records::TypeBitmap,
) -> bool {
    name.is_subdomain_of(owner)
        && owner != name
        && types.contains(RecordType::NS)
        && !types.contains(RecordType::SOA)
}

/// NODATA-for-DS from the type bitmap of a record at the name.
fn nodata_bits(ds: bool, soa: bool, cname: bool, ns: bool) -> DsProof {
    // DS present: no denial. SOA: the record is the child's apex, not the
    // parent side of the cut (RFC 6840 §4.4). CNAME: the server should
    // have answered with the CNAME (RFC 6840 §4.3).
    if ds || soa || cname {
        return DsProof::NotProven;
    }
    DsProof::NoDs { delegation: ns }
}

// ----------------------------------------------------------------- NSEC3

fn nsec3_no_ds(
    name: &DnsName,
    zone: &DnsName,
    nsec3s: &[(DnsName, Nsec3)],
    take_hash: &dyn Fn() -> bool,
) -> DsProof {
    let chain = match Nsec3Chain::new(zone, nsec3s, take_hash) {
        Ok(Some(chain)) => chain,
        Ok(None) => return DsProof::NotProven,
        Err(TooManyIterations { servfail }) => return DsProof::TooManyIterations { servfail },
    };

    // A record for the name itself: NODATA for DS.
    let Some(h) = chain.hash(name) else {
        return DsProof::NotProven;
    };
    if let Some(n) = chain.matching(&h) {
        return nodata_bits(
            n.types.contains(RecordType::DS),
            n.types.contains(RecordType::SOA),
            n.types.contains(RecordType::CNAME),
            n.types.contains(RecordType::NS),
        );
    }
    match chain.closest_encloser(name) {
        Some(ce) if ce.cover.opt_out() => DsProof::OptOut,
        Some(_) => DsProof::NameMissing,
        None => DsProof::NotProven,
    }
}

/// The NSEC3 chain uses more iterations than we process (RFC 9276 §3.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct TooManyIterations {
    /// So many that the answer is SERVFAIL rather than Insecure.
    pub servfail: bool,
}

/// The verified NSEC3 records of one zone that share the zone's hash
/// parameters, with their owner hashes decoded. Hashing draws on the
/// query's NSEC3 hash budget; once it is spent every lookup fails.
pub(super) struct Nsec3Chain<'a> {
    zone: &'a DnsName,
    records: Vec<(Vec<u8>, &'a Nsec3)>,
    salt: Vec<u8>,
    iterations: u16,
    take_hash: &'a dyn Fn() -> bool,
}

/// An NSEC3 closest encloser proof (RFC 5155 §8.3).
pub(super) struct ClosestEncloser<'a> {
    pub encloser: DnsName,
    /// The record covering the next closer name (the name one label
    /// longer than the encloser, towards the name).
    pub cover: &'a Nsec3,
}

impl<'a> Nsec3Chain<'a> {
    /// `Ok(None)`: no usable records. Records with an unknown hash
    /// algorithm or flags are ignored (RFC 5155 §8.1–8.2); so are records
    /// whose salt / iterations differ from the first usable one.
    pub(super) fn new(
        zone: &'a DnsName,
        nsec3s: &'a [(DnsName, Nsec3)],
        take_hash: &'a dyn Fn() -> bool,
    ) -> Result<Option<Self>, TooManyIterations> {
        let usable: Vec<(Vec<u8>, &Nsec3)> = nsec3s
            .iter()
            .filter(|(owner, n)| n.is_usable() && owner.trim_left(1).as_ref() == Some(zone))
            .filter_map(|(owner, n)| Some((nsec3::owner_hash(owner)?, n)))
            .collect();
        // The parameters to use: those of a record within the iteration
        // limit if there is one, not simply the first record — a replayed,
        // still-signed record from before the zone lowered its iterations
        // must not turn a provable answer Insecure (review C10).
        let Some((_, first)) = usable
            .iter()
            .find(|(_, n)| n.iterations <= NSEC3_INSECURE_ITERATIONS)
            .or_else(|| usable.first())
        else {
            return Ok(None);
        };
        let (salt, iterations) = (first.salt.clone(), first.iterations);
        if iterations > NSEC3_SERVFAIL_ITERATIONS {
            return Err(TooManyIterations { servfail: true });
        }
        if iterations > NSEC3_INSECURE_ITERATIONS {
            return Err(TooManyIterations { servfail: false });
        }
        let records = usable
            .into_iter()
            .filter(|(_, n)| n.salt == salt && n.iterations == iterations)
            .collect();
        Ok(Some(Self {
            zone,
            records,
            salt,
            iterations,
            take_hash,
        }))
    }

    /// The hash of `name`, or `None` once the hash budget is spent.
    pub(super) fn hash(&self, name: &DnsName) -> Option<[u8; NSEC3_HASH_LEN]> {
        (self.take_hash)().then(|| nsec3::hash(name, &self.salt, self.iterations))
    }

    /// The record whose owner hash is `h`.
    pub(super) fn matching(&self, h: &[u8]) -> Option<&'a Nsec3> {
        self.records
            .iter()
            .find(|(owner, _)| owner == h)
            .map(|(_, n)| *n)
    }

    /// The record whose span covers `h`.
    pub(super) fn covering(&self, h: &[u8]) -> Option<&'a Nsec3> {
        self.records
            .iter()
            .find(|(owner, n)| hash_covers(owner, &n.next_hashed, h))
            .map(|(_, n)| *n)
    }

    /// The record covering `name`'s hash.
    pub(super) fn covers_name(&self, name: &DnsName) -> Option<&'a Nsec3> {
        self.covering(&self.hash(name)?)
    }

    /// The record matching `name`'s hash.
    pub(super) fn matches_name(&self, name: &DnsName) -> Option<&'a Nsec3> {
        self.matching(&self.hash(name)?)
    }

    /// Closest encloser proof for a name that has no record of its own:
    /// the nearest ancestor with a matching record, and a record covering
    /// the next closer name. An encloser that is a delegation (NS without
    /// SOA) only speaks for the parent side of that cut (RFC 6840 §4.1),
    /// and a DNAME there redirects everything below (RFC 5155 §8.3), so
    /// neither proves anything about names below it.
    pub(super) fn closest_encloser(&self, name: &DnsName) -> Option<ClosestEncloser<'a>> {
        let mut next_closer = name.clone();
        let mut ancestor = name.trim_left(1);
        while let Some(candidate) = ancestor {
            if !candidate.is_subdomain_of(self.zone) {
                return None;
            }
            if let Some(encloser) = self.matching(&self.hash(&candidate)?) {
                let types = &encloser.types;
                if (types.contains(RecordType::NS) && !types.contains(RecordType::SOA))
                    || types.contains(RecordType::DNAME)
                {
                    return None;
                }
                let cover = self.covers_name(&next_closer)?;
                return Some(ClosestEncloser {
                    encloser: candidate,
                    cover,
                });
            }
            next_closer = candidate.clone();
            ancestor = candidate.trim_left(1);
        }
        None
    }
}

/// Whether the NSEC3 `owner → next` covers hash `h` (owner < h < next,
/// wrapping at the end of the chain).
fn hash_covers(owner: &[u8], next: &[u8], h: &[u8]) -> bool {
    if owner < next {
        owner < h && h < next
    } else {
        // Last record in the chain: covers everything after it and
        // everything before the first.
        h > owner || h < next
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dnssec::records::TypeBitmap;

    fn n(s: &str) -> DnsName {
        DnsName::from_str(s).unwrap()
    }

    fn nsec(next: &str, types: &[RecordType]) -> Nsec {
        Nsec {
            next: n(next),
            types: TypeBitmap::from_types(types),
        }
    }

    fn unlimited() -> impl Fn() -> bool {
        || true
    }

    use RecordType::{CNAME, DS, NS, NSEC, RRSIG, SOA};

    #[test]
    fn nsec_insecure_delegation() {
        let zone = n("test");
        let nsecs = vec![(n("example.test"), nsec("z.test", &[NS, NSEC, RRSIG]))];
        assert_eq!(
            prove_no_ds(&n("example.test"), &zone, &nsecs, &[], &unlimited()),
            DsProof::NoDs { delegation: true }
        );
    }

    #[test]
    fn nsec_with_ds_soa_or_cname_proves_nothing() {
        let zone = n("test");
        for bad in [
            vec![NS, DS, NSEC, RRSIG],
            vec![NS, SOA, NSEC, RRSIG], // child apex, not the parent side
            vec![CNAME, NSEC, RRSIG],
        ] {
            let nsecs = vec![(n("example.test"), nsec("z.test", &bad))];
            assert_eq!(
                prove_no_ds(&n("example.test"), &zone, &nsecs, &[], &unlimited()),
                DsProof::NotProven,
                "{bad:?}"
            );
        }
    }

    #[test]
    fn nsec_ordinary_name_is_not_a_cut() {
        let zone = n("example.test");
        let nsecs = vec![(
            n("www.example.test"),
            nsec("z.example.test", &[RecordType::A, NSEC, RRSIG]),
        )];
        assert_eq!(
            prove_no_ds(&n("www.example.test"), &zone, &nsecs, &[], &unlimited()),
            DsProof::NoDs { delegation: false }
        );
    }

    #[test]
    fn nsec_empty_non_terminal_and_missing_name() {
        let zone = n("example.test");
        // a.example.test → x.y.example.test: y.example.test is an ENT.
        let nsecs = vec![(
            n("a.example.test"),
            nsec("x.y.example.test", &[RecordType::A]),
        )];
        assert_eq!(
            prove_no_ds(&n("y.example.test"), &zone, &nsecs, &[], &unlimited()),
            DsProof::NoDs { delegation: false }
        );
        assert_eq!(
            prove_no_ds(&n("b.example.test"), &zone, &nsecs, &[], &unlimited()),
            DsProof::NameMissing
        );
        // Wrap-around: the last NSEC points back at the apex.
        let last = vec![(n("m.example.test"), nsec("example.test", &[RecordType::A]))];
        assert_eq!(
            prove_no_ds(&n("z.example.test"), &zone, &last, &[], &unlimited()),
            DsProof::NameMissing
        );
    }

    #[test]
    fn ancestor_delegation_nsec_cannot_deny_below_the_cut() {
        // The parent-side NSEC at sub.example.test (a cut) "covers"
        // a.sub.example.test in canonical order, but says nothing about
        // the child zone's contents (RFC 6840 §4.1).
        let zone = n("example.test");
        let nsecs = vec![(
            n("sub.example.test"),
            nsec("z.example.test", &[NS, NSEC, RRSIG]),
        )];
        assert_eq!(
            prove_no_ds(&n("a.sub.example.test"), &zone, &nsecs, &[], &unlimited()),
            DsProof::NotProven
        );
    }

    #[test]
    fn names_outside_the_zone_or_the_apex_are_not_proven() {
        let nsecs = vec![(n("example.test"), nsec("z.test", &[NS]))];
        assert_eq!(
            prove_no_ds(&n("example.other"), &n("test"), &nsecs, &[], &unlimited()),
            DsProof::NotProven
        );
        assert_eq!(
            prove_no_ds(&n("test"), &n("test"), &nsecs, &[], &unlimited()),
            DsProof::NotProven
        );
    }

    // NSEC3 scenarios are built by the signed lab, which hashes real names.
    use crate::dnssec::lab::nsec3_chain;

    #[test]
    fn nsec3_insecure_delegation_without_opt_out() {
        let zone = n("test");
        let chain = nsec3_chain(
            &zone,
            &[
                ("test", &[SOA, NS]),
                ("example.test", &[NS]),
                ("other.test", &[NS, DS]),
            ],
            0,
            false,
        );
        assert_eq!(
            prove_no_ds(&n("example.test"), &zone, &[], &chain, &unlimited()),
            DsProof::NoDs { delegation: true }
        );
        assert_eq!(
            prove_no_ds(&n("other.test"), &zone, &[], &chain, &unlimited()),
            DsProof::NotProven
        );
        assert_eq!(
            prove_no_ds(&n("missing.test"), &zone, &[], &chain, &unlimited()),
            DsProof::NameMissing
        );
    }

    #[test]
    fn nsec3_opt_out_span_is_insecure() {
        // With opt-out, the unsigned delegation has no NSEC3 at all; the
        // apex is the closest encloser and an opt-out span covers it.
        let zone = n("test");
        let chain = nsec3_chain(
            &zone,
            &[("test", &[SOA, NS]), ("other.test", &[NS, DS])],
            0,
            true,
        );
        assert_eq!(
            prove_no_ds(&n("unsigned.test"), &zone, &[], &chain, &unlimited()),
            DsProof::OptOut
        );
    }

    #[test]
    fn nsec3_iteration_limits() {
        let zone = n("test");
        let insecure = nsec3_chain(
            &zone,
            &[("test", &[SOA, NS])],
            NSEC3_INSECURE_ITERATIONS + 1,
            false,
        );
        assert_eq!(
            prove_no_ds(&n("x.test"), &zone, &[], &insecure, &unlimited()),
            DsProof::TooManyIterations { servfail: false }
        );
        let servfail = nsec3_chain(
            &zone,
            &[("test", &[SOA, NS])],
            NSEC3_SERVFAIL_ITERATIONS + 1,
            false,
        );
        assert_eq!(
            prove_no_ds(&n("x.test"), &zone, &[], &servfail, &unlimited()),
            DsProof::TooManyIterations { servfail: true }
        );
    }

    /// Regression (review C10): a stale high-iteration NSEC3 placed first
    /// next to the zone's current chain must not downgrade the proof.
    #[test]
    fn stale_high_iteration_record_does_not_pick_the_parameters() {
        let zone = n("test");
        let current = nsec3_chain(
            &zone,
            &[("test", &[SOA, NS]), ("example.test", &[NS])],
            0,
            false,
        );
        let stale = nsec3_chain(
            &zone,
            &[("test", &[SOA, NS]), ("example.test", &[NS])],
            NSEC3_INSECURE_ITERATIONS + 50,
            false,
        );
        let mut records = vec![stale[0].clone()];
        records.extend(current);
        assert_eq!(
            prove_no_ds(&n("example.test"), &zone, &[], &records, &unlimited()),
            DsProof::NoDs { delegation: true }
        );
        // Only stale records: still the RFC 9276 outcome.
        assert_eq!(
            prove_no_ds(&n("example.test"), &zone, &[], &stale, &unlimited()),
            DsProof::TooManyIterations { servfail: false }
        );
    }

    #[test]
    fn nsec3_hash_budget_is_enforced() {
        let zone = n("test");
        let chain = nsec3_chain(&zone, &[("test", &[SOA, NS])], 0, true);
        assert_eq!(
            prove_no_ds(&n("a.b.c.test"), &zone, &[], &chain, &|| false),
            DsProof::NotProven
        );
    }

    #[test]
    fn nsec3_unknown_flags_are_ignored() {
        let zone = n("test");
        let mut chain = nsec3_chain(
            &zone,
            &[("test", &[SOA, NS]), ("example.test", &[NS])],
            0,
            false,
        );
        for (_, r) in &mut chain {
            r.flags |= 0x02;
        }
        assert_eq!(
            prove_no_ds(&n("example.test"), &zone, &[], &chain, &unlimited()),
            DsProof::NotProven
        );
    }

    #[test]
    fn hash_cover_wraps() {
        assert!(hash_covers(&[2], &[5], &[3]));
        assert!(!hash_covers(&[2], &[5], &[5]));
        assert!(hash_covers(&[9], &[1], &[0]));
        assert!(hash_covers(&[9], &[1], &[10]));
        assert!(!hash_covers(&[9], &[1], &[5]));
    }
}
