//! Denial-of-existence proofs for answers (plan Phase 4): NXDOMAIN,
//! NODATA (including empty non-terminals, wildcard NODATA and DS NODATA)
//! and the no-closer-match proof a wildcard expansion needs.
//! RFC 4035 §5.3.4 / §5.4, RFC 5155 §8.4–8.8, RFC 6840 §4.1 / §4.3 / §4.4.
//!
//! Every NSEC/NSEC3 passed in must already have had its RRSIG verified
//! against the keys of `zone`.

use super::denial::{self, Nsec3Chain, TooManyIterations};
use super::records::{Nsec, Nsec3, TypeBitmap};
use crate::protocol::name::DnsName;
use crate::protocol::record::RecordType;

/// What the denial records prove.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Proof {
    /// Proven: the answer is Secure.
    Proven,
    /// Proven only up to an NSEC3 opt-out span, which may hide an unsigned
    /// delegation: the answer is Insecure, never AD (RFC 5155 §9.2).
    OptOut,
    /// The NSEC3 chain uses more iterations than we process (RFC 9276
    /// §3.2). `servfail`: so many that the answer is SERVFAIL rather than
    /// Insecure.
    TooManyIterations { servfail: bool },
    /// The records don't prove it.
    NotProven,
}

impl From<TooManyIterations> for Proof {
    fn from(t: TooManyIterations) -> Self {
        Self::TooManyIterations {
            servfail: t.servfail,
        }
    }
}

/// The verified denial records of one zone.
pub struct Denial<'a> {
    pub zone: &'a DnsName,
    pub nsecs: &'a [(DnsName, Nsec)],
    pub nsec3s: &'a [(DnsName, Nsec3)],
    /// Draws on the query's NSEC3 hash budget.
    pub take_hash: &'a dyn Fn() -> bool,
}

/// `*.<name>`, or `None` if that would be too long.
pub fn wildcard_of(name: &DnsName) -> Option<DnsName> {
    let mut labels = vec![b"*".to_vec()];
    labels.extend(name.labels().iter().cloned());
    DnsName::from_labels(&labels).ok()
}

/// Whether a record whose type bitmap is `types` proves that its owner has
/// no `qtype` data.
fn denies_type(types: &TypeBitmap, qtype: RecordType) -> bool {
    if types.contains(qtype) {
        return false;
    }
    // The server should have answered with the CNAME (RFC 6840 §4.3).
    if qtype != RecordType::CNAME && types.contains(RecordType::CNAME) {
        return false;
    }
    if qtype == RecordType::DS {
        // DS NODATA must come from the parent side of a cut: a record with
        // SOA is the child's apex (RFC 6840 §4.4).
        return !types.contains(RecordType::SOA);
    }
    // At a delegation (NS without SOA) the record is the parent's, which
    // speaks only for DS: the child holds everything else (RFC 6840 §4.4).
    !(types.contains(RecordType::NS) && !types.contains(RecordType::SOA))
}

/// Whether `a` is a strict ancestor of `b`.
fn strictly_below(b: &DnsName, a: &DnsName) -> bool {
    b.is_subdomain_of(a) && b != a
}

/// The longest common ancestor of two names.
fn common_ancestor(a: &DnsName, b: &DnsName) -> DnsName {
    let mut c = a.clone();
    while !b.is_subdomain_of(&c) {
        match c.trim_left(1) {
            Some(up) => c = up,
            None => return DnsName::root(),
        }
    }
    c
}

impl Denial<'_> {
    /// `name` does not exist: no record at or below it, and no wildcard
    /// that could have produced it.
    pub fn nxdomain(&self, name: &DnsName) -> Proof {
        self.either(|d| d.nsec_nxdomain(name), |d, c| d.nsec3_nxdomain(c, name))
    }

    /// `name` has no `qtype` data (it exists, or a wildcard that would
    /// match it exists, without that type).
    pub fn nodata(&self, name: &DnsName, qtype: RecordType) -> Proof {
        self.either(
            |d| d.nsec_nodata(name, qtype),
            |d, c| d.nsec3_nodata(c, name, qtype),
        )
    }

    /// The answer at `name` was synthesized from the wildcard below
    /// `encloser`: no name closer to `name` exists (RFC 4035 §5.3.4,
    /// RFC 5155 §8.8).
    pub fn wildcard_answer(&self, name: &DnsName, encloser: &DnsName) -> Proof {
        if !strictly_below(name, encloser) || !encloser.is_subdomain_of(self.zone) {
            return Proof::NotProven;
        }
        self.either(
            |d| d.nsec_wildcard_answer(name, encloser),
            |d, c| d.nsec3_wildcard_answer(c, name, encloser),
        )
    }

    /// NSEC first (if present and it proves it), then NSEC3.
    fn either(
        &self,
        nsec: impl Fn(&Self) -> bool,
        nsec3: impl Fn(&Self, &Nsec3Chain<'_>) -> Proof,
    ) -> Proof {
        if !self.nsecs.is_empty() && nsec(self) {
            return Proof::Proven;
        }
        if self.nsec3s.is_empty() {
            return Proof::NotProven;
        }
        match Nsec3Chain::new(self.zone, self.nsec3s, self.take_hash) {
            Ok(Some(chain)) => nsec3(self, &chain),
            Ok(None) => Proof::NotProven,
            Err(t) => t.into(),
        }
    }

    // -------------------------------------------------------------- NSEC

    /// The zone's NSEC at `name`.
    fn nsec_at(&self, name: &DnsName) -> Option<&Nsec> {
        self.nsecs
            .iter()
            .find(|(owner, _)| owner == name && owner.is_subdomain_of(self.zone))
            .map(|(_, n)| n)
    }

    /// An NSEC covering `name` that may speak for it: not one at a
    /// delegation or DNAME above it, whose span ends below the cut
    /// (RFC 6840 §4.1, RFC 6672 §5.3.4).
    fn nsec_covering(&self, name: &DnsName) -> Option<(&DnsName, &Nsec)> {
        self.nsecs
            .iter()
            .filter(|(owner, nsec)| {
                owner.is_subdomain_of(self.zone)
                    && nsec.next.is_subdomain_of(self.zone)
                    && denial::covers(owner, &nsec.next, self.zone, name)
                    && !denial::is_ancestor_delegation(owner, name, &nsec.types)
                    && !(strictly_below(name, owner) && nsec.types.contains(RecordType::DNAME))
            })
            .map(|(owner, nsec)| (owner, nsec))
            .next()
    }

    /// The closest encloser of a name the NSEC `owner → next` covers: the
    /// deepest existing ancestor, which is the longer common ancestor with
    /// either end of the span.
    fn nsec_encloser(name: &DnsName, owner: &DnsName, next: &DnsName) -> DnsName {
        let a = common_ancestor(name, owner);
        let b = common_ancestor(name, next);
        if b.label_count() > a.label_count() {
            b
        } else {
            a
        }
    }

    fn nsec_nxdomain(&self, name: &DnsName) -> bool {
        let Some((owner, nsec)) = self.nsec_covering(name) else {
            return false;
        };
        // A next name below `name` makes it an empty non-terminal.
        if strictly_below(&nsec.next, name) {
            return false;
        }
        let encloser = Self::nsec_encloser(name, owner, &nsec.next);
        if !encloser.is_subdomain_of(self.zone) {
            return false;
        }
        // And no wildcard at the closest encloser (RFC 4035 §5.4).
        let Some(wild) = wildcard_of(&encloser) else {
            return false;
        };
        self.nsec_at(&wild).is_none() && self.nsec_covering(&wild).is_some()
    }

    fn nsec_nodata(&self, name: &DnsName, qtype: RecordType) -> bool {
        if let Some(nsec) = self.nsec_at(name) {
            return denies_type(&nsec.types, qtype);
        }
        let Some((owner, nsec)) = self.nsec_covering(name) else {
            return false;
        };
        // Empty non-terminal: the next name is below it; it has no data.
        if strictly_below(&nsec.next, name) {
            return true;
        }
        // Wildcard NODATA: the name doesn't exist, the wildcard at its
        // closest encloser does, without the type.
        let encloser = Self::nsec_encloser(name, owner, &nsec.next);
        wildcard_of(&encloser)
            .and_then(|w| self.nsec_at(&w))
            .is_some_and(|w| denies_type(&w.types, qtype))
    }

    fn nsec_wildcard_answer(&self, name: &DnsName, encloser: &DnsName) -> bool {
        let Some((owner, nsec)) = self.nsec_covering(name) else {
            return false;
        };
        // The name must not exist (not even as an empty non-terminal), and
        // no name between it and the wildcard's encloser may exist.
        !strictly_below(&nsec.next, name)
            && Self::nsec_encloser(name, owner, &nsec.next) == *encloser
    }

    // ------------------------------------------------------------- NSEC3

    fn nsec3_nxdomain(&self, chain: &Nsec3Chain<'_>, name: &DnsName) -> Proof {
        let Some(ce) = chain.closest_encloser(name) else {
            return Proof::NotProven;
        };
        let Some(wild) = wildcard_of(&ce.encloser) else {
            return Proof::NotProven;
        };
        let Some(wh) = chain.hash(&wild) else {
            return Proof::NotProven;
        };
        if chain.matching(&wh).is_some() || chain.covering(&wh).is_none() {
            return Proof::NotProven;
        }
        opt_out_or_proven(ce.cover)
    }

    fn nsec3_nodata(&self, chain: &Nsec3Chain<'_>, name: &DnsName, qtype: RecordType) -> Proof {
        let Some(h) = chain.hash(name) else {
            return Proof::NotProven;
        };
        if let Some(own) = chain.matching(&h) {
            return if denies_type(&own.types, qtype) {
                Proof::Proven
            } else {
                Proof::NotProven
            };
        }
        let Some(ce) = chain.closest_encloser(name) else {
            return Proof::NotProven;
        };
        if qtype == RecordType::DS {
            // No record for the name: only an opt-out span over it proves
            // there is no signed delegation (RFC 5155 §8.6).
            return if ce.cover.opt_out() {
                Proof::OptOut
            } else {
                Proof::NotProven
            };
        }
        // Wildcard NODATA (RFC 5155 §8.7).
        match wildcard_of(&ce.encloser).and_then(|w| chain.matches_name(&w)) {
            Some(w) if denies_type(&w.types, qtype) => opt_out_or_proven(ce.cover),
            _ => Proof::NotProven,
        }
    }

    fn nsec3_wildcard_answer(
        &self,
        chain: &Nsec3Chain<'_>,
        name: &DnsName,
        encloser: &DnsName,
    ) -> Proof {
        let Some(next_closer) = name.trim_left(name.label_count() - encloser.label_count() - 1)
        else {
            return Proof::NotProven;
        };
        match chain.covers_name(&next_closer) {
            Some(cover) => opt_out_or_proven(cover),
            None => Proof::NotProven,
        }
    }
}

fn opt_out_or_proven(cover: &Nsec3) -> Proof {
    if cover.opt_out() {
        Proof::OptOut
    } else {
        Proof::Proven
    }
}

#[cfg(test)]
#[path = "negative_tests.rs"]
mod tests;
