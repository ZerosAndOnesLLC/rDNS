//! Answer validation (plan Phase 4): every RRset of a response, link by
//! link along CNAME / DNAME chains (each link validated in its own zone),
//! wildcard expansions with their no-closer-match proofs, and denial of
//! existence for NXDOMAIN / NODATA ends (RFC 4035 §5.3–5.4, RFC 5155 §8,
//! RFC 6672 §5.3, RFC 6840 §4).
//!
//! The verdict of a chain is its worst link: one Bogus link makes the
//! answer Bogus, one Insecure link takes AD away.

use super::chain::{Trust, Verdict};
use super::*;
use crate::dnssec::negative::{Denial, Proof};
use crate::dnssec::records::{Nsec, Nsec3, Rrsig};
use crate::dnssec::verify::{self, SignedRrset, VerifyError, ZoneKeys};
use crate::protocol::edns::ede;
use crate::protocol::rdata::RData;
use crate::protocol::record::ResourceRecord;

/// Longest CNAME / DNAME chain validated in one answer.
const MAX_CHAIN_LINKS: usize = 16;

/// How bad a status is, for combining the links of a chain.
fn rank(s: ValidationStatus) -> u8 {
    match s {
        ValidationStatus::Secure => 0,
        ValidationStatus::Insecure => 1,
        ValidationStatus::Indeterminate => 2,
        ValidationStatus::Bogus => 3,
    }
}

/// The worse of two verdicts (the first wins ties, keeping its EDE).
fn worse(a: Verdict, b: Verdict) -> Verdict {
    if rank(b.status) > rank(a.status) {
        b
    } else {
        a
    }
}

fn indeterminate() -> Verdict {
    Verdict::of(ValidationStatus::Indeterminate)
}

/// `name` with its `owner` suffix replaced by `target`: the target of the
/// CNAME a DNAME at `owner` synthesizes (RFC 6672 §2.2). `None` if `name`
/// is not strictly below `owner`, or the result is too long (YXDOMAIN).
pub(super) fn dname_substitute(
    name: &DnsName,
    owner: &DnsName,
    target: &DnsName,
) -> Option<DnsName> {
    if !name.is_subdomain_of(owner) || name == owner {
        return None;
    }
    let keep = name.label_count() - owner.label_count();
    name.replace_suffix(keep, target).ok()
}

/// The names on the CNAME / DNAME chain that starts at `qname` in an
/// answer section (records in any order), and the owners of the DNAMEs
/// used. One name per hop, at most [`MAX_CHAIN_LINKS`] hops, so the cost
/// is linear in the answer size whatever the records say.
pub(super) fn chain_names(
    answers: &[ResourceRecord],
    qname: &DnsName,
) -> (Vec<DnsName>, Vec<DnsName>) {
    let mut names = vec![qname.clone()];
    let mut dname_owners: Vec<DnsName> = Vec::new();
    let mut current = qname.clone();
    for _ in 0..MAX_CHAIN_LINKS {
        // A DNAME above the current name wins over a CNAME at it: the
        // CNAME is the one the DNAME synthesized.
        let dname = answers
            .iter()
            .filter_map(|rr| match &rr.rdata {
                RData::DNAME(target) => Some((&rr.name, target)),
                _ => None,
            })
            .filter(|(owner, _)| current.is_subdomain_of(owner) && current != **owner)
            .max_by_key(|(owner, _)| owner.label_count());
        let next = match dname {
            Some((owner, target)) => {
                if !dname_owners.contains(owner) {
                    dname_owners.push(owner.clone());
                }
                dname_substitute(&current, owner, target)
            }
            None => answers.iter().find_map(|rr| match &rr.rdata {
                RData::CNAME(target) if rr.name == current => Some(target.clone()),
                _ => None,
            }),
        };
        match next {
            Some(n) if !names.contains(&n) => {
                names.push(n.clone());
                current = n;
            }
            _ => break,
        }
    }
    (names, dname_owners)
}

/// The single name a CNAME or DNAME RRset points to.
fn single_target<'a>(set: &SignedRrset<'a>) -> Option<&'a DnsName> {
    match set.records.as_slice() {
        [rr] => match &rr.rdata {
            RData::CNAME(t) | RData::DNAME(t) => Some(t),
            _ => None,
        },
        _ => None,
    }
}

/// Validation could not complete for this query (budget, nesting,
/// deadline, a failed DS / DNSKEY fetch). Answered SERVFAIL with EDE 5
/// (DNSSEC Indeterminate), never cached.
#[derive(Debug)]
pub(crate) struct ValidationIncomplete(pub String);

impl std::fmt::Display for ValidationIncomplete {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "DNSSEC validation could not complete: {}", self.0)
    }
}

impl std::error::Error for ValidationIncomplete {}

/// What a proof means for the answer.
fn proof_verdict(proof: Proof) -> Verdict {
    match proof {
        Proof::Proven => Verdict::of(ValidationStatus::Secure),
        Proof::OptOut => Verdict::of(ValidationStatus::Insecure),
        // Insecure, and EDE 27 tells the client why (RFC 9276 §3.2).
        Proof::TooManyIterations { servfail: false } => {
            Verdict::insecure(Some(ede::UNSUPPORTED_NSEC3_ITERATIONS))
        }
        Proof::TooManyIterations { servfail: true } => {
            Verdict::bogus(ede::UNSUPPORTED_NSEC3_ITERATIONS)
        }
        Proof::NotProven => Verdict::bogus(ede::DNSSEC_BOGUS),
    }
}

/// The verified NSEC / NSEC3 records one zone put in a response.
#[derive(Default)]
struct ZoneProofs {
    nsecs: Vec<(DnsName, Nsec)>,
    nsec3s: Vec<(DnsName, Nsec3)>,
}

impl ZoneProofs {
    fn is_empty(&self) -> bool {
        self.nsecs.is_empty() && self.nsec3s.is_empty()
    }
}

fn parse_rdata<T>(rr: &ResourceRecord, parse: impl Fn(&[u8]) -> Option<T>) -> Option<T> {
    match &rr.rdata {
        RData::Raw { data, .. } => parse(data.as_slice()),
        _ => None,
    }
}

/// Keep only the answer records on the validated chain (and their
/// RRSIGs): nothing unvalidated rides along in a Secure answer.
/// Replace the CNAMEs at the given owners (and any RRSIGs over them) with
/// the ones the validated DNAMEs synthesize.
fn resynthesize_cnames(message: &mut Message, synthesized: &[(DnsName, DnsName, u32)]) {
    if synthesized.is_empty() {
        return;
    }
    let rewritten = |name: &DnsName| synthesized.iter().any(|(owner, _, _)| owner == name);
    message.answers.retain(|rr| match rr.rtype {
        RecordType::CNAME => !rewritten(&rr.name),
        RecordType::RRSIG => {
            !(rewritten(&rr.name)
                && parse_rdata(rr, |d| Rrsig::parse(d).ok())
                    .is_some_and(|sig| sig.type_covered == RecordType::CNAME))
        }
        _ => true,
    });
    for (owner, target, ttl) in synthesized {
        message.answers.push(ResourceRecord {
            name: owner.clone(),
            rtype: RecordType::CNAME,
            rclass: RecordClass::IN,
            ttl: *ttl,
            rdata: RData::CNAME(target.clone()),
        });
    }
    message.header.an_count = message.answers.len() as u16;
}

fn prune_to_chain(message: &mut Message, links: &[(DnsName, RecordType)]) {
    let on_chain =
        |name: &DnsName, t: RecordType| links.iter().any(|(n, lt)| n == name && *lt == t);
    message.answers.retain(|rr| {
        if rr.rtype == RecordType::RRSIG {
            parse_rdata(rr, |d| Rrsig::parse(d).ok())
                .is_some_and(|sig| on_chain(&rr.name, sig.type_covered))
        } else {
            on_chain(&rr.name, rr.rtype)
        }
    });
    message.header.an_count = message.answers.len() as u16;
}

impl Resolver {
    /// Validate a freshly fetched response for `(name, rtype, rclass)`. A
    /// Secure answer is pruned to the records that were validated.
    ///
    /// `Err` when validation could not complete — this query's budget,
    /// nesting or deadline ran out, or a DS / DNSKEY fetch failed. That
    /// says nothing about the data, so it must not be cached as Bogus for
    /// everyone (review C6).
    pub(crate) async fn validate_answer(
        &self,
        ctx: &QueryCtx,
        name: &DnsName,
        rtype: RecordType,
        rclass: RecordClass,
        message: &mut Message,
    ) -> anyhow::Result<Verdict> {
        let v = &self.inner.dnssec_validator;
        #[cfg(test)]
        if let Some(status) = v.forced_status() {
            return Ok(Verdict {
                status,
                ede: (status == ValidationStatus::Bogus).then_some(ede::DNSSEC_BOGUS),
            });
        }
        if !v.is_enabled() || rclass != RecordClass::IN || v.nta_covers(name) {
            return Ok(Verdict::of(ValidationStatus::Insecure));
        }
        // Errors carry nothing to validate; ANY / RRSIG answers are not
        // single RRsets and never get AD.
        if !matches!(message.header.rcode, Rcode::NoError | Rcode::NxDomain)
            || matches!(rtype, RecordType::ANY | RecordType::RRSIG)
        {
            return Ok(indeterminate());
        }
        let mut synthesized = Vec::new();
        let (verdict, links) = self
            .validate_chain(ctx, name, rtype, message, &mut synthesized)
            .await?;
        resynthesize_cnames(message, &synthesized);
        if verdict.status == ValidationStatus::Secure {
            prune_to_chain(message, &links);
        }
        Ok(verdict)
    }

    /// Follow the answer from `qname`: data of the asked type ends the
    /// chain, a DNAME above or a CNAME at the current name moves it on,
    /// and a name with neither must be proven not to have the data.
    /// Returns the verdict and the validated (owner, type) links.
    /// `synthesized` collects the CNAMEs a DNAME implies that the answer
    /// doesn't carry correctly (owner, target, TTL), for the caller to
    /// rebuild.
    async fn validate_chain(
        &self,
        ctx: &QueryCtx,
        qname: &DnsName,
        qtype: RecordType,
        message: &Message,
        synthesized: &mut Vec<(DnsName, DnsName, u32)>,
    ) -> anyhow::Result<(Verdict, Vec<(DnsName, RecordType)>)> {
        let sets = verify::rrsets_with_sigs(&message.answers);
        let find = |name: &DnsName, t: RecordType| {
            sets.iter().find(|s| s.name() == name && s.rtype() == t)
        };
        let rcode = message.header.rcode;
        let mut verdict = Verdict::of(ValidationStatus::Secure);
        let mut links: Vec<(DnsName, RecordType)> = Vec::new();
        let mut visited: Vec<DnsName> = Vec::new();
        let mut current = qname.clone();

        for _ in 0..MAX_CHAIN_LINKS {
            if visited.contains(&current) {
                // A CNAME loop: nothing to answer with.
                return Ok((worse(verdict, indeterminate()), links));
            }
            visited.push(current.clone());

            // A DNAME above the current name redirects it (RFC 6672) and
            // occludes everything below its owner: it is checked before any
            // data at the name, which can only be its synthesized CNAME.
            let dname = sets
                .iter()
                .filter(|s| s.rtype() == RecordType::DNAME && current.is_subdomain_of(s.name()))
                .filter(|s| s.name() != &current)
                .max_by_key(|s| s.name().label_count());
            if let Some(dname) = dname {
                let v = if self.inner.dnssec_validator.nta_covers(dname.name()) {
                    Verdict::of(ValidationStatus::Insecure)
                } else {
                    let r = self.validate_rrset(ctx, dname).await?;
                    // A DNAME is never synthesized from a wildcard.
                    if r.wildcard.is_some() {
                        Verdict::bogus(ede::DNSSEC_BOGUS)
                    } else {
                        r.verdict
                    }
                };
                verdict = worse(verdict, v);
                let Some(next) =
                    single_target(dname).and_then(|t| dname_substitute(&current, dname.name(), t))
                else {
                    return Ok((worse(verdict, Verdict::bogus(ede::DNSSEC_BOGUS)), links));
                };
                // The synthesized CNAME is unsigned and fully determined by
                // the DNAME (RFC 6672 §3.4, §5.3.1): one that is missing or
                // points elsewhere is rebuilt from the validated DNAME, as
                // Unbound does, rather than failing the whole answer.
                if find(&current, RecordType::CNAME).and_then(single_target) != Some(&next) {
                    synthesized.push((current.clone(), next.clone(), dname.records[0].ttl));
                }
                links.push((dname.name().clone(), RecordType::DNAME));
                links.push((current.clone(), RecordType::CNAME));
                // Asked for the CNAME itself: the synthesized one is the
                // answer (PR #110 review R4).
                if qtype == RecordType::CNAME {
                    return Ok((verdict, links));
                }
                current = next;
            } else if let Some(set) = find(&current, qtype) {
                let mut v = self.check_rrset(ctx, set, &message.authority).await?;
                if rcode == Rcode::NxDomain {
                    // Signed data under an unsigned NXDOMAIN rcode.
                    v = worse(v, Verdict::bogus(ede::DNSSEC_BOGUS));
                }
                links.push((current, qtype));
                return Ok((worse(verdict, v), links));
            } else if qtype != RecordType::CNAME
                && let Some(cname) = find(&current, RecordType::CNAME)
            {
                verdict = worse(
                    verdict,
                    self.check_rrset(ctx, cname, &message.authority).await?,
                );
                let Some(next) = single_target(cname).cloned() else {
                    return Ok((worse(verdict, Verdict::bogus(ede::DNSSEC_BOGUS)), links));
                };
                links.push((current, RecordType::CNAME));
                current = next;
            } else {
                let v = self
                    .check_denial(ctx, &current, qtype, rcode, &message.authority)
                    .await?;
                return Ok((worse(verdict, v), links));
            }

            if verdict.status == ValidationStatus::Bogus {
                return Ok((verdict, links));
            }
        }
        Ok((worse(verdict, indeterminate()), links))
    }

    /// One positive RRset; a wildcard expansion also needs the proof that
    /// no closer name exists, from the same zone.
    async fn check_rrset(
        &self,
        ctx: &QueryCtx,
        set: &SignedRrset<'_>,
        authority: &[ResourceRecord],
    ) -> anyhow::Result<Verdict> {
        if self.inner.dnssec_validator.nta_covers(set.name()) {
            return Ok(Verdict::of(ValidationStatus::Insecure));
        }
        let r = self.validate_rrset(ctx, set).await?;
        let Some((keys, wildcard)) = r.wildcard else {
            return Ok(r.verdict);
        };
        let Some(encloser) = wildcard.trim_left(1) else {
            return Ok(Verdict::bogus(ede::DNSSEC_BOGUS));
        };
        let proofs = match self.zone_proofs(ctx, &keys, authority)? {
            Ok(p) => p,
            Err(v) => return Ok(v),
        };
        if proofs.is_empty() {
            return Ok(Verdict::bogus(ede::NSEC_MISSING));
        }
        let take = || ctx.take_nsec3_hash();
        let denial = Denial {
            zone: &keys.zone,
            nsecs: &proofs.nsecs,
            nsec3s: &proofs.nsec3s,
            take_hash: &take,
        };
        Ok(proof_verdict(denial.wildcard_answer(set.name(), &encloser)))
    }

    /// A chain that ends at `sname` without `qtype` data: NXDOMAIN or
    /// NODATA, proven by the zone that holds `sname`.
    async fn check_denial(
        &self,
        ctx: &QueryCtx,
        sname: &DnsName,
        qtype: RecordType,
        rcode: Rcode,
        authority: &[ResourceRecord],
    ) -> anyhow::Result<Verdict> {
        if self.inner.dnssec_validator.nta_covers(sname) {
            return Ok(Verdict::of(ValidationStatus::Insecure));
        }
        // The zone that can speak for `sname`: an ancestor-or-self, and for
        // DS a strict ancestor (DS lives at the parent).
        let is_ds = qtype == RecordType::DS;
        let fits = |zone: &DnsName| {
            sname.is_subdomain_of(zone)
                && !(is_ds && zone == sname)
                && self.under_anchor_of(sname, zone)
        };
        let sets = verify::rrsets_with_sigs(authority);
        let denial_sets = || {
            sets.iter().filter(|s| {
                matches!(
                    s.rtype(),
                    RecordType::NSEC | RecordType::NSEC3 | RecordType::SOA
                )
            })
        };
        let mut signer = denial_sets()
            .flat_map(|s| s.sigs.iter().map(|g| &g.signer))
            .filter(|g| fits(g))
            .max_by_key(|g| g.label_count())
            .cloned();
        // An SOA from a deeper zone than that signer means the answer came
        // from the deeper zone (the signer's records are an earlier CNAME
        // hop's proofs): the deeper zone's trust decides, signed or not
        // (review C13). A false SOA owner can't downgrade anything — its
        // trust is computed from the anchor, like any name's.
        let deepest_soa = denial_sets()
            .filter(|s| s.rtype() == RecordType::SOA && fits(s.name()))
            .map(|s| s.name())
            .max_by_key(|n| n.label_count());
        if let (Some(soa), Some(sig)) = (deepest_soa, &signer)
            && soa.label_count() > sig.label_count()
        {
            signer = None;
        }

        let Some(signer) = signer else {
            // Unsigned: Insecure only if the zone holding the name is. The
            // SOA names that zone; if it is a false claim, it names an
            // ancestor whose trust still bounds everything below it.
            let holder = deepest_soa.cloned().unwrap_or_else(|| {
                if is_ds {
                    sname.trim_left(1).unwrap_or_else(DnsName::root)
                } else {
                    sname.clone()
                }
            });
            let (_, trust) = self.zone_trust(ctx, &holder).await?;
            return Ok(match trust {
                Trust::Insecure(e) => Verdict::insecure(e),
                Trust::Secure(_) => Verdict::bogus(ede::NSEC_MISSING),
                Trust::Bogus(e) => Verdict::bogus(e),
            });
        };

        for attempt in 0..2 {
            let keys = match self.signer_keys(ctx, &signer).await? {
                Ok(keys) => keys,
                Err(v) => return Ok(v),
            };
            let proofs = match self.zone_proofs(ctx, &keys, authority)? {
                Ok(p) => p,
                Err(v) => {
                    // Key rollover (plan H5), as for positive answers.
                    let cache = self.inner.dnssec_validator.keys();
                    if attempt == 0 && cache.allow_refetch(&signer) {
                        cache.remove(&signer);
                        continue;
                    }
                    return Ok(v);
                }
            };
            if proofs.is_empty() {
                return Ok(Verdict::bogus(ede::NSEC_MISSING));
            }
            let take = || ctx.take_nsec3_hash();
            let denial = Denial {
                zone: &keys.zone,
                nsecs: &proofs.nsecs,
                nsec3s: &proofs.nsec3s,
                take_hash: &take,
            };
            let proof = if rcode == Rcode::NxDomain {
                denial.nxdomain(sname)
            } else {
                denial.nodata(sname, qtype)
            };
            tracing::trace!(name = %sname, rtype = %qtype, ?proof, "Denial of existence");
            return Ok(proof_verdict(proof));
        }
        Ok(Verdict::bogus(ede::DNSSEC_BOGUS))
    }

    /// Verify the NSEC, NSEC3 and SOA RRsets the zone of `keys` signed in
    /// an authority section. Any that fails makes the answer Bogus (with
    /// the failure's EDE); the zone's SOA must be signed.
    fn zone_proofs(
        &self,
        ctx: &QueryCtx,
        keys: &ZoneKeys,
        authority: &[ResourceRecord],
    ) -> anyhow::Result<Result<ZoneProofs, Verdict>> {
        let mut proofs = ZoneProofs::default();
        for set in verify::rrsets_with_sigs(authority) {
            let rtype = set.rtype();
            if !matches!(
                rtype,
                RecordType::NSEC | RecordType::NSEC3 | RecordType::SOA
            ) {
                continue;
            }
            if !set.sigs.iter().any(|s| s.signer == keys.zone) {
                if rtype == RecordType::SOA && set.name() == &keys.zone {
                    return Ok(Err(Verdict::bogus(ede::RRSIGS_MISSING)));
                }
                // Another zone's records, or unsigned ones: not evidence.
                continue;
            }
            match self.verify(ctx, &set, keys) {
                Ok(_) => {}
                Err(VerifyError::Budget) => {
                    anyhow::bail!("signature verification budget exhausted")
                }
                Err(e) => return Ok(Err(Verdict::bogus(e.ede()))),
            }
            for rr in &set.records {
                match rtype {
                    RecordType::NSEC => {
                        if let Some(n) = parse_rdata(rr, |d| Nsec::parse(d).ok()) {
                            proofs.nsecs.push((rr.name.clone(), n));
                        }
                    }
                    RecordType::NSEC3 => {
                        if let Some(n) = parse_rdata(rr, |d| Nsec3::parse(d).ok()) {
                            proofs.nsec3s.push((rr.name.clone(), n));
                        }
                    }
                    _ => {}
                }
            }
        }
        Ok(Ok(proofs))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn n(s: &str) -> DnsName {
        DnsName::from_str(s).unwrap()
    }

    #[test]
    fn dname_substitution() {
        assert_eq!(
            dname_substitute(&n("www.old.example"), &n("old.example"), &n("new.test")),
            Some(n("www.new.test"))
        );
        assert_eq!(
            dname_substitute(&n("a.b.old.example"), &n("old.example"), &n("test")),
            Some(n("a.b.test"))
        );
        // The owner itself is not redirected; nor are unrelated names.
        assert_eq!(
            dname_substitute(&n("old.example"), &n("old.example"), &n("new.test")),
            None
        );
        assert_eq!(
            dname_substitute(&n("www.other"), &n("old.example"), &n("new.test")),
            None
        );
        // Too long: YXDOMAIN.
        // 3 × 64 + 62 + root = 255 octets: as long as a name can be.
        let long_target = n(&format!("{0}.{0}.{0}.{1}", "x".repeat(63), "y".repeat(61)));
        assert_eq!(
            dname_substitute(&n("a.b.old.example"), &n("old.example"), &long_target),
            None
        );
    }

    fn rr(owner: &str, rdata: RData) -> ResourceRecord {
        let rtype = match rdata {
            RData::CNAME(_) => RecordType::CNAME,
            RData::DNAME(_) => RecordType::DNAME,
            _ => RecordType::A,
        };
        ResourceRecord {
            name: n(owner),
            rtype,
            rclass: RecordClass::IN,
            ttl: 300,
            rdata,
        }
    }

    #[test]
    fn chain_names_follow_cname_and_dname_in_any_order() {
        let answers = vec![
            rr("www.new.test", RData::CNAME(n("host.cdn.test"))),
            rr("old.example", RData::DNAME(n("new.test"))),
            rr("alias.example", RData::CNAME(n("www.old.example"))),
            rr("www.old.example", RData::CNAME(n("www.new.test"))),
        ];
        let (names, owners) = chain_names(&answers, &n("alias.example"));
        assert_eq!(
            names,
            vec![
                n("alias.example"),
                n("www.old.example"),
                n("www.new.test"),
                n("host.cdn.test")
            ]
        );
        assert_eq!(owners, vec![n("old.example")]);
    }

    /// Regression (review C1): DNAMEs whose targets sit below their own
    /// owner used to be applied to every collected name until a fixed
    /// point, doubling the set each pass (2^100+ names). The walk is linear.
    #[test]
    fn self_referencing_dnames_stay_linear() {
        let answers = vec![
            rr("attacker.example", RData::DNAME(n("a.attacker.example"))),
            rr("attacker.example", RData::DNAME(n("b.attacker.example"))),
            rr("w.attacker.example", RData::CNAME(n("w.attacker.example"))),
        ];
        let started = std::time::Instant::now();
        let (names, owners) = chain_names(&answers, &n("w.attacker.example"));
        assert!(names.len() <= MAX_CHAIN_LINKS + 1, "{}", names.len());
        assert_eq!(owners, vec![n("attacker.example")]);
        assert!(started.elapsed() < std::time::Duration::from_secs(1));
        // CNAME loops stop too.
        let looped = vec![
            rr("a.example", RData::CNAME(n("b.example"))),
            rr("b.example", RData::CNAME(n("a.example"))),
        ];
        assert_eq!(chain_names(&looped, &n("a.example")).0.len(), 2);
    }

    #[test]
    fn worst_link_wins() {
        let s = Verdict::of(ValidationStatus::Secure);
        let i = Verdict::of(ValidationStatus::Insecure);
        let b = Verdict::bogus(ede::SIGNATURE_EXPIRED);
        assert_eq!(worse(s, i), i);
        assert_eq!(worse(i, s), i);
        assert_eq!(worse(i, b), b);
        assert_eq!(worse(b, Verdict::bogus(ede::DNSSEC_BOGUS)), b);
        assert_eq!(
            worse(s, indeterminate()).status,
            ValidationStatus::Indeterminate
        );
    }
}
