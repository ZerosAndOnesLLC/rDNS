//! Chain of trust and answer validation (plan Phase 3).
//!
//! The walk starts at the closest trust anchor (the root, normally) and
//! moves down one label at a time towards the name being validated. At
//! each label it asks the parent zone for the DS RRset (DS always lives at
//! the parent): a validated DS leads to the child's DNSKEY RRset; a
//! validated proof of no DS either ends the chain (an insecure delegation)
//! or shows the label is not a zone cut. What it learns goes in the key
//! cache, so later walks reuse it without crypto.
//!
//! DS and DNSKEY are fetched raw (`Fetch::Raw`: shared in-flight, but
//! neither validated nor cached as answers) because the walk validates
//! them itself.
//!
//! Whole answers (chains, wildcards, denial of existence) are validated in
//! `answer.rs`, one RRset at a time through [`Resolver::validate_rrset`].

use super::*;
use crate::dnssec::crypto::{self, KeyError, PublicKey};
use crate::dnssec::denial::{self, DsProof};
use crate::dnssec::key_cache::ZoneTrust;
use crate::dnssec::records::{Dnskey, Ds, Nsec, Nsec3};
use crate::dnssec::verify::{self, SignedRrset, VerifyError, ZoneKeys};
use crate::protocol::edns::ede;
use crate::protocol::rdata::RData;
use crate::protocol::record::ResourceRecord;
use crate::resolver::context::Fetch;

/// The validation outcome for an answer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Verdict {
    pub status: ValidationStatus,
    /// Extended DNS Error info code for Bogus results.
    pub ede: Option<u16>,
}

impl Verdict {
    pub(super) fn of(status: ValidationStatus) -> Self {
        Self { status, ede: None }
    }

    /// Insecure, with the EDE that explains it if there is one.
    pub(super) fn insecure(ede: Option<u16>) -> Self {
        Self {
            status: ValidationStatus::Insecure,
            ede,
        }
    }

    pub(super) fn bogus(ede: u16) -> Self {
        Self {
            status: ValidationStatus::Bogus,
            ede: Some(ede),
        }
    }
}

/// Trust of the zone holding a name.
pub(super) enum Trust {
    Secure(Arc<ZoneKeys>),
    /// With the EDE that explains it, if any.
    Insecure(Option<u16>),
    Bogus(u16),
}

/// Most DNSKEYs of one zone that are parsed and kept (real zones publish a
/// handful; multi-signer and rollover setups a few more).
const MAX_ZONE_KEYS: usize = 32;

/// One RRset's validation result.
pub(super) struct RrsetResult {
    pub verdict: Verdict,
    /// For a wildcard expansion: the signing zone's keys and the wildcard
    /// owner (`*.` + closest encloser). Needs a no-closer-match proof.
    pub wildcard: Option<(Arc<ZoneKeys>, DnsName)>,
}

impl RrsetResult {
    fn done(verdict: Verdict) -> Self {
        Self {
            verdict,
            wildcard: None,
        }
    }
}

/// Key-cache lifetime of a Bogus chain result.
const BOGUS_KEY_TTL: u32 = BOGUS_TTL;

fn parse_raw<T>(rr: &ResourceRecord, parse: impl Fn(&[u8]) -> Option<T>) -> Option<T> {
    match &rr.rdata {
        RData::Raw { data, .. } => parse(data.as_slice()),
        _ => None,
    }
}

impl Resolver {
    /// Validate one RRset: find the zone that signed it (or, unsigned, the
    /// zone that holds it), and verify against that zone's keys. A
    /// wildcard expansion comes back Secure with the zone's keys and the
    /// wildcard owner: it still needs a no-closer-match proof.
    pub(super) async fn validate_rrset(
        &self,
        ctx: &QueryCtx,
        set: &SignedRrset<'_>,
    ) -> anyhow::Result<RrsetResult> {
        let owner = set.name();
        if set.sigs.is_empty() {
            // DS lives in the parent zone.
            let holder = if set.rtype() == RecordType::DS {
                owner.trim_left(1).unwrap_or_else(DnsName::root)
            } else {
                owner.clone()
            };
            let (_, trust) = self.zone_trust(ctx, &holder).await?;
            return Ok(RrsetResult::done(match trust {
                Trust::Insecure(e) => Verdict::insecure(e),
                // Stripped: signed zone, no signatures (plan M5).
                Trust::Secure(_) => Verdict::bogus(ede::RRSIGS_MISSING),
                Trust::Bogus(e) => Verdict::bogus(e),
            }));
        }

        let Some(signer) = set
            .sigs
            .iter()
            .map(|s| &s.signer)
            .find(|s| owner.is_subdomain_of(s) && self.under_anchor_of(owner, s))
            .cloned()
        else {
            return Ok(RrsetResult::done(Verdict::bogus(ede::DNSSEC_BOGUS)));
        };

        for attempt in 0..2 {
            let keys = match self.signer_keys(ctx, &signer).await? {
                Ok(keys) => keys,
                Err(verdict) => return Ok(RrsetResult::done(verdict)),
            };
            match self.verify(ctx, set, &keys) {
                Ok(verified) => {
                    return Ok(RrsetResult {
                        verdict: Verdict::of(ValidationStatus::Secure),
                        wildcard: verified.wildcard.map(|w| (keys, w)),
                    });
                }
                Err(VerifyError::Budget) => {
                    anyhow::bail!("signature verification budget exhausted")
                }
                Err(e) => {
                    // Key rollover (plan H5): the cached keys may be stale.
                    // Re-fetch the zone's DNSKEYs once, rate-limited.
                    let keys_cache = self.inner.dnssec_validator.keys();
                    if attempt == 0 && keys_cache.allow_refetch(&signer) {
                        tracing::debug!(zone = %signer, error = ?e, "Signature failed with cached keys; re-fetching DNSKEY");
                        keys_cache.remove(&signer);
                        continue;
                    }
                    return Ok(RrsetResult::done(Verdict::bogus(e.ede())));
                }
            }
        }
        Ok(RrsetResult::done(Verdict::bogus(ede::DNSSEC_BOGUS)))
    }

    /// Whether `zone` (a signer or SOA owner named in a response) is at or
    /// below the trust anchor that covers `owner`. Trust is computed from
    /// that zone, and a zone above the owner's anchor would escape it: with
    /// an island anchor at `corp.example.org` under an unsigned
    /// `example.org`, a forged record "signed by" `example.org` would be
    /// Insecure instead of Bogus (review C7).
    pub(super) fn under_anchor_of(&self, owner: &DnsName, zone: &DnsName) -> bool {
        match self.inner.dnssec_validator.anchors().closest(owner) {
            Some((anchor, _)) => zone.is_subdomain_of(&anchor),
            None => true,
        }
    }

    /// The keys of `signer`, which must be a secure zone apex on the chain
    /// of trust; otherwise the verdict for anything it signed.
    pub(super) async fn signer_keys(
        &self,
        ctx: &QueryCtx,
        signer: &DnsName,
    ) -> anyhow::Result<Result<Arc<ZoneKeys>, Verdict>> {
        let (zone, trust) = self.zone_trust(ctx, signer).await?;
        Ok(match trust {
            Trust::Insecure(e) => Err(Verdict::insecure(e)),
            Trust::Bogus(e) => Err(Verdict::bogus(e)),
            // The signer is not a zone apex on the chain.
            Trust::Secure(_) if zone != *signer => Err(Verdict::bogus(ede::DNSSEC_BOGUS)),
            Trust::Secure(keys) => Ok(keys),
        })
    }

    pub(super) fn verify(
        &self,
        ctx: &QueryCtx,
        set: &SignedRrset<'_>,
        keys: &ZoneKeys,
    ) -> Result<verify::Verified, VerifyError> {
        let clock = self.inner.dnssec_validator.clock();
        verify::verify_rrset(&set.records, &set.sigs, keys, clock, &|| {
            ctx.take_verification()
        })
    }

    /// Trust of the deepest zone at or above `target`, walking down from
    /// the closest trust anchor (plan: chain walk from the closest cached
    /// secure ancestor, DS at the parent, label by label).
    pub(super) async fn zone_trust(
        &self,
        ctx: &QueryCtx,
        target: &DnsName,
    ) -> anyhow::Result<(DnsName, Trust)> {
        let v = &self.inner.dnssec_validator;
        let Some((anchor, anchor_ds)) = v.anchors().closest(target) else {
            // No trust anchor above this name: nothing to validate against.
            return Ok((DnsName::root(), Trust::Insecure(None)));
        };
        let keys = v.keys();

        let mut zone = anchor.clone();
        let mut trust = match keys.get(&anchor) {
            Some(t) => t,
            None => {
                let (t, ttl) = self.dnskey_step(ctx, &anchor, anchor_ds, u32::MAX).await?;
                keys.insert(anchor.clone(), t.clone(), ttl);
                t
            }
        };

        let below = target.label_count() - anchor.label_count();
        for skip in (0..below).rev() {
            let parent_keys = match &trust {
                ZoneTrust::Secure(k) => k.clone(),
                ZoneTrust::Insecure(_) | ZoneTrust::Bogus(_) | ZoneTrust::NotACut => break,
            };
            let Some(child) = target.trim_left(skip) else {
                break;
            };
            let step = match keys.get(&child) {
                Some(t) => t,
                None => {
                    let (t, ttl) = self.ds_step(ctx, &parent_keys, &child).await?;
                    keys.insert(child.clone(), t.clone(), ttl);
                    t
                }
            };
            if !matches!(step, ZoneTrust::NotACut) {
                zone = child;
                trust = step;
            }
        }

        Ok((
            zone,
            match trust {
                ZoneTrust::Secure(k) => Trust::Secure(k),
                ZoneTrust::Insecure(e) => Trust::Insecure(e),
                ZoneTrust::Bogus(e) => Trust::Bogus(e),
                ZoneTrust::NotACut => Trust::Bogus(ede::DNSSEC_BOGUS),
            },
        ))
    }

    /// Ask the parent (whose keys are `parent`) about a DS at `child`.
    async fn ds_step(
        &self,
        ctx: &QueryCtx,
        parent: &ZoneKeys,
        child: &DnsName,
    ) -> anyhow::Result<(ZoneTrust, u32)> {
        let msg = self.fetch_raw(ctx, child, RecordType::DS).await?;
        if !matches!(msg.header.rcode, Rcode::NoError | Rcode::NxDomain) {
            anyhow::bail!("DS query for {child} answered {:?}", msg.header.rcode);
        }

        let answers = verify::rrsets_with_sigs(&msg.answers);
        if let Some(set) = answers
            .iter()
            .find(|s| s.name() == child && s.rtype() == RecordType::DS)
        {
            let verified = match self.verify(ctx, set, parent) {
                Ok(v) => v,
                Err(VerifyError::Budget) => {
                    anyhow::bail!("signature verification budget exhausted")
                }
                Err(e) => return Ok((ZoneTrust::Bogus(e.ede()), BOGUS_KEY_TTL)),
            };
            let ds: Vec<Ds> = set
                .records
                .iter()
                .filter_map(|rr| parse_raw(rr, |d| Ds::parse(d).ok()))
                .collect();
            return self.dnskey_step(ctx, child, ds, verified.ttl).await;
        }

        // No DS: the parent must prove it (plan C2).
        let mut nsecs: Vec<(DnsName, Nsec)> = Vec::new();
        let mut nsec3s: Vec<(DnsName, Nsec3)> = Vec::new();
        let mut ttl = u32::MAX;
        let mut saw_denial = false;
        for set in verify::rrsets_with_sigs(&msg.authority) {
            if !matches!(set.rtype(), RecordType::NSEC | RecordType::NSEC3) {
                continue;
            }
            saw_denial = true;
            match self.verify(ctx, &set, parent) {
                Ok(v) => ttl = ttl.min(v.ttl),
                Err(VerifyError::Budget) => {
                    anyhow::bail!("signature verification budget exhausted")
                }
                // Unverifiable denial records are ignored, not trusted.
                Err(_) => continue,
            }
            for rr in &set.records {
                match set.rtype() {
                    RecordType::NSEC => {
                        if let Some(n) = parse_raw(rr, |d| Nsec::parse(d).ok()) {
                            nsecs.push((rr.name.clone(), n));
                        }
                    }
                    _ => {
                        if let Some(n) = parse_raw(rr, |d| Nsec3::parse(d).ok()) {
                            nsec3s.push((rr.name.clone(), n));
                        }
                    }
                }
            }
        }
        let proof = denial::prove_no_ds(child, &parent.zone, &nsecs, &nsec3s, &|| {
            ctx.take_nsec3_hash()
        });
        tracing::trace!(child = %child, ?proof, "DS denial");
        Ok(match proof {
            DsProof::NoDs { delegation: true } | DsProof::OptOut => {
                (ZoneTrust::Insecure(None), ttl)
            }
            DsProof::NoDs { delegation: false } => (ZoneTrust::NotACut, ttl),
            // Insecure, and EDE 27 tells the client why (RFC 9276 §3.2).
            DsProof::TooManyIterations { servfail: false } => (
                ZoneTrust::Insecure(Some(ede::UNSUPPORTED_NSEC3_ITERATIONS)),
                ttl,
            ),
            DsProof::TooManyIterations { servfail: true } => (
                ZoneTrust::Bogus(ede::UNSUPPORTED_NSEC3_ITERATIONS),
                BOGUS_KEY_TTL,
            ),
            DsProof::NameMissing => (ZoneTrust::Bogus(ede::DNSSEC_BOGUS), BOGUS_KEY_TTL),
            DsProof::NotProven => (
                ZoneTrust::Bogus(if saw_denial {
                    ede::DNSSEC_BOGUS
                } else {
                    ede::NSEC_MISSING
                }),
                BOGUS_KEY_TTL,
            ),
        })
    }

    /// Given the validated DS set of `zone`, fetch and validate its DNSKEY
    /// RRset (plan C2 downgrade rules).
    async fn dnskey_step(
        &self,
        ctx: &QueryCtx,
        zone: &DnsName,
        ds_set: Vec<Ds>,
        ds_ttl: u32,
    ) -> anyhow::Result<(ZoneTrust, u32)> {
        use crate::dnssec::algorithms::DigestType;
        let v = &self.inner.dnssec_validator;
        let allow_sha1 = v.allow_sha1();

        // Ignore SHA-1 digests when a stronger one is present (RFC 4509 §3)
        // — one for an algorithm we can validate: a SHA-256 DS for an
        // unsupported algorithm (e.g. a GOST key mid-rollover) must not knock
        // out the only usable path (review C11).
        let strong = ds_set.iter().any(|d| {
            d.algorithm.is_supported(allow_sha1)
                && matches!(d.digest_type, DigestType::Sha256 | DigestType::Sha384)
        });
        let supported: Vec<&Ds> = ds_set
            .iter()
            .filter(|d| d.algorithm.is_supported(allow_sha1) && d.digest_type.is_supported())
            .filter(|d| !(strong && d.digest_type == DigestType::Sha1))
            .collect();
        if supported.is_empty() {
            // Every DS unsupported: Insecure (RFC 4035 §5.2, RFC 6840 §5.2).
            return Ok((ZoneTrust::Insecure(None), ds_ttl));
        }

        let msg = self.fetch_raw(ctx, zone, RecordType::DNSKEY).await?;
        if msg.header.rcode != Rcode::NoError && msg.header.rcode != Rcode::NxDomain {
            anyhow::bail!("DNSKEY query for {zone} answered {:?}", msg.header.rcode);
        }
        let sets = verify::rrsets_with_sigs(&msg.answers);
        let Some(set) = sets
            .iter()
            .find(|s| s.name() == zone && s.rtype() == RecordType::DNSKEY)
        else {
            return Ok((ZoneTrust::Bogus(ede::DNSKEY_MISSING), BOGUS_KEY_TTL));
        };
        let dnskeys: Vec<Dnskey> = set
            .records
            .iter()
            .filter_map(|rr| parse_raw(rr, |d| Dnskey::parse(d).ok()))
            .filter(|k| k.protocol == 3 && k.is_zone_key() && !k.is_revoked())
            .collect();

        let mut worst = VerifyError::NoMatchingKey;
        // Per supported DS: whether the DNSKEY set holds a key we could
        // validate with. The (unauthenticated) DNSKEY set decides nothing
        // by omission: only if every supported DS leads to keys we can't
        // use (RSA < 1024 bits, a disabled algorithm) is the zone Insecure.
        // A supported DS whose key is missing is Bogus (review C4/C12).
        let mut only_unsupported = vec![false; supported.len()];
        // Key tags computed once per key, so pairing each DS with the
        // keys it could match is a cheap comparison, not a key-tag
        // computation per (DS, DNSKEY) pair.
        let key_tags: Vec<u16> = dnskeys.iter().map(Dnskey::key_tag).collect();
        for (i, ds) in supported.iter().enumerate() {
            let mut matched = false;
            let mut usable = false;
            for key in dnskeys
                .iter()
                .zip(&key_tags)
                .filter(|(k, tag)| **tag == ds.key_tag && k.algorithm == ds.algorithm)
                .map(|(k, _)| k)
                .filter(|k| crypto::ds_matches(ds, zone, k))
            {
                matched = true;
                match PublicKey::from_dnskey(key, allow_sha1) {
                    Ok(pk) => {
                        usable = true;
                        let ksk = ZoneKeys {
                            zone: zone.clone(),
                            keys: vec![pk],
                        };
                        match self.verify(ctx, set, &ksk) {
                            Ok(verified) => {
                                // At most MAX_ZONE_KEYS keys are parsed and
                                // cached, the one that just verified the
                                // set first: a zone publishing hundreds of
                                // keys (Ed448 decoding is slow) can't make
                                // every chain walk do unbounded work
                                // (PR #110 review R5).
                                if dnskeys.len() > MAX_ZONE_KEYS {
                                    tracing::debug!(zone = %zone, keys = dnskeys.len(), "DNSKEY set larger than {MAX_ZONE_KEYS}; extra keys ignored");
                                }
                                let zone_keys = ZoneKeys {
                                    zone: zone.clone(),
                                    keys: std::iter::once(key)
                                        .chain(dnskeys.iter().filter(|k| !std::ptr::eq(*k, key)))
                                        .take(MAX_ZONE_KEYS)
                                        .filter_map(|k| PublicKey::from_dnskey(k, allow_sha1).ok())
                                        .collect(),
                                };
                                return Ok((
                                    ZoneTrust::Secure(Arc::new(zone_keys)),
                                    verified.ttl.min(ds_ttl),
                                ));
                            }
                            Err(VerifyError::Budget) => {
                                anyhow::bail!("signature verification budget exhausted")
                            }
                            Err(e) => worst = worst.max(e),
                        }
                    }
                    // RSA < 1024 bits or a disabled algorithm: unsupported
                    // for this key (plan C2).
                    Err(KeyError::UnsupportedAlgorithm(_) | KeyError::UnsupportedKeySize(_)) => {}
                    Err(KeyError::Malformed) => {
                        usable = true;
                        worst = worst.max(VerifyError::BadSignature);
                    }
                }
            }
            only_unsupported[i] = matched && !usable;
        }
        if only_unsupported.iter().all(|&u| u) {
            // Every supported DS leads only to unsupported keys: no
            // supported path exists.
            return Ok((ZoneTrust::Insecure(None), ds_ttl));
        }
        // A DNSKEY set with no RRSIGs at all: the zone's signatures are
        // missing (EDE 10, RFC 8914 §4.11), not a key mismatch (EDE 9).
        if set.sigs.is_empty() {
            return Ok((ZoneTrust::Bogus(ede::RRSIGS_MISSING), BOGUS_KEY_TTL));
        }
        Ok((ZoneTrust::Bogus(worst.ede()), BOGUS_KEY_TTL))
    }

    /// Fetch `(name, rtype)` from upstream without validating or caching
    /// it as an answer (the walk validates it). Shares in-flight fetches.
    fn fetch_raw<'a>(
        &'a self,
        ctx: &'a QueryCtx,
        name: &'a DnsName,
        rtype: RecordType,
    ) -> Pin<Box<dyn Future<Output = anyhow::Result<Message>> + Send + 'a>> {
        Box::pin(async move {
            let key: LookupKey = (name.clone(), rtype, RecordClass::IN, Fetch::Raw);
            let _on_stack = ctx.enter(key.clone())?;
            Ok(self.coalesced(ctx, key).await?.message)
        })
    }
}
