//! RRset signature verification (RFC 4035 §5.3; plan H4) with the KeyTrap
//! work caps (CVE-2023-50387; plan C3).

use super::canonical::{self, rrsig_label_count};
use super::crypto::PublicKey;
use super::records::Rrsig;
use crate::protocol::edns::ede;
use crate::protocol::name::DnsName;
use crate::protocol::record::{RecordClass, RecordType, ResourceRecord};

/// DNSKEYs tried for one RRSIG whose key tag / algorithm several keys share.
pub const MAX_KEYS_PER_TAG: usize = 4;
/// Signature verifications attempted for one RRset.
pub const MAX_VERIFICATIONS_PER_RRSET: usize = 8;
/// Failed verifications tolerated for one RRset before it is Bogus.
pub const MAX_FAILURES_PER_RRSET: usize = 2;

/// A validated DNSKEY set: the keys a zone may sign with.
#[derive(Debug)]
pub struct ZoneKeys {
    pub zone: DnsName,
    pub keys: Vec<PublicKey>,
}

/// Time inputs to verification.
#[derive(Debug, Clone, Copy)]
pub struct Clock {
    /// Seconds since the Unix epoch.
    pub now: u64,
    /// Tolerance applied to both ends of the RRSIG validity window.
    pub skew: u64,
}

impl Clock {
    pub fn system(skew: u64) -> Self {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        Self { now, skew }
    }
}

/// Why an RRset did not validate. Ordered by how informative the reason
/// is: a crypto failure beats a time failure beats a missing key.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum VerifyError {
    /// No RRSIG applies to this RRset (covered type, signer, labels).
    NoSignatures,
    /// RRSIGs name a key the zone's DNSKEY set doesn't have.
    NoMatchingKey,
    SignatureNotYetValid,
    SignatureExpired,
    /// A signature failed to verify.
    BadSignature,
    /// The per-RRset or per-query verification budget ran out.
    Budget,
}

impl VerifyError {
    /// Extended DNS Error info code (RFC 8914 §4).
    pub fn ede(self) -> u16 {
        match self {
            Self::NoSignatures => ede::RRSIGS_MISSING,
            Self::NoMatchingKey => ede::DNSKEY_MISSING,
            Self::SignatureNotYetValid => ede::SIGNATURE_NOT_YET_VALID,
            Self::SignatureExpired => ede::SIGNATURE_EXPIRED,
            Self::BadSignature | Self::Budget => ede::DNSSEC_BOGUS,
        }
    }
}

/// A verified RRset.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Verified {
    /// TTL the data may be trusted for: min(RR TTL, RRSIG original TTL,
    /// signature expiration − now) (RFC 4035 §5.3.3).
    pub ttl: u32,
    /// For a wildcard expansion (RRSIG labels < owner labels): the
    /// wildcard owner that was signed (`*.` + the closest encloser). Such
    /// an answer also needs a no-closer-match proof (RFC 4035 §5.3.4).
    pub wildcard: Option<DnsName>,
}

/// Verify `rrset` (one RRset: same owner, type, class) with `sigs` against
/// the zone's keys. Any one valid signature suffices (RFC 6840 §5.11).
/// `take_verification` draws on the client query's verification budget
/// and returns false once it is spent.
pub fn verify_rrset(
    rrset: &[&ResourceRecord],
    sigs: &[Rrsig],
    zone: &ZoneKeys,
    clock: Clock,
    take_verification: &dyn Fn() -> bool,
) -> Result<Verified, VerifyError> {
    let Some(first) = rrset.first() else {
        return Err(VerifyError::NoSignatures);
    };
    if first.rclass != RecordClass::IN
        || rrset
            .iter()
            .any(|rr| rr.name != first.name || rr.rtype != first.rtype || rr.rclass != first.rclass)
    {
        return Err(VerifyError::NoSignatures);
    }
    let owner = &first.name;
    let owner_labels = rrsig_label_count(owner);

    let mut worst = VerifyError::NoSignatures;
    let mut attempts = 0usize;
    let mut failures = 0usize;

    for sig in sigs {
        if !signature_applies(sig, owner, owner_labels, first.rtype, &zone.zone) {
            continue;
        }
        if !sig.is_time_valid(clock.now, clock.skew) {
            let (inception, _) = sig.validity_window(clock.now);
            let reason = if clock.now.saturating_add(clock.skew) < inception {
                VerifyError::SignatureNotYetValid
            } else {
                VerifyError::SignatureExpired
            };
            worst = worst.max(reason);
            continue;
        }
        let candidates: Vec<&PublicKey> = zone
            .keys
            .iter()
            .filter(|k| k.key_tag() == sig.key_tag && k.algorithm() == sig.algorithm)
            .take(MAX_KEYS_PER_TAG)
            .collect();
        if candidates.is_empty() {
            worst = worst.max(VerifyError::NoMatchingKey);
            continue;
        }
        let Ok(data) = canonical::signed_data(sig, rrset) else {
            worst = worst.max(VerifyError::BadSignature);
            continue;
        };
        for key in candidates {
            if attempts >= MAX_VERIFICATIONS_PER_RRSET || !take_verification() {
                return Err(VerifyError::Budget);
            }
            attempts += 1;
            if key.verify(&data, &sig.signature) {
                return Ok(Verified {
                    ttl: validated_ttl(rrset, sig, clock.now),
                    wildcard: wildcard_owner(owner, sig),
                });
            }
            failures += 1;
            worst = worst.max(VerifyError::BadSignature);
            if failures >= MAX_FAILURES_PER_RRSET {
                return Err(VerifyError::BadSignature);
            }
        }
    }
    Err(worst)
}

/// Whether `sig` may cover this RRset (RFC 4035 §5.3.1; plan H4): covered
/// type, signer is the zone, signer is ancestor-or-self of the owner —
/// equal for DNSKEY, a strict ancestor for DS — and labels ≤ owner labels.
fn signature_applies(
    sig: &Rrsig,
    owner: &DnsName,
    owner_labels: u8,
    rtype: RecordType,
    zone: &DnsName,
) -> bool {
    if sig.type_covered != rtype || sig.signer != *zone || sig.labels > owner_labels {
        return false;
    }
    if !owner.is_subdomain_of(&sig.signer) {
        return false;
    }
    // These types are never synthesized from a wildcard, so a signature
    // with fewer labels than the owner is a wildcard record renamed: an
    // NSEC at `*.zone` replayed under another owner would otherwise
    // "prove" NODATA / NXDOMAIN there (CVE-2017-15105, review C2).
    if matches!(
        rtype,
        RecordType::NSEC
            | RecordType::NSEC3
            | RecordType::DS
            | RecordType::DNSKEY
            | RecordType::SOA
    ) && sig.labels != owner_labels
    {
        return false;
    }
    match rtype {
        RecordType::DNSKEY => sig.signer == *owner,
        RecordType::DS => sig.signer != *owner,
        _ => true,
    }
}

fn validated_ttl(rrset: &[&ResourceRecord], sig: &Rrsig, now: u64) -> u32 {
    let (_, expiration) = sig.validity_window(now);
    let until_expiry = u32::try_from(expiration.saturating_sub(now)).unwrap_or(u32::MAX);
    rrset
        .iter()
        .map(|rr| rr.ttl)
        .min()
        .unwrap_or(0)
        .min(sig.original_ttl)
        .min(until_expiry)
}

fn wildcard_owner(owner: &DnsName, sig: &Rrsig) -> Option<DnsName> {
    (sig.labels < rrsig_label_count(owner))
        .then(|| canonical::signed_owner(owner, sig.labels).ok())
        .flatten()
}

/// Group the records of one section into RRsets (owner, type) with the
/// RRSIGs that cover them. RRSIG records themselves are not returned as
/// RRsets.
pub fn rrsets_with_sigs(records: &[ResourceRecord]) -> Vec<SignedRrset<'_>> {
    use super::records::Rrsig;
    use crate::protocol::rdata::RData;
    use std::collections::HashMap;
    use std::collections::hash_map::Entry;

    // (owner, type) → index in `out`: linear in the section size, where a
    // scan of `out` per record was quadratic in attacker-chosen input.
    let mut index: HashMap<(&DnsName, RecordType), usize> = HashMap::new();
    let mut out: Vec<SignedRrset<'_>> = Vec::new();
    for rr in records.iter().filter(|rr| rr.rtype != RecordType::RRSIG) {
        match index.entry((&rr.name, rr.rtype)) {
            Entry::Occupied(at) => out[*at.get()].records.push(rr),
            Entry::Vacant(slot) => {
                slot.insert(out.len());
                out.push(SignedRrset {
                    records: vec![rr],
                    sigs: Vec::new(),
                });
            }
        }
    }
    for rr in records.iter().filter(|rr| rr.rtype == RecordType::RRSIG) {
        let RData::Raw { data, .. } = &rr.rdata else {
            continue;
        };
        let Ok(sig) = Rrsig::parse(data) else {
            continue;
        };
        if let Some(&at) = index.get(&(&rr.name, sig.type_covered)) {
            out[at].sigs.push(sig);
        }
    }
    out
}

/// One RRset from a message section and the RRSIGs covering it.
#[derive(Debug)]
pub struct SignedRrset<'a> {
    pub records: Vec<&'a ResourceRecord>,
    pub sigs: Vec<Rrsig>,
}

impl SignedRrset<'_> {
    pub fn name(&self) -> &DnsName {
        &self.records[0].name
    }

    pub fn rtype(&self) -> RecordType {
        self.records[0].rtype
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dnssec::lab::{KeyAlg, LabKey};
    use crate::protocol::rdata::RData;
    use std::cell::Cell;
    use std::net::Ipv4Addr;

    fn n(s: &str) -> DnsName {
        DnsName::from_str(s).unwrap()
    }

    fn a(owner: &str, last: u8, ttl: u32) -> ResourceRecord {
        ResourceRecord {
            name: n(owner),
            rtype: RecordType::A,
            rclass: RecordClass::IN,
            ttl,
            rdata: RData::A(Ipv4Addr::new(192, 0, 2, last)),
        }
    }

    const NOW: u64 = 1_800_000_000;

    fn clock() -> Clock {
        Clock {
            now: NOW,
            skew: 300,
        }
    }

    fn zone_with(keys: &[&LabKey], zone: &str) -> ZoneKeys {
        ZoneKeys {
            zone: n(zone),
            keys: keys.iter().map(|k| k.public_key()).collect(),
        }
    }

    fn unlimited() -> impl Fn() -> bool {
        || true
    }

    fn sign(
        key: &LabKey,
        zone: &str,
        rrset: &[&ResourceRecord],
        inception: u64,
        expiration: u64,
    ) -> Rrsig {
        key.sign_rrset(&n(zone), rrset, 3600, inception as u32, expiration as u32)
    }

    #[test]
    fn valid_signature_verifies_and_caps_ttl() {
        let key = LabKey::generate(KeyAlg::EcdsaP256, true);
        let rr = a("www.example.test", 1, 7200);
        let sig = sign(&key, "example.test", &[&rr], NOW - 10, NOW + 600);
        let v = verify_rrset(
            &[&rr],
            &[sig],
            &zone_with(&[&key], "example.test"),
            clock(),
            &unlimited(),
        )
        .unwrap();
        // min(7200, original 3600, 600 until expiry)
        assert_eq!(v.ttl, 600);
        assert_eq!(v.wildcard, None);
    }

    #[test]
    fn each_algorithm_verifies() {
        for alg in [KeyAlg::EcdsaP256, KeyAlg::Ed25519, KeyAlg::RsaSha256] {
            let key = LabKey::generate(alg, false);
            let rr = a("x.example.test", 2, 300);
            let sig = sign(&key, "example.test", &[&rr], NOW - 10, NOW + 3600);
            assert!(
                verify_rrset(
                    &[&rr],
                    &[sig],
                    &zone_with(&[&key], "example.test"),
                    clock(),
                    &unlimited()
                )
                .is_ok(),
                "{alg:?}"
            );
        }
    }

    #[test]
    fn tampered_data_is_bad_signature() {
        let key = LabKey::generate(KeyAlg::EcdsaP256, false);
        let rr = a("www.example.test", 1, 300);
        let sig = sign(&key, "example.test", &[&rr], NOW - 10, NOW + 3600);
        let forged = a("www.example.test", 66, 300);
        let err = verify_rrset(
            &[&forged],
            &[sig],
            &zone_with(&[&key], "example.test"),
            clock(),
            &unlimited(),
        )
        .unwrap_err();
        assert_eq!(err, VerifyError::BadSignature);
        assert_eq!(err.ede(), 6);
    }

    #[test]
    fn time_window_with_skew() {
        let key = LabKey::generate(KeyAlg::Ed25519, false);
        let zone = zone_with(&[&key], "example.test");
        let rr = a("www.example.test", 1, 300);
        let check = |inc: u64, exp: u64| {
            let sig = sign(&key, "example.test", &[&rr], inc, exp);
            verify_rrset(&[&rr], &[sig], &zone, clock(), &unlimited())
        };
        assert_eq!(
            check(NOW - 7200, NOW - 3600).unwrap_err(),
            VerifyError::SignatureExpired
        );
        assert_eq!(
            check(NOW + 3600, NOW + 7200).unwrap_err(),
            VerifyError::SignatureNotYetValid
        );
        // Within the 300 s skew at either end.
        assert!(check(NOW + 200, NOW + 7200).is_ok());
        assert!(check(NOW - 7200, NOW - 200).is_ok());
        assert_eq!(VerifyError::SignatureExpired.ede(), 7);
        assert_eq!(VerifyError::SignatureNotYetValid.ede(), 8);
    }

    #[test]
    fn signer_rules() {
        let key = LabKey::generate(KeyAlg::EcdsaP256, true);
        let rr = a("www.example.test", 1, 300);
        // Signed by a zone that isn't the one whose keys we hold.
        let sig = sign(&key, "other.test", &[&rr], NOW - 10, NOW + 3600);
        assert_eq!(
            verify_rrset(
                &[&rr],
                &[sig],
                &zone_with(&[&key], "example.test"),
                clock(),
                &unlimited()
            )
            .unwrap_err(),
            VerifyError::NoSignatures
        );
        // Signer not an ancestor of the owner.
        let sig = sign(&key, "other.test", &[&rr], NOW - 10, NOW + 3600);
        assert!(
            verify_rrset(
                &[&rr],
                &[sig],
                &zone_with(&[&key], "other.test"),
                clock(),
                &unlimited()
            )
            .is_err()
        );

        // DS must be signed by a strict ancestor; DNSKEY by the owner.
        let ds = ResourceRecord {
            name: n("example.test"),
            rtype: RecordType::DS,
            rclass: RecordClass::IN,
            ttl: 300,
            rdata: RData::Raw {
                type_code: 43,
                data: vec![1, 2, 13, 2, 0xAA],
            },
        };
        let self_signed = sign(&key, "example.test", &[&ds], NOW - 10, NOW + 3600);
        assert!(
            verify_rrset(
                &[&ds],
                &[self_signed],
                &zone_with(&[&key], "example.test"),
                clock(),
                &unlimited()
            )
            .is_err()
        );
        let parent_signed = sign(&key, "test", &[&ds], NOW - 10, NOW + 3600);
        assert!(
            verify_rrset(
                &[&ds],
                &[parent_signed],
                &zone_with(&[&key], "test"),
                clock(),
                &unlimited()
            )
            .is_ok()
        );

        let dnskey = key.dnskey_record("example.test", 300);
        let by_parent = sign(&key, "test", &[&dnskey], NOW - 10, NOW + 3600);
        assert!(
            verify_rrset(
                &[&dnskey],
                &[by_parent],
                &zone_with(&[&key], "test"),
                clock(),
                &unlimited()
            )
            .is_err()
        );
        let by_self = sign(&key, "example.test", &[&dnskey], NOW - 10, NOW + 3600);
        assert!(
            verify_rrset(
                &[&dnskey],
                &[by_self],
                &zone_with(&[&key], "example.test"),
                clock(),
                &unlimited()
            )
            .is_ok()
        );
    }

    #[test]
    fn unknown_key_is_dnskey_missing() {
        let signer = LabKey::generate(KeyAlg::EcdsaP256, false);
        let other = LabKey::generate(KeyAlg::EcdsaP256, false);
        let rr = a("www.example.test", 1, 300);
        let sig = sign(&signer, "example.test", &[&rr], NOW - 10, NOW + 3600);
        let err = verify_rrset(
            &[&rr],
            &[sig],
            &zone_with(&[&other], "example.test"),
            clock(),
            &unlimited(),
        )
        .unwrap_err();
        // Unless the key tags happen to collide, this is a missing key.
        if signer.key_tag() != other.key_tag() {
            assert_eq!(err, VerifyError::NoMatchingKey);
            assert_eq!(err.ede(), 9);
        }
    }

    #[test]
    fn wildcard_expansion_is_reported() {
        let key = LabKey::generate(KeyAlg::EcdsaP256, false);
        let wild = a("*.example.test", 5, 300);
        let mut sig = sign(&key, "example.test", &[&wild], NOW - 10, NOW + 3600);
        assert_eq!(sig.labels, 2);
        // The same signature replayed for an expanded name.
        let expanded = a("foo.example.test", 5, 300);
        sig.labels = 2;
        let v = verify_rrset(
            &[&expanded],
            &[sig],
            &zone_with(&[&key], "example.test"),
            clock(),
            &unlimited(),
        )
        .unwrap();
        assert_eq!(v.wildcard, Some(n("*.example.test")));
    }

    /// Regression (review C2): the zone's genuine `*.example.test NSEC`
    /// and its RRSIG, renamed to an existing owner, must not verify — it
    /// would prove NODATA for data that exists.
    #[test]
    fn renamed_wildcard_nsec_does_not_verify() {
        let key = LabKey::generate(KeyAlg::EcdsaP256, false);
        let zone = zone_with(&[&key], "example.test");
        let mut nsec_data = Vec::new();
        n("b.example.test").encode(&mut nsec_data);
        nsec_data.extend_from_slice(
            crate::dnssec::records::TypeBitmap::from_types(&[
                RecordType::A,
                RecordType::RRSIG,
                RecordType::NSEC,
            ])
            .as_wire(),
        );
        let at = |owner: &str| ResourceRecord {
            name: n(owner),
            rtype: RecordType::NSEC,
            rclass: RecordClass::IN,
            ttl: 300,
            rdata: RData::Raw {
                type_code: 47,
                data: nsec_data.clone(),
            },
        };
        let genuine = at("*.example.test");
        let sig = sign(&key, "example.test", &[&genuine], NOW - 10, NOW + 3600);
        assert!(
            verify_rrset(
                &[&genuine],
                std::slice::from_ref(&sig),
                &zone,
                clock(),
                &unlimited()
            )
            .is_ok()
        );
        let renamed = at("www.example.test");
        assert_eq!(
            verify_rrset(&[&renamed], &[sig], &zone, clock(), &unlimited()).unwrap_err(),
            VerifyError::NoSignatures
        );
    }

    #[test]
    fn keytrap_collisions_are_bounded() {
        // Many keys sharing the signature's key tag and algorithm, none of
        // them right: at most MAX_FAILURES_PER_RRSET verifications run.
        let signer = LabKey::generate(KeyAlg::EcdsaP256, false);
        let rr = a("www.example.test", 1, 300);
        let sig = sign(&signer, "example.test", &[&rr], NOW - 10, NOW + 3600);
        let impostors: Vec<LabKey> = (0..20)
            .map(|_| LabKey::generate(KeyAlg::EcdsaP256, false))
            .collect();
        let zone = ZoneKeys {
            zone: n("example.test"),
            keys: impostors
                .iter()
                .map(|k| k.public_key().with_key_tag(signer.key_tag()))
                .collect(),
        };
        let count = Cell::new(0);
        let take = || {
            count.set(count.get() + 1);
            true
        };
        let sigs = vec![sig; 10];
        assert_eq!(
            verify_rrset(&[&rr], &sigs, &zone, clock(), &take).unwrap_err(),
            VerifyError::BadSignature
        );
        assert_eq!(count.get(), MAX_FAILURES_PER_RRSET);
    }

    #[test]
    fn query_budget_stops_verification() {
        let key = LabKey::generate(KeyAlg::EcdsaP256, false);
        let rr = a("www.example.test", 1, 300);
        let sig = sign(&key, "example.test", &[&rr], NOW - 10, NOW + 3600);
        let err = verify_rrset(
            &[&rr],
            &[sig],
            &zone_with(&[&key], "example.test"),
            clock(),
            &|| false,
        )
        .unwrap_err();
        assert_eq!(err, VerifyError::Budget);
    }

    #[test]
    fn groups_rrsets_with_their_signatures() {
        let key = LabKey::generate(KeyAlg::EcdsaP256, false);
        let r1 = a("www.example.test", 1, 300);
        let r2 = a("www.example.test", 2, 300);
        let other = a("mail.example.test", 3, 300);
        let sig = key.rrsig_record(
            "example.test",
            &[&r1, &r2],
            NOW as u32 - 10,
            NOW as u32 + 3600,
        );
        let records = vec![r1.clone(), other.clone(), r2.clone(), sig];
        let sets = rrsets_with_sigs(&records);
        assert_eq!(sets.len(), 2);
        assert_eq!(sets[0].records.len(), 2);
        assert_eq!(sets[0].sigs.len(), 1);
        assert!(sets[1].sigs.is_empty());
    }
}
