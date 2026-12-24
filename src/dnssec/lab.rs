//! Signed test lab (plan H6): generates keys, signs a zone hierarchy with
//! NSEC or NSEC3 denial, and serves each zone from a mock authoritative
//! server (UDP + TCP on 127.0.0.1). A resolver built from the lab iterates
//! from the lab root with the lab root's DS as its only trust anchor.
//!
//! Test-only. Zones are deliberately simple: one nameserver per zone
//! (`ns.<zone>`, glue in the parent). Serves CNAME, DNAME (with the
//! synthesized CNAME) and wildcard expansions with their proofs.

use super::algorithms::{Algorithm, DigestType};
use super::canonical::{self, name_cmp, rrsig_label_count};
use super::crypto::{self, PublicKey};
use super::nsec3;
use super::records::{Dnskey, Ds, Nsec3, Rrsig, TypeBitmap};
use super::trust_anchor::{TrustAnchor, TrustAnchors};
use super::validator::{DnssecValidator, ValidatorSettings};
use crate::cache::CacheStore;
use crate::protocol::message::Message;
use crate::protocol::name::DnsName;
use crate::protocol::rcode::Rcode;
use crate::protocol::rdata::{RData, SoaData};
use crate::protocol::record::{RecordClass, RecordType, ResourceRecord};
use crate::resolver::Resolver;
use crate::resolver::transport::test_server::{self, MockServer};
use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::signature::{self, EcdsaKeyPair, Ed25519KeyPair, KeyPair, RsaKeyPair};
use parking_lot::{Mutex, RwLock};
use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;

pub const TTL: u32 = 3600;
/// The NSEC3 salt of lab zones: random per test process, so the proofs
/// are exercised with different salts across runs. (NSEC3 salts are public
/// by design — published in NSEC3PARAM — so nothing here is secret.)
fn nsec3_salt() -> &'static [u8] {
    static SALT: std::sync::OnceLock<[u8; 4]> = std::sync::OnceLock::new();
    SALT.get_or_init(|| {
        let mut salt = [0u8; 4];
        aws_lc_rs::rand::SecureRandom::fill(&SystemRandom::new(), &mut salt).expect("system RNG");
        salt
    })
}

fn now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

fn n(s: &str) -> DnsName {
    DnsName::from_str(s).unwrap()
}

fn rr(name: &DnsName, rtype: RecordType, ttl: u32, rdata: RData) -> ResourceRecord {
    ResourceRecord {
        name: name.clone(),
        rtype,
        rclass: RecordClass::IN,
        ttl,
        rdata,
    }
}

fn raw(name: &DnsName, rtype: RecordType, ttl: u32, data: Vec<u8>) -> ResourceRecord {
    rr(
        name,
        rtype,
        ttl,
        RData::Raw {
            type_code: u16::from(rtype),
            data,
        },
    )
}

// ------------------------------------------------------------------ keys

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyAlg {
    EcdsaP256,
    Ed25519,
    Ed448,
    RsaSha256,
}

impl KeyAlg {
    /// Every algorithm the lab can sign with.
    pub const ALL: [KeyAlg; 4] = [
        KeyAlg::EcdsaP256,
        KeyAlg::Ed25519,
        KeyAlg::Ed448,
        KeyAlg::RsaSha256,
    ];
}

enum Signer {
    Ec(EcdsaKeyPair),
    Ed(Ed25519KeyPair),
    Ed448(Box<ed448_goldilocks::SigningKey>),
    Rsa(RsaKeyPair),
}

/// A generated DNSSEC key pair.
pub struct LabKey {
    alg: KeyAlg,
    flags: u16,
    public: Vec<u8>,
    signer: Signer,
}

impl std::fmt::Debug for LabKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "LabKey({:?}, tag {})", self.alg, self.key_tag())
    }
}

impl LabKey {
    /// A new key; `ksk` sets the SEP flag (257) — the keys DS records
    /// point at and that sign the DNSKEY RRset.
    pub fn generate(alg: KeyAlg, ksk: bool) -> Self {
        let flags = if ksk { 257 } else { 256 };
        let (public, signer) = match alg {
            KeyAlg::EcdsaP256 => {
                let kp =
                    EcdsaKeyPair::generate(&signature::ECDSA_P256_SHA256_FIXED_SIGNING).unwrap();
                // Uncompressed SEC1 point 0x04||X||Y; DNSSEC wants X||Y.
                (kp.public_key().as_ref()[1..].to_vec(), Signer::Ec(kp))
            }
            KeyAlg::Ed25519 => {
                let kp = Ed25519KeyPair::generate().unwrap();
                (kp.public_key().as_ref().to_vec(), Signer::Ed(kp))
            }
            KeyAlg::Ed448 => {
                let mut secret = [0u8; ed448_goldilocks::SECRET_KEY_LENGTH];
                aws_lc_rs::rand::SecureRandom::fill(&SystemRandom::new(), &mut secret)
                    .expect("system RNG");
                let sk = ed448_goldilocks::SigningKey::try_from(&secret[..]).unwrap();
                (
                    sk.verifying_key().to_bytes().to_vec(),
                    Signer::Ed448(Box::new(sk)),
                )
            }
            KeyAlg::RsaSha256 => {
                let kp = RsaKeyPair::generate(aws_lc_rs::rsa::KeySize::Rsa2048).unwrap();
                let (n, e) = rsa_public_der(kp.public_key().as_ref());
                // RFC 3110: exponent length, exponent, modulus.
                let mut public = vec![e.len() as u8];
                public.extend_from_slice(&e);
                public.extend_from_slice(&n);
                (public, Signer::Rsa(kp))
            }
        };
        Self {
            alg,
            flags,
            public,
            signer,
        }
    }

    pub fn algorithm(&self) -> Algorithm {
        Algorithm::from(match self.alg {
            KeyAlg::EcdsaP256 => 13,
            KeyAlg::Ed25519 => 15,
            KeyAlg::Ed448 => 16,
            KeyAlg::RsaSha256 => 8,
        })
    }

    pub fn is_ksk(&self) -> bool {
        self.flags & 1 != 0
    }

    pub fn dnskey(&self) -> Dnskey {
        Dnskey {
            flags: self.flags,
            protocol: 3,
            algorithm: self.algorithm(),
            public_key: self.public.clone(),
        }
    }

    pub fn key_tag(&self) -> u16 {
        self.dnskey().key_tag()
    }

    pub fn dnskey_record(&self, owner: &str, ttl: u32) -> ResourceRecord {
        raw(&n(owner), RecordType::DNSKEY, ttl, self.dnskey().to_rdata())
    }

    pub fn public_key(&self) -> PublicKey {
        PublicKey::from_dnskey(&self.dnskey(), false).unwrap()
    }

    pub fn ds(&self, owner: &DnsName, digest_type: DigestType) -> Ds {
        let rdata = self.dnskey().to_rdata();
        Ds {
            key_tag: self.key_tag(),
            algorithm: self.algorithm(),
            digest_type,
            digest: crypto::ds_digest(owner, &rdata, digest_type).unwrap(),
        }
    }

    fn sign_bytes(&self, data: &[u8]) -> Vec<u8> {
        let rng = SystemRandom::new();
        match &self.signer {
            Signer::Ec(kp) => kp.sign(&rng, data).unwrap().as_ref().to_vec(),
            Signer::Ed(kp) => kp.sign(data).as_ref().to_vec(),
            Signer::Ed448(sk) => sk.sign_raw(data).to_bytes().to_vec(),
            Signer::Rsa(kp) => {
                let mut sig = vec![0u8; kp.public_modulus_len()];
                kp.sign(&signature::RSA_PKCS1_SHA256, &rng, data, &mut sig)
                    .unwrap();
                sig
            }
        }
    }

    /// Sign an RRset as zone `zone`.
    pub fn sign_rrset(
        &self,
        zone: &DnsName,
        rrset: &[&ResourceRecord],
        original_ttl: u32,
        inception: u32,
        expiration: u32,
    ) -> Rrsig {
        let mut sig = Rrsig {
            type_covered: rrset[0].rtype,
            algorithm: self.algorithm(),
            labels: rrsig_label_count(&rrset[0].name),
            original_ttl,
            expiration,
            inception,
            key_tag: self.key_tag(),
            signer: zone.clone(),
            signature: Vec::new(),
        };
        let data = canonical::signed_data(&sig, rrset).unwrap();
        sig.signature = self.sign_bytes(&data);
        sig
    }

    /// An RRSIG record over `rrset`, signed as `zone`.
    pub fn rrsig_record(
        &self,
        zone: &str,
        rrset: &[&ResourceRecord],
        inception: u32,
        expiration: u32,
    ) -> ResourceRecord {
        let sig = self.sign_rrset(&n(zone), rrset, rrset[0].ttl, inception, expiration);
        rrsig_to_record(&rrset[0].name, rrset[0].ttl, &sig)
    }
}

pub fn rrsig_to_record(owner: &DnsName, ttl: u32, sig: &Rrsig) -> ResourceRecord {
    let mut data = Vec::new();
    sig.signed_prefix(&mut data);
    data.extend_from_slice(&sig.signature);
    raw(owner, RecordType::RRSIG, ttl, data)
}

pub fn ds_to_record(owner: &DnsName, ds: &Ds) -> ResourceRecord {
    let mut data = ds.key_tag.to_be_bytes().to_vec();
    data.push(u8::from(ds.algorithm));
    data.push(u8::from(ds.digest_type));
    data.extend_from_slice(&ds.digest);
    raw(owner, RecordType::DS, TTL, data)
}

/// (modulus, exponent) from a DER RSAPublicKey (RFC 8017 A.1.1).
fn rsa_public_der(der: &[u8]) -> (Vec<u8>, Vec<u8>) {
    fn tlv(buf: &[u8]) -> (&[u8], &[u8]) {
        let (len, hdr) = match buf[1] {
            l if l < 0x80 => (l as usize, 2),
            0x81 => (buf[2] as usize, 3),
            0x82 => (u16::from_be_bytes([buf[2], buf[3]]) as usize, 4),
            _ => panic!("unexpected DER length"),
        };
        (&buf[hdr..hdr + len], &buf[hdr + len..])
    }
    let (seq, _) = tlv(der);
    let (n, rest) = tlv(seq);
    let (e, _) = tlv(rest);
    let strip = |b: &[u8]| {
        b.iter()
            .skip_while(|&&x| x == 0)
            .copied()
            .collect::<Vec<u8>>()
    };
    (strip(n), strip(e))
}

// ----------------------------------------------------------------- NSEC3

fn nsec3_rdata(
    flags: u8,
    iterations: u16,
    salt: &[u8],
    next: &[u8],
    types: &TypeBitmap,
) -> Vec<u8> {
    let mut d = vec![1, flags];
    d.extend_from_slice(&iterations.to_be_bytes());
    d.push(salt.len() as u8);
    d.extend_from_slice(salt);
    d.push(next.len() as u8);
    d.extend_from_slice(next);
    d.extend_from_slice(types.as_wire());
    d
}

/// An NSEC3 chain for `names` (owner, types at that owner) in `zone`.
pub fn nsec3_chain(
    zone: &DnsName,
    names: &[(&str, &[RecordType])],
    iterations: u16,
    opt_out: bool,
) -> Vec<(DnsName, Nsec3)> {
    nsec3_chain_salted(zone, names, nsec3_salt(), iterations, opt_out)
}

/// [`nsec3_chain`] with a chosen salt.
pub fn nsec3_chain_salted(
    zone: &DnsName,
    names: &[(&str, &[RecordType])],
    salt: &[u8],
    iterations: u16,
    opt_out: bool,
) -> Vec<(DnsName, Nsec3)> {
    let owners: Vec<(DnsName, Vec<RecordType>)> = names
        .iter()
        .map(|(name, t)| (n(name), t.to_vec()))
        .collect();
    build_nsec3(zone, &owners, salt, iterations, opt_out)
        .into_iter()
        .map(|r| {
            let RData::Raw { data, .. } = &r.rdata else {
                unreachable!()
            };
            (r.name.clone(), Nsec3::parse(data).unwrap())
        })
        .collect()
}

fn build_nsec3(
    zone: &DnsName,
    owners: &[(DnsName, Vec<RecordType>)],
    salt: &[u8],
    iterations: u16,
    opt_out: bool,
) -> Vec<ResourceRecord> {
    let mut hashed: Vec<([u8; 20], &Vec<RecordType>)> = owners
        .iter()
        .map(|(name, types)| (nsec3::hash(name, salt, iterations), types))
        .collect();
    hashed.sort_by_key(|(h, _)| *h);
    let flags = u8::from(opt_out);
    (0..hashed.len())
        .map(|i| {
            let (h, types) = hashed[i];
            let next = hashed[(i + 1) % hashed.len()].0;
            let mut owner_labels = vec![nsec3::base32hex_encode(&h).into_bytes()];
            owner_labels.extend(zone.labels().iter().map(<[u8]>::to_vec));
            let owner = DnsName::from_labels(&owner_labels).unwrap();
            raw(
                &owner,
                RecordType::NSEC3,
                TTL,
                nsec3_rdata(
                    flags,
                    iterations,
                    salt,
                    &next,
                    &TypeBitmap::from_types(types),
                ),
            )
        })
        .collect()
}

// ----------------------------------------------------------------- zones

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Denial {
    Nsec,
    Nsec3 { iterations: u16, opt_out: bool },
}

/// Which DS records the parent publishes for a zone.
#[derive(Debug, Clone)]
pub enum DsPolicy {
    /// SHA-256 DS for every KSK (the default).
    Ksks,
    /// No DS: an insecure delegation (even if the zone is signed).
    None,
    /// Exactly these DS records.
    Custom(Vec<Ds>),
}

/// A zone as the test describes it.
#[derive(Clone)]
pub struct ZoneSpec {
    pub name: DnsName,
    pub keys: Vec<Arc<LabKey>>,
    pub records: Vec<ResourceRecord>,
    pub denial: Denial,
    /// Signature validity relative to now, in seconds.
    pub inception: i64,
    pub expiration: i64,
    pub ds: DsPolicy,
    /// Serve without any DNSSEC records (a zone whose signatures were
    /// stripped, or an unsigned zone the parent still has DS for).
    pub serve_unsigned: bool,
    /// Drop RRSIGs of this algorithm from every answer.
    pub strip_sig_alg: Option<Algorithm>,
    /// Drop RRSIGs over everything but DNSKEY (signatures stripped from
    /// answers by a middlebox).
    pub strip_answer_sigs: bool,
    /// Corrupt every signature except those over DNSKEY (forged data).
    pub corrupt_sigs: bool,
    /// Leave NSEC / NSEC3 out of responses (denial proofs stripped).
    pub omit_denial: bool,
    /// Corrupt the signatures over these types only.
    pub corrupt_types: Vec<RecordType>,
    /// Synthesize DNAME CNAMEs pointing somewhere else.
    pub forge_dname_cname: bool,
    /// Answer this (existing) name from the wildcard: a wildcard
    /// signature replayed for a name that has its own data.
    pub replay_wildcard: Option<DnsName>,
    /// Extra DNSKEYs published (signed over) but never used to sign, e.g.
    /// an undersized RSA key.
    pub extra_dnskeys: Vec<Dnskey>,
    /// Serve only the DNSKEYs with these key tags (an attacker trimming
    /// the unauthenticated DNSKEY answer); RRSIGs are kept.
    pub serve_dnskey_tags: Option<Vec<u16>>,
}

impl ZoneSpec {
    fn new(name: DnsName, signed: bool) -> Self {
        let keys = if signed {
            vec![
                Arc::new(LabKey::generate(KeyAlg::EcdsaP256, true)),
                Arc::new(LabKey::generate(KeyAlg::EcdsaP256, false)),
            ]
        } else {
            Vec::new()
        };
        Self {
            name,
            keys,
            records: Vec::new(),
            denial: Denial::Nsec,
            inception: -3600,
            expiration: 86_400,
            ds: DsPolicy::Ksks,
            serve_unsigned: false,
            strip_sig_alg: None,
            strip_answer_sigs: false,
            corrupt_sigs: false,
            omit_denial: false,
            corrupt_types: Vec::new(),
            forge_dname_cname: false,
            replay_wildcard: None,
            extra_dnskeys: Vec::new(),
            serve_dnskey_tags: None,
        }
    }

    /// Add a CNAME record.
    pub fn cname(&mut self, owner: &str, target: &str) -> &mut Self {
        self.records.push(rr(
            &n(owner),
            RecordType::CNAME,
            TTL,
            RData::CNAME(n(target)),
        ));
        self
    }

    /// Add a DNAME record.
    pub fn dname(&mut self, owner: &str, target: &str) -> &mut Self {
        self.records.push(rr(
            &n(owner),
            RecordType::DNAME,
            TTL,
            RData::DNAME(n(target)),
        ));
        self
    }

    /// Add an A record.
    pub fn a(&mut self, owner: &str, last: u8) -> &mut Self {
        self.records.push(rr(
            &n(owner),
            RecordType::A,
            TTL,
            RData::A(Ipv4Addr::new(198, 51, 100, last)),
        ));
        self
    }

    pub fn ksks(&self) -> impl Iterator<Item = &Arc<LabKey>> {
        self.keys.iter().filter(|k| k.is_ksk())
    }

    /// The DS records the parent publishes for this zone.
    fn parent_ds(&self) -> Vec<Ds> {
        match &self.ds {
            DsPolicy::Ksks => self
                .ksks()
                .map(|k| k.ds(&self.name, DigestType::Sha256))
                .collect(),
            DsPolicy::None => Vec::new(),
            DsPolicy::Custom(list) => list.clone(),
        }
    }
}

/// The address octet given to zone number `i` (192.0.2.x).
fn zone_ip(i: usize) -> Ipv4Addr {
    Ipv4Addr::new(192, 0, 2, 10 + i as u8)
}

/// A zone as served: every record, DNSSEC ones included.
struct ServedZone {
    name: DnsName,
    records: Vec<ResourceRecord>,
    cuts: Vec<DnsName>,
    nsec3: Option<u16>,
    serve_unsigned: bool,
    strip_sig_alg: Option<Algorithm>,
    strip_answer_sigs: bool,
    omit_denial: bool,
    forge_dname_cname: bool,
    replay_wildcard: Option<DnsName>,
    serve_dnskey_tags: Option<Vec<u16>>,
}

fn is_dnssec_type(t: RecordType) -> bool {
    matches!(
        t,
        RecordType::RRSIG
            | RecordType::NSEC
            | RecordType::NSEC3
            | RecordType::DNSKEY
            | RecordType::DS
    )
}

/// Sign a zone spec (which already holds SOA, NS, glue, child NS and DS).
fn sign_zone(spec: &ZoneSpec) -> ServedZone {
    let zone = &spec.name;
    let cuts: Vec<DnsName> = spec
        .records
        .iter()
        .filter(|r| r.rtype == RecordType::NS && r.name != *zone)
        .map(|r| r.name.clone())
        .fold(Vec::new(), |mut acc, name| {
            if !acc.contains(&name) {
                acc.push(name);
            }
            acc
        });
    let below_cut = |name: &DnsName| cuts.iter().any(|c| name.is_subdomain_of(c) && name != c);
    let mut records = spec.records.clone();
    let nsec3 = match spec.denial {
        Denial::Nsec3 { iterations, .. } => Some(iterations),
        Denial::Nsec => None,
    };

    if spec.keys.is_empty() {
        return ServedZone {
            name: zone.clone(),
            records,
            cuts,
            nsec3: None,
            serve_unsigned: true,
            strip_sig_alg: None,
            strip_answer_sigs: false,
            omit_denial: false,
            forge_dname_cname: false,
            replay_wildcard: None,
            serve_dnskey_tags: None,
        };
    }

    for key in &spec.keys {
        records.push(raw(zone, RecordType::DNSKEY, TTL, key.dnskey().to_rdata()));
    }
    for key in &spec.extra_dnskeys {
        records.push(raw(zone, RecordType::DNSKEY, TTL, key.to_rdata()));
    }

    // Authoritative owners and their types (glue below cuts excluded).
    let mut owners: Vec<(DnsName, Vec<RecordType>)> = Vec::new();
    for r in records.iter().filter(|r| !below_cut(&r.name)) {
        match owners.iter_mut().find(|(o, _)| *o == r.name) {
            Some((_, types)) => {
                if !types.contains(&r.rtype) {
                    types.push(r.rtype)
                }
            }
            None => owners.push((r.name.clone(), vec![r.rtype])),
        }
    }
    let signed_at = |types: &[RecordType], name: &DnsName| {
        // An insecure cut (NS only) has no RRSIGs of its own.
        !(cuts.contains(name) && !types.contains(&RecordType::DS))
    };
    let soa_min = TTL;
    match spec.denial {
        Denial::Nsec => {
            owners.sort_by(|a, b| name_cmp(&a.0, &b.0));
            for i in 0..owners.len() {
                let (name, types) = &owners[i];
                let next = &owners[(i + 1) % owners.len()].0;
                let mut t = types.clone();
                t.push(RecordType::NSEC);
                t.push(RecordType::RRSIG);
                let mut data = Vec::new();
                next.encode(&mut data);
                data.extend_from_slice(TypeBitmap::from_types(&t).as_wire());
                records.push(raw(name, RecordType::NSEC, soa_min, data));
            }
        }
        Denial::Nsec3 {
            iterations,
            opt_out,
        } => {
            // Every owner and every empty non-terminal between it and the
            // apex; opt-out leaves insecure delegations out.
            let mut all: Vec<(DnsName, Vec<RecordType>)> = Vec::new();
            for (name, types) in &owners {
                if opt_out && cuts.contains(name) && !types.contains(&RecordType::DS) {
                    continue;
                }
                let mut t = types.clone();
                if signed_at(types, name) {
                    t.push(RecordType::RRSIG);
                }
                all.push((name.clone(), t));
            }
            for (name, _) in &owners {
                let mut anc = name.trim_left(1);
                while let Some(a) = anc {
                    if !a.is_subdomain_of(zone) || a == *zone {
                        break;
                    }
                    if !all.iter().any(|(o, _)| *o == a) {
                        all.push((a.clone(), Vec::new()));
                    }
                    anc = a.trim_left(1);
                }
            }
            records.extend(build_nsec3(zone, &all, nsec3_salt(), iterations, opt_out));
        }
    }

    // Sign every authoritative RRset: DNSKEY with the KSKs, the rest with
    // the ZSKs (or the KSKs if there are none). Delegation NS and glue
    // are not signed.
    let ksks: Vec<&Arc<LabKey>> = spec.keys.iter().filter(|k| k.is_ksk()).collect();
    let zsks: Vec<&Arc<LabKey>> = spec.keys.iter().filter(|k| !k.is_ksk()).collect();
    let (inc, exp) = (
        (now() + spec.inception) as u32,
        (now() + spec.expiration) as u32,
    );
    let mut sets: Vec<(DnsName, RecordType)> = Vec::new();
    for r in &records {
        if below_cut(&r.name)
            || (r.rtype == RecordType::NS && cuts.contains(&r.name))
            || sets.contains(&(r.name.clone(), r.rtype))
        {
            continue;
        }
        sets.push((r.name.clone(), r.rtype));
    }
    let mut sigs = Vec::new();
    for (name, rtype) in sets {
        let set: Vec<&ResourceRecord> = records
            .iter()
            .filter(|r| r.name == name && r.rtype == rtype)
            .collect();
        let signers = if rtype == RecordType::DNSKEY || zsks.is_empty() {
            &ksks
        } else {
            &zsks
        };
        for key in signers {
            let mut sig = key.sign_rrset(zone, &set, set[0].ttl, inc, exp);
            if ((spec.corrupt_sigs && rtype != RecordType::DNSKEY)
                || spec.corrupt_types.contains(&rtype))
                && let Some(b) = sig.signature.last_mut()
            {
                *b ^= 0xFF;
            }
            sigs.push(rrsig_to_record(&name, set[0].ttl, &sig));
        }
    }
    records.extend(sigs);

    ServedZone {
        name: zone.clone(),
        records,
        cuts,
        nsec3,
        serve_unsigned: spec.serve_unsigned,
        strip_sig_alg: spec.strip_sig_alg,
        strip_answer_sigs: spec.strip_answer_sigs,
        omit_denial: spec.omit_denial,
        forge_dname_cname: spec.forge_dname_cname,
        replay_wildcard: spec.replay_wildcard.clone(),
        serve_dnskey_tags: spec.serve_dnskey_tags.clone(),
    }
}

impl ServedZone {
    fn rrset(&self, name: &DnsName, rtype: RecordType) -> Vec<ResourceRecord> {
        self.records
            .iter()
            .filter(|r| r.name == *name && r.rtype == rtype)
            .cloned()
            .collect()
    }

    fn sigs(&self, name: &DnsName, covered: RecordType) -> Vec<ResourceRecord> {
        self.records
            .iter()
            .filter(|r| r.name == *name && r.rtype == RecordType::RRSIG)
            .filter(|r| {
                let RData::Raw { data, .. } = &r.rdata else {
                    return false;
                };
                Rrsig::parse(data).is_ok_and(|s| {
                    s.type_covered == covered && Some(s.algorithm) != self.strip_sig_alg
                })
            })
            .cloned()
            .collect()
    }

    fn with_sigs(&self, name: &DnsName, rtype: RecordType) -> Vec<ResourceRecord> {
        let mut out = self.rrset(name, rtype);
        if !out.is_empty() {
            out.extend(self.sigs(name, rtype));
        }
        out
    }

    fn exists(&self, name: &DnsName) -> bool {
        self.records.iter().any(|r| {
            !matches!(r.rtype, RecordType::NSEC3 | RecordType::RRSIG)
                && r.name.is_subdomain_of(name)
        })
    }

    fn nsec3_records(&self) -> Vec<(ResourceRecord, Nsec3)> {
        self.records
            .iter()
            .filter(|r| r.rtype == RecordType::NSEC3)
            .filter_map(|r| {
                let RData::Raw { data, .. } = &r.rdata else {
                    return None;
                };
                Some((r.clone(), Nsec3::parse(data).ok()?))
            })
            .collect()
    }

    /// NSEC3 matching `name`, or covering it.
    fn nsec3_for(&self, name: &DnsName, covering: bool) -> Option<ResourceRecord> {
        let iterations = self.nsec3?;
        let h = nsec3::hash(name, nsec3_salt(), iterations);
        self.nsec3_records().into_iter().find_map(|(r, rec)| {
            let owner = nsec3::owner_hash(&r.name)?;
            let hit = if covering {
                let (o, nx) = (owner.as_slice(), rec.next_hashed.as_slice());
                if o < nx {
                    o < &h[..] && &h[..] < nx
                } else {
                    &h[..] > o || &h[..] < nx
                }
            } else {
                owner == h
            };
            hit.then_some(r)
        })
    }

    fn signed(&self, r: ResourceRecord) -> Vec<ResourceRecord> {
        let mut out = self.sigs(&r.name, r.rtype);
        out.insert(0, r);
        out
    }

    /// Proof that `name` (which exists) has no data of the asked type.
    fn nodata_proof(&self, name: &DnsName) -> Vec<ResourceRecord> {
        if self.nsec3.is_none() {
            let at = self.with_sigs(name, RecordType::NSEC);
            if !at.is_empty() {
                return at;
            }
            // Empty non-terminal: the NSEC that covers it (its next name
            // is below it).
            return self
                .records
                .iter()
                .filter(|r| r.rtype == RecordType::NSEC)
                .filter(|r| name_cmp(&r.name, name) == std::cmp::Ordering::Less)
                .max_by(|a, b| name_cmp(&a.name, &b.name))
                .cloned()
                .map(|r| self.signed(r))
                .unwrap_or_default();
        }
        if let Some(r) = self.nsec3_for(name, false) {
            return self.signed(r);
        }
        // Opt-out: closest encloser + covering span for the next closer.
        let mut out = Vec::new();
        let mut next_closer = name.clone();
        let mut anc = name.trim_left(1);
        while let Some(a) = anc {
            if let Some(ce) = self.nsec3_for(&a, false) {
                out.extend(self.signed(ce));
                if let Some(cover) = self.nsec3_for(&next_closer, true) {
                    out.extend(self.signed(cover));
                }
                break;
            }
            next_closer = a.clone();
            anc = a.trim_left(1);
        }
        out
    }

    /// Proof that `name` does not exist (closest encloser + no wildcard).
    fn nxdomain_proof(&self, name: &DnsName) -> Vec<ResourceRecord> {
        let mut out = Vec::new();
        let mut ce = name.trim_left(1);
        while let Some(c) = &ce {
            if self.exists(c) {
                break;
            }
            ce = c.trim_left(1);
        }
        let ce = ce.unwrap_or_else(|| self.name.clone());
        let mut wild_labels = vec![b"*".to_vec()];
        wild_labels.extend(ce.labels().iter().map(<[u8]>::to_vec));
        let wildcard = DnsName::from_labels(&wild_labels).unwrap();
        if self.nsec3.is_none() {
            for target in [name, &wildcard] {
                let cover = self
                    .records
                    .iter()
                    .filter(|r| r.rtype == RecordType::NSEC)
                    .filter(|r| name_cmp(&r.name, target) == std::cmp::Ordering::Less)
                    .max_by(|a, b| name_cmp(&a.name, &b.name))
                    .cloned();
                if let Some(c) = cover
                    && !out.contains(&c)
                {
                    out.extend(self.signed(c));
                }
            }
            return out;
        }
        let mut next_closer = name.clone();
        while next_closer.trim_left(1).as_ref() != Some(&ce) {
            next_closer = next_closer.trim_left(1).unwrap();
        }
        for r in [
            self.nsec3_for(&ce, false),
            self.nsec3_for(&next_closer, true),
            self.nsec3_for(&wildcard, true),
        ]
        .into_iter()
        .flatten()
        {
            if !out.contains(&r) {
                out.extend(self.signed(r));
            }
        }
        out
    }

    fn answer(&self, q: &Message) -> Message {
        let mut resp = test_server::reply_to(q);
        let question = &q.questions[0];
        let (qname, qtype) = (&question.name, question.qtype);
        if !qname.is_subdomain_of(&self.name) {
            resp.header.rcode = Rcode::Refused;
            return resp;
        }
        let dnssec = q.edns.as_ref().is_some_and(|o| o.dnssec_ok) && !self.serve_unsigned;
        resp.header.aa = true;

        // Referral to a child zone (DS is answered here, at the parent).
        if let Some(cut) = self
            .cuts
            .iter()
            .filter(|c| qname.is_subdomain_of(c))
            .max_by_key(|c| c.label_count())
            && !(qtype == RecordType::DS && qname == cut)
        {
            resp.header.aa = false;
            resp.authority = self.rrset(cut, RecordType::NS);
            if dnssec {
                let ds = self.with_sigs(cut, RecordType::DS);
                if ds.is_empty() {
                    resp.authority.extend(self.nodata_proof(cut));
                } else {
                    resp.authority.extend(ds);
                }
            }
            for ns in self.rrset(cut, RecordType::NS) {
                if let RData::NS(target) = &ns.rdata {
                    resp.additional.extend(self.rrset(target, RecordType::A));
                }
            }
            return self.finish(resp, dnssec);
        }

        // A DNAME above the name: the DNAME and the CNAME it synthesizes.
        if let Some(d) = self
            .records
            .iter()
            .filter(|r| r.rtype == RecordType::DNAME)
            .filter(|r| qname.is_subdomain_of(&r.name) && *qname != r.name)
            .max_by_key(|r| r.name.label_count())
            .cloned()
        {
            let RData::DNAME(target) = &d.rdata else {
                unreachable!()
            };
            resp.answers = self.with_sigs(&d.name, RecordType::DNAME);
            let keep = qname.label_count() - d.name.label_count();
            let mut labels: Vec<Vec<u8>> = qname
                .labels()
                .iter()
                .take(keep)
                .map(<[u8]>::to_vec)
                .collect();
            let target = if self.forge_dname_cname {
                n("forged.invalid")
            } else {
                target.clone()
            };
            labels.extend(target.labels().iter().map(<[u8]>::to_vec));
            if let Ok(synth) = DnsName::from_labels(&labels) {
                resp.answers
                    .push(rr(qname, RecordType::CNAME, d.ttl, RData::CNAME(synth)));
            }
            return self.finish(resp, dnssec);
        }

        let replay = self.replay_wildcard.as_ref() == Some(qname);
        if (replay || !self.exists(qname))
            && let Some((wild, ce)) = self.wildcard_for(qname)
        {
            return self.answer_from_wildcard(resp, qname, qtype, &wild, &ce, dnssec);
        }

        let data = self.rrset(qname, qtype);
        let cname = self.rrset(qname, RecordType::CNAME);
        if !data.is_empty() {
            resp.answers = self.with_sigs(qname, qtype);
            if qtype == RecordType::DNSKEY
                && let Some(tags) = &self.serve_dnskey_tags
            {
                resp.answers.retain(|r| {
                    r.rtype != RecordType::DNSKEY
                        || matches!(&r.rdata, RData::Raw { data, .. }
                            if Dnskey::parse(data).is_ok_and(|k| tags.contains(&k.key_tag())))
                });
            }
            if self.strip_answer_sigs && qtype != RecordType::DNSKEY {
                resp.answers.retain(|r| r.rtype != RecordType::RRSIG);
            }
        } else if !cname.is_empty() && qtype != RecordType::CNAME {
            resp.answers = self.with_sigs(qname, RecordType::CNAME);
        } else {
            resp.authority = self.with_sigs(&self.name, RecordType::SOA);
            if self.exists(qname) {
                if dnssec {
                    resp.authority.extend(self.nodata_proof(qname));
                }
            } else {
                resp.header.rcode = Rcode::NxDomain;
                if dnssec {
                    resp.authority.extend(self.nxdomain_proof(qname));
                }
            }
        }
        self.finish(resp, dnssec)
    }

    /// The wildcard that would answer `name` (`*.` + its closest
    /// encloser), if the zone has one there.
    fn wildcard_for(&self, name: &DnsName) -> Option<(DnsName, DnsName)> {
        let mut ce = name.trim_left(1)?;
        while !self.exists(&ce) {
            ce = ce.trim_left(1)?;
        }
        let mut labels = vec![b"*".to_vec()];
        labels.extend(ce.labels().iter().map(<[u8]>::to_vec));
        let wild = DnsName::from_labels(&labels).ok()?;
        self.records
            .iter()
            .any(|r| r.name == wild && !is_dnssec_type(r.rtype))
            .then_some((wild, ce))
    }

    /// The NSEC covering `name` (the one before it in canonical order).
    fn nsec_before(&self, name: &DnsName) -> Vec<ResourceRecord> {
        self.records
            .iter()
            .filter(|r| r.rtype == RecordType::NSEC)
            .filter(|r| name_cmp(&r.name, name) == std::cmp::Ordering::Less)
            .max_by(|a, b| name_cmp(&a.name, &b.name))
            .cloned()
            .map(|r| self.signed(r))
            .unwrap_or_default()
    }

    /// `name` one label below `ce`, towards `name`.
    fn next_closer(name: &DnsName, ce: &DnsName) -> DnsName {
        name.trim_left(name.label_count() - ce.label_count() - 1)
            .unwrap()
    }

    /// A wildcard expansion (RFC 4592), or a wildcard NODATA, with the
    /// proofs: no closer match, and (NODATA) no type at the wildcard.
    fn answer_from_wildcard(
        &self,
        mut resp: Message,
        qname: &DnsName,
        qtype: RecordType,
        wild: &DnsName,
        ce: &DnsName,
        dnssec: bool,
    ) -> Message {
        let source = if !self.rrset(wild, qtype).is_empty() {
            Some(qtype)
        } else if qtype != RecordType::CNAME && !self.rrset(wild, RecordType::CNAME).is_empty() {
            Some(RecordType::CNAME)
        } else {
            None
        };
        let next_closer = Self::next_closer(qname, ce);
        let mut proof = Vec::new();
        if self.nsec3.is_none() {
            proof.extend(self.nsec_before(qname));
        } else if let Some(r) = self.nsec3_for(&next_closer, true) {
            proof.extend(self.signed(r));
        }
        match source {
            Some(t) => {
                resp.answers = self
                    .with_sigs(wild, t)
                    .into_iter()
                    .map(|mut r| {
                        r.name = qname.clone();
                        r
                    })
                    .collect();
                if dnssec {
                    resp.authority = proof;
                }
            }
            None => {
                resp.authority = self.with_sigs(&self.name, RecordType::SOA);
                if dnssec {
                    if self.nsec3.is_none() {
                        proof.extend(self.with_sigs(wild, RecordType::NSEC));
                    } else {
                        for r in [self.nsec3_for(ce, false), self.nsec3_for(wild, false)]
                            .into_iter()
                            .flatten()
                        {
                            proof.extend(self.signed(r));
                        }
                    }
                    resp.authority.extend(proof);
                }
            }
        }
        self.finish(resp, dnssec)
    }

    /// Drop DNSSEC records when the client didn't ask for them (or the
    /// zone is served stripped). DS stays only for DS queries.
    fn finish(&self, mut resp: Message, dnssec: bool) -> Message {
        if self.omit_denial {
            let denial = |r: &ResourceRecord| {
                matches!(r.rtype, RecordType::NSEC | RecordType::NSEC3)
                    || (r.rtype == RecordType::RRSIG
                        && matches!(&r.rdata, RData::Raw { data, .. }
                            if Rrsig::parse(data).is_ok_and(|s| matches!(s.type_covered, RecordType::NSEC | RecordType::NSEC3))))
            };
            resp.authority.retain(|r| !denial(r));
        }
        if !dnssec {
            let asked = resp.questions[0].qtype;
            let keep = |r: &ResourceRecord| !is_dnssec_type(r.rtype) || r.rtype == asked;
            resp.answers
                .retain(|r| keep(r) && r.rtype != RecordType::RRSIG);
            resp.authority.retain(|r| !is_dnssec_type(r.rtype));
            if self.serve_unsigned {
                resp.answers.retain(|r| !is_dnssec_type(r.rtype));
            }
        }
        resp
    }
}

// ------------------------------------------------------------------- lab

pub struct LabBuilder {
    zones: Vec<ZoneSpec>,
}

impl LabBuilder {
    /// A lab with a signed root zone.
    pub fn new() -> Self {
        Self {
            zones: vec![ZoneSpec::new(DnsName::root(), true)],
        }
    }

    /// Add (or get) a signed zone with one ECDSA KSK and one ZSK.
    pub fn zone(&mut self, name: &str) -> &mut ZoneSpec {
        self.zone_with(name, true)
    }

    /// Add (or get) an unsigned zone.
    pub fn unsigned_zone(&mut self, name: &str) -> &mut ZoneSpec {
        self.zone_with(name, false)
    }

    fn zone_with(&mut self, name: &str, signed: bool) -> &mut ZoneSpec {
        let name = n(name);
        let i = match self.zones.iter().position(|z| z.name == name) {
            Some(i) => i,
            None => {
                self.zones.push(ZoneSpec::new(name, signed));
                self.zones.len() - 1
            }
        };
        &mut self.zones[i]
    }

    pub async fn build(mut self) -> Lab {
        self.zones.sort_by_key(|z| z.name.label_count());
        let names: Vec<DnsName> = self.zones.iter().map(|z| z.name.clone()).collect();

        for i in 0..self.zones.len() {
            let zone = names[i].clone();
            let ns_name = if zone.is_root() {
                n("a.root-servers.lab")
            } else {
                ns_of(&zone)
            };
            let ip = zone_ip(i);
            let z = &mut self.zones[i];
            z.records.push(rr(
                &zone,
                RecordType::SOA,
                TTL,
                RData::SOA(SoaData {
                    mname: ns_name.clone(),
                    rname: n("hostmaster.lab"),
                    serial: 1,
                    refresh: 3600,
                    retry: 600,
                    expire: 86_400,
                    minimum: TTL,
                }),
            ));
            z.records
                .push(rr(&zone, RecordType::NS, TTL, RData::NS(ns_name.clone())));
            if !zone.is_root() {
                z.records
                    .push(rr(&ns_name, RecordType::A, TTL, RData::A(ip)));
                // Delegation in the closest enclosing zone.
                let parent = (0..i)
                    .rev()
                    .find(|&p| zone.is_subdomain_of(&names[p]))
                    .expect("root encloses every zone");
                let ds = self.zones[i].parent_ds();
                let p = &mut self.zones[parent];
                p.records
                    .push(rr(&zone, RecordType::NS, TTL, RData::NS(ns_name.clone())));
                p.records
                    .push(rr(&ns_name, RecordType::A, TTL, RData::A(ip)));
                p.records.extend(ds.iter().map(|d| ds_to_record(&zone, d)));
            }
        }

        let mut served = HashMap::new();
        let mut mocks = HashMap::new();
        let mut map = HashMap::new();
        for (i, spec) in self.zones.iter().enumerate() {
            let zone = Arc::new(RwLock::new(sign_zone(spec)));
            let z = zone.clone();
            let mock = test_server::start(Arc::new(move |q, _| Some(z.read().answer(q)))).await;
            map.insert(IpAddr::V4(zone_ip(i)), mock.addr);
            served.insert(spec.name.clone(), zone);
            mocks.insert(spec.name.clone(), mock);
        }
        let anchors = TrustAnchors::new(
            self.zones[0]
                .ksks()
                .map(|k| TrustAnchor {
                    owner: DnsName::root(),
                    ds: k.ds(&DnsName::root(), DigestType::Sha256),
                })
                .collect(),
        );
        Lab {
            specs: Mutex::new(
                self.zones
                    .into_iter()
                    .map(|z| (z.name.clone(), z))
                    .collect(),
            ),
            served,
            mocks,
            map,
            anchors,
        }
    }
}

pub fn ns_of(zone: &DnsName) -> DnsName {
    let mut labels = vec![b"ns".to_vec()];
    labels.extend(zone.labels().iter().map(<[u8]>::to_vec));
    DnsName::from_labels(&labels).unwrap()
}

pub struct Lab {
    specs: Mutex<HashMap<DnsName, ZoneSpec>>,
    served: HashMap<DnsName, Arc<RwLock<ServedZone>>>,
    mocks: HashMap<DnsName, MockServer>,
    pub map: HashMap<IpAddr, SocketAddr>,
    pub anchors: TrustAnchors,
}

impl Lab {
    pub fn settings(&self) -> ValidatorSettings {
        ValidatorSettings {
            anchors: self.anchors.clone(),
            ..ValidatorSettings::enabled()
        }
    }

    pub fn validator(&self) -> DnssecValidator {
        DnssecValidator::with_settings(self.settings())
    }

    /// An iterating, validating resolver rooted at the lab root.
    pub fn resolver(&self) -> Resolver {
        self.resolver_with(self.validator())
    }

    pub fn resolver_with(&self, validator: DnssecValidator) -> Resolver {
        Resolver::lab(
            CacheStore::new(10_000, 0, 86_400, 300),
            vec![self.mocks[&DnsName::root()].addr],
            self.map.clone(),
            validator,
        )
    }

    /// An iterating, validating resolver that uses `cache` (so a test can
    /// look at the entries, or serve them from the listener fast path).
    pub fn resolver_with_cache(&self, cache: CacheStore) -> Resolver {
        Resolver::lab(
            cache,
            vec![self.mocks[&DnsName::root()].addr],
            self.map.clone(),
            self.validator(),
        )
    }

    /// A mock recursive resolver (an upstream forwarder) answering from
    /// the lab zones: each question goes to the deepest zone holding the
    /// name (the parent for DS at a cut). `tamper` edits every response —
    /// a forwarder, or the path to it, that forges or strips data.
    pub async fn forwarder(
        &self,
        tamper: impl Fn(&mut Message) + Send + Sync + 'static,
    ) -> MockServer {
        let zones: Vec<(DnsName, Arc<RwLock<ServedZone>>)> = self
            .served
            .iter()
            .map(|(name, zone)| (name.clone(), zone.clone()))
            .collect();
        test_server::start(Arc::new(move |q, _| {
            let question = q.questions.first()?;
            let (_, zone) = zones
                .iter()
                .filter(|(z, _)| {
                    question.name.is_subdomain_of(z)
                        && !(question.qtype == RecordType::DS && question.name == *z)
                })
                .max_by_key(|(z, _)| z.label_count())?;
            let mut resp = zone.read().answer(q);
            resp.header.aa = false;
            resp.header.ra = true;
            tamper(&mut resp);
            Some(resp)
        }))
        .await
    }

    /// A validating resolver that forwards everything to `forwarder`.
    pub fn forwarding_resolver(&self, forwarder: SocketAddr, cache: CacheStore) -> Resolver {
        Resolver::new(cache, vec![forwarder], 10, self.validator(), false, 30)
    }

    /// Queries all of the lab's zone servers have received so far.
    pub fn total_queries(&self) -> usize {
        self.mocks
            .values()
            .map(|m| m.udp_count() + m.tcp_count())
            .sum()
    }

    /// The mock server of a zone (for query counts).
    pub fn server(&self, zone: &str) -> &MockServer {
        &self.mocks[&n(zone)]
    }

    /// Change a zone's spec and re-sign it in place. The parent's DS is
    /// not touched.
    pub fn update(&self, zone: &str, f: impl FnOnce(&mut ZoneSpec)) {
        let name = n(zone);
        let mut specs = self.specs.lock();
        let spec = specs.get_mut(&name).expect("zone exists");
        f(spec);
        *self.served[&name].write() = sign_zone(spec);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn lab_serves_signed_referrals_and_answers() {
        let mut b = LabBuilder::new();
        b.zone("test");
        b.zone("example.test").a("www.example.test", 1);
        let lab = b.build().await;
        let www = n("www.example.test");
        let q = |name: &DnsName, t: RecordType| {
            crate::resolver::transport::build_query(
                1,
                name,
                t,
                crate::resolver::transport::QueryFlags::iterative(true),
            )
        };

        let root = lab.served[&DnsName::root()].read();
        let r = root.answer(&q(&www, RecordType::A));
        assert!(!r.header.aa);
        assert!(
            r.authority
                .iter()
                .any(|x| x.rtype == RecordType::NS && x.name == n("test"))
        );
        assert!(r.authority.iter().any(|x| x.rtype == RecordType::DS));
        assert!(r.authority.iter().any(|x| x.rtype == RecordType::RRSIG));
        assert_eq!(r.additional.len(), 1);
        drop(root);

        let zone = lab.served[&n("example.test")].read();
        let r = zone.answer(&q(&www, RecordType::A));
        assert!(r.header.aa);
        assert_eq!(r.answers.len(), 2, "A + RRSIG");
        let r = zone.answer(&q(&www, RecordType::AAAA));
        assert!(r.answers.is_empty());
        assert!(
            r.authority
                .iter()
                .any(|x| x.rtype == RecordType::NSEC && x.name == www)
        );
        let r = zone.answer(&q(&n("nope.example.test"), RecordType::A));
        assert_eq!(r.header.rcode, Rcode::NxDomain);
    }
}
