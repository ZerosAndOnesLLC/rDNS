//! Signature verification and DS digests on aws-lc-rs (the crypto library
//! rustls already links).

use super::algorithms::{Algorithm, DigestType};
use super::records::{Dnskey, Ds};
use crate::protocol::name::DnsName;
use aws_lc_rs::digest;
use aws_lc_rs::signature::{self, ParsedPublicKey, RsaPublicKeyComponents};

/// Smallest RSA modulus accepted (aws-lc rejects smaller keys); keys below
/// this are an unsupported algorithm *for that key*.
pub const RSA_MIN_BITS: usize = 1024;
/// Largest RSA modulus accepted (aws-lc's limit; also bounds verify cost).
pub const RSA_MAX_BITS: usize = 8192;

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum KeyError {
    /// Algorithm not implemented or disabled by policy (SHA-1 off).
    #[error("unsupported DNSKEY algorithm {0}")]
    UnsupportedAlgorithm(u8),
    /// RSA key outside the supported size range.
    #[error("unsupported RSA key size: {0} bits")]
    UnsupportedKeySize(usize),
    /// Key bytes don't form a valid key for the algorithm.
    #[error("malformed DNSKEY public key")]
    Malformed,
}

/// A DNSKEY parsed once into a verification key (cached with the zone's
/// keys so repeated verifications skip key parsing).
pub struct PublicKey {
    algorithm: Algorithm,
    key_tag: u16,
    key: ParsedPublicKey,
}

impl std::fmt::Debug for PublicKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PublicKey")
            .field("algorithm", &self.algorithm)
            .field("key_tag", &self.key_tag)
            .finish_non_exhaustive()
    }
}

impl PublicKey {
    /// Parse a DNSKEY for verification. `allow_sha1` enables algorithms 5
    /// and 7 (`dnssec_allow_sha1`).
    pub fn from_dnskey(dnskey: &Dnskey, allow_sha1: bool) -> Result<Self, KeyError> {
        let alg = dnskey.algorithm;
        if !alg.is_supported(allow_sha1) {
            return Err(KeyError::UnsupportedAlgorithm(u8::from(alg)));
        }
        let key = match alg {
            Algorithm::RsaSha1 | Algorithm::RsaSha1Nsec3Sha1 => rsa_key(
                &dnskey.public_key,
                &signature::RSA_PKCS1_1024_8192_SHA1_FOR_LEGACY_USE_ONLY,
            )?,
            Algorithm::RsaSha256 => rsa_key(
                &dnskey.public_key,
                &signature::RSA_PKCS1_1024_8192_SHA256_FOR_LEGACY_USE_ONLY,
            )?,
            Algorithm::RsaSha512 => rsa_key(
                &dnskey.public_key,
                &signature::RSA_PKCS1_1024_8192_SHA512_FOR_LEGACY_USE_ONLY,
            )?,
            Algorithm::EcdsaP256Sha256 => {
                ec_key(&dnskey.public_key, 64, &signature::ECDSA_P256_SHA256_FIXED)?
            }
            Algorithm::EcdsaP384Sha384 => {
                ec_key(&dnskey.public_key, 96, &signature::ECDSA_P384_SHA384_FIXED)?
            }
            Algorithm::Ed25519 => {
                if dnskey.public_key.len() != 32 {
                    return Err(KeyError::Malformed);
                }
                ParsedPublicKey::new(&signature::ED25519, &dnskey.public_key)
                    .map_err(|_| KeyError::Malformed)?
            }
            Algorithm::Unknown(n) => return Err(KeyError::UnsupportedAlgorithm(n)),
        };
        Ok(Self {
            algorithm: alg,
            key_tag: dnskey.key_tag(),
            key,
        })
    }

    pub fn algorithm(&self) -> Algorithm {
        self.algorithm
    }

    /// Test-only: pretend this key has another key tag (KeyTrap-style
    /// collisions without searching for colliding keys).
    #[cfg(test)]
    pub fn with_key_tag(mut self, key_tag: u16) -> Self {
        self.key_tag = key_tag;
        self
    }

    pub fn key_tag(&self) -> u16 {
        self.key_tag
    }

    /// Verify `signature` over `data` (the output of
    /// `canonical::signed_data`). ECDSA signatures are the fixed-width
    /// r||s form DNSSEC uses (RFC 6605 §4).
    pub fn verify(&self, data: &[u8], signature: &[u8]) -> bool {
        self.key.verify_sig(data, signature).is_ok()
    }
}

/// RSA public key in RFC 3110 §2 form: exponent length (1 octet, or 0 then
/// 2 octets), exponent, modulus.
fn rsa_key(
    raw: &[u8],
    params: &'static signature::RsaParameters,
) -> Result<ParsedPublicKey, KeyError> {
    let (exp_len, rest) = match raw {
        [0, hi, lo, rest @ ..] => (u16::from_be_bytes([*hi, *lo]) as usize, rest),
        [len, rest @ ..] if *len != 0 => (*len as usize, rest),
        _ => return Err(KeyError::Malformed),
    };
    if exp_len == 0 || exp_len >= rest.len() {
        return Err(KeyError::Malformed);
    }
    let (e, n) = rest.split_at(exp_len);
    // aws-lc wants big-endian integers without leading zeros.
    let strip = |b: &[u8]| -> Vec<u8> {
        let i = b.iter().position(|&x| x != 0).unwrap_or(b.len());
        b[i..].to_vec()
    };
    let (e, n) = (strip(e), strip(n));
    if e.is_empty() || n.is_empty() {
        return Err(KeyError::Malformed);
    }
    let bits = (n.len() - 1) * 8 + (8 - n[0].leading_zeros() as usize);
    if !(RSA_MIN_BITS..=RSA_MAX_BITS).contains(&bits) {
        return Err(KeyError::UnsupportedKeySize(bits));
    }
    RsaPublicKeyComponents {
        n: &n[..],
        e: &e[..],
    }
    .to_parsed_public_key(params)
    .map_err(|_| KeyError::Malformed)
}

/// ECDSA DNSKEYs are the raw X||Y point (RFC 6605 §4); aws-lc wants the
/// uncompressed SEC1 encoding, 0x04 || X || Y.
fn ec_key(
    raw: &[u8],
    len: usize,
    alg: &'static signature::EcdsaVerificationAlgorithm,
) -> Result<ParsedPublicKey, KeyError> {
    if raw.len() != len {
        return Err(KeyError::Malformed);
    }
    let mut point = Vec::with_capacity(len + 1);
    point.push(0x04);
    point.extend_from_slice(raw);
    ParsedPublicKey::new(alg, &point).map_err(|_| KeyError::Malformed)
}

/// DS digest of a DNSKEY: digest(owner canonical wire || DNSKEY rdata)
/// (RFC 4034 §5.1.4). `None` for unsupported digest types.
pub fn ds_digest(owner: &DnsName, dnskey_rdata: &[u8], digest_type: DigestType) -> Option<Vec<u8>> {
    let alg = match digest_type {
        DigestType::Sha1 => &digest::SHA1_FOR_LEGACY_USE_ONLY,
        DigestType::Sha256 => &digest::SHA256,
        DigestType::Sha384 => &digest::SHA384,
        DigestType::Unknown(_) => return None,
    };
    let mut ctx = digest::Context::new(alg);
    let mut owner_wire = Vec::with_capacity(owner.wire_len());
    owner.encode_canonical(&mut owner_wire);
    ctx.update(&owner_wire);
    ctx.update(dnskey_rdata);
    Some(ctx.finish().as_ref().to_vec())
}

/// Whether `ds` authenticates `dnskey` at `owner`: matching key tag and
/// algorithm, a supported digest type, and an equal digest.
pub fn ds_matches(ds: &Ds, owner: &DnsName, dnskey: &Dnskey) -> bool {
    if ds.algorithm != dnskey.algorithm {
        return false;
    }
    let rdata = dnskey.to_rdata();
    if ds.key_tag != super::records::key_tag(&rdata) {
        return false;
    }
    ds_digest(owner, &rdata, ds.digest_type).is_some_and(|d| d == ds.digest)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc3110_key_parsing_rejects_malformed() {
        let params = &signature::RSA_PKCS1_1024_8192_SHA256_FOR_LEGACY_USE_ONLY;
        for bad in [
            &[][..],
            &[0],
            &[0, 0],
            &[3, 1, 0, 1],    // exponent but no modulus
            &[0, 0, 0, 1, 2], // zero exponent length (long form)
        ] {
            assert_eq!(
                rsa_key(bad, params).err(),
                Some(KeyError::Malformed),
                "{bad:?}"
            );
        }
        // 512-bit modulus: unsupported for this key, not malformed.
        let mut small = vec![3, 1, 0, 1, 0xC1];
        small.extend_from_slice(&[0x55; 63]);
        assert_eq!(
            rsa_key(&small, params).err(),
            Some(KeyError::UnsupportedKeySize(512))
        );
        // Leading zero bytes in the modulus don't count towards its size.
        let mut padded = vec![3, 1, 0, 1, 0, 0];
        padded.extend_from_slice(&small[4..]);
        assert_eq!(
            rsa_key(&padded, params).err(),
            Some(KeyError::UnsupportedKeySize(512))
        );
    }

    #[test]
    fn ecdsa_and_ed25519_key_length_checked() {
        for (alg, len) in [(13u8, 63usize), (14, 95), (15, 31)] {
            let key = Dnskey {
                flags: 256,
                protocol: 3,
                algorithm: Algorithm::from(alg),
                public_key: vec![1; len],
            };
            assert_eq!(
                PublicKey::from_dnskey(&key, false).err(),
                Some(KeyError::Malformed)
            );
        }
        // An invalid P-256 point of the right length is rejected too.
        let key = Dnskey {
            flags: 256,
            protocol: 3,
            algorithm: Algorithm::EcdsaP256Sha256,
            public_key: vec![0xFF; 64],
        };
        assert_eq!(
            PublicKey::from_dnskey(&key, false).err(),
            Some(KeyError::Malformed)
        );
    }

    #[test]
    fn unsupported_algorithms() {
        for (alg, allow_sha1) in [(1u8, true), (5, false), (7, false), (16, true), (253, true)] {
            let key = Dnskey {
                flags: 256,
                protocol: 3,
                algorithm: Algorithm::from(alg),
                public_key: vec![3, 1, 0, 1, 0xC1],
            };
            assert_eq!(
                PublicKey::from_dnskey(&key, allow_sha1).err(),
                Some(KeyError::UnsupportedAlgorithm(alg))
            );
        }
    }

    #[test]
    fn unknown_digest_type_has_no_digest() {
        assert!(ds_digest(&DnsName::root(), &[1, 2], DigestType::Unknown(3)).is_none());
    }
}
