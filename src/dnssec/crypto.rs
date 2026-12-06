//! Signature verification and DS digests on aws-lc-rs (the crypto library
//! rustls already links), plus Ed448 (which aws-lc-rs lacks) on the pure-Rust
//! RustCrypto `ed448-goldilocks`.

use super::algorithms::{Algorithm, DigestType};
use super::records::{Dnskey, Ds};
use crate::protocol::name::DnsName;
use aws_lc_rs::digest;
use aws_lc_rs::signature::{self, ParsedPublicKey, RsaPublicKeyComponents};
use ed448_goldilocks::{PUBLIC_KEY_LENGTH, SIGNATURE_LENGTH, Signature, VerifyingKey};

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
    key: Key,
}

/// The parsed key, by backend.
enum Key {
    AwsLc(ParsedPublicKey),
    /// Boxed: the decompressed point is several hundred bytes.
    Ed448(Box<VerifyingKey>),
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
            Algorithm::RsaSha1 | Algorithm::RsaSha1Nsec3Sha1 => Key::AwsLc(rsa_key(
                &dnskey.public_key,
                &signature::RSA_PKCS1_1024_8192_SHA1_FOR_LEGACY_USE_ONLY,
            )?),
            Algorithm::RsaSha256 => Key::AwsLc(rsa_key(
                &dnskey.public_key,
                &signature::RSA_PKCS1_1024_8192_SHA256_FOR_LEGACY_USE_ONLY,
            )?),
            Algorithm::RsaSha512 => Key::AwsLc(rsa_key(
                &dnskey.public_key,
                &signature::RSA_PKCS1_1024_8192_SHA512_FOR_LEGACY_USE_ONLY,
            )?),
            Algorithm::EcdsaP256Sha256 => Key::AwsLc(ec_key(
                &dnskey.public_key,
                64,
                &signature::ECDSA_P256_SHA256_FIXED,
            )?),
            Algorithm::EcdsaP384Sha384 => Key::AwsLc(ec_key(
                &dnskey.public_key,
                96,
                &signature::ECDSA_P384_SHA384_FIXED,
            )?),
            Algorithm::Ed25519 => {
                if dnskey.public_key.len() != 32 {
                    return Err(KeyError::Malformed);
                }
                Key::AwsLc(
                    ParsedPublicKey::new(&signature::ED25519, &dnskey.public_key)
                        .map_err(|_| KeyError::Malformed)?,
                )
            }
            Algorithm::Ed448 => Key::Ed448(Box::new(ed448_key(&dnskey.public_key)?)),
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
        match &self.key {
            Key::AwsLc(key) => key.verify_sig(data, signature).is_ok(),
            Key::Ed448(key) => ed448_verify(key, data, signature),
        }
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

/// An Ed448 DNSKEY is the 57-octet encoded point (RFC 8080 §3, RFC 8032
/// §5.2.2). Points that don't decode, and the identity, are malformed.
fn ed448_key(raw: &[u8]) -> Result<VerifyingKey, KeyError> {
    let bytes: &[u8; PUBLIC_KEY_LENGTH] = raw.try_into().map_err(|_| KeyError::Malformed)?;
    VerifyingKey::from_bytes(bytes).map_err(|_| KeyError::Malformed)
}

/// PureEdDSA Ed448 with an empty context — the only form DNSSEC uses
/// (RFC 8080 §4). Signatures are 114 octets, R || S (RFC 8080 §3); the
/// crate rejects a non-canonical S (S >= L, RFC 8032 §5.2.7).
fn ed448_verify(key: &VerifyingKey, data: &[u8], signature: &[u8]) -> bool {
    if signature.len() != SIGNATURE_LENGTH {
        return false;
    }
    Signature::from_slice(signature).is_ok_and(|sig| key.verify_raw(&sig, data).is_ok())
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
    fn ecdsa_and_eddsa_key_length_checked() {
        for (alg, len) in [
            (13u8, 63usize),
            (14, 95),
            (15, 31),
            (15, 33),
            (16, 56),
            (16, 58),
            (16, 32),
        ] {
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
        for (alg, allow_sha1) in [(1u8, true), (3, true), (5, false), (7, false), (253, true)] {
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

    fn ed448_dnskey(public_key: Vec<u8>) -> Dnskey {
        Dnskey {
            flags: 256,
            protocol: 3,
            algorithm: Algorithm::Ed448,
            public_key,
        }
    }

    /// RFC 8032 §7.4 test vectors (PureEdDSA Ed448) through `PublicKey`.
    #[test]
    fn rfc8032_ed448_vectors() {
        use crate::dnssec::test_util::hex;
        use ed448_goldilocks::SigningKey;
        let blank = (
            "6c82a562cb808d10d632be89c8513ebf6c929f34ddfa8c9f63c9960ef6e348a3
             528c8a3fcc2f044e39a3fc5b94492f8f032e7549a20098f95b",
            "5fd7449b59b461fd2ce787ec616ad46a1da1342485a70e1f8a0ea75d80e96778
             edf124769b46c7061bd6783df1e50f6cd1fa1abeafe8256180",
            "",
            "533a37f6bbe457251f023c0d88f976ae2dfb504a843e34d2074fd823d41a591f
             2b233f034f628281f2fd7a22ddd47d7828c59bd0a21bfd3980ff0d2028d4b18a
             9df63e006c5d1c2d345b925d8dc00b4104852db99ac5c7cdda8530a113a0f4db
             b61149f05a7363268c71d95808ff2e652600",
        );
        let one_octet = (
            "c4eab05d357007c632f3dbb48489924d552b08fe0c353a0d4a1f00acda2c463a
             fbea67c5e8d2877c5e3bc397a659949ef8021e954e0a12274e",
            "43ba28f430cdff456ae531545f7ecd0ac834a55d9358c0372bfa0c6c6798c086
             6aea01eb00742802b8438ea4cb82169c235160627b4c3a9480",
            "03",
            "26b8f91727bd62897af15e41eb43c377efb9c610d48f2335cb0bd0087810f435
             2541b143c4b981b7e18f62de8ccdf633fc1bf037ab7cd779805e0dbcc0aae1cb
             cee1afb2e027df36bc04dcecbf154336c19f0af7e0a6472905e799f1953d2a0f
             f3348ab21aa4adafd1d234441cf807c03a00",
        );
        for (secret, public, msg, sig) in [blank, one_octet] {
            let (secret, public, msg, sig) = (hex(secret), hex(public), hex(msg), hex(sig));
            let key = PublicKey::from_dnskey(&ed448_dnskey(public.clone()), false).unwrap();
            assert_eq!(key.algorithm(), Algorithm::Ed448);
            assert!(key.verify(&msg, &sig));

            // Signing (used by the test lab) is deterministic: the secret
            // key reproduces the public key and the signature.
            let signer = SigningKey::try_from(&secret[..]).unwrap();
            assert_eq!(&signer.verifying_key().to_bytes()[..], &public[..]);
            assert_eq!(&signer.sign_raw(&msg).to_bytes()[..], &sig[..]);

            // Corrupted R, corrupted S, another message.
            for i in [0, 60] {
                let mut bad = sig.clone();
                bad[i] ^= 0x01;
                assert!(!key.verify(&msg, &bad), "byte {i}");
            }
            assert!(!key.verify(b"other", &sig));
            // Wrong signature lengths are rejected, not truncated/padded.
            assert!(!key.verify(&msg, &sig[..113]));
            let mut long = sig.clone();
            long.push(0);
            assert!(!key.verify(&msg, &long));
            assert!(!key.verify(&msg, &[]));
        }

        // RFC 8032 §7.4 "1 octet (with context)": a context signature is
        // not PureEdDSA with the empty context DNSSEC uses (RFC 8080 §4).
        let key = PublicKey::from_dnskey(&ed448_dnskey(hex(one_octet.1)), false).unwrap();
        let ctx_sig = hex(
            "d4f8f6131770dd46f40867d6fd5d5055de43541f8c5e35abbcd001b32a89f7d2
             151f7647f11d8ca2ae279fb842d607217fce6e042f6815ea000c85741de5c8da
             1144a6a1aba7f96de42505d7a7298524fda538fccbbb754f578c1cad10d54d0d
             5428407e85dcbc98a49155c13764e66c3c00",
        );
        assert!(!key.verify(&[3], &ctx_sig));
    }

    #[test]
    fn ed448_rejects_non_canonical_s_and_bad_points() {
        use crate::dnssec::test_util::hex;
        let public = hex(
            "5fd7449b59b461fd2ce787ec616ad46a1da1342485a70e1f8a0ea75d80e96778
             edf124769b46c7061bd6783df1e50f6cd1fa1abeafe8256180",
        );
        let key = PublicKey::from_dnskey(&ed448_dnskey(public), false).unwrap();
        let sig = hex(
            "533a37f6bbe457251f023c0d88f976ae2dfb504a843e34d2074fd823d41a591f
             2b233f034f628281f2fd7a22ddd47d7828c59bd0a21bfd3980ff0d2028d4b18a
             9df63e006c5d1c2d345b925d8dc00b4104852db99ac5c7cdda8530a113a0f4db
             b61149f05a7363268c71d95808ff2e652600",
        );
        // The last octet of S must be zero (S < L < 2^446).
        let mut high = sig.clone();
        high[113] = 0x01;
        assert!(!key.verify(&[], &high));
        // S + L (same value mod L, non-canonical encoding) is rejected.
        let l = hex(
            "f34458ab92c27823558fc58d72c26c219036d6ae49db4ec4e923ca7cffffffff
             ffffffffffffffffffffffffffffffffffffffffffffff3f00",
        );
        let mut s_plus_l = sig.clone();
        let mut carry = 0u16;
        for (i, l_byte) in l.iter().enumerate() {
            let v = u16::from(s_plus_l[57 + i]) + u16::from(*l_byte) + carry;
            s_plus_l[57 + i] = v as u8;
            carry = v >> 8;
        }
        assert_eq!(carry, 0);
        assert!(!key.verify(&[], &s_plus_l));

        // 57 bytes that are not a curve point; the identity point (y = 1).
        let mut identity = vec![0u8; 57];
        identity[0] = 1;
        for bad in [vec![0xFF; 57], identity] {
            assert_eq!(
                PublicKey::from_dnskey(&ed448_dnskey(bad), false).err(),
                Some(KeyError::Malformed)
            );
        }
    }

    #[test]
    fn unknown_digest_type_has_no_digest() {
        assert!(ds_digest(&DnsName::root(), &[1, 2], DigestType::Unknown(3)).is_none());
    }
}
