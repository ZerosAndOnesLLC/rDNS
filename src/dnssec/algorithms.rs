/// DNSSEC signing algorithm numbers (IANA registry; implementation status
/// per RFC 8624 §3.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Algorithm {
    /// RSA/SHA-1 (algorithm 5) — validation is NOT RECOMMENDED; behind
    /// `dnssec_allow_sha1`.
    RsaSha1,
    /// RSASHA1-NSEC3-SHA1 (algorithm 7) — same signature as 5; behind
    /// `dnssec_allow_sha1`.
    RsaSha1Nsec3Sha1,
    /// RSA/SHA-256 (algorithm 8) — MUST implement
    RsaSha256,
    /// RSA/SHA-512 (algorithm 10)
    RsaSha512,
    /// ECDSA P-256/SHA-256 (algorithm 13) — MUST implement
    EcdsaP256Sha256,
    /// ECDSA P-384/SHA-384 (algorithm 14)
    EcdsaP384Sha384,
    /// Ed25519 (algorithm 15) — RECOMMENDED
    Ed25519,
    /// Ed448 (algorithm 16) — MAY implement
    Ed448,
    /// Any other algorithm
    Unknown(u8),
}

impl From<u8> for Algorithm {
    fn from(val: u8) -> Self {
        match val {
            5 => Self::RsaSha1,
            7 => Self::RsaSha1Nsec3Sha1,
            8 => Self::RsaSha256,
            10 => Self::RsaSha512,
            13 => Self::EcdsaP256Sha256,
            14 => Self::EcdsaP384Sha384,
            15 => Self::Ed25519,
            16 => Self::Ed448,
            v => Self::Unknown(v),
        }
    }
}

impl From<Algorithm> for u8 {
    fn from(val: Algorithm) -> u8 {
        match val {
            Algorithm::RsaSha1 => 5,
            Algorithm::RsaSha1Nsec3Sha1 => 7,
            Algorithm::RsaSha256 => 8,
            Algorithm::RsaSha512 => 10,
            Algorithm::EcdsaP256Sha256 => 13,
            Algorithm::EcdsaP384Sha384 => 14,
            Algorithm::Ed25519 => 15,
            Algorithm::Ed448 => 16,
            Algorithm::Unknown(v) => v,
        }
    }
}

impl Algorithm {
    /// Whether signatures with this algorithm can be validated. The SHA-1
    /// algorithms (5, 7) count only when `allow_sha1` is set; otherwise
    /// they are treated like an unknown algorithm (RFC 4035 §5.2: a zone
    /// signed only with unsupported algorithms is Insecure).
    pub fn is_supported(&self, allow_sha1: bool) -> bool {
        match self {
            Self::RsaSha1 | Self::RsaSha1Nsec3Sha1 => allow_sha1,
            Self::Unknown(_) => false,
            _ => true,
        }
    }

    /// Whether this is one of the RSA algorithms (RFC 3110 key format).
    pub fn is_rsa(&self) -> bool {
        matches!(
            self,
            Self::RsaSha1 | Self::RsaSha1Nsec3Sha1 | Self::RsaSha256 | Self::RsaSha512
        )
    }
}

/// DS digest types (IANA "Delegation Signer (DS) Resource Record (RR) Type
/// Digest Algorithms").
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum DigestType {
    /// 1 — still common; ignored when a stronger DS exists (RFC 4509 §3)
    Sha1,
    /// 2 — MUST implement
    Sha256,
    /// 4
    Sha384,
    /// Anything else (including GOST, 3)
    Unknown(u8),
}

impl From<u8> for DigestType {
    fn from(val: u8) -> Self {
        match val {
            1 => Self::Sha1,
            2 => Self::Sha256,
            4 => Self::Sha384,
            v => Self::Unknown(v),
        }
    }
}

impl From<DigestType> for u8 {
    fn from(val: DigestType) -> u8 {
        match val {
            DigestType::Sha1 => 1,
            DigestType::Sha256 => 2,
            DigestType::Sha384 => 4,
            DigestType::Unknown(v) => v,
        }
    }
}

impl DigestType {
    /// Digest length in bytes, or `None` for unknown digest types.
    pub fn output_len(&self) -> Option<usize> {
        match self {
            Self::Sha1 => Some(20),
            Self::Sha256 => Some(32),
            Self::Sha384 => Some(48),
            Self::Unknown(_) => None,
        }
    }

    pub fn is_supported(&self) -> bool {
        !matches!(self, Self::Unknown(_))
    }
}

/// DNSKEY flag: Zone Key (bit 7). Keys without it MUST NOT be used to
/// verify RRSIGs (RFC 4034 §2.1.1).
pub const DNSKEY_FLAG_ZONE_KEY: u16 = 0x0100;
/// DNSKEY flag: Secure Entry Point (bit 15), a hint only.
pub const DNSKEY_FLAG_SEP: u16 = 0x0001;
/// DNSKEY flag: Revoked (bit 8, RFC 5011 §7).
pub const DNSKEY_FLAG_REVOKE: u16 = 0x0080;
/// DNSKEY protocol field (always 3 for DNSSEC)
pub const DNSKEY_PROTOCOL: u8 = 3;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn algorithm_numbers_roundtrip() {
        for n in 0..=255u8 {
            assert_eq!(u8::from(Algorithm::from(n)), n);
            assert_eq!(u8::from(DigestType::from(n)), n);
        }
        assert_eq!(Algorithm::from(8), Algorithm::RsaSha256);
        assert_eq!(Algorithm::from(13), Algorithm::EcdsaP256Sha256);
        assert_eq!(Algorithm::from(15), Algorithm::Ed25519);
        assert_eq!(Algorithm::from(16), Algorithm::Ed448);
        assert_eq!(Algorithm::from(17), Algorithm::Unknown(17));
    }

    #[test]
    fn sha1_algorithms_need_the_switch() {
        for alg in [Algorithm::RsaSha1, Algorithm::RsaSha1Nsec3Sha1] {
            assert!(!alg.is_supported(false));
            assert!(alg.is_supported(true));
        }
        assert!(Algorithm::RsaSha256.is_supported(false));
        assert!(Algorithm::Ed448.is_supported(false));
        assert!(!Algorithm::Unknown(3).is_supported(true)); // DSA
        assert!(!Algorithm::Unknown(1).is_supported(true)); // RSAMD5
    }
}
