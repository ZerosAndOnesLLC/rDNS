//! Typed views of the DNSSEC record types (RFC 4034, RFC 5155), parsed from
//! raw rdata. Parsing is strict: anything malformed is an error rather than
//! a best-effort value, because every field feeds a security decision.

use super::algorithms::{
    Algorithm, DNSKEY_FLAG_REVOKE, DNSKEY_FLAG_SEP, DNSKEY_FLAG_ZONE_KEY, DigestType,
};
use crate::protocol::name::{DnsName, NameError};
use crate::protocol::record::RecordType;

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ParseError {
    #[error("{0} rdata too short")]
    TooShort(&'static str),
    #[error("{0} rdata has trailing bytes")]
    Trailing(&'static str),
    #[error("{0}: invalid name")]
    Name(&'static str),
    #[error("{0}: name must not be compressed")]
    Compressed(&'static str),
    #[error("type bitmap malformed")]
    Bitmap,
    #[error("{0}: field out of range")]
    Invalid(&'static str),
}

/// Decode an uncompressed name at `pos` inside a standalone rdata slice.
/// Compression pointers can't be resolved outside the message, and RFC 4034
/// forbids them in DNSSEC rdata, so they are rejected.
fn rdata_name(
    data: &[u8],
    pos: usize,
    what: &'static str,
    keep_case: bool,
) -> Result<(DnsName, usize), ParseError> {
    let decoded = if keep_case {
        DnsName::decode_preserving_case(data, pos)
    } else {
        DnsName::decode(data, pos)
    };
    let (name, used) = decoded.map_err(|e| match e {
        NameError::PointerLoop | NameError::PointerIntoHeader(_) => ParseError::Compressed(what),
        _ => ParseError::Name(what),
    })?;
    if used != name.wire_len() {
        return Err(ParseError::Compressed(what));
    }
    Ok((name, used))
}

// ---------------------------------------------------------------- DNSKEY

/// DNSKEY rdata (RFC 4034 §2).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Dnskey {
    pub flags: u16,
    pub protocol: u8,
    pub algorithm: Algorithm,
    pub public_key: Vec<u8>,
}

impl Dnskey {
    pub fn parse(data: &[u8]) -> Result<Self, ParseError> {
        if data.len() < 5 {
            return Err(ParseError::TooShort("DNSKEY"));
        }
        Ok(Self {
            flags: u16::from_be_bytes([data[0], data[1]]),
            protocol: data[2],
            algorithm: Algorithm::from(data[3]),
            public_key: data[4..].to_vec(),
        })
    }

    /// The wire rdata (input to key tags and DS digests).
    pub fn to_rdata(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(4 + self.public_key.len());
        out.extend_from_slice(&self.flags.to_be_bytes());
        out.push(self.protocol);
        out.push(u8::from(self.algorithm));
        out.extend_from_slice(&self.public_key);
        out
    }

    /// Zone Key flag set: the only keys that may verify RRSIGs.
    pub fn is_zone_key(&self) -> bool {
        self.flags & DNSKEY_FLAG_ZONE_KEY != 0
    }

    /// Secure Entry Point flag (a hint; never used for trust decisions).
    pub fn is_sep(&self) -> bool {
        self.flags & DNSKEY_FLAG_SEP != 0
    }

    /// Revoked (RFC 5011 §7): must not be used for validation.
    pub fn is_revoked(&self) -> bool {
        self.flags & DNSKEY_FLAG_REVOKE != 0
    }

    /// Key tag (RFC 4034 Appendix B). Algorithm 1 (RSAMD5) uses a different
    /// formula, but it is unsupported, so the tag is never used for it.
    pub fn key_tag(&self) -> u16 {
        key_tag(&self.to_rdata())
    }
}

/// Key tag of DNSKEY rdata (RFC 4034 Appendix B).
pub fn key_tag(rdata: &[u8]) -> u16 {
    let mut ac: u32 = 0;
    for (i, &byte) in rdata.iter().enumerate() {
        ac += if i & 1 == 0 {
            (byte as u32) << 8
        } else {
            byte as u32
        };
    }
    ac += (ac >> 16) & 0xFFFF;
    (ac & 0xFFFF) as u16
}

// -------------------------------------------------------------------- DS

/// DS rdata (RFC 4034 §5).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ds {
    pub key_tag: u16,
    pub algorithm: Algorithm,
    pub digest_type: DigestType,
    pub digest: Vec<u8>,
}

impl Ds {
    /// Parse DS rdata. A known digest type with the wrong digest length is
    /// an error; an unknown digest type is kept (it makes the DS
    /// unsupported, not malformed — RFC 6840 §5.2).
    pub fn parse(data: &[u8]) -> Result<Self, ParseError> {
        if data.len() < 5 {
            return Err(ParseError::TooShort("DS"));
        }
        let digest_type = DigestType::from(data[3]);
        let digest = data[4..].to_vec();
        if let Some(len) = digest_type.output_len()
            && digest.len() != len
        {
            return Err(ParseError::Invalid("DS digest length"));
        }
        Ok(Self {
            key_tag: u16::from_be_bytes([data[0], data[1]]),
            algorithm: Algorithm::from(data[2]),
            digest_type,
            digest,
        })
    }
}

// ----------------------------------------------------------------- RRSIG

/// RRSIG rdata (RFC 4034 §3).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Rrsig {
    pub type_covered: RecordType,
    pub algorithm: Algorithm,
    pub labels: u8,
    pub original_ttl: u32,
    pub expiration: u32,
    pub inception: u32,
    pub key_tag: u16,
    pub signer: DnsName,
    pub signature: Vec<u8>,
}

impl Rrsig {
    pub fn parse(data: &[u8]) -> Result<Self, ParseError> {
        if data.len() < 19 {
            return Err(ParseError::TooShort("RRSIG"));
        }
        let u32_at =
            |i: usize| u32::from_be_bytes([data[i], data[i + 1], data[i + 2], data[i + 3]]);
        let (signer, used) = rdata_name(data, 18, "RRSIG signer", false)?;
        let signature = data[18 + used..].to_vec();
        if signature.is_empty() {
            return Err(ParseError::TooShort("RRSIG signature"));
        }
        Ok(Self {
            type_covered: RecordType::from(u16::from_be_bytes([data[0], data[1]])),
            algorithm: Algorithm::from(data[2]),
            labels: data[3],
            original_ttl: u32_at(4),
            expiration: u32_at(8),
            inception: u32_at(12),
            key_tag: u16::from_be_bytes([data[16], data[17]]),
            signer,
            signature,
        })
    }

    /// RRSIG rdata without the signature, signer name lowercased: the first
    /// part of the signed data (RFC 4034 §3.1.8.1).
    pub fn signed_prefix(&self, buf: &mut Vec<u8>) {
        buf.extend_from_slice(&u16::from(self.type_covered).to_be_bytes());
        buf.push(u8::from(self.algorithm));
        buf.push(self.labels);
        buf.extend_from_slice(&self.original_ttl.to_be_bytes());
        buf.extend_from_slice(&self.expiration.to_be_bytes());
        buf.extend_from_slice(&self.inception.to_be_bytes());
        buf.extend_from_slice(&self.key_tag.to_be_bytes());
        self.signer.encode_canonical(buf);
    }

    /// Inception and expiration as absolute Unix times, resolved with RFC
    /// 1982 serial arithmetic around `now` (RFC 4034 §3.1.5), so the fields
    /// keep working past 2106.
    pub fn validity_window(&self, now: u64) -> (u64, u64) {
        (
            serial_to_absolute(self.inception, now),
            serial_to_absolute(self.expiration, now),
        )
    }

    /// Whether `now` lies inside [inception − skew, expiration + skew].
    /// A window whose expiration precedes its inception is never valid.
    pub fn is_time_valid(&self, now: u64, skew: u64) -> bool {
        let (inception, expiration) = self.validity_window(now);
        expiration >= inception
            && now.saturating_add(skew) >= inception
            && now <= expiration.saturating_add(skew)
    }
}

/// Map a 32-bit RRSIG timestamp to the absolute time closest to `now`
/// (within ±2^31 seconds).
fn serial_to_absolute(ts: u32, now: u64) -> u64 {
    let delta = ts.wrapping_sub(now as u32) as i32;
    now.saturating_add_signed(delta as i64)
}

// ------------------------------------------------------------ type bitmap

/// NSEC/NSEC3 type bitmap (RFC 4034 §4.1.2), kept in wire form.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct TypeBitmap {
    wire: Vec<u8>,
}

impl TypeBitmap {
    /// Validate and wrap bitmap bytes: windows strictly increasing, each
    /// 1..=32 octets. (Trailing zero octets are tolerated.)
    pub fn parse(data: &[u8]) -> Result<Self, ParseError> {
        let mut pos = 0;
        let mut last_window: Option<u8> = None;
        while pos < data.len() {
            if pos + 2 > data.len() {
                return Err(ParseError::Bitmap);
            }
            let (window, len) = (data[pos], data[pos + 1] as usize);
            if len == 0 || len > 32 || pos + 2 + len > data.len() {
                return Err(ParseError::Bitmap);
            }
            if last_window.is_some_and(|w| window <= w) {
                return Err(ParseError::Bitmap);
            }
            last_window = Some(window);
            pos += 2 + len;
        }
        Ok(Self {
            wire: data.to_vec(),
        })
    }

    /// Build a bitmap from a set of types (test fixtures and lab zones).
    pub fn from_types(types: &[RecordType]) -> Self {
        let mut codes: Vec<u16> = types.iter().map(|&t| u16::from(t)).collect();
        codes.sort_unstable();
        codes.dedup();
        let mut wire = Vec::new();
        let mut i = 0;
        while i < codes.len() {
            let window = (codes[i] >> 8) as u8;
            let mut bits = [0u8; 32];
            let mut max = 0;
            while i < codes.len() && (codes[i] >> 8) as u8 == window {
                let low = (codes[i] & 0xFF) as usize;
                bits[low / 8] |= 0x80 >> (low % 8);
                max = low / 8;
                i += 1;
            }
            wire.push(window);
            wire.push((max + 1) as u8);
            wire.extend_from_slice(&bits[..=max]);
        }
        Self { wire }
    }

    pub fn contains(&self, rtype: RecordType) -> bool {
        let code = u16::from(rtype);
        let (window, low) = ((code >> 8) as u8, (code & 0xFF) as usize);
        let mut pos = 0;
        while pos + 2 <= self.wire.len() {
            let (w, len) = (self.wire[pos], self.wire[pos + 1] as usize);
            if w == window {
                let byte = low / 8;
                return byte < len && self.wire[pos + 2 + byte] & (0x80 >> (low % 8)) != 0;
            }
            pos += 2 + len;
        }
        false
    }

    /// Every type in the bitmap, ascending.
    pub fn types(&self) -> Vec<RecordType> {
        let mut out = Vec::new();
        let mut pos = 0;
        while pos + 2 <= self.wire.len() {
            let (w, len) = (self.wire[pos] as u16, self.wire[pos + 1] as usize);
            for (i, &byte) in self.wire[pos + 2..pos + 2 + len].iter().enumerate() {
                for bit in 0..8 {
                    if byte & (0x80 >> bit) != 0 {
                        out.push(RecordType::from((w << 8) | (i * 8 + bit) as u16));
                    }
                }
            }
            pos += 2 + len;
        }
        out
    }

    pub fn as_wire(&self) -> &[u8] {
        &self.wire
    }
}

// ------------------------------------------------------------------ NSEC

/// NSEC rdata (RFC 4034 §4). The next name keeps its case: NSEC rdata is
/// not lowercased in canonical form (RFC 6840 §5.1).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Nsec {
    pub next: DnsName,
    pub types: TypeBitmap,
}

impl Nsec {
    pub fn parse(data: &[u8]) -> Result<Self, ParseError> {
        let (next, used) = rdata_name(data, 0, "NSEC next name", true)?;
        Ok(Self {
            next,
            types: TypeBitmap::parse(&data[used..])?,
        })
    }
}

// ----------------------------------------------------------------- NSEC3

/// NSEC3 hash algorithm 1: SHA-1 (the only one defined).
pub const NSEC3_HASH_SHA1: u8 = 1;
/// NSEC3 flags: Opt-Out (RFC 5155 §3.1.2.1).
pub const NSEC3_FLAG_OPT_OUT: u8 = 0x01;

/// NSEC3 rdata (RFC 5155 §3).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Nsec3 {
    pub hash_algorithm: u8,
    pub flags: u8,
    pub iterations: u16,
    pub salt: Vec<u8>,
    /// Raw hash of the next owner (not base32hex).
    pub next_hashed: Vec<u8>,
    pub types: TypeBitmap,
}

impl Nsec3 {
    pub fn parse(data: &[u8]) -> Result<Self, ParseError> {
        let (hash_algorithm, flags, iterations, salt, mut pos) = nsec3_params(data, "NSEC3")?;
        let hash_len = *data.get(pos).ok_or(ParseError::TooShort("NSEC3"))? as usize;
        pos += 1;
        if hash_len == 0 || pos + hash_len > data.len() {
            return Err(ParseError::TooShort("NSEC3 next hash"));
        }
        let next_hashed = data[pos..pos + hash_len].to_vec();
        pos += hash_len;
        Ok(Self {
            hash_algorithm,
            flags,
            iterations,
            salt,
            next_hashed,
            types: TypeBitmap::parse(&data[pos..])?,
        })
    }

    pub fn opt_out(&self) -> bool {
        self.flags & NSEC3_FLAG_OPT_OUT != 0
    }

    /// Whether a validator may use this record: a known hash algorithm and
    /// no flags other than Opt-Out (RFC 5155 §8.1–8.2).
    pub fn is_usable(&self) -> bool {
        self.hash_algorithm == NSEC3_HASH_SHA1 && self.flags & !NSEC3_FLAG_OPT_OUT == 0
    }
}

/// NSEC3PARAM rdata (RFC 5155 §4).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Nsec3Param {
    pub hash_algorithm: u8,
    pub flags: u8,
    pub iterations: u16,
    pub salt: Vec<u8>,
}

impl Nsec3Param {
    pub fn parse(data: &[u8]) -> Result<Self, ParseError> {
        let (hash_algorithm, flags, iterations, salt, pos) = nsec3_params(data, "NSEC3PARAM")?;
        if pos != data.len() {
            return Err(ParseError::Trailing("NSEC3PARAM"));
        }
        Ok(Self {
            hash_algorithm,
            flags,
            iterations,
            salt,
        })
    }
}

/// Shared NSEC3/NSEC3PARAM prefix: algorithm, flags, iterations, salt.
/// Returns the fields and the offset just past the salt.
fn nsec3_params(
    data: &[u8],
    what: &'static str,
) -> Result<(u8, u8, u16, Vec<u8>, usize), ParseError> {
    if data.len() < 5 {
        return Err(ParseError::TooShort(what));
    }
    let salt_len = data[4] as usize;
    if 5 + salt_len > data.len() {
        return Err(ParseError::TooShort(what));
    }
    Ok((
        data[0],
        data[1],
        u16::from_be_bytes([data[2], data[3]]),
        data[5..5 + salt_len].to_vec(),
        5 + salt_len,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc4034_nsec_example_parses() {
        // RFC 4034 §4.3: alfa.example.com. NSEC host.example.com.
        //                (A MX RRSIG NSEC TYPE1234)
        let mut rdata = b"\x04host\x07example\x03com\x00".to_vec();
        rdata.extend_from_slice(&[0x00, 0x06, 0x40, 0x01, 0x00, 0x00, 0x00, 0x03]);
        rdata.extend_from_slice(&[0x04, 0x1b]);
        rdata.extend_from_slice(&[0u8; 26]);
        rdata.push(0x20);
        let nsec = Nsec::parse(&rdata).unwrap();
        assert_eq!(nsec.next.to_dotted(), "host.example.com.");
        let expected = [
            RecordType::A,
            RecordType::MX,
            RecordType::RRSIG,
            RecordType::NSEC,
            RecordType::Unknown(1234),
        ];
        assert_eq!(nsec.types.types(), expected);
        for t in expected {
            assert!(nsec.types.contains(t), "{t}");
        }
        assert!(!nsec.types.contains(RecordType::AAAA));
        assert!(!nsec.types.contains(RecordType::Unknown(1235)));
        // from_types reproduces the RFC's wire bytes exactly.
        assert_eq!(
            TypeBitmap::from_types(&expected).as_wire(),
            nsec.types.as_wire()
        );
    }

    #[test]
    fn nsec_next_name_keeps_case() {
        let rdata = b"\x04HoSt\x07example\x00\x00\x01\x40";
        let nsec = Nsec::parse(rdata).unwrap();
        assert_eq!(&nsec.next.labels()[0], b"HoSt");
    }

    #[test]
    fn malformed_bitmaps_rejected() {
        for bad in [
            &[0x00][..],                           // truncated header
            &[0x00, 0x00],                         // zero-length window
            &[0x00, 0x21],                         // window longer than 32
            &[0x00, 0x02, 0x40],                   // shorter than declared
            &[0x01, 0x01, 0x40, 0x00, 0x01, 0x40], // windows out of order
            &[0x00, 0x01, 0x40, 0x00, 0x01, 0x40], // duplicate window
        ] {
            assert!(TypeBitmap::parse(bad).is_err(), "{bad:02x?}");
        }
        assert!(TypeBitmap::parse(&[]).unwrap().types().is_empty());
    }

    #[test]
    fn rrsig_rejects_compressed_signer_and_empty_signature() {
        let mut rdata = vec![0u8; 18];
        rdata.extend_from_slice(b"\x07example\x00");
        assert_eq!(
            Rrsig::parse(&rdata),
            Err(ParseError::TooShort("RRSIG signature"))
        );
        // Any pointer: into the slice, below a message header, or forward.
        for target in [0x0C, 0x00, 0x20] {
            let mut compressed = vec![0u8; 18];
            compressed.extend_from_slice(&[0xC0, target, 0xAA]);
            assert_eq!(
                Rrsig::parse(&compressed),
                Err(ParseError::Compressed("RRSIG signer")),
                "pointer to {target}"
            );
        }
    }

    #[test]
    fn rrsig_time_window_uses_serial_arithmetic() {
        let mut sig = Rrsig {
            type_covered: RecordType::A,
            algorithm: Algorithm::EcdsaP256Sha256,
            labels: 2,
            original_ttl: 300,
            inception: 1_000,
            expiration: 2_000,
            key_tag: 1,
            signer: DnsName::from_str("example").unwrap(),
            signature: vec![1],
        };
        assert!(sig.is_time_valid(1_500, 0));
        assert!(!sig.is_time_valid(999, 0));
        assert!(sig.is_time_valid(999, 1));
        assert!(!sig.is_time_valid(2_001, 0));
        assert!(sig.is_time_valid(2_001, 1));
        // Across the 2106 wrap: inception just before, expiration just after.
        let now = (1u64 << 32) + 50;
        sig.inception = u32::MAX - 100;
        sig.expiration = 100;
        assert!(sig.is_time_valid(now, 0));
        assert_eq!(sig.validity_window(now), ((1 << 32) - 101, (1 << 32) + 100));
        // Expiration before inception is never valid.
        sig.inception = 2_000;
        sig.expiration = 1_000;
        assert!(!sig.is_time_valid(1_500, 10_000));
    }

    #[test]
    fn ds_digest_length_checked() {
        let mut rdata = vec![0x12, 0x34, 8, 2];
        rdata.extend_from_slice(&[0u8; 31]);
        assert!(Ds::parse(&rdata).is_err());
        rdata.push(0);
        assert_eq!(Ds::parse(&rdata).unwrap().digest_type, DigestType::Sha256);
        // Unknown digest types parse (they're unsupported, not malformed).
        let unknown = [0x12, 0x34, 8, 99, 1, 2, 3];
        assert_eq!(
            Ds::parse(&unknown).unwrap().digest_type,
            DigestType::Unknown(99)
        );
    }

    #[test]
    fn nsec3_flags_and_usability() {
        // RFC 5155 Appendix A: 2t7b4g4vsa5smi47k61mv5bv1a22bojr.example.
        //   NSEC3 1 1 12 aabbccdd 2vptu5timamqttgl4luu9kg21e0aor3s A RRSIG
        let mut rdata = vec![1, 1, 0, 12, 4, 0xaa, 0xbb, 0xcc, 0xdd, 20];
        rdata.extend_from_slice(&[0x5a; 20]);
        rdata.extend_from_slice(
            TypeBitmap::from_types(&[RecordType::A, RecordType::RRSIG]).as_wire(),
        );
        let nsec3 = Nsec3::parse(&rdata).unwrap();
        assert_eq!(nsec3.iterations, 12);
        assert_eq!(nsec3.salt, [0xaa, 0xbb, 0xcc, 0xdd]);
        assert!(nsec3.opt_out() && nsec3.is_usable());
        assert!(nsec3.types.contains(RecordType::RRSIG));
        // Unknown hash algorithm or unknown flags: ignore (RFC 5155 §8.1–8.2).
        rdata[0] = 2;
        assert!(!Nsec3::parse(&rdata).unwrap().is_usable());
        rdata[0] = 1;
        rdata[1] = 0x02;
        assert!(!Nsec3::parse(&rdata).unwrap().is_usable());
        // Zero-length hash is malformed.
        assert!(Nsec3::parse(&[1, 0, 0, 0, 0, 0]).is_err());
        // NSEC3PARAM: RFC 5155 Appendix A "NSEC3PARAM 1 0 12 aabbccdd".
        let p = Nsec3Param::parse(&[1, 0, 0, 12, 4, 0xaa, 0xbb, 0xcc, 0xdd]).unwrap();
        assert_eq!((p.hash_algorithm, p.flags, p.iterations), (1, 0, 12));
        assert!(Nsec3Param::parse(&[1, 0, 0, 12, 0, 0xff]).is_err());
    }
}
