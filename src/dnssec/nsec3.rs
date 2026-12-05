//! NSEC3 owner-name hashing (RFC 5155 §5) and the base32hex encoding of
//! hashed owner labels (RFC 4648 §7, no padding).

use crate::protocol::name::DnsName;
use aws_lc_rs::digest;

/// SHA-1 output length: the only NSEC3 hash defined.
pub const NSEC3_HASH_LEN: usize = 20;

/// IH(salt, owner, iterations) with SHA-1 (RFC 5155 §5):
/// x0 = H(owner canonical wire || salt), x(k) = H(x(k-1) || salt).
///
/// The caller enforces iteration limits (RFC 9276) *before* calling this:
/// cost is `iterations + 1` SHA-1 blocks.
pub fn hash(owner: &DnsName, salt: &[u8], iterations: u16) -> [u8; NSEC3_HASH_LEN] {
    let mut wire = Vec::with_capacity(owner.wire_len());
    owner.encode_canonical(&mut wire);
    let mut out = [0u8; NSEC3_HASH_LEN];
    let mut ctx = digest::Context::new(&digest::SHA1_FOR_LEGACY_USE_ONLY);
    ctx.update(&wire);
    ctx.update(salt);
    out.copy_from_slice(ctx.finish().as_ref());
    for _ in 0..iterations {
        let mut ctx = digest::Context::new(&digest::SHA1_FOR_LEGACY_USE_ONLY);
        ctx.update(&out);
        ctx.update(salt);
        out.copy_from_slice(ctx.finish().as_ref());
    }
    out
}

const BASE32HEX: &[u8; 32] = b"0123456789abcdefghijklmnopqrstuv";

/// Base32hex, lowercase, unpadded (the form used in NSEC3 owner labels).
pub fn base32hex_encode(data: &[u8]) -> String {
    let mut out = String::with_capacity(data.len().div_ceil(5) * 8);
    let (mut buf, mut bits) = (0u32, 0u32);
    for &byte in data {
        buf = (buf << 8) | byte as u32;
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            out.push(BASE32HEX[((buf >> bits) & 0x1F) as usize] as char);
        }
    }
    if bits > 0 {
        out.push(BASE32HEX[((buf << (5 - bits)) & 0x1F) as usize] as char);
    }
    out
}

/// Decode base32hex (case-insensitive, unpadded). `None` on any invalid
/// character or non-zero trailing bits, so every hash has exactly one
/// accepted spelling.
pub fn base32hex_decode(text: &[u8]) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(text.len() * 5 / 8);
    let (mut buf, mut bits) = (0u32, 0u32);
    for &c in text {
        let v = match c.to_ascii_lowercase() {
            c @ b'0'..=b'9' => c - b'0',
            c @ b'a'..=b'v' => c - b'a' + 10,
            _ => return None,
        };
        buf = (buf << 5) | v as u32;
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            out.push((buf >> bits) as u8);
        }
    }
    // Leftover bits must be padding zeros, and fewer than one symbol.
    if bits >= 5 || buf & ((1 << bits) - 1) != 0 {
        return None;
    }
    Some(out)
}

/// The raw hash from an NSEC3 owner name's first label, if it is a valid
/// base32hex SHA-1 hash.
pub fn owner_hash(owner: &DnsName) -> Option<Vec<u8>> {
    let label = owner.labels().first()?;
    base32hex_decode(label).filter(|h| h.len() == NSEC3_HASH_LEN)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// RFC 5155 Appendix A: salt aabbccdd, 12 iterations.
    #[test]
    fn rfc5155_appendix_a_hashes() {
        let salt = [0xaa, 0xbb, 0xcc, 0xdd];
        for (name, expected) in [
            ("example", "0p9mhaveqvm6t7vbl5lop2u3t2rp3tom"),
            ("a.example", "35mthgpgcu1qg68fab165klnsnk3dpvl"),
            ("ai.example", "gjeqe526plbf1g8mklp59enfd789njgi"),
            ("ns1.example", "2t7b4g4vsa5smi47k61mv5bv1a22bojr"),
            ("ns2.example", "q04jkcevqvmu85r014c7dkba38o0ji5r"),
            ("w.example", "k8udemvp1j2f7eg6jebps17vp3n8i58h"),
            ("*.w.example", "r53bq7cc2uvmubfu5ocmm6pers9tk9en"),
            ("x.w.example", "b4um86eghhds6nea196smvmlo4ors995"),
            ("y.w.example", "ji6neoaepv8b5o6k4ev33abha8ht9fgc"),
            ("x.y.w.example", "2vptu5timamqttgl4luu9kg21e0aor3s"),
            ("xx.example", "t644ebqk9bibcna874givr6joj62mlhv"),
            (
                "2t7b4g4vsa5smi47k61mv5bv1a22bojr.example",
                "kohar7mbb8dc2ce8a9qvl8hon4k53uhi",
            ),
            // Appendix B
            ("c.x.w.example", "0va5bpr2ou0vk0lbqeeljri88laipsfh"),
            ("*.x.w.example", "92pqneegtaue7pjatc3l3qnk738c6v5m"),
            ("c.example", "4g6p9u5gvfshp30pqecj98b3maqbn1ck"),
            ("z.w.example", "qlu7gtfaeh0ek0c05ksfhdpbcgglbe03"),
        ] {
            let name = DnsName::from_str(name).unwrap();
            let h = hash(&name, &salt, 12);
            assert_eq!(base32hex_encode(&h), expected, "H({name})");
            // Case doesn't matter: owner names hash in canonical form.
            let upper = DnsName::from_str(&name.to_dotted().to_uppercase()).unwrap();
            assert_eq!(hash(&upper, &salt, 12), h);
        }
    }

    #[test]
    fn base32hex_roundtrip_and_strictness() {
        for len in 0..=25 {
            let data: Vec<u8> = (0..len as u8).map(|i| i.wrapping_mul(37)).collect();
            let text = base32hex_encode(&data);
            assert_eq!(base32hex_decode(text.as_bytes()).unwrap(), data);
            assert_eq!(
                base32hex_decode(text.to_uppercase().as_bytes()).unwrap(),
                data
            );
        }
        assert!(base32hex_decode(b"w").is_none()); // outside the alphabet
        assert!(base32hex_decode(b"0").is_none()); // dangling symbol
        assert!(base32hex_decode(b"01").is_none()); // non-zero padding bits
        assert!(base32hex_decode(b"00").is_some());
    }

    #[test]
    fn owner_hash_extracts_first_label() {
        let owner = DnsName::from_str("0P9MHAVEQVM6T7VBL5LOP2U3T2RP3TOM.example").unwrap();
        let h = owner_hash(&owner).unwrap();
        assert_eq!(base32hex_encode(&h), "0p9mhaveqvm6t7vbl5lop2u3t2rp3tom");
        assert!(owner_hash(&DnsName::from_str("www.example").unwrap()).is_none());
        assert!(owner_hash(&DnsName::root()).is_none());
    }
}
