//! Seeded, allocation-free hashing for the fixed-size lock-free tables in
//! [`super::rate_limit`] and [`super::rrl`].
//!
//! The seed is drawn from the process's random `RandomState` keys at
//! construction, so an off-path attacker cannot predict which slot a given
//! source lands in (and therefore cannot aim a flood at one victim's slot).

use std::hash::BuildHasher;

/// A fresh random 64-bit seed.
pub(crate) fn random_seed() -> u64 {
    std::collections::hash_map::RandomState::new().hash_one(0x5EED_u64)
}

/// SplitMix64 finalizer over `x ^ seed`: full avalanche, a few cycles.
#[inline]
pub(crate) fn mix64(x: u64, seed: u64) -> u64 {
    let mut z = x ^ seed;
    z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    z ^ (z >> 31)
}

/// ASCII-lowercase eight bytes at once (the SWAR form of
/// `u8::to_ascii_lowercase`): non-ASCII bytes and bytes outside `A..=Z`
/// are unchanged.
#[inline]
fn lower8(x: u64) -> u64 {
    const LO7: u64 = 0x7f7f_7f7f_7f7f_7f7f;
    const HI: u64 = 0x8080_8080_8080_8080;
    const ADD_GE_A: u64 = 0x3f3f_3f3f_3f3f_3f3f; // 0x80 - b'A'
    const ADD_GT_Z: u64 = 0x2525_2525_2525_2525; // 0x7f - b'Z'
    let heptets = x & LO7;
    let ge_a = heptets + ADD_GE_A;
    let gt_z = heptets + ADD_GT_Z;
    let is_upper = ge_a & !gt_z & !x & HI;
    x | (is_upper >> 2)
}

/// Case-insensitive seeded hash of a byte string (a wire-format name).
#[inline]
pub(crate) fn hash_bytes_ci(bytes: &[u8], seed: u64) -> u64 {
    const K: u64 = 0x9e37_79b9_7f4a_7c15;
    let mut h = seed ^ (bytes.len() as u64).wrapping_mul(K);
    let (chunks, rem) = bytes.as_chunks::<8>();
    for c in chunks {
        h = (h ^ lower8(u64::from_le_bytes(*c)))
            .wrapping_mul(K)
            .rotate_left(29);
    }
    if !rem.is_empty() {
        let mut tail = [0u8; 8];
        tail[..rem.len()].copy_from_slice(rem);
        h = (h ^ lower8(u64::from_le_bytes(tail)))
            .wrapping_mul(K)
            .rotate_left(29);
    }
    mix64(h, seed)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lower8_matches_scalar() {
        for b in 0u8..=255 {
            let w = u64::from_le_bytes([b, b'A', b'z', b, 0xC0, b'@', b'[', b]);
            let got = lower8(w).to_le_bytes();
            let want = w.to_le_bytes().map(|x| x.to_ascii_lowercase());
            assert_eq!(got, want, "byte {b:#x}");
        }
    }

    #[test]
    fn hash_is_case_insensitive_and_seeded() {
        let a = b"\x07ExAmPlE\x03CoM\x00";
        let b = b"\x07example\x03com\x00";
        assert_eq!(hash_bytes_ci(a, 1), hash_bytes_ci(b, 1));
        assert_ne!(hash_bytes_ci(b, 1), hash_bytes_ci(b, 2));
        assert_ne!(
            hash_bytes_ci(b"\x03foo\x00", 1),
            hash_bytes_ci(b"\x03bar\x00", 1)
        );
    }
}
