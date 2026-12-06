//! Small, dependency-free fast hashers.
//!
//! Rust's default `HashMap` uses SipHash-1-3, which is DoS-resistant but slow.
//! Profiling showed SipHash dominating the cached hot path, so:
//!
//! * [`FxHasher`] — the unkeyed rotate-xor-multiply hash `rustc` uses. Not
//!   collision-resistant against hostile input (it has seed-independent
//!   collisions), so it only keys tiny, short-lived structures such as the
//!   per-response name-compression map.
//! * [`SeededHasher`] — a per-instance randomly keyed folded-multiply hash
//!   for long-lived tables keyed by attacker-chosen data (the DNS cache:
//!   clients pick the qnames). See [`HashSeed`] for its strength.
//! * [`U64IdentityHasher`] — pass-through for maps keyed by a precomputed
//!   seeded hash, so a key is hashed once.
//!
//! 64-bit `usize` is assumed, which holds for every platform rDNS targets
//! (Linux/FreeBSD/macOS on amd64/arm64).

use std::hash::{BuildHasherDefault, Hasher};

/// Multiplier constant from rustc-hash (the odd 64-bit golden-ratio prime).
const K: usize = 0x517c_c1b7_2722_0a95;
const ROTATE: u32 = 5;

/// FxHash hasher. Construct via `Default`.
#[derive(Default)]
pub struct FxHasher {
    hash: usize,
}

impl FxHasher {
    #[inline]
    fn add(&mut self, word: usize) {
        self.hash = (self.hash.rotate_left(ROTATE) ^ word).wrapping_mul(K);
    }
}

impl Hasher for FxHasher {
    #[inline]
    fn write(&mut self, mut bytes: &[u8]) {
        while bytes.len() >= 8 {
            let mut b = [0u8; 8];
            b.copy_from_slice(&bytes[..8]);
            self.add(u64::from_le_bytes(b) as usize);
            bytes = &bytes[8..];
        }
        if bytes.len() >= 4 {
            let mut b = [0u8; 4];
            b.copy_from_slice(&bytes[..4]);
            self.add(u32::from_le_bytes(b) as usize);
            bytes = &bytes[4..];
        }
        if bytes.len() >= 2 {
            let mut b = [0u8; 2];
            b.copy_from_slice(&bytes[..2]);
            self.add(u16::from_le_bytes(b) as usize);
            bytes = &bytes[2..];
        }
        if let Some(&last) = bytes.first() {
            self.add(last as usize);
        }
    }

    #[inline]
    fn write_u8(&mut self, i: u8) {
        self.add(i as usize);
    }
    #[inline]
    fn write_u16(&mut self, i: u16) {
        self.add(i as usize);
    }
    #[inline]
    fn write_u32(&mut self, i: u32) {
        self.add(i as usize);
    }
    #[inline]
    fn write_u64(&mut self, i: u64) {
        self.add(i as usize);
    }
    #[inline]
    fn write_usize(&mut self, i: usize) {
        self.add(i);
    }

    #[inline]
    fn finish(&self) -> u64 {
        self.hash as u64
    }
}

/// `BuildHasher` for [`FxHasher`], usable as the third `HashMap` type param.
pub type FxBuildHasher = BuildHasherDefault<FxHasher>;

/// Hash a single value with FxHash.
#[cfg(test)]
#[inline]
pub fn fx_hash<T: std::hash::Hash>(value: &T) -> u64 {
    let mut hasher = FxHasher::default();
    value.hash(&mut hasher);
    hasher.finish()
}

// ---------------------------------------------------------------------------
// Seeded hash for attacker-influenced keys
// ---------------------------------------------------------------------------

/// Multiply to 128 bits and fold the halves together. Unlike a plain 64-bit
/// multiply (FxHash), every input bit reaches both low and high output bits.
#[inline(always)]
fn folded_multiply(a: u64, b: u64) -> u64 {
    let full = u128::from(a).wrapping_mul(u128::from(b));
    (full as u64) ^ ((full >> 64) as u64)
}

/// Read up to 8 bytes little-endian, zero-padded.
#[inline(always)]
fn read_partial(bytes: &[u8]) -> u64 {
    let mut b = [0u8; 8];
    let n = bytes.len().min(8);
    b[..n].copy_from_slice(&bytes[..n]);
    u64::from_le_bytes(b)
}

/// Random key for [`SeededHasher`]: 192 bits drawn from std's `RandomState`
/// (OS randomness, mixed per instance), so every call to [`HashSeed::random`]
/// yields a different key — per cache instance and per process.
///
/// **Strength.** The construction is the folded-multiply scheme used by
/// foldhash / wyhash / ahash's fallback: fast (one 64x64→128 multiply per
/// 16 input bytes) and keyed, so an attacker who cannot observe hash values
/// cannot precompute colliding inputs. In particular it has no
/// seed-independent collisions of the kind that break FxHash (where flipping
/// bit 63 of one word and bit 4 of the next collides for *every* seed). It
/// is **not** a cryptographic PRF and has not been formally analysed: use it
/// for hash-flooding resistance of in-memory tables, never for anything that
/// needs cryptographic guarantees (MACs, cookies, ...). Keys that need that
/// should use SipHash (`RandomState`) or a real MAC.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HashSeed {
    k0: u64,
    k1: u64,
    k2: u64,
}

impl HashSeed {
    /// A fresh random seed.
    pub fn random() -> Self {
        use std::hash::BuildHasher;
        let rs = std::collections::hash_map::RandomState::new();
        Self {
            k0: rs.hash_one(0x6b30_u64),
            k1: rs.hash_one(0x6b31_u64),
            k2: rs.hash_one(0x6b32_u64),
        }
    }

    /// A hasher keyed with this seed.
    #[inline]
    pub fn hasher(&self) -> SeededHasher {
        SeededHasher {
            acc: self.k0,
            k1: self.k1,
            k2: self.k2,
        }
    }

    /// Hash one value.
    #[cfg(test)]
    pub fn hash_one<T: std::hash::Hash + ?Sized>(&self, value: &T) -> u64 {
        let mut h = self.hasher();
        value.hash(&mut h);
        h.finish()
    }
}

/// Keyed folded-multiply hasher; see [`HashSeed`] for its strength. Build via
/// [`HashSeed::hasher`].
pub struct SeededHasher {
    acc: u64,
    k1: u64,
    k2: u64,
}

impl SeededHasher {
    #[inline(always)]
    fn mix(&mut self, a: u64, b: u64) {
        self.acc = folded_multiply(a ^ self.acc, b ^ self.k1);
    }
}

impl Hasher for SeededHasher {
    #[inline]
    fn write(&mut self, bytes: &[u8]) {
        let len = bytes.len() as u64;
        let (chunks, rest) = bytes.as_chunks::<16>();
        for c in chunks {
            self.mix(read_partial(&c[..8]), read_partial(&c[8..]));
        }
        // Tail (0..=15 bytes) plus the length, so zero padding cannot make
        // inputs of different lengths collide.
        let (a, b) = if rest.len() > 8 {
            (read_partial(&rest[..8]), read_partial(&rest[8..]))
        } else {
            (read_partial(rest), 0)
        };
        self.mix(a, b ^ len.rotate_left(32));
    }

    #[inline]
    fn write_u8(&mut self, i: u8) {
        self.write_u64(u64::from(i));
    }
    #[inline]
    fn write_u16(&mut self, i: u16) {
        self.write_u64(u64::from(i));
    }
    #[inline]
    fn write_u32(&mut self, i: u32) {
        self.write_u64(u64::from(i));
    }
    #[inline]
    fn write_u64(&mut self, i: u64) {
        self.mix(i, 0);
    }
    #[inline]
    fn write_usize(&mut self, i: usize) {
        self.write_u64(i as u64);
    }

    #[inline]
    fn finish(&self) -> u64 {
        folded_multiply(self.acc ^ self.k2, self.k1 ^ K as u64)
    }
}

/// Pass-through hasher for maps keyed by an already-computed (seeded) `u64`
/// hash: the map reuses the caller's hash instead of hashing again.
#[derive(Default)]
pub struct U64IdentityHasher(u64);

impl Hasher for U64IdentityHasher {
    #[inline]
    fn write(&mut self, bytes: &[u8]) {
        // Not reached for `u64` keys (they call `write_u64`); kept correct.
        for &b in bytes {
            self.0 = self.0.rotate_left(8) ^ u64::from(b);
        }
    }
    #[inline]
    fn write_u64(&mut self, i: u64) {
        self.0 = i;
    }
    #[inline]
    fn finish(&self) -> u64 {
        self.0
    }
}

/// `BuildHasher` for [`U64IdentityHasher`].
pub type U64IdentityBuildHasher = BuildHasherDefault<U64IdentityHasher>;

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    #[test]
    fn seeded_hash_is_stable_per_seed_and_differs_across_seeds() {
        let a = HashSeed::random();
        let b = HashSeed::random();
        assert_ne!(a, b);
        assert_eq!(a.hash_one("example.com"), a.hash_one("example.com"));
        assert_ne!(a.hash_one("example.com"), b.hash_one("example.com"));
        assert_ne!(a.hash_one("example.com"), a.hash_one("example.net"));
        // Length is mixed in: zero padding does not collide.
        let (mut h1, mut h2) = (a.hasher(), a.hasher());
        h1.write(b"ab");
        h2.write(b"ab\0");
        assert_ne!(h1.finish(), h2.finish());
    }

    /// The FxHash seed-independent collision (flip bit 63 of word 0 and
    /// bit 4 of word 1) must not carry over to the seeded hash.
    #[test]
    fn seeded_hash_resists_fx_top_bit_collision() {
        let mut x = [0u8; 16];
        x[..8].copy_from_slice(b"abcdefgh");
        x[8..].copy_from_slice(b"ijklmnop");
        let mut y = x;
        y[7] ^= 0x80;
        y[8] ^= 0x10;
        assert_eq!(fx_hash(&x), fx_hash(&y), "premise: Fx collides");
        let s = HashSeed::random();
        assert_ne!(s.hash_one(&x), s.hash_one(&y));
    }

    #[test]
    fn seeded_hash_bits_are_balanced() {
        // Every output bit should be set for roughly half of the inputs.
        let s = HashSeed::random();
        let n = 4096;
        let mut ones = [0u32; 64];
        for i in 0..n {
            let h = s.hash_one(&format!("host{i}.example.com"));
            for (bit, count) in ones.iter_mut().enumerate() {
                *count += ((h >> bit) & 1) as u32;
            }
        }
        for (bit, &count) in ones.iter().enumerate() {
            assert!(
                (n * 2 / 5..=n * 3 / 5).contains(&count),
                "bit {bit} set {count}/{n} times"
            );
        }
    }

    #[test]
    fn identity_hasher_passes_u64_through() {
        let mut h = U64IdentityHasher::default();
        std::hash::Hash::hash(&0xdead_beef_u64, &mut h);
        assert_eq!(h.finish(), 0xdead_beef);
    }

    #[test]
    fn map_roundtrips() {
        let mut m: HashMap<String, u32, FxBuildHasher> = HashMap::default();
        for i in 0..1000u32 {
            m.insert(format!("key-{i}"), i);
        }
        for i in 0..1000u32 {
            assert_eq!(m.get(&format!("key-{i}")), Some(&i));
        }
        assert_eq!(m.get("missing"), None);
    }

    #[test]
    fn deterministic_and_distributed() {
        // Same input -> same hash.
        assert_eq!(fx_hash(&"example.com"), fx_hash(&"example.com"));
        // Different inputs -> different hashes (no trivial collision).
        assert_ne!(fx_hash(&"example.com"), fx_hash(&"example.net"));
    }
}
