//! Deterministic mutation fuzzing of the DNSSEC parsers, run with the
//! normal test suite. Every parser takes attacker-controlled bytes, so each
//! must return (Ok or Err) on any input — never panic or loop.
//!
//! Seeds are valid encodings; each round applies random byte flips,
//! truncations, extensions and splices from a fixed-seed PRNG, so a failure
//! reproduces exactly.

use super::canonical::canonical_rdata;
use super::crypto::PublicKey;
use super::nsec3::base32hex_decode;
use super::records::{Dnskey, Ds, Nsec, Nsec3, Nsec3Param, Rrsig, TypeBitmap};
use crate::protocol::name::DnsName;
use crate::protocol::rdata::RData;
use crate::protocol::record::RecordType;

/// xorshift64*: tiny, deterministic, good enough for mutation.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }
    fn below(&mut self, n: usize) -> usize {
        (self.next() % n.max(1) as u64) as usize
    }
}

fn mutate(rng: &mut Rng, seed: &[u8]) -> Vec<u8> {
    let mut data = seed.to_vec();
    for _ in 0..=rng.below(4) {
        match rng.below(6) {
            0 if !data.is_empty() => {
                let i = rng.below(data.len());
                data[i] ^= 1 << rng.below(8);
            }
            1 if !data.is_empty() => {
                let i = rng.below(data.len());
                data[i] = rng.next() as u8;
            }
            2 => data.truncate(rng.below(data.len() + 1)),
            3 => {
                for _ in 0..rng.below(8) {
                    data.push(rng.next() as u8);
                }
            }
            4 if !data.is_empty() => {
                // Interesting length/count bytes.
                let i = rng.below(data.len());
                data[i] = [0, 1, 0x3F, 0x40, 0x7F, 0x80, 0xC0, 0xFF][rng.below(8)];
            }
            _ => {
                let i = rng.below(data.len() + 1);
                let j = rng.below(seed.len() + 1);
                data.splice(i..i, seed[j..].iter().copied().take(rng.below(16)));
            }
        }
    }
    data
}

fn seeds() -> Vec<Vec<u8>> {
    let mut rrsig = vec![
        0, 1, 13, 2, 0, 0, 14, 16, 0x60, 0, 0, 0, 0x5F, 0, 0, 0, 0xD9, 0x40,
    ];
    rrsig.extend_from_slice(b"\x07example\x00");
    rrsig.extend_from_slice(&[0x55; 64]);
    let mut nsec = b"\x04host\x07example\x00".to_vec();
    nsec.extend_from_slice(&[0x00, 0x06, 0x40, 0x01, 0x00, 0x00, 0x00, 0x03, 0x04, 0x1b]);
    nsec.extend_from_slice(&[0; 26]);
    nsec.push(0x20);
    let mut nsec3 = vec![1, 1, 0, 12, 4, 0xaa, 0xbb, 0xcc, 0xdd, 20];
    nsec3.extend_from_slice(&[0x5a; 20]);
    nsec3.extend_from_slice(&[0, 1, 0x40]);
    let mut rsa = vec![1, 1, 3, 3, 1, 0, 1];
    rsa.extend_from_slice(&[0xC3; 128]);
    vec![
        rrsig,
        nsec,
        nsec3,
        vec![1, 0, 0, 12, 4, 0xaa, 0xbb, 0xcc, 0xdd],
        vec![0xE1, 0xFF, 8, 2, 0x11, 0x22],
        rsa,
        vec![1, 1, 3, 13, 0x04],
        b"0p9mhaveqvm6t7vbl5lop2u3t2rp3tom".to_vec(),
    ]
}

#[test]
fn dnssec_parsers_never_panic() {
    let mut rng = Rng(0x9E37_79B9_7F4A_7C15);
    let seeds = seeds();
    for round in 0..40_000 {
        let seed = &seeds[round % seeds.len()];
        let data = mutate(&mut rng, seed);

        if let Ok(sig) = Rrsig::parse(&data) {
            let mut buf = Vec::new();
            sig.signed_prefix(&mut buf);
            let _ = sig.is_time_valid(rng.next(), rng.next() >> 40);
        }
        if let Ok(n) = Nsec::parse(&data) {
            let _ = n.types.types();
            let _ = n.types.contains(RecordType::from(rng.next() as u16));
        }
        if let Ok(n) = Nsec3::parse(&data) {
            let _ = (n.is_usable(), n.types.types());
        }
        let _ = Nsec3Param::parse(&data);
        let _ = Ds::parse(&data);
        if let Ok(bitmap) = TypeBitmap::parse(&data) {
            let _ = bitmap.types();
        }
        if let Ok(key) = Dnskey::parse(&data) {
            let _ = key.key_tag();
            let _ = PublicKey::from_dnskey(&key, true);
        }
        let _ = base32hex_decode(&data);
        let _ = DnsName::decode(&data, rng.below(data.len() + 1));
        for type_code in [17u16, 35, 38, 46, 47, 26, 24] {
            let _ = canonical_rdata(&RData::Raw {
                type_code,
                data: data.clone(),
            });
        }
    }
}
