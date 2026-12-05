//! Helpers for DNSSEC tests: decoding RFC presentation-format fixtures.

use crate::protocol::name::DnsName;
use crate::protocol::record::RecordType;

/// Decode standard base64 (whitespace ignored). Panics on bad fixtures.
pub fn base64(text: &str) -> Vec<u8> {
    let mut out = Vec::new();
    let (mut buf, mut bits) = (0u32, 0u32);
    for c in text
        .bytes()
        .filter(|c| !c.is_ascii_whitespace() && *c != b'=')
    {
        let v = match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            _ => panic!("bad base64 character {:?}", c as char),
        };
        buf = (buf << 6) | v as u32;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((buf >> bits) as u8);
        }
    }
    out
}

/// Decode hex (whitespace ignored). Panics on bad fixtures.
pub fn hex(text: &str) -> Vec<u8> {
    let digits: Vec<u8> = text.bytes().filter(|c| !c.is_ascii_whitespace()).collect();
    digits
        .chunks(2)
        .map(|p| u8::from_str_radix(std::str::from_utf8(p).unwrap(), 16).expect("hex"))
        .collect()
}

/// RRSIG timestamp "YYYYMMDDHHmmSS" (UTC) to seconds since the epoch.
pub fn rrsig_time(text: &str) -> u32 {
    let num = |r: std::ops::Range<usize>| text[r].parse::<i64>().unwrap();
    let (y, m, d) = (num(0..4), num(4..6), num(6..8));
    let (hh, mm, ss) = (num(8..10), num(10..12), num(12..14));
    // Days from civil (Howard Hinnant's algorithm).
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let mp = (m + 9) % 12;
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + doe - 719_468;
    (days * 86_400 + hh * 3600 + mm * 60 + ss) as u32
}

/// Assemble RRSIG rdata from its presentation fields.
#[allow(clippy::too_many_arguments)]
pub fn rrsig_rdata(
    covered: RecordType,
    algorithm: u8,
    labels: u8,
    original_ttl: u32,
    expiration: u32,
    inception: u32,
    key_tag: u16,
    signer: &str,
    signature_b64: &str,
) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&u16::from(covered).to_be_bytes());
    out.push(algorithm);
    out.push(labels);
    out.extend_from_slice(&original_ttl.to_be_bytes());
    out.extend_from_slice(&expiration.to_be_bytes());
    out.extend_from_slice(&inception.to_be_bytes());
    out.extend_from_slice(&key_tag.to_be_bytes());
    DnsName::from_str(signer).unwrap().encode(&mut out);
    out.extend_from_slice(&base64(signature_b64));
    out
}

#[test]
fn helpers_decode_known_values() {
    assert_eq!(base64("AQAB"), [1, 0, 1]);
    assert_eq!(base64("aGk="), b"hi");
    assert_eq!(hex("2BB1 83af"), [0x2b, 0xb1, 0x83, 0xaf]);
    assert_eq!(rrsig_time("19700101000000"), 0);
    assert_eq!(rrsig_time("20000101000000"), 946_684_800);
    // RFC 8080 uses numeric timestamps: 1440021600 is 2015-08-19 22:00:00.
    assert_eq!(rrsig_time("20150819220000"), 1_440_021_600);
}
