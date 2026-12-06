//! DNSSEC canonical form and ordering (RFC 4034 §6, RFC 6840 §5.1) and the
//! data an RRSIG signs (RFC 4034 §3.1.8.1).

use super::records::Rrsig;
use crate::protocol::name::DnsName;
use crate::protocol::rdata::RData;
use crate::protocol::record::{RecordClass, RecordType, ResourceRecord};
use std::cmp::Ordering;

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum CanonicalError {
    #[error("RRset is empty")]
    EmptyRrset,
    #[error("RRset mixes owner names, types or classes")]
    MixedRrset,
    #[error("RRSIG covers {covered}, RRset is {rrset}")]
    TypeMismatch {
        covered: RecordType,
        rrset: RecordType,
    },
    #[error("RRSIG labels field exceeds the owner name's label count")]
    TooManyLabels,
}

/// Canonical DNS name order (RFC 4034 §6.1): compare labels right to left
/// as lowercased octet strings; a name sorts before its subdomains.
pub fn name_cmp(a: &DnsName, b: &DnsName) -> Ordering {
    let (la, lb) = (a.labels(), b.labels());
    for (x, y) in la.iter().rev().zip(lb.iter().rev()) {
        let ord = x
            .iter()
            .map(u8::to_ascii_lowercase)
            .cmp(y.iter().map(u8::to_ascii_lowercase));
        if ord != Ordering::Equal {
            return ord;
        }
    }
    la.len().cmp(&lb.len())
}

/// Record types whose rdata names are lowercased in canonical form: the
/// RFC 4034 §6.2 list as corrected by RFC 6840 §5.1 (NSEC removed, HINFO
/// has no names). Each entry describes where the names sit in the rdata.
/// Types rDNS parses (NS, CNAME, SOA, PTR, MX, SRV, DNAME) are handled from
/// their parsed form; the rest arrive as raw bytes.
enum Field {
    Fixed(usize),
    Name,
    CharString,
}

fn raw_layout(type_code: u16) -> Option<&'static [Field]> {
    use Field::*;
    Some(match type_code {
        3 | 4 | 7 | 8 | 9 => &[Name],      // MD, MF, MB, MG, MR
        14 | 17 => &[Name, Name],          // MINFO, RP
        18 | 21 | 36 => &[Fixed(2), Name], // AFSDB, RT, KX
        26 => &[Fixed(2), Name, Name],     // PX
        30 => &[Name],                     // NXT (bitmap follows)
        35 => &[Fixed(4), CharString, CharString, CharString, Name], // NAPTR
        24 | 46 => &[Fixed(18), Name],     // SIG, RRSIG (signature follows)
        _ => return None,
    })
}

/// Lowercase the names in raw rdata of a listed type. Malformed rdata is
/// returned unchanged (it will then fail verification on its own merits).
fn lowercase_raw_names(type_code: u16, data: &[u8]) -> Vec<u8> {
    let mut out = data.to_vec();
    if type_code == 38 {
        // A6: prefix length, address suffix, then a name if prefix > 0.
        if let Some(&prefix) = data.first()
            && prefix > 0
            && prefix <= 128
        {
            let start = 1 + (128 - prefix as usize) / 8;
            lowercase_name_at(&mut out, start);
        }
        return out;
    }
    let Some(layout) = raw_layout(type_code) else {
        return out;
    };
    let mut pos = 0;
    for field in layout {
        match field {
            Field::Fixed(n) => pos += n,
            Field::CharString => match data.get(pos) {
                Some(&len) => pos += 1 + len as usize,
                None => return data.to_vec(),
            },
            Field::Name => match lowercase_name_at(&mut out, pos) {
                Some(len) => pos += len,
                None => return data.to_vec(),
            },
        }
    }
    out
}

/// Lowercase an uncompressed name in place; returns its wire length.
/// Length octets are ≤ 63 so lowercasing them is a no-op.
fn lowercase_name_at(buf: &mut [u8], start: usize) -> Option<usize> {
    let (name, used) = DnsName::decode_preserving_case(buf, start).ok()?;
    if used != name.wire_len() {
        return None;
    }
    buf[start..start + used].make_ascii_lowercase();
    Some(used)
}

/// Canonical rdata of a record (RFC 4034 §6.2 item 3, RFC 6840 §5.1).
pub fn canonical_rdata(rdata: &RData) -> Vec<u8> {
    let mut buf = Vec::new();
    match rdata {
        RData::NS(n) | RData::CNAME(n) | RData::DNAME(n) | RData::PTR(n) => {
            n.encode_canonical(&mut buf)
        }
        RData::MX {
            preference,
            exchange,
        } => {
            buf.extend_from_slice(&preference.to_be_bytes());
            exchange.encode_canonical(&mut buf);
        }
        RData::SOA(soa) => {
            soa.mname.encode_canonical(&mut buf);
            soa.rname.encode_canonical(&mut buf);
            for v in [soa.serial, soa.refresh, soa.retry, soa.expire, soa.minimum] {
                buf.extend_from_slice(&v.to_be_bytes());
            }
        }
        RData::SRV(srv) => {
            buf.extend_from_slice(&srv.priority.to_be_bytes());
            buf.extend_from_slice(&srv.weight.to_be_bytes());
            buf.extend_from_slice(&srv.port.to_be_bytes());
            srv.target.encode_canonical(&mut buf);
        }
        RData::Raw { type_code, data } => return lowercase_raw_names(*type_code, data),
        // A, AAAA, TXT, CAA, HINFO carry no names; SVCB/HTTPS targets are
        // not on the lowercase list and keep their received case.
        other => other.encode(&mut buf),
    }
    buf
}

/// The owner name used in signed data: lowercased, and for a wildcard
/// expansion (RRSIG labels < owner labels) rebuilt as `*.` + the rightmost
/// `labels` labels (RFC 4035 §5.3.2).
pub fn signed_owner(owner: &DnsName, rrsig_labels: u8) -> Result<DnsName, CanonicalError> {
    let count = owner.label_count();
    let labels = rrsig_labels as usize;
    match labels.cmp(&count) {
        Ordering::Greater => Err(CanonicalError::TooManyLabels),
        Ordering::Equal => Ok(owner.to_lowercase()),
        Ordering::Less => {
            let suffix = owner
                .trim_left(count - labels)
                .ok_or(CanonicalError::TooManyLabels)?;
            let mut wild: Vec<Vec<u8>> = vec![b"*".to_vec()];
            wild.extend(suffix.labels().iter().cloned());
            DnsName::from_labels(&wild).map_err(|_| CanonicalError::TooManyLabels)
        }
    }
}

/// Owner label count for the RRSIG labels field: a leading `*` label is not
/// counted (RFC 4034 §3.1.3).
pub fn rrsig_label_count(owner: &DnsName) -> u8 {
    let labels = owner.labels();
    let wildcard = labels.first().is_some_and(|l| l == b"*");
    (labels.len() - usize::from(wildcard)) as u8
}

/// Build the data an RRSIG signs over `rrset` (RFC 4034 §3.1.8.1): the
/// RRSIG rdata minus the signature, then every RR in canonical form and
/// order with the RRSIG's original TTL, duplicates removed (§6.3).
pub fn signed_data(rrsig: &Rrsig, rrset: &[&ResourceRecord]) -> Result<Vec<u8>, CanonicalError> {
    let first = rrset.first().ok_or(CanonicalError::EmptyRrset)?;
    if rrset
        .iter()
        .any(|rr| rr.name != first.name || rr.rtype != first.rtype || rr.rclass != first.rclass)
    {
        return Err(CanonicalError::MixedRrset);
    }
    if rrsig.type_covered != first.rtype {
        return Err(CanonicalError::TypeMismatch {
            covered: rrsig.type_covered,
            rrset: first.rtype,
        });
    }
    let owner = signed_owner(&first.name, rrsig.labels)?;

    let mut rdatas: Vec<Vec<u8>> = rrset.iter().map(|rr| canonical_rdata(&rr.rdata)).collect();
    // Canonical RR order is rdata as left-justified octet strings, which is
    // exactly lexicographic order on the byte vectors.
    rdatas.sort_unstable();
    rdatas.dedup();

    let mut owner_wire = Vec::with_capacity(owner.wire_len());
    owner.encode_canonical(&mut owner_wire);
    let mut buf = Vec::new();
    rrsig.signed_prefix(&mut buf);
    for rdata in &rdatas {
        buf.extend_from_slice(&owner_wire);
        buf.extend_from_slice(&u16::from(first.rtype).to_be_bytes());
        buf.extend_from_slice(&u16::from(first.rclass).to_be_bytes());
        buf.extend_from_slice(&rrsig.original_ttl.to_be_bytes());
        buf.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
        buf.extend_from_slice(rdata);
    }
    Ok(buf)
}

/// Whether an RRset's class may be validated (DNSSEC is defined for IN;
/// anything else is never Secure).
pub fn class_is_validatable(class: RecordClass) -> bool {
    class == RecordClass::IN
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol::rdata::SvcbData;

    fn n(s: &str) -> DnsName {
        DnsName::from_str(s).unwrap()
    }

    #[test]
    fn rfc4034_canonical_name_order() {
        // RFC 4034 §6.1, in the RFC's order.
        let sorted = [
            "example",
            "a.example",
            "yljkjljk.a.example",
            "Z.a.example",
            "zABC.a.EXAMPLE",
            "z.example",
            "\\001.z.example",
            "*.z.example",
            "\\200.z.example",
        ];
        let names: Vec<DnsName> = sorted.iter().map(|s| n(s)).collect();
        for w in names.windows(2) {
            assert_eq!(
                name_cmp(&w[0], &w[1]),
                Ordering::Less,
                "{} < {}",
                w[0],
                w[1]
            );
            assert_eq!(name_cmp(&w[1], &w[0]), Ordering::Greater);
        }
        let mut shuffled = names.clone();
        shuffled.reverse();
        shuffled.sort_by(name_cmp);
        assert_eq!(shuffled, names);
        assert_eq!(name_cmp(&n("A.Example"), &n("a.example")), Ordering::Equal);
    }

    #[test]
    fn rdata_lowercased_only_for_listed_types() {
        let mixed = "Mail.Example.COM";
        let mut lower = Vec::new();
        n("mail.example.com").encode(&mut lower);
        // Parsed types on the list: names lowercased.
        let cname = RData::CNAME(DnsName::decode_preserving_case(&wire(mixed), 0).unwrap().0);
        assert_eq!(canonical_rdata(&cname), lower);
        // SVCB/HTTPS targets keep case.
        let target = DnsName::decode_preserving_case(&wire(mixed), 0).unwrap().0;
        let https = RData::HTTPS(SvcbData {
            priority: 1,
            target,
            params: vec![],
        });
        assert_eq!(&canonical_rdata(&https)[2..], wire(mixed).as_slice());
        // Raw RRSIG (on the list): signer lowercased, signature untouched.
        let mut rrsig = vec![0xAB; 18];
        rrsig.extend_from_slice(&wire("EXAMPLE.com"));
        rrsig.extend_from_slice(b"SIGNATURE");
        let out = canonical_rdata(&RData::Raw {
            type_code: 46,
            data: rrsig.clone(),
        });
        assert_eq!(&out[18..31], wire("example.com").as_slice());
        assert_eq!(&out[31..], b"SIGNATURE");
        assert_eq!(&out[..18], &rrsig[..18]);
        // Raw NSEC (removed from the list by RFC 6840): unchanged.
        let nsec = wire("Next.Example");
        assert_eq!(
            canonical_rdata(&RData::Raw {
                type_code: 47,
                data: nsec.clone()
            }),
            nsec
        );
        // Raw RP (two names) and NAPTR (name after three strings).
        let mut rp = wire("Admin.Example");
        rp.extend_from_slice(&wire("TXT.Example"));
        let mut rp_lower = wire("admin.example");
        rp_lower.extend_from_slice(&wire("txt.example"));
        assert_eq!(
            canonical_rdata(&RData::Raw {
                type_code: 17,
                data: rp
            }),
            rp_lower
        );
        let mut naptr = vec![0, 10, 0, 20, 1, b'U', 2, b'E', b'2', 0];
        naptr.extend_from_slice(&wire("Sip.Example"));
        let mut naptr_lower = naptr[..10].to_vec();
        naptr_lower.extend_from_slice(&wire("sip.example"));
        assert_eq!(
            canonical_rdata(&RData::Raw {
                type_code: 35,
                data: naptr
            }),
            naptr_lower
        );
    }

    fn wire(s: &str) -> Vec<u8> {
        let mut buf = Vec::new();
        for label in s.split('.') {
            buf.push(label.len() as u8);
            buf.extend_from_slice(label.as_bytes());
        }
        buf.push(0);
        buf
    }

    #[test]
    fn wildcard_owner_reconstruction() {
        let owner = n("a.b.example.com");
        assert_eq!(signed_owner(&owner, 4).unwrap(), owner);
        assert_eq!(
            signed_owner(&owner, 2).unwrap().to_dotted(),
            "*.example.com."
        );
        assert_eq!(signed_owner(&owner, 0).unwrap().to_dotted(), "*.");
        assert_eq!(signed_owner(&owner, 5), Err(CanonicalError::TooManyLabels));
        assert_eq!(rrsig_label_count(&n("*.example.com")), 2);
        assert_eq!(rrsig_label_count(&n("www.example.com")), 3);
        assert_eq!(rrsig_label_count(&DnsName::root()), 0);
    }

    #[test]
    fn signed_data_sorts_dedups_and_uses_original_ttl() {
        use super::super::algorithms::Algorithm;
        let rr = |ip: [u8; 4], ttl| ResourceRecord {
            name: n("www.example"),
            rtype: RecordType::A,
            rclass: RecordClass::IN,
            ttl,
            rdata: RData::A(ip.into()),
        };
        let (a, b, dup) = (
            rr([10, 0, 0, 2], 50),
            rr([10, 0, 0, 1], 60),
            rr([10, 0, 0, 2], 70),
        );
        let sig = Rrsig {
            type_covered: RecordType::A,
            algorithm: Algorithm::EcdsaP256Sha256,
            labels: 2,
            original_ttl: 3600,
            expiration: 2,
            inception: 1,
            key_tag: 7,
            signer: n("Example"),
            signature: vec![0],
        };
        let data = signed_data(&sig, &[&a, &b, &dup]).unwrap();
        let mut expected = Vec::new();
        sig.signed_prefix(&mut expected);
        assert!(expected.ends_with(&wire("example")), "signer lowercased");
        for ip in [[10, 0, 0, 1], [10, 0, 0, 2]] {
            expected.extend_from_slice(&wire("www.example"));
            expected.extend_from_slice(&[0, 1, 0, 1]);
            expected.extend_from_slice(&3600u32.to_be_bytes());
            expected.extend_from_slice(&[0, 4]);
            expected.extend_from_slice(&ip);
        }
        assert_eq!(data, expected);

        let aaaa = ResourceRecord {
            rtype: RecordType::AAAA,
            rdata: RData::AAAA(std::net::Ipv6Addr::LOCALHOST),
            ..a.clone()
        };
        assert_eq!(
            signed_data(&sig, &[&a, &aaaa]),
            Err(CanonicalError::MixedRrset)
        );
        assert!(matches!(
            signed_data(&sig, &[&aaaa]),
            Err(CanonicalError::TypeMismatch { .. })
        ));
        assert_eq!(signed_data(&sig, &[]), Err(CanonicalError::EmptyRrset));
    }

    #[test]
    fn non_utf8_and_mixed_case_owner_canonicalizes_exactly() {
        use super::super::algorithms::Algorithm;
        // Owner "\xffAb.Example": the 0xff octet is kept, ASCII lowercased.
        let (owner, _) = DnsName::decode_preserving_case(b"\x03\xffAb\x07Example\x00", 0).unwrap();
        let rr = ResourceRecord {
            name: owner,
            rtype: RecordType::TXT,
            rclass: RecordClass::IN,
            ttl: 1,
            rdata: RData::TXT(vec![b"MiXeD".to_vec()]),
        };
        let sig = Rrsig {
            type_covered: RecordType::TXT,
            algorithm: Algorithm::Ed25519,
            labels: 2,
            original_ttl: 60,
            expiration: 2,
            inception: 1,
            key_tag: 1,
            signer: n("example"),
            signature: vec![0],
        };
        let data = signed_data(&sig, &[&rr]).unwrap();
        let mut prefix = Vec::new();
        sig.signed_prefix(&mut prefix);
        let rest = &data[prefix.len()..];
        assert!(rest.starts_with(b"\x03\xffab\x07example\x00"));
        // TXT rdata has no names: case kept.
        assert!(rest.ends_with(b"\x05MiXeD"));
    }
}
