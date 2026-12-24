use super::algorithms::{Algorithm, DigestType};
use super::crypto::ds_matches;
use super::records::{Dnskey, Ds};
use crate::protocol::name::DnsName;

/// Root trust anchors (DS digests), from
/// <https://data.iana.org/root-anchors/root-anchors.xml>.
///
/// RFC 5011 automated rollover is not implemented; update this list when
/// IANA publishes a new KSK (or point `trust_anchor_file` at a maintained
/// anchor file).
pub fn root_trust_anchors() -> Vec<TrustAnchor> {
    [
        // Root KSK-2017 (Key Tag 20326), valid from 2017-02-02
        (
            20326,
            "E06D44B80B8F1D39A95C0B0D7C65D08458E880409BBC683457104237C7F8EC8D",
        ),
        // Root KSK-2024 (Key Tag 38696), valid from 2024-07-18
        (
            38696,
            "683D2D0ACB8C9B712A1948B27F741219298D0A450D612C483AF444A4C0FB2B16",
        ),
    ]
    .into_iter()
    .map(|(key_tag, hex)| TrustAnchor {
        owner: DnsName::root(),
        ds: Ds {
            key_tag,
            algorithm: Algorithm::RsaSha256,
            digest_type: DigestType::Sha256,
            digest: decode_hex(hex),
        },
    })
    .collect()
}

/// Decode a compile-time hex constant (panics on bad input, which the
/// tests would catch before any build ships).
fn decode_hex(hex: &str) -> Vec<u8> {
    (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).expect("valid hex constant"))
        .collect()
}

/// A trust anchor: a DS record for a zone that is trusted without a parent.
#[derive(Debug, Clone)]
pub struct TrustAnchor {
    pub owner: DnsName,
    pub ds: Ds,
}

impl TrustAnchor {
    /// Whether `key` (published at this anchor's owner) is the key the
    /// anchor names: matching key tag, algorithm and DS digest, and a zone
    /// key that is not revoked.
    pub fn matches_key(&self, key: &Dnskey) -> bool {
        key.protocol == super::algorithms::DNSKEY_PROTOCOL
            && key.is_zone_key()
            && !key.is_revoked()
            && ds_matches(&self.ds, &self.owner, key)
    }
}

/// The configured trust anchors, by owner.
#[derive(Debug, Clone)]
pub struct TrustAnchors {
    anchors: Vec<TrustAnchor>,
}

impl Default for TrustAnchors {
    fn default() -> Self {
        Self::builtin()
    }
}

impl TrustAnchors {
    /// The IANA root anchors compiled into rDNS.
    pub fn builtin() -> Self {
        Self {
            anchors: root_trust_anchors(),
        }
    }

    pub fn new(anchors: Vec<TrustAnchor>) -> Self {
        Self { anchors }
    }

    /// Load anchors from a zone-file style file of DS and/or DNSKEY
    /// records (the format of Unbound's `trust-anchor-file` and of `dig
    /// DNSKEY` output). Replaces the built-in root anchors: an operator
    /// who supplies a file states the complete set. DNSKEY anchors are
    /// stored as their SHA-256 DS.
    pub fn from_file(path: &std::path::Path) -> anyhow::Result<Self> {
        let text = std::fs::read_to_string(path)
            .map_err(|e| anyhow::anyhow!("reading trust anchor file {}: {e}", path.display()))?;
        let anchors = parse_anchor_text(&text)
            .map_err(|e| anyhow::anyhow!("trust anchor file {}: {e}", path.display()))?;
        Ok(Self { anchors })
    }

    /// One line per anchor: owner, key tag, algorithm, digest type.
    pub fn describe(&self) -> Vec<String> {
        self.anchors
            .iter()
            .map(|a| {
                format!(
                    "{} DS {} {} {}",
                    a.owner,
                    a.ds.key_tag,
                    u8::from(a.ds.algorithm),
                    u8::from(a.ds.digest_type)
                )
            })
            .collect()
    }

    /// The anchor DS records of the closest anchored zone at or above
    /// `name`, with that zone's name.
    pub fn closest(&self, name: &DnsName) -> Option<(DnsName, Vec<Ds>)> {
        let owner = self
            .anchors
            .iter()
            .filter(|a| name.is_subdomain_of(&a.owner))
            .map(|a| &a.owner)
            .max_by_key(|o| o.label_count())?
            .clone();
        let ds = self
            .anchors
            .iter()
            .filter(|a| a.owner == owner)
            .map(|a| a.ds.clone())
            .collect();
        Some((owner, ds))
    }
}

/// Parse DS / DNSKEY records in presentation format, one per line;
/// `;` comments, blank lines and other record types are skipped.
fn parse_anchor_text(text: &str) -> anyhow::Result<Vec<TrustAnchor>> {
    let mut anchors = Vec::new();
    for (lineno, raw) in text.lines().enumerate() {
        let line = raw.split(';').next().unwrap_or("").trim();
        if line.is_empty() || line.starts_with('$') {
            continue;
        }
        let tokens: Vec<&str> = line.split_whitespace().collect();
        let Some(type_at) = tokens
            .iter()
            .position(|t| t.eq_ignore_ascii_case("DS") || t.eq_ignore_ascii_case("DNSKEY"))
        else {
            continue;
        };
        let err = |what: &str| anyhow::anyhow!("line {}: {what}", lineno + 1);
        if type_at == 0 {
            return Err(err("missing owner name"));
        }
        let owner = DnsName::from_str(tokens[0]).map_err(|_| err("bad owner name"))?;
        let fields = &tokens[type_at + 1..];
        let num = |i: usize| -> anyhow::Result<u32> {
            fields
                .get(i)
                .and_then(|f| f.parse().ok())
                .ok_or_else(|| err("bad numeric field"))
        };
        let ds = if tokens[type_at].eq_ignore_ascii_case("DS") {
            let digest_hex: String = fields.iter().skip(3).copied().collect();
            let digest = parse_hex(&digest_hex).ok_or_else(|| err("bad DS digest"))?;
            let ds = Ds {
                key_tag: u16::try_from(num(0)?).map_err(|_| err("bad key tag"))?,
                algorithm: Algorithm::from(
                    u8::try_from(num(1)?).map_err(|_| err("bad algorithm"))?,
                ),
                digest_type: DigestType::from(
                    u8::try_from(num(2)?).map_err(|_| err("bad digest type"))?,
                ),
                digest,
            };
            if ds
                .digest_type
                .output_len()
                .is_some_and(|l| l != ds.digest.len())
            {
                return Err(err("DS digest length does not match its type"));
            }
            ds
        } else {
            let key_b64: String = fields.iter().skip(3).copied().collect();
            let public_key = parse_base64(&key_b64).ok_or_else(|| err("bad DNSKEY key"))?;
            let mut rdata = Vec::with_capacity(4 + public_key.len());
            rdata.extend_from_slice(
                &u16::try_from(num(0)?)
                    .map_err(|_| err("bad flags"))?
                    .to_be_bytes(),
            );
            rdata.push(u8::try_from(num(1)?).map_err(|_| err("bad protocol"))?);
            rdata.push(u8::try_from(num(2)?).map_err(|_| err("bad algorithm"))?);
            rdata.extend_from_slice(&public_key);
            let key = Dnskey::parse(&rdata).map_err(|e| err(&format!("bad DNSKEY: {e}")))?;
            let digest = super::crypto::ds_digest(&owner, &rdata, DigestType::Sha256)
                .ok_or_else(|| err("cannot digest DNSKEY"))?;
            Ds {
                key_tag: key.key_tag(),
                algorithm: key.algorithm,
                digest_type: DigestType::Sha256,
                digest,
            }
        };
        anchors.push(TrustAnchor { owner, ds });
    }
    if anchors.is_empty() {
        anyhow::bail!("no DS or DNSKEY records found");
    }
    Ok(anchors)
}

pub(crate) fn parse_hex(text: &str) -> Option<Vec<u8>> {
    if text.is_empty() || !text.len().is_multiple_of(2) {
        return None;
    }
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(text.get(i..i + 2)?, 16).ok())
        .collect()
}

/// Standard base64 (RFC 4648 §4) with optional padding.
fn parse_base64(text: &str) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(text.len() * 3 / 4);
    let mut acc = 0u32;
    let mut bits = 0;
    for c in text.trim_end_matches('=').bytes() {
        let v = match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            _ => return None,
        };
        acc = (acc << 6) | u32::from(v);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
        }
    }
    (!out.is_empty()).then_some(out)
}

/// DNSSEC validation status for a response.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ValidationStatus {
    /// Signatures validated successfully
    Secure,
    /// No DNSSEC records present (unsigned zone)
    Insecure,
    /// Validation attempted but failed
    Bogus,
    /// Validation could not be performed (missing data)
    Indeterminate,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn anchor_file_with_ds_and_dnskey_lines() {
        let text = format!(
            "; IANA root anchors\n\
             . 172800 IN DS 20326 8 2 E06D44B80B8F1D39A95C0B0D7C65D08458E880409BBC683457104237C7F8EC8D\n\
             \n\
             . 172800 IN DNSKEY 257 3 8 {}\n\
             example.test. IN SOA ignored\n",
            ROOT_KSKS[1]
        );
        let anchors = parse_anchor_text(&text).unwrap();
        assert_eq!(anchors.len(), 2);
        let builtin = root_trust_anchors();
        assert_eq!(anchors[0].ds, builtin[0].ds);
        // The DNSKEY line is stored as its SHA-256 DS: the KSK-2024 anchor.
        assert_eq!(anchors[1].ds, builtin[1].ds);
    }

    #[test]
    fn anchor_file_errors() {
        assert!(parse_anchor_text("; nothing\n").is_err());
        assert!(parse_anchor_text(". IN DS 1 8 2 ABC\n").is_err());
        assert!(
            parse_anchor_text(". IN DS 1 8 2 ABCD\n").is_err(),
            "SHA-256 needs 32 bytes"
        );
        assert!(parse_anchor_text("DS 1 8 2 AB\n").is_err());
        assert!(parse_anchor_text(". IN DNSKEY 257 3 8 !!!\n").is_err());
    }

    #[test]
    fn closest_anchor() {
        let mut list = root_trust_anchors();
        list.push(TrustAnchor {
            owner: DnsName::from_str("island.test").unwrap(),
            ds: list[0].ds.clone(),
        });
        let anchors = TrustAnchors::new(list);
        let (owner, ds) = anchors
            .closest(&DnsName::from_str("www.island.test").unwrap())
            .unwrap();
        assert_eq!(owner, DnsName::from_str("island.test").unwrap());
        assert_eq!(ds.len(), 1);
        let (owner, ds) = anchors
            .closest(&DnsName::from_str("example.com").unwrap())
            .unwrap();
        assert!(owner.is_root());
        assert_eq!(ds.len(), 2);
        let empty = TrustAnchors::new(vec![]);
        assert!(empty.closest(&DnsName::root()).is_none());
    }

    #[test]
    fn base64_and_hex() {
        assert_eq!(parse_base64("AQAB"), Some(vec![1, 0, 1]));
        assert_eq!(parse_base64("aGk="), Some(b"hi".to_vec()));
        assert_eq!(parse_hex("0aFF"), Some(vec![0x0a, 0xff]));
        assert_eq!(parse_hex("abc"), None);
    }

    /// The root KSKs as published in the root zone (`dig . DNSKEY`).
    const ROOT_KSKS: [&str; 2] = [
        "AwEAAaz/tAm8yTn4Mfeh5eyI96WSVexTBAvkMgJzkKTOiW1vkIbzxeF3+/4RgWOq7HrxRixHlFlExOLAJr5emLvN7SWXgnLh4+B5xQlNVz8Og8kvArMtNROxVQuCaSnIDdD5LKyWbRd2n9WGe2R8PzgCmr3EgVLrjyBxWezF0jLHwVN8efS3rCj/EWgvIWgb9tarpVUDK/b58Da+sqqls3eNbuv7pr+eoZG+SrDK6nWeL3c6H5Apxz7LjVc1uTIdsIXxuOLYA4/ilBmSVIzuDWfdRUfhHdY6+cn8HFRm+2hM8AnXGXws9555KrUB5qihylGa8subX2Nn6UwNR1AkUTV74bU=",
        "AwEAAa96jeuknZlaeSrvyAJj6ZHv28hhOKkx3rLGXVaC6rXTsDc449/cidltpkyGwCJNnOAlFNKF2jBosZBU5eeHspaQWOmOElZsjICMQMC3aeHbGiShvZsx4wMYSjH8e7Vrhbu6irwCzVBApESjbUdpWWmEnhathWu1jo+siFUiRAAxm9qyJNg/wOZqqzL/dL/q8PkcRU5oUKEpUge71M3ej2/7CPqpdVwuMoTvoB+ZOT4YeGyxMvHmbrxlFzGOHOijtzN+u1TQNatX2XBuzZNQ1K+s2CXkPIZo7s6JgZyvaBevYtxPvYLw4z9mR7K2vaF18UYH9Z9GNUUeayffKC73PYc=",
    ];

    fn root_ksk(b64: &str) -> Dnskey {
        Dnskey {
            flags: 257,
            protocol: 3,
            algorithm: Algorithm::RsaSha256,
            public_key: crate::dnssec::test_util::base64(b64),
        }
    }

    #[test]
    fn root_anchors_match_the_published_root_ksks() {
        let anchors = root_trust_anchors();
        let mut tags: Vec<u16> = anchors.iter().map(|a| a.ds.key_tag).collect();
        tags.sort_unstable();
        assert_eq!(tags, [20326, 38696], "KSK-2017 and KSK-2024");
        for b64 in ROOT_KSKS {
            let key = root_ksk(b64);
            let matching: Vec<_> = anchors.iter().filter(|a| a.matches_key(&key)).collect();
            assert_eq!(matching.len(), 1, "key tag {}", key.key_tag());
            assert_eq!(matching[0].ds.key_tag, key.key_tag());
            // The anchors are 2048-bit RSA keys we can actually verify with.
            assert!(crate::dnssec::crypto::PublicKey::from_dnskey(&key, false).is_ok());
        }
    }

    #[test]
    fn anchor_rejects_altered_revoked_or_non_zone_keys() {
        let anchor = &root_trust_anchors()[0];
        let good = root_ksk(ROOT_KSKS[0]);
        let good = if anchor.matches_key(&good) {
            good
        } else {
            root_ksk(ROOT_KSKS[1])
        };
        assert!(anchor.matches_key(&good));
        let mut altered = good.clone();
        *altered.public_key.last_mut().unwrap() ^= 1;
        assert!(!anchor.matches_key(&altered));
        let mut revoked = good.clone();
        revoked.flags |= super::super::algorithms::DNSKEY_FLAG_REVOKE;
        assert!(!anchor.matches_key(&revoked));
        let mut not_zone = good.clone();
        not_zone.flags &= !super::super::algorithms::DNSKEY_FLAG_ZONE_KEY;
        assert!(!anchor.matches_key(&not_zone));
        let mut bad_protocol = good;
        bad_protocol.protocol = 2;
        assert!(!anchor.matches_key(&bad_protocol));
    }
}
