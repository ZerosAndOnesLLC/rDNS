/// DNS domain name with support for wire-format encoding/decoding
/// including label compression (RFC 1035 Section 4.1.4).
///
/// Labels are raw octets (RFC 2181 §11): any byte value is kept exactly, so
/// a decoded name re-encodes to the same wire bytes. Comparison and hashing
/// are ASCII case-insensitive (RFC 4343). Every constructor lowercases except
/// [`DnsName::decode_preserving_case`], which exists for rdata names that are
/// not lowercased in DNSSEC canonical form (RFC 4034 §6.2), e.g. SVCB/HTTPS
/// targets.
#[derive(Debug, Clone)]
pub struct DnsName {
    /// Labels in order: ["www", "example", "com"] for "www.example.com."
    labels: Vec<Vec<u8>>,
}

impl PartialEq for DnsName {
    fn eq(&self, other: &Self) -> bool {
        self.labels.len() == other.labels.len()
            && self
                .labels
                .iter()
                .zip(&other.labels)
                .all(|(a, b)| a.eq_ignore_ascii_case(b))
    }
}

impl Eq for DnsName {}

impl std::hash::Hash for DnsName {
    fn hash<H: std::hash::Hasher>(&self, state: &mut H) {
        // Hash the lowercased wire form, one write per label (labels are
        // at most 63 bytes, so the stack buffer always fits).
        let mut lower = [0u8; 64];
        for label in &self.labels {
            let n = label.len().min(63);
            lower[0] = n as u8;
            for (dst, src) in lower[1..=n].iter_mut().zip(label.iter()) {
                *dst = src.to_ascii_lowercase();
            }
            state.write(&lower[..=n]);
        }
        state.write_u8(0);
    }
}

#[derive(Debug, thiserror::Error)]
pub enum NameError {
    #[error("unexpected end of name data")]
    UnexpectedEnd,

    #[error("label too long: {0} bytes (max 63)")]
    LabelTooLong(usize),

    #[error("name too long: {0} bytes (max 255)")]
    NameTooLong(usize),

    #[error("compression pointer loop detected")]
    PointerLoop,

    #[error("invalid label type: 0x{0:02x}")]
    InvalidLabelType(u8),

    #[error("empty label")]
    EmptyLabel,

    #[error("invalid escape sequence in name")]
    InvalidEscape,
}

/// Maximum pointer follows to prevent infinite loops
const MAX_POINTERS: usize = 16;

/// Highest byte offset a 14-bit DNS compression pointer can reach. Offsets
/// at or above this must be emitted uncompressed and must not be recorded
/// as compression targets.
pub const MAX_COMPRESSION_OFFSET: u16 = 0x3FFF;

/// Compression state threaded through a single message encode. Maps a
/// label suffix (exact bytes) to the byte offset where that suffix begins
/// in the output buffer. Use `CompressionMap::default()` at the start of
/// every message encode — never reuse across messages.
pub type CompressionMap =
    std::collections::HashMap<Vec<Vec<u8>>, u16, crate::fasthash::FxBuildHasher>;

fn check_lengths(labels: &[Vec<u8>]) -> Result<(), NameError> {
    for label in labels {
        if label.len() > 63 {
            return Err(NameError::LabelTooLong(label.len()));
        }
    }
    let wire_len: usize = labels.iter().map(|l| 1 + l.len()).sum::<usize>() + 1;
    if wire_len > 255 {
        return Err(NameError::NameTooLong(wire_len));
    }
    Ok(())
}

impl DnsName {
    /// Create a root name (empty label list, represents ".").
    pub fn root() -> Self {
        Self { labels: Vec::new() }
    }

    /// Create a name from a slice of labels (raw octets) with validation.
    pub fn from_labels<L: AsRef<[u8]>>(labels: &[L]) -> Result<Self, NameError> {
        let normalized: Vec<Vec<u8>> = labels
            .iter()
            .map(|l| l.as_ref().to_ascii_lowercase())
            .collect();
        check_lengths(&normalized)?;
        Ok(Self { labels: normalized })
    }

    /// Create a name from presentation format (e.g., "www.example.com" or
    /// "www.example.com."). RFC 1035 §5.1 escapes are understood: `\.` is a
    /// literal dot inside a label and `\DDD` is the octet with decimal value
    /// DDD.
    pub fn from_str(s: &str) -> Result<Self, NameError> {
        if s == "." || s.is_empty() {
            return Ok(Self::root());
        }
        let bytes = s.as_bytes();
        let mut labels = Vec::new();
        let mut cur = Vec::new();
        let mut i = 0;
        while i < bytes.len() {
            match bytes[i] {
                b'\\' => {
                    let rest = &bytes[i + 1..];
                    if rest.len() >= 3 && rest[..3].iter().all(u8::is_ascii_digit) {
                        let v = (rest[0] - b'0') as u32 * 100
                            + (rest[1] - b'0') as u32 * 10
                            + (rest[2] - b'0') as u32;
                        if v > 255 {
                            return Err(NameError::InvalidEscape);
                        }
                        cur.push(v as u8);
                        i += 4;
                    } else if let Some(&c) = rest.first() {
                        cur.push(c);
                        i += 2;
                    } else {
                        return Err(NameError::InvalidEscape);
                    }
                }
                b'.' => {
                    if cur.is_empty() {
                        return Err(NameError::EmptyLabel);
                    }
                    labels.push(std::mem::take(&mut cur));
                    i += 1;
                }
                c => {
                    cur.push(c);
                    i += 1;
                }
            }
        }
        // A trailing unescaped dot leaves `cur` empty: absolute name.
        if !cur.is_empty() {
            labels.push(cur);
        }
        for label in &mut labels {
            label.make_ascii_lowercase();
        }
        check_lengths(&labels)?;
        Ok(Self { labels })
    }

    /// Decode a domain name from DNS wire format, handling compression pointers.
    /// Returns the name and the number of bytes consumed from the current position.
    pub fn decode(buf: &[u8], offset: usize) -> Result<(Self, usize), NameError> {
        Self::decode_inner(buf, offset, true)
    }

    /// Like [`DnsName::decode`] but keeps the label case as received. Use
    /// only for rdata names whose DNSSEC canonical form keeps case
    /// (RFC 4034 §6.2 / RFC 6840 §5.1 list the ones that are lowercased).
    pub fn decode_preserving_case(buf: &[u8], offset: usize) -> Result<(Self, usize), NameError> {
        Self::decode_inner(buf, offset, false)
    }

    fn decode_inner(
        buf: &[u8],
        offset: usize,
        lowercase: bool,
    ) -> Result<(Self, usize), NameError> {
        let mut labels = Vec::new();
        let mut pos = offset;
        let mut bytes_consumed = None; // Track where we first jumped
        let mut pointer_count = 0;
        let mut wire_len: usize = 0; // Track total wire-format name length (C6)

        loop {
            if pos >= buf.len() {
                return Err(NameError::UnexpectedEnd);
            }

            let len_byte = buf[pos];

            // Root label (end of name)
            if len_byte == 0 {
                wire_len += 1; // root label byte
                if bytes_consumed.is_none() {
                    bytes_consumed = Some(pos + 1 - offset);
                }
                break;
            }

            // Compression pointer: top 2 bits are 11
            if len_byte & 0xC0 == 0xC0 {
                if pos + 1 >= buf.len() {
                    return Err(NameError::UnexpectedEnd);
                }
                let ptr = ((len_byte as usize & 0x3F) << 8) | buf[pos + 1] as usize;

                // Prevent forward and self-referencing pointers (RFC 1035 S4.1.4)
                if ptr >= pos {
                    return Err(NameError::PointerLoop);
                }

                if bytes_consumed.is_none() {
                    bytes_consumed = Some(pos + 2 - offset);
                }

                pointer_count += 1;
                if pointer_count > MAX_POINTERS {
                    return Err(NameError::PointerLoop);
                }

                pos = ptr;
                continue;
            }

            // Regular label: top 2 bits are 00
            if len_byte & 0xC0 != 0 {
                return Err(NameError::InvalidLabelType(len_byte));
            }

            let label_len = len_byte as usize;
            let label_start = pos + 1;
            let label_end = label_start + label_len;

            if label_end > buf.len() {
                return Err(NameError::UnexpectedEnd);
            }

            wire_len += 1 + label_len; // length byte + label data

            let mut label = buf[label_start..label_end].to_vec();
            if lowercase {
                label.make_ascii_lowercase();
            }

            labels.push(label);
            pos = label_end;
        }

        // Validate total wire-format name length (RFC 1035: max 255 bytes)
        if wire_len > 255 {
            return Err(NameError::NameTooLong(wire_len));
        }

        // `unwrap_or_else` so the fallback expression is only evaluated in
        // the no-pointer case — after following a pointer `pos` can be
        // less than `offset`, and eager evaluation of `pos + 1 - offset`
        // would panic with underflow even though the Some branch makes
        // the fallback logically unreachable.
        let consumed = bytes_consumed.unwrap_or_else(|| pos + 1 - offset);
        Ok((Self { labels }, consumed))
    }

    /// Encode this name in DNS wire format (without compression).
    pub fn encode(&self, buf: &mut Vec<u8>) {
        for label in &self.labels {
            buf.push(label.len() as u8);
            buf.extend_from_slice(label);
        }
        buf.push(0); // Root label
    }

    /// Encode this name uncompressed with every label lowercased: the DNSSEC
    /// canonical wire form (RFC 4034 §6.2).
    pub fn encode_canonical(&self, buf: &mut Vec<u8>) {
        for label in &self.labels {
            buf.push(label.len() as u8);
            buf.extend(label.iter().map(u8::to_ascii_lowercase));
        }
        buf.push(0);
    }

    /// Encode this name with RFC 1035 §4.1.4 label compression, consulting
    /// and updating `map`. Suffixes of this name that already appear in
    /// `map` become 2-byte back-pointers; every new prefix-suffix encoded
    /// below offset 0x4000 is recorded for later names to reuse.
    ///
    /// Rules enforced:
    /// - Root label is always emitted as a single 0 byte (never a pointer).
    /// - Pointers use offsets < 0x4000 (14-bit field).
    /// - Suffixes whose starting byte would be ≥ 0x4000 are not recorded,
    ///   so later names never form unreachable pointers.
    pub fn encode_compressed(&self, buf: &mut Vec<u8>, map: &mut CompressionMap) {
        if self.labels.is_empty() {
            buf.push(0);
            return;
        }

        // Find the longest suffix (starting at some label index) that has
        // already been written to the buffer — we'll emit a pointer at
        // that boundary. Scan left-to-right so the first hit is the
        // longest (most labels = longest match).
        let mut match_idx = self.labels.len();
        let mut match_offset: Option<u16> = None;
        for i in 0..self.labels.len() {
            // Probe with a borrowed `&[Vec<u8>]` — `Vec<T>: Borrow<[T]>`,
            // so no throwaway allocation per label (this ran for every label of
            // every name in every response).
            if let Some(&off) = map.get(&self.labels[i..]) {
                match_idx = i;
                match_offset = Some(off);
                break;
            }
        }

        // Emit labels[0..match_idx] uncompressed. Each time we're about to
        // write a label at offset `here`, record the suffix rooted there
        // so a later name can compress against it (unless we're past the
        // 14-bit ceiling).
        for i in 0..match_idx {
            let here = buf.len();
            if here <= MAX_COMPRESSION_OFFSET as usize {
                map.insert(self.labels[i..].to_vec(), here as u16);
            }
            let label = &self.labels[i];
            buf.push(label.len() as u8);
            buf.extend_from_slice(label);
        }

        match match_offset {
            Some(off) => {
                let ptr = 0xC000u16 | off;
                buf.extend_from_slice(&ptr.to_be_bytes());
            }
            None => buf.push(0),
        }
    }

    /// Wire-format length of this name (uncompressed).
    pub fn wire_len(&self) -> usize {
        self.labels.iter().map(|l| 1 + l.len()).sum::<usize>() + 1
    }

    /// Return the presentation form (e.g., "www.example.com."), lowercased.
    /// Dots and backslashes inside a label are escaped as `\.` and `\\`;
    /// control bytes, space, DEL, and the non-ASCII bytes of labels that are
    /// not valid UTF-8 are written as `\DDD` (RFC 1035 §5.1), so
    /// `from_str(to_dotted(n)) == n` for every name.
    pub fn to_dotted(&self) -> String {
        if self.labels.is_empty() {
            return ".".to_string();
        }
        let mut s = String::with_capacity(self.wire_len());
        for label in &self.labels {
            match std::str::from_utf8(label) {
                Ok(text) => {
                    for c in text.chars() {
                        if c.is_ascii() {
                            push_presentation_byte(&mut s, c as u8);
                        } else {
                            s.push(c);
                        }
                    }
                }
                Err(_) => {
                    for &b in label {
                        if b.is_ascii() {
                            push_presentation_byte(&mut s, b);
                        } else {
                            s.push_str(&format!("\\{b:03}"));
                        }
                    }
                }
            }
            s.push('.');
        }
        s
    }

    /// Number of labels (not counting root).
    pub fn label_count(&self) -> usize {
        self.labels.len()
    }

    /// Check if this name is the root.
    pub fn is_root(&self) -> bool {
        self.labels.is_empty()
    }

    /// Get labels slice (raw octets; lowercase unless this name came from
    /// [`DnsName::decode_preserving_case`]).
    pub fn labels(&self) -> &[Vec<u8>] {
        &self.labels
    }

    /// Check if this name is a subdomain of (or equal to) the given parent name.
    /// e.g., "www.example.com" is a subdomain of "example.com".
    pub fn is_subdomain_of(&self, parent: &DnsName) -> bool {
        if parent.labels.len() > self.labels.len() {
            return false;
        }
        // Compare from the right (TLD end)
        let offset = self.labels.len() - parent.labels.len();
        self.labels[offset..]
            .iter()
            .zip(&parent.labels)
            .all(|(a, b)| a.eq_ignore_ascii_case(b))
    }

    /// A copy of this name with every label lowercased — the DNSSEC
    /// canonical form of a name (RFC 4034 §6.2).
    pub fn to_lowercase(&self) -> Self {
        Self {
            labels: self.labels.iter().map(|l| l.to_ascii_lowercase()).collect(),
        }
    }

    /// The name with the leftmost `n` labels removed, or `None` if it has
    /// fewer than `n` labels.
    pub fn trim_left(&self, n: usize) -> Option<Self> {
        (n <= self.labels.len()).then(|| Self {
            labels: self.labels[n..].to_vec(),
        })
    }
}

/// Append one ASCII byte of a label in presentation form, lowercased.
fn push_presentation_byte(s: &mut String, b: u8) {
    match b {
        b'.' | b'\\' => {
            s.push('\\');
            s.push(b as char);
        }
        0x00..=0x20 | 0x7F => s.push_str(&format!("\\{b:03}")),
        _ => s.push(b.to_ascii_lowercase() as char),
    }
}

impl std::fmt::Display for DnsName {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.to_dotted())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_name_from_str() {
        let name = DnsName::from_str("www.example.com").unwrap();
        assert_eq!(
            name.labels(),
            &[b"www".to_vec(), b"example".to_vec(), b"com".to_vec()]
        );
        assert_eq!(name.to_dotted(), "www.example.com.");
    }

    #[test]
    fn test_name_from_str_trailing_dot() {
        let name = DnsName::from_str("www.example.com.").unwrap();
        assert_eq!(
            name.labels(),
            &[b"www".to_vec(), b"example".to_vec(), b"com".to_vec()]
        );
    }

    #[test]
    fn test_root_name() {
        let name = DnsName::from_str(".").unwrap();
        assert!(name.is_root());
        assert_eq!(name.to_dotted(), ".");
    }

    #[test]
    fn test_name_encode_decode_roundtrip() {
        let name = DnsName::from_str("mail.example.org").unwrap();
        let mut buf = Vec::new();
        name.encode(&mut buf);

        let (decoded, consumed) = DnsName::decode(&buf, 0).unwrap();
        assert_eq!(name, decoded);
        assert_eq!(consumed, buf.len());
    }

    #[test]
    fn test_name_wire_format() {
        let name = DnsName::from_str("example.com").unwrap();
        let mut buf = Vec::new();
        name.encode(&mut buf);

        // Expected: \x07example\x03com\x00
        assert_eq!(buf, b"\x07example\x03com\x00");
    }

    #[test]
    fn test_name_compression_pointer() {
        // Build a buffer with "example.com" at offset 0, then a pointer at offset 13
        let mut buf = Vec::new();
        let name = DnsName::from_str("example.com").unwrap();
        name.encode(&mut buf); // bytes 0..13

        // Now write "www" + pointer to offset 0
        buf.push(3); // label length
        buf.extend_from_slice(b"www");
        buf.push(0xC0); // compression pointer
        buf.push(0x00); // pointing to offset 0

        let (decoded, consumed) = DnsName::decode(&buf, 13).unwrap();
        assert_eq!(decoded.to_dotted(), "www.example.com.");
        assert_eq!(consumed, 6); // 1+3 (www label) + 2 (pointer)
    }

    #[test]
    fn test_name_case_insensitive() {
        let name = DnsName::from_str("WWW.Example.COM").unwrap();
        assert_eq!(
            name.labels(),
            &[b"www".to_vec(), b"example".to_vec(), b"com".to_vec()]
        );
    }

    #[test]
    fn test_label_too_long() {
        let long_label = "a".repeat(64);
        let name = format!("{}.com", long_label);
        assert!(DnsName::from_str(&name).is_err());
    }

    #[test]
    fn compress_first_name_is_uncompressed() {
        let name = DnsName::from_str("example.com").unwrap();
        let mut map = CompressionMap::default();
        let mut buf = Vec::new();
        name.encode_compressed(&mut buf, &mut map);
        assert_eq!(buf, b"\x07example\x03com\x00");
        // Suffixes recorded for later reuse.
        assert_eq!(
            map.get(&vec![b"example".to_vec(), b"com".to_vec()]),
            Some(&0)
        );
        assert_eq!(map.get(&vec![b"com".to_vec()]), Some(&8));
    }

    #[test]
    fn compress_exact_suffix_match_emits_pointer() {
        let first = DnsName::from_str("example.com").unwrap();
        let second = DnsName::from_str("www.example.com").unwrap();
        let mut map = CompressionMap::default();
        let mut buf = Vec::new();
        first.encode_compressed(&mut buf, &mut map);
        let start = buf.len();
        second.encode_compressed(&mut buf, &mut map);
        // Second name: "\x03www" + pointer(0xC000 | 0)
        assert_eq!(&buf[start..], b"\x03www\xC0\x00");
        // Round-trip both names from the combined buffer.
        let (d1, n1) = DnsName::decode(&buf, 0).unwrap();
        assert_eq!(d1, first);
        let (d2, _) = DnsName::decode(&buf, n1).unwrap();
        assert_eq!(d2, second);
    }

    #[test]
    fn compress_multi_record_shares_canonical_name() {
        // Simulates the youtube shape: one CNAME target followed by many
        // A records that all carry the canonical name. Every repeat name
        // should shrink to a 2-byte pointer.
        let canonical = DnsName::from_str("youtube-ui.l.google.com").unwrap();
        let mut map = CompressionMap::default();
        let mut buf = Vec::new();
        canonical.encode_compressed(&mut buf, &mut map);
        let after_first = buf.len();
        for _ in 0..16 {
            canonical.encode_compressed(&mut buf, &mut map);
        }
        // Each subsequent encode must only grow the buffer by 2 bytes.
        let pointer_bytes = buf.len() - after_first;
        assert_eq!(pointer_bytes, 2 * 16);
        // Round-trip any of the pointers to prove it resolves to the full name.
        let (decoded, _) = DnsName::decode(&buf, after_first).unwrap();
        assert_eq!(decoded, canonical);
    }

    #[test]
    fn compress_root_never_pointers() {
        let root = DnsName::root();
        let mut map = CompressionMap::default();
        let mut buf = Vec::new();
        root.encode_compressed(&mut buf, &mut map);
        root.encode_compressed(&mut buf, &mut map);
        assert_eq!(buf, b"\x00\x00");
    }

    #[test]
    fn compress_partial_suffix_pointer() {
        // Write "a.b.com" first, then "b.com" — the second name should
        // become a pointer into the middle of the first.
        let long = DnsName::from_str("a.b.com").unwrap();
        let short = DnsName::from_str("b.com").unwrap();
        let mut map = CompressionMap::default();
        let mut buf = Vec::new();
        long.encode_compressed(&mut buf, &mut map);
        let start = buf.len();
        short.encode_compressed(&mut buf, &mut map);
        // "b.com" suffix was registered at offset 2 (after "\x01a").
        assert_eq!(&buf[start..], b"\xC0\x02");
        let (decoded, _) = DnsName::decode(&buf, start).unwrap();
        assert_eq!(decoded, short);
    }

    #[test]
    fn compress_does_not_register_offsets_beyond_ceiling() {
        // Pre-fill the buffer past 0x4000 so the first label lands at an
        // un-pointable offset. The name must still encode correctly, but
        // no suffix should be recorded.
        let mut buf = vec![0u8; (MAX_COMPRESSION_OFFSET as usize) + 5];
        let mut map = CompressionMap::default();
        let name = DnsName::from_str("example.com").unwrap();
        let before = buf.len();
        name.encode_compressed(&mut buf, &mut map);
        // Encoded as uncompressed (13 bytes: 7+1 + 3+1 + 1).
        assert_eq!(buf.len() - before, 13);
        // No entries recorded — all positions were ≥ 0x4000.
        assert!(map.is_empty());
    }

    // ---- Lossless octets and case handling (DNSSEC canonical form) ----

    fn wire(labels: &[&[u8]]) -> Vec<u8> {
        let mut buf = Vec::new();
        for l in labels {
            buf.push(l.len() as u8);
            buf.extend_from_slice(l);
        }
        buf.push(0);
        buf
    }

    #[test]
    fn non_utf8_label_roundtrips_exactly() {
        let buf = wire(&[b"\xff\x00a.b", b"example"]);
        let (name, consumed) = DnsName::decode(&buf, 0).unwrap();
        assert_eq!(consumed, buf.len());
        let mut out = Vec::new();
        name.encode(&mut out);
        assert_eq!(out, buf);
    }

    #[test]
    fn binary_label_does_not_collide_with_hex_text() {
        // Formerly both decoded to the label "ff".
        let (bin, _) = DnsName::decode(&wire(&[b"\xff"]), 0).unwrap();
        let (text, _) = DnsName::decode(&wire(&[b"ff"]), 0).unwrap();
        assert_ne!(bin, text);
    }

    #[test]
    fn presentation_form_roundtrips_escapes() {
        for labels in [
            &[&b"\xff\x00a.b"[..], b"example"][..],
            &[b"a\\b", b"sp ace"],
            &[b"caf\xc3\xa9"],
        ] {
            let (name, _) = DnsName::decode(&wire(labels), 0).unwrap();
            let text = name.to_dotted();
            assert_eq!(DnsName::from_str(&text).unwrap(), name, "{text}");
        }
        let (name, _) = DnsName::decode(&wire(&[b"a.b", b"\x01"]), 0).unwrap();
        assert_eq!(name.to_dotted(), "a\\.b.\\001.");
    }

    #[test]
    fn from_str_rejects_bad_names() {
        assert!(DnsName::from_str("a..b").is_err());
        assert!(DnsName::from_str("a\\").is_err());
        assert!(DnsName::from_str("\\256.com").is_err());
    }

    #[test]
    fn preserving_case_decode_compares_case_insensitively() {
        use std::hash::{BuildHasher, BuildHasherDefault};
        let buf = wire(&[b"WwW", b"Example", b"COM"]);
        let (kept, _) = DnsName::decode_preserving_case(&buf, 0).unwrap();
        let (lower, _) = DnsName::decode(&buf, 0).unwrap();
        // Case kept on the wire...
        let mut out = Vec::new();
        kept.encode(&mut out);
        assert_eq!(out, buf);
        assert_eq!(lower.labels()[0], b"www");
        // ...but equal and hashing alike.
        assert_eq!(kept, lower);
        let h = BuildHasherDefault::<std::collections::hash_map::DefaultHasher>::default();
        assert_eq!(h.hash_one(&kept), h.hash_one(&lower));
        assert_eq!(kept.to_lowercase().labels(), lower.labels());
        assert_eq!(kept.to_dotted(), "www.example.com.");
        assert!(kept.is_subdomain_of(&DnsName::from_str("example.com").unwrap()));
    }

    #[test]
    fn trim_left_strips_labels() {
        let name = DnsName::from_str("a.b.example.com").unwrap();
        assert_eq!(name.trim_left(2).unwrap().to_dotted(), "example.com.");
        assert!(name.trim_left(4).unwrap().is_root());
        assert!(name.trim_left(5).is_none());
    }
}
