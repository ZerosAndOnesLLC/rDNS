use super::header::HEADER_SIZE;

/// DNS domain name with support for wire-format encoding/decoding
/// including label compression (RFC 1035 Section 4.1.4).
///
/// Labels are raw octets (RFC 2181 §11): any byte value is kept exactly, so
/// a decoded name re-encodes to the same wire bytes. Comparison and hashing
/// are ASCII case-insensitive (RFC 4343). Every constructor lowercases except
/// [`DnsName::decode_preserving_case`], which exists for rdata names that are
/// not lowercased in DNSSEC canonical form (RFC 4034 §6.2), e.g. SVCB/HTTPS
/// targets.
#[derive(Clone)]
pub struct DnsName {
    /// The labels in wire form, root byte excluded: `[len][octets]...` —
    /// "www.example.com." is `\x03www\x07example\x03com`. One allocation
    /// per name (P23), and a label-aligned suffix is a contiguous slice.
    wire: Box<[u8]>,
    /// Number of labels (at most 127).
    count: u8,
}

impl std::fmt::Debug for DnsName {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "DnsName({:?})", self.to_dotted())
    }
}

impl PartialEq for DnsName {
    fn eq(&self, other: &Self) -> bool {
        // Length bytes are at most 63, below b'A', so case-folding the whole
        // buffer only touches label octets.
        self.count == other.count && self.wire.eq_ignore_ascii_case(&other.wire)
    }
}

impl Eq for DnsName {}

impl std::hash::Hash for DnsName {
    fn hash<H: std::hash::Hasher>(&self, state: &mut H) {
        // The lowercased wire form in one write (at most 254 bytes).
        let mut lower = [0u8; 255];
        let n = self.wire.len();
        for (dst, src) in lower[..n].iter_mut().zip(self.wire.iter()) {
            *dst = src.to_ascii_lowercase();
        }
        state.write(&lower[..n]);
        state.write_u8(0);
    }
}

/// A view of a name's labels, leftmost first: indexable, iterable, and
/// sliceable into label-aligned suffixes without allocating.
#[derive(Clone, Copy)]
pub struct Labels<'a> {
    wire: &'a [u8],
    /// Offset of each label's length byte in `wire`.
    starts: [u8; 128],
    /// The view covers labels `first..end`.
    first: u8,
    end: u8,
}

impl<'a> Labels<'a> {
    fn new(wire: &'a [u8], count: u8) -> Self {
        let mut starts = [0u8; 128];
        let mut pos = 0usize;
        for slot in starts.iter_mut().take(count as usize) {
            *slot = pos as u8;
            pos += 1 + wire[pos] as usize;
        }
        Self {
            wire,
            starts,
            first: 0,
            end: count,
        }
    }

    /// Number of labels in the view.
    pub fn len(&self) -> usize {
        (self.end - self.first) as usize
    }

    pub fn is_empty(&self) -> bool {
        self.first == self.end
    }

    /// Label `i` of the view.
    pub fn get(&self, i: usize) -> Option<&'a [u8]> {
        (i < self.len()).then(|| {
            let start = self.starts[self.first as usize + i] as usize;
            let len = self.wire[start] as usize;
            &self.wire[start + 1..start + 1 + len]
        })
    }

    pub fn first(&self) -> Option<&'a [u8]> {
        self.get(0)
    }

    pub fn last(&self) -> Option<&'a [u8]> {
        self.len().checked_sub(1).and_then(|i| self.get(i))
    }

    /// The labels from `i` on (a suffix of the name; empty if `i` is past
    /// the end).
    pub fn suffix(&self, i: usize) -> Self {
        Self {
            first: (self.first as usize + i.min(self.len())) as u8,
            ..*self
        }
    }

    /// The wire form of the view's labels, root byte excluded. Views only
    /// ever drop leading labels, so this is the tail of the name's buffer.
    pub fn wire(&self) -> &'a [u8] {
        if self.is_empty() {
            return &[];
        }
        &self.wire[self.starts[self.first as usize] as usize..]
    }

    pub fn iter(&self) -> impl DoubleEndedIterator<Item = &'a [u8]> + ExactSizeIterator + '_ {
        (0..self.len()).map(move |i| self.get(i).expect("in range"))
    }

    /// The labels as owned vectors (for building new names).
    pub fn to_vecs(self) -> Vec<Vec<u8>> {
        self.iter().map(<[u8]>::to_vec).collect()
    }
}

impl std::ops::Index<usize> for Labels<'_> {
    type Output = [u8];
    fn index(&self, i: usize) -> &[u8] {
        self.get(i).expect("label index out of range")
    }
}

impl std::fmt::Debug for Labels<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_list()
            .entries(self.iter().map(String::from_utf8_lossy))
            .finish()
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

    #[error("compression pointer into the message header (offset {0})")]
    PointerIntoHeader(usize),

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

/// Compression state threaded through a single message encode: where each
/// label suffix already written begins in the output buffer. Keyed by a
/// 64-bit hash of the suffix's exact wire bytes — no owned keys, so
/// recording a suffix allocates nothing (P24). A candidate is always
/// checked against the bytes actually in the buffer before a pointer is
/// emitted, so a hash collision can only cost compression, never
/// correctness. Use `CompressionMap::default()` per message encode — never
/// reuse across messages.
#[derive(Default)]
pub struct CompressionMap {
    offsets: std::collections::HashMap<u64, u16, crate::fasthash::FxBuildHasher>,
}

impl CompressionMap {
    fn key(suffix_wire: &[u8]) -> u64 {
        use std::hash::Hasher;
        let mut h = crate::fasthash::FxHasher::default();
        h.write(suffix_wire);
        h.write_usize(suffix_wire.len());
        h.finish()
    }

    /// Where `suffix_wire` (label-aligned, root byte excluded) was written,
    /// if it was and `buf` really holds it there.
    fn find(&self, buf: &[u8], suffix_wire: &[u8]) -> Option<u16> {
        let off = *self.offsets.get(&Self::key(suffix_wire))?;
        name_at_equals(buf, off as usize, suffix_wire).then_some(off)
    }

    fn record(&mut self, suffix_wire: &[u8], offset: u16) {
        self.offsets.entry(Self::key(suffix_wire)).or_insert(offset);
    }

    /// Number of recorded suffixes.
    pub fn len(&self) -> usize {
        self.offsets.len()
    }

    pub fn is_empty(&self) -> bool {
        self.offsets.is_empty()
    }
}

/// Whether the (possibly compressed) name at `off` in `buf` is exactly
/// the labels `wire` followed by the root.
fn name_at_equals(buf: &[u8], mut off: usize, mut wire: &[u8]) -> bool {
    let mut pointers = 0;
    loop {
        let Some(&len) = buf.get(off) else {
            return false;
        };
        if len & 0xC0 == 0xC0 {
            let Some(&lo) = buf.get(off + 1) else {
                return false;
            };
            pointers += 1;
            if pointers > MAX_POINTERS {
                return false;
            }
            off = ((len as usize & 0x3F) << 8) | lo as usize;
            continue;
        }
        if len == 0 {
            return wire.is_empty();
        }
        let n = 1 + len as usize;
        if wire.len() < n || buf.get(off..off + n) != Some(&wire[..n]) {
            return false;
        }
        wire = &wire[n..];
        off += n;
    }
}

/// Build the stored form from labels, validating lengths.
fn build<L: AsRef<[u8]>>(
    labels: impl Iterator<Item = L>,
    lowercase: bool,
) -> Result<DnsName, NameError> {
    let mut wire = Vec::with_capacity(32);
    let mut count = 0usize;
    for label in labels {
        let label = label.as_ref();
        if label.len() > 63 {
            return Err(NameError::LabelTooLong(label.len()));
        }
        wire.push(label.len() as u8);
        if lowercase {
            wire.extend(label.iter().map(u8::to_ascii_lowercase));
        } else {
            wire.extend_from_slice(label);
        }
        count += 1;
    }
    if wire.len() + 1 > 255 {
        return Err(NameError::NameTooLong(wire.len() + 1));
    }
    Ok(DnsName {
        wire: wire.into_boxed_slice(),
        count: count as u8,
    })
}

impl DnsName {
    /// Create a root name (empty label list, represents ".").
    pub fn root() -> Self {
        Self {
            wire: Box::default(),
            count: 0,
        }
    }

    /// Create a name from a slice of labels (raw octets) with validation.
    pub fn from_labels<L: AsRef<[u8]>>(labels: &[L]) -> Result<Self, NameError> {
        build(labels.iter(), true)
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
        let mut labels: Vec<Vec<u8>> = Vec::new();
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
        build(labels.iter(), true)
    }

    /// Decode a domain name from DNS wire format, handling compression pointers.
    /// Returns the name and the number of bytes consumed from the current position.
    /// Pointers are offsets into a whole message, so `buf` must start at the
    /// message header unless the name is known to be uncompressed.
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
        let mut wire: Vec<u8> = Vec::with_capacity(32);
        let mut count = 0usize;
        let mut pos = offset;
        let mut bytes_consumed = None; // Track where we first jumped
        let mut pointer_count = 0;

        loop {
            if pos >= buf.len() {
                return Err(NameError::UnexpectedEnd);
            }

            let len_byte = buf[pos];

            // Root label (end of name)
            if len_byte == 0 {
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
                // Names start after the header; its bytes are not labels.
                if ptr < HEADER_SIZE {
                    return Err(NameError::PointerIntoHeader(ptr));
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

            // Validate total wire-format length as we go (RFC 1035: max
            // 255 bytes including the root byte).
            if wire.len() + 1 + label_len + 1 > 255 {
                return Err(NameError::NameTooLong(wire.len() + 1 + label_len + 1));
            }

            wire.push(len_byte);
            let label = &buf[label_start..label_end];
            if lowercase {
                wire.extend(label.iter().map(u8::to_ascii_lowercase));
            } else {
                wire.extend_from_slice(label);
            }
            count += 1;
            pos = label_end;
        }

        // `unwrap_or_else` so the fallback expression is only evaluated in
        // the no-pointer case — after following a pointer `pos` can be
        // less than `offset`, and eager evaluation of `pos + 1 - offset`
        // would panic with underflow even though the Some branch makes
        // the fallback logically unreachable.
        let consumed = bytes_consumed.unwrap_or_else(|| pos + 1 - offset);
        Ok((
            Self {
                wire: wire.into_boxed_slice(),
                count: count as u8,
            },
            consumed,
        ))
    }

    /// Encode this name in DNS wire format (without compression).
    pub fn encode(&self, buf: &mut Vec<u8>) {
        buf.extend_from_slice(&self.wire);
        buf.push(0); // Root label
    }

    /// Encode this name uncompressed with every label lowercased: the DNSSEC
    /// canonical wire form (RFC 4034 §6.2).
    pub fn encode_canonical(&self, buf: &mut Vec<u8>) {
        buf.extend(self.wire.iter().map(u8::to_ascii_lowercase));
        buf.push(0);
    }

    /// Encode this name with RFC 1035 §4.1.4 label compression, consulting
    /// and updating `map`. Suffixes of this name that already appear in
    /// the buffer become 2-byte back-pointers; every new suffix encoded
    /// below offset 0x4000 is recorded for later names to reuse. Suffixes
    /// match on exact bytes.
    ///
    /// Rules enforced:
    /// - Root label is always emitted as a single 0 byte (never a pointer).
    /// - Pointers use offsets < 0x4000 (14-bit field).
    /// - Suffixes whose starting byte would be ≥ 0x4000 are not recorded,
    ///   so later names never form unreachable pointers.
    pub fn encode_compressed(&self, buf: &mut Vec<u8>, map: &mut CompressionMap) {
        if self.count == 0 {
            buf.push(0);
            return;
        }
        let labels = self.labels();

        // The longest suffix already written: scan left to right, so the
        // first hit is the longest.
        let mut match_idx = labels.len();
        let mut match_offset: Option<u16> = None;
        for i in 0..labels.len() {
            if let Some(off) = map.find(buf, labels.suffix(i).wire()) {
                match_idx = i;
                match_offset = Some(off);
                break;
            }
        }

        // Emit labels[0..match_idx] uncompressed, recording the suffix
        // rooted at each one (unless past the 14-bit ceiling).
        for i in 0..match_idx {
            let here = buf.len();
            if here <= MAX_COMPRESSION_OFFSET as usize {
                map.record(labels.suffix(i).wire(), here as u16);
            }
            let label = &labels[i];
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
        self.wire.len() + 1
    }

    /// The labels in wire form, root byte excluded (`\x03www\x07example...`).
    /// Lowercase unless this name came from
    /// [`DnsName::decode_preserving_case`].
    pub fn wire_labels(&self) -> &[u8] {
        &self.wire
    }

    /// Return the presentation form (e.g., "www.example.com."), lowercased.
    /// Dots and backslashes inside a label are escaped as `\.` and `\\`;
    /// control bytes, space, DEL, and the non-ASCII bytes of labels that are
    /// not valid UTF-8 are written as `\DDD` (RFC 1035 §5.1), so
    /// `from_str(to_dotted(n)) == n` for every name.
    pub fn to_dotted(&self) -> String {
        if self.count == 0 {
            return ".".to_string();
        }
        let mut s = String::with_capacity(self.wire_len());
        for label in self.labels().iter() {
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
        self.count as usize
    }

    /// Check if this name is the root.
    pub fn is_root(&self) -> bool {
        self.count == 0
    }

    /// The labels (raw octets; lowercase unless this name came from
    /// [`DnsName::decode_preserving_case`]).
    pub fn labels(&self) -> Labels<'_> {
        Labels::new(&self.wire, self.count)
    }

    /// Byte offset in `wire` where label `i` starts (`wire.len()` for
    /// `i == count`).
    fn label_start(&self, i: usize) -> usize {
        let mut pos = 0;
        for _ in 0..i {
            pos += 1 + self.wire[pos] as usize;
        }
        pos
    }

    /// Check if this name is a subdomain of (or equal to) the given parent name.
    /// e.g., "www.example.com" is a subdomain of "example.com".
    pub fn is_subdomain_of(&self, parent: &DnsName) -> bool {
        if parent.count > self.count {
            return false;
        }
        let start = self.label_start((self.count - parent.count) as usize);
        self.wire[start..].eq_ignore_ascii_case(&parent.wire)
    }

    /// A copy of this name with every label lowercased — the DNSSEC
    /// canonical form of a name (RFC 4034 §6.2).
    pub fn to_lowercase(&self) -> Self {
        Self {
            wire: self.wire.to_ascii_lowercase().into_boxed_slice(),
            count: self.count,
        }
    }

    /// `<label>.<self>`, e.g. the wildcard `*.example.com` from
    /// `example.com` (lowercased, like every constructor).
    pub fn prepend(&self, label: &[u8]) -> Result<Self, NameError> {
        let labels = self.labels();
        build(std::iter::once(label).chain(labels.iter()), true)
    }

    /// The first `keep` labels of this name followed by `suffix` — the
    /// DNAME substitution of the remaining labels (RFC 6672 §2.2).
    /// Lowercased, like every constructor.
    pub fn replace_suffix(&self, keep: usize, suffix: &DnsName) -> Result<Self, NameError> {
        let labels = self.labels();
        let suffix_labels = suffix.labels();
        build(
            labels
                .iter()
                .take(keep.min(labels.len()))
                .chain(suffix_labels.iter()),
            true,
        )
    }

    /// The name with the leftmost `n` labels removed, or `None` if it has
    /// fewer than `n` labels.
    pub fn trim_left(&self, n: usize) -> Option<Self> {
        (n <= self.count as usize).then(|| Self {
            wire: self.wire[self.label_start(n)..].into(),
            count: self.count - n as u8,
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
            name.labels().to_vecs(),
            [b"www".to_vec(), b"example".to_vec(), b"com".to_vec()]
        );
        assert_eq!(name.to_dotted(), "www.example.com.");
    }

    #[test]
    fn test_name_from_str_trailing_dot() {
        let name = DnsName::from_str("www.example.com.").unwrap();
        assert_eq!(
            name.labels().to_vecs(),
            [b"www".to_vec(), b"example".to_vec(), b"com".to_vec()]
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
        // A header, "example.com" at offset 12, then a pointer to it.
        let mut buf = vec![0u8; HEADER_SIZE];
        let name = DnsName::from_str("example.com").unwrap();
        name.encode(&mut buf); // bytes 12..25

        // Now write "www" + pointer to offset 12
        buf.push(3); // label length
        buf.extend_from_slice(b"www");
        buf.push(0xC0); // compression pointer
        buf.push(HEADER_SIZE as u8);

        let (decoded, consumed) = DnsName::decode(&buf, 25).unwrap();
        assert_eq!(decoded.to_dotted(), "www.example.com.");
        assert_eq!(consumed, 6); // 1+3 (www label) + 2 (pointer)
    }

    /// #42: the 12-byte message header is never name data, even when its
    /// bytes happen to parse as labels.
    #[test]
    fn pointer_into_header_rejected() {
        // Bytes 0..12 read as "a.b.c.d.e." from any even offset.
        let mut buf = b"\x01a\x01b\x01c\x01d\x01e\x00\x00".to_vec();
        assert_eq!(buf.len(), HEADER_SIZE);
        buf.extend_from_slice(b"\x03com\x00"); // offset 12
        let at = buf.len();
        buf.extend_from_slice(b"\x03www\xC0\x00");
        for ptr in 0..HEADER_SIZE as u8 {
            *buf.last_mut().unwrap() = ptr;
            for decoded in [
                DnsName::decode(&buf, at),
                DnsName::decode_preserving_case(&buf, at),
            ] {
                assert!(
                    matches!(decoded, Err(NameError::PointerIntoHeader(p)) if p == usize::from(ptr)),
                    "pointer to {ptr}: {decoded:?}"
                );
            }
        }
        // The first byte after the header is the lowest valid target.
        *buf.last_mut().unwrap() = HEADER_SIZE as u8;
        let (name, _) = DnsName::decode(&buf, at).unwrap();
        assert_eq!(name.to_dotted(), "www.com.");
    }

    #[test]
    fn test_name_case_insensitive() {
        let name = DnsName::from_str("WWW.Example.COM").unwrap();
        assert_eq!(
            name.labels().to_vecs(),
            [b"www".to_vec(), b"example".to_vec(), b"com".to_vec()]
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
        // Both suffixes recorded for later reuse: a name ending in each
        // compresses to a pointer at its offset.
        assert_eq!(map.len(), 2);
        let mut buf2 = buf.clone();
        DnsName::from_str("com")
            .unwrap()
            .encode_compressed(&mut buf2, &mut map);
        assert_eq!(&buf2[buf.len()..], &[0xC0, 8]);
        let mut buf3 = buf.clone();
        DnsName::from_str("example.com")
            .unwrap()
            .encode_compressed(&mut buf3, &mut map);
        assert_eq!(&buf3[buf.len()..], &[0xC0, 0]);
    }

    #[test]
    fn compress_exact_suffix_match_emits_pointer() {
        let first = DnsName::from_str("example.com").unwrap();
        let second = DnsName::from_str("www.example.com").unwrap();
        let mut map = CompressionMap::default();
        let mut buf = vec![0u8; HEADER_SIZE];
        first.encode_compressed(&mut buf, &mut map);
        let start = buf.len();
        second.encode_compressed(&mut buf, &mut map);
        // Second name: "\x03www" + pointer(0xC000 | 12)
        assert_eq!(&buf[start..], b"\x03www\xC0\x0C");
        // Round-trip both names from the combined buffer.
        let (d1, n1) = DnsName::decode(&buf, HEADER_SIZE).unwrap();
        assert_eq!(d1, first);
        assert_eq!(HEADER_SIZE + n1, start);
        let (d2, _) = DnsName::decode(&buf, start).unwrap();
        assert_eq!(d2, second);
    }

    #[test]
    fn compress_multi_record_shares_canonical_name() {
        // Simulates the youtube shape: one CNAME target followed by many
        // A records that all carry the canonical name. Every repeat name
        // should shrink to a 2-byte pointer.
        let canonical = DnsName::from_str("youtube-ui.l.google.com").unwrap();
        let mut map = CompressionMap::default();
        let mut buf = vec![0u8; HEADER_SIZE];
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
        let mut buf = vec![0u8; HEADER_SIZE];
        long.encode_compressed(&mut buf, &mut map);
        let start = buf.len();
        short.encode_compressed(&mut buf, &mut map);
        // "b.com" suffix was registered at offset 14 (after "\x01a").
        assert_eq!(&buf[start..], b"\xC0\x0E");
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
        assert_eq!(&lower.labels()[0], b"www");
        // ...but equal and hashing alike.
        assert_eq!(kept, lower);
        let h = BuildHasherDefault::<std::collections::hash_map::DefaultHasher>::default();
        assert_eq!(h.hash_one(&kept), h.hash_one(&lower));
        assert_eq!(
            kept.to_lowercase().labels().to_vecs(),
            lower.labels().to_vecs()
        );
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

    #[test]
    fn flat_name_is_small_and_one_allocation() {
        // Box<[u8]> + label count: no per-label heap vectors (P23).
        assert!(std::mem::size_of::<DnsName>() <= 24);
        let n = DnsName::from_str("a.b.example.com").unwrap();
        assert_eq!(n.wire_labels(), b"\x01a\x01b\x07example\x03com");
        assert_eq!(n.wire_len(), n.wire_labels().len() + 1);
    }

    #[test]
    fn labels_view_suffix_and_wire() {
        let n = DnsName::from_str("www.example.com").unwrap();
        let l = n.labels();
        assert_eq!(l.len(), 3);
        assert_eq!(l.first(), Some(&b"www"[..]));
        assert_eq!(l.last(), Some(&b"com"[..]));
        assert_eq!(l.iter().next_back(), Some(&b"com"[..]));
        assert_eq!(l.suffix(1).wire(), b"\x07example\x03com");
        assert_eq!(l.suffix(1).len(), 2);
        assert_eq!(&l.suffix(1)[0], b"example");
        assert!(l.suffix(3).is_empty());
        assert_eq!(l.suffix(3).wire(), b"");
        assert!(l.suffix(9).is_empty());
        assert!(DnsName::root().labels().is_empty());
        // Every suffix view is a subdomain relation the name agrees with.
        for i in 0..=3 {
            let tail = n.trim_left(i).unwrap();
            assert_eq!(tail.wire_labels(), l.suffix(i).wire());
            assert!(n.is_subdomain_of(&tail));
        }
    }

    #[test]
    fn subdomain_respects_label_boundaries() {
        let n = |s: &str| DnsName::from_str(s).unwrap();
        assert!(n("a.example.com").is_subdomain_of(&n("EXAMPLE.com")));
        assert!(!n("notexample.com").is_subdomain_of(&n("example.com")));
        assert!(!n("com").is_subdomain_of(&n("example.com")));
        assert!(n("anything").is_subdomain_of(&DnsName::root()));
        // A label whose bytes look like a length+label tail must not match.
        let tricky = DnsName::from_labels(&[&b"x\x07example"[..], b"com"]).unwrap();
        assert!(!tricky.is_subdomain_of(&n("example.com")));
    }

    #[test]
    fn prepend_and_replace_suffix() {
        let n = |s: &str| DnsName::from_str(s).unwrap();
        assert_eq!(n("example.com").prepend(b"*").unwrap(), n("*.example.com"));
        assert_eq!(
            n("a.b.old.example")
                .replace_suffix(2, &n("new.test"))
                .unwrap(),
            n("a.b.new.test")
        );
        let long = n(&format!("{0}.{0}.{0}.{1}", "x".repeat(63), "y".repeat(61)));
        assert!(long.prepend(b"z").is_err(), "over 255 octets");
    }

    #[test]
    fn compression_never_points_at_mismatching_bytes() {
        // A recorded offset is only used after the buffer is checked to
        // hold exactly the suffix: overwrite the bytes behind a recorded
        // suffix and the next name must be written in full.
        let mut map = CompressionMap::default();
        let mut buf = vec![0u8; HEADER_SIZE];
        DnsName::from_str("example.com")
            .unwrap()
            .encode_compressed(&mut buf, &mut map);
        buf[HEADER_SIZE + 1] = b'X'; // "Xxample.com" now sits at offset 12
        let before = buf.len();
        DnsName::from_str("www.example.com")
            .unwrap()
            .encode_compressed(&mut buf, &mut map);
        // "com" still matches at offset 20; "example.com" no longer does.
        assert_eq!(&buf[before..], b"\x03www\x07example\xC0\x14");
        let (decoded, _) = DnsName::decode(&buf, before).unwrap();
        assert_eq!(decoded.to_dotted(), "www.example.com.");
    }

    #[test]
    fn compressed_message_of_many_names_roundtrips() {
        let mut map = CompressionMap::default();
        let mut buf = vec![0u8; 12];
        let mut starts = Vec::new();
        for i in 0..50 {
            starts.push(buf.len());
            DnsName::from_str(&format!("h{i}.zone{}.example.com", i % 5))
                .unwrap()
                .encode_compressed(&mut buf, &mut map);
        }
        for (i, &at) in starts.iter().enumerate() {
            let (name, _) = DnsName::decode(&buf, at).unwrap();
            assert_eq!(name.to_dotted(), format!("h{i}.zone{}.example.com.", i % 5));
        }
        // Shared suffixes were compressed: far below 50 full names.
        assert!(buf.len() < 50 * 26 / 2, "{}", buf.len());
    }
}
