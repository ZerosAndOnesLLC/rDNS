//! Hash-map keys for owner names that can be probed without allocating.
//!
//! The query path needs to look names up by *suffix* of the query name
//! (zone cut search, delegation search) and by *wildcard of a suffix*
//! (`*.<suffix>`). Building a `DnsName` for every probe allocates a
//! `Vec<Vec<u8>>` each time. Instead, maps are keyed by [`NameKey`], which
//! borrows as `dyn LabelView`; any label sequence that implements
//! [`LabelView`] — a borrowed label slice ([`Labels`]) or a slice with a
//! leading `*` ([`WildcardLabels`]) — can then be used for `get` /
//! `contains_key` directly.
//!
//! Hash and equality are ASCII case-insensitive (RFC 4343), matching
//! `DnsName`'s own `Eq`.

use crate::protocol::name::{self, DnsName};
use std::borrow::Borrow;
use std::hash::{Hash, Hasher};

/// A sequence of labels, leftmost first (the same order as
/// [`DnsName::labels`]).
pub trait LabelView {
    fn label_count(&self) -> usize;
    fn label(&self, i: usize) -> &[u8];
}

impl Hash for dyn LabelView + '_ {
    fn hash<H: Hasher>(&self, state: &mut H) {
        let n = self.label_count();
        state.write_usize(n);
        // One write per label of the lowercased length-prefixed form;
        // labels are at most 63 bytes, so the stack buffer always fits.
        let mut lower = [0u8; 64];
        for i in 0..n {
            let label = self.label(i);
            let len = label.len().min(63);
            lower[0] = len as u8;
            for (dst, src) in lower[1..=len].iter_mut().zip(label) {
                *dst = src.to_ascii_lowercase();
            }
            state.write(&lower[..=len]);
        }
    }
}

impl PartialEq for dyn LabelView + '_ {
    fn eq(&self, other: &Self) -> bool {
        let n = self.label_count();
        n == other.label_count()
            && (0..n).all(|i| self.label(i).eq_ignore_ascii_case(other.label(i)))
    }
}

impl Eq for dyn LabelView + '_ {}

/// Owned map key: a `DnsName` whose hash and equality go through
/// [`LabelView`], so borrowed views can probe the map.
#[derive(Debug, Clone)]
pub struct NameKey(pub DnsName);

impl LabelView for NameKey {
    fn label_count(&self) -> usize {
        self.0.labels().len()
    }
    fn label(&self, i: usize) -> &[u8] {
        self.0.labels().get(i).expect("label index in range")
    }
}

impl Hash for NameKey {
    fn hash<H: Hasher>(&self, state: &mut H) {
        (self as &dyn LabelView).hash(state)
    }
}

impl PartialEq for NameKey {
    fn eq(&self, other: &Self) -> bool {
        (self as &dyn LabelView) == (other as &dyn LabelView)
    }
}

impl Eq for NameKey {}

impl<'a> Borrow<dyn LabelView + 'a> for NameKey {
    fn borrow(&self) -> &(dyn LabelView + 'a) {
        self
    }
}

/// A borrowed label view, e.g. a suffix `name.labels().suffix(i)`.
#[derive(Clone, Copy)]
pub struct Labels<'a>(pub name::Labels<'a>);

impl LabelView for Labels<'_> {
    fn label_count(&self) -> usize {
        self.0.len()
    }
    fn label(&self, i: usize) -> &[u8] {
        &self.0[i]
    }
}

/// `*` followed by a borrowed label view: the wildcard owner `*.<suffix>`.
#[derive(Clone, Copy)]
pub struct WildcardLabels<'a>(pub name::Labels<'a>);

impl LabelView for WildcardLabels<'_> {
    fn label_count(&self) -> usize {
        self.0.len() + 1
    }
    fn label(&self, i: usize) -> &[u8] {
        if i == 0 { b"*" } else { &self.0[i - 1] }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    fn key(s: &str) -> NameKey {
        NameKey(DnsName::from_str(s).unwrap())
    }

    #[test]
    fn borrowed_views_find_owned_keys() {
        let mut map: HashMap<NameKey, u32> = HashMap::new();
        map.insert(key("example.com"), 1);
        map.insert(key("*.example.com"), 2);
        map.insert(key("."), 3);

        let q = DnsName::from_str("www.Example.COM").unwrap();
        let labels = q.labels();
        assert_eq!(
            map.get(&Labels(labels.suffix(1)) as &dyn LabelView),
            Some(&1)
        );
        assert_eq!(map.get(&Labels(labels) as &dyn LabelView), None);
        assert_eq!(
            map.get(&WildcardLabels(labels.suffix(1)) as &dyn LabelView),
            Some(&2)
        );
        assert_eq!(
            map.get(&Labels(labels.suffix(3)) as &dyn LabelView),
            Some(&3)
        );
    }

    #[test]
    fn case_insensitive_key_equality() {
        let mut map: HashMap<NameKey, u32> = HashMap::new();
        map.insert(key("A.B.C"), 1);
        assert_eq!(map.get(&key("a.b.c")), Some(&1));
        // A mixed-case view (case kept, as for some rdata names).
        let (raw, _) = DnsName::decode_preserving_case(b"\x01A\x01b\x01C\x00", 0).unwrap();
        assert_eq!(map.get(&Labels(raw.labels()) as &dyn LabelView), Some(&1));
    }
}
