//! Precomputed wire forms of authoritative responses.
//!
//! The common authoritative answers — an RRset at its owner name (exact
//! match or a CNAME at the name) and the SOA-only negative answers
//! (NXDOMAIN / NODATA) — are the same bytes for every query apart from the
//! header, the question's QTYPE / QCLASS and, for negative answers, the
//! query name. They are encoded once (lazily, on first use) with the same
//! `Message` encoder the slow path uses, laid out as if the question sat at
//! offset 12, so per query only a 12-byte header is written, the body is
//! copied and a few fields are patched — no record clones, no compression
//! map. Mirrors the cache's `encode_cached_wire` / `build_cached_response_fast`.

use crate::protocol::edns::EdnsOpt;
use crate::protocol::header::{HEADER_SIZE, Header};
use crate::protocol::message::Message;
use crate::protocol::name::{DnsName, MAX_COMPRESSION_OFFSET};
use crate::protocol::opcode::Opcode;
use crate::protocol::rcode::Rcode;
use crate::protocol::record::{RecordClass, RecordType};

/// Wire length of the server's fixed EDNS OPT record (owner "." + fixed
/// fields); used only to size response buffers.
const OPT_RR_LEN: usize = 11;

fn auth_header(id: u16, rd: bool, rcode: Rcode, an: u16, ns: u16, ar: u16) -> Header {
    Header {
        id,
        qr: true,
        opcode: Opcode::Query,
        aa: true,
        tc: false,
        rd,
        ra: false,
        ad: false,
        cd: false,
        rcode,
        qd_count: 1,
        an_count: an,
        ns_count: ns,
        ar_count: ar,
    }
}

fn opt_len(opt: Option<&EdnsOpt>) -> usize {
    opt.map_or(0, |o| {
        OPT_RR_LEN + o.options.iter().map(|x| 4 + x.data.len()).sum::<usize>()
    })
}

/// The response body (question + answer + authority sections, compression
/// resolved for a question at offset 12) of an answer whose question name is
/// the RRset owner.
#[derive(Debug, Clone)]
pub struct AnswerWire {
    body: Box<[u8]>,
    /// Offset of QTYPE within `body` (QCLASS follows it).
    qtype_off: usize,
    rcode: Rcode,
    an: u16,
    ns: u16,
    ar: u16,
}

impl AnswerWire {
    /// Capture `msg` (whose single question name is `qname`) as a body.
    /// `qname` is the first name in the message, so it is never compressed
    /// and QTYPE sits right after its uncompressed form.
    pub fn from_message(msg: &Message, qname: &DnsName) -> Self {
        let full = msg.encode();
        Self {
            body: full[HEADER_SIZE..].into(),
            qtype_off: qname.wire_len(),
            rcode: msg.header.rcode,
            an: msg.answers.len() as u16,
            ns: msg.authority.len() as u16,
            ar: msg.additional.len() as u16,
        }
    }

    /// The full response for one query: header, body with the query's
    /// QTYPE / QCLASS, and the server OPT when the client sent EDNS.
    pub fn render(
        &self,
        id: u16,
        rd: bool,
        qtype: RecordType,
        qclass: RecordClass,
        opt: Option<&EdnsOpt>,
    ) -> Vec<u8> {
        let ar = self.ar + opt.is_some() as u16;
        let mut buf = Vec::with_capacity(HEADER_SIZE + self.body.len() + opt_len(opt));
        auth_header(id, rd, self.rcode, self.an, self.ns, ar).encode(&mut buf);
        buf.extend_from_slice(&self.body);
        let q = HEADER_SIZE + self.qtype_off;
        buf[q..q + 2].copy_from_slice(&u16::from(qtype).to_be_bytes());
        buf[q + 2..q + 4].copy_from_slice(&u16::from(qclass).to_be_bytes());
        if let Some(opt) = opt {
            opt.encode_rr(&mut buf);
        }
        buf
    }
}

/// The SOA authority section of the zone's negative answers, encoded for a
/// question name equal to the zone origin. For a longer query name the
/// origin sits `P` bytes later in the question (P = the query name's extra
/// leading labels), and so does everything after it, so every compression
/// pointer in the section is shifted by `P`.
#[derive(Debug, Clone)]
pub struct NegativeWire {
    /// Uncompressed wire length of the zone origin.
    origin_len: usize,
    /// The SOA RR, with pointers valid for the canonical layout.
    authority: Box<[u8]>,
    /// Offsets within `authority` of every 2-byte compression pointer.
    pointers: Box<[usize]>,
}

impl NegativeWire {
    /// Capture `msg`, a negative answer whose question name is `origin` and
    /// whose only record is the SOA in authority.
    pub fn from_message(msg: &Message, origin: &DnsName) -> Option<Self> {
        if !msg.answers.is_empty() || msg.authority.len() != 1 || !msg.additional.is_empty() {
            return None;
        }
        let full = msg.encode();
        let origin_len = origin.wire_len();
        let start = HEADER_SIZE + origin_len + 4;
        let authority: Box<[u8]> = full.get(start..)?.into();

        // SOA RR: owner, TYPE/CLASS/TTL/RDLENGTH, then MNAME and RNAME.
        let mut pointers = Vec::new();
        let pos = scan_name(&authority, 0, &mut pointers)?;
        let pos = scan_name(&authority, pos.checked_add(10)?, &mut pointers)?;
        let pos = scan_name(&authority, pos, &mut pointers)?;
        // The fixed SOA fields must end the record exactly.
        if pos + 20 != authority.len() {
            return None;
        }
        Some(Self {
            origin_len,
            authority,
            pointers: pointers.into(),
        })
    }

    /// The full negative response for `qname`, which must be at or below the
    /// zone origin. `None` if a shifted pointer would not fit in 14 bits
    /// (never for real names; the caller then uses the message path).
    #[allow(clippy::too_many_arguments)]
    pub fn render(
        &self,
        qname: &DnsName,
        id: u16,
        rd: bool,
        rcode: Rcode,
        qtype: RecordType,
        qclass: RecordClass,
        opt: Option<&EdnsOpt>,
    ) -> Option<Vec<u8>> {
        let qname_len = qname.wire_len();
        let shift = qname_len.checked_sub(self.origin_len)?;
        let ar = opt.is_some() as u16;
        let mut buf =
            Vec::with_capacity(HEADER_SIZE + qname_len + 4 + self.authority.len() + opt_len(opt));
        auth_header(id, rd, rcode, 0, 1, ar).encode(&mut buf);
        qname.encode(&mut buf);
        buf.extend_from_slice(&u16::from(qtype).to_be_bytes());
        buf.extend_from_slice(&u16::from(qclass).to_be_bytes());
        let base = buf.len();
        buf.extend_from_slice(&self.authority);
        for &p in self.pointers.iter() {
            let at = base + p;
            let target = (u16::from_be_bytes([buf[at], buf[at + 1]]) & 0x3FFF) as usize + shift;
            if target > MAX_COMPRESSION_OFFSET as usize {
                return None;
            }
            buf[at..at + 2].copy_from_slice(&(0xC000 | target as u16).to_be_bytes());
        }
        if let Some(opt) = opt {
            opt.encode_rr(&mut buf);
        }
        Some(buf)
    }
}

/// Walk one wire name starting at `pos`, recording the offset of its
/// terminating compression pointer (if any). Returns the offset just past it.
fn scan_name(buf: &[u8], mut pos: usize, pointers: &mut Vec<usize>) -> Option<usize> {
    loop {
        let len = *buf.get(pos)?;
        if len == 0 {
            return Some(pos + 1);
        }
        if len & 0xC0 == 0xC0 {
            buf.get(pos + 1)?;
            pointers.push(pos);
            return Some(pos + 2);
        }
        if len & 0xC0 != 0 {
            return None;
        }
        pos += 1 + len as usize;
    }
}
