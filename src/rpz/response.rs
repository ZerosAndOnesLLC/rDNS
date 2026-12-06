//! Wire-format builder for RPZ policy responses.
//!
//! An RPZ hit used to decode the whole query into a `Message`, build a
//! response `Message`, and run the compressing encoder. The response shape is
//! fixed (header, the one question, at most one answer, optional OPT), so it
//! is written straight to bytes here. The output is byte-identical to the old
//! `Message` path: the question name is the decoded (lowercased) name, the
//! answer owner is a pointer to the question (`0xC00C`), and a CNAME target
//! is compressed against the question name exactly as the generic encoder's
//! compression map would.

use super::policy::PolicyAction;
use crate::protocol::Opcode;
use crate::protocol::edns::EdnsOpt;
use crate::protocol::header::{HEADER_SIZE, Header};
use crate::protocol::name::DnsName;
use crate::protocol::rcode::Rcode;
use crate::protocol::record::{RecordClass, RecordType};

/// TTL of a synthesized redirect answer.
const REDIRECT_TTL: u32 = 60;

/// Pointer to the question name, which always starts right after the header.
const QNAME_POINTER: [u8; 2] = [0xC0, HEADER_SIZE as u8];

/// Build the wire response for an RPZ `action` on a one-question query.
///
/// Returns `None` for actions that produce no response: `Passthru` (resolve
/// normally) and `Drop` (the caller sends nothing). `server_opt` is the OPT
/// record to append — pass it only when the client sent OPT (RFC 6891
/// §6.1.1). The CD bit is left clear; listeners echo it centrally.
///
/// Flags match the previous `Message`-based responses: QR, RA, RD echoed,
/// AA/AD/TC clear, opcode QUERY; NXDOMAIN or NOERROR rcode.
pub fn build_response_wire(
    action: &PolicyAction,
    id: u16,
    rd: bool,
    qname: &DnsName,
    qtype: RecordType,
    qclass: RecordClass,
    server_opt: Option<&EdnsOpt>,
) -> Option<Vec<u8>> {
    let (rcode, has_answer) = match action {
        PolicyAction::Passthru | PolicyAction::Drop => return None,
        PolicyAction::NxDomain => (Rcode::NxDomain, false),
        PolicyAction::NoData => (Rcode::NoError, false),
        PolicyAction::RedirectA(_)
        | PolicyAction::RedirectAAAA(_)
        | PolicyAction::RedirectCname(_) => (Rcode::NoError, true),
    };

    let header = Header {
        id,
        qr: true,
        opcode: Opcode::Query,
        aa: false,
        tc: false,
        rd,
        ra: true,
        ad: false,
        cd: false,
        rcode,
        qd_count: 1,
        an_count: u16::from(has_answer),
        ns_count: 0,
        ar_count: u16::from(server_opt.is_some()),
    };

    // header + question + answer (owner ptr, fixed fields, rdata ≤ 255) + OPT
    let mut buf = Vec::with_capacity(HEADER_SIZE + qname.wire_len() + 4 + 12 + 255 + 11);
    header.encode(&mut buf);
    qname.encode(&mut buf);
    buf.extend_from_slice(&u16::from(qtype).to_be_bytes());
    buf.extend_from_slice(&u16::from(qclass).to_be_bytes());

    let answer_type = match action {
        PolicyAction::RedirectA(_) => Some(RecordType::A),
        PolicyAction::RedirectAAAA(_) => Some(RecordType::AAAA),
        PolicyAction::RedirectCname(_) => Some(RecordType::CNAME),
        _ => None,
    };
    if let Some(rtype) = answer_type {
        // The root name is always a single zero byte, never a pointer.
        if qname.is_root() {
            buf.push(0);
        } else {
            buf.extend_from_slice(&QNAME_POINTER);
        }
        buf.extend_from_slice(&u16::from(rtype).to_be_bytes());
        buf.extend_from_slice(&u16::from(RecordClass::IN).to_be_bytes());
        buf.extend_from_slice(&REDIRECT_TTL.to_be_bytes());
        let len_pos = buf.len();
        buf.extend_from_slice(&[0, 0]);
        let rdata_start = buf.len();
        match action {
            PolicyAction::RedirectA(ip) => buf.extend_from_slice(&ip.octets()),
            PolicyAction::RedirectAAAA(ip) => buf.extend_from_slice(&ip.octets()),
            PolicyAction::RedirectCname(target) => encode_target(target, qname, &mut buf),
            _ => {}
        }
        let rdlen = (buf.len() - rdata_start) as u16;
        buf[len_pos..len_pos + 2].copy_from_slice(&rdlen.to_be_bytes());
    }

    if let Some(opt) = server_opt {
        opt.encode_rr(&mut buf);
    }
    Some(buf)
}

/// Encode a CNAME target, compressing its longest suffix that equals a
/// suffix of the question name into a pointer at that suffix's offset. This
/// is what `DnsName::encode_compressed` produces when only the question name
/// has been recorded in the compression map (exact label bytes).
fn encode_target(target: &DnsName, qname: &DnsName, buf: &mut Vec<u8>) {
    let t = target.labels();
    let q = qname.labels();
    for i in 0..t.len() {
        let suffix = t.suffix(i);
        if suffix.len() > q.len() {
            continue;
        }
        let j = q.len() - suffix.len();
        let q_suffix = q.suffix(j).wire();
        if q_suffix != suffix.wire() {
            continue;
        }
        for label in t.iter().take(i) {
            buf.push(label.len() as u8);
            buf.extend_from_slice(label);
        }
        let off = HEADER_SIZE + (qname.wire_labels().len() - q_suffix.len());
        let ptr = 0xC000u16 | off as u16;
        buf.extend_from_slice(&ptr.to_be_bytes());
        return;
    }
    target.encode(buf);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol::message::Message;
    use crate::protocol::rdata::RData;
    use crate::protocol::record::{Question, ResourceRecord};
    use std::net::{Ipv4Addr, Ipv6Addr};

    /// The pre-fast-path response construction, kept as the test oracle.
    fn message_path(
        action: &PolicyAction,
        query: &Message,
        server_opt: Option<&EdnsOpt>,
    ) -> Option<Vec<u8>> {
        let q = query.questions.first()?;
        let answer = |rtype, rdata| ResourceRecord {
            name: q.name.clone(),
            rtype,
            rclass: RecordClass::IN,
            ttl: 60,
            rdata,
        };
        let (rcode, answers) = match action {
            PolicyAction::NxDomain => (Rcode::NxDomain, vec![]),
            PolicyAction::NoData => (Rcode::NoError, vec![]),
            PolicyAction::Passthru | PolicyAction::Drop => return None,
            PolicyAction::RedirectA(ip) => {
                (Rcode::NoError, vec![answer(RecordType::A, RData::A(*ip))])
            }
            PolicyAction::RedirectAAAA(ip) => (
                Rcode::NoError,
                vec![answer(RecordType::AAAA, RData::AAAA(*ip))],
            ),
            PolicyAction::RedirectCname(t) => (
                Rcode::NoError,
                vec![answer(RecordType::CNAME, RData::CNAME(t.clone()))],
            ),
        };
        let msg = Message {
            header: Header {
                id: query.header.id,
                qr: true,
                opcode: Opcode::Query,
                aa: false,
                tc: false,
                rd: query.header.rd,
                ra: true,
                ad: false,
                cd: false,
                rcode,
                qd_count: 1,
                an_count: answers.len() as u16,
                ns_count: 0,
                ar_count: 0,
            },
            questions: query.questions.clone(),
            answers,
            authority: vec![],
            additional: vec![],
            edns: server_opt.cloned(),
        };
        Some(msg.encode())
    }

    fn query(name: &str, qtype: RecordType, rd: bool) -> Message {
        Message {
            header: Header {
                id: 0xBEEF,
                qr: false,
                opcode: Opcode::Query,
                aa: false,
                tc: false,
                rd,
                ra: false,
                ad: false,
                cd: false,
                rcode: Rcode::NoError,
                qd_count: 1,
                an_count: 0,
                ns_count: 0,
                ar_count: 0,
            },
            questions: vec![Question {
                name: DnsName::from_str(name).unwrap(),
                qtype,
                qclass: RecordClass::IN,
            }],
            answers: vec![],
            authority: vec![],
            additional: vec![],
            edns: None,
        }
    }

    fn opt(dnssec_ok: bool) -> EdnsOpt {
        EdnsOpt {
            udp_payload_size: 1232,
            extended_rcode: 0,
            version: 0,
            dnssec_ok,
            z: 0,
            options: Vec::new(),
        }
    }

    fn actions() -> Vec<PolicyAction> {
        let n = |s: &str| DnsName::from_str(s).unwrap();
        vec![
            PolicyAction::NxDomain,
            PolicyAction::NoData,
            PolicyAction::Passthru,
            PolicyAction::Drop,
            PolicyAction::RedirectA(Ipv4Addr::new(10, 0, 0, 1)),
            PolicyAction::RedirectAAAA(Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 1)),
            PolicyAction::RedirectCname(n("walled.garden.net")),
            // Shares a suffix with the qname → compressed.
            PolicyAction::RedirectCname(n("block.example.com")),
            // Equal to the qname → a bare pointer.
            PolicyAction::RedirectCname(n("ads.example.com")),
            // Extends the qname → label + pointer.
            PolicyAction::RedirectCname(n("x.ads.example.com")),
            // Shares only the TLD.
            PolicyAction::RedirectCname(n("other.com")),
        ]
    }

    #[test]
    fn fast_wire_matches_message_path_for_every_action() {
        let names = ["ads.example.com", "a.b.c.d.example.com", "com", "."];
        for name in names {
            for qtype in [RecordType::A, RecordType::AAAA, RecordType::MX] {
                for rd in [true, false] {
                    let q = query(name, qtype, rd);
                    // Round-trip through the wire to get the listener's view.
                    let wire = q.encode();
                    let decoded = Message::decode(&wire).unwrap();
                    let qn = &decoded.questions[0];
                    for server_opt in [None, Some(opt(false)), Some(opt(true))] {
                        for action in actions() {
                            let old = message_path(&action, &decoded, server_opt.as_ref());
                            let new = build_response_wire(
                                &action,
                                decoded.header.id,
                                decoded.header.rd,
                                &qn.name,
                                qn.qtype,
                                qn.qclass,
                                server_opt.as_ref(),
                            );
                            assert_eq!(
                                new, old,
                                "bytes differ: name={name} qtype={qtype:?} rd={rd} \
                                 opt={server_opt:?} action={action:?}"
                            );
                            if let Some(bytes) = new {
                                // And the result decodes to the same message.
                                let a = Message::decode(&bytes).unwrap();
                                let b = Message::decode(&old.unwrap()).unwrap();
                                assert_eq!(format!("{a:?}"), format!("{b:?}"));
                            }
                        }
                    }
                }
            }
        }
    }

    #[test]
    fn passthru_and_drop_build_nothing() {
        let n = DnsName::from_str("x.test").unwrap();
        for action in [PolicyAction::Passthru, PolicyAction::Drop] {
            assert!(
                build_response_wire(&action, 1, true, &n, RecordType::A, RecordClass::IN, None)
                    .is_none()
            );
        }
    }

    #[test]
    fn nxdomain_header_and_redirect_answer() {
        let n = DnsName::from_str("blocked.com").unwrap();
        let wire = build_response_wire(
            &PolicyAction::NxDomain,
            0x1234,
            true,
            &n,
            RecordType::A,
            RecordClass::IN,
            None,
        )
        .unwrap();
        let m = Message::decode(&wire).unwrap();
        assert_eq!(m.header.id, 0x1234);
        assert_eq!(m.header.rcode, Rcode::NxDomain);
        assert!(m.header.qr && m.header.rd && m.header.ra);
        assert!(!m.header.aa && !m.header.ad && !m.header.cd);
        assert!(m.answers.is_empty());
        assert!(m.edns.is_none());

        let ip = Ipv4Addr::new(127, 0, 0, 1);
        let wire = build_response_wire(
            &PolicyAction::RedirectA(ip),
            7,
            false,
            &n,
            RecordType::A,
            RecordClass::IN,
            Some(&opt(true)),
        )
        .unwrap();
        let m = Message::decode(&wire).unwrap();
        assert_eq!(m.header.rcode, Rcode::NoError);
        assert!(!m.header.rd);
        assert_eq!(m.answers.len(), 1);
        assert_eq!(m.answers[0].name, n);
        assert_eq!(m.answers[0].ttl, 60);
        assert_eq!(m.answers[0].rdata, RData::A(ip));
        assert!(m.edns.as_ref().is_some_and(|o| o.dnssec_ok));
        // Owner is the 0xC00C pointer to the question.
        let owner = HEADER_SIZE + n.wire_len() + 4;
        assert_eq!(&wire[owner..owner + 2], &QNAME_POINTER);
    }
}
