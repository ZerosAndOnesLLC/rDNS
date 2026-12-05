//! How DNSSEC shapes a response to a client (plan Phase 5): which
//! records a client sees and when AD is set. Shared by the resolver path
//! and the cached-wire fast path, so both answer the same way.

use super::ValidationStatus;
use super::records::Rrsig;
use crate::protocol::message::Message;
use crate::protocol::rdata::RData;
use crate::protocol::record::{RecordType, ResourceRecord};

/// What the client's query asked for, DNSSEC-wise.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ClientDnssec {
    /// DNSSEC OK (RFC 3225): the client wants RRSIG / NSEC / NSEC3.
    pub dnssec_ok: bool,
    /// AD set in the query (RFC 6840 §5.7): the client understands AD
    /// without asking for DNSSEC records.
    pub ad: bool,
}

impl ClientDnssec {
    /// Whether AD may be set for this client (RFC 6840 §5.8).
    pub fn wants_ad(self) -> bool {
        self.dnssec_ok || self.ad
    }
}

/// The AD bit for data of `status` sent to `client`: only Secure data, and
/// only to clients that sent DO or AD (RFC 4035 §3.2.3, RFC 6840 §5.8).
pub fn ad_bit(status: ValidationStatus, client: ClientDnssec) -> bool {
    status == ValidationStatus::Secure && client.wants_ad()
}

/// Whether `rtype` is a DNSSEC record a non-DO client must not get
/// unless it asked for that type (RFC 4035 §3.2.1, RFC 3225 §3).
pub fn is_dnssec_only(rtype: RecordType, qtype: RecordType) -> bool {
    matches!(
        rtype,
        RecordType::RRSIG | RecordType::NSEC | RecordType::NSEC3
    ) && rtype != qtype
}

/// Remove the DNSSEC records a non-DO client must not see from every
/// section.
pub fn strip_for_non_do(message: &mut Message, qtype: RecordType) {
    for section in [
        &mut message.answers,
        &mut message.authority,
        &mut message.additional,
    ] {
        section.retain(|rr| !is_dnssec_only(rr.rtype, qtype));
    }
    message.header.an_count = message.answers.len() as u16;
    message.header.ns_count = message.authority.len() as u16;
    message.header.ar_count = message.additional.len() as u16;
}

/// NSEC / NSEC3 records and the RRSIGs over them: the denial records a DO
/// client needs alongside a negative answer or a wildcard expansion.
pub fn is_denial_record(rr: &ResourceRecord) -> bool {
    match rr.rtype {
        RecordType::NSEC | RecordType::NSEC3 => true,
        RecordType::RRSIG => matches!(&rr.rdata, RData::Raw { data, .. }
            if Rrsig::parse(data).is_ok_and(|s| matches!(s.type_covered, RecordType::NSEC | RecordType::NSEC3))),
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ad_needs_secure_and_do_or_ad() {
        use ValidationStatus::*;
        let none = ClientDnssec::default();
        let do_ = ClientDnssec {
            dnssec_ok: true,
            ad: false,
        };
        let ad = ClientDnssec {
            dnssec_ok: false,
            ad: true,
        };
        assert!(!ad_bit(Secure, none));
        assert!(ad_bit(Secure, do_));
        assert!(ad_bit(Secure, ad));
        for s in [Insecure, Bogus, Indeterminate] {
            assert!(!ad_bit(s, do_) && !ad_bit(s, ad));
        }
    }

    #[test]
    fn dnssec_types_are_kept_when_asked_for() {
        assert!(is_dnssec_only(RecordType::RRSIG, RecordType::A));
        assert!(is_dnssec_only(RecordType::NSEC3, RecordType::AAAA));
        assert!(!is_dnssec_only(RecordType::RRSIG, RecordType::RRSIG));
        assert!(!is_dnssec_only(RecordType::NSEC, RecordType::NSEC));
        // DS / DNSKEY are only in an answer when asked for.
        assert!(!is_dnssec_only(RecordType::DNSKEY, RecordType::DNSKEY));
        assert!(!is_dnssec_only(RecordType::A, RecordType::A));
    }
}
