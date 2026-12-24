use super::catalog::ZoneCatalog;
use super::wire::{AnswerWire, NegativeWire};
use super::zone::{RRSet, Zone};
use crate::protocol::edns::EdnsOpt;
use crate::protocol::header::Header;
use crate::protocol::message::Message;
use crate::protocol::name::DnsName;
use crate::protocol::opcode::Opcode;
use crate::protocol::rcode::Rcode;
use crate::protocol::rdata::RData;
use crate::protocol::record::{Question, RecordClass, RecordType, ResourceRecord};

/// The authoritative DNS engine. Answers queries from loaded zones.
#[derive(Clone)]
pub struct AuthEngine {
    catalog: ZoneCatalog,
}

/// Result of an authoritative query (the `Message` form of an answer; the
/// listeners use [`AuthEngine::respond`], which yields wire bytes).
#[cfg(test)]
pub enum AuthResult {
    /// Authoritative answer found
    Answer(Message),
    /// Name is not in any of our zones — not authoritative
    NotAuthoritative,
}

/// What a query resolves to within its zone. Borrowed from the zone, so
/// deciding costs no record copies.
enum Outcome<'z> {
    /// Below a delegation point: referral with these NS records.
    Referral(&'z RRSet),
    /// RFC 8482 minimal answer to an ANY query.
    Any,
    /// Answer with this RRset at the query name (exact match, or a CNAME
    /// owned by the query name).
    Answer(&'z RRSet),
    /// Wildcard expansion of this RRset to the query name.
    Wildcard(&'z RRSet),
    /// SOA-only negative answer: NXDOMAIN, or NODATA (NoError).
    Negative(Rcode),
}

impl AuthEngine {
    pub fn new(catalog: ZoneCatalog) -> Self {
        Self { catalog }
    }

    /// Process an authoritative query into a `Message` (the reference path
    /// that [`AuthEngine::respond`]'s precomputed wire must match).
    #[cfg(test)]
    pub fn query(&self, name: &DnsName, rtype: RecordType, rclass: RecordClass) -> AuthResult {
        // Find the authoritative zone for this name; answer while borrowing
        // it from the published snapshot (no copy of the zone).
        self.catalog
            .with_zone_for(name, rtype, |zone| {
                Self::resolve(zone, name, rtype)
                    .map(|outcome| self.message(zone, name, rtype, rclass, outcome))
            })
            .flatten()
            .map_or(AuthResult::NotAuthoritative, AuthResult::Answer)
    }

    /// Answer a query authoritatively, as complete response wire bytes, or
    /// `None` when the name is in none of our zones.
    ///
    /// `id` and `rd` are copied from the query into the header; `opt` is
    /// the server OPT to append (only when the client sent EDNS — RFC 6891
    /// §6.1.1). Exact-match, CNAME-at-name, NODATA and NXDOMAIN answers come
    /// from memoized wire; referrals, wildcard expansions and ANY go through
    /// the `Message` encoder.
    pub fn respond(
        &self,
        name: &DnsName,
        qtype: RecordType,
        qclass: RecordClass,
        id: u16,
        rd: bool,
        opt: Option<&EdnsOpt>,
    ) -> Option<Vec<u8>> {
        self.catalog
            .with_zone_for(name, qtype, |zone| {
                let outcome = Self::resolve(zone, name, qtype)?;
                match outcome {
                    Outcome::Answer(rrset) => {
                        let wire = zone.answer_wire(rrset, || {
                            let msg = self.build_answer(
                                &rrset.name,
                                rrset.rtype,
                                RecordClass::IN,
                                rrset.records.clone(),
                                zone,
                            );
                            AnswerWire::from_message(&msg, &rrset.name)
                        });
                        return Some(wire.render(id, rd, qtype, qclass, opt));
                    }
                    Outcome::Negative(rcode) => {
                        let wire = zone.negative_wire(|| {
                            let msg = self.build_nxdomain(
                                &zone.origin,
                                RecordType::A,
                                RecordClass::IN,
                                zone,
                            );
                            NegativeWire::from_message(&msg, &zone.origin)
                        });
                        if let Some(resp) =
                            wire.and_then(|w| w.render(name, id, rd, rcode, qtype, qclass, opt))
                        {
                            return Some(resp);
                        }
                    }
                    Outcome::Referral(_) | Outcome::Any | Outcome::Wildcard(_) => {}
                }
                let mut msg = self.message(zone, name, qtype, qclass, outcome);
                msg.header.id = id;
                msg.header.rd = rd;
                msg.edns = opt.cloned();
                Some(msg.encode())
            })
            .flatten()
    }

    /// Decide how `name`/`rtype` is answered from `zone`; `None` if the
    /// name is outside the zone.
    fn resolve<'z>(zone: &'z Zone, name: &DnsName, rtype: RecordType) -> Option<Outcome<'z>> {
        // Verify the name is within the zone
        if !zone.contains_name(name) {
            return None;
        }

        // Check for delegation (NS records at a point between zone apex and query name)
        // — except DS at the delegation point itself, which is the parent's
        // data (RFC 4035 §3.1.4.1).
        if let Some(ns_rrset) = zone.find_delegation(name)
            && !(rtype == RecordType::DS && ns_rrset.name == *name)
        {
            return Some(Outcome::Referral(ns_rrset));
        }

        // RFC 8482: respond to ANY queries with a minimal synthesized HINFO
        // ("RFC8482"/""). Avoids amplification and resists DNS-walk reconnaissance.
        if rtype == RecordType::ANY {
            return Some(Outcome::Any);
        }

        // Look up exact match
        if let Some(rrset) = zone.lookup(name, rtype) {
            return Some(Outcome::Answer(rrset));
        }

        // Check for CNAME at this name
        if rtype != RecordType::CNAME
            && let Some(cname_rrset) = zone.lookup(name, RecordType::CNAME)
        {
            return Some(Outcome::Answer(cname_rrset));
        }

        // Check if name exists but no records of the requested type (NODATA)
        if zone.name_exists(name) {
            return Some(Outcome::Negative(Rcode::NoError));
        }

        // Wildcard: answers as an existing name with its records would.
        if let Some(rrsets) = zone.find_wildcard(name) {
            let of_type = |t| rrsets.iter().find(|rs| rs.rtype == t);
            return Some(
                match of_type(rtype).or_else(|| of_type(RecordType::CNAME)) {
                    Some(rrset) => Outcome::Wildcard(rrset),
                    None => Outcome::Negative(Rcode::NoError),
                },
            );
        }

        // NXDOMAIN — name does not exist
        Some(Outcome::Negative(Rcode::NxDomain))
    }

    /// Build the `Message` for a resolved query.
    fn message(
        &self,
        zone: &Zone,
        name: &DnsName,
        rtype: RecordType,
        rclass: RecordClass,
        outcome: Outcome<'_>,
    ) -> Message {
        match outcome {
            Outcome::Referral(ns_rrset) => self.build_referral(name, rtype, rclass, ns_rrset, zone),
            Outcome::Any => self.build_rfc8482(name, rclass, zone),
            Outcome::Answer(rrset) => {
                self.build_answer(name, rtype, rclass, rrset.records.clone(), zone)
            }
            Outcome::Wildcard(wildcard_rrset) => {
                // Synthesize records with the queried name
                let synthesized: Vec<ResourceRecord> = wildcard_rrset
                    .records
                    .iter()
                    .map(|rr| ResourceRecord {
                        name: name.clone(),
                        rtype: rr.rtype,
                        rclass: rr.rclass,
                        ttl: rr.ttl,
                        rdata: rr.rdata.clone(),
                    })
                    .collect();
                self.build_answer(name, rtype, rclass, synthesized, zone)
            }
            Outcome::Negative(Rcode::NxDomain) => self.build_nxdomain(name, rtype, rclass, zone),
            Outcome::Negative(_) => self.build_nodata(name, rtype, rclass, zone),
        }
    }

    fn build_answer(
        &self,
        name: &DnsName,
        rtype: RecordType,
        rclass: RecordClass,
        answers: Vec<ResourceRecord>,
        zone: &Zone,
    ) -> Message {
        let mut authority = Vec::new();
        // Include NS records in authority section
        if let Some(ns) = zone.apex_ns() {
            authority.extend(ns.records.clone());
        }

        Message {
            header: Header {
                id: 0,
                qr: true,
                opcode: Opcode::Query,
                aa: true, // Authoritative
                tc: false,
                rd: false,
                ra: false,
                ad: false,
                cd: false,
                rcode: Rcode::NoError,
                qd_count: 1,
                an_count: answers.len() as u16,
                ns_count: authority.len() as u16,
                ar_count: 0,
            },
            questions: vec![Question {
                name: name.clone(),
                qtype: rtype,
                qclass: rclass,
            }],
            answers,
            authority,
            additional: vec![],
            edns: None,
        }
    }

    fn build_nxdomain(
        &self,
        name: &DnsName,
        rtype: RecordType,
        rclass: RecordClass,
        zone: &Zone,
    ) -> Message {
        Message {
            header: Header {
                id: 0,
                qr: true,
                opcode: Opcode::Query,
                aa: true,
                tc: false,
                rd: false,
                ra: false,
                ad: false,
                cd: false,
                rcode: Rcode::NxDomain,
                qd_count: 1,
                an_count: 0,
                ns_count: 1,
                ar_count: 0,
            },
            questions: vec![Question {
                name: name.clone(),
                qtype: rtype,
                qclass: rclass,
            }],
            answers: vec![],
            authority: vec![zone.soa_record()],
            additional: vec![],
            edns: None,
        }
    }

    fn build_nodata(
        &self,
        name: &DnsName,
        rtype: RecordType,
        rclass: RecordClass,
        zone: &Zone,
    ) -> Message {
        Message {
            header: Header {
                id: 0,
                qr: true,
                opcode: Opcode::Query,
                aa: true,
                tc: false,
                rd: false,
                ra: false,
                ad: false,
                cd: false,
                rcode: Rcode::NoError,
                qd_count: 1,
                an_count: 0,
                ns_count: 1,
                ar_count: 0,
            },
            questions: vec![Question {
                name: name.clone(),
                qtype: rtype,
                qclass: rclass,
            }],
            answers: vec![],
            authority: vec![zone.soa_record()],
            additional: vec![],
            edns: None,
        }
    }

    fn build_rfc8482(&self, name: &DnsName, rclass: RecordClass, zone: &Zone) -> Message {
        let hinfo = ResourceRecord {
            name: name.clone(),
            rtype: RecordType::HINFO,
            rclass,
            ttl: 3789, // Matches the TTL Cloudflare returns for its RFC 8482 replies.
            rdata: RData::HINFO {
                cpu: b"RFC8482".to_vec(),
                os: Vec::new(),
            },
        };
        Message {
            header: Header {
                id: 0,
                qr: true,
                opcode: Opcode::Query,
                aa: true,
                tc: false,
                rd: false,
                ra: false,
                ad: false,
                cd: false,
                rcode: Rcode::NoError,
                qd_count: 1,
                an_count: 1,
                ns_count: 1,
                ar_count: 0,
            },
            questions: vec![Question {
                name: name.clone(),
                qtype: RecordType::ANY,
                qclass: rclass,
            }],
            answers: vec![hinfo],
            authority: vec![zone.soa_record()],
            additional: vec![],
            edns: None,
        }
    }

    fn build_referral(
        &self,
        name: &DnsName,
        rtype: RecordType,
        rclass: RecordClass,
        ns_rrset: &RRSet,
        zone: &Zone,
    ) -> Message {
        let mut additional = Vec::new();

        // Add glue records for NS targets that are within this zone
        for rr in &ns_rrset.records {
            if let RData::NS(ref ns_name) = rr.rdata
                && zone.contains_name(ns_name)
            {
                // Add A records for this NS
                if let Some(a_rrset) = zone.lookup(ns_name, RecordType::A) {
                    additional.extend(a_rrset.records.clone());
                }
                if let Some(aaaa_rrset) = zone.lookup(ns_name, RecordType::AAAA) {
                    additional.extend(aaaa_rrset.records.clone());
                }
            }
        }

        Message {
            header: Header {
                id: 0,
                qr: true,
                opcode: Opcode::Query,
                aa: false, // Not authoritative — this is a referral
                tc: false,
                rd: false,
                ra: false,
                ad: false,
                cd: false,
                rcode: Rcode::NoError,
                qd_count: 1,
                an_count: 0,
                ns_count: ns_rrset.records.len() as u16,
                ar_count: additional.len() as u16,
            },
            questions: vec![Question {
                name: name.clone(),
                qtype: rtype,
                qclass: rclass,
            }],
            answers: vec![],
            authority: ns_rrset.records.clone(),
            additional,
            edns: None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth::zone_parser::parse_zone_str;

    fn test_engine() -> AuthEngine {
        let zone_content = r#"
$TTL 3600
@   IN  SOA ns1.example.com. admin.example.com. 2024010101 3600 900 604800 300
@   IN  NS  ns1.example.com.
@   IN  NS  ns2.example.com.
@   IN  A   93.184.216.34
www IN  A   93.184.216.34
www IN  A   93.184.216.35
mail IN A   93.184.216.36
@   IN  MX  10 mail.example.com.
alias IN CNAME www.example.com.
*.wild IN A 1.2.3.4
ns1 IN  A   192.0.2.1
ns2 IN  A   192.0.2.2
"#;
        let origin = DnsName::from_str("example.com").unwrap();
        let zone = parse_zone_str(zone_content, &origin).unwrap();

        let catalog = ZoneCatalog::new();
        catalog.insert(zone);

        AuthEngine::new(catalog)
    }

    #[test]
    fn test_exact_match() {
        let engine = test_engine();
        let result = engine.query(
            &DnsName::from_str("www.example.com").unwrap(),
            RecordType::A,
            RecordClass::IN,
        );

        match result {
            AuthResult::Answer(msg) => {
                assert_eq!(msg.header.rcode, Rcode::NoError);
                assert!(msg.header.aa);
                assert_eq!(msg.answers.len(), 2);
            }
            AuthResult::NotAuthoritative => panic!("Expected authoritative answer"),
        }
    }

    #[test]
    fn test_nxdomain() {
        let engine = test_engine();
        let result = engine.query(
            &DnsName::from_str("nonexistent.example.com").unwrap(),
            RecordType::A,
            RecordClass::IN,
        );

        match result {
            AuthResult::Answer(msg) => {
                assert_eq!(msg.header.rcode, Rcode::NxDomain);
                assert!(msg.header.aa);
                // Should have SOA in authority
                assert_eq!(msg.authority.len(), 1);
                assert_eq!(msg.authority[0].rtype, RecordType::SOA);
            }
            AuthResult::NotAuthoritative => panic!("Expected NXDOMAIN"),
        }
    }

    #[test]
    fn test_nodata() {
        let engine = test_engine();
        let result = engine.query(
            &DnsName::from_str("www.example.com").unwrap(),
            RecordType::MX, // No MX for www
            RecordClass::IN,
        );

        match result {
            AuthResult::Answer(msg) => {
                assert_eq!(msg.header.rcode, Rcode::NoError);
                assert!(msg.header.aa);
                assert_eq!(msg.answers.len(), 0);
                assert_eq!(msg.authority.len(), 1); // SOA
            }
            AuthResult::NotAuthoritative => panic!("Expected NODATA"),
        }
    }

    #[test]
    fn test_cname() {
        let engine = test_engine();
        let result = engine.query(
            &DnsName::from_str("alias.example.com").unwrap(),
            RecordType::A,
            RecordClass::IN,
        );

        match result {
            AuthResult::Answer(msg) => {
                assert_eq!(msg.header.rcode, Rcode::NoError);
                assert_eq!(msg.answers.len(), 1);
                assert_eq!(msg.answers[0].rtype, RecordType::CNAME);
            }
            AuthResult::NotAuthoritative => panic!("Expected CNAME answer"),
        }
    }

    #[test]
    fn test_wildcard() {
        let engine = test_engine();
        let result = engine.query(
            &DnsName::from_str("anything.wild.example.com").unwrap(),
            RecordType::A,
            RecordClass::IN,
        );

        match result {
            AuthResult::Answer(msg) => {
                assert_eq!(msg.header.rcode, Rcode::NoError);
                assert_eq!(msg.answers.len(), 1);
                // Wildcard should synthesize with the queried name
                assert_eq!(
                    msg.answers[0].name,
                    DnsName::from_str("anything.wild.example.com").unwrap()
                );
            }
            AuthResult::NotAuthoritative => panic!("Expected wildcard answer"),
        }
    }

    #[test]
    fn test_any_query_rfc8482() {
        let engine = test_engine();
        let result = engine.query(
            &DnsName::from_str("example.com").unwrap(),
            RecordType::ANY,
            RecordClass::IN,
        );

        match result {
            AuthResult::Answer(msg) => {
                assert_eq!(msg.header.rcode, Rcode::NoError);
                assert!(msg.header.aa);
                assert_eq!(msg.answers.len(), 1);
                assert_eq!(msg.answers[0].rtype, RecordType::HINFO);
                match &msg.answers[0].rdata {
                    RData::HINFO { cpu, .. } => assert_eq!(cpu, b"RFC8482"),
                    other => panic!("expected HINFO, got {:?}", other),
                }
                assert_eq!(msg.authority.len(), 1);
                assert_eq!(msg.authority[0].rtype, RecordType::SOA);
            }
            AuthResult::NotAuthoritative => panic!("Expected RFC 8482 ANY answer"),
        }
    }

    // ---- Phase 4: per-record-type query path coverage ----

    fn full_test_engine() -> AuthEngine {
        use crate::protocol::rdata::{CaaData, SoaData, SrvData, SvcbData};
        use Zone;

        let origin = DnsName::from_str("example.com").unwrap();
        let soa = SoaData {
            mname: DnsName::from_str("ns1.example.com").unwrap(),
            rname: DnsName::from_str("admin.example.com").unwrap(),
            serial: 2024010101,
            refresh: 3600,
            retry: 900,
            expire: 604800,
            minimum: 300,
        };
        let mut zone = Zone::new(origin.clone(), soa, 300);
        // Also expose SOA via the rrset lookup path so `@ SOA` queries hit an answer.
        let soa_rr = zone.soa_record();
        zone.add_record(soa_rr);

        let push = |zone: &mut Zone, name: &str, rtype, rdata| {
            zone.add_record(ResourceRecord {
                name: DnsName::from_str(name).unwrap(),
                rtype,
                rclass: RecordClass::IN,
                ttl: 300,
                rdata,
            });
        };

        // Apex
        push(
            &mut zone,
            "example.com",
            RecordType::NS,
            RData::NS(DnsName::from_str("ns1.example.com").unwrap()),
        );
        push(
            &mut zone,
            "example.com",
            RecordType::A,
            RData::A("93.184.216.34".parse().unwrap()),
        );
        push(
            &mut zone,
            "example.com",
            RecordType::AAAA,
            RData::AAAA("2001:db8::34".parse().unwrap()),
        );
        push(
            &mut zone,
            "example.com",
            RecordType::MX,
            RData::MX {
                preference: 10,
                exchange: DnsName::from_str("mail.example.com").unwrap(),
            },
        );
        push(
            &mut zone,
            "example.com",
            RecordType::TXT,
            RData::TXT(vec![b"v=spf1 -all".to_vec()]),
        );
        push(
            &mut zone,
            "example.com",
            RecordType::CAA,
            RData::CAA(CaaData {
                flags: 0,
                tag: "issue".into(),
                value: b"letsencrypt.org".to_vec(),
            }),
        );

        // Labels
        push(
            &mut zone,
            "www.example.com",
            RecordType::A,
            RData::A("93.184.216.34".parse().unwrap()),
        );
        push(
            &mut zone,
            "www.example.com",
            RecordType::AAAA,
            RData::AAAA("2001:db8::1".parse().unwrap()),
        );
        push(
            &mut zone,
            "mail.example.com",
            RecordType::A,
            RData::A("93.184.216.35".parse().unwrap()),
        );
        push(
            &mut zone,
            "_sip._tcp.example.com",
            RecordType::SRV,
            RData::SRV(SrvData {
                priority: 10,
                weight: 60,
                port: 5060,
                target: DnsName::from_str("sipserver.example.com").unwrap(),
            }),
        );
        push(
            &mut zone,
            "alias.example.com",
            RecordType::CNAME,
            RData::CNAME(DnsName::from_str("www.example.com").unwrap()),
        );
        push(
            &mut zone,
            "svc.example.com",
            RecordType::HTTPS,
            RData::HTTPS(SvcbData {
                priority: 1,
                target: DnsName::from_str("www.example.com").unwrap(),
                params: vec![0x00, 0x01, 0x00, 0x03, 0x02, b'h', b'2'],
            }),
        );
        push(
            &mut zone,
            "svc.example.com",
            RecordType::SVCB,
            RData::SVCB(SvcbData {
                priority: 2,
                target: DnsName::from_str("www.example.com").unwrap(),
                params: Vec::new(),
            }),
        );

        let catalog = ZoneCatalog::new();
        catalog.insert(zone);
        AuthEngine::new(catalog)
    }

    fn assert_answered(engine: &AuthEngine, name: &str, rtype: RecordType) -> Message {
        let n = DnsName::from_str(name).unwrap();
        match engine.query(&n, rtype, RecordClass::IN) {
            AuthResult::Answer(m) => m,
            AuthResult::NotAuthoritative => panic!("not authoritative for {} {:?}", name, rtype),
        }
    }

    #[test]
    fn test_every_type_query() {
        let e = full_test_engine();

        let m = assert_answered(&e, "example.com", RecordType::NS);
        assert_eq!(m.header.rcode, Rcode::NoError);
        assert_eq!(m.answers[0].rtype, RecordType::NS);

        let m = assert_answered(&e, "example.com", RecordType::SOA);
        assert_eq!(m.answers[0].rtype, RecordType::SOA);

        let m = assert_answered(&e, "www.example.com", RecordType::A);
        assert_eq!(m.answers[0].rtype, RecordType::A);

        let m = assert_answered(&e, "www.example.com", RecordType::AAAA);
        assert_eq!(m.answers[0].rtype, RecordType::AAAA);

        let m = assert_answered(&e, "example.com", RecordType::MX);
        assert_eq!(m.answers[0].rtype, RecordType::MX);

        let m = assert_answered(&e, "example.com", RecordType::TXT);
        assert_eq!(m.answers[0].rtype, RecordType::TXT);

        let m = assert_answered(&e, "example.com", RecordType::CAA);
        assert_eq!(m.answers[0].rtype, RecordType::CAA);

        let m = assert_answered(&e, "_sip._tcp.example.com", RecordType::SRV);
        assert_eq!(m.answers[0].rtype, RecordType::SRV);

        let m = assert_answered(&e, "alias.example.com", RecordType::A);
        assert_eq!(m.answers[0].rtype, RecordType::CNAME);

        let m = assert_answered(&e, "svc.example.com", RecordType::HTTPS);
        assert_eq!(m.answers[0].rtype, RecordType::HTTPS);

        let m = assert_answered(&e, "svc.example.com", RecordType::SVCB);
        assert_eq!(m.answers[0].rtype, RecordType::SVCB);
    }

    #[test]
    fn test_any_query_on_full_zone() {
        let e = full_test_engine();
        let m = assert_answered(&e, "example.com", RecordType::ANY);
        assert_eq!(m.header.rcode, Rcode::NoError);
        assert_eq!(m.answers.len(), 1);
        assert_eq!(m.answers[0].rtype, RecordType::HINFO);
    }

    #[test]
    fn test_response_wire_encode_every_type() {
        // Proves each authoritative response round-trips through the wire format.
        let e = full_test_engine();
        let cases: &[(&str, RecordType)] = &[
            ("example.com", RecordType::NS),
            ("example.com", RecordType::SOA),
            ("www.example.com", RecordType::A),
            ("www.example.com", RecordType::AAAA),
            ("example.com", RecordType::MX),
            ("example.com", RecordType::TXT),
            ("example.com", RecordType::CAA),
            ("_sip._tcp.example.com", RecordType::SRV),
            ("alias.example.com", RecordType::A),
            ("svc.example.com", RecordType::HTTPS),
            ("svc.example.com", RecordType::SVCB),
            ("example.com", RecordType::ANY),
        ];
        for (name, qtype) in cases {
            let msg = assert_answered(&e, name, *qtype);
            let wire = msg.encode();
            let decoded = Message::decode(&wire).expect("decode response");
            assert_eq!(decoded.header.rcode, msg.header.rcode);
            assert_eq!(decoded.answers.len(), msg.answers.len());
        }
    }

    #[test]
    fn test_not_authoritative() {
        let engine = test_engine();
        let result = engine.query(
            &DnsName::from_str("www.other.com").unwrap(),
            RecordType::A,
            RecordClass::IN,
        );

        assert!(matches!(result, AuthResult::NotAuthoritative));
    }

    // ---- Precomputed-wire path (`respond`) vs the Message path (`query`) ----

    fn parity_engine() -> AuthEngine {
        let zone_content = r#"
$TTL 3600
@   IN  SOA ns1.example.com. hostmaster.example.net. 2024010101 3600 900 604800 300
@   IN  NS  ns1.example.com.
@   IN  NS  ns2.example.net.
@   IN  A   93.184.216.34
@   IN  MX  10 mail.example.com.
www IN  A   93.184.216.34
www IN  A   93.184.216.35
www IN  AAAA 2001:db8::1
mail IN A   93.184.216.36
alias IN CNAME www.example.com.
ext IN CNAME target.example.net.
*.wild IN A 1.2.3.4
*.wild IN TXT "wild"
*.cn IN CNAME www.example.com.
sub IN  NS  ns.sub.example.com.
sub IN  NS  ns.elsewhere.org.
ns.sub IN A 192.0.2.53
ns.sub IN AAAA 2001:db8::53
ns1 IN  A   192.0.2.1
"#;
        let origin = DnsName::from_str("example.com").unwrap();
        let zone = parse_zone_str(zone_content, &origin).unwrap();
        let catalog = ZoneCatalog::new();
        catalog.insert(zone);
        AuthEngine::new(catalog)
    }

    /// The Message-path response, encoded the way the listeners used to.
    fn reference_wire(
        engine: &AuthEngine,
        name: &DnsName,
        qtype: RecordType,
        qclass: RecordClass,
        id: u16,
        rd: bool,
        opt: Option<&EdnsOpt>,
    ) -> Option<Vec<u8>> {
        match engine.query(name, qtype, qclass) {
            AuthResult::Answer(mut msg) => {
                msg.header.id = id;
                msg.header.rd = rd;
                msg.edns = opt.cloned();
                Some(msg.encode())
            }
            AuthResult::NotAuthoritative => None,
        }
    }

    fn assert_same_meaning(fast: &[u8], reference: &[u8], what: &str) {
        let f = Message::decode(fast).unwrap_or_else(|e| panic!("{what}: fast decode: {e}"));
        let r = Message::decode(reference).expect("reference decodes");
        assert_eq!(f.header, r.header, "{what}: header");
        assert_eq!(f.questions, r.questions, "{what}: question");
        assert_eq!(f.answers, r.answers, "{what}: answer");
        assert_eq!(f.authority, r.authority, "{what}: authority");
        assert_eq!(f.additional, r.additional, "{what}: additional");
        assert_eq!(f.edns, r.edns, "{what}: edns");
    }

    /// Compare `respond` with the Message path for one question, with and
    /// without EDNS, RD on and off. Returns the decoded fast response.
    fn check(engine: &AuthEngine, name: &str, qtype: RecordType, qclass: RecordClass) -> Message {
        let n = DnsName::from_str(name).unwrap();
        let opt = EdnsOpt {
            udp_payload_size: 1232,
            extended_rcode: 0,
            version: 0,
            dnssec_ok: true,
            z: 0,
            options: Vec::new(),
        };
        let mut last = None;
        for (id, rd, opt) in [(0x1234, true, Some(&opt)), (7, false, None)] {
            let fast = engine
                .respond(&n, qtype, qclass, id, rd, opt)
                .unwrap_or_else(|| panic!("{name} {qtype:?}: not authoritative"));
            let reference = reference_wire(engine, &n, qtype, qclass, id, rd, opt).unwrap();
            assert_same_meaning(&fast, &reference, &format!("{name} {qtype:?}"));
            // Twice: the memoized second answer must equal the first.
            let again = engine.respond(&n, qtype, qclass, id, rd, opt).unwrap();
            assert_eq!(fast, again, "{name} {qtype:?}: memoized answer differs");
            last = Some(Message::decode(&fast).unwrap());
        }
        last.unwrap()
    }

    #[test]
    fn respond_exact_match_matches_message_path() {
        let e = parity_engine();
        let m = check(&e, "www.example.com", RecordType::A, RecordClass::IN);
        assert_eq!(m.header.rcode, Rcode::NoError);
        assert!(m.header.aa);
        assert_eq!(m.answers.len(), 2);
        assert_eq!(m.authority.len(), 2, "apex NS in authority");
        check(&e, "www.example.com", RecordType::AAAA, RecordClass::IN);
        check(&e, "example.com", RecordType::MX, RecordClass::IN);
        check(&e, "example.com", RecordType::NS, RecordClass::IN);
        check(&e, "example.com", RecordType::A, RecordClass::IN);

        // Exact matches are byte-identical to the Message path, not just
        // equivalent.
        let n = DnsName::from_str("www.example.com").unwrap();
        let fast = e
            .respond(&n, RecordType::A, RecordClass::IN, 9, true, None)
            .unwrap();
        let reference =
            reference_wire(&e, &n, RecordType::A, RecordClass::IN, 9, true, None).unwrap();
        assert_eq!(fast, reference);
    }

    #[test]
    fn respond_query_class_and_case_are_echoed() {
        let e = parity_engine();
        let m = check(&e, "www.example.com", RecordType::A, RecordClass::CH);
        assert_eq!(m.questions[0].qclass, RecordClass::CH);
        check(&e, "nope.example.com", RecordType::A, RecordClass::CH);
        let upper = DnsName::from_labels(&[b"WWW".as_slice(), b"Example", b"COM"]).unwrap();
        let fast = e
            .respond(&upper, RecordType::A, RecordClass::IN, 1, false, None)
            .unwrap();
        let reference =
            reference_wire(&e, &upper, RecordType::A, RecordClass::IN, 1, false, None).unwrap();
        assert_same_meaning(&fast, &reference, "mixed-case qname");
    }

    #[test]
    fn respond_cname_matches_message_path() {
        let e = parity_engine();
        for qtype in [RecordType::A, RecordType::AAAA, RecordType::MX] {
            let m = check(&e, "alias.example.com", qtype, RecordClass::IN);
            assert_eq!(m.answers.len(), 1);
            assert_eq!(m.answers[0].rtype, RecordType::CNAME);
            assert_eq!(m.questions[0].qtype, qtype, "QTYPE must be the query's");
        }
        check(&e, "alias.example.com", RecordType::CNAME, RecordClass::IN);
        check(&e, "ext.example.com", RecordType::A, RecordClass::IN);
    }

    #[test]
    fn respond_nodata_matches_message_path() {
        let e = parity_engine();
        let m = check(&e, "www.example.com", RecordType::MX, RecordClass::IN);
        assert_eq!(m.header.rcode, Rcode::NoError);
        assert!(m.answers.is_empty());
        assert_eq!(m.authority.len(), 1);
        assert_eq!(m.authority[0].rtype, RecordType::SOA);
        check(&e, "example.com", RecordType::TXT, RecordClass::IN);
        check(&e, "mail.example.com", RecordType::AAAA, RecordClass::IN);
    }

    #[test]
    fn respond_nxdomain_matches_message_path() {
        let e = parity_engine();
        for name in [
            "nope.example.com",
            "a.b.c.d.e.example.com",
            // Shares labels with the SOA MNAME: compression differs from
            // the Message path, the meaning must not.
            "ns2.example.com",
            "hostmaster.example.com",
        ] {
            let m = check(&e, name, RecordType::A, RecordClass::IN);
            assert_eq!(m.header.rcode, Rcode::NxDomain, "{name}");
            assert!(m.header.aa);
            assert_eq!(m.authority.len(), 1);
            assert_eq!(m.authority[0].rtype, RecordType::SOA);
        }
        // A maximal-length query name still renders.
        let long = format!("{}.example.com", vec!["a".repeat(63); 3].join("."));
        check(&e, &long, RecordType::A, RecordClass::IN);
    }

    #[test]
    fn respond_wildcard_matches_message_path() {
        let e = parity_engine();
        let m = check(
            &e,
            "anything.wild.example.com",
            RecordType::A,
            RecordClass::IN,
        );
        assert_eq!(m.answers.len(), 1);
        assert_eq!(
            m.answers[0].name,
            DnsName::from_str("anything.wild.example.com").unwrap()
        );
        check(&e, "x.y.wild.example.com", RecordType::TXT, RecordClass::IN);
        // Wildcard without the type: NODATA through the negative template.
        let m = check(
            &e,
            "anything.wild.example.com",
            RecordType::MX,
            RecordClass::IN,
        );
        assert_eq!(m.header.rcode, Rcode::NoError);
        assert!(m.answers.is_empty());
        check(&e, "foo.cn.example.com", RecordType::CNAME, RecordClass::IN);
        check(&e, "foo.cn.example.com", RecordType::A, RecordClass::IN);
    }

    #[test]
    fn respond_delegation_matches_message_path() {
        let e = parity_engine();
        let m = check(&e, "www.sub.example.com", RecordType::A, RecordClass::IN);
        assert!(!m.header.aa, "referrals are not authoritative");
        assert!(m.answers.is_empty());
        assert_eq!(m.authority.len(), 2);
        assert_eq!(m.additional.len(), 2, "in-zone glue A + AAAA");
        check(&e, "sub.example.com", RecordType::NS, RecordClass::IN);
    }

    #[test]
    fn respond_any_and_not_authoritative() {
        let e = parity_engine();
        let m = check(&e, "example.com", RecordType::ANY, RecordClass::IN);
        assert_eq!(m.answers[0].rtype, RecordType::HINFO);
        let other = DnsName::from_str("www.other.com").unwrap();
        assert!(
            e.respond(&other, RecordType::A, RecordClass::IN, 1, true, None)
                .is_none()
        );
    }

    #[test]
    fn respond_every_type_matches_message_path() {
        let e = full_test_engine();
        for (name, qtype) in [
            ("example.com", RecordType::NS),
            ("example.com", RecordType::SOA),
            ("www.example.com", RecordType::A),
            ("www.example.com", RecordType::AAAA),
            ("example.com", RecordType::MX),
            ("example.com", RecordType::TXT),
            ("example.com", RecordType::CAA),
            ("_sip._tcp.example.com", RecordType::SRV),
            ("alias.example.com", RecordType::A),
            ("svc.example.com", RecordType::HTTPS),
            ("svc.example.com", RecordType::SVCB),
            ("example.com", RecordType::ANY),
            ("_tcp.example.com", RecordType::A),
        ] {
            check(&e, name, qtype, RecordClass::IN);
        }
    }

    /// Root zone: the origin is the empty name, so the negative template has
    /// no compression pointers to shift.
    #[test]
    fn respond_root_zone_negative() {
        use crate::auth::zone::Zone;
        let ns = |owner: DnsName, target: &str| ResourceRecord {
            name: owner,
            rtype: RecordType::NS,
            rclass: RecordClass::IN,
            ttl: 3600,
            rdata: RData::NS(DnsName::from_str(target).unwrap()),
        };
        let soa = crate::protocol::rdata::SoaData {
            mname: DnsName::from_str("a.root-servers.net").unwrap(),
            rname: DnsName::from_str("nstld.verisign-grs.com").unwrap(),
            serial: 1,
            refresh: 1800,
            retry: 900,
            expire: 604800,
            minimum: 86400,
        };
        let mut zone = Zone::new(DnsName::root(), soa, 86400);
        zone.add_record(ns(DnsName::root(), "a.root-servers.net"));
        zone.add_record(ns(DnsName::from_str("com").unwrap(), "a.gtld-servers.net"));
        let catalog = ZoneCatalog::new();
        catalog.insert(zone);
        let e = AuthEngine::new(catalog);
        let m = check(&e, "nosuchtld", RecordType::A, RecordClass::IN);
        assert_eq!(m.header.rcode, Rcode::NxDomain);
        check(&e, ".", RecordType::TXT, RecordClass::IN);
        check(&e, ".", RecordType::NS, RecordClass::IN);
        check(&e, "www.example.com", RecordType::A, RecordClass::IN);
    }

    /// Random-subdomain flood against a large zone: every query is an
    /// NXDOMAIN that used to scan the whole zone (several times, with a
    /// wildcard present) and deep-copy it.
    #[test]
    fn respond_nxdomain_flood_on_large_zone_is_fast() {
        use crate::auth::zone::Zone;
        let origin = DnsName::from_str("example.com").unwrap();
        let soa = crate::protocol::rdata::SoaData {
            mname: DnsName::from_str("ns1.example.com").unwrap(),
            rname: DnsName::from_str("admin.example.com").unwrap(),
            serial: 1,
            refresh: 3600,
            retry: 900,
            expire: 604800,
            minimum: 300,
        };
        let mut zone = Zone::new(origin, soa, 300);
        for i in 0..100_000u32 {
            zone.add_record(ResourceRecord {
                name: DnsName::from_str(&format!("h{i}.example.com")).unwrap(),
                rtype: RecordType::A,
                rclass: RecordClass::IN,
                ttl: 300,
                rdata: RData::A(i.to_be_bytes().into()),
            });
        }
        zone.add_record(ResourceRecord {
            name: DnsName::from_str("*.w.example.com").unwrap(),
            rtype: RecordType::A,
            rclass: RecordClass::IN,
            ttl: 300,
            rdata: RData::A([1, 2, 3, 4].into()),
        });
        let catalog = ZoneCatalog::new();
        catalog.insert(zone);
        let e = AuthEngine::new(catalog);

        let names: Vec<_> = (0..10_000)
            .map(|i| DnsName::from_str(&format!("r{i}.x.example.com")).unwrap())
            .collect();
        let start = std::time::Instant::now();
        for n in &names {
            let resp = e
                .respond(n, RecordType::A, RecordClass::IN, 1, false, None)
                .unwrap();
            assert_eq!(resp[3] & 0x0F, 3, "NXDOMAIN");
        }
        let elapsed = start.elapsed();
        assert!(
            elapsed < std::time::Duration::from_secs(2),
            "10k NXDOMAIN answers took {elapsed:?}"
        );
    }

    /// The parity tests must exercise the memoized wire, not a silent
    /// fallback to the Message path.
    #[test]
    fn respond_uses_memoized_wire_for_common_shapes() {
        let e = parity_engine();
        let www = DnsName::from_str("www.example.com").unwrap();
        let nope = DnsName::from_str("nope.example.com").unwrap();
        e.respond(&www, RecordType::A, RecordClass::IN, 1, true, None)
            .unwrap();
        e.respond(&nope, RecordType::A, RecordClass::IN, 1, true, None)
            .unwrap();

        let zone = e.catalog.find_zone(&www).unwrap();
        let rrset = zone.lookup(&www, RecordType::A).unwrap();
        zone.answer_wire(rrset, || panic!("exact-match answer was not memoized"));
        assert!(
            zone.negative_wire(|| panic!("negative answer was not memoized"))
                .is_some(),
            "negative template must be capturable"
        );
    }

    /// RFC 8020: a name with records only below it exists, so it is NODATA,
    /// not NXDOMAIN (which would deny the names below it too).
    #[test]
    fn empty_non_terminal_is_nodata() {
        let zone = parse_zone_str(
            r#"
$TTL 3600
@     IN SOA ns1.example.com. admin.example.com. 1 3600 900 604800 300
@     IN NS  ns1.example.com.
ns1   IN A   192.0.2.1
_sip._tcp IN SRV 0 5 5060 ns1.example.com.
a.b.c IN A   192.0.2.2
*     IN A   192.0.2.9
deleg IN NS  ns.x.deleg.example.com.
ns.x.deleg IN A 192.0.2.3
"#,
            &DnsName::from_str("example.com").unwrap(),
        )
        .unwrap();
        let catalog = ZoneCatalog::new();
        catalog.insert(zone);
        let engine = AuthEngine::new(catalog);
        let ask = |name: &str, rtype| {
            let name = DnsName::from_str(name).unwrap();
            let AuthResult::Answer(msg) = engine.query(&name, rtype, RecordClass::IN) else {
                panic!("{name}: not authoritative");
            };
            // The wire path used by the listeners agrees.
            let wire = engine
                .respond(&name, rtype, RecordClass::IN, 7, false, None)
                .unwrap();
            let wire = Message::decode(&wire).unwrap();
            assert_eq!(wire.header.rcode, msg.header.rcode, "{name}");
            assert_eq!(wire.answers.len(), msg.answers.len(), "{name}");
            assert_eq!(wire.authority.len(), msg.authority.len(), "{name}");
            msg
        };

        // Also not covered by the wildcard: the names exist (RFC 4592 §2.2.2).
        for name in ["_tcp.example.com", "c.example.com", "b.c.example.com"] {
            for rtype in [RecordType::A, RecordType::AAAA, RecordType::NS] {
                let msg = ask(name, rtype);
                assert_eq!(msg.header.rcode, Rcode::NoError, "{name} {rtype}");
                assert!(msg.header.aa && msg.answers.is_empty(), "{name} {rtype}");
                assert_eq!(msg.authority[0].rtype, RecordType::SOA);
            }
        }
        // A name that doesn't exist still gets the wildcard.
        assert_eq!(ask("other.example.com", RecordType::A).answers.len(), 1);
        // Below a zone cut it is still a referral.
        let msg = ask("x.deleg.example.com", RecordType::A);
        assert!(!msg.header.aa && msg.answers.is_empty());
        assert_eq!(msg.authority[0].rtype, RecordType::NS);
    }

    /// RFC 4592: a wildcard answers only for names whose closest existing
    /// ancestor is the wildcard's parent, and answers as if its records
    /// were at the query name.
    #[test]
    fn wildcard_applies_only_at_the_closest_encloser() {
        use RecordType::{A, AAAA, CNAME, MX, TXT};
        let zone = parse_zone_str(
            r#"
$TTL 3600
@     IN SOA ns1.example.com. admin.example.com. 1 3600 900 604800 300
@     IN NS  ns1.example.com.
ns1   IN A   192.0.2.1
*     IN A   192.0.2.9
*     IN TXT "top"
www   IN A   192.0.2.2
a.ent IN A   192.0.2.3
host.sub IN A 192.0.2.4
*.sub IN MX  10 ns1.example.com.
*.cn  IN CNAME www.example.com.
x.*.star IN A 192.0.2.5
"#,
            &DnsName::from_str("example.com").unwrap(),
        )
        .unwrap();
        let catalog = ZoneCatalog::new();
        catalog.insert(zone);
        let engine = AuthEngine::new(catalog);

        // Name, type, RCODE, type of the one answer (if any).
        let nx = Rcode::NxDomain;
        let ok = Rcode::NoError;
        for (name, rtype, rcode, answer) in [
            // Nothing between the name and the wildcard's parent exists.
            ("foo", A, ok, Some(A)),
            ("foo.bar.baz", A, ok, Some(A)),
            ("foo", TXT, ok, Some(TXT)),
            ("foo", AAAA, ok, None),
            // Below a name that exists, with records or without.
            ("x.www", A, nx, None),
            ("x.y.www", A, nx, None),
            ("x.ent", A, nx, None),
            ("x.a.ent", A, nx, None),
            // A closer wildcard hides the outer one, whatever its types.
            ("x.sub", MX, ok, Some(MX)),
            ("x.sub", A, ok, None),
            ("x.host.sub", MX, nx, None),
            // A wildcard CNAME answers every type.
            ("x.cn", A, ok, Some(CNAME)),
            ("x.cn", CNAME, ok, Some(CNAME)),
            // A CNAME query gets a CNAME or nothing.
            ("foo", CNAME, ok, None),
            // The wildcard name itself, queried literally.
            ("*", A, ok, Some(A)),
            ("x.*", A, nx, None),
            // A wildcard that exists only because of a name below it.
            ("y.star", A, ok, None),
            ("x.*.star", A, ok, Some(A)),
        ] {
            let m = check(
                &engine,
                &format!("{name}.example.com"),
                rtype,
                RecordClass::IN,
            );
            assert_eq!(m.header.rcode, rcode, "{name} {rtype}");
            let types: Vec<_> = m.answers.iter().map(|rr| rr.rtype).collect();
            assert_eq!(types, Vec::from_iter(answer), "{name} {rtype}");
        }
    }

    /// RFC 4035 §3.1.4.1: the DS RRset of a delegation belongs to the
    /// parent, which answers for it instead of referring to the child.
    #[test]
    fn ds_queries_are_answered_by_the_parent() {
        let digest = "0A".repeat(32);
        let zone = |origin: &str, records: &str| {
            parse_zone_str(
                &format!(
                    "$TTL 300\n@ IN SOA ns1 admin 1 3600 900 604800 300\n@ IN NS ns1\n{records}"
                ),
                &DnsName::from_str(origin).unwrap(),
            )
            .unwrap()
        };
        let catalog = ZoneCatalog::new();
        catalog.insert(zone(
            "example.com",
            &format!(
                "signed IN NS ns.x.test.\nsigned IN DS 1 13 2 {digest}\n\
                 plain IN NS ns.x.test.\nlocal IN NS ns1\nlocal IN DS 1 13 2 {digest}\n"
            ),
        ));
        // Served here too: the child of a delegation, and one the parent
        // zone doesn't delegate.
        catalog.insert(zone("local.example.com", ""));
        catalog.insert(zone("loose.example.com", ""));
        let engine = AuthEngine::new(catalog);
        let ask = |name: &str, rtype| check(&engine, name, rtype, RecordClass::IN);

        for name in ["signed.example.com", "local.example.com"] {
            let m = ask(name, RecordType::DS);
            assert!(m.header.aa, "{name}");
            assert_eq!(m.answers.len(), 1, "{name}");
            assert_eq!(m.answers[0].rtype, RecordType::DS);
        }
        // No DS: NODATA from the parent, with its SOA.
        let m = ask("plain.example.com", RecordType::DS);
        assert!(m.header.aa && m.answers.is_empty());
        assert_eq!(m.header.rcode, Rcode::NoError);
        assert_eq!(m.authority[0].rtype, RecordType::SOA);
        // Below the cut, and other types: a referral as before.
        for (name, rtype) in [
            ("x.signed.example.com", RecordType::DS),
            ("signed.example.com", RecordType::A),
        ] {
            let m = ask(name, rtype);
            assert!(!m.header.aa, "{name} {rtype}");
            assert_eq!(m.authority[0].rtype, RecordType::NS);
        }
        // The parent doesn't know the name; it must not deny it.
        let m = ask("loose.example.com", RecordType::DS);
        assert_eq!(m.header.rcode, Rcode::NoError);
        // Other types at a child's apex come from the child.
        let m = ask("local.example.com", RecordType::SOA);
        assert_eq!(m.answers.len(), 1);
    }
}
