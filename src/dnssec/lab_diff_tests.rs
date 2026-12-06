//! Lab differential: the signed lab (one child zone per tamper scenario)
//! is validated by rDNS (iterating and forwarding) and by Unbound and BIND
//! `delv` pointed at the lab forwarder with the lab root as trust anchor.
//!
//! `#[ignore]`d (needs `unbound` and `delv` on PATH; no internet). Run with
//!
//! ```text
//! cargo test live_lab -- --ignored --nocapture
//! ```
//!
//! Prints one tab-separated `LAB` row per (name, type): rDNS iterative,
//! rDNS forwarding, Unbound and delv verdicts, and whether they agree.

use super::algorithms::{Algorithm, DigestType};
use super::lab::{Denial, DsPolicy, KeyAlg, Lab, LabBuilder, LabKey};
use crate::cache::CacheStore;
use crate::protocol::edns;
use crate::protocol::message::Message;
use crate::protocol::name::DnsName;
use crate::protocol::rcode::Rcode;
use crate::protocol::rdata::RData;
use crate::protocol::record::{RecordClass, RecordType};
use crate::resolver::Resolver;
use crate::resolver::context::ClientFlags;
use crate::resolver::transport::{QueryFlags, build_query};
use std::fmt::Write as _;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::Arc;
use std::time::Duration;

fn n(s: &str) -> DnsName {
    DnsName::from_str(s).unwrap()
}

fn keys(alg: KeyAlg) -> Vec<Arc<LabKey>> {
    vec![
        Arc::new(LabKey::generate(alg, true)),
        Arc::new(LabKey::generate(alg, false)),
    ]
}

/// One child zone of `test.` per scenario (see the comments).
async fn scenario_lab() -> Lab {
    let mut b = LabBuilder::new();
    b.zone("test");
    // Healthy NSEC zone: data, wildcard, in-zone and cross-zone CNAMEs.
    b.zone("ok.test")
        .a("www.ok.test", 1)
        .a("*.wild.ok.test", 2)
        .cname("alias.ok.test", "www.ok.test")
        .cname("far.ok.test", "host.ok3.test")
        .cname("plain.ok.test", "host.unsigned.test")
        .dname("old.ok.test", "ok3.test");
    // Healthy NSEC3 zone (no salt / iterations 0) with a wildcard.
    let z = b
        .zone("ok3.test")
        .a("host.ok3.test", 3)
        .a("*.w.ok3.test", 4);
    z.denial = Denial::Nsec3 {
        iterations: 0,
        opt_out: false,
    };
    // NSEC3 opt-out with an unsigned child.
    let z = b.zone("oo.test").a("www.oo.test", 5);
    z.denial = Denial::Nsec3 {
        iterations: 0,
        opt_out: true,
    };
    b.unsigned_zone("child.oo.test").a("host.child.oo.test", 6);
    // NSEC3 with 200 iterations (RFC 9276 insecure above 150 / 100).
    let z = b.zone("iter200.test").a("www.iter200.test", 7);
    z.denial = Denial::Nsec3 {
        iterations: 200,
        opt_out: false,
    };
    // Other algorithms.
    b.zone("ed.test").a("www.ed.test", 8).keys = keys(KeyAlg::Ed25519);
    b.zone("rsa.test").a("www.rsa.test", 9).keys = keys(KeyAlg::RsaSha256);
    // Unsigned zone; signed zone without DS (insecure delegation).
    b.unsigned_zone("unsigned.test").a("host.unsigned.test", 10);
    b.zone("nods.test").a("www.nods.test", 11).ds = DsPolicy::None;
    // DS for an unknown algorithm only → Insecure (RFC 4035 §5.2).
    let z = b.zone("unkalg.test").a("www.unkalg.test", 12);
    let mut ds = z
        .ksks()
        .next()
        .unwrap()
        .ds(&n("unkalg.test"), DigestType::Sha256);
    ds.algorithm = Algorithm::from(253);
    z.ds = DsPolicy::Custom(vec![ds]);
    // DS pointing at a key that isn't there → Bogus.
    let other = LabKey::generate(KeyAlg::EcdsaP256, true);
    b.zone("wrongds.test").a("www.wrongds.test", 13).ds =
        DsPolicy::Custom(vec![other.ds(&n("wrongds.test"), DigestType::Sha256)]);
    // DS present but the zone served without any DNSSEC records.
    b.zone("stripped.test")
        .a("www.stripped.test", 14)
        .serve_unsigned = true;
    // RRSIGs stripped from answers (DNSKEY still signed).
    b.zone("nosigs.test")
        .a("www.nosigs.test", 15)
        .strip_answer_sigs = true;
    // Every non-DNSKEY signature corrupted.
    b.zone("badsig.test").a("www.badsig.test", 16).corrupt_sigs = true;
    // Denial proofs left out.
    b.zone("nodenial.test")
        .a("www.nodenial.test", 17)
        .omit_denial = true;
    // NSEC signatures corrupted (forged denial).
    b.zone("baddenial.test")
        .a("www.baddenial.test", 18)
        .corrupt_types = vec![RecordType::NSEC];
    // Expired and not-yet-valid signatures.
    let z = b.zone("expired.test").a("www.expired.test", 19);
    z.inception = -7 * 86_400;
    z.expiration = -86_400;
    let z = b.zone("future.test").a("www.future.test", 20);
    z.inception = 86_400;
    z.expiration = 7 * 86_400;
    // Wildcard data replayed for a name that has its own data.
    b.zone("replay.test")
        .a("www.replay.test", 21)
        .a("*.replay.test", 22)
        .replay_wildcard = Some(n("www.replay.test"));
    // DNAME with a forged synthesized CNAME.
    b.zone("dname.test")
        .dname("old.dname.test", "ok.test")
        .forge_dname_cname = true;
    // DNSKEY answer trimmed to the KSK: the ZSK that signs data is gone.
    let z = b.zone("trimkeys.test").a("www.trimkeys.test", 23);
    let ksk = z.ksks().next().unwrap().key_tag();
    z.serve_dnskey_tags = Some(vec![ksk]);
    // Two algorithms (P-256 + Ed25519), Ed25519 signatures stripped
    // (RFC 6840 §5.11: one valid path is enough).
    let z = b.zone("twoalg.test").a("www.twoalg.test", 24);
    z.keys.extend(keys(KeyAlg::Ed25519));
    z.strip_sig_alg = Some(Algorithm::from(15));
    // Every signature (DNSKEY included) stripped, DS still published.
    b.zone("allsigs.test")
        .a("www.allsigs.test", 25)
        .strip_sig_alg = Some(Algorithm::from(13));
    b.build().await
}

const CASES: &[(&str, &str)] = &[
    ("www.ok.test", "A"),
    ("zz.ok.test", "A"),
    ("www.ok.test", "AAAA"),
    ("x.wild.ok.test", "A"),
    ("a.b.wild.ok.test", "A"),
    ("alias.ok.test", "A"),
    ("far.ok.test", "A"),
    ("plain.ok.test", "A"),
    ("www.old.ok.test", "A"),
    ("ok.test", "DNSKEY"),
    ("ok.test", "DS"),
    ("host.ok3.test", "A"),
    ("zz.ok3.test", "A"),
    ("host.ok3.test", "AAAA"),
    ("x.w.ok3.test", "A"),
    ("www.oo.test", "A"),
    ("zz.oo.test", "A"),
    ("host.child.oo.test", "A"),
    ("child.oo.test", "DS"),
    ("www.iter200.test", "A"),
    ("zz.iter200.test", "A"),
    ("www.ed.test", "A"),
    ("zz.ed.test", "A"),
    ("www.rsa.test", "A"),
    ("host.unsigned.test", "A"),
    ("unsigned.test", "DS"),
    ("www.nods.test", "A"),
    ("www.unkalg.test", "A"),
    ("www.wrongds.test", "A"),
    ("www.stripped.test", "A"),
    ("www.nosigs.test", "A"),
    ("www.badsig.test", "A"),
    ("zz.nodenial.test", "A"),
    ("www.nodenial.test", "AAAA"),
    ("zz.baddenial.test", "A"),
    ("www.baddenial.test", "AAAA"),
    ("www.expired.test", "A"),
    ("www.future.test", "A"),
    ("www.replay.test", "A"),
    ("www.old.dname.test", "A"),
    ("www.trimkeys.test", "A"),
    ("www.twoalg.test", "A"),
    ("www.allsigs.test", "A"),
    ("zz.test", "A"),
    ("zz", "A"),
];

fn rtype(s: &str) -> RecordType {
    match s {
        "A" => RecordType::A,
        "AAAA" => RecordType::AAAA,
        "DS" => RecordType::DS,
        "DNSKEY" => RecordType::DNSKEY,
        other => panic!("unknown type {other}"),
    }
}

fn ede_of(m: &Message) -> Option<u16> {
    m.edns
        .iter()
        .flat_map(|o| &o.options)
        .find(|o| o.code == edns::opt_code::EXTENDED_ERROR && o.data.len() >= 2)
        .map(|o| u16::from_be_bytes([o.data[0], o.data[1]]))
}

/// "Secure" / "Insecure" / "Bogus" (+ rcode / EDE) from a client view.
fn verdict(m: &Message) -> String {
    let class = match (m.header.rcode, m.header.ad) {
        (Rcode::ServFail, _) => "Bogus",
        (_, true) => "Secure",
        (_, false) => "Insecure",
    };
    let ede = ede_of(m).map_or(String::new(), |c| format!(" ede={c}"));
    // The data records (owner → target / address), to see what was accepted.
    let data: Vec<String> = m
        .answers
        .iter()
        .filter_map(|rr| match &rr.rdata {
            RData::A(ip) => Some(format!("{}={ip}", rr.name)),
            RData::CNAME(t) => Some(format!("{}>{t}", rr.name)),
            _ => None,
        })
        .collect();
    let data = if data.is_empty() {
        String::new()
    } else {
        format!(" [{}]", data.join(","))
    };
    format!("{class} {:?}{ede}{data}", m.header.rcode)
}

async fn rdns(r: &Resolver, name: &str, ty: &str) -> String {
    let m = r
        .resolve(&n(name), rtype(ty), RecordClass::IN, ClientFlags::with_do())
        .await;
    verdict(&m)
}

async fn ask_unbound(port: u16, name: &str, ty: &str) -> String {
    let q = build_query(
        0x4242,
        &n(name),
        rtype(ty),
        QueryFlags {
            rd: true,
            dnssec_ok: true,
            cd: false,
        },
    );
    let sock = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    sock.connect(("127.0.0.1", port)).await.unwrap();
    for _ in 0..3 {
        sock.send(&q.encode()).await.unwrap();
        let mut buf = vec![0u8; 65_535];
        if let Ok(Ok(len)) = tokio::time::timeout(Duration::from_secs(5), sock.recv(&mut buf)).await
            && let Ok(m) = Message::decode(&buf[..len])
        {
            return verdict(&m);
        }
    }
    "TIMEOUT".to_string()
}

/// delv's verdict line (it validates itself, fetching from the forwarder).
async fn ask_delv(anchor: &Path, port: u16, name: &str, ty: &str) -> String {
    let out = tokio::process::Command::new("delv")
        .arg("-a")
        .arg(anchor)
        .args(["-p", &port.to_string(), "@127.0.0.1", name, ty])
        .stdin(Stdio::null())
        .output()
        .await;
    let Ok(out) = out else {
        return "delv not runnable".to_string();
    };
    let text =
        String::from_utf8_lossy(&out.stdout).to_string() + &String::from_utf8_lossy(&out.stderr);
    let pick = |prefix: &str| {
        text.lines()
            .find(|l| l.starts_with(prefix))
            .map(|l| l.trim_start_matches(';').trim().to_string())
    };
    pick("; fully validated")
        .or_else(|| pick("; unsigned answer"))
        .or_else(|| pick("; negative response"))
        .or_else(|| pick(";; resolution failed"))
        .or_else(|| pick(";; "))
        .unwrap_or_else(|| text.lines().next().unwrap_or("").to_string())
}

fn hex(b: &[u8]) -> String {
    b.iter().fold(String::new(), |mut s, x| {
        let _ = write!(s, "{x:02X}");
        s
    })
}

fn free_port() -> u16 {
    std::net::UdpSocket::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs unbound and delv on PATH"]
async fn live_lab_differential() {
    let lab = scenario_lab().await;
    let fwd = lab.forwarder(|_| {}).await;
    let (_, root_ds) = lab.anchors.closest(&DnsName::root()).unwrap();

    let dir: PathBuf = std::env::temp_dir().join(format!("rdns-lab-diff-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let ds_lines: Vec<String> = root_ds
        .iter()
        .map(|d| {
            format!(
                "{} {} {} {}",
                d.key_tag,
                u8::from(d.algorithm),
                u8::from(d.digest_type),
                hex(&d.digest)
            )
        })
        .collect();
    let delv_anchor = dir.join("anchor.conf");
    let mut conf = String::from("trust-anchors {\n");
    for l in &ds_lines {
        let p: Vec<&str> = l.split(' ').collect();
        let _ = writeln!(
            conf,
            "  . static-ds {} {} {} \"{}\";",
            p[0], p[1], p[2], p[3]
        );
    }
    conf.push_str("};\n");
    std::fs::write(&delv_anchor, conf).unwrap();

    let ub_port = free_port();
    let mut ub = format!(
        "server:\n  interface: 127.0.0.1\n  port: {ub_port}\n  do-daemonize: no\n  username: \"\"\n  chroot: \"\"\n  \
         directory: \"{d}\"\n  pidfile: \"{d}/unbound.pid\"\n  logfile: \"{d}/unbound.log\"\n  use-syslog: no\n  \
         verbosity: 1\n  val-log-level: 2\n  ede: yes\n  do-ip6: no\n  do-not-query-localhost: no\n  \
         local-zone: \"test.\" nodefault\n  qname-minimisation: no\n  aggressive-nsec: no\n",
        d = dir.display()
    );
    for l in &ds_lines {
        let _ = writeln!(ub, "  trust-anchor: \". DS {l}\"");
    }
    let _ = write!(
        ub,
        "forward-zone:\n  name: \".\"\n  forward-addr: 127.0.0.1@{}\n",
        fwd.addr.port()
    );
    let ub_conf = dir.join("unbound.conf");
    std::fs::write(&ub_conf, ub).unwrap();
    let Ok(mut unbound) = tokio::process::Command::new("unbound")
        .arg("-c")
        .arg(&ub_conf)
        .kill_on_drop(true)
        .spawn()
    else {
        println!("unbound not runnable; skipped");
        return;
    };
    // Wait until it answers.
    for _ in 0..50 {
        if ask_unbound(ub_port, "test", "DNSKEY").await != "TIMEOUT" {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }

    let mut disagreements = 0;
    for (name, ty) in CASES {
        // Fresh resolvers per case: no cache carried between scenarios.
        let it = rdns(&lab.resolver(), name, ty).await;
        let fw = rdns(
            &lab.forwarding_resolver(fwd.addr, CacheStore::new(10_000, 0, 86_400, 300)),
            name,
            ty,
        )
        .await;
        let u = ask_unbound(ub_port, name, ty).await;
        let d = ask_delv(&delv_anchor, fwd.addr.port(), name, ty).await;
        let class = |s: &str| s.split(' ').next().unwrap_or("").to_string();
        let agree = class(&it) == class(&fw) && class(&it) == class(&u);
        if !agree {
            disagreements += 1;
        }
        println!(
            "LAB\t{name}\t{ty}\t{it}\t{fw}\t{u}\t{d}\t{}",
            if agree { "agree" } else { "DIFF" }
        );
    }
    println!("LAB disagreements (rDNS vs Unbound): {disagreements}");
    let _ = unbound.kill().await;
    // RDNS_LAB_KEEP=1 keeps the Unbound config and log (val-log-level 2).
    if std::env::var("RDNS_LAB_KEEP").is_ok_and(|v| v == "1") {
        println!("LAB unbound dir kept: {}", dir.display());
    } else {
        let _ = std::fs::remove_dir_all(&dir);
    }
}

/// Regression (differential test finding 1): a forwarder / forward-zone
/// server that does not chase CNAMEs — e.g. an authoritative server, which
/// returns only the CNAME when the target is in another zone — used to get
/// a valid signed chain answered Bogus (EDE 12), because forwarding mode
/// never followed the chain and the missing target data was judged as a
/// missing denial proof; a chain into an unsigned zone came back without
/// its address. Iterating rDNS, Unbound and delv all answer these.
#[tokio::test]
async fn forwarder_partial_chains_are_completed() {
    let mut b = LabBuilder::new();
    b.zone("test");
    b.zone("ok.test")
        .cname("far.ok.test", "host.ok3.test")
        .cname("plain.ok.test", "host.unsigned3.test")
        .dname("old.ok.test", "ok3.test");
    b.zone("ok3.test")
        .a("host.ok3.test", 3)
        .a("www.ok3.test", 4);
    b.unsigned_zone("unsigned3.test")
        .a("host.unsigned3.test", 5);
    let lab = b.build().await;
    // Answers each question from the zone holding it, like an
    // authoritative server: `far.ok.test A` gets only the CNAME.
    let fwd = lab.forwarder(|_| {}).await;
    let r = lab.forwarding_resolver(fwd.addr, CacheStore::new(1000, 0, 86_400, 300));
    let ask = |name: &'static str| {
        let r = r.clone();
        async move {
            r.resolve(
                &n(name),
                RecordType::A,
                RecordClass::IN,
                ClientFlags::with_do(),
            )
            .await
        }
    };
    let has_a = |m: &Message| m.answers.iter().any(|x| x.rtype == RecordType::A);

    // CNAME into another signed zone: Secure, with the address.
    let m = ask("far.ok.test").await;
    assert_eq!(
        (m.header.rcode, m.header.ad),
        (Rcode::NoError, true),
        "{}",
        verdict(&m)
    );
    assert!(has_a(&m));
    // DNAME into another signed zone: Secure, with the address.
    let m = ask("www.old.ok.test").await;
    assert_eq!(
        (m.header.rcode, m.header.ad),
        (Rcode::NoError, true),
        "{}",
        verdict(&m)
    );
    assert!(has_a(&m));
    // DNAME to a name that doesn't exist: a Secure NXDOMAIN.
    let m = ask("nope.old.ok.test").await;
    assert_eq!(
        (m.header.rcode, m.header.ad),
        (Rcode::NxDomain, true),
        "{}",
        verdict(&m)
    );
    // CNAME into an unsigned zone: the whole chain, Insecure.
    let m = ask("plain.ok.test").await;
    assert_eq!(
        (m.header.rcode, m.header.ad),
        (Rcode::NoError, false),
        "{}",
        verdict(&m)
    );
    assert!(has_a(&m), "chain end missing: {}", verdict(&m));
}
