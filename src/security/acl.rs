use std::net::IpAddr;

/// Canonicalize IPv4-mapped IPv6 addresses to their IPv4 equivalent.
fn canonicalize_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                IpAddr::V4(v4)
            } else {
                ip
            }
        }
        _ => ip,
    }
}

/// A CIDR network prefix for access control.
#[derive(Debug, Clone)]
struct CidrEntry {
    addr: IpAddr,
    prefix_len: u8,
}

impl CidrEntry {
    fn contains(&self, ip: IpAddr) -> bool {
        let ip = canonicalize_ip(ip);
        match (self.addr, ip) {
            (IpAddr::V4(net), IpAddr::V4(addr)) => {
                if self.prefix_len == 0 {
                    return true;
                }
                let mask = u32::MAX
                    .checked_shl(32 - self.prefix_len as u32)
                    .unwrap_or(0);
                u32::from(net) & mask == u32::from(addr) & mask
            }
            (IpAddr::V6(net), IpAddr::V6(addr)) => {
                if self.prefix_len == 0 {
                    return true;
                }
                let mask = u128::MAX
                    .checked_shl(128 - self.prefix_len as u32)
                    .unwrap_or(0);
                u128::from(net) & mask == u128::from(addr) & mask
            }
            _ => false, // v4 vs v6 mismatch
        }
    }
}

/// Access control list for recursion: only matching source IPs may use
/// recursion. An empty ACL allows nobody — an open resolver must be asked
/// for explicitly with `0.0.0.0/0` and `::/0`, never reached by accident.
#[derive(Debug, Clone, Default)]
pub struct RecursionAcl {
    entries: Vec<CidrEntry>,
}

/// Parse one ACL entry: an address (`10.0.0.1`, `::1`), CIDR
/// (`10.0.0.0/8`, `fd00::/8`) or IPv4 address with a dotted netmask
/// (`10.0.0.0/255.0.0.0`). IPv4-mapped IPv6 entries (`::ffff:10.0.0.0/104`)
/// are stored as their IPv4 equivalent, since sources are compared in that
/// form.
fn parse_entry(s: &str) -> Result<CidrEntry, String> {
    let (addr_str, prefix_str) = match s.split_once('/') {
        Some((a, p)) => (a, Some(p)),
        None => (s, None),
    };
    let addr: IpAddr = addr_str.parse().map_err(|_| match s.to_ascii_lowercase().as_str() {
        "localhost" | "localnets" | "any" | "none" => format!(
            "named ACLs like \"{s}\" are not supported; list addresses or CIDRs (e.g. \"127.0.0.0/8\", \"::1/128\")"
        ),
        _ if prefix_str.is_some() => format!("\"{addr_str}\" is not an IP address"),
        _ => "not an IP address or CIDR".to_string(),
    })?;
    let max_prefix: u32 = if addr.is_ipv4() { 32 } else { 128 };
    let prefix_len: u32 = match prefix_str {
        None => max_prefix,
        Some(p) if !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()) => {
            // Digits only (no "+8"); anything that doesn't fit is out of
            // range, reported below with the number as written.
            match p.parse::<u32>() {
                Ok(n) if n <= max_prefix => n,
                _ => {
                    return Err(format!(
                        "prefix length {p} exceeds {max_prefix} for this address family"
                    ));
                }
            }
        }
        Some(p) => match (addr, p.parse::<std::net::Ipv4Addr>()) {
            (IpAddr::V4(_), Ok(mask)) => {
                let bits = u32::from(mask);
                // A netmask must be contiguous ones followed by zeros.
                if bits.leading_ones() + bits.trailing_zeros() != 32 {
                    return Err(format!("\"{p}\" is not a contiguous netmask"));
                }
                bits.leading_ones()
            }
            _ => return Err(format!("\"{p}\" is not a prefix length or netmask")),
        },
    };
    // Sources are canonicalized from IPv4-mapped IPv6 to IPv4 before
    // matching, so a mapped entry must be too or it can never match.
    let mapped = match addr {
        IpAddr::V6(v6) => v6.to_ipv4_mapped(),
        IpAddr::V4(_) => None,
    };
    let (addr, prefix_len) = match mapped {
        Some(v4) => {
            if prefix_len < 96 {
                return Err(format!(
                    "IPv4-mapped entry needs a prefix of at least 96; write the IPv4 form \"{v4}\" instead"
                ));
            }
            (IpAddr::V4(v4), prefix_len - 96)
        }
        None => (addr, prefix_len),
    };
    // A /0 matches every address of the family. Only accept it written as
    // the unspecified address, so a typo like "10.0.0.0/0" (for /8), or
    // "::ffff:10.0.0.0/96" (for /104), can't open recursion to everyone.
    // Checked on the effective entry, after the mapped conversion.
    if prefix_len == 0 && !addr.is_unspecified() {
        let any = if addr.is_ipv4() { "0.0.0.0/0" } else { "::/0" };
        return Err(format!(
            "matches every address; write \"{any}\" if that is intended"
        ));
    }
    Ok(CidrEntry {
        addr,
        prefix_len: prefix_len as u8,
    })
}

impl RecursionAcl {
    /// Parse an ACL from a list of entries (e.g., ["127.0.0.0/8", "::1/128", "10.0.0.0/8"]).
    ///
    /// Every entry must parse. A rejected entry is an error, never skipped,
    /// so the ACL is always exactly the list the operator wrote.
    pub fn parse(cidrs: &[String]) -> anyhow::Result<Self> {
        let mut entries = Vec::with_capacity(cidrs.len());
        let mut errors = Vec::new();
        for raw in cidrs {
            match parse_entry(raw.trim()) {
                Ok(e) => entries.push(e),
                Err(why) => errors.push(format!("\"{raw}\": {why}")),
            }
        }
        if !errors.is_empty() {
            anyhow::bail!(
                "invalid security.allow_recursion entr{}: {}",
                if errors.len() == 1 { "y" } else { "ies" },
                errors.join("; ")
            );
        }
        Ok(Self { entries })
    }

    /// Allow every source (`0.0.0.0/0`, `::/0`): for tests that exercise
    /// recursion without an ACL in the way.
    #[cfg(test)]
    pub fn allow_all() -> Self {
        Self::parse(&["0.0.0.0/0".to_string(), "::/0".to_string()]).expect("valid CIDRs")
    }

    /// Check if a source IP is allowed to use recursion: only if it
    /// matches an entry. An empty ACL denies everyone.
    #[inline]
    pub fn is_allowed(&self, ip: IpAddr) -> bool {
        let ip = canonicalize_ip(ip);
        self.entries.iter().any(|e| e.contains(ip))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, Ipv6Addr};

    #[test]
    fn test_empty_acl_denies_all() {
        let acl = RecursionAcl::default();
        assert!(!acl.is_allowed(IpAddr::V4(Ipv4Addr::new(1, 2, 3, 4))));
        assert!(!acl.is_allowed(IpAddr::V6(Ipv6Addr::LOCALHOST)));
    }

    #[test]
    fn test_cidr_matching() {
        let acl = RecursionAcl::parse(&[
            "10.0.0.0/8".to_string(),
            "192.168.1.0/24".to_string(),
            "::1/128".to_string(),
        ])
        .unwrap();

        // Allowed
        assert!(acl.is_allowed(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1))));
        assert!(acl.is_allowed(IpAddr::V4(Ipv4Addr::new(10, 255, 255, 255))));
        assert!(acl.is_allowed(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 100))));
        assert!(acl.is_allowed(IpAddr::V6(Ipv6Addr::LOCALHOST)));

        // Denied
        assert!(!acl.is_allowed(IpAddr::V4(Ipv4Addr::new(11, 0, 0, 1))));
        assert!(!acl.is_allowed(IpAddr::V4(Ipv4Addr::new(192, 168, 2, 1))));
        assert!(!acl.is_allowed(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8))));
    }

    #[test]
    fn test_host_entry() {
        let acl = RecursionAcl::parse(&["127.0.0.1".to_string()]).unwrap();
        assert!(acl.is_allowed(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1))));
        assert!(!acl.is_allowed(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 2))));
    }

    #[test]
    fn test_ipv6_cidr() {
        let acl = RecursionAcl::parse(&["fd00::/8".to_string()]).unwrap();
        assert!(acl.is_allowed("fd00::1".parse().unwrap()));
        assert!(acl.is_allowed("fdff::1".parse().unwrap()));
        assert!(!acl.is_allowed("fe80::1".parse().unwrap()));
    }

    fn parse_one(s: &str) -> anyhow::Result<RecursionAcl> {
        RecursionAcl::parse(&[s.to_string()])
    }

    /// GHSA-wq5g-mvxf-48gr: every entry that used to be dropped silently
    /// (leaving an empty, allow-all ACL) must now be a hard error.
    #[test]
    fn unparseable_entries_are_errors_not_open() {
        for bad in [
            "localhost",
            "localnets",
            "10.0.0.0/8 # lan",
            "10.0.0.0/8;",
            "10.0.0.0/255.0.255.0",
            "10.0.0.0/33",
            "10.0.0.0/256",
            "::/129",
            "fd00::/300",
            "10.0.0.0/+8",
            "10.0.0.0/",
            "10.0.0.0/0",
            "10.0.0.0/0.0.0.0",
            "10.1.2.3/0",
            "fd00::/0",
            "::ffff:10.0.0.0/64",
            "::ffff:10.0.0.0/96",
            "::ffff:10.1.2.3/96",
            "fd00::/255.0.0.0",
            "fd00::/ffff::",
            "not-an-ip",
            "",
        ] {
            assert!(parse_one(bad).is_err(), "{bad:?} should be rejected");
        }
    }

    #[test]
    fn one_bad_entry_fails_the_whole_list() {
        let err = RecursionAcl::parse(&["10.0.0.0/8".to_string(), "localhost".to_string()])
            .unwrap_err()
            .to_string();
        assert!(err.contains("localhost"), "{err}");
    }

    #[test]
    fn dotted_netmask_is_accepted() {
        let acl = parse_one("10.0.0.0/255.0.0.0").unwrap();
        assert!(acl.is_allowed(IpAddr::V4(Ipv4Addr::new(10, 9, 9, 9))));
        assert!(!acl.is_allowed(IpAddr::V4(Ipv4Addr::new(11, 0, 0, 1))));
    }

    #[test]
    fn surrounding_whitespace_is_ignored() {
        let acl = parse_one("  192.168.1.0/24 ").unwrap();
        assert!(acl.is_allowed(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 7))));
    }

    #[test]
    fn prefix_errors_name_the_range() {
        for bad in ["10.0.0.0/256", "fd00::/300"] {
            let err = parse_one(bad).unwrap_err().to_string();
            assert!(err.contains("exceeds"), "{bad}: {err}");
        }
    }

    #[test]
    fn explicit_any_is_accepted() {
        let acl = RecursionAcl::parse(&["0.0.0.0/0".to_string(), "::/0".to_string()]).unwrap();
        assert!(acl.is_allowed(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8))));
        assert!(acl.is_allowed("2001:db8::1".parse().unwrap()));
    }

    #[test]
    fn netmask_boundaries() {
        assert!(parse_one("0.0.0.0/0.0.0.0").is_ok());
        let host = parse_one("10.1.2.3/255.255.255.255").unwrap();
        assert!(host.is_allowed(IpAddr::V4(Ipv4Addr::new(10, 1, 2, 3))));
        assert!(!host.is_allowed(IpAddr::V4(Ipv4Addr::new(10, 1, 2, 4))));
        // Leading zeros are digits: "08" is /8.
        assert!(parse_one("10.0.0.0/08").is_ok());
    }

    #[test]
    fn ipv4_mapped_entries_match_v4_and_mapped_sources() {
        for entry in ["::ffff:10.0.0.0/104", "::ffff:10.0.0.1"] {
            let acl = parse_one(entry).unwrap();
            assert!(
                acl.is_allowed(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1))),
                "{entry}"
            );
            assert!(
                acl.is_allowed("::ffff:10.0.0.1".parse().unwrap()),
                "{entry}"
            );
            assert!(
                !acl.is_allowed(IpAddr::V4(Ipv4Addr::new(11, 0, 0, 1))),
                "{entry}"
            );
        }
    }

    #[test]
    fn every_bad_entry_is_reported() {
        let err = RecursionAcl::parse(&[
            "localhost".to_string(),
            "10.0.0.0/8".to_string(),
            "10.0.0.0/33".to_string(),
        ])
        .unwrap_err()
        .to_string();
        assert!(
            err.contains("localhost") && err.contains("10.0.0.0/33"),
            "{err}"
        );
    }

    #[test]
    fn huge_prefix_is_reported_as_written() {
        let err = parse_one("10.0.0.0/99999999999999999999")
            .unwrap_err()
            .to_string();
        assert!(err.contains("99999999999999999999 exceeds 32"), "{err}");
    }

    #[test]
    fn mapped_any_is_accepted_as_explicit_any() {
        let acl = parse_one("::ffff:0.0.0.0/96").unwrap();
        assert!(acl.is_allowed(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8))));
    }
}
