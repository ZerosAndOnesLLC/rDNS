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

/// Access control list for recursion.
/// If the ACL is empty, all sources are allowed (open resolver — not recommended).
/// If populated, only matching source IPs may use recursion.
#[derive(Debug, Clone, Default)]
pub struct RecursionAcl {
    entries: Vec<CidrEntry>,
}

/// Parse one ACL entry: an address (`10.0.0.1`, `::1`), CIDR
/// (`10.0.0.0/8`, `fd00::/8`) or IPv4 address with a dotted netmask
/// (`10.0.0.0/255.0.0.0`).
fn parse_entry(s: &str) -> Result<CidrEntry, String> {
    let Some((addr_str, prefix_str)) = s.split_once('/') else {
        let addr: IpAddr = s.parse().map_err(|_| match s.to_ascii_lowercase().as_str() {
            "localhost" | "localnets" | "any" | "none" => format!(
                "named ACLs like \"{s}\" are not supported; list addresses or CIDRs (e.g. \"127.0.0.0/8\", \"::1/128\")"
            ),
            _ => "not an IP address or CIDR".to_string(),
        })?;
        let prefix_len = if addr.is_ipv4() { 32 } else { 128 };
        return Ok(CidrEntry { addr, prefix_len });
    };
    let addr: IpAddr = addr_str
        .parse()
        .map_err(|_| format!("\"{addr_str}\" is not an IP address"))?;
    let max_prefix: u8 = if addr.is_ipv4() { 32 } else { 128 };
    let prefix_len = if let Ok(p) = prefix_str.parse::<u8>() {
        p
    } else if let (IpAddr::V4(_), Ok(mask)) = (addr, prefix_str.parse::<std::net::Ipv4Addr>()) {
        let bits = u32::from(mask);
        // A netmask must be contiguous ones followed by zeros.
        if bits.leading_ones() + bits.trailing_zeros() != 32 {
            return Err(format!("\"{prefix_str}\" is not a contiguous netmask"));
        }
        bits.leading_ones() as u8
    } else {
        return Err(format!(
            "\"{prefix_str}\" is not a prefix length or netmask"
        ));
    };
    if prefix_len > max_prefix {
        return Err(format!(
            "prefix length {prefix_len} exceeds {max_prefix} for this address family"
        ));
    }
    Ok(CidrEntry { addr, prefix_len })
}

impl RecursionAcl {
    /// Parse an ACL from a list of entries (e.g., ["127.0.0.0/8", "::1/128", "10.0.0.0/8"]).
    ///
    /// Every entry must parse. A rejected entry is an error, never skipped:
    /// skipping could leave the list empty, and an empty ACL allows every
    /// source.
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

    /// Check if a source IP is allowed to use recursion.
    /// Returns `true` if the ACL is empty (allow all) or if the IP matches any entry.
    #[inline]
    pub fn is_allowed(&self, ip: IpAddr) -> bool {
        if self.entries.is_empty() {
            return true;
        }
        let ip = canonicalize_ip(ip);
        self.entries.iter().any(|e| e.contains(ip))
    }

    /// Whether the ACL has any entries configured.
    pub fn is_configured(&self) -> bool {
        !self.entries.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, Ipv6Addr};

    #[test]
    fn test_empty_acl_allows_all() {
        let acl = RecursionAcl::default();
        assert!(acl.is_allowed(IpAddr::V4(Ipv4Addr::new(1, 2, 3, 4))));
        assert!(acl.is_allowed(IpAddr::V6(Ipv6Addr::LOCALHOST)));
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
            "::/129",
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
}
