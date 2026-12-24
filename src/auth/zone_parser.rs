use crate::auth::zone::Zone;
use crate::dnssec::records::Ds;
use crate::dnssec::trust_anchor::parse_hex;
use crate::protocol::name::DnsName;
use crate::protocol::rdata::{CaaData, RData, SoaData, SrvData};
use crate::protocol::record::{RecordClass, RecordType, ResourceRecord};
use std::net::{Ipv4Addr, Ipv6Addr};
use std::path::Path;

#[derive(Debug, thiserror::Error)]
pub enum ParseError {
    #[error("IO error: {0}")]
    Io(#[from] std::io::Error),

    #[error("line {line}: {message}")]
    Syntax { line: usize, message: String },

    #[error("line {line}: included file {path}: {source}")]
    Include {
        line: usize,
        path: String,
        source: Box<ParseError>,
    },

    #[error("$INCLUDE nested too deeply (does a file include itself?)")]
    IncludeDepth,

    #[error("no SOA record found in zone file")]
    NoSoa,
}

/// Parse an RFC 1035 zone file into a Zone. `$INCLUDE` paths are relative to
/// the directory of the file they are in.
pub fn parse_zone_file(path: &Path, origin: &DnsName) -> Result<Zone, ParseError> {
    let content = std::fs::read_to_string(path)?;
    Loader::load(&content, origin, Some(path))?.into_zone(origin)
}

/// Parse a zone file from a string. `$INCLUDE` is an error.
#[cfg(test)]
pub fn parse_zone_str(content: &str, origin: &DnsName) -> Result<Zone, ParseError> {
    Loader::load(content, origin, None)?.into_zone(origin)
}

/// The first few line numbers, and how many more there are.
fn line_list(lines: &[String]) -> String {
    const SHOWN: usize = 5;
    let mut list = lines[..lines.len().min(SHOWN)].join(", ");
    if lines.len() > SHOWN {
        list += &format!(" and {} more", lines.len() - SHOWN);
    }
    list
}

/// How deep `$INCLUDE`s can nest. Also what stops a file including itself.
const MAX_INCLUDE_DEPTH: usize = 10;

/// What reading a zone file and the files it includes builds up.
struct Loader {
    default_ttl: u32,
    /// The owner name a line without one belongs to.
    last_name: DnsName,
    records: Vec<ResourceRecord>,
    soa: Option<(SoaData, u32)>,
    /// Lines whose owner name may be a misread continuation line (see
    /// [`is_lookalike_owner`]): `12`, or `hosts.inc:12` in an included file.
    lookalikes: Vec<String>,
    /// Lines with DNSSEC records that were left out.
    skipped: Vec<String>,
}

impl Loader {
    fn load(content: &str, origin: &DnsName, file: Option<&Path>) -> Result<Self, ParseError> {
        let mut loader = Self {
            default_ttl: 3600,
            last_name: origin.clone(),
            records: Vec::new(),
            soa: None,
            lookalikes: Vec::new(),
            skipped: Vec::new(),
        };
        loader.read(content, origin, file, 0)?;
        Ok(loader)
    }

    fn into_zone(self, origin: &DnsName) -> Result<Zone, ParseError> {
        if !self.lookalikes.is_empty() {
            tracing::warn!(
                zone = %origin,
                count = self.lookalikes.len(),
                lines = %line_list(&self.lookalikes),
                "Zone file lines start with a class or TTL (such as IN or 300), read as a host name; to continue the previous name, start the line with a space"
            );
        }
        if !self.skipped.is_empty() {
            tracing::error!(
                zone = %origin,
                count = self.skipped.len(),
                lines = %line_list(&self.skipped),
                "Zone file has DNSKEY, RRSIG, NSEC or NSEC3 records, which were left out: rDNS can't serve signed zones. If the parent zone has a DS record for this zone, validating resolvers will reject its answers"
            );
        }
        let (soa_data, soa_ttl) = self.soa.ok_or(ParseError::NoSoa)?;
        let mut zone = Zone::new(origin.clone(), soa_data, soa_ttl);
        for rr in self.records {
            let _ = zone.add_record(rr);
        }
        Ok(zone)
    }

    /// Read one file, `depth` includes below the zone file itself.
    fn read(
        &mut self,
        content: &str,
        origin: &DnsName,
        file: Option<&Path>,
        depth: usize,
    ) -> Result<(), ParseError> {
        let mut current_origin = origin.clone();
        // How a line of this file is named in the log.
        let location = |line: usize| match file {
            Some(file) if depth > 0 => format!("{}:{line}", file.display()),
            _ => line.to_string(),
        };

        for (line_num, line) in logical_lines(content)? {
            let line = line.as_str();
            let syntax = |message: String| ParseError::Syntax {
                line: line_num,
                message,
            };
            let tokens: Vec<&str> = line.split_whitespace().collect();
            if tokens.is_empty() {
                continue;
            }

            // Directives start in the first column.
            if line.starts_with('$') {
                match tokens[0].to_ascii_uppercase().as_str() {
                    "$ORIGIN" => {
                        let name = tokens
                            .get(1)
                            .ok_or_else(|| syntax("$ORIGIN requires a domain name".into()))?;
                        current_origin = resolve_name(name, &current_origin).map_err(syntax)?;
                    }
                    "$TTL" => {
                        let ttl = tokens
                            .get(1)
                            .ok_or_else(|| syntax("$TTL requires a value".into()))?;
                        self.default_ttl =
                            parse_ttl(ttl).map_err(|e| syntax(format!("invalid TTL: {e}")))?;
                    }
                    "$INCLUDE" => {
                        let (path, name) =
                            parse_include(&line[tokens[0].len()..]).map_err(syntax)?;
                        let included_origin = match name {
                            Some(name) => resolve_name(name, &current_origin).map_err(syntax)?,
                            None => current_origin.clone(),
                        };
                        self.include(path, &included_origin, file, depth)
                            .map_err(|source| ParseError::Include {
                                line: line_num,
                                path: path.to_string(),
                                source: Box::new(source),
                            })?;
                    }
                    _ => return Err(syntax(format!("unsupported directive: {}", tokens[0]))),
                }
                continue;
            }

            // Where the line starts decides whether it has an owner name.
            let indented = line.starts_with(char::is_whitespace);
            let (name, ttl, rclass, rtype, rdata_tokens) = parse_rr_tokens(
                &tokens,
                indented,
                &self.last_name,
                &current_origin,
                self.default_ttl,
                line_num,
            )?;
            if !indented && is_lookalike_owner(&tokens, &current_origin) {
                self.lookalikes.push(location(line_num));
            }

            self.last_name = name.clone();

            if matches!(
                rtype,
                RecordType::DNSKEY | RecordType::RRSIG | RecordType::NSEC | RecordType::NSEC3
            ) {
                self.skipped.push(location(line_num));
                continue;
            }

            let rdata = parse_rdata(rtype, &rdata_tokens, &current_origin).map_err(|e| {
                syntax(format!(
                    "invalid rdata for {}: {}{}",
                    rtype,
                    e,
                    continuation_hint(indented, tokens[0])
                ))
            })?;

            // Capture SOA
            if rtype == RecordType::SOA
                && let RData::SOA(ref soa_data) = rdata
            {
                self.soa = Some((soa_data.clone(), ttl));
            }

            self.records.push(ResourceRecord {
                name,
                rtype,
                rclass,
                ttl,
                rdata,
            });
        }
        Ok(())
    }

    /// Read an included file. It starts with the current owner name, which
    /// is restored afterwards; a `$TTL` in it stays in effect (as in BIND).
    fn include(
        &mut self,
        path: &str,
        origin: &DnsName,
        from: Option<&Path>,
        depth: usize,
    ) -> Result<(), ParseError> {
        if depth >= MAX_INCLUDE_DEPTH {
            return Err(ParseError::IncludeDepth);
        }
        let dir = from
            .and_then(Path::parent)
            .ok_or_else(|| std::io::Error::other("only possible in a zone file on disk"))?;
        let path = dir.join(path);
        let content = std::fs::read_to_string(&path)?;
        let last_name = self.last_name.clone();
        self.read(&content, origin, Some(&path), depth + 1)?;
        self.last_name = last_name;
        Ok(())
    }
}

/// The arguments of `$INCLUDE`: a file name, in quotes if it has spaces, and
/// optionally the origin to read it with.
fn parse_include(args: &str) -> Result<(&str, Option<&str>), String> {
    let args = args.trim();
    let (path, rest) = match args.strip_prefix('"') {
        Some(quoted) => quoted
            .split_once('"')
            .ok_or("$INCLUDE file name has no closing quote")?,
        None => args.split_once(char::is_whitespace).unwrap_or((args, "")),
    };
    if path.is_empty() {
        return Err("$INCLUDE requires a file name".into());
    }
    let mut rest = rest.split_whitespace();
    let origin = rest.next();
    if rest.next().is_some() {
        return Err("$INCLUDE takes a file name and an origin, nothing more".into());
    }
    Ok((path, origin))
}

/// Split zone content into logical records, returned with the 1-indexed line
/// each record starts on. Comments are stripped and parenthesized groups
/// (RFC 1035 §5.1) are joined onto one line. `;`, `(` and `)` inside quoted
/// strings are literal, so TXT data such as `"v=DKIM1; k=rsa"` survives.
fn logical_lines(content: &str) -> Result<Vec<(usize, String)>, ParseError> {
    let mut out = Vec::new();
    let mut buf = String::new();
    let mut start_line = 0;
    let mut depth = 0usize;

    for (idx, raw_line) in content.lines().enumerate() {
        let line_num = idx + 1;
        if depth == 0 {
            start_line = line_num;
        } else {
            buf.push(' ');
        }

        let mut in_quotes = false;
        let mut escaped = false;
        for ch in raw_line.chars() {
            if escaped {
                buf.push(ch);
                escaped = false;
                continue;
            }
            match ch {
                '\\' => {
                    buf.push(ch);
                    escaped = true;
                }
                '"' => {
                    buf.push(ch);
                    in_quotes = !in_quotes;
                }
                ';' if !in_quotes => break,
                '(' if !in_quotes => {
                    depth += 1;
                    buf.push(' ');
                }
                ')' if !in_quotes => {
                    depth = depth.checked_sub(1).ok_or_else(|| ParseError::Syntax {
                        line: line_num,
                        message: "unmatched ')'".into(),
                    })?;
                    buf.push(' ');
                }
                _ => buf.push(ch),
            }
        }

        if depth == 0 {
            let line = buf.trim_end();
            if !line.trim_start().is_empty() {
                out.push((start_line, line.to_string()));
            }
            buf.clear();
        }
    }

    if depth > 0 {
        return Err(ParseError::Syntax {
            line: start_line,
            message: "unclosed '('".into(),
        });
    }

    Ok(out)
}

/// Parse RR tokens into components: (name, ttl, class, type, rdata_tokens)
///
/// A line that starts in the first column starts with the owner name,
/// whatever it looks like (RFC 1035 §5.1): `10 IN PTR ...` and `mx IN A ...`
/// are records for hosts called "10" and "mx". An `indented` line belongs to
/// the previous name, unless its first token can only be a name.
fn parse_rr_tokens<'a>(
    tokens: &'a [&'a str],
    indented: bool,
    last_name: &DnsName,
    origin: &DnsName,
    default_ttl: u32,
    line_num: usize,
) -> Result<(DnsName, u32, RecordClass, RecordType, Vec<&'a str>), ParseError> {
    let mut idx = 0;

    // Determine name
    let name = if indented && (is_rr_type(tokens[0]) || is_class(tokens[0]) || is_ttl(tokens[0])) {
        // No name field — continuation of previous name
        last_name.clone()
    } else {
        idx += 1;
        resolve_name(tokens[0], origin).map_err(|message| ParseError::Syntax {
            line: line_num,
            message,
        })?
    };

    // Parse optional TTL and class (can appear in either order)
    let mut ttl = default_ttl;
    let mut rclass = RecordClass::IN;

    // Try TTL then class, or class then TTL
    if idx < tokens.len()
        && let Ok(t) = parse_ttl(tokens[idx])
    {
        ttl = t;
        idx += 1;
    }
    if idx < tokens.len() && is_class(tokens[idx]) {
        rclass = parse_class(tokens[idx]);
        idx += 1;
    }
    if idx < tokens.len()
        && let Ok(t) = parse_ttl(tokens[idx])
        && ttl == default_ttl
    {
        // Only override if we haven't already parsed a TTL
        ttl = t;
        idx += 1;
    }

    // Record type
    if idx >= tokens.len() {
        return Err(ParseError::Syntax {
            line: line_num,
            message: format!(
                "missing record type{}",
                continuation_hint(indented, tokens[0])
            ),
        });
    }

    let rtype = parse_record_type(tokens[idx]).ok_or_else(|| ParseError::Syntax {
        line: line_num,
        message: format!(
            "unknown record type: {}{}",
            tokens[idx],
            continuation_hint(indented, tokens[0])
        ),
    })?;
    idx += 1;

    let rdata_tokens = tokens[idx..].to_vec();

    Ok((name, ttl, rclass, rtype, rdata_tokens))
}

/// Added to the error for a line that can't be read: one starting with a
/// record type in the first column was probably meant to be indented.
fn continuation_hint(indented: bool, first: &str) -> String {
    if indented || !is_rr_type(first) {
        return String::new();
    }
    format!(
        " (the line starts with {first:?}, read as a host name; to continue the previous name, start it with a space)"
    )
}

/// Whether the owner name of a line starting in the first column could be
/// the class or TTL of a continuation line that lost its indentation:
/// `IN A ...`, `300 IN A ...`. Not when a class follows a class (`in IN A`),
/// nor for numbers in a reverse zone, where they are the usual names.
fn is_lookalike_owner(tokens: &[&str], origin: &DnsName) -> bool {
    let first = tokens[0];
    (is_class(first) && !tokens.get(1).is_some_and(|t| is_class(t)))
        || (is_ttl(first) && !is_reverse(origin))
}

/// Parse RDATA from tokens based on record type.
fn parse_rdata(rtype: RecordType, tokens: &[&str], origin: &DnsName) -> Result<RData, String> {
    match rtype {
        RecordType::A => {
            if tokens.is_empty() {
                return Err("missing IP address".into());
            }
            let ip: Ipv4Addr = tokens[0].parse().map_err(|e| format!("{}", e))?;
            Ok(RData::A(ip))
        }
        RecordType::AAAA => {
            if tokens.is_empty() {
                return Err("missing IPv6 address".into());
            }
            let ip: Ipv6Addr = tokens[0].parse().map_err(|e| format!("{}", e))?;
            Ok(RData::AAAA(ip))
        }
        RecordType::NS => {
            if tokens.is_empty() {
                return Err("missing nameserver".into());
            }
            let name = resolve_name(tokens[0], origin)?;
            Ok(RData::NS(name))
        }
        RecordType::CNAME => {
            if tokens.is_empty() {
                return Err("missing canonical name".into());
            }
            let name = resolve_name(tokens[0], origin)?;
            Ok(RData::CNAME(name))
        }
        RecordType::PTR => {
            if tokens.is_empty() {
                return Err("missing pointer name".into());
            }
            let name = resolve_name(tokens[0], origin)?;
            Ok(RData::PTR(name))
        }
        RecordType::MX => {
            if tokens.len() < 2 {
                return Err("MX requires preference and exchange".into());
            }
            let preference: u16 = tokens[0].parse().map_err(|e| format!("{}", e))?;
            let exchange = resolve_name(tokens[1], origin)?;
            Ok(RData::MX {
                preference,
                exchange,
            })
        }
        RecordType::SOA => {
            if tokens.len() < 7 {
                return Err("SOA requires mname rname serial refresh retry expire minimum".into());
            }
            let mname = resolve_name(tokens[0], origin)?;
            let rname = resolve_name(tokens[1], origin)?;
            let serial: u32 = tokens[2].parse().map_err(|e| format!("{}", e))?;
            let refresh: u32 = parse_ttl(tokens[3]).map_err(|e| e.to_string())?;
            let retry: u32 = parse_ttl(tokens[4]).map_err(|e| e.to_string())?;
            let expire: u32 = parse_ttl(tokens[5]).map_err(|e| e.to_string())?;
            let minimum: u32 = parse_ttl(tokens[6]).map_err(|e| e.to_string())?;
            Ok(RData::SOA(SoaData {
                mname,
                rname,
                serial,
                refresh,
                retry,
                expire,
                minimum,
            }))
        }
        RecordType::TXT => {
            if tokens.is_empty() {
                return Err("missing text".into());
            }
            // Join all remaining tokens and handle quoted strings
            let text = tokens.join(" ");
            let data = parse_txt_rdata(&text)?;
            Ok(RData::TXT(data))
        }
        RecordType::SRV => {
            if tokens.len() < 4 {
                return Err("SRV requires priority weight port target".into());
            }
            let priority: u16 = tokens[0].parse().map_err(|e| format!("{}", e))?;
            let weight: u16 = tokens[1].parse().map_err(|e| format!("{}", e))?;
            let port: u16 = tokens[2].parse().map_err(|e| format!("{}", e))?;
            let target = resolve_name(tokens[3], origin)?;
            Ok(RData::SRV(SrvData {
                priority,
                weight,
                port,
                target,
            }))
        }
        RecordType::CAA => {
            if tokens.len() < 3 {
                return Err("CAA requires flags tag value".into());
            }
            let flags: u8 = tokens[0].parse().map_err(|e| format!("{}", e))?;
            let tag = tokens[1].to_string();
            let value = tokens[2..].join(" ");
            let value = value.trim_matches('"').as_bytes().to_vec();
            Ok(RData::CAA(CaaData { flags, tag, value }))
        }
        RecordType::DS => {
            if tokens.len() < 4 {
                return Err("DS requires key-tag algorithm digest-type digest".into());
            }
            let key_tag: u16 = tokens[0].parse().map_err(|e| format!("key tag: {e}"))?;
            let algorithm: u8 = tokens[1].parse().map_err(|e| format!("algorithm: {e}"))?;
            let digest_type: u8 = tokens[2].parse().map_err(|e| format!("digest type: {e}"))?;
            let mut data = key_tag.to_be_bytes().to_vec();
            data.extend([algorithm, digest_type]);
            data.extend(parse_hex(&tokens[3..].concat()).ok_or("digest is not hexadecimal")?);
            Ds::parse(&data).map_err(|e| e.to_string())?;
            Ok(RData::Raw {
                type_code: u16::from(rtype),
                data,
            })
        }
        _ => Err("not supported in zone files".into()),
    }
}

/// Parse TXT record data, handling quoted strings.
fn parse_txt_rdata(text: &str) -> Result<Vec<Vec<u8>>, String> {
    let mut strings = Vec::new();
    let mut current = Vec::new();
    let mut in_quotes = false;
    let mut escaped = false;

    for ch in text.chars() {
        if escaped {
            current.push(ch as u8);
            escaped = false;
            continue;
        }
        match ch {
            '\\' => escaped = true,
            '"' => in_quotes = !in_quotes,
            ' ' | '\t' if !in_quotes => {
                if !current.is_empty() {
                    strings.push(current.clone());
                    current.clear();
                }
            }
            _ => current.push(ch as u8),
        }
    }
    if !current.is_empty() {
        strings.push(current);
    }

    if strings.is_empty() {
        strings.push(Vec::new());
    }

    Ok(strings)
}

/// Resolve a name relative to the origin. Names ending with "." are absolute.
fn resolve_name(name: &str, origin: &DnsName) -> Result<DnsName, String> {
    if name == "@" {
        return Ok(origin.clone());
    }
    let full = if name.ends_with('.') {
        name.to_string()
    } else if origin.labels().is_empty() {
        format!("{name}.")
    } else {
        format!("{name}.{}", origin.to_dotted())
    };
    DnsName::from_str(&full).map_err(|e| format!("invalid name '{full}': {e}"))
}

fn is_rr_type(s: &str) -> bool {
    parse_record_type(s).is_some()
}

/// Whether a token can be a TTL: `300`, `1h30m`.
fn is_ttl(s: &str) -> bool {
    parse_ttl(s).is_ok()
}

/// Whether `origin` is in a reverse-mapping zone, where numeric owner names
/// are normal.
fn is_reverse(origin: &DnsName) -> bool {
    origin
        .labels()
        .iter()
        .last()
        .is_some_and(|l| l.eq_ignore_ascii_case(b"arpa"))
}

fn is_class(s: &str) -> bool {
    matches!(s.to_uppercase().as_str(), "IN" | "CH" | "HS" | "ANY")
}

fn parse_class(s: &str) -> RecordClass {
    match s.to_uppercase().as_str() {
        "IN" => RecordClass::IN,
        "CH" => RecordClass::CH,
        "HS" => RecordClass::HS,
        "ANY" => RecordClass::ANY,
        _ => RecordClass::IN,
    }
}

fn parse_record_type(s: &str) -> Option<RecordType> {
    match s.to_uppercase().as_str() {
        "A" => Some(RecordType::A),
        "AAAA" => Some(RecordType::AAAA),
        "NS" => Some(RecordType::NS),
        "CNAME" => Some(RecordType::CNAME),
        "SOA" => Some(RecordType::SOA),
        "PTR" => Some(RecordType::PTR),
        "MX" => Some(RecordType::MX),
        "TXT" => Some(RecordType::TXT),
        "SRV" => Some(RecordType::SRV),
        "CAA" => Some(RecordType::CAA),
        "DS" => Some(RecordType::DS),
        "DNSKEY" => Some(RecordType::DNSKEY),
        "RRSIG" => Some(RecordType::RRSIG),
        "NSEC" => Some(RecordType::NSEC),
        "NSEC3" => Some(RecordType::NSEC3),
        _ => None,
    }
}

/// Parse a TTL value (supports bare seconds and BIND-style suffixes: 1h, 30m, etc.)
fn parse_ttl(s: &str) -> Result<u32, String> {
    const MAX_TTL: u32 = 604800; // 1 week

    // Not a bare unit: "DS" is a record type and "HS" a class.
    if !s.starts_with(|c: char| c.is_ascii_digit()) {
        return Err(format!("'{s}' is not a number"));
    }
    if let Ok(n) = s.parse::<u32>() {
        return Ok(n.min(MAX_TTL));
    }

    let mut total: u32 = 0;
    let mut current: u32 = 0;

    for ch in s.chars() {
        if ch.is_ascii_digit() {
            current = current
                .checked_mul(10)
                .and_then(|v| v.checked_add(ch.to_digit(10).unwrap()))
                .ok_or_else(|| format!("TTL value overflow in '{}'", s))?;
        } else {
            let multiplier: u32 = match ch.to_ascii_lowercase() {
                's' => 1,
                'm' => 60,
                'h' => 3600,
                'd' => 86400,
                'w' => 604800,
                _ => return Err(format!("invalid TTL suffix: {}", ch)),
            };
            let product = current
                .checked_mul(multiplier)
                .ok_or_else(|| format!("TTL value overflow in '{}'", s))?;
            total = total
                .checked_add(product)
                .ok_or_else(|| format!("TTL value overflow in '{}'", s))?;
            current = 0;
        }
    }
    total = total
        .checked_add(current)
        .ok_or_else(|| format!("TTL value overflow in '{}'", s))?;

    Ok(total.min(MAX_TTL))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_ttl_plain() {
        assert_eq!(parse_ttl("300").unwrap(), 300);
        assert_eq!(parse_ttl("86400").unwrap(), 86400);
    }

    #[test]
    fn test_parse_ttl_suffixes() {
        assert_eq!(parse_ttl("1h").unwrap(), 3600);
        assert_eq!(parse_ttl("30m").unwrap(), 1800);
        assert_eq!(parse_ttl("1d").unwrap(), 86400);
        assert_eq!(parse_ttl("1w").unwrap(), 604800);
        assert_eq!(parse_ttl("1h30m").unwrap(), 5400);
    }

    #[test]
    fn test_parse_simple_zone() {
        let zone_content = r#"
$TTL 3600
@   IN  SOA ns1.example.com. admin.example.com. 2024010101 3600 900 604800 300
@   IN  NS  ns1.example.com.
@   IN  NS  ns2.example.com.
@   IN  A   93.184.216.34
www IN  A   93.184.216.34
@   IN  MX  10 mail.example.com.
mail IN A   93.184.216.35
@   IN  TXT "v=spf1 include:_spf.example.com ~all"
"#;
        let origin = DnsName::from_str("example.com").unwrap();
        let zone = parse_zone_str(zone_content, &origin).unwrap();

        assert_eq!(zone.origin, origin);
        assert_eq!(zone.soa.serial, 2024010101);

        // Check A record at apex
        let apex_a = zone.lookup(&origin, RecordType::A);
        assert!(apex_a.is_some());

        // Check www A record
        let www = DnsName::from_str("www.example.com").unwrap();
        let www_a = zone.lookup(&www, RecordType::A);
        assert!(www_a.is_some());

        // Check MX record
        let mx = zone.lookup(&origin, RecordType::MX);
        assert!(mx.is_some());

        // Check NS records
        let ns = zone.lookup(&origin, RecordType::NS);
        assert!(ns.is_some());
        assert_eq!(ns.unwrap().records.len(), 2);
    }

    #[test]
    fn test_parse_zone_with_origin_directive() {
        let zone_content = r#"
$ORIGIN example.com.
$TTL 300
@   SOA ns1 admin 1 3600 900 604800 300
@   NS  ns1
ns1 A   192.0.2.1
"#;
        let origin = DnsName::from_str("example.com").unwrap();
        let zone = parse_zone_str(zone_content, &origin).unwrap();

        let ns1 = DnsName::from_str("ns1.example.com").unwrap();
        assert!(zone.lookup(&ns1, RecordType::A).is_some());
    }

    fn a_at(zone: &Zone, name: &str) -> Vec<Ipv4Addr> {
        let name = DnsName::from_str(name).unwrap();
        zone.lookup(&name, RecordType::A).map_or(vec![], |rs| {
            rs.records
                .iter()
                .map(|rr| match rr.rdata {
                    RData::A(ip) => ip,
                    ref other => panic!("{other:?}"),
                })
                .collect()
        })
    }

    /// RFC 1035 §5.1: a line starting in the first column starts with the
    /// owner name, even if it could be a TTL, a class or a type.
    #[test]
    fn owner_names_that_look_like_other_fields() {
        let names = ["a", "mx", "NS", "txt", "in", "any", "10", "1h", "0"];
        let mut content = String::from("@ IN SOA ns1 admin 1 3600 900 604800 300\n");
        for (i, name) in names.iter().enumerate() {
            content += &format!("{name} IN A 192.0.2.{i}\n");
            content += &format!("{name} 600 A 198.51.100.{i}\n");
            content += &format!("{name}\tA\t203.0.113.{i}\n");
        }
        let origin = DnsName::from_str("example.com").unwrap();
        let zone = parse_zone_str(&content, &origin).unwrap();
        for (i, name) in names.iter().enumerate() {
            let i = i as u8;
            assert_eq!(
                a_at(&zone, &format!("{name}.example.com")),
                [
                    Ipv4Addr::new(192, 0, 2, i),
                    Ipv4Addr::new(198, 51, 100, i),
                    Ipv4Addr::new(203, 0, 113, i)
                ],
                "{name}"
            );
        }
        assert!(a_at(&zone, "example.com").is_empty());
    }

    #[test]
    fn reverse_zone_with_relative_numeric_owners() {
        let origin = DnsName::from_str("2.0.192.in-addr.arpa").unwrap();
        let zone = parse_zone_str(
            "$TTL 300\n@ IN SOA ns1.x.test. admin.x.test. 1 3600 900 604800 300\n\
             10 IN PTR ten.x.test.\n\
             11 3600 IN PTR eleven.x.test.\n",
            &origin,
        )
        .unwrap();
        for (owner, target, ttl) in [("10", "ten", 300), ("11", "eleven", 3600)] {
            let name = DnsName::from_str(&format!("{owner}.2.0.192.in-addr.arpa")).unwrap();
            let rr = &zone.lookup(&name, RecordType::PTR).unwrap().records[0];
            assert_eq!(rr.ttl, ttl);
            assert_eq!(
                rr.rdata,
                RData::PTR(DnsName::from_str(&format!("{target}.x.test")).unwrap())
            );
        }
        assert!(zone.lookup(&origin, RecordType::PTR).is_none());
    }

    /// Indented lines continue the previous name; one with a name of its
    /// own (a file indented as a whole) is accepted too.
    #[test]
    fn indented_lines() {
        let origin = DnsName::from_str("example.com").unwrap();
        let zone = parse_zone_str(
            "@ IN SOA ns1 admin 1 3600 900 604800 300\n\
             www IN A 192.0.2.1\n\
             \x20   IN A 192.0.2.2\n\
             \t600 IN A 192.0.2.3\n\
             \tA 192.0.2.4\n\
             \t1h IN A 192.0.2.7\n\
             \x20 api IN A 192.0.2.5\n\
             \x20 @ IN A 192.0.2.6\n",
            &origin,
        )
        .unwrap();
        let ip = |i| Ipv4Addr::new(192, 0, 2, i);
        assert_eq!(
            a_at(&zone, "www.example.com"),
            [ip(1), ip(2), ip(3), ip(4), ip(7)]
        );
        assert_eq!(a_at(&zone, "api.example.com"), [ip(5)]);
        assert_eq!(a_at(&zone, "example.com"), [ip(6)]);
    }

    #[test]
    fn txt_needs_a_string() {
        let origin = DnsName::from_str("example.com").unwrap();
        let parse = |rdata: &str| {
            parse_zone_str(
                &format!("@ IN SOA ns1 admin 1 3600 900 604800 300\nwww IN TXT {rdata}\n"),
                &origin,
            )
        };
        assert!(parse("").is_err());
        assert!(parse("\"\"").is_ok(), "an empty string is a string");
    }

    /// Owner names that may be a misread continuation line are reported, by
    /// line; those that can't be, or are normal, are not.
    #[test]
    fn lookalike_owners_are_reported() {
        let lines = |origin: &str, records: &str| {
            let origin = DnsName::from_str(origin).unwrap();
            let content = format!("@ IN SOA ns1 admin 1 3600 900 604800 300\n{records}");
            let loader = Loader::load(&content, &origin, None).unwrap();
            loader.lookalikes
        };
        let ptr = "10 IN PTR a.x.test.\n300 PTR b.x.test.\n";
        assert!(lines("2.0.192.in-addr.arpa", ptr).is_empty());
        assert!(lines("8.b.d.0.1.0.0.2.IP6.ARPA", ptr).is_empty());
        assert_eq!(lines("example.com", ptr), ["2", "3"]);
        assert_eq!(
            lines(
                "example.com",
                "www IN A 192.0.2.1\n\
                 IN A 192.0.2.1\n\
                 in 300 A 192.0.2.1\n\
                 1h IN A 192.0.2.1\n\
                 in IN A 192.0.2.1\n\
                 mx IN A 192.0.2.1\n\
                 \x20 IN A 192.0.2.1\n\
                 \x20 300 IN A 192.0.2.1\n"
            ),
            ["3", "4", "5"]
        );
    }

    #[test]
    fn lookalike_summary_counts_all_and_lists_the_first() {
        let list = |n: usize| line_list(&(1..=n).map(|i| i.to_string()).collect::<Vec<_>>());
        assert_eq!(list(1), "1");
        assert_eq!(list(5), "1, 2, 3, 4, 5");
        assert_eq!(list(7), "1, 2, 3, 4, 5 and 2 more");
    }

    /// `$ORIGIN` doesn't change what a blank owner means, and CRLF files
    /// read like others.
    #[test]
    fn blank_owner_after_origin_and_crlf() {
        let origin = DnsName::from_str("example.com").unwrap();
        let zone = parse_zone_str(
            "@ IN SOA ns1 admin 1 3600 900 604800 300\r\n\
             10 IN A 192.0.2.1\r\n\
             $ORIGIN sub.example.com.\r\n\
             \x20 IN A 192.0.2.2\r\n\
             mx IN A 192.0.2.3\r\n",
            &origin,
        )
        .unwrap();
        let ip = |i| Ipv4Addr::new(192, 0, 2, i);
        assert_eq!(a_at(&zone, "10.example.com"), [ip(1), ip(2)]);
        assert_eq!(a_at(&zone, "mx.sub.example.com"), [ip(3)]);
    }

    /// A temporary directory of zone files, removed on drop.
    struct ZoneDir(std::path::PathBuf);

    impl ZoneDir {
        fn new(test: &str, files: &[(&str, &str)]) -> Self {
            let dir = std::env::temp_dir().join(format!("rdns-{test}-{}", std::process::id()));
            for (file, content) in files {
                let path = dir.join(file);
                std::fs::create_dir_all(path.parent().unwrap()).unwrap();
                std::fs::write(path, content).unwrap();
            }
            Self(dir)
        }

        fn parse(&self) -> Result<Zone, ParseError> {
            let origin = DnsName::from_str("example.com").unwrap();
            parse_zone_file(&self.0.join("main.zone"), &origin)
        }
    }

    impl Drop for ZoneDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    const SOA: &str = "@ IN SOA ns1 admin 1 3600 900 604800 300\n";

    /// As BIND does: the included file starts with the current owner name
    /// and origin, both are restored after it, and a `$TTL` in it stays.
    #[test]
    fn include() {
        let dir = ZoneDir::new(
            "include",
            &[
                (
                    "main.zone",
                    &format!(
                        "$TTL 300\n{SOA}www IN A 192.0.2.1\n\
                         $INCLUDE sub/one.inc ; comment\n\
                         \x20 IN A 192.0.2.2\n\
                         after IN A 192.0.2.3\n\
                         $include \"with space.inc\" other\n\
                         last IN A 192.0.2.4\n"
                    ),
                ),
                (
                    "sub/one.inc",
                    "  IN A 192.0.2.10\n$ORIGIN deep.example.com.\nx IN A 192.0.2.11\n\
                     $TTL 777\n$INCLUDE two.inc\n",
                ),
                // Relative to the file that includes it.
                ("sub/two.inc", "two IN A 192.0.2.12\n"),
                ("with space.inc", "@ IN A 192.0.2.20\nh IN A 192.0.2.21\n"),
            ],
        );
        let zone = dir.parse().unwrap();
        let ip = |i| Ipv4Addr::new(192, 0, 2, i);
        for (name, want) in [
            ("www", vec![ip(1), ip(10), ip(2)]),
            ("x.deep", vec![ip(11)]),
            ("two.deep", vec![ip(12)]),
            ("after", vec![ip(3)]),
            ("other", vec![ip(20)]),
            ("h.other", vec![ip(21)]),
            ("last", vec![ip(4)]),
        ] {
            assert_eq!(a_at(&zone, &format!("{name}.example.com")), want, "{name}");
        }
        let after = DnsName::from_str("after.example.com").unwrap();
        assert_eq!(zone.lookup(&after, RecordType::A).unwrap().ttl, 777);
    }

    #[test]
    fn include_errors_name_the_file_and_line() {
        let error = |test: &str, files: &[(&str, &str)], line: &str| {
            let main = format!("{SOA}{line}\n");
            let mut files = files.to_vec();
            files.push(("main.zone", &main));
            ZoneDir::new(test, &files).parse().unwrap_err().to_string()
        };
        let e = error("inc-missing", &[], "$INCLUDE nope.inc");
        assert!(e.contains("line 2") && e.contains("nope.inc"), "{e}");
        let e = error(
            "inc-bad",
            &[("bad.inc", "a IN A 192.0.2.1\nb IN A x\n")],
            "$INCLUDE bad.inc",
        );
        assert!(
            e.contains("line 2: ") && e.contains("bad.inc") && e.contains(": line 2: invalid"),
            "{e}"
        );
        let e = error("inc-loop", &[], "$INCLUDE main.zone");
        assert!(e.contains("nested too deeply"), "{e}");
        for line in ["$INCLUDE", "$INCLUDE \"a", "$INCLUDE a b c"] {
            let e = error("inc-syntax", &[], line);
            assert!(e.starts_with("line 2: $INCLUDE"), "{line}: {e}");
        }
        // Not from a file: nothing to resolve the path against.
        let origin = DnsName::from_str("example.com").unwrap();
        assert!(parse_zone_str(&format!("{SOA}$INCLUDE x\n"), &origin).is_err());
    }

    #[test]
    fn directives_ignore_case_and_unknown_ones_are_errors() {
        let origin = DnsName::from_str("example.com").unwrap();
        let zone = parse_zone_str(
            &format!("$ttl 120\n{SOA}$Origin sub\nwww IN A 192.0.2.1\n"),
            &origin,
        )
        .unwrap();
        let www = DnsName::from_str("www.sub.example.com").unwrap();
        assert_eq!(zone.lookup(&www, RecordType::A).unwrap().ttl, 120);

        let err = parse_zone_str(&format!("{SOA}$GENERATE 1-9 h$ A 10.0.0.$\n"), &origin)
            .unwrap_err()
            .to_string();
        assert_eq!(err, "line 2: unsupported directive: $GENERATE");
    }

    #[test]
    fn invalid_names_report_their_line() {
        let origin = DnsName::from_str("example.com").unwrap();
        for line in ["a..b IN A 192.0.2.1", "$ORIGIN a..b", "www IN CNAME a..b"] {
            let err = parse_zone_str(&format!("{SOA}{line}\n"), &origin)
                .unwrap_err()
                .to_string();
            assert!(err.starts_with("line 2: "), "{err}");
            assert!(!err.contains("line 0"), "{err}");
        }
    }

    #[test]
    fn relative_names_in_the_root_zone() {
        let zone = parse_zone_str(&format!("{SOA}test IN A 192.0.2.1\n"), &DnsName::root());
        assert_eq!(a_at(&zone.unwrap(), "test"), [Ipv4Addr::new(192, 0, 2, 1)]);
    }

    #[test]
    fn ds_records() {
        let origin = DnsName::from_str("example.com").unwrap();
        let sub = DnsName::from_str("sub.example.com").unwrap();
        let parse = |rdata: &str| {
            parse_zone_str(
                &format!("{SOA}sub IN NS ns.x.test.\nsub 60 IN DS {rdata}\nsub DS {rdata}\n"),
                &origin,
            )
        };
        let digest = "0A".repeat(32);
        let zone = parse(&format!(
            "12345 13 2 ( {}\n {} )",
            &digest[..10],
            &digest[10..]
        ))
        .unwrap();
        let set = zone.lookup(&sub, RecordType::DS).unwrap();
        assert_eq!(set.records.len(), 2);
        let mut want = vec![0x30, 0x39, 13, 2];
        want.extend([0x0A; 32]);
        assert_eq!(
            set.records[0].rdata,
            RData::Raw {
                type_code: 43,
                data: want
            }
        );
        for bad in [
            "".to_string(),
            "12345 13 2".to_string(),
            "12345 13 2 0A0B".to_string(),
            format!("99999 13 2 {digest}"),
            format!("12345 13 2 {}ZZ", &digest[2..]),
        ] {
            assert!(parse(&bad).is_err(), "{bad}");
        }
    }

    /// rDNS doesn't serve signed zones: these are left out, and reported.
    #[test]
    fn dnssec_records_are_skipped() {
        let origin = DnsName::from_str("example.com").unwrap();
        let content = format!(
            "{SOA}@ IN DNSKEY 257 3 13 AAAA\n\
             www IN A 192.0.2.1\n\
             \x20 IN RRSIG A 13 3 300 20300101000000 20260101000000 1 @ AAAA\n\
             \x20 IN NSEC @ A RRSIG NSEC\n\
             \x20 IN A 192.0.2.2\n\
             abc IN NSEC3 1 0 0 - abd A\n"
        );
        let loader = Loader::load(&content, &origin, None).unwrap();
        assert_eq!(loader.skipped, ["2", "4", "5", "7"]);
        let zone = parse_zone_str(&content, &origin).unwrap();
        assert_eq!(a_at(&zone, "www.example.com").len(), 2);
        assert_eq!(zone.record_count(), 3, "SOA and two A");
        let abc = DnsName::from_str("abc.example.com").unwrap();
        assert!(!zone.name_exists(&abc));
    }

    /// A continuation line without its indentation says so.
    #[test]
    fn unindented_continuation_is_explained() {
        let origin = DnsName::from_str("example.com").unwrap();
        for line in [
            "A 192.0.2.2",
            "MX 10 mail",
            "TXT \"x\"",
            "NS ns1",
            // The target is itself a type name, so the line fails later.
            "MX 10 mx",
            "MX 10 a",
            "MX 10 txt",
            "NS ns",
            "CNAME txt",
        ] {
            let content =
                format!("@ IN SOA ns1 admin 1 3600 900 604800 300\nwww IN A 192.0.2.1\n{line}\n");
            let err = parse_zone_str(&content, &origin).unwrap_err().to_string();
            assert!(err.starts_with("line 3: "), "{err}");
            assert!(err.contains("start it with a space"), "{line}: {err}");
        }
    }

    #[test]
    fn test_parse_multiline_soa() {
        let zone_content = r#"
$TTL 3600
$ORIGIN example.com.
@   IN  SOA ns1.example.com. admin.example.com. (
        2024010101  ; Serial
        3600        ; Refresh
        900         ; Retry
        604800      ; Expire
        300         ; Negative TTL
    )
@   IN  NS  ns1.example.com.
ns1 IN  A   192.0.2.1
"#;
        let origin = DnsName::from_str("example.com").unwrap();
        let zone = parse_zone_str(zone_content, &origin).unwrap();

        assert_eq!(zone.soa.serial, 2024010101);
        assert_eq!(zone.soa.refresh, 3600);
        assert_eq!(zone.soa.retry, 900);
        assert_eq!(zone.soa.expire, 604800);
        assert_eq!(zone.soa.minimum, 300);
        let ns1 = DnsName::from_str("ns1.example.com").unwrap();
        assert!(zone.lookup(&ns1, RecordType::A).is_some());
    }

    #[test]
    fn test_parse_semicolon_and_parens_inside_quotes() {
        let zone_content = r#"
@   IN  SOA ns1 admin 1 3600 900 604800 300
sel._domainkey IN TXT ( "v=DKIM1; k=rsa; "
                        "p=MIGf(abc)" ) ; trailing comment
"#;
        let origin = DnsName::from_str("example.com").unwrap();
        let zone = parse_zone_str(zone_content, &origin).unwrap();

        let name = DnsName::from_str("sel._domainkey.example.com").unwrap();
        let rrset = zone.lookup(&name, RecordType::TXT).unwrap();
        match &rrset.records[0].rdata {
            RData::TXT(strings) => {
                assert_eq!(strings[0], b"v=DKIM1; k=rsa; ".to_vec());
                assert_eq!(strings[1], b"p=MIGf(abc)".to_vec());
            }
            other => panic!("expected TXT, got {:?}", other),
        }
    }

    #[test]
    fn test_logical_lines_reports_start_line() {
        let lines =
            logical_lines("; header\n\na IN A 192.0.2.1\nb IN SOA ns1 admin (\n 1 2 3 4 5 )\n")
                .unwrap();
        assert_eq!(lines.len(), 2);
        assert_eq!(lines[0].0, 3);
        assert_eq!(lines[1].0, 4);
        assert!(lines[1].1.contains("1 2 3 4 5"));
    }

    #[test]
    fn test_unbalanced_parens_are_errors() {
        let origin = DnsName::from_str("example.com").unwrap();
        let unclosed = "@ IN SOA ns1 admin (\n 1 3600 900 604800 300\n";
        assert!(matches!(
            parse_zone_str(unclosed, &origin),
            Err(ParseError::Syntax { line: 1, .. })
        ));
        let stray = "@ IN SOA ns1 admin 1 3600 900 604800 300 )\n";
        assert!(matches!(
            parse_zone_str(stray, &origin),
            Err(ParseError::Syntax { line: 1, .. })
        ));
    }

    #[test]
    fn test_resolve_name_absolute() {
        let origin = DnsName::from_str("example.com").unwrap();
        let name = resolve_name("foo.bar.com.", &origin).unwrap();
        assert_eq!(name.to_dotted(), "foo.bar.com.");
    }

    #[test]
    fn test_resolve_name_relative() {
        let origin = DnsName::from_str("example.com").unwrap();
        let name = resolve_name("www", &origin).unwrap();
        assert_eq!(name.to_dotted(), "www.example.com.");
    }

    #[test]
    fn test_resolve_name_at() {
        let origin = DnsName::from_str("example.com").unwrap();
        let name = resolve_name("@", &origin).unwrap();
        assert_eq!(name, origin);
    }
}
