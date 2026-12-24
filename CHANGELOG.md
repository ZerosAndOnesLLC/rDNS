# Changelog

All notable changes to rDNS are documented in this file. The format is based on
[Keep a Changelog](https://keepachangelog.com/), and this project adheres to
[Semantic Versioning](https://semver.org/).

## [Unreleased]

### Added
- Zone files: `$INCLUDE`, with an optional origin. Paths are relative to the
  file they are in. It used to be ignored without a warning.
- Zone files: DS records. A DS query at a delegation is now answered from the
  parent zone, with the DS records or NODATA, instead of with a referral
  (RFC 4035 §3.1.4.1).

### Fixed
- Authoritative zones: a name with no records of its own but with names below
  it (an empty non-terminal, such as `_tcp.example.com` when only
  `_sip._tcp.example.com` has records) was answered NXDOMAIN, which lets
  resolvers treat the names below it as nonexistent too (RFC 8020). It is now
  NODATA. Such a name is also no longer answered from a wildcard that would
  otherwise match it (RFC 4592).
- Zone files: owner names that look like a TTL, class or record type were
  misread. In a reverse zone, `10 IN PTR host.example.com.` was silently
  added to the previous name instead of `10`, and a host called `a`, `mx` or
  `ns` stopped the whole zone from loading.
- Zone files: DNSKEY, RRSIG, NSEC and NSEC3 records were loaded without their
  data and served as malformed answers. rDNS doesn't serve signed zones, so
  they are now left out, with one error per zone in the log. The rest of the
  zone is served as before.
- Zone files: `$ttl` and `$origin` in lower case were read as host names. An
  invalid name is now reported with its line number, and relative names work in
  the root zone.
- Authoritative zones: wildcard CNAME records now work. A query for any other
  type at a name matching `*.example.com CNAME ...` got an empty answer; it
  now gets the CNAME. A CNAME query matching a wildcard without a CNAME got
  the wildcard's other records; it now gets NODATA.
- Resolver: the first (uncached) answer to a query passed on the upstream
  server's header flags. Answers from authoritative servers, by iteration or
  through a forward zone, had AA set and RA clear. Resolver answers now always
  have AA clear and RA set (#130).
- Resolver: queries with RD clear were resolved upstream. They are now answered
  only from local zones and the cache (#131).
- Resolver: queries in a class other than IN, such as `version.bind CH TXT`,
  were sent upstream as class IN. They are now REFUSED (#133).
- DNS64: after a client that sent CD=1 had asked for the AAAA records of an
  IPv4-only name, UDP clients got an empty answer instead of the synthesized
  address until the cache entry expired or was replaced (#138).
- `resolver.qname_minimization` was described as on by default, but QNAME
  minimization isn't implemented: upstream servers have always received full
  query names. The docs no longer claim it, the default is now `false`, and
  `true` logs a warning at startup. Nothing else changes (#134).
- Docs: the homelab example promised encrypted queries to upstream servers. DNS
  over TLS is only supported for clients; upstream queries use plain UDP and TCP.

### Changed
- **Queries with RD clear are REFUSED if the answer isn't in a local zone or the
  cache.** This affects only clients that send such queries and relied on rDNS
  resolving them, for example another resolver that has rDNS configured as an
  authoritative (stub) server instead of a forwarder.
- **Check zone files for continuation lines without a leading space before
  upgrading.** A line that starts in the first column now always starts with
  the owner name (RFC 1035 §5.1); it used to belong to the previous name if it
  started with a TTL, class or record type. To continue the previous name,
  start the line with a space. Without one:
  - `IN A 192.0.2.1` and `300 IN A 192.0.2.1` are now records for hosts called
    `in` and `300`. The log has one warning per zone with the line numbers,
    except for numbers in reverse zones, where they are normal names.
  - `A 192.0.2.1` is now an error that says what to do. As with any zone file
    error, that zone is not loaded and the server runs without it, so check the
    log after upgrading.
- Zone files: on an indented line, a first word such as `10m` or `1h` is now a
  TTL, not a host name. This matters only for files where every line is
  indented.
- **Zones with `$INCLUDE` lines load the included files after upgrading.** If a
  file is missing or has an error, the zone is not loaded.
- Zone files: other `$` directives, such as `$GENERATE`, are an error that
  names the directive.
- Zone files: a TXT record without any text is now an error (`""` is still
  accepted).
- **Check zones that use wildcards before upgrading.** A wildcard no longer
  answers for names below a name that exists (RFC 4592 §3.3.1). With
  `*.example.com` and `www.example.com` in a zone, `x.www.example.com` was
  answered from the wildcard and is now NXDOMAIN, as in BIND and Knot. To
  keep such names, add a wildcard at that level (`*.www.example.com`).

## [1.21.1] - 2026-12-22

### Fixed
- Messages with the response (QR) bit set were answered with SERVFAIL or
  FORMERR. They are now dropped on UDP. On TCP and DNS-over-TLS the
  connection is closed, after the answers to that client's earlier queries
  have been delivered ([#121](https://github.com/ZerosAndOnesLLC/rDNS/pull/121),
  [#123](https://github.com/ZerosAndOnesLLC/rDNS/pull/123)).
- UDP datagrams shorter than a DNS header are now dropped. They were answered
  with a FORMERR larger than the datagram
  ([#122](https://github.com/ZerosAndOnesLLC/rDNS/pull/122)).
- NOTIFY, UPDATE and other messages with an opcode other than QUERY were
  answered as if they were standard queries. They now get NOTIMP with the
  opcode echoed, over UDP, TCP and DNS-over-TLS
  ([#119](https://github.com/ZerosAndOnesLLC/rDNS/issues/119)).
- Names whose compression pointer targets the 12-byte message header are now
  rejected instead of decoding header bytes as labels
  ([#42](https://github.com/ZerosAndOnesLLC/rDNS/issues/42)).

### Changed
- Dependency refresh: updated `Cargo.lock` to the latest compatible releases
  (tokio 1.55.0, rustls 0.23.49, aws-lc-rs 1.20.0, socket2 0.6.7, mio 1.2.6,
  tracing 0.1.45, and transitive crates).

## [1.21.0] - 2026-12-10

Security release: four vulnerabilities fixed (below). **Before upgrading:**

- **Set `security.allow_recursion`** to your client networks. With it unset,
  recursion is now limited to loopback, so LAN clients (and clients reaching a
  Docker container through `-p`) get REFUSED until they are listed.
- **Run `rdns --check-config`** on your config. Unknown or misplaced keys, and
  `allow_recursion` entries that don't parse, are now errors instead of being
  ignored; the error names the key or entry.
- **Check `cache.max_bytes`** if you raised `cache.max_entries`: the cache is
  now also limited to 512 MiB by default.

### Security
- **Unparseable `security.allow_recursion` entries opened recursion to everyone**
  ([GHSA-wq5g-mvxf-48gr](https://github.com/ZerosAndOnesLLC/rDNS/security/advisories/GHSA-wq5g-mvxf-48gr)).
  In 1.20.0 and earlier, ACL entries that did not parse as an address or
  CIDR were skipped without an error. BIND-style names (`localhost`,
  `localnets`), dotted netmasks (`10.0.0.0/255.0.0.0`) and comments inside
  the string (`"10.0.0.0/8 # lan"`) were all skipped, and if no entries
  were left the empty ACL allowed recursion from any source. Every entry
  must now parse: a bad entry is a config error at startup and in
  `--check-config`, and the error names it. IPv4 dotted netmasks are now
  accepted, IPv4-mapped IPv6 entries (`::ffff:10.0.0.0/104`) now match,
  and a `/0` is accepted only as `0.0.0.0/0` or `::/0`, so a typo like
  `10.0.0.0/0` can't open recursion to everyone.
- **Open resolver by default**
  ([GHSA-7x96-93m8-j7wp](https://github.com/ZerosAndOnesLLC/rDNS/security/advisories/GHSA-7x96-93m8-j7wp)).
  In 1.20.0 and earlier, an unset `security.allow_recursion` allowed
  recursive queries from any source, and the example config, the Docker
  image (which ships it) and the README quick start all left it unset while
  listening on `0.0.0.0:53` and `[::]:53`.
- **Cache memory was bounded by entry count only**
  ([GHSA-6rjh-4cjj-wrmh](https://github.com/ZerosAndOnesLLC/rDNS/security/advisories/GHSA-6rjh-4cjj-wrmh)).
  In 1.20.0 and earlier the cache limited the number of entries
  (`max_entries`, default 1,000,000) but not their size, and accepted
  answers of any size. Anyone able to make the resolver look up names in a
  zone they control could fill it with large answers and use many GB of
  memory. The cache now also has a byte budget, `cache.max_bytes` (default
  512 MiB, minimum 64 MiB), and evicts the oldest entries when either limit
  is reached. Each entry is charged its estimated in-memory size: parsed
  records counted allocation by allocation, so crafted answers (e.g. a TXT
  record of thousands of empty strings) can't hide their real cost; the
  cached wire forms at their real, compressed size; and the cache key and
  map overhead. An entry estimated above `max_bytes / 2560`, or 64 KiB if
  that is larger (~200 KiB at the default), is served but not cached, so
  queries for it always go upstream.
- **RPZ could be bypassed through a CNAME**
  ([GHSA-wg8q-mghj-jxj2](https://github.com/ZerosAndOnesLLC/rDNS/security/advisories/GHSA-wg8q-mghj-jxj2)).
  In 1.20.0 and earlier, RPZ policy was checked only against the query
  name, so a blocked name was answered normally when reached through a
  CNAME from a name that wasn't listed (`alias.example CNAME
  blocked.example`), or a DNAME with a decoy CNAME. QNAME policy now
  applies to every name in the answer's CNAME / DNAME chain (followed the
  same way the resolver follows it, including a final name with no data of
  the queried type) and to the owner of every record served, on cache hits,
  fresh resolutions and DNS64 answers. When one matches, its action is
  applied to the whole response (NXDOMAIN, NODATA, redirect or drop) and
  the block event is logged against the query name. Not checked: a DNAME
  and its RRSIG at the DNAME's owner (which sits above the names the answer
  is for; other data there is checked), and the target of a CNAME or ANY
  query, whose answer is the alias record (target data it carries is still
  caught). A
  PASSTHRU rule on the query name exempts its answer; a PASSTHRU name later
  in the chain ends the check there.

### Added
- `cache.max_bytes` setting, plus `rdns_cache_bytes` / `rdns_cache_max_bytes`
  metrics and `cache.bytes` / `cache.max_bytes` in `rdns-control stats`.

### Changed
- The answer cache is now also limited to 512 MiB by default
  (`cache.max_bytes`), which most caches reach before `max_entries`
  (typical entries take 0.5-3 KB, so roughly 200,000-1,000,000 entries).
  If you raised `max_entries`, raise `max_bytes` too;
  `rdns_cache_bytes` against `rdns_cache_max_bytes` shows which limit
  applies.
- **Breaking:** unknown or misplaced keys in the config file are now an
  error instead of being ignored. A misspelled key such as BIND's
  `allow-recursion`, or `allow_recursion` outside `[security]`, used to be
  dropped silently, which left recursion open. Remove or fix any stale keys
  before upgrading; `rdns --check-config` names them.
- **Breaking:** an unset or empty `security.allow_recursion` now allows
  recursion from loopback only (`127.0.0.0/8`, `::1/128`). Other clients get
  REFUSED until their networks are listed. To run an open resolver on
  purpose, set `allow_recursion = ["0.0.0.0/0", "::/0"]`. Internally an
  empty ACL now denies every source (defence in depth; config can't produce
  one, since an unset list means loopback and a bad entry is an error).
  Config examples in the README and docs now set `allow_recursion`. The
  example config now sets `allow_recursion` explicitly, and the
  README and install guide explain what Docker users need to add (and why
  allowing the Docker bridge range can be unsafe).

## [1.20.0] - 2026-12-06

### Security
- **DNSSEC validation was advertised but never performed**
  ([GHSA-wgf7-v5qj-7wmc](https://github.com/ZerosAndOnesLLC/rDNS/security/advisories/GHSA-wgf7-v5qj-7wmc)).
  In 1.19.0 and earlier `resolver.dnssec` defaulted to `true` and the
  README, SECURITY.md and website said rDNS verified the chain of trust
  from the root trust anchors. In fact no RRSIG was ever verified, so
  forged, expired, corrupted or stripped answers for signed zones were
  served as NOERROR and cached. (rDNS never set the AD bit, so clients that
  check AD were not misled.) Fixed:
  - **Real DNSSEC validation, opt-in.** `resolver.dnssec = true` now
    validates: chain of trust from the root anchors (RFC 4033–4035),
    NSEC/NSEC3 denial of existence (RFC 5155, RFC 6840), wildcards,
    CNAME/DNAME chains, RFC 9276 NSEC3 iteration limits, KeyTrap-style work
    caps. Bogus answers get SERVFAIL with an Extended DNS Error (RFC 8914),
    are never cached as data and never served stale; AD is set only for
    Secure answers. See [the DNSSEC guide](docs/dnssec.md).
  - **`resolver.dnssec` now defaults to `false`.** Validation becomes the
    default in a later release.
  - **Upgrade note:** a 1.19.0 config with `resolver.dnssec = true` (or the
    old default) asked for validation and silently got none. On 1.20.0, an
    explicit `dnssec = true` turns real validation on — review the DNSSEC
    guide first (private zones under signed public parents, the system
    clock, forwarders that strip DNSSEC). Without the setting, rDNS does
    not validate, and the docs now say so.
  - A test keeps the docs honest: no user-facing doc may say validation is
    on by default, and the example config must not turn it on.
- **Forwarded queries used four fixed source ports.** The forwarder pool
  multiplexed every query to the primary forwarder over four long-lived UDP
  sockets, so an off-path attacker trying to spoof an answer only had to
  match the 16-bit query ID on one of four known ports. Each forwarded
  query now uses its own connected socket on a random ephemeral port, as
  iterative queries already did.
- TLS now uses only the aws-lc-rs provider, so DoT clients that support it
  negotiate the post-quantum hybrid key exchange X25519MLKEM768.

### Added
- DNSSEC validation (opt-in, see Security above). Algorithms 5, 7, 8, 10,
  13, 14, 15 and 16 (Ed448); SHA-1 algorithms 5 and 7 are validated by
  default, as in Unbound and BIND (`dnssec_allow_sha1 = false` treats them
  as unsigned).
- DNSSEC configuration: `trust_anchor_file`, `insecure_domains` (negative
  trust anchors, RFC 7646), built-in negative trust anchors for private and
  special-use names (`dnssec_builtin_insecure_domains`),
  `dnssec_clock_skew_secs`, `dnssec_allow_sha1`, and `dnssec = false` per
  forward zone for private zones.
- DNSSEC operations: `rdns-control dnssec-status` and `flush-dnssec`;
  Prometheus metrics for validation results, Bogus answers by EDE,
  validation latency and the key cache; a warning when a forward zone
  answers Bogus; an error at startup when the clock can't be right.
- EDE 27 (Unsupported NSEC3 Iterations Value) on answers made Insecure by
  the NSEC3 iteration limit (RFC 9276 §3.2).
- Opt-in live and differential DNSSEC tests against Unbound and delv
  (`cargo test live_ -- --ignored`).

### Changed
- Recursive resolution caches zone cuts learnt from referrals, so lookups
  start at the closest known zone instead of the root servers each time.
  A cached delegation whose servers all stop answering is dropped and
  resolution restarts from the root.
- Concurrent identical lookups (same name, type, class) share one upstream
  fetch.
- Each client query is bounded: at most 64 upstream queries, 8 nested
  lookups and 15 seconds across everything it triggers (CNAME targets,
  nameserver address lookups, DNS64). Exceeding a bound answers SERVFAIL.
- Upstream EDNS options are no longer relayed to clients.
- Responses echo the client's DO bit in the OPT record (RFC 3225) and its
  CD bit in the header (RFC 4035 §3.2.2).
- RPZ: when several wildcard triggers match a name, the most specific one
  (longest base) wins; previously the first one loaded did. Exact triggers
  still take precedence over wildcards.
- Response rate limiting groups IPv6 clients by /56 (was /32, which
  throttled whole ISPs) and IPv4 by /24, keys on the question
  case-insensitively, and counts in fixed one-second windows.
- With a single forwarder, a failed pooled query (after its retransmits)
  answers SERVFAIL instead of asking the same server again single-shot.
- Cached TTLs count down from a coarse one-second clock and can tick up to
  a second earlier than before.
- The Prometheus endpoint reports
  `rdns_resolver_budget_exhausted_total{budget=...}`: client queries that
  ran out of a per-query budget (upstream queries, the 15 s deadline, or —
  when validating — signature verifications / NSEC3 hashes).

### Performance
- Authoritative answers no longer copy the whole zone per query: zones are
  shared lock-free (`ArcSwap`), names are looked up through a per-zone
  index (NXDOMAIN / NODATA no longer scan the zone), and common answers
  (exact match, CNAME, NODATA, NXDOMAIN) are served from prebuilt wire
  bytes. Zone loading is linear instead of quadratic.
- RPZ wildcard triggers are indexed by base name (one hash probe per label
  instead of a scan of every wildcard rule), policy answers are built
  directly in wire format, and recording block events no longer takes
  global locks.
- Response rate limiting (RRL) and the per-source rate limiter use
  fixed-size lock-free tables: no global lock per response, no full-table
  scans, and no "table full" state that dropped new clients.
- TCP and DoT: TCP_NODELAY and one write per response (no Nagle stalls),
  pipelined queries (a slow lookup no longer blocks later answers on the
  connection), higher connection caps with a per-source cap, and TLS
  session resumption (tickets and a 64k session cache) for DoT. TCP/DoT
  cache hits use the same prebuilt wire path as UDP.
- Answer cache: eviction is batched instead of rescanning a full shard on
  every insert, keys are hashed once with a per-process random seed (no
  hash flooding), counters are per shard, timestamps use a coarse clock,
  and entries are smaller (248 → 160 bytes). Cache hits no longer clone
  the query name.
- Resolver: upstream servers are chosen by measured round-trip time with
  adaptive timeouts and retransmits (a dead or lossy server costs one short
  timeout, not 5 s); upstream UDP sockets are connected, so a closed port
  fails immediately; oversized upstream responses (more than 512 records
  in a section) are rejected; the forwarder pool uses per-socket locks and
  never re-asks a forwarder that just failed.
- Domain names are stored as a single buffer (one allocation instead of
  one per label), and name compression no longer allocates per suffix.

### Fixed
- An upstream SERVFAIL, REFUSED or NOTIMP is no longer cached. It was
  stored as an empty (or CNAME-only) NOERROR answer and served to every
  client for the record's TTL, even after the upstream recovered.
- Truncated upstream answers (TC=1, or a UDP answer larger than the payload
  size rDNS advertises) are now retried over TCP — in iterative resolution,
  the forwarder pool and single-shot forwarding. Previously they were used
  as-is (or dropped), so large answers came back incomplete.
- Iterative resolution now follows glueless referrals by resolving the
  nameserver addresses itself (bounded nesting and lookup budget, with
  dependency-cycle detection). Previously the bare referral was returned to
  the client as if it were the answer.
- Iterative resolution rejects referrals that don't move closer to the query
  name (lame / upward referrals) instead of bouncing until the depth limit.
- Answers from authoritative servers are now checked against the question
  that was asked (name, type, class), not only the query ID.
- Forward zones match whole labels: a `corp.example.com` forward zone no
  longer captures `notcorp.example.com`.
- CNAME and DNAME chains are followed across zones (up to 8 hops) on every
  upstream path — iteration, forwarders and forward zones — instead of one
  hop in iterative mode only, so an upstream that doesn't chase (e.g. an
  authoritative server behind a forward zone) still yields the whole
  chain. An answer that is already complete — a recursive forwarder's
  chain ending in NODATA — is not asked again. A chain that ends in a missing name answers NXDOMAIN with the
  chain (RFC 6604) instead of NOERROR. A query for type CNAME is answered
  with the CNAME itself, never chased.
- An authoritative server answering REFUSED, SERVFAIL or NOTIMP no longer
  ends iterative resolution: the zone's next server is tried. A cached
  delegation whose servers all refuse (e.g. after the zone moved DNS
  providers) is dropped and resolution restarts from the root. Cached answers keep
  DNAME redirects and the names they synthesize.
- Building with `--features postgres` no longer makes the DNS-over-TLS listener
  panic at startup. sqlx pulled in rustls' `ring` provider next to the default
  `aws-lc-rs` one, and with two providers compiled rustls cannot choose one.
  sqlx now uses `tls-rustls-aws-lc-rs`, the server installs aws-lc-rs as the
  process-wide provider at startup, and the DoT acceptor pins it explicitly
  ([#104](https://github.com/ZerosAndOnesLLC/rDNS/issues/104)).
- The root trust anchor list now includes KSK-2024 (key tag 38696) alongside
  KSK-2017 (20326); the comment previously named KSK-2024 but listed only
  KSK-2017.

## [1.19.0] - 2026-11-24

### Added
- GitHub Actions CI: fmt, clippy, and tests on Linux (x86_64, aarch64), macOS
  and FreeBSD 15; MSRV, `cargo-deny`, sqlx migration, Docker and
  `cargo publish --dry-run` checks.
- Automated releases: prebuilt tarballs for Linux, macOS and FreeBSD with
  `SHA256SUMS` and build-provenance attestations; multi-arch GHCR image when
  a release is promoted to stable.
- Manual crates.io publish workflow (`crates-io.yml`) using trusted
  publishing, with a dry-run option.
- `rust-version = "1.95"` (MSRV) declared in `Cargo.toml`.

### Fixed
- macOS builds: privilege drop now sets supplementary groups via
  `libc::initgroups` on Apple targets, where `nix` doesn't provide it.
  macOS previously failed to compile.
- FreeBSD: `cargo clippy -D warnings` is clean (`flock` field casts use the
  platform `c_short` alias).
- Tests: the sandbox test now enters the sandbox in a child process. On
  FreeBSD it previously put the whole test process into Capsicum capability
  mode, making unrelated tests fail with `ECAPMODE`. It also now asserts that
  capability mode blocks `open()`.
- Removed the unused `tokio-test` dev-dependency.

### Security
- `url` 2.5.8 → 2.5.9 (RUSTSEC-2026-0592, stack overflow in `Url::origin()`),
  pulled in through the optional `postgres` feature.

## [1.18.0] - 2026-11-12

### Added
- `rdns --version` / `-V` prints the server version.

### Changed
- Dependencies: `parking_lot` 0.12 → 0.13, `rustls-pki-types` 1.15 → 1.16.
  Lockfile refreshed (`rustls-webpki` 0.103.17, `errno` 0.3.15).

## [1.17.25] - 2026-09-26

### Changed
- Codebase is now clean under `cargo fmt --check` and
  `cargo clippy --all-targets --all-features -- -D warnings`.
- TCP and DNS-over-TLS listeners take a shared `StreamContext` instead of
  separate engine handles; each accepted connection now clones one `Arc`
  rather than five handles. No behavior change.

### Fixed
- Zone files: records spanning multiple lines in parentheses (RFC 1035 §5.1)
  now parse. The usual multi-line SOA layout, including the bundled
  `zones/example.com.zone`, previously failed with `invalid rdata for SOA`.
- Zone files: `;`, `(` and `)` inside quoted strings are no longer treated as
  comment or grouping syntax, so TXT data like `"v=DKIM1; k=rsa; p=..."` is
  kept intact instead of being truncated at the first `;`.
- Unbalanced parentheses in a zone file are reported as a syntax error with
  the line number where the record starts.

## [1.17.24] - 2026-09-26

### Changed
- Dependency refresh: updated `Cargo.lock` to the latest compatible releases
  (thiserror 2.0.21, syn 3.0.6, synstructure 0.14.0, rand 0.10.3, cc 1.5.1,
  smallvec 1.16.2, tokio-test 0.4.6, unicode-ident 1.0.26, among others).
  No source changes.
- Docker: builder image bumped from `rust:1.83-slim` to `rust:1.98-slim-trixie`,
  and the runtime image moved from `debian:bookworm-slim` to
  `debian:trixie-slim` so the glibc versions match between stages.

## [1.17.23] - 2026-09-14

### Changed
- Dependency refresh: updated `Cargo.lock` to the latest compatible releases
  (rustls 0.23.45, aws-lc-rs 1.18.1, aws-lc-sys 0.45.0, clap 4.6.7,
  toml 1.1.6, tokio-rustls 0.26.5, smallvec 1.16.1, tinyvec 1.13.3, among
  others). No source changes.

## [1.17.22] - 2026-08-24

### Changed
- Dependency refresh: updated `Cargo.lock` to the latest compatible releases
  (rustls 0.23.43, rustls-webpki 0.103.15, aws-lc-rs 1.18.0, thiserror 2.0.20,
  clap 4.6.6, tokio 1.53.1, and the futures 0.3.34 / icu 2.3 families, among
  others). No source changes.

## [1.17.21] - 2026-07-28

### Added
- **DNS64 (RFC 6147).** New `[resolver] dns64` / `dns64_prefix` options: when
  a AAAA query returns an empty NoError answer, the resolver re-resolves the
  name for A and synthesizes AAAA records by embedding the IPv4 in the
  configured /96 prefix (RFC 6052; default `64:ff9b::/96`). CNAME chains pass
  through, NXDOMAIN is never synthesized, and the synthetic answer is cached
  positively under the AAAA key. Pair with a NAT64 translator (e.g. AiFw's
  pf af-to NAT64 rules) using the same prefix.
- `RDNS_LOCK_PATH` env var to override the singleton lock file location.

### Changed
- Updated rustls-pki-types to 1.15.

## [1.17.20] - 2026-07-08

First crates.io release since 1.17.11 — bundles every change from 1.17.12
through 1.17.20 (dependency refresh, the hot-path optimization round, and
batched UDP I/O).

### Changed
- Packaging: exclude the marketing site (`docs/`), benchmark harness
  (`bench/`), and internal notes from the published crate — 135 → 69 files.

## [1.17.19] - 2026-07-08

### Added
- **Batched UDP I/O (Linux).** The dormant `recvmmsg`/`sendmmsg` module is now
  wired into the UDP recv path: one syscall drains up to 64 datagrams per
  reactor wakeup and cache-hit replies are sent in a single `sendmmsg`,
  reducing per-datagram syscall overhead. Per-datagram behavior is unchanged.
  New `RDNS_UDP_BATCH` env var: `0` forces the per-datagram loop, `N` sets the
  batch size; default is batched. Non-Linux platforms keep the per-datagram
  loop. On a busy co-located test rig the throughput delta is within noise
  (each `SO_REUSEPORT` worker rarely has more than 1–2 packets queued per
  wakeup at steady state); the win shows on quieter/bare-metal hosts and under
  bursts, where the syscall count actually drops.

## [1.17.14] – [1.17.17] - 2026-07-08

Profiling-driven optimization of the cached UDP hot path ([#86](https://github.com/ZerosAndOnesLLC/rDNS/issues/86)). A fair benchmark against **multi-threaded** Unbound 1.19 (earlier numbers had compared against single-threaded Unbound) showed rDNS ~0.85–0.97× of Unbound; `perf` traced ~33% of per-query CPU to allocation and SipHash. These changes bring rDNS to parity (peak ~640K QPS, ahead at low concurrency). Fixes A–C are byte-identical to previous output.

### Changed
- **1.17.14 (A+B)** — `DnsName::encode_compressed` no longer allocates a throwaway `Vec<String>` on every compression probe (borrow `&[String]` instead). Replaced Rust's default SipHash with a small inline FxHash (`src/fasthash.rs`, no new dependency) for the cache shards and the name-compression map, and hash the cache shard key once instead of twice.
- **1.17.15 (C)** — the cache stores `Arc<CacheEntry>`; hits share the entry (one refcount bump) instead of deep-cloning every record `Vec`.
- **1.17.16 (D)** — cache hits no longer re-encode the response. The wire body (question + records, compression resolved, TTL placeholders) is built once, lazily, and memoized on the entry; hits `memcpy` it and patch the recorded TTL offsets. Byte-identical output; covered by new `cached_wire_tests`.
- **1.17.17 (E)** — UDP recv-worker default retuned to ~3/4 of cores (was `cores/2` capped at 16; one-per-core measurably regressed under load). New `RDNS_UDP_WORKERS` env override.
- README/BENCHMARKS/site benchmarks refreshed to the honest multi-threaded-Unbound comparison.

## [1.17.13] - 2026-07-08

### Added
- `bench/throughput.sh` — peak-throughput benchmark that sweeps client
  concurrency against a fixed sender-thread pool to find each server's
  saturation point, complementing the latency-focused `bench/run.sh`. The
  sender thread count is decoupled from client count so the co-located load
  generator does not starve the server of CPU.

### Changed
- README: refreshed performance figures to the v1.17.x peak-throughput
  benchmark — 570K QPS at ~130 µs, 2.5–2.9× faster than Unbound on identical
  hardware.

## [1.17.12] - 2026-07-07

### Changed
- Updated all dependencies to their latest Rust 1.96-compatible versions
  (rustls, bytes, anyhow, getrandom, time, rand, and others) and pruned a
  stale wit-bindgen/wasm build-dependency tree. No public API or configuration
  changes.
