# Security Policy

## Supported Versions

Only the latest released version of rDNS receives security fixes. Please
upgrade to receive patches.

| Version | Supported |
|---------|-----------|
| 1.20.x  | ✅        |
| < 1.20  | ❌        |

## Reporting a Vulnerability

Please report security vulnerabilities privately. Do **not** open a public
GitHub issue or post details in the Discord.

- **GitHub:** use [private vulnerability reporting](https://github.com/ZerosAndOnesLLC/rDNS/security/advisories/new)
- **Email:** support@zerosandones.us (subject line starting with `[SECURITY]`)

Include, where possible:

- A description of the vulnerability and its impact
- Steps to reproduce (a minimal `rdns.toml` and the query or packet that
  triggers it are ideal)
- The rDNS version (`rdns --version`) and platform affected
- Whether you would like to be credited

## What to Expect

- **Acknowledgement** within 72 hours
- **Assessment and severity triage** within 7 days
- **Fix and coordinated disclosure:** we aim to release a patched version
  before public disclosure, publish a GitHub Security Advisory alongside it,
  and credit reporters in the release notes unless they prefer otherwise

We ask that you give us reasonable time to release a fix before disclosing
publicly.

## Scope

In scope: anything exploitable in the `rdns` and `rdns-control` binaries, the
`rdns-server` crate, the release tarballs and the GHCR container image. For
example:

- Memory-safety or panic bugs reachable from network input (malformed DNS
  messages, EDNS options, zone or RPZ data)
- Cache poisoning or response spoofing
- DNSSEC validation bypasses
- ACL or rate-limit bypasses
- Denial-of-service vectors, including amplification
- Privilege-dropping or sandbox escapes
- Unsafe defaults

Out of scope:

- Vulnerabilities in upstream resolvers or authoritative servers rDNS talks to
- Misconfigured deployments (for example an internet-facing resolver with no
  `allow_recursion`), unless a default makes the mistake easy
- Issues that require local root or access to the host
- Already-public vulnerabilities in dependencies. Report those upstream. We
  track them with `cargo deny` in CI and update promptly.

## Security Considerations

rDNS is network infrastructure that usually starts as root to bind port 53.
Key security properties and the settings that matter:

### Network exposure

- **Open resolver risk:** when `security.allow_recursion` is unset or empty,
  only loopback may make recursive queries (1.20.0 and earlier allowed **any**
  source). Set it to your client networks, for example
  `allow_recursion = ["127.0.0.0/8", "::1/128", "10.0.0.0/8"]`. Never allow
  `0.0.0.0/0` or `::/0` on a server reachable from the internet: an open
  resolver can be abused for DNS amplification attacks.
- **Rate limiting:** `security.rate_limit` (default 1000 queries/second per
  source IP) is a per-IP token bucket. Memory is bounded by capping tracked
  IPs per shard. Set it to `0` only behind another rate limiter.
- **TCP and DNS-over-TLS** connections are capped (4096 TCP, 2048 DoT, 64
  per source) to bound resource use.
- **Metrics** (`[metrics]`) are disabled by default and bind to
  `127.0.0.1:9153` when enabled. Keep them on localhost or a management
  network.

### Spoofing and cache poisoning

- Query IDs come from the OS CSPRNG (`getrandom`).
- Recursive queries to authoritative servers use a fresh UDP socket with an
  OS-assigned ephemeral source port per query.

### DNSSEC validation

DNSSEC validation is available from 1.20.0 and is **opt-in**: it is **off by
default in 1.20.0** (`resolver.dnssec = false`) and is planned to become the
default in a later release. With it off, answers for signed zones get no more
protection than unsigned ones, rDNS does not request DNSSEC records upstream,
and it never sets the AD bit.

With `resolver.dnssec = true`, rDNS verifies a chain of trust from the IANA
root trust anchors (or `trust_anchor_file`) to every answer, which protects
clients against:

- **Forged or poisoned answers** for signed zones (off-path spoofing, a
  compromised or malicious upstream, on-path tampering): they fail
  validation and are answered SERVFAIL with an Extended DNS Error instead of
  being served or cached as good data.
- **Forged denials** — a fake NXDOMAIN or NODATA for a signed zone needs a
  valid NSEC / NSEC3 proof.
- **Downgrade by stripping** — removing signatures from a signed zone's
  answer, or a forwarder that drops DNSSEC records, is detected rather than
  accepted as unsigned data.
- **Replay of expired data** — signatures outside their validity window
  (with `dnssec_clock_skew_secs` of slack) are rejected.
- **Validation-cost denial of service** (KeyTrap, CVE-2023-50387, and
  NSEC3 hashing, CVE-2023-50868) — each client query is capped in signature
  verifications and NSEC3 hashes, and NSEC3 iteration counts follow RFC 9276.

What it does not do:

- It protects only **signed** zones. Unsigned (Insecure) zones, names under
  a negative trust anchor (`insecure_domains`, forward zones with
  `dnssec = false`, and the built-in private names unless
  `dnssec_builtin_insecure_domains = false`) are not validated.
- It does not protect the path between rDNS and its clients. Clients that
  trust the AD bit must reach rDNS over a trusted network or DNS-over-TLS.
- Clients that set CD (checking disabled) get unvalidated data by design.
- It depends on the system clock. An attacker who can move the clock can
  make signatures look valid or invalid.
- RFC 5011 automated root key rollover is not implemented; a root KSK
  rollover needs an rDNS upgrade or a maintained `trust_anchor_file`.

Bypasses of any of the above are in scope; see [Scope](#scope).

### Privilege reduction and sandboxing

- After binding its ports, rDNS drops to `server.user` / `server.group`
  (default `rdns`), resets supplementary groups, and verifies that root can't
  be regained.
- `security.sandbox` (on by default) enters Capsicum capability mode on
  FreeBSD, and sets `NO_NEW_PRIVS` and non-dumpable on Linux.
- The systemd unit (`dist/rdns.service`) adds `NoNewPrivileges`,
  `ProtectSystem=strict`, `ProtectHome` and `PrivateTmp`. The container image
  runs as the unprivileged `rdns` user.

### Control interface

- The control socket (`control.socket`) is created with `0660` permissions.
  Anyone who can connect to it can flush the cache and reload RPZ zones, so
  keep its directory owned by the `rdns` user and group.

### Secrets and data

- The PostgreSQL connection string, including its password, and the DoT
  private key are read from disk. Restrict `rdns.toml` and the key file to
  the `rdns` user (`chmod 600`).
- Zone files, RPZ files and database contents are trusted input. Anyone who
  can modify them controls the answers rDNS serves.

### Supply chain

- CI runs `cargo deny` on every change (RustSec advisories, licenses,
  dependency sources), and Dependabot keeps dependencies and GitHub Actions
  current.
- Release tarballs ship with a `SHA256SUMS` file and GitHub build-provenance
  attestations:
  `gh attestation verify <file> --repo ZerosAndOnesLLC/rDNS`.
