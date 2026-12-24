# rDNS

[![CI](https://github.com/ZerosAndOnesLLC/rDNS/actions/workflows/ci.yml/badge.svg)](https://github.com/ZerosAndOnesLLC/rDNS/actions/workflows/ci.yml)
[![Latest release](https://img.shields.io/github/v/release/ZerosAndOnesLLC/rDNS?label=release&color=blue)](https://github.com/ZerosAndOnesLLC/rDNS/releases)
[![Discord](https://img.shields.io/badge/chat-Discord-5865F2?logo=discord&logoColor=white)](https://discord.gg/VXCQvUSk4Q)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)
[![Rust](https://img.shields.io/badge/built%20with-Rust-ce4218?logo=rust&logoColor=white)](https://www.rust-lang.org)
[![Platforms](https://img.shields.io/badge/platforms-Linux%20%7C%20FreeBSD%20%7C%20macOS-informational)](#deployment)
[![Performance](https://img.shields.io/badge/perf-640K%20QPS-success)](https://zerosandonesllc.github.io/rDNS/benchmarks/)

A high-performance, security-focused DNS server written in Rust. Supports recursive resolution, authoritative serving, DNS-over-TLS, and RPZ filtering. **~640K cached queries per second** — on par with a fully multi-threaded Unbound 1.19 on identical hardware, and faster at low-to-moderate concurrency.

**Project site:** https://zerosandonesllc.github.io/rDNS/ — features, benchmarks, install guides, and use cases.

## Features

- **Recursive Resolver** — Full iterative resolution from root hints with CNAME chain following, glueless-referral resolution, a delegation cache, coalescing of identical in-flight lookups, per-query work limits, RTT-based nameserver selection with adaptive timeouts and retransmits, and TCP fallback for truncated answers
- **Forwarder Mode** — Forward queries to upstream resolvers (Cloudflare, Google, etc.), with a pooled primary that is retransmitted to on loss and skipped while down
- **Authoritative Server** — Serve zones from RFC 1035 zone files or PostgreSQL
- **DNS-over-TLS** — RFC 7858 encrypted DNS on port 853 via rustls, with TLS session resumption (tickets + 64k-entry session cache)
- **Pipelined TCP / DoT** — Queries on one connection are answered as they complete (RFC 7766 out-of-order responses), so a slow lookup never holds up cached answers; up to 32 in flight per connection, 4096 TCP / 2048 DoT connections, 64 per source (IPv4 address or IPv6 /64)
- **DNSSEC Validation (opt-in)** — Chain of trust from the IANA root anchors, NSEC/NSEC3 denial proofs, Bogus answers as SERVFAIL with Extended DNS Errors, AD for Secure answers. Off by default (`resolver.dnssec = true` to enable); planned to become the default in a later release. See [DNSSEC](#dnssec)
- **RPZ Filtering** — Block/redirect domains via Response Policy Zones (QNAME triggers apply to the query name and every name its CNAME / DNAME chain leads to; exact QNAME triggers take precedence over `*.domain` wildcards; among wildcards the most specific match wins; lookups are hash-indexed, so cost does not grow with feed size)
- **Sharded Cache** — Concurrent cache with TTL eviction, negative caching, configurable bounds
- **Control Interface** — Unix socket control with `rdns-control` CLI
- **Prometheus Metrics** — `/metrics` endpoint for monitoring: cache, per-query budgets, DNSSEC validation
- **Security Hardening** — Privilege dropping, FreeBSD Capsicum, PID file management
- **Rate Limiting** — Per-source query limit (`security.rate_limit`, per IPv4 address / IPv6 /64) and response rate limiting for public sources (100 identical responses/s per IPv4 /24 or IPv6 /56), both in fixed-size lock-free tables that cannot fill up or grow under spoofed floods
- **Cross-Platform** — FreeBSD, Linux, macOS
- **Single Binary** — Mode determined by config, not compile flags

## Performance

Benchmarked against **fully multi-threaded** Unbound 1.19 (`num-threads: 24`, `so-reuseport`) on identical hardware — 24-core AMD64, 100-query cached workload over UDP, `dnsperf`, medians of 3 runs, zero packet loss on both. rDNS peaks around **640K queries per second** and tracks Unbound closely across the concurrency range: ahead at low concurrency, roughly level in the middle, a little behind at very high concurrency.

| Concurrency | rDNS QPS | rDNS latency | Unbound QPS | Unbound latency | Ratio |
|------------:|---------:|-------------:|------------:|----------------:|------:|
| 50 clients  | 639,581  | 98 µs        | 596,564     | 76 µs           | 1.07× |
| 100 clients | 621,983  | 110 µs       | 621,024     | 70 µs           | 1.00× |
| 200 clients | 605,527  | 107 µs       | 615,914     | 74 µs           | 0.98× |
| 500 clients | 565,544  | 116 µs       | 609,617     | 79 µs           | 0.93× |

Unbound keeps a latency edge (~75 µs vs ~110 µs); rDNS holds a throughput edge at lower concurrency. Earlier releases published far higher multipliers, but those compared against a **single-threaded** Unbound — this table is the honest all-cores-vs-all-cores result. A profiling-driven optimization round ([#86](https://github.com/ZerosAndOnesLLC/rDNS/issues/86)) cut ~33% of per-query CPU (allocation + hashing) to close the gap.

Reproduce with `bench/throughput.sh` (peak throughput) or `bench/run.sh` (latency under sustained load); `bench/scenarios.sh` measures the authoritative (10k-name zone, half NXDOMAIN) and RPZ (100k rules) paths. Full methodology, the optimization journey, and single-client figures in [BENCHMARKS.md](BENCHMARKS.md).

## Quick Start

Prebuilt binaries for Linux (x86_64, aarch64), macOS (aarch64, x86_64) and FreeBSD 15 (amd64) are attached to every [release](https://github.com/ZerosAndOnesLLC/rDNS/releases), with a `SHA256SUMS` file and build-provenance attestations (`gh attestation verify <file> --repo ZerosAndOnesLLC/rDNS`). Or install from crates.io with `cargo install rdns-server`.

Building from source requires Rust 1.95 or newer:

```bash
# Build
cargo build --release

# With PostgreSQL support
cargo build --release --features postgres

# Run with config
./target/release/rdns -c rdns.toml.example

# Validate config
./target/release/rdns -c rdns.toml --check-config

# Print version
./target/release/rdns --version

# Control
./target/release/rdns-control stats
./target/release/rdns-control flush-cache
./target/release/rdns-control flush-name example.com
./target/release/rdns-control dnssec-status
./target/release/rdns-control flush-dnssec
```

## Configuration

rDNS uses TOML for server configuration. See `rdns.toml.example` for all options.

Recursion is limited to loopback unless `security.allow_recursion` lists your
client networks, so every resolver config that serves other machines needs it.

In the `resolver` and `both` modes, queries that don't ask for recursion (RD=0,
`dig +norec`) are answered only from local zones and the cache, and REFUSED
otherwise. Queries in a class other than IN are never resolved upstream either.

### Resolver / Forwarder

```toml
[server]
mode = "resolver"

[resolver]
forwarders = ["1.1.1.1", "8.8.8.8"]

[security]
allow_recursion = ["127.0.0.0/8", "::1/128", "192.168.0.0/16"]   # your clients
```

### Authoritative (Zone Files)

```toml
[server]
mode = "authoritative"

[authoritative]
source = "zone-files"
directory = "/etc/rdns/zones"
```

Each `*.zone` file is a zone named after the file (`example.com.zone`), in the standard RFC 1035 format with `$ORIGIN`, `$TTL` and `$INCLUDE`. `$INCLUDE` paths are relative to the file they are in; name included files something other than `*.zone`. A zone with errors isn't loaded, so check the log after changing one.

### Both (Recursive + Authoritative)

```toml
[server]
mode = "both"

[authoritative]
source = "zone-files"
directory = "/etc/rdns/zones"

[security]
allow_recursion = ["127.0.0.0/8", "::1/128", "10.0.0.0/8"]   # who may recurse; zones answer everyone
```

### PostgreSQL Backend (ISP/Enterprise)

```toml
[server]
mode = "both"

[authoritative]
source = "database"

[authoritative.database]
connection = "postgresql://rdns:password@localhost:5432/rdns"

[security]
allow_recursion = ["127.0.0.0/8", "::1/128", "10.0.0.0/8"]   # who may recurse; zones answer everyone
```

### DNSSEC

DNSSEC validation is **opt-in** and **off by default**; it is planned to become the default in a later release. To turn it on:

```toml
[resolver]
dnssec = true
```

With validation on, rDNS:

- builds a chain of trust from the built-in IANA root anchors (KSK-2017, KSK-2024), or from `trust_anchor_file`
- validates RSA/SHA-256, RSA/SHA-512, ECDSA P-256/P-384, Ed25519, Ed448 and — with `dnssec_allow_sha1` (default `true`) — RSA/SHA-1 (algorithms 8, 10, 13, 14, 15, 16, 5, 7); zones signed only with unsupported algorithms are treated as unsigned
- checks NSEC / NSEC3 denial of existence, wildcard expansions and CNAME / DNAME chains, applying the RFC 9276 NSEC3 iteration limits (over 150: Insecure; over 500: SERVFAIL)
- answers Bogus data with SERVFAIL plus an Extended DNS Error (RFC 8914) code, caches that SERVFAIL for 60 s, and never serves Bogus data stale
- sets AD only on Secure answers and only for clients that sent DO or AD; sends RRSIG/NSEC/NSEC3 only to DO clients; echoes DO and CD; CD=1 clients get the data even when it is Bogus
- never sets AD on DNS64-synthesized or RPZ answers
- requires forwarders to pass DNSSEC through (echo DO); one that strips it is treated as failing
- caps the work one query can cause (signature verifications, NSEC3 hashes) against KeyTrap-style attacks

| Key (`[resolver]`) | Default | Purpose |
|---|---|---|
| `dnssec` | `false` | Turn validation on |
| `trust_anchor_file` | built-in root anchors | DS/DNSKEY records (zone-file syntax); replaces the built-ins |
| `insecure_domains` | `[]` | Negative trust anchors: never validated |
| `dnssec_builtin_insecure_domains` | `true` | Also exempt `local`, `home.arpa`, `internal`, `lan`, private reverse zones, ... |
| `dnssec_clock_skew_secs` | `300` | Tolerance on signature validity times |
| `dnssec_allow_sha1` | `true` | Validate RSA/SHA-1 (algorithms 5, 7) |
| `forward_zones[].dnssec` | `true` | `false` for a private forward zone outside the public chain of trust |

**Before enabling it**, check the common failure modes:

- **Private zones under a signed public parent** (e.g. internal-only `corp.example.com`) validate as Bogus. Set `dnssec = false` on the forward zone or add the name to `insecure_domains`.
- **Validation needs a correct clock.** A host that boots with a wrong clock gets SERVFAIL for every signed name, including its NTP servers' names. Give NTP a static address or put its domain in `insecure_domains`; rDNS logs an ERROR at startup if the clock reads before 2026-12-01.
- **Forwarders that strip DNSSEC** (some routers and filtering services) stop working. Use a DNSSEC-capable forwarder or full recursion.

Operations: `rdns-control dnssec-status` shows the trust anchors, the number of negative trust anchors, the key cache and counters; `rdns-control flush-dnssec` drops the key cache and cached Bogus answers (after fixing a zone or the clock). Prometheus metrics: `rdns_dnssec_enabled`, `rdns_dnssec_validations_total{status}`, `rdns_dnssec_bogus_total{ede}`, `rdns_dnssec_validation_seconds`, `rdns_dnssec_key_cache_{entries,hits_total,misses_total}`, `rdns_dnssec_forward_zone_bogus_total` and `rdns_resolver_budget_exhausted_total{budget}`. A WARN is logged when a forward zone answers Bogus.

Full guide: [docs/dnssec.md](docs/dnssec.md) ([website](https://zerosandonesllc.github.io/rDNS/dnssec/)).

## Deployment

### systemd (Linux)

```bash
cp dist/rdns.service /etc/systemd/system/
systemctl enable rdns
systemctl start rdns
```

### rc.d (FreeBSD)

```bash
cp dist/rdns.rc /usr/local/etc/rc.d/rdns
chmod +x /usr/local/etc/rc.d/rdns
sysrc rdns_enable=YES
service rdns start
```

### Docker

Multi-arch images (amd64, arm64) are published to GHCR for each stable release:

```bash
docker run -p 53:53/udp -p 53:53/tcp -v /etc/rdns:/etc/rdns ghcr.io/zerosandonesllc/rdns:latest
```

Or build locally:

```bash
docker build -t rdns .
docker run -p 53:53/udp -p 53:53/tcp -v /etc/rdns:/etc/rdns rdns
```

Recursion is limited to loopback unless `security.allow_recursion` says
otherwise, and queries reaching a container through `-p` do not come from
loopback. Set `allow_recursion` in the mounted `/etc/rdns/rdns.toml` to the
networks your clients use. Do not open it to the internet.

Be careful with the Docker bridge range (e.g. `172.16.0.0/12`). Docker
Desktop, rootless Docker and some userland-proxy setups rewrite the source
address of published-port traffic to the bridge gateway, so every client,
including ones on the internet, appears to come from that range. Allowing
it is only safe when the published port is bound to a private address
(`-p 127.0.0.1:53:53/udp` or a LAN IP). Otherwise use `--network host` and
list your real client networks.

## Architecture

```
Client → UDP/TCP/TLS Listener → Query Router
                                    ├── RPZ Check (block/redirect)
                                    ├── Auth Engine (zone lookup)
                                    └── Recursive Resolver (cache → iterate)
```

- **Tokio async** multi-threaded runtime
- **256-shard cache** on `parking_lot::RwLock` (read-locked hits, per-instance seeded key hash against hash flooding, batch eviction, coarse seconds clock for TTLs)
- **rustls** with the **aws-lc-rs** provider for TLS (no OpenSSL, no `ring`); DoT clients that support it negotiate the post-quantum hybrid key exchange X25519MLKEM768
- Zone data held in memory, loaded from files or PostgreSQL; zones are published lock-free (copy-on-write snapshot), indexed by owner name, and common authoritative answers (exact match, CNAME, NODATA, NXDOMAIN) are served from memoized wire bytes
- PostgreSQL LISTEN/NOTIFY for real-time zone reload

## AiFw HA Integration

When AiFw is deployed in active-passive cluster mode, a CARP virtual IP floats between
nodes. LAN clients that use the AiFw box as their DNS resolver should point at the CARP
VIP rather than a physical interface IP so that DNS resolution continues transparently
after failover.

### Bind to wildcard (recommended)

rDNS's default config already uses wildcard addresses:

```toml
[listeners]
udp = ["0.0.0.0:53", "[::]:53"]
tcp = ["0.0.0.0:53", "[::]:53"]
```

With this configuration, rDNS on the new CARP master accepts queries arriving at the
VIP immediately after failover — no rDNS configuration change is required.

LAN clients also need permission to recurse. Recursion is limited to loopback
unless `security.allow_recursion` lists them, so set it on every node (an upgrade
from 1.20.0 or earlier without it leaves LAN clients REFUSED):

```toml
[security]
allow_recursion = ["127.0.0.0/8", "::1/128", "192.168.1.0/24"]   # your LAN
```

**Verify your deployment uses wildcard listeners.** If your config specifies a
physical interface IP (e.g. `udp = ["192.168.1.1:53"]`), rDNS on the new master
will not respond to queries directed at the CARP VIP until you update the listen
address and reload.

### Multi-address listen (if IP-specific binding is required)

If you need rDNS bound to a specific interface IP and also the CARP VIP, list both:

```toml
[listeners]
udp = ["192.168.1.1:53", "192.168.1.254:53"]   # physical + CARP VIP
tcp = ["192.168.1.1:53", "192.168.1.254:53"]
```

rDNS iterates the list and spawns one listener task per address, so both are served
simultaneously.

### Failover behavior

On CARP failover the new master's rDNS process is already running with the CARP VIP
in its listener list (or on `0.0.0.0`). Because rDNS's cache is local to each node,
clients may see a brief increase in resolver latency on the first query after failover
(cache miss to upstream), then resume normal cached performance.

## Testing

`cargo test` runs offline, including the DNSSEC validator's RFC test vectors and a
signed lab of tampered zones. The validator also has opt-in differential tests
(all `#[ignore]`d):

```bash
# Real signed / unsigned / broken zones on the internet, iterating from the root;
# the lab scenarios are also checked against Unbound and delv (both must be on PATH)
cargo test live_ -- --ignored --nocapture --test-threads=4
# Save the internet results (tab-separated) or use your own "name type" list
RDNS_LIVE_OUT=live.tsv RDNS_LIVE_LIST=names.txt cargo test live_differential_report -- --ignored
```

## CI and Releases

GitHub Actions (on GitHub-hosted runners, except the macOS jobs, which use a self-hosted Apple silicon runner; pull requests from forks stay on GitHub-hosted runners):

- **`ci.yml`** — every PR and push to `main`: `rustfmt`, `clippy -D warnings` (default and `postgres` features), tests on Linux x86_64/aarch64, macOS and FreeBSD 15 (VM), MSRV check (`rust-version` in `Cargo.toml`), `cargo-deny` (advisories, licenses, sources — see `deny.toml`), `sqlx migrate run` against PostgreSQL, a Docker build smoke test, and `cargo publish --dry-run`.
- **`release.yml`** — on a `v*` tag: verifies the tag matches `Cargo.toml`, builds tarballs for every platform, attests them, and creates the GitHub release as a **pre-release** (notes from `CHANGELOG.md`), or uploads to the release if it already exists.
- **`publish.yml`** — when a release becomes stable: pushes the multi-arch image to GHCR.
- **`discord-release.yml`** — when a release becomes stable: posts the changes since the previous stable release to Discord (webhook in the `DISCORD_RELEASE_WEBHOOK` repo secret). Pre-releases aren't announced; re-announce one by running the workflow manually with its tag.
- **`crates-io.yml`** — manual only: publishes a release tag to crates.io (trusted publishing). Runs the tests and a dry-run first, skips versions already published, and has a `dry_run` option.

Cutting a release:

```bash
# bump version in Cargo.toml + CHANGELOG.md, commit, then:
git tag -a v1.20.0 -m "rDNS 1.20.0" && git push origin v1.20.0
# ...CI builds and creates the pre-release. After testing, promote it:
gh release edit v1.20.0 --prerelease=false --latest
# Publish to crates.io when you're ready (separate, manual):
gh workflow run crates-io.yml -f tag=v1.20.0
```

`freebsd/build-local.sh` and `freebsd/release.sh` still work for manual builds.

## Community

Questions, ideas, or want to show what you're running rDNS on? Join the
[Zeros and Ones Discord](https://discord.gg/VXCQvUSk4Q). Bugs and feature requests go in
[GitHub issues](https://github.com/ZerosAndOnesLLC/rDNS/issues). See
[CONTRIBUTING.md](CONTRIBUTING.md) to get involved, and
[SECURITY.md](SECURITY.md) to report a vulnerability privately.

## License

MIT
