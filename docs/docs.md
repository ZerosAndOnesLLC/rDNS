---
layout: page
title: Configuration
heading: Configuration reference.
eyebrow: Docs
lede: rDNS reads one TOML file. Here's every section, every option.
description: rDNS configuration reference — every TOML section, DNSSEC validation settings, the rdns-control CLI, and the Prometheus metrics endpoint.
---

<section class="section">
  <div class="container">

    <h2><code>[server]</code></h2>
    <pre><code>[server]
mode = "resolver"        # "resolver" | "authoritative" | "both"
user = "rdns"
group = "rdns"
pidfile = "/var/run/rdns/rdns.pid"</code></pre>
    <p>Mode is config-driven — same binary, different behavior. User/group are dropped to after binding port 53.</p>

    <h2><code>[listeners]</code></h2>
    <pre><code>[listeners]
udp = ["0.0.0.0:53", "[::]:53"]
tcp = ["0.0.0.0:53", "[::]:53"]

[listeners.tls]
addresses = ["0.0.0.0:853", "[::]:853"]
cert = "/etc/rdns/tls/cert.pem"
key  = "/etc/rdns/tls/key.pem"</code></pre>
    <p>Each address in the list gets its own listener task. Use wildcard for HA (see <a href="{{ '/use-cases/' | relative_url }}">Use cases</a>).</p>

    <h2><code>[resolver]</code></h2>
    <pre><code>[resolver]
forwarders = []                  # empty = full recursive from root hints
qname_minimization = false       # not implemented yet: true only logs a warning
max_recursion_depth = 30

# DNSSEC validation — opt-in, off by default in 1.20.0
dnssec = false
# trust_anchor_file = "/etc/rdns/root.key"   # default: built-in IANA root anchors
insecure_domains = []                        # negative trust anchors (RFC 7646)
dnssec_builtin_insecure_domains = true       # local, home.arpa, internal, lan, private reverse zones, ...
dnssec_clock_skew_secs = 300                 # tolerance on signature validity times
dnssec_allow_sha1 = true                     # validate RSA/SHA-1 (algorithms 5, 7)

[[resolver.forward_zones]]
name = "corp.example.com"
forwarders = ["10.0.0.53"]
dnssec = true                    # false: don't validate this zone, query it without DO</code></pre>
    <p>Forward zones send matching names (whole labels) to their own upstream servers instead of the global <code>forwarders</code>.</p>
    <p><strong>DNSSEC validation</strong> is opt-in: set <code>dnssec = true</code> to turn it on. It is off by default in 1.20.0 and planned to become the default in a later release. When on, Bogus answers get SERVFAIL with an Extended DNS Error, and Secure answers get the AD bit for clients that send DO or AD.</p>
    <ul>
      <li><code>trust_anchor_file</code> — DS and/or DNSKEY records in zone-file syntax; replaces the built-in root anchors (KSK-2017, KSK-2024).</li>
      <li><code>insecure_domains</code> — names (and everything below them) that are never validated. Use for private zones under a signed public parent.</li>
      <li><code>dnssec_builtin_insecure_domains</code> — also exempt the built-in special-use and private names.</li>
      <li><code>dnssec_clock_skew_secs</code> — slack on RRSIG inception / expiration. Validation needs a correct clock.</li>
      <li><code>dnssec_allow_sha1</code> — <code>false</code> treats zones signed only with algorithms 5 / 7 as unsigned.</li>
      <li><code>forward_zones[].dnssec</code> — <code>false</code> for a private zone whose servers aren't part of the public chain of trust.</li>
    </ul>
    <p>Before enabling it, read the <a href="{{ '/dnssec/' | relative_url }}">DNSSEC guide</a>: trust anchors, failure modes (clock, private zones, forwarders that strip DNSSEC) and how to operate it.</p>

    <h2><code>[authoritative]</code></h2>
    <pre><code>[authoritative]
source = "none"                  # "zone-files" | "database" | "none"
directory = "/etc/rdns/zones"

[authoritative.database]
connection = "postgresql://rdns:password@localhost:5432/rdns"</code></pre>
    <p>PostgreSQL backend requires building with <code>--features postgres</code>.</p>
    <p>With <code>zone-files</code>, every <code>*.zone</code> file in the directory is a zone named after the file: <code>example.com.zone</code> is <code>example.com</code>. Files are in the standard format (RFC 1035) with <code>$ORIGIN</code>, <code>$TTL</code> and <code>$INCLUDE</code>. <code>$INCLUDE</code> paths are relative to the file they are in; give included files another extension, such as <code>.inc</code>, so they aren't loaded as zones. A line starting in the first column starts with a host name; start it with a space to continue the previous name. Record types: A, AAAA, CAA, CNAME, DS, MX, NS, PTR, SOA, SRV and TXT. rDNS doesn't serve signed zones: DNSKEY, RRSIG, NSEC and NSEC3 records are left out, with an error in the log. A zone with any other error isn't loaded; the log says why.</p>

    <h2><code>[cache]</code></h2>
    <pre><code>[cache]
max_entries = 1_000_000
max_bytes = 536_870_912   # 512 MiB budget (min 64 MiB); oldest evicted when either limit is hit; entries over max_bytes/2560 (min 64 KiB) are not cached
max_ttl = 86400
min_ttl = 60
negative_ttl = 300
serve_stale = true
stale_max_ttl = 86400
stale_answer_ttl = 30</code></pre>
    <p>Serve-stale (RFC 8767) serves expired entries with a short TTL when upstream is down. Bounded by <code>stale_max_ttl</code>.</p>

    <h2><code>[rpz]</code></h2>
    <pre><code>[[rpz.zones]]
name = "rpz.adblock"
file = "/etc/rdns/rpz/blocklist.rpz"</code></pre>
    <p>BIND-compatible RPZ files. Multiple zones allowed; first match wins.</p>

    <h2><code>[control]</code></h2>
    <pre><code>[control]
socket = "/var/run/rdns/control.sock"</code></pre>

    <h2><code>[metrics]</code></h2>
    <pre><code>[metrics]
enabled = false
address = "127.0.0.1:9153"</code></pre>
    <p>Prometheus exposition format at <code>/metrics</code>.</p>

    <h2><code>[logging]</code></h2>
    <pre><code>[logging]
level = "info"      # error | warn | info | debug | trace
format = "json"     # json | text</code></pre>

    <h2><code>[security]</code></h2>
    <pre><code>[security]
sandbox = true       # Capsicum on FreeBSD; NO_NEW_PRIVS on Linux
rate_limit = 1000    # max QPS per source IP
allow_recursion = ["127.0.0.0/8", "::1/128", "10.0.0.0/8"]   # addresses, CIDRs or IPv4 addr/netmask; a bad entry (or unknown key) is a config error; empty = loopback only</code></pre>

    <h2><code>[edns]</code></h2>
    <pre><code>[edns]
udp_payload_size = 1232</code></pre>
    <p>Follows DNS Flag Day 2020. Values below 512 are clamped per RFC 6891.</p>

    <h2>The <code>rdns-control</code> CLI</h2>
    <pre><code>rdns-control stats                 # cache statistics
rdns-control flush-cache           # flush every cache entry
rdns-control flush-name example.com
rdns-control dnssec-status         # validation on/off, trust anchors, negative trust anchors, counters
rdns-control flush-dnssec          # drop the DNSSEC key cache and cached Bogus SERVFAILs
rdns-control ping
rdns-control version</code></pre>
    <p>Use <code>-s /path/to/control.sock</code> for a non-default socket. The socket also accepts <code>stats-json</code>, <code>top-blocked [N]</code>, <code>reload-rpz</code>, <code>watch &lt;secs&gt;</code> and <code>tail-blocks [N]</code> for scripts; send <code>help</code> for the list. Zone files are loaded at startup; the PostgreSQL backend reloads on <code>LISTEN/NOTIFY</code>.</p>

    <h2>Metrics endpoint</h2>
    <p>Sample output at <code>/metrics</code>:</p>
    <pre><code># HELP rdns_cache_entries Current number of cache entries
# TYPE rdns_cache_entries gauge
rdns_cache_entries 48211

# HELP rdns_cache_hits_total Total cache hits
# TYPE rdns_cache_hits_total counter
rdns_cache_hits_total 982341

# HELP rdns_dnssec_validations_total Upstream answers validated, by result
# TYPE rdns_dnssec_validations_total counter
rdns_dnssec_validations_total{status="secure"} 51230
rdns_dnssec_validations_total{status="bogus"} 12</code></pre>
    <ul>
      <li><strong>Cache:</strong> <code>rdns_cache_entries</code>, <code>rdns_cache_max_entries</code>, <code>rdns_cache_bytes</code>, <code>rdns_cache_max_bytes</code>, <code>rdns_cache_hits_total</code>, <code>rdns_cache_misses_total</code>, <code>rdns_cache_insertions_total</code>, <code>rdns_cache_evictions_total</code>, and <code>rdns_info{version}</code>.</li>
      <li><strong>Resolver</strong> (resolver and both modes): <code>rdns_resolver_budget_exhausted_total{budget}</code> — client queries that ran out of a per-query budget (<code>upstream_queries</code>, <code>deadline</code>, <code>verifications</code>, <code>nsec3_hashes</code>).</li>
      <li><strong>DNSSEC:</strong> <code>rdns_dnssec_enabled</code>, <code>rdns_dnssec_validations_total{status}</code>, <code>rdns_dnssec_bogus_total{ede}</code>, the <code>rdns_dnssec_validation_seconds</code> histogram, <code>rdns_dnssec_key_cache_entries</code>, <code>rdns_dnssec_key_cache_hits_total</code>, <code>rdns_dnssec_key_cache_misses_total</code>, and <code>rdns_dnssec_forward_zone_bogus_total</code>. See the <a href="{{ '/dnssec/' | relative_url }}">DNSSEC guide</a> for what each one means.</li>
    </ul>

    <p class="mt-lg">The <a href="https://github.com/{{ site.repository }}/blob/main/rdns.toml.example">rdns.toml.example</a> in the repo is the source of truth.</p>
  </div>
</section>

{% include cta.html %}
