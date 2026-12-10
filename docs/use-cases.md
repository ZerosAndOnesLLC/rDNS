---
layout: page
title: Use cases
heading: Built for every scale, from homelab to ISP.
eyebrow: Use cases
lede: rDNS is one binary with one config file. The deployment shape is whatever you want it to be.
description: rDNS deployment recipes — self-hosted homelab resolver, DNSSEC-validating office resolver, network-wide ad blocking via RPZ, ISP-scale authoritative with PostgreSQL, and high-availability with CARP VIP.
---

<section class="section">
  <div class="container">
    <div class="use-case-grid">

      <div class="use-case">
        <h3>{% include icons/server.svg %} Self-hosted homelab resolver</h3>
        <p>Replace your router's DNS with something you control. Encrypted queries to upstream, local cache.</p>
        <pre><code>[server]
mode = "resolver"

[resolver]
forwarders = ["1.1.1.1", "9.9.9.9"]
qname_minimization = true

[cache]
max_entries = 1_000_000
serve_stale = true

[security]
allow_recursion = ["127.0.0.0/8", "::1/128", "192.168.0.0/16"]   # your LAN; unset = loopback only</code></pre>
      </div>

      <div class="use-case">
        <h3>{% include icons/lock.svg %} Validating resolver for an office network</h3>
        <p>Opt-in DNSSEC validation (off by default in 1.20.0): forged or tampered answers for signed zones become SERVFAIL. The internal zone under the company's signed public domain is exempted, so it keeps resolving.</p>
        <pre><code>[resolver]
forwarders = []          # full recursion from the root
dnssec = true

[[resolver.forward_zones]]
name = "corp.example.com"
forwarders = ["10.0.0.53"]
dnssec = false           # private zone, not in the public chain of trust

[security]
allow_recursion = ["10.0.0.0/8"]</code></pre>
        <p>Make sure the host's clock is set before rDNS starts — see the <a href="{{ '/dnssec/' | relative_url }}">DNSSEC guide</a>.</p>
      </div>

      <div class="use-case">
        <h3>{% include icons/filter.svg %} Network-wide ad &amp; tracker blocking</h3>
        <p>Pi-hole-style blocking using standards-compliant Response Policy Zones. Drop in any BIND-compatible blocklist (Steven Black, hagezi, etc.) as an RPZ file.</p>
        <pre><code>[[rpz.zones]]
name = "rpz.adblock"
file = "/etc/rdns/rpz/blocklist.rpz"

[[rpz.zones]]
name = "rpz.malware"
file = "/etc/rdns/rpz/malware.rpz"

[security]
allow_recursion = ["127.0.0.0/8", "::1/128", "192.168.0.0/16"]   # clients to filter</code></pre>
      </div>

      <div class="use-case">
        <h3>{% include icons/database.svg %} ISP / enterprise authoritative</h3>
        <p>Serve thousands of zones from PostgreSQL. <code>LISTEN/NOTIFY</code> drives hot reloads when zones change — no restart, no reload signal.</p>
        <pre><code>[server]
mode = "authoritative"

[authoritative]
source = "database"

[authoritative.database]
connection = "postgresql://rdns:..."</code></pre>
      </div>

      <div class="use-case">
        <h3>{% include icons/shield.svg %} High availability (CARP VIP)</h3>
        <p>Active-passive cluster behind a CARP virtual IP. rDNS listens on the wildcard, so failover is transparent to clients.</p>
        <pre><code>[listeners]
udp = ["0.0.0.0:53", "[::]:53"]
tcp = ["0.0.0.0:53", "[::]:53"]</code></pre>
        <p>Or bind both physical and VIP explicitly:</p>
        <pre><code>[listeners]
udp = ["192.168.1.1:53", "192.168.1.254:53"]
tcp = ["192.168.1.1:53", "192.168.1.254:53"]</code></pre>
        <p>Either way, let LAN clients recurse on every node (unset means loopback only):</p>
        <pre><code>[security]
allow_recursion = ["127.0.0.0/8", "::1/128", "192.168.1.0/24"]</code></pre>
      </div>

    </div>
  </div>
</section>

{% include cta.html %}
