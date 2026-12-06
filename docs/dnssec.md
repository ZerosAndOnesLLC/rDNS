---
layout: page
title: DNSSEC
heading: DNSSEC validation.
eyebrow: Docs
lede: Opt-in in 1.20.0. What it does, how to turn it on, and what breaks when it's misconfigured.
description: rDNS DNSSEC validation — enabling it, configuration keys, trust anchors, negative trust anchors, rdns-control commands, Prometheus metrics, and common failure modes.
---

<section class="section">
  <div class="container">

    <h2>Status</h2>
    <p>DNSSEC validation is available from rDNS 1.20.0 and is <strong>opt-in</strong>: <code>resolver.dnssec</code> is <strong>off by default</strong> in 1.20.0. It is planned to become the default in a later release. With it off, rDNS behaves as before: no signatures are checked, no DNSSEC records are requested upstream, and no answer gets the AD bit.</p>

    <h2>Turning it on</h2>
    <pre><code>[resolver]
dnssec = true</code></pre>
    <p>That's all most deployments need: rDNS validates from the built-in IANA root trust anchors (KSK-2017, key tag 20326, and KSK-2024, key tag 38696). Before you enable it, check the <a href="#failure-modes">failure modes</a> below — especially the system clock and private zones under a public domain.</p>

    <h2>What it does</h2>
    <ul>
      <li><strong>Chain of trust.</strong> Every answer is traced from a trust anchor through DS and DNSKEY records down to the RRSIGs on the answer, in both iterative and forwarding mode. Validated keys are kept in a key cache.</li>
      <li><strong>Algorithms.</strong> RSA/SHA-256 (8), RSA/SHA-512 (10), ECDSA P-256 (13), ECDSA P-384 (14), Ed25519 (15), Ed448 (16), and RSA/SHA-1 (5, 7 — see <a href="#sha1">SHA-1</a>). DS digests SHA-1, SHA-256 and SHA-384. A zone signed only with algorithms rDNS can't validate is treated as unsigned (Insecure), as RFC 4035 requires.</li>
      <li><strong>Denial of existence.</strong> NXDOMAIN and NODATA answers are checked against their NSEC or NSEC3 proofs, as are wildcard expansions (with their no-closer-match proof) and CNAME / DNAME chains.</li>
      <li><strong>Secure answers</strong> get the AD bit, but only for clients that sent DO or AD in their query.</li>
      <li><strong>Insecure answers</strong> (provably unsigned zones, names under a negative trust anchor) are served normally, without AD.</li>
      <li><strong>Bogus answers</strong> (bad or missing signatures, expired signatures, broken chains, missing denial proofs) answer <strong>SERVFAIL</strong> with an Extended DNS Error (RFC 8914) saying why. The SERVFAIL is cached for 60 seconds, so a fixed zone recovers quickly, and Bogus data is <strong>never</strong> served from serve-stale.</li>
      <li><strong>Indeterminate</strong> results (validation couldn't finish: a DS or DNSKEY fetch failed, or the query ran out of its budget) are not cached. The client gets SERVFAIL with EDE 5 — unless serve-stale is on and the cache still holds an answer within its stale window, in which case that stale answer is served (never with AD, and never past its signatures' expiry).</li>
    </ul>

    <h3>What clients see</h3>
    <ul>
      <li><strong>CD=1</strong> (checking disabled): the client validates itself and gets the data even when rDNS considers it Bogus. CD is echoed in the response.</li>
      <li><strong>DO</strong> is echoed in the response OPT record. RRSIG, NSEC and NSEC3 records are only included for clients that sent DO (or asked for that type).</li>
      <li><strong>AD</strong> is set only for Secure data. Stale answers, DNS64-synthesized AAAA records and RPZ policy answers are never AD.</li>
    </ul>

    <h3>Extended DNS Error codes</h3>
    <div class="compare-table-wrap"><table class="compare-table">
      <thead><tr><th>EDE</th><th>Meaning</th></tr></thead>
      <tbody>
        <tr><td>5</td><td>DNSSEC Indeterminate — validation couldn't complete</td></tr>
        <tr><td>6</td><td>DNSSEC Bogus — generic validation failure</td></tr>
        <tr><td>7</td><td>Signature Expired</td></tr>
        <tr><td>8</td><td>Signature Not Yet Valid (often a wrong system clock)</td></tr>
        <tr><td>9</td><td>DNSKEY Missing — no key matches the signature</td></tr>
        <tr><td>10</td><td>RRSIGs Missing</td></tr>
        <tr><td>12</td><td>NSEC Missing — no valid denial-of-existence proof</td></tr>
        <tr><td>27</td><td>Unsupported NSEC3 Iterations Value — on SERVFAIL above 500 iterations, and also on <em>NOERROR / NXDOMAIN</em> answers that are Insecure because the zone uses 151–500 iterations (RFC 9276 §3.2). EDE 27 on an answer is informational, not a failure.</td></tr>
      </tbody>
    </table></div>
    <p>Check one with <code>dig +dnssec example.com @your-resolver</code>: the EDE shows up in the <code>OPT PSEUDOSECTION</code>. Add <code>+cd</code> to see the data rDNS rejected.</p>

    <h2>Configuration</h2>
    <pre><code>[resolver]
dnssec = true                        # default false in 1.20.0
# trust_anchor_file = "/etc/rdns/root.key"
insecure_domains = []                # negative trust anchors
dnssec_builtin_insecure_domains = true
dnssec_clock_skew_secs = 300
dnssec_allow_sha1 = true

[[resolver.forward_zones]]
name = "corp.example.com"
forwarders = ["10.0.0.53"]
dnssec = false                       # private zone: don't validate</code></pre>

    <div class="compare-table-wrap"><table class="compare-table">
      <thead><tr><th>Key</th><th>Default</th><th>What it does</th></tr></thead>
      <tbody>
        <tr><td><code>dnssec</code></td><td><code>false</code></td><td>Turn validation on.</td></tr>
        <tr><td><code>trust_anchor_file</code></td><td>built-in root anchors</td><td>A file of DS and/or DNSKEY records in zone-file syntax (the format of Unbound's <code>trust-anchor-file</code> or <code>dig . DNSKEY</code> output; <code>;</code> comments allowed). It <em>replaces</em> the built-in anchors, so list every anchor you want. Read at startup.</td></tr>
        <tr><td><code>insecure_domains</code></td><td><code>[]</code></td><td>Negative trust anchors (RFC 7646): these names and everything below them are never validated. Queries for them to forwarders and forward zones are sent without DO and CD; during full recursion (no forwarders) with validation on, rDNS still sends DO to authoritative servers, as it does for every iterative query.</td></tr>
        <tr><td><code>dnssec_builtin_insecure_domains</code></td><td><code>true</code></td><td>Also treat the built-in special-use and private names as negative trust anchors (list below).</td></tr>
        <tr><td><code>dnssec_clock_skew_secs</code></td><td><code>300</code></td><td>Tolerance on RRSIG inception and expiration times.</td></tr>
        <tr><td><code>dnssec_allow_sha1</code></td><td><code>true</code></td><td>Validate RSA/SHA-1 signatures (algorithms 5 and 7). When <code>false</code>, zones signed only with them are treated as unsigned (Insecure).</td></tr>
        <tr><td><code>forward_zones[].dnssec</code></td><td><code>true</code></td><td>Validate answers for this forward zone. <code>false</code> makes the zone a negative trust anchor and queries its servers without DO and CD, so servers that don't handle DNSSEC (and don't echo DO) still work. Queries still carry an EDNS OPT record: a server that rejects EDNS outright (FORMERR) is not supported.</td></tr>
      </tbody>
    </table></div>

    <h3>Built-in negative trust anchors</h3>
    <p>With <code>dnssec_builtin_insecure_domains = true</code> these are never validated, because the signed public DNS proves they don't exist (or never delegates them) while local servers commonly answer them:</p>
    <ul>
      <li><code>local</code>, <code>localhost</code>, <code>invalid</code>, <code>test</code> (RFC 6761 / 6762)</li>
      <li><code>home.arpa</code> (RFC 8375), <code>internal</code></li>
      <li><code>lan</code>, <code>home</code>, <code>corp</code>, <code>mail</code></li>
      <li>Reverse zones for private and special address space: <code>10.in-addr.arpa</code>, <code>16.172.in-addr.arpa</code>–<code>31.172.in-addr.arpa</code>, <code>168.192.in-addr.arpa</code>, <code>254.169.in-addr.arpa</code>, <code>64.100.in-addr.arpa</code>–<code>127.100.in-addr.arpa</code>, and the IPv6 ULA (<code>fc00::/7</code>) and link-local (<code>fe80::/10</code>) reverse zones</li>
    </ul>
    <p><code>rdns-control dnssec-status</code> shows how many negative trust anchors are in force (built-in, configured and opted-out forward zones together); the built-in list is the one above.</p>

    <h2>Operations</h2>
    <h3><code>rdns-control</code></h3>
    <pre><code>rdns-control dnssec-status   # enabled?, trust anchors, negative trust anchor count,
                             # key cache, validation counters, budgets
rdns-control flush-dnssec    # drop the key cache and cached Bogus SERVFAILs</code></pre>
    <p>Run <code>flush-dnssec</code> after fixing a broken zone or a wrong clock, so the next query is validated afresh instead of waiting out the 60-second Bogus cache. Changing <code>insecure_domains</code> or the trust anchors needs a restart.</p>

    <h3>Prometheus metrics</h3>
    <p>Exposed at <code>/metrics</code> when <code>[metrics]</code> is enabled and rDNS runs a resolver:</p>
    <div class="compare-table-wrap"><table class="compare-table">
      <thead><tr><th>Metric</th><th>Type</th><th>What it counts</th></tr></thead>
      <tbody>
        <tr><td><code>rdns_dnssec_enabled</code></td><td>gauge</td><td>1 when validation is on</td></tr>
        <tr><td><code>rdns_dnssec_validations_total{status}</code></td><td>counter</td><td>Fresh answers validated, by <code>secure</code>, <code>insecure</code>, <code>bogus</code>, <code>indeterminate</code></td></tr>
        <tr><td><code>rdns_dnssec_bogus_total{ede}</code></td><td>counter</td><td>Bogus answers by EDE code (<code>other</code> for the rest)</td></tr>
        <tr><td><code>rdns_dnssec_validation_seconds</code></td><td>histogram</td><td>Validation latency</td></tr>
        <tr><td><code>rdns_dnssec_key_cache_entries</code></td><td>gauge</td><td>Validated DNSKEY sets cached</td></tr>
        <tr><td><code>rdns_dnssec_key_cache_hits_total</code>, <code>_misses_total</code></td><td>counter</td><td>Key cache lookups</td></tr>
        <tr><td><code>rdns_dnssec_forward_zone_bogus_total</code></td><td>counter</td><td>Bogus answers for names in a forward zone</td></tr>
        <tr><td><code>rdns_resolver_budget_exhausted_total{budget}</code></td><td>counter</td><td>Client queries that ran out of a per-query budget: <code>upstream_queries</code>, <code>verifications</code>, <code>nsec3_hashes</code>, <code>deadline</code></td></tr>
      </tbody>
    </table></div>
    <p>A sudden rise in <code>rdns_dnssec_bogus_total</code> across many domains usually means a local problem (clock, forwarder, missing negative trust anchor) rather than an attack. Watch <code>ede="8"</code> in particular.</p>

    <h3>Logs</h3>
    <ul>
      <li><strong>ERROR at startup</strong> if validation is on and the system clock reads earlier than 2026-12-01: the clock is certainly wrong and signed names will SERVFAIL until it is fixed.</li>
      <li><strong>ERROR</strong> (at most once a minute) when a forwarder doesn't pass DNSSEC data through.</li>
      <li><strong>WARN</strong> (at most once a minute per zone) when a forward zone answers Bogus — usually a private zone that needs <code>dnssec = false</code>.</li>
      <li><strong>INFO</strong> for each Bogus answer cached, with its EDE code.</li>
    </ul>

    <h2 id="failure-modes">Failure modes</h2>

    <h3>Private zones under a signed public domain</h3>
    <p>If <code>corp.example.com</code> exists only on your internal servers but <code>example.com</code> is signed, the public DNS proves <code>corp.example.com</code> doesn't exist — so every validated internal answer is Bogus (SERVFAIL). Fix it either way:</p>
    <pre><code># the zone has its own internal servers
[[resolver.forward_zones]]
name = "corp.example.com"
forwarders = ["10.0.0.53"]
dnssec = false

# or, wherever it is answered from
[resolver]
insecure_domains = ["corp.example.com"]</code></pre>
    <p>Names under <code>local</code>, <code>home.arpa</code>, <code>internal</code>, <code>lan</code> and the private reverse zones are covered by the built-in list. Split-horizon names that also exist publicly validate fine as long as the internal answers are signed with the same keys; if they aren't, add a negative trust anchor.</p>

    <h3>Wrong clock at boot</h3>
    <p>Validation depends on the system clock. A board without a real-time clock that boots in 1970 or 2000 sees every signature as not yet valid, so every signed name answers SERVFAIL (EDE 8) — including the NTP pool's name, so the clock can't fix itself through rDNS. Give NTP a static server address, or add its domain to <code>insecure_domains</code> (for example <code>"pool.ntp.org"</code>), and run <code>rdns-control flush-dnssec</code> once the clock is right. rDNS logs an ERROR at startup when the clock is before 2026-12-01. <code>dnssec_clock_skew_secs</code> only absorbs small drift; it is not a fix for a clock that's years off.</p>

    <h3>Forwarders that strip DNSSEC</h3>
    <p>With validation on, forwarded queries carry the DO bit, and a forwarder must pass DNSSEC records through and echo DO. A forwarder that doesn't (some home routers, filtering services, older dnsmasq) is treated as failing, as if it hadn't answered, and rDNS logs an ERROR naming it. Use a forwarder that supports DNSSEC (1.1.1.1, 8.8.8.8, 9.9.9.9 all do), switch to full recursion (<code>forwarders = []</code>), or, for a single forward zone, set <code>dnssec = false</code>.</p>

    <h3 id="sha1">SHA-1 and Ed448</h3>
    <p>RSA/SHA-1 (algorithms 5 and 7) is deprecated for signing but still used by some zones. In 1.20.0 <code>dnssec_allow_sha1 = true</code> validates them, so those zones get full protection. Set it to <code>false</code> to treat SHA-1-only zones as unsigned (Insecure — answered, but never AD). Ed448 (16) is validated; it's rare in practice.</p>

    <h3>NSEC3 iteration limits</h3>
    <p>Following RFC 9276, NSEC3 proofs with more than 150 extra hash iterations are treated as Insecure (answered, never AD), and more than 500 answer SERVFAIL with EDE 27. Zones using 0 iterations (the current recommendation) are unaffected.</p>

    <h3>Resource limits (KeyTrap)</h3>
    <p>Each client query may cause at most 64 signature verifications and 64 NSEC3 hash computations (CVE-2023-50387 "KeyTrap", CVE-2023-50868), on top of the existing limits of 64 upstream queries and 15 seconds. A query that exceeds a budget answers SERVFAIL and is counted in <code>rdns_resolver_budget_exhausted_total</code>. Legitimate zones stay well under these limits; cached keys cost nothing.</p>

    <h3>Root key rollover</h3>
    <p>RFC 5011 automated trust-anchor rollover is not implemented. The root anchors are built into the binary, so a future root KSK rollover needs an rDNS upgrade or a <code>trust_anchor_file</code> you keep current.</p>

    <h2>Testing</h2>
    <p><code>cargo test</code> runs offline and covers the validator against RFC test vectors and a signed lab of tampered zones. Opt-in differential tests (all <code>#[ignore]</code>d) check verdicts against the real internet and against Unbound and BIND <code>delv</code>:</p>
    <pre><code># real signed / unsigned / broken zones, iterating from the root; the lab
# scenarios are also checked against Unbound and delv (both on PATH)
cargo test live_ -- --ignored --nocapture --test-threads=4
# save the internet results (tab-separated) or use your own "name type" list
RDNS_LIVE_OUT=live.tsv RDNS_LIVE_LIST=names.txt cargo test live_differential_report -- --ignored</code></pre>

    <p class="mt-lg">Back to the <a href="{{ '/docs/' | relative_url }}">configuration reference</a>. Found a validation bypass? Report it privately — see <a href="https://github.com/{{ site.repository }}/blob/main/SECURITY.md">SECURITY.md</a>.</p>
  </div>
</section>

{% include cta.html %}
