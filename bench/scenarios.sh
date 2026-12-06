#!/bin/bash
#
# scenarios.sh — throughput of the paths the cached-resolver benchmark
# (run.sh / throughput.sh) never touches:
#
#   auth  authoritative mode, one 10k-name zone, 50% existing names and
#         50% NXDOMAIN (random subdomains)
#   rpz   resolver mode with a 100k-rule RPZ (exact + wildcard triggers);
#         cached popular names plus 10% blocked names
#
# Usage: bash bench/scenarios.sh [path/to/rdns] [auth|rpz|all]
# Env:   DURATION (default 10), CLIENTS (default 100), THREADS (default
#        half the cores), WORKDIR (default a fresh temp dir).
#
set -e

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
PROJECT_DIR="$(dirname "$SCRIPT_DIR")"
RDNS_BIN="${1:-$PROJECT_DIR/target/release/rdns}"
WHICH="${2:-all}"
DURATION="${DURATION:-10}"
CLIENTS="${CLIENTS:-100}"
CORES="$(nproc 2>/dev/null || echo 4)"
THREADS="${THREADS:-$(( CORES / 2 > 0 ? CORES / 2 : 1 ))}"
WORKDIR="${WORKDIR:-$(mktemp -d)}"
mkdir -p "$WORKDIR"
PORT=5555
ZONE_NAMES=10000
RPZ_RULES=100000

[ -x "$RDNS_BIN" ] || { echo "rdns binary not found: $RDNS_BIN"; exit 1; }
command -v dnsperf >/dev/null || { echo "dnsperf is required"; exit 1; }

RDNS_PID=""
cleanup() { [ -n "$RDNS_PID" ] && kill "$RDNS_PID" 2>/dev/null; wait 2>/dev/null || true; }
trap cleanup EXIT

base_config() {
    cat <<CFG
[listeners]
udp = ["127.0.0.1:$PORT"]
tcp = ["127.0.0.1:$PORT"]

[cache]
max_entries = 1000000
max_ttl = 86400
min_ttl = 60
negative_ttl = 300

[control]
socket = "$WORKDIR/control.sock"

[metrics]
enabled = false
address = "127.0.0.1:9155"

[logging]
level = "error"
format = "text"

[security]
sandbox = false
rate_limit = 0
CFG
}

prepare_auth() {
    mkdir -p "$WORKDIR/zones"
    {
        echo '$TTL 3600'
        echo '$ORIGIN bench.example.'
        echo '@ IN SOA ns1.bench.example. admin.bench.example. 1 3600 900 604800 300'
        echo '@ IN NS ns1.bench.example.'
        echo 'ns1 IN A 192.0.2.1'
        for i in $(seq 1 $ZONE_NAMES); do echo "h$i IN A 198.51.100.$(( i % 250 + 1 ))"; done
    } > "$WORKDIR/zones/bench.example.zone"
    {
        for i in $(seq 1 2000); do
            echo "h$(( (i * 7919) % ZONE_NAMES + 1 )).bench.example A"
            echo "r$i-$(( i * 31337 )).bench.example A"
        done
    } > "$WORKDIR/auth-queries.txt"
    {
        echo '[server]'
        echo 'mode = "authoritative"'
        echo "pidfile = \"$WORKDIR/rdns.pid\""
        echo '[authoritative]'
        echo 'source = "zone-files"'
        echo "directory = \"$WORKDIR/zones\""
        base_config
    } > "$WORKDIR/auth.toml"
}

prepare_rpz() {
    {
        echo '$TTL 300'
        echo '@ SOA localhost. admin.localhost. 1 3600 900 604800 300'
        echo '@ NS localhost.'
        for i in $(seq 1 $(( RPZ_RULES / 2 ))); do
            echo "bad$i.blocked.test CNAME ."
            echo "*.bad$i.blocked.test CNAME ."
        done
    } > "$WORKDIR/block.rpz"
    {
        cat "$PROJECT_DIR/bench/queryfile.txt"
        for i in $(seq 1 10); do echo "x.bad$(( i * 4999 )).blocked.test A"; done
    } > "$WORKDIR/rpz-queries.txt"
    {
        echo '[server]'
        echo 'mode = "resolver"'
        echo "pidfile = \"$WORKDIR/rdns.pid\""
        echo '[resolver]'
        echo 'forwarders = ["1.1.1.1"]'
        echo '[[rpz.zones]]'
        echo 'name = "rpz.local"'
        echo "file = \"$WORKDIR/block.rpz\""
        base_config
    } > "$WORKDIR/rpz.toml"
}

run() {
    local name=$1 config=$2 queries=$3
    "$RDNS_BIN" --config "$config" > "$WORKDIR/$name.log" 2>&1 &
    RDNS_PID=$!
    for _ in $(seq 1 100); do
        dig +time=1 +tries=1 -p $PORT @127.0.0.1 version.bind CH TXT >/dev/null 2>&1 && break
        sleep 0.2
    done
    # Warm up (fills the resolver cache in the rpz scenario).
    dnsperf -s 127.0.0.1 -p $PORT -d "$queries" -c 1 -Q 500 -n 1 >/dev/null 2>&1 || true
    local out
    out=$(dnsperf -s 127.0.0.1 -p $PORT -d "$queries" -c "$CLIENTS" -T "$THREADS" -l "$DURATION" -Q 2000000 2>&1)
    printf '%-5s qps=%s avg_latency=%s lost=%s\n' "$name" \
        "$(echo "$out" | awk '/Queries per second/ {print $4}')" \
        "$(echo "$out" | awk '/Average Latency/ {print $4}')" \
        "$(echo "$out" | awk '/Queries lost/ {print $3}')"
    kill "$RDNS_PID"; wait "$RDNS_PID" 2>/dev/null || true; RDNS_PID=""
}

case "$WHICH" in
    auth) prepare_auth; run auth "$WORKDIR/auth.toml" "$WORKDIR/auth-queries.txt" ;;
    rpz)  prepare_rpz;  run rpz  "$WORKDIR/rpz.toml"  "$WORKDIR/rpz-queries.txt" ;;
    all)  prepare_auth; prepare_rpz
          run auth "$WORKDIR/auth.toml" "$WORKDIR/auth-queries.txt"
          run rpz  "$WORKDIR/rpz.toml"  "$WORKDIR/rpz-queries.txt" ;;
    *) echo "unknown scenario: $WHICH"; exit 1 ;;
esac
