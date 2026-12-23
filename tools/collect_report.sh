#!/usr/bin/env bash
# Build a test report to send back. Reads only the log and config you name;
# never reads key files or the passphrase.
#   bash tools/collect_report.sh <node.log> [node.toml]
set -euo pipefail
log=${1:?usage: collect_report.sh <node.log> [node.toml]}
config=${2:-}
[ -f "$log" ] || { echo "log file not found: $log" >&2; exit 1; }

repo=$(cd "$(dirname "$0")/.." && pwd)
name="aevor-test-report-$(date -u +%Y%m%d-%H%M%S)"
mkdir "$name"

redact() {
    sed -e 's/\x1b\[[0-9;]*m//g' \
        -e "s|${HOME}|~|g" \
        -e "s/\b${USER:-nobody}\b/<user>/g" \
        -e "s/\b$(uname -n)\b/<host>/g" \
        -e 's/\b127\.0\.0\.1\b/LOOPBACK/g' \
        -e 's/\b[0-9]\{1,3\}\(\.[0-9]\{1,3\}\)\{3\}\b/<ip>/g' \
        -e 's/LOOPBACK/127.0.0.1/g'
}

{
    echo "== code"; git -C "$repo" log -1 --format='%h %cs' 2>/dev/null || echo unknown
    echo "modified files: $(git -C "$repo" status --porcelain 2>/dev/null | wc -l)"
    echo "== system"; uname -srm; grep -h '^PRETTY_NAME' /etc/os-release 2>/dev/null || true
    rustc --version 2>/dev/null || echo "rustc not found"
    echo "cores: $(nproc 2>/dev/null || echo unknown)"
    grep -m1 'model name' /proc/cpuinfo 2>/dev/null || true
    grep -m1 MemTotal /proc/meminfo 2>/dev/null || true
    df -h "$repo" | tail -1 | awk '{print "disk free: " $4}'
    echo "== gpu"; lspci 2>/dev/null | grep -iE 'vga|3d|display' | cut -d' ' -f2- || echo "none found"
    echo "== tee devices"
    ls /dev/sgx* /dev/sev* /dev/nitro_enclaves /dev/nsm /dev/tee* /dev/keystone* 2>/dev/null || echo "none found"
} | redact > "$name/system.txt"

redact < "$log" > "$name/node.log"
[ -n "$config" ] && [ -f "$config" ] && redact < "$config" > "$name/node.toml"

cli="$repo/target/debug/aevor"
if [ -x "$cli" ]; then
    port=$(sed -n 's/^listen_addr *= *"[^"]*:\([0-9]*\)".*/\1/p' "${config:-/dev/null}")
    "$cli" -e "127.0.0.1:${port:-26658}" -f json validator list 2>&1 | redact > "$name/validators.txt" || true
    "$cli" -e "127.0.0.1:${port:-26658}" -f json status node 2>&1 | redact > "$name/status.txt" || true
fi

{
    echo "rounds converged (logged): $(grep -c 'round converged' "$name/node.log" || true)"
    echo "rounds failed: $(grep -c 'round failed' "$name/node.log" || true)"
    echo "error lines: $(grep -c ' ERROR ' "$name/node.log" || true)"
} > "$name/summary.txt"

tar -czf "$name.tar.gz" "$name"
cat "$name/summary.txt"
echo "Report written to $name.tar.gz - read the files in $name/ before sending."
