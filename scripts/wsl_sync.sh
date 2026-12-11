#!/bin/sh
# Copy this checkout's trust_gate package over the WSL install at /root/mcp-trust-gate (old copy kept).
set -e
S="$(cd "$(dirname "$0")/.." && pwd)"
D=/root/mcp-trust-gate
ts=$(date +%Y%m%d-%H%M%S)
cp -a "$D/trust_gate" "/root/trust_gate.bak-$ts"
rm -rf "$D/trust_gate"
cp -r "$S/trust_gate" "$D/trust_gate"
find "$D/trust_gate" -name __pycache__ -prune -exec rm -rf {} +
echo "synced; old copy in /root/trust_gate.bak-$ts"
