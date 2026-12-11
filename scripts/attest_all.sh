#!/bin/sh
# Scan the demo servers with the local Trust Gate (WSL), then write signed attestations and badges into docs/.
# The signing key stays in ~/.trust-gate/keys; only the public key is written out.
set -e
cd "$(dirname "$0")/.."
TG=${TG:-/root/trustgate/bin/trust-gate}
mkdir -p docs/attestations docs/badges
$TG scan npm:@modelcontextprotocol/server-everything#stdio npm:@modelcontextprotocol/server-memory \
    dir:fixtures/poisoned-server https://mcp-docs.mapbox.com/mcp | tee /tmp/tg-scan.txt
for sid in $(grep -o '^scan_[0-9a-f]*' /tmp/tg-scan.txt); do
  name=$($TG badge "$sid" --out-dir docs/badges | head -1 | xargs basename | sed 's/\.svg$//')
  $TG attest "$sid" --out "docs/attestations/$name.json"
  $TG verify-attestation "docs/attestations/$name.json" | head -1
done
$TG public-key > docs/attestations/public-key.json
