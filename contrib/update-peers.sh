#!/bin/sh
set -eu

OUT="crates/yggdrasil/src/default_peers.txt"
TMP="$(mktemp)"
trap 'rm -f "$TMP"' EXIT

{
    echo "# Fallback public Yggdrasil peers (bundled at build time)."
    echo "# Updated: $(date -u +%Y-%m-%d)"
    echo "# Refresh before release with: contrib/update-peers.sh"
} > "$TMP"

RAW="$(mktemp)"
trap 'rm -f "$TMP" "$RAW"' EXIT

# Prefer publicpeers.neilalexander.dev, fallback to asciimoth/yggpeers JSON.
if command -v curl >/dev/null 2>&1; then
    curl -fsSL --max-time 20 https://publicpeers.neilalexander.dev/ >> "$RAW" 2>/dev/null || true
    curl -fsSL --max-time 20 https://asciimoth.github.io/yggpeers/peers.json >> "$RAW" 2>/dev/null || true
else
    wget -qO- --timeout=20 https://publicpeers.neilalexander.dev/ >> "$RAW" 2>/dev/null || true
    wget -qO- --timeout=20 https://asciimoth.github.io/yggpeers/peers.json >> "$RAW" 2>/dev/null || true
fi

# Extract unique tcp/tls/quic/ws/wss URIs (keep at most 64).
grep -Eo '(tls|tcp|quic|wss|ws)://[A-Za-z0-9._:\[\]-]+(:[0-9]+)?(/[^"'\'' <>`)]*)?' "$RAW" \
    | sed 's/[.,;]$//' \
    | sort -u \
    | head -n 64 >> "$TMP" || true

COUNT="$(grep -vc '^#' "$TMP" || true)"
if [ "$COUNT" -lt 5 ]; then
    echo "ERROR: only $COUNT peers extracted, keeping existing $OUT" >&2
    exit 1
fi

mv "$TMP" "$OUT"
echo "Updated $OUT with $COUNT peers."