#!/usr/bin/env bash
# Smoke-test signed audit anchor export + WORM copy using a throwaway PKI tree.
set -euo pipefail

ROOT=$(cd "$(dirname "$0")/.." && pwd)
TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT

BIN="${VARWOF_BIN:-$TMP/varwof}"
if [ ! -x "$BIN" ]; then
  (cd "$ROOT" && go build -buildvcs=false -o "$BIN" ./cmd/pki/)
fi

PKI="$TMP/pki"
OUT="$TMP/anchors"
WORM="$TMP/worm"
mkdir -p "$PKI" "$OUT" "$WORM"

"$BIN" init-full \
  --org TestCorp \
  --domain test.varwof.com \
  --out-dir "$PKI" \
  --config-out "$PKI/core.json" \
  --default-key-type ecdsa-p256 >/dev/null 2>&1

CERT="$PKI/root/certs/ca.pem"
KEY="$PKI/root/private/ca.key"
VARWOF_CORE_CONFIG="$PKI/core.json" \
VARWOF_AUDIT_ANCHOR_DIR="$OUT" \
VARWOF_AUDIT_ANCHOR_CERT="$CERT" \
VARWOF_AUDIT_ANCHOR_KEY="$KEY" \
VARWOF_AUDIT_ANCHOR_WORM_DIR="$WORM" \
VARWOF_BIN="$BIN" \
  "$ROOT/deploy/varwof-audit-anchor.sh" >/dev/null

ANCHOR=$(ls "$OUT"/audit-anchor-*.json)
test -s "$ANCHOR"
test -s "$ANCHOR.p7s"
test -s "$ANCHOR.sha256"
(cd "$OUT" && sha256sum -c "$(basename "$ANCHOR").sha256") >/dev/null
test -s "$WORM/$(basename "$ANCHOR")"
test -s "$WORM/$(basename "$ANCHOR").p7s"
test -s "$WORM/$(basename "$ANCHOR").sha256"
"$BIN" --config "$PKI/core.json" audit anchor-verify --file "$ANCHOR" --cert "$CERT" >/dev/null

echo "audit anchor test: ok"
