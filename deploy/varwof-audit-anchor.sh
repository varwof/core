#!/bin/sh
# Varwof PKI Core audit anchor export.
#
# Verifies the full audit chain, writes a signed JSON anchor plus detached CMS
# signature and sha256 manifest, optionally copies the bundle to an external
# WORM/object-store mount, and prunes old local anchors.
#
# Environment:
#   VARWOF_CORE_CONFIG            config path (default /etc/varwof/core/core.json)
#   VARWOF_AUDIT_ANCHOR_DIR       local anchor directory (default /var/lib/varwof/audit-anchors)
#   VARWOF_AUDIT_ANCHOR_CERT      signer certificate PEM (required)
#   VARWOF_AUDIT_ANCHOR_KEY       signer private key PEM (required)
#   PKI_KEY_PASSWORD              private key decryption password (if encrypted)
#   VARWOF_AUDIT_ANCHOR_WORM_DIR  optional WORM/object-store mount to copy the bundle into
#   VARWOF_AUDIT_ANCHOR_KEEP_DAYS local retention days (default 180)
#   VARWOF_AUDIT_ANCHOR_REQUIRE_MATCH  set to 1 to fail if the current audit head
#                                  advanced past the exported anchor
#   VARWOF_BIN                    varwof binary (default /usr/local/bin/varwof)
set -eu

CONFIG="${VARWOF_CORE_CONFIG:-/etc/varwof/core/core.json}"
OUTDIR="${VARWOF_AUDIT_ANCHOR_DIR:-/var/lib/varwof/audit-anchors}"
CERT="${VARWOF_AUDIT_ANCHOR_CERT:-/etc/varwof/core/admins/audit-anchor.pem}"
KEY="${VARWOF_AUDIT_ANCHOR_KEY:-/etc/varwof/core/admins/audit-anchor-key.pem}"
WORM_DIR="${VARWOF_AUDIT_ANCHOR_WORM_DIR:-}"
KEEP_DAYS="${VARWOF_AUDIT_ANCHOR_KEEP_DAYS:-180}"
REQUIRE_MATCH="${VARWOF_AUDIT_ANCHOR_REQUIRE_MATCH:-0}"
BIN="${VARWOF_BIN:-/usr/local/bin/varwof}"
STAMP="$(date -u +%Y%m%dT%H%M%SZ)"

[ -x "$BIN" ] || { echo "ERROR: varwof binary not executable: $BIN" >&2; exit 1; }
[ -r "$CERT" ] || { echo "ERROR: anchor signer certificate not readable: $CERT" >&2; exit 1; }
[ -r "$KEY" ] || { echo "ERROR: anchor signer key not readable: $KEY" >&2; exit 1; }

umask 077
mkdir -p "$OUTDIR"
OUT="$OUTDIR/audit-anchor-$STAMP.json"

"$BIN" --config "$CONFIG" audit anchor --out "$OUT" --cert "$CERT" --key "$KEY"

# Re-verify the just-written bundle and pin the signer certificate.
"$BIN" --config "$CONFIG" audit anchor-verify --file "$OUT" --cert "$CERT"

BASE="$(basename "$OUT")"
(
  cd "$OUTDIR"
  sha256sum "$BASE" "$BASE.p7s" > "$BASE.sha256"
)
chmod 600 "$OUT" "$OUT.p7s" "$OUT.sha256" 2>/dev/null || true

# Compare the anchor tail with the live audit head. In a busy service new
# entries may legitimately be appended after the anchor was written; report
# that as "advanced" unless REQUIRE_MATCH=1 is configured.
HEAD_OUT="$("$BIN" --config "$CONFIG" audit head)"
HEAD_STATE="$(python3 - "$OUT" "$HEAD_OUT" "$REQUIRE_MATCH" <<'PY'
import json, sys
anchor = json.load(open(sys.argv[1], encoding="utf-8"))
head = dict(tok.split("=", 1) for tok in sys.argv[2].split() if "=" in tok)
entries = int(head.get("entries", "-1"))
cur_hash = head.get("hash", "")
match = entries == anchor.get("entries") and cur_hash == anchor.get("head_hash")
state = "current" if match else "advanced"
print(f"{state} current_entries={entries}")
if sys.argv[3] == "1" and not match:
    sys.exit(1)
PY
)" || {
  echo "ERROR: audit anchor head does not match current head" >&2
  exit 1
}
echo "anchor bundle: $OUT ($HEAD_STATE)"

if [ -n "$WORM_DIR" ]; then
  mkdir -p "$WORM_DIR"
  for f in "$OUT" "$OUT.p7s" "$OUT.sha256"; do
    name="$(basename "$f")"
    dest="$WORM_DIR/$name"
    tmp="$dest.tmp.$$"
    cp "$f" "$tmp"
    mv "$tmp" "$dest"
    chmod 0444 "$dest" 2>/dev/null || true
    src_sum="$(sha256sum "$f" | awk '{print $1}')"
    dst_sum="$(sha256sum "$dest" | awk '{print $1}')"
    if [ "$src_sum" != "$dst_sum" ]; then
      echo "ERROR: WORM copy checksum mismatch for $dest" >&2
      exit 1
    fi
  done
  echo "worm copy: $WORM_DIR"
fi

if [ "$KEEP_DAYS" -gt 0 ] 2>/dev/null; then
  find "$OUTDIR" -maxdepth 1 -type f \
    \( -name 'audit-anchor-*.json' -o -name 'audit-anchor-*.json.p7s' -o -name 'audit-anchor-*.json.sha256' \) \
    -mtime +"$KEEP_DAYS" -delete 2>/dev/null || true
fi
