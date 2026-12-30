#!/usr/bin/env bash
# Smoke-test encrypted backup + restore using a throwaway PKI tree.
set -euo pipefail

ROOT=$(cd "$(dirname "$0")/.." && pwd)
TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT

BIN="${VARWOF_BIN:-$TMP/varwof}"
if [ ! -x "$BIN" ]; then
  (cd "$ROOT" && go build -buildvcs=false -o "$BIN" ./cmd/pki/)
fi

PKI="$TMP/pki"
OUT="$TMP/out"
RESTORE="$TMP/restore/pki"
CONFIG="$TMP/restore-config.json"
PASS="$TMP/passphrase"
mkdir -p \
  "$PKI/root/private" "$PKI/root/certs" \
  "$PKI/capability_schemes/std/test-v1" \
  "$OUT" "$RESTORE"
printf 'test-private-key\n' > "$PKI/root/private/ca.key"
chmod 600 "$PKI/root/private/ca.key"
printf 'test-certificate\n' > "$PKI/root/certs/ca.pem"
printf '{"capabilities":[]}\n' > "$PKI/capability_schemes/std/test-v1/v1.json"
printf '{"db":"%s"}\n' "$PKI/pki.db" > "$PKI/core.json"
chmod 600 "$PKI/core.json"
printf 'test-passphrase\n' > "$PASS"
chmod 600 "$PASS"

VARWOF_CORE_CONFIG="$PKI/core.json" \
VARWOF_CORE_PKI_DIR="$PKI" \
VARWOF_BIN="$BIN" \
VARWOF_BACKUP_PASSPHRASE_FILE="$PASS" \
  "$ROOT/deploy/varwof-core-backup.sh" "$OUT" >/dev/null

DB_ENC=$(ls "$OUT"/pki-*.db.enc)
KEYS_ENC=$(ls "$OUT"/keys-*.tar.gz.enc)
test -s "$DB_ENC"
test -s "$DB_ENC.sha256"
test -s "$KEYS_ENC"
test -s "$KEYS_ENC.sha256"
test ! -e "$OUT"/pki-*.db

# Check archive contents after decryption.
openssl enc -d -aes-256-cbc -pbkdf2 -in "$KEYS_ENC" -pass "file:$PASS" \
  | tar -tzf - > "$TMP/archive.list"
grep -q '^./root/private/ca.key$' "$TMP/archive.list"
grep -q '^./root/certs/ca.pem$' "$TMP/archive.list"
grep -q '^./capability_schemes/std/test-v1/v1.json$' "$TMP/archive.list"
grep -q '^./core.json$' "$TMP/archive.list"

printf '{"db":"%s"}\n' "$RESTORE/pki.db" > "$CONFIG"
chmod 600 "$CONFIG"
VARWOF_BACKUP_PASSPHRASE_FILE="$PASS" \
VARWOF_CORE_PKI_DIR="$RESTORE" \
VARWOF_CORE_CONFIG="$CONFIG" \
  "$ROOT/deploy/varwof-core-restore.sh" "$DB_ENC" "$KEYS_ENC" >/dev/null

test -s "$RESTORE/pki.db"
test -s "$RESTORE/root/private/ca.key"
test -s "$RESTORE/root/certs/ca.pem"
test -s "$RESTORE/capability_schemes/std/test-v1/v1.json"
test -s "$RESTORE/core.json"
test -d "$RESTORE/.pre-restore-"*

# Restored DB must be openable and audit-queryable.
"$BIN" --config "$CONFIG" audit verify >/dev/null

# Wrong passphrase must fail.
if VARWOF_BACKUP_PASSPHRASE_FILE="$PKI/core.json" \
   VARWOF_CORE_PKI_DIR="$TMP/badrestore" \
   VARWOF_CORE_CONFIG="$CONFIG" \
   "$ROOT/deploy/varwof-core-restore.sh" "$DB_ENC" "$KEYS_ENC" >/dev/null 2>&1; then
  echo "ERROR: restore succeeded with wrong passphrase" >&2
  exit 1
fi

echo "backup/restore test: ok"
