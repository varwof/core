#!/usr/bin/env bash
# Smoke-test encrypted backup + restore using a throwaway real PKI tree.
# Restores into an empty directory, then starts the restored service and
# requires /healthz to report status=ok (including crl_status=ok) immediately.
set -euo pipefail

ROOT=$(cd "$(dirname "$0")/.." && pwd)
TMP=$(mktemp -d)
SERVER_PID=""
cleanup() {
  if [ -n "$SERVER_PID" ] && kill -0 "$SERVER_PID" 2>/dev/null; then
    kill "$SERVER_PID" 2>/dev/null || true
    wait "$SERVER_PID" 2>/dev/null || true
  fi
  rm -rf "$TMP"
}
trap cleanup EXIT

BIN="${VARWOF_BIN:-$TMP/varwof}"
if [ ! -x "$BIN" ]; then
  (cd "$ROOT" && go build -buildvcs=false -o "$BIN" ./cmd/pki/)
fi

PKI="$TMP/pki"
OUT="$TMP/out"
PASS="$TMP/passphrase"
mkdir -p "$PKI" "$OUT"
printf 'test-passphrase\n' > "$PASS"
chmod 600 "$PASS"

# 1. Build a real PKI (DB + CA/issuer keys + config + initial CRLs).
"$BIN" init-full \
  --org TestCorp \
  --domain test.varwof.com \
  --out-dir "$PKI" \
  --config-out "$PKI/core.json" \
  --default-key-type ecdsa-p256 >/dev/null 2>&1
CONFIG="$PKI/core.json"

mkdir -p "$PKI/capability_schemes/std/test-v1"
printf '{"capabilities":[]}\n' > "$PKI/capability_schemes/std/test-v1/v1.json"
chmod 600 "$PKI/root/private/ca.key" "$CONFIG"
test -n "$(find "$PKI/crl" -type f -name '*.crl' -print -quit)"

# Keep the temporary server off the production ports. The restored service
# only needs the public HTTP listener for /healthz.
read -r HTTP_PORT < <(python3 - <<'PY'
import socket
s = socket.socket()
s.bind(("127.0.0.1", 0))
print(s.getsockname()[1])
s.close()
PY
)
python3 - "$CONFIG" "$HTTP_PORT" <<'PY'
import json, sys
path, port = sys.argv[1], sys.argv[2]
with open(path, "r", encoding="utf-8") as f:
    cfg = json.load(f)
serve = cfg.setdefault("serve", {})
serve["addr"] = "127.0.0.1:" + port
serve["tls_addr"] = ""
with open(path, "w", encoding="utf-8") as f:
    json.dump(cfg, f, indent=2)
PY
chmod 600 "$CONFIG"

# 2. Encrypted backup + archive content checks.
VARWOF_CORE_CONFIG="$CONFIG" \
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

openssl enc -d -aes-256-cbc -pbkdf2 -in "$KEYS_ENC" -pass "file:$PASS" \
  | tar -tzf - > "$TMP/archive.list"
grep -q '^./root/private/ca.key$' "$TMP/archive.list"
grep -q '^./root/certs/ca.pem$' "$TMP/archive.list"
grep -q '^./capability_schemes/std/test-v1/v1.json$' "$TMP/archive.list"
grep -q '^./core.json$' "$TMP/archive.list"
grep -Eq '^\./crl/[^/]+\.crl$' "$TMP/archive.list"

# 3. Simulate host loss: delete the original PKI tree, then restore into it.
rm -rf "$PKI"
VARWOF_BACKUP_PASSPHRASE_FILE="$PASS" \
VARWOF_CORE_PKI_DIR="$PKI" \
VARWOF_CORE_CONFIG="$CONFIG" \
  "$ROOT/deploy/varwof-core-restore.sh" "$DB_ENC" "$KEYS_ENC" >/dev/null

test -s "$PKI/pki.db"
test -s "$PKI/core.json"
test -s "$PKI/root/private/ca.key"
test -s "$PKI/root/certs/ca.pem"
test -s "$PKI/capability_schemes/std/test-v1/v1.json"
test -n "$(find "$PKI/crl" -type f -name '*.crl' -print -quit)"
test -d "$PKI/.pre-restore-"*

# 4. Restored DB must be openable and audit-queryable.
"$BIN" --config "$CONFIG" audit verify >/dev/null

# 5. Restored service must report healthy immediately (CRL files restored).
"$BIN" --config "$CONFIG" serve >"$TMP/serve.log" 2>&1 &
SERVER_PID=$!
HEALTH="$TMP/health.json"
ready=0
for _ in $(seq 1 50); do
  if curl -fsS "http://127.0.0.1:$HTTP_PORT/healthz" -o "$HEALTH" 2>/dev/null; then
    ready=1
    break
  fi
  if ! kill -0 "$SERVER_PID" 2>/dev/null; then
    echo "ERROR: restored service exited during startup" >&2
    cat "$TMP/serve.log" >&2
    exit 1
  fi
  sleep 0.2
done
if [ "$ready" -ne 1 ]; then
  echo "ERROR: restored service did not become ready" >&2
  cat "$TMP/serve.log" >&2
  exit 1
fi
python3 - "$HEALTH" <<'PY'
import json, sys
with open(sys.argv[1], "r", encoding="utf-8") as f:
    health = json.load(f)
assert health.get("status") == "ok", health
assert health.get("db") == "ok", health
assert health.get("crl_status") == "ok", health
assert health.get("tsa_signer") == "ok", health
assert health.get("ocsp_signer") == "ok", health
PY
kill "$SERVER_PID" 2>/dev/null || true
wait "$SERVER_PID" 2>/dev/null || true
SERVER_PID=""

# 6. Wrong passphrase must fail.
if VARWOF_BACKUP_PASSPHRASE_FILE="$PKI/core.json" \
   VARWOF_CORE_PKI_DIR="$TMP/badrestore" \
   VARWOF_CORE_CONFIG="$TMP/badcore.json" \
   "$ROOT/deploy/varwof-core-restore.sh" "$DB_ENC" "$KEYS_ENC" >/dev/null 2>&1; then
  echo "ERROR: restore succeeded with wrong passphrase" >&2
  exit 1
fi

echo "backup/restore test: ok"
