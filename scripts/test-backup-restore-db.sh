#!/usr/bin/env bash
# Smoke-test encrypted backup + restore against a real PostgreSQL or MySQL/MariaDB
# database. Usage:
#   VARWOF_TEST_DB_DSN='postgres://user:pass@host:5432/db?sslmode=disable' \
#     ./scripts/test-backup-restore-db.sh
# or: ./scripts/test-backup-restore-db.sh "$DSN"
set -euo pipefail

ROOT=$(cd "$(dirname "$0")/.." && pwd)
DSN="${1:-${VARWOF_TEST_DB_DSN:-}}"
if [ -z "$DSN" ]; then
  echo "usage: VARWOF_TEST_DB_DSN=<postgres|mysql DSN> $0 [dsn]" >&2
  exit 2
fi
case "$DSN" in
  postgres://*|postgresql://*) BACKEND=postgresql ;;
  mysql://*|mariadb://*) BACKEND=mysql ;;
  *) echo "ERROR: DSN must start with postgres:// or mysql://" >&2; exit 2 ;;
esac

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

"$BIN" init-full \
  --org TestCorp \
  --domain test.varwof.com \
  --out-dir "$PKI" \
  --config-out "$PKI/core.json" \
  --default-key-type ecdsa-p256 \
  --db-dsn "$DSN" >/dev/null 2>&1
CONFIG="$PKI/core.json"

mkdir -p "$PKI/capability_schemes/std/test-v1"
printf '{"capabilities":[]}\n' > "$PKI/capability_schemes/std/test-v1/v1.json"
chmod 600 "$PKI/root/private/ca.key" "$CONFIG"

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

HEAD_BEFORE="$("$BIN" --config "$CONFIG" audit head)"

VARWOF_CORE_CONFIG="$CONFIG" \
VARWOF_CORE_PKI_DIR="$PKI" \
VARWOF_BIN="$BIN" \
VARWOF_BACKUP_PASSPHRASE_FILE="$PASS" \
  "$ROOT/deploy/varwof-core-backup.sh" "$OUT" >/dev/null

case "$BACKEND" in
  postgresql) DB_ENC=$(ls "$OUT"/pki-*.dump.enc) ;;
  mysql) DB_ENC=$(ls "$OUT"/pki-*.sql.gz.enc) ;;
esac
KEYS_ENC=$(ls "$OUT"/keys-*.tar.gz.enc)
test -s "$DB_ENC"
test -s "$DB_ENC.sha256"
test -s "$KEYS_ENC"
test -s "$KEYS_ENC.sha256"

openssl enc -d -aes-256-cbc -pbkdf2 -in "$KEYS_ENC" -pass "file:$PASS" \
  | tar -tzf - > "$TMP/archive.list"
grep -q '^./core.json$' "$TMP/archive.list"
grep -Eq '^\./crl/[^/]+\.crl$' "$TMP/archive.list"

# Mutate the live database after the backup; restore must remove this marker.
"$BIN" --config "$CONFIG" user add --username restore-marker --password 'RestoreTest1' --role readonly >/dev/null 2>&1
"$BIN" --config "$CONFIG" user list | grep -q restore-marker

# Simulate host loss: delete local PKI tree, then restore DB + keys/config.
rm -rf "$PKI"
VARWOF_BACKUP_PASSPHRASE_FILE="$PASS" \
VARWOF_CORE_PKI_DIR="$PKI" \
VARWOF_CORE_CONFIG="$CONFIG" \
VARWOF_DB_DSN="$DSN" \
  "$ROOT/deploy/varwof-core-restore.sh" "$DB_ENC" "$KEYS_ENC" >/dev/null

test -s "$PKI/core.json"
test -s "$PKI/root/private/ca.key"
test -n "$(find "$PKI/crl" -type f -name '*.crl' -print -quit)"

HEAD_AFTER="$("$BIN" --config "$CONFIG" audit head)"
if [ "$HEAD_BEFORE" != "$HEAD_AFTER" ]; then
  echo "ERROR: restored audit head differs: before=[$HEAD_BEFORE] after=[$HEAD_AFTER]" >&2
  exit 1
fi
if "$BIN" --config "$CONFIG" user list | grep -q restore-marker; then
  echo "ERROR: post-backup marker survived restore" >&2
  exit 1
fi
"$BIN" --config "$CONFIG" audit verify >/dev/null

"$BIN" --config "$CONFIG" serve >"$TMP/serve.log" 2>&1 &
SERVER_PID=$!
HEALTH="$TMP/health.json"
ready=0
for _ in $(seq 1 100); do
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
PY
kill "$SERVER_PID" 2>/dev/null || true
wait "$SERVER_PID" 2>/dev/null || true
SERVER_PID=""

echo "backup/restore ($BACKEND) test: ok"
