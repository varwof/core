#!/usr/bin/env bash
# Smoke-test single-active API/full failover against a real PostgreSQL or
# MySQL/MariaDB database: start instance A, prove instance B cannot acquire the
# serve lock, stop A, then prove B takes over and serves health/audit/OCSP/CRL,
# backup, and audit anchor operations.
#
# Usage:
#   VARWOF_TEST_DB_DSN='postgres://user:pass@host:5432/ha_db?sslmode=disable' \
#     ./scripts/test-ha-failover.sh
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
PID_A=""
PID_B=""
cleanup() {
  for pid in "$PID_B" "$PID_A"; do
    if [ -n "$pid" ] && kill -0 "$pid" 2>/dev/null; then
      kill "$pid" 2>/dev/null || true
      wait "$pid" 2>/dev/null || true
    fi
  done
  rm -rf "$TMP"
}
trap cleanup EXIT

BIN="${VARWOF_BIN:-$TMP/varwof}"
if [ ! -x "$BIN" ]; then
  (cd "$ROOT" && go build -buildvcs=false -o "$BIN" ./cmd/pki/)
fi

PKI="$TMP/pki"
OUT="$TMP/backup"
mkdir -p "$PKI" "$OUT"

"$BIN" init-full \
  --org TestCorp \
  --domain test.varwof.com \
  --out-dir "$PKI" \
  --config-out "$PKI/core.json" \
  --default-key-type ecdsa-p256 \
  --db-dsn "$DSN" >/dev/null 2>&1
CONFIG="$PKI/core.json"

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

# Prepare a certificate so failover also validates OCSP/CRL afterwards.
"$BIN" --config "$CONFIG" issue \
  --ca "TestCorp People CA" \
  --profile tls-client \
  --cn ha-failover.test \
  --validity 1 \
  --out "$TMP/ha-cert.pem" \
  --out-key "$TMP/ha-key.pem" >/dev/null 2>&1

HEALTH="$TMP/health.json"
wait_healthy() {
  local pid="$1" log="$2"
  for _ in $(seq 1 100); do
    if curl -fsS "http://127.0.0.1:$HTTP_PORT/healthz" -o "$HEALTH" 2>/dev/null; then
      python3 - "$HEALTH" <<'PY'
import json, sys
with open(sys.argv[1], "r", encoding="utf-8") as f:
    h = json.load(f)
assert h.get("status") == "ok", h
assert h.get("db") == "ok", h
assert h.get("crl_status") == "ok", h
PY
      return 0
    fi
    if ! kill -0 "$pid" 2>/dev/null; then
      echo "ERROR: instance exited during startup" >&2
      cat "$log" >&2
      return 1
    fi
    sleep 0.2
  done
  echo "ERROR: instance did not become healthy" >&2
  cat "$log" >&2
  return 1
}

# 1. Active instance A.
"$BIN" --config "$CONFIG" serve >"$TMP/a.log" 2>&1 &
PID_A=$!
wait_healthy "$PID_A" "$TMP/a.log"

# 2. Standby B must be refused by LockKeyServe while A is active.
set +e
timeout 15 "$BIN" --config "$CONFIG" serve >"$TMP/b-refused.log" 2>&1
REFUSED_RC=$?
set -e
if [ "$REFUSED_RC" -eq 0 ] || [ "$REFUSED_RC" -eq 124 ]; then
  echo "ERROR: standby instance was not refused by serve lock (rc=$REFUSED_RC)" >&2
  cat "$TMP/b-refused.log" >&2
  exit 1
fi
if ! grep -q "another core API/full instance is already active" "$TMP/b-refused.log"; then
  echo "ERROR: standby refusal did not report serve-lock contention" >&2
  cat "$TMP/b-refused.log" >&2
  exit 1
fi
echo "standby refused while active: ok"

# 3. Stop A cleanly and wait for its lock release.
kill "$PID_A" 2>/dev/null || true
wait "$PID_A" 2>/dev/null || true
PID_A=""

# 4. B starts and takes over the lock + listener.
"$BIN" --config "$CONFIG" serve >"$TMP/b.log" 2>&1 &
PID_B=$!
wait_healthy "$PID_B" "$TMP/b.log"
echo "standby takeover: ok"

# 5. Post-failover checks: audit chain, OCSP, CRL, backup, anchor.
"$BIN" --config "$CONFIG" audit verify >/dev/null

openssl ocsp -issuer "$PKI/people/certs/ca.pem" -cert "$TMP/ha-cert.pem" \
  -url "http://127.0.0.1:$HTTP_PORT/ocsp" -timeout 10 -resp_text \
  > "$TMP/ocsp.txt" 2>&1
grep -q 'Cert Status: good' "$TMP/ocsp.txt"

"$BIN" --config "$CONFIG" crl --ca "TestCorp People CA" --out "$TMP/people.crl" >/dev/null
openssl crl -inform DER -in "$TMP/people.crl" -CAfile "$PKI/people/certs/ca.pem" -noout -verify >/dev/null

VARWOF_CORE_CONFIG="$CONFIG" \
VARWOF_CORE_PKI_DIR="$PKI" \
VARWOF_BIN="$BIN" \
  "$ROOT/deploy/varwof-core-backup.sh" "$OUT" >/dev/null
test -n "$(find "$OUT" -maxdepth 1 -type f -name 'pki-*' -print -quit)"
test -n "$(find "$OUT" -maxdepth 1 -type f -name 'keys-*.tar.gz' -print -quit)"

"$BIN" --config "$CONFIG" audit anchor --out "$TMP/anchor.json" \
  --cert "$PKI/root/certs/ca.pem" --key "$PKI/root/private/ca.key" >/dev/null
"$BIN" --config "$CONFIG" audit anchor-verify --file "$TMP/anchor.json" \
  --cert "$PKI/root/certs/ca.pem" >/dev/null

echo "backup + audit anchor after failover: ok"

kill "$PID_B" 2>/dev/null || true
wait "$PID_B" 2>/dev/null || true
PID_B=""

echo "HA failover ($BACKEND) test: ok"
