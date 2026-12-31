#!/bin/sh
# Varwof PKI Core backup: database + CA/issuer private keys + small config files.
#
# Invoked by varwof-core-backup.timer; safe to run by hand too.
#
#   varwof-core-backup [output-dir]
#
# Artifacts:
#   pki-<stamp>.db          — SQLite database (or .dump/.sql.gz for PG/MySQL)
#   keys-<stamp>.tar.gz     — private keys, public certificates, CRL files,
#                             capability data and config/authz/routes/policy files
#   *.sha256                — checksums for the above
#
# If VARWOF_BACKUP_PASSPHRASE_FILE points to a readable passphrase file, the DB
# and key archives are encrypted with OpenSSL AES-256-CBC + PBKDF2 and the
# plaintext copies are removed (artifacts gain a .enc suffix).
#
# The database alone is not a recoverable backup: CA and issuer private keys
# live only on disk, so a host loss without the key archive loses the root of
# trust. The key archive is written 0600 and is non-destructive (originals are
# left in place), so it is safe to run on a timer.
set -e

CONFIG="${VARWOF_CORE_CONFIG:-/etc/varwof/core/core.json}"
PKI_DIR="${VARWOF_CORE_PKI_DIR:-/etc/varwof/core}"
OUTDIR="${1:-/var/lib/varwof/backups}"
PASS_FILE="${VARWOF_BACKUP_PASSPHRASE_FILE:-}"
VARWOF_BIN="${VARWOF_BIN:-/usr/local/bin/varwof}"
STAMP="$(date +%Y%m%d-%H%M%S)"

encrypt_artifact() {
  f="$1"
  if [ -n "$PASS_FILE" ] && [ -r "$PASS_FILE" ]; then
    if ! command -v openssl >/dev/null 2>&1; then
      echo "ERROR: openssl is required for VARWOF_BACKUP_PASSPHRASE_FILE" >&2
      exit 1
    fi
    out="$f.enc"
    openssl enc -aes-256-cbc -pbkdf2 -salt -in "$f" -out "$out" -pass "file:$PASS_FILE"
    rm -f "$f" "$f.sha256"
    sha256sum "$out" > "$out.sha256"
    chmod 600 "$out" "$out.sha256" 2>/dev/null || true
    echo "$out"
  else
    sha256sum "$f" > "$f.sha256"
    chmod 600 "$f" "$f.sha256" 2>/dev/null || true
    echo "$f"
  fi
}

mkdir -p "$OUTDIR"

# Optional pre-backup flush: call the running core API's POST
# /api/v1/admin/flush so memory-engine / record-buffer writes reach the DB
# before the snapshot is taken. Set VARWOF_BACKUP_FLUSH_URL (e.g.
# http://127.0.0.1:9081) and either VARWOF_BACKUP_API_TOKEN or
# VARWOF_BACKUP_API_TOKEN_FILE. A failed flush aborts the backup.
if [ -n "${VARWOF_BACKUP_FLUSH_URL:-}" ]; then
  command -v curl >/dev/null 2>&1 || {
    echo "ERROR: curl is required for VARWOF_BACKUP_FLUSH_URL" >&2
    exit 1
  }
  FLUSH_TOKEN="${VARWOF_BACKUP_API_TOKEN:-}"
  if [ -z "$FLUSH_TOKEN" ] && [ -n "${VARWOF_BACKUP_API_TOKEN_FILE:-}" ] && [ -r "${VARWOF_BACKUP_API_TOKEN_FILE}" ]; then
    FLUSH_TOKEN="$(tr -d '\r\n' < "${VARWOF_BACKUP_API_TOKEN_FILE}")"
  fi
  FLUSH_URL="${VARWOF_BACKUP_FLUSH_URL%/}/api/v1/admin/flush"
  if [ -n "$FLUSH_TOKEN" ]; then
    curl -fsS --retry 3 --retry-delay 1 -X POST \
      -H "Authorization: Bearer $FLUSH_TOKEN" "$FLUSH_URL" >/dev/null
  else
    curl -fsS --retry 3 --retry-delay 1 -X POST "$FLUSH_URL" >/dev/null
  fi
  echo "pre-backup flush requested via $FLUSH_URL"
fi

# Resolve the configured DB DSN (fall back to SQLite path when unavailable).
DB_DSN="${VARWOF_DB_DSN:-}"
if [ -z "$DB_DSN" ] && [ -r "$CONFIG" ]; then
  DB_DSN="$(python3 - "$CONFIG" <<'PY'
import json, sys
try:
    with open(sys.argv[1], "r", encoding="utf-8") as f:
        print(json.load(f).get("db", ""))
except Exception:
    pass
PY
)"
fi
if [ -z "$DB_DSN" ]; then
  DB_DSN="$PKI_DIR/pki.db"
fi

case "$DB_DSN" in
  postgres://*|postgresql://*)
    command -v pg_dump >/dev/null 2>&1 || {
      echo "ERROR: pg_dump is required to back up a PostgreSQL database" >&2
      exit 1
    }
    DB_BACKUP="$OUTDIR/pki-$STAMP.dump"
    pg_dump --no-owner --format=custom --file="$DB_BACKUP" "$DB_DSN"
    ;;
  mysql://*|mariadb://*)
    command -v mysqldump >/dev/null 2>&1 || {
      echo "ERROR: mysqldump is required to back up a MySQL/MariaDB database" >&2
      exit 1
    }
    DB_BACKUP="$OUTDIR/pki-$STAMP.sql.gz"
    python3 - "$DB_DSN" "$DB_BACKUP" <<'PY'
import gzip, os, shutil, subprocess, sys, urllib.parse
url = urllib.parse.urlparse(sys.argv[1])
db = url.path.lstrip("/")
if not db:
    sys.exit("MySQL DSN has no database name")
host = url.hostname or "127.0.0.1"
port = str(url.port or 3306)
user = urllib.parse.unquote(url.username or "")
password = urllib.parse.unquote(url.password or "")
env = os.environ.copy()
if password:
    env["MYSQL_PWD"] = password
cmd = ["mysqldump", "--host", host, "--port", port,
       "--single-transaction", "--routines", "--events"]
# MySQL 8 mysqldump queries information_schema.COLUMN_STATISTICS, which
# MariaDB does not expose; disable it when the client supports the flag.
try:
    help_out = subprocess.run(["mysqldump", "--help"], capture_output=True, text=True, timeout=10).stdout
    if "--column-statistics" in help_out:
        cmd.append("--column-statistics=0")
except Exception:
    pass
if user:
    cmd += ["--user", user]
cmd.append(db)
proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, env=env)
with gzip.open(sys.argv[2], "wb") as out:
    shutil.copyfileobj(proc.stdout, out)
rc = proc.wait()
if rc != 0:
    sys.exit(rc)
PY
    ;;
  *)
    DB_BACKUP="$OUTDIR/pki-$STAMP.db"
    "$VARWOF_BIN" --config "$CONFIG" db backup -out "$DB_BACKUP"
    ;;
esac
DB_BACKUP="$(encrypt_artifact "$DB_BACKUP")"
echo "database backup written to $DB_BACKUP"

# Warn when unflushed RecordBuffer/engine records are still in a sidecar WAL:
# the database snapshot above does not contain them.
for w in "$PKI_DIR"/*records.wal "$PKI_DIR"/*.db-records.wal; do
  [ -s "$w" ] || continue
  echo "WARNING: non-empty WAL $w is not included in the DB snapshot; flush/stop core before backing up or archive it separately" >&2
done

# CA/issuer private keys are on disk only (the database stores certificates and
# metadata). Archive them, plus the small config/authz/policy files needed to
# restore the service, with their relative layout. umask 077 keeps the archive
# owner-only.
# Resolve the configured CRL output directory so CRL files are archived too.
# healthz reports degraded when the newest CRL is missing or expired; restoring
# only the DB/keys would otherwise leave a restored host degraded until the
# next 24h renew tick.
CRL_OUTDIR="${VARWOF_CRL_OUTPUT_DIR:-}"
if [ -z "$CRL_OUTDIR" ] && [ -r "$CONFIG" ]; then
  CRL_OUTDIR="$(python3 - "$CONFIG" <<'PY'
import json, sys
try:
    with open(sys.argv[1], "r", encoding="utf-8") as f:
        print(json.load(f).get("crl", {}).get("output_dir", ""))
except Exception:
    pass
PY
)"
fi
CRL_REL=""
if [ -n "$CRL_OUTDIR" ]; then
  case "$CRL_OUTDIR" in
    "$PKI_DIR"/*) CRL_REL="./${CRL_OUTDIR#"$PKI_DIR"/}" ;;
    /*) echo "WARNING: crl.output_dir $CRL_OUTDIR is outside $PKI_DIR; CRL files are not archived" >&2 ;;
    *) CRL_REL="./${CRL_OUTDIR#./}" ;;
  esac
else
  CRL_REL="./crl"
fi

umask 077
KEYS="$OUTDIR/keys-$STAMP.tar.gz"
if find "$PKI_DIR" -path '*/private/*.key' -type f -print -quit | grep -q .; then
  (cd "$PKI_DIR" && {
      find . -path '*/private/*.key' -type f -print0
      find . -name '*.pem' -type f -print0
      [ -n "$CRL_REL" ] && [ -d "$CRL_REL" ] && find "$CRL_REL" -type f -name '*.crl' -print0
      [ -d ./capability_schemes ] && find ./capability_schemes -type f -print0
      for f in core.json authz.json routes.json policy.json; do
        [ -f "./$f" ] && printf './%s\0' "$f"
      done
    } | tar --null -T - -czf "$KEYS")
  chmod 600 "$KEYS"
  KEYS="$(encrypt_artifact "$KEYS")"
  echo "private-key/cert/config/capability backup written to $KEYS"
else
  echo "WARNING: no private keys found under $PKI_DIR; key archive skipped" >&2
fi

# Prune backups older than 90 days.
find "$OUTDIR" -name 'pki-*.db' -mtime +90 -delete 2>/dev/null || true
find "$OUTDIR" -name 'pki-*.dump' -mtime +90 -delete 2>/dev/null || true
find "$OUTDIR" -name 'pki-*.sql.gz' -mtime +90 -delete 2>/dev/null || true
find "$OUTDIR" -name 'pki-*.enc' -mtime +90 -delete 2>/dev/null || true
find "$OUTDIR" -name 'pki-*.sha256' -mtime +90 -delete 2>/dev/null || true
find "$OUTDIR" -name 'keys-*.tar.gz' -mtime +90 -delete 2>/dev/null || true
find "$OUTDIR" -name 'keys-*.tar.gz.enc' -mtime +90 -delete 2>/dev/null || true
find "$OUTDIR" -name 'keys-*.sha256' -mtime +90 -delete 2>/dev/null || true
