#!/bin/sh
# Varwof PKI Core restore helper.
#
#   varwof-core-restore <db-backup> <keys-backup.tar.gz> [--keys-only]
#
# Restores a backup produced by varwof-core-backup. The service should be
# stopped first. Existing files are copied aside into .pre-restore-<stamp>
# before being replaced. This script handles SQLite DB backups and the
# keys/config archive; for PostgreSQL/MySQL restore the dump with pg_restore /
# gzip | mysql as usual, then run with --keys-only.
#
# If the input ends in .enc, VARWOF_BACKUP_PASSPHRASE_FILE must point to the
# passphrase file; checksums (.sha256) are verified before decryption.
set -eu

PKI_DIR="${VARWOF_CORE_PKI_DIR:-/etc/varwof/core}"
CONFIG="${VARWOF_CORE_CONFIG:-/etc/varwof/core/core.json}"
PASS_FILE="${VARWOF_BACKUP_PASSPHRASE_FILE:-}"
STAMP="$(date +%Y%m%d-%H%M%S)"
CLEANUP=""
trap 'for f in $CLEANUP; do rm -f "$f"; done' EXIT

usage() {
  echo "usage: $0 <db-backup> <keys-backup.tar.gz> [--keys-only]" >&2
  exit 2
}

verify_checksum() {
  f="$1"
  if [ -r "$f.sha256" ]; then
    (cd "$(dirname "$f")" && sha256sum -c "$(basename "$f").sha256") || {
      echo "ERROR: checksum verification failed for $f" >&2
      exit 1
    }
  fi
}

# decrypt_if_needed sets DECRYPTED to the plaintext path (temp file if .enc).
decrypt_if_needed() {
  src="$1"
  case "$src" in
    *.enc)
      if [ -z "$PASS_FILE" ] || [ ! -r "$PASS_FILE" ]; then
        echo "ERROR: $src is encrypted; set VARWOF_BACKUP_PASSPHRASE_FILE" >&2
        exit 1
      fi
      command -v openssl >/dev/null 2>&1 || {
        echo "ERROR: openssl is required to decrypt $src" >&2
        exit 1
      }
      tmp="$(mktemp "${TMPDIR:-/tmp}/varwof-restore.XXXXXX")"
      chmod 600 "$tmp"
      CLEANUP="$CLEANUP $tmp"
      openssl enc -d -aes-256-cbc -pbkdf2 -in "$src" -out "$tmp" -pass "file:$PASS_FILE"
      DECRYPTED="$tmp"
      ;;
    *)
      DECRYPTED="$src"
      ;;
  esac
}

DB_BACKUP=""
KEYS_BACKUP=""
KEYS_ONLY=0
for arg in "$@"; do
  case "$arg" in
    --keys-only) KEYS_ONLY=1 ;;
    -h|--help) usage ;;
    *)
      if [ -z "$DB_BACKUP" ]; then DB_BACKUP="$arg"
      elif [ -z "$KEYS_BACKUP" ]; then KEYS_BACKUP="$arg"
      else usage
      fi
      ;;
  esac
done

[ -n "$KEYS_BACKUP" ] || usage
[ -r "$KEYS_BACKUP" ] || { echo "ERROR: cannot read keys archive $KEYS_BACKUP" >&2; exit 1; }
verify_checksum "$KEYS_BACKUP"
decrypt_if_needed "$KEYS_BACKUP"
KEYS_REAL="$DECRYPTED"

# Reject absolute paths and parent traversal in the archive before extracting.
if tar -tzf "$KEYS_REAL" | grep -Eq '(^/|(^|/)\.\.(/|$))'; then
  echo "ERROR: unsafe path in archive $KEYS_BACKUP" >&2
  exit 1
fi

PRE="$PKI_DIR/.pre-restore-$STAMP"
mkdir -p "$PRE"

# Resolve configured DB DSN for non-SQLite restore (env override wins).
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

if [ "$KEYS_ONLY" -eq 0 ]; then
  [ -n "$DB_BACKUP" ] || {
    echo "ERROR: DB backup argument required (or pass --keys-only)" >&2
    exit 2
  }
  [ -r "$DB_BACKUP" ] || { echo "ERROR: cannot read DB backup $DB_BACKUP" >&2; exit 1; }
  verify_checksum "$DB_BACKUP"
  DB_NAME="$DB_BACKUP"
  case "$DB_NAME" in
    *.enc) DB_NAME="${DB_NAME%.enc}" ;;
  esac
  case "$DB_NAME" in
    *.db)
      decrypt_if_needed "$DB_BACKUP"
      DB_SRC="$DECRYPTED"
      DB_TARGET="$PKI_DIR/pki.db"
      if [ -r "$CONFIG" ]; then
        DB_TARGET="$(python3 - "$CONFIG" "$DB_TARGET" <<'PY'
import json, sys
try:
    with open(sys.argv[1], "r", encoding="utf-8") as f:
        db = json.load(f).get("db", "")
    if db and not db.startswith(("postgres://", "postgresql://", "mysql://", "mariadb://", "sqlite://")):
        print(db)
    elif db.startswith("sqlite://"):
        print(db[len("sqlite://"):])
    else:
        print(sys.argv[2])
except Exception:
    print(sys.argv[2])
PY
)"
      fi
      mkdir -p "$(dirname "$DB_TARGET")"
      [ -f "$DB_TARGET" ] && cp -p "$DB_TARGET" "$PRE/db.before-restore"
      cp -p "$DB_SRC" "$DB_TARGET"
      echo "SQLite database restored to $DB_TARGET"
      ;;
    *.dump)
      case "$DB_DSN" in
        postgres://*|postgresql://*) ;;
        *)
          echo "ERROR: $DB_BACKUP is a PostgreSQL dump, but db is not a postgres:// DSN (set VARWOF_DB_DSN)" >&2
          exit 1
          ;;
      esac
      command -v pg_restore >/dev/null 2>&1 || {
        echo "ERROR: pg_restore is required for PostgreSQL restore" >&2
        exit 1
      }
      decrypt_if_needed "$DB_BACKUP"
      DB_SRC="$DECRYPTED"
      if command -v pg_dump >/dev/null 2>&1; then
        pg_dump --format=custom --file="$PRE/db.before-restore.dump" "$DB_DSN" 2>/dev/null || true
      fi
      pg_restore --clean --if-exists --no-owner --dbname="$DB_DSN" "$DB_SRC"
      echo "PostgreSQL database restored from $DB_BACKUP"
      ;;
    *.sql.gz)
      decrypt_if_needed "$DB_BACKUP"
      DB_SRC="$DECRYPTED"
      case "$DB_DSN" in
        postgres://*|postgresql://*)
          command -v psql >/dev/null 2>&1 || {
            echo "ERROR: psql is required for PostgreSQL SQL restore" >&2
            exit 1
          }
          gzip -dc "$DB_SRC" | psql "$DB_DSN" -v ON_ERROR_STOP=1
          echo "PostgreSQL SQL database restored from $DB_BACKUP"
          ;;
        mysql://*|mariadb://*)
          command -v mysql >/dev/null 2>&1 || {
            echo "ERROR: mysql client is required for MySQL/MariaDB restore" >&2
            exit 1
          }
          python3 - "$DB_DSN" "$DB_SRC" <<'PY'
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
cmd = ["mysql", "--host", host, "--port", port]
if user:
    cmd += ["--user", user]
cmd.append(db)
proc = subprocess.Popen(cmd, stdin=subprocess.PIPE, env=env)
with gzip.open(sys.argv[2], "rb") as src:
    shutil.copyfileobj(src, proc.stdin)
proc.stdin.close()
rc = proc.wait()
if rc != 0:
    sys.exit(rc)
PY
          echo "MySQL/MariaDB database restored from $DB_BACKUP"
          ;;
        *)
          echo "ERROR: $DB_BACKUP is a gzipped SQL dump, but db is not a postgres/mysql DSN (set VARWOF_DB_DSN)" >&2
          exit 1
          ;;
      esac
      ;;
    *)
      echo "ERROR: unrecognized DB backup format: $DB_BACKUP" >&2
      exit 1
      ;;
  esac
fi

# Back up existing key/config files before overwriting.
if [ -d "$PKI_DIR" ]; then
  (cd "$PKI_DIR" && find . -path '*/private/*.key' -type f -print0 \
    | tar --null -T - -czf "$PRE/keys.before-restore.tar.gz" 2>/dev/null) || true
  for f in core.json authz.json routes.json policy.json; do
    [ -f "$PKI_DIR/$f" ] && cp -p "$PKI_DIR/$f" "$PRE/$f"
  done
fi

tar -C "$PKI_DIR" -xzf "$KEYS_REAL"
echo "keys/config restored from $KEYS_BACKUP into $PKI_DIR"
echo "previous files preserved under $PRE"
