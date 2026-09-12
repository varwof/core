#!/bin/sh
# Varwof PKI Core backup: database + CA/issuer private keys.
#
# Invoked by varwof-core-backup.timer; safe to run by hand too.
#
#   varwof-core-backup [output-dir]
#
# Two artifacts are written:
#   pki-<stamp>.db          — SQLite database (certificates, metadata, audit)
#   keys-<stamp>.tar.gz     — every */private/*.key under the PKI tree
#
# The database alone is not a recoverable backup: CA and issuer private keys
# live only on disk, so a host loss without the key archive loses the root of
# trust.  The key archive is written 0600 and is non-destructive (originals are
# left in place), so it is safe to run on a timer.
set -e

CONFIG="${VARWOF_CORE_CONFIG:-/etc/varwof/core/core.json}"
PKI_DIR="${VARWOF_CORE_PKI_DIR:-/etc/varwof/core}"
OUTDIR="${1:-/var/lib/varwof/backups}"
STAMP="$(date +%Y%m%d-%H%M%S)"

mkdir -p "$OUTDIR"
/usr/local/bin/varwof --config "$CONFIG" db backup \
  -out "$OUTDIR/pki-$STAMP.db"
echo "database backup written to $OUTDIR/pki-$STAMP.db"

# CA/issuer private keys are on disk only (the database stores certificates and
# metadata).  Archive them with their relative layout so restore can put each
# key back where it belongs.  umask 077 keeps the archive owner-only.
umask 077
KEYS="$OUTDIR/keys-$STAMP.tar.gz"
if find "$PKI_DIR" -path '*/private/*.key' -type f -print -quit | grep -q .; then
  (cd "$PKI_DIR" && find . -path '*/private/*.key' -type f -print0 \
    | tar --null -T - -czf "$KEYS")
  chmod 600 "$KEYS"
  sha256sum "$KEYS" > "$KEYS.sha256"
  chmod 600 "$KEYS.sha256"
  echo "private-key backup written to $KEYS"
else
  echo "WARNING: no private keys found under $PKI_DIR; key archive skipped" >&2
fi

# Prune backups older than 90 days.
find "$OUTDIR" -name 'pki-*.db' -mtime +90 -delete 2>/dev/null || true
find "$OUTDIR" -name 'keys-*.tar.gz' -mtime +90 -delete 2>/dev/null || true
find "$OUTDIR" -name 'keys-*.tar.gz.sha256' -mtime +90 -delete 2>/dev/null || true
