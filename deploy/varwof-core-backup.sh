#!/bin/sh
# Varwof PKI Core database backup.
#
# Invoked by varwof-core-backup.timer; safe to run by hand too.
#
#   varwof-core-backup [output-dir]
set -e

CONFIG="${VARWOF_CORE_CONFIG:-/etc/varwof/core/core.json}"
OUTDIR="${1:-/var/lib/varwof/backups}"

mkdir -p "$OUTDIR"
/usr/local/bin/varwof --config "$CONFIG" db backup \
  -out "$OUTDIR/pki-$(date +%Y%m%d-%H%M%S).db"
echo "backup written to $OUTDIR"

# Prune backups older than 90 days.
find "$OUTDIR" -name 'pki-*.db' -mtime +90 -delete 2>/dev/null || true
