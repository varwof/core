# HA & Operations Runbook

> Version: 2026-12-31
> Companions: `deployment-hardening.md`, `audit-compliance.md`,
> `private-key-hygiene.md`

This runbook covers multi-instance topology, consistency boundaries, failover,
audit anchoring, and key/TLS rotation procedures.

## 1. Deployment topology

| Role | Recommended layout | Notes |
|------|--------------------|-------|
| API + Web + full service | Active-standby | Only one active instance per database; enforced by `LockKeyServe` |
| TSA (`serve tsa`) | Active-active behind a load balancer | Stateless request handling; shared signer cert/key (read-only) |
| OCSP (`serve ocsp`) | Active-active behind a load balancer | Reads status from the shared database; cache is per node |
| CRL (`serve crl`) | Active-active | Distributed renewal lock elects one generator per tick; all nodes must share `crl.output_dir` |
| Database | PostgreSQL or MySQL/MariaDB for multi-host HA | SQLite file locks only coordinate processes on the same host/filesystem |
| PostgreSQL/MySQL | Same database from all nodes | All locks are server-side advisory locks or `GET_LOCK` |

The full/API service holds memory-authoritative state (engine, record buffer,
revocation cache, DPoP replay cache). Do not run two API/full instances
concurrently against one database; a second instance exits at startup with
`another core API/full instance is already active for this database`. Service
supervisors with `Restart=on-failure` (systemd/Kubernetes) provide automatic
standby takeover after the active instance exits.

## 2. Shared state and consistency

| State | Mechanism | Multi-instance behavior |
|-------|-----------|-------------------------|
| DA nonces | `da_nonces` table + engine rebuild on startup | Shared DB uniqueness; API/full is single-active |
| Renewal-token nonces | `nonces` table (`StoreNonce`/`ConsumeNonce`) | Shared DB; one-time-use CAS semantics |
| Audit hash chain | `audit_log` + `LockKeyAudit` distributed lock | Appends are serialized across processes and hosts |
| CRL numbers | `crl_number_state` + CRL generation/renewal locks | Monotonic numbers survive restarts; renewal lock is released after every pass |
| Revocations | `certificates.status` in the shared DB | New API instances reload from DB; standalone OCSP/CRL read DB directly |
| OCSP request nonce | Echoed from request into response | Stateless; active-active safe |
| OCSP response cache | Node-local memory or `ocsp.cache_file` | Keep cache file node-local; cached hits re-check authoritative status in DB |
| Rate limiting | Per-process token bucket | Per-node budget only. For a global fleet limit divide `rate_limit.rate/burst` by replica count or enforce at the edge/WAF |
| DPoP proof JTI | Process-local store with 5-minute TTL | API/full is single-active; a failover starts a fresh store and resets the 5-minute replay window |

## 3. Single-active API/full failover

1. Confirm the active instance is unhealthy or intentionally draining.
2. Stop it cleanly when possible: `sudo systemctl stop varwof-core` (or stop
   the container). The advisory/file lock is released when its DB connection or
   process exits.
3. Start the standby: `sudo systemctl start varwof-core`; with
   `Restart=on-failure` a waiting standby can retry every
   `RestartSec=3`.
4. Verify:
   - `/healthz` returns `status: ok` with `db`, `tsa_signer`,
     `ocsp_signer`, `crl_status` all `ok`;
   - `varwof --config /etc/varwof/core/core.json audit verify` succeeds;
   - `varwof --config /etc/varwof/core/core.json audit head` matches the
     expected tail (or anchor check reports only expected new entries);
   - a test OCSP query passes strict verification and CRL files are fresh.

`scripts/test-ha-failover.sh` drives this refusal/takeover flow against a real
PostgreSQL or MariaDB database (including post-failover audit, OCSP, CRL,
backup, and anchor checks); CI runs it for both backends.
5. If a lock appears stuck, inspect the database for the old session (for
   PostgreSQL `pg_locks` with the advisory key from `LockKeyServe`; for MySQL
   `IS_FREE_LOCK`) and terminate the stale client session; never run two active
   API/full processes as a workaround.

For multi-host HA, use PostgreSQL or MySQL. SQLite `flock` locks coordinate
only processes sharing the same local filesystem, not separate hosts.

## 4. Multi-instance TSA / OCSP / CRL

- **TSA**: run multiple `varwof serve tsa` instances behind a TCP/HTTP load
  balancer. Mount the signer certificate and private key read-only; renewal is
  performed by the configured renewal loop or the management API.
- **OCSP**: run multiple `varwof serve ocsp` instances against the shared DB.
  Each node may use a local `ocsp.cache_file`; revocation/expiry checks re-query
  the DB before serving a cached response. Recommended strict client check:
  `openssl ocsp -issuer <ca.pem> -cert <leaf.pem> -url <ocsp-url> -resp_text`
  (without `-noverify`; delegated signer responses need the trust-chain
  `-CAfile`).
- **CRL**: run multiple `varwof serve crl` instances only when
  `crl.output_dir` is a shared filesystem or object-store mount visible to all
  nodes. The `LockKeyCRLRenew` lock ensures one node generates each renewal
  pass; all nodes serve the refreshed files from the shared output directory.

## 5. Audit anchor automation and WORM retention

Install the helper and optional timer templates:

```bash
sudo install -m 0755 deploy/varwof-audit-anchor.sh /usr/local/bin/varwof-audit-anchor
sudo install -m 0644 deploy/varwof-audit-anchor.service \
                 deploy/varwof-audit-anchor.timer /etc/systemd/system/
sudo systemctl daemon-reload
```

Configure `/etc/systemd/system/varwof-audit-anchor.service` (or invoke the
script from your scheduler) with:

```bash
export VARWOF_CORE_CONFIG=/etc/varwof/core/core.json
export VARWOF_AUDIT_ANCHOR_DIR=/var/lib/varwof/audit-anchors
export VARWOF_AUDIT_ANCHOR_CERT=/etc/varwof/core/admins/audit-anchor.pem
export VARWOF_AUDIT_ANCHOR_KEY=/etc/varwof/core/admins/audit-anchor-key.pem
export VARWOF_AUDIT_ANCHOR_WORM_DIR=/mnt/worm/varwof-audit  # optional
/usr/local/bin/varwof-audit-anchor
```

The helper verifies the complete chain, writes
`audit-anchor-<UTC>.json` plus `.p7s` and `.sha256`, re-verifies the signature,
compares the anchor tail with `audit head`, copies the bundle to the WORM mount
if configured, and prunes local copies older than
`VARWOF_AUDIT_ANCHOR_KEEP_DAYS` (default 180). Enable the timer only after the
signer files and WORM mount are provisioned:

```bash
sudo systemctl enable --now varwof-audit-anchor.timer
```

Use a dedicated admin/CA signing key, keep it `0600`, and retain public signer
certificates for historical anchor verification.

## 6. Periodic anchor/head verification

```bash
varwof --config /etc/varwof/core/core.json audit head
varwof --config /etc/varwof/core/core.json audit anchor-verify \
  --file /var/lib/varwof/audit-anchors/<anchor>.json \
  --cert /etc/varwof/core/admins/audit-anchor.pem
```

- Compare the anchor `entries`/`head_hash` with `audit head` or the previous
  anchor. `head=current` means no new entries since export; `head=advanced`
  means new entries were appended.
- For quiet windows or change-control checks set
  `VARWOF_AUDIT_ANCHOR_REQUIRE_MATCH=1` so export fails if the head moved
  unexpectedly.
- A signature failure, schema/head mismatch, or an unexplained mismatch
  between consecutive anchors is an incident: stop writes, preserve DB/WORM
  copies, and restore from a verified backup if tampering is confirmed.

## 7. Key and TLS certificate rotation

### CA master key

1. Inspect state:
   `GET /api/v1/ca/{name}/rotation` (requires `ca:info`; scoped admins only
   for their CA). Confirm `needs_rotation` / `transition_active`.
2. Prepare the new CA certificate and matching private key PEM. The new
   certificate must be a CA certificate whose public key matches the key.
3. Rotate as superadmin/admin with `config:write`:
   `POST /api/v1/ca/{name}/rotate` with
   `{"cert":"/path/new-ca.pem","key":"/path/new-ca.key"}` (or inline
   `cert_pem`/`key_pem`). The previous signer remains as legacy for the
   transition window; current state is visible at
   `GET /api/v1/ca/{name}/rotation`.
4. Issue a test certificate under the CA, verify its chain and signature,
   then update config/backup/key-escrow records. Rotate before the 7-day
   monitor warning; keep the previous public certificate for verification.

### TSA signer and TLS certificates

- TSA signer: use `POST /api/v1/tsa/cert/renew` or
  `POST /api/v1/tsa/cert/rotate` (requires `config:write`); TSA sub-CA renewal
  requires Root CA approval and a new sub-CA certificate.
- OCSP signer: replace the configured `ocsp.signer_cert`/`signer_key` files
  with a delegate certificate issued by the target CA with id-kp-OCSPSigning
  (or let the CA sign its own responses), then reload config (`SIGHUP` / config
  watch flushes the signer cache) or restart, and verify strictly with
  `openssl ocsp` without `-noverify`.
- API/mTLS/gateway TLS: install the new certificate/key/chain at the
  configured paths, then **restart** the service. `SIGHUP` hot reload refreshes
  policy, routes, DB, TSA/OCSP handlers, CRL loop, and signer caches, but the
  HTTP/TLS listener certificates are loaded at startup. Verify with
  `openssl s_client` and `/healthz`, and keep the old certificate until
  rollover completes.

### Audit anchor signer

Replace `VARWOF_AUDIT_ANCHOR_CERT`/`KEY` files together, run one test export,
verify it with the new certificate, and retain the old public certificate so
historical anchor signatures remain verifiable.

## 8. Recovery checklist

1. Restore DB/keys/config with `varwof-core-restore` (or PG/MySQL restore +
   `--keys-only`).
2. Start the active API/full instance and wait for the serve lock.
3. Verify `/healthz` reports `status: ok` and `crl_status: ok`; regenerate CRLs
   if a restored archive is older than the CRL validity window.
4. Run `audit verify`, export a fresh anchor, and verify it.
5. Spot-check OCSP good/revoked and TSA Granted responses.
6. Reconfirm backup and audit-anchor timers/schedulers and WORM copies.
