# Metrics (Prometheus)

Varwof Core exposes runtime metrics via Prometheus. Metrics are **disabled by default**
(`metrics_enabled=false`). Once enabled, the endpoint covers HTTP traffic, certificate
lifecycle, OCSP/TSA, the in-memory engine, and the Go runtime.

Gaps and roadmap are listed at the end.

## 1. Enabling & access control

All options live in the `serve` section of the config:

| Option | Default | Meaning |
|---|---|---|
| `metrics_enabled` | `false` | Enable the `/metrics` endpoint. Hot-reloadable. |
| `metrics_addr` | `""` | Dedicated internal listener (e.g. `127.0.0.1:9102`). Empty = `/metrics` only on the main mux. **Read at startup; changing requires a restart.** |
| `metrics_public` | `false` | `true` serves `/metrics` on the main mux without authentication. **Default `false` → requires the route permission.** Hot-reloadable. |
| `metrics_token` | `""` | Require `Authorization: Bearer <token>` (constant-time compare) on **every** `/metrics` listener. Hot-reloadable (including the dedicated listener). |

### Decision order on the main mux

1. `metrics_enabled=false` → 404.
2. `metrics_token` set → bearer token required (checked before any role logic), else 401.
3. `metrics_public=true` → no auth.
4. Otherwise route auth applies: `/metrics` needs `metrics:read`, granted to `superadmin`/`admin`/`operator` by default, with `allow_aic=false`.

The dedicated `metrics_addr` listener only enforces `metrics_token`; it is role-agnostic and
`metrics_public` does not apply there.

### Hot-reload matrix

| Field | Reload | Note |
|---|---|---|
| `metrics_enabled` | Yes | Main mux reads live config; dedicated listener evaluated at startup. |
| `metrics_token` | Yes | Both listeners read it per request. |
| `metrics_public` | Yes | Per request. |
| `metrics_addr` | No | Startup only; restart required. |

## 2. Metrics reference

### 2.1 HTTP

| Metric | Type | Labels | Meaning |
|---|---|---|---|
| `pki_http_requests_total` | Counter | `method`, `path`, `status` | Requests on the main mux (including `/metrics` itself). Rate-limit 429s are counted by status. |
| `pki_http_request_duration_seconds` | Histogram | `method`, `path` | Request latency (buckets 5ms–10s). |

The `path` label is **normalized**: hexadecimal serial segments are collapsed to `{serial}`
(e.g. `/api/v1/cert/root/AB12CD34EF.../revoke` → `/api/v1/cert/root/{serial}/revoke`) and the label
is capped at 80 chars. Real serials (PII) never enter labels, and cardinality is bounded by the
route space, not the certificate count.

HTTP metrics only wrap the main listener; the dedicated `/metrics` listener does not record itself.

### 2.2 Certificate lifecycle

| Metric | Type | Labels | Meaning |
|---|---|---|---|
| `pki_cert_issued_total` | Counter | `ca`, `profile` | Certificates issued, per CA and profile. |
| `pki_cert_revoked_total` | Counter | `ca` | Certificates revoked, per CA. |
| `pki_cert_expiring_30d` | Gauge | `ca` | Valid certificates expiring within 30 days, per CA. |

**Issue scope:** counted at the shared persistence funnel `addCertRecord`, so it covers JSON
`POST /api/v1/certs`, `/api/v1/csr/sign`, upload, batch, async, AIC and renewal.
>> **Note:** **cross-signed certificates** (`/api/v1/cross-certs`) go through `ca.CrossSign`
> directly to the DB and are **not** counted here (see roadmap).

**Revoke scope:** counted in the `revokeCert` / `revokeByPrincipalUid` / `revokeBySubCA` /
`revokeCertsBatch` funnels:
- single revokes are recorded under their CA;
- cascades and by-principal / by-sub-CA / batch revokes accumulate the actual number revoked;
- mixed/unknown batch revokes land under `ca=""`;
- idempotent retries (already revoked) are **not** recounted.

### 2.3 Inventory snapshot (DB as source of truth)

| Metric | Type | Meaning |
|---|---|---|
| `pki_active_certs` | Gauge | Valid, non-expired certs (`status=V`). |
| `pki_revoked_certs` | Gauge | Revoked certs (`status=R`). |
| `pki_cas_total` | Gauge | CAs present in the certificate store. |
| `pki_cert_expiring_30d` | GaugeVec | Per-CA expiring count (see 2.2). |

Computed from the `certificates` table via SQL on each `/metrics` scrape, rate-limited to once per
15s internally, so DB-only / CRL-only nodes report identical numbers. For very large stores this
can be moved to in-memory engine counts (roadmap).

### 2.4 OCSP & TSA

| Metric | Type | Labels | Meaning |
|---|---|---|---|
| `pki_ocsp_responses_total` | Counter | `ca`, `status` | OCSP responses produced, by CA and status (`good`/`revoked`/`unknown`/`expired`). |
| `pki_tsa_responses_total` | Counter | — | Successfully produced TSA responses (HTTP 4xx/5xx excluded). |

OCSP is hooked via the handler's `MetricsHook`; TSA is counted at the mux dispatch layer.

### 2.5 In-memory engine (when enabled)

`varwof_engine_certindex_size`, `varwof_engine_revokedset_size`, `varwof_engine_nonceset_size`,
`varwof_engine_danonceset_size`, `varwof_engine_subca_size`, `varwof_engine_trustanchor_size`,
`varwof_engine_aic_size` (gauges), `varwof_engine_pipeline_pending` (gauge — write-pipeline backlog),
`varwof_engine_window_evictions_total`, `varwof_engine_read_hit_total`, `varwof_engine_read_miss_total`
(counters). Absent when the engine is disabled.

### 2.6 Go / process runtime

The default registry ships Go and process collectors, so `go_goroutines`, `go_gc_duration_seconds`,
`go_*`, `process_resident_memory_bytes`, `process_cpu_seconds_total`, `process_*` and
`promhttp_metric_handler_requests_total` are always present.

> Note: registered counters/gauges with **no time series yet** do not appear until first written.
> E.g. a fresh deployment shows no `pki_cert_issued_total` until the first issuance. This is normal
> Prometheus behavior.

## 3. Scraping topology

Two setups (combinable):

1. **Main mux only:** `metrics_enabled=true`, scraper authenticates to `/metrics` with a bearer token
   (or a role's basic auth).
2. **Dedicated isolated listener (recommended):** additionally set `metrics_addr=127.0.0.1:9102`.

```jsonc
{
  "serve": {
    "metrics_enabled": true,
    "metrics_addr": "127.0.0.1:9102",
    "metrics_token": "<scrape-token>",
    "metrics_public": false
  }
}
```

### prometheus.yml example

```yaml
scrape_configs:
  - job_name: varwof-core
    scrape_interval: 15s
    metrics_path: /metrics
    scheme: http
    static_configs:
      - targets: ["127.0.0.1:9102"]
    authorization:
      credentials: "<scrape-token>"   # must match metrics_token
```

## 4. Alerting examples

```yaml
groups:
  - name: varwof-core
    rules:
      - alert: CertsExpiringSoon
        expr: sum(pki_cert_expiring_30d) > 50
        for: 1h
        labels: { severity: warning }
      - alert: CertIssueRateSpike
        expr: rate(pki_cert_issued_total[10m]) > 10
        for: 10m
        labels: { severity: warning }
      - alert: EnginePipelineBacklog
        expr: varwof_engine_pipeline_pending > 500
        for: 5m
        labels: { severity: critical }
      - alert: CertRevokeRateSpike
        expr: rate(pki_cert_revoked_total[10m]) > 20
        for: 10m
        labels: { severity: warning }
      - alert: HighP99Latency
        expr: histogram_quantile(0.99, sum(rate(pki_http_request_duration_seconds_bucket[5m])) by (le, path)) > 2
        for: 10m
        labels: { severity: warning }
      - alert: CoreDown
        expr: up{job="varwof-core"} == 0
        for: 1m
        labels: { severity: critical }
```

## 5. Security model

- `metrics_token` is compared in constant time; on the main mux it is checked before role/route auth.
- The dedicated listener is role-agnostic by design (internal scraper port).
- Binding to a **non-loopback address without `metrics_token` logs a `slog.Warn`** about unauthenticated
  exposure; the listener is not rate-limited, so do not expose it on untrusted networks.
- The dedicated listener is **plain HTTP** (token in clear). For cross-host scraping, front it with a
  TLS/mTLS reverse proxy (native TLS support is on the roadmap).
- Defense in depth: even if an operator re-adds `/metrics` to `routes.json` `public_paths`,
  `enforceMetricsExposure` removes it unless `metrics_public=true`.
- The main mux `/metrics` path goes through the rate limiter; the dedicated listener does not.

## 6. Gaps & roadmap

| Area | Status | Plan |
|---|---|---|
| Cross-signed certs (`/api/v1/cross-certs`) | Not in `pki_cert_issued_total` | Count in `ca.CrossSign`/cross-cert API |
| Login failures / lockout | State only, no metric | `pki_login_failures_total` |
| Rate-limit rejections | Indirect via `status="429"` | Dedicated `pki_rate_limit_rejected_total` |
| Async job queue | No exposure | `pki_async_job_queue_depth`, processing latency |
| CRL generation | None | `pki_crl_generate_total` / `_seconds`, revoked count |
| DB latency/conns | None | Query/conn-pool metrics |
| OCSP cache hits (core side) | Implicit via engine read_hit/miss | `pki_ocsp_cache_hit_total` |
| Version info | HTTP header only | `pki_build_info{version,...}` |
| Per-CA active/revoked | Global only | Per-CA gauges |
| Dedicated listener security | Plain HTTP + token | Optional TLS/mTLS |
| Large-store inventory cost | COUNT per scrape (15s throttle) | Use in-memory engine counts |
| Label cardinality | `path` collapsed; `ca`/`profile` bounded by config | Purge Vec labels when CAs are removed |
| Dashboards | None | Grafana dashboard JSON |

## 7. FAQ

- **Why does `/metrics` return 404?** `metrics_enabled` off, or token auth rejected (401). Check order:
  enabled → token → public → route permission.
- **Why are some `pki_*` metrics missing?** No time series until first write (see 2.6).
- **Why no serials in the `path` label?** Normalized to `{serial}` to prevent PII leaks and bound cardinality.
- **Why does `metrics_addr` not take effect after a change?** It is read at startup; restart required.
- **How is the client IP derived?** From `RemoteAddr`; configure trusted proxy headers when behind a proxy.