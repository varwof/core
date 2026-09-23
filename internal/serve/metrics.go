// SPDX-FileCopyrightText: 2026 Jijie Wei (varwof)
// SPDX-License-Identifier: AGPL-3.0

package serve

import (
	"crypto/subtle"
	"database/sql"
	"log/slog"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promhttp"
	dto "github.com/prometheus/client_model/go"

	"github.com/varwof/core/internal"
	"github.com/varwof/engine/db"
	"github.com/varwof/engine/engine"
)

var (
	httpRequestsTotal = prometheus.NewCounterVec(
		prometheus.CounterOpts{
			Name: "pki_http_requests_total",
			Help: "Total HTTP requests by method, path, and status",
		},
		[]string{"method", "path", "status"},
	)

	httpRequestDuration = prometheus.NewHistogramVec(
		prometheus.HistogramOpts{
			Name:    "pki_http_request_duration_seconds",
			Help:    "HTTP request duration in seconds",
			Buckets: []float64{0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5, 10},
		},
		[]string{"method", "path"},
	)

	certIssuedTotal = prometheus.NewCounterVec(
		prometheus.CounterOpts{
			Name: "pki_cert_issued_total",
			Help: "Total number of certificates issued, by CA and profile",
		},
		[]string{"ca", "profile"},
	)

	certRevokedTotal = prometheus.NewCounterVec(
		prometheus.CounterOpts{
			Name: "pki_cert_revoked_total",
			Help: "Total number of certificates revoked, by CA",
		},
		[]string{"ca"},
	)

	certExpiringTotal = prometheus.NewGaugeVec(
		prometheus.GaugeOpts{
			Name: "pki_cert_expiring_30d",
			Help: "Number of certificates expiring within 30 days, by CA",
		},
		[]string{"ca"},
	)

	ocspResponsesTotal = prometheus.NewCounterVec(
		prometheus.CounterOpts{
			Name: "pki_ocsp_responses_total",
			Help: "Total OCSP responses by CA and status",
		},
		[]string{"ca", "status"},
	)

	tsaResponsesTotal = prometheus.NewCounter(
		prometheus.CounterOpts{
			Name: "pki_tsa_responses_total",
			Help: "Total TSA responses",
		},
	)

	activeCertsGauge = prometheus.NewGauge(
		prometheus.GaugeOpts{
			Name: "pki_active_certs",
			Help: "Number of currently valid (non-expired, non-revoked) certificates",
		},
	)

	revokedCertsGauge = prometheus.NewGauge(
		prometheus.GaugeOpts{
			Name: "pki_revoked_certs",
			Help: "Number of revoked certificates",
		},
	)

	caCountGauge = prometheus.NewGauge(
		prometheus.GaugeOpts{
			Name: "pki_cas_total",
			Help: "Number of certificate authorities present in the certificate store",
		},
	)
)

// hexSerialSeg matches certificate serial numbers (upper- or lowercase hex).
// Used to collapse identifier segments out of the HTTP path label so real
// serials never leak into Prometheus labels (they are PII) and the label
// cardinality stays bounded by the route space, not by certificate count.
var hexSerialSeg = regexp.MustCompile(`^[0-9A-Fa-f]{6,128}$`)

// normalizeMetricPath collapses identifier segments (certificate serials)
// out of a request path into `{serial}` placeholders, then bounds the label
// length. Raw serials in /api/v1/cert/{ca}/{serial}/... paths must never
// be exposed as the metrics "path" label.
func normalizeMetricPath(path string) string {
	if len(path) == 0 {
		return path
	}
	parts := strings.Split(path, "/")
	for i, s := range parts {
		if hexSerialSeg.MatchString(s) {
			parts[i] = "{serial}"
		}
	}
	norm := strings.Join(parts, "/")
	if len(norm) > 80 {
		norm = norm[:80]
	}
	return norm
}

func init() {
	prometheus.MustRegister(
		httpRequestsTotal,
		httpRequestDuration,
		certIssuedTotal,
		certRevokedTotal,
		certExpiringTotal,
		ocspResponsesTotal,
		tsaResponsesTotal,
		activeCertsGauge,
		revokedCertsGauge,
		caCountGauge,
	)
}

func metricsMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		rec := &statusRecorder{ResponseWriter: w, status: http.StatusOK}
		next.ServeHTTP(rec, r)
		dur := time.Since(start).Seconds()

		path := normalizeMetricPath(r.URL.Path)

		httpRequestsTotal.WithLabelValues(r.Method, path, strconv.Itoa(rec.status)).Inc()
		httpRequestDuration.WithLabelValues(r.Method, path).Observe(dur)
	})
}

func (s *Server) metricsHandler() http.Handler {
	return metricsHandlerFor(s.getEngine, s.getDB)
}

// metricsEnabled reports whether the /metrics endpoint is enabled at all
// (serve.metrics_enabled). False → the endpoint returns 404 on every listener.
func (s *Server) metricsEnabled() bool {
	cfg := s.getConfig()
	return cfg != nil && internal.BoolOr(cfg.Serve.MetricsEnabled, false)
}

// metricsPublicAllowed reports whether serve.metrics_public=true, i.e. /metrics
// may be served on the main mux with no user authentication.
func (s *Server) metricsPublicAllowed() bool {
	cfg := s.getConfig()
	return cfg != nil && internal.BoolOr(cfg.Serve.MetricsPublic, false)
}

// metricsTokenOK verifies `Authorization: Bearer <token>` (constant-time) when
// serve.metrics_token is configured; returns true when no token is configured.
func (s *Server) metricsTokenOK(r *http.Request) bool {
	cfg := s.getConfig()
	if cfg == nil || cfg.Serve.MetricsToken == "" {
		return true
	}
	return BearerTokenOK(r, cfg.Serve.MetricsToken)
}

// NewMetricsHandler returns a standalone Prometheus exposition handler bound to
// the given engine and DB sources, for a dedicated internal scrape listener
// (serve.metrics_addr). getEngine and getDB may be nil (DB-only / CRL-only
// nodes keep the engine part absent; the DB source powers the inventory
// gauges).
func NewMetricsHandler(getEngine func() *engine.Engine, getDB func() *db.DB) http.Handler {
	return metricsHandlerFor(getEngine, getDB)
}

// RequireMetricsToken wraps h to demand `Authorization: Bearer <token>` on every
// request (constant-time compare) when the token is non-empty. The token is
// resolved per request via the given getter so SIGHUP hot-reloads of
// serve.metrics_token take effect without restarting the dedicated listener.
func RequireMetricsToken(h http.Handler, token func() string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if tok := token(); tok == "" || BearerTokenOK(r, tok) {
			h.ServeHTTP(w, r)
			return
		}
		w.Header().Set("WWW-Authenticate", `Bearer realm="metrics"`)
		http.Error(w, "metrics: unauthorized", http.StatusUnauthorized)
	})
}

// BearerTokenOK is a constant-time check of the request's bearer token against
// the expected value.
func BearerTokenOK(r *http.Request, expected string) bool {
	const prefix = "Bearer "
	got := strings.TrimSpace(r.Header.Get("Authorization"))
	if !strings.HasPrefix(got, prefix) {
		return false
	}
	got = strings.TrimSpace(strings.TrimPrefix(got, prefix))
	return subtle.ConstantTimeCompare([]byte(got), []byte(expected)) == 1
}

func metricsHandlerFor(getEngine func() *engine.Engine, getDB func() *db.DB) http.Handler {
	gatherers := prometheus.Gatherers{prometheus.DefaultGatherer}
	if getEngine != nil && getEngine() != nil {
		gatherers = append(gatherers, engineMetricsGatherer{getEngine: getEngine})
	}
	h := promhttp.HandlerFor(gatherers, promhttp.HandlerOpts{})
	if getDB != nil {
		h = inventoryRefreshMiddleware(h, getDB)
	}
	return h
}

// ── DB-backed inventory gauges ────────────────────────────────────

var (
	inventoryMu    sync.Mutex
	inventoryLast  time.Time
	inventoryEvery = 15 * time.Second
)

// inventoryRefreshMiddleware refreshes the DB-backed inventory gauges in front
// of every /metrics scrape, rate-limited to once per interval. Counts come
// straight from the certificate store (source of truth), so a dedicated
// metrics listener on a DB-only / CRL-only node reports identical numbers.
func inventoryRefreshMiddleware(h http.Handler, getDB func() *db.DB) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		refreshInventory(getDB)
		h.ServeHTTP(w, r)
	})
}

func refreshInventory(getDB func() *db.DB) {
	inventoryMu.Lock()
	defer inventoryMu.Unlock()
	if time.Since(inventoryLast) < inventoryEvery {
		return
	}
	inventoryLast = time.Now()

	dh := getDB()
	if dh == nil {
		return
	}
	now := time.Now().UTC()
	nowStr := now.Format(time.RFC3339)
	cutStr := now.Add(30 * 24 * time.Hour).Format(time.RFC3339)
	rows, err := dh.Query(`
		SELECT ca_name,
		       SUM(CASE WHEN status = 'V' AND not_after > ?1 THEN 1 ELSE 0 END),
		       SUM(CASE WHEN status = 'V' AND not_after > ?1 AND not_after <= ?2 THEN 1 ELSE 0 END),
		       SUM(CASE WHEN status = 'R' THEN 1 ELSE 0 END)
		FROM certificates
		GROUP BY ca_name`, nowStr, cutStr)
	if err != nil {
		slog.Warn("serve: inventory metrics query failed", "error", err)
		return
	}
	defer rows.Close()

	var active, revoked, caCount int
	certExpiringTotal.Reset()
	for rows.Next() {
		var (
			ca       string
			act      sql.NullInt64
			expiring sql.NullInt64
			rev      sql.NullInt64
		)
		if err := rows.Scan(&ca, &act, &expiring, &rev); err != nil {
			slog.Warn("serve: inventory metrics scan failed", "error", err)
			return
		}
		active += int(act.Int64)
		if expiring.Valid {
			certExpiringTotal.WithLabelValues(ca).Set(float64(expiring.Int64))
		}
		revoked += int(rev.Int64)
		caCount++
	}
	if rows.Err() != nil {
		slog.Warn("serve: inventory metrics rows failed", "error", rows.Err())
		return
	}
	activeCertsGauge.Set(float64(active))
	revokedCertsGauge.Set(float64(revoked))
	caCountGauge.Set(float64(caCount))
}

// engineMetricsGatherer exposes the in-memory engine's runtime metrics in Prometheus dto format.
// The engine in varwof-engine maintains zero external dependencies; here on the varwof-core side we
// translate its Metrics() snapshot into standard exposition, so the /metrics endpoint can output
// both pki_* and varwof_engine_* metrics.
type engineMetricsGatherer struct {
	getEngine func() *engine.Engine
}

func (g engineMetricsGatherer) Gather() ([]*dto.MetricFamily, error) {
	e := g.getEngine()
	if e == nil {
		return nil, nil
	}
	m := e.Metrics()
	asGauge := func(name, help string, v float64) *dto.MetricFamily {
		return &dto.MetricFamily{
			Name:   strPtr(name),
			Help:   strPtr(help),
			Type:   dto.MetricType_GAUGE.Enum(),
			Metric: []*dto.Metric{{Gauge: &dto.Gauge{Value: &v}}},
		}
	}
	asCounter := func(name, help string, v float64) *dto.MetricFamily {
		return &dto.MetricFamily{
			Name:   strPtr(name),
			Help:   strPtr(help),
			Type:   dto.MetricType_COUNTER.Enum(),
			Metric: []*dto.Metric{{Counter: &dto.Counter{Value: &v}}},
		}
	}
	return []*dto.MetricFamily{
		asGauge("varwof_engine_certindex_size", "Resident memory engine certificate index size", float64(m.CertIndexSize)),
		asGauge("varwof_engine_revokedset_size", "Resident memory engine revoked set size", float64(m.RevokedSetSize)),
		asGauge("varwof_engine_nonceset_size", "Resident memory engine nonce set size", float64(m.NonceSetSize)),
		asGauge("varwof_engine_danonceset_size", "Resident memory engine DA nonce set size", float64(m.DANonceSetSize)),
		asGauge("varwof_engine_subca_size", "Resident memory engine sub-CA index size", float64(m.SubCASize)),
		asGauge("varwof_engine_trustanchor_size", "Resident memory engine trust anchor index size", float64(m.TrustAnchorSize)),
		asGauge("varwof_engine_aic_size", "Resident memory engine AIC index size", float64(m.AICSize)),
		asGauge("varwof_engine_pipeline_pending", "Records pending in the engine write pipeline", float64(m.PipelinePending)),
		asCounter("varwof_engine_window_evictions_total", "Total engine window evictions", float64(m.WindowEvictions)),
		asCounter("varwof_engine_read_hit_total", "Total engine read hits", float64(m.ReadHits)),
		asCounter("varwof_engine_read_miss_total", "Total engine read misses", float64(m.ReadMisses)),
	}, nil
}

func strPtr(s string) *string { return &s }

func recordCertIssued(caName, profile string) {
	if profile == "" {
		profile = "default"
	}
	certIssuedTotal.WithLabelValues(caName, profile).Inc()
}

func recordCertRevokedN(caName string, n int) {
	if n <= 0 {
		return
	}
	certRevokedTotal.WithLabelValues(caName).Add(float64(n))
}

func recordCertRevoked(caName string) {
	recordCertRevokedN(caName, 1)
}

// RecordOCSPResponse records a produced OCSP response with CA and status
// dimensions. Exported so the OCSP handler (constructed in cmd/pki) can wire
// its MetricsHook into the serve metrics registry.
func RecordOCSPResponse(caName, status string) {
	ocspResponsesTotal.WithLabelValues(caName, status).Inc()
}
