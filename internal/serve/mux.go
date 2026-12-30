// SPDX-FileCopyrightText: 2026 Jijie Wei (varwof)
// SPDX-License-Identifier: AGPL-3.0

package serve

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/varwof/core/internal"
	"github.com/varwof/core/internal/ca"
	"github.com/varwof/core/internal/capregistry"
	"github.com/varwof/core/internal/i18n"
	"github.com/varwof/core/internal/ocsp"
	"github.com/varwof/core/internal/provisioner"
	"github.com/varwof/core/internal/routing"
	"github.com/varwof/core/internal/tsa"
	"github.com/varwof/engine/db"
	"github.com/varwof/engine/engine"
	"github.com/varwof/types/aicjwt"
)

type caTreeCacheEntry struct {
	data      []byte
	expiresAt time.Time
}

type Server struct {
	cfgPtr atomic.Pointer[internal.Config]
	dbPtr  atomic.Pointer[db.DB]
	tsaH   atomic.Pointer[http.Handler]
	ocspH  atomic.Pointer[http.Handler]
	// ocspCache holds the typed *ocsp.Handler (when the configured OCSP handler
	// is one) so the serve layer can purge cached responses on revocation.
	ocspCache  atomic.Pointer[ocsp.Handler]
	tsaRC      atomic.Pointer[tsa.RuntimeConfig]
	publicOnly bool
	rl         *RateLimiter
	asyncQueue *ca.JobQueue
	bundle     *i18n.Bundle
	Version    string
	configPath string
	caTreeMu   sync.Mutex
	caTreeData *caTreeCacheEntry
	// jwksMu guards jwksEntry. serveJWKS caches the built JWK Set keyed on the
	// configured CA list plus each cert/key file's size+mtime, so serving never
	// re-reads CA PEMs from disk on every request.
	jwksMu     sync.Mutex
	jwksEntry  *jwksCacheEntry
	provs      *provisioner.Registry
	routeRules atomic.Pointer[routing.RouteRules]

	// capReg is the capability registry (single source of truth for validation).
	// At AIC issuance, declared capabilities are validated against it; nil means disabled (validation skipped).
	capReg *capregistry.CapabilityRegistry

	loginMu       sync.Mutex
	loginAttempts map[string]loginAttempt

	// dpopNonces is the process-wide replay guard for OAuth DPoP proof jti
	// values (must survive across requests, unlike a per-request store).
	dpopOnce   sync.Once
	dpopNonces aicjwt.NonceStore

	// recordBuffer batch-buffers issued certificate records (single-issue high-throughput mode).
	// Enabled via EnableRecordBuffer; when nil, single-issue writes go directly to the database synchronously.
	recordBuffer *RecordBuffer

	// engine is the in-memory data subsystem (in-memory authority, async batch persistence).
	// Enabled via EnableEngine; when nil, all reads and writes fall back to the database.
	enginePtr atomic.Pointer[engine.Engine]

	// rotationMu maintains a per-CA *ca.RotatingSigner registry (C7 master key hot rotation).
	rotationMu sync.Map

	// identitySrc is the identity-source → certificate automation source
	// (identity-user profile). Rebuilt on reload from cfg.Identity; nil = disabled.
	identitySrc atomic.Value // holds *identitySourceHolder, nil = disabled
}

// identitySourceHolder wraps the active identity source so atomic.Value never
// stores a nil interface (which panics). Load returns nil when disabled.
type identitySourceHolder struct {
	src ca.IdentitySource
}

// loginAttempt tracks consecutive failed password attempts for one account.
// After maxLoginFailures failures the account is locked for lockoutDuration.
type loginAttempt struct {
	failures    int
	lockedUntil time.Time
	lastSeen    time.Time
}

var (
	maxLoginFailures = 5
	lockoutDuration  = 5 * time.Minute
	// loginAttemptTTL bounds how long a stale failure record lives. M19 fix:
	// random-username sprays must not accumulate unbounded entries forever.
	loginAttemptTTL = 24 * time.Hour
	// maxLoginAttemptEntries caps the in-memory map to prevent memory exhaustion.
	maxLoginAttemptEntries = 1 << 16 // 65536
)

// purgeStaleLoginAttempts removes entries older than loginAttemptTTL. Called
// under s.loginMu; cheap sweep bounded by map size.
func (s *Server) purgeStaleLoginAttempts(now time.Time) {
	for user, at := range s.loginAttempts {
		if now.Sub(at.lastSeen) > loginAttemptTTL {
			delete(s.loginAttempts, user)
		}
	}
}

// loginThrottled reports whether the account is currently locked out.
func (s *Server) loginThrottled(username string) bool {
	s.loginMu.Lock()
	defer s.loginMu.Unlock()
	at, ok := s.loginAttempts[username]
	if !ok {
		return false
	}
	if time.Now().Before(at.lockedUntil) {
		return true
	}
	if at.lockedUntil.IsZero() {
		return false
	}
	// Lockout expired: reset the counter.
	delete(s.loginAttempts, username)
	return false
}

// recordLoginFailure counts a failed attempt and locks the account once the
// threshold is crossed.
func (s *Server) recordLoginFailure(username string) {
	s.loginMu.Lock()
	defer s.loginMu.Unlock()
	if s.loginAttempts == nil {
		s.loginAttempts = make(map[string]loginAttempt)
	}
	// Opportunistic TTL sweep to bound growth (M19 fix).
	s.purgeStaleLoginAttempts(time.Now())
	at := s.loginAttempts[username]
	at.failures++
	at.lastSeen = time.Now()
	if at.failures >= maxLoginFailures {
		at.lockedUntil = time.Now().Add(lockoutDuration)
		at.failures = 0
	}
	s.loginAttempts[username] = at
	// Hard cap: if we exceeded the bound, drop arbitrary entries to make room.
	if len(s.loginAttempts) > maxLoginAttemptEntries {
		for user := range s.loginAttempts {
			delete(s.loginAttempts, user)
			if len(s.loginAttempts) <= maxLoginAttemptEntries {
				break
			}
		}
	}
}

// resetLoginThrottle clears the failure counter after a successful login.
func (s *Server) resetLoginThrottle(username string) {
	s.loginMu.Lock()
	defer s.loginMu.Unlock()
	delete(s.loginAttempts, username)
}

func (s *Server) SetProvisioners(reg *provisioner.Registry) {
	s.provs = reg
}

func (s *Server) SetRouteRules(rr *routing.RouteRules) {
	s.routeRules.Store(rr)
}

// SetCapRegistry sets the capability registry (single source of truth).
// Passing nil disables capability registration validation.
func (s *Server) SetCapRegistry(cr *capregistry.CapabilityRegistry) {
	s.capReg = cr
}

// CapRegistry returns the current capability registry (may be nil).
func (s *Server) CapRegistry() *capregistry.CapabilityRegistry {
	return s.capReg
}

// validateCapabilities is the capability registration validation hook injected into ca.SignConfig.
// Returns nil if the registry is not enabled or all capabilities are registered.
func (s *Server) validateCapabilities(caps []string) error {
	if s.capReg == nil {
		return nil
	}
	return s.capReg.ValidateCapabilityIDs(caps)
}

// SetTSAConfig stores the TSA RuntimeConfig for management API access.
func (s *Server) SetTSAConfig(rc *tsa.RuntimeConfig) {
	if rc != nil {
		s.tsaRC.Store(rc)
	}
}

// GetTSAConfig returns the TSA RuntimeConfig, or nil if not set.
func (s *Server) GetTSAConfig() *tsa.RuntimeConfig {
	return s.tsaRC.Load()
}

func (s *Server) getRouteRules() *routing.RouteRules {
	return s.routeRules.Load()
}

// loadRouteRules populates the authorization rule set. When the configuration
// declares routes_file, that file is authoritative (per-URL authorization body).
// Loading is fail-closed: a broken file never downgrades to the lax embedded
// table. On startup with no prior rules it refuses to serve; on reload it keeps
// the previously working rules.
func (s *Server) loadRouteRules(cfg *internal.Config) {
	if cfg != nil && cfg.RoutesFile != "" {
		rr, err := routing.LoadFile(cfg.RoutesFile)
		if err != nil {
			// Fail-closed: never fall back to the embedded default table when a
			// rules file was explicitly configured but is unreadable.
			slog.Error("serve: failed to load route rules file (fail-closed)",
				"path", cfg.RoutesFile, "error", err)
			if prev := s.routeRules.Load(); prev != nil {
				return
			}
			panic("serve: routes_file configured but unreadable: " + cfg.RoutesFile)
		}
		enforceMetricsExposure(rr, cfg)
		s.routeRules.Store(rr)
		slog.Info("serve: loaded route rules from file", "path", cfg.RoutesFile, "rules", rr.Count())
		return
	}
	rr := LoadDefaultRouteRules()
	enforceMetricsExposure(rr, cfg)
	s.routeRules.Store(rr)
}

// enforceMetricsExposure keeps /metrics out of the public bypass list unless the
// config explicitly allows unauthenticated access (serve.metrics_public=true).
// This is the file-level backstop for the request-time gate in ServeHTTP: a
// routes file that re-introduces "/metrics" into public_paths cannot silently
// restore the pre-fix open exposure.
func enforceMetricsExposure(rr *routing.RouteRules, cfg *internal.Config) {
	if rr == nil {
		return
	}
	if cfg != nil && internal.BoolOr(cfg.Serve.MetricsPublic, false) {
		return
	}
	rr.RemovePublic("/metrics")
}

// NewFull creates a full Server with TSA and OCSP handlers, async job queue,
// and rate limiter support. Used by the main serve command.
func NewFull(cfg *internal.Config, database *db.DB, b *i18n.Bundle, tsaH, ocspH http.Handler) *Server {
	s := &Server{bundle: b}
	s.asyncQueue = ca.NewJobQueue(12, 5*time.Minute, newAsyncJobProcessor(s, 12))
	s.cfgPtr.Store(cfg)
	s.dbPtr.Store(database)
	h := tsaH
	s.tsaH.Store(&h)
	h2 := ocspH
	s.ocspH.Store(&h2)
	s.setOCSPCache(ocspH)
	s.loadRouteRules(cfg)
	s.rebuildIdentitySource()
	return s
}

// NewPublic creates a Server restricted to public-only routes (health, cert
// distribution, static files). Used by modular serve mode.
func NewPublic(cfg *internal.Config, database *db.DB, b *i18n.Bundle) *Server {
	s := &Server{publicOnly: true, bundle: b}
	s.cfgPtr.Store(cfg)
	s.dbPtr.Store(database)
	s.loadRouteRules(cfg)
	s.rebuildIdentitySource()
	return s
}

// recordWALPath derives the RecordBuffer WAL path from the DB DSN.
// In-memory and remote (postgres/mysql) DSNs get no WAL (crash-unsafe
// buffering is only applied for file-backed SQLite).
func recordWALPath(dbPath string) string {
	switch {
	case dbPath == "":
		return ""
	}
	lower := strings.ToLower(dbPath)
	switch {
	case lower == ":memory:", strings.HasPrefix(lower, "file:"),
		strings.HasPrefix(lower, "postgres"), strings.HasPrefix(lower, "mysql"):
		return ""
	}
	if strings.HasSuffix(lower, ".db") {
		return dbPath[:len(dbPath)-3] + "-records.wal"
	}
	return dbPath + "-records.wal"
}

// onEngineRevoked returns the callback invoked when the memory engine marks a
// certificate revoked. varwof-core uses it to invalidate the OCSP response LRU
// via db.OnCertRevoked (engine revocations go through the same db-level hook
// so every cache layer converges immediately).
func (s *Server) onEngineRevoked() func(serial string) {
	return func(serial string) {
		if db.OnCertRevoked != nil {
			db.OnCertRevoked(serial)
		}
	}
}

// engineFromConfig derives engine options from the serve config. Engine writes
// land in memory first and persist asynchronously with WAL protection; the
// WAL path reuses the record-buffer WAL derivation so cert batches share one
// crash-recovery log.
func engineFromConfig(cfg *internal.Config, onRevoked func(serial string)) engine.EngineOptions {
	opts := engine.EngineOptions{
		WalPath:       recordWALPath(cfg.DB),
		Logger:        slog.Default(),
		OnCertRevoked: onRevoked,
	}
	ec := cfg.Engine
	if ec == nil {
		return opts
	}
	if ec.MaxCerts > 0 {
		opts.MaxCerts = ec.MaxCerts
	}
	if ec.MaxNonces > 0 {
		opts.MaxNonces = ec.MaxNonces
	}
	if ec.MaxDANonces > 0 {
		opts.MaxDANonces = ec.MaxDANonces
	}
	if ec.MaxRevoked > 0 {
		opts.MaxRevoked = ec.MaxRevoked
	}
	if ec.Grace != "" {
		if d, err := time.ParseDuration(ec.Grace); err == nil {
			opts.Grace = d
		}
	}
	if ec.JanitorInterval != "" {
		if d, err := time.ParseDuration(ec.JanitorInterval); err == nil {
			opts.JanitorInterval = d
		}
	}
	if ec.NonceTTL != "" {
		if d, err := time.ParseDuration(ec.NonceTTL); err == nil {
			opts.NonceTTL = d
		}
	}
	if ec.WriteThreshold > 0 {
		opts.WriteThreshold = ec.WriteThreshold
	}
	if ec.WriteMaxPending > 0 {
		opts.WriteMaxPending = ec.WriteMaxPending
	}
	if ec.WriteMaxLatency != "" {
		if d, err := time.ParseDuration(ec.WriteMaxLatency); err == nil {
			opts.WriteMaxLatency = d
		}
	}
	if ec.WriteWorkers > 0 {
		opts.WriteWorkers = ec.WriteWorkers
	}
	return opts
}

// EnableRecordBuffer creates the RecordBuffer for this server from cfg and
// starts its background flusher. Idempotent: a second call replaces the
// existing buffer (flushing it first). Returns the creation error; the
// server keeps working with synchronous writes when this fails.
func (s *Server) EnableRecordBuffer(cfg *internal.Config) error {
	if s.publicOnly {
		return nil
	}
	if cfg.RecordBuffer.Disable {
		s.StopRecordBuffer()
		return nil
	}
	if s.recordBuffer != nil {
		s.recordBuffer.Stop()
	}
	threshold := cfg.RecordBuffer.Threshold
	if threshold <= 0 {
		threshold = defaultFlushBatch
	}
	maxPending := defaultMaxPending
	if cfg.RecordBuffer.MaxPending != nil {
		maxPending = *cfg.RecordBuffer.MaxPending
	}
	maxLatency := defaultMaxLatency
	if cfg.RecordBuffer.MaxLatency != "" {
		if d, err := time.ParseDuration(cfg.RecordBuffer.MaxLatency); err != nil {
			return fmt.Errorf("record_buffer.max_latency: %v", err)
		} else if d > 0 {
			maxLatency = d
		}
	}
	rb, err := NewRecordBuffer(s.getDB, threshold, int32(maxPending), maxLatency, recordWALPath(cfg.DB))
	if err != nil {
		return err
	}
	if internal.BoolOr(cfg.RecordBuffer.SyncOnAck, false) {
		if recordWALPath(cfg.DB) == "" {
			slog.Warn("record_buffer: sync_on_ack has no WAL on this DB backend; use synchronous writes/engine WAL for durability")
		} else {
			rb.SetSyncOnAck(true)
		}
	}
	s.recordBuffer = rb
	slog.Info("record_buffer: enabled", "wal", recordWALPath(cfg.DB), "threshold", threshold, "max_pending", maxPending)
	return nil
}

// StopRecordBuffer flushes buffered records and stops the background flusher.
// No-op when the buffer was never enabled.
func (s *Server) StopRecordBuffer() {
	if s.recordBuffer != nil {
		s.recordBuffer.Stop()
		s.recordBuffer = nil
	}
}

// FlushRecordBuffer synchronously flushes all buffered records to the DB.
// Used before read-modify-write operations (e.g. revocation) so that
// recently issued-but-unflushed certificates are visible to the DB, avoiding
// the ≤500ms visibility window between issue and bulk insert. When the memory
// engine owns the write pipeline its pending writes are flushed instead.
func (s *Server) FlushRecordBuffer() {
	if e := s.getEngine(); e != nil {
		_ = e.FlushAll()
		return
	}
	if s.recordBuffer != nil {
		s.recordBuffer.flushAll()
	}
}

// FlushAllPending synchronously drains the memory engine or record buffer and
// reports an error if any pending records could not be persisted. Used by the
// backup pre-flight endpoint so a DB snapshot is consistent with issued certs.
func (s *Server) FlushAllPending() error {
	if e := s.getEngine(); e != nil {
		if err := e.FlushAll(); err != nil {
			return fmt.Errorf("flush engine: %w", err)
		}
		return nil
	}
	if rb := s.recordBuffer; rb != nil {
		rb.flushAll()
		if n := rb.pending.Load(); n > 0 {
			return fmt.Errorf("record buffer still has %d pending record(s) after flush", n)
		}
	}
	return nil
}

func (s *Server) SetConfigPath(path string) { s.configPath = path }

// WrapHandler wraps the Server with access logging middleware.
func WrapHandler(s *Server) http.Handler {
	return accessLog(s)
}

// WrapHandlerWithMetrics wraps the Server with access logging and Prometheus
// metrics middleware.
func WrapHandlerWithMetrics(s *Server) http.Handler {
	return metricsMiddleware(accessLog(s))
}

func (s *Server) getConfig() *internal.Config { return s.cfgPtr.Load() }
func (s *Server) getDB() *db.DB               { return s.dbPtr.Load() }

// rebuildIdentitySource (re)builds the identity-source automation source from
// the current config. A nil config disables the identity-user profile path.
// An invalid config logs a warning and leaves the previous source in place.
func (s *Server) rebuildIdentitySource() {
	cfg := s.cfgPtr.Load()
	if cfg == nil || cfg.Identity == nil {
		s.identitySrc.Store((*identitySourceHolder)(nil))
		return
	}
	src, err := ca.NewIdentitySource(cfg.Identity)
	if err != nil {
		slog.Warn("identity source build failed; keeping previous", "error", err.Error())
		return
	}
	s.identitySrc.Store(&identitySourceHolder{src: src})
}

// getIdentitySource returns the active identity-source automation source, or nil.
func (s *Server) getIdentitySource() ca.IdentitySource {
	if h, ok := s.identitySrc.Load().(*identitySourceHolder); ok && h != nil {
		return h.src
	}
	return nil
}

// getEngine returns the resident memory engine, or nil when disabled.
func (s *Server) getEngine() *engine.Engine { return s.enginePtr.Load() }

// requestAuthUser returns the already-authenticated user attached by the
// route middleware, falling back to authentication for direct handler calls.
func (s *Server) requestAuthUser(r *http.Request) *AuthUser {
	if u, ok := r.Context().Value(userCtxKey).(*AuthUser); ok && u != nil {
		return u
	}
	u, _ := s.authenticate(r)
	return u
}

// Engine returns the resident memory engine, or nil when disabled. Exported
// for wiring read-side lookups (OCSP, metrics) outside the package.
func (s *Server) Config() *internal.Config { return s.cfgPtr.Load() }
func (s *Server) Database() *db.DB         { return s.dbPtr.Load() }
func (s *Server) Engine() *engine.Engine   { return s.enginePtr.Load() }

// revokedEntriesSource returns the CRL revoked-entries source: the memory
// engine when enabled, else nil (CRL generation falls back to the DB). The
// nil-typed-engine→nil-interface conversion here avoids the typed-nil trap.
func (s *Server) revokedEntriesSource() ca.RevokedEntriesSource {
	if e := s.getEngine(); e != nil {
		return e
	}
	return nil
}

// addCertRecordEnabled reports whether signed records are persisted by the
// engine or record buffer (SkipDB=true in the sign path) rather than written
// synchronously to the DB by ca.Sign.
func (s *Server) addCertRecordEnabled() bool {
	return s.getEngine() != nil || s.recordBuffer != nil
}

// addCertRecord persists a signed certificate record. When the memory engine
// is enabled it lands in memory first (memory-authoritative) and is persisted
// asynchronously; otherwise the record buffer batches it; otherwise the
// caller's SkipDB=false sign path already wrote it. Returns ErrBackpressure
// when the write pipeline is at capacity (HTTP 503), nil on success.
func (s *Server) addCertRecord(rec *db.CertRecord) error {
	if e := s.getEngine(); e != nil {
		if err := e.IssueCert(rec); err != nil {
			return err
		}
		recordCertIssued(rec.CAName, rec.Profile)
		return nil
	}
	if s.recordBuffer != nil {
		if !s.recordBuffer.Add(rec) {
			return engine.ErrBackpressure
		}
	}
	recordCertIssued(rec.CAName, rec.Profile)
	return nil
}

// getCertStatus resolves a certificate status preferring the memory engine and
// falling back to the DB on a miss (out-of-band writes stay visible). Returns
// the same error semantics as the underlying store.
func (s *Server) getCertStatus(caName, serial string) (*db.CertStatus, error) {
	if e := s.getEngine(); e != nil {
		st, err := e.GetCertStatus(caName, serial)
		if err == nil {
			return st, nil
		}
		if !errors.Is(err, engine.ErrNotFound) {
			slog.Warn("serve: engine status lookup failed, falling back to DB", "ca", caName, "serial", serial, "error", err)
		}
	}
	return s.getDB().GetCertStatus(caName, serial)
}

// getCertBySPKIHash resolves certificates by SPKI hash preferring the memory
// engine and falling back to the DB.
func (s *Server) getCertBySPKIHash(hash, caName, status string) ([]*db.CertRecord, error) {
	if e := s.getEngine(); e != nil {
		recs, _, _, err := e.GetCertBySPKIHash(hash, caName, status, 0, nil)
		if err == nil {
			return recs, nil
		}
		if !errors.Is(err, engine.ErrNotFound) {
			slog.Warn("serve: engine SPKI lookup failed, falling back to DB", "hash", hash, "error", err)
		}
	}
	return s.getDB().GetCertBySPKIHash(hash, caName, status)
}

// storeDANonce persists a DelegationAuthorization nonce (32 bytes) for replay
// protection at AIC issuance. The memory engine is authoritative when enabled;
// otherwise the DB da_nonces table is written directly. Returns
// db.ErrDuplicateNonce when the nonce was already used to mint an AIC (replay
// attempt must be rejected).
// daNonceClockBuffer is the extra retention added to a DA nonce beyond the
// timestamp-freshness window, to absorb clock skew between the agent signing
// the DA and the CA checking its timestamp. 3 minutes is deliberately generous
// vs the default 30s skew.
const daNonceClockBuffer = 3 * time.Minute

// daNonceExpiry returns the deadline after which a DelegationAuthorization
// nonce no longer needs to be retained for replay protection.
//
// The DA timestamp-freshness check (da_max_timestamp_skew) already rejects DAs
// older than skew, so a replayed DA cannot pass that check once |now - ts| >
// skew — the nonce only needs to outlive that window plus a clock-skew buffer.
// When the freshness check is disabled (skew <= 0) the nonce is retained for
// the DA lifetime instead; if the lifetime is also unset it falls back to the
// engine's NonceTTL. The deadline is floored at now+buffer so an entry never
// expires before the request that created it has settled.
func daNonceExpiry(ts int64, lifetimeSec int64, skew time.Duration, ttl time.Duration) time.Time {
	now := time.Now()
	window := skew
	if window <= 0 {
		window = time.Duration(lifetimeSec) * time.Second
		if window <= 0 {
			window = ttl
		}
	}
	exp := time.Unix(ts, 0).Add(window).Add(daNonceClockBuffer)
	if min := now.Add(daNonceClockBuffer); exp.Before(min) {
		exp = min
	}
	return exp
}

// getEngineNonceTTL returns the engine's NonceTTL when the engine is enabled,
// else the 24h default. Used only as the last-resort DA nonce retention when
// both the timestamp-skew window and the DA lifetime are unavailable.
func (s *Server) getEngineNonceTTL() time.Duration {
	if e := s.getEngine(); e != nil {
		return e.NonceTTL()
	}
	return 24 * time.Hour
}

func (s *Server) storeDANonce(nonce []byte, exp time.Time) error {
	if e := s.getEngine(); e != nil {
		return e.StoreDANonce(nonce, exp)
	}
	return s.getDB().StoreDANonce(nonce)
}

// renewalNonceStore returns the nonce persistence backend for renewal tokens:
// the memory engine when enabled (authoritative), else the DB. Returns nil when
// neither is available, so callers omit the renewal-token extension.
func (s *Server) renewalNonceStore() ca.NonceStorer {
	if e := s.getEngine(); e != nil {
		return e
	}
	if d := s.getDB(); d != nil {
		return d
	}
	return nil
}

// daTimestampSkew returns the DelegationAuthorization.timestamp freshness window
// (da_max_timestamp_skew, default 30s). Returns <=0 to disable this defense.
func (s *Server) daTimestampSkew() time.Duration {
	skew := time.Duration(0)
	cfg := s.getConfig()
	if cfg == nil {
		return internal.DefaultDATimestampSkew
	}
	v := cfg.Serve.DAMaxTimestampSkew
	if v == "" {
		return internal.DefaultDATimestampSkew
	}
	if d, err := time.ParseDuration(v); err == nil {
		skew = d
	}
	return skew
}

// checkDATimestampFreshness validates whether DA.timestamp falls within the freshness window
// (|now - timestamp| ≤ skew; skew<=0 skips the check). Zero-value timestamp is treated as rejected.
// Spec P1-B-13 / dev-docs/aic/06-delegation-auth.md §Validation Flow (CA Issuance Phase) ①.
func (s *Server) checkDATimestampFreshness(ts time.Time) error {
	skew := s.daTimestampSkew()
	if skew <= 0 {
		return nil
	}
	if ts.IsZero() {
		return fmt.Errorf("delegation auth timestamp: missing")
	}
	age := time.Since(ts)
	if age < 0 {
		age = -age
	}
	if age > skew {
		return fmt.Errorf("delegation auth timestamp %v: stale (|now-ts|=%s > %s)", ts.UTC(), age, skew)
	}
	return nil
}

// countActiveAICsByPrincipalUid returns the number of currently active agent-proxy AIC certificates
// for a given principal (status='V', agent_id non-empty, not expired).
// When the engine is enabled, it uses the in-memory index; otherwise falls back to the database.
// Used to enforce the spec's DelegationPolicy.MaxAgents concurrent delegation limit (B2).
func (s *Server) countActiveAICsByPrincipalUid(principalUID string, now time.Time) (int, error) {
	if e := s.getEngine(); e != nil {
		recs, _, _, err := e.ListCertsByPrincipalUid(principalUID, "V", 0, nil)
		if err != nil {
			return 0, err
		}
		n := 0
		for _, r := range recs {
			if r.AgentId == "" {
				continue
			}
			if now.After(r.NotBefore) && now.Before(r.NotAfter) {
				n++
			}
		}
		return n, nil
	}
	if d := s.getDB(); d != nil {
		return d.CountActiveAICByPrincipalUid(principalUID, now)
	}
	return 0, nil
}

// agentProxyMaxValidity returns the agent-proxy certificate validity upper bound
// (agent_proxy_max_validity, default 1h; 0/invalid → default 1h).
// Spec P1-B-09/25, P2-A-04 allows ≤24h.
func (s *Server) agentProxyMaxValidity() time.Duration {
	d := ca.DefaultAgentProxyMaxValidity
	cfg := s.getConfig()
	if cfg == nil {
		return d
	}
	v := cfg.Defaults.AgentProxyMaxValidity
	if v == "" {
		return d
	}
	if parsed, err := time.ParseDuration(v); err == nil && parsed > 0 && parsed <= 24*time.Hour {
		d = parsed
	}
	return d
}

// requirePolicy reports whether issuance must fail when no CN/SAN policy is
// configured (M4 fix: config enforce_policy). It feeds SignConfig.RequirePolicy
// so an unconfigured policy becomes a hard error in enforcement deployments.
func (s *Server) requirePolicy() bool {
	cfg := s.getConfig()
	if cfg == nil || cfg.EnforcePolicy == nil {
		return false
	}
	return *cfg.EnforcePolicy
}

// requireTLSServerSAN reports whether TLS-server issuance must fail when the
// certificate carries no subjectAltName (F11 fix: config require_tls_server_san).
// It feeds SignConfig.RequireTLSServerSAN, mirroring requirePolicy().
func (s *Server) requireTLSServerSAN() bool {
	cfg := s.getConfig()
	if cfg == nil || cfg.RequireTLSServerSAN == nil {
		return false
	}
	return *cfg.RequireTLSServerSAN
}

// getAICExtensionByCert resolves the AIC extension for a certificate
// preferring the memory engine and falling back to the DB.
func (s *Server) getAICExtensionByCert(caName, serial string) (*db.AICExtension, error) {
	if e := s.getEngine(); e != nil {
		ext, err := e.GetAICExtensionByCert(caName, serial)
		if err == nil {
			return ext, nil
		}
		if !errors.Is(err, engine.ErrNotFound) {
			slog.Warn("serve: engine AIC lookup failed, falling back to DB", "ca", caName, "serial", serial, "error", err)
		}
	}
	return s.getDB().GetAICExtensionByCert(caName, serial)
}

// revokeCert marks a certificate revoked. With the memory engine enabled the
// mutation lands in memory first (immediately visible, async persisted, cache
// invalidated via db.OnCertRevoked); otherwise it writes the DB directly.
// On success the OCSP response cache for the serial is purged (M6) so clients
// are not served a stale "good" response after revocation.
func (s *Server) revokeCert(caName, serial string, reason int) error {
	if e := s.getEngine(); e != nil {
		if err := e.RevokeCert(caName, serial, reason); err != nil {
			// The cert may have been written out-of-band (CLI, batch while
			// engine stopped) and is not resident in memory. Fall back to the
			// DB so the revocation is not silently lost.
			if errors.Is(err, engine.ErrNotFound) {
				slog.Debug("serve: engine revoke miss, falling back to DB", "ca", caName, "serial", serial)
				if dbErr := s.getDB().RevokeCert(caName, serial, reason); dbErr != nil {
					return dbErr
				}
				s.purgeOCSPForSerial(serial)
				recordCertRevoked(caName)
				return nil
			}
			return err
		}
		s.purgeOCSPForSerial(serial)
		recordCertRevoked(caName)
		return nil
	}
	if err := s.getDB().RevokeCert(caName, serial, reason); err != nil {
		return err
	}
	s.purgeOCSPForSerial(serial)
	recordCertRevoked(caName)
	return nil
}

// revokeByPrincipalUid revokes every active certificate of a principal.
// Returns the number revoked.
func (s *Server) revokeByPrincipalUid(uid string, reason int) (int, error) {
	var n int
	var err error
	if e := s.getEngine(); e != nil {
		n, err = e.RevokeCertsByPrincipalUid(uid, reason)
	} else {
		n, err = s.getDB().RevokeCertsByPrincipalUid(uid, reason)
	}
	if err != nil {
		return n, err
	}
	recordCertRevokedN("", n)
	return n, nil
}

// revokeBySubCA revokes every active certificate under a sub-CA. Returns the
// number revoked.
func (s *Server) revokeBySubCA(caName string, reason int) (int, error) {
	var n int
	var err error
	if e := s.getEngine(); e != nil {
		n, err = e.RevokeCertsBySubCA(caName, reason)
	} else {
		n, err = s.getDB().RevokeCertsBySubCA(caName, reason)
	}
	if err != nil {
		return n, err
	}
	recordCertRevokedN(caName, n)
	return n, nil
}

// revokeCertsBatch revokes a large set of certificates. With the memory
// engine enabled the whole batch lands in memory under a single lock
// (immediately visible, async persisted); entries the engine cannot resolve
// (out-of-band writes) are retried against the DB. Without the engine, the DB
// transaction path is used directly. Returns the total count actually revoked.
func (s *Server) revokeCertsBatch(entries []db.RevokeBatchEntry) (int, error) {
	if len(entries) == 0 {
		return 0, nil
	}
	var revoked int
	if e := s.getEngine(); e != nil {
		revoked, miss, err := e.RevokeCertsBatch(entries)
		if err != nil {
			return revoked, err
		}
		if len(miss) > 0 {
			n, err := s.getDB().RevokeCertsBatch(miss)
			if err != nil {
				return revoked, err
			}
			revoked += n
		}
		recordCertRevokedN("", revoked)
		return revoked, nil
	}
	revoked, err := s.getDB().RevokeCertsBatch(entries)
	if err != nil {
		return revoked, err
	}
	recordCertRevokedN("", revoked)
	return revoked, nil
}

// listActivePrincipalCerts returns active certificates owned by a principal,
// merging the memory engine and DB so out-of-band records are included.
func (s *Server) listActivePrincipalCerts(uid string) ([]*db.CertRecord, error) {
	seen := make(map[string]struct{})
	var recs []*db.CertRecord
	add := func(r *db.CertRecord) {
		if r == nil {
			return
		}
		key := r.CAName + "\x00" + r.SerialNumber
		if _, ok := seen[key]; ok {
			return
		}
		seen[key] = struct{}{}
		recs = append(recs, r)
	}
	if e := s.getEngine(); e != nil {
		list, _, _, err := e.ListCertsByPrincipalUid(uid, "V", 0, nil)
		if err != nil {
			return nil, err
		}
		for _, r := range list {
			add(r)
		}
	}
	if d := s.getDB(); d != nil {
		list, err := d.ListCertsByPrincipalUid(uid, "V")
		if err != nil {
			return nil, err
		}
		for _, r := range list {
			add(r)
		}
	}
	return recs, nil
}

// revokeByPrincipalUidForScope revokes a principal's active certificates,
// optionally restricted to the caller's CA scope. Unrestricted callers keep
// the fast engine/DB bulk path.
func (s *Server) revokeByPrincipalUidForScope(uid string, reason int, user *AuthUser, cfg *internal.Config, unrestricted bool) (int, error) {
	if unrestricted {
		return s.revokeByPrincipalUid(uid, reason)
	}
	recs, err := s.listActivePrincipalCerts(uid)
	if err != nil {
		return 0, err
	}
	entries := make([]db.RevokeBatchEntry, 0, len(recs))
	for _, rec := range recs {
		if !scopeMatchesCA(user, rec.CAName, cfg) {
			continue
		}
		entries = append(entries, db.RevokeBatchEntry{CA: rec.CAName, Serial: rec.SerialNumber, Reason: reason})
	}
	if len(entries) == 0 {
		return 0, nil
	}
	return s.revokeCertsBatch(entries)
}

// revokeWithCascade revokes a certificate and cascade-revokes all agent
// certificates with the same PrincipalUid. Mirrors ca.RevokeWithCascade but
// routes writes through the memory engine when enabled. Cascade revocation is
// bounded by the caller's CA scope.
func (s *Server) revokeWithCascade(caName, serial string, reason int, user *AuthUser, cfg *internal.Config) (int, error) {
	normalized, err := ca.NormalizeSerial(serial)
	if err != nil {
		return 0, fmt.Errorf("normalize serial: %w", err)
	}

	// Look up principal_uid from the record first (fast path), fall back to
	// DER scan for legacy records that predate the principal_uid column.
	rec, lookupErr := s.getCertRecord(caName, normalized)
	var principalUid string
	if lookupErr == nil && rec.PrincipalUid != "" {
		principalUid = rec.PrincipalUid
	} else if lookupErr == nil {
		if uid, extractErr := ca.ExtractPrincipalUID(rec.CertDER); extractErr == nil {
			principalUid = uid
		}
	}

	if err := s.revokeCert(caName, normalized, reason); err != nil {
		return 0, err
	}
	if principalUid == "" {
		return 0, nil // no AIC on revoked cert, no cascade
	}
	unrestricted, denied := revocationScope(user, PermCertRevoke, cfg)
	if denied {
		return 0, fmt.Errorf("revocation scope denied")
	}
	cascaded, err := s.revokeByPrincipalUidForScope(principalUid, reason, user, cfg, unrestricted)
	if err != nil {
		return 0, err
	}
	return cascaded, nil
}

// getCertRecord resolves a full certificate record preferring the memory
// engine and falling back to the DB on a miss.
func (s *Server) getCertRecord(caName, serial string) (*db.CertRecord, error) {
	if e := s.getEngine(); e != nil {
		rec, err := e.GetCert(caName, serial)
		if err == nil {
			return rec, nil
		}
		if !errors.Is(err, engine.ErrNotFound) {
			slog.Warn("serve: engine cert lookup failed, falling back to DB", "ca", caName, "serial", serial, "error", err)
		}
	}
	return s.getDB().GetCert(caName, serial)
}

// getCertStatusByIssuer resolves a certificate status by issuer DN + serial,
// preferring the memory engine and falling back to the DB on a miss.
func (s *Server) getCertStatusByIssuer(issuerDN, serial string) (*db.CertStatus, error) {
	if e := s.getEngine(); e != nil {
		st, err := e.GetCertStatusByIssuer(issuerDN, serial)
		if err == nil {
			return st, nil
		}
		if !errors.Is(err, engine.ErrNotFound) {
			slog.Warn("serve: engine issuer status lookup failed, falling back to DB", "issuer", issuerDN, "serial", serial, "error", err)
		}
	}
	return s.getDB().GetCertStatusByIssuer(issuerDN, serial)
}

// EnableEngine builds the resident memory engine over the current DB and
// starts its background janitor. Idempotent: a second call stops the previous
// engine first. Returns the build error; the server keeps working with DB-only
// reads/writes when the engine cannot be rebuilt.
func (s *Server) EnableEngine(cfg *internal.Config) error {
	if s.publicOnly {
		return nil
	}
	if e := s.enginePtr.Load(); e != nil {
		e.Stop()
		s.enginePtr.Store(nil)
	}
	d := s.getDB()
	if d == nil {
		return nil
	}
	e, err := engine.NewEngine(d, engineFromConfig(cfg, s.onEngineRevoked()))
	if err != nil {
		slog.Warn("serve: memory engine disabled, using DB-only reads/writes", "error", err)
		return err
	}
	e.Start()
	s.enginePtr.Store(e)
	// The engine owns its own write pipeline (record buffer + WAL), so the
	// standalone recordBuffer becomes redundant. Stop it to keep exactly one
	// write path for signed certificates.
	s.StopRecordBuffer()
	slog.Info("serve: memory engine enabled",
		"certs", e.Metrics().CertIndexSize,
		"revoked", e.Metrics().RevokedSetSize,
		"nonces", e.Metrics().NonceSetSize,
		"users", e.Metrics().UserIndexSize,
		"tokens", e.Metrics().TokenIndexSize)
	return nil
}

// StopEngine flushes pending engine writes and shuts down the memory engine.
// No-op when the engine was never enabled.
func (s *Server) StopEngine() {
	if e := s.enginePtr.Load(); e != nil {
		e.Stop()
		s.enginePtr.Store(nil)
	}
}

// KeepEngine repoints a running memory engine at a new DB handle without
// rebuilding its in-memory index. It is used on config reload when the
// underlying store has not changed (same DB DSN): reads keep being served from
// the resident index and writes converge through the new handle, avoiding the
// multi-second full-rebuild read cliff on large stores. No-op when the engine
// is not enabled.
func (s *Server) KeepEngine(newDB *db.DB) {
	if e := s.enginePtr.Load(); e != nil {
		e.SetDB(newDB)
	}
}

// EngineEnabled reports whether the resident memory engine is currently active.
func (s *Server) EngineEnabled() bool {
	return s.enginePtr.Load() != nil
}

func (s *Server) tsaHandler() http.Handler {
	if h := s.tsaH.Load(); h != nil {
		return *h
	}
	return http.NotFoundHandler()
}

// serveTSA dispatches to the TSA handler and counts successfully produced
// responses (status < 400) in pki_tsa_responses_total.
func (s *Server) serveTSA(w http.ResponseWriter, r *http.Request) {
	rec := &statusRecorder{ResponseWriter: w, status: http.StatusOK}
	s.tsaHandler().ServeHTTP(rec, r)
	if rec.status >= 200 && rec.status < 400 {
		tsaResponsesTotal.Inc()
	}
}

func (s *Server) ocspHandler() http.Handler {
	if h := s.ocspH.Load(); h != nil {
		return *h
	}
	return http.NotFoundHandler()
}

// setOCSPCache records the typed *ocsp.Handler (when the provided handler is
// one) so revocation can purge cached OCSP responses.
func (s *Server) setOCSPCache(h http.Handler) {
	if oc, ok := h.(*ocsp.Handler); ok {
		s.ocspCache.Store(oc)
	}
}

// purgeOCSPForSerial invalidates the OCSP response cache entry for a revoked
// certificate serial (M6) so clients are not served stale "good" responses.
func (s *Server) purgeOCSPForSerial(serial string) {
	if oc := s.ocspCache.Load(); oc != nil && serial != "" {
		oc.PurgeCert(serial)
	}
}

func (s *Server) SetRateLimiter(rl *RateLimiter) {
	s.rl = rl
}

// requestIP extracts the client IP from a RemoteAddr string, handling both
// IPv4 ("1.2.3.4:5678") and IPv6 ("[::1]:5678" / "fe80::1%eth0:5678") forms.
// On malformed input the whole string is returned unchanged so the rate
// limiter still keys on something.
func requestIP(remoteAddr string) string {
	host, _, err := net.SplitHostPort(remoteAddr)
	if err == nil {
		return host
	}
	return remoteAddr
}

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	// L22 fix: emit baseline security headers on every response.
	setSecurityHeaders(w)

	// M20 fix: limit request body size to 10MB to prevent memory exhaustion.
	if r.Method == http.MethodPost || r.Method == http.MethodPut || r.Method == http.MethodPatch {
		r.Body = http.MaxBytesReader(w, r.Body, 10<<20) // 10 MB
	}

	if s.rl != nil {
		ip := requestIP(r.RemoteAddr)
		if !s.rl.Allow(ip) {
			s.apiErr(w, r, http.StatusTooManyRequests, "api.too_many_requests", "")
			return
		}
	}

	path := r.URL.Path
	// /api/... is a legacy alias for /api/v1/...; normalize the path used for
	// public-path and route-rule matching so explicit rules cover both forms.
	routePath := path
	if strings.HasPrefix(routePath, "/api/") && !strings.HasPrefix(routePath, "/api/v1/") {
		routePath = "/api/v1" + strings.TrimPrefix(routePath, "/api")
	}

	// /metrics access is config-driven, not route-file driven:
	//   - metrics_enabled=false        → endpoint disabled (404)
	//   - metrics_enabled=true + token → requires `Authorization: Bearer <token>`
	//   - metrics_public=true          → served without auth on this mux
	//   - otherwise                    → falls through to route-rules auth below
	// This gate runs BEFORE the IsPublic bypass so the rules hold even if an
	// operator re-adds "/metrics" to routes.json public_paths (defense in depth —
	// loadRouteRules additionally prunes it from the public set when not allowed).
	if path == "/metrics" {
		if !s.metricsEnabled() {
			s.apiErr(w, r, http.StatusNotFound, "api.not_found", "")
			return
		}
		if !s.metricsTokenOK(r) {
			w.Header().Set("WWW-Authenticate", `Bearer realm="metrics"`)
			s.apiErr(w, r, http.StatusUnauthorized, "api.unauthorized", "")
			return
		}
		if s.metricsPublicAllowed() {
			s.metricsHandler().ServeHTTP(w, r)
			return
		}
		// Not public: enforce the routes.json rule for /metrics (metrics:read +
		// required roles), then serve the exposition output on success. The API
		// dispatcher has no /metrics case, so next is the metrics handler itself.
		rr := s.getRouteRules()
		if rr != nil {
			if rule, params := rr.MatchWithParams(r.Method, path); rule != nil {
				s.requireRouteAuth(rule, params, func(w http.ResponseWriter, r *http.Request) {
					s.metricsHandler().ServeHTTP(w, r)
				})(w, r)
				return
			}
		}
		s.apiErr(w, r, http.StatusNotFound, "api.not_found", "")
		return
	}

	// Root POST: TSA/OCSP protocol dispatch by Content-Type (public).
	if path == "/" && r.Method == http.MethodPost {
		ct := r.Header.Get("Content-Type")
		switch ct {
		case "application/timestamp-query":
			s.serveTSA(w, r)
			return
		case "application/ocsp-request":
			s.ocspHandler().ServeHTTP(w, r)
			return
		}
		s.apiErr(w, r, http.StatusBadRequest, "api.bad_content_type", "")
		return
	}

	// Public protocol/static/health paths bypass auth entirely.
	if rr := s.getRouteRules(); rr != nil && rr.IsPublic(routePath) {
		s.serveByPath(w, r, routePath)
		return
	}

	if s.publicOnly {
		rr := s.getRouteRules()
		if rr != nil {
			if rule, params := rr.MatchWithParams(r.Method, path); rule != nil {
				s.requireRouteAuth(rule, params, s.serveAPI)(w, r)
				return
			}
			if def := rr.DefaultRule(); def != nil {
				s.requireRouteAuth(def, nil, s.serveAPI)(w, r)
				return
			}
		}
		s.apiErr(w, r, http.StatusBadRequest, "api.cert_distribution_only", "")
		return
	}

	// Web pages use dedicated handlers (they are not serveAPI endpoints).
	switch {
	case strings.HasPrefix(path, "/swagger/"):
		s.requirePerm(PermSwaggerView, s.serveSwagger)(w, r)
		return
	case path == "/cas" || path == "/certs" || strings.HasPrefix(path, "/ca/") || strings.HasPrefix(path, "/cert/"):
		s.requirePerm(PermWebView, s.serveWeb)(w, r)
		return
	case path == "/dashboard":
		s.requirePerm(PermWebView, s.serveDashboard)(w, r)
		return
	case path == "/topology":
		s.requirePerm(PermCAList, s.serveTopology)(w, r)
		return
	}

	// Route rules engine: JSON-configured per-URL API authorization.
	// Always populated (embedded default fallback), so the nil path
	// only exists as a safety net.
	rr := s.getRouteRules()
	if rr != nil {
		if rule, params := rr.MatchWithParams(r.Method, routePath); rule != nil {
			if rule.Permission == "__deny__" {
				// If the path exists with another method, authenticate and
				// return 405 without invoking the handler.
				if alt, _ := rr.MatchPathWithParams(routePath); alt != nil {
					if isWriteMethod(r.Method) && !isSameOrigin(r) {
						s.apiErr(w, r, http.StatusForbidden, "api.forbidden_cors", "")
						return
					}
					user, err := s.authenticate(r)
					if err != nil || user == nil {
						w.Header().Set("WWW-Authenticate", `Basic realm="pki"`)
						s.apiErr(w, r, http.StatusUnauthorized, "api.unauthorized", "")
						return
					}
					s.apiErr(w, r, http.StatusMethodNotAllowed, "api.method_not_allowed", "")
					return
				}
				// Unregistered API route: still require authentication (no
				// anonymous path probing) then fail closed with 404.
				if isWriteMethod(r.Method) && !isSameOrigin(r) {
					s.apiErr(w, r, http.StatusForbidden, "api.forbidden_cors", "")
					return
				}
				user, err := s.authenticate(r)
				if err != nil || user == nil {
					w.Header().Set("WWW-Authenticate", `Basic realm="pki"`)
					s.apiErr(w, r, http.StatusUnauthorized, "api.unauthorized", "")
					return
				}
				s.apiErr(w, r, http.StatusNotFound, "api.not_found", "")
				return
			}
			s.requireRouteAuth(rule, params, s.serveAPI)(w, r)
			return
		}
		// M21 fix: honor default_permission as a deny-by-default fallback instead
		// of the dead config it used to be. No match → check for a configured
		// default; if none, deny with 404.
		if def := rr.DefaultRule(); def != nil {
			s.requireRouteAuth(def, nil, s.serveAPI)(w, r)
			return
		}
		s.apiErr(w, r, http.StatusNotFound, "api.not_found", "")
		return
	}
	http.NotFound(w, r)
}

// PlaintextOnly wraps a handler so that an unencrypted listener only exposes
// protocol/health paths and never authenticated API, OAuth, management or web
// console routes. It is used when a separate HTTPS/mTLS listener is active.
func PlaintextOnly(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if isPlaintextSafePath(r.Method, r.URL.Path) {
			next.ServeHTTP(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusForbidden)
		_, _ = w.Write([]byte(`{"error":"https_required","message":"this endpoint is only available over HTTPS"}`))
	})
}

func isPlaintextSafePath(method, path string) bool {
	if method == http.MethodPost && path == "/" {
		return true // TSA/OCSP protocol dispatch
	}
	switch {
	case path == "/healthz" || path == "/readyz":
		return true
	case path == "/tsa" || path == "/timestamp":
		return true
	case path == "/ocsp" || strings.HasPrefix(path, "/ocsp/"):
		return true
	case path == "/.well-known/jwks.json":
		return true
	case strings.HasPrefix(path, "/pki/"):
		return true
	case strings.HasPrefix(path, "/crl"):
		return true
	}
	return false
}

// Reload refreshes runtime state (route rules, identity source) after config
// changes. The route rule set is re-read from the (possibly updated) config,
// honoring routes_file.
func (s *Server) Reload(cfg *internal.Config, database *db.DB, tsaH, ocspH http.Handler) {
	s.cfgPtr.Store(cfg)
	s.dbPtr.Store(database)
	// Only swap handlers if they are provided, so a partial Reload (e.g. identity
	// refresh) does not null out the TSA/OCSP handlers.
	if tsaH != nil {
		h := tsaH
		s.tsaH.Store(&h)
	}
	if ocspH != nil {
		h := ocspH
		s.ocspH.Store(&h)
		s.setOCSPCache(ocspH)
	}
	s.loadRouteRules(cfg)
	s.rebuildIdentitySource()
}

// requireRouteAuth checks authorization using a route rule from the JSON config.
// It validates: require_role → permission → CA scope → AIC identity.
func (s *Server) requireRouteAuth(rule *routing.RouteRule, params map[string]string, next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if isWriteMethod(r.Method) && !isSameOrigin(r) {
			s.apiErr(w, r, http.StatusForbidden, "api.forbidden_cors", "")
			return
		}
		user, err := s.authenticate(r)
		if err != nil || user == nil {
			w.Header().Set("WWW-Authenticate", `Basic realm="pki"`)
			s.apiErr(w, r, http.StatusUnauthorized, "api.unauthorized", "")
			return
		}

		// 1. require_role check (if specified)
		if len(rule.RequireRole) > 0 {
			allowed := false
			for _, required := range rule.RequireRole {
				if user.Role == required || strings.HasPrefix(user.Role, required+"(") {
					allowed = true
					break
				}
			}
			if !allowed {
				s.apiErr(w, r, http.StatusForbidden, "api.forbidden_role",
					"role "+user.Role+" not in required roles")
				return
			}
		}

		// 2. permission check
		if rule.Permission != "" && !user.HasPerm(Permission(rule.Permission)) {
			s.apiErr(w, r, http.StatusForbidden, "api.forbidden",
				"missing permission: "+rule.Permission)
			return
		}

		// 3. CA scope check (all permission modes; enforced whenever the route
		//    declares ca_scope and the authenticated user carries a scope).
		//    Sub-CA management routes are scope-exempt for superadmin: their
		//    handlers enforce admin-cert scope via verifyAdminCert, and
		//    superadmin is a framework role that may manage any sub-CA.
		if rule.CAScope {
			subCAManage := strings.Contains(r.URL.Path, "/sub-ca/")
			if !(subCAManage && user.Role == "superadmin") {
				if !checkCAScope(user, r, Permission(rule.Permission), s.getConfig()) {
					slog.Warn("ca_scope_denied(routes)", "role", user.Role, "scopes", user.CAScopes, "perm", rule.Permission, "path", r.URL.Path)
					s.apiErr(w, r, http.StatusForbidden, "api.ca_scope_denied",
						"permission denied for this CA")
					return
				}
			}
		}

		// 4. AIC identity check
		if rule.AllowAIC != nil && !*rule.AllowAIC {
			if strings.HasSuffix(user.Role, "(agent)") {
				s.apiErr(w, r, http.StatusForbidden, "api.forbidden_aic",
					"AIC agent access not allowed for this endpoint")
				return
			}
		}

		ctx := context.WithValue(r.Context(), userCtxKey, user)
		r = r.WithContext(ctx)
		next(w, r)
	}
}

// serveByPath dispatches to the appropriate handler based on URL path
// for public routes that bypass authorization.
func (s *Server) serveByPath(w http.ResponseWriter, r *http.Request, path string) {
	switch {
	case path == "/healthz" || path == "/readyz":
		s.serveHealth(w, r)
	case path == "/":
		s.serveStatic(w, r)
	case path == "/metrics":
		s.metricsHandler().ServeHTTP(w, r)
	case path == "/tsa" || path == "/timestamp":
		s.serveTSA(w, r)
	case path == "/ocsp" || strings.HasPrefix(path, "/ocsp/"):
		s.ocspHandler().ServeHTTP(w, r)
	case path == "/.well-known/jwks.json":
		s.serveJWKS(w, r)
	case path == "/oauth/token":
		s.serveOAuthToken(w, r)
	case strings.HasPrefix(path, "/pki/"):
		s.serveStatic(w, r)
	default:
		s.serveAPI(w, r)
	}
}
