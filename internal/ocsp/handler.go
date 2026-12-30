// SPDX-FileCopyrightText: 2026 Jijie Wei (varwof)
// SPDX-License-Identifier: AGPL-3.0

package ocsp

import (
	"bytes"
	"crypto"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log/slog"
	mrand "math/rand/v2"
	"net/http"
	"strings"
	"time"

	"golang.org/x/crypto/ocsp"

	"github.com/varwof/engine/db"
	"github.com/varwof/engine/engine"
)

var oidOCSPNonce = asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 48, 1, 2}

const (
	ocspStatusMalformed   = 1
	ocspStatusInternal    = 2
	ocspStatusTryLater    = 3
	ocspStatusSigRequired = 5
	ocspStatusUnauth      = 6
)

// IssuerConfig describes one CA served by the OCSP responder together with
// the signer authorized to produce responses for that CA. SignerCert/SignerKey
// may be a delegated OCSP signer issued by CACert, or CACert itself when the
// CA signs its own responses.
type IssuerConfig struct {
	CAName     string
	CACert     *x509.Certificate
	SignerCert *x509.Certificate
	SignerKey  crypto.Signer
}

type Config struct {
	DB         *db.DB
	Engine     func() *engine.Engine // optional memory engine getter; when non-nil and returns non-nil, status reads prefer it and fall back to DB
	CACert     *x509.Certificate
	CAName     string
	SignerCert *x509.Certificate
	SignerKey  crypto.Signer
	// Issuers enables multi-CA OCSP. When non-empty, requests are matched to a
	// CA by issuerNameHash/issuerKeyHash and CAName selects the status lookup.
	// CACert/CAName/SignerCert/SignerKey remain supported as a single-CA
	// compatibility shorthand and are ignored when Issuers is set.
	Issuers    []IssuerConfig
	NextUpdate time.Duration
	// MetricsHook, if set, is invoked with (caName, status) for each produced
	// OCSP response, where status is one of "good", "revoked", "unknown".
	MetricsHook func(caName, status string)
	// CacheFile, when set, points to a persisted response cache that is loaded
	// at startup and re-saved after each new response is produced. This lets a
	// cold OCSP node (or a node that never contacts the CA database) serve
	// verified responses from disk without hammering the shared store.
	CacheFile string
	// AuditSampleRate is the fraction (0..1) of queries written to the audit
	// log. nil means 1.0 (all queries).
	AuditSampleRate *float64
}

func (c *Config) nextUpdate(now time.Time) time.Time {
	if c.NextUpdate > 0 {
		return now.Add(c.NextUpdate)
	}
	return now.Add(24 * time.Hour)
}

// getCertStatus returns the certificate status. When the memory engine is set
// it prefers the in-memory index and falls back to the DB on a miss, so
// certificates written out-of-band (CLI direct DB access) stay visible.
func (c *Config) getCertStatus(caName, serialHex string) (*db.CertStatus, error) {
	if c.Engine != nil {
		if e := c.Engine(); e != nil {
			st, err := e.GetCertStatus(caName, serialHex)
			if err == nil {
				return st, nil
			}
			if !errors.Is(err, engine.ErrNotFound) {
				slog.Warn("ocsp: engine status lookup failed, falling back to DB", "ca", caName, "serial", serialHex, "error", err)
			}
		}
	}
	if c.DB == nil {
		return nil, engine.ErrNotFound
	}
	return c.DB.GetCertStatus(caName, serialHex)
}

// GetCertStatus resolves certificate status using the same engine→DB fallback
// policy as the OCSP responder. It is the shared status source for both the
// wire handler and the OCSP staple provider.
func GetCertStatus(db *db.DB, engineFn func() *engine.Engine, caName, serialHex string) (*db.CertStatus, error) {
	cfg := &Config{DB: db, Engine: engineFn}
	return cfg.getCertStatus(caName, serialHex)
}

type Handler struct {
	config  *Config
	issuers []IssuerConfig
	cache   *Cache
}

func NewHandler(cfg *Config) *Handler {
	h := &Handler{config: cfg}
	if len(cfg.Issuers) > 0 {
		for _, issuer := range cfg.Issuers {
			if issuer.CAName == "" {
				issuer.CAName = "issuing"
			}
			if issuer.SignerCert == nil && issuer.CACert != nil {
				issuer.SignerCert = issuer.CACert
			}
			h.issuers = append(h.issuers, issuer)
		}
	} else if cfg.CACert != nil {
		name := cfg.CAName
		if name == "" {
			name = "issuing"
		}
		signerCert := cfg.SignerCert
		if signerCert == nil {
			signerCert = cfg.CACert
		}
		h.issuers = append(h.issuers, IssuerConfig{
			CAName: name, CACert: cfg.CACert, SignerCert: signerCert, SignerKey: cfg.SignerKey,
		})
	}
	if cfg.CacheFile != "" {
		h.cache = NewCache(100000, 24*time.Hour)
		if err := h.cache.Load(cfg.CacheFile); err != nil {
			slog.Warn("ocsp: cache load failed, starting empty", "file", cfg.CacheFile, "error", err)
		}
	}
	return h
}

// Close flushes the persisted cache (if any). Safe to call multiple times.
func (h *Handler) Close() {
	if h.cache != nil && h.config.CacheFile != "" {
		if err := h.cache.Save(h.config.CacheFile); err != nil {
			slog.Warn("ocsp: cache save on close failed", "file", h.config.CacheFile, "error", err)
		}
	}
}

func writeOCSPError(w http.ResponseWriter, status int) {
	resp := ocspResponse{ResponseStatus: asn1.Enumerated(status)}
	der, err := asn1.Marshal(resp)
	if err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/ocsp-response")
	w.WriteHeader(http.StatusOK)
	w.Write(der)
}

type ocspResponse struct {
	ResponseStatus asn1.Enumerated
}

func (h *Handler) SetCache(cache *Cache) {
	h.cache = cache
}

// PurgeCert invalidates all cached responses for a certificate serial. It is
// called by the serve layer on revocation so clients are not served stale
// "good" responses from a cache whose entries can live for up to 24h. The
// persisted cache (when configured) is immediately re-saved so cold OCSP nodes
// stop serving the stale entry across restarts too.
func (h *Handler) PurgeCert(serial string) {
	if serial == "" || h.cache == nil {
		return
	}
	h.cache.PurgeSerial(serial)
	if h.config.CacheFile != "" {
		if err := h.cache.Save(h.config.CacheFile); err != nil {
			slog.Warn("ocsp: cache purge save failed", "file", h.config.CacheFile, "error", err)
		}
	}
}

func cacheKey(reqDER []byte) string {
	h := sha256.Sum256(reqDER)
	return hex.EncodeToString(h[:])
}

func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	var reqDER []byte

	accept := r.Header.Get("Accept")
	if accept != "" && accept != "*/*" && !strings.Contains(accept, "application/ocsp-response") {
		writeOCSPError(w, ocspStatusMalformed)
		return
	}

	switch r.Method {
	case http.MethodPost:
		// RFC 6960 A.1: the OCSP request SHALL contain a Content-Type of
		// 'application/ocsp-request'.
		if ct := r.Header.Get("Content-Type"); ct != "" && ct != "application/ocsp-request" && ct != "application/ocsp-request+pem" {
			writeOCSPError(w, ocspStatusMalformed)
			return
		}
		// M5 security fix (memory DoS): bound the request body. OCSP requests are
		// small DER blobs; an unauthenticated attacker must not be able to exhaust
		// heap with an arbitrarily large POST body.
		body, err := io.ReadAll(io.LimitReader(r.Body, 64<<10))
		r.Body.Close()
		if err != nil {
			writeOCSPError(w, ocspStatusMalformed)
			return
		}
		reqDER = body
	case http.MethodGet:
		// RFC 6960 A.1 / RFC 5019 §5: OCSP GET encodes the request as a
		// base64 URL path suffix (GET /ocsp/<base64>). Fall back to the
		// legacy ?query= form for backwards compatibility.
		q := strings.TrimPrefix(r.URL.Path, "/")
		if idx := strings.LastIndex(q, "/"); idx >= 0 {
			q = q[idx+1:]
		}
		if q == "" {
			q = r.URL.Query().Get("query")
		}
		if q == "" {
			writeOCSPError(w, ocspStatusMalformed)
			return
		}
		var err error
		reqDER, err = base64.URLEncoding.DecodeString(q)
		if err != nil {
			// Try standard base64 (no padding) as fallback.
			reqDER, err = base64.RawURLEncoding.DecodeString(q)
			if err != nil {
				writeOCSPError(w, ocspStatusMalformed)
				return
			}
		}
	default:
		writeOCSPError(w, ocspStatusMalformed)
		return
	}

	// Extract serial and resolved issuer for audit and cache validation.
	serialHex := "unknown"
	cacheCAName := ""
	if h.config != nil {
		cacheCAName = h.config.CAName
	}
	if ocspReq, parseErr := ocsp.ParseRequest(reqDER); parseErr == nil {
		serialHex = fmt.Sprintf("%040X", ocspReq.SerialNumber)
		if issuer, err := h.resolveIssuer(ocspReq); err == nil {
			cacheCAName = issuer.CAName
		}
	}

	if h.cache != nil {
		key := cacheKey(reqDER)
		if cached, ok := h.cache.Get(key); ok {
			if h.cacheStillValid(cacheCAName, serialHex) {
				h.auditQuery(r, serialHex, "cache-hit")
				w.Header().Set("Content-Type", "application/ocsp-response")
				w.WriteHeader(http.StatusOK)
				w.Write(cached)
				return
			}
			// Revoked/expired (possibly via CLI or another instance) or status
			// lookup failed: drop the stale entry and rebuild from current state.
			h.cache.PurgeSerial(serialHex)
		}
	}

	respDER, err := h.handle(reqDER)
	if err != nil {
		h.auditQuery(r, serialHex, "error")
		slog.Error("ocsp: handle", "serial", serialHex, "err", err)
		writeOCSPError(w, ocspStatusInternal)
		return
	}

	if h.cache != nil {
		key := cacheKey(reqDER)
		h.cache.PurgeSerial(serialHex)
		h.cache.SetWithSerial(key, serialHex, respDER)
		if h.config.CacheFile != "" {
			// Best-effort persistence so a crash does not lose recent
			// responses; failures are logged, never block the request.
			go func() {
				if err := h.cache.Save(h.config.CacheFile); err != nil {
					slog.Warn("ocsp: cache save failed", "file", h.config.CacheFile, "error", err)
				}
			}()
		}
	}

	h.auditQuery(r, serialHex, "success")

	w.Header().Set("Content-Type", "application/ocsp-response")
	w.WriteHeader(http.StatusOK)
	w.Write(respDER)
}

// cacheStillValid re-checks the authoritative status before serving a cached
// "good" response. It prevents stale cache hits after out-of-band/CLI
// revocations or in multi-instance deployments where PurgeCert is not called.
func (h *Handler) cacheStillValid(caName, serialHex string) bool {
	if serialHex == "" || serialHex == "unknown" || h.config == nil {
		return true
	}
	if h.config.DB == nil && h.config.Engine == nil {
		return true
	}
	if caName == "" {
		return true
	}
	st, err := h.config.getCertStatus(caName, serialHex)
	if err != nil || st == nil {
		return false
	}
	now := time.Now()
	if st.Status == "R" || st.Status == "E" || st.RevokedAt != nil || (!st.NotAfter.IsZero() && now.After(st.NotAfter)) {
		return false
	}
	return true
}

func (h *Handler) auditQuery(r *http.Request, serial, status string) {
	if h.config == nil || h.config.DB == nil {
		return
	}
	rate := 1.0
	if h.config.AuditSampleRate != nil {
		rate = *h.config.AuditSampleRate
	}
	if rate <= 0 {
		return
	}
	if rate < 1 && mrand.Float64() >= rate {
		return
	}
	detail := fmt.Sprintf("serial=%s status=%s", serial, status)
	if err := h.config.DB.LogAudit("ocsp", r.RemoteAddr, r.Method, "/ocsp", "ocsp_query", detail); err != nil {
		slog.Warn("ocsp: audit log write failed", "serial", serial, "error", err)
	}
}

type rawTBSRequest struct {
	Version     int           `asn1:"explicit,tag:0,default:0,optional"`
	Requestor   asn1.RawValue `asn1:"explicit,tag:1,optional"`
	RequestList []asn1.RawValue
	Extensions  []pkix.Extension `asn1:"explicit,tag:2,optional"`
}

type rawOCSPReq struct {
	TBSRequest rawTBSRequest
	Signature  asn1.RawValue `asn1:"explicit,tag:0,optional"`
}

func extractNonce(reqDER []byte) []byte {
	var raw rawOCSPReq
	if _, err := asn1.Unmarshal(reqDER, &raw); err != nil {
		return nil
	}
	for _, ext := range raw.TBSRequest.Extensions {
		if ext.Id.Equal(oidOCSPNonce) {
			return ext.Value
		}
	}
	return nil
}

func extractRequestorName(reqDER []byte) string {
	var raw rawOCSPReq
	if _, err := asn1.Unmarshal(reqDER, &raw); err != nil {
		return ""
	}
	if raw.TBSRequest.Requestor.FullBytes == nil {
		return ""
	}
	return base64.StdEncoding.EncodeToString(raw.TBSRequest.Requestor.FullBytes)
}

func (h *Handler) handle(reqDER []byte) ([]byte, error) {
	ocspReq, err := ocsp.ParseRequest(reqDER)
	if err != nil {
		return nil, fmt.Errorf("parse request: %w", err)
	}

	// RFC 6960 §4.1.1 / §3.2: match issuerNameHash/issuerKeyHash to a
	// configured CA to prevent cross-CA request confusion. The request's hash
	// algorithm is used for both hashes and echoed in the response.
	issuer, err := h.resolveIssuer(ocspReq)
	if err != nil {
		return nil, err
	}
	if issuer.SignerKey == nil {
		return nil, fmt.Errorf("ocsp: no signer key configured for CA %q", issuer.CAName)
	}
	signerCert := issuer.SignerCert
	if signerCert == nil {
		signerCert = issuer.CACert
	}

	// Extract nonce for echo
	nonce := extractNonce(reqDER)

	serialHex := fmt.Sprintf("%040X", ocspReq.SerialNumber)

	caName := issuer.CAName
	if caName == "" {
		caName = "issuing"
	}
	responderCert := signerCert
	templateCert := (*x509.Certificate)(nil)
	if signerCert != nil && issuer.CACert != nil && !signerCert.Equal(issuer.CACert) {
		templateCert = signerCert
	}
	record, err := h.config.getCertStatus(caName, serialHex)
	if err != nil {
		// Certificate not in database
		now := time.Now()
		template := ocsp.Response{
			Status:       ocsp.Unknown,
			SerialNumber: ocspReq.SerialNumber,
			ThisUpdate:   now,
			NextUpdate:   h.config.nextUpdate(now),
			// RFC 5019 §2.2.2: a response signed by a delegate of the issuing CA
			// must carry the responder certificate for in-band validation.
			Certificate: templateCert,
			IssuerHash:  ocspReq.HashAlgorithm,
		}
		if nonce != nil {
			template.ExtraExtensions = []pkix.Extension{{Id: oidOCSPNonce, Value: nonce}}
		}
		if h.config.MetricsHook != nil {
			h.config.MetricsHook(caName, "unknown")
		}
		return createOCSPResponse(issuer.CACert, responderCert, template, issuer.SignerKey)
	}

	now := time.Now()
	// P0: expired cert check — expired non-revoked certs return unknown
	if record.NotAfter.Before(now) && record.Status == "V" {
		template := ocsp.Response{
			Status:       ocsp.Unknown,
			SerialNumber: ocspReq.SerialNumber,
			ThisUpdate:   now,
			NextUpdate:   h.config.nextUpdate(now),
			Certificate:  templateCert,
			IssuerHash:   ocspReq.HashAlgorithm,
		}
		if nonce != nil {
			template.ExtraExtensions = []pkix.Extension{{Id: oidOCSPNonce, Value: nonce}}
		}
		if h.config.MetricsHook != nil {
			h.config.MetricsHook(caName, "expired")
		}
		return createOCSPResponse(issuer.CACert, responderCert, template, issuer.SignerKey)
	}

	template := ocsp.Response{
		SerialNumber: ocspReq.SerialNumber,
		ThisUpdate:   now,
		NextUpdate:   h.config.nextUpdate(now),
		Certificate:  templateCert,
		IssuerHash:   ocspReq.HashAlgorithm,
	}
	if nonce != nil {
		template.ExtraExtensions = []pkix.Extension{{Id: oidOCSPNonce, Value: nonce}}
	}

	status := "unknown"
	switch record.Status {
	case "V":
		template.Status = ocsp.Good
		status = "good"
	case "R":
		template.Status = ocsp.Revoked
		status = "revoked"
		if record.RevokedAt != nil {
			template.RevokedAt = *record.RevokedAt
		}
		if record.RevokeReason != nil {
			template.RevocationReason = *record.RevokeReason
		}
	default:
		template.Status = ocsp.Unknown
	}

	if h.config.MetricsHook != nil {
		h.config.MetricsHook(caName, status)
	}
	return createOCSPResponse(issuer.CACert, responderCert, template, issuer.SignerKey)
}

func (h *Handler) resolveIssuer(req *ocsp.Request) (*IssuerConfig, error) {
	if req == nil {
		return nil, errors.New("ocsp: nil request")
	}
	for i := range h.issuers {
		issuer := &h.issuers[i]
		if issuer.CACert == nil {
			continue
		}
		nameHash, keyHash, err := issuerHashes(issuer.CACert, req.HashAlgorithm)
		if err != nil {
			continue
		}
		if bytes.Equal(req.IssuerNameHash, nameHash) && bytes.Equal(req.IssuerKeyHash, keyHash) {
			return issuer, nil
		}
	}
	return nil, errors.New("OCSP request issuerNameHash/issuerKeyHash does not match any configured CA")
}

func issuerHashes(ca *x509.Certificate, hashAlg crypto.Hash) (nameHash, keyHash []byte, err error) {
	if ca == nil {
		return nil, nil, errors.New("ocsp: nil CA certificate")
	}
	if hashAlg == 0 {
		hashAlg = crypto.SHA1
	}
	if !hashAlg.Available() {
		return nil, nil, fmt.Errorf("ocsp: unsupported issuer hash algorithm %v", hashAlg)
	}
	var pubInfo struct {
		Algorithm pkix.AlgorithmIdentifier
		PublicKey asn1.BitString
	}
	if _, err := asn1.Unmarshal(ca.RawSubjectPublicKeyInfo, &pubInfo); err != nil {
		return nil, nil, fmt.Errorf("ocsp: unmarshal CA SPKI: %w", err)
	}
	h := hashAlg.New()
	h.Write(pubInfo.PublicKey.RightAlign())
	keyHash = h.Sum(nil)
	h.Reset()
	h.Write(ca.RawSubject)
	nameHash = h.Sum(nil)
	return nameHash, keyHash, nil
}
