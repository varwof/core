// SPDX-FileCopyrightText: 2026 Jijie Wei (varwof)
// SPDX-License-Identifier: AGPL-3.0

package serve

import (
	"crypto"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/varwof/core/internal"
	"github.com/varwof/core/internal/ca"
	"github.com/varwof/core/internal/i18n"
	"github.com/varwof/engine/db"
)

// addField injects a key/value into a marshalled JSON body.
func addField(t *testing.T, body []byte, key string, val any) []byte {
	t.Helper()
	var m map[string]any
	if err := json.Unmarshal(body, &m); err != nil {
		t.Fatal(err)
	}
	m[key] = val
	out, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// newTestServerWithCASpiffe builds a test server whose config optionally
// carries a configured SPIFFE trust domain (rootTrustDomain; "" = unset).
func newTestServerWithCASpiffe(t *testing.T, rootTrustDomain string) (*Server, http.Handler, *x509.Certificate, crypto.Signer) {
	t.Helper()
	d := newTestDB(t)
	seedAdmin(t, d)

	caCert, caKey := newTestCA(t, "test-ca")
	d.InsertCAMeta(&db.CAMeta{
		Name:         "test-ca",
		CertDER:      caCert.Raw,
		Subject:      caCert.Subject.String(),
		NotBefore:    caCert.NotBefore,
		NotAfter:     caCert.NotAfter,
		KeyAlgorithm: "ecdsa-p256",
		Fingerprint:  db.Fingerprint(caCert.Raw),
	})

	dir := t.TempDir()
	certPath := dir + "/ca.pem"
	keyPath := dir + "/ca.key"
	writePEMFile(t, certPath, "CERTIFICATE", caCert.Raw)
	keyDER, _ := x509.MarshalPKCS8PrivateKey(caKey)
	writePEMFile(t, keyPath, "PRIVATE KEY", keyDER)

	cfg := internal.DefaultConfig()
	cfg.Serve.Addr = ":0"
	cfg.Serve.Static = ""
	cfg.Defaults.CA = "test-ca"
	cfg.TSA.SignerCert = ""
	cfg.TSA.SignerKey = ""
	cfg.OCSP.SignerCert = ""
	cfg.OCSP.SignerKey = ""
	if rootTrustDomain != "" {
		cfg.SPIFFE = &internal.SPIFFEConfig{TrustDomain: rootTrustDomain}
	}
	cfg.CAs = map[string]internal.CAConfig{
		"test-ca": {Cert: certPath, Key: keyPath},
	}
	tsaDummy := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/timestamp-reply")
		w.Write([]byte("tsa-ok"))
	})
	ocspDummy := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/ocsp-response")
		w.Write([]byte("ocsp-ok"))
	})
	b := i18n.NewBundle()
	srv := NewFull(&cfg, d, b, tsaDummy, ocspDummy)
	return srv, WrapHandler(srv), caCert, caKey
}

// spiffeC3Body builds a valid C3 AIC body plus is_spiffe/spiffe_trust_domain overrides.
func spiffeC3Body(t *testing.T, caCert *x509.Certificate, caKey crypto.Signer, overrides map[string]any) []byte {
	t.Helper()
	body, _ := agentProxyC3Body(t, caCert, caKey, "spiffe-ag", "spiffe-ag-1",
		[]ca.Capability{{SchemeId: "varwof-gateway-v1", CapabilityId: "gateway:read"}}, 0, nil)
	for k, v := range overrides {
		body = addField(t, body, k, v)
	}
	return body
}

func TestServeIssueSPIFFEConfiguredDomain(t *testing.T) {
	srv, _, caCert, caKey := newTestServerWithCASpiffe(t, "varwof.com")
	ts := httptest.NewServer(srv)
	defer ts.Close()

	body := spiffeC3Body(t, caCert, caKey, map[string]any{
		"is_spiffe":           true,
		"spiffe_trust_domain": "varwof.com",
	})

	resp := authedPost(t, ts, "/api/v1/certs", "application/json", strings.NewReader(string(body)))
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		bb := make([]byte, 4096)
		n, _ := resp.Body.Read(bb)
		t.Fatalf("expected 200, got %d: %s", resp.StatusCode, string(bb[:n]))
	}

	var result struct {
		CertPEM  string `json:"cert_pem"`
		SPIFFEID string `json:"spiffe_id"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&result); err != nil {
		t.Fatal(err)
	}
	if result.SPIFFEID != "spiffe://varwof.com/agent/spiffe-ag-1" {
		t.Fatalf("SPIFFEID: expected spiffe://varwof.com/agent/spiffe-ag-1, got %s", result.SPIFFEID)
	}
	block, _ := pem.Decode([]byte(result.CertPEM))
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	haveSPIFFE := false
	for _, u := range cert.URIs {
		if u.Scheme == "spiffe" && u.String() == "spiffe://varwof.com/agent/spiffe-ag-1" {
			haveSPIFFE = true
		}
	}
	if !haveSPIFFE {
		t.Fatal("expected SPIFFE URI in certificate SAN")
	}
	// P0-2: AIC AgentId must remain the plain authorized agent name.
	aic, err := ca.ParseAIC(cert)
	if err != nil {
		t.Fatal(err)
	}
	if aic == nil {
		t.Fatal("expected AIC extension")
	}
	if aic.AgentId != "spiffe-ag-1" {
		t.Fatalf("AIC AgentId: expected plain spiffe-ag-1, got %s", aic.AgentId)
	}
}

func TestServeIssueSPIFFEDefaultDomain(t *testing.T) {
	srv, _, caCert, caKey := newTestServerWithCASpiffe(t, "varwof.com")
	ts := httptest.NewServer(srv)
	defer ts.Close()

	body := spiffeC3Body(t, caCert, caKey, map[string]any{"is_spiffe": true})

	resp := authedPost(t, ts, "/api/v1/certs", "application/json", strings.NewReader(string(body)))
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		bb := make([]byte, 4096)
		n, _ := resp.Body.Read(bb)
		t.Fatalf("expected 200 (default from config), got %d: %s", resp.StatusCode, string(bb[:n]))
	}
	var result struct {
		SPIFFEID string `json:"spiffe_id"`
	}
	json.NewDecoder(resp.Body).Decode(&result)
	if result.SPIFFEID != "spiffe://varwof.com/agent/spiffe-ag-1" {
		t.Fatalf("SPIFFEID: expected default domain, got %s", result.SPIFFEID)
	}
}

func TestServeIssueSPIFFEUnconfiguredFailsClosed(t *testing.T) {
	// No SPIFFE configured: is_spiffe=true must be rejected outright — a
	// caller cannot invent a realm by supplying its own trust domain.
	srv, _, caCert, caKey := newTestServerWithCASpiffe(t, "")
	ts := httptest.NewServer(srv)
	defer ts.Close()

	// Even with an explicit caller-supplied domain, issuance is refused.
	body := spiffeC3Body(t, caCert, caKey, map[string]any{
		"is_spiffe":           true,
		"spiffe_trust_domain": "attacker.com",
	})

	resp := authedPost(t, ts, "/api/v1/certs", "application/json", strings.NewReader(string(body)))
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 spiffe_not_configured, got %d", resp.StatusCode)
	}
	bb := make([]byte, 4096)
	n, _ := resp.Body.Read(bb)
	if !strings.Contains(string(bb[:n]), "spiffe_not_configured") {
		t.Fatalf("expected spiffe_not_configured error code, got %s", string(bb[:n]))
	}
}

func TestServeIssueSPIFFEDomainMismatch(t *testing.T) {
	srv, _, caCert, caKey := newTestServerWithCASpiffe(t, "varwof.com")
	ts := httptest.NewServer(srv)
	defer ts.Close()

	body := spiffeC3Body(t, caCert, caKey, map[string]any{
		"is_spiffe":           true,
		"spiffe_trust_domain": "other.com",
	})

	resp := authedPost(t, ts, "/api/v1/certs", "application/json", strings.NewReader(string(body)))
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 spiffe_domain_mismatch, got %d", resp.StatusCode)
	}
}

func TestServeIssueSPIFFECaseInsensitive(t *testing.T) {
	// Trust domains are case-insensitive (RFC 7555): a request supplying the
	// configured domain in different casing is accepted and normalized.
	srv, _, caCert, caKey := newTestServerWithCASpiffe(t, "varwof.com")
	ts := httptest.NewServer(srv)
	defer ts.Close()

	body := spiffeC3Body(t, caCert, caKey, map[string]any{
		"is_spiffe":           true,
		"spiffe_trust_domain": "VARWOF.COM",
	})

	resp := authedPost(t, ts, "/api/v1/certs", "application/json", strings.NewReader(string(body)))
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		bb := make([]byte, 4096)
		n, _ := resp.Body.Read(bb)
		t.Fatalf("expected 200 (case-insensitive match), got %d: %s", resp.StatusCode, string(bb[:n]))
	}
	var result struct {
		SPIFFEID string `json:"spiffe_id"`
	}
	json.NewDecoder(resp.Body).Decode(&result)
	if result.SPIFFEID != "spiffe://varwof.com/agent/spiffe-ag-1" {
		t.Fatalf("SPIFFEID: expected lowercased spiffe://varwof.com, got %s", result.SPIFFEID)
	}
}

func TestServeIssueSPIFFEInvalidDomainFormat(t *testing.T) {
	// Config present so the request reaches the RFC 7555 charset check.
	srv, _, caCert, caKey := newTestServerWithCASpiffe(t, "varwof.com")
	ts := httptest.NewServer(srv)
	defer ts.Close()

	body := spiffeC3Body(t, caCert, caKey, map[string]any{
		"is_spiffe":           true,
		"spiffe_trust_domain": "nodots",
	})

	resp := authedPost(t, ts, "/api/v1/certs", "application/json", strings.NewReader(string(body)))
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 invalid_spiffe_domain, got %d", resp.StatusCode)
	}
}

func TestValidSPIFFETrustDomain(t *testing.T) {
	valid := []string{
		"varwof.com",
		"example.com",
		"a.b.c",
		"corp.example.net",
		"a-b_c.d",
		"-lead.com", // leading dash is legal under the SPIFFE trust-domain charset
	}
	for _, td := range valid {
		if !validSPIFFETrustDomain(td) {
			t.Errorf("expected %q to be a valid trust domain", td)
		}
	}

	invalid := []string{
		"",          // empty
		"nodots",    // no dot
		"UPPER.com", // uppercase (must be lowercased before calling)
		"bad~.com",  // invalid char
		"a b.com",   // space
		"a:b.com",   // colon
		"a/b.c",     // slash
		"@x.com",    // invalid char
	}
	for _, td := range invalid {
		if validSPIFFETrustDomain(td) {
			t.Errorf("expected %q to be an invalid trust domain", td)
		}
	}
}
