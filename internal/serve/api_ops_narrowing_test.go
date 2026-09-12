// SPDX-FileCopyrightText: 2026 Jijie Wei (varwof)
// SPDX-License-Identifier: AGPL-3.0

package serve

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/varwof/core/internal/ca"
	pki "github.com/varwof/types"
)

// userCertWithPAContraints issues a user certificate whose PrincipalAuthorization
// carries the given authorization constraints — the principal's boundary the
// DA signer and this CA both derive the effective set from.
func userCertWithConstraints(t *testing.T, caCert *x509.Certificate, caKey crypto.Signer, key *ecdsa.PrivateKey, cn string, constraints []ca.Capability) *x509.Certificate {
	t.Helper()
	paExt, err := ca.BuildPrincipalAuthorizationExtension(ca.PrincipalAuthorizationConfig{
		Grants:                   []ca.Capability{{SchemeId: "cert", CapabilityId: "issue"}},
		AuthorizationConstraints: constraints,
	})
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:    big.NewInt(time.Now().UnixNano()),
		Subject:         pkix.Name{CommonName: cn},
		NotBefore:       time.Now().Add(-time.Hour),
		NotAfter:        time.Now().Add(time.Hour),
		KeyUsage:        x509.KeyUsageDigitalSignature,
		ExtKeyUsage:     []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		ExtraExtensions: []pkix.Extension{paExt},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, caCert, &key.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	c, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// agentProxyNarrowingBody builds an agent-proxy issuance request where the user
// certificate carries paConstraints and the signed DA carries reqConstraints —
// mirroring the real user-signer flow (narrowing).
func agentProxyNarrowingBody(t *testing.T, caCert *x509.Certificate, caKey crypto.Signer, cn, agentID string, caps []ca.Capability, delegationMode int, paConstraints, reqConstraints []ca.Capability) []byte {
	t.Helper()
	ukey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	userCert := userCertWithConstraints(t, caCert, caKey, ukey, cn, paConstraints)

	pubBytes, err := x509.MarshalPKIXPublicKey(userCert.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	keyHash := sha256.Sum256(pubBytes)
	puid := "varwof:" + cn + ":" + base64.RawURLEncoding.EncodeToString(keyHash[:])
	pu, err := pki.ParsePrincipalUid(puid)
	if err != nil {
		t.Fatal(err)
	}

	ts := time.Now().UTC().Truncate(time.Second)
	nonce := make([]byte, 32)
	if _, err := rand.Read(nonce); err != nil {
		t.Fatal(err)
	}
	tbs := &pki.DelegationAuthTBS{
		Version:                  1,
		AgentId:                  agentID,
		PrincipalUid:             pu,
		Reason:                   pki.Reason{ReasonCode: "API_ISSUE", Description: "user-authorized AIC issuance"},
		Capabilities:             toPKITestCaps(caps),
		AuthorizationConstraints: toPKITestCaps(reqConstraints),
		DelegationMode:           pki.DelegationMode(delegationMode),
		RequestedLifetime:        3600,
		Timestamp:                ts,
		Nonce:                    nonce,
	}
	tbsDER, err := asn1.Marshal(*tbs)
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256(tbsDER)
	sig, err := ecdsa.SignASN1(rand.Reader, ukey, digest[:])
	if err != nil {
		t.Fatal(err)
	}

	req := map[string]any{
		"ca":                           "test-ca",
		"cn":                           cn,
		"profile":                      "agent-proxy",
		"subject":                      "/CN=" + cn + "/OU=gateway:admin",
		"validity":                     1,
		"agent_id":                     agentID,
		"principal_uid":                puid,
		"user_auth_signature":          base64.StdEncoding.EncodeToString(sig),
		"user_auth_signature_algo":     "ECDSA-SHA256",
		"user_auth_nonce":              base64.StdEncoding.EncodeToString(nonce),
		"user_auth_lifetime":           3600,
		"user_auth_timestamp":          ts.Format(time.RFC3339),
		"user_auth_reason_code":        "API_ISSUE",
		"user_auth_reason_description": "user-authorized AIC issuance",
		"delegation_mode":              delegationMode,
		"capabilities":                 capJSON(caps),
		"user_cert_pem":                string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: userCert.Raw})),
		"principal_authorization": map[string]any{
			"grants":            capJSON(caps),
			"delegation_policy": map[string]any{"allowed_mode": delegationMode},
		},
	}
	if len(reqConstraints) > 0 {
		req["authorization_constraints"] = capJSON(reqConstraints)
	}
	body, err := json.Marshal(req)
	if err != nil {
		t.Fatal(err)
	}
	return body
}

const narrowWindow = `[{"start":"10:00","end":"12:00"}]`
const principalWindow = `[{"start":"09:00","end":"18:00"}]`
const wideWindow = `[{"start":"08:00","end":"20:00"}]`

func narrowConstraint(capID, params string) ca.Capability {
	return ca.Capability{SchemeId: "varwof/constraint-v1", CapabilityId: capID, Parameters: []byte(params)}
}

// TestServeIssueAgentProxyNarrowingAllowed: requested window 10:00-12:00 inside
// the principal boundary 09:00-18:00 → issuance succeeds and the issued AIC
// carries exactly the narrowed (requested) constraints.
func TestServeIssueAgentProxyNarrowingAllowed(t *testing.T) {
	srv, _, caCert, caKey := newTestServerWithCA(t)
	ts := httptest.NewServer(srv)
	defer ts.Close()

	body := agentProxyNarrowingBody(t, caCert, caKey, "narrow-ok", "narrow-1",
		[]ca.Capability{{SchemeId: "varwof-gateway-v1", CapabilityId: "gateway:read"}}, 0,
		[]ca.Capability{narrowConstraint("time:window", principalWindow)},
		[]ca.Capability{narrowConstraint("time:window", narrowWindow)})

	resp := authedPost(t, ts, "/api/v1/certs", "application/json", strings.NewReader(string(body)))
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		bb, _ := io.ReadAll(resp.Body)
		t.Fatalf("expected 200, got %d: %s", resp.StatusCode, string(bb))
	}
	var out struct {
		CertPEM string `json:"cert_pem"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		t.Fatal(err)
	}
	block, _ := pem.Decode([]byte(out.CertPEM))
	if block == nil {
		t.Fatal("issued cert_pem is not PEM")
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	aic, err := ca.ParseAIC(cert)
	if err != nil {
		t.Fatalf("ParseAIC: %v", err)
	}
	if len(aic.AuthorizationConstraints) != 1 || aic.AuthorizationConstraints[0].CapabilityId != "time:window" ||
		string(aic.AuthorizationConstraints[0].Parameters) != narrowWindow {
		t.Fatalf("issued AIC constraints = %+v, want the narrowed window", aic.AuthorizationConstraints)
	}
}

// TestServeIssueAgentProxyNarrowingEqual: requested set equal to the principal
// boundary is a valid (non-widening) request.
func TestServeIssueAgentProxyNarrowingEqual(t *testing.T) {
	srv, _, caCert, caKey := newTestServerWithCA(t)
	ts := httptest.NewServer(srv)
	defer ts.Close()

	body := agentProxyNarrowingBody(t, caCert, caKey, "narrow-eq", "narrow-2",
		[]ca.Capability{{SchemeId: "varwof-gateway-v1", CapabilityId: "gateway:read"}}, 0,
		[]ca.Capability{narrowConstraint("time:window", principalWindow)},
		[]ca.Capability{narrowConstraint("time:window", principalWindow)})

	resp := authedPost(t, ts, "/api/v1/certs", "application/json", strings.NewReader(string(body)))
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		bb, _ := io.ReadAll(resp.Body)
		t.Fatalf("expected 200, got %d: %s", resp.StatusCode, string(bb))
	}
}

// TestServeIssueAgentProxyNarrowingDenied: requested window 08:00-20:00 exceeds
// the principal boundary 09:00-18:00 → 403 with api.constraint_outside_boundary
// (fail-closed, before signature verification).
func TestServeIssueAgentProxyNarrowingDenied(t *testing.T) {
	srv, _, caCert, caKey := newTestServerWithCA(t)
	ts := httptest.NewServer(srv)
	defer ts.Close()

	body := agentProxyNarrowingBody(t, caCert, caKey, "narrow-deny", "narrow-3",
		[]ca.Capability{{SchemeId: "varwof-gateway-v1", CapabilityId: "gateway:read"}}, 0,
		[]ca.Capability{narrowConstraint("time:window", principalWindow)},
		[]ca.Capability{narrowConstraint("time:window", wideWindow)})

	resp := authedPost(t, ts, "/api/v1/certs", "application/json", strings.NewReader(string(body)))
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403, got %d", resp.StatusCode)
	}
	bb, _ := io.ReadAll(resp.Body)
	if !strings.Contains(string(bb), "constraint_outside_boundary") {
		t.Fatalf("expected api.constraint_outside_boundary, got: %s", string(bb))
	}
}
