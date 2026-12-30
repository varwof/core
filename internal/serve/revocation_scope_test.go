// SPDX-FileCopyrightText: 2026 Jijie Wei (varwof)
// SPDX-License-Identifier: AGPL-3.0

package serve

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"fmt"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/varwof/core/internal"
	"github.com/varwof/core/internal/ca"
	"github.com/varwof/engine/db"
)

func adminTestCertWithScope(t *testing.T, ou, scope string, caps ...string) (*x509.Certificate, crypto.Signer) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	var grants []ca.Capability
	for _, c := range caps {
		scheme, action := c, c
		if i := strings.Index(c, ":"); i > 0 {
			scheme, action = c[:i], c[i+1:]
		}
		grants = append(grants, ca.Capability{SchemeId: scheme, CapabilityId: action})
	}
	paExt, err := ca.BuildPrincipalAuthorizationExtension(ca.PrincipalAuthorizationConfig{Grants: grants})
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()),
		Subject: pkix.Name{
			CommonName:         "scoped-admin",
			OrganizationalUnit: []string{ou},
		},
		NotBefore:       time.Now().Add(-time.Hour),
		NotAfter:        time.Now().Add(time.Hour),
		KeyUsage:        x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:     []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		ExtraExtensions: []pkix.Extension{paExt},
	}
	if scope != "" {
		u, err := url.Parse("urn:pki:ca:" + scope)
		if err != nil {
			t.Fatal(err)
		}
		tmpl.URIs = []*url.URL{u}
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return cert, key
}

func newScopedMTLSFixture(t *testing.T, h http.Handler, ou, scope string, caps ...string) *mtlsAdminFixture {
	t.Helper()
	cert, key := adminTestCertWithScope(t, ou, scope, caps...)
	ts := newTestMTLSServer(t, h, cert)
	client := ts.Client()
	leaf, err := tls.X509KeyPair([]byte(pemCert(cert)), []byte(pemKey(key)))
	if err != nil {
		t.Fatal(err)
	}
	if tr, ok := client.Transport.(*http.Transport); ok {
		tr.TLSClientConfig.Certificates = []tls.Certificate{leaf}
	}
	return &mtlsAdminFixture{Server: ts, Client: client}
}

func insertActiveRecord(t *testing.T, d *db.DB, caName, serial, uid string) {
	t.Helper()
	rec := &db.CertRecord{
		SerialNumber: serial,
		CAName:       caName,
		Status:       "V",
		CommonName:   "scope-test",
		PrincipalUid: uid,
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		CertDER:      []byte("cert-" + serial),
		Fingerprint:  db.Fingerprint([]byte(caName + serial)),
	}
	if err := d.InsertCert(rec); err != nil {
		t.Fatal(err)
	}
}

func certStatus(t *testing.T, d *db.DB, caName, serial string) string {
	t.Helper()
	st, err := d.GetCertStatus(caName, serial)
	if err != nil {
		t.Fatal(err)
	}
	return st.Status
}

func TestRevocationScopeClassification(t *testing.T) {
	cfg := internal.DefaultConfig()
	cfg.RBAC.PermissionMode = "enterprise"

	if unrestricted, denied := revocationScope(nil, PermCertRevoke, &cfg); !unrestricted || denied {
		t.Fatalf("nil user: unrestricted=%v denied=%v", unrestricted, denied)
	}
	if unrestricted, denied := revocationScope(&AuthUser{Role: "admin"}, PermCertRevoke, &cfg); unrestricted || !denied {
		t.Fatalf("enterprise no-scope admin: unrestricted=%v denied=%v", unrestricted, denied)
	}
	if unrestricted, denied := revocationScope(&AuthUser{Role: "admin", CAScopes: []string{"*"}}, PermCertRevoke, &cfg); !unrestricted || denied {
		t.Fatalf("wildcard scope: unrestricted=%v denied=%v", unrestricted, denied)
	}
	if unrestricted, denied := revocationScope(&AuthUser{Role: "admin", CAScopes: []string{"test-ca"}}, PermCertRevoke, &cfg); unrestricted || denied {
		t.Fatalf("scoped admin: unrestricted=%v denied=%v", unrestricted, denied)
	}
	cfg.RBAC.PermissionMode = "simple"
	if unrestricted, denied := revocationScope(&AuthUser{Role: "admin"}, PermCertRevoke, &cfg); !unrestricted || denied {
		t.Fatalf("simple no-scope admin: unrestricted=%v denied=%v", unrestricted, denied)
	}
}

func TestRevokeBatchScopedAdmin(t *testing.T) {
	srv, h := newTestServerWithDB(t)
	d := srv.getDB()
	serialA := fmt.Sprintf("%040X", 0xA1)
	serialB := fmt.Sprintf("%040X", 0xB2)
	insertActiveRecord(t, d, "test-ca", serialA, "")
	insertActiveRecord(t, d, "other-ca", serialB, "")

	fx := newScopedMTLSFixture(t, h, "admin", "test-ca", "cert:revoke")

	// Mixed batch touching another CA must be rejected before any revocation.
	mixed := `{"entries":[{"ca":"test-ca","serial":"` + serialA + `"},{"ca":"other-ca","serial":"` + serialB + `"}]}`
	resp := authedMTLSPost(t, fx.Client, fx.Server, "/api/v1/certs/revoke-batch", "application/json", strings.NewReader(mixed))
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("mixed-CA batch as scoped admin: status=%d, want 403", resp.StatusCode)
	}
	if got := certStatus(t, d, "test-ca", serialA); got != "V" {
		t.Fatalf("test-ca cert revoked despite rejected mixed batch: status=%s", got)
	}
	if got := certStatus(t, d, "other-ca", serialB); got != "V" {
		t.Fatalf("other-ca cert revoked by out-of-scope entry: status=%s", got)
	}

	// In-scope batch is allowed for an admin with cert:revoke.
	allowed := `{"entries":[{"ca":"test-ca","serial":"` + serialA + `"}]}`
	resp2 := authedMTLSPost(t, fx.Client, fx.Server, "/api/v1/certs/revoke-batch", "application/json", strings.NewReader(allowed))
	defer resp2.Body.Close()
	if resp2.StatusCode != http.StatusOK {
		t.Fatalf("in-scope batch: status=%d, want 200", resp2.StatusCode)
	}
	if got := certStatus(t, d, "test-ca", serialA); got != "R" {
		t.Fatalf("test-ca cert status=%s, want R", got)
	}
	if got := certStatus(t, d, "other-ca", serialB); got != "V" {
		t.Fatalf("other-ca cert status=%s, want V", got)
	}
}

func TestRevokeByPrincipalScopedAdmin(t *testing.T) {
	srv, h := newTestServerWithDB(t)
	d := srv.getDB()
	principalUID := ca.PrincipalUid{Realm: "varwof", Identifier: "alice", KeyHash: make([]byte, 32)}.String()
	serialA := fmt.Sprintf("%040X", 0xC1)
	serialB := fmt.Sprintf("%040X", 0xC2)
	insertActiveRecord(t, d, "test-ca", serialA, principalUID)
	insertActiveRecord(t, d, "other-ca", serialB, principalUID)

	fx := newScopedMTLSFixture(t, h, "admin", "test-ca", "cert:revoke")
	body := `{"principal_uid":"` + principalUID + `","reason":"keyCompromise"}`
	resp := authedMTLSPost(t, fx.Client, fx.Server, "/api/v1/certs/revoke-by-principal", "application/json", strings.NewReader(body))
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("revoke-by-principal scoped: status=%d", resp.StatusCode)
	}
	var out struct {
		RevokedCount int `json:"revoked_count"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		t.Fatal(err)
	}
	if out.RevokedCount != 1 {
		t.Fatalf("revoked_count=%d, want 1", out.RevokedCount)
	}
	if got := certStatus(t, d, "test-ca", serialA); got != "R" {
		t.Fatalf("test-ca principal cert status=%s, want R", got)
	}
	if got := certStatus(t, d, "other-ca", serialB); got != "V" {
		t.Fatalf("other-ca principal cert status=%s, want V", got)
	}
}

func TestUserRevokeAllScopedHandler(t *testing.T) {
	srv, _ := newTestServerWithDB(t)
	d := srv.getDB()
	uid := ca.PrincipalUid{Realm: "varwof", Identifier: "bob", KeyHash: make([]byte, 32)}
	uidStr := uid.String()
	serialA := fmt.Sprintf("%040X", 0xD1)
	serialB := fmt.Sprintf("%040X", 0xD2)
	insertActiveRecord(t, d, "test-ca", serialA, uidStr)
	insertActiveRecord(t, d, "other-ca", serialB, uidStr)

	cert := userRevokeAllAICCert(t, uid)
	req := httptest.NewRequest(http.MethodPost, "/api/v1/user/revoke-all", nil)
	req.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{cert}}
	req = req.WithContext(context.WithValue(req.Context(), userCtxKey, &AuthUser{
		Role: "admin", CAScopes: []string{"test-ca"}, Permissions: []Permission{PermCertRevoke},
	}))
	rr := httptest.NewRecorder()
	srv.apiUserRevokeAll(rr, req)
	if rr.Code != http.StatusOK {
		t.Fatalf("revoke-all status=%d body=%s", rr.Code, rr.Body.String())
	}
	if got := certStatus(t, d, "test-ca", serialA); got != "R" {
		t.Fatalf("test-ca status=%s, want R", got)
	}
	if got := certStatus(t, d, "other-ca", serialB); got != "V" {
		t.Fatalf("other-ca status=%s, want V", got)
	}
}

func TestRevokeCascadeScoped(t *testing.T) {
	srv, h := newTestServerWithDB(t)
	_ = h
	d := srv.getDB()
	uidStr := ca.PrincipalUid{Realm: "varwof", Identifier: "carol", KeyHash: make([]byte, 32)}.String()
	targetSerial := fmt.Sprintf("%040X", 0xE1)
	otherSerial := fmt.Sprintf("%040X", 0xE2)
	insertActiveRecord(t, d, "test-ca", targetSerial, uidStr)
	insertActiveRecord(t, d, "other-ca", otherSerial, uidStr)

	user := &AuthUser{Role: "admin", CAScopes: []string{"test-ca"}, Permissions: []Permission{PermCertRevoke}}
	if _, err := srv.revokeWithCascade("test-ca", targetSerial, 0, user, srv.getConfig()); err != nil {
		t.Fatalf("scoped cascade: %v", err)
	}
	if got := certStatus(t, d, "test-ca", targetSerial); got != "R" {
		t.Fatalf("target cert status=%s, want R", got)
	}
	if got := certStatus(t, d, "other-ca", otherSerial); got != "V" {
		t.Fatalf("other-ca cascade cert status=%s, want V", got)
	}
}
