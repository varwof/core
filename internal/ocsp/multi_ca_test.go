// SPDX-FileCopyrightText: 2026 Jijie Wei (varwof)
// SPDX-License-Identifier: AGPL-3.0

package ocsp

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ocsp"

	"github.com/varwof/engine/db"
)

func newNamedTestCA(t *testing.T, name string, serial int64) (*x509.Certificate, crypto.Signer) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(serial),
		Subject:               pkix.Name{CommonName: name},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(10 * 365 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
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

func newNamedTestOCSPSigner(t *testing.T, name string, caCert *x509.Certificate, caKey crypto.Signer, withEKU bool) (*x509.Certificate, crypto.Signer) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()),
		Subject:      pkix.Name{CommonName: name},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(365 * 24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
	}
	if withEKU {
		tmpl.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageOCSPSigning}
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, caCert, &key.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return cert, key
}

func insertLeafForCA(t *testing.T, d *db.DB, caCert *x509.Certificate, caKey crypto.Signer, caName string, serial *big.Int) *x509.Certificate {
	t.Helper()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: caName + " leaf"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(365 * 24 * time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, caCert, &key.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	if err := d.InsertCert(&db.CertRecord{
		SerialNumber: certSerialHex(serial),
		CAName:       caName,
		Status:       "V",
		Subject:      cert.Subject.String(),
		CommonName:   tmpl.Subject.CommonName,
		NotBefore:    cert.NotBefore,
		NotAfter:     cert.NotAfter,
		CertDER:      der,
		Fingerprint:  db.Fingerprint(der),
	}); err != nil {
		t.Fatal(err)
	}
	return cert
}

func certSerialHex(serial *big.Int) string {
	const hexDigits = "0123456789ABCDEF"
	b := serial.Bytes()
	out := make([]byte, 40)
	for i := range out {
		out[i] = '0'
	}
	pos := 40 - len(b)*2
	for i, v := range b {
		out[pos+i*2] = hexDigits[v>>4]
		out[pos+i*2+1] = hexDigits[v&0x0f]
	}
	return string(out)
}

func TestOCSPMultiCAIssuerResolution(t *testing.T) {
	d, err := db.Open(filepath.Join(t.TempDir(), "multi-ca.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()

	ca1, key1 := newNamedTestCA(t, "CA One", 1)
	ca2, key2 := newNamedTestCA(t, "CA Two", 2)
	delegate1, delegateKey1 := newNamedTestOCSPSigner(t, "OCSP One", ca1, key1, true)

	leaf1 := insertLeafForCA(t, d, ca1, key1, "CA One", big.NewInt(101))
	leaf2 := insertLeafForCA(t, d, ca2, key2, "CA Two", big.NewInt(202))

	h := NewHandler(&Config{
		DB: d,
		Issuers: []IssuerConfig{
			{CAName: "CA One", CACert: ca1, SignerCert: delegate1, SignerKey: delegateKey1},
			{CAName: "CA Two", CACert: ca2, SignerCert: ca2, SignerKey: key2},
		},
	})

	for _, tc := range []struct {
		name      string
		leaf      *x509.Certificate
		issuer    *x509.Certificate
		wantEmbed bool
	}{
		{"delegated signer", leaf1, ca1, true},
		{"CA self-signed responder", leaf2, ca2, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			reqDER, err := ocsp.CreateRequest(tc.leaf, tc.issuer, nil)
			if err != nil {
				t.Fatal(err)
			}
			w := httptest.NewRecorder()
			r := httptest.NewRequest(http.MethodPost, "/ocsp", strings.NewReader(string(reqDER)))
			r.Header.Set("Content-Type", "application/ocsp-request")
			h.ServeHTTP(w, r)
			if w.Code != http.StatusOK {
				t.Fatalf("status=%d body=%s", w.Code, w.Body.String())
			}
			resp, err := ocsp.ParseResponse(w.Body.Bytes(), tc.issuer)
			if err != nil {
				t.Fatalf("parse/verify response: %v", err)
			}
			if resp.Status != ocsp.Good {
				t.Fatalf("status=%d, want Good", resp.Status)
			}
			if gotEmbed := resp.Certificate != nil; gotEmbed != tc.wantEmbed {
				t.Fatalf("embedded responder cert=%v, want %v", gotEmbed, tc.wantEmbed)
			}
		})
	}

	// Unknown issuer must be rejected rather than attributed to a default CA.
	unknownCA, unknownKey := newNamedTestCA(t, "Unknown CA", 3)
	unknownLeaf := insertLeafForCA(t, d, unknownCA, unknownKey, "Unknown CA", big.NewInt(303))
	reqDER, err := ocsp.CreateRequest(unknownLeaf, unknownCA, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := h.handle(reqDER); err == nil || !strings.Contains(err.Error(), "does not match any configured CA") {
		t.Fatalf("unknown issuer error = %v", err)
	}
}
