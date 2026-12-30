// SPDX-FileCopyrightText: 2026 Jijie Wei (varwof)
// SPDX-License-Identifier: AGPL-3.0

package pqcms

import (
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"testing"
	"time"

	"github.com/varwof/pkcs7"
	pki "github.com/varwof/types"
)

func TestBuildAndVerifyPQCMS(t *testing.T) {
	key, err := pki.MLDSAGenerateKey("ML-DSA-65")
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(99),
		Subject:               pkix.Name{CommonName: "pqc-cms"},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(24 * time.Hour),
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageDigitalSignature,
	}
	der, err := pki.CreateCertificate(rand.Reader, tmpl, tmpl, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	content := []byte("pqc cms content")
	sdDER, err := BuildSignedData(pkcs7.OIDData, content, cert, key, nil)
	if err != nil {
		t.Fatalf("BuildSignedData: %v", err)
	}
	got, err := VerifyDetached(sdDER, content)
	if err != nil {
		t.Fatalf("VerifyDetached: %v", err)
	}
	if !got.Equal(cert) {
		t.Fatal("verified signer cert mismatch")
	}
	if _, err := VerifyDetached(sdDER, []byte("tampered")); err == nil {
		t.Fatal("tampered content accepted")
	}
}
