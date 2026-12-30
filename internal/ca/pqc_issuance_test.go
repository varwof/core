// SPDX-FileCopyrightText: 2026 Jijie Wei (varwof)
// SPDX-License-Identifier: AGPL-3.0

package ca

import (
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"testing"
	"time"

	pki "github.com/varwof/types"
)

func TestCreateAndSignWithMLDSA(t *testing.T) {
	FlushSignerCache()
	d := newTestDB(t)
	caRes, err := CreateCA(&CreateConfig{
		DB: d, Name: "pqc-root", Profile: ProfileRootCA,
		KeyType: "ml-dsa-65", Validity: 24 * time.Hour,
	})
	if err != nil {
		t.Fatalf("CreateCA ML-DSA: %v", err)
	}
	if !pki.IsPQCCertificate(caRes.Cert) {
		t.Fatal("issued CA is not a PQC certificate")
	}
	leafKey, err := pki.MLDSAGenerateKey("ML-DSA-65")
	if err != nil {
		t.Fatal(err)
	}
	res, err := Sign(&SignConfig{
		DB: d, CAKey: caRes.Signer, CACert: caRes.Cert,
		Profile: ProfileTLSServer, CommonName: "pqc.example.com",
		SANs: []string{"DNS:pqc.example.com"}, Validity: time.Hour,
		SubjectPubKey: leafKey.Public(),
	})
	if err != nil {
		t.Fatalf("Sign ML-DSA: %v", err)
	}
	if !pki.IsPQCCertificate(res.Cert) {
		t.Fatal("issued leaf is not a PQC certificate")
	}
	if err := pki.CheckSignatureFrom(res.Cert, caRes.Cert); err != nil {
		t.Fatalf("CheckSignatureFrom: %v", err)
	}
}

func TestPQCCertificatePathValidation(t *testing.T) {
	caKey, err := pki.MLDSAGenerateKey("ML-DSA-65")
	if err != nil {
		t.Fatal(err)
	}
	leafKey, err := pki.MLDSAGenerateKey("ML-DSA-65")
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	caTmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "pqc-ca"}, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	caDER, err := pki.CreateCertificate(rand.Reader, caTmpl, caTmpl, caKey.Public(), caKey)
	if err != nil {
		t.Fatal(err)
	}
	ca, _ := x509.ParseCertificate(caDER)
	leafTmpl := &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "leaf"}, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour)}
	leafDER, err := pki.CreateCertificate(rand.Reader, leafTmpl, ca, leafKey.Public(), caKey)
	if err != nil {
		t.Fatal(err)
	}
	leaf, _ := x509.ParseCertificate(leafDER)
	res, err := VerifyPath([]*x509.Certificate{leaf}, &StaticSource{Roots: []*x509.Certificate{ca}}, VerifyPathOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if !res.Valid {
		t.Fatalf("PQC path rejected: %s", res.RejectReason)
	}
}

func TestParsePQC_CSR(t *testing.T) {
	key, err := pki.MLDSAGenerateKey("ML-DSA-65")
	if err != nil {
		t.Fatal(err)
	}
	der, err := pki.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: pkix.Name{CommonName: "pqc-agent"}}, key)
	if err != nil {
		t.Fatal(err)
	}
	pemBytes := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der})
	csr, err := ParseCSR(pemBytes)
	if err != nil {
		t.Fatalf("ParseCSR: %v", err)
	}
	if csr.PublicKey == nil {
		t.Fatal("CSR PublicKey not populated")
	}
	if err := pki.CheckCertificateRequestSignature(csr); err != nil {
		t.Fatalf("CSR signature: %v", err)
	}
}

func TestPQCPrivateKeyPEMRoundTrip(t *testing.T) {
	key, err := pki.MLDSAGenerateKey("ML-DSA-65")
	if err != nil {
		t.Fatal(err)
	}
	pemBytes, err := KeyToPEM(key)
	if err != nil {
		t.Fatalf("KeyToPEM: %v", err)
	}
	got, err := ParsePrivateKey(pemBytes)
	if err != nil {
		t.Fatalf("ParsePrivateKey: %v", err)
	}
	name, _, err := pki.MLDSAPublicKeyInfo(got.Public())
	if err != nil || name != "ML-DSA-65" {
		t.Fatalf("round-trip key: %v %q", err, name)
	}
	enc, err := EncryptKeyPKCS8(key, "pw")
	if err != nil {
		t.Fatalf("EncryptKeyPKCS8: %v", err)
	}
	dec, err := DecryptKeyPKCS8(enc, "pw")
	if err != nil {
		t.Fatalf("DecryptKeyPKCS8: %v", err)
	}
	if name, _, err := pki.MLDSAPublicKeyInfo(dec.Public()); err != nil || name != "ML-DSA-65" {
		t.Fatalf("encrypted round-trip: %v %q", err, name)
	}
}
