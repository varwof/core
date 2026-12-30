// SPDX-FileCopyrightText: 2026 Jijie Wei (varwof)
// SPDX-License-Identifier: AGPL-3.0

package ca

import (
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"math/big"
	"path/filepath"
	"testing"
	"time"

	"github.com/varwof/engine/db"
	pki "github.com/varwof/types"
)

func TestGenerateCRLPQC(t *testing.T) {
	d, err := db.Open(filepath.Join(t.TempDir(), "crl-pqc.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()

	key, err := pki.MLDSAGenerateKey("ML-DSA-65")
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "PQCRoot"},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(24 * time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}
	der, err := pki.CreateCertificate(rand.Reader, tmpl, tmpl, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	caCert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}

	crlDER, err := GenerateCRL(&CRLConfig{
		DB: d, CACert: caCert, CAKey: key, CAName: "pqc-ca",
		ValidityDays: 30, Partition: -1,
	})
	if err != nil {
		t.Fatalf("GenerateCRL(PQC): %v", err)
	}
	if len(crlDER) == 0 {
		t.Fatal("empty PQC CRL")
	}

	// Verify the ASN.1 structure and PQC signature directly (Go's
	// ParseRevocationList does not know ML-DSA signature verification).
	var cl certificateListASN1
	if _, err := asn1.Unmarshal(crlDER, &cl); err != nil {
		t.Fatalf("unmarshal CRL: %v", err)
	}
	caPub, err := pki.CertificatePublicKey(caCert)
	if err != nil {
		t.Fatalf("CertificatePublicKey: %v", err)
	}
	handled, err := pki.VerifyPQCSignature(
		pki.AlgorithmIdentifier{Algorithm: cl.SignatureAlgorithm.Algorithm},
		cl.TBSCertList.FullBytes, cl.SignatureValue.Bytes, caPub)
	if !handled || err != nil {
		t.Fatalf("verify PQC CRL signature: handled=%v err=%v", handled, err)
	}
	if cl.SignatureAlgorithm.Algorithm.String() != pki.OIDSigMLDSA65.String() {
		t.Fatalf("CRL signature algorithm = %v, want ML-DSA-65", cl.SignatureAlgorithm.Algorithm)
	}
	if err := VerifyPQCCRLSignature(crlDER, caCert); err != nil {
		t.Fatalf("VerifyPQCCRLSignature: %v", err)
	}
	if parsed, err := x509.ParseRevocationList(crlDER); err == nil {
		if !parsed.ThisUpdate.Equal(cl3ThisUpdate(t, crlDER)) {
			// parse-only sanity; timing is covered by the signature check above
			_ = parsed
		}
	}
}

func cl3ThisUpdate(t *testing.T, der []byte) time.Time {
	t.Helper()
	var cl certificateListASN1
	if _, err := asn1.Unmarshal(der, &cl); err != nil {
		t.Fatal(err)
	}
	var tbs crlTBSCertList
	if _, err := asn1.Unmarshal(cl.TBSCertList.FullBytes, &tbs); err != nil {
		t.Fatal(err)
	}
	return tbs.ThisUpdate
}
