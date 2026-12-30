// SPDX-FileCopyrightText: 2026 Jijie Wei (varwof)
// SPDX-License-Identifier: AGPL-3.0

package ocsp

import (
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"math/big"
	"testing"
	"time"

	"golang.org/x/crypto/ocsp"

	pki "github.com/varwof/types"
)

func TestCreatePQCResponse(t *testing.T) {
	key, err := pki.MLDSAGenerateKey("ML-DSA-65")
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(7),
		Subject:               pkix.Name{CommonName: "pqc-ocsp"},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
	}
	der, err := pki.CreateCertificate(rand.Reader, tmpl, tmpl, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	respDER, err := createOCSPResponse(cert, cert, ocsp.Response{
		Status:       ocsp.Good,
		SerialNumber: big.NewInt(42),
		ThisUpdate:   now,
		NextUpdate:   now.Add(time.Hour),
		Certificate:  cert,
	}, key)
	if err != nil {
		t.Fatalf("createOCSPResponse(PQC): %v", err)
	}

	var outer pqcResponseASN1
	if rest, err := asn1.Unmarshal(respDER, &outer); err != nil || len(rest) != 0 {
		t.Fatalf("parse outer response: %v rest=%d", err, len(rest))
	}
	if outer.Status != asn1.Enumerated(ocsp.Success) {
		t.Fatalf("status = %d", outer.Status)
	}
	if !outer.Response.ResponseType.Equal(oidOCSPBasic) {
		t.Fatalf("response type = %v", outer.Response.ResponseType)
	}
	var basic pqcBasicResponse
	if rest, err := asn1.Unmarshal(outer.Response.Response, &basic); err != nil || len(rest) != 0 {
		t.Fatalf("parse basic response: %v rest=%d", err, len(rest))
	}
	caPub, err := pki.CertificatePublicKey(cert)
	if err != nil {
		t.Fatal(err)
	}
	handled, err := pki.VerifyPQCSignature(
		pki.AlgorithmIdentifier{Algorithm: basic.SignatureAlgorithm.Algorithm},
		basic.TBSResponseData.FullBytes, basic.Signature.Bytes, caPub)
	if !handled || err != nil {
		t.Fatalf("verify PQC OCSP signature: handled=%v err=%v", handled, err)
	}
}
