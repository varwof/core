// SPDX-FileCopyrightText: 2026 Jijie Wei (varwof)
// SPDX-License-Identifier: AGPL-3.0

package tsa

import (
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"math/big"
	"testing"
	"time"

	"github.com/varwof/pkcs7"
	pki "github.com/varwof/types"
)

func TestSignRequestPQC(t *testing.T) {
	key, err := pki.MLDSAGenerateKey("ML-DSA-65")
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(55),
		Subject:               pkix.Name{CommonName: "pqc-tsa"},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(24 * time.Hour),
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageTimeStamping},
	}
	der, err := pki.CreateCertificate(rand.Reader, tmpl, tmpl, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	respDER, err := SignRequest(makeTestReq(t), &TSAConfig{SignerCert: cert, SignerKey: key})
	if err != nil {
		t.Fatal(err)
	}
	var resp TimeStampResp
	if _, err := asn1.Unmarshal(respDER, &resp); err != nil {
		t.Fatalf("unmarshal TimeStampResp: %v", err)
	}
	if resp.Status.Status != 0 {
		t.Fatalf("expected granted, got %d", resp.Status.Status)
	}
	var ci pkcs7.ContentInfo
	if _, err := asn1.Unmarshal(resp.TimeStampToken.FullBytes, &ci); err != nil {
		t.Fatal(err)
	}
	var sd pkcs7.SignedData
	if _, err := asn1.Unmarshal(ci.Content.Bytes, &sd); err != nil {
		t.Fatal(err)
	}
	if len(sd.SignerInfos) != 1 {
		t.Fatalf("signer infos = %d", len(sd.SignerInfos))
	}
	if len(sd.Certificates) != 1 {
		t.Fatalf("certReq=true certs = %d", len(sd.Certificates))
	}
	if !sd.SignerInfos[0].SignatureAlgorithm.Algorithm.Equal(pki.OIDSigMLDSA65) {
		t.Fatalf("signature algorithm = %v, want ML-DSA-65", sd.SignerInfos[0].SignatureAlgorithm.Algorithm)
	}
}
