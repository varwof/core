// SPDX-FileCopyrightText: 2026 Jijie Wei (varwof)
// SPDX-License-Identifier: AGPL-3.0

package ca

import (
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"math/big"
	"strings"
	"testing"
	"time"

	pki "github.com/varwof/types"
)

func TestGenerateCompositeMLDSAKey(t *testing.T) {
	k, err := GenerateKey("id-MLDSA65-ECDSA-P256-SHA512")
	if err != nil {
		t.Fatalf("GenerateKey composite: %v", err)
	}
	if _, ok := k.Public().(*pki.CompositePublicKey); !ok {
		t.Fatalf("key type = %T, want *pki.CompositePublicKey", k.Public())
	}
}

func TestExtractCertFieldsForPQC(t *testing.T) {
	FlushSignerCache()
	d := newTestDB(t)
	res, err := CreateCA(&CreateConfig{
		DB: d, Name: "pqc-meta-root", Profile: ProfileRootCA,
		KeyType: "ml-dsa-65", Validity: 24 * time.Hour,
	})
	if err != nil {
		t.Fatalf("CreateCA: %v", err)
	}
	_, _, _, keyAlgo, keySize, sigAlgo, _, _, _ := ExtractCertFields(res.Cert)
	if keyAlgo != "ML-DSA-65" || keySize != 192 || sigAlgo != "ML-DSA-65" {
		t.Fatalf("ExtractCertFields = %q/%d/%q, want ML-DSA-65/192/ML-DSA-65", keyAlgo, keySize, sigAlgo)
	}
	_, _, taKeyAlgo, taKeySize, _, _ := ExtractTrustAnchorFields(res.Cert)
	if taKeyAlgo != "ML-DSA-65" || taKeySize != 192 {
		t.Fatalf("ExtractTrustAnchorFields = %q/%d, want ML-DSA-65/192", taKeyAlgo, taKeySize)
	}
}

func TestPQCAlgorithmParametersMustBeAbsent(t *testing.T) {
	key, err := pki.MLDSAGenerateKey("ML-DSA-65")
	if err != nil {
		t.Fatal(err)
	}
	msg := []byte("tbs")
	sig, err := pki.MLDSASign("ML-DSA-65", key, msg)
	if err != nil {
		t.Fatal(err)
	}
	handled, err := pki.VerifyPQCSignature(pki.AlgorithmIdentifier{
		Algorithm:  pki.OIDSigMLDSA65,
		Parameters: asn1.NullRawValue,
	}, msg, sig, key.Public())
	if !handled || err == nil {
		t.Fatalf("ML-DSA with non-empty parameters accepted: handled=%v err=%v", handled, err)
	}
}

func TestCompositePartialSignatureRejected(t *testing.T) {
	key, err := pki.GenerateCompositeMLDSAKey("id-MLDSA65-ECDSA-P256-SHA512")
	if err != nil {
		t.Fatal(err)
	}
	msg := []byte("tbs")
	sig, err := pki.CompositeMLDSASign(key, msg)
	if err != nil {
		t.Fatal(err)
	}
	if err := pki.CompositeMLDSAVerify(key.Public(), msg, sig); err != nil {
		t.Fatalf("valid composite signature rejected: %v", err)
	}
	sig[len(sig)-1] ^= 0x01
	if err := pki.CompositeMLDSAVerify(key.Public(), msg, sig); err == nil {
		t.Fatal("tampered composite signature accepted")
	}
}

func TestCertSizeEnvelopeBounds(t *testing.T) {
	classical := make([]byte, pki.MaxHardCertDERSize)
	if err := checkCertSizeEnvelope(classical, nil); err != nil {
		t.Fatalf("classical 16KB rejected: %v", err)
	}
	if err := checkCertSizeEnvelope(append(classical, 0), nil); err == nil {
		t.Fatal("classical >16KB accepted")
	}
	pqc := make([]byte, pki.MaxHardPQCCertDERSize)
	key, _ := pki.MLDSAGenerateKey("ML-DSA-65")
	if err := checkCertSizeEnvelope(pqc, key.Public()); err != nil {
		t.Fatalf("PQC 32KB rejected: %v", err)
	}
	if err := checkCertSizeEnvelope(append(pqc, 0), key.Public()); err == nil {
		t.Fatal("PQC >32KB accepted")
	}
}

func TestLegacyClassicalPolicyRejectsPQC(t *testing.T) {
	key, err := pki.MLDSAGenerateKey("ML-DSA-65")
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(9), Subject: pkix.Name{CommonName: "pqc-legacy"}, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour)}
	der, err := pki.CreateCertificate(rand.Reader, tmpl, tmpl, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	cert, _ := x509.ParseCertificate(der)
	if err := EnforceCertificatePolicy(PQCPolicyLegacyClassical, cert, key.Public()); err == nil {
		t.Fatal("legacy-classical accepted a PQC certificate/key")
	}
}

func TestPreferredKeyType(t *testing.T) {
	if got := PreferredKeyType(PQCPolicyHybridPreferred, ""); got != "ml-dsa-65" {
		t.Fatalf("hybrid empty key type = %q, want ml-dsa-65", got)
	}
	if got := PreferredKeyType(PQCPolicyHybridPreferred, "ecdsa-p256"); got != "ecdsa-p256" {
		t.Fatalf("explicit key type overridden: %q", got)
	}
	if got := PreferredKeyType(PQCPolicyPQCRequired, ""); got != "ml-dsa-65" {
		t.Fatalf("pqc-required preferred = %q, want ml-dsa-65", got)
	}
	if got := PreferredKeyType(PQCPolicyLegacyClassical, ""); got != "" {
		t.Fatalf("legacy preferred = %q, want empty", got)
	}
}

func TestEffectivePQCPolicyDeadline(t *testing.T) {
	now := time.Now()
	past := now.Add(-time.Hour).Format(time.RFC3339)
	future := now.Add(time.Hour).Format(time.RFC3339)
	if got := EffectivePQCPolicy(PQCPolicyHybridPreferred, "", now); got != PQCPolicyHybridPreferred {
		t.Fatalf("no deadline: %q", got)
	}
	if got := EffectivePQCPolicy(PQCPolicyHybridPreferred, future, now); got != PQCPolicyHybridPreferred {
		t.Fatalf("before deadline: %q", got)
	}
	if got := EffectivePQCPolicy(PQCPolicyHybridPreferred, past, now); got != PQCPolicyPQCRequired {
		t.Fatalf("after deadline: %q, want pqc-required", got)
	}
	if got := EffectivePQCPolicy(PQCPolicyLegacyClassical, past, now); got != PQCPolicyPQCRequired {
		t.Fatalf("legacy after deadline: %q, want pqc-required", got)
	}
}

func TestSignPQCMigrationDeadline(t *testing.T) {
	FlushSignerCache()
	d := newTestDB(t)
	classicalCA, err := CreateCA(&CreateConfig{
		DB: d, Name: "classical-deadline", Profile: ProfileRootCA,
		KeyType: "ecdsa-p256", Validity: 24 * time.Hour,
	})
	if err != nil {
		t.Fatal(err)
	}
	leafKey, err := GenerateKey("ecdsa-p256")
	if err != nil {
		t.Fatal(err)
	}
	past := time.Now().Add(-time.Hour).Format(time.RFC3339)
	_, err = Sign(&SignConfig{
		DB: d, CAKey: classicalCA.Signer, CACert: classicalCA.Cert,
		Profile: ProfileTLSServer, CommonName: "deadline.example",
		SANs: []string{"DNS:deadline.example"}, Validity: time.Hour,
		SubjectPubKey: leafKey.Public(), PQCPolicy: PQCPolicyHybridPreferred,
		PQCMigrationDeadline: past,
	})
	if err == nil {
		t.Fatal("hybrid-preferred past migration deadline issued classical certificate")
	}
}

func TestAICMetadataJSON(t *testing.T) {
	a := &AIC{
		Version: 2,
		DelegationAuthorization: DelegationAuthorization{
			SignatureAlgorithm: AlgorithmIdentifier{Algorithm: pki.OIDSigMLDSA65},
		},
	}
	got, err := a.AICMetadataJSON(PQCPolicyPQCRequired)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(got, `"da_signature_algorithm":"ML-DSA-65"`) ||
		!strings.Contains(got, `"da_version":2`) ||
		!strings.Contains(got, `"pqc_policy":"pqc-required"`) {
		t.Fatalf("metadata JSON = %s", got)
	}
	classical := &AIC{
		Version: 2,
		DelegationAuthorization: DelegationAuthorization{
			SignatureAlgorithm: AlgorithmIdentifier{Algorithm: pki.OIDSigECDSAWithSHA256},
		},
	}
	if got, err := classical.AICMetadataJSON(""); err != nil || !strings.Contains(got, `"da_signature_algorithm":"ECDSA-SHA256"`) {
		t.Fatalf("classical metadata JSON = %s err=%v", got, err)
	}
}

func TestCreateCAPQCPolicyRequired(t *testing.T) {
	FlushSignerCache()
	d := newTestDB(t)
	if _, err := CreateCA(&CreateConfig{
		DB: d, Name: "classical-root-policy", Profile: ProfileRootCA,
		KeyType: "ecdsa-p256", Validity: 24 * time.Hour, PQCPolicy: PQCPolicyPQCRequired,
	}); err == nil {
		t.Fatal("pqc-required created a classical CA")
	}
	if _, err := CreateCA(&CreateConfig{
		DB: d, Name: "pqc-root-policy", Profile: ProfileRootCA,
		KeyType: "ml-dsa-65", Validity: 24 * time.Hour, PQCPolicy: PQCPolicyPQCRequired,
	}); err != nil {
		t.Fatalf("pqc-required PQC CA creation failed: %v", err)
	}
}

func TestSignPQCPolicyRequired(t *testing.T) {
	FlushSignerCache()
	d := newTestDB(t)
	classicalCA, err := CreateCA(&CreateConfig{
		DB: d, Name: "classical-root", Profile: ProfileRootCA,
		KeyType: "ecdsa-p256", Validity: 24 * time.Hour,
	})
	if err != nil {
		t.Fatal(err)
	}
	classicalLeaf, err := GenerateKey("ecdsa-p256")
	if err != nil {
		t.Fatal(err)
	}
	_, err = Sign(&SignConfig{
		DB: d, CAKey: classicalCA.Signer, CACert: classicalCA.Cert,
		Profile: ProfileTLSServer, CommonName: "classical.example",
		SANs: []string{"DNS:classical.example"}, Validity: time.Hour,
		SubjectPubKey: classicalLeaf.Public(), PQCPolicy: PQCPolicyPQCRequired,
	})
	if err == nil {
		t.Fatal("pqc-required issued a classical certificate")
	}

	pqcCA, err := CreateCA(&CreateConfig{
		DB: d, Name: "pqc-policy-root", Profile: ProfileRootCA,
		KeyType: "ml-dsa-65", Validity: 24 * time.Hour,
	})
	if err != nil {
		t.Fatal(err)
	}
	pqcLeaf, err := pki.MLDSAGenerateKey("ML-DSA-65")
	if err != nil {
		t.Fatal(err)
	}
	res, err := Sign(&SignConfig{
		DB: d, CAKey: pqcCA.Signer, CACert: pqcCA.Cert,
		Profile: ProfileTLSServer, CommonName: "pqc.example",
		SANs: []string{"DNS:pqc.example"}, Validity: time.Hour,
		SubjectPubKey: pqcLeaf.Public(), PQCPolicy: PQCPolicyPQCRequired,
	})
	if err != nil {
		t.Fatalf("pqc-required PQC issuance failed: %v", err)
	}
	if err := pki.ValidateCertificatePolicy(res.Cert, pki.AlgorithmPolicy{RequirePQC: true}); err != nil {
		t.Fatalf("issued cert failed PQC policy: %v", err)
	}
	if res.Record.KeyAlgo != "ML-DSA-65" || res.Record.SigAlgo != "ML-DSA-65" {
		t.Fatalf("record metadata = %q/%q, want ML-DSA-65/ML-DSA-65", res.Record.KeyAlgo, res.Record.SigAlgo)
	}
}

func TestVerifyPathPQCPolicyRequired(t *testing.T) {
	now := time.Now()
	pqcCAKey, err := pki.MLDSAGenerateKey("ML-DSA-65")
	if err != nil {
		t.Fatal(err)
	}
	pqcLeafKey, err := pki.MLDSAGenerateKey("ML-DSA-65")
	if err != nil {
		t.Fatal(err)
	}
	caTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "pqc-ca"},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour), IsCA: true,
		BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
	}
	caDER, err := pki.CreateCertificate(rand.Reader, caTmpl, caTmpl, pqcCAKey.Public(), pqcCAKey)
	if err != nil {
		t.Fatal(err)
	}
	caCert, _ := x509.ParseCertificate(caDER)
	leafTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "pqc-leaf"},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour),
	}
	leafDER, err := pki.CreateCertificate(rand.Reader, leafTmpl, caCert, pqcLeafKey.Public(), pqcCAKey)
	if err != nil {
		t.Fatal(err)
	}
	leafCert, _ := x509.ParseCertificate(leafDER)
	res, err := VerifyPath([]*x509.Certificate{leafCert}, &StaticSource{Roots: []*x509.Certificate{caCert}}, VerifyPathOptions{PQCPolicy: PQCPolicyPQCRequired})
	if err != nil || !res.Valid || res.RejectReason != "" {
		t.Fatalf("PQC path under pqc-required rejected: err=%v valid=%v reason=%q", err, res.Valid, res.RejectReason)
	}

	classicalCA, err := CreateCA(&CreateConfig{DB: newTestDB(t), Name: "classical-path-root", Profile: ProfileRootCA, KeyType: "ecdsa-p256", Validity: 24 * time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	classicalLeaf, err := GenerateKey("ecdsa-p256")
	if err != nil {
		t.Fatal(err)
	}
	leafTmpl2 := &x509.Certificate{SerialNumber: big.NewInt(3), Subject: pkix.Name{CommonName: "classical-leaf"}, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour)}
	leaf2DER, err := x509.CreateCertificate(rand.Reader, leafTmpl2, classicalCA.Cert, classicalLeaf.Public(), classicalCA.Signer)
	if err != nil {
		t.Fatal(err)
	}
	leaf2, _ := x509.ParseCertificate(leaf2DER)
	res2, err := VerifyPath([]*x509.Certificate{leaf2}, &StaticSource{Roots: []*x509.Certificate{classicalCA.Cert}}, VerifyPathOptions{PQCPolicy: PQCPolicyPQCRequired})
	if err != nil {
		t.Fatal(err)
	}
	if res2.RejectReason == "" {
		t.Fatalf("classical path under pqc-required accepted: valid=%v reason=%q", res2.Valid, res2.RejectReason)
	}
}

func TestEnforceIssuedCertificatePolicyRejectsClassicalDA(t *testing.T) {
	cert := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "unused"},
	}
	sc := &SignConfig{
		AIC: &AICConfig{
			AgentId: "agent", PrincipalUid: PrincipalUid{Realm: "r", Identifier: "p", KeyHash: make([]byte, 32)},
			DelegationAuthorization: &DelegationAuthorization{
				SignatureAlgorithm: AlgorithmIdentifier{Algorithm: OIDSigECDSAWithSHA256},
			},
		},
	}
	if err := EnforceIssuedCertificatePolicy(PQCPolicyPQCRequired, cert, sc); err == nil {
		t.Fatal("pqc-required accepted a classical DA signature algorithm")
	}
}
