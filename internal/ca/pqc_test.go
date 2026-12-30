// SPDX-FileCopyrightText: 2026 Jijie Wei (varwof)
// SPDX-License-Identifier: AGPL-3.0

package ca

import (
	"crypto/sha256"
	"crypto/x509"
	"encoding/asn1"
	"testing"
	"time"

	pki "github.com/varwof/types"
)

func TestVerifyDelegationAuthorizationPQC(t *testing.T) {
	mlKey, err := pki.MLDSAGenerateKey("ML-DSA-65")
	if err != nil {
		t.Fatal(err)
	}
	compKey, err := pki.GenerateCompositeMLDSAKey("id-MLDSA44-Ed25519-SHA512")
	if err != nil {
		t.Fatal(err)
	}
	agentKey, err := pki.MLDSAGenerateKey("ML-DSA-65")
	if err != nil {
		t.Fatal(err)
	}
	agentSPKI, err := pki.MarshalPublicKeySPKI(agentKey.Public())
	if err != nil {
		t.Fatal(err)
	}

	cases := []struct {
		name   string
		algOID asn1.ObjectIdentifier
		pub    any
		sign   func([]byte) ([]byte, error)
	}{
		{
			name:   "ML-DSA-65",
			algOID: pki.OIDSigMLDSA65,
			pub:    mlKey.Public(),
			sign: func(tbs []byte) ([]byte, error) {
				return pki.MLDSASign("ML-DSA-65", mlKey, tbs)
			},
		},
		{
			name:   "Composite-MLDSA44-Ed25519",
			algOID: pki.OIDCompMLDSA44Ed25519SHA512,
			pub:    compKey.Public(),
			sign: func(tbs []byte) ([]byte, error) {
				return pki.CompositeMLDSASign(compKey, tbs)
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			userSPKI, err := pki.MarshalPublicKeySPKI(tc.pub)
			if err != nil {
				t.Fatal(err)
			}
			kh := sha256.Sum256(userSPKI)
			userCert := &x509.Certificate{RawSubjectPublicKeyInfo: userSPKI}
			aic := &AICConfig{
				AgentId:        "agent-pqc",
				Version:        pki.DAVersion2,
				PrincipalUid:   PrincipalUid{Version: 1, Realm: "acme", Identifier: "alice", KeyHash: kh[:], HashAlgo: AlgorithmIdentifier{Algorithm: pki.OIDSHA256}},
				DelegationMode: DelegationAuthorized,
				Capabilities:   []Capability{{SchemeId: "tt", CapabilityId: "smart-device"}},
				DelegationAuthorization: &DelegationAuthorization{
					Reason:             Reason{ReasonCode: "MAINT", Description: "scheduled maintenance"},
					RequestedLifetime:  3600,
					Timestamp:          time.Now().UTC().Truncate(time.Second),
					Nonce:              make([]byte, 32),
					SignatureAlgorithm: AlgorithmIdentifier{Algorithm: tc.algOID},
				},
			}
			tbs := makeDAV2TBS(aic, agentSPKI)
			tbsDER, err := asn1.Marshal(tbs)
			if err != nil {
				t.Fatal(err)
			}
			sig, err := tc.sign(tbsDER)
			if err != nil {
				t.Fatal(err)
			}
			aic.DelegationAuthorization.SignatureValue = sig
			if err := VerifyDelegationAuthorization(userCert, aic, agentSPKI); err != nil {
				t.Fatalf("VerifyDelegationAuthorization: %v", err)
			}
			tampered := append([]byte(nil), sig...)
			tampered[len(tampered)-1] ^= 1
			aic.DelegationAuthorization.SignatureValue = tampered
			if err := VerifyDelegationAuthorization(userCert, aic, agentSPKI); err == nil {
				t.Fatal("tampered PQC signature accepted")
			}
		})
	}
}
