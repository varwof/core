// SPDX-FileCopyrightText: 2026 Jijie Wei (varwof)
// SPDX-License-Identifier: AGPL-3.0

package ca

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/asn1"
	"testing"

	pki "github.com/varwof/types"
)

// buildVersionedDelegationTBS reconstructs the DelegationAuthTBS at the given
// DA version. Version 2 adds AgentKeyBinding over the supplied agent SPKI DER.
func buildVersionedDelegationTBS(aic *AICConfig, agentSPKI []byte, version int) ([]byte, error) {
	da := aic.DelegationAuthorization
	tbs := pki.DelegationAuthTBS{
		Version:                  version,
		AgentId:                  aic.AgentId,
		PrincipalUid:             pki.PrincipalUid{Version: aic.PrincipalUid.Version, Realm: aic.PrincipalUid.Realm, Identifier: aic.PrincipalUid.Identifier, KeyHash: aic.PrincipalUid.KeyHash, HashAlgo: pki.AlgorithmIdentifier{Algorithm: aic.PrincipalUid.HashAlgo.Algorithm}},
		Reason:                   pki.Reason{ReasonCode: da.Reason.ReasonCode, Description: da.Reason.Description},
		Capabilities:             toPKICapabilities(aic.Capabilities),
		DelegationMode:           pki.DelegationMode(aic.DelegationMode),
		AuthorizationConstraints: toPKICapabilities(aic.AuthorizationConstraints),
		RequestedLifetime:        da.RequestedLifetime,
		Timestamp:                da.Timestamp,
		Nonce:                    da.Nonce,
	}
	if version == pki.DAVersion2 {
		akb, err := pki.MakeAgentKeyBinding(nil, agentSPKI)
		if err != nil {
			return nil, err
		}
		tbs.AgentKeyBinding = akb
	}
	return asn1.Marshal(tbs)
}

// signDAVersion signs the DelegationAuthorization at the specified DA version
// with the user (principal) key over sha256(DER(DelegationAuthTBS)).
func signDAVersion(t *testing.T, key *ecdsa.PrivateKey, aic *AICConfig, agentSPKI []byte, version int) {
	t.Helper()
	tbsDER, err := buildVersionedDelegationTBS(aic, agentSPKI, version)
	if err != nil {
		t.Fatalf("build versioned tbs: %v", err)
	}
	digest := sha256.Sum256(tbsDER)
	sig, err := ecdsa.SignASN1(rand.Reader, key, digest[:])
	if err != nil {
		t.Fatalf("sign da: %v", err)
	}
	aic.DelegationAuthorization.SignatureValue = sig
}

// spkiOf returns the DER encoding of a public key (the agent SPKI binding).
func spkiOf(t *testing.T, pub crypto.PublicKey) []byte {
	t.Helper()
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		t.Fatalf("marshal spki: %v", err)
	}
	return der
}

// newV2AICConfig builds a v2-ready AICConfig bound to the given user key.
func newV2AICConfig(userKey *ecdsa.PublicKey) *AICConfig {
	cfg := newDAConfig(userKey, OIDSigECDSAWithSHA256)
	cfg.Version = pki.DAVersion2
	return cfg
}

// TestVerifyDelegationAuthorizationV2Valid covers the happy path: a correctly
// signed v2 DA (with AgentKeyBinding over the agent SPKI) mounts.
func TestVerifyDelegationAuthorizationV2Valid(t *testing.T) {
	userKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	agentKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	aic := newV2AICConfig(&userKey.PublicKey)
	signDAVersion(t, userKey, aic, spkiOf(t, &agentKey.PublicKey), pki.DAVersion2)

	cert := baseDACert(&userKey.PublicKey)
	if err := VerifyDelegationAuthorization(cert, aic, spkiOf(t, &agentKey.PublicKey)); err != nil {
		t.Fatalf("valid v2 DA rejected: %v", err)
	}
	if aic.Version != pki.DAVersion2 {
		t.Fatalf("aic.Version = %d, want 2", aic.Version)
	}
}

// TestVerifyDelegationAuthorizationV2SwappedAgentKey is THE hole this work
// closes: a v2 DA signed over agent key A must NOT authorize issuance for
// agent key B, even though the signature itself is valid.
func TestVerifyDelegationAuthorizationV2SwappedAgentKey(t *testing.T) {
	userKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	agentKeyA, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	agentKeyB, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	// DA signed over agent A's SPKI binding.
	aic := newV2AICConfig(&userKey.PublicKey)
	signDAVersion(t, userKey, aic, spkiOf(t, &agentKeyA.PublicKey), pki.DAVersion2)

	// Present agent B's SPKI — the reconstructed TBS keyHash differs, so the
	// principal signature must fail.
	if err := VerifyDelegationAuthorization(baseDACert(&userKey.PublicKey), aic, spkiOf(t, &agentKeyB.PublicKey)); err == nil {
		t.Fatal("v2 DA with swapped agent key must be rejected")
	}
}

// TestVerifyDelegationAuthorizationV1SwappedAgentKey: legacy v1 DA carries no
// agent binding, so a different agent key remains valid under v1 semantics
// (backward compatible path). This is the explicit trade-off for not breaking
// pre-v2 issuances.
func TestVerifyDelegationAuthorizationV1SwappedAgentKey(t *testing.T) {
	userKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	agentKeyA, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	agentKeyB, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	aic := newDAConfig(&userKey.PublicKey, OIDSigECDSAWithSHA256)
	signDAVersion(t, userKey, aic, nil, pki.DAVersion1)

	if err := VerifyDelegationAuthorization(baseDACert(&userKey.PublicKey), aic, spkiOf(t, &agentKeyA.PublicKey)); err != nil {
		t.Fatalf("v1 DA (agent A) rejected: %v", err)
	}
	if err := VerifyDelegationAuthorization(baseDACert(&userKey.PublicKey), aic, spkiOf(t, &agentKeyB.PublicKey)); err != nil {
		t.Fatalf("v1 DA with a different agent key must remain valid (v1 semantics): %v", err)
	}
	if aic.Version != pki.DAVersion1 {
		t.Fatalf("aic.Version = %d, want 1 after v1 verification", aic.Version)
	}
}

// TestVerifyDelegationAuthorizationVersionNegotiation: Version == 0 (unspecified)
// prefers v2 when agentSPKI is present, and falls back to v1.
func TestVerifyDelegationAuthorizationVersionNegotiation(t *testing.T) {
	userKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	agentKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	// Case A: a v2-signed DA with Version unspecified → v2 wins immediately.
	aicV2 := newDAConfig(&userKey.PublicKey, OIDSigECDSAWithSHA256)
	signDAVersion(t, userKey, aicV2, spkiOf(t, &agentKey.PublicKey), pki.DAVersion2)
	if err := VerifyDelegationAuthorization(baseDACert(&userKey.PublicKey), aicV2, spkiOf(t, &agentKey.PublicKey)); err != nil {
		t.Fatalf("unspecified version + v2 DA rejected: %v", err)
	}
	if aicV2.Version != pki.DAVersion2 {
		t.Fatalf("case A: aic.Version = %d, want 2 (v2 preferred)", aicV2.Version)
	}

	// Case B: a v1-signed DA with Version unspecified → v2 attempt fails, v1 fallback.
	aicV1 := newDAConfig(&userKey.PublicKey, OIDSigECDSAWithSHA256)
	signDAVersion(t, userKey, aicV1, nil, pki.DAVersion1)
	if err := VerifyDelegationAuthorization(baseDACert(&userKey.PublicKey), aicV1, spkiOf(t, &agentKey.PublicKey)); err != nil {
		t.Fatalf("unspecified version + v1 DA rejected (no v1 fallback): %v", err)
	}
	if aicV1.Version != pki.DAVersion1 {
		t.Fatalf("case B: aic.Version = %d, want 1 (v1 fallback)", aicV1.Version)
	}
}

// TestVerifyDelegationAuthorizationVersion3Rejected: an explicit Version 3 must
// be fail-closed — no silent downgrade to v1/v2.
func TestVerifyDelegationAuthorizationVersion3Rejected(t *testing.T) {
	userKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	aic := newDAConfig(&userKey.PublicKey, OIDSigECDSAWithSHA256)
	aic.Version = 3
	signDAVersion(t, userKey, aic, nil, pki.DAVersion1)
	if err := VerifyDelegationAuthorization(baseDACert(&userKey.PublicKey), aic, spkiOf(t, &userKey.PublicKey)); err == nil {
		t.Fatal("Version 3 must be rejected")
	}
}

// TestVerifyDelegationAuthorizationV2RequiresAgentSPKI: Version 2 with a nil
// agent SPKI must fail closed (there is nothing to bind).
func TestVerifyDelegationAuthorizationV2RequiresAgentSPKI(t *testing.T) {
	userKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	agentKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	aic := newV2AICConfig(&userKey.PublicKey)
	signDAVersion(t, userKey, aic, spkiOf(t, &agentKey.PublicKey), pki.DAVersion2)
	if err := VerifyDelegationAuthorization(baseDACert(&userKey.PublicKey), aic, nil); err == nil {
		t.Fatal("v2 verification with nil agent SPKI must error")
	}
}

// TestBuildAICDefaultVersion2: BuildAIC with Version 0 (or 2) emits AIC.Version 2;
// Version 1 emits 1; Version 3 is rejected.
func TestBuildAICDefaultVersion2(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	base := newDAConfig(&key.PublicKey, OIDSigECDSAWithSHA256)
	// core BuildAIC requires constraintScheme whitelist — fix the helper's
	// "tt" constraint to an allowed scheme.
	base.AuthorizationConstraints = []Capability{{SchemeId: "constraint", CapabilityId: "lifetime"}}

	// Version 0 → default 2.
	ext0, err := BuildAIC(*base)
	if err != nil {
		t.Fatalf("BuildAIC(version 0): %v", err)
	}
	var parsed0 AIC
	if _, err := asn1.Unmarshal(ext0.Value, &parsed0); err != nil {
		t.Fatalf("parse built default AIC: %v", err)
	}
	if parsed0.Version != pki.DAVersion2 {
		t.Fatalf("AIC.Version = %d, want 2 (default)", parsed0.Version)
	}

	// Version 2 accepted.
	base.Version = pki.DAVersion2
	ext, err := BuildAIC(*base)
	if err != nil {
		t.Fatalf("BuildAIC(version 2): %v", err)
	}
	var parsed AIC
	if _, err := asn1.Unmarshal(ext.Value, &parsed); err != nil {
		t.Fatalf("parse built AIC: %v", err)
	}
	if parsed.Version != pki.DAVersion2 {
		t.Fatalf("AIC.Version = %d, want 2", parsed.Version)
	}

	// Version 1 accepted.
	base.Version = pki.DAVersion1
	ext1, err := BuildAIC(*base)
	if err != nil {
		t.Fatalf("BuildAIC(version 1): %v", err)
	}
	var parsed1 AIC
	if _, err := asn1.Unmarshal(ext1.Value, &parsed1); err != nil {
		t.Fatalf("parse built v1 AIC: %v", err)
	}
	if parsed1.Version != pki.DAVersion1 {
		t.Fatalf("AIC.Version = %d, want 1", parsed1.Version)
	}

	// Version 3 rejected.
	base.Version = 3
	if _, err := BuildAIC(*base); err == nil {
		t.Fatal("BuildAIC(version 3) must be rejected")
	}
}
