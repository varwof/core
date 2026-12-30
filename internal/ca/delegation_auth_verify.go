// SPDX-FileCopyrightText: 2026 Jijie Wei (varwof)
// SPDX-License-Identifier: AGPL-3.0

package ca

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/x509"
	"encoding/asn1"
	"encoding/hex"
	"fmt"
	"log/slog"
	"strings"

	pki "github.com/varwof/types"
)

// ─────────────────────────────────────────────────────────────────────
// M5: Delegation Authorization signature verification at the CA library
// layer.
//
// Previously DA signature verification + nonce anti-replay were wired only
// in the serve layer (apiIssueCert / apiAICIssue). Library consumers that
// call ca.Sign/BuildAIC directly could mint AIC certificates carrying an
// unverified, replayable DelegationAuthorization. This file moves the
// verification into the ca package so every issuance path — server or
// library — validates the DA evidence when the DA signer certificate is
// supplied.
//
// V2 agent SPKI binding (2026-09):
//
//	VerifyDelegationAuthorization now reconstructs both a v1 TBS
//	(legacy, no AgentKeyBinding) and a v2 TBS (with AgentKeyBinding)
//	over the agent SPKI, and tries both when version is unspecified.
//	This lets a pre-v2 DA (Version=1) verify transparently while new
//	v2 DAs require the AgentKeyBinding and fail closed if it is
//	missing or the agent key has been swapped.
// ─────────────────────────────────────────────────────────────────────

// VerifyDelegationAuthorization verifies the DelegationAuthorization carried
// in an AICConfig against the DA signer's certificate:
//
//  1. Reconstructs DelegationAuthTBS with the exact same field order the
//     client signer and gateway-lib VerifyDelegationAuth use.
//  2. Cross-validates the user certificate's SPKI hash against
//     PrincipalUid.KeyHash (prevents forged user certs).
//  3. Verifies the signature with the user certificate's public key
//     (ECDSA/RSA/RSA-PSS/Ed25519), keyed off the declared algorithm OID.
//
// agentSPKI is the DER encoding of the agent public key being certified
// (x509.MarshalPKIXPublicKey(sc.SubjectPubKey)).
//
// Version negotiation:
//   - aic.Version == 0: try v2 when agentSPKI is non-empty, then v1.
//   - aic.Version == 1: only v1 (legacy DER).
//   - aic.Version == 2: only v2 (agentSPKI must be non-empty).
//
// On success aic.Version is updated to the actual version verified
// (audit trail). Both versions failing returns an aggregated error
// (fail-closed). A nil userCert or nil AIC is treated as invalid
// (fail-closed).
func VerifyDelegationAuthorization(userCert *x509.Certificate, aic *AICConfig, agentSPKI []byte) error {
	if userCert == nil {
		return fmt.Errorf("verify_delegation_auth: nil user cert")
	}
	if aic == nil || aic.DelegationAuthorization == nil {
		return fmt.Errorf("verify_delegation_auth: nil delegation authorization")
	}
	da := aic.DelegationAuthorization
	if len(da.SignatureValue) == 0 {
		return fmt.Errorf("verify_delegation_auth: empty signature")
	}

	// The principal SPKI cross-check and signature verification are
	// shared across both versions — only the TBS content differs.
	signErr := func(tbs pki.DelegationAuthTBS) error {
		return verifyDASignature(userCert, tbs, da)
	}

	version := aic.Version
	var errs []string

	switch version {
	case 0:
		// Try v2 first when agent SPKI is available (harder target); fall back to v1.
		if len(agentSPKI) > 0 {
			if err := signErr(makeDAV2TBS(aic, agentSPKI)); err == nil {
				aic.Version = pki.DAVersion2
				return nil
			}
		}
		if err := signErr(makeDAV1TBS(aic)); err == nil {
			aic.Version = pki.DAVersion1
			return nil
		}
		// Both failed — aggregate and fail closed.
		errs = append(errs, "v1: "+signErr(makeDAV1TBS(aic)).Error())
		if len(agentSPKI) > 0 {
			errs = append(errs, "v2: "+signErr(makeDAV2TBS(aic, agentSPKI)).Error())
		}
		return fmt.Errorf("verify_delegation_auth: version negotiation failed: %s", strings.Join(errs, "; "))

	case pki.DAVersion1:
		return signErr(makeDAV1TBS(aic))

	case pki.DAVersion2:
		if len(agentSPKI) == 0 {
			return fmt.Errorf("verify_delegation_auth: version 2 requires agent SPKI (agentSPKI must not be empty)")
		}
		if err := signErr(makeDAV2TBS(aic, agentSPKI)); err != nil {
			return err
		}
		aic.Version = pki.DAVersion2
		return nil

	default:
		return fmt.Errorf("verify_delegation_auth: unsupported DA version %d (must be 0, 1, or 2)", version)
	}
}

// VerifyDelegationAuthorizationWithPolicy verifies the DA signature and then
// enforces the deployment PQC policy on the DA algorithm and principal
// certificate. Callers that validate an agent certificate chain should also
// apply the policy through VerifyPath.
func VerifyDelegationAuthorizationWithPolicy(userCert *x509.Certificate, aic *AICConfig, agentSPKI []byte, policy string) error {
	if err := VerifyDelegationAuthorization(userCert, aic, agentSPKI); err != nil {
		return err
	}
	p, err := ParsePQCPolicy(policy)
	if err != nil {
		return err
	}
	if p == PQCPolicyLegacyClassical {
		if aic != nil && aic.DelegationAuthorization != nil &&
			pki.IsPQCSignatureOID(aic.DelegationAuthorization.SignatureAlgorithm.Algorithm) {
			return fmt.Errorf("legacy-classical: delegationAuthorization signature algorithm is PQC")
		}
		if userCert != nil {
			if alg, err := pki.CertificateSignatureAlgorithm(userCert); err == nil && pki.IsPQCSignatureOID(alg.Algorithm) {
				return fmt.Errorf("legacy-classical: principal certificate signature is PQC")
			}
			if pub, err := pki.CertificatePublicKey(userCert); err == nil && pki.IsPQCPublicKey(pub) {
				return fmt.Errorf("legacy-classical: principal certificate public key is PQC")
			}
		}
		return nil
	}
	if p != PQCPolicyPQCRequired {
		return nil
	}
	ap := AlgorithmPolicyFor(p)
	if aic == nil || aic.DelegationAuthorization == nil {
		return fmt.Errorf("pqc-required: missing delegation authorization")
	}
	if !pki.IsPQCSignatureOID(aic.DelegationAuthorization.SignatureAlgorithm.Algorithm) {
		return fmt.Errorf("pqc-required: delegationAuthorization signature algorithm %s is not ML-DSA or Composite ML-DSA",
			aic.DelegationAuthorization.SignatureAlgorithm.Algorithm)
	}
	if userCert == nil {
		return fmt.Errorf("pqc-required: principal certificate is required to validate the authorization path")
	}
	if err := pki.ValidateCertificatePolicy(userCert, ap); err != nil {
		return fmt.Errorf("pqc-required: principal certificate: %w", err)
	}
	return nil
}

// daDigest computes the digest for classical ECDSA/RSA DA signature OIDs.
// Ed25519 and PQC algorithms sign the raw TBS and do not use this helper.
// For RSA-PSS, the hash algorithm comes from the AlgorithmIdentifier
// parameters when present (absent defaults to SHA-256 for compatibility).
func daDigest(oid asn1.ObjectIdentifier, params asn1.RawValue, tbs []byte) (crypto.Hash, []byte, error) {
	var h crypto.Hash
	switch {
	case oid.Equal(pki.OIDSigECDSAWithSHA256), oid.Equal(pki.OIDSigRSAWithSHA256):
		h = crypto.SHA256
	case oid.Equal(pki.OIDSigECDSAWithSHA384), oid.Equal(pki.OIDSigRSAWithSHA384):
		h = crypto.SHA384
	case oid.Equal(pki.OIDSigECDSAWithSHA512), oid.Equal(pki.OIDSigRSAWithSHA512):
		h = crypto.SHA512
	case oid.Equal(pki.OIDSigRSAPSSWithSHA256):
		var err error
		h, err = pssHashAlgorithm(params)
		if err != nil {
			return 0, nil, err
		}
	case oid.Equal(pki.OIDSigEd25519):
		return 0, nil, fmt.Errorf("Ed25519 does not use a pre-hash")
	default:
		return 0, nil, fmt.Errorf("unsupported signature algorithm OID %s", oid)
	}
	switch h {
	case crypto.SHA256:
		sum := sha256.Sum256(tbs)
		return h, sum[:], nil
	case crypto.SHA384:
		sum := sha512.Sum384(tbs)
		return h, sum[:], nil
	case crypto.SHA512:
		sum := sha512.Sum512(tbs)
		return h, sum[:], nil
	default:
		return 0, nil, fmt.Errorf("unsupported hash algorithm %v", h)
	}
}

// pssHashAlgorithm extracts the hash OID from RSASSA-PSS-params. Absent
// parameters default to SHA-256 for compatibility with existing AIC v1/v2
// tokens; unknown/unsupported hash OIDs fail closed.
func pssHashAlgorithm(params asn1.RawValue) (crypto.Hash, error) {
	if len(params.FullBytes) == 0 {
		return crypto.SHA256, nil
	}
	var p struct {
		HashAlgorithm struct {
			Algorithm  asn1.ObjectIdentifier
			Parameters asn1.RawValue `asn1:"optional"`
		} `asn1:"optional,explicit,tag:0"`
		MaskGenAlgorithm asn1.RawValue `asn1:"optional,explicit,tag:1"`
		SaltLength       int           `asn1:"optional,explicit,tag:2"`
		TrailerField     int           `asn1:"optional,explicit,tag:3"`
	}
	rest, err := asn1.Unmarshal(params.FullBytes, &p)
	if err != nil || len(rest) != 0 {
		return 0, fmt.Errorf("invalid RSASSA-PSS parameters")
	}
	switch {
	case p.HashAlgorithm.Algorithm.Equal(pki.OIDSHA256):
		return crypto.SHA256, nil
	case p.HashAlgorithm.Algorithm.Equal(pki.OIDSHA384):
		return crypto.SHA384, nil
	case p.HashAlgorithm.Algorithm.Equal(pki.OIDSHA512):
		return crypto.SHA512, nil
	case len(p.HashAlgorithm.Algorithm) == 0:
		return crypto.SHA256, nil
	default:
		return 0, fmt.Errorf("unsupported RSASSA-PSS hash algorithm %s", p.HashAlgorithm.Algorithm)
	}
}

// makeDAV1TBS builds the legacy DelegationAuthTBS (no AgentKeyBinding).
func makeDAV1TBS(aic *AICConfig) pki.DelegationAuthTBS {
	da := aic.DelegationAuthorization
	return pki.DelegationAuthTBS{
		Version: 1,
		AgentId: aic.AgentId,
		PrincipalUid: pki.PrincipalUid{
			Version:    aic.PrincipalUid.Version,
			Realm:      aic.PrincipalUid.Realm,
			Identifier: aic.PrincipalUid.Identifier,
			KeyHash:    aic.PrincipalUid.KeyHash,
			HashAlgo:   pki.AlgorithmIdentifier{Algorithm: aic.PrincipalUid.HashAlgo.Algorithm},
		},
		Reason:                   pki.Reason{ReasonCode: da.Reason.ReasonCode, Description: da.Reason.Description},
		Capabilities:             toPKICapabilities(aic.Capabilities),
		DelegationMode:           pki.DelegationMode(aic.DelegationMode),
		AuthorizationConstraints: toPKICapabilities(aic.AuthorizationConstraints),
		RequestedLifetime:        da.RequestedLifetime,
		Timestamp:                da.Timestamp,
		Nonce:                    da.Nonce,
	}
}

// makeDAV2TBS builds the v2 DelegationAuthTBS with AgentKeyBinding over
// the agent SPKI DER. hashAlgo defaults to SHA-256.
func makeDAV2TBS(aic *AICConfig, agentSPKI []byte) pki.DelegationAuthTBS {
	tbs := makeDAV1TBS(aic)
	tbs.Version = pki.DAVersion2
	// MakeAgentKeyBinding: empty algo defaults to SHA-256.
	akb, _ := pki.MakeAgentKeyBinding(nil, agentSPKI)
	tbs.AgentKeyBinding = akb
	return tbs
}

// verifyDASignature performs the SPKI cross-validation and cryptographic
// signature verification over the supplied DelegationAuthTBS.
func verifyDASignature(userCert *x509.Certificate, tbs pki.DelegationAuthTBS, da *DelegationAuthorization) error {
	tbsDER, err := asn1.Marshal(tbs)
	if err != nil {
		return fmt.Errorf("verify_delegation_auth: marshal tbs: %w", err)
	}
	slog.Debug("DA-TBS-HEX(core)", "hex", hex.EncodeToString(tbsDER), "version", tbs.Version)

	// Cross-validation: the provided user certificate SPKI hash must match
	// PrincipalUid.keyHash (prevents forged user certificates — consistent with
	// gateway-lib VerifyDelegationAuth).
	//
	// S3 security fix (principal binding bypass): an empty KeyHash must fail
	// closed. Previously the SPKI cross-check was skipped whenever KeyHash was
	// empty, letting a caller supply an arbitrary self-signed cert (whose key
	// they own) and self-delegate AIC capabilities with no real principal
	// binding. The cross-check also now honors the declared PrincipalUid.HashAlgo
	// instead of a hardcoded SHA-256.
	if len(tbs.PrincipalUid.KeyHash) == 0 {
		return fmt.Errorf("verify_delegation_auth: empty principal_uid.keyHash — cannot bind delegation to a user certificate")
	}
	expected, err := pki.KeyHashFromCertSPKI(tbs.PrincipalUid.HashAlgoOID(), userCert)
	if err != nil {
		return fmt.Errorf("verify_delegation_auth: compute principal key hash: %w", err)
	}
	if !bytes.Equal(expected, tbs.PrincipalUid.KeyHash) {
		return fmt.Errorf("verify_delegation_auth: user cert SPKI hash mismatch with principal_uid.keyHash")
	}

	algoOID := da.SignatureAlgorithm.Algorithm
	pub, err := pki.CertificatePublicKey(userCert)
	if err != nil {
		return fmt.Errorf("verify_delegation_auth: %w", err)
	}
	if handled, err := pki.VerifyPQCSignature(
		pki.AlgorithmIdentifier{Algorithm: algoOID, Parameters: da.SignatureAlgorithm.Parameters},
		tbsDER, da.SignatureValue, pub,
	); handled {
		if err != nil {
			return fmt.Errorf("verify_delegation_auth: %w", err)
		}
		return nil
	}
	switch pub := pub.(type) {
	case *ecdsa.PublicKey:
		hash, digest, err := daDigest(algoOID, da.SignatureAlgorithm.Parameters, tbsDER)
		if err != nil {
			return fmt.Errorf("verify_delegation_auth: %w", err)
		}
		if hash == 0 || !ecdsa.VerifyASN1(pub, digest, da.SignatureValue) {
			return fmt.Errorf("verify_delegation_auth: ecdsa signature verification failed")
		}
	case *rsa.PublicKey:
		hash, digest, err := daDigest(algoOID, da.SignatureAlgorithm.Parameters, tbsDER)
		if err != nil {
			return fmt.Errorf("verify_delegation_auth: %w", err)
		}
		if hash == 0 {
			return fmt.Errorf("verify_delegation_auth: unsupported RSA algorithm OID %s", algoOID)
		}
		var verr error
		if algoOID.Equal(pki.OIDSigRSAPSSWithSHA256) {
			verr = rsa.VerifyPSS(pub, hash, digest, da.SignatureValue, nil)
		} else {
			verr = rsa.VerifyPKCS1v15(pub, hash, digest, da.SignatureValue)
		}
		if verr != nil {
			return fmt.Errorf("verify_delegation_auth: rsa verification: %w", verr)
		}
	case ed25519.PublicKey:
		if !algoOID.Equal(pki.OIDSigEd25519) {
			return fmt.Errorf("verify_delegation_auth: unsupported Ed25519 algorithm OID %s", algoOID)
		}
		// AIC-03: Ed25519 signs the raw DER TBS, not a pre-hash.
		if !ed25519.Verify(pub, tbsDER, da.SignatureValue) {
			return fmt.Errorf("verify_delegation_auth: ed25519 signature verification failed")
		}
	default:
		return fmt.Errorf("verify_delegation_auth: unsupported key type %T", pub)
	}
	return nil
}

// toPKICapabilities converts a ca.Capability slice to a pki.Capability slice
// (ASN.1 structures are identical).
func toPKICapabilities(cs []Capability) []pki.Capability {
	if len(cs) == 0 {
		return nil
	}
	out := make([]pki.Capability, 0, len(cs))
	for _, c := range cs {
		out = append(out, pki.Capability{
			SchemeId:     c.SchemeId,
			CapabilityId: c.CapabilityId,
			Parameters:   c.Parameters,
		})
	}
	return out
}
