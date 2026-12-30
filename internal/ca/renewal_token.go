// SPDX-FileCopyrightText: 2026 Jijie Wei (varwof)
// SPDX-License-Identifier: AGPL-3.0

package ca

import (
	"crypto"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"fmt"
	"time"
)

// NonceStorer abstracts nonce persistence for one-time-use enforcement.
// Implemented by db.DB via StoreNonce/ConsumeNonce.
type NonceStorer interface {
	StoreNonce(nonce []byte) error
	ConsumeNonce(nonce []byte) error
}

// RenewalToken is the ASN.1 structure for automatic renewal tokens.  The OID
// (1.3.6.1.4.1.66257.1.6, see oid.go and dev-docs/aic/07-oid-tree.md) is
// reserved for this repository; it is not defined by the AIC certificate draft.
// 7 fields: version, principalUid, oldCertSerial, newKeyHash, timestamp, nonce, validityPeriod.
type RenewalToken struct {
	Version        int          `asn1:"default:1"`
	PrincipalUid   PrincipalUid `asn1:"optional,contextspecific,tag:0"`
	OldCertSerial  []byte       `asn1:"octet"`
	NewKeyHash     []byte       `asn1:"octet"`
	Timestamp      time.Time    `asn1:"generalized"`
	Nonce          []byte       `asn1:"octet"` // SIZE(16)
	ValidityPeriod int          `asn1:"default:300"`
}

// RenewalTokenExt is the ASN.1 serialization structure for RenewalToken (used for DER encoding).
// Identical to RenewalToken (no CertificateIssuerName or other contextual fields).
type RenewalTokenExt struct {
	Version        int          `asn1:"default:1"`
	PrincipalUid   PrincipalUid `asn1:"optional,contextspecific,tag:0"`
	OldCertSerial  []byte       `asn1:"octet"`
	NewKeyHash     []byte       `asn1:"octet"`
	Timestamp      time.Time    `asn1:"generalized"`
	Nonce          []byte       `asn1:"octet"` // SIZE(16)
	ValidityPeriod int          `asn1:"default:300"`
}

// BuildRenewalToken constructs, persists and returns a RenewalToken X.509v3
// extension authorizing a single rotation of oldCertSerial to newKeyHash.
// oldCertSerial is the DER-encoded serial number of the certificate requesting renewal,
// principalUid is the principal identity identifier,
// newKeyHash is the SHA-256 hash of the new public key (32 bytes).
// If store is non-nil, the nonce is persisted (for one-time-use enforcement);
// the caller must then call ValidateAndConsumeNonce before acting on the token.
func BuildRenewalToken(oldCertSerial []byte, principalUid PrincipalUid, newKeyHash []byte, store NonceStorer) (*RenewalTokenExt, error) {
	if len(oldCertSerial) == 0 {
		return nil, fmt.Errorf("renewal_token: oldCertSerial required")
	}
	if len(newKeyHash) != 32 {
		return nil, fmt.Errorf("renewal_token: newKeyHash must be 32 bytes")
	}

	nonce := make([]byte, 16)
	if _, err := rand.Read(nonce); err != nil {
		return nil, fmt.Errorf("renewal_token: nonce generation failed: %w", err)
	}

	// Persist nonce for one-time-use enforcement (store=nil skips persistence).
	if store != nil {
		if err := store.StoreNonce(nonce); err != nil {
			return nil, fmt.Errorf("renewal_token: store nonce: %w", err)
		}
	}

	token := &RenewalTokenExt{
		Version:        1,
		PrincipalUid:   principalUid,
		OldCertSerial:  oldCertSerial,
		NewKeyHash:     newKeyHash,
		Timestamp:      time.Now().UTC(),
		Nonce:          nonce,
		ValidityPeriod: 300, // 5-minute upper bound
	}
	if err := token.ValidateConstraints(); err != nil {
		return nil, err
	}
	return token, nil
}

// NewRenewalAuthorization mints a RenewalToken authorizing a single rotation of
// oldCert to newPub, persists its nonce in store, and validates+consumes it
// immediately (one-time, fail-closed). It returns (nil, nil) when store is nil
// so callers without nonce persistence simply omit the extension. The returned
// token is ready to embed via SignConfig.RenewalToken.
func NewRenewalAuthorization(store NonceStorer, oldCert *x509.Certificate, newPub crypto.PublicKey) (*RenewalTokenExt, error) {
	if store == nil {
		return nil, nil
	}
	if oldCert == nil {
		return nil, fmt.Errorf("renewal_token: old certificate required")
	}
	newKeyHash := SPKIHash(newPub)
	if len(newKeyHash) != 32 {
		return nil, fmt.Errorf("renewal_token: unable to compute new key hash")
	}
	uid := MakePrincipalUidFromCert("pki", oldCert.Subject.CommonName, oldCert)
	token, err := BuildRenewalToken(oldCert.SerialNumber.Bytes(), uid, newKeyHash, store)
	if err != nil {
		return nil, err
	}
	if err := ValidateAndConsumeNonce(token, store); err != nil {
		return nil, err
	}
	return token, nil
}

// Extension DER-encodes the token as a non-critical X.509v3 extension under
// OIDRenewalToken, suitable for embedding in a certificate.
func (r *RenewalTokenExt) Extension() (pkix.Extension, error) {
	if err := r.ValidateConstraints(); err != nil {
		return pkix.Extension{}, err
	}
	der, err := asn1.Marshal(*r)
	if err != nil {
		return pkix.Extension{}, fmt.Errorf("renewal_token: marshal failed: %w", err)
	}
	return pkix.Extension{
		Id:       OIDRenewalToken,
		Critical: false,
		Value:    der,
	}, nil
}

// ParseRenewalToken parses a RenewalToken from a certificate extension.
func ParseRenewalToken(cert *pkix.Extension) (*RenewalTokenExt, error) {
	if cert == nil {
		return nil, nil
	}
	if !cert.Id.Equal(OIDRenewalToken) {
		return nil, nil
	}
	var token RenewalTokenExt
	if _, err := asn1.Unmarshal(cert.Value, &token); err != nil {
		return nil, fmt.Errorf("renewal_token: unmarshal failed: %w", err)
	}
	return &token, nil
}

// IsExpired checks whether the RenewalToken has expired (5-minute validity period).
func (r *RenewalTokenExt) IsExpired() bool {
	if r == nil {
		return true
	}
	return time.Now().After(r.Timestamp.Add(time.Duration(r.ValidityPeriod) * time.Second))
}

// VerifyNonce verifies that the nonce length is 16 bytes (SIZE(16)).
func (r *RenewalTokenExt) VerifyNonce() bool {
	if r == nil {
		return false
	}
	return len(r.Nonce) == 16
}

// ValidateConstraints validates the structural and size constraints of a token.
func (r *RenewalTokenExt) ValidateConstraints() error {
	if r == nil {
		return fmt.Errorf("renewal_token: nil token")
	}
	if r.ValidityPeriod > 300 {
		return fmt.Errorf("renewal_token: validityPeriod %d exceeds max 300 seconds", r.ValidityPeriod)
	}
	if len(r.OldCertSerial) == 0 {
		return fmt.Errorf("renewal_token: oldCertSerial required")
	}
	if len(r.NewKeyHash) != 32 {
		return fmt.Errorf("renewal_token: newKeyHash length %d: must be 32", len(r.NewKeyHash))
	}
	if !r.VerifyNonce() {
		return fmt.Errorf("renewal_token: nonce length %d: must be 16", len(r.Nonce))
	}
	return nil
}

// ValidateAndConsumeNonce validates a token and atomically consumes its nonce.
// Combined check: structural constraints + not expired + nonce not already used;
// consumes on pass.  A token that is structurally invalid, expired, or whose
// store is unconfigured is rejected before any consumption (fail-closed).
func ValidateAndConsumeNonce(token *RenewalTokenExt, store NonceStorer) error {
	if token == nil {
		return fmt.Errorf("renewal_token: nil token")
	}
	if err := token.ValidateConstraints(); err != nil {
		return err
	}
	if token.IsExpired() {
		return fmt.Errorf("renewal_token: token expired")
	}
	if store == nil {
		return fmt.Errorf("renewal_token: nonce store not configured — refusing to validate (fail-closed)")
	}
	return store.ConsumeNonce(token.Nonce)
}
