// SPDX-FileCopyrightText: 2026 Jijie Wei (varwof)
// SPDX-License-Identifier: AGPL-3.0

package ca

import (
	"crypto/x509"
	"fmt"
	"time"

	pki "github.com/varwof/types"
)

// PQCPolicy values mirror draft-wei-aic-identity-cert-03's deployment
// profiles.  pqc-required rejects classical-only authorization paths;
// legacy-classical rejects PQC on an explicitly legacy deployment;
// hybrid-preferred accepts both and records the chosen algorithm.
const (
	PQCPolicyPQCRequired     = "pqc-required"
	PQCPolicyHybridPreferred = "hybrid-preferred"
	PQCPolicyLegacyClassical = "legacy-classical"
)

// ParsePQCPolicy validates a configuration value.  Empty means unspecified
// (legacy behavior, no extra restriction).
func ParsePQCPolicy(s string) (string, error) {
	switch s {
	case "", PQCPolicyPQCRequired, PQCPolicyHybridPreferred, PQCPolicyLegacyClassical:
		return s, nil
	default:
		return "", fmt.Errorf("pqc_policy: unsupported value %q (want pqc-required, hybrid-preferred, legacy-classical, or empty)", s)
	}
}

// ParseMigrationDeadline parses an optional RFC3339 or YYYY-MM-DD deadline.
// Empty means no deadline.
func ParseMigrationDeadline(s string) (time.Time, error) {
	if s == "" {
		return time.Time{}, nil
	}
	for _, layout := range []string{time.RFC3339, "2006-01-02"} {
		if t, err := time.Parse(layout, s); err == nil {
			return t, nil
		}
	}
	return time.Time{}, fmt.Errorf("pqc_migration_deadline: invalid %q (want RFC3339 or YYYY-MM-DD)", s)
}

// EffectivePQCPolicy applies a migration deadline: once now reaches the
// deadline, hybrid-preferred and legacy-classical become pqc-required so new
// issuance/validation fails closed on classical-only paths.
func EffectivePQCPolicy(policy, deadline string, now time.Time) string {
	if deadline == "" || (policy != PQCPolicyHybridPreferred && policy != PQCPolicyLegacyClassical) {
		return policy
	}
	t, err := ParseMigrationDeadline(deadline)
	if err == nil && !now.Before(t) {
		return PQCPolicyPQCRequired
	}
	return policy
}

// AlgorithmPolicy converts the deployment profile to the types policy used
// by the certificate/AIC validators.
func AlgorithmPolicyFor(policy string) pki.AlgorithmPolicy {
	return pki.AlgorithmPolicy{RequirePQC: policy == PQCPolicyPQCRequired}
}

// PreferredKeyType returns the key type to use when the caller did not request
// one. Under hybrid-preferred or pqc-required, new issuance prefers ML-DSA-65;
// an explicit caller choice is never overridden.
func PreferredKeyType(policy, requested string) string {
	if requested != "" {
		return requested
	}
	if policy == PQCPolicyHybridPreferred || policy == PQCPolicyPQCRequired {
		return "ml-dsa-65"
	}
	return requested
}

// EnforceCertificatePolicy applies the deployment signature policy to a
// certificate (and optional keys that signed/are carried by it). Used for CA
// and sub-CA creation where no SignConfig is involved.
func EnforceCertificatePolicy(policy string, cert *x509.Certificate, keys ...any) error {
	p, err := ParsePQCPolicy(policy)
	if err != nil {
		return err
	}
	switch p {
	case PQCPolicyPQCRequired:
		ap := AlgorithmPolicyFor(p)
		if cert != nil {
			if err := pki.ValidateCertificatePolicy(cert, ap); err != nil {
				return fmt.Errorf("pqc-required: certificate: %w", err)
			}
		}
		for i, k := range keys {
			if !isPQCKey(k) {
				return fmt.Errorf("pqc-required: key[%d] is not ML-DSA or Composite ML-DSA", i)
			}
		}
	case PQCPolicyLegacyClassical:
		if cert != nil {
			if alg, err := pki.CertificateSignatureAlgorithm(cert); err == nil && pki.IsPQCSignatureOID(alg.Algorithm) {
				return fmt.Errorf("legacy-classical: certificate signature %s is PQC", alg.Algorithm)
			}
			if pub, err := pki.CertificatePublicKey(cert); err == nil && pki.IsPQCPublicKey(pub) {
				return fmt.Errorf("legacy-classical: certificate public key is PQC")
			}
		}
		for i, k := range keys {
			if isPQCKey(k) {
				return fmt.Errorf("legacy-classical: key[%d] is PQC", i)
			}
		}
	}
	return nil
}

// EnforceIssuedCertificatePolicy applies the deployment signature policy to
// a newly issued certificate and its AIC delegation evidence.
func EnforceIssuedCertificatePolicy(policy string, cert *x509.Certificate, sc *SignConfig) error {
	p, err := ParsePQCPolicy(policy)
	if err != nil {
		return err
	}
	switch p {
	case PQCPolicyPQCRequired:
		ap := AlgorithmPolicyFor(p)
		if cert != nil {
			if err := pki.ValidateCertificatePolicy(cert, ap); err != nil {
				return fmt.Errorf("pqc-required: issued certificate: %w", err)
			}
		}
		if sc != nil {
			if sc.AIC != nil && sc.AIC.DelegationAuthorization != nil {
				if !pki.IsPQCSignatureOID(sc.AIC.DelegationAuthorization.SignatureAlgorithm.Algorithm) {
					return fmt.Errorf("pqc-required: delegationAuthorization signature algorithm %s is not ML-DSA or Composite ML-DSA",
						sc.AIC.DelegationAuthorization.SignatureAlgorithm.Algorithm)
				}
			}
			if sc.UserCert != nil {
				if err := pki.ValidateCertificatePolicy(sc.UserCert, ap); err != nil {
					return fmt.Errorf("pqc-required: principal certificate: %w", err)
				}
			}
		}
	case PQCPolicyLegacyClassical:
		if sc != nil {
			if sc.AIC != nil && sc.AIC.DelegationAuthorization != nil &&
				pki.IsPQCSignatureOID(sc.AIC.DelegationAuthorization.SignatureAlgorithm.Algorithm) {
				return fmt.Errorf("legacy-classical: delegationAuthorization signature algorithm is PQC")
			}
			if sc.UserCert != nil {
				if alg, err := pki.CertificateSignatureAlgorithm(sc.UserCert); err == nil && pki.IsPQCSignatureOID(alg.Algorithm) {
					return fmt.Errorf("legacy-classical: principal certificate signature is PQC")
				}
			}
		}
		if cert != nil {
			if err := EnforceCertificatePolicy(policy, cert); err != nil {
				return err
			}
		}
	}
	return nil
}
