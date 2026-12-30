// SPDX-FileCopyrightText: 2026 Jijie Wei (varwof)
// SPDX-License-Identifier: AGPL-3.0

package ca

import (
	"encoding/json"
	"fmt"

	pki "github.com/varwof/types"
)

// PQCMetadata is the structured audit metadata stored in
// engine/db.AICExtension.PQCMetadataJSON.
type PQCMetadata struct {
	DASignatureAlgorithm string `json:"da_signature_algorithm"`
	DAVersion            int    `json:"da_version"`
	PQCPolicy            string `json:"pqc_policy,omitempty"`
}

func daSignatureAlgorithmName(a *AIC) string {
	if a == nil {
		return ""
	}
	oid := a.DelegationAuthorization.SignatureAlgorithm.Algorithm
	if oid == nil {
		return ""
	}
	if name, ok := pki.MLDSANameFromOID(oid); ok {
		return name
	}
	if name, ok := pki.CompositeMLDSANameFromOID(oid); ok {
		return name
	}
	switch {
	case oid.Equal(pki.OIDSigECDSAWithSHA256):
		return "ECDSA-SHA256"
	case oid.Equal(pki.OIDSigECDSAWithSHA384):
		return "ECDSA-SHA384"
	case oid.Equal(pki.OIDSigECDSAWithSHA512):
		return "ECDSA-SHA512"
	case oid.Equal(pki.OIDSigRSAWithSHA256):
		return "RSA-SHA256"
	case oid.Equal(pki.OIDSigRSAWithSHA384):
		return "RSA-SHA384"
	case oid.Equal(pki.OIDSigRSAWithSHA512):
		return "RSA-SHA512"
	case oid.Equal(pki.OIDSigRSAPSSWithSHA256):
		return "RSA-PSS-SHA256"
	case oid.Equal(pki.OIDSigEd25519):
		return "Ed25519"
	default:
		return oid.String()
	}
}

// AICMetadataJSON builds the JSON stored in AICExtension.PQCMetadataJSON.
func (a *AIC) AICMetadataJSON(policy string) (string, error) {
	if a == nil {
		return "", fmt.Errorf("aic: nil")
	}
	m := PQCMetadata{
		DASignatureAlgorithm: daSignatureAlgorithmName(a),
		DAVersion:            a.Version,
		PQCPolicy:            policy,
	}
	b, err := json.Marshal(m)
	if err != nil {
		return "", err
	}
	return string(b), nil
}
