// SPDX-FileCopyrightText: 2026 Jijie Wei (varwof)
// SPDX-License-Identifier: AGPL-3.0

package ca

import (
	"crypto/x509"
	"fmt"

	pki "github.com/varwof/types"
)

// checkCertSizeEnvelope enforces the AIC-03 certificate size limit: 16 KB
// for classical certificates, 32 KB when an ML-DSA / Composite ML-DSA key is
// involved (the draft requires accepting at least 16 KB and allows up to 32 KB).
func checkCertSizeEnvelope(certDER []byte, keys ...any) error {
	maxSize := pki.MaxHardCertDERSize
	for _, k := range keys {
		if isPQCKey(k) {
			maxSize = pki.MaxHardPQCCertDERSize
			break
		}
	}
	if len(certDER) > maxSize {
		return fmt.Errorf("certificate DER exceeds %dKB limit (%d bytes)", maxSize/1024, len(certDER))
	}
	return nil
}

// certPublicKey returns a certificate's public key including PQC keys that
// crypto/x509 leaves nil.
func certPublicKey(cert *x509.Certificate) any {
	if cert == nil {
		return nil
	}
	if cert.PublicKey != nil {
		return cert.PublicKey
	}
	pub, err := pki.CertificatePublicKey(cert)
	if err != nil {
		return nil
	}
	return pub
}
