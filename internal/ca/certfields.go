// SPDX-FileCopyrightText: 2026 Jijie Wei (varwof)
// SPDX-License-Identifier: AGPL-3.0

package ca

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/x509"
	"fmt"

	pki "github.com/varwof/types"
	"strings"
)

func ExtractCertFields(cert *x509.Certificate) (o, c, issuerDN, keyAlgo string, keySize int, sigAlgo, ski, aki, san string) {
	o = subjectFirst(cert.Subject.Organization)
	c = subjectFirst(cert.Subject.Country)
	issuerDN = cert.Issuer.String()
	keyAlgo, keySize = certKeyInfo(cert)
	sigAlgo = certSignatureAlgo(cert)
	ski = bytesHex(cert.SubjectKeyId)
	aki = bytesHex(cert.AuthorityKeyId)
	san = formatSANs(cert)
	return
}

func ExtractTrustAnchorFields(cert *x509.Certificate) (o, c, keyAlgo string, keySize int, sha1fp string, pathLen int) {
	o = subjectFirst(cert.Subject.Organization)
	c = subjectFirst(cert.Subject.Country)
	keyAlgo, keySize = certKeyInfo(cert)
	h := sha1.Sum(cert.Raw)
	sha1fp = fmt.Sprintf("%x", h)
	if cert.MaxPathLen != 0 || cert.MaxPathLenZero {
		pathLen = cert.MaxPathLen
	} else {
		pathLen = -1
	}
	return
}

func subjectFirst(vals []string) string {
	if len(vals) > 0 {
		return vals[0]
	}
	return ""
}

func pubKeyInfo(pub crypto.PublicKey) (algo string, size int) {
	if pub == nil {
		return "Unknown", 0
	}
	if name, _, err := pki.MLDSAPublicKeyInfo(pub); err == nil {
		return name, pqcSecurityBits(name)
	}
	if cp, ok := pub.(*pki.CompositePublicKey); ok {
		return compositeKeyAlgoName(cp.Alg), pqcSecurityBits(cp.Alg)
	}
	switch k := pub.(type) {
	case *rsa.PublicKey:
		return "RSA", k.N.BitLen()
	case *ecdsa.PublicKey:
		return "ECDSA", k.Curve.Params().BitSize
	case ed25519.PublicKey:
		return "Ed25519", 256
	default:
		return "Unknown", 0
	}
}

// certKeyInfo extracts key metadata from a certificate, including PQC keys
// that crypto/x509 leaves as a nil PublicKey.
func certKeyInfo(cert *x509.Certificate) (string, int) {
	if cert == nil {
		return "Unknown", 0
	}
	if pub, err := pki.CertificatePublicKey(cert); err == nil && pub != nil {
		if algo, size := pubKeyInfo(pub); algo != "Unknown" {
			return algo, size
		}
	}
	return pubKeyInfo(cert.PublicKey)
}

// certSignatureAlgo names the certificate outer signature algorithm,
// including RFC 9881 / RFC 10073 PQC OIDs.
func certSignatureAlgo(cert *x509.Certificate) string {
	if cert == nil {
		return ""
	}
	if ai, err := pki.CertificateSignatureAlgorithm(cert); err == nil {
		if name, ok := pki.MLDSANameFromOID(ai.Algorithm); ok {
			return name
		}
		if name, ok := pki.CompositeMLDSANameFromOID(ai.Algorithm); ok {
			return name
		}
		if cert.SignatureAlgorithm != x509.UnknownSignatureAlgorithm {
			return cert.SignatureAlgorithm.String()
		}
		return ai.Algorithm.String()
	}
	if cert.SignatureAlgorithm != x509.UnknownSignatureAlgorithm {
		return cert.SignatureAlgorithm.String()
	}
	return ""
}

func pqcSecurityBits(name string) int {
	switch {
	case strings.HasPrefix(name, "ML-DSA-44") || strings.HasPrefix(name, "id-MLDSA44-"):
		return 128
	case strings.HasPrefix(name, "ML-DSA-65") || strings.HasPrefix(name, "id-MLDSA65-"):
		return 192
	case strings.HasPrefix(name, "ML-DSA-87") || strings.HasPrefix(name, "id-MLDSA87-"):
		return 256
	default:
		return 0
	}
}

func compositeKeyAlgoName(name string) string {
	if strings.HasPrefix(name, "id-MLDSA44-") ||
		strings.HasPrefix(name, "id-MLDSA65-") ||
		strings.HasPrefix(name, "id-MLDSA87-") {
		return name
	}
	return "Composite-ML-DSA"
}

func bytesHex(b []byte) string {
	if len(b) == 0 {
		return ""
	}
	return fmt.Sprintf("%x", b)
}

func ExtractSPKIHash(cert *x509.Certificate) string {
	pubBytes, err := pki.SPKIDER(cert)
	if err != nil {
		return ""
	}
	h := sha256.Sum256(pubBytes)
	return fmt.Sprintf("%x", h)
}

func formatSANs(cert *x509.Certificate) string {
	var parts []string
	for _, dns := range cert.DNSNames {
		parts = append(parts, "DNS:"+dns)
	}
	for _, ip := range cert.IPAddresses {
		parts = append(parts, "IP:"+ip.String())
	}
	for _, email := range cert.EmailAddresses {
		parts = append(parts, "email:"+email)
	}
	return strings.Join(parts, ", ")
}
