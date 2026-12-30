// SPDX-FileCopyrightText: 2026 Jijie Wei (varwof)
// SPDX-License-Identifier: AGPL-3.0

package ca

import (
	"bytes"
	"crypto"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"fmt"
	"math/big"
	"time"

	pki "github.com/varwof/types"
)

var oidCRLNumber = asn1.ObjectIdentifier{2, 5, 29, 20}

type crlAlgorithmIdentifier struct {
	Algorithm  asn1.ObjectIdentifier
	Parameters asn1.RawValue `asn1:"optional"`
}

type crlTBSCertList struct {
	Version             int `asn1:"optional,default:0"`
	Signature           crlAlgorithmIdentifier
	Issuer              asn1.RawValue
	ThisUpdate          time.Time
	NextUpdate          time.Time         `asn1:"optional"`
	RevokedCertificates []crlRevokedEntry `asn1:"optional"`
	CRLExtensions       []pkix.Extension  `asn1:"optional,explicit,tag:0"`
}

type crlRevokedEntry struct {
	UserCertificate *big.Int
	RevocationDate  time.Time
	Extensions      []pkix.Extension `asn1:"optional"`
}

type certificateListASN1 struct {
	TBSCertList        asn1.RawValue
	SignatureAlgorithm crlAlgorithmIdentifier
	SignatureValue     asn1.BitString
}

// VerifyPQCCRLSignature verifies a CRL signed by an ML-DSA or Composite
// ML-DSA CA certificate. It checks both the signature and that the CRL issuer
// name matches the CA subject.
func VerifyPQCCRLSignature(crlDER []byte, caCert *x509.Certificate) error {
	if caCert == nil {
		return fmt.Errorf("verify PQC CRL: nil CA certificate")
	}
	pub, err := pki.CertificatePublicKey(caCert)
	if err != nil {
		return fmt.Errorf("verify PQC CRL: CA public key: %w", err)
	}
	if !pki.IsPQCPublicKey(pub) {
		return fmt.Errorf("verify PQC CRL: CA key is not ML-DSA or Composite ML-DSA")
	}
	var cl certificateListASN1
	if rest, err := asn1.Unmarshal(crlDER, &cl); err != nil || len(rest) != 0 {
		if err == nil {
			err = fmt.Errorf("trailing data")
		}
		return fmt.Errorf("verify PQC CRL: parse CRL: %w", err)
	}
	var tbs crlTBSCertList
	if rest, err := asn1.Unmarshal(cl.TBSCertList.FullBytes, &tbs); err != nil || len(rest) != 0 {
		if err == nil {
			err = fmt.Errorf("trailing data")
		}
		return fmt.Errorf("verify PQC CRL: parse TBS: %w", err)
	}
	if !bytes.Equal(tbs.Issuer.FullBytes, caCert.RawSubject) {
		return fmt.Errorf("verify PQC CRL: issuer does not match CA subject")
	}
	handled, err := pki.VerifyPQCSignature(
		pki.AlgorithmIdentifier{Algorithm: cl.SignatureAlgorithm.Algorithm},
		cl.TBSCertList.FullBytes, cl.SignatureValue.Bytes, pub)
	if !handled {
		return fmt.Errorf("verify PQC CRL: unsupported signature algorithm %v", cl.SignatureAlgorithm.Algorithm)
	}
	if err != nil {
		return fmt.Errorf("verify PQC CRL: signature verification failed: %w", err)
	}
	return nil
}

// createPQCCRL builds and signs a v2 CRL with ML-DSA or Composite ML-DSA.
// Go's crypto/x509.CreateRevocationList only supports classical signers, so
// the ASN.1 structure is assembled here and signed with the types PQC
// primitives.
func createPQCCRL(cfg *CRLConfig, rl *x509.RevocationList) ([]byte, error) {
	pub := cfg.CAKey.Public()
	var oid asn1.ObjectIdentifier
	var mldsaName string
	var isComposite bool
	switch {
	case func() bool { _, ok := pub.(*pki.CompositePublicKey); return ok }():
		cp := pub.(*pki.CompositePublicKey)
		isComposite = true
		o, ok := pki.CompositeMLDSAOIDFromName(cp.Alg)
		if !ok {
			return nil, fmt.Errorf("create PQC CRL: unknown composite algorithm %q", cp.Alg)
		}
		oid = o
	case pki.IsPQCPublicKey(pub):
		name, _, err := pki.MLDSAPublicKeyInfo(pub)
		if err != nil {
			return nil, fmt.Errorf("create PQC CRL: public key: %w", err)
		}
		o, ok := pki.MLDSAOIDFromName(name)
		if !ok {
			return nil, fmt.Errorf("create PQC CRL: unknown ML-DSA algorithm %q", name)
		}
		oid = o
		mldsaName = name
	default:
		return nil, fmt.Errorf("create PQC CRL: signer key is not ML-DSA or Composite ML-DSA")
	}

	entries := make([]crlRevokedEntry, 0, len(rl.RevokedCertificateEntries))
	for _, e := range rl.RevokedCertificateEntries {
		var exts []pkix.Extension
		if e.ReasonCode != 0 {
			val, err := asn1.Marshal(asn1.Enumerated(e.ReasonCode))
			if err != nil {
				return nil, fmt.Errorf("create PQC CRL: reason code: %w", err)
			}
			exts = append(exts, pkix.Extension{
				Id:    asn1.ObjectIdentifier{2, 5, 29, 21},
				Value: val,
			})
		}
		exts = append(exts, e.Extensions...)
		entries = append(entries, crlRevokedEntry{
			UserCertificate: e.SerialNumber,
			RevocationDate:  e.RevocationTime,
			Extensions:      exts,
		})
	}

	var crlExts []pkix.Extension
	if rl.Number != nil {
		numDER, err := asn1.Marshal(rl.Number)
		if err != nil {
			return nil, fmt.Errorf("create PQC CRL: crl number: %w", err)
		}
		crlExts = append(crlExts, pkix.Extension{Id: oidCRLNumber, Value: numDER})
	}
	crlExts = append(crlExts, rl.ExtraExtensions...)

	tbs := crlTBSCertList{
		Version:             1, // v2
		Signature:           crlAlgorithmIdentifier{Algorithm: oid},
		Issuer:              asn1.RawValue{FullBytes: cfg.CACert.RawSubject},
		ThisUpdate:          rl.ThisUpdate,
		NextUpdate:          rl.NextUpdate,
		RevokedCertificates: entries,
		CRLExtensions:       crlExts,
	}
	tbsDER, err := asn1.Marshal(tbs)
	if err != nil {
		return nil, fmt.Errorf("create PQC CRL: marshal TBS: %w", err)
	}

	var sig []byte
	if isComposite {
		sig, err = cfg.CAKey.Sign(rand.Reader, tbsDER, crypto.Hash(0))
		if err != nil {
			return nil, fmt.Errorf("create PQC CRL: composite sign: %w", err)
		}
	} else {
		sig, err = pki.MLDSASign(mldsaName, cfg.CAKey, tbsDER)
		if err != nil {
			return nil, fmt.Errorf("create PQC CRL: ML-DSA sign: %w", err)
		}
	}

	cl := certificateListASN1{
		TBSCertList:        asn1.RawValue{FullBytes: tbsDER},
		SignatureAlgorithm: crlAlgorithmIdentifier{Algorithm: oid},
		SignatureValue:     asn1.BitString{Bytes: sig, BitLength: len(sig) * 8},
	}
	out, err := asn1.Marshal(cl)
	if err != nil {
		return nil, fmt.Errorf("create PQC CRL: marshal certificateList: %w", err)
	}
	return out, nil
}
