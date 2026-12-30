// SPDX-FileCopyrightText: 2026 Jijie Wei (varwof)
// SPDX-License-Identifier: AGPL-3.0

package ocsp

import (
	"crypto"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"fmt"
	"math/big"
	"time"

	"golang.org/x/crypto/ocsp"

	pki "github.com/varwof/types"
)

var oidOCSPBasic = asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 48, 1, 1}

var ocspHashOIDs = map[crypto.Hash]asn1.ObjectIdentifier{
	crypto.SHA1:   {1, 3, 14, 3, 2, 26},
	crypto.SHA256: {2, 16, 840, 1, 101, 3, 4, 2, 1},
	crypto.SHA384: {2, 16, 840, 1, 101, 3, 4, 2, 2},
	crypto.SHA512: {2, 16, 840, 1, 101, 3, 4, 2, 3},
}

type pqcCertID struct {
	HashAlgorithm pkix.AlgorithmIdentifier
	NameHash      []byte
	IssuerKeyHash []byte
	SerialNumber  *big.Int
}

type pqcRevokedInfo struct {
	RevocationTime time.Time       `asn1:"generalized"`
	Reason         asn1.Enumerated `asn1:"explicit,tag:0,optional"`
}

type pqcSingleResponse struct {
	CertID           pqcCertID
	Good             asn1.Flag        `asn1:"tag:0,optional"`
	Revoked          pqcRevokedInfo   `asn1:"tag:1,optional"`
	Unknown          asn1.Flag        `asn1:"tag:2,optional"`
	ThisUpdate       time.Time        `asn1:"generalized"`
	NextUpdate       time.Time        `asn1:"generalized,explicit,tag:0,optional"`
	SingleExtensions []pkix.Extension `asn1:"explicit,tag:1,optional"`
}

type pqcResponseData struct {
	Raw            asn1.RawContent
	Version        int `asn1:"optional,default:0,explicit,tag:0"`
	RawResponderID asn1.RawValue
	ProducedAt     time.Time `asn1:"generalized"`
	Responses      []pqcSingleResponse
}

type pqcBasicResponse struct {
	TBSResponseData    asn1.RawValue
	SignatureAlgorithm pkix.AlgorithmIdentifier
	Signature          asn1.BitString
	Certificates       []asn1.RawValue `asn1:"explicit,tag:0,optional"`
}

type pqcResponseBytes struct {
	ResponseType asn1.ObjectIdentifier
	Response     []byte
}

type pqcResponseASN1 struct {
	Status   asn1.Enumerated
	Response pqcResponseBytes `asn1:"explicit,tag:0,optional"`
}

// createOCSPResponse dispatches between x/crypto's classical response signer
// and the PQC signer for ML-DSA / Composite ML-DSA responder keys.
func createOCSPResponse(issuer, responderCert *x509.Certificate, template ocsp.Response, signer crypto.Signer) ([]byte, error) {
	if signer != nil && pki.IsPQCPublicKey(signer.Public()) {
		return createPQCResponse(issuer, responderCert, template, signer)
	}
	return ocsp.CreateResponse(issuer, responderCert, template, signer)
}

// createPQCResponse mirrors x/crypto/ocsp.CreateResponse and signs the
// BasicOCSPResponse TBS with ML-DSA or Composite ML-DSA.
func createPQCResponse(issuer, responderCert *x509.Certificate, template ocsp.Response, signer crypto.Signer) ([]byte, error) {
	if issuer == nil || signer == nil {
		return nil, fmt.Errorf("ocsp: issuer and signer are required")
	}
	if responderCert == nil {
		responderCert = issuer
	}
	pub := signer.Public()
	oid, mldsaName, isComposite, err := pqcSignatureOID(pub)
	if err != nil {
		return nil, err
	}

	var publicKeyInfo struct {
		Algorithm pkix.AlgorithmIdentifier
		PublicKey asn1.BitString
	}
	if _, err := asn1.Unmarshal(issuer.RawSubjectPublicKeyInfo, &publicKeyInfo); err != nil {
		return nil, err
	}
	hashAlg := template.IssuerHash
	if hashAlg == 0 {
		hashAlg = crypto.SHA1
	}
	hashOID, ok := ocspHashOIDs[hashAlg]
	if !ok || !hashAlg.Available() {
		return nil, fmt.Errorf("ocsp: unsupported issuer hash algorithm %v", hashAlg)
	}
	h := hashAlg.New()
	h.Write(publicKeyInfo.PublicKey.RightAlign())
	issuerKeyHash := h.Sum(nil)
	h.Reset()
	h.Write(issuer.RawSubject)
	issuerNameHash := h.Sum(nil)

	inner := pqcSingleResponse{
		CertID: pqcCertID{
			HashAlgorithm: pkix.AlgorithmIdentifier{
				Algorithm:  hashOID,
				Parameters: asn1.RawValue{Tag: 5},
			},
			NameHash:      issuerNameHash,
			IssuerKeyHash: issuerKeyHash,
			SerialNumber:  template.SerialNumber,
		},
		ThisUpdate:       template.ThisUpdate.UTC(),
		NextUpdate:       template.NextUpdate.UTC(),
		SingleExtensions: template.ExtraExtensions,
	}
	switch template.Status {
	case ocsp.Good:
		inner.Good = true
	case ocsp.Revoked:
		inner.Revoked = pqcRevokedInfo{
			RevocationTime: template.RevokedAt.UTC(),
			Reason:         asn1.Enumerated(template.RevocationReason),
		}
	case ocsp.Unknown:
		inner.Unknown = true
	default:
		return nil, fmt.Errorf("ocsp: unsupported status %d", template.Status)
	}

	rawResponderID := asn1.RawValue{
		Class:      2,
		Tag:        1,
		IsCompound: true,
		Bytes:      responderCert.RawSubject,
	}
	tbs := pqcResponseData{
		Version:        0,
		RawResponderID: rawResponderID,
		ProducedAt:     time.Now().Truncate(time.Minute).UTC(),
		Responses:      []pqcSingleResponse{inner},
	}
	tbsDER, err := asn1.Marshal(tbs)
	if err != nil {
		return nil, err
	}

	var sig []byte
	if isComposite {
		sig, err = signer.Sign(rand.Reader, tbsDER, crypto.Hash(0))
		if err != nil {
			return nil, fmt.Errorf("ocsp: composite sign: %w", err)
		}
	} else {
		sig, err = pki.MLDSASign(mldsaName, signer, tbsDER)
		if err != nil {
			return nil, fmt.Errorf("ocsp: ML-DSA sign: %w", err)
		}
	}

	basic := pqcBasicResponse{
		TBSResponseData:    asn1.RawValue{FullBytes: tbsDER},
		SignatureAlgorithm: pkix.AlgorithmIdentifier{Algorithm: oid},
		Signature:          asn1.BitString{Bytes: sig, BitLength: len(sig) * 8},
	}
	if template.Certificate != nil {
		basic.Certificates = []asn1.RawValue{{FullBytes: template.Certificate.Raw}}
	}
	responseDER, err := asn1.Marshal(basic)
	if err != nil {
		return nil, err
	}
	return asn1.Marshal(pqcResponseASN1{
		Status: asn1.Enumerated(ocsp.Success),
		Response: pqcResponseBytes{
			ResponseType: oidOCSPBasic,
			Response:     responseDER,
		},
	})
}

func pqcSignatureOID(pub crypto.PublicKey) (oid asn1.ObjectIdentifier, mldsaName string, isComposite bool, err error) {
	if cp, ok := pub.(*pki.CompositePublicKey); ok {
		o, ok := pki.CompositeMLDSAOIDFromName(cp.Alg)
		if !ok {
			return nil, "", false, fmt.Errorf("ocsp: unknown composite algorithm %q", cp.Alg)
		}
		return o, "", true, nil
	}
	name, _, err := pki.MLDSAPublicKeyInfo(pub)
	if err != nil {
		return nil, "", false, fmt.Errorf("ocsp: signer public key: %w", err)
	}
	o, ok := pki.MLDSAOIDFromName(name)
	if !ok {
		return nil, "", false, fmt.Errorf("ocsp: unknown ML-DSA algorithm %q", name)
	}
	return o, name, false, nil
}
