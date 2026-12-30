// SPDX-FileCopyrightText: 2026 Jijie Wei (varwof)
// SPDX-License-Identifier: AGPL-3.0

// Package pqcms builds and verifies CMS/PKCS#7 SignedData for ML-DSA and
// Composite ML-DSA signer certificates. Classical signers delegate to
// github.com/varwof/pkcs7. It exists because crypto/x509 and pkcs7 do not
// recognise PQC public keys or signature OIDs.
package pqcms

import (
	"bytes"
	"crypto"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/asn1"
	"errors"
	"fmt"
	"math/big"

	"github.com/varwof/pkcs7"
	pki "github.com/varwof/types"
)

var (
	oidSHA256    = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 2, 1}
	oidSHA384    = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 2, 2}
	oidSHA512    = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 2, 3}
	oidAttrMsg   = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 3}
	oidAttrMD    = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 4}
	oidSignCert2 = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 16, 2, 47}
	nullRaw      = asn1.RawValue{Class: 0, Tag: 5}
)

// BuildSignedData mirrors pkcs7.BuildSignedData for PQC signers.
func BuildSignedData(eContentType asn1.ObjectIdentifier, eContent []byte, cert *x509.Certificate, signer crypto.Signer, chain []*x509.Certificate) ([]byte, error) {
	if !isPQC(signer.Public()) {
		return pkcs7.BuildSignedData(eContentType, eContent, cert, signer, chain)
	}
	h := sha256.Sum256(eContent)
	return buildPQC(eContentType, eContent, h[:], cert, signer, chain, crypto.SHA256, false)
}

// BuildSignedDataWithHash mirrors pkcs7.BuildSignedDataWithHash for PQC signers.
func BuildSignedDataWithHash(eContentType asn1.ObjectIdentifier, eContent []byte, cert *x509.Certificate, signer crypto.Signer, chain []*x509.Certificate, hash crypto.Hash) ([]byte, error) {
	if !isPQC(signer.Public()) {
		return pkcs7.BuildSignedDataWithHash(eContentType, eContent, cert, signer, chain, hash)
	}
	if hash == 0 {
		hash = crypto.SHA256
	}
	h := hash.New()
	h.Write(eContent)
	return buildPQC(eContentType, eContent, h.Sum(nil), cert, signer, chain, hash, false)
}

// BuildSignedDataWithoutCertificates mirrors pkcs7 for PQC signers.
func BuildSignedDataWithoutCertificates(eContentType asn1.ObjectIdentifier, eContent []byte, cert *x509.Certificate, signer crypto.Signer, chain []*x509.Certificate) ([]byte, error) {
	if !isPQC(signer.Public()) {
		return pkcs7.BuildSignedDataWithoutCertificates(eContentType, eContent, cert, signer, chain)
	}
	h := sha256.Sum256(eContent)
	return buildPQC(eContentType, eContent, h[:], cert, signer, chain, crypto.SHA256, true)
}

func isPQC(pub crypto.PublicKey) bool {
	return pub != nil && pki.IsPQCPublicKey(pub)
}

func digestOID(h crypto.Hash) asn1.ObjectIdentifier {
	switch h {
	case crypto.SHA384:
		return oidSHA384
	case crypto.SHA512:
		return oidSHA512
	default:
		return oidSHA256
	}
}

func hashFromOID(oid asn1.ObjectIdentifier) (crypto.Hash, error) {
	switch {
	case oid.Equal(oidSHA256):
		return crypto.SHA256, nil
	case oid.Equal(oidSHA384):
		return crypto.SHA384, nil
	case oid.Equal(oidSHA512):
		return crypto.SHA512, nil
	default:
		return 0, fmt.Errorf("unsupported hash OID %v", oid)
	}
}

func pqcOID(pub crypto.PublicKey) (asn1.ObjectIdentifier, error) {
	if cp, ok := pub.(*pki.CompositePublicKey); ok {
		oid, ok := pki.CompositeMLDSAOIDFromName(cp.Alg)
		if !ok {
			return nil, fmt.Errorf("unknown composite algorithm %q", cp.Alg)
		}
		return oid, nil
	}
	name, _, err := pki.MLDSAPublicKeyInfo(pub)
	if err != nil {
		return nil, err
	}
	oid, ok := pki.MLDSAOIDFromName(name)
	if !ok {
		return nil, fmt.Errorf("unknown ML-DSA algorithm %q", name)
	}
	return oid, nil
}

func buildPQC(eContentType asn1.ObjectIdentifier, eContent, digest []byte, cert *x509.Certificate, signer crypto.Signer, chain []*x509.Certificate, hash crypto.Hash, omitCerts bool) ([]byte, error) {
	sigOID, err := pqcOID(signer.Public())
	if err != nil {
		return nil, err
	}
	contentTypeOID, err := asn1.Marshal(eContentType)
	if err != nil {
		return nil, err
	}
	signingCertDER, err := buildSigningCertAttribute(cert)
	if err != nil {
		return nil, fmt.Errorf("build signingCertificate attribute: %w", err)
	}
	signedAttrs := []pkcs7.Attribute{
		{Type: oidAttrMsg, Values: []asn1.RawValue{{FullBytes: contentTypeOID}}},
		{Type: oidAttrMD, Values: []asn1.RawValue{{Class: 0, Tag: asn1.TagOctetString, Bytes: digest}}},
		{Type: oidSignCert2, Values: []asn1.RawValue{{FullBytes: signingCertDER}}},
	}
	wrapped, err := asn1.Marshal(struct {
		Attrs []pkcs7.Attribute `asn1:"set"`
	}{Attrs: signedAttrs})
	if err != nil {
		return nil, fmt.Errorf("marshal attributes: %w", err)
	}
	skip := 2
	if len(wrapped) > 1 && wrapped[1]&0x80 != 0 {
		skip = 2 + int(wrapped[1]&0x7f)
	}
	attrDER := wrapped[skip:]

	// Pure ML-DSA / Composite ML-DSA sign the DER-encoded signed attributes
	// directly (like Ed25519), with no pre-hash.
	sig, err := signer.Sign(rand.Reader, attrDER, crypto.Hash(0))
	if err != nil {
		return nil, fmt.Errorf("sign: %w", err)
	}
	serialDER, err := asn1.Marshal(cert.SerialNumber)
	if err != nil {
		return nil, err
	}
	allCerts := make([]asn1.RawValue, 0, 1+len(chain))
	allCerts = append(allCerts, asn1.RawValue{FullBytes: cert.Raw})
	for _, c := range chain {
		allCerts = append(allCerts, asn1.RawValue{FullBytes: c.Raw})
	}
	var eContentRaw asn1.RawValue
	if len(eContent) > 0 {
		w, err := asn1.Marshal(asn1.RawValue{Class: 0, Tag: asn1.TagOctetString, Bytes: eContent})
		if err != nil {
			return nil, err
		}
		eContentRaw = asn1.RawValue{Class: 2, Tag: 0, IsCompound: true, Bytes: w}
	}
	var certsField []asn1.RawValue
	if !omitCerts {
		certsField = allCerts
	}
	digestOID := digestOID(hash)
	sd := pkcs7.SignedData{
		Version:          1,
		DigestAlgorithms: []pkcs7.AlgorithmIdentifier{{Algorithm: digestOID, Parameters: nullRaw}},
		EncapContentInfo: pkcs7.EncapsulatedContentInfo{ContentType: eContentType, Content: eContentRaw},
		Certificates:     certsField,
		SignerInfos: []pkcs7.SignerInfo{{
			Version: 1,
			IssuerAndSerial: pkcs7.IssuerAndSerial{
				Issuer:       asn1.RawValue{FullBytes: cert.RawIssuer},
				SerialNumber: asn1.RawValue{FullBytes: serialDER},
			},
			DigestAlgorithm:    pkcs7.AlgorithmIdentifier{Algorithm: digestOID, Parameters: nullRaw},
			SignedAttributes:   signedAttrs,
			SignatureAlgorithm: pkcs7.AlgorithmIdentifier{Algorithm: sigOID},
			Signature:          sig,
		}},
	}
	sdDER, err := asn1.Marshal(sd)
	if err != nil {
		return nil, err
	}
	return asn1.Marshal(pkcs7.ContentInfo{
		ContentType: pkcs7.OIDSignedData,
		Content:     asn1.RawValue{Class: 2, Tag: 0, IsCompound: true, Bytes: sdDER},
	})
}

func buildSigningCertAttribute(cert *x509.Certificate) ([]byte, error) {
	certHash := sha256.Sum256(cert.Raw)
	gn := asn1.RawValue{Class: 2, Tag: 4, IsCompound: true, Bytes: cert.RawIssuer}
	gnDER, err := asn1.Marshal(gn)
	if err != nil {
		return nil, err
	}
	gns := asn1.RawValue{Tag: asn1.TagSequence, IsCompound: true, Bytes: gnDER}
	gnsDER, err := asn1.Marshal(gns)
	if err != nil {
		return nil, err
	}
	issDER, err := asn1.Marshal(struct {
		Issuer       asn1.RawValue
		SerialNumber *big.Int
	}{Issuer: asn1.RawValue{FullBytes: gnsDER}, SerialNumber: cert.SerialNumber})
	if err != nil {
		return nil, err
	}
	essDER, err := asn1.Marshal(struct {
		CertHash     []byte
		IssuerSerial asn1.RawValue `asn1:"optional"`
	}{CertHash: certHash[:], IssuerSerial: asn1.RawValue{FullBytes: issDER}})
	if err != nil {
		return nil, err
	}
	return asn1.Marshal(struct{ Certs []asn1.RawValue }{Certs: []asn1.RawValue{{FullBytes: essDER}}})
}

// VerifyDetached verifies a detached CMS SignedData. Classical signers
// delegate to pkcs7.VerifyDetached; PQC signers are verified with the types
// PQC primitives.
func VerifyDetached(der, content []byte) (*x509.Certificate, error) {
	var ci pkcs7.ContentInfo
	if _, err := asn1.Unmarshal(der, &ci); err != nil {
		return nil, fmt.Errorf("unmarshal ContentInfo: %w", err)
	}
	var sd pkcs7.SignedData
	if _, err := asn1.Unmarshal(ci.Content.Bytes, &sd); err != nil {
		return nil, fmt.Errorf("unmarshal SignedData: %w", err)
	}
	if len(sd.SignerInfos) == 0 {
		return nil, errors.New("no signer infos in PKCS#7")
	}
	si := sd.SignerInfos[0]
	signerCert, pub, ok := findPQCSignerCert(sd, si)
	if !ok || !pki.IsPQCPublicKey(pub) {
		return pkcs7.VerifyDetached(der, content)
	}
	if err := verifySigningCertAttr(si.SignedAttributes, signerCert); err != nil {
		return nil, err
	}
	hash, err := hashFromOID(si.DigestAlgorithm.Algorithm)
	if err != nil {
		return nil, fmt.Errorf("digest algorithm: %w", err)
	}
	h := hash.New()
	h.Write(content)
	md := findMessageDigest(si.SignedAttributes)
	if md == nil {
		return nil, errors.New("no messageDigest attribute found")
	}
	if !bytes.Equal(md, h.Sum(nil)) {
		return nil, fmt.Errorf("content digest mismatch")
	}
	wrapped, err := asn1.Marshal(struct {
		Attrs []pkcs7.Attribute `asn1:"set"`
	}{Attrs: si.SignedAttributes})
	if err != nil {
		return nil, fmt.Errorf("marshal signed attributes: %w", err)
	}
	skip := 2
	if len(wrapped) > 1 && wrapped[1]&0x80 != 0 {
		skip = 2 + int(wrapped[1]&0x7f)
	}
	attrDER := wrapped[skip:]
	handled, err := pki.VerifyPQCSignature(
		pki.AlgorithmIdentifier{Algorithm: si.SignatureAlgorithm.Algorithm},
		attrDER, si.Signature, pub)
	if !handled {
		return nil, fmt.Errorf("unsupported signature algorithm %v", si.SignatureAlgorithm.Algorithm)
	}
	if err != nil {
		return nil, fmt.Errorf("signature verification: %w", err)
	}
	return signerCert, nil
}

func findPQCSignerCert(sd pkcs7.SignedData, si pkcs7.SignerInfo) (*x509.Certificate, crypto.PublicKey, bool) {
	serial := new(big.Int)
	raw := si.IssuerAndSerial.SerialNumber.FullBytes
	if len(raw) == 0 {
		raw = si.IssuerAndSerial.SerialNumber.Bytes
	}
	if _, err := asn1.Unmarshal(raw, &serial); err != nil {
		serial.SetBytes(si.IssuerAndSerial.SerialNumber.Bytes)
	}
	issuerDER := si.IssuerAndSerial.Issuer.FullBytes
	if len(issuerDER) == 0 {
		issuerDER = si.IssuerAndSerial.Issuer.Bytes
	}
	for _, cr := range sd.Certificates {
		cert, err := x509.ParseCertificate(cr.FullBytes)
		if err != nil {
			continue
		}
		if cert.SerialNumber.Cmp(serial) != 0 {
			continue
		}
		if len(issuerDER) > 0 && !bytes.Equal(cert.RawIssuer, issuerDER) {
			continue
		}
		pub, err := pki.CertificatePublicKey(cert)
		if err != nil {
			continue
		}
		return cert, pub, true
	}
	return nil, nil, false
}

func findMessageDigest(attrs []pkcs7.Attribute) []byte {
	for _, a := range attrs {
		if a.Type.Equal(oidAttrMD) && len(a.Values) > 0 {
			return a.Values[0].Bytes
		}
	}
	return nil
}

func verifySigningCertAttr(attrs []pkcs7.Attribute, cert *x509.Certificate) error {
	has := false
	for _, a := range attrs {
		if !a.Type.Equal(oidSignCert2) {
			continue
		}
		has = true
		for _, v := range a.Values {
			var sc struct {
				Certs []struct {
					CertHash []byte
				}
			}
			if _, err := asn1.Unmarshal(v.FullBytes, &sc); err != nil {
				continue
			}
			for _, e := range sc.Certs {
				sum := sha256.Sum256(cert.Raw)
				if bytes.Equal(sum[:], e.CertHash) {
					return nil
				}
			}
		}
	}
	if !has {
		return nil
	}
	return errors.New("signingCertificate attribute does not match signer certificate")
}
