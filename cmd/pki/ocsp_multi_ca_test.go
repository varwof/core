// SPDX-FileCopyrightText: 2026 Jijie Wei (varwof)
// SPDX-License-Identifier: AGPL-3.0

package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"testing"
	"time"

	"github.com/varwof/core/internal/ca"
)

func TestOCSPSignerAuthorizedForCA(t *testing.T) {
	dir := t.TempDir()
	caCertPath, caKeyPath := writeCACertKey(t, dir, "ocspauth")
	caCert, caKey, err := ca.LoadSigner(caCertPath, caKeyPath)
	if err != nil {
		t.Fatal(err)
	}
	if !ocspSignerAuthorizedForCA(caCert, caCert) {
		t.Fatal("CA must be authorized to sign its own OCSP responses")
	}

	makeSigner := func(cn string, eku []x509.ExtKeyUsage) *x509.Certificate {
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		tmpl := &x509.Certificate{
			SerialNumber: big.NewInt(time.Now().UnixNano()),
			Subject:      pkix.Name{CommonName: cn},
			NotBefore:    time.Now().Add(-time.Hour),
			NotAfter:     time.Now().Add(24 * time.Hour),
			KeyUsage:     x509.KeyUsageDigitalSignature,
			ExtKeyUsage:  eku,
		}
		der, err := x509.CreateCertificate(rand.Reader, tmpl, caCert, &key.PublicKey, caKey)
		if err != nil {
			t.Fatal(err)
		}
		cert, err := x509.ParseCertificate(der)
		if err != nil {
			t.Fatal(err)
		}
		return cert
	}

	delegate := makeSigner("delegated-ocsp", []x509.ExtKeyUsage{x509.ExtKeyUsageOCSPSigning})
	if !ocspSignerAuthorizedForCA(caCert, delegate) {
		t.Fatal("CA-issued OCSP signing delegate must be authorized")
	}
	noOCSPEKU := makeSigner("no-ocsp-eku", []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth})
	if ocspSignerAuthorizedForCA(caCert, noOCSPEKU) {
		t.Fatal("delegate without id-kp-OCSPSigning must not be authorized")
	}
	otherCertPath, _ := writeSignerKey(t, dir, "foreign-signer")
	foreign, err := loadCertificateFile(otherCertPath)
	if err != nil {
		t.Fatal(err)
	}
	if ocspSignerAuthorizedForCA(caCert, foreign) {
		t.Fatal("unrelated self-signed signer must not be authorized")
	}
}
