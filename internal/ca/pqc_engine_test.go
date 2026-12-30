// SPDX-FileCopyrightText: 2026 Jijie Wei (varwof)
// SPDX-License-Identifier: AGPL-3.0

package ca

import (
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"path/filepath"
	"testing"
	"time"

	"github.com/varwof/engine/db"
	pki "github.com/varwof/types"
)

// TestEngineBackfillPQCMetadata exercises the engine backfill path with a real
// ML-DSA certificate (subject_o IS NULL triggers backfillV12 on Open).
func TestEngineBackfillPQCMetadata(t *testing.T) {
	key, err := pki.MLDSAGenerateKey("ML-DSA-65")
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC().Truncate(time.Second)
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(0x42),
		Subject:               pkix.Name{CommonName: "pqc-backfill", Organization: []string{"Example"}},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign,
	}
	der, err := pki.CreateCertificate(rand.Reader, tmpl, tmpl, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}

	path := filepath.Join(t.TempDir(), "pqc-backfill.db")
	d, err := db.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := d.Exec(`INSERT INTO certificates
		(serial_number, ca_name, status, subject, common_name, not_before, not_after, cert_der, fingerprint)
		VALUES (?, ?, 'V', ?, ?, ?, ?, ?, ?)`,
		"42", "pqc-ca", "CN=pqc-backfill", "pqc-backfill",
		now.Add(-time.Hour).Format(time.RFC3339), now.Add(time.Hour).Format(time.RFC3339),
		der, "test-fingerprint"); err != nil {
		t.Fatal(err)
	}
	if err := d.Close(); err != nil {
		t.Fatal(err)
	}

	d2, err := db.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer d2.Close()
	rec, err := d2.GetCert("pqc-ca", "42")
	if err != nil {
		t.Fatal(err)
	}
	if rec.KeyAlgo != "ML-DSA-65" || rec.KeySize != 192 || rec.SigAlgo != "ML-DSA-65" {
		t.Fatalf("backfilled metadata = %q/%d/%q, want ML-DSA-65/192/ML-DSA-65", rec.KeyAlgo, rec.KeySize, rec.SigAlgo)
	}
}
