// SPDX-FileCopyrightText: 2026 Jijie Wei (varwof)
// SPDX-License-Identifier: AGPL-3.0

package main

import (
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/varwof/core/internal"
	"github.com/varwof/engine/db"
	pki "github.com/varwof/types"
)

func TestCLIAuditAnchorEmpty(t *testing.T) {
	cfg := &internal.Config{DB: newTestDBPath(t)}
	out := filepath.Join(t.TempDir(), "anchor.json")
	if err := cmdAudit(cfg, []string{"anchor", "--out", out}); err != nil {
		t.Fatalf("audit anchor empty: %v", err)
	}
	data, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	var anchor auditAnchor
	if err := json.Unmarshal(data, &anchor); err != nil {
		t.Fatal(err)
	}
	if anchor.Schema != auditAnchorSchema || !anchor.Verified || anchor.Entries != 0 || anchor.HeadID != 0 || anchor.HeadHash != "" {
		t.Fatalf("unexpected empty anchor: %+v", anchor)
	}
	if err := cmdAudit(cfg, []string{"anchor", "--out", out, "--key", "only-key"}); err == nil {
		t.Fatal("expected error when --cert is missing")
	}
}

func TestCLIAuditAnchorSignedAndVerified(t *testing.T) {
	dbPath := newTestDBPath(t)
	d, err := db.Open(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 2; i++ {
		if err := d.LogAudit("admin", "127.0.0.1", "POST", "/api/certs", "issue", "entry"); err != nil {
			t.Fatal(err)
		}
	}
	headID, headTS, headHash, count, err := d.AuditChainHead()
	d.Close()
	if err != nil {
		t.Fatal(err)
	}

	dir := t.TempDir()
	certPath, keyPath := writeTestCertKey(t, dir)
	out := filepath.Join(dir, "anchor.json")
	cfg := &internal.Config{DB: dbPath}
	if err := cmdAudit(cfg, []string{"anchor", "--out", out, "--cert", certPath, "--key", keyPath}); err != nil {
		t.Fatalf("signed audit anchor: %v", err)
	}
	if _, err := os.Stat(out + ".p7s"); err != nil {
		t.Fatalf("anchor signature not written: %v", err)
	}
	data, _ := os.ReadFile(out)
	var anchor auditAnchor
	if err := json.Unmarshal(data, &anchor); err != nil {
		t.Fatal(err)
	}
	if anchor.Entries != count || anchor.HeadID != headID || anchor.HeadTimestamp != headTS || anchor.HeadHash != headHash || !anchor.Verified {
		t.Fatalf("anchor mismatch: %+v want id=%d ts=%s hash=%s count=%d", anchor, headID, headTS, headHash, count)
	}
	if err := cmdAudit(cfg, []string{"anchor-verify", "--file", out, "--cert", certPath}); err != nil {
		t.Fatalf("anchor verify: %v", err)
	}

	// A different signer certificate must not be accepted as the pin.
	otherDir := filepath.Join(dir, "other")
	if err := os.Mkdir(otherDir, 0755); err != nil {
		t.Fatal(err)
	}
	otherCert, _ := writeTestCertKey(t, otherDir)
	if err := cmdAudit(cfg, []string{"anchor-verify", "--file", out, "--cert", otherCert}); err == nil {
		t.Fatal("wrong pinned certificate accepted")
	}

	// Changing the anchor JSON must invalidate the detached signature.
	tampered := filepath.Join(dir, "tampered.json")
	if err := os.WriteFile(tampered, append(data, ' '), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(tampered+".p7s", mustReadFile(t, out+".p7s"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := cmdAudit(cfg, []string{"anchor-verify", "--file", tampered, "--cert", certPath}); err == nil {
		t.Fatal("tampered anchor accepted")
	}
}

func TestCLIAuditAnchorTamperedChainRefused(t *testing.T) {
	dbPath := newTestDBPath(t)
	d, err := db.Open(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := d.LogAudit("admin", "127.0.0.1", "POST", "/api/certs", "issue", "entry"); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Exec("UPDATE audit_log SET detail='tampered' WHERE id=1"); err != nil {
		t.Fatal(err)
	}
	d.Close()

	out := filepath.Join(t.TempDir(), "anchor.json")
	cfg := &internal.Config{DB: dbPath}
	if err := cmdAudit(cfg, []string{"anchor", "--out", out}); err == nil {
		t.Fatal("anchor written for tampered audit chain")
	}
	if _, err := os.Stat(out); !os.IsNotExist(err) {
		t.Fatalf("anchor file must not exist after failed verification: %v", err)
	}
}

func TestCLIAuditAnchorPQC(t *testing.T) {
	dbPath := newTestDBPath(t)
	d, _ := db.Open(dbPath)
	if err := d.LogAudit("admin", "127.0.0.1", "POST", "/api/certs", "issue", "pqc anchor"); err != nil {
		t.Fatal(err)
	}
	d.Close()

	key, err := pki.MLDSAGenerateKey("ML-DSA-65")
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(77),
		Subject:      pkix.Name{CommonName: "PQCAuditAnchor"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(365 * 24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
	}
	der, err := pki.CreateCertificate(rand.Reader, tmpl, tmpl, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := pki.MarshalPrivateKeyPKCS8(key)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	certPath := filepath.Join(dir, "pqc-cert.pem")
	keyPath := filepath.Join(dir, "pqc-key.pem")
	if err := os.WriteFile(certPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}), 0600); err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(dir, "anchor.json")
	cfg := &internal.Config{DB: dbPath}
	if err := cmdAudit(cfg, []string{"anchor", "--out", out, "--cert", certPath, "--key", keyPath}); err != nil {
		t.Fatalf("PQC signed audit anchor: %v", err)
	}
	if err := cmdAudit(cfg, []string{"anchor-verify", "--file", out, "--cert", certPath}); err != nil {
		t.Fatalf("PQC anchor verify: %v", err)
	}
}

func TestValidateAuditAnchor(t *testing.T) {
	valid := auditAnchor{
		Schema:        auditAnchorSchema,
		GeneratedAt:   time.Now().UTC().Format(time.RFC3339),
		Entries:       0,
		HeadID:        0,
		HeadTimestamp: "",
		HeadHash:      "",
		Verified:      true,
	}
	if err := validateAuditAnchor(&valid); err != nil {
		t.Fatalf("valid empty anchor rejected: %v", err)
	}
	cases := []auditAnchor{
		{Schema: "bad", GeneratedAt: valid.GeneratedAt, Verified: true},
		{Schema: auditAnchorSchema, GeneratedAt: "bad", Verified: true},
		{Schema: auditAnchorSchema, GeneratedAt: valid.GeneratedAt, Verified: false},
		{Schema: auditAnchorSchema, GeneratedAt: valid.GeneratedAt, Verified: true, Entries: -1},
		{Schema: auditAnchorSchema, GeneratedAt: valid.GeneratedAt, Verified: true, Entries: 0, HeadID: 1},
		{Schema: auditAnchorSchema, GeneratedAt: valid.GeneratedAt, Verified: true, Entries: 1},
		{Schema: auditAnchorSchema, GeneratedAt: valid.GeneratedAt, Verified: true, Entries: 1, HeadID: 1, HeadTimestamp: "2026-01-01", HeadHash: "short"},
		{Schema: auditAnchorSchema, GeneratedAt: valid.GeneratedAt, Verified: true, Entries: 1, HeadID: 1, HeadTimestamp: "2026-01-01", HeadHash: "zz" + "00000000000000000000000000000000000000000000000000000000000000"},
	}
	for i, c := range cases {
		if err := validateAuditAnchor(&c); err == nil {
			t.Fatalf("case %d invalid anchor accepted: %+v", i, c)
		}
	}
}

func mustReadFile(t *testing.T, path string) []byte {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return data
}
