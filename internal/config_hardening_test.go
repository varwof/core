// SPDX-FileCopyrightText: 2026 Jijie Wei (varwof)
// SPDX-License-Identifier: AGPL-3.0

package internal

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

func TestValidateOCSPAuditSampleRate(t *testing.T) {
	cfg := DefaultConfig()
	bad := 1.5
	cfg.OCSP.AuditSampleRate = &bad
	if err := Validate(&cfg); err == nil {
		t.Fatal("audit_sample_rate > 1 accepted")
	}
	ok := 0.25
	cfg.OCSP.AuditSampleRate = &ok
	if err := Validate(&cfg); err != nil {
		t.Fatalf("valid audit_sample_rate rejected: %v", err)
	}
}

func TestLoadConfigStrictPermissions(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows does not enforce Unix permission bits")
	}
	dir := t.TempDir()
	path := filepath.Join(dir, "core.json")
	if err := os.WriteFile(path, []byte(`{"config_strict_permissions":true}`), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, 0644); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadConfig(path); err == nil {
		t.Fatal("0644 config accepted with config_strict_permissions=true")
	}
	if err := os.Chmod(path, 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadConfig(path); err != nil {
		t.Fatalf("0600 config rejected: %v", err)
	}
	if err := os.WriteFile(path, []byte(`{}`), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, 0644); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadConfig(path); err != nil {
		t.Fatalf("default warning mode rejected 0644 config: %v", err)
	}
}

func TestValidateRequireTLS(t *testing.T) {
	cfg := DefaultConfig()
	cfg.Serve.RequireTLS = BoolPtr(true)
	if err := Validate(&cfg); err == nil {
		t.Fatal("require_tls without cert/key accepted")
	}
	dir := t.TempDir()
	cert := filepath.Join(dir, "cert.pem")
	key := filepath.Join(dir, "key.pem")
	if err := os.WriteFile(cert, []byte("x"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(key, []byte("x"), 0600); err != nil {
		t.Fatal(err)
	}
	cfg.Serve.TLSCert = cert
	cfg.Serve.TLSKey = key
	if err := Validate(&cfg); err != nil {
		t.Fatalf("require_tls with cert/key rejected: %v", err)
	}
}
