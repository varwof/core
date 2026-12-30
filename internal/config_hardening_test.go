// SPDX-FileCopyrightText: 2026 Jijie Wei (varwof)
// SPDX-License-Identifier: AGPL-3.0

package internal

import (
	"os"
	"path/filepath"
	"testing"
)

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
