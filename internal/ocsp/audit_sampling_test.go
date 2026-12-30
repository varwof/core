// SPDX-FileCopyrightText: 2026 Jijie Wei (varwof)
// SPDX-License-Identifier: AGPL-3.0

package ocsp

import (
	"net/http/httptest"
	"path/filepath"
	"testing"

	"github.com/varwof/engine/db"
)

func TestOCSPAuditSampling(t *testing.T) {
	d, err := db.Open(filepath.Join(t.TempDir(), "ocsp-audit.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	zero := 0.0
	one := 1.0
	req := httptest.NewRequest("POST", "/ocsp", nil)
	req.RemoteAddr = "127.0.0.1:1234"

	h0 := &Handler{config: &Config{DB: d, AuditSampleRate: &zero}}
	h0.auditQuery(req, "AA", "success")
	entries, err := d.QueryAudit(10, 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 0 {
		t.Fatalf("rate=0 wrote %d audit entries", len(entries))
	}

	h1 := &Handler{config: &Config{DB: d, AuditSampleRate: &one}}
	h1.auditQuery(req, "BB", "success")
	entries, err = d.QueryAudit(10, 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 {
		t.Fatalf("rate=1 wrote %d audit entries, want 1", len(entries))
	}
}
