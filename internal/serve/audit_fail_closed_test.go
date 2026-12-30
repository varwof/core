// SPDX-FileCopyrightText: 2026 Jijie Wei (varwof)
// SPDX-License-Identifier: AGPL-3.0

package serve

import (
	"net/http/httptest"
	"testing"

	"github.com/varwof/core/internal"
)

func TestAuditLogFailClosed(t *testing.T) {
	srv, _ := newTestServerWithDB(t)
	cfg := srv.getConfig()
	req := httptest.NewRequest("POST", "/api/v1/certs", nil)
	srv.getDB().Close()

	if err := srv.auditLog(req, "test", "detail"); err != nil {
		t.Fatalf("best-effort audit returned error: %v", err)
	}
	cfg.Serve.AuditFailClosed = internal.BoolPtr(true)
	srv.cfgPtr.Store(cfg)
	if err := srv.auditLog(req, "test", "detail"); err == nil {
		t.Fatal("audit_fail_closed did not return error on closed DB")
	}
}
