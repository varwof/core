// SPDX-FileCopyrightText: 2026 Jijie Wei (varwof)
// SPDX-License-Identifier: AGPL-3.0

package serve

import (
	"log/slog"

	"github.com/varwof/engine/db"
)

// logAuditDB writes an audit entry and surfaces failures in the server log.
// Audit failure is currently best-effort for compatibility, but must never be
// silent.
func logAuditDB(database *db.DB, username, remoteAddr, method, path, action, detail string) {
	if database == nil {
		return
	}
	if err := database.LogAudit(username, remoteAddr, method, path, action, detail); err != nil {
		slog.Warn("audit: write failed", "action", action, "path", path, "error", err)
	}
}
