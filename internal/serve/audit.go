// SPDX-FileCopyrightText: 2026 Jijie Wei (varwof)
// SPDX-License-Identifier: AGPL-3.0

package serve

import (
	"log/slog"

	"github.com/varwof/engine/db"
)

// logAuditDB writes an audit entry and surfaces failures in the server log.
func logAuditDB(database *db.DB, username, remoteAddr, method, path, action, detail string) error {
	if database == nil {
		return nil
	}
	if err := database.LogAudit(username, remoteAddr, method, path, action, detail); err != nil {
		slog.Warn("audit: write failed", "action", action, "path", path, "error", err)
		return err
	}
	return nil
}
