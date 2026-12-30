// SPDX-FileCopyrightText: 2026 Jijie Wei (varwof)
// SPDX-License-Identifier: AGPL-3.0

package internal

import (
	"os"
	"strings"

	"github.com/varwof/engine/db"
)

// OpenDB opens cfg.DB and applies sqlite_synchronous for file-backed SQLite
// databases. Non-SQLite DSNs and the default NORMAL mode delegate to db.Open.
func OpenDB(cfg *Config) (*db.DB, error) {
	if cfg == nil {
		return db.Open("")
	}
	mode := strings.ToUpper(strings.TrimSpace(cfg.SQLiteSynchronous))
	dsn := cfg.DB
	if mode == "" || mode == "NORMAL" || os.Getenv("DATABASE_URL") != "" ||
		strings.HasPrefix(dsn, "postgres://") || strings.HasPrefix(dsn, "postgresql://") ||
		strings.HasPrefix(dsn, "mysql://") || strings.HasPrefix(dsn, "mariadb://") {
		return db.Open(dsn)
	}
	path := strings.TrimPrefix(dsn, "sqlite://")
	return db.OpenWithDialect(path, db.SQLiteDialect{Synchronous: mode})
}
