// SPDX-FileCopyrightText: 2026 Jijie Wei (varwof)
// SPDX-License-Identifier: AGPL-3.0

package internal

import (
	"path/filepath"
	"testing"
)

func TestOpenDBSQLiteSynchronous(t *testing.T) {
	cfg := DefaultConfig()
	cfg.DB = filepath.Join(t.TempDir(), "sync.db")
	cfg.SQLiteSynchronous = "FULL"
	d, err := OpenDB(&cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	var mode int
	if err := d.QueryRow("PRAGMA synchronous").Scan(&mode); err != nil {
		t.Fatal(err)
	}
	// SQLite: OFF=0, NORMAL=1, FULL=2, EXTRA=3
	if mode != 2 {
		t.Fatalf("PRAGMA synchronous = %d, want 2 (FULL)", mode)
	}
}

func TestValidateSQLiteSynchronous(t *testing.T) {
	cfg := DefaultConfig()
	cfg.SQLiteSynchronous = "bogus"
	if err := Validate(&cfg); err == nil {
		t.Fatal("invalid sqlite_synchronous accepted")
	}
	for _, m := range []string{"", "NORMAL", "FULL", "OFF", "EXTRA", "full"} {
		cfg.SQLiteSynchronous = m
		if err := Validate(&cfg); err != nil {
			t.Fatalf("sqlite_synchronous=%q rejected: %v", m, err)
		}
	}
}
