package main

import (
	"database/sql"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"testing"

	_ "modernc.org/sqlite"
)

func TestLockedDatabaseErrorSaysWhatToDo(t *testing.T) {
	path := filepath.Join(t.TempDir(), "a.db")
	var conns [2]*sql.DB
	for i := range conns {
		db, err := sql.Open("sqlite", path)
		if err != nil {
			t.Fatalf("open: %v", err)
		}
		defer db.Close()
		db.SetMaxOpenConns(1)
		conns[i] = db
	}
	if _, err := conns[0].Exec("BEGIN IMMEDIATE"); err != nil {
		t.Fatalf("take the write lock: %v", err)
	}
	_, busy := conns[1].Exec("BEGIN IMMEDIATE")
	if busy == nil {
		t.Fatal("two connections took the write lock")
	}

	var out strings.Builder
	adviseLocked(&out, fmt.Errorf("add profile entry: %w", busy))
	if !strings.Contains(out.String(), "Run the command again") {
		t.Errorf("advice for %v = %q, want it to say to run the command again", busy, out.String())
	}
	out.Reset()
	adviseLocked(&out, errors.New("no such profile"))
	if out.Len() != 0 {
		t.Errorf("advice for an unrelated error = %q, want none", out.String())
	}
}
