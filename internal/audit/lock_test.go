package audit

import (
	"context"
	"database/sql"
	"fmt"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// lockedStore opens a store with the given lock wait and returns it with a
// second connection holding the write lock, as another process would.
func lockedStore(t *testing.T, wait time.Duration) (db *DB, release func()) {
	t.Helper()
	prev := lockBudget
	lockBudget = wait
	t.Cleanup(func() { lockBudget = prev })

	path := filepath.Join(t.TempDir(), "audit.db")
	db, err := Open(path)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	holder, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatalf("open lock holder: %v", err)
	}
	t.Cleanup(func() { _ = holder.Close() })
	holder.SetMaxOpenConns(1)
	if _, err := holder.Exec("BEGIN IMMEDIATE"); err != nil {
		t.Fatalf("take the write lock: %v", err)
	}
	return db, func() { _, _ = holder.Exec("ROLLBACK") }
}

// readThenWrite is the transaction SQLite refuses without waiting unless it
// took the write lock at BEGIN.
func readThenWrite(ctx context.Context, db *DB) error {
	tx, err := db.BeginWrite(ctx)
	if err != nil {
		return fmt.Errorf("begin: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	var n int
	if err := tx.QueryRowContext(ctx, "SELECT COUNT(*) FROM events").Scan(&n); err != nil {
		return fmt.Errorf("read: %w", err)
	}
	if _, err := tx.ExecContext(ctx, "INSERT INTO events(event_type, pkg_type, pkg_name) VALUES ('denied', 'npm', 'left-pad')"); err != nil {
		return fmt.Errorf("write: %w", err)
	}
	return tx.Commit()
}

func TestReadThenWriteTransactionWaitsForAnotherProcess(t *testing.T) {
	db, release := lockedStore(t, 30*time.Second)
	time.AfterFunc(300*time.Millisecond, release)
	if err := readThenWrite(context.Background(), db); err != nil {
		t.Fatalf("a lock released inside the wait lost the write: %v", err)
	}
}

func TestLockHeldPastTheWaitIsReportedAsLocked(t *testing.T) {
	db, release := lockedStore(t, 50*time.Millisecond)
	defer release()
	err := readThenWrite(context.Background(), db)
	if !IsLocked(err) {
		t.Fatalf("IsLocked(%v) = false, want true", err)
	}
	if IsLocked(sql.ErrNoRows) || IsLocked(nil) {
		t.Error("IsLocked is true for an error that is not a lock")
	}
}

// A request's own deadline must still end its write: the store's wait is
// longer than any of them.
func TestLockWaitEndsWithTheContext(t *testing.T) {
	db, release := lockedStore(t, 30*time.Second)
	defer release()
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	began := time.Now()
	if err := db.Record(ctx, Event{EventType: EventDenied, PkgType: "npm", PkgName: "left-pad"}); err == nil {
		t.Fatal("a write under a held lock succeeded")
	}
	if took := time.Since(began); took > 10*time.Second {
		t.Errorf("write returned after %s, want about the context's 200ms", took)
	}
}

func eventPlan(t *testing.T, db *DB, f Filter) string {
	t.Helper()
	q, args, err := eventQuery(f)
	if err != nil {
		t.Fatalf("eventQuery: %v", err)
	}
	rows, err := db.db.Query("EXPLAIN QUERY PLAN "+q, args...)
	if err != nil {
		t.Fatalf("explain: %v", err)
	}
	defer rows.Close()
	var plan []string
	for rows.Next() {
		var id, parent, unused int
		var detail string
		if err := rows.Scan(&id, &parent, &unused, &detail); err != nil {
			t.Fatalf("scan plan: %v", err)
		}
		plan = append(plan, detail)
	}
	if err := rows.Err(); err != nil {
		t.Fatalf("read plan: %v", err)
	}
	return strings.Join(plan, "; ")
}

// One client can be most of the trail, so a query that names one must narrow
// by type and time in the index rather than read every row the client has. A
// cursor read must keep the index whose entries are in id order: one sorted
// instead reads the whole trail on every poll.
func TestEventQueryPlans(t *testing.T) {
	fresh, err := Open(filepath.Join(t.TempDir(), "fresh.db"))
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer fresh.Close()

	upgraded, err := Open(migrateTo(t, 50))
	if err != nil {
		t.Fatalf("Open a store at version 50: %v", err)
	}
	defer upgraded.Close()

	since, cursor := time.Unix(1760000000, 0), int64(5)
	const client = "192.0.2.10"
	for _, tc := range []struct {
		name  string
		f     Filter
		index string
	}{
		{"client, type, name and since", Filter{ClientIP: client, EventType: EventDenied, PkgName: "left-pad", Since: since}, "idx_events_client_type_time (client_ip=? AND event_type=? AND timestamp>?)"},
		{"client and type", Filter{ClientIP: client, EventType: EventDenied}, "idx_events_client_type_time (client_ip=? AND event_type=?)"},
		{"type after a cursor", Filter{EventType: EventDenied, AfterID: &cursor}, "idx_events_type (event_type=? AND rowid>?)"},
		{"client after a cursor", Filter{ClientIP: client, AfterID: &cursor}, "idx_events_client (client_ip=? AND rowid>?)"},
	} {
		for store, db := range map[string]*DB{"fresh": fresh, "upgraded": upgraded} {
			plan := eventPlan(t, db, tc.f)
			if !strings.Contains(plan, tc.index) || strings.Contains(plan, "TEMP B-TREE") {
				t.Errorf("%s on a %s store: plan %q, want %q and no sort", tc.name, store, plan, tc.index)
			}
		}
	}
}
