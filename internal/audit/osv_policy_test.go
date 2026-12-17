package audit

import (
	"context"
	"path/filepath"
	"testing"
)

// TestOSVPolicyMinSeverity checks that the floor is stored, read back by both
// readers, cleared by a set that names none, and refused outside the bands.
func TestOSVPolicyMinSeverity(t *testing.T) {
	ctx := context.Background()
	db, err := Open(filepath.Join(t.TempDir(), "audit.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })

	if err := db.SetOSVPolicy(ctx, OSVPolicy{Ecosystem: "npm", Action: "block", MinSeverity: "critical"}); err != nil {
		t.Fatal(err)
	}
	if p, err := db.GetOSVPolicy(ctx, "npm"); err != nil || p.Action != "block" || p.MinSeverity != "critical" {
		t.Errorf("get = %+v, %v", p, err)
	}
	if list, err := db.ListOSVPolicies(ctx); err != nil || len(list) != 1 || list[0].MinSeverity != "critical" {
		t.Errorf("list = %+v, %v", list, err)
	}
	if err := db.SetOSVPolicy(ctx, OSVPolicy{Ecosystem: "npm", Action: "block", MinSeverity: "severe"}); err == nil {
		t.Error("a floor outside low|medium|high|critical was stored")
	}
	if err := db.SetOSVPolicy(ctx, OSVPolicy{Ecosystem: "npm", Action: "warn"}); err != nil {
		t.Fatal(err)
	}
	if p, err := db.GetOSVPolicy(ctx, "npm"); err != nil || p.Action != "warn" || p.MinSeverity != "" {
		t.Errorf("a set naming no floor must clear it: %+v, %v", p, err)
	}
}
