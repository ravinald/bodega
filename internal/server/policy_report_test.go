package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"

	"github.com/ravinald/bodega/internal/audit"
	"github.com/ravinald/bodega/internal/manifest"
	"github.com/ravinald/bodega/internal/policy"
)

// GET /api/v1/policies/report answers what `bodega policy report --json`
// prints: the window's flagged rows with what each check does once enforced,
// and the baseline debt in the server's own store, whatever the window.
func TestPolicyReportRoute(t *testing.T) {
	s := newSinkServer(t, audit.SinkSQLite, "")
	if s.auditErr != nil {
		t.Fatalf("sqlite sink did not open: %v", s.auditErr)
	}
	token := adminReader(t, s)
	ctx := t.Context()
	now := time.Now()

	// npm's age gate blocks, then report mode turns it to warn: on_enforce
	// has to say block, the action the switch saved, not warn.
	if err := s.auditDB.SetAgePolicy(ctx, audit.AgePolicy{Ecosystem: "npm", MinAgeSeconds: 7 * 86400, Action: policy.ActionBlock}); err != nil {
		t.Fatal(err)
	}
	if _, err := policy.SwitchRollout(ctx, s.auditDB, "npm", policy.RolloutReport, "ravi"); err != nil {
		t.Fatal(err)
	}
	warn := []audit.AdmissionCheck{{Check: audit.CheckAge, Action: policy.ActionWarn, Status: audit.CheckWarn, Detail: "published 2d ago"}}
	for _, a := range []audit.Admission{
		{PkgType: "npm", PkgName: "left-pad", PkgVersion: "1.3.0", Identity: "ci-1", Checks: warn, DecidedAt: now.Add(-time.Hour)},
		{PkgType: "npm", PkgName: "old-pad", PkgVersion: "2.0.0", Identity: "ci-2", Checks: warn, DecidedAt: now.Add(-20 * 24 * time.Hour)},
		// Baseline debt decided long before any window the route is asked for.
		{PkgType: "npm", PkgName: "minimist", PkgVersion: "1.2.0", DecidedAt: now.Add(-90 * 24 * time.Hour),
			Checks: []audit.AdmissionCheck{{Check: audit.CheckOSV, Status: audit.CheckBaseline, Detail: "GHSA-example"}}},
	} {
		a.Decision = audit.AdmissionAdmitted
		if err := s.auditDB.RecordAdmission(ctx, a); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.store.AddVersion(ctx, "npm", "minimist", manifest.VersionEntry{Version: "1.2.0", Mode: manifest.ModeProxy,
		Baseline: true, BaselineAt: "2026-01-01T00:00:00Z"}); err != nil {
		t.Fatal(err)
	}

	ts := httptest.NewServer(s.Handler())
	t.Cleanup(ts.Close)
	get := func(query string) (int, policy.Report) {
		t.Helper()
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, ts.URL+"/api/v1/policies/report"+query, nil)
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Authorization", "Bearer "+token)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("GET %s: %v", query, err)
		}
		defer func() { _ = resp.Body.Close() }()
		var rep policy.Report
		if resp.StatusCode == http.StatusOK {
			if err := json.NewDecoder(resp.Body).Decode(&rep); err != nil {
				t.Fatalf("decode: %v", err)
			}
		}
		return resp.StatusCode, rep
	}

	code, rep := get("")
	if code != http.StatusOK {
		t.Fatalf("default window = %d, want 200", code)
	}
	if len(rep.Flagged) != 1 || rep.Flagged[0].Package != "left-pad" {
		t.Fatalf("flagged in the default 7d window = %+v, want only left-pad", rep.Flagged)
	}
	if f := rep.Flagged[0]; f.OnEnforce != policy.ActionBlock || f.Status != audit.CheckWarn || len(f.Hosts) != 1 || f.Hosts[0] != "ci-1" {
		t.Errorf("left-pad = %+v, want warn, on enforce block, host ci-1", f)
	}
	if len(rep.BaselineDebt) != 1 || rep.BaselineDebt[0].Package != "minimist" || rep.BaselineDebt[0].Check != audit.CheckOSV {
		t.Errorf("baseline debt = %+v, want minimist's osv finding", rep.BaselineDebt)
	}
	if got := now.Sub(rep.Since); got < 7*24*time.Hour-time.Minute || got > 7*24*time.Hour+time.Minute {
		t.Errorf("since = %s, %s ago; want the 7d default", rep.Since, got)
	}

	if code, rep = get("?since=30d"); code != http.StatusOK || len(rep.Flagged) != 2 {
		t.Errorf("since=30d = %d with %+v, want 200 with left-pad and old-pad", code, rep.Flagged)
	}
	for _, bad := range []string{"soon", "-7d", "0h"} {
		if code, _ := get("?since=" + bad); code != http.StatusBadRequest {
			t.Errorf("since=%s = %d, want 400", bad, code)
		}
	}
}

// Under a write-only sink there are no admission rows to read, and an empty
// report would read as a rollout with nothing flagged.
func TestPolicyReportRouteRefusesUnderAWriteOnlySink(t *testing.T) {
	s := newSinkServer(t, audit.SinkJSONL, filepath.Join(t.TempDir(), "audit.jsonl"))
	if s.auditErr != nil {
		t.Fatalf("jsonl sink did not open: %v", s.auditErr)
	}
	token := adminReader(t, s)
	req := httptest.NewRequest(http.MethodGet, "/api/v1/policies/report", nil)
	req.RemoteAddr = "127.0.0.1:1234"
	req.Header.Set("Authorization", "Bearer "+token)
	rec := httptest.NewRecorder()
	s.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusNotImplemented {
		t.Fatalf("status = %d %s, want 501", rec.Code, rec.Body)
	}
}
