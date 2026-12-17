package policy

import (
	"context"
	"encoding/json"
	"slices"
	"strings"
	"testing"

	"github.com/ravinald/bodega/internal/audit"
	"github.com/ravinald/bodega/internal/manifest"
)

// TestCVSS3BaseScore checks the scorer against scores NVD publishes for these
// vectors, so the expectation does not come from the code under test. The
// scope-changed rows exercise the second formula and the 1.08 multiplier.
func TestCVSS3BaseScore(t *testing.T) {
	cases := map[string]float64{
		"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H": 9.8,
		"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H": 10.0,
		"CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N": 6.1,
		"CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N": 6.5,
		"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H": 7.5,
		"CVSS:3.0/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H": 7.8,
		"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N": 0,
	}
	for vector, want := range cases {
		got, ok := cvss3BaseScore(vector)
		if !ok || got != want {
			t.Errorf("%s: got %v (ok %v), want %v", vector, got, ok, want)
		}
	}
	for _, bad := range []string{
		"",
		"CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N",
		"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H",
		"CVSS:3.1/AV:X/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
	} {
		if _, ok := cvss3BaseScore(bad); ok {
			t.Errorf("%q must not be scored", bad)
		}
	}
}

// TestOSVFloor_BlocksOnlyAtOrAboveTheFloor is the policy #470 asks for: block
// critical, warn on the rest, and never let a missing score weaken a block.
func TestOSVFloor_BlocksOnlyAtOrAboveTheFloor(t *testing.T) {
	critical := map[string]any{"id": "GHSA-crit", "severity": []map[string]string{
		{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}}}
	// 8.8 under CVSS: high, one band below the floor, and on the boundary
	// side a wrong >= would get wrong.
	high := map[string]any{"id": "GHSA-high", "severity": []map[string]string{
		{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H"}}}
	// A lower v3 score beside a critical one: the highest score decides.
	mixed := map[string]any{"id": "GHSA-mixed", "severity": []map[string]string{
		{"type": "CVSS_V3", "score": "CVSS:3.1/AV:L/AC:H/PR:H/UI:R/S:U/C:L/I:N/A:N"},
		{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H"}}}
	moderate := map[string]any{"id": "GHSA-rated", "database_specific": map[string]any{"severity": "MODERATE"}}
	ratedCritical := map[string]any{"id": "GHSA-rated-crit", "database_specific": map[string]any{"severity": "CRITICAL"},
		"severity": []map[string]string{{"type": "CVSS_V4", "score": "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N"}}}
	unscored := map[string]any{"id": "GHSA-unscored"}
	malware := map[string]any{"id": "MAL-2026-1", "database_specific": map[string]any{"severity": "LOW"}}

	cases := []struct {
		name   string
		floor  string
		vulns  []map[string]any
		want   string
		below  []string
		reason string
	}{
		{"critical blocks", SeverityCritical, []map[string]any{critical}, ActionBlock, nil, ""},
		{"high under critical warns", SeverityCritical, []map[string]any{high}, ActionWarn, []string{"GHSA-high"}, "GHSA-high (CVSS 8.8)"},
		{"high at high floor blocks", SeverityHigh, []map[string]any{high}, ActionBlock, nil, ""},
		{"highest score decides", SeverityCritical, []map[string]any{mixed}, ActionBlock, nil, ""},
		{"rating without a vector", SeverityCritical, []map[string]any{moderate}, ActionWarn, []string{"GHSA-rated"}, "rated MODERATE"},
		{"v4 only falls back to rating", SeverityCritical, []map[string]any{ratedCritical}, ActionBlock, nil, ""},
		{"unscored counts as at the floor", SeverityCritical, []map[string]any{unscored}, ActionBlock, nil, ""},
		{"one critical among lows blocks", SeverityCritical, []map[string]any{high, critical, moderate}, ActionBlock, []string{"GHSA-high", "GHSA-rated"}, ""},
		{"malware keeps its own action", SeverityCritical, []map[string]any{malware}, ActionBlock, nil, ""},
		{"no floor blocks everything", "", []map[string]any{moderate}, ActionBlock, nil, ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var gotEco string
			srv := stubOSVRecords(t, &gotEco, tc.vulns...)
			defer srv.Close()
			ck := NewOSVChecker(&fakeOSVStore{policies: map[string]audit.OSVPolicy{
				manifest.TypeNpm: {Ecosystem: manifest.TypeNpm, Action: ActionBlock, MinSeverity: tc.floor},
			}})
			ck.Endpoint = srv.URL
			ck.AllowAPIFallback = true
			ve := &manifest.VersionEntry{Version: "1.0.0"}
			r := ck.Check(context.Background(), &manifest.PackageManifest{Name: "pkg", Type: manifest.TypeNpm}, ve)
			if r.Action != tc.want {
				t.Fatalf("action %s, want %s: %+v", r.Action, tc.want, r)
			}
			got, _ := r.Details["below_min_severity"].([]string)
			if !slices.Equal(got, tc.below) {
				t.Errorf("below_min_severity %v, want %v", got, tc.below)
			}
			if tc.reason != "" && !strings.Contains(r.Reason, tc.reason) {
				t.Errorf("reason %q should name %q", r.Reason, tc.reason)
			}
			if ve.Metadata[OSVMetaVulns] == "" {
				t.Error("a record under the floor must still be stamped")
			}
		})
	}
}

// TestOSVFloor_RatingSurvivesSync checks that a synced archive keeps GitHub's
// rating, which is all the floor has for a record with no v3 vector.
func TestOSVFloor_RatingSurvivesSync(t *testing.T) {
	recs, _ := json.Marshal([]map[string]any{{
		"id":                "GHSA-rated",
		"database_specific": map[string]any{"severity": "LOW"},
		"affected": []map[string]any{{
			"package":  map[string]string{"ecosystem": "npm", "name": "pkg"},
			"versions": []string{"1.0.0"},
		}},
	}, {
		"id":                "GHSA-odd",
		"database_specific": map[string]any{"severity": map[string]any{"score": 3}},
		"affected": []map[string]any{{
			"package":  map[string]string{"ecosystem": "npm", "name": "pkg"},
			"versions": []string{"1.0.0"},
		}},
	}})
	indexes, _, err := distill([]string{"npm"}, exportZip(t, "rating", recs), false)
	if err != nil {
		t.Fatalf("a record whose rating is not a string must not fail the sync: %v", err)
	}
	ratings := map[string]string{}
	for _, list := range indexes["npm"].Packages {
		for _, rec := range list {
			ratings[rec.ID] = rec.Rating
		}
	}
	if ratings["GHSA-rated"] != "LOW" || ratings["GHSA-odd"] != "" {
		t.Errorf("ratings after distill: %v", ratings)
	}
}
