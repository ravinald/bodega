package policy

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestNpmRangeConvertsEachOSVForm(t *testing.T) {
	ev := func(kind, v string) osvEvent {
		switch kind {
		case "introduced":
			return osvEvent{Introduced: v}
		case "fixed":
			return osvEvent{Fixed: v}
		}
		return osvEvent{LastAffected: v}
	}
	rng := func(events ...osvEvent) osvRange { return osvRange{Type: "SEMVER", Events: events} }
	cases := []struct {
		name     string
		affected []osvAffected
		want     string
	}{
		{"introduced and fixed", []osvAffected{{Ranges: []osvRange{rng(ev("introduced", "1.0.0"), ev("fixed", "1.2.6"))}}}, ">=1.0.0 <1.2.6"},
		{"last_affected", []osvAffected{{Ranges: []osvRange{rng(ev("introduced", "2.0.0"), ev("last_affected", "2.3.1"))}}}, ">=2.0.0 <=2.3.1"},
		{"introduced 0", []osvAffected{{Ranges: []osvRange{rng(ev("introduced", "0"), ev("fixed", "0.2.4"))}}}, "<0.2.4"},
		{"introduced 0 never fixed", []osvAffected{{Ranges: []osvRange{rng(ev("introduced", "0"))}}}, "*"},
		{"introduced never fixed", []osvAffected{{Ranges: []osvRange{rng(ev("introduced", "3.1.0"))}}}, ">=3.1.0"},
		{"several intervals in one range", []osvAffected{{Ranges: []osvRange{rng(
			ev("introduced", "0"), ev("fixed", "1.2.6"), ev("introduced", "2.0.0"), ev("fixed", "2.0.3"))}}},
			"<1.2.6 || >=2.0.0 <2.0.3"},
		{"several ranges and events out of order", []osvAffected{{Ranges: []osvRange{
			rng(ev("fixed", "4.17.21"), ev("introduced", "4.0.0")),
			{Type: "ECOSYSTEM", Events: []osvEvent{ev("introduced", "5.0.0"), ev("last_affected", "5.1.0")}},
			{Type: "GIT", Events: []osvEvent{ev("introduced", "abc123")}},
		}}}, ">=4.0.0 <4.17.21 || >=5.0.0 <=5.1.0"},
		{"enumerated versions", []osvAffected{{Versions: osvVersions{"1.0.1", "1.0.2"}}}, "1.0.1 || 1.0.2"},
		{"versions beside a range", []osvAffected{
			{Versions: osvVersions{"0.9.0"}},
			{Ranges: []osvRange{rng(ev("introduced", "1.0.0"), ev("fixed", "1.1.0"))}},
		}, "0.9.0 || >=1.0.0 <1.1.0"},
	}
	for _, tc := range cases {
		got, ok := npmRange(tc.affected)
		if !ok || got != tc.want {
			t.Errorf("%s: npmRange = %q, %v; want %q", tc.name, got, ok, tc.want)
		}
		// The range has to cover exactly what the matcher reports, or npm
		// and the gate disagree about the same version.
		for _, v := range []string{"0.1.0", "0.9.0", "1.0.0", "1.0.1", "1.2.5", "1.2.6", "2.0.0", "2.0.2", "2.0.3", "2.3.1", "2.3.2", "3.1.0", "4.0.0", "4.17.21", "5.1.0", "5.1.1"} {
			matched := false
			for _, a := range tc.affected {
				if m, _ := a.affects(orderSemver, v); m {
					matched = true
				}
			}
			if covered := npmRangeCovers(got, v); covered != matched {
				t.Errorf("%s: %q covers %s = %v, matcher says %v", tc.name, got, v, covered, matched)
			}
		}
	}

	if got, ok := npmRange([]osvAffected{{Ranges: []osvRange{rng(ev("introduced", "1.0.0"), ev("fixed", "unreleased"))}}}); ok {
		t.Errorf("an unorderable bound converted to %q", got)
	}
}

// npmRangeCovers evaluates the subset of npm's range grammar npmRange writes:
// || between sets, a space between comparators, and >=, <, <= or a bare
// version.
func npmRangeCovers(r, v string) bool {
	for _, set := range strings.Split(r, " || ") {
		all := true
		for _, cmp := range strings.Fields(set) {
			if cmp == "*" {
				continue
			}
			op, bound := "=", cmp
			for _, p := range []string{">=", "<=", "<"} {
				if rest, ok := strings.CutPrefix(cmp, p); ok {
					op, bound = p, rest
					break
				}
			}
			c, _ := compareVersions(orderSemver, v, bound)
			switch {
			case op == ">=" && c < 0, op == "<=" && c > 0, op == "<" && c >= 0, op == "=" && c != 0:
				all = false
			}
		}
		if all {
			return true
		}
	}
	return false
}

func npmBulkFixture(t *testing.T) *OSVChecker {
	t.Helper()
	dir := t.TempDir()
	adv := npmAdvisory("GHSA-aaaa-bbbb-cccc", "minimist", "1.0.0", "1.2.6")
	adv["summary"] = "Prototype pollution in minimist"
	withdrawn := npmAdvisory("GHSA-wwww-wwww-wwww", "minimist", "0", "1.2.6")
	withdrawn["withdrawn"] = "2026-08-01T00:00:00Z"
	unorderable := npmAdvisory("GHSA-skip-skip-skip", "left-pad", "1.0.0", "unreleased")
	unorderable["summary"] = "left-pad bug"
	rated := map[string]any{
		"id":      "GHSA-rate-rate-rate",
		"summary": "rated only",
		"affected": []any{map[string]any{
			"package":  map[string]any{"ecosystem": "npm", "name": "lodash"},
			"versions": []any{"4.17.20"},
		}},
		"database_specific": map[string]any{"severity": "MODERATE"},
	}
	ck := NewOSVChecker(nil)
	ck.LocalDB = dbWithNpm(t, dir, adv, withdrawn, unorderable, rated)
	return ck
}

func TestNpmBulkAdvisoriesAnswerFromTheLocalDatabase(t *testing.T) {
	ck := npmBulkFixture(t)
	got, err := ck.NpmBulkAdvisories(t.Context(), map[string][]string{
		"minimist": {"1.2.5"},
		"left-pad": {"1.3.0"},
		"lodash":   {"4.17.20"},
		"express":  {"4.18.0"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := got["express"]; ok {
		t.Errorf("a package with no record is in the answer: %+v", got["express"])
	}
	m := got["minimist"]
	if len(m) != 1 {
		t.Fatalf("minimist advisories = %+v, want the one live record (the withdrawn one left out)", m)
	}
	a := m[0]
	if a.ID != "GHSA-aaaa-bbbb-cccc" || a.VulnerableVersions != ">=1.0.0 <1.2.6" || a.Severity != "critical" ||
		a.Title != "Prototype pollution in minimist" || a.URL != "https://osv.dev/vulnerability/GHSA-aaaa-bbbb-cccc" {
		t.Errorf("minimist advisory = %+v", a)
	}
	if a.CVSS.Score != 9.8 || a.CVSS.VectorString == nil {
		t.Errorf("cvss = %+v, want 9.8 with its vector", a.CVSS)
	}
	if l := got["lodash"]; len(l) != 1 || l[0].Severity != "moderate" || l[0].VulnerableVersions != "4.17.20" || l[0].CVSS.VectorString != nil {
		t.Errorf("lodash advisories = %+v, want the MODERATE rating as npm's moderate on 4.17.20", l)
	}
	lp := got["left-pad"]
	if len(lp) != 1 || lp[0].VulnerableVersions != "*" || !strings.Contains(lp[0].Title, "could not be evaluated") {
		t.Errorf("the skipped record = %+v, want it reported against * with a title saying so", lp)
	}

	// npm decodes cwe as a list and vectorString as null when absent.
	raw, _ := json.Marshal(got["lodash"][0])
	if !strings.Contains(string(raw), `"cwe":[]`) || !strings.Contains(string(raw), `"cvss":{"score":0,"vectorString":null}`) {
		t.Errorf("wire form = %s", raw)
	}
}

func TestNpmBulkAdvisoriesRefuseWithNoDatabase(t *testing.T) {
	ck := NewOSVChecker(nil)
	ck.LocalDB = NewOSVDatabase(filepath.Join(t.TempDir(), "osv"))
	_, err := ck.NpmBulkAdvisories(t.Context(), map[string][]string{"minimist": {"1.2.5"}})
	var un *OSVUnavailableError
	if !errors.As(err, &un) || !strings.Contains(un.Reason, NpmOSVSyncCommand) {
		t.Fatalf("err = %v, want an OSVUnavailableError naming %q", err, NpmOSVSyncCommand)
	}

	stale := npmBulkFixture(t)
	stale.Now = func() time.Time { return time.Now().Add(30 * 24 * time.Hour) }
	if _, err := stale.NpmBulkAdvisories(t.Context(), map[string][]string{"minimist": {"1.2.5"}}); !errors.As(err, &un) || !strings.Contains(un.Reason, "osv_db_max_age") {
		t.Errorf("stale database: err = %v, want an OSVUnavailableError naming osv_db_max_age", err)
	}
}

func TestNpmBulkAdvisoriesFallBackToTheAPI(t *testing.T) {
	var calls atomic.Int32
	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		var q struct {
			Package struct{ Name string } `json:"package"`
		}
		_ = json.NewDecoder(r.Body).Decode(&q)
		if q.Package.Name != "minimist" {
			_, _ = w.Write([]byte(`{}`))
			return
		}
		_, _ = w.Write([]byte(`{"vulns":[
			{"id":"GHSA-live","summary":"live","affected":[{"package":{"ecosystem":"npm","name":"minimist"},"ranges":[{"type":"SEMVER","events":[{"introduced":"0"},{"fixed":"1.2.6"}]}]}]},
			{"id":"GHSA-gone","withdrawn":"2026-01-01T00:00:00Z","affected":[{"package":{"ecosystem":"npm","name":"minimist"},"versions":["1.2.5"]}]}
		]}`))
	}))
	t.Cleanup(api.Close)
	ck := NewOSVChecker(nil)
	ck.Endpoint = api.URL
	ck.AllowAPIFallback = true
	got, err := ck.NpmBulkAdvisories(t.Context(), map[string][]string{"minimist": {"1.2.5"}, "express": {"4.18.0"}})
	if err != nil {
		t.Fatal(err)
	}
	if calls.Load() != 2 {
		t.Errorf("api.osv.dev saw %d queries, want one per version", calls.Load())
	}
	if m := got["minimist"]; len(m) != 1 || m[0].ID != "GHSA-live" || m[0].VulnerableVersions != "<1.2.6" {
		t.Errorf("minimist = %+v, want GHSA-live alone, the withdrawn record left out", m)
	}
	if len(got) != 1 {
		t.Errorf("answer = %+v, want only minimist", got)
	}
}
