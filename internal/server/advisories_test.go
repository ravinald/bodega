package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"slices"
	"testing"

	"github.com/ravinald/bodega/internal/manifest"
	"github.com/ravinald/bodega/internal/policy"
)

func TestAdvisoriesRankByPriorityThenHosts(t *testing.T) {
	s := mirrorServer(t)
	sev := func(m map[string][]policy.OSVSeverity) string { b, _ := json.Marshal(m); return string(b) }
	ver := func(v, origin, vulns, severity string) manifest.VersionEntry {
		return manifest.VersionEntry{Version: v, Metadata: map[string]string{
			"_origin": origin, policy.OSVMetaVulns: vulns, policy.OSVMetaSeverity: severity}}
	}
	ctx := t.Context()
	for _, pm := range []*manifest.PackageManifest{
		{Type: manifest.TypeApt, Name: "openssl", Versions: []manifest.VersionEntry{
			ver("1.29", "ns0", "CVE-LOW-WIDE,CVE-HIGH", sev(map[string][]policy.OSVSeverity{
				"CVE-LOW-WIDE": {{Type: "Ubuntu", Score: "low"}},
				"CVE-HIGH":     {{Type: "Ubuntu", Score: "high"}, {Type: "CVSS_V3", Score: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}},
			})),
			ver("1.30", "mail,web", "CVE-LOW-WIDE", sev(map[string][]policy.OSVSeverity{"CVE-LOW-WIDE": {{Type: "Ubuntu", Score: "low"}}})),
		}},
		{Type: manifest.TypeApt, Name: "curl", Versions: []manifest.VersionEntry{ver("8.5", "db01", "", "")}},
	} {
		if err := s.store.SavePackage(ctx, pm); err != nil {
			t.Fatal(err)
		}
	}
	rec := httptest.NewRecorder()
	s.handleAPIAdvisories(rec, httptest.NewRequest(http.MethodGet, "/api/v1/advisories", nil))
	var got fleetAdvisories
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
		t.Fatalf("decode %q: %v", rec.Body.String(), err)
	}
	var ids []string
	for _, a := range got.Advisories {
		ids = append(ids, a.ID)
	}
	if !slices.Equal(ids, []string{"CVE-HIGH", "CVE-LOW-WIDE"}) {
		t.Errorf("order = %v: a high on one host outranks a low on three", ids)
	}
	if got.FlaggedVersions != 2 || got.Hosts != 4 || got.Total != 2 {
		t.Errorf("tally = %d flagged, %d hosts, %d advisories; want 2, 4, 2", got.FlaggedVersions, got.Hosts, got.Total)
	}
	if a := got.Advisories[1]; a.Hosts != 3 || a.Versions != 2 || a.Priority != "low" {
		t.Errorf("CVE-LOW-WIDE = %+v, want 3 hosts over 2 versions at low", a)
	}
	if a := got.Advisories[0]; a.CVSS == "" || !slices.Equal(a.Packages, []string{"openssl"}) {
		t.Errorf("CVE-HIGH = %+v, want its CVSS vector and package", a)
	}

	rec = httptest.NewRecorder()
	s.handleAPIAdvisories(rec, httptest.NewRequest(http.MethodGet, "/api/v1/advisories?limit=1", nil))
	_ = json.Unmarshal(rec.Body.Bytes(), &got)
	if len(got.Advisories) != 1 || got.Total != 2 {
		t.Errorf("limit=1 returned %d of total %d", len(got.Advisories), got.Total)
	}
}
