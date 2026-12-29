package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"github.com/ravinald/bodega/internal/audit"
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

// GET /api/v1/advisories/installed counts, per advisory, the mapped hosts
// whose latest report holds a flagged version, which the public list's
// captures count does not: here one capture recorded the version and both
// hosts report it installed. It is an admin read, refused to everyone else,
// and audited, while the public list stays catalog-only.
func TestAdvisoriesInstalledCountsReportingHostsForAdminOnly(t *testing.T) {
	s := newHostFixture(t, []string{"10.0.0.0/8"})
	ctx := t.Context()
	// The catalog spells the reported version with its epoch, so a match
	// that skipped by-package's normalisation would count nobody.
	if err := s.store.SavePackage(ctx, &manifest.PackageManifest{Type: manifest.TypeApt, Name: "curl", Versions: []manifest.VersionEntry{
		{Version: "1:" + sweepVersion, Metadata: map[string]string{"_origin": hostAlpha, policy.OSVMetaVulns: "CVE-RUN,CVE-BOTH"}},
		{Version: "8.6.0-1", Metadata: map[string]string{"_origin": hostAlpha, policy.OSVMetaVulns: "CVE-IDLE,CVE-BOTH"}},
	}}); err != nil {
		t.Fatal(err)
	}
	const path = "/api/v1/advisories/installed"

	rec := send(s, http.MethodGet, path, adminAddr, fullToken, "")
	if rec.Code != http.StatusOK {
		t.Fatalf("admin: %d %s", rec.Code, rec.Body)
	}
	type installed struct {
		ID        string `json:"id"`
		Installed int    `json:"installed"`
	}
	var got struct {
		Hosts      int         `json:"hosts"`
		Advisories []installed `json:"advisories"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
		t.Fatalf("decode %q: %v", rec.Body.String(), err)
	}
	want := []installed{{"CVE-BOTH", 2}, {"CVE-RUN", 2}, {"CVE-IDLE", 0}}
	if got.Hosts != 2 || !slices.Equal(got.Advisories, want) {
		t.Errorf("installed = %+v, want 2 hosts and %+v", got, want)
	}

	for _, c := range []struct {
		name, remote, token, want string
	}{
		{"anonymous", adminAddr, "", "needs a token holding admin"},
		{"read token", adminAddr, readOnlyToken, `lacks scope "admin"`},
		{"admin outside admin_permit_cidr", outsideAddr, fullToken, "outside admin_permit_cidr"},
	} {
		if rec := send(s, http.MethodGet, path, c.remote, c.token, ""); rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), c.want) {
			t.Errorf("%s: %d %s, want 403 saying %q", c.name, rec.Code, rec.Body, c.want)
		}
	}

	events, err := s.auditDB.Query(ctx, audit.Filter{EventType: audit.EventInventory, Limit: 50})
	if err != nil {
		t.Fatal(err)
	}
	var reads int
	for _, e := range events {
		var details map[string]string
		_ = json.Unmarshal([]byte(e.Details), &details)
		if e.Status == audit.InventoryRead && details["route"] == "GET "+path && details["token_id"] == "full1" && e.PkgName == "*" {
			reads++
		}
	}
	if reads != 1 {
		t.Errorf("%d audited reads of %s by the admin token, want 1: %+v", reads, path, events)
	}

	rec = send(s, http.MethodGet, "/api/v1/advisories", outsideAddr, "", "")
	if strings.Contains(rec.Body.String(), "installed") {
		t.Errorf("the public list carries an installed count: %s", rec.Body)
	}
	var pub struct {
		Captures   int `json:"captures"`
		Hosts      int `json:"hosts"`
		Advisories []struct {
			ID       string `json:"id"`
			Captures int    `json:"captures"`
			Hosts    int    `json:"hosts"`
		} `json:"advisories"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &pub)
	for _, a := range pub.Advisories {
		if a.ID == "CVE-RUN" && (a.Captures != 1 || a.Hosts != a.Captures) {
			t.Errorf("public CVE-RUN = %+v, want 1 capture, with hosts the same number", a)
		}
	}
	if pub.Captures != 1 || pub.Hosts != pub.Captures {
		t.Errorf("public tally = %d captures, %d hosts; want 1 and the same", pub.Captures, pub.Hosts)
	}
}
