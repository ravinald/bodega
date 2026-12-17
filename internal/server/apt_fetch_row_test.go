package server

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/ravinald/bodega/internal/audit"
	"github.com/ravinald/bodega/internal/config"
)

// aptFetchRowServer mirrors noble-security and records one Release of it, the
// way a client's InRelease read does, digesting a Translation index under
// translationSum and a dep11 file under componentsSum.
func aptFetchRowServer(t *testing.T) (s *Server, translationSum, componentsSum string) {
	t.Helper()
	s = newACLServer(t, &config.Config{
		TrustedProxies:  []string{},
		AdminPermitCIDR: []string{"127.0.0.0/8", "::1/128"},
		AptUpstreams:    map[string][]config.AptUpstream{"noble-security": {{URL: "http://127.0.0.1:1/ubuntu"}}},
	})
	translationSum, componentsSum = strings.Repeat("ab", 32), strings.Repeat("cd", 32)
	release := map[string]string{
		"Date": "Thu, 11 Dec 2026 12:00:00 UTC",
		"SHA256": "\n " + translationSum + " 1024 universe/i18n/Translation-en.xz" +
			"\n " + strings.Repeat("ef", 32) + " 4096 universe/i18n/Translation-en" +
			"\n " + componentsSum + " 2048 main/dep11/Components-amd64.yml.gz",
	}
	if err := s.recordAptRelease(t.Context(), "noble-security", release); err != nil {
		t.Fatalf("record Release: %v", err)
	}
	return s, translationSum, componentsSum
}

// An apt serve_fetch row names what the client fetched: a pool file by its
// package and version, a by-hash path by the index its suite's recorded
// Release digests under that SHA256, and by its directory when no recorded
// Release does. Every row keeps the request in details.
func TestAptFetchRowNamesWhatWasFetched(t *testing.T) {
	s, translationSum, componentsSum := aptFetchRowServer(t)
	unknown := strings.Repeat("01", 32)
	cases := []struct {
		path, name, version string
		byHash              bool
	}{
		{"/apt/pool/main/v/vim/xxd_9.1.0016-1ubuntu7.22_amd64.deb", "xxd", "9.1.0016-1ubuntu7.22", false},
		{"/apt/dists/noble-security/universe/i18n/by-hash/SHA256/" + translationSum, "noble-security/universe/i18n/Translation-en", "", true},
		{"/apt/dists/noble-security/main/dep11/by-hash/SHA256/" + componentsSum, "noble-security/main/dep11/Components-amd64.yml", "", true},
		{"/apt/dists/noble-security/main/binary-amd64/by-hash/SHA256/" + unknown, "noble-security/main/binary-amd64/by-hash", "", true},
		// A digest the Release lists in another directory is not this one.
		{"/apt/dists/noble-security/main/i18n/by-hash/SHA256/" + translationSum, "noble-security/main/i18n/by-hash", "", true},
		{"/apt/dists/noble-security/InRelease", "dists/noble-security/InRelease", "", false},
	}

	var h http.Handler = http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) })
	h = AuditMiddleware(s.auditQueue)(h)
	for _, tc := range cases {
		h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, tc.path, nil))
	}

	events, err := s.auditDB.Query(t.Context(), audit.Filter{EventType: audit.EventServeFetch, Limit: 100})
	if err != nil {
		t.Fatalf("query: %v", err)
	}
	byPath := map[string]audit.StoredEvent{}
	for _, e := range events {
		var d struct {
			RequestPath string `json:"request_path"`
		}
		if err := json.Unmarshal([]byte(e.Details), &d); err != nil {
			t.Fatalf("row %q carries details %q, not JSON: %v", e.PkgName, e.Details, err)
		}
		byPath[d.RequestPath] = e
	}
	for _, tc := range cases {
		e, ok := byPath[tc.path]
		if !ok {
			t.Errorf("%s: no row keeps the request path in details; rows: %+v", tc.path, events)
			continue
		}
		if e.PkgType != "apt" || e.PkgName != tc.name || e.PkgVersion != tc.version {
			t.Errorf("%s: row names %q %q %q, want apt %q %q", tc.path, e.PkgType, e.PkgName, e.PkgVersion, tc.name, tc.version)
		}
		var d map[string]any
		_ = json.Unmarshal([]byte(e.Details), &d)
		want := map[string]any{"request_path": tc.path}
		if tc.byHash {
			want["by_hash"] = true
		}
		if len(d) != len(want) || d["request_path"] != want["request_path"] || d["by_hash"] != want["by_hash"] {
			t.Errorf("%s: details = %v, want %v", tc.path, d, want)
		}
	}
}

// The audit API hands the details an apt row was written with back as written,
// so the stats page can read the request path and the by-hash flag.
func TestAuditAPIReturnsAptFetchDetails(t *testing.T) {
	s, translationSum, _ := aptFetchRowServer(t)
	token := adminReader(t, s)
	path := "/apt/dists/noble-security/universe/i18n/by-hash/SHA256/" + translationSum

	var h http.Handler = http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) })
	AuditMiddleware(s.auditQueue)(h).ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, path, nil))
	if _, err := s.auditDB.Query(t.Context(), audit.Filter{EventType: audit.EventServeFetch}); err != nil {
		t.Fatalf("query: %v", err)
	}

	ts := httptest.NewServer(s.Handler())
	t.Cleanup(ts.Close)
	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, ts.URL+"/api/v1/audit?type=serve_fetch", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+token)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("GET /api/v1/audit: %v", err)
	}
	defer func() { _ = resp.Body.Close() }()
	body, _ := io.ReadAll(resp.Body)
	var events []audit.StoredEvent
	if err := json.Unmarshal(body, &events); err != nil {
		t.Fatalf("GET /api/v1/audit = %d %q: %v", resp.StatusCode, body, err)
	}
	for _, e := range events {
		if e.PkgName != "noble-security/universe/i18n/Translation-en" {
			continue
		}
		var d struct {
			RequestPath string `json:"request_path"`
			ByHash      bool   `json:"by_hash"`
		}
		if err := json.Unmarshal([]byte(e.Details), &d); err != nil || d.RequestPath != path || !d.ByHash {
			t.Fatalf("API details = %q, want request_path %s and by_hash true", e.Details, path)
		}
		return
	}
	t.Fatalf("API returned no row naming the index: %+v", events)
}

// Every type but apt parses its request path as before.
func TestParsePackagePathOtherTypesUnchanged(t *testing.T) {
	for path, want := range map[string][3]string{
		"/pypi/wheels/requests-2.31.0-py3-none-any.whl":        {"pypi", "requests", "2.31.0"},
		"/pypi/simple/requests/":                               {"pypi", "requests", ""},
		"/git/repo/main.bundle":                                {"git", "repo", ""},
		"/binaries/kubectl/1.30.0/kubectl":                     {"binary", "kubectl", "1.30.0"},
		"/go/example.com/mod/@v/v1.30.0.zip":                   {"gomod", "example.com/mod", "v1.30.0"},
		"/helm/charts/cert-manager-1.14.0-rc.1.tgz":            {"helm", "cert-manager", "1.14.0-rc.1"},
		"/helm/index.yaml":                                     {"helm", "index", ""},
		"/npm/left-pad/-/left-pad-1.3.0.tgz":                   {"npm", "left-pad", "1.3.0"},
		"/cargo/serde/1.0.0/download":                          {"cargo", "serde", "1.0.0"},
		"/rubygems/gems/rake-13.0.6.gem":                       {"rubygems", "rake", "13.0.6"},
		"/rpm/el9/x86_64/Packages/bash-5.1.8-6.el9.x86_64.rpm": {"rpm", "bash", "5.1.8-6.el9"},
		"/freebsd/FreeBSD:14:amd64/latest/All/curl.pkg":        {"freebsd", "latest", "FreeBSD:14:amd64"},
	} {
		typ, name, version := parsePackagePath(path)
		if got := [3]string{typ, name, version}; got != want {
			t.Errorf("parsePackagePath(%q) = %q, want %q", path, got, want)
		}
	}
}
