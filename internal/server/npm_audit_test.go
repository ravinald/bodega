package server

import (
	"archive/zip"
	"bytes"
	"compress/gzip"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ravinald/bodega/internal/audit"
	"github.com/ravinald/bodega/internal/oracletest"
	"github.com/ravinald/bodega/internal/policy"
)

// The fixture advisory: one package, vulnerable from 1.0.0 until 1.1.0, with
// a 9.8 CVSS v3 vector, so npm reports it as critical.
const (
	auditFixturePkg   = "bodega-audit-fixture"
	auditFixtureID    = "GHSA-bdga-audt-fxtr"
	auditFixtureRange = ">=1.0.0 <1.1.0"
)

// syncNpmOSV gives s a synced npm OSV database holding the fixture advisory.
func syncNpmOSV(t *testing.T, s *Server) {
	t.Helper()
	export := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		var buf bytes.Buffer
		zw := zip.NewWriter(&buf)
		f, _ := zw.Create(auditFixtureID + ".json")
		_ = json.NewEncoder(f).Encode(map[string]any{
			"id":      auditFixtureID,
			"summary": "Command injection in bodega-audit-fixture",
			"affected": []map[string]any{{
				"package": map[string]string{"name": auditFixturePkg, "ecosystem": "npm"},
				"ranges": []map[string]any{{"type": "SEMVER", "events": []map[string]string{
					{"introduced": "1.0.0"}, {"fixed": "1.1.0"}}}},
			}},
			"severity": []map[string]string{{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}},
		})
		_ = zw.Close()
		_, _ = w.Write(buf.Bytes())
	}))
	t.Cleanup(export.Close)
	s.cfg.OSVDBDir = filepath.Join(t.TempDir(), "osv")
	db := policy.NewOSVDatabase(s.cfg.OSVDBDir)
	db.ExportBase = export.URL
	if _, err := db.Sync(t.Context(), "npm"); err != nil {
		t.Fatalf("sync npm: %v", err)
	}
}

func auditPost(s *Server, remote string, body []byte, hdr ...string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodPost, npmAuditBulkPath, bytes.NewReader(body))
	req.RemoteAddr = remote
	req.Header.Set("Content-Type", "application/json")
	for i := 0; i+1 < len(hdr); i += 2 {
		req.Header.Set(hdr[i], hdr[i+1])
	}
	return servePublish(s, req)
}

func gzipped(t *testing.T, b []byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	if _, err := zw.Write(b); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func TestNpmAuditBulkAnswersFromOSVData(t *testing.T) {
	s, _ := publishServer(t)
	syncNpmOSV(t, s)
	body := gzipped(t, []byte(`{"`+auditFixturePkg+`":["1.0.3"],"express":["4.18.0"]}`))

	// Neither the loopback client nor one outside admin_permit_cidr needs a
	// publish token: the route reads.
	for _, remote := range []string{"127.0.0.1:40000", "10.20.30.40:40000"} {
		rec := auditPost(s, remote, body, "Content-Encoding", "gzip")
		if rec.Code != http.StatusOK {
			t.Fatalf("%s: status %d %s", remote, rec.Code, rec.Body)
		}
		var got map[string][]policy.NpmBulkAdvisory
		if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
			t.Fatal(err)
		}
		a := got[auditFixturePkg]
		if len(got) != 1 || len(a) != 1 || a[0].ID != auditFixtureID || a[0].VulnerableVersions != auditFixtureRange || a[0].Severity != "critical" {
			t.Fatalf("%s: answer %s", remote, rec.Body)
		}
	}

	evs, err := s.auditDB.Query(t.Context(), audit.Filter{EventType: audit.EventNpmAudit})
	if err != nil {
		t.Fatal(err)
	}
	if len(evs) != 2 {
		t.Fatalf("%d npm_audit rows, want one per request", len(evs))
	}
	for _, ev := range evs {
		var d struct {
			Packages   int      `json:"packages"`
			Advisories []string `json:"advisories"`
		}
		if err := json.Unmarshal([]byte(ev.Details), &d); err != nil {
			t.Fatal(err)
		}
		if ev.ClientIP == "" || d.Packages != 2 || len(d.Advisories) != 1 || d.Advisories[0] != auditFixtureID {
			t.Errorf("row = %+v, details %s", ev, ev.Details)
		}
	}
}

func TestNpmAuditBulkLeavesOtherPostsRefused(t *testing.T) {
	s, _ := publishServer(t)
	syncNpmOSV(t, s)
	for _, p := range []string{"/npm/-/npm/v1/security/audits/quick", "/npm/-/npm/v1/security/advisories/bulk/x", "/npm/" + auditFixturePkg} {
		req := httptest.NewRequest(http.MethodPost, p, strings.NewReader(`{}`))
		req.RemoteAddr = "127.0.0.1:40000"
		if rec := servePublish(s, req); rec.Code != http.StatusMethodNotAllowed {
			t.Errorf("POST %s = %d %s, want 405", p, rec.Code, rec.Body)
		}
	}
	req := httptest.NewRequest(http.MethodPut, npmAuditBulkPath, strings.NewReader(`{}`))
	req.RemoteAddr = "127.0.0.1:40000"
	if rec := servePublish(s, req); rec.Code == http.StatusOK {
		t.Errorf("PUT on the audit path answered 200: %s", rec.Body)
	}
}

func TestNpmAuditBulkBodyCap(t *testing.T) {
	s, _ := publishServer(t)
	syncNpmOSV(t, s)

	lock := map[string][]string{}
	for i := range 5000 {
		lock[fmt.Sprintf("@example-corp/some-fairly-long-package-name-%05d", i)] = []string{"1.2.3", "10.20.30-beta.4"}
	}
	fits, _ := json.Marshal(lock)
	if rec := auditPost(s, "127.0.0.1:40000", gzipped(t, fits), "Content-Encoding", "gzip"); rec.Code != http.StatusOK {
		t.Fatalf("a 5,000-package lockfile (%d bytes) = %d %s", len(fits), rec.Code, rec.Body)
	}

	over := []byte(`{"x":["` + strings.Repeat("1", npmAuditBodyLimit) + `"]}`)
	if rec := auditPost(s, "127.0.0.1:40000", over); rec.Code != http.StatusRequestEntityTooLarge {
		t.Errorf("plain body over the cap = %d %s, want 413", rec.Code, rec.Body)
	}
	// Small on the wire and past the cap once decompressed.
	if rec := auditPost(s, "127.0.0.1:40000", gzipped(t, over), "Content-Encoding", "gzip"); rec.Code != http.StatusRequestEntityTooLarge {
		t.Errorf("gzip body over the cap decompressed = %d %s, want 413", rec.Code, rec.Body)
	}
}

func TestNpmAuditBulkUnavailableWithNoDatabase(t *testing.T) {
	s, _ := publishServer(t)
	s.cfg.OSVDBDir = filepath.Join(t.TempDir(), "never-synced")
	rec := auditPost(s, "127.0.0.1:40000", []byte(`{"`+auditFixturePkg+`":["1.0.3"]}`))
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("status %d %s, want 503", rec.Code, rec.Body)
	}
	var body map[string]string
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(body["error"], "no local OSV database for npm") || !strings.Contains(body["error"], "bodega policy osv sync") {
		t.Errorf("503 body = %v, want the cause and the sync command", body)
	}
}

func TestNpmAuditBulkNeverSendsAPublishedName(t *testing.T) {
	s, _ := publishServer(t)
	replayAll(t, s, "npm11")
	var (
		mu    sync.Mutex
		asked []string
	)
	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var q struct {
			Package struct{ Name string } `json:"package"`
		}
		_ = json.NewDecoder(r.Body).Decode(&q)
		mu.Lock()
		asked = append(asked, q.Package.Name)
		mu.Unlock()
		_, _ = w.Write([]byte(`{}`))
	}))
	t.Cleanup(api.Close)
	s.osvAPIEndpoint = api.URL
	s.cfg.OSVAPIFallback = true
	s.cfg.OSVDBDir = filepath.Join(t.TempDir(), "never-synced")

	rec := auditPost(s, "127.0.0.1:40000", []byte(`{"@bodega-test/widget":["1.0.0"],"bodega-widget":["1.0.0"],"express":["4.18.0"]}`))
	if rec.Code != http.StatusOK {
		t.Fatalf("status %d %s", rec.Code, rec.Body)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(asked) != 1 || asked[0] != "express" {
		t.Errorf("api.osv.dev was asked about %q; a published name must never leave bodega, and express should have been asked", asked)
	}
}

// npm 11.20.0 against the route: npm audit reports the fixture advisory with
// its severity and range and exits 1, a lockfile holding the fixed version
// exits 0, and npm install with audit on prints no audit error.
func TestNpmAuditOracle(t *testing.T) {
	npm := oracletest.Npm(t)
	s, _ := publishServer(t)
	syncNpmOSV(t, s)
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/"+auditFixturePkg {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = fmt.Fprintf(w, `{"name":%q,"dist-tags":{"latest":"1.1.0"},"versions":{
			"1.0.3":{"name":%[1]q,"version":"1.0.3","dist":{"tarball":"%[2]s/%[1]s/-/%[1]s-1.0.3.tgz"}},
			"1.1.0":{"name":%[1]q,"version":"1.1.0","dist":{"tarball":"%[2]s/%[1]s/-/%[1]s-1.1.0.tgz"}}},
			"time":{"1.0.3":"2020-01-01T00:00:00.000Z","1.1.0":"2020-02-01T00:00:00.000Z"}}`, auditFixturePkg, "http://upstream.invalid")
	}))
	t.Cleanup(upstream.Close)
	s.cfg.NpmUpstream = upstream.URL
	s.cache = CacheConfig{Enabled: true, MetadataTTL: time.Hour}
	ts := httptest.NewServer(s.handler())
	t.Cleanup(ts.Close)

	project := func(version string) string {
		dir := t.TempDir()
		write := func(name, body string) {
			if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		write("package.json", fmt.Sprintf(`{"name":"audit-oracle","version":"1.0.0","dependencies":{%q:"^1.0.0"}}`, auditFixturePkg))
		write("package-lock.json", fmt.Sprintf(`{"name":"audit-oracle","version":"1.0.0","lockfileVersion":3,"requires":true,"packages":{
			"":{"name":"audit-oracle","version":"1.0.0","dependencies":{%[1]q:"^1.0.0"}},
			"node_modules/%[1]s":{"version":%[2]q,"resolved":"%[3]s/npm/%[1]s/-/%[1]s-%[2]s.tgz","integrity":"sha512-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=="}}}`,
			auditFixturePkg, version, ts.URL))
		write(".npmrc", "registry="+ts.URL+"/npm/\n")
		return dir
	}
	run := func(dir string, args ...string) (string, string, int) {
		cmd := exec.Command(npm, args...)
		cmd.Dir = dir
		home := t.TempDir()
		cmd.Env = []string{"PATH=" + os.Getenv("PATH"), "HOME=" + home, "npm_config_cache=" + filepath.Join(home, "cache"),
			"npm_config_userconfig=" + filepath.Join(home, "npmrc"), "npm_config_update_notifier=false", "npm_config_fund=false"}
		var stdout, stderr bytes.Buffer
		cmd.Stdout, cmd.Stderr = &stdout, &stderr
		err := cmd.Run()
		code := 0
		if ee, ok := err.(*exec.ExitError); ok {
			code = ee.ExitCode()
		} else if err != nil {
			t.Fatal(err)
		}
		return stdout.String(), stderr.String(), code
	}

	out, stderr, code := run(project("1.0.3"), "audit", "--json")
	if code != 1 {
		t.Fatalf("npm audit on an affected version exited %d, want 1\nstdout: %s\nstderr: %s", code, out, stderr)
	}
	var report struct {
		Vulnerabilities map[string]struct {
			Severity string `json:"severity"`
			Via      []struct {
				Source   string `json:"source"`
				Severity string `json:"severity"`
				Range    string `json:"range"`
			} `json:"via"`
		} `json:"vulnerabilities"`
	}
	if err := json.Unmarshal([]byte(out), &report); err != nil {
		t.Fatalf("npm audit --json: %v\n%s", err, out)
	}
	v, ok := report.Vulnerabilities[auditFixturePkg]
	if !ok || v.Severity != "critical" || len(v.Via) != 1 ||
		v.Via[0].Source != auditFixtureID || v.Via[0].Severity != "critical" || v.Via[0].Range != auditFixtureRange {
		t.Fatalf("npm audit report = %s", out)
	}

	if out, stderr, code := run(project("1.1.0"), "audit", "--json"); code != 0 {
		t.Errorf("npm audit on the fixed version exited %d, want 0\nstdout: %s\nstderr: %s", code, out, stderr)
	}

	out, stderr, code = run(project("1.0.3"), "install", "--package-lock-only", "--audit=true")
	if code != 0 || strings.Contains(stderr, "audit endpoint returned an error") || !strings.Contains(out, "1 critical severity vulnerability") {
		t.Errorf("npm install exited %d\nstdout: %s\nstderr: %s", code, out, stderr)
	}
}

func TestNpmAuditBulkRecordsOnlyItsAuditEvent(t *testing.T) {
	s, _ := publishServer(t)
	syncNpmOSV(t, s)
	rec := auditPost(s, "127.0.0.1:40000", []byte(`{"`+auditFixturePkg+`":["1.0.3"]}`))
	if rec.Code != http.StatusOK {
		t.Fatalf("status %d: %s", rec.Code, rec.Body)
	}
	events, err := s.auditDB.Query(t.Context(), audit.Filter{PkgType: "npm"})
	if err != nil {
		t.Fatal(err)
	}
	for _, event := range events {
		t.Logf("event=%s package=%q details=%s", event.EventType, event.PkgName, event.Details)
	}
	if len(events) != 1 || events[0].EventType != audit.EventNpmAudit {
		t.Fatalf("one bulk request wrote %d events; want exactly one npm_audit event", len(events))
	}
}
