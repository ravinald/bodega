package server

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/ravinald/bodega/internal/audit"
	"github.com/ravinald/bodega/internal/config"
	"github.com/ravinald/bodega/internal/manifest"
)

// helmRepoIndex is a classic chart repository's index.yaml in the layout
// `helm repo index` writes: one chart listed by a URL relative to the index,
// one on another host, as a repository publishing to release assets does.
func helmRepoIndex(relDigest, otherURL, otherDigest string) string {
	return `apiVersion: v1
entries:
  podinfo:
  - annotations:
      category: Web
    apiVersion: v2
    digest: ` + relDigest + `
    name: podinfo
    urls:
    - charts/podinfo-6.7.0.tgz
    version: 6.7.0
  redis:
  - apiVersion: v2
    digest: ` + otherDigest + `
    name: redis
    urls:
    - ` + otherURL + `
    version: 1.2.0
generated: "2026-12-01T00:00:00Z"
`
}

// A helm_upstreams repository serves its upstream's index under
// /helm/{repo}/ with every chart URL pointing back at bodega, and fills each
// chart from the URL the index lists, held to the digest it lists.
func TestHelmUpstreamsServeARepository(t *testing.T) {
	s := proxyingServer(t)
	up, other := newRecordingUpstream(t), newRecordingUpstream(t)
	up.route("/repo/charts/podinfo-6.7.0.tgz", "podinfo bytes")
	other.route("/releases/redis-1.2.0.tgz", "redis bytes")
	up.route("/repo/index.yaml", helmRepoIndex(sha256Hex("podinfo bytes"), other.ts.URL+"/releases/redis-1.2.0.tgz", sha256Hex("redis bytes")))
	s.cfg.HelmUpstreams = map[string]config.HelmUpstream{"acme": {URL: up.ts.URL + "/repo/", Mode: config.UpstreamModeOpen}}

	status, index := getStatusAndBody(t, s, "/helm/acme/index.yaml")
	if status != http.StatusOK {
		t.Fatalf("GET /helm/acme/index.yaml = %d %q, want 200", status, index)
	}
	for _, want := range []string{`- "charts/podinfo-6.7.0.tgz"`, `- "charts/redis-1.2.0.tgz"`, "category: Web"} {
		if !strings.Contains(index, want) {
			t.Errorf("index does not carry %q:\n%s", want, index)
		}
	}
	if strings.Contains(index, other.ts.URL) || strings.Contains(index, up.ts.URL) {
		t.Errorf("index still names an upstream host, so helm would fetch past bodega:\n%s", index)
	}

	for file, want := range map[string]string{"podinfo-6.7.0.tgz": "podinfo bytes", "redis-1.2.0.tgz": "redis bytes"} {
		if status, body := getStatusAndBody(t, s, "/helm/acme/charts/"+file); status != http.StatusOK || body != want {
			t.Errorf("GET /helm/acme/charts/%s = %d %q, want 200 %q", file, status, body, want)
		}
	}
	if n := up.hits("/repo/index.yaml"); n != 1 {
		t.Errorf("upstream index fetched %d times, want 1: a chart fill reads the index the index route cached", n)
	}
	if status, _ := getStatusAndBody(t, s, "/helm/acme/charts/absent-1.0.0.tgz"); status != http.StatusNotFound {
		t.Errorf("a chart the index does not list = %d, want 404", status)
	}
	if status, _ := getStatusAndBody(t, s, "/helm/elsewhere/index.yaml"); status != http.StatusNotFound {
		t.Errorf("a repository no helm_upstreams key names = %d, want 404", status)
	}
}

// Two repositories may publish one chart file with different bytes, and each
// path serves its own repository's.
func TestHelmUpstreamsKeepRepositoriesApart(t *testing.T) {
	s := proxyingServer(t)
	a, b := newRecordingUpstream(t), newRecordingUpstream(t)
	for _, u := range []struct {
		up    *recordingUpstream
		bytes string
	}{{a, "chart from a"}, {b, "chart from b"}} {
		u.up.route("/charts/podinfo-6.7.0.tgz", u.bytes)
		u.up.route("/index.yaml", helmRepoIndex(sha256Hex(u.bytes), "unused-1.0.0.tgz", sha256Hex("")))
	}
	s.cfg.HelmUpstreams = map[string]config.HelmUpstream{
		"a": {URL: a.ts.URL + "/", Mode: config.UpstreamModeOpen},
		"b": {URL: b.ts.URL + "/", Mode: config.UpstreamModeOpen},
	}
	for repo, want := range map[string]string{"a": "chart from a", "b": "chart from b"} {
		if status, body := getStatusAndBody(t, s, "/helm/"+repo+"/charts/podinfo-6.7.0.tgz"); status != http.StatusOK || body != want {
			t.Errorf("GET /helm/%s/charts/podinfo-6.7.0.tgz = %d %q, want 200 %q", repo, status, body, want)
		}
	}
}

// Bytes that differ from the digest the index lists are refused and not
// cached.
func TestHelmUpstreamsRefuseBytesOffTheIndexDigest(t *testing.T) {
	s := proxyingServer(t)
	up := newRecordingUpstream(t)
	up.route("/charts/podinfo-6.7.0.tgz", "swapped bytes")
	up.route("/index.yaml", helmRepoIndex(sha256Hex("listed bytes"), "unused-1.0.0.tgz", sha256Hex("")))
	s.cfg.HelmUpstreams = map[string]config.HelmUpstream{"acme": {URL: up.ts.URL + "/", Mode: config.UpstreamModeOpen}}

	if status, body := getStatusAndBody(t, s, "/helm/acme/charts/podinfo-6.7.0.tgz"); status == http.StatusOK || strings.Contains(body, "swapped") {
		t.Fatalf("GET = %d %q, want a refusal without the swapped bytes", status, body)
	}
	if st, _ := s.typeStore(manifest.TypeHelm).Head(t.Context(), manifest.HelmRepoKey("acme", "podinfo-6.7.0.tgz")); st != nil && st.Exists {
		t.Error("the refused chart was cached")
	}
}

// A catalog repository, the default, lists and serves only charts a helm
// entry names. A miss fetches nothing and records the repository URL, which
// is what promoting the row writes into the entry.
func TestHelmUpstreamsCatalogModeServesCatalogedChartsOnly(t *testing.T) {
	s := proxyingServer(t)
	up := newRecordingUpstream(t)
	up.route("/charts/podinfo-6.7.0.tgz", "podinfo bytes")
	up.route("/redis-1.2.0.tgz", "redis bytes")
	up.route("/index.yaml", helmRepoIndex(sha256Hex("podinfo bytes"), "redis-1.2.0.tgz", sha256Hex("redis bytes")))
	s.cfg.HelmUpstreams = map[string]config.HelmUpstream{"acme": {URL: up.ts.URL + "/", Mode: config.UpstreamModeCatalog}}
	seedProxyHelm(t, s, "podinfo", "6.7.0", up.ts.URL)

	status, index := getStatusAndBody(t, s, "/helm/acme/index.yaml")
	if status != http.StatusOK || !strings.Contains(index, "podinfo-6.7.0.tgz") || strings.Contains(index, "redis") {
		t.Fatalf("GET /helm/acme/index.yaml = %d, want 200 listing podinfo and not redis:\n%s", status, index)
	}
	if status, body := getStatusAndBody(t, s, "/helm/acme/charts/podinfo-6.7.0.tgz"); status != http.StatusOK || body != "podinfo bytes" {
		t.Errorf("cataloged chart = %d %q, want 200", status, body)
	}
	status, body := getStatusAndBody(t, s, "/helm/acme/charts/redis-1.2.0.tgz")
	if status != http.StatusNotFound || !strings.Contains(body, "catalog mode") {
		t.Errorf("uncataloged chart = %d %q, want 404 naming catalog mode", status, body)
	}
	if up.sawPath("/redis-1.2.0.tgz") {
		t.Error("catalog mode fetched an uncataloged chart")
	}
	rows := waitForBinaryRows(t, s, audit.DecisionNoManifest, 1)
	if rows[0].PkgName != "redis" || rows[0].UpstreamURL != up.ts.URL {
		t.Errorf("no_manifest row = %+v, want redis with upstream_url %s", rows[0], up.ts.URL)
	}
}

// An index whose chart URLs bodega cannot find to rewrite is refused rather
// than served with the upstream's URLs in it; CRLF line endings are read.
func TestHelmUpstreamsIndexFailsClosed(t *testing.T) {
	s := proxyingServer(t)
	up := newRecordingUpstream(t)
	release := "  - name: podinfo\n    urls:\n    - https://charts.example.com/podinfo-6.7.0.tgz\n    version: 6.7.0\n"
	for name, tc := range map[string]struct {
		index string
		want  int
	}{
		"json":            {`{"apiVersion":"v1","entries":{"podinfo":[{"name":"podinfo","urls":["https://charts.example.com/podinfo-6.7.0.tgz"],"version":"6.7.0"}]}}`, http.StatusBadGateway},
		"quoted-entries":  {"apiVersion: v1\n\"entries\":\n  podinfo:\n" + release, http.StatusBadGateway},
		"entries-comment": {"apiVersion: v1\nentries: # charts\n  podinfo:\n" + release, http.StatusBadGateway},
		"quoted-urls":     {"apiVersion: v1\nentries:\n  podinfo:\n  - name: podinfo\n    \"urls\":\n    - https://charts.example.com/podinfo-6.7.0.tgz\n    version: 6.7.0\n", http.StatusBadGateway},
		"flow-releases":   {"apiVersion: v1\nentries:\n  podinfo: [{name: podinfo, urls: [https://charts.example.com/podinfo-6.7.0.tgz], version: 6.7.0}]\n", http.StatusBadGateway},
		"crlf":            {strings.ReplaceAll("apiVersion: v1\nentries:\n  podinfo:\n"+release, "\n", "\r\n"), http.StatusOK},
		"empty":           {"apiVersion: v1\nentries: {}\n", http.StatusOK},
	} {
		up.route("/"+name+"/index.yaml", tc.index)
		s.cfg.HelmUpstreams = map[string]config.HelmUpstream{name: {URL: up.ts.URL + "/" + name + "/", Mode: config.UpstreamModeOpen}}
		status, body := getStatusAndBody(t, s, "/helm/"+name+"/index.yaml")
		if status != tc.want || strings.Contains(body, "charts.example.com") {
			t.Errorf("%s: GET = %d, want %d and no upstream URL:\n%s", name, status, tc.want, body)
		}
	}
}

// A release published only as an oci:// URL is left out of the index, since
// the chart route serves archives; a chart left with no release goes too.
func TestHelmUpstreamsLeaveOCIReleasesOut(t *testing.T) {
	s := proxyingServer(t)
	up := newRecordingUpstream(t)
	up.route("/index.yaml", `apiVersion: v1
entries:
  nginx:
  - name: nginx
    urls:
    - oci://registry.example.com/charts/nginx:25.2.22
    version: 25.2.22
  - name: nginx
    urls:
    - https://charts.example.com/nginx-15.0.0.tgz
    version: 15.0.0
  redis:
  - name: redis
    urls:
    - oci://registry.example.com/charts/redis:20.0.0
    version: 20.0.0
`)
	s.cfg.HelmUpstreams = map[string]config.HelmUpstream{"acme": {URL: up.ts.URL + "/", Mode: config.UpstreamModeOpen}}
	status, index := getStatusAndBody(t, s, "/helm/acme/index.yaml")
	if status != http.StatusOK || strings.Contains(index, "oci://") || strings.Contains(index, "25.2.22") ||
		strings.Contains(index, "redis") || !strings.Contains(index, `- "charts/nginx-15.0.0.tgz"`) {
		t.Fatalf("GET = %d, want 200 with nginx 15.0.0 only:\n%s", status, index)
	}
}

// A hidden chart or release is neither listed nor served, in either mode.
func TestHelmUpstreamsRefuseHiddenCharts(t *testing.T) {
	for _, mode := range []string{config.UpstreamModeCatalog, config.UpstreamModeOpen} {
		s := proxyingServer(t)
		up := newRecordingUpstream(t)
		up.route("/charts/podinfo-6.7.0.tgz", "podinfo bytes")
		up.route("/redis-1.2.0.tgz", "redis bytes")
		up.route("/index.yaml", helmRepoIndex(sha256Hex("podinfo bytes"), "redis-1.2.0.tgz", sha256Hex("redis bytes")))
		s.cfg.HelmUpstreams = map[string]config.HelmUpstream{"acme": {URL: up.ts.URL + "/", Mode: mode}}
		for chart, ve := range map[string]manifest.VersionEntry{
			"podinfo": {Version: "6.7.0", URL: up.ts.URL, Mode: manifest.ModeProxy, Hidden: true},
			"redis":   {Version: "1.2.0", URL: up.ts.URL, Mode: manifest.ModeProxy, Hidden: true},
		} {
			pm := &manifest.PackageManifest{ConfigVersion: manifest.CurrentConfigVersion, Name: chart, Type: manifest.TypeHelm, Versions: []manifest.VersionEntry{ve}}
			if chart == "redis" {
				// redis keeps a visible version, so only the release is hidden.
				pm.Versions = append(pm.Versions, manifest.VersionEntry{Version: "1.0.0", URL: up.ts.URL, Mode: manifest.ModeProxy})
			}
			if err := s.store.SavePackage(t.Context(), pm); err != nil {
				t.Fatal(err)
			}
		}
		if status, index := getStatusAndBody(t, s, "/helm/acme/index.yaml"); status != http.StatusOK || strings.Contains(index, "podinfo") || strings.Contains(index, "1.2.0") {
			t.Errorf("%s: GET index = %d, want 200 listing neither hidden release:\n%s", mode, status, index)
		}
		for _, file := range []string{"podinfo-6.7.0.tgz", "redis-1.2.0.tgz"} {
			if status, body := getStatusAndBody(t, s, "/helm/acme/charts/"+file); status != http.StatusNotFound || !strings.Contains(body, "hidden") {
				t.Errorf("%s: GET %s = %d %q, want the hidden refusal", mode, file, status, body)
			}
		}
		if up.sawPath("/charts/podinfo-6.7.0.tgz") || up.sawPath("/redis-1.2.0.tgz") {
			t.Errorf("%s: a hidden chart was fetched", mode)
		}
	}
}

// helmCountedCatalog is a manifest backend that counts reads.
type helmCountedCatalog struct {
	manifest.Backend
	reads atomic.Int32
}

func (c *helmCountedCatalog) Read(ctx context.Context, name string) ([]byte, error) {
	c.reads.Add(1)
	return c.Backend.Read(ctx, name)
}

// helmFailedCatalog is a manifest backend whose every read fails.
type helmFailedCatalog struct{ manifest.Backend }

func (helmFailedCatalog) Read(context.Context, string) ([]byte, error) {
	return nil, errors.New("503 SlowDown")
}

// An index request reads each chart's entry once, however many releases the
// chart lists: the store keeps no record of a miss, so a read per release
// is a backend read per release of every uncataloged chart.
func TestHelmUpstreamsIndexReadsEachChartOnce(t *testing.T) {
	s := proxyingServer(t)
	catalog := &helmCountedCatalog{Backend: &manifest.LocalBackend{Dir: t.TempDir()}}
	s.store = manifest.NewStore(catalog)
	up := newRecordingUpstream(t)
	var index strings.Builder
	index.WriteString("apiVersion: v1\nentries:\n")
	for _, chart := range []string{"alpha", "beta", "gamma"} {
		index.WriteString("  " + chart + ":\n")
		for _, v := range []string{"1.0.0", "1.1.0", "1.2.0", "2.0.0"} {
			index.WriteString("  - name: " + chart + "\n    urls:\n    - " + chart + "-" + v + ".tgz\n    version: " + v + "\n")
		}
	}
	up.route("/index.yaml", index.String())
	s.cfg.HelmUpstreams = map[string]config.HelmUpstream{"acme": {URL: up.ts.URL + "/", Mode: config.UpstreamModeOpen}}

	catalog.reads.Store(0)
	if status, body := getStatusAndBody(t, s, "/helm/acme/index.yaml"); status != http.StatusOK || strings.Count(body, "version:") != 12 {
		t.Fatalf("GET = %d, want 200 listing all 12 releases:\n%s", status, body)
	}
	if n := catalog.reads.Load(); n != 3 {
		t.Errorf("one index request read the catalog %d times, want 3, one per chart", n)
	}
}

// A catalog read that fails is not a chart no entry names: in open mode that
// reading would list and serve a chart an operator hid.
func TestHelmUpstreamsFailedCatalogReadIs502(t *testing.T) {
	s := proxyingServer(t)
	s.store = manifest.NewStore(helmFailedCatalog{Backend: &manifest.LocalBackend{Dir: t.TempDir()}})
	up := newRecordingUpstream(t)
	up.route("/charts/podinfo-6.7.0.tgz", "podinfo bytes")
	up.route("/index.yaml", helmRepoIndex(sha256Hex("podinfo bytes"), "redis-1.2.0.tgz", sha256Hex("")))
	s.cfg.HelmUpstreams = map[string]config.HelmUpstream{"acme": {URL: up.ts.URL + "/", Mode: config.UpstreamModeOpen}}

	for _, path := range []string{"/helm/acme/index.yaml", "/helm/acme/charts/podinfo-6.7.0.tgz"} {
		status, body := getStatusAndBody(t, s, path)
		if status != http.StatusBadGateway || strings.Contains(body, "podinfo bytes") || strings.Contains(body, "SlowDown") {
			t.Errorf("GET %s = %d %q, want 502 naming no backend error", path, status, body)
		}
	}
	if up.sawPath("/charts/podinfo-6.7.0.tgz") {
		t.Error("a chart was fetched past a failed catalog read")
	}
}
