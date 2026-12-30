package server

import (
	"net/http"
	"strings"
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
