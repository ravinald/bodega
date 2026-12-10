package server

import (
	"context"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ravinald/bodega/internal/audit"
	"github.com/ravinald/bodega/internal/config"
	"github.com/ravinald/bodega/internal/manifest"
	"github.com/ravinald/bodega/internal/storage"
)

// newDiscoveryServer builds a Server in observe mode with an empty manifest
// store and drives the recorder's worker, so a row a handler enqueues actually
// reaches SQLite. Without the worker every assertion here would pass against a
// tree whose handlers record nothing: the queue is buffered.
func newDiscoveryServer(t testing.TB) *Server {
	t.Helper()
	dir := t.TempDir()
	cfg := &config.Config{
		AptCodename: "noble",
		LogDir:      dir,
		AuditDB:     filepath.Join(dir, "audit.db"),
		// The git smart-HTTP root hangs off storage_path. Left empty it
		// resolves to /var/lib/bodega and a test that clones writes outside
		// its own temp tree.
		StoragePath:    dir,
		DiscoverMode:   "observe",
		GomodUpstream:  "https://proxy.golang.org",
		NpmUpstream:    "https://registry.npmjs.org",
		PypiUpstream:   "https://pypi.org",
		AllowPlaintext: true,
	}
	s := newServer(cfg, manifest.NewLocalStore(t.TempDir()), storage.NewSingle(storage.NewMemory()),
		"127.0.0.1:0", slog.New(slog.NewTextHandler(io.Discard, nil)))
	if s.discovery == nil {
		t.Fatal("discovery recorder not constructed; the test would assert nothing")
	}
	ctx, cancel := context.WithCancel(context.Background())
	go s.discovery.Start(ctx)
	t.Cleanup(func() {
		cancel()
		_ = s.auditDB.Close()
	})
	return s
}

// waitForDiscovery polls until at least want rows are visible, because the
// recorder writes off the request goroutine.
func waitForDiscovery(t *testing.T, s *Server, want int) []audit.DiscoveryRow {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	var rows []audit.DiscoveryRow
	for time.Now().Before(deadline) {
		var err error
		rows, err = s.auditDB.ListDiscovery(context.Background(), audit.DiscoveryFilter{
			Decision: audit.DecisionNoManifest,
		})
		if err != nil {
			t.Fatalf("list discovery: %v", err)
		}
		if len(rows) >= want {
			return rows
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("discovery rows = %d after 3s, want %d (%+v)", len(rows), want, rows)
	return nil
}

// The four handlers that 404 an unknown package have to leave a row behind, or
// a clean-host bootstrap records nothing for the ecosystems that need it most.
// The 404 itself is unchanged: this item adds an observation, not a fetch.
func TestUnknownPackageRecordsNoManifest(t *testing.T) {
	s := newDiscoveryServer(t)
	ts := httptest.NewServer(s.Handler())
	t.Cleanup(ts.Close)

	for _, path := range []string{
		"/go/example.com/example-corp/widget-sdk/@v/v1.30.0.info",
		"/pypi/wheels/examplesdk-1.26.0-py3-none-any.whl",
		"/npm/lodash/-/lodash-4.17.21.tgz",
		"/helm/charts/ingress-nginx-4.0.0.tgz",
	} {
		resp, err := http.Get(ts.URL + path) //nolint:gosec,noctx // test-owned loopback URL
		if err != nil {
			t.Fatalf("GET %s: %v", path, err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusNotFound {
			t.Errorf("GET %s = %d, want 404 — this item records the miss, it does not serve it", path, resp.StatusCode)
		}
	}

	rows := waitForDiscovery(t, s, 4)
	got := map[string]audit.DiscoveryRow{}
	for _, r := range rows {
		got[r.RegistryType] = r
	}

	for _, want := range []struct {
		typ, pkg, version, upstream string
	}{
		{manifest.TypeGomod, "example.com/example-corp/widget-sdk", "v1.30.0", "https://proxy.golang.org/example.com/example-corp/widget-sdk/@v/v1.30.0.info"},
		// The simple index, not the artifact: a wheel URL is read out of that
		// index rather than composed, so it is the only URL this branch knows
		// without a network fetch of its own.
		{manifest.TypePypi, "examplesdk", "1.26.0", "https://pypi.org/simple/examplesdk/"},
		{manifest.TypeNpm, "lodash", "4.17.21", "https://registry.npmjs.org/lodash/-/lodash-4.17.21.tgz"},
		// helm chart repos are named per version entry, so with no entry there
		// is no URL to record. The empty column is what promote reports back.
		{manifest.TypeHelm, "ingress-nginx", "4.0.0", ""},
	} {
		row, ok := got[want.typ]
		if !ok {
			t.Errorf("no %s discovery row; the handler 404s without recording", want.typ)
			continue
		}
		if row.PkgName != want.pkg {
			t.Errorf("%s pkg_name = %q, want %q", want.typ, row.PkgName, want.pkg)
		}
		if row.PkgVersion != want.version {
			t.Errorf("%s pkg_version = %q, want %q", want.typ, row.PkgVersion, want.version)
		}
		if row.UpstreamURL != want.upstream {
			t.Errorf("%s upstream_url = %q, want %q", want.typ, row.UpstreamURL, want.upstream)
		}
	}
}

// A package with a manifest entry in hosted mode reaches the same 404 as one
// with no entry at all. Recording it as no_manifest would tell an operator to
// create an entry that is already there.
func TestHostedPackageMissDoesNotRecordNoManifest(t *testing.T) {
	s := newDiscoveryServer(t)
	if err := s.store.AddVersion(t.Context(), manifest.TypeNpm, "lodash", manifest.VersionEntry{
		Version: "4.17.21",
	}); err != nil {
		t.Fatalf("seed manifest: %v", err)
	}
	ts := httptest.NewServer(s.Handler())
	t.Cleanup(ts.Close)

	resp, err := http.Get(ts.URL + "/npm/lodash/-/lodash-4.17.21.tgz") //nolint:gosec,noctx // test-owned loopback URL
	if err != nil {
		t.Fatalf("GET: %v", err)
	}
	_ = resp.Body.Close()

	// The recorder is asynchronous, so absence needs a window to be meaningful.
	time.Sleep(250 * time.Millisecond)
	rows, err := s.auditDB.ListDiscovery(context.Background(), audit.DiscoveryFilter{
		Decision: audit.DecisionNoManifest,
	})
	if err != nil {
		t.Fatalf("list discovery: %v", err)
	}
	if len(rows) != 0 {
		t.Errorf("no_manifest rows = %d, want 0; the entry exists and the operator needs a mode change, not a create (%+v)", len(rows), rows)
	}
}

// B75 R4: pip meets an uncataloged distribution at the simple index and never
// composes a wheel URL, so the wheel route's recorder saw nothing and the
// documented bootstrap — observe, install, generate-manifests — returned an
// empty catalog on an empty store. The install that found this drove fifty-one
// rounds of a shell loop over pip's stderr instead.
func TestUncatalogedPypiIndexReadRecordsNoManifest(t *testing.T) {
	s := newDiscoveryServer(t)
	ts := httptest.NewServer(s.Handler())
	t.Cleanup(ts.Close)

	resp, err := http.Get(ts.URL + "/pypi/simple/this-dist-does-not-exist-here/") //nolint:gosec,noctx // test-owned loopback URL
	if err != nil {
		t.Fatalf("GET: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusNotFound {
		t.Errorf("status = %d, want 404 — this records the miss, it does not serve it", resp.StatusCode)
	}

	rows := waitForDiscovery(t, s, 1)
	row := rows[0]
	if row.RegistryType != manifest.TypePypi || row.PkgName != "this-dist-does-not-exist-here" {
		t.Fatalf("row = %+v, want the pypi distribution the index named", row)
	}
	if row.PkgVersion != "" {
		t.Errorf("pkg_version = %q; a simple-index read names no version", row.PkgVersion)
	}
	// The URL a promote has to be able to fetch: a wheel URL is read out of this
	// document rather than composed, so it is the only one this branch knows.
	if want := "https://pypi.org/simple/this-dist-does-not-exist-here/"; row.UpstreamURL != want {
		t.Errorf("upstream_url = %q, want %q", row.UpstreamURL, want)
	}
}

// A distribution the store can answer for is not a miss, whichever route
// answers it. Recording one would tell an operator to catalog what is
// cataloged.
func TestCatalogedPypiIndexReadRecordsNothing(t *testing.T) {
	s := newDiscoveryServer(t)
	if err := s.store.AddVersion(t.Context(), manifest.TypePypi, "six", manifest.VersionEntry{
		Version: "1.16.0",
	}); err != nil {
		t.Fatalf("seed manifest: %v", err)
	}
	ts := httptest.NewServer(s.Handler())
	t.Cleanup(ts.Close)

	resp, err := http.Get(ts.URL + "/pypi/simple/six/") //nolint:gosec,noctx // test-owned loopback URL
	if err != nil {
		t.Fatalf("GET: %v", err)
	}
	_ = resp.Body.Close()

	// The recorder is asynchronous, so absence needs a window to be meaningful.
	time.Sleep(250 * time.Millisecond)
	rows, err := s.auditDB.ListDiscovery(context.Background(), audit.DiscoveryFilter{
		Decision: audit.DecisionNoManifest,
	})
	if err != nil {
		t.Fatalf("list discovery: %v", err)
	}
	if len(rows) != 0 {
		t.Errorf("no_manifest rows = %d, want 0; the entry exists and the operator needs a mode change, not a create (%+v)", len(rows), rows)
	}
}

// A manifest can be absent while the cache still holds wheels: `pkg delete
// pypi` leaves the bytes in storage on purpose. The index then answers 200 from
// the cache, so guarding the recorder on an empty listing made the observation
// depend on what the cache happened to hold rather than on what the catalog
// does not.
func TestUncatalogedPypiIndexReadWithCachedWheelsStillRecords(t *testing.T) {
	s := newDiscoveryServer(t)
	seed(t, s, manifest.TypePypi, map[string]string{
		manifest.PypiWheelPrefix + "six-1.16.0-py3-none-any.whl": "wheel bytes",
	})
	ts := httptest.NewServer(s.Handler())
	t.Cleanup(ts.Close)

	resp, err := http.Get(ts.URL + "/pypi/simple/six/") //nolint:gosec,noctx // test-owned loopback URL
	if err != nil {
		t.Fatalf("GET: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want 200 — the cached wheel is still served", resp.StatusCode)
	}

	rows := waitForDiscovery(t, s, 1)
	if rows[0].PkgName != "six" || rows[0].RegistryType != manifest.TypePypi {
		t.Errorf("row = %+v, want the pypi distribution the index named", rows[0])
	}
	if want := "https://pypi.org/simple/six/"; rows[0].UpstreamURL != want {
		t.Errorf("upstream_url = %q, want %q", rows[0].UpstreamURL, want)
	}
}

// pip reads the simple index before it composes a wheel URL, so the index is
// where an uncataloged distribution is refused, and the refusal has to carry
// the line to run: the wheel route's hint never reached a pip client, which got
// a bare "404 page not found". The name in the hint is the normalized one
// `pkg create` stores. A cataloged distribution with nothing stored yet is not
// told to catalog itself.
func TestUncatalogedPypiIndexNamesTheCatalogCommand(t *testing.T) {
	s := newDiscoveryServer(t)
	if err := s.store.AddVersion(t.Context(), manifest.TypePypi, "six", manifest.VersionEntry{Version: "1.16.0"}); err != nil {
		t.Fatalf("seed manifest: %v", err)
	}
	ts := httptest.NewServer(s.Handler())
	t.Cleanup(ts.Close)

	get := func(path string) (int, string) {
		t.Helper()
		resp, err := http.Get(ts.URL + path) //nolint:gosec,noctx // test-owned loopback URL
		if err != nil {
			t.Fatalf("GET %s: %v", path, err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, string(b)
	}

	code, body := get("/pypi/simple/Example_Dist.Name/")
	if code != http.StatusNotFound || !strings.Contains(body, "bodega pkg create pypi example-dist-name") {
		t.Errorf("uncataloged: %d %q, want 404 naming `bodega pkg create pypi example-dist-name`", code, body)
	}
	if strings.Contains(body, "pypi.org") {
		t.Errorf("uncataloged body %q names the upstream index; the wheel route's published form is enough", body)
	}

	code, body = get("/pypi/simple/six/")
	if code != http.StatusNotFound || strings.Contains(body, "pkg create") {
		t.Errorf("cataloged, nothing stored: %d %q, want a bare 404 with no create hint", code, body)
	}
}

// helm reads index.yaml at `helm repo add`, before it names a chart, so the
// index is where a repository with nothing published is refused, and the
// refusal has to carry the lines to run: the chart route's hint never reached
// the operator, who got a bare "404 page not found". A stored index is served
// as it was written.
func TestUnpublishedHelmIndexNamesTheCatalogCommand(t *testing.T) {
	s := newDiscoveryServer(t)
	ts := httptest.NewServer(s.Handler())
	t.Cleanup(ts.Close)

	get := func(path string) (int, string) {
		t.Helper()
		resp, err := http.Get(ts.URL + path) //nolint:gosec,noctx // test-owned loopback URL
		if err != nil {
			t.Fatalf("GET %s: %v", path, err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, string(b)
	}

	code, body := get("/helm/index.yaml")
	if code != http.StatusNotFound || !strings.Contains(body, "bodega pkg create helm") || !strings.Contains(body, "bodega build upload helm") {
		t.Errorf("nothing stored: %d %q, want 404 naming `bodega pkg create helm` and `bodega build upload helm`", code, body)
	}

	const index = "apiVersion: v1\nentries: {}\n"
	seed(t, s, manifest.TypeHelm, map[string]string{manifest.HelmIndexKey: index})
	code, body = get("/helm/index.yaml")
	if code != http.StatusOK || body != index {
		t.Errorf("stored index: %d %q, want 200 %q", code, body, index)
	}
}
