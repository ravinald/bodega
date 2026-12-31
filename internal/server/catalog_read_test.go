package server

import (
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/ravinald/bodega/internal/config"
	"github.com/ravinald/bodega/internal/manifest"
)

// failCatalog makes every catalog read fail, as an object store answering 503
// does for an entry not yet in memory.
func failCatalog(t *testing.T, s *Server) {
	t.Helper()
	s.store = manifest.NewStore(helmFailedCatalog{Backend: &manifest.LocalBackend{Dir: t.TempDir()}})
}

func wantCatalogReadFailed(t *testing.T, s *Server, path string) {
	t.Helper()
	rec := doRequest(s, http.MethodGet, path, nil)
	if body := rec.Body.String(); rec.Code != http.StatusBadGateway || !strings.Contains(body, "catalog read failed") || strings.Contains(body, "SlowDown") {
		t.Errorf("GET %s = %d %q, want 502 naming the failed read and not its cause", path, rec.Code, body)
	}
}

// A failed read is not a package no entry names: read that way, a route that
// fetches uncataloged names serves a version an operator hid. Reaching the
// upstream at all is the failure, whatever it answers.
func TestFailedCatalogReadStopsTheDownload(t *testing.T) {
	for _, path := range []string{
		"/go/example.com/m/@v/v1.2.0.zip",
		"/go/example.com/m/@v/list",
		"/pypi/simple/six/",
		"/pypi/wheels/six-1.16.0-py2.py3-none-any.whl",
		"/npm/left-pad",
		"/npm/left-pad/-/left-pad-1.3.0.tgz",
		"/cargo/se/rd/serde",
		"/cargo/serde/1.0.0/download",
		"/maven/org/example/widget/1.2.0/widget-1.2.0.jar",
		"/composer/p2/symfony/console.json",
		"/composer/dist/symfony/console/7.1.0.0/" + strings.Repeat("a", 40) + ".zip",
		"/rubygems/info/nokogiri",
		"/rubygems/gems/concurrent-ruby-1.3.4.gem",
		"/helm/charts/widget-1.1.0.tgz",
		"/git/g/g-v1.bundle",
		"/binaries/tool/1.2.0/tool.bin",
		"/binaries/vendor/tool-1.2.0.bin",
		"/freebsd/" + freeBSDABI + "/latest/" + manifest.FreeBSDCatalogFile,
		"/apt/pool/main/h/hi/hi_1.2.0_amd64.deb",
	} {
		t.Run(path, func(t *testing.T) {
			s, up := proxyingServer(t), newRecordingUpstream(t)
			for _, u := range []*string{&s.cfg.GomodUpstream, &s.cfg.PypiUpstream, &s.cfg.NpmUpstream, &s.cfg.MavenUpstream, &s.cfg.ComposerUpstream, &s.cfg.RubygemsUpstream} {
				*u = up.ts.URL
			}
			s.cfg.BinaryUpstreams = map[string]config.BinaryUpstream{"vendor": {URL: up.ts.URL + "/", Mode: config.UpstreamModeOpen}}
			failCatalog(t, s)
			wantCatalogReadFailed(t, s, path)
			if got := up.paths(); len(got) != 0 {
				t.Errorf("upstream saw %v, want nothing fetched past a failed catalog read", got)
			}
		})
	}

	t.Run("rpm", func(t *testing.T) {
		m := newRPMMirror(t)
		s, _ := rpmServer(t, m)
		failCatalog(t, s)
		wantCatalogReadFailed(t, s, rpmRepoPath+rpmNginxHref)
		if n := m.hitsFor(rpmNginxHref); n != 0 {
			t.Errorf("upstream asked %d times past a failed catalog read", n)
		}
	})

	t.Run("oci", func(t *testing.T) {
		f := newOCIFixture(t)
		s := ociServer(t, f)
		failCatalog(t, s)
		for _, path := range []string{
			"/v2/library/nginx/manifests/1.27",
			"/v2/example-corp/web/blobs/" + f.image.amd64LayerD,
			"/v2/library/nginx/tags/list",
		} {
			wantCatalogReadFailed(t, s, path)
		}
		if n := f.hub.hitsFor("/v2/example-corp/web/blobs/" + f.image.amd64LayerD); n != 0 {
			t.Errorf("registry asked %d times for a blob past a failed catalog read", n)
		}
	})
}

// A version recorded from a host is an entry with no pool path, and the .deb
// is the archive's: hiding the entry has to reach a pool that proxies it.
func TestHiddenRecordedDebIsRefusedAtAMirroredPool(t *testing.T) {
	s, archive := aptProfileServer(t)
	addVersion(t, s, manifest.TypeApt, "htop", manifest.VersionEntry{Version: hiddenHtopVersion, Mode: manifest.ModeProxy})
	addVersion(t, s, manifest.TypeApt, "htop", manifest.VersionEntry{Version: "9.9.9-1", Mode: manifest.ModeProxy})
	s.rebuildAptSnapshot(t.Context())
	wantServed(t, s, "/apt/"+profileHtopDeb)
	fetched := archive.count(profileHtopDeb)

	setHidden(t, s, manifest.TypeApt, "htop", hiddenHtopVersion)
	s.rebuildAptSnapshot(t.Context())
	rec := getPath(s, "/apt/"+profileHtopDeb)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("pool fetch of a hidden recorded version = %d %q, want 403", rec.Code, rec.Body.String())
	}
	refusalIncident(t, rec.Header(), checkHidden)
	if got := archive.count(profileHtopDeb); got != fetched {
		t.Errorf("upstream GETs went from %d to %d for a hidden version", fetched, got)
	}
	wantServed(t, s, "/apt/"+profileNginxDeb)

	// The codename stays the archive's own document: re-signing it would fail
	// apt update on every host trusting the archive's key.
	if s.aptMirrorRewritten(mirroredCodename) {
		t.Error("hiding a recorded version re-signed the mirrored codename")
	}
	if got := aptIndexVersions(t, s, "/apt/dists/"+mirroredCodename+"/"+packagesPath, "htop"); !slices.Equal(got, []string{hiddenHtopVersion}) {
		t.Errorf("the index lists htop %v, want the archive's own %s", got, hiddenHtopVersion)
	}

	// Hiding another version leaves the archive's alone.
	setHidden(t, s, manifest.TypeApt, "htop", "9.9.9-1")
	wantServed(t, s, "/apt/"+profileHtopDeb)

	failCatalog(t, s)
	wantCatalogReadFailed(t, s, "/apt/"+profileHtopDeb)
}

// The entry does not record which archive its host installed from, so a named
// archive refuses it too, and a pool filename leaves out the epoch.
func TestHiddenRecordedDebMatchesInEveryArchive(t *testing.T) {
	s := proxyingServer(t)
	s.cfg.AptUpstreams = map[string][]config.AptUpstream{mirroredCodename: {{}}}
	addVersion(t, s, manifest.TypeApt, "vim", manifest.VersionEntry{Version: "2:9.1.0-1", Hidden: true})
	for _, tc := range []struct {
		archive, path string
		hidden        bool
	}{
		{"", "pool/main/v/vim/vim_9.1.0-1_amd64.deb", true},
		{"ports", "pool/main/v/vim/vim_9.1.0-1_arm64.deb", true},
		{"docker", "dists/noble/pool/stable/amd64/vim_9.1.0-1_amd64.deb", true},
		{"", "pool/main/v/vim/vim_9.1.0-2_amd64.deb", false},
		{"", "pool/main/v/vim/vim-common_9.1.0-1_all.deb", false},
	} {
		got, err := s.aptPoolEntryHidden(t.Context(), tc.archive, tc.path)
		if err != nil || (got != nil) != tc.hidden {
			t.Errorf("%q %s: hidden %+v, err %v; want hidden %v", tc.archive, tc.path, got, err, tc.hidden)
		}
		if got != nil && (got.version != "2:9.1.0-1" || !got.mirrored) {
			t.Errorf("%q %s: %+v, want the recorded version, marked mirrored", tc.archive, tc.path, got)
		}
	}
}

// The store keeps no record of a miss, so asking it about every .deb of an
// uncataloged package would cost a backend read per download.
func TestUncatalogedDebCostsNoCatalogRead(t *testing.T) {
	s := proxyingServer(t)
	catalog := &helmCountedCatalog{Backend: &manifest.LocalBackend{Dir: t.TempDir()}}
	s.store = manifest.NewStore(catalog)
	addVersion(t, s, manifest.TypeApt, "vim", manifest.VersionEntry{Version: "1.0"})
	s.rebuildAptSnapshot(t.Context())
	catalog.reads.Store(0)
	if got, err := s.aptPoolEntryHidden(t.Context(), "", "pool/main/h/hi/hi_1.2.0_amd64.deb"); got != nil || err != nil {
		t.Fatalf("hidden %+v, err %v; want neither", got, err)
	}
	if n := catalog.reads.Load(); n != 0 {
		t.Errorf("an uncataloged .deb read the catalog %d times, want 0", n)
	}
}
