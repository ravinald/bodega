package server

import (
	"net/http"
	"slices"
	"testing"

	"github.com/ravinald/bodega/internal/audit"
	"github.com/ravinald/bodega/internal/manifest"
)

// A hidden chart is refused before the entry's mode is read: a proxy entry
// answers from the cache or the upstream and a hosted one from storage, and
// neither path reads the flag. Cached and hosted bytes are the cases where
// refusing only the fill would still serve what an operator withdrew.
func TestHelmHiddenChartRefused(t *testing.T) {
	const good, bad = "/helm/charts/widget-1.1.0.tgz", "/helm/charts/widget-1.2.0-rc.1.tgz"
	for _, tc := range []struct {
		name   string
		mode   string
		stored bool
	}{
		{"proxy", manifest.ModeProxy, false},
		{"proxy cached", manifest.ModeProxy, true},
		{"hosted", manifest.ModeHosted, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := proxyingServer(t)
			up := newRecordingUpstream(t)
			up.route("/widget-1.1.0.tgz", "good chart")
			up.route("/widget-1.2.0-rc.1.tgz", "bad chart")
			for _, v := range []string{"1.1.0", "1.2.0-rc.1"} {
				addVersion(t, s, manifest.TypeHelm, "widget", manifest.VersionEntry{Version: v, URL: up.ts.URL, Mode: tc.mode})
				if tc.stored {
					if err := s.typeStore(manifest.TypeHelm).Put(t.Context(), manifest.HelmChartKey("widget", v), []byte("stored chart")); err != nil {
						t.Fatal(err)
					}
				}
			}
			hide := func(versions ...string) {
				t.Helper()
				pm, err := s.store.GetPackage(t.Context(), manifest.TypeHelm, "widget")
				if err != nil || pm == nil {
					t.Fatalf("get widget: %v", err)
				}
				for i := range pm.Versions {
					pm.Versions[i].Hidden = slices.Contains(versions, pm.Versions[i].Version)
				}
				if err := s.store.SavePackage(t.Context(), pm); err != nil {
					t.Fatal(err)
				}
			}
			refused := func(path string) {
				t.Helper()
				rec := getPath(s, path)
				if rec.Code != http.StatusNotFound {
					t.Fatalf("GET %s = %d %q, want 404", path, rec.Code, rec.Body.String())
				}
				refusalIncident(t, rec.Header(), checkHidden)
			}
			served := func(path string) {
				t.Helper()
				if rec := getPath(s, path); rec.Code != http.StatusOK {
					t.Errorf("GET %s = %d %q, want 200", path, rec.Code, rec.Body.String())
				}
			}

			hide("1.2.0-rc.1")
			refused(bad)
			if ev := profileDenial(t, s, audit.DenialHidden); ev.PkgType != manifest.TypeHelm || ev.PkgName != "widget" || ev.PkgVersion != "1.2.0-rc.1" {
				t.Errorf("denial row names %s %s %s, want helm widget 1.2.0-rc.1", ev.PkgType, ev.PkgName, ev.PkgVersion)
			}
			served(good)

			hide("1.1.0", "1.2.0-rc.1")
			refused(good)
			refused(bad)
			if up.sawPath("/widget-1.2.0-rc.1.tgz") {
				t.Errorf("upstream saw %v, want no fetch of a hidden version", up.paths())
			}

			hide()
			served(good)
			served(bad)
		})
	}
}
