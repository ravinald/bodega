package server

import (
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/ravinald/bodega/internal/audit"
	"github.com/ravinald/bodega/internal/config"
	"github.com/ravinald/bodega/internal/manifest"
)

// setHidden hides the named versions of a package and shows every other, the
// way `bodega pkg hide` leaves the manifest: no index is rebuilt after it.
func setHidden(t *testing.T, s *Server, typ, name string, versions ...string) {
	t.Helper()
	pm, err := s.store.GetPackage(t.Context(), typ, name)
	if err != nil || pm == nil {
		t.Fatalf("get %s/%s: %v", typ, name, err)
	}
	for i := range pm.Versions {
		pm.Versions[i].Hidden = slices.Contains(versions, pm.Versions[i].Version)
	}
	if err := s.store.SavePackage(t.Context(), pm); err != nil {
		t.Fatal(err)
	}
}

func putObject(t *testing.T, s *Server, typ, key, body string) {
	t.Helper()
	if err := s.typeStore(typ).Put(t.Context(), key, []byte(body)); err != nil {
		t.Fatal(err)
	}
}

func wantHidden(t *testing.T, s *Server, path string) {
	t.Helper()
	rec := getPath(s, path)
	if rec.Code != http.StatusNotFound {
		t.Fatalf("GET %s = %d %q, want 404", path, rec.Code, rec.Body.String())
	}
	refusalIncident(t, rec.Header(), checkHidden)
}

func wantServed(t *testing.T, s *Server, path string) {
	t.Helper()
	if rec := getPath(s, path); rec.Code != http.StatusOK {
		t.Errorf("GET %s = %d %q, want 200", path, rec.Code, rec.Body.String())
	}
}

// The cache, the upstream and hosted storage each serve bytes without reading
// the flag, so every download route is driven through all three.
func TestHiddenVersionIsRefusedOnDownload(t *testing.T) {
	const goodDeb, badDeb = "pool/main/h/hi/hi_1.1.0_amd64.deb", "pool/main/h/hi/hi_1.2.0_amd64.deb"
	wheel := func(v string) string { return "six-" + v + "-py2.py3-none-any.whl" }
	type route struct {
		typ, name       string
		good, bad       string // versions
		goodURL, badURL string
		goodKey, badKey string
		// fill routes the upstream; nil for a type nothing proxies here.
		fill func(s *Server, up *recordingUpstream)
		// upstream is a fragment of the bad version's upstream path.
		upstream string
		meta     func(v string) map[string]string
	}
	gomod := func(ext string) route {
		return route{typ: manifest.TypeGomod, name: "example.com/m", good: "v1.1.0", bad: "v1.2.0-RC1",
			goodURL: "/go/example.com/m/@v/v1.1.0" + ext, badURL: "/go/example.com/m/@v/v1.2.0-!r!c1" + ext,
			goodKey: manifest.GomodFileKey("example.com/m", "v1.1.0"+ext), badKey: manifest.GomodFileKey("example.com/m", "v1.2.0-!r!c1"+ext),
			fill: func(s *Server, up *recordingUpstream) {
				s.cfg.GomodUpstream = up.ts.URL
				up.route("/example.com/m/@v/v1.1.0"+ext, "{}")
				up.route("/example.com/m/@v/v1.2.0-!r!c1"+ext, "{}")
			}, upstream: "v1.2.0"}
	}
	pypi := func(bad, badFile string) route {
		return route{typ: manifest.TypePypi, name: "six", good: "1.15.0", bad: bad,
			goodURL: "/pypi/wheels/" + wheel("1.15.0"), badURL: "/pypi/wheels/" + badFile,
			goodKey: manifest.PypiWheelPrefix + wheel("1.15.0"), badKey: manifest.PypiWheelPrefix + badFile,
			fill: func(s *Server, up *recordingUpstream) {
				s.cfg.PypiUpstream = up.ts.URL
				up.route("/simple/six/", `<a href="/f/`+wheel("1.15.0")+`">x</a><a href="/f/`+badFile+`">y</a>`)
				up.route("/f/"+wheel("1.15.0"), "good")
				up.route("/f/"+badFile, "bad")
			}, upstream: "/f/" + badFile}
	}
	routes := map[string]route{
		"gomod zip":  gomod(".zip"),
		"gomod info": gomod(".info"),
		"gomod mod":  gomod(".mod"),
		"pypi wheel": pypi("1.16.0", wheel("1.16.0")),
		"pypi sdist": pypi("1.16.0", "six-1.16.0.tar.gz"),
		// PEP 427 writes the version normalized, and an entry may not.
		"pypi spelling": pypi("1.16.0-rc1", wheel("1.16.0rc1")),
		"git bundle": {typ: manifest.TypeGit, name: "g", good: "v1", bad: "v2", goodURL: "/git/g/g-v1.bundle", badURL: "/git/g/g-v2.bundle",
			goodKey: manifest.GitKey("g", "v1", false), badKey: manifest.GitKey("g", "v2", false)},
		"git archive": {typ: manifest.TypeGit, name: "g", good: "v1", bad: "v2", goodURL: "/git/g/g-v1.tar.gz", badURL: "/git/g/g-v2.tar.gz",
			goodKey: manifest.GitKey("g", "v1", true), badKey: manifest.GitKey("g", "v2", true)},
		"binary": {typ: manifest.TypeBinary, name: "tool", good: "1.1.0", bad: "1.2.0",
			goodURL: "/binaries/tool/1.1.0/tool.bin", badURL: "/binaries/tool/1.2.0/tool.bin",
			goodKey: manifest.BinaryKey("tool", "1.1.0", "tool.bin"), badKey: manifest.BinaryKey("tool", "1.2.0", "tool.bin")},
		"deb": {typ: manifest.TypeApt, name: "hi", good: "1.1.0", bad: "1.2.0", goodURL: "/apt/" + goodDeb, badURL: "/apt/" + badDeb,
			goodKey: manifest.AptKey(goodDeb), badKey: manifest.AptKey(badDeb),
			meta: func(v string) map[string]string {
				return map[string]string{"Architecture": "amd64", "_pool_path": "pool/main/h/hi/hi_" + v + "_amd64.deb"}
			}},
		"deb without a recorded path": {typ: manifest.TypeApt, name: "hi", good: "1.1.0", bad: "1:1.2.0", goodURL: "/apt/" + goodDeb, badURL: "/apt/" + badDeb,
			goodKey: manifest.AptKey(goodDeb), badKey: manifest.AptKey(badDeb)},
	}
	for name, rt := range routes {
		for _, src := range []string{"upstream", "cached", "hosted"} {
			if rt.fill == nil && src != "hosted" {
				continue
			}
			t.Run(name+"/"+src, func(t *testing.T) {
				s, up := proxyingServer(t), newRecordingUpstream(t)
				mode := manifest.ModeProxy
				if src == "hosted" {
					mode = manifest.ModeHosted
				}
				if rt.fill != nil {
					rt.fill(s, up)
				}
				for _, v := range []string{rt.good, rt.bad} {
					ve := manifest.VersionEntry{Version: v, Mode: mode}
					if rt.typ == manifest.TypeGit {
						ve.Ref = v
					}
					if rt.typ == manifest.TypeBinary {
						ve.Filename = "tool.bin"
					}
					if rt.meta != nil {
						ve.Metadata = rt.meta(v)
					}
					addVersion(t, s, rt.typ, rt.name, ve)
				}
				if src != "upstream" {
					putObject(t, s, rt.typ, rt.goodKey, "{}")
					putObject(t, s, rt.typ, rt.badKey, "{}")
				}
				if rt.meta != nil {
					s.rebuildAptSnapshot(t.Context())
				}

				setHidden(t, s, rt.typ, rt.name, rt.bad)
				wantHidden(t, s, rt.badURL)
				if ev := profileDenial(t, s, audit.DenialHidden); ev.PkgType != rt.typ || ev.PkgName != rt.name || !strings.HasPrefix(ev.PkgVersion, strings.SplitN(rt.bad, "-", 2)[0]) {
					t.Errorf("denial row names %s %s %s, want %s %s %s", ev.PkgType, ev.PkgName, ev.PkgVersion, rt.typ, rt.name, rt.bad)
				}
				if rt.upstream != "" && slices.ContainsFunc(up.paths(), func(p string) bool { return strings.Contains(p, rt.upstream) }) {
					t.Errorf("upstream saw %v, want no fetch of the hidden version", up.paths())
				}
				wantServed(t, s, rt.goodURL)

				setHidden(t, s, rt.typ, rt.name, rt.good, rt.bad)
				wantHidden(t, s, rt.goodURL)

				setHidden(t, s, rt.typ, rt.name)
				wantServed(t, s, rt.goodURL)
				wantServed(t, s, rt.badURL)
			})
		}
	}
}

// A listed version the download route refuses stops an install partway, so the
// two have to change together.
func TestHiddenVersionLeavesTheIndex(t *testing.T) {
	const list, latest, simple = "/go/example.com/m/@v/list", "/go/example.com/m/@latest", "/pypi/simple/six/"
	const file = "six-1.16.0-py2.py3-none-any.whl"
	for _, mode := range []string{manifest.ModeProxy, manifest.ModeHosted} {
		t.Run(mode, func(t *testing.T) {
			s, up := proxyingServer(t), newRecordingUpstream(t)
			s.cfg.GomodUpstream, s.cfg.PypiUpstream = up.ts.URL, up.ts.URL
			const versions, newest = "v1.1.0\nv1.2.0\n", `{"Version":"v1.2.0"}`
			up.route("/example.com/m/@v/list", versions)
			up.route("/example.com/m/@latest", newest)
			up.route("/simple/six/", `<a href="/f/six-1.15.0-py2.py3-none-any.whl">x</a><a href="/f/`+file+`">y</a>`)
			for _, v := range []string{"1.1.0", "1.2.0"} {
				addVersion(t, s, manifest.TypeGomod, "example.com/m", manifest.VersionEntry{Version: "v" + v, Mode: mode})
			}
			for _, v := range []string{"1.15.0", "1.16.0"} {
				addVersion(t, s, manifest.TypePypi, "six", manifest.VersionEntry{Version: v, Mode: mode})
				if mode == manifest.ModeHosted {
					putObject(t, s, manifest.TypePypi, manifest.PypiWheelPrefix+"six-"+v+"-py2.py3-none-any.whl", "w")
				}
			}
			if mode == manifest.ModeHosted {
				putObject(t, s, manifest.TypeGomod, manifest.GomodFileKey("example.com/m", "list"), versions)
				putObject(t, s, manifest.TypeGomod, manifest.GomodFileKey("example.com/m", "@latest"), newest)
			}
			body := func(path string, header ...string) string {
				t.Helper()
				rec := getPath(s, path, header...)
				if rec.Code != http.StatusOK {
					t.Fatalf("GET %s = %d %q, want 200", path, rec.Code, rec.Body.String())
				}
				return rec.Body.String()
			}

			setHidden(t, s, manifest.TypeGomod, "example.com/m", "v1.2.0")
			setHidden(t, s, manifest.TypePypi, "six", "1.16.0")
			if got := body(list); got != "v1.1.0\n" {
				t.Errorf("@v/list = %q, want v1.1.0 alone", got)
			}
			wantHidden(t, s, latest)
			for _, accept := range []string{"text/html", pypiSimpleJSON} {
				if got := body(simple, "Accept", accept); strings.Contains(got, "1.16.0") || !strings.Contains(got, "1.15.0") {
					t.Errorf("simple index (%s) = %q, want 1.15.0 and not 1.16.0", accept, got)
				}
			}

			setHidden(t, s, manifest.TypeGomod, "example.com/m")
			setHidden(t, s, manifest.TypePypi, "six")
			if got := body(list); got != versions {
				t.Errorf("@v/list after unhiding = %q, want %q", got, versions)
			}
			if got := body(latest); got != newest {
				t.Errorf("@latest after unhiding = %q, want %q", got, newest)
			}
			if got := body(simple, "Accept", "text/html"); !strings.Contains(got, file) {
				t.Errorf("simple index after unhiding = %q, want %s", got, file)
			}
		})
	}
}

// Two apt suites can publish one .deb, and an index still lists the visible
// entry's.
func TestSharedDebStaysServedWhileOneEntryIsVisible(t *testing.T) {
	s := proxyingServer(t)
	const deb = "pool/main/h/hi/hi_1.2.0_amd64.deb"
	for _, v := range []string{"1.2.0", "1.2.0+jammy"} {
		addVersion(t, s, manifest.TypeApt, "hi", manifest.VersionEntry{Version: v,
			Metadata: map[string]string{"Architecture": "amd64", "_pool_path": deb}})
	}
	putObject(t, s, manifest.TypeApt, manifest.AptKey(deb), "deb")
	s.rebuildAptSnapshot(t.Context())
	setHidden(t, s, manifest.TypeApt, "hi", "1.2.0")
	wantServed(t, s, "/apt/"+deb)
	setHidden(t, s, manifest.TypeApt, "hi", "1.2.0", "1.2.0+jammy")
	wantHidden(t, s, "/apt/"+deb)
}

// A restarted server answers pool requests before its first index build ends.
func TestHiddenDebIsRefusedBeforeTheFirstSnapshot(t *testing.T) {
	s := proxyingServer(t)
	const deb = "pool/main/h/hi/hi_1.2.0_amd64.deb"
	addVersion(t, s, manifest.TypeApt, "hi-src", manifest.VersionEntry{Version: "1.2.0", Hidden: true,
		Metadata: map[string]string{"Architecture": "amd64", "_pool_path": deb}})
	putObject(t, s, manifest.TypeApt, manifest.AptKey(deb), "deb")
	s.aptSnap.Store(nil)
	wantHidden(t, s, "/apt/"+deb)
}

func TestHiddenNamespacedBinaryIsRefused(t *testing.T) {
	for _, mode := range []string{config.UpstreamModeOpen, config.UpstreamModeCatalog} {
		t.Run(mode, func(t *testing.T) {
			s, up := proxyingServer(t), newRecordingUpstream(t)
			up.route("/tool/2.0/tool.tar.gz", "bytes")
			s.cfg.BinaryUpstreams = map[string]config.BinaryUpstream{"vendor": {URL: up.ts.URL + "/", Mode: mode}}
			const name = "vendor/tool/2.0/tool.tar.gz"
			addVersion(t, s, manifest.TypeBinary, name, manifest.VersionEntry{Version: "2.0", Mode: manifest.ModeProxy})
			setHidden(t, s, manifest.TypeBinary, name, "2.0")
			wantHidden(t, s, "/binaries/"+name)
			if len(up.paths()) != 0 {
				t.Errorf("upstream saw %v, want nothing", up.paths())
			}
			setHidden(t, s, manifest.TypeBinary, name)
			wantServed(t, s, "/binaries/"+name)
		})
	}
}

func TestHiddenRepositoryIsRefusedToAClone(t *testing.T) {
	s := newGitServer(t, newGitUpstream(t))
	const ns = "corp"
	name := gitPkgName(ns, gitTestRepo)
	addVersion(t, s, manifest.TypeGit, name, manifest.VersionEntry{Version: "main", Ref: "main"})
	setHidden(t, s, manifest.TypeGit, name, "main")
	rec := gitInfoRefs(t, s, ns, gitTestRepo)
	if rec.Code != http.StatusNotFound {
		t.Fatalf("clone of a hidden repository = %d %q, want 404", rec.Code, rec.Body.String())
	}
	refusalIncident(t, rec.Header(), checkHidden)
	setHidden(t, s, manifest.TypeGit, name)
	if rec := gitInfoRefs(t, s, ns, gitTestRepo); rec.Code != http.StatusOK {
		t.Errorf("clone after unhiding = %d %q, want 200", rec.Code, rec.Body.String())
	}
}
