package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/ravinald/bodega/internal/manifest"
)

// releasesOf collects version -> releases from a decoded manifest.
func releasesOf(t *testing.T, pm map[string]any) map[string][]string {
	t.Helper()
	out := map[string][]string{}
	for _, v := range pm["versions"].([]any) {
		ve := v.(map[string]any)
		var rels []string
		if raw, ok := ve["releases"].([]any); ok {
			for _, r := range raw {
				rels = append(rels, r.(string))
			}
		}
		key, _ := ve["version"].(string)
		if key == "" {
			key, _ = ve["ref"].(string)
		}
		out[key] = rels
	}
	return out
}

func TestPackageReadRoutesCarryAptReleases(t *testing.T) {
	s := hostedServer(t)
	s.cfg.AptCodename = "trixie"
	addVersion(t, s, manifest.TypeApt, "curl", manifest.VersionEntry{Version: "8.5", Suites: []string{"noble-updates", "jammy-security", "noble"}})
	addVersion(t, s, manifest.TypeApt, "curl", manifest.VersionEntry{Version: "7.81", CaptureSuite: "jammy"})
	addVersion(t, s, manifest.TypeApt, "curl", manifest.VersionEntry{Version: "9.0"})
	addVersion(t, s, manifest.TypeNpm, "left-pad", manifest.VersionEntry{Version: "1.0.0"})
	addVersion(t, s, manifest.TypeGit, "repo", manifest.VersionEntry{Ref: "v1", URL: "https://example.com/repo.git"})
	want := map[string][]string{"8.5": {"jammy", "noble"}, "7.81": {"jammy"}, "9.0": {"trixie"}}

	check := func(route string, pm map[string]any) {
		t.Helper()
		got := releasesOf(t, pm)
		for v, rels := range got {
			if w, ok := want[v]; ok && !slices.Equal(rels, w) {
				t.Errorf("%s: apt curl %s releases = %q, want %q", route, v, rels, w)
			}
		}
	}
	get := func(path string) string {
		t.Helper()
		code, body := getStatusAndBody(t, s, path)
		if code != http.StatusOK {
			t.Fatalf("GET %s: %d %s", path, code, body)
		}
		return body
	}

	var envelope map[string][]map[string]any
	for _, path := range []string{"/api/v1/packages", "/api/v1/packages?summary=true"} {
		if err := json.Unmarshal([]byte(get(path)), &envelope); err != nil {
			t.Fatal(err)
		}
		if len(envelope[manifest.TypeApt]) != 1 || len(releasesOf(t, envelope[manifest.TypeApt][0])) != 3 {
			t.Fatalf("%s apt = %v, want curl with three versions", path, envelope[manifest.TypeApt])
		}
		check(path, envelope[manifest.TypeApt][0])
		for typ, pkgs := range envelope {
			if typ == manifest.TypeApt {
				continue
			}
			for _, pm := range pkgs {
				for v, rels := range releasesOf(t, pm) {
					if rels != nil {
						t.Errorf("%s: %s %v carries releases %q", path, typ, v, rels)
					}
				}
			}
		}
	}

	var byType []map[string]any
	if err := json.Unmarshal([]byte(get("/api/v1/packages/apt")), &byType); err != nil {
		t.Fatal(err)
	}
	check("/api/v1/packages/apt", byType[0])
	check("/api/v1/packages/apt/curl", decodeJSON(t, get("/api/v1/packages/apt/curl")))
	scoped := decodeJSON(t, get("/api/v1/packages/apt/curl/8.5"))
	if got := releasesOf(t, scoped)["8.5"]; !slices.Equal(got, want["8.5"]) {
		t.Errorf("version route: releases = %q, want %q", got, want["8.5"])
	}

	// Every other type's response is the bytes it was before releases existed:
	// the public manifest, encoded by writeJSON, with nothing added.
	for _, typ := range []string{manifest.TypeNpm, manifest.TypeGit} {
		rec := httptest.NewRecorder()
		writeJSON(rec, http.StatusOK, loadPublicPackages(t.Context(), s.store, typ, []byte(s.pepper)))
		if got := get("/api/v1/packages/" + typ); got != rec.Body.String() {
			t.Errorf("/api/v1/packages/%s changed:\n got %s\nwant %s", typ, got, rec.Body.String())
		}
		if body := get("/api/v1/packages/" + typ + "/" + map[string]string{manifest.TypeNpm: "left-pad", manifest.TypeGit: "repo"}[typ]); strings.Contains(body, `"releases"`) {
			t.Errorf("%s package route carries releases: %s", typ, body)
		}
	}
}

// pocketStrip matches the forms a page computing releases itself would take:
// a regexp anchored on a pocket, an endsWith test for one, or a replace of one.
var pocketStrip = regexp.MustCompile(`-\(?(?:updates|security|backports|proposed)(?:\|(?:updates|security|backports|proposed))*\)?\$|endsWith\(\s*['"]-(?:updates|security|backports|proposed)|replace\([^)]*-(?:updates|security|backports|proposed)|(?:slice|substring|substr)\([^)]*(?:pocket|suffix)`)

// The release rule lives in manifest.VersionEntry.AptReleases and reaches the
// page as releases. A page that strips a pocket itself keeps a second copy of
// the rule, which drifts the first time the server's changes.
func TestWebPageDoesNotStripPocketSuffixes(t *testing.T) {
	raw, err := os.ReadFile("web/index.html")
	if err != nil {
		t.Fatalf("read web/index.html: %v", err)
	}
	if m := pocketStrip.FindAllString(string(raw), -1); len(m) > 0 {
		t.Errorf("web/index.html strips a pocket suffix itself (%q); group on the releases the server sends instead", m)
	}
	for _, bad := range []string{`s.replace(/-(updates|security|backports|proposed)$/, '')`, `if (s.endsWith('-updates'))`, `/-updates$/`} {
		if !pocketStrip.MatchString(bad) {
			t.Errorf("pocketStrip misses %q", bad)
		}
	}

	// And by behavior: the server's releases deliberately disagree with what
	// stripping the suites would give, so a page deriving its own answer
	// files openssl under focal instead of zesty.
	out := runScript(t, releaseTreeProbe, "HARNESS_HASH=", "HARNESS_CANNED="+releaseCanned(t))
	var got struct{ All []string }
	if err := json.Unmarshal(out, &got); err != nil {
		t.Fatalf("decode %q: %v", out, err)
	}
	if !slices.Contains(got.All, "release zesty (1)") || slices.Contains(got.All, "release focal (1)") {
		t.Errorf("apt release rows = %q, want zesty from releases and no focal from the suites", got.All)
	}
}

func releaseCanned(t *testing.T) string {
	t.Helper()
	v := func(version string, suites, releases []string) map[string]any {
		return map[string]any{"version": version, "suites": suites, "releases": releases}
	}
	canned, err := json.Marshal(map[string]any{
		"/api/v1/status": map[string]any{"entry_count": map[string]int{"apt": 2, "npm": 1}},
		"/api/v1/packages": map[string]any{
			"apt": []map[string]any{
				{"name": "curl", "type": "apt", "versions": []any{
					map[string]any{"version": "7.81", "capture_suite": "jammy", "releases": []string{"jammy"}},
					v("8.5", []string{"noble-updates"}, []string{"noble"}),
					v("8.6", []string{"jammy-updates", "noble"}, []string{"jammy", "noble"}),
				}},
				{"name": "openssl", "type": "apt", "versions": []any{v("3.0", []string{"focal-security"}, []string{"zesty"})}},
			},
			"npm": []map[string]any{{"name": "left-pad", "type": "npm", "versions": []any{map[string]any{"version": "1.0.0"}}}},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	return string(canned)
}

// releaseTreeProbe expands the whole tree, then applies release filters, and
// reports each state's rows as "kind label" lines, and where links land.
const releaseTreeProbe = `
(async () => {
  await init();
  const rows = () => {
    const out = [];
    for (const g of document.getElementById('tree').childNodes) {
      for (const c of g.childNodes) {
        const h = c._html;
        const title = (h.match(/title="([^"]*)"/) || [])[1] || (h.match(/<span>([^<]*)<\/span><span class="count">/) || [])[1];
        const count = (h.match(/class="count">\((\d+)\)/) || [])[1];
        const kind = c.className.includes('release-header') ? 'release' : c.className.startsWith('group-header') ? (c.style.paddingLeft ? 'pkg' : 'type') : 'version';
        out.push(kind + ' ' + title + (count !== undefined && kind !== 'version' ? ' (' + count + ')' : ''));
      }
    }
    return out;
  };
  const indents = () => {
    const out = [];
    for (const g of document.getElementById('tree').childNodes) for (const c of g.childNodes) out.push(c.style.paddingLeft || '0');
    return out;
  };
  const res = {};
  expandAll();
  res.all = rows();
  res.allIndents = indents();
  setFilter('release:jammy');
  res.jammy = rows();
  setFilter('release:noble 8.5');
  res.nobleName = rows();
  setFilter('');
  collapseAll();
  const links = {};
  for (const [t, n, v] of [['apt','curl','8.6'], ['apt','curl','8.5'], ['apt','curl',''], ['apt','openssl','3.0'], ['npm','left-pad','1.0.0']]) {
    collapseAll();
    openEntry(t, n, v);
    links[t + '/' + n + (v ? '/' + v : '')] = {selected: selectedKey, groups: Array.from(expandedGroups).sort(), pkgs: Array.from(expandedPkgs).sort(), hash: location.hash};
  }
  res.links = links;
  console.log(JSON.stringify(res));
})().catch(e => { console.error(e); process.exit(1); });
`

type releaseLink struct {
	Selected string
	Groups   []string
	Pkgs     []string
	Hash     string
}

type releaseTree struct {
	All, AllIndents, Jammy, NobleName []string
	Links                             map[string]releaseLink
}

// TestWebTreeGroupsAptByRelease drives the page's own tree code: apt expands
// to release, then package, then version; a version in two releases is under
// both; release:{name} leaves one release, alone and beside a name; links
// open under the first release by name; npm keeps its shape.
func TestWebTreeGroupsAptByRelease(t *testing.T) {
	out := runScript(t, releaseTreeProbe, "HARNESS_HASH=", "HARNESS_CANNED="+releaseCanned(t))
	var got releaseTree
	if err := json.Unmarshal(out, &got); err != nil {
		t.Fatalf("decode %q: %v", out, err)
	}

	wantAll := []string{
		"type apt/ (4)",
		"release jammy (1)", "pkg curl (2)", "version 7.81", "version 8.6",
		"release noble (1)", "pkg curl (2)", "version 8.5", "version 8.6",
		"release zesty (1)", "pkg openssl (1)", "version 3.0",
		"type npm/ (1)", "pkg left-pad (1)", "version 1.0.0",
	}
	if !slices.Equal(got.All, wantAll) {
		t.Errorf("expanded tree =\n%q\nwant\n%q", got.All, wantAll)
	}
	wantIndents := []string{"0", "24px", "48px", "72px", "72px", "24px", "48px", "72px", "72px", "24px", "48px", "72px", "0", "24px", "48px"}
	if !slices.Equal(got.AllIndents, wantIndents) {
		t.Errorf("indents = %q, want %q", got.AllIndents, wantIndents)
	}

	wantJammy := []string{"type apt/ (2)", "release jammy (1)", "pkg curl (2)", "version 7.81", "version 8.6", "type npm/ (0)"}
	if !slices.Equal(got.Jammy, wantJammy) {
		t.Errorf("release:jammy tree = %q, want %q", got.Jammy, wantJammy)
	}
	wantNoble := []string{"type apt/ (1)", "release noble (1)", "pkg curl (1)", "version 8.5", "type npm/ (0)"}
	if !slices.Equal(got.NobleName, wantNoble) {
		t.Errorf("release:noble 8.5 tree = %q, want %q", got.NobleName, wantNoble)
	}

	wantLinks := map[string]releaseLink{
		"apt/curl/8.6":       {Selected: "apt@jammy/curl/8.6", Groups: []string{"apt", "apt@jammy"}, Pkgs: []string{"apt@jammy/curl"}},
		"apt/curl/8.5":       {Selected: "apt@noble/curl/8.5", Groups: []string{"apt", "apt@noble"}, Pkgs: []string{"apt@noble/curl"}},
		"apt/curl":           {Selected: "apt@jammy/curl", Groups: []string{"apt", "apt@jammy"}, Pkgs: []string{"apt@jammy/curl"}},
		"apt/openssl/3.0":    {Selected: "apt@zesty/openssl/3.0", Groups: []string{"apt", "apt@zesty"}, Pkgs: []string{"apt@zesty/openssl"}},
		"npm/left-pad/1.0.0": {Selected: "npm/left-pad/1.0.0", Groups: []string{"npm"}, Pkgs: []string{"npm/left-pad"}},
	}
	for k, w := range wantLinks {
		g := got.Links[k]
		if g.Selected != w.Selected || !slices.Equal(g.Groups, w.Groups) || !slices.Equal(g.Pkgs, w.Pkgs) {
			t.Errorf("open %s = %+v, want %+v", k, g, w)
		}
		// The hash a link writes is unchanged: type/name[/version].
		if want := strings.ReplaceAll(k, "/", "%2F"); g.Hash != want {
			t.Errorf("open %s wrote hash %q, want %q", k, g.Hash, want)
		}
	}
}

// A #type/name/version permalink, the form bookmarks already hold, opens an
// apt version under its first release by name.
func TestWebPermalinkOpensAptUnderItsRelease(t *testing.T) {
	for hash, want := range map[string]string{
		"apt/curl/8.6":       "apt@jammy/curl/8.6",
		"apt/curl":           "apt@jammy/curl",
		"apt/openssl/3.0":    "apt@zesty/openssl/3.0",
		"npm/left-pad/1.0.0": "npm/left-pad/1.0.0",
	} {
		out := runScript(t, permalinkProbe, "HARNESS_HASH=#"+strings.ReplaceAll(hash, "/", "%2F"), "HARNESS_CANNED="+releaseCanned(t))
		var got struct{ Selected string }
		if err := json.Unmarshal(out, &got); err != nil {
			t.Fatalf("decode %q: %v", out, err)
		}
		if got.Selected != want {
			t.Errorf("#%s selected %q, want %q", hash, got.Selected, want)
		}
	}
}

// usage.md states the release rule once, under TUI, and both browsers'
// descriptions point at it and name the release: term.
func TestUsageDocumentsAptReleases(t *testing.T) {
	raw, err := os.ReadFile("../../docs/usage.md")
	if err != nil {
		t.Fatalf("read usage.md: %v", err)
	}
	doc := string(raw)
	_, tui, ok := strings.Cut(doc, "\n## TUI\n")
	if !ok {
		t.Fatal("usage.md has no ## TUI section")
	}
	tui, _, _ = strings.Cut(tui, "\n## ")
	_, section, ok := strings.Cut(tui, "\n### Apt releases\n")
	if !ok {
		t.Fatal("usage.md's TUI section has no ### Apt releases subsection")
	}
	section, _, _ = strings.Cut(section, "\n### ")
	for _, want := range []string{"`-updates`, `-security`, `-backports`, `-proposed`", "`capture_suite`", "default suite", "`releases`", "`release:{name}`", "first by name"} {
		if !strings.Contains(section, want) {
			t.Errorf("### Apt releases does not say %q", want)
		}
	}
	if n := strings.Count(doc, "with a pocket suffix (`-updates`, `-security`, `-backports`, `-proposed`) removed"); n != 1 {
		t.Errorf("usage.md states the pocket rule %d times, want once", n)
	}
	_, sources, ok := strings.Cut(tui, "- **Sources**")
	if !ok {
		t.Fatal("the TUI section has no Sources bullet")
	}
	sources, _, _ = strings.Cut(sources, "\n- **")
	if !strings.Contains(sources, "(#apt-releases)") || !strings.Contains(sources, "`release:{name}`") {
		t.Errorf("the TUI Sources bullet does not name the release level and term: %s", sources)
	}
	_, web, _ := strings.Cut(doc, "\nThe filter box takes space-separated terms")
	web, _, _ = strings.Cut(web, "\n\n")
	if !strings.Contains(web, "`release:{name}`") || !strings.Contains(web, "(#apt-releases)") {
		t.Errorf("the web filter paragraph does not document release:{name}: %s", web)
	}
}
