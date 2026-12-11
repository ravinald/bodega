package server

import (
	"encoding/json"
	"maps"
	"net/http"
	"net/http/httptest"
	"os"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/ravinald/bodega/internal/config"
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

// TestPackageReadRoutesCarryAptReleaseVersions records mirrored Releases the
// way a client's dists read does, then reads the version of each release back
// from every package read route: noble's own Release carries Version: 24.04;
// jammy's carries none; a vendor archive's noble suite, filed under the same
// release name, never speaks for noble; an older noble Release recorded later
// does not replace the newer one's version.
func TestPackageReadRoutesCarryAptReleaseVersions(t *testing.T) {
	s := hostedServer(t)
	if s.auditDB == nil {
		t.Fatal("hostedServer opened no audit database")
	}
	s.cfg.AptCodename = "trixie"
	ctx := t.Context()
	release := func(codename, date string, fields ...string) {
		t.Helper()
		body := "Date: " + date + "\nSuite: " + codename + "\n" + strings.Join(fields, "\n") + "\nSHA256:\n"
		s.observeAptMirrorDists(ctx, codename, "Release", []byte(body))
	}
	release("noble", "Thu, 25 Apr 2024 15:10:33 UTC", "Origin: Ubuntu", "Label: Ubuntu", "Version: 24.04")
	release("noble-updates", "Wed, 10 Dec 2026 06:00:00 UTC", "Origin: Ubuntu", "Label: Ubuntu", "Version: 24.04")
	release("noble", "Thu, 12 Oct 2023 15:10:33 UTC", "Label: Ubuntu", "Version: 23.10")
	release("jammy", "Thu, 21 Apr 2022 17:16:08 UTC", "Origin: Ubuntu", "Label: Ubuntu")
	release("docker/noble", "Mon, 01 Dec 2026 00:00:00 UTC", "Origin: Docker", "Label: Docker CE", "Version: 9")

	addVersion(t, s, manifest.TypeApt, "curl", manifest.VersionEntry{Version: "8.5", Suites: []string{"noble-updates"}})
	addVersion(t, s, manifest.TypeApt, "curl", manifest.VersionEntry{Version: "7.81", CaptureSuite: "jammy"})
	addVersion(t, s, manifest.TypeApt, "curl", manifest.VersionEntry{Version: "8.6", CaptureSuite: "noble-security"})
	addVersion(t, s, manifest.TypeApt, "curl", manifest.VersionEntry{Version: "9.0"})

	noble := map[string]any{"version": "24.04", "label": "Ubuntu"}
	want := map[string]map[string]any{
		"8.5":  {"noble": noble},
		"7.81": nil,
		"8.6":  {"noble": noble, "noble-security": noble},
		"9.0":  nil,
	}
	versionsOf := func(route string, pm map[string]any) {
		t.Helper()
		seen := 0
		for _, v := range pm["versions"].([]any) {
			ve := v.(map[string]any)
			w, ok := want[ve["version"].(string)]
			if !ok {
				continue
			}
			seen++
			got, present := ve["release_versions"].(map[string]any)
			if w == nil {
				if present {
					t.Errorf("%s: curl %s release_versions = %v, want none", route, ve["version"], got)
				}
				continue
			}
			gj, _ := json.Marshal(got)
			wj, _ := json.Marshal(w)
			if string(gj) != string(wj) {
				t.Errorf("%s: curl %s release_versions = %s, want %s", route, ve["version"], gj, wj)
			}
		}
		if seen == 0 {
			t.Errorf("%s: no curl version in the response", route)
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
	for _, path := range []string{"/api/v1/packages", "/api/v1/packages?summary=true"} {
		var envelope map[string][]map[string]any
		if err := json.Unmarshal([]byte(get(path)), &envelope); err != nil {
			t.Fatal(err)
		}
		versionsOf(path, envelope[manifest.TypeApt][0])
	}
	var byType []map[string]any
	if err := json.Unmarshal([]byte(get("/api/v1/packages/apt")), &byType); err != nil {
		t.Fatal(err)
	}
	versionsOf("/api/v1/packages/apt", byType[0])
	versionsOf("/api/v1/packages/apt/curl", decodeJSON(t, get("/api/v1/packages/apt/curl")))
	versionsOf("/api/v1/packages/apt/curl/8.6", decodeJSON(t, get("/api/v1/packages/apt/curl/8.6")))

	// The version is derived on read, never stored.
	pm, err := s.store.GetPackage(ctx, manifest.TypeApt, "curl")
	if err != nil {
		t.Fatal(err)
	}
	for _, ve := range pm.Versions {
		if ve.ReleaseVersions != nil {
			t.Errorf("stored curl %s carries release_versions %v", ve.Version, ve.ReleaseVersions)
		}
	}
}

// The vendor archive's suite decides nothing while the distribution's own
// codename carries a version, nor while its own disagrees with another's.
func TestAptReleaseVersionsByReleaseRanksTheDistributionFirst(t *testing.T) {
	v := func(version, label string) manifest.AptReleaseVersion {
		return manifest.AptReleaseVersion{Version: version, Label: label}
	}
	got := manifest.AptReleaseVersionsByRelease(map[string]manifest.AptReleaseVersion{
		"noble":           v("24.04", "Ubuntu"),
		"noble-updates":   v("24.04", "Ubuntu"),
		"docker/noble":    v("9", "Docker CE"),
		"jammy-security":  v("22.04", "Ubuntu"),
		"docker/bookworm": v("1", "Docker CE"),
		"pgdg/bookworm":   v("2", "PGDG"),
		"debian/trixie":   v("13.2", "Debian"),
		"sid":             v("", "Debian"),
	}, nil)
	want := map[string]manifest.AptReleaseVersion{
		"noble":  v("24.04", "Ubuntu"),
		"jammy":  v("22.04", "Ubuntu"),
		"trixie": v("13.2", "Debian"),
	}
	if len(got) != len(want) {
		t.Errorf("releases = %v, want %v", got, want)
	}
	for rel, w := range want {
		if got[rel] != w {
			t.Errorf("%s = %+v, want %+v", rel, got[rel], w)
		}
	}
}

// releaseVersionProbe expands the tree and reports each apt release header's
// markup, the curl version table, the capture page of host web, and the tree
// left by release:noble and by release:24.04.
const releaseVersionProbe = `
(async () => {
  await init();
  expandAll();
  const headers = [];
  for (const g of document.getElementById('tree').childNodes)
    for (const c of g.childNodes) if (c.className.includes('release-header')) headers.push(c._html);
  const table = versionTableHtml('apt', 'curl');
  showHost('web');
  const host = document.getElementById('detail')._html;
  const count = () => {
    let n = 0;
    for (const g of document.getElementById('tree').childNodes)
      for (const c of g.childNodes) if (c.className.includes('release-header')) n++;
    return n;
  };
  setFilter('release:noble');
  const byName = count();
  setFilter('release:24.04');
  const byVersion = count();
  console.log(JSON.stringify({headers, table, host, byName, byVersion}));
})().catch(e => { console.error(e); process.exit(1); });
`

// TestWebShowsAptReleaseVersions drives the page's own code over a catalog in
// which noble carries release_versions and jammy does not: the tree header,
// the version table's Release column and the capture table's Release column
// read "noble 24.04" and bare "jammy", the header's title is the Release's
// Label and Version, and release: still matches the name alone.
func TestWebShowsAptReleaseVersions(t *testing.T) {
	noble := map[string]any{"version": "24.04", "label": "Ubuntu"}
	v := func(version, capture string, releases []string, rv map[string]any) map[string]any {
		e := map[string]any{"version": version, "releases": releases, "metadata": map[string]string{"_origin": "web"}}
		if capture != "" {
			e["capture_suite"] = capture
		}
		if rv != nil {
			e["release_versions"] = rv
		}
		return e
	}
	canned, err := json.Marshal(map[string]any{
		"/api/v1/auth/session": adminSession,
		"/api/v1/status":       map[string]any{"entry_count": map[string]int{"apt": 1}},
		"/api/v1/packages": map[string]any{"apt": []map[string]any{{"name": "curl", "type": "apt", "versions": []any{
			v("8.5", "noble-updates", []string{"noble"}, map[string]any{"noble": noble, "noble-updates": noble}),
			v("7.81", "jammy", []string{"jammy"}, nil),
		}}}},
	})
	if err != nil {
		t.Fatal(err)
	}
	out := runScript(t, releaseVersionProbe, "HARNESS_HASH=", "HARNESS_CANNED="+string(canned))
	var got struct {
		Headers           []string
		Table, Host       string
		ByName, ByVersion int
	}
	if err := json.Unmarshal(out, &got); err != nil {
		t.Fatalf("decode %q: %v", out, err)
	}
	if len(got.Headers) != 2 {
		t.Fatalf("release headers = %q, want jammy and noble", got.Headers)
	}
	if h := got.Headers[0]; !strings.Contains(h, `title="jammy">jammy</span>`) {
		t.Errorf("jammy header = %q, want the bare name in text and title", h)
	}
	if h := got.Headers[1]; !strings.Contains(h, `title="Ubuntu 24.04">noble 24.04</span>`) {
		t.Errorf("noble header = %q, want text noble 24.04 titled Ubuntu 24.04", h)
	}
	for _, want := range []string{"<td>noble 24.04</td>", "<td>jammy</td>"} {
		if !strings.Contains(got.Table, want) {
			t.Errorf("version table lacks %q: %s", want, got.Table)
		}
	}
	for _, want := range []string{"<td>noble-updates 24.04</td>", "<td>jammy</td>"} {
		if !strings.Contains(got.Host, want) {
			t.Errorf("capture table lacks %q: %s", want, got.Host)
		}
	}
	if got.ByName != 1 || got.ByVersion != 0 {
		t.Errorf("release:noble left %d release headers and release:24.04 left %d, want 1 and 0", got.ByName, got.ByVersion)
	}
}

// usage.md's Apt releases section says where a release's version comes from,
// what shows without one, and that release: matches the name alone.
func TestUsageDocumentsAptReleaseVersions(t *testing.T) {
	raw, err := os.ReadFile("../../docs/usage.md")
	if err != nil {
		t.Fatalf("read usage.md: %v", err)
	}
	_, section, ok := strings.Cut(string(raw), "\n### Apt releases\n")
	if !ok {
		t.Fatal("usage.md has no ### Apt releases subsection")
	}
	section, _, _ = strings.Cut(section, "\n### ")
	for _, want := range []string{"`noble 24.04`", "`Version:` field of the release's own `Release` file", "bodega keeps no table of codenames", "shows its bare name", "`Ubuntu 24.04`", "`release_versions`", "matched against the name alone and never the version"} {
		if !strings.Contains(section, want) {
			t.Errorf("### Apt releases does not say %q", want)
		}
	}
}

func TestReviewF134UnversionedReleaseDoesNotBorrowVendorVersion(t *testing.T) {
	for _, mirrored := range []bool{false, true} {
		name := "generated"
		if mirrored {
			name = "mirrored_without_version"
		}
		t.Run(name, func(t *testing.T) {
			vendorRelease := "Origin: Google LLC\nLabel: Google\nSuite: stable\nCodename: stable\nVersion: 1.0\nDate: Fri, 11 Dec 2026 18:30:51 UTC\nArchitectures: amd64 arm64\nComponents: main\n"
			vendor := newFixtureArchive(t, map[string]string{"dists/stable/Release": vendorRelease})
			s := mirrorServer(t)
			s.cfg.AptUpstreams = map[string][]config.AptUpstream{
				"chrome/stable": {{URL: vendor.URL()}},
			}
			if mirrored {
				ownRelease := "Origin: Local archive\nLabel: Local archive\nSuite: stable\nCodename: stable\nDate: Thu, 10 Dec 2026 18:30:51 UTC\nArchitectures: amd64\nComponents: main\n"
				own := newFixtureArchive(t, map[string]string{"dists/stable/Release": ownRelease})
				s.cfg.AptUpstreams["stable"] = []config.AptUpstream{{URL: own.URL()}}
				if code, body := mirrorGet(t, s, "/apt/dists/stable/Release"); code != http.StatusOK {
					t.Fatalf("own Release: HTTP %d: %s", code, body)
				}
			} else {
				s.cfg.AptCodename = "stable"
				s.cfg.AptSuites = []string{"stable"}
			}
			addVersion(t, s, manifest.TypeApt, "curl", manifest.VersionEntry{Version: "1.0", CaptureSuite: "stable"})
			if code, body := mirrorGet(t, s, "/apt/chrome/dists/stable/Release"); code != http.StatusOK || string(body) != vendorRelease {
				t.Fatalf("vendor Release: HTTP %d: %s", code, body)
			}
			code, body := getStatusAndBody(t, s, "/api/v1/packages/apt/curl")
			if code != http.StatusOK {
				t.Fatalf("package read: HTTP %d: %s", code, body)
			}
			var got manifest.PackageManifest
			if err := json.Unmarshal([]byte(body), &got); err != nil {
				t.Fatal(err)
			}
			if len(got.Versions) != 1 || !slices.Equal(got.Versions[0].Releases, []string{"stable"}) {
				t.Fatalf("unexpected package response: %s", body)
			}
			if v, ok := got.Versions[0].ReleaseVersions["stable"]; ok {
				t.Errorf("stable release_versions = %+v; want absent: stable has no mirrored Version and chrome/stable is a different archive", v)
			}
		})
	}
}

// A release the default archive serves takes its version from the default
// archive alone: generated (stable), or mirrored without a Version: (jammy),
// it stays bare beside a vendor's versioned suite of the same name, and an
// unversioned codename is not overruled by its own versioned pocket (focal).
// A release only a named archive carries (trixie) keeps that archive's.
func TestAptReleaseVersionsByReleaseKeepsTheDefaultArchiveAuthoritative(t *testing.T) {
	v := func(version, label string) manifest.AptReleaseVersion {
		return manifest.AptReleaseVersion{Version: version, Label: label}
	}
	got := manifest.AptReleaseVersionsByRelease(map[string]manifest.AptReleaseVersion{
		"noble":         v("24.04", "Ubuntu"),
		"docker/noble":  v("9", "Docker CE"),
		"jammy":         v("", "Ubuntu"),
		"docker/jammy":  v("9", "Docker CE"),
		"chrome/stable": v("1.0", "Google"),
		"focal":         v("", "Ubuntu"),
		"focal-updates": v("20.04", "Ubuntu"),
		"debian/trixie": v("13.2", "Debian"),
		"local-updates": v("1", "Vendor"),
	}, []string{"stable", "local"})
	want := map[string]manifest.AptReleaseVersion{
		"noble":  v("24.04", "Ubuntu"),
		"trixie": v("13.2", "Debian"),
	}
	if len(got) != len(want) {
		t.Errorf("releases = %v, want %v", got, want)
	}
	for rel, w := range want {
		if got[rel] != w {
			t.Errorf("%s = %+v, want %+v", rel, got[rel], w)
		}
	}
}

// A default-archive codename whose Release has not been read leaves its
// release bare, neither borrowing a vendor's suite of the same name (stable)
// nor its own pocket's (noble beside noble-updates). A release only a named
// archive carries keeps that archive's (trixie).
func TestAptReleaseVersionsByReleaseWaitsForAnUnreadDefaultRelease(t *testing.T) {
	v := func(version, label string) manifest.AptReleaseVersion {
		return manifest.AptReleaseVersion{Version: version, Label: label}
	}
	byKey := map[string]manifest.AptReleaseVersion{
		"chrome/stable": v("1.0", "Google"),
		"noble-updates": v("24.04", "Ubuntu"),
		"debian/trixie": v("13.2", "Debian"),
	}
	defaultArchive := []string{"local", "noble", "noble-updates", "stable"}
	got := manifest.AptReleaseVersionsByRelease(byKey, defaultArchive)
	if want := map[string]manifest.AptReleaseVersion{"trixie": v("13.2", "Debian")}; !maps.Equal(got, want) {
		t.Errorf("before stable and noble are read: releases = %v, want %v", got, want)
	}
	byKey["stable"] = v("13.2", "Debian")
	byKey["noble"] = v("24.04", "Ubuntu")
	got = manifest.AptReleaseVersionsByRelease(byKey, defaultArchive)
	want := map[string]manifest.AptReleaseVersion{
		"stable": v("13.2", "Debian"),
		"noble":  v("24.04", "Ubuntu"),
		"trixie": v("13.2", "Debian"),
	}
	if !maps.Equal(got, want) {
		t.Errorf("after stable and noble are read: releases = %v, want %v", got, want)
	}
}

func TestReviewF134UnreadDefaultReleaseDoesNotBorrowVendorVersion(t *testing.T) {
	vendorRelease := "Origin: Google LLC\nLabel: Google\nSuite: stable\nCodename: stable\nVersion: 1.0\nDate: Fri, 11 Dec 2026 18:30:51 UTC\nArchitectures: amd64 arm64\nComponents: main\n"
	ownRelease := "Origin: Debian\nLabel: Debian\nSuite: stable\nCodename: trixie\nVersion: 13.2\nDate: Thu, 10 Dec 2026 18:30:51 UTC\nArchitectures: amd64\nComponents: main\n"
	vendor := newFixtureArchive(t, map[string]string{"dists/stable/Release": vendorRelease})
	own := newFixtureArchive(t, map[string]string{"dists/stable/Release": ownRelease})
	s := mirrorServer(t)
	s.cfg.AptUpstreams = map[string][]config.AptUpstream{
		"stable":        {{URL: own.URL()}},
		"chrome/stable": {{URL: vendor.URL()}},
	}
	addVersion(t, s, manifest.TypeApt, "curl", manifest.VersionEntry{Version: "1.0", CaptureSuite: "stable"})
	if code, body := mirrorGet(t, s, "/apt/chrome/dists/stable/Release"); code != http.StatusOK || string(body) != vendorRelease {
		t.Fatalf("vendor Release: HTTP %d: %s", code, body)
	}
	if got := own.count("dists/stable/Release"); got != 0 {
		t.Fatalf("default Release reads = %d, want 0", got)
	}
	for _, mirrored := range []bool{false, true} {
		if mirrored {
			if code, body := mirrorGet(t, s, "/apt/dists/stable/Release"); code != http.StatusOK || string(body) != ownRelease {
				t.Fatalf("default Release: HTTP %d: %s", code, body)
			}
		}
		code, body := getStatusAndBody(t, s, "/api/v1/packages/apt/curl")
		if code != http.StatusOK {
			t.Fatalf("package read: HTTP %d: %s", code, body)
		}
		var got manifest.PackageManifest
		if err := json.Unmarshal([]byte(body), &got); err != nil {
			t.Fatal(err)
		}
		if len(got.Versions) != 1 || !slices.Equal(got.Versions[0].Releases, []string{"stable"}) {
			t.Fatalf("unexpected package response: %s", body)
		}
		v, ok := got.Versions[0].ReleaseVersions["stable"]
		if !mirrored && ok {
			t.Errorf("before default Release is mirrored, stable release_versions = %+v; want absent, not chrome/stable's version", v)
		}
		if mirrored && (!ok || v.Version != "13.2" || v.Label != "Debian") {
			t.Errorf("after default Release is mirrored, stable release_versions = %+v; want Debian 13.2", v)
		}
	}
}

func TestReviewF134UnreadNamedReleaseDoesNotBorrowVendorVersion(t *testing.T) {
	vendorRelease := "Origin: Google LLC\nLabel: Google\nSuite: stable\nCodename: stable\nVersion: 1.0\nDate: Fri, 11 Dec 2026 18:30:51 UTC\nArchitectures: amd64 arm64\nComponents: main\n"
	ownRelease := "Origin: Debian\nLabel: Debian\nSuite: stable\nCodename: trixie\nVersion: 13.2\nDate: Thu, 10 Dec 2026 18:30:51 UTC\nArchitectures: amd64\nComponents: main\n"
	vendor := newFixtureArchive(t, map[string]string{"dists/stable/Release": vendorRelease})
	own := newFixtureArchive(t, map[string]string{"dists/stable/Release": ownRelease})
	s := mirrorServer(t)
	s.cfg.AptUpstreams = map[string][]config.AptUpstream{
		"stable":        {{URL: own.URL()}},
		"chrome/stable": {{URL: vendor.URL()}},
	}
	s.cfg.AptArchives = map[string][]string{"debian": {"stable"}}
	addVersion(t, s, manifest.TypeApt, "curl", manifest.VersionEntry{Version: "1.0", CaptureSuite: "stable"})
	if code, body := mirrorGet(t, s, "/apt/chrome/dists/stable/Release"); code != http.StatusOK || string(body) != vendorRelease {
		t.Fatalf("vendor Release: HTTP %d: %s", code, body)
	}
	if got := own.count("dists/stable/Release"); got != 0 {
		t.Fatalf("Debian Release reads = %d, want 0", got)
	}
	for _, mirrored := range []bool{false, true} {
		if mirrored {
			if code, body := mirrorGet(t, s, "/apt/debian/dists/stable/Release"); code != http.StatusOK || string(body) != ownRelease {
				t.Fatalf("Debian Release: HTTP %d: %s", code, body)
			}
		}
		code, body := getStatusAndBody(t, s, "/api/v1/packages/apt/curl")
		if code != http.StatusOK {
			t.Fatalf("package read: HTTP %d: %s", code, body)
		}
		var got manifest.PackageManifest
		if err := json.Unmarshal([]byte(body), &got); err != nil {
			t.Fatal(err)
		}
		if len(got.Versions) != 1 || !slices.Equal(got.Versions[0].Releases, []string{"stable"}) {
			t.Fatalf("unexpected package response: %s", body)
		}
		v, ok := got.Versions[0].ReleaseVersions["stable"]
		if !mirrored && ok {
			t.Errorf("before Debian Release is mirrored, stable release_versions = %+v; want absent, not chrome/stable's version", v)
		}
		if mirrored && (!ok || v.Version != "13.2" || v.Label != "Debian") {
			t.Errorf("after Debian Release is mirrored, stable release_versions = %+v; want Debian 13.2", v)
		}
	}
}

// Every served suite speaks for its release whether its Release has been read
// or not, in whichever archive it sits: a bare key apt_archives places in a
// named archive (stable) waits for its own Release exactly as a default one
// does, and a vendor suite still unread (docker/bookworm) keeps another
// vendor's same-named suite from deciding alone until both have been read.
func TestAptReleaseVersionsByReleaseServedSuitesWaitInEveryArchive(t *testing.T) {
	v := func(version, label string) manifest.AptReleaseVersion {
		return manifest.AptReleaseVersion{Version: version, Label: label}
	}
	served := []string{"chrome/stable", "docker/bookworm", "pgdg/bookworm", "stable"}
	byKey := map[string]manifest.AptReleaseVersion{
		"chrome/stable": v("1.0", "Google"),
		"pgdg/bookworm": v("2", "PGDG"),
	}
	if got := manifest.AptReleaseVersionsByRelease(byKey, served); len(got) != 0 {
		t.Errorf("before stable and docker/bookworm are read: releases = %v, want none", got)
	}
	byKey["stable"] = v("13.2", "Debian")
	byKey["docker/bookworm"] = v("2", "PGDG")
	got := manifest.AptReleaseVersionsByRelease(byKey, served)
	want := map[string]manifest.AptReleaseVersion{
		"stable":   v("13.2", "Debian"),
		"bookworm": v("2", "PGDG"),
	}
	if !maps.Equal(got, want) {
		t.Errorf("after both are read: releases = %v, want %v", got, want)
	}
}
