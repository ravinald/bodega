package server

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/ravinald/bodega/internal/audit"
	"github.com/ravinald/bodega/internal/config"
	"github.com/ravinald/bodega/internal/manifest"
	"github.com/ravinald/bodega/internal/policy"
)

// webIndex returns the embedded page as the server serves it. Nothing else in
// the tree reads the asset back, which is how a seven-type list shipped past a
// green gate: //go:embed compiles whatever is on disk without inspecting it.
func webIndex(t *testing.T) string {
	t.Helper()
	b, err := webFS.ReadFile("web/index.html")
	if err != nil {
		t.Fatalf("read embedded web/index.html: %v", err)
	}
	return string(b)
}

var (
	reTypeIcons = regexp.MustCompile(`(?s)const typeIcons = \{(.*?)\}`)
	reBarColors = regexp.MustCompile(`(?s)var barColors = \{(.*?)\}`)
	reObjectKey = regexp.MustCompile(`(\w+)\s*:`)
	reTypeRule  = regexp.MustCompile(`\.type-([a-z0-9_-]+)\s*\{`)
	// The .field .val rule, excluding its .yes/.no/.url modifiers.
	reFieldValRule = regexp.MustCompile(`(?s)\.field \.val\s*\{(.*?)\}`)
)

func objectKeys(t *testing.T, re *regexp.Regexp, src, what string) map[string]bool {
	t.Helper()
	m := re.FindStringSubmatch(src)
	if m == nil {
		t.Fatalf("web/index.html: no %s object literal found; the test's regexp and the page have drifted", what)
	}
	keys := map[string]bool{}
	for _, k := range reObjectKey.FindAllStringSubmatch(m[1], -1) {
		keys[k[1]] = true
	}
	return keys
}

// TestWebUICoversEveryKnownType pins the page's three presentation tables to
// manifest.AllTypes. Each named seven of eight, and each fails differently and
// quietly: typeIcons renders the string "undefined" for a type it has no
// letter for, barColors falls back to the accent color so every unnamed type
// shares one bar color, and a missing .type-<name> rule inherits whatever
// color surrounds it. Asserted against AllTypes rather than a list of this
// test's own, because a second list is the defect being fixed.
func TestWebUICoversEveryKnownType(t *testing.T) {
	src := webIndex(t)

	icons := objectKeys(t, reTypeIcons, src, "typeIcons")
	colors := objectKeys(t, reBarColors, src, "barColors")

	rules := map[string]bool{}
	for _, m := range reTypeRule.FindAllStringSubmatch(src, -1) {
		rules[m[1]] = true
	}
	if len(rules) == 0 {
		t.Fatal("web/index.html: no .type-<name> CSS rules found; the test's regexp and the page have drifted")
	}

	for _, typ := range manifest.AllTypes {
		t.Run(typ, func(t *testing.T) {
			if !icons[typ] {
				t.Errorf("typeIcons has no %q key, so the group header renders the string \"undefined\" as its icon", typ)
			}
			if !colors[typ] {
				t.Errorf("barColors has no %q key, so its dashboard bar falls back to the accent color it shares with every other unnamed type", typ)
			}
			if !rules[typ] {
				t.Errorf("no .type-%s CSS rule, so the icon inherits the surrounding color instead of its own", typ)
			}
		})
	}
}

// TestWebUIEnvelopesCarryCargo drives the page's own two inputs with a crate
// and an npm package stored. A Go test cannot run the page's JavaScript, so
// the assertion is on the envelopes it renders from: /api/v1/packages must
// carry the crate under a cargo key, entry_count must count it, and the sum
// the header renders must equal the total across the groups the render loop
// produces. That last equality is #280: the header summed entry_count over
// every type while the loop rendered a hand-maintained seven, so the count in
// the header exceeded the entries below it by exactly the crates.
func TestWebUIEnvelopesCarryCargo(t *testing.T) {
	s, _, _ := refreshTestServer(t)
	for typ, name := range map[string]string{manifest.TypeCargo: "time", manifest.TypeNpm: "left-pad"} {
		pm := &manifest.PackageManifest{
			ConfigVersion: manifest.CurrentConfigVersion,
			Name:          name,
			Type:          typ,
			Versions:      []manifest.VersionEntry{{Version: "1.0.0"}},
		}
		if err := s.store.SavePackage(t.Context(), pm); err != nil {
			t.Fatalf("seed %s/%s: %v", typ, name, err)
		}
	}

	ts := httptest.NewServer(s.Handler())
	defer ts.Close()

	get := func(path string, into any) {
		t.Helper()
		resp, err := http.Get(ts.URL + path)
		if err != nil {
			t.Fatalf("GET %s: %v", path, err)
		}
		defer func() { _ = resp.Body.Close() }()
		body, err := io.ReadAll(resp.Body)
		if err != nil {
			t.Fatalf("read %s: %v", path, err)
		}
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("GET %s: status = %d, want 200; body: %s", path, resp.StatusCode, body)
		}
		if err := json.Unmarshal(body, into); err != nil {
			t.Fatalf("decode %s: %v", path, err)
		}
	}

	var envelope map[string][]struct {
		Name string `json:"name"`
	}
	get("/api/v1/packages", &envelope)
	crates, ok := envelope["cargo"]
	if !ok {
		t.Fatal("GET /api/v1/packages: no cargo key, so the page has nothing to render the crate from")
	}
	if len(crates) != 1 || crates[0].Name != "time" {
		t.Errorf("GET /api/v1/packages: cargo = %+v, want the one stored crate", crates)
	}

	var status struct {
		EntryCount map[string]int `json:"entry_count"`
	}
	get("/api/v1/status", &status)
	if status.EntryCount["cargo"] != 1 {
		t.Errorf("GET /api/v1/status: entry_count[cargo] = %d, want 1", status.EntryCount["cargo"])
	}

	// Both sides here are package counts: entry_count is len(ListPackages),
	// and each /api/v1/packages value is the list the page groups by type. The
	// tree's own totals are version entries, a different quantity, asserted
	// against the rendered page in TestWebUIRendersEveryServedType. What #280
	// broke is membership, which is what the key check below catches.
	header := 0
	for typ, n := range status.EntryCount {
		header += n
		if _, ok := envelope[typ]; !ok {
			t.Errorf("entry_count counts %q, which /api/v1/packages has no key for, so the header counts a group the tree cannot render", typ)
		}
	}
	served := 0
	for _, pkgs := range envelope {
		served += len(pkgs)
	}
	if header != served {
		t.Errorf("entry_count totals %d packages against %d in /api/v1/packages; the header counts packages the page is never handed", header, served)
	}
}

// domStub is the smallest DOM the embedded page's script touches. It exists so
// the render loop and the permalink guard are asserted by running them rather
// than by matching their source, which is the only way a claim about what an
// operator sees in a browser is falsifiable.
const domStub = `
class El {
  constructor(tag) {
    this.tagName = tag; this.className = ''; this.style = { setProperty() {} }; this.childNodes = [];
    this.textContent = ''; this.title = ''; this.value = ''; this._html = '';
    this._attrs = {};
    const el = this;
    const names = () => el.className.split(/\s+/).filter(Boolean);
    this.classList = {
      contains(c) { return names().includes(c); },
      add(c) { if (!this.contains(c)) el.className = names().concat(c).join(' '); },
      remove(c) { el.className = names().filter(n => n !== c).join(' '); },
      toggle(c, force) {
        const on = force === undefined ? !this.contains(c) : !!force;
        if (on) this.add(c); else this.remove(c);
        return on;
      },
    };
  }
  get innerHTML() { return this._html; }
  set innerHTML(v) { this._html = v; if (v === '') this.childNodes = []; }
  appendChild(c) { this.childNodes.push(c); return c; }
  addEventListener() {}
  setAttribute(k, v) { this._attrs[k] = String(v); }
  getAttribute(k) { return k in this._attrs ? this._attrs[k] : null; }
  querySelector() { return null; }
  closest() { return null; }
  getBoundingClientRect() { return { left: 0, width: 300 }; }
}
const __els = {};
globalThis.document = {
  documentElement: new El('html'),
  body: new El('body'),
  getElementById(id) { return __els[id] || (__els[id] = new El('div')); },
  createElement(tag) { return new El(tag); },
  querySelector() { return new El('div'); },
  addEventListener() {},
  querySelectorAll() { return []; },
};
// HARNESS_STORAGE seeds localStorage from a JSON object, or makes every access
// throw when it is "refuse", as a browser blocking site data does.
globalThis.localStorage = (function() {
  const spec = process.env.HARNESS_STORAGE || '{}';
  if (spec === 'refuse') {
    const refuse = () => { throw new Error('SecurityError: storage refused'); };
    return { getItem: refuse, setItem: refuse };
  }
  const m = JSON.parse(spec);
  return { getItem(k) { return k in m ? m[k] : null; }, setItem(k, v) { m[k] = String(v); } };
})();
globalThis.window = { innerWidth: 1280, addEventListener() {} };
globalThis.location = { hash: process.env.HARNESS_HASH || '', origin: 'http://127.0.0.1', protocol: 'http:', reloads: 0, reload() { this.reloads++; } };
const __base = process.env.HARNESS_BASE;
const __canned = JSON.parse(process.env.HARNESS_CANNED || '{}');
const __realFetch = globalThis.fetch;
globalThis.fetch = async function(url) {
  if (__base) return __realFetch(__base + url);
  for (const path of Object.keys(__canned)) {
    if (url.startsWith(path)) return { ok: true, json: async () => __canned[path] };
  }
  return { ok: false, json: async () => null };
};
`

// harnessProbe runs after the page's own script, in its scope, so it can read
// the top-level `let` bindings the script never exports.
const harnessProbe = `
globalThis.__probe = async function() {
  await init();
  const tree = document.getElementById('tree');
  const groups = tree.childNodes.map(g => {
    const h = g.childNodes[0]._html;
    const type = (h.match(/<span>([^<]*)\/<\/span>/) || [])[1];
    const icon = (h.match(/<span class="icon type-([^"]*)">([^<]*)<\/span>/) || []);
    return { type: type, iconClass: icon[1], icon: icon[2], count: Number((h.match(/\((\d+)\)/) || [])[1]) };
  });
  await showDashboard();
  const bars = document.getElementById('detail')._html
    .split('dash-bar-row').slice(1)
    .map(s => ({ label: (s.match(/dash-bar-label">([^<]*)</) || [])[1], color: (s.match(/background:([^"]*)"/) || [])[1] }));
  return {
    groups: groups,
    bars: bars,
    statusText: document.getElementById('status-text').textContent,
    expandedGroups: Array.from(expandedGroups),
    renderTypes: renderTypes(Object.keys(allData || {})),
  };
};
__probe().then(r => console.log(JSON.stringify(r))).catch(e => { console.error(e); process.exit(1); });
`

type probeGroup struct {
	Type      string `json:"type"`
	IconClass string `json:"iconClass"`
	Icon      string `json:"icon"`
	Count     int    `json:"count"`
}

type probeResult struct {
	Groups []probeGroup `json:"groups"`
	Bars   []struct {
		Label string `json:"label"`
		Color string `json:"color"`
	} `json:"bars"`
	StatusText     string   `json:"statusText"`
	ExpandedGroups []string `json:"expandedGroups"`
	RenderTypes    []string `json:"renderTypes"`
}

// runPage evaluates the embedded page's script under domStub with the given
// hash fragment and canned envelopes, and reports what rendered.
func runPage(t *testing.T, hash string, canned map[string]any) probeResult {
	t.Helper()
	cannedJSON, err := json.Marshal(canned)
	if err != nil {
		t.Fatalf("marshal canned envelopes: %v", err)
	}
	out := runScript(t, harnessProbe, "HARNESS_HASH="+hash, "HARNESS_CANNED="+string(cannedJSON))
	var got probeResult
	if err := json.Unmarshal(out, &got); err != nil {
		t.Fatalf("decode probe output %q: %v", out, err)
	}
	return got
}

// runScript evaluates the embedded page's script under domStub, then probe in
// the same scope, and returns what probe printed.
func runScript(t *testing.T, probe string, env ...string) []byte {
	t.Helper()
	node, err := exec.LookPath("node")
	if err != nil {
		// A developer without node still gets the rest of the suite. CI is the
		// one place where a skip here would be indistinguishable from a pass,
		// so on a runner it is a failure: GitHub's ubuntu images ship node,
		// and the day one stops, this says so rather than going quiet.
		if os.Getenv("CI") != "" {
			t.Fatal("node not on PATH; the page's own JavaScript went unexercised on a CI runner")
		}
		t.Skip("node not on PATH; the page's own JavaScript cannot be executed here")
	}

	src := webIndex(t)
	start, end := strings.Index(src, "<script>"), strings.LastIndex(src, "</script>")
	if start < 0 || end < 0 {
		t.Fatal("web/index.html: no <script> block found")
	}
	script := src[start+len("<script>") : end]
	// The page calls init() on load. Dropping that call hands the harness the
	// only invocation, so nothing renders concurrently with the assertions.
	script = strings.Replace(script, "\ninit();\n", "\n", 1)

	path := filepath.Join(t.TempDir(), "page.cjs")
	if err := os.WriteFile(path, []byte(domStub+script+probe), 0o600); err != nil {
		t.Fatalf("write harness: %v", err)
	}

	cmd := exec.Command(node, path)
	cmd.Env = append(os.Environ(), env...)
	out, err := cmd.Output()
	if err != nil {
		stderr := ""
		if ee, ok := err.(*exec.ExitError); ok {
			stderr = string(ee.Stderr)
		}
		t.Fatalf("run page: %v\n%s", err, stderr)
	}
	return out
}

// staleDetailProbe selects packages in order, holding every fetch open, then
// answers them in the order given and reports what the detail pane shows.
// Each answer carries the index of the selection that asked for it, so a
// stale one is identifiable wherever it lands. The pane's elements persist
// across renders, as the one live element a real querySelector finds does.
const staleDetailProbe = `
const __d = document.getElementById('detail');
const __client = {innerHTML: ''}, __pre = {textContent: ''}, __copy = {};
__d.querySelector = s => ({'.client-config': __client, '.json-pre': __pre, '.copy-json': __copy})[s] || null;
const __pending = [];
globalThis.fetch = url => new Promise(resolve => __pending.push({url, resolve}));
const __answer = i => ({ok: true, json: async () => ({
  name: 'sel-' + i,
  client_config: [{label: 'Package URL', content: 'https://bodega.example.com/binaries/sel-' + i}],
})});
const __flush = () => new Promise(setImmediate);
(async () => {
  const names = JSON.parse(process.env.HARNESS_SELECT);
  const order = JSON.parse(process.env.HARNESS_ANSWER);
  names.forEach(n => showDetail('binary', {name: n}));
  for (const i of order) { __pending[i].resolve(__answer(i)); await __flush(); await __flush(); }
  console.log(JSON.stringify({client: __client.innerHTML, json: __pre.textContent, copy: __copy._jsonData || ''}));
})().catch(e => { console.error(e); process.exit(1); });
`

// TestShowDetailDropsStaleResponses drives showDetail with responses held open
// and answered out of order. The pane is reused across selections, so a late
// answer for a package the operator has left would put that package's
// download link and copy target under the current package's heading. A>B and
// A>B>A both, because a check keyed on the package name passes the first and
// fails the second.
func TestShowDetailDropsStaleResponses(t *testing.T) {
	cases := []struct {
		name   string
		picks  []string
		answer []int
		want   int
	}{
		{name: "older answers last", picks: []string{"a", "b"}, answer: []int{1, 0}, want: 1},
		{name: "older answers first", picks: []string{"a", "b"}, answer: []int{0, 1}, want: 1},
		{name: "return to the first", picks: []string{"a", "b", "a"}, answer: []int{2, 1, 0}, want: 2},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			sel, _ := json.Marshal(tc.picks)
			ans, _ := json.Marshal(tc.answer)
			out := runScript(t, staleDetailProbe, "HARNESS_SELECT="+string(sel), "HARNESS_ANSWER="+string(ans))
			var got struct{ Client, JSON, Copy string }
			if err := json.Unmarshal(out, &got); err != nil {
				t.Fatalf("decode probe output %q: %v", out, err)
			}
			want := fmt.Sprintf("sel-%d", tc.want)
			for field, v := range map[string]string{"client config": got.Client, "JSON pane": got.JSON, "JSON copy target": got.Copy} {
				if !strings.Contains(v, want) {
					t.Errorf("%s does not show the current selection %s: %q", field, want, v)
				}
				for i := range tc.picks {
					if other := fmt.Sprintf("sel-%d", i); i != tc.want && strings.Contains(v, other) {
						t.Errorf("%s carries stale answer %s: %q", field, other, v)
					}
				}
			}
		})
	}
}

// cannedEnvelopes builds the three responses the page fetches, one key per
// named type, in the shape the server emits. counts is packages per type, and
// package i of a type carries i+1 versions so that entry_count (packages) and
// the tree (version entries) come apart wherever a type holds more than one
// package. The second return is the version-entry total per type, so a caller
// asserts what the tree lists without restating that rule as a second list.
func cannedEnvelopes(counts map[string]int) (map[string]any, map[string]int) {
	packages := map[string]any{}
	entryCount := map[string]int{}
	byType := map[string]any{}
	entries := map[string]int{}
	for typ, n := range counts {
		pkgs := []any{}
		for i := 0; i < n; i++ {
			versions := []any{}
			for v := 0; v <= i; v++ {
				versions = append(versions, map[string]any{"version": fmt.Sprintf("%d.0.0", v+1)})
			}
			pkgs = append(pkgs, map[string]any{
				"name":     fmt.Sprintf("%s-pkg-%d", typ, i),
				"versions": versions,
			})
			entries[typ] += len(versions)
		}
		packages[typ] = pkgs
		entryCount[typ] = n
		byType[typ] = map[string]any{"packages": n}
	}
	return map[string]any{
		"/api/v1/packages": packages,
		"/api/v1/status":   map[string]any{"entry_count": entryCount},
		"/api/v1/metrics":  map[string]any{"global": map[string]any{}, "by_type": byType},
	}, entries
}

// TestWebUIRendersEveryServedType runs the page's script against an envelope
// carrying a type typeOrder does not name. The literal used to be the render
// set, so a crate the read API answered for was invisible in the browser.
func TestWebUIRendersEveryServedType(t *testing.T) {
	counts := map[string]int{"apt": 1, "npm": 1, "cargo": 1, "nuget": 2}
	canned, entries := cannedEnvelopes(counts)
	got := runPage(t, "", canned)

	rendered := map[string]probeGroup{}
	for _, g := range got.Groups {
		rendered[g.Type] = g
	}
	for _, typ := range []string{"apt", "npm", "cargo", "nuget"} {
		if _, ok := rendered[typ]; !ok {
			t.Errorf("no %q group rendered, though the server sent the key; groups: %+v", typ, got.Groups)
		}
	}
	if g := rendered["cargo"]; g.Icon != "C" || g.IconClass != "cargo" {
		t.Errorf("cargo group icon = %q class %q, want \"C\" and \"cargo\"", g.Icon, g.IconClass)
	}
	// A type with no icon row renders its first letter, never "undefined".
	if g := rendered["nuget"]; g.Icon != "N" {
		t.Errorf("nuget group icon = %q, want the fallback \"N\"", g.Icon)
	}

	// typeOrder decides order and never membership: the types it names lead,
	// the rest follow.
	if want := []string{"apt", "npm", "cargo", "nuget"}; !equalStrings(got.RenderTypes, want) {
		t.Errorf("render order = %v, want %v", got.RenderTypes, want)
	}

	// The header states both quantities: entry_count's package total, and a
	// version total the page sums from the same entriesForType the groups
	// render. The seed gives package i of a type i+1 versions, so the two
	// differ here (5 packages, 6 versions) and neither can stand in for the
	// other. The version half equals the tree total by construction, which is
	// why it is asserted rather than sampled: a header computed from
	// entry_count instead, or an entriesForType that stops at one version per
	// package, fails this. #280 broke membership, caught per type below.
	packages, treeEntries, total := 0, 0, 0
	for _, g := range got.Groups {
		total += g.Count
	}
	for typ, n := range counts {
		packages += n
		treeEntries += entries[typ]
		g, ok := rendered[typ]
		if !ok {
			continue // already reported as a group the server sent and the page dropped
		}
		if g.Count != entries[typ] {
			t.Errorf("%s group lists %d entries, want the %d versions the server sent", typ, g.Count, entries[typ])
		}
	}
	if want := fmt.Sprintf("%d packages, %d versions", packages, treeEntries); got.StatusText != want || total != treeEntries {
		t.Errorf("header %q over groups totalling %d entries, want %q over %d; either the header counts a quantity the tree does not list, or a group lists fewer entries than the server sent", got.StatusText, total, want, treeEntries)
	}

	bars := map[string]string{}
	for _, b := range got.Bars {
		bars[b.Label] = b.Color
	}
	if bars["cargo"] != "#d75fd7" {
		t.Errorf("cargo dashboard bar color = %q, want its own #d75fd7 rather than the shared fallback", bars["cargo"])
	}
	if _, ok := bars["nuget"]; !ok {
		t.Errorf("no nuget dashboard bar, though by_type carried it; bars: %v", bars)
	}
}

// TestWebUIRejectsUnservedPermalinkType feeds the permalink parser a type the
// server never sent. parts[0] reached expandedGroups unchecked and the group
// header interpolated it into innerHTML with no escaping; only the render loop
// being driven by a literal kept it off the page, and requirement 1 rewrote
// exactly that loop.
func TestWebUIRejectsUnservedPermalinkType(t *testing.T) {
	const payload = `<img src=x onerror=alert(1)>`
	canned, _ := cannedEnvelopes(map[string]int{"apt": 1, "cargo": 1})
	got := runPage(t, "#"+payload+"/pkg/1.0.0", canned)

	if len(got.ExpandedGroups) != 0 {
		t.Errorf("expandedGroups = %v, want empty: a permalink type the server never sent must not reach it", got.ExpandedGroups)
	}
	for _, g := range got.Groups {
		if strings.Contains(g.Type, "img") || strings.Contains(g.IconClass, "img") {
			t.Errorf("rendered a group for the permalink type: %+v", g)
		}
	}
	if want := []string{"apt", "cargo"}; !equalStrings(got.RenderTypes, want) {
		t.Errorf("render set = %v, want %v: the render set comes from the server and nowhere else", got.RenderTypes, want)
	}
}

func equalStrings(got, want []string) bool {
	if len(got) != len(want) {
		return false
	}
	for i := range got {
		if got[i] != want[i] {
			return false
		}
	}
	return true
}

// TestPackageRouteRendersClientConfigForEveryKnownType pins the field the web
// page renders to manifest.AllTypes. The page's own switch shipped with seven
// arms and fell through to "" for the eighth, and the page drops the row when
// there is nothing to show, so a crate's detail panel was the one panel of
// eight with nothing to copy. The switch is gone and the server renders every
// type through internal/clientconf; this holds it to answering for each one.
func TestPackageRouteRendersClientConfigForEveryKnownType(t *testing.T) {
	seeds := map[string]manifest.VersionEntry{
		manifest.TypeApt:       {Version: "1.0"},
		manifest.TypePypi:      {Version: "1.0"},
		manifest.TypeGomod:     {Version: "v1.0.0"},
		manifest.TypeNpm:       {Version: "1.0.0"},
		manifest.TypeHelm:      {Version: "1.0.0"},
		manifest.TypeGit:       {Ref: "v1.0.0"},
		manifest.TypeBinary:    {Version: "1.0.0", Filename: "tool"},
		manifest.TypeCargo:     {Version: "0.3.36"},
		manifest.TypeMaven:     {Version: "1.0.0"},
		manifest.TypeRubygems:  {Version: "3.1.8"},
		manifest.TypeComposer:  {Version: "v7.1.5"},
		manifest.TypeOCI:       {Version: "1.27"},
		manifest.TypeRpm:       {Version: "2:1.20.1-20.el9"},
		manifest.TypeFreeBSD:   {Version: "FreeBSD:14:amd64", URL: "https://pkg.freebsd.org/FreeBSD:14:amd64/latest"},
		manifest.TypeDistfiles: {},
	}
	s := hostedServer(t)
	for _, typ := range manifest.AllTypes {
		ve, ok := seeds[typ]
		if !ok {
			t.Fatalf("%s is in manifest.AllTypes with no seed here, so nothing asserts the page can render it", typ)
		}
		addVersion(t, s, typ, "pkg", ve)
	}
	for _, typ := range manifest.AllTypes {
		t.Run(typ, func(t *testing.T) {
			code, body := getStatusAndBody(t, s, "/api/v1/packages/"+typ+"/pkg")
			if code != http.StatusOK {
				t.Fatalf("read: %d %s", code, body)
			}
			files, _ := decodeJSON(t, body)["client_config"].([]any)
			if len(files) == 0 {
				t.Fatalf("client_config is empty for %s, so the detail panel drops the client row: %s", typ, body)
			}
			first := files[0].(map[string]any)
			if first["content"] == "" || first["label"] == "" {
				t.Errorf("client_config[0] for %s carries no content or no label: %v", typ, first)
			}
		})
	}

	// The version-scoped route is a manifest an operator copies back into
	// pkg import, and carries no client_config.
	code, body := getStatusAndBody(t, s, "/api/v1/packages/pypi/pkg/1.0")
	if code != http.StatusOK {
		t.Fatalf("read: %d %s", code, body)
	}
	if _, ok := decodeJSON(t, body)["client_config"]; ok {
		t.Errorf("the version-scoped manifest carries client_config: %s", body)
	}
}

// TestWebMultiLineClientInstructionWraps guards the CSS every client_config
// value depends on. Most are whole files, and .field .val shipped with no
// white-space declaration, so the browser collapsed cargo's stanza to a single
// line: the copy affordance handed over legal TOML while the text on screen
// was a parse error, which is the worse half to get wrong because retyping it
// is what docs/usage.md invites. text-align comes with it because #detail
// computes to center, which every one-line value in the pane's history hid.
func TestWebMultiLineClientInstructionWraps(t *testing.T) {
	src := webIndex(t)
	m := reFieldValRule.FindStringSubmatch(src)
	if m == nil {
		t.Fatal("web/index.html: no .field .val rule found; the test's regexp and the page have drifted")
	}
	decls := m[1]
	for _, want := range []string{"white-space: pre-wrap", "text-align: left"} {
		if !strings.Contains(decls, want) {
			t.Errorf(".field .val does not declare %q, so a client instruction carrying a newline renders as one line: {%s}", want, decls)
		}
	}
}

var reTreeNameRule = regexp.MustCompile(`(?s)\.tree-name\s*\{(.*?)\}`)

// A tree row is a flex container, and text-overflow on a flex container cuts
// nothing: the name span has to shrink and clip itself, or a long name such as
// github/mailcow/mailcow-dockerized runs past the panel edge.
func TestWebTreeNamesClipInsideTheirColumn(t *testing.T) {
	src := webIndex(t)
	m := reTreeNameRule.FindStringSubmatch(src)
	if m == nil {
		t.Fatal("web/index.html: no .tree-name rule found; the test's regexp and the page have drifted")
	}
	for _, want := range []string{"min-width: 0", "overflow: hidden", "text-overflow: ellipsis", "white-space: nowrap"} {
		if !strings.Contains(m[1], want) {
			t.Errorf(".tree-name does not declare %q: {%s}", want, m[1])
		}
	}
	// The apt release row, the package row and both version-row forms each
	// render the name through it, with the full text in title for the width
	// the panel cuts off.
	if n := strings.Count(src, `'<span class="tree-name`); n != 4 {
		t.Errorf("%d tree rows render a .tree-name span, want 4 (release row, package row, version row, wildcard version row)", n)
	}
	if n := strings.Count(src, `class="tree-name" title="' + escapeHtml(`) + strings.Count(src, `class="tree-name" style="color:var(--fg-dim)" title="' + escapeHtml(`); n != 4 {
		t.Errorf("%d .tree-name spans carry an escaped title, want 4", n)
	}
	for _, want := range []string{`role="separator"`, `aria-orientation="vertical"`, `tabindex="0"`, `width: var(--tree-width, 300px)`} {
		if !strings.Contains(src, want) {
			t.Errorf("web/index.html lacks %q, so the tree/detail separator cannot be dragged or reached by keyboard", want)
		}
	}
}

// adminSession is the session read of a browser signed in with a token
// holding admin. The page keeps a catalog's capture hosts only for such a
// reader, as the server sends them only to one.
var adminSession = map[string]any{"authenticated": true, "token_id": "t1", "scopes": "read,admin", "csrf": "c"}

// permalinkProbe loads the page under a hash and reports what it selected and
// what the detail pane says. A probe that resolved nothing used to leave the
// pane on its initial "Loading...", which is what a stuck page looks like.
const permalinkProbe = `
(async () => {
  await init();
  await new Promise(setImmediate);
  const d = document.getElementById('detail');
  console.log(JSON.stringify({selected: selectedKey, detail: d.textContent, html: d._html, hash: location.hash}));
})().catch(e => { console.error(e); process.exit(1); });
`

func TestWebPermalinkResolvesSlashedNames(t *testing.T) {
	packages := map[string]any{"git": []map[string]any{
		{"name": "github/mailcow/mailcow-dockerized", "type": "git", "versions": []any{}},
		{"name": "github/acme/tool", "type": "git", "versions": []map[string]any{{"ref": "v1.2.0"}, {"ref": "release/2.0"}}},
	}, "apt": []map[string]any{
		{"name": "curl", "type": "apt", "versions": []map[string]any{{"version": "8.5.0", "metadata": map[string]string{"_origin": "web"}}}},
	}}
	status := map[string]any{"entry_count": map[string]int{"git": 2, "apt": 1}}
	cases := []struct {
		hash, selected, detail string
	}{
		{"#git%2Fgithub%2Fmailcow%2Fmailcow-dockerized", "git/github/mailcow/mailcow-dockerized", ""},
		{"#git%2Fgithub%2Facme%2Ftool", "git/github/acme/tool", ""},
		{"#git%2Fgithub%2Facme%2Ftool%2Fv1.2.0", "git/github/acme/tool/v1.2.0", ""},
		{"#git%2Fgithub%2Facme%2Ftool%2Frelease%2F2.0", "git/github/acme/tool/release/2.0", ""},
		{"#git%2Fgithub%2Fnobody%2Fthere", "", "github/nobody/there, which this server does not hold"},
		{"#capture%3Aweb", "", "Captured from web"},
		// No version names db as its origin, which is also what a reader
		// without admin sees for every host: the read routes drop _origin.
		{"#capture%3Adb", "", "signed-in token holding admin"},
	}
	canned, err := json.Marshal(map[string]any{"/api/v1/packages": packages, "/api/v1/status": status, "/api/v1/auth/session": adminSession})
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range cases {
		t.Run(c.hash, func(t *testing.T) {
			out := runScript(t, permalinkProbe, "HARNESS_HASH="+c.hash, "HARNESS_CANNED="+string(canned))
			var got struct {
				Selected *string
				Detail   string
				HTML     string
			}
			if err := json.Unmarshal(out, &got); err != nil {
				t.Fatalf("decode %q: %v", out, err)
			}
			sel := ""
			if got.Selected != nil {
				sel = *got.Selected
			}
			if sel != c.selected {
				t.Errorf("selected %q, want %q", sel, c.selected)
			}
			if c.detail != "" && !strings.Contains(got.Detail+got.HTML, c.detail) {
				t.Errorf("detail %q does not say %q", got.Detail, c.detail)
			}
			if got.Detail == "Loading..." {
				t.Error("detail pane still reads Loading... after init returned")
			}
		})
	}
}

func TestWebLoadFailureLeavesNoLoadingPane(t *testing.T) {
	canned, _ := json.Marshal(map[string]any{"/api/v1/packages": map[string]any{"git": []any{}}})
	out := runScript(t, permalinkProbe, "HARNESS_HASH=", "HARNESS_CANNED="+string(canned))
	var got struct{ Detail string }
	if err := json.Unmarshal(out, &got); err != nil {
		t.Fatalf("decode %q: %v", out, err)
	}
	if !strings.Contains(got.Detail, "Loading failed: /api/v1/status answered HTTP") {
		t.Errorf("detail %q does not name the endpoint that failed", got.Detail)
	}
}

// refusedLoadProbe answers /api/v1/packages with HARNESS_STATUS and the body
// HARNESS_BODY, and reports what the detail pane says once the load fails.
const refusedLoadProbe = `
globalThis.fetch = async url => {
  if (url.startsWith('/api/v1/packages')) {
    return {ok: false, status: Number(process.env.HARNESS_STATUS), json: async () => null, text: async () => process.env.HARNESS_BODY};
  }
  if (url.startsWith('/api/v1/auth/session')) return {ok: true, status: 200, json: async () => ({authenticated: true, token_id: 't1', scopes: 'admin', csrf: 'c'})};
  return {ok: true, status: 200, json: async () => ({})};
};
(async () => {
  await init();
  await new Promise(setImmediate);
  const d = document.getElementById('detail');
  console.log(JSON.stringify({detail: d.textContent, html: d._html || ''}));
})().catch(e => { console.error(e); process.exit(1); });
`

// A load refused with 403 shows the server's body, which names the scope the
// token lacks, as text and never as markup; an empty body keeps the bare
// status message.
func TestWebLoadRefusalShowsTheServerReason(t *testing.T) {
	refusal := `Forbidden: token t1 lacks scope "read", which GET /api/v1/packages needs; it holds "admin" <b>x</b>`
	cases := []struct {
		name, status, body, want string
	}{
		{"scope refusal", "403", refusal + "\n", "Loading failed: /api/v1/packages answered HTTP 403: " + refusal + "."},
		{"empty body", "403", "", "Loading failed: /api/v1/packages answered HTTP 403."},
		{"other status", "500", "boom", "Loading failed: /api/v1/packages answered HTTP 500."},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			out := runScript(t, refusedLoadProbe, "HARNESS_HASH=", "HARNESS_STATUS="+c.status, "HARNESS_BODY="+c.body)
			var got struct{ Detail, HTML string }
			if err := json.Unmarshal(out, &got); err != nil {
				t.Fatalf("decode %q: %v", out, err)
			}
			if !strings.HasPrefix(got.Detail, c.want) {
				t.Errorf("detail = %q, want it to open %q", got.Detail, c.want)
			}
			if strings.Contains(got.HTML, "<b>") {
				t.Errorf("the refusal reached the pane as markup: %q", got.HTML)
			}
		})
	}
}

// refreshProbe loads the page, swaps the canned envelopes for larger ones, and
// clicks the wordmark: the header must report the new totals, not the ones
// from page load.
const refreshProbe = `
(async () => {
  await init();
  const before = document.getElementById('status-text').textContent;
  const next = JSON.parse(process.env.HARNESS_NEXT);
  globalThis.fetch = async url => {
    for (const path of Object.keys(next)) {
      if (url.split('?')[0] === path) return { ok: true, json: async () => next[path] };
    }
    return { ok: true, json: async () => ({}) };
  };
  await refresh();
  console.log(JSON.stringify({before, after: document.getElementById('status-text').textContent}));
})().catch(e => { console.error(e); process.exit(1); });
`

func TestWebWordmarkReloadsTheTreeCounts(t *testing.T) {
	envelope := func(n int) map[string]any {
		pkgs := make([]map[string]any, n)
		for i := range pkgs {
			pkgs[i] = map[string]any{"name": fmt.Sprintf("p%d", i), "type": "apt", "versions": []map[string]any{{"version": "1"}}}
		}
		return map[string]any{
			"/api/v1/packages": map[string]any{"apt": pkgs},
			"/api/v1/status":   map[string]any{"entry_count": map[string]int{"apt": n}},
		}
	}
	first, _ := json.Marshal(envelope(1))
	next, _ := json.Marshal(envelope(3))
	out := runScript(t, refreshProbe, "HARNESS_HASH=", "HARNESS_CANNED="+string(first), "HARNESS_NEXT="+string(next))
	var got struct{ Before, After string }
	if err := json.Unmarshal(out, &got); err != nil {
		t.Fatalf("decode %q: %v", out, err)
	}
	if got.Before != "1 package, 1 version" || got.After != "3 packages, 3 versions" {
		t.Errorf("header before/after refresh = %q / %q, want %q / %q", got.Before, got.After, "1 package, 1 version", "3 packages, 3 versions")
	}
}

func TestWebTreeTopStaysInPlace(t *testing.T) {
	src := webIndex(t)
	m := regexp.MustCompile(`(?s)\.tree-top\s*\{(.*?)\}`).FindStringSubmatch(src)
	if m == nil {
		t.Fatal("web/index.html: no .tree-top rule")
	}
	for _, want := range []string{"position: sticky", "top: 0", "background: var(--bg)"} {
		if !strings.Contains(m[1], want) {
			t.Errorf(".tree-top does not declare %q, so the wordmark, filter and expand buttons scroll away with the tree", want)
		}
	}
	top := strings.Index(src, `<div class="tree-top">`)
	tree := strings.Index(src, `<div id="tree">`)
	for _, id := range []string{`id="wordmark"`, `id="filter"`, `onclick="expandAll()"`} {
		if i := strings.Index(src, id); i < top || i > tree {
			t.Errorf("%s is not inside .tree-top", id)
		}
	}
	if !strings.Contains(src, `id="wordmark" onclick="refresh(); return false;"`) {
		t.Error("the wordmark does not call refresh(), so clicking it leaves the tree counts from page load")
	}
}

// advisoryProbe evaluates the page's advisory helpers on fixed input.
const advisoryProbe = `
const vectors = JSON.parse(process.env.HARNESS_VECTORS);
const scores = vectors.map(v => cvss3Score(v));
const meta = {
  'vetting.osv.vulns': 'UBUNTU-CVE-2026-1,GHSA-aaaa-bbbb-cccc,UBUNTU-CVE-2026-3',
  'vetting.osv.severity': JSON.stringify({
    'UBUNTU-CVE-2026-1': [{type: 'CVSS_V3', score: 'CVSS:3.1/AV:L/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:H'}, {type: 'Ubuntu', score: 'medium'}],
    'UBUNTU-CVE-2026-3': [{type: 'CVSS_V3', score: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H'}, {type: 'Ubuntu', score: 'high'}],
    'GHSA-aaaa-bbbb-cccc': [{type: 'CVSS_V4', score: 'CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N'}],
  }),
};
const rows = advisoryRows(meta).map(r => r.id);
const html = advisoriesHtml(meta);
const scopes = entryScopes({version: '3.0.13-0ubuntu3.12', capture_suite: 'noble'});
console.log(JSON.stringify({scores, rows, html, scopes}));
`

// Vectors with the base scores FIRST's specification and NVD publish for
// them, so the port is checked against the spec's own arithmetic.
func TestWebAdvisoryTableScoresSortsAndLinks(t *testing.T) {
	vectors := []string{
		"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", // 9.8
		"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H", // 7.5
		"CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N", // 6.1
		"CVSS:3.1/AV:L/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:H", // 7.7
		"CVSS:3.0/AV:N/AC:L/PR:L/UI:N/S:C/C:H/I:H/A:H", // 9.9
		"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N", // 0
		"CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N",
	}
	want := []any{9.8, 7.5, 6.1, 7.7, 9.9, 0.0, nil}
	vj, _ := json.Marshal(vectors)
	out := runScript(t, advisoryProbe, "HARNESS_VECTORS="+string(vj))
	var got struct {
		Scores []any
		Rows   []string
		HTML   string
		Scopes []string
	}
	if err := json.Unmarshal(out, &got); err != nil {
		t.Fatalf("decode %q: %v", out, err)
	}
	for i, w := range want {
		if fmt.Sprint(got.Scores[i]) != fmt.Sprint(w) {
			t.Errorf("cvss3Score(%s) = %v, want %v", vectors[i], got.Scores[i], w)
		}
	}
	if !equalStrings(got.Rows, []string{"UBUNTU-CVE-2026-3", "UBUNTU-CVE-2026-1", "GHSA-aaaa-bbbb-cccc"}) {
		t.Errorf("advisory order = %v, want the 9.8 first, then the 7.7, then the unscored v4", got.Rows)
	}
	for _, link := range []string{
		`https://osv.dev/vulnerability/UBUNTU-CVE-2026-3`,
		`https://www.cve.org/CVERecord?id=CVE-2026-3`,
		`https://osv.dev/vulnerability/GHSA-aaaa-bbbb-cccc`,
		`https://www.first.org/cvss/calculator/3.1#CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H`,
		`https://www.first.org/cvss/calculator/4.0#CVSS:4.0/`,
		`9.8 Critical`, `7.7 High`,
	} {
		if !strings.Contains(got.HTML, link) {
			t.Errorf("advisory table lacks %q", link)
		}
	}
	if strings.Contains(got.HTML, "cve.org/CVERecord?id=GHSA") {
		t.Error("a GHSA id was linked to cve.org")
	}
	for _, s := range []string{"noble", "noble-updates", "noble-security"} {
		if !slices.Contains(got.Scopes, s) {
			t.Errorf("a noble capture's scopes %v lack %q", got.Scopes, s)
		}
	}
}

// raceProbe opens a package while the first load is still in flight, then
// lets the load finish: the package must still be on screen.
const raceProbe = `
(async () => {
  let release;
  const held = new Promise(r => { release = r; });
  const canned = JSON.parse(process.env.HARNESS_CANNED);
  globalThis.fetch = async url => {
    if (url === '/api/v1/status') await held;
    for (const path of Object.keys(canned)) {
      if (url.startsWith(path)) return { ok: true, json: async () => canned[path] };
    }
    return { ok: false, json: async () => null };
  };
  const done = init();
  await new Promise(setImmediate);
  showDetail('git', {name: 'github/acme/tool', type: 'git'});
  // The stub's location is a plain object, so the hash showDetail wrote would
  // send an unguarded init down the permalink path to this same package.
  location.hash = '';
  const opened = document.getElementById('detail')._html;
  release();
  await done;
  for (let i = 0; i < 5; i++) await new Promise(setImmediate);
  console.log(JSON.stringify({same: document.getElementById('detail')._html === opened, title: opened.slice(0, 80)}));
})().catch(e => { console.error(e); process.exit(1); });
`

func TestWebFirstLoadKeepsAViewOpenedMeanwhile(t *testing.T) {
	canned, _ := json.Marshal(map[string]any{
		"/api/v1/metrics":  map[string]any{"global": map[string]int{}, "by_type": map[string]any{}},
		"/api/v1/status":   map[string]any{"entry_count": map[string]int{"git": 1}},
		"/api/v1/packages": map[string]any{"git": []map[string]any{{"name": "github/acme/tool", "type": "git"}}},
	})
	out := runScript(t, raceProbe, "HARNESS_HASH=", "HARNESS_CANNED="+string(canned))
	var got struct {
		Same  bool
		Title string
	}
	if err := json.Unmarshal(out, &got); err != nil {
		t.Fatalf("decode %q: %v", out, err)
	}
	if !got.Same {
		t.Errorf("the first load replaced the package view opened while it ran (%q)", got.Title)
	}
}

// fleetProbe loads a small catalog and exercises the filter terms, the tree
// badges and the host count in the detail pane.
const fleetProbe = `
(async () => {
  await init();
  const count = text => { document.getElementById('filter').value = text; return entriesForType('apt').filter(e => entryMatches('apt', e, filterTerms(text.toLowerCase()))).map(e => e.name + '@' + e.version); };
  console.log(JSON.stringify({
    flagged: count('is:flagged'),
    host: count('host:web'),
    adv: count('cve-2026-1'),
    advPrefix: count('adv:CVE-2026-1'),
    both: count('is:flagged host:mail'),
    name: count('curl'),
    badge: flagBadge(2, 'OSV advisory', 'OSV advisories'),
    few: hostsHtml('db01,web'),
    many: hostsHtml('h5,h1,h2,h3,h4'),
  }));
})().catch(e => { console.error(e); process.exit(1); });
`

func TestWebFleetFiltersAndBadges(t *testing.T) {
	v := func(version, origin, vulns string) map[string]any {
		md := map[string]string{"_origin": origin}
		if vulns != "" {
			md["vetting.osv.vulns"] = vulns
		}
		return map[string]any{"version": version, "metadata": md}
	}
	canned, _ := json.Marshal(map[string]any{
		"/api/v1/auth/session": adminSession,
		"/api/v1/status":       map[string]any{"entry_count": map[string]int{"apt": 2}},
		"/api/v1/packages": map[string]any{"apt": []map[string]any{
			{"name": "openssl", "type": "apt", "versions": []any{
				v("1.29", "ns0", "UBUNTU-CVE-2026-1,UBUNTU-CVE-2026-2"),
				v("1.30", "mail,web", "UBUNTU-CVE-2026-1"),
				v("3.12", "db01", ""),
			}},
			{"name": "curl", "type": "apt", "versions": []any{v("8.5", "db01,web", "")}},
		}},
	})
	out := runScript(t, fleetProbe, "HARNESS_HASH=", "HARNESS_CANNED="+string(canned))
	var got struct {
		Flagged, Host, Adv, AdvPrefix, Both, Name, Top []string
		Badge, Few, Many                               string
		Tally                                          []int
	}
	if err := json.Unmarshal(out, &got); err != nil {
		t.Fatalf("decode %q: %v", out, err)
	}
	checks := []struct {
		what      string
		got, want []string
	}{
		{"is:flagged", got.Flagged, []string{"openssl@1.29", "openssl@1.30"}},
		{"host:web", got.Host, []string{"openssl@1.30", "curl@8.5"}},
		{"plain text names, not advisories", got.Adv, nil},
		{"adv:", got.AdvPrefix, []string{"openssl@1.29", "openssl@1.30"}},
		{"is:flagged host:mail", got.Both, []string{"openssl@1.30"}},
		{"name", got.Name, []string{"curl@8.5"}},
	}
	for _, c := range checks {
		if !slices.Equal(c.got, c.want) {
			t.Errorf("%s = %v, want %v", c.what, c.got, c.want)
		}
	}
	if !strings.Contains(got.Badge, ">2<") || !strings.Contains(got.Badge, "2 OSV advisories") {
		t.Errorf("badge = %q", got.Badge)
	}
	if strings.Contains(got.Few, "<details") || !strings.Contains(got.Few, `data-host="db01">db01</a>, <a href="#" class="open" data-host="web">web</a>`) {
		t.Errorf("two hosts should be listed inline as links: %q", got.Few)
	}
	if !strings.Contains(got.Many, "<summary>5 hosts</summary>") || !regexp.MustCompile(`h1</a>, .*h2</a>, .*h3</a>, .*h4</a>, .*h5</a>`).MatchString(got.Many) {
		t.Errorf("five hosts should collapse behind a count, sorted: %q", got.Many)
	}
}

func TestPackagesSummaryDropsOnlyTheSeverityRecord(t *testing.T) {
	pm := &manifest.PackageManifest{Type: manifest.TypeApt, Name: "openssl", Versions: []manifest.VersionEntry{{
		Version:  "1.29",
		Metadata: map[string]string{"_origin": "ns0", "vetting.osv.vulns": "UBUNTU-CVE-2026-1", policy.OSVMetaSeverity: `{"UBUNTU-CVE-2026-1":[]}`},
	}}}
	public := pm.Public(nil)
	summarizePackages([]*manifest.PackageManifest{public})
	md := public.Versions[0].Metadata
	if _, ok := md[policy.OSVMetaSeverity]; ok {
		t.Error("summary kept the severity record")
	}
	if md["vetting.osv.vulns"] == "" || md["_origin"] == "" {
		t.Errorf("summary dropped more than the severity record: %v", md)
	}
	if _, ok := pm.Versions[0].Metadata[policy.OSVMetaSeverity]; !ok {
		t.Error("summarizing the public copy changed the stored manifest")
	}
}

// hostProbe opens a host page and a package with several versions, and checks
// that a hostile host name reaches the page only as escaped data.
const hostProbe = `
(async () => {
  await init();
  showHost('web');
  const host = document.getElementById('detail')._html;
  const table = versionTableHtml('apt', 'openssl');
  const flagged = mostFlaggedHtml('apt', entriesForType('apt'));
  const evil = hostsSection();
  console.log(JSON.stringify({host, table, flagged, evil, link: openLink("x'\"<b>", {host: "a'\"<b>"})}));
})().catch(e => { console.error(e); process.exit(1); });
`

func TestWebHostPageVersionTableAndEscaping(t *testing.T) {
	v := func(version, origin, vulns string) map[string]any {
		md := map[string]string{"_origin": origin}
		if vulns != "" {
			md["vetting.osv.vulns"] = vulns
		}
		return map[string]any{"version": version, "capture_suite": "noble", "metadata": md}
	}
	canned, _ := json.Marshal(map[string]any{
		"/api/v1/auth/session": adminSession,
		"/api/v1/status":       map[string]any{"entry_count": map[string]int{"apt": 2}},
		"/api/v1/packages": map[string]any{"apt": []map[string]any{
			{"name": "openssl", "type": "apt", "versions": []any{v("1.29", "ns0", "A,B"), v("1.30", "mail,web", "A"), v("3.12", "db01", "")}},
			{"name": "curl", "type": "apt", "versions": []any{v("8.5", "web", "")}},
		}},
	})
	out := runScript(t, hostProbe, "HARNESS_HASH=", "HARNESS_CANNED="+string(canned))
	var got struct{ Host, Table, Flagged, Evil, Link string }
	if err := json.Unmarshal(out, &got); err != nil {
		t.Fatalf("decode %q: %v", out, err)
	}
	for _, want := range []string{
		"Captured from web",
		"2 versions in the catalog name web as their origin, 1 flagged",
		"bodega profile create CLASS --from-origin web --out CLASS.json",
		`data-url="bodega profile create CLASS --from-origin web --out CLASS.json"`,
	} {
		if !strings.Contains(got.Host, want) {
			t.Errorf("capture page lacks %q", want)
		}
	}
	if strings.Index(got.Host, ">openssl<") > strings.Index(got.Host, ">curl<") {
		t.Errorf("capture page should list flagged versions first: %q", got.Host)
	}
	if strings.Count(got.Table, `data-version=`) != 3 || !strings.Contains(got.Table, "Versions (3)") {
		t.Errorf("openssl version table should list its 3 versions: %q", got.Table)
	}
	if !strings.Contains(got.Flagged, ">openssl<") || strings.Contains(got.Flagged, ">curl<") {
		t.Errorf("most-flagged list should hold openssl only: %q", got.Flagged)
	}
	if strings.Contains(got.Link, `"<b>`) || strings.Contains(got.Link, `'"<b>`) || !strings.Contains(got.Link, `data-host="a&#39;&quot;&lt;b&gt;"`) {
		t.Errorf("a hostile name was not escaped into the data attribute: %q", got.Link)
	}
	if strings.Contains(got.Host, "onclick") || strings.Contains(got.Evil, "onclick") {
		t.Error("host views put a name into an onclick handler")
	}
}

// severityProbe opens a flagged version from a summary catalog and answers
// the version-scoped request as HARNESS_SCOPED says: "ok" with the severity
// record, "fail" with a 500, or "late" after a second selection was made.
const severityProbe = `
const __d = document.getElementById('detail');
const __adv = {innerHTML: ''};
__d.querySelector = s => s === '.advisories-pane' ? __adv : null;
const __mode = process.env.HARNESS_SCOPED;
const __scoped = JSON.parse(process.env.HARNESS_SCOPED_BODY);
let __releaseScoped;
const __held = new Promise(r => { __releaseScoped = r; });
globalThis.fetch = async url => {
  if (url === '/api/v1/packages/apt/openssl/1.29') {
    if (__mode === 'fail') return {ok: false, status: 500, json: async () => null};
    if (__mode === 'late') await __held;
    return {ok: true, json: async () => __scoped};
  }
  return {ok: false, status: 404, json: async () => null};
};
const __flush = () => new Promise(setImmediate);
(async () => {
  const entry = JSON.parse(process.env.HARNESS_ENTRY);
  showDetail('apt', entry);
  const initial = __d._html;
  if (__mode === 'late') {
    showDetail('apt', {name: 'curl', version: '8.5'});
    __adv.innerHTML = '';
    __releaseScoped();
  }
  for (let i = 0; i < 5; i++) await __flush();
  console.log(JSON.stringify({initial: initial, pane: __adv.innerHTML}));
})().catch(e => { console.error(e); process.exit(1); });
`

// TestWebAdvisorySeverityFromScopedManifest covers the version-scoped fill of
// the advisory table: the summary catalog drops vetting.osv.severity, so
// Priority and CVSS come only from /api/v1/packages/{type}/{name}/{version}.
func TestWebAdvisorySeverityFromScopedManifest(t *testing.T) {
	const vector = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
	entry := map[string]any{"name": "openssl", "version": "1.29", "metadata": map[string]string{
		"_origin": "ns0", "vetting.osv.vulns": "UBUNTU-CVE-2026-1",
	}}
	severity := `{"UBUNTU-CVE-2026-1":[{"type":"Ubuntu","score":"high"},{"type":"CVSS_V3","score":"` + vector + `"}]}`
	scoped := map[string]any{"name": "openssl", "type": "apt", "versions": []any{map[string]any{
		"version": "1.29", "metadata": map[string]string{
			"_origin": "ns0", "vetting.osv.vulns": "UBUNTU-CVE-2026-1", "vetting.osv.severity": severity,
		},
	}}}
	entryJSON, _ := json.Marshal(entry)
	scopedJSON, _ := json.Marshal(scoped)
	run := func(t *testing.T, mode string) (initial, pane string) {
		out := runScript(t, severityProbe, "HARNESS_SCOPED="+mode, "HARNESS_ENTRY="+string(entryJSON), "HARNESS_SCOPED_BODY="+string(scopedJSON))
		var got struct{ Initial, Pane string }
		if err := json.Unmarshal(out, &got); err != nil {
			t.Fatalf("decode %q: %v", out, err)
		}
		return got.Initial, got.Pane
	}

	t.Run("scoped response fills priority and cvss", func(t *testing.T) {
		initial, pane := run(t, "ok")
		if !strings.Contains(initial, `<div class="advisories-pane">`) || !strings.Contains(initial, "UBUNTU-CVE-2026-1") {
			t.Fatalf("detail pane rendered no advisory table to fill: %q", initial)
		}
		if strings.Contains(initial, "9.8 Critical") {
			t.Fatalf("the summary entry has no severity record, yet the first render scored it: %q", initial)
		}
		for _, want := range []string{"<td>high</td>", "9.8 Critical", "UBUNTU-CVE-2026-1"} {
			if !strings.Contains(pane, want) {
				t.Errorf("advisory table after the scoped response lacks %q: %q", want, pane)
			}
		}
	})
	t.Run("failed scoped response keeps the table of ids", func(t *testing.T) {
		initial, pane := run(t, "fail")
		if !strings.Contains(initial, "UBUNTU-CVE-2026-1") || !strings.Contains(initial, "<td></td><td></td>") {
			t.Errorf("table of ids with empty Priority and CVSS missing: %q", initial)
		}
		if pane != "" {
			t.Errorf("a failed scoped request rewrote the advisory table: %q", pane)
		}
	})
	t.Run("late scoped response for a left selection writes nothing", func(t *testing.T) {
		_, pane := run(t, "late")
		if pane != "" {
			t.Errorf("a scoped response for a selection the operator left was written: %q", pane)
		}
	})
}

// filterExpandProbe drives the tree's expand state under a standing filter,
// reporting expandedGroups and expandedPkgs after each step.
const filterExpandProbe = `
(async () => {
  await init();
  const snap = () => ({groups: Array.from(expandedGroups).sort(), pkgs: Array.from(expandedPkgs).sort()});
  const header = (type, name) => {
    for (const g of document.getElementById('tree').childNodes) {
      const h = g.childNodes[0];
      if (!h._html.includes('<span>' + type + '/</span>')) continue;
      if (!name) return h;
      return g.childNodes.find(c => c.className.startsWith('group-header') && c._html.includes('title="' + name + '"'));
    }
    throw new Error('no header for ' + type + '/' + (name || ''));
  };
  const out = {};
  expandedGroups.clear(); expandedPkgs.clear();
  expandedGroups.add('npm'); expandedPkgs.add('npm/left-pad'); render();
  out.before = snap();
  setFilter('is:flagged');
  out.filtered = snap();
  header('apt').onclick();
  out.typeClicked = snap();
  render();
  out.typeRerendered = snap();
  header('apt').onclick();
  header('apt', 'openssl').onclick();
  out.pkgClicked = snap();
  render();
  out.pkgRerendered = snap();
  collapseAll();
  out.collapsed = snap();
  expandAll();
  out.expanded = snap();
  collapseAll();
  setFilter('curl');
  out.changed = snap();
  setFilter('');
  out.cleared = snap();
  console.log(JSON.stringify(out));
})().catch(e => { console.error(e); process.exit(1); });
`

// TestWebFilterExpandsOnceAndCollapses: a filter expands its matches when its
// text changes and never again, so the tree stays collapsible under it.
func TestWebFilterExpandsOnceAndCollapses(t *testing.T) {
	v := func(version, vulns string) map[string]any {
		md := map[string]string{"_origin": "web"}
		if vulns != "" {
			md["vetting.osv.vulns"] = vulns
		}
		return map[string]any{"version": version, "metadata": md, "releases": []string{"noble"}}
	}
	canned, _ := json.Marshal(map[string]any{
		"/api/v1/status": map[string]any{"entry_count": map[string]int{"apt": 2, "npm": 1}},
		"/api/v1/packages": map[string]any{
			"apt": []map[string]any{
				{"name": "openssl", "type": "apt", "versions": []any{v("1.29", "UBUNTU-CVE-2026-1"), v("3.12", "")}},
				{"name": "curl", "type": "apt", "versions": []any{v("8.5", "")}},
			},
			"npm": []map[string]any{{"name": "left-pad", "type": "npm", "versions": []any{v("1.0.0", "")}}},
		},
	})
	out := runScript(t, filterExpandProbe, "HARNESS_HASH=", "HARNESS_CANNED="+string(canned))
	type state struct{ Groups, Pkgs []string }
	var got struct {
		Before, Filtered, TypeClicked, TypeRerendered, PkgClicked, PkgRerendered state
		Collapsed, Expanded, Changed, Cleared                                    state
	}
	if err := json.Unmarshal(out, &got); err != nil {
		t.Fatalf("decode %q: %v", out, err)
	}
	has := func(s []string, k string) bool { return slices.Contains(s, k) }

	if !has(got.Filtered.Groups, "apt") || !has(got.Filtered.Pkgs, "apt@noble/openssl") || has(got.Filtered.Pkgs, "apt@noble/curl") {
		t.Errorf("setFilter('is:flagged') did not expand exactly its matches: %+v", got.Filtered)
	}
	if has(got.TypeClicked.Groups, "apt") {
		t.Errorf("clicking the apt header under a filter left it expanded: %+v", got.TypeClicked)
	}
	if has(got.TypeRerendered.Groups, "apt") {
		t.Errorf("a later render re-expanded the collapsed apt header: %+v", got.TypeRerendered)
	}
	if has(got.PkgClicked.Pkgs, "apt@noble/openssl") {
		t.Errorf("clicking the openssl header under a filter left it expanded: %+v", got.PkgClicked)
	}
	if has(got.PkgRerendered.Pkgs, "apt@noble/openssl") {
		t.Errorf("a later render re-expanded the collapsed openssl header: %+v", got.PkgRerendered)
	}
	if len(got.Collapsed.Groups) != 0 || len(got.Collapsed.Pkgs) != 0 {
		t.Errorf("collapseAll under a filter left %+v expanded", got.Collapsed)
	}
	for _, k := range []string{"apt", "npm"} {
		if !has(got.Expanded.Groups, k) {
			t.Errorf("expandAll left %s collapsed: %+v", k, got.Expanded)
		}
	}
	for _, k := range []string{"apt@noble/openssl", "apt@noble/curl", "npm/left-pad"} {
		if !has(got.Expanded.Pkgs, k) {
			t.Errorf("expandAll left %s collapsed: %+v", k, got.Expanded)
		}
	}
	if !has(got.Changed.Groups, "apt") || !has(got.Changed.Pkgs, "apt@noble/curl") || has(got.Changed.Pkgs, "apt@noble/openssl") {
		t.Errorf("changing the filter to curl did not expand its new matches: %+v", got.Changed)
	}
	if len(got.Cleared.Groups) != len(got.Before.Groups) || len(got.Cleared.Pkgs) != len(got.Before.Pkgs) ||
		!slices.Equal(got.Cleared.Groups, got.Before.Groups) || !slices.Equal(got.Cleared.Pkgs, got.Before.Pkgs) {
		t.Errorf("clearing the filter left %+v, want the state from before it, %+v", got.Cleared, got.Before)
	}
}

func TestWebAdvisoryBadgeToggleFollowsCollapse(t *testing.T) {
	page := webIndex(t)
	row := regexp.MustCompile(`(?s)<div class="tree-actions">(.*?)</div>`).FindStringSubmatch(page)
	if row == nil {
		t.Fatal("missing tree-actions row")
	}
	buttons := regexp.MustCompile(`(?s)<button\b[^>]*>.*?</button>`).FindAllString(row[1], -1)
	if len(buttons) != 3 {
		t.Fatalf("tree-actions has %d buttons; want expand, collapse, and advisory badge toggle", len(buttons))
	}
	if !strings.Contains(buttons[1], `onclick="collapseAll()"`) {
		t.Fatalf("second tree action is not collapse: %s", buttons[1])
	}
}

// badgeToggleProbe presses the badge toggle by evaluating the onclick text the
// page's own button carries, and reports the tree's badges, the button's state
// and the view state around each press.
const badgeToggleProbe = `
(async () => {
  await init();
  const press = () => eval(process.env.BADGE_ONCLICK);
  const settle = () => new Promise(r => setTimeout(r, 20));
  const nodes = (n) => [n].concat(...n.childNodes.map(nodes));
  const tree = () => nodes(document.getElementById('tree')).slice(1);
  const btn = document.getElementById('badge-toggle');
  const snap = () => {
    const all = tree();
    const pkg = all.find(n => n.className.startsWith('group-header') && n._html.includes('title="openssl"'));
    const ver = all.find(n => n.className.startsWith('entry') && n._html.includes('title="1.29"'));
    return {
      flags: all.filter(n => n._html.includes('class="flag"')).length,
      pkgFlag: !!pkg && pkg._html.includes('class="flag"'),
      verFlag: !!ver && ver._html.includes('class="flag"'),
      verShown: !!ver,
      cleanShown: all.some(n => n.className.startsWith('entry') && n._html.includes('title="3.12"')),
      active: btn.classList.contains('active'),
      pressed: btn.getAttribute('aria-pressed'),
      title: btn.title,
    };
  };
  const view = () => ({
    filter: document.getElementById('filter').value,
    groups: Array.from(expandedGroups).sort(),
    pkgs: Array.from(expandedPkgs).sort(),
    selected: selectedKey,
    detail: document.getElementById('detail')._html,
  });
  const out = {};
  setFilter('openssl');
  tree().find(n => n.className.startsWith('entry') && n._html.includes('title="1.29"')).onclick();
  await settle();
  out.onLoad = snap();
  out.viewBefore = view();
  press();
  await settle();
  out.viewAfter = view();
  out.pressed = snap();
  render();
  out.rendered = snap();
  setFilter('is:flagged');
  out.flagged = snap();
  await refresh();
  render();
  out.refreshed = snap();
  press();
  out.restored = snap();
  console.log(JSON.stringify(out));
})().catch(e => { console.error(e); process.exit(1); });
`

// TestWebAdvisoryBadgeToggleHidesTreeCounts: the tree-actions toggle hides the
// package and version advisory counts and nothing else, and the choice holds
// through render, a filter change and refresh.
func TestWebAdvisoryBadgeToggleHidesTreeCounts(t *testing.T) {
	row := regexp.MustCompile(`(?s)<div class="tree-actions">(.*?)</div>`).FindStringSubmatch(webIndex(t))
	if row == nil {
		t.Fatal("missing tree-actions row")
	}
	buttons := regexp.MustCompile(`(?s)<button\b[^>]*>.*?</button>`).FindAllString(row[1], -1)
	if len(buttons) < 3 || !strings.Contains(buttons[2], `id="badge-toggle"`) {
		t.Fatalf("third tree action is not the badge toggle: %q", buttons)
	}
	onclick := regexp.MustCompile(`onclick="([^"]*)"`).FindStringSubmatch(buttons[2])
	if onclick == nil {
		t.Fatalf("badge toggle has no onclick: %s", buttons[2])
	}

	v := func(version, vulns string) map[string]any {
		md := map[string]string{"_origin": "web"}
		if vulns != "" {
			md["vetting.osv.vulns"] = vulns
		}
		return map[string]any{"version": version, "metadata": md}
	}
	canned, _ := json.Marshal(map[string]any{
		"/api/v1/status": map[string]any{"entry_count": map[string]int{"apt": 1}},
		"/api/v1/packages": map[string]any{
			"apt": []map[string]any{
				{"name": "openssl", "type": "apt", "versions": []any{v("1.29", "UBUNTU-CVE-2026-1,UBUNTU-CVE-2026-2"), v("3.12", "")}},
			},
		},
	})
	out := runScript(t, badgeToggleProbe, "HARNESS_HASH=", "HARNESS_CANNED="+string(canned), "BADGE_ONCLICK="+onclick[1])

	type badges struct {
		Flags                    int
		PkgFlag, VerFlag, Active bool
		VerShown, CleanShown     bool
		Pressed, Title           string
	}
	type view struct {
		Filter, Selected, Detail string
		Groups, Pkgs             []string
	}
	var got struct {
		OnLoad, Pressed, Rendered, Flagged, Refreshed, Restored badges
		ViewBefore, ViewAfter                                   view
	}
	if err := json.Unmarshal(out, &got); err != nil {
		t.Fatalf("decode %q: %v", out, err)
	}

	if !got.OnLoad.PkgFlag || !got.OnLoad.VerFlag {
		t.Errorf("on load the package header or version row has no advisory badge: %+v", got.OnLoad)
	}
	if !got.OnLoad.Active || got.OnLoad.Pressed != "true" || !strings.Contains(got.OnLoad.Title, "Hide") {
		t.Errorf("on load the toggle does not read as active: %+v", got.OnLoad)
	}
	for name, s := range map[string]badges{"press": got.Pressed, "render": got.Rendered, "setFilter('is:flagged')": got.Flagged, "refresh": got.Refreshed} {
		if s.Flags != 0 {
			t.Errorf("after %s the tree holds %d .flag elements, want 0", name, s.Flags)
		}
		if s.Active || s.Pressed != "false" || !strings.Contains(s.Title, "Show") {
			t.Errorf("after %s the toggle still reads as active: %+v", name, s)
		}
	}
	if !got.Flagged.VerShown || got.Flagged.CleanShown {
		t.Errorf("is:flagged with badges hidden did not list exactly the flagged version: %+v", got.Flagged)
	}
	if !got.Restored.PkgFlag || !got.Restored.VerFlag || !got.Restored.Active || got.Restored.Pressed != "true" {
		t.Errorf("a second press did not restore both badges and the active state: %+v", got.Restored)
	}
	if got.ViewBefore.Selected == "" || !strings.Contains(got.ViewBefore.Detail, "UBUNTU-CVE-2026-1") {
		t.Fatalf("setup did not select the flagged version: %+v", got.ViewBefore)
	}
	if got.ViewAfter.Filter != got.ViewBefore.Filter || got.ViewAfter.Selected != got.ViewBefore.Selected ||
		got.ViewAfter.Detail != got.ViewBefore.Detail ||
		!slices.Equal(got.ViewAfter.Groups, got.ViewBefore.Groups) || !slices.Equal(got.ViewAfter.Pkgs, got.ViewBefore.Pkgs) {
		t.Errorf("pressing the toggle changed the view:\nbefore %+v\nafter  %+v", got.ViewBefore, got.ViewAfter)
	}
}

// TestUsageFilterPassageDescribesExpansionAndBadgeToggle holds the filter
// paragraph of docs/usage.md to what render and the tree-actions toggle do: a
// filter expands its matches once, the tree still collapses under a filter,
// and the counts button hides the advisory badges without changing matches.
func TestUsageFilterPassageDescribesExpansionAndBadgeToggle(t *testing.T) {
	raw, err := os.ReadFile("../../docs/usage.md")
	if err != nil {
		t.Fatalf("read usage.md: %v", err)
	}
	_, after, ok := strings.Cut(string(raw), "\nThe filter box takes space-separated terms")
	if !ok {
		t.Fatal("usage.md has no paragraph opening \"The filter box takes space-separated terms\"")
	}
	paragraph, _, _ := strings.Cut(after, "\nA version's `_origin`")
	for _, want := range []string{
		"Setting or changing the filter, by typing or through a link such as an advisory's version count, expands every type and package that matches it once",
		"the tree can be collapsed while a filter is in place",
		"Clearing the filter restores the expansion the tree had before filtering began.",
		"The **! counts** button beside expand and collapse hides those red counts and shows them again",
		"`is:flagged` still finds flagged versions while the counts are hidden",
	} {
		if !strings.Contains(paragraph, want) {
			t.Errorf("the filter paragraph of usage.md does not say %q", want)
		}
	}
}

// TestUsageWebDashboardNamesVersionAndRepoLink holds the Web Dashboard section
// of docs/usage.md to the version line: it sits in the header, which stamps
// link to a release, which to a commit and which stay plain, a reader outside
// admin_permit_cidr does not see it, and every reader gets the repository link.
func TestUsageWebDashboardNamesVersionAndRepoLink(t *testing.T) {
	raw, err := os.ReadFile("../../docs/usage.md")
	if err != nil {
		t.Fatalf("read usage.md: %v", err)
	}
	_, section, ok := strings.Cut(string(raw), "\n## Web Dashboard\n")
	if !ok {
		t.Fatal("usage.md has no \"## Web Dashboard\" section")
	}
	section, _, _ = strings.Cut(section, "\n## ")
	_, after, ok := strings.Cut(section, "\nUnder the counts, the header names the running server's version")
	if !ok {
		t.Fatal("the Web Dashboard section has no paragraph saying the header names the running server's version")
	}
	paragraph, _, _ := strings.Cut(after, "\nThe separator between the tree")
	for _, want := range []string{
		"`bodega v1.4.0`",
		"`version` field of `GET /api/v1/status`",
		"again when the wordmark is clicked",
		"`X.Y.Z` or `X.Y.Z-{prerelease}` with or without a leading `v`",
		"links to its release notes on GitHub at the `v` tag",
		"such as `dev`, a bare commit (`5a1cdb7d`) or a `git describe` form (`v0.2.0-rc.1-12-g5a1cdb7`), links to the commit it was built from",
		"the full SHA in the `commit` field of the same response",
		"A stamp ending in `-dirty`, or a build whose `commit` is `none` or missing, is plain text",
		"The server leaves `version` and `commit` out for a caller outside `admin_permit_cidr`, so that reader sees no version at all.",
		"[the bodega repository](https://github.com/ravinald/bodega) is shown to every reader and opens in a new tab",
	} {
		if !strings.Contains(paragraph, want) && !strings.Contains(docProse(paragraph), want) {
			t.Errorf("the Web Dashboard version paragraph of usage.md does not say %q", want)
		}
	}
}

// versionProbe loads the page with one status, then reloads it from the
// wordmark with a second, and reports the version line and wordmark title after
// each.
const versionProbe = `
(async () => {
  await init();
  const v = document.getElementById('server-version'), w = document.getElementById('wordmark');
  const first = {html: v.innerHTML, title: w.title};
  const next = JSON.parse(process.env.HARNESS_NEXT);
  globalThis.fetch = async url => {
    for (const path of Object.keys(next)) {
      if (url.split('?')[0] === path) return { ok: true, json: async () => next[path] };
    }
    return { ok: true, json: async () => ({}) };
  };
  await refresh();
  console.log(JSON.stringify({first, second: {html: v.innerHTML, title: w.title}}));
})().catch(e => { console.error(e); process.exit(1); });
`

type versionLine struct{ HTML, Title string }

func runVersionProbe(t *testing.T, first, second string) (a, b versionLine) {
	t.Helper()
	fields := func(version string) map[string]any {
		if version == "" {
			return map[string]any{}
		}
		return map[string]any{"version": version}
	}
	return runVersionProbeStatus(t, fields(first), fields(second))
}

// runVersionProbeStatus is runVersionProbe with the status fields given
// whole, entry_count aside.
func runVersionProbeStatus(t *testing.T, first, second map[string]any) (a, b versionLine) {
	t.Helper()
	envelope := func(fields map[string]any) string {
		status := map[string]any{"entry_count": map[string]int{"apt": 0}}
		for k, v := range fields {
			status[k] = v
		}
		j, _ := json.Marshal(map[string]any{
			"/api/v1/packages": map[string]any{"apt": []any{}},
			"/api/v1/status":   status,
		})
		return string(j)
	}
	out := runScript(t, versionProbe, "HARNESS_HASH=", "HARNESS_CANNED="+envelope(first), "HARNESS_NEXT="+envelope(second))
	var got struct{ First, Second versionLine }
	if err := json.Unmarshal(out, &got); err != nil {
		t.Fatalf("decode %q: %v", out, err)
	}
	return got.First, got.Second
}

var reTag = regexp.MustCompile(`<[^>]*>`)

// repoLink returns the static repository anchor, asserting it sits in the
// fixed .tree-top beside the version line so every reader sees it whatever
// the status response carries.
func repoLink(t *testing.T) string {
	t.Helper()
	src := webIndex(t)
	m := regexp.MustCompile(`<a [^>]*id="repo-link"[^>]*>[^<]*</a>`).FindString(src)
	if m == "" {
		t.Fatal(`web/index.html: no <a id="repo-link">, so nothing on the page links to the project`)
	}
	top, tree, at := strings.Index(src, `<div class="tree-top">`), strings.Index(src, `<div id="tree">`), strings.Index(src, m)
	if at < top || at > tree {
		t.Error("the repository link is not inside .tree-top, so it scrolls away with the tree")
	}
	if v := strings.Index(src, `id="server-version"`); v < top || v > at {
		t.Error(`#server-version is not inside .tree-top ahead of the repository link`)
	}
	return m
}

func TestWebShowsServerVersionAndRepoLink(t *testing.T) {
	link := repoLink(t)
	if !strings.Contains(link, `href="https://github.com/ravinald/bodega"`) {
		t.Errorf("repository link %s does not point at https://github.com/ravinald/bodega", link)
	}
	first, second := runVersionProbe(t, "v1.4.0", "v1.5.0")
	if got := reTag.ReplaceAllString(first.HTML, ""); got != "bodega v1.4.0" {
		t.Errorf("version line on first load = %q, want %q", got, "bodega v1.4.0")
	}
	if got := reTag.ReplaceAllString(second.HTML, ""); got != "bodega v1.5.0" {
		t.Errorf("version line after the wordmark reload = %q, want %q", got, "bodega v1.5.0")
	}
	if first.Title != "bodega v1.4.0" || second.Title != "bodega v1.5.0" {
		t.Errorf("wordmark title = %q then %q, want the version on hover as before", first.Title, second.Title)
	}
}

func TestWebHidesVersionOutsideAdminCIDR(t *testing.T) {
	link := repoLink(t)
	if strings.Contains(link, "hidden") || strings.Contains(link, "display:none") {
		t.Errorf("repository link %s is hidden; it is shown to every reader", link)
	}
	first, _ := runVersionProbe(t, "", "")
	if first.HTML != "" {
		t.Errorf("version line for a status without version = %q, want empty", first.HTML)
	}
	src := webIndex(t)
	if !strings.Contains(src, `#server-version:not(:empty)::after`) {
		t.Error("the separator before the repository link is not conditional on a version, so a reader without one sees a stray separator")
	}
}

// versionHTMLProbe calls the page's own versionHtml on each [version, commit]
// pair in HARNESS_CASES, so the whole table costs one node run.
const versionHTMLProbe = `
console.log(JSON.stringify(JSON.parse(process.env.HARNESS_CASES).map(c => versionHtml(c[0], c[1]))));
`

// TestWebVersionLinksReleaseOrCommit walks every stamp form a build carries
// against a known, an unstamped and an absent commit. Nothing links unless
// the commit is a full SHA and the tree was clean; then a release links to its
// tag and anything else to the commit.
func TestWebVersionLinksReleaseOrCommit(t *testing.T) {
	const sha = "5a1cdb7d0e4f6a8b9c2d3e4f5a6b7c8d9e0f1a2b"
	const (
		releases = "https://github.com/ravinald/bodega/releases/tag/"
		commits  = "https://github.com/ravinald/bodega/commit/"
	)
	type row struct{ version, commit, href, title string }
	var rows []row
	for _, v := range []struct{ version, tag string }{
		{"v0.2.0", "v0.2.0"},
		{"0.2.0", "v0.2.0"},
		{"0.2.0-rc.1", "v0.2.0-rc.1"},
		{"v0.2.0-rc.1-12-g5a1cdb7", ""},
		{"5a1cdb7d", ""},
		{"5a1cdb7d-dirty", ""},
		{"dev", ""},
		{"", ""},
	} {
		for _, c := range []string{sha, "none", ""} {
			r := row{version: v.version, commit: c}
			switch {
			case v.version == "" || strings.HasSuffix(v.version, "-dirty") || c != sha:
			case v.tag != "":
				r.href, r.title = releases+v.tag, "Release notes for "+v.tag
			default:
				r.href, r.title = commits+sha, "Commit 5a1cdb7d\u2026"
			}
			rows = append(rows, r)
		}
	}
	cases := make([][2]string, len(rows))
	for i, r := range rows {
		cases[i] = [2]string{r.version, r.commit}
	}
	j, _ := json.Marshal(cases)
	var got []string
	out := runScript(t, versionHTMLProbe, "HARNESS_CASES="+string(j))
	if err := json.Unmarshal(out, &got); err != nil || len(got) != len(rows) {
		t.Fatalf("decode %q into %d results: %v", out, len(rows), err)
	}
	for i, r := range rows {
		html := got[i]
		name := fmt.Sprintf("version %q commit %q", r.version, r.commit)
		if r.version == "" {
			if html != "" {
				t.Errorf("%s: version line = %q, want nothing", name, html)
			}
			continue
		}
		if want := "bodega " + r.version; reTag.ReplaceAllString(html, "") != want {
			t.Errorf("%s: version text = %q, want %q", name, reTag.ReplaceAllString(html, ""), want)
		}
		if r.href == "" {
			if strings.Contains(html, "<a") {
				t.Errorf("%s: version line %q links a build no published commit holds", name, html)
			}
			continue
		}
		for _, want := range []string{`href="` + r.href + `"`, `title="` + r.title + `"`, `target="_blank"`, `rel="noopener noreferrer"`} {
			if !strings.Contains(html, want) {
				t.Errorf("%s: version line %q does not carry %s", name, html, want)
			}
		}
	}
}

// TestWebVersionReadsCommitFromStatus drives a whole load, so the commit link
// is proved to come from the status response rather than from a direct call.
func TestWebVersionReadsCommitFromStatus(t *testing.T) {
	const sha = "5a1cdb7d0e4f6a8b9c2d3e4f5a6b7c8d9e0f1a2b"
	first, _ := runVersionProbeStatus(t,
		map[string]any{"version": "5a1cdb7d", "commit": sha},
		map[string]any{"version": "5a1cdb7d", "commit": sha})
	if want := `href="https://github.com/ravinald/bodega/commit/` + sha + `"`; !strings.Contains(first.HTML, want) {
		t.Errorf("version line %q does not carry %s", first.HTML, want)
	}
}

func TestWebRepoLinkOpensSafelyInNewTab(t *testing.T) {
	link := repoLink(t)
	for _, want := range []string{`target="_blank"`, `rel="noopener noreferrer"`, `aria-label="bodega on GitHub"`} {
		if !strings.Contains(link, want) {
			t.Errorf("repository link %s does not carry %s", link, want)
		}
	}
	if strings.Contains(link, `tabindex="-1"`) {
		t.Errorf("repository link %s is removed from the tab order", link)
	}
	if strings.Contains(link, "<img") {
		t.Errorf("repository link %s loads an image, which the page's Content-Security-Policy refuses from another origin", link)
	}
}

// TestWebVersionLineFollowsTheTheme holds the version line to the palette
// variables, which the light, dark and auto themes each define: a literal
// color reads in one theme and vanishes against the background of another.
func TestWebVersionLineFollowsTheTheme(t *testing.T) {
	src := webIndex(t)
	rules := regexp.MustCompile(`(?s)\.build-line[^{]*\{(.*?)\}`).FindAllStringSubmatch(src, -1)
	if len(rules) == 0 {
		t.Fatal("web/index.html: no .build-line rule")
	}
	for _, r := range rules {
		if regexp.MustCompile(`#[0-9a-fA-F]{3,6}\b|rgb`).MatchString(r[1]) {
			t.Errorf(".build-line rule %q names a literal color instead of a theme variable", strings.TrimSpace(r[1]))
		}
	}
	if !regexp.MustCompile(`\.header span\s*\{[^}]*color: var\(--fg-dim\)`).MatchString(src) {
		t.Error(".header span no longer draws in var(--fg-dim), so the version line loses the page's muted style")
	}
	if !strings.Contains(src, `<span class="build-line">`) {
		t.Error("the version line is not a span inside .header, so it does not take the muted .header span style")
	}
}

var (
	reStyleBlock  = regexp.MustCompile(`(?s)<style>(.*?)</style>`)
	reScriptBlock = regexp.MustCompile(`(?s)<script>(.*)</script>`)
	reCSSRule     = regexp.MustCompile(`(?s)([^{}]+)\{([^{}]*)\}`)
	reCSSColor    = regexp.MustCompile(`(?:^|[;{\s])color\s*:\s*([^;]+)`)
	reThemeVar    = regexp.MustCompile(`^var\(--([a-z-]+)\)$`)
	reColorLit    = regexp.MustCompile(`#[0-9a-fA-F]{3,8}\b|rgba?\(|hsla?\(`)
	reScriptAnch  = regexp.MustCompile(`'<a [^>]*>`)
	reAttrClass   = regexp.MustCompile(`class="([^"]*)"`)
	reAttrStyle   = regexp.MustCompile(`style="([^"]*)"`)
	reAttrHref    = regexp.MustCompile(`href="([^"']*)`)
	reClassToken  = regexp.MustCompile(`[A-Za-z][\w-]*`)
	reCreateAnch  = regexp.MustCompile(`(\w+) = document\.createElement\('a'\);`)
	reJSClassName = regexp.MustCompile(`\.className = '([^']+)'`)
)

// themeBlocks returns the declarations of every block that defines the page's
// theme variables: the dark default, the explicit light theme, and auto under
// a light system preference.
func themeBlocks(t *testing.T, css string) map[string]string {
	t.Helper()
	blocks := map[string]string{}
	for _, sel := range []string{`:root, [data-theme="dark"]`, `[data-theme="light"]`, `[data-theme="auto"]`} {
		m := regexp.MustCompile(`(?s)` + regexp.QuoteMeta(sel) + `\s*\{([^}]*)\}`).FindStringSubmatch(css)
		if m == nil {
			t.Fatalf("web/index.html: no %s theme block; the test's regexp and the page have drifted", sel)
		}
		blocks[sel] = m[1]
	}
	return blocks
}

// coloredClasses is every class a style rule gives a color to directly, on
// the rule's own element rather than a descendant or a pseudo-class state.
func coloredClasses(css string) map[string]bool {
	set := map[string]bool{}
	for _, r := range reCSSRule.FindAllStringSubmatch(css, -1) {
		if !reCSSColor.MatchString(r[2]) {
			continue
		}
		for _, sel := range strings.Split(r[1], ",") {
			f := strings.Fields(sel)
			if len(f) == 0 || strings.Contains(f[len(f)-1], ":") {
				continue
			}
			last := f[len(f)-1]
			if !strings.HasPrefix(last, ".") && !strings.HasPrefix(last, "a.") {
				continue
			}
			for _, c := range strings.Split(strings.TrimPrefix(last, "a"), ".")[1:] {
				set[c] = true
			}
		}
	}
	return set
}

// TestWebUIOpenLinksTakeThemeColor pins the color of the a.open links that
// hostLink, filterLink and every other openLink caller render. With no rule
// they fell back to the browser's default link blue, which is unreadable on
// the dark theme's near-black panel (#405). The color has to be a theme
// variable every theme defines, or one theme gets the default back.
func TestWebUIOpenLinksTakeThemeColor(t *testing.T) {
	src := webIndex(t)
	css := reStyleBlock.FindStringSubmatch(src)[1]
	if !strings.Contains(src, `'<a href="#" class="open"'`) {
		t.Fatal("web/index.html: openLink no longer builds a.open; the test and the page have drifted")
	}
	var color string
	for _, r := range reCSSRule.FindAllStringSubmatch(css, -1) {
		if strings.TrimSpace(r[1]) != "a.open" {
			continue
		}
		if m := reCSSColor.FindStringSubmatch(r[2]); m != nil {
			color = strings.TrimSpace(m[1])
		}
	}
	if color == "" {
		t.Fatal("no a.open rule sets a color: host and filter links render in the browser's default link blue")
	}
	if reColorLit.MatchString(color) {
		t.Fatalf("a.open color is the literal %q; use a theme variable so each theme picks its own", color)
	}
	v := reThemeVar.FindStringSubmatch(color)
	if v == nil {
		t.Fatalf("a.open color is %q, want var(--{name}) naming a theme variable", color)
	}
	for sel, body := range themeBlocks(t, css) {
		if !regexp.MustCompile(`--` + regexp.QuoteMeta(v[1]) + `\s*:`).MatchString(body) {
			t.Errorf("a.open takes var(--%s), which the %s theme block does not define", v[1], sel)
		}
	}
}

// TestWebUIScriptLinksHaveThemeColor checks every link the page's script
// builds for a color of its own: an inline var(--...) style, or a class a
// style rule colors. A link with neither renders in the browser default,
// the #405 defect. The release and commit links are the exceptions, colored
// by the .build-line a rule because versionHtml only ever fills the header's
// build line.
func TestWebUIScriptLinksHaveThemeColor(t *testing.T) {
	src := webIndex(t)
	css := reStyleBlock.FindStringSubmatch(src)[1]
	script := reScriptBlock.FindStringSubmatch(src)[1]
	colored := coloredClasses(css)
	inherits := map[string]string{
		"https://github.com/ravinald/bodega/releases/tag/": ".build-line a",
		"https://github.com/ravinald/bodega/commit/":       ".build-line a",
	}
	hasColor := func(class string) bool {
		for _, tok := range reClassToken.FindAllString(class, -1) {
			if colored[tok] {
				return true
			}
		}
		return false
	}

	anchors := reScriptAnch.FindAllString(script, -1)
	if len(anchors) < 5 {
		t.Fatalf("found %d script-built links, want at least 5; the test's regexp and the page have drifted", len(anchors))
	}
	for _, a := range anchors {
		if s := reAttrStyle.FindStringSubmatch(a); s != nil && reCSSColor.MatchString(s[1]) {
			if c := reCSSColor.FindStringSubmatch(s[1]); !strings.HasPrefix(strings.TrimSpace(c[1]), "var(--") {
				t.Errorf("%s: inline color %q is not a theme variable", a, c[1])
			}
			continue
		}
		if c := reAttrClass.FindStringSubmatch(a); c != nil && hasColor(c[1]) {
			continue
		}
		if h := reAttrHref.FindStringSubmatch(a); h != nil {
			if rule, ok := inherits[h[1]]; ok {
				if !strings.Contains(css, rule+" { color: inherit;") {
					t.Errorf("%s relies on %q for its color, and the page no longer has that rule", a, rule)
				}
				continue
			}
		}
		t.Errorf("script-built link has no theme color and renders in the browser default: %s", a)
	}

	created := reCreateAnch.FindAllStringSubmatchIndex(script, -1)
	if len(created) == 0 {
		t.Fatal("found no document.createElement('a') link; the test's regexp and the page have drifted")
	}
	for _, m := range created {
		name := script[m[2]:m[3]]
		rest := script[m[1]:]
		if end := strings.Index(rest, ".appendChild("+name+")"); end >= 0 {
			rest = rest[:end]
		}
		cn := reJSClassName.FindStringSubmatch(rest)
		if cn == nil || !strings.HasPrefix(strings.TrimSpace(rest), name+".") || !hasColor(cn[1]) {
			t.Errorf("link built as %s = document.createElement('a') has no class a rule colors", name)
		}
	}
}

func TestReviewB225ReleaseWithoutKnownCommitStaysPlain(t *testing.T) {
	for _, version := range []string{"v0.2.0", "0.2.0", "0.2.0-rc.1", "v0.2.0-rc.1"} {
		for _, commit := range []string{"none", "", "5a1cdb7d", strings.Repeat("z", 40)} {
			t.Run(version+"/"+commit, func(t *testing.T) {
				status := map[string]any{"version": version, "commit": commit}
				first, refreshed := runVersionProbeStatus(t, status, status)
				for _, line := range []versionLine{first, refreshed} {
					if want := "bodega " + version; line.HTML != want {
						t.Errorf("commit %q: header = %q, want plain text %q", commit, line.HTML, want)
					}
				}
			})
		}
	}
}

// statsProbe loads the page at STATS_PATH and STATS_SEARCH, answers each
// request from STATS_ROUTES (the longest matching prefix wins, with its
// status), runs STATS_STEPS, and reports what the detail pane holds, every
// URL the page requested and the URL the stats view put in the address bar.
const statsProbe = `
const __routes = JSON.parse(process.env.STATS_ROUTES || '{}');
const __prefixes = Object.keys(__routes).sort((a, b) => b.length - a.length);
const __asked = [];
globalThis.fetch = async function(url) {
  __asked.push(url);
  for (const p of __prefixes) {
    if (url.startsWith(p)) {
      const r = __routes[p];
      return {ok: r.status < 400, status: r.status, json: async () => r.body, text: async () => typeof r.body === 'string' ? r.body : JSON.stringify(r.body)};
    }
  }
  return {ok: false, status: 404, json: async () => null, text: async () => ''};
};
(async () => {
  location.pathname = process.env.STATS_PATH || '/';
  location.search = process.env.STATS_SEARCH || '';
  await init();
  for (const st of JSON.parse(process.env.STATS_STEPS || 'null') || []) {
    if (st.search !== undefined) await statsSearch(st.search);
    if (st.show) await showStats(st.show);
    if (st.kind !== undefined) await statsKind(st.kind);
    if (st.scale !== undefined) await setStatsScale(st.scale);
  }
  await new Promise(setImmediate);
  const d = document.getElementById('detail');
  let stored;
  try { stored = localStorage.getItem(statsScaleKey); } catch (_) { stored = 'refused'; }
  console.log(JSON.stringify({html: d._html, text: d.textContent, asked: __asked, scale: statsScale, stored: stored, url: statsLocation}));
})().catch(e => { console.error(e); process.exit(1); });
`

type statsRoute struct {
	Status int `json:"status"`
	Body   any `json:"body"`
}

type statsPage struct {
	HTML  string   `json:"html"`
	Text  string   `json:"text"`
	Asked []string `json:"asked"`
	URL   string   `json:"url"`
	// Scale is the chart scale in force, and Stored what localStorage holds
	// for it ("refused" when storage throws).
	Scale  string  `json:"scale"`
	Stored *string `json:"stored"`
}

func runStatsPage(t *testing.T, path, search string, routes map[string]statsRoute, steps ...map[string]any) statsPage {
	t.Helper()
	return runStatsPageStorage(t, "", path, search, routes, steps...)
}

// runStatsPageStorage is runStatsPage in a browser whose localStorage holds
// storage, a HARNESS_STORAGE value.
func runStatsPageStorage(t *testing.T, storage, path, search string, routes map[string]statsRoute, steps ...map[string]any) statsPage {
	t.Helper()
	r, _ := json.Marshal(routes)
	st, _ := json.Marshal(steps)
	out := runScript(t, statsProbe, "STATS_PATH="+path, "STATS_SEARCH="+search, "STATS_ROUTES="+string(r), "STATS_STEPS="+string(st), "HARNESS_STORAGE="+storage)
	var got statsPage
	if err := json.Unmarshal(out, &got); err != nil {
		t.Fatalf("decode probe output %q: %v", out, err)
	}
	return got
}

func (p statsPage) asked(prefix string) []string {
	var out []string
	for _, u := range p.Asked {
		if strings.HasPrefix(u, prefix) {
			out = append(out, u)
		}
	}
	return out
}

// statsRoutes answers as a server holding one apt package that web-01 pulled
// twice and an unbound address pulled once.
func statsRoutes(signedIn bool) map[string]statsRoute {
	held := int64(5 << 20)
	routes := map[string]statsRoute{
		"/api/v1/packages": {200, map[string]any{"apt": []map[string]any{{"name": "hello", "type": "apt", "versions": []map[string]any{{"version": "2.10"}}}}}},
		"/api/v1/status":   {200, map[string]any{"entry_count": map[string]int{"apt": 1}}},
		"/api/v1/metrics":  {200, map[string]any{"global": map[string]any{"packages": 1, "versions": 1, "storage_bytes": 2048}, "by_type": map[string]any{"apt": map[string]any{"packages": 1}}}},
		"/api/v1/stats": {200, map[string]any{
			"window": "24h", "since": "2026-12-10T12:30:00Z", "generated_at": "2026-12-11T12:30:00Z",
			"totals":  map[string]any{"pulls": 3, "index_reads": 4, "cache_hits": 1, "cache_misses": 1, "bytes_served": 3 << 20, "bytes_from_cache": 1 << 20, "refusals": 2, "identities": 1, "unbound_clients": 1},
			"by_type": []map[string]any{{"type": "apt", "pulls": 3, "cache_hits": 1, "cache_misses": 1, "refusals": 2, "bytes_served": 3 << 20}},
			"series":  []map[string]any{{"start": "2026-12-11T11:00:00Z", "pulls": 1, "bytes": 10}, {"start": "2026-12-11T12:00:00Z", "pulls": 2, "bytes": 20}},
			"storage": map[string]any{"computed_at": "2026-12-11T12:20:00Z", "by_type": []map[string]any{{"type": "apt", "objects": 2, "bytes": held}}, "total": map[string]any{"type": "", "objects": 2, "bytes": held}},
		}},
		"/api/v1/stats/hosts": {200, map[string]any{"window": "24h", "hosts": []map[string]any{
			{"identity": "web-01", "pulls": 2, "bytes": 2 << 20, "last_seen": "2026-12-11T12:00:00Z", "by_type": []map[string]any{{"type": "apt", "pulls": 2, "bytes": 2 << 20}}},
			{"client_ip": "10.0.0.5", "pulls": 1, "bytes": 1 << 20, "last_seen": "2026-12-11T11:00:00Z", "by_type": []map[string]any{{"type": "apt", "pulls": 1, "bytes": 1 << 20}}},
		}}},
		"/api/v1/audit": {200, []map[string]any{
			{"Timestamp": "2026-12-11T12:00:00Z", "PkgType": "apt", "PkgName": "pool/main/h/hello/hello_2.10_amd64.deb", "Bytes": 1 << 20, "ServedFrom": "cache_hit", "ObjectKey": "k"},
			{"Timestamp": "2026-12-11T11:00:00Z", "PkgType": "apt", "PkgName": "dists/noble/InRelease", "Bytes": nil, "ServedFrom": ""},
		}},
		"/api/v1/inventory/web-01": {200, map[string]any{"identity": "web-01"}},
	}
	if signedIn {
		routes["/api/v1/auth/session"] = statsRoute{200, adminSession}
	}
	return routes
}

// /stats opens the stats view from what the API answered: the cards, a bar
// per series point, the per-type table with the bytes storage holds, and for
// an admin session the hosts table, each host linking its drill-down.
func TestWebStatsView(t *testing.T) {
	got := runStatsPage(t, "/stats", "?window=24h", statsRoutes(true))
	for _, want := range []string{
		`<div class="value">3</div><div class="label">Pulls</div>`,
		`<div class="value">3.0 MiB</div><div class="label">Bytes served</div>`,
		`<div class="value">50%</div><div class="label">Cache hit ratio</div>`,
		`<div class="value">2</div><div class="label">Active hosts</div>`,
		`<div class="value">1</div><div class="label">Unbound clients</div>`,
		`<th>Bytes held</th>`, `<td>5.0 MiB</td>`,
		`data-stats-host="web-01"`, `data-stats-client="10.0.0.5"`,
		`Hosts (2)`, `id="stats-search"`,
	} {
		if !strings.Contains(got.HTML, want) {
			t.Errorf("stats view lacks %s:\n%s", want, got.HTML)
		}
	}
	if n := strings.Count(got.HTML, `class="stats-bar"`); n != 2 {
		t.Errorf("stats view draws %d bars, want one per series point (2)", n)
	}
	if got.URL != "/stats?window=24h" {
		t.Errorf("address bar = %q, want /stats?window=24h", got.URL)
	}
	if len(got.asked("/api/v1/stats/hosts?window=24h")) != 1 {
		t.Errorf("hosts table not read from /api/v1/stats/hosts: %v", got.Asked)
	}

	week := runStatsPage(t, "/stats", "?window=7d", statsRoutes(true))
	if len(week.asked("/api/v1/stats?window=7d")) != 1 || week.URL != "/stats?window=7d" {
		t.Errorf("?window=7d asked %v and kept %q", week.Asked, week.URL)
	}
}

// Signed out, the overview still shows the traffic, and the hosts table is
// the sign-in note: the page never asks for the per-host route.
func TestWebStatsSignedOutHidesHosts(t *testing.T) {
	got := runStatsPage(t, "/stats", "", statsRoutes(false))
	if !strings.Contains(got.HTML, "Sign in with a token holding admin to see which hosts pulled what") {
		t.Errorf("signed-out stats view has no sign-in note:\n%s", got.HTML)
	}
	if strings.Contains(got.HTML, "web-01") || len(got.asked("/api/v1/stats/hosts")) != 0 {
		t.Errorf("signed-out page asked for or showed hosts: %v", got.Asked)
	}
	if !strings.Contains(got.HTML, `<div class="label">Pulls</div>`) {
		t.Error("signed-out page dropped the traffic it may see")
	}
}

// hostsRefusals asks a real server for /api/v1/stats/hosts the three ways it
// refuses an admin read, and returns each text/plain body as written: from an
// address outside admin_permit_cidr, with no credential, and with a token
// holding only read.
func hostsRefusals(t *testing.T) (acl, noCredential, scope string) {
	t.Helper()
	s := newACLServer(t, &config.Config{AdminPermitCIDR: []string{"127.0.0.0/8", "10.0.0.0/8"}})
	admin := adminReader(t, s)
	const reader = "bodega_ak_stats_reader" //nolint:gosec // G101: test fixture, not a credential.
	if err := s.auditDB.InsertScopedToken(context.Background(), "stats-reader", "stats-reader",
		audit.HashToken(reader, s.pepper), "", audit.ScopeRead, "test", nil); err != nil {
		t.Fatalf("insert read token: %v", err)
	}
	h := s.handler()
	get := func(addr, token string) string {
		req := httptest.NewRequest(http.MethodGet, "/api/v1/stats/hosts?window=24h", nil)
		req.RemoteAddr = addr
		if token != "" {
			req.Header.Set("Authorization", "Bearer "+token)
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusForbidden || !strings.HasPrefix(rec.Header().Get("Content-Type"), "text/plain") {
			t.Fatalf("GET from %s = %d %s, want a text/plain 403", addr, rec.Code, rec.Header().Get("Content-Type"))
		}
		return rec.Body.String()
	}
	return get("192.0.2.9:4000", admin), get("127.0.0.1:4000", ""), get("127.0.0.1:4000", reader)
}

// A signed-in admin page refused the hosts read names the cause the server
// gave, not one sentence for every 403: the address outside the admin ACL
// with the address the server saw, a sign-in that no longer reaches the
// server, or the scope the token lacks.
func TestWebStatsHostsRefusalNamesCause(t *testing.T) {
	acl, noCred, scope := hostsRefusals(t)
	for _, tc := range []struct {
		name, body string
		want       []string
		not        []string
	}{
		{"acl", acl,
			[]string{"outside the admin ACL", "192.0.2.9", "bodega acl admin add {cidr}", "trusted_proxies"},
			[]string{"Sign in again", "lacks the scope"}},
		{"no credential", noCred,
			[]string{"the sign-in is gone", "Sign in again"},
			[]string{"admin_permit_cidr", "lacks the scope"}},
		{"scope", scope,
			[]string{"lacks the scope admin"},
			[]string{"admin_permit_cidr", "Sign in again"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			routes := statsRoutes(true)
			routes["/api/v1/stats/hosts"] = statsRoute{http.StatusForbidden, tc.body}
			got := runStatsPage(t, "/stats", "?window=24h", routes)
			for _, w := range tc.want {
				if !strings.Contains(got.HTML, w) {
					t.Errorf("refusal for %q lacks %q:\n%s", tc.body, w, got.HTML)
				}
			}
			for _, n := range tc.not {
				if strings.Contains(got.HTML, n) {
					t.Errorf("refusal for %q states a cause it did not carry (%q):\n%s", tc.body, n, got.HTML)
				}
			}
		})
	}

	// The drill-down's audit read goes through the same fetch and refusal.
	routes := statsRoutes(true)
	routes["/api/v1/audit"] = statsRoute{http.StatusForbidden, acl}
	got := runStatsPage(t, "/stats", "?window=7d&host=web-01", routes)
	if !strings.Contains(got.HTML, "Last 100 package fetches") || !strings.Contains(got.HTML, "192.0.2.9") {
		t.Errorf("drill-down's refused audit read does not name the address the server saw:\n%s", got.HTML)
	}
}

// A 403 whose body names no cause the page knows shows the server's words,
// escaped: a proxy's refusal page reaches the pane as text, never as markup.
func TestWebStatsHostsRefusalEscapesBody(t *testing.T) {
	routes := statsRoutes(true)
	routes["/api/v1/stats/hosts"] = statsRoute{http.StatusForbidden, `Denied by edge <script>alert(1)</script>`}
	got := runStatsPage(t, "/stats", "?window=24h", routes)
	if strings.Contains(got.HTML, "<script>") {
		t.Fatalf("refusal body rendered as markup:\n%s", got.HTML)
	}
	if !strings.Contains(got.HTML, "Denied by edge &lt;script&gt;alert(1)&lt;/script&gt;") {
		t.Errorf("refusal does not show the server's text, escaped:\n%s", got.HTML)
	}
	if strings.Contains(got.HTML, "admin_permit_cidr") {
		t.Errorf("refusal names admin_permit_cidr, which the body did not:\n%s", got.HTML)
	}
}

// ?host= opens a host's drill-down: its cards and per-type table from the
// hosts route, its last 100 fetches from the audit route under the same
// filter, and its inventory link when it has reports. ?client= takes an
// unbound address the same way.
func TestWebStatsDrillDown(t *testing.T) {
	got := runStatsPage(t, "/stats", "?window=7d&host=web-01", statsRoutes(true))
	if len(got.asked("/api/v1/stats/hosts?window=7d&identity=web-01")) != 1 {
		t.Errorf("drill-down did not read the host's stats: %v", got.Asked)
	}
	if len(got.asked("/api/v1/audit?type=serve_fetch&limit=100&identity=web-01")) != 1 {
		t.Errorf("drill-down did not read the host's last 100 fetches: %v", got.Asked)
	}
	for _, want := range []string{"Last 100 package fetches", "hello_2.10_amd64.deb", "cache_hit", "unrecorded", `data-inventory="web-01"`, `<div class="label">Last seen</div>`} {
		if !strings.Contains(got.HTML, want) {
			t.Errorf("drill-down lacks %q:\n%s", want, got.HTML)
		}
	}
	if got.URL != "/stats?window=7d&host=web-01&kind=package" {
		t.Errorf("address bar = %q", got.URL)
	}

	client := runStatsPage(t, "/stats", "?client=10.0.0.5", statsRoutes(true))
	if len(client.asked("/api/v1/stats/hosts?window=24h&client=10.0.0.5")) != 1 || len(client.asked("/api/v1/audit?type=serve_fetch&limit=100&client=10.0.0.5")) != 1 {
		t.Errorf("client drill-down asked %v", client.Asked)
	}
	if len(client.asked("/api/v1/inventory")) != 0 {
		t.Error("an unbound address has no inventory, and the page asked for one")
	}
}

// A host's fetch list shows package fetches by default and switches to
// index reads or every fetch from controls above it, asking the audit route
// for that kind within the window rather than filtering the rows it already
// holds, so an apt update's index reads cannot push the packages out (#522).
func TestWebStatsFetchKind(t *testing.T) {
	routes := statsRoutes(true)
	routes["/api/v1/stats/hosts"] = statsRoute{200, map[string]any{"window": "7d", "since": "2026-12-04T12:30:00Z", "hosts": []map[string]any{}}}
	routes["/api/v1/audit"] = statsRoute{200, []map[string]any{
		{"Timestamp": "2026-12-11T12:00:00Z", "PkgType": "apt", "PkgName": "pool/main/h/hello/hello_2.10_amd64.deb", "ObjectKey": "k", "Kind": "package"},
		{"Timestamp": "2026-12-11T11:00:00Z", "PkgType": "apt", "PkgName": "dists/noble/InRelease", "Kind": "index"},
	}}
	const since = "&since=2026-12-04T12%3A30%3A00Z"

	def := runStatsPage(t, "/stats", "?window=7d&host=web-01", routes)
	if len(def.asked("/api/v1/audit?type=serve_fetch&limit=100&identity=web-01&kind=package"+since)) != 1 {
		t.Errorf("default view did not ask for package fetches in the window: %v", def.Asked)
	}
	if def.URL != "/stats?window=7d&host=web-01&kind=package" {
		t.Errorf("default address bar = %q, want kind=package in it", def.URL)
	}
	for _, want := range []string{
		"Last 100 package fetches",
		`<button class="tree-action-btn active" onclick="statsKind('package')">Packages</button>`,
		`onclick="statsKind('index')">Indexes</button>`, `onclick="statsKind('all')">All</button>`,
		`<span class="fetch-kind" title="package"><span aria-hidden="true">` + "\U0001F4E6" + `</span><span class="sr-only">package</span></span>`,
		`<span class="fetch-kind" title="index"><span aria-hidden="true">` + "\U0001F4C4" + `</span><span class="sr-only">index</span></span>`,
	} {
		if !strings.Contains(def.HTML, want) {
			t.Errorf("default view lacks %s:\n%s", want, def.HTML)
		}
	}
	if strings.Index(def.HTML, `class="sr-only">package`) > strings.Index(def.HTML, "hello_2.10_amd64.deb") {
		t.Error("the kind icon does not come ahead of the package name")
	}

	for _, tc := range []struct{ kind, asked, url, heading string }{
		{"index", "&kind=index" + since, "&kind=index", "Last 100 index fetches"},
		{"all", since, "&kind=all", "Last 100 fetches"},
		{"package", "&kind=package" + since, "&kind=package", "Last 100 package fetches"},
	} {
		// Clicking the control from another kind's view.
		from := "index"
		if tc.kind == "index" {
			from = "all"
		}
		got := runStatsPage(t, "/stats", "?window=7d&host=web-01&kind="+from, routes, map[string]any{"kind": tc.kind})
		last := got.asked("/api/v1/audit")[len(got.asked("/api/v1/audit"))-1]
		if last != "/api/v1/audit?type=serve_fetch&limit=100&identity=web-01"+tc.asked {
			t.Errorf("%s control asked %q", tc.kind, last)
		}
		if got.URL != "/stats?window=7d&host=web-01"+tc.url {
			t.Errorf("%s control put %q in the address bar", tc.kind, got.URL)
		}
		if !strings.Contains(got.HTML, "<h3>"+tc.heading+"</h3>") || !strings.Contains(got.HTML, `active" onclick="statsKind('`+tc.kind+`')`) {
			t.Errorf("%s control: heading or active button wrong:\n%s", tc.kind, got.HTML)
		}
		// A reload of that address opens the same kind.
		reload := runStatsPage(t, "/stats", strings.TrimPrefix(got.URL, "/stats"), routes)
		if len(reload.asked("/api/v1/audit?type=serve_fetch&limit=100&identity=web-01"+tc.asked)) != 1 || reload.URL != got.URL {
			t.Errorf("reloading %q asked %v and kept %q", got.URL, reload.Asked, reload.URL)
		}
	}

	routes["/api/v1/audit"] = statsRoute{200, []map[string]any{}}
	empty := runStatsPage(t, "/stats", "?window=7d&host=web-01", routes)
	if !strings.Contains(empty.HTML, "No package fetches recorded in this window.") {
		t.Errorf("empty package list does not name the kind and the window:\n%s", empty.HTML)
	}
	idx := runStatsPage(t, "/stats", "?window=7d&host=web-01&kind=index", routes)
	if !strings.Contains(idx.HTML, "No index fetches recorded in this window.") {
		t.Errorf("empty index list does not name the kind and the window:\n%s", idx.HTML)
	}
}

// The search box takes host:, ip: and pkg:, each matched exactly; a package
// opens the hosts that pulled it and links its catalog entry.
func TestWebStatsSearchTerms(t *testing.T) {
	for _, tc := range []struct {
		term, url, asked string
	}{
		{"host:web-01", "/stats?window=24h&host=web-01&kind=package", "/api/v1/stats/hosts?window=24h&identity=web-01"},
		{"ip:10.0.0.5", "/stats?window=24h&client=10.0.0.5&kind=package", "/api/v1/stats/hosts?window=24h&client=10.0.0.5"},
		{"pkg:apt/hello", "/stats?window=24h&pkg=apt%2Fhello", "/api/v1/stats/hosts?window=24h&pkg_type=apt&name=hello"},
	} {
		got := runStatsPage(t, "/stats", "", statsRoutes(true), map[string]any{"search": tc.term})
		if got.URL != tc.url || len(got.asked(tc.asked)) != 1 {
			t.Errorf("%s: address %q, asked %v; want %q and %q", tc.term, got.URL, got.Asked, tc.url, tc.asked)
		}
		if tc.term == "pkg:apt/hello" {
			for _, want := range []string{"Hosts that pulled it (2)", `data-type="apt" data-name="hello"`, `data-stats-host="web-01"`} {
				if !strings.Contains(got.HTML, want) {
					t.Errorf("package view lacks %s:\n%s", want, got.HTML)
				}
			}
		}
	}
	got := runStatsPage(t, "/stats", "", statsRoutes(true), map[string]any{"search": "requests"})
	if !strings.Contains(got.HTML, "Search takes host:{identity}, ip:{addr} or pkg:{type}/{name}") {
		t.Errorf("a bare term was not refused with the forms named:\n%s", got.HTML)
	}
}

// Under a write-only sink the page says the sink keeps no table and shows no
// zeros, and still shows what storage holds.
func TestWebStatsWriteOnlySinkShowsNoZeros(t *testing.T) {
	routes := statsRoutes(true)
	routes["/api/v1/stats"] = statsRoute{501, map[string]any{
		"window": "24h", "sink": "jsonl", "error": "audit_sink \"jsonl\" is write-only",
		"storage": map[string]any{"computed_at": "2026-12-11T12:20:00Z", "by_type": []map[string]any{{"type": "apt", "objects": 2, "bytes": 2048}}, "total": map[string]any{"objects": 2, "bytes": 2048}},
	}}
	got := runStatsPage(t, "/stats", "", routes)
	if !strings.Contains(got.HTML, "The configured audit sink (jsonl) keeps no table") {
		t.Errorf("501 page does not name the sink:\n%s", got.HTML)
	}
	if strings.Contains(got.HTML, "dash-card") || strings.Contains(got.HTML, "stats-bar") {
		t.Errorf("501 page draws cards or bars, which would read as zeros:\n%s", got.HTML)
	}
	if !strings.Contains(got.HTML, "Storage held") || !strings.Contains(got.HTML, "2.0 KiB") {
		t.Errorf("501 page dropped the storage table:\n%s", got.HTML)
	}

	dash := runStatsPage(t, "/", "", routes)
	if !strings.Contains(dash.HTML, "keeps no table") || strings.Contains(dash.HTML, `<div class="label">Bytes served</div>`) {
		t.Errorf("dashboard traffic row under a write-only sink:\n%s", dash.HTML)
	}
}

// The index dashboard carries the last 24h above the catalog cards, linking
// /stats, and a Cache card beside Storage from the storage measurement; the
// header links /stats on every view.
func TestWebDashboardTrafficRow(t *testing.T) {
	got := runStatsPage(t, "/", "", statsRoutes(false))
	row := strings.Index(got.HTML, "Traffic, last 24h")
	cards := strings.Index(got.HTML, `<div class="label">Packages</div>`)
	if row < 0 || cards < 0 || row > cards {
		t.Fatalf("traffic row missing or below the catalog cards:\n%s", got.HTML)
	}
	for _, want := range []string{`href="stats"`, `<div class="label">Pulls</div>`, `<div class="label">Bytes served</div>`,
		`<div class="label">Cache hit ratio</div>`, `<div class="label">Active hosts</div>`, `<div class="value">5.0 MiB</div><div class="label">Cache</div>`} {
		if !strings.Contains(got.HTML, want) {
			t.Errorf("dashboard lacks %s", want)
		}
	}
	if len(got.asked("/api/v1/stats?window=24h")) != 1 {
		t.Errorf("dashboard did not read /api/v1/stats: %v", got.Asked)
	}
	if !strings.Contains(webIndex(t), `<a href="stats" id="stats-link"`) {
		t.Error("the header carries no link to /stats")
	}
}

func TestReviewF135StatsSignInLoadsHosts(t *testing.T) {
	routes := statsRoutes(true)
	routes["/api/v1/auth/session"] = statsRoute{200, map[string]any{"authenticated": false}}
	r, err := json.Marshal(routes)
	if err != nil {
		t.Fatal(err)
	}
	a, err := json.Marshal(adminSession)
	if err != nil {
		t.Fatal(err)
	}
	probe := strings.Replace(statsProbe, "  await init();", `  await init();
  __routes['/api/v1/auth/session'].body = JSON.parse(process.env.REVIEW_ADMIN);
  document.getElementById('session-token').value = 'test-admin';
  await authSignIn({preventDefault() {}});
  __reloads = location.reloads;
  await init();`, 1)
	probe = strings.Replace(probe, "const __asked = [];", "const __asked = [];\nlet __reloads = 0;", 1)
	probe = strings.Replace(probe, "url: statsLocation}", "url: statsLocation, reloads: __reloads}", 1)
	out := runScript(t, probe, "STATS_PATH=/stats", "STATS_ROUTES="+string(r), "REVIEW_ADMIN="+string(a))
	var got struct {
		statsPage
		Reloads int `json:"reloads"`
	}
	if err := json.Unmarshal(out, &got); err != nil {
		t.Fatal(err)
	}
	if got.Reloads != 1 {
		t.Fatalf("a sign-in on /stats reloaded the page %d times, want 1", got.Reloads)
	}
	if !strings.Contains(got.HTML, "Hosts (2)") || strings.Contains(got.HTML, "Sign in with a token") {
		t.Fatalf("admin signed in on /stats but hosts did not load; asked=%v; html=%s", got.Asked, got.HTML)
	}
}

// prefixProbe loads the page at PREFIX_BASE, then at PREFIX_BASE + "stats",
// drills into a host, and leaves the stats view through refresh, recording
// every address the page wrote through history.
const prefixProbe = `
const __routes = JSON.parse(process.env.STATS_ROUTES || '{}');
const __prefixes = Object.keys(__routes).sort((a, b) => b.length - a.length);
globalThis.fetch = async function(url) {
  for (const p of __prefixes) {
    if (url.startsWith(p)) {
      const r = __routes[p];
      return {ok: r.status < 400, status: r.status, json: async () => r.body, text: async () => typeof r.body === 'string' ? r.body : JSON.stringify(r.body)};
    }
  }
  return {ok: false, status: 404, json: async () => null, text: async () => ''};
};
function __go(u) {
  const i = u.indexOf('?');
  location.pathname = i < 0 ? u : u.slice(0, i);
  location.search = i < 0 ? '' : u.slice(i);
}
const __pushed = [], __replaced = [];
globalThis.history = {
  pushState(s, t, u) { __pushed.push(u); __go(u); },
  replaceState(s, t, u) { __replaced.push(u); __go(u); },
};
(async () => {
  const base = process.env.PREFIX_BASE;
  const out = {};
  __go(base);
  out.baseIsStats = isStatsPath();
  await init();
  await new Promise(setImmediate);
  out.dashboard = document.getElementById('detail')._html;
  __go(base + 'stats?window=24h');
  out.statsIsStats = isStatsPath();
  await init();
  out.opened = statsLocation;
  await showStats({window: '7d', host: 'web-01'});
  out.drilled = document.getElementById('detail')._html;
  out.drilledIsStats = isStatsPath();
  out.pushed = __pushed.slice();
  await refresh();
  out.replaced = __replaced.slice();
  out.left = location.pathname + location.search;
  out.leftIsStats = isStatsPath();
  console.log(JSON.stringify(out));
})().catch(e => { console.error(e); process.exit(1); });
`

type prefixPage struct {
	BaseIsStats    bool     `json:"baseIsStats"`
	Dashboard      string   `json:"dashboard"`
	StatsIsStats   bool     `json:"statsIsStats"`
	Opened         string   `json:"opened"`
	Drilled        string   `json:"drilled"`
	DrilledIsStats bool     `json:"drilledIsStats"`
	Pushed         []string `json:"pushed"`
	Replaced       []string `json:"replaced"`
	Left           string   `json:"left"`
	LeftIsStats    bool     `json:"leftIsStats"`
}

var reStatsHref = regexp.MustCompile(`<a href="([^"]*)"[^>]*>(?:details|All traffic|Stats)</a>`)

// A reverse proxy may publish the page under a path prefix, mapping that
// prefix to bodega's /. Every path the page writes for itself (the stats
// links, the address the stats view pushes, and the address it restores on
// leaving) stays under the prefix, so nothing navigates to the proxy's root.
// At / the page writes exactly the paths it always has. Issue #513.
func TestWebStatsStaysUnderPathPrefix(t *testing.T) {
	r, _ := json.Marshal(statsRoutes(true))
	for _, base := range []string{"/", "/pkg/"} {
		t.Run(base, func(t *testing.T) {
			out := runScript(t, prefixProbe, "PREFIX_BASE="+base, "STATS_ROUTES="+string(r))
			var got prefixPage
			if err := json.Unmarshal(out, &got); err != nil {
				t.Fatalf("decode probe output %q: %v", out, err)
			}
			if got.BaseIsStats || !got.StatsIsStats || !got.DrilledIsStats || got.LeftIsStats {
				t.Errorf("isStatsPath at %s = %v, at %sstats = %v/%v, after leaving = %v; want false, true, false",
					base, got.BaseIsStats, base, got.StatsIsStats, got.DrilledIsStats, got.LeftIsStats)
			}
			if want := base + "stats?window=24h"; got.Opened != want {
				t.Errorf("opening %sstats put %q in the address bar, want %q", base, got.Opened, want)
			}
			if want := []string{base + "stats?window=7d&host=web-01&kind=package"}; !slices.Equal(got.Pushed, want) {
				t.Errorf("drilling into a host pushed %q, want %q", got.Pushed, want)
			}
			if want := []string{base}; !slices.Equal(got.Replaced, want) || got.Left != base {
				t.Errorf("leaving the stats view replaced %q and left %q, want %q", got.Replaced, got.Left, base)
			}

			header := regexp.MustCompile(`<a href="([^"]*)" id="stats-link"`).FindStringSubmatch(webIndex(t))
			if header == nil {
				t.Fatal("the header carries no stats link")
			}
			links := map[string]string{"header": header[1]}
			if m := reStatsHref.FindStringSubmatch(got.Dashboard); m != nil {
				links["dashboard traffic"] = m[1]
			}
			if m := reStatsHref.FindStringSubmatch(got.Drilled); m != nil {
				links["All traffic"] = m[1]
			}
			if len(links) != 3 {
				t.Fatalf("found %d of the 3 stats links: %v", len(links), links)
			}
			for _, from := range []string{base, base + "stats"} {
				page, _ := url.Parse("https://admin.example.com" + from)
				for name, href := range links {
					ref, err := url.Parse(href)
					if err != nil {
						t.Fatalf("%s link %q: %v", name, href, err)
					}
					if got := page.ResolveReference(ref).Path; got != base+"stats" {
						t.Errorf("on %s the %s link %q opens %s, want %sstats", from, name, href, got, base)
					}
				}
			}
		})
	}
}

var (
	reRootAttr    = regexp.MustCompile(`\b(href|src)\s*=\s*["'](/[^"']*)`)
	reRootHistory = regexp.MustCompile(`\b(pushState|replaceState)\([^,]*,[^,]*,\s*["'](/[^"']*)`)
)

// The page reaches its own views and assets by relative paths, so a reverse
// proxy can publish it under any prefix. Only the API stays root-absolute,
// at /api/v1/, which the proxy maps on its own. Issue #513.
func TestWebPageWritesNoRootAbsolutePath(t *testing.T) {
	for i, line := range strings.Split(webIndex(t), "\n") {
		for _, re := range []*regexp.Regexp{reRootAttr, reRootHistory} {
			for _, m := range re.FindAllStringSubmatch(line, -1) {
				if !strings.HasPrefix(m[2], "/api/v1/") {
					t.Errorf("web/index.html:%d: %s writes the root-absolute path %q", i+1, m[1], m[2])
				}
			}
		}
	}
}

// The Web sign-in section of usage.md tells an operator publishing the page
// under a path prefix which two paths the proxy maps, and why the API is the
// second one. Issue #513.
func TestDocsDescribePathPrefixProxy(t *testing.T) {
	raw, err := os.ReadFile("../../docs/usage.md")
	if err != nil {
		t.Fatal(err)
	}
	_, signin, ok := strings.Cut(string(raw), "\n### Web sign-in")
	if !ok {
		t.Fatal("usage.md has no Web sign-in section")
	}
	signin, _, _ = strings.Cut(signin, "\n### ")
	for _, want := range []string{
		"The page may be published under a path prefix",
		"The proxy maps that prefix to bodega's `/` and maps `/api/v1/` to bodega's `/api/v1/`, because the page calls the API from the root.",
		"every view, stats included, then works through the proxy",
	} {
		if !strings.Contains(signin, want) {
			t.Errorf("the Web sign-in section of usage.md does not say %q", want)
		}
	}
}

// A host's fetch table names what each row fetched: a name linked to its
// catalog entry when the catalog holds it, and to the hosts that pulled it
// otherwise, with a copy icon; a by-hash row adds a marker titled with the
// request and a second icon copying it; a row written before the request was
// kept shows its name alone with one icon.
func TestWebStatsFetchTableNamesWhatWasFetched(t *testing.T) {
	digest := strings.Repeat("ab", 32)
	byHash := "/apt/dists/noble/main/i18n/by-hash/SHA256/" + digest
	routes := statsRoutes(true)
	routes["/api/v1/audit"] = statsRoute{200, []map[string]any{
		{"Timestamp": "2026-12-11T12:00:00Z", "PkgType": "apt", "PkgName": "hello", "PkgVersion": "2.10", "ObjectKey": "k",
			"Details": `{"request_path":"/apt/pool/main/h/hello/hello_2.10_amd64.deb"}`},
		{"Timestamp": "2026-12-11T11:30:00Z", "PkgType": "apt", "PkgName": "xxd", "PkgVersion": "9.1.0016-1ubuntu7.22", "ObjectKey": "k2",
			"Details": `{"request_path":"/apt/pool/main/v/vim/xxd_9.1.0016-1ubuntu7.22_amd64.deb"}`},
		{"Timestamp": "2026-12-11T11:00:00Z", "PkgType": "apt", "PkgName": "noble/main/i18n/Translation-en",
			"Details": `{"request_path":"` + byHash + `","by_hash":true}`},
		{"Timestamp": "2026-12-11T10:00:00Z", "PkgType": "apt", "PkgName": "dists/noble/InRelease"},
	}}
	got := runStatsPage(t, "/stats", "?host=web-01", routes)
	rows := strings.Split(got.HTML, "<tr>")
	row := func(name string) string {
		for _, r := range rows {
			if strings.Contains(r, name) && strings.Contains(r, "2026-12-11T") {
				return r
			}
		}
		t.Fatalf("no fetch row names %s:\n%s", name, got.HTML)
		return ""
	}

	hello := row(">hello<")
	if !strings.Contains(hello, `data-type="apt" data-name="hello">hello</a>`) {
		t.Errorf("a cataloged package does not link its catalog entry: %s", hello)
	}
	xxd := row(">xxd<")
	if !strings.Contains(xxd, `data-stats-pkg="apt/xxd">xxd</a>`) {
		t.Errorf("an uncataloged package does not link the hosts that pulled it: %s", xxd)
	}
	for name, r := range map[string]string{"hello": hello, "xxd": xxd} {
		if strings.Count(r, `class="copy-link"`) != 1 || !strings.Contains(r, `title="Copy name" data-url="`+name+`"`) || strings.Contains(r, "by hash") {
			t.Errorf("%s: want one copy icon copying the name and no by-hash marker: %s", name, r)
		}
	}

	idx := row("Translation-en")
	for _, want := range []string{
		`data-stats-pkg="apt/noble/main/i18n/Translation-en"`,
		`title="Copy name" data-url="noble/main/i18n/Translation-en"`,
		`<span class="type-badge" title="` + byHash + `">by hash</span>`,
		`title="Copy request path" data-url="` + byHash + `"`,
	} {
		if !strings.Contains(idx, want) {
			t.Errorf("by-hash row lacks %s: %s", want, idx)
		}
	}
	if n := strings.Count(idx, `class="copy-link"`); n != 2 {
		t.Errorf("by-hash row carries %d copy icons, want 2: %s", n, idx)
	}

	old := row("dists/noble/InRelease")
	if strings.Contains(old, "<a ") || strings.Count(old, `class="copy-link"`) != 1 || strings.Contains(old, "by hash") {
		t.Errorf("a row with no recorded request is not its name and one copy icon: %s", old)
	}
}

// seriesProbe prints what seriesHtml draws for each window from
// SERIES_POINTS, a window to point-count map, the points starting at
// midnight UTC an hour or a day apart, the last one carrying the most pulls.
const seriesProbe = `
const __out = {};
for (const [w, n] of Object.entries(JSON.parse(process.env.SERIES_POINTS))) {
  const step = w === '24h' ? 3600000 : 86400000, base = Date.UTC(2026, 11, 1);
  const pts = [];
  for (let i = 0; i < n; i++) pts.push({start: new Date(base + i * step).toISOString().replace('.000', ''), pulls: i + 1, bytes: 0});
  __out[w] = seriesHtml(pts, w);
}
console.log(JSON.stringify(__out));
`

// The pulls chart has a y axis from 0 to the window's largest count and an x
// axis labeled in UTC every 6 hours over 24h, every day over 7d and every 5
// days over 30d, and each bar keeps its title.
func TestWebStatsSeriesAxes(t *testing.T) {
	out := runScript(t, seriesProbe, `SERIES_POINTS={"24h":24,"7d":7,"30d":30}`)
	var got map[string]string
	if err := json.Unmarshal(out, &got); err != nil {
		t.Fatalf("decode probe output %q: %v", out, err)
	}
	reTick := regexp.MustCompile(`<span style="left:[0-9.]+%">([^<]*)</span>`)
	for _, tc := range []struct {
		w     string
		max   int
		ticks []string
	}{
		{"24h", 24, []string{"00:00", "06:00", "12:00", "18:00"}},
		{"7d", 7, []string{"12-01", "12-02", "12-03", "12-04", "12-05", "12-06", "12-07"}},
		// 2026-12-03 is day 20790 of the epoch, a multiple of 5, so the ticks
		// fall on the same dates whichever day the window opens.
		{"30d", 30, []string{"12-03", "12-08", "12-13", "12-18", "12-23", "12-28"}},
	} {
		html := got[tc.w]
		yAxis := fmt.Sprintf(`<div class="stats-y-axis"><span>%d</span><span>0</span></div>`, tc.max)
		if !strings.Contains(html, yAxis) {
			t.Errorf("%s: no y axis labeled %d and 0:\n%s", tc.w, tc.max, html)
		}
		xStart := strings.Index(html, `<div class="stats-x-axis">`)
		if xStart < 0 {
			t.Errorf("%s: no x axis:\n%s", tc.w, html)
			continue
		}
		var ticks []string
		for _, m := range reTick.FindAllStringSubmatch(html[xStart:], -1) {
			ticks = append(ticks, m[1])
		}
		if !slices.Equal(ticks, tc.ticks) {
			t.Errorf("%s: x axis labels %v, want %v", tc.w, ticks, tc.ticks)
		}
		if n := strings.Count(html, `class="stats-bar" title="2026-12-`); n != tc.max {
			t.Errorf("%s: %d bars keep a title, want %d", tc.w, n, tc.max)
		}
	}
}

// seriesScaleProbe prints what seriesHtml draws over 24h for each series in
// SERIES_CASES, a name to pull-count list map, on each scale.
const seriesScaleProbe = `
const __out = {};
for (const [name, pulls] of Object.entries(JSON.parse(process.env.SERIES_CASES))) {
  const pts = pulls.map((n, i) => ({start: new Date(Date.UTC(2026, 11, 1) + i * 3600000).toISOString().replace('.000', ''), pulls: n, bytes: 0}));
  for (const scale of ['linear', 'log']) __out[name + '/' + scale] = seriesHtml(pts, '24h', scale);
}
console.log(JSON.stringify(__out));
`

// seriesBars reads each bar of a drawn chart as its fill height in px, or -1
// for a bar that draws no fill, and counts the bars that keep a title.
func seriesBars(t *testing.T, html string) (heights []int, titled int) {
	t.Helper()
	re := regexp.MustCompile(`<div class="stats-bar" title="[^"]+">(?:<div class="stats-bar-fill" style="height:(\d+)px"></div>)?</div>`)
	for _, m := range re.FindAllStringSubmatch(html, -1) {
		titled++
		if m[1] == "" {
			heights = append(heights, -1)
			continue
		}
		h, err := strconv.Atoi(m[1])
		if err != nil {
			t.Fatalf("bar height %q: %v", m[1], err)
		}
		heights = append(heights, h)
	}
	return heights, titled
}

// On pkg.cow.org one 24h window held 9, 10, 9, 9, 3 and 787 pulls, and the
// linear chart drew the 3 the same as an hour with nothing (#553). Any hour
// with a pull draws at least 2px on either scale, an empty hour draws
// nothing, and the log scale places 0, the largest count and the powers of
// ten below it at the height ln(1 + n) / ln(1 + max) gives.
func TestWebStatsSeriesQuietHourDrawsABar(t *testing.T) {
	out := runScript(t, seriesScaleProbe, `SERIES_CASES={"busy":[0,3,10,787],"empty":[0,0,0]}`)
	var got map[string]string
	if err := json.Unmarshal(out, &got); err != nil {
		t.Fatalf("decode probe output %q: %v", out, err)
	}
	for _, tc := range []struct {
		name    string
		heights []int
		yAxis   string
		heading string
	}{
		{"busy/linear", []int{-1, 2, 2, 80}, `<div class="stats-y-axis"><span>787</span><span>0</span></div>`, "Pulls per hour (UTC)</h3>"},
		{"busy/log", []int{-1, 17, 29, 80},
			`<div class="stats-y-axis log" style="width:3ch"><span style="bottom:80px">787</span><span style="bottom:55.4px">100</span><span style="bottom:28.8px">10</span><span style="bottom:0px">0</span></div>`,
			"Pulls per hour (UTC, log scale)</h3>"},
		{"empty/linear", []int{-1, -1, -1}, `<div class="stats-y-axis"><span>0</span><span>0</span></div>`, "Pulls per hour (UTC)</h3>"},
		{"empty/log", []int{-1, -1, -1}, `<div class="stats-y-axis log" style="width:1ch"><span style="bottom:0px">0</span></div>`, "Pulls per hour (UTC, log scale)</h3>"},
	} {
		html := got[tc.name]
		heights, titled := seriesBars(t, html)
		if !slices.Equal(heights, tc.heights) {
			t.Errorf("%s: bar heights %v, want %v (-1 is no fill):\n%s", tc.name, heights, tc.heights, html)
		}
		if titled != len(tc.heights) {
			t.Errorf("%s: %d bars keep a title, want %d", tc.name, titled, len(tc.heights))
		}
		if !strings.Contains(html, tc.yAxis) {
			t.Errorf("%s: y axis is not %s:\n%s", tc.name, tc.yAxis, html)
		}
		if !strings.Contains(html, tc.heading) {
			t.Errorf("%s: heading is not %q:\n%s", tc.name, tc.heading, html)
		}
	}
}

// The log axis leaves out a power of ten whose label would sit within 12px
// of one already placed: over a largest count of 787 the 1 would sit 8.3px
// above the 0, and over 200 the 100 would sit 10.4px below the 200.
func TestWebStatsSeriesLogAxisSpacing(t *testing.T) {
	for _, tc := range []struct {
		max  int
		want string
	}{
		{787, `<span style="bottom:80px">787</span><span style="bottom:55.4px">100</span><span style="bottom:28.8px">10</span><span style="bottom:0px">0</span>`},
		{200, `<span style="bottom:80px">200</span><span style="bottom:36.2px">10</span><span style="bottom:0px">0</span>`},
		{5, `<span style="bottom:80px">5</span><span style="bottom:30.9px">1</span><span style="bottom:0px">0</span>`},
		{1, `<span style="bottom:80px">1</span><span style="bottom:0px">0</span>`},
	} {
		out := runScript(t, `console.log(seriesLogAxis(`+fmt.Sprint(tc.max)+`));`)
		if !strings.Contains(string(out), tc.want) {
			t.Errorf("max %d: log axis %s, want labels %s", tc.max, out, tc.want)
		}
	}
	for v, want := range map[int]float64{3: 16.6, 10: 28.8, 100: 55.4} {
		if got := math.Round(math.Log1p(float64(v))/math.Log1p(787)*80*10) / 10; got != want {
			t.Errorf("ln(1 + %d) / ln(1 + 787) of 80px = %v, want %v", v, got, want)
		}
	}
}

// The overview carries Linear and Log after the window buttons, linear by
// default; pressing Log redraws the chart on that scale in the same window
// and keeps the choice. A host's view draws no chart and carries neither.
func TestWebStatsScaleToggle(t *testing.T) {
	routes := statsRoutes(true)
	linear := `<button class="tree-action-btn active" aria-pressed="true" onclick="setStatsScale('linear')">Linear</button><button class="tree-action-btn" aria-pressed="false" onclick="setStatsScale('log')">Log</button>`
	logOn := `<button class="tree-action-btn" aria-pressed="false" onclick="setStatsScale('linear')">Linear</button><button class="tree-action-btn active" aria-pressed="true" onclick="setStatsScale('log')">Log</button>`

	got := runStatsPage(t, "/stats", "?window=7d", routes)
	if !strings.Contains(got.HTML, `>30d</button>`+linear) {
		t.Errorf("the overview does not carry Linear (pressed) and Log after the window buttons:\n%s", got.HTML)
	}
	if got.Scale != "linear" || strings.Contains(got.HTML, "log scale") {
		t.Errorf("the overview opens on scale %q, want linear:\n%s", got.Scale, got.HTML)
	}

	got = runStatsPage(t, "/stats", "?window=7d", routes, map[string]any{"scale": "log"})
	if !strings.Contains(got.HTML, logOn) || !strings.Contains(got.HTML, "Pulls per day (UTC, log scale)") {
		t.Errorf("pressing Log does not redraw on the log scale with Log pressed:\n%s", got.HTML)
	}
	if !strings.Contains(got.HTML, `class="stats-y-axis log"`) {
		t.Errorf("pressing Log leaves the linear axis:\n%s", got.HTML)
	}
	if asked := got.asked("/api/v1/stats?"); len(asked) != 2 || asked[1] != "/api/v1/stats?window=7d" {
		t.Errorf("pressing Log read %v, want the 7d window again", asked)
	}
	if got.Stored == nil || *got.Stored != "log" {
		t.Errorf("pressing Log stored %v, want log", got.Stored)
	}

	got = runStatsPage(t, "/stats", "?host=web-01", routes)
	if strings.Contains(got.HTML, "setStatsScale") {
		t.Errorf("a host's view carries the scale buttons:\n%s", got.HTML)
	}
}

// The page opens on the scale the browser stored. A value that is neither
// scale, or a browser whose storage throws, opens on linear with no error,
// and pressing Log there still redraws.
func TestWebStatsScaleStoredChoice(t *testing.T) {
	routes := statsRoutes(true)
	for _, tc := range []struct{ name, storage, want string }{
		{"stored log", `{"bodega-stats-scale":"log"}`, "log"},
		{"stored linear", `{"bodega-stats-scale":"linear"}`, "linear"},
		{"invalid", `{"bodega-stats-scale":"sqrt"}`, "linear"},
		{"refused", "refuse", "linear"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := runStatsPageStorage(t, tc.storage, "/stats", "", routes)
			if got.Scale != tc.want {
				t.Errorf("opened on scale %q, want %q", got.Scale, tc.want)
			}
			if logged := strings.Contains(got.HTML, "(UTC, log scale)"); logged != (tc.want == "log") {
				t.Errorf("heading says log scale = %v, want %v:\n%s", logged, tc.want == "log", got.HTML)
			}
		})
	}
	got := runStatsPageStorage(t, "refuse", "/stats", "", routes, map[string]any{"scale": "log"})
	if got.Scale != "log" || !strings.Contains(got.HTML, "(UTC, log scale)") {
		t.Errorf("pressing Log with storage refused does not redraw on the log scale:\n%s", got.HTML)
	}
}

// An index name's stats view lists the hosts that read it, with the reads
// beside the pulls rather than counted in them.
func TestWebStatsIndexViewShowsReads(t *testing.T) {
	routes := statsRoutes(true)
	routes["/api/v1/stats/hosts"] = statsRoute{200, map[string]any{"window": "24h", "hosts": []map[string]any{
		{"identity": "ns0", "pulls": 0, "index_reads": 3, "bytes": 900, "last_seen": "2026-12-11T12:00:00Z", "by_type": []map[string]any{{"type": "apt", "pulls": 0, "bytes": 900}}},
	}}}
	got := runStatsPage(t, "/stats", "?pkg=apt/noble/main/binary-amd64/Packages", routes)
	if !strings.Contains(got.HTML, "<td>0 (3 index reads)</td>") {
		t.Errorf("the index view does not show its host's reads beside its pulls:\n%s", got.HTML)
	}
	if strings.Contains(got.HTML, "No host pulled anything") {
		t.Errorf("the index view reports no hosts:\n%s", got.HTML)
	}
}

func TestWebStatsEmptyFetchKindFromAuditAPI(t *testing.T) {
	s := newSinkServer(t, audit.SinkSQLite, "")
	if s.auditErr != nil {
		t.Fatal(s.auditErr)
	}
	token := adminReader(t, s)
	for _, ev := range []audit.Event{
		{EventType: audit.EventServeFetch, PkgType: "apt", PkgName: "dists/noble/InRelease", Identity: "index-only"},
		{EventType: audit.EventServeFetch, PkgType: "apt", PkgName: "hello", ObjectKey: "packages/apt/pool/main/h/hello/hello_2.10_amd64.deb", Identity: "package-only"},
	} {
		if err := s.auditDB.Record(t.Context(), ev); err != nil {
			t.Fatal(err)
		}
	}
	handler := s.Handler()
	get := func(path string) statsRoute {
		t.Helper()
		req := httptest.NewRequest(http.MethodGet, path, nil)
		req.RemoteAddr = "127.0.0.1:12345"
		req.Header.Set("Authorization", "Bearer "+token)
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("GET %s = %d %s", path, rec.Code, rec.Body.String())
		}
		return statsRoute{rec.Code, rec.Body.String()}
	}
	for _, tc := range []struct{ kind, host, want string }{
		{"package", "index-only", "No package fetches recorded in this window."},
		{"index", "package-only", "No index fetches recorded in this window."},
		{"all", "unknown", "No fetches recorded in this window."},
	} {
		t.Run(tc.kind, func(t *testing.T) {
			query := "/api/v1/audit?type=serve_fetch&limit=100&identity=" + tc.host
			if tc.kind != "all" {
				query += "&kind=" + tc.kind
			}
			routes := statsRoutes(true)
			routes["/api/v1/stats/hosts"] = get("/api/v1/stats/hosts?window=7d&identity=" + tc.host)
			routes["/api/v1/audit"] = get(query)
			got := runStatsPage(t, "/stats", "?window=7d&host="+tc.host+"&kind="+tc.kind, routes)
			if !strings.Contains(got.HTML, tc.want) {
				t.Errorf("audit API body %q; want %q in page:\n%s", routes["/api/v1/audit"].Body, tc.want, got.HTML)
			}
		})
	}
}

// The Hosts table labels a host with no last_seen "never" and one whose last
// fetch precedes the window "not in this window", and prints any other
// last_seen as sent (#450).
func TestWebStatsHostsTableLabelsIdleHosts(t *testing.T) {
	const probe = `
process.stdout.write(statsHostsTableHtml([
  {identity: 'idle-01', pulls: 0, bytes: 0, by_type: []},
  {identity: 'quiet-01', pulls: 0, bytes: 0, by_type: [], last_seen: '2026-12-01T08:00:00Z'},
  {identity: 'web-01', pulls: 2, bytes: 9, by_type: [{type: 'apt', pulls: 2, bytes: 9}], last_seen: '2026-12-11T12:00:00Z'},
], 'Hosts', '2026-12-10T12:30:00Z'));
`
	out := string(runScript(t, probe))
	rows := strings.Split(out, "<tr>")
	cell := func(name string) string {
		for _, r := range rows {
			if strings.Contains(r, name) {
				i := strings.LastIndex(r, "<td>")
				return strings.TrimSuffix(strings.TrimSuffix(r[i+len("<td>"):], "</tbody></table></div>"), "</td></tr>")
			}
		}
		return ""
	}
	for name, want := range map[string]string{"idle-01": "never", "quiet-01": "not in this window", "web-01": "2026-12-11T12:00:00Z"} {
		if got := cell(name); got != want {
			t.Errorf("%s Last seen cell = %q, want %q\n%s", name, got, want, out)
		}
	}
}
