package main

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ravinald/bodega/internal/audit"
	"github.com/ravinald/bodega/internal/manifest"
	"github.com/ravinald/bodega/internal/server"
	"github.com/ravinald/bodega/internal/stats"
	"github.com/ravinald/bodega/internal/storage"
)

// statsInstall is one install the CLI and a server built from the same
// config both read: a local store holding an apt .deb, and an audit store
// holding a miss, a hit and an unbound pypi pull, with web-01 and idle-01
// bound, idle-01 never having fetched.
func statsInstall(t *testing.T) (ts *httptest.Server, adminToken string) {
	t.Helper()
	dir := t.TempDir()
	pepperPath := filepath.Join(dir, "pepper")
	const pepper = "stats-parity-pepper"
	if err := os.WriteFile(pepperPath, []byte(pepper), 0o600); err != nil {
		t.Fatal(err)
	}
	prev := audit.DefaultPepperPaths
	audit.DefaultPepperPaths = []string{pepperPath}
	t.Cleanup(func() { audit.DefaultPepperPaths = prev })

	adbPath := filepath.Join(dir, "audit.db")
	cfg := loadFrom(t, fmt.Sprintf(`{
  "storage_backend": "local",
  "storage_path": %q,
  "manifest_dir": %q,
  "audit_db": %q,
  "log_dir": %q,
  "allow_plaintext": true,
  "apt_codename": "noble"
}`, filepath.Join(dir, "storage"), filepath.Join(dir, "manifests"), adbPath, dir))

	ctx := context.Background()
	stores, err := storage.NewResolver(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	aptKey := manifest.AptKey("pool/main/h/hello/hello_2.10_amd64.deb")
	if err := stores.Default().Put(ctx, aptKey, []byte("deb bytes")); err != nil {
		t.Fatal(err)
	}

	adb, err := audit.Open(adbPath)
	if err != nil {
		t.Fatal(err)
	}
	n := func(v int64) *int64 { return &v }
	for _, ev := range []audit.Event{
		{EventType: audit.EventServeFetch, PkgType: "apt", PkgName: "pool/main/h/hello/hello_2.10_amd64.deb", ObjectKey: aptKey, Identity: "web-01", ClientIP: "10.0.0.1", Bytes: n(9), ServedFrom: audit.ServedCacheMiss},
		{EventType: audit.EventServeFetch, PkgType: "apt", PkgName: "pool/main/h/hello/hello_2.10_amd64.deb", ObjectKey: aptKey, Identity: "web-01", ClientIP: "10.0.0.1", Bytes: n(9), ServedFrom: audit.ServedCacheHit},
		{EventType: audit.EventServeFetch, PkgType: "pypi", PkgName: "requests", ObjectKey: "pypi/wheels/requests-2.32.3-py3-none-any.whl", ClientIP: "10.0.0.5", Bytes: n(100)},
	} {
		if err := adb.Record(ctx, ev); err != nil {
			t.Fatal(err)
		}
	}
	for _, b := range []audit.IdentityBinding{
		{Kind: audit.BindCIDR, Key: "10.0.0.1/32", Identity: "web-01"},
		{Kind: audit.BindCIDR, Key: "10.0.9.0/24", Identity: "idle-01"},
	} {
		if _, err := adb.AddIdentityBinding(ctx, b); err != nil {
			t.Fatal(err)
		}
	}
	adminToken = "bodega_ak_stats_admin" //nolint:gosec // G101: test fixture, not a credential.
	if err := adb.InsertScopedToken(ctx, "stats-admin", "admin", audit.HashToken(adminToken, pepper), "", audit.ScopeAdmin, "operator", nil); err != nil {
		t.Fatal(err)
	}
	_ = adb.Close()

	// One instant for both surfaces, after every row above.
	fixed := time.Now().Add(time.Second).UTC()
	prevNow := stats.Now
	stats.Now = func() time.Time { return fixed }
	t.Cleanup(func() { stats.Now = prevNow })

	srv := server.New(cfg, manifest.NewLocalStore(cfg.ManifestDir), stores, ":0", nil)
	srv.RefreshStorageUsage(ctx)
	ts = httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)
	return ts, adminToken
}

func apiBody(t *testing.T, url, token string) string {
	t.Helper()
	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, url, nil)
	if err != nil {
		t.Fatal(err)
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	b, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET %s = %d: %s", url, resp.StatusCode, b)
	}
	return string(b)
}

// `bodega stats --json` and GET /api/v1/stats are one document, byte for
// byte, for every window; --host and --pkg are GET /api/v1/stats/hosts under
// the same filter.
func TestStatsJSONMatchesTheAPI(t *testing.T) {
	ts, admin := statsInstall(t)
	for _, w := range audit.StatsWindowNames() {
		api := apiBody(t, ts.URL+"/api/v1/stats?window="+w, "")
		cli, err := runRoot(t, "stats", "--json", "--window", w)
		if err != nil {
			t.Fatalf("bodega stats --json --window %s: %v\n%s", w, err, cli)
		}
		if cli != api {
			t.Errorf("window %s: bodega stats --json differs from GET /api/v1/stats\nCLI:\n%s\nAPI:\n%s", w, cli, api)
		}
		if !strings.Contains(api, `"pulls": 3`) || !strings.Contains(api, `"computed_at"`) {
			t.Errorf("window %s: the document counts nothing:\n%s", w, api)
		}
	}
	for _, tc := range []struct{ flags, query string }{
		{"--host web-01", "identity=web-01"},
		{"--client 10.0.0.5", "client=10.0.0.5"},
		{"--pkg apt/hello", "pkg_type=apt&name=hello"},
	} {
		api := apiBody(t, ts.URL+"/api/v1/stats/hosts?window=7d&"+tc.query, admin)
		cli, err := runRoot(t, append([]string{"stats", "--json", "--window", "7d"}, strings.Fields(tc.flags)...)...)
		if err != nil {
			t.Fatalf("bodega stats %s --json: %v\n%s", tc.flags, err, cli)
		}
		if cli != api {
			t.Errorf("%s: bodega stats --json differs from GET /api/v1/stats/hosts?%s\nCLI:\n%s\nAPI:\n%s", tc.flags, tc.query, cli, api)
		}
		if strings.Contains(api, `"hosts": []`) {
			t.Errorf("%s: no host matched:\n%s", tc.flags, api)
		}
	}
}

// The tables: totals, the per-type table with what storage holds, and the
// hosts; --host adds its fetches and the command listing the rest; --pkg the
// hosts that pulled it.
func TestStatsTables(t *testing.T) {
	statsInstall(t)
	out, err := runRoot(t, "stats")
	if err != nil {
		t.Fatalf("bodega stats: %v\n%s", err, out)
	}
	for _, want := range []string{"Pulls:            3", "Cache hit ratio:  50% (1 hits, 1 misses)", "Active hosts:     2 (1 unbound)", "apt", "9 B", "web-01", "10.0.0.5 (unbound)"} {
		if !strings.Contains(out, want) {
			t.Errorf("bodega stats lacks %q:\n%s", want, out)
		}
	}
	out, err = runRoot(t, "stats", "--host", "web-01")
	if err != nil {
		t.Fatalf("bodega stats --host: %v\n%s", err, out)
	}
	for _, want := range []string{"web-01, 24h: 2 pulls", "Last 20 package fetches:", "cache_hit", "cache_miss", "bodega audit events --type serve_fetch --identity web-01"} {
		if !strings.Contains(out, want) {
			t.Errorf("bodega stats --host lacks %q:\n%s", want, out)
		}
	}
	out, err = runRoot(t, "stats", "--pkg", "pypi/requests")
	if err != nil || !strings.Contains(out, "Hosts that pulled pypi/requests, 24h (1)") || !strings.Contains(out, "10.0.0.5") {
		t.Errorf("bodega stats --pkg: %v\n%s", err, out)
	}
	if _, err := runRoot(t, "stats", "--host", "a", "--pkg", "apt/x"); err == nil {
		t.Error("two views at once were accepted")
	}
}

// A bound host that never fetched reads "never", and one whose fetches all
// predate the window carries its date marked as before the window, both ahead
// of the hosts that fetched (#450).
func TestStatsTablesLabelIdleHosts(t *testing.T) {
	statsInstall(t)
	out, err := runRoot(t, "stats")
	if err != nil {
		t.Fatalf("bodega stats: %v\n%s", err, out)
	}
	idle := strings.Index(out, "idle-01")
	if idle < 0 || idle > strings.Index(out, "web-01") || !strings.Contains(out[idle:strings.Index(out[idle:], "\n")+idle], "never") {
		t.Errorf("bodega stats does not list idle-01 first with never:\n%s", out)
	}

	later := stats.Now().Add(48 * time.Hour)
	prev := stats.Now
	stats.Now = func() time.Time { return later }
	t.Cleanup(func() { stats.Now = prev })
	out, err = runRoot(t, "stats", "--window", "24h")
	if err != nil {
		t.Fatalf("bodega stats two days on: %v\n%s", err, out)
	}
	web := strings.Index(out, "web-01")
	if web < 0 || !strings.Contains(out[web:strings.Index(out[web:], "\n")+web], "(before window)") {
		t.Errorf("web-01 two days on is not marked before the window:\n%s", out)
	}
	if strings.Contains(out, "10.0.0.5") {
		t.Errorf("an unbound address with no fetch in the window is listed:\n%s", out)
	}
}

// TestUsageDocStats holds docs/usage.md to every surface this command shares a
// report with: the two routes, the page, the TUI key, every flag, and the two
// serve_fetch columns the counts are built from.
func TestUsageDocStats(t *testing.T) {
	usage := readDoc(t, "usage.md")
	sections := map[string]string{
		"### bodega stats": "### bodega reset",
		"### Stats page":   "## Manifest Integrity",
	}
	for start, end := range sections {
		i := strings.Index(usage, start)
		if i < 0 || !strings.Contains(usage[i:], end) {
			t.Fatalf("docs/usage.md has no %q section ending before %q", start, end)
		}
	}
	section := func(start, end string) string {
		i := strings.Index(usage, start)
		return usage[i : i+strings.Index(usage[i:], end)]
	}
	cli := section("### bodega stats", "### bodega reset")
	for _, flag := range []string{"--window", "--host", "--client", "--pkg", "--json"} {
		if !strings.Contains(cli, "`"+flag+"`") {
			t.Errorf("the bodega stats section does not document %s", flag)
		}
	}
	page := section("### Stats page", "## Manifest Integrity")
	for _, term := range []string{"`host:{identity}`", "`ip:{addr}`", "`pkg:{type}/{name}`", "?host=", "?client=", "Traffic, last 24h", "501"} {
		if !strings.Contains(page, term) {
			t.Errorf("the Stats page section does not mention %s", term)
		}
	}
	for _, row := range []string{"| GET    | `/api/v1/stats` ", "| GET    | `/api/v1/stats/hosts` ", "| `u`  ", "| `bytes` ", "| `served_from` "} {
		if !strings.Contains(usage, row) {
			t.Errorf("docs/usage.md has no table row starting %q", row)
		}
	}
	status := section("### bodega status", "### bodega stats")
	if !strings.Contains(status, "bodega stats") {
		t.Error("the bodega status section does not name bodega stats")
	}
}

func TestReviewF135StatsHostsDocumentsClientParameter(t *testing.T) {
	for _, line := range strings.Split(readDoc(t, "usage.md"), "\n") {
		if strings.Contains(line, "| `/api/v1/stats/hosts`") {
			if !strings.Contains(line, "`client`") || strings.Contains(line, "`client_ip`") {
				t.Fatalf("stats hosts API row must name its actual client query parameter:\n%s", line)
			}
			return
		}
	}
	t.Fatal("stats hosts API row missing")
}

// TestUsageDocStatsFetchNames holds the Stats page section to the fetch
// table's names, links, copy icons, by-hash marker and the chart's axes, and
// the audit events section to what an apt serve_fetch row records.
func TestUsageDocStatsFetchNames(t *testing.T) {
	usage := readDoc(t, "usage.md")
	section := func(start, end string) string {
		i := strings.Index(usage, start)
		if i < 0 || !strings.Contains(usage[i:], end) {
			t.Fatalf("docs/usage.md has no %q section ending before %q", start, end)
		}
		return usage[i : i+strings.Index(usage[i:], end)]
	}
	page := section("### Stats page", "## Manifest Integrity")
	for _, term := range []string{
		"**Package** cell", "catalog entry", "`pkg:{type}/{name}`", "copy icon that copies the name",
		"**by hash** marker", "second copy icon", "`/apt/dists/.../by-hash/SHA256/...`", "index reads",
		"y axis runs from 0 to the window's largest pull count", "every 6 hours over 24h", "every day over 7d", "every 5 days over 30d",
	} {
		if !strings.Contains(page, term) {
			t.Errorf("the Stats page section does not mention %s", term)
		}
	}
	events := section("### bodega audit events", "### bodega audit admissions")
	for _, term := range []string{
		"An apt `serve_fetch` row names the package and version", "by-hash request", "`{suite}/{directory}/by-hash`",
		`{"request_path": "/apt/..."}`, `"by_hash": true`,
	} {
		if !strings.Contains(events, term) {
			t.Errorf("the bodega audit events section does not mention %s", term)
		}
	}
}

// TestUsageDocStatsChartScale holds the Stats page section to the pulls
// chart's two scales: what each draws, the default, that the browser keeps
// the choice, and that any hour with a pull draws a bar.
func TestUsageDocStatsChartScale(t *testing.T) {
	usage := readDoc(t, "usage.md")
	i := strings.Index(usage, "### Stats page")
	if i < 0 || !strings.Contains(usage[i:], "## Manifest Integrity") {
		t.Fatal("docs/usage.md has no Stats page section ending before Manifest Integrity")
	}
	page := usage[i : i+strings.Index(usage[i:], "## Manifest Integrity")]
	for _, term := range []string{
		"**Linear** and **Log** buttons", "linear is the default",
		"a bar's height is its share of that count",
		"ln(1 + pulls) / ln(1 + the largest count)", "each power of ten below it",
		"any hour (or day) with a pull draws a bar at least 2px high",
		"The browser remembers the choice", "opens on linear",
	} {
		if !strings.Contains(page, term) {
			t.Errorf("the Stats page section does not mention %s", term)
		}
	}
}

// TestUsageDocStatsRefusal holds the Stats page section to what the page shows
// when the server refuses the hosts read, and to where the operator finds the
// address the server saw. Mentions elsewhere in usage.md do not count.
func TestUsageDocStatsRefusal(t *testing.T) {
	usage := readDoc(t, "usage.md")
	start := strings.Index(usage, "### Stats page")
	if start < 0 {
		t.Fatal("docs/usage.md has no Stats page section")
	}
	end := strings.Index(usage[start:], "\n## ")
	if end < 0 {
		t.Fatal("docs/usage.md Stats page section has no following section")
	}
	page := usage[start : start+end]
	for _, term := range []string{
		"HTTP 403", "`admin_permit_cidr`", "the address the server saw", "`bodega acl admin add {cidr}`",
		"sign in again", "the scope the token lacks", "shows the server's text",
		"`trusted_proxies`", "`admin endpoint blocked`", "`client_ip`",
	} {
		if !strings.Contains(page, term) {
			t.Errorf("the Stats page section does not mention %s", term)
		}
	}
}

// TestUsageDocFetchKind holds the audit events, bodega stats and Stats page
// sections to the two fetch kinds: how a row's kind is decided, the filters,
// the defaults and the page's icon (#522).
func TestUsageDocFetchKind(t *testing.T) {
	usage := readDoc(t, "usage.md")
	section := func(start, end string) string {
		i := strings.Index(usage, start)
		if i < 0 || !strings.Contains(usage[i:], end) {
			t.Fatalf("docs/usage.md has no %q section ending before %q", start, end)
		}
		return usage[i : i+strings.Index(usage[i:], end)]
	}
	for name, tc := range map[string]struct {
		text  string
		terms []string
	}{
		"bodega audit events": {section("### bodega audit events", "### bodega audit admissions"),
			[]string{"| `--kind`", "`KIND` column", "`object_key` is set", "`package`", "`index`", "`--limit` counts only rows of that kind", "With no `--kind`, every row is listed"}},
		"bodega stats": {section("### bodega stats", "### bodega reset"),
			[]string{"| `--kind`   | package", "`all`", "package fetches by default", "names a stored object", "applied in the query", "`KIND` column"}},
		"Stats page": {section("### Stats page", "## Manifest Integrity"),
			[]string{"**Packages**, **Indexes** and **All**", "opens on package fetches", "`object_key` is set", "`kind=package`", "`kind=index`", "`kind=all`",
				"**All** sends none", "**Last 100 package fetches**", "icon for its kind", "screen reader", "no fetches of that kind were recorded in the window"}},
	} {
		for _, term := range tc.terms {
			if !strings.Contains(tc.text, term) {
				t.Errorf("the %s section does not mention %s", name, term)
			}
		}
	}
	for _, line := range strings.Split(usage, "\n") {
		if strings.HasPrefix(line, "| GET    | `/api/v1/audit` ") {
			if !strings.Contains(line, "`kind=package`") || !strings.Contains(line, "400") || !strings.Contains(line, "`Kind`") {
				t.Errorf("the /api/v1/audit row does not document kind=, its 400 and the per-row Kind:\n%s", line)
			}
			return
		}
	}
	t.Error("docs/usage.md has no /api/v1/audit row")
}

// Both the command's and the page's sections say which hosts the list holds,
// that an unbound address is window-only, what the idle labels mean, and the
// order (#450).
func TestUsageDocStatsIdleHosts(t *testing.T) {
	usage := readDoc(t, "usage.md")
	section := func(heading string) string {
		start := strings.Index(usage, heading)
		if start < 0 {
			t.Fatalf("docs/usage.md has no %s section", heading)
		}
		end := strings.Index(usage[start+len(heading):], "\n### ")
		if end < 0 {
			t.Fatalf("docs/usage.md %s section has no following section", heading)
		}
		return usage[start : start+len(heading)+end]
	}
	for heading, terms := range map[string][]string{
		"### bodega stats": {"identity binding", "inventory mapping", "only for a window it fetched in", "`never`", "`(before window)`",
			"never fetched come first, then the ones that stopped before the window, then the rest by pulls"},
		"### Stats page": {"identity binding or an inventory mapping", "appears only for a window it fetched in", "`never`",
			"`not in this window`", "come first, in that order, then the rest by pulls"},
	} {
		body := section(heading)
		for _, term := range terms {
			if !strings.Contains(body, term) {
				t.Errorf("%s does not mention %q", heading, term)
			}
		}
	}
}
