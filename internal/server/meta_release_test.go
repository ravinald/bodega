package server

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ravinald/bodega/internal/audit"
	"github.com/ravinald/bodega/internal/clientconf"
	"github.com/ravinald/bodega/internal/config"
	"github.com/ravinald/bodega/internal/manifest"
)

// metaReleaseLTS is changelogs.ubuntu.com/meta-release-lts as it was served
// on 2026-12-10.
func metaReleaseLTS(t *testing.T) string {
	t.Helper()
	b, err := os.ReadFile("testdata/meta-release-lts")
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func metaReleaseDists(body string) []string {
	var out []string
	for _, st := range metaReleaseStanzas(body) {
		if st.dist != "" {
			out = append(out, st.dist)
		}
	}
	return out
}

func metaReleaseStanzaOf(body, dist string) string {
	for _, st := range metaReleaseStanzas(body) {
		if st.dist == dist {
			return st.text
		}
	}
	return ""
}

func ubuntuUpstreams(url string, codenames ...string) map[string][]config.AptUpstream {
	out := map[string][]config.AptUpstream{}
	for _, c := range codenames {
		out[c] = []config.AptUpstream{{URL: url}}
	}
	return out
}

// F133 R1, R5: the rewrite over the live index. A mirrored -updates moves
// every archive URL of its stanza onto /apt/; a newer release whose -updates
// is not mirrored is dropped; an archive that is not the configured upstream
// is left as Canonical wrote it.
func TestMetaReleaseRewrite(t *testing.T) {
	const base = "https://pkg.example.com"
	upstream := metaReleaseLTS(t)
	all := metaReleaseDists(upstream)
	upTo := func(dist string) []string {
		for i, d := range all {
			if d == dist {
				return all[:i+1]
			}
		}
		t.Fatalf("testdata has no %s stanza", dist)
		return nil
	}
	cases := []struct {
		name      string
		ups       map[string][]config.AptUpstream
		archives  map[string][]string
		current   string
		dists     []string
		rewritten map[string]string // dist -> the root its URLs move to
		unchanged []string
	}{
		{
			name:      "noble and resolute -updates mirrored",
			ups:       ubuntuUpstreams("https://archive.ubuntu.com/ubuntu", "noble", "noble-updates", "noble-security", "resolute", "resolute-updates", "resolute-security"),
			dists:     all,
			rewritten: map[string]string{"noble": base + "/apt/dists/noble-updates/", "resolute": base + "/apt/dists/resolute-updates/"},
			unchanged: []string{"dapper", "focal", "jammy"},
		},
		{
			name:      "resolute-updates missing",
			ups:       ubuntuUpstreams("https://archive.ubuntu.com/ubuntu", "noble", "noble-updates", "noble-security", "resolute"),
			dists:     upTo("noble"),
			rewritten: map[string]string{"noble": base + "/apt/dists/noble-updates/"},
			unchanged: []string{"jammy"},
		},
		{
			name:      "-updates mirrored from an archive the index does not name",
			ups:       ubuntuUpstreams("https://mirror.example.net/ubuntu", "noble", "noble-updates", "resolute", "resolute-updates"),
			dists:     all,
			unchanged: []string{"jammy", "noble", "resolute"},
		},
		{
			name:      "a path that only shares a prefix is not the archive",
			ups:       ubuntuUpstreams("https://archive.ubuntu.com/ubunt", "noble", "noble-updates", "resolute", "resolute-updates"),
			dists:     all,
			unchanged: []string{"noble", "resolute"},
		},
		{
			name:      "-updates in a named archive",
			ups:       ubuntuUpstreams("https://archive.ubuntu.com/ubuntu", "noble", "noble-updates", "resolute", "resolute-updates"),
			archives:  map[string][]string{"ubuntu": {"noble", "noble-updates", "resolute", "resolute-updates"}},
			dists:     all,
			rewritten: map[string]string{"resolute": base + "/apt/ubuntu/dists/resolute-updates/"},
		},
		{
			name:      "a noble host keeps its own stanza when noble-updates is not mirrored",
			ups:       ubuntuUpstreams("https://archive.ubuntu.com/ubuntu", "jammy", "jammy-updates", "noble", "noble-security", "resolute", "resolute-updates"),
			current:   "noble",
			dists:     all,
			rewritten: map[string]string{"jammy": base + "/apt/dists/jammy-updates/", "resolute": base + "/apt/dists/resolute-updates/"},
			unchanged: []string{"focal", "noble"},
		},
		{
			name:      "a jammy host of the same server is not offered noble",
			ups:       ubuntuUpstreams("https://archive.ubuntu.com/ubuntu", "jammy", "jammy-updates", "noble", "noble-security", "resolute", "resolute-updates"),
			current:   "jammy",
			dists:     slices.DeleteFunc(slices.Clone(all), func(d string) bool { return d == "noble" }),
			rewritten: map[string]string{"jammy": base + "/apt/dists/jammy-updates/", "resolute": base + "/apt/dists/resolute-updates/"},
		},
		{
			name:      "a release absent from the index counts from the oldest mirrored",
			ups:       ubuntuUpstreams("https://archive.ubuntu.com/ubuntu", "noble", "noble-updates", "resolute"),
			current:   "zzzz",
			dists:     upTo("noble"),
			rewritten: map[string]string{"noble": base + "/apt/dists/noble-updates/"},
		},
		{
			name:  "nothing mirrored",
			ups:   map[string][]config.AptUpstream{},
			dists: nil,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg := &config.Config{AptUpstreams: tc.ups, AptArchives: tc.archives}
			got := string(rewriteMetaRelease([]byte(upstream), cfg, base, tc.current))
			if d := metaReleaseDists(got); strings.Join(d, " ") != strings.Join(tc.dists, " ") {
				t.Errorf("stanzas = %v\nwant %v", d, tc.dists)
			}
			for dist, root := range tc.rewritten {
				st := metaReleaseStanzaOf(got, dist)
				for _, field := range []string{"Release-File: ", "UpgradeTool: ", "UpgradeToolSignature: ", "ReleaseNotes: "} {
					if !strings.Contains(st, field+root) {
						t.Errorf("%s %s does not read under %s:\n%s", dist, field, root, st)
					}
				}
				if strings.Contains(st, "archive.ubuntu.com") {
					t.Errorf("%s still names archive.ubuntu.com:\n%s", dist, st)
				}
			}
			for _, dist := range tc.unchanged {
				if got, want := metaReleaseStanzaOf(got, dist), metaReleaseStanzaOf(upstream, dist); got != want {
					t.Errorf("%s stanza changed:\n%s\nwant\n%s", dist, got, want)
				}
			}
		})
	}
}

// metaReleaseServer serves /ubuntu/meta-release-lts for a host mirroring
// noble and resolute with their -updates, reading upstream from srv.
func metaReleaseServer(t *testing.T, upstream string) *Server {
	t.Helper()
	allowLoopbackUpstream(t)
	saved := ubuntuMetaReleaseUpstream
	ubuntuMetaReleaseUpstream = upstream
	t.Cleanup(func() { ubuntuMetaReleaseUpstream = saved })
	cfg := &config.Config{
		PublicURL:    "https://pkg.example.com",
		AptUpstreams: ubuntuUpstreams("https://archive.ubuntu.com/ubuntu", "noble", "noble-updates", "resolute", "resolute-updates"),
	}
	return newServer(cfg, manifest.NewLocalStore(t.TempDir()), nil, ":0", nil)
}

func getMetaRelease(t *testing.T, s *Server, route string) (int, string) {
	t.Helper()
	rec := httptest.NewRecorder()
	s.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, route, nil))
	return rec.Code, rec.Body.String()
}

// F133 R1, R5: one upstream fetch per hour, the last good copy while
// upstream fails, and 503 when there has never been one.
func TestMetaReleaseCacheLastGoodAnd503(t *testing.T) {
	body := metaReleaseLTS(t)
	var fetches atomic.Int32
	var failing atomic.Bool
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/meta-release-lts" && r.URL.Path != "/meta-release" {
			http.NotFound(w, r)
			return
		}
		fetches.Add(1)
		if failing.Load() {
			http.Error(w, "down", http.StatusBadGateway)
			return
		}
		_, _ = w.Write([]byte(body))
	}))
	t.Cleanup(up.Close)
	s := metaReleaseServer(t, up.URL)

	code, first := getMetaRelease(t, s, clientconf.UbuntuMetaReleaseLTSRoute)
	if code != http.StatusOK || !strings.Contains(first, "UpgradeTool: https://pkg.example.com/apt/dists/resolute-updates/main/dist-upgrader-all/current/resolute.tar.gz\n") {
		t.Fatalf("GET %s = %d:\n%s", clientconf.UbuntuMetaReleaseLTSRoute, code, first)
	}
	if code, _ := getMetaRelease(t, s, clientconf.UbuntuMetaReleaseLTSRoute); code != http.StatusOK || fetches.Load() != 1 {
		t.Errorf("second GET = %d after %d upstream fetches, want 200 from the cache after 1", code, fetches.Load())
	}

	age := func(name string) {
		held, _ := s.metaRelease.get(name)
		s.metaRelease.put(name, held.body, time.Now().Add(-ubuntuMetaReleaseTTL-time.Minute))
	}
	age("meta-release-lts")
	if code, _ := getMetaRelease(t, s, clientconf.UbuntuMetaReleaseLTSRoute); code != http.StatusOK || fetches.Load() != 2 {
		t.Errorf("GET past the hour = %d after %d upstream fetches, want a refetch", code, fetches.Load())
	}

	failing.Store(true)
	age("meta-release-lts")
	if code, got := getMetaRelease(t, s, clientconf.UbuntuMetaReleaseLTSRoute); code != http.StatusOK || got != first {
		t.Errorf("GET with upstream failing = %d, want the last good copy:\n%s", code, got)
	}
	if fetches.Load() != 3 {
		t.Errorf("upstream fetched %d times, want 3: an expired copy is retried before it is served", fetches.Load())
	}

	for _, dist := range []string{"noble-development", "noble-proposed", "Noble"} {
		if code, got := getMetaRelease(t, s, clientconf.UbuntuMetaReleaseLTSRoute+"?dist="+dist); code != http.StatusNotFound || !strings.Contains(got, "not an Ubuntu codename") {
			t.Errorf("GET ?dist=%s = %d, want 404 naming the codename:\n%s", dist, code, got)
		}
	}

	code, got := getMetaRelease(t, s, clientconf.UbuntuMetaReleaseRoute)
	if code != http.StatusServiceUnavailable || !strings.Contains(got, "meta-release") {
		t.Errorf("GET %s with no copy and upstream failing = %d, want 503:\n%s", clientconf.UbuntuMetaReleaseRoute, code, got)
	}
}

func upgraderRecords(recs []planRecord) map[string]planRecord {
	out := map[string]planRecord{}
	for _, r := range recs {
		if r.Path == clientconf.UbuntuMetaReleasePath || r.Path == clientconf.UbuntuUpgraderConfigPath {
			out[r.Path] = r
		}
	}
	return out
}

// F133 R2, R5: an Ubuntu host's apt plan carries the meta-release file and
// the upgrader drop-in, each served at the URL its record names; a Debian
// host's plan, and the plan of a server mirroring no -updates, carry neither.
func TestClientAptPlanUbuntuUpgraderFiles(t *testing.T) {
	s, f := pocketServer(t)
	ubuntu := "os=linux&codename=noble&os_id=ubuntu&os_version_id=24.04"
	recs := upgraderRecords(planRecordFor(planJSON(t, s, f.token, ubuntu), manifest.TypeApt))
	if len(recs) != 2 {
		t.Fatalf("ubuntu plan upgrader records = %+v, want the meta-release file and bodega.cfg", recs)
	}
	for path, want := range map[string][]string{
		clientconf.UbuntuMetaReleasePath: {
			"[METARELEASE]\n",
			"URI = http://bodega.example.com:8080/ubuntu/meta-release\n",
			"URI_LTS = http://bodega.example.com:8080/ubuntu/meta-release-lts\n",
		},
		clientconf.UbuntuUpgraderConfigPath: {"bodega", "[Sources]\nAllowThirdParty=yes\n"},
	} {
		rec := recs[path]
		if rec.Action != planInstall {
			t.Errorf("%s action = %q", path, rec.Action)
		}
		code, body := clientGet(t, s, f.token, strings.TrimPrefix(rec.URL, s.cfg.PublicURL))
		if code != http.StatusOK {
			t.Fatalf("GET %s = %d: %s", rec.URL, code, body)
		}
		if sum := sha256Hex(body); sum != rec.SHA256 {
			t.Errorf("%s served %s, record says %s", path, sum, rec.SHA256)
		}
		for _, w := range want {
			if !strings.Contains(body, w) {
				t.Errorf("%s lacks %q:\n%s", path, w, body)
			}
		}
	}

	debian := "os=linux&codename=noble&os_id=debian&os_version_id=13"
	if recs := upgraderRecords(planRecordFor(planJSON(t, s, f.token, debian), manifest.TypeApt)); len(recs) != 0 {
		t.Errorf("debian plan carries %+v", recs)
	}

	for key := range s.cfg.AptUpstreams {
		if strings.HasSuffix(key, "-updates") {
			delete(s.cfg.AptUpstreams, key)
		}
	}
	if recs := upgraderRecords(planRecordFor(planJSON(t, s, f.token, ubuntu), manifest.TypeApt)); len(recs) != 0 {
		t.Errorf("a server mirroring no -updates plans %+v", recs)
	}
}

func TestF133ReviewCurrentReleaseWithoutUpdates(t *testing.T) {
	s, f := pocketServer(t)
	for _, suite := range []string{"jammy", "jammy-updates", "jammy-security"} {
		s.cfg.AptUpstreams[suite] = []config.AptUpstream{{URL: "https://archive.ubuntu.com/ubuntu"}}
	}
	delete(s.cfg.AptUpstreams, "noble-updates")
	upstream := metaReleaseLTS(t)
	s.metaRelease.put("meta-release-lts", []byte(upstream), time.Now())
	recs := upgraderRecords(planRecordFor(planJSON(t, s, f.token,
		"os=linux&codename=noble&os_id=ubuntu&os_version_id=24.04"), manifest.TypeApt))
	rec, ok := recs[clientconf.UbuntuMetaReleasePath]
	if !ok {
		t.Fatal("Ubuntu plan omitted meta-release")
	}
	code, file := clientGet(t, s, f.token, strings.TrimPrefix(rec.URL, s.cfg.PublicURL))
	if code != http.StatusOK {
		t.Fatalf("GET plan file = %d: %s", code, file)
	}
	_, lts := clientconf.MetaReleaseURIs([]byte(file))
	endpoint, err := url.Parse(lts)
	if err != nil {
		t.Fatal(err)
	}
	code, got := getMetaRelease(t, s, endpoint.RequestURI())
	if code != http.StatusOK {
		t.Fatalf("GET index = %d: %s", code, got)
	}
	if metaReleaseStanzaOf(got, "noble") != metaReleaseStanzaOf(upstream, "noble") {
		t.Errorf("current noble stanza must survive unchanged without noble-updates; returned releases: %v", metaReleaseDists(got))
	}
}

func TestF133ReviewProfileSelectedCurrentRelease(t *testing.T) {
	s, archive := aptProfileServer(t)
	for _, suite := range []string{"jammy", "jammy-updates", "noble", "noble-security", "resolute", "resolute-updates"} {
		aptProfileAddPocket(t, s, archive, suite)
	}
	f := aptProfileBindBase(t, s, "noble-host", "noble", audit.ExpansionBlock, "nginx")
	upstream := metaReleaseLTS(t)
	s.metaRelease.put("meta-release-lts", []byte(upstream), time.Now())
	recs := planRecordFor(planJSON(t, s, f.token,
		"os=linux&os_id=ubuntu&os_version_id=24.04"), manifest.TypeApt)
	if len(recs) == 0 || recs[0].Action != planInstall {
		t.Fatalf("profile-selected apt plan = %+v, want install", recs)
	}
	rec, ok := upgraderRecords(recs)[clientconf.UbuntuMetaReleasePath]
	if !ok {
		t.Fatal("profile-selected Ubuntu plan omitted meta-release")
	}
	fileURL, err := url.Parse(rec.URL)
	if err != nil {
		t.Fatal(err)
	}
	code, file := clientGet(t, s, f.token, fileURL.RequestURI())
	if code != http.StatusOK {
		t.Fatalf("GET plan file = %d: %s", code, file)
	}
	_, lts := clientconf.MetaReleaseURIs([]byte(file))
	endpoint, err := url.Parse(lts)
	if err != nil {
		t.Fatal(err)
	}
	code, got := getMetaRelease(t, s, endpoint.RequestURI())
	if code != http.StatusOK {
		t.Fatalf("GET index = %d: %s", code, got)
	}
	if metaReleaseStanzaOf(got, "noble") != metaReleaseStanzaOf(upstream, "noble") {
		t.Errorf("profile-selected noble host lost its current stanza: URI_LTS=%s; returned releases: %v", lts, metaReleaseDists(got))
	}
}

func TestF133ReviewPostUpgradePlanUnchanged(t *testing.T) {
	s, f := pocketServer(t)
	home := t.TempDir()
	changesFor := func(query string) []clientconf.Change {
		t.Helper()
		recs := upgraderRecords(planRecordFor(planJSON(t, s, f.token, query), manifest.TypeApt))
		if len(recs) != 2 {
			t.Fatalf("upgrader plan has %d files, want 2", len(recs))
		}
		var changes []clientconf.Change
		for _, path := range []string{clientconf.UbuntuMetaReleasePath, clientconf.UbuntuUpgraderConfigPath} {
			rec := recs[path]
			endpoint, err := url.Parse(rec.URL)
			if err != nil {
				t.Fatal(err)
			}
			code, body := clientGet(t, s, f.token, endpoint.RequestURI())
			if code != http.StatusOK {
				t.Fatalf("GET %s = %d: %s", path, code, body)
			}
			rec.Path = "~" + rec.Path
			change, err := clientconf.NewChange(rec, []byte(body), home)
			if err != nil {
				t.Fatal(err)
			}
			changes = append(changes, change)
		}
		return changes
	}
	before := changesFor("os=linux&codename=noble&os_id=ubuntu&os_version_id=24.04")
	if _, err := clientconf.Apply(before, ".review-backup"); err != nil {
		t.Fatal(err)
	}
	// The upgrader rewrites apt sources, not its meta-release configuration.
	after := changesFor("os=linux&codename=resolute&os_id=ubuntu&os_version_id=26.04")
	for _, change := range after {
		if !change.Unchanged() {
			t.Errorf("post-upgrade %s reports changed; R4 requires unchanged:\nbefore:\n%safter:\n%s", change.Record.Path, change.Old, change.New)
		}
	}
}

// F133 R1, R5: the index follows each host's own release, by the address its
// plan came from. One server mirrors jammy and resolute with -updates and noble
// without: the noble host keeps noble, the jammy host beside it is not offered
// noble, a noble host whose plan named --suite resolute is still noble, and an
// address no plan came from counts from the oldest release mirrored.
func TestMetaReleaseIndexFollowsEachHostsRelease(t *testing.T) {
	s, f := pocketServer(t)
	for _, suite := range []string{"jammy", "jammy-updates", "jammy-security"} {
		s.cfg.AptUpstreams[suite] = []config.AptUpstream{{URL: "https://archive.ubuntu.com/ubuntu"}}
	}
	delete(s.cfg.AptUpstreams, "noble-updates")
	upstream := metaReleaseLTS(t)
	s.metaRelease.put("meta-release-lts", []byte(upstream), time.Now())
	from := func(addr, route, token string) (int, string) {
		t.Helper()
		req := httptest.NewRequest(http.MethodGet, route, nil)
		req.RemoteAddr = addr + ":40000"
		if token != "" {
			req.Header.Set("Authorization", "Bearer "+token)
		}
		rec := httptest.NewRecorder()
		s.Handler().ServeHTTP(rec, req)
		return rec.Code, rec.Body.String()
	}
	plan := func(addr, query string) {
		t.Helper()
		if code, body := from(addr, "/client/plan?"+query, f.token); code != http.StatusOK {
			t.Fatalf("plan from %s = %d: %s", addr, code, body)
		}
	}
	index := func(addr string) []string {
		t.Helper()
		code, body := from(addr, clientconf.UbuntuMetaReleaseLTSRoute, "")
		if code != http.StatusOK {
			t.Fatalf("index for %s = %d: %s", addr, code, body)
		}
		return metaReleaseDists(body)
	}
	plan("198.51.100.10", "os=linux&codename=noble&os_id=ubuntu&os_version_id=24.04")
	plan("198.51.100.11", "os=linux&codename=jammy&os_id=ubuntu&os_version_id=22.04")
	plan("198.51.100.12", "os=linux&codename=resolute&os_id=ubuntu&os_version_id=24.04")
	for _, tc := range []struct {
		addr  string
		noble bool
	}{
		{"198.51.100.10", true},
		{"198.51.100.11", false},
		{"198.51.100.12", true},
		{"198.51.100.99", false},
	} {
		if got := slices.Contains(index(tc.addr), "noble"); got != tc.noble {
			t.Errorf("index for %s carries noble = %v, want %v: %v", tc.addr, got, tc.noble, index(tc.addr))
		}
	}
	if !slices.Contains(index("198.51.100.11"), "resolute") {
		t.Errorf("jammy host lost resolute, whose -updates is mirrored: %v", index("198.51.100.11"))
	}
}
