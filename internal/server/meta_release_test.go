package server

import (
	"fmt"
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
			name:      "-updates mirrored from a regional mirror",
			ups:       ubuntuUpstreams("https://us.archive.ubuntu.com/ubuntu", "noble", "noble-updates", "resolute", "resolute-updates"),
			dists:     all,
			rewritten: map[string]string{"noble": base + "/apt/dists/noble-updates/", "resolute": base + "/apt/dists/resolute-updates/"},
			unchanged: []string{"jammy"},
		},
		{
			name:      "-updates mirrored from a mirror on another path",
			ups:       ubuntuUpstreams("https://mirror.example.net/pub/ubuntu", "resolute", "resolute-updates"),
			dists:     all,
			rewritten: map[string]string{"resolute": base + "/apt/dists/resolute-updates/"},
			unchanged: []string{"jammy", "noble"},
		},
		{
			name:      "URLs under neither archive are left alone",
			ups:       ubuntuUpstreams("https://us.archive.ubuntu.com/ubuntu", "dapper", "dapper-updates"),
			dists:     all[:1],
			unchanged: []string{"dapper"},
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

// F133 R1: a URL is claimed by an archive only on a path boundary, whether
// the archive is the configured upstream or Canonical's primary one.
func TestMetaReleaseUnderPathBoundary(t *testing.T) {
	cases := []struct {
		value, archive, rest string
		ok                   bool
	}{
		{"http://archive.ubuntu.com/ubuntu/dists/x/Release", ubuntuPrimaryArchive, "/dists/x/Release", true},
		{"https://archive.ubuntu.com/ubuntu/dists/x/Release", ubuntuPrimaryArchive, "/dists/x/Release", true},
		{"http://ports.ubuntu.com/ubuntu-ports/dists/x/Release", "https://ports.ubuntu.com/ubuntu-ports", "/dists/x/Release", true},
		{"http://archive.ubuntu.com/ubuntu-ports/dists/x/Release", ubuntuPrimaryArchive, "", false},
		{"http://archive.ubuntu.com/ubuntu/dists/x/Release", "https://archive.ubuntu.com/ubunt", "", false},
		{"http://old-releases.ubuntu.com/ubuntu/dists/x/Release", ubuntuPrimaryArchive, "", false},
		{"http://archive.ubuntu.com/ubuntu", ubuntuPrimaryArchive, "", false},
	}
	for _, tc := range cases {
		rest, ok := metaReleaseUnder(tc.value, tc.archive)
		if rest != tc.rest || ok != tc.ok {
			t.Errorf("metaReleaseUnder(%q, %q) = %q, %v; want %q, %v", tc.value, tc.archive, rest, ok, tc.rest, tc.ok)
		}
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
			"URI = http://bodega.example.com:8080/ubuntu/meta-release?host=",
			"URI_LTS = http://bodega.example.com:8080/ubuntu/meta-release-lts?host=",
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

// F133 R1, R5: the index follows each host's own release, by the host key its
// meta-release file names. Every host here shares one token and one address,
// as a fleet behind NAT under one binding does, and only doctor's host_id
// tells them apart. One server mirrors jammy and resolute with -updates and
// noble without: the noble host keeps noble, the jammy host beside it is not
// offered noble, a noble host whose plan named --suite resolute is still
// noble, and a URL naming no host counts from the oldest release mirrored.
// A host key with the upgrader's -proposed postfix appended is refused.
func TestMetaReleaseIndexFollowsEachHostsRelease(t *testing.T) {
	s, f := pocketServer(t)
	for _, suite := range []string{"jammy", "jammy-updates", "jammy-security"} {
		s.cfg.AptUpstreams[suite] = []config.AptUpstream{{URL: "https://archive.ubuntu.com/ubuntu"}}
	}
	delete(s.cfg.AptUpstreams, "noble-updates")
	upstream := metaReleaseLTS(t)
	s.metaRelease.put("meta-release-lts", []byte(upstream), time.Now())
	endpoint := func(query string) string {
		t.Helper()
		rec, ok := upgraderRecords(planRecordFor(planJSON(t, s, f.token, query), manifest.TypeApt))[clientconf.UbuntuMetaReleasePath]
		if !ok {
			t.Fatalf("plan %s omitted meta-release", query)
		}
		fileURL, err := url.Parse(rec.URL)
		if err != nil {
			t.Fatal(err)
		}
		code, file := clientGet(t, s, f.token, fileURL.RequestURI())
		if code != http.StatusOK {
			t.Fatalf("meta-release file = %d: %s", code, file)
		}
		_, lts := clientconf.MetaReleaseURIs([]byte(file))
		u, err := url.Parse(lts)
		if err != nil {
			t.Fatal(err)
		}
		return u.RequestURI()
	}
	index := func(route string) []string {
		t.Helper()
		code, body := getMetaRelease(t, s, route)
		if code != http.StatusOK {
			t.Fatalf("index %s = %d: %s", route, code, body)
		}
		return metaReleaseDists(body)
	}
	hostID := func(n string) string { return clientconf.HostID([]byte("machine-" + n)) }
	noble := endpoint("os=linux&codename=noble&os_id=ubuntu&os_version_id=24.04&host_id=" + hostID("a"))
	jammy := endpoint("os=linux&codename=jammy&os_id=ubuntu&os_version_id=22.04&host_id=" + hostID("b"))
	suiteAhead := endpoint("os=linux&codename=resolute&os_id=ubuntu&os_version_id=24.04&host_id=" + hostID("c"))
	if noble == jammy || noble == suiteAhead {
		t.Fatalf("hosts sharing a token and an address share an index URL: %s, %s, %s", noble, jammy, suiteAhead)
	}
	for _, tc := range []struct {
		name, route string
		noble       bool
	}{
		{"noble host", noble, true},
		{"jammy host", jammy, false},
		{"noble host planned for resolute", suiteAhead, true},
		{"no host key", clientconf.UbuntuMetaReleaseLTSRoute, false},
	} {
		if got := slices.Contains(index(tc.route), "noble"); got != tc.noble {
			t.Errorf("%s (%s) carries noble = %v, want %v: %v", tc.name, tc.route, got, tc.noble, index(tc.route))
		}
	}
	if !slices.Contains(index(jammy), "resolute") {
		t.Errorf("jammy host lost resolute, whose -updates is mirrored: %v", index(jammy))
	}
	if code, body := getMetaRelease(t, s, noble+"-proposed"); code != http.StatusNotFound {
		t.Errorf("index with the -proposed postfix = %d, want 404: %s", code, body)
	}
}

func TestF133ReviewSharedAddressReleaseIsolation(t *testing.T) {
	for _, order := range [][]string{{"jammy", "noble"}, {"noble", "jammy"}} {
		t.Run(strings.Join(order, "_then_"), func(t *testing.T) {
			s, jammy := pocketServer(t)
			noble := bindProfile(t, s, "noble-review", "noble-host", nil, nil)
			for _, suite := range []string{"jammy", "jammy-updates", "jammy-security"} {
				s.cfg.AptUpstreams[suite] = []config.AptUpstream{{URL: "https://archive.ubuntu.com/ubuntu"}}
			}
			delete(s.cfg.AptUpstreams, "noble-updates")
			upstream := metaReleaseLTS(t)
			s.metaRelease.put("meta-release-lts", []byte(upstream), time.Now())
			tokens := map[string]string{"jammy": jammy.token, "noble": noble.token}
			versions := map[string]string{"jammy": "22.04", "noble": "24.04"}
			endpoints := map[string]string{}
			// These helpers use the same RemoteAddr, as two hosts behind NAT do.
			// Their separate tokens still resolve to separate admitted identities.
			for _, dist := range order {
				recs := planRecordFor(planJSON(t, s, tokens[dist],
					"os=linux&codename="+dist+"&os_id=ubuntu&os_version_id="+versions[dist]), manifest.TypeApt)
				if len(recs) == 0 || recs[0].Action != planInstall {
					t.Fatalf("%s apt plan = %+v, want install", dist, recs)
				}
				rec, ok := upgraderRecords(recs)[clientconf.UbuntuMetaReleasePath]
				if !ok {
					t.Fatalf("%s plan omitted meta-release", dist)
				}
				fileURL, err := url.Parse(rec.URL)
				if err != nil {
					t.Fatal(err)
				}
				code, file := clientGet(t, s, tokens[dist], fileURL.RequestURI())
				if code != http.StatusOK {
					t.Fatalf("%s meta-release file = %d: %s", dist, code, file)
				}
				_, lts := clientconf.MetaReleaseURIs([]byte(file))
				endpoint, err := url.Parse(lts)
				if err != nil {
					t.Fatal(err)
				}
				endpoints[dist] = endpoint.RequestURI()
			}
			for _, dist := range []string{"jammy", "noble"} {
				code, body := getMetaRelease(t, s, endpoints[dist])
				if code != http.StatusOK {
					t.Fatalf("%s index = %d: %s", dist, code, body)
				}
				nobleStanza := metaReleaseStanzaOf(body, "noble")
				if dist == "jammy" && nobleStanza != "" {
					t.Errorf("jammy host received unmirrored newer noble after both hosts configured: URI_LTS=%s\n%s", endpoints[dist], nobleStanza)
				}
				if dist == "noble" && nobleStanza != metaReleaseStanzaOf(upstream, "noble") {
					t.Errorf("noble host lost its current stanza after both hosts configured: URI_LTS=%s; returned releases: %v", endpoints[dist], metaReleaseDists(body))
				}
			}
		})
	}
}

// F133 R1: host_id is the client's to choose, so the record of host releases
// stays under its cap, losing the least recently planned key first, and a key
// already held is updated in place without evicting another.
func TestMetaReleaseHostsCap(t *testing.T) {
	var m metaReleaseHosts
	for i := range metaReleaseHostsCap {
		m.put(fmt.Sprintf("%032x", i), ubuntuHostRelease{codename: "noble"})
	}
	m.put(fmt.Sprintf("%032x", 1), ubuntuHostRelease{codename: "resolute"})
	m.put("newcomer", ubuntuHostRelease{codename: "jammy"})
	if len(m.hosts) != metaReleaseHostsCap {
		t.Fatalf("record holds %d keys, cap %d", len(m.hosts), metaReleaseHostsCap)
	}
	if _, ok := m.get(fmt.Sprintf("%032x", 0)); ok {
		t.Error("the least recently planned key survived past the cap")
	}
	for key, want := range map[string]string{fmt.Sprintf("%032x", 1): "resolute", "newcomer": "jammy", fmt.Sprintf("%032x", 2): "noble"} {
		if rel, ok := m.get(key); !ok || rel.codename != want {
			t.Errorf("key %s = %+v, %v; want %s", key, rel, ok, want)
		}
	}
}
