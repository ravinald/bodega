package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ravinald/bodega/internal/clientconf"
	"github.com/ravinald/bodega/internal/manifest"
)

// ubuntuMetaRelease is ubuntu-release-upgrader-core's file with an
// operator's comment, which the plan has to leave where it is.
const ubuntuMetaRelease = `[METARELEASE]
# fleet note: kept by hand
URI = https://changelogs.ubuntu.com/meta-release
URI_LTS = https://changelogs.ubuntu.com/meta-release-lts
URI_UNSTABLE_POSTFIX = -development
URI_PROPOSED_POSTFIX = -proposed
`

// upgraderPlanServer answers /client/plan as a bodega mirroring a -updates
// pocket does for an Ubuntu host: bodega.sources, the meta-release file and
// the upgrader drop-in, each rooted under the caller's home.
func upgraderPlanServer(t *testing.T) *httptest.Server {
	t.Helper()
	var srv *httptest.Server
	files := func() map[string]string {
		return map[string]string{
			"sources":          "Types: deb\nURIs: " + srv.URL + "/apt/\nSuites: noble noble-updates\nComponents: main\n",
			"meta-release":     clientconf.UbuntuMetaRelease(srv.URL).Content,
			"release-upgrades": clientconf.UbuntuUpgraderConfig().Content,
		}
	}
	paths := map[string]string{
		"sources":          clientconf.AptSourcesPath,
		"meta-release":     clientconf.UbuntuMetaReleasePath,
		"release-upgrades": clientconf.UbuntuUpgraderConfigPath,
	}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /client/plan", func(w http.ResponseWriter, r *http.Request) {
		var plan clientconf.Plan
		for _, key := range []string{"sources", "meta-release", "release-upgrades"} {
			sum := sha256.Sum256([]byte(files()[key]))
			plan.Records = append(plan.Records, clientconf.PlanRecord{
				Identity: "ubuntu-host", Match: "cidr:192.0.2.1/32", System: manifest.TypeApt, Action: clientconf.PlanInstall,
				Path: "~" + paths[key], URL: srv.URL + "/client/apt?file=" + key, SHA256: hex.EncodeToString(sum[:]),
			})
		}
		_ = json.NewEncoder(w).Encode(plan)
	})
	mux.HandleFunc("GET /client/apt", func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, files()[r.URL.Query().Get("file")])
	})
	srv = httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv
}

// F133 R2, R5: --apply changes URI and URI_LTS in the host's meta-release
// file and nothing else, creates bodega.cfg, backs up and records both, and
// --restore-apt-sources puts the first back byte for byte and removes the
// second.
func TestDoctorConfigureAptUbuntuUpgraderFilesAndRestore(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	files := map[string]string{
		"/etc/apt/sources.list.d/ubuntu.sources": resoluteUbuntuSources,
		clientconf.UbuntuMetaReleasePath:         ubuntuMetaRelease,
	}
	for p, body := range files {
		full := filepath.Join(home, p)
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	var ran []string
	var fail error
	stubAptHost(t, home, &ran, &fail)
	srv := upgraderPlanServer(t)
	args := []string{"--configure", "apt", "--url", srv.URL, "--allow-plaintext"}
	read := func(p string) (string, error) {
		b, err := os.ReadFile(filepath.Join(home, p))
		return string(b), err
	}

	out, err := runDoctor(t, args...)
	if err != nil {
		t.Fatalf("dry run = %v:\n%s", err, out)
	}
	if got, _ := read(clientconf.UbuntuMetaReleasePath); got != ubuntuMetaRelease {
		t.Fatalf("the dry run wrote the meta-release file:\n%s", got)
	}
	if _, err := read(clientconf.UbuntuUpgraderConfigPath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("the dry run wrote bodega.cfg: %v", err)
	}

	out, err = runDoctor(t, append(args, "--apply")...)
	if err != nil {
		t.Fatalf("--apply = %v:\n%s", err, out)
	}
	want := strings.NewReplacer(
		"URI = https://changelogs.ubuntu.com/meta-release\n", "URI = "+srv.URL+clientconf.UbuntuMetaReleaseRoute+"\n",
		"URI_LTS = https://changelogs.ubuntu.com/meta-release-lts\n", "URI_LTS = "+srv.URL+clientconf.UbuntuMetaReleaseLTSRoute+"\n",
	).Replace(ubuntuMetaRelease)
	if got, _ := read(clientconf.UbuntuMetaReleasePath); got != want {
		t.Errorf("meta-release after --apply:\n%s\nwant:\n%s", got, want)
	}
	if got, _ := read(clientconf.UbuntuUpgraderConfigPath); got != clientconf.UbuntuUpgraderConfig().Content {
		t.Errorf("bodega.cfg after --apply:\n%s", got)
	}
	backups, _ := filepath.Glob(filepath.Join(home, clientconf.UbuntuMetaReleasePath) + ".*")
	if len(backups) != 1 {
		t.Errorf("meta-release backups = %v, want one", backups)
	} else if b, _ := os.ReadFile(backups[0]); string(b) != ubuntuMetaRelease {
		t.Errorf("backup %s holds:\n%s", backups[0], b)
	}
	var rec proRecord
	if b, err := os.ReadFile(aptSources.record); err != nil || json.Unmarshal(b, &rec) != nil {
		t.Fatalf("record unreadable: %v", err)
	}
	var recorded []string
	for _, s := range rec.Steps {
		if w, err := parseUpgraderWrite(s); err == nil {
			recorded = append(recorded, w.Path)
		}
	}
	if strings.Join(recorded, " ") != clientconf.AptSourcesPath+" "+clientconf.UbuntuMetaReleasePath+" "+clientconf.UbuntuUpgraderConfigPath {
		t.Errorf("recorded writes = %v, want bodega.sources and both upgrader files", recorded)
	}

	out, err = runDoctor(t, "--restore-apt-sources")
	if err != nil {
		t.Fatalf("--restore-apt-sources = %v:\n%s", err, out)
	}
	for p, want := range files {
		if got, _ := read(p); got != want {
			t.Errorf("%s after restore:\n%q\nwant:\n%q", p, got, want)
		}
	}
	if _, err := read(clientconf.UbuntuUpgraderConfigPath); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("bodega.cfg survived the restore: %v", err)
	}
}

// F133 R2: a recorded write naming any other file is refused, so a record
// edited by hand cannot point the restore elsewhere.
func TestUpgraderWriteRefusesAnotherPath(t *testing.T) {
	if _, err := parseUpgraderWrite(`{"upgrader_path":"/etc/shadow","before":null,"after":""}`); err == nil {
		t.Error("a write naming /etc/shadow parsed")
	}
	if _, ok := aptSources.step(`{"upgrader_path":"/etc/update-manager/release-upgrades","before":null,"after":""}`); ok {
		t.Error("a write naming release-upgrades resolved to a step")
	}
}

// F133 R3: the row names what Prompt=never does to do-release-upgrade, how
// to open an upgrade window and how to undo the step; and once the
// meta-release file names bodega, it says the check no longer reaches
// Canonical.
func TestReleaseUpgradeCheckNamesUpgradeWindowAndBodega(t *testing.T) {
	bodegaMetaRelease := clientconf.UbuntuMetaRelease("https://pkg.example.com").Content
	cases := []struct {
		name   string
		files  map[string]string
		status string
		detail []string
		remedy []string
	}{
		{"never", map[string]string{releaseUpgrades: "[DEFAULT]\nPrompt=never\n"}, "OK",
			[]string{"do-release-upgrade refuses to run while Prompt=never", "set Prompt=lts", "bodega doctor --restore-os-callers"}, nil},
		{"lts, pointed at Canonical", map[string]string{releaseUpgrades: ubuntuReleaseUpgrades, clientconf.UbuntuMetaReleasePath: ubuntuMetaRelease}, "WARN",
			[]string{"changelogs.ubuntu.com"},
			[]string{"bodega doctor --configure apt --apply", "Prompt=never", "do-release-upgrade refuses to run while Prompt=never", "Prompt=lts", "--restore-os-callers"}},
		{"lts, pointed at bodega", map[string]string{releaseUpgrades: ubuntuReleaseUpgrades, clientconf.UbuntuMetaReleasePath: bodegaMetaRelease}, "OK",
			[]string{"points the new-release check at pkg.example.com", "no longer reaches changelogs.ubuntu.com", "Prompt=never would stop do-release-upgrade"}, nil},
		{"lts, only URI moved", map[string]string{releaseUpgrades: ubuntuReleaseUpgrades,
			clientconf.UbuntuMetaReleasePath: "[METARELEASE]\nURI = https://pkg.example.com/ubuntu/meta-release\n"}, "WARN",
			[]string{"changelogs.ubuntu.com"}, nil},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			h := stubOSCallers(t, tc.files, &fakeOS{})
			f, _ := h.releaseUpgradeCheck()
			if string(f.Status) != tc.status {
				t.Errorf("status = %s, want %s: %s", f.Status, tc.status, f.Detail)
			}
			for _, w := range tc.detail {
				if !strings.Contains(f.Detail, w) {
					t.Errorf("detail lacks %q: %s", w, f.Detail)
				}
			}
			for _, w := range tc.remedy {
				if !strings.Contains(f.Remediation, w) {
					t.Errorf("remediation lacks %q: %s", w, f.Remediation)
				}
			}
		})
	}
}

// F133 R1, R2: an Ubuntu host's plan request carries host_id, a digest of
// /etc/machine-id, so the server can tell apart hosts that share one token or
// one NAT address. A Debian host and a host without the file send none, and
// no request carries the machine ID itself.
func TestDoctorPlanSendsUbuntuHostID(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	var queries []string
	mux := http.NewServeMux()
	mux.HandleFunc("GET /client/plan", func(w http.ResponseWriter, r *http.Request) {
		queries = append(queries, r.URL.RawQuery)
		_ = json.NewEncoder(w).Encode(clientconf.Plan{})
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)

	dir := t.TempDir()
	osRelease, machineID := filepath.Join(dir, "os-release"), filepath.Join(dir, "machine-id")
	prevRelease, prevMachine := doctorOSRelease, doctorMachineID
	doctorOSRelease, doctorMachineID = osRelease, machineID
	t.Cleanup(func() { doctorOSRelease, doctorMachineID = prevRelease, prevMachine })
	const mid = "4f3c2b1a0e9d8c7b6a5f4e3d2c1b0a99"

	for _, tc := range []struct {
		name, osRelease, machineID, want string
	}{
		{"ubuntu", "ID=ubuntu\nVERSION_ID=\"24.04\"\n", mid + "\n", clientconf.HostID([]byte(mid))},
		{"debian", "ID=debian\nVERSION_ID=\"13\"\n", mid + "\n", ""},
		{"ubuntu without machine-id", "ID=ubuntu\nVERSION_ID=\"24.04\"\n", "", ""},
	} {
		if err := os.WriteFile(osRelease, []byte(tc.osRelease), 0o644); err != nil {
			t.Fatal(err)
		}
		_ = os.Remove(machineID)
		if tc.machineID != "" {
			if err := os.WriteFile(machineID, []byte(tc.machineID), 0o444); err != nil {
				t.Fatal(err)
			}
		}
		queries = nil
		_, _ = runDoctor(t, "--configure", "apt", "--url", srv.URL, "--allow-plaintext")
		if len(queries) != 1 {
			t.Fatalf("%s: plan requests = %q, want one", tc.name, queries)
		}
		q, err := url.ParseQuery(queries[0])
		if err != nil {
			t.Fatal(err)
		}
		if got := q.Get("host_id"); got != tc.want {
			t.Errorf("%s: host_id = %q, want %q", tc.name, got, tc.want)
		}
		if strings.Contains(queries[0], mid) {
			t.Errorf("%s: the plan request carries the machine ID itself: %s", tc.name, queries[0])
		}
	}
}
