package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"maps"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/ravinald/bodega/internal/clientconf"
	"github.com/ravinald/bodega/internal/host"
	"github.com/ravinald/bodega/internal/manifest"
)

const resoluteUbuntuSources = `## See the sources.list(5) manual page for further settings.

Types: deb
URIs: http://archive.ubuntu.com/ubuntu/
Suites: resolute resolute-updates resolute-backports
Components: main restricted universe multiverse
Signed-By: /usr/share/keyrings/ubuntu-archive-keyring.gpg

## Ubuntu security updates.
Types: deb
URIs: http://security.ubuntu.com/ubuntu/
Suites: resolute-security
Components: main restricted universe multiverse
Signed-By: /usr/share/keyrings/ubuntu-archive-keyring.gpg
`

const dockerSources = "Types: deb\nURIs: https://download.docker.com/linux/ubuntu\nSuites: resolute\nComponents: stable\n"

// aptPlanServer answers /client/plan with bodega.sources, rooted under the
// caller's home, naming the server's own host.
func aptPlanServer(t *testing.T) *httptest.Server {
	t.Helper()
	var srv *httptest.Server
	body := func() string {
		return "Types: deb\nURIs: " + srv.URL + "/apt/ubuntu\nSuites: resolute\nComponents: main\n"
	}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /client/plan", func(w http.ResponseWriter, r *http.Request) {
		sum := sha256.Sum256([]byte(body()))
		_ = json.NewEncoder(w).Encode(clientconf.Plan{Records: []clientconf.PlanRecord{{
			Identity: "ubuntu-host", Match: "cidr:192.0.2.1/32", System: manifest.TypeApt, Action: clientconf.PlanInstall,
			Path: "~" + clientconf.AptSourcesPath, URL: srv.URL + "/client/apt", SHA256: hex.EncodeToString(sum[:]),
		}}})
	})
	mux.HandleFunc("GET /client/apt", func(w http.ResponseWriter, r *http.Request) { _, _ = io.WriteString(w, body()) })
	srv = httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv
}

// stubAptHost points aptSources at home, where the plan's bodega.sources
// lands, and doctorRun at a recorder that fails with fail when it is set.
func stubAptHost(t *testing.T, home string, ran *[]string, fail *error) {
	t.Helper()
	savedHost, savedRun := aptSources, doctorRun
	aptSources = &aptSourcesHost{goos: "linux", root: home, record: filepath.Join(home, "/etc/bodega/doctor-apt-sources.json")}
	doctorRun = func(name string, args ...string) error {
		*ran = append(*ran, shellJoin(append([]string{name}, args...)))
		return *fail
	}
	t.Cleanup(func() { aptSources, doctorRun = savedHost, savedRun })
}

func TestDoctorConfigureAptDisablesDistroSourcesAndRestores(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	files := map[string]string{
		"/etc/apt/sources.list.d/ubuntu.sources": resoluteUbuntuSources,
		"/etc/apt/sources.list.d/docker.sources": dockerSources,
		"/etc/apt/sources.list":                  "# Ubuntu sources have moved to /etc/apt/sources.list.d/ubuntu.sources\n",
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
	srv := aptPlanServer(t)
	args := []string{"--configure", "apt", "--url", srv.URL, "--allow-plaintext"}
	ubuntu := filepath.Join(home, "/etc/apt/sources.list.d/ubuntu.sources")
	read := func(p string) string {
		b, _ := os.ReadFile(filepath.Join(home, p))
		return string(b)
	}

	out, err := runDoctor(t, args...)
	if err != nil {
		t.Fatalf("dry run = %v:\n%s", err, out)
	}
	for _, want := range []string{
		"disable    apt        /etc/apt/sources.list.d/ubuntu.sources:3  http://archive.ubuntu.com/ubuntu/ names archive.ubuntu.com; adds Enabled: no",
		"disable    apt        /etc/apt/sources.list.d/ubuntu.sources:10  http://security.ubuntu.com/ubuntu/ names security.ubuntu.com",
		"keep       apt        /etc/apt/sources.list.d/docker.sources:1  https://download.docker.com/linux/ubuntu names neither a public archive nor bodega; left in place",
		"1 apt source edit(s)",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("dry run lacks %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, "bodega.sources:") || len(ran) != 0 || read("/etc/apt/sources.list.d/ubuntu.sources") != resoluteUbuntuSources {
		t.Fatalf("the dry run touched something: ran %v\n%s", ran, out)
	}

	fail = errors.New("exit status 100")
	out, err = runDoctor(t, append(args, "--apply")...)
	if err == nil || !strings.Contains(err.Error(), "nothing in the distro's sources was disabled") {
		t.Fatalf("--apply with a failing update = %v:\n%s", err, out)
	}
	if len(ran) != 1 || !strings.HasPrefix(ran[0], "apt-get update -o Dir::Etc::SourceList="+filepath.Join(home, clientconf.AptSourcesPath)+" -o Dir::Etc::SourceParts=-") {
		t.Errorf("gate ran %v", ran)
	}
	if got, _ := os.ReadFile(ubuntu); string(got) != resoluteUbuntuSources {
		t.Errorf("a failed update still disabled ubuntu.sources:\n%s", got)
	}
	var gated proRecord
	if b, err := os.ReadFile(aptSources.record); err != nil || json.Unmarshal(b, &gated) != nil || len(gated.Steps) != 1 {
		t.Errorf("a failed update recorded %+v (%v), want bodega.sources alone", gated, err)
	} else if w, err := parseUpgraderWrite(gated.Steps[0]); err != nil || w.Path != clientconf.AptSourcesPath || w.Before != nil {
		t.Errorf("a failed update recorded %q, want the creation of %s", gated.Steps[0], clientconf.AptSourcesPath)
	}
	if !strings.Contains(read(clientconf.AptSourcesPath), srv.URL) {
		t.Error("bodega.sources was not written before the gate")
	}

	fail, ran = nil, nil
	out, err = runDoctor(t, append(args, "--apply")...)
	if err != nil {
		t.Fatalf("--apply = %v:\n%s", err, out)
	}
	if !strings.Contains(out, "recorded   "+aptSources.record+" (undo: bodega doctor --restore-apt-sources)") {
		t.Errorf("--apply did not name its record:\n%s", out)
	}
	if got := read("/etc/apt/sources.list.d/ubuntu.sources"); strings.Count(got, "Enabled: no\n") != 2 {
		t.Errorf("ubuntu.sources after --apply:\n%s", got)
	}
	if read("/etc/apt/sources.list.d/docker.sources") != dockerSources {
		t.Error("--apply edited the third-party source")
	}
	var rec proRecord
	if b, err := os.ReadFile(aptSources.record); err != nil || json.Unmarshal(b, &rec) != nil || len(rec.Steps) != 2 {
		t.Errorf("record = %+v (%v)", rec, err)
	} else if e, err := host.ParseAptEdit(rec.Steps[1]); err != nil || e.String() != "deb822 /etc/apt/sources.list.d/ubuntu.sources 3,10" {
		t.Errorf("recorded edit = %v (%v)", e, err)
	}

	ran = nil
	out, err = runDoctor(t, append(args, "--apply")...)
	if err != nil || !strings.Contains(out, "Nothing to change") || len(ran) != 0 || strings.Contains(out, "disable ") {
		t.Errorf("second --apply = %v, ran %v:\n%s", err, ran, out)
	}

	if _, err := runDoctor(t, "--restore-apt-sources", "--configure", "apt"); err == nil {
		t.Error("--restore-apt-sources with --configure was accepted")
	}
	out, err = runDoctor(t, "--restore-apt-sources")
	if err != nil {
		t.Fatalf("--restore-apt-sources = %v:\n%s", err, out)
	}
	for p, want := range files {
		if got := read(p); got != want {
			t.Errorf("%s after restore:\n%q\nwant:\n%q", p, got, want)
		}
	}
	if _, err := os.Stat(aptSources.record); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("record survived a complete restore: %v", err)
	}
	out, err = runDoctor(t, "--restore-apt-sources")
	if err != nil || !strings.Contains(out, "Nothing to restore") {
		t.Errorf("second restore = %v:\n%s", err, out)
	}
}

// A record naming a file apt does not read is refused before anything runs.
func TestDoctorRestoreAptSourcesRefusesAForeignRecord(t *testing.T) {
	home := t.TempDir()
	var ran []string
	var fail error
	stubAptHost(t, home, &ran, &fail)
	if err := os.MkdirAll(filepath.Dir(aptSources.record), 0o755); err != nil {
		t.Fatal(err)
	}
	foreign := host.AptEdit{Path: "/etc/shadow.sources", Deb822: true, Units: []host.AptUnit{{
		Line: 1, Before: []string{"Types: deb\n"}, After: []string{"Enabled: no\n", "Types: deb\n"},
	}}}
	rec, _ := json.Marshal(proRecord{Steps: []string{foreign.Name()}})
	if err := os.WriteFile(aptSources.record, rec, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := runDoctor(t, "--restore-apt-sources"); err == nil || !strings.Contains(err.Error(), "does not know") {
		t.Errorf("restore of a foreign record = %v", err)
	}
}

// assertNoPublicAptSource fails on any enabled source under root naming a
// public archive, by the parse the apt-sources row reads.
func assertNoPublicAptSource(t *testing.T, root string) {
	t.Helper()
	sources, err := host.AptSources(root)
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range sources {
		if s.Public != "" {
			t.Errorf("public archive still enabled: %s:%d %s", s.File, s.Line, s.Public)
		}
	}
}

// writeAptTree writes files under root, each path unrooted.
func writeAptTree(t *testing.T, root string, files map[string]string) {
	t.Helper()
	for p, body := range files {
		full := filepath.Join(root, p)
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
}

// A public stanza that sets Enabled itself is disabled like any other, and
// restores to the value it had.
func TestDoctorConfigureAptSetsAnExplicitEnabledToNo(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	const explicit = "Types: deb\nEnabled: yes\nURIs: http://archive.ubuntu.com/ubuntu/\nSuites: resolute\nComponents: main\n"
	writeAptTree(t, home, map[string]string{"/etc/apt/sources.list.d/ubuntu.sources": explicit})
	var ran []string
	var fail error
	stubAptHost(t, home, &ran, &fail)
	srv := aptPlanServer(t)
	out, err := runDoctor(t, "--configure", "apt", "--apply", "--url", srv.URL, "--allow-plaintext")
	if err != nil || !strings.Contains(out, "ubuntu.sources:1  http://archive.ubuntu.com/ubuntu/ names archive.ubuntu.com; sets Enabled: no") {
		t.Fatalf("--apply = %v:\n%s", err, out)
	}
	path := filepath.Join(home, "/etc/apt/sources.list.d/ubuntu.sources")
	if b, _ := os.ReadFile(path); string(b) != strings.Replace(explicit, "Enabled: yes", "Enabled: no", 1) {
		t.Errorf("after --apply:\n%s", b)
	}
	assertNoPublicAptSource(t, home)
	if out, err := runDoctor(t, "--restore-apt-sources"); err != nil {
		t.Fatalf("restore = %v:\n%s", err, out)
	}
	if b, _ := os.ReadFile(path); string(b) != explicit {
		t.Errorf("not restored byte for byte:\n%q", b)
	}
}

// A public source added to a file doctor already edited is planned on the
// next run, and the restore undoes both runs' edits, newest first.
func TestDoctorConfigureAptReappliesToARecordedFile(t *testing.T) {
	for _, tc := range []struct{ name, path, first, added string }{
		{"one-line", "/etc/apt/sources.list",
			"deb http://archive.ubuntu.com/ubuntu/ resolute main\n",
			"deb http://security.ubuntu.com/ubuntu/ resolute-security main\n"},
		{"deb822", "/etc/apt/sources.list.d/ubuntu.sources",
			"Types: deb\nURIs: http://archive.ubuntu.com/ubuntu/\nSuites: resolute\n",
			"\nTypes: deb\nURIs: http://security.ubuntu.com/ubuntu/\nSuites: resolute-security\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			writeAptTree(t, root, map[string]string{tc.path: tc.first})
			h := &aptSourcesHost{goos: "linux", root: root, record: filepath.Join(root, "record.json")}
			apply := func() {
				t.Helper()
				steps, err := h.plan(nil, nil, "https://bodega.internal")
				if err != nil || len(steps) != 1 {
					t.Fatalf("plan = %v, %v", steps, err)
				}
				if err := h.ledger().quiet(steps); err != nil {
					t.Fatal(err)
				}
			}
			apply()
			full := filepath.Join(root, tc.path)
			b, _ := os.ReadFile(full)
			beforeSecond := string(b) + tc.added
			if err := os.WriteFile(full, []byte(beforeSecond), 0o644); err != nil {
				t.Fatal(err)
			}
			apply()
			assertNoPublicAptSource(t, root)
			if steps, err := h.plan(nil, nil, "https://bodega.internal"); err != nil || len(steps) != 0 {
				t.Errorf("third plan = %v, %v; want nothing", steps, err)
			}
			if err := h.ledger().restore(); err != nil {
				t.Fatal(err)
			}
			if b, _ := os.ReadFile(full); string(b) != tc.first+tc.added {
				t.Errorf("restore of both runs:\n%q\nwant:\n%q", b, tc.first+tc.added)
			}
			if _, err := os.Stat(h.record); !errors.Is(err, os.ErrNotExist) {
				t.Errorf("record survived: %v", err)
			}
		})
	}
}

// A restore that cannot prove the file still holds its edit changes nothing
// and keeps the record.
func TestDoctorRestoreAptSourcesKeepsTheRecordWhenRefused(t *testing.T) {
	root := t.TempDir()
	path := "/etc/apt/sources.list.d/ubuntu.sources"
	writeAptTree(t, root, map[string]string{path: resoluteUbuntuSources})
	h := &aptSourcesHost{goos: "linux", root: root, record: filepath.Join(root, "record.json")}
	steps, err := h.plan(nil, nil, "https://bodega.internal")
	if err != nil {
		t.Fatal(err)
	}
	if err := h.ledger().quiet(steps); err != nil {
		t.Fatal(err)
	}
	full := filepath.Join(root, path)
	b, _ := os.ReadFile(full)
	edited := "Types: deb\nEnabled: no\nURIs: https://vendor.example/repo\nSuites: stable\n\n" + string(b)
	if err := os.WriteFile(full, []byte(edited), 0o644); err != nil {
		t.Fatal(err)
	}
	rec, _ := os.ReadFile(h.record)
	if err := h.ledger().restore(); err == nil {
		t.Error("restore of a shifted file succeeded")
	}
	if b, _ := os.ReadFile(full); string(b) != edited {
		t.Errorf("a refused restore wrote the file:\n%s", b)
	}
	if b, _ := os.ReadFile(h.record); string(b) != string(rec) {
		t.Errorf("a refused restore changed the record:\n%s", b)
	}
}

// aptFormatPlanServer answers /client/plan with bodega's sources file at
// path, holding body.
func aptFormatPlanServer(t *testing.T, path, body string) *httptest.Server {
	t.Helper()
	var srv *httptest.Server
	mux := http.NewServeMux()
	mux.HandleFunc("GET /client/plan", func(w http.ResponseWriter, r *http.Request) {
		sum := sha256.Sum256([]byte(body))
		_ = json.NewEncoder(w).Encode(clientconf.Plan{Records: []clientconf.PlanRecord{{
			Identity: "ubuntu-host", Match: "cidr:192.0.2.1/32", System: manifest.TypeApt, Action: clientconf.PlanInstall,
			Path: "~" + path, URL: srv.URL + "/client/apt", SHA256: hex.EncodeToString(sum[:]),
		}}})
	})
	mux.HandleFunc("GET /client/apt", func(w http.ResponseWriter, r *http.Request) { _, _ = io.WriteString(w, body) })
	srv = httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv
}

// treeBytes maps every regular file under root to its content.
func treeBytes(t *testing.T, root string) map[string]string {
	t.Helper()
	out := map[string]string{}
	err := filepath.WalkDir(root, func(p string, d os.DirEntry, err error) error {
		if err != nil || !d.Type().IsRegular() {
			return err
		}
		b, err := os.ReadFile(p) //nolint:gosec // a test temp dir nothing else writes to
		out[strings.TrimPrefix(p, root)] = string(b)
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// bodega's sources file moves between its two formats as the host's release
// decides: the apply that writes one removes the other, backed up and
// recorded, and --restore-apt-sources returns the root to its starting bytes.
func TestDoctorConfigureAptSwapsBodegaSourcesFormat(t *testing.T) {
	const (
		deb822  = "Types: deb\nURIs: http://bodega.example/apt/\nSuites: jammy jammy-updates\nComponents: main universe\n"
		oneLine = "deb http://bodega.example/apt/ jammy main universe\ndeb http://bodega.example/apt/ jammy-updates main universe\n"
	)
	for _, tc := range []struct {
		name                 string
		held, heldBody       string
		planned, plannedBody string
	}{
		{"deb822 to one-line", clientconf.AptSourcesPath, deb822, clientconf.AptSourcesListPath, oneLine},
		{"one-line to deb822", clientconf.AptSourcesListPath, oneLine, clientconf.AptSourcesPath, deb822},
	} {
		t.Run(tc.name, func(t *testing.T) {
			home := t.TempDir()
			t.Setenv("HOME", home)
			writeAptTree(t, home, map[string]string{tc.held: tc.heldBody})
			start := treeBytes(t, home)
			var ran []string
			var fail error
			stubAptHost(t, home, &ran, &fail)
			srv := aptFormatPlanServer(t, tc.planned, tc.plannedBody)
			args := []string{"--configure", "apt", "--url", srv.URL, "--allow-plaintext"}
			held, planned := filepath.Join(home, tc.held), filepath.Join(home, tc.planned)

			out, err := runDoctor(t, args...)
			if err != nil {
				t.Fatalf("dry run = %v:\n%s", err, out)
			}
			for _, want := range []string{
				"remove     apt        " + held + "  " + filepath.Base(tc.planned) + " replaces it",
				"removal of " + filepath.Base(tc.held),
			} {
				if !strings.Contains(out, want) {
					t.Errorf("dry run lacks %q:\n%s", want, out)
				}
			}
			if got := treeBytes(t, home); len(got) != len(start) || got[tc.held] != tc.heldBody {
				t.Fatalf("the dry run touched the tree: %v", got)
			}

			out, err = runDoctor(t, append(args, "--apply")...)
			if err != nil {
				t.Fatalf("--apply = %v:\n%s", err, out)
			}
			if _, err := os.Stat(held); !errors.Is(err, os.ErrNotExist) {
				t.Errorf("%s survived the apply: %v", tc.held, err)
			}
			if b, _ := os.ReadFile(planned); string(b) != tc.plannedBody {
				t.Errorf("%s = %q, want %q", tc.planned, b, tc.plannedBody)
			}
			backups, _ := filepath.Glob(held + ".bodega-*")
			if len(backups) != 1 {
				t.Fatalf("backups of %s = %v", tc.held, backups)
			} else if b, _ := os.ReadFile(backups[0]); string(b) != tc.heldBody {
				t.Errorf("backup holds %q", b)
			}
			for _, want := range []string{"backed up  " + held + " -> " + backups[0], "removed    " + held, "recorded   " + aptSources.record} {
				if !strings.Contains(out, want) {
					t.Errorf("--apply lacks %q:\n%s", want, out)
				}
			}
			var rec proRecord
			if b, err := os.ReadFile(aptSources.record); err != nil || json.Unmarshal(b, &rec) != nil || len(rec.Steps) != 2 {
				t.Errorf("record = %+v (%v), want the write and the removal", rec, err)
			}
			if len(ran) != 0 {
				t.Errorf("ran %v", ran)
			}

			out, err = runDoctor(t, append(args, "--apply")...)
			if err != nil || !strings.Contains(out, "Nothing to change") {
				t.Errorf("second --apply = %v:\n%s", err, out)
			}

			if out, err := runDoctor(t, "--restore-apt-sources"); err != nil {
				t.Fatalf("--restore-apt-sources = %v:\n%s", err, out)
			}
			if got := treeBytes(t, home); !maps.Equal(got, start) {
				t.Errorf("after restore the tree is\n%v\nwant\n%v", got, start)
			}
		})
	}
}

func TestDoctorUpgradeRepointsVendorArchive(t *testing.T) {
	root := t.TempDir()
	t.Setenv("HOME", root)
	var ran []string
	var fail error
	stubAptHost(t, root, &ran, &fail)
	var srv *httptest.Server
	mux := http.NewServeMux()
	files := map[string]string{}
	mux.HandleFunc("GET /client/plan", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("codename") != "noble" || r.URL.Query().Get("archives") != "vendor/noble" {
			t.Errorf("unexpected plan query: %s", r.URL.RawQuery)
		}
		var plan clientconf.Plan
		for path, body := range files {
			sum := sha256.Sum256([]byte(body))
			plan.Records = append(plan.Records, clientconf.PlanRecord{
				Identity: "ubuntu-host", System: manifest.TypeApt, Action: clientconf.PlanInstall,
				Path: "~" + path, URL: srv.URL + path, SHA256: hex.EncodeToString(sum[:]),
			})
		}
		_ = json.NewEncoder(w).Encode(plan)
	})
	mux.HandleFunc("GET /", func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, files[r.URL.Path])
	})
	srv = httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	distro := "Types: deb\nURIs: " + srv.URL + "/apt/\nSuites: noble\nComponents: main\n"
	old := clientconf.AptArchiveIn(srv.URL, "vendor", "vendor/jammy", []string{"main"})
	next := clientconf.AptArchiveIn(srv.URL, "vendor", "vendor/noble", []string{"main"})
	writeAptTree(t, root, map[string]string{
		clientconf.AptSourcesPath:    distro,
		old.Path(clientconf.OSLinux): old.Content,
	})
	files[clientconf.AptSourcesPath] = distro
	files[next.Path(clientconf.OSLinux)] = next.Content
	out, err := runDoctor(t, "--configure", "apt", "--suite", "noble", "--archive", "vendor/noble",
		"--apply", "--url", srv.URL, "--allow-plaintext")
	if err != nil {
		t.Fatalf("documented vendor upgrade command: %v\n%s", err, out)
	}
	entries, err := clientconf.LoadAptSources(root)
	if err != nil {
		t.Fatal(err)
	}
	foundNew := false
	for _, entry := range entries {
		for _, suite := range entry.Suites {
			if suite == "jammy" {
				t.Errorf("documented re-point left old vendor suite enabled: %s\n%s", entry.File, out)
			}
			if entry.File == filepath.Join(root, next.Path(clientconf.OSLinux)) && suite == "noble" {
				foundNew = true
			}
		}
	}
	if !foundNew {
		t.Error("doctor did not install the noble vendor source")
	}
}

// A vendor archive's file for the release the host left goes in the apply
// that writes the archive's file for the release it runs, backed up and
// recorded so --restore-apt-sources returns it. Another archive's file, and
// one holding a stanza the host added, stay.
func TestDoctorRetiresVendorArchiveOfOldRelease(t *testing.T) {
	const base = "http://bodega.example"
	home := t.TempDir()
	t.Setenv("HOME", home)
	var ran []string
	var fail error
	stubAptHost(t, home, &ran, &fail)
	distro := "Types: deb\nURIs: " + base + "/apt/\nSuites: noble\nComponents: main\n"
	next := clientconf.AptArchiveIn(base, "vendor", "vendor/noble", []string{"main"})
	old := clientconf.AptArchiveIn(base, "vendor", "vendor/jammy", []string{"main"})
	edited := clientconf.AptArchiveIn(base, "vendor", "vendor/focal", []string{"main"})
	other := clientconf.AptArchiveIn(base, "docker", "docker/jammy", []string{"stable"})
	editedBody := edited.Content + "\nTypes: deb\nURIs: https://vendor.example/\nSuites: focal\nComponents: main\n"
	writeAptTree(t, home, map[string]string{
		clientconf.AptSourcesPath:       distro,
		old.Path(clientconf.OSLinux):    old.Content,
		edited.Path(clientconf.OSLinux): editedBody,
		other.Path(clientconf.OSLinux):  other.Content,
	})
	files := map[string]string{clientconf.AptSourcesPath: distro, next.Path(clientconf.OSLinux): next.Content}
	var srv *httptest.Server
	mux := http.NewServeMux()
	mux.HandleFunc("GET /client/plan", func(w http.ResponseWriter, r *http.Request) {
		var plan clientconf.Plan
		for path, body := range files {
			sum := sha256.Sum256([]byte(body))
			plan.Records = append(plan.Records, clientconf.PlanRecord{
				Identity: "ubuntu-host", System: manifest.TypeApt, Action: clientconf.PlanInstall,
				Path: "~" + path, URL: srv.URL + path, SHA256: hex.EncodeToString(sum[:]),
			})
		}
		_ = json.NewEncoder(w).Encode(plan)
	})
	mux.HandleFunc("GET /", func(w http.ResponseWriter, r *http.Request) { _, _ = io.WriteString(w, files[r.URL.Path]) })
	srv = httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	at := func(f clientconf.File) string { return filepath.Join(home, f.Path(clientconf.OSLinux)) }
	args := []string{"--configure", "apt", "--archive", "vendor/noble", "--url", srv.URL, "--allow-plaintext"}

	out, err := runDoctor(t, args...)
	if err != nil {
		t.Fatalf("dry run = %v:\n%s", err, out)
	}
	for _, want := range []string{
		"remove     apt        " + at(old) + "  " + filepath.Base(at(next)) + " replaces it",
		"keep       apt        " + at(edited) + "  holds more than vendor's focal suite",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("dry run lacks %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, at(other)+"  ") {
		t.Errorf("dry run names another archive's file:\n%s", out)
	}

	if out, err = runDoctor(t, append(args, "--apply")...); err != nil {
		t.Fatalf("--apply = %v:\n%s", err, out)
	}
	if _, err := os.Stat(at(old)); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("%s survived the apply: %v\n%s", at(old), err, out)
	}
	for path, want := range map[string]string{at(next): next.Content, at(edited): editedBody, at(other): other.Content} {
		if b, _ := os.ReadFile(path); string(b) != want { //nolint:gosec // a test temp dir nothing else writes to
			t.Errorf("%s = %q, want %q", path, b, want)
		}
	}

	if out, err := runDoctor(t, "--restore-apt-sources"); err != nil {
		t.Fatalf("--restore-apt-sources = %v:\n%s", err, out)
	}
	if b, _ := os.ReadFile(at(old)); string(b) != old.Content {
		t.Errorf("after restore %s = %q, want %q", at(old), b, old.Content)
	}
	if backups, _ := filepath.Glob(at(old) + ".bodega-*"); len(backups) != 0 {
		t.Errorf("restore left the removal's backup: %v", backups)
	}
}

func TestDoctorUpgradeRepointsArchiveNamingForms(t *testing.T) {
	for _, tc := range []struct {
		name, archive, oldKey, newKey string
	}{
		{"qualified", "vendor", "vendor/jammy", "vendor/noble"},
		{"underscore", "vendor_repo", "vendor_repo/jammy", "vendor_repo/noble"},
		{"bare keys in named archive", "vendor", "jammy", "noble"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			t.Setenv("HOME", root)
			var ran []string
			var fail error
			stubAptHost(t, root, &ran, &fail)
			var srv *httptest.Server
			mux := http.NewServeMux()
			files := map[string]string{}
			mux.HandleFunc("GET /client/plan", func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Query().Get("codename") != "ubuntu/noble" || r.URL.Query().Get("archives") != tc.archive+"/noble" {
					t.Errorf("unexpected plan query: %s", r.URL.RawQuery)
				}
				var plan clientconf.Plan
				for path, body := range files {
					sum := sha256.Sum256([]byte(body))
					plan.Records = append(plan.Records, clientconf.PlanRecord{
						Identity: "ubuntu-host", System: manifest.TypeApt, Action: clientconf.PlanInstall,
						Path: "~" + path, URL: srv.URL + path, SHA256: hex.EncodeToString(sum[:]),
					})
				}
				_ = json.NewEncoder(w).Encode(plan)
			})
			mux.HandleFunc("GET /", func(w http.ResponseWriter, r *http.Request) {
				_, _ = io.WriteString(w, files[r.URL.Path])
			})
			srv = httptest.NewServer(mux)
			t.Cleanup(srv.Close)
			distro := "Types: deb\nURIs: " + srv.URL + "/apt/ubuntu/\nSuites: noble\nComponents: main\n"
			old := clientconf.AptArchiveIn(srv.URL, tc.archive, tc.oldKey, []string{"main"})
			next := clientconf.AptArchiveIn(srv.URL, tc.archive, tc.newKey, []string{"main"})
			writeAptTree(t, root, map[string]string{
				clientconf.AptSourcesPath:    distro,
				old.Path(clientconf.OSLinux): old.Content,
			})
			files[clientconf.AptSourcesPath] = distro
			files[next.Path(clientconf.OSLinux)] = next.Content
			out, err := runDoctor(t, "--configure", "apt", "--suite", "ubuntu/noble", "--archive", tc.archive+"/noble",
				"--apply", "--url", srv.URL, "--allow-plaintext")
			if err != nil {
				t.Fatalf("documented vendor upgrade command: %v\n%s", err, out)
			}
			entries, err := clientconf.LoadAptSources(root)
			if err != nil {
				t.Fatal(err)
			}
			foundNew := false
			for _, entry := range entries {
				for _, suite := range entry.Suites {
					if suite == "jammy" {
						t.Errorf("documented re-point left old vendor suite enabled: %s\n%s", entry.File, out)
					}
					if entry.File == filepath.Join(root, next.Path(clientconf.OSLinux)) && suite == "noble" {
						foundNew = true
					}
				}
			}
			if !foundNew {
				t.Error("doctor did not install the noble vendor source")
			}
		})
	}
}

func TestRetiredBareKeyArchiveKeepsOtherArchivesFiles(t *testing.T) {
	root := t.TempDir()
	dir := filepath.Join(root, "etc", "apt", "sources.list.d")
	base := "https://bodega.example"
	mine := clientconf.AptArchiveIn(base, "vendor", "jammy", []string{"main"})
	theirs := clientconf.AptArchiveIn(base, "other", "focal", []string{"main"})
	next := clientconf.AptArchiveIn(base, "vendor", "noble", []string{"main"})
	writeAptTree(t, root, map[string]string{
		mine.Path(clientconf.OSLinux):   mine.Content,
		theirs.Path(clientconf.OSLinux): theirs.Content,
	})
	path := next.Path(clientconf.OSLinux)
	c := clientconf.Change{
		Record: clientconf.PlanRecord{System: manifest.TypeApt, Path: "~" + path},
		Target: filepath.Join(root, path),
		New:    []byte(next.Content),
	}
	swaps, err := aptRetiredArchives(c, "noble")
	if err != nil {
		t.Fatal(err)
	}
	if len(swaps) != 1 || swaps[0].target != filepath.Join(dir, "bodega-jammy.sources") || swaps[0].remove != mine.Path(clientconf.OSLinux) {
		t.Fatalf("want only bodega-jammy.sources retired, got %+v", swaps)
	}
}

func TestDoctorUpgradeKeepsUnrelatedVendorAtDefaultRoot(t *testing.T) {
	for _, archive := range []string{"tailscale", ""} {
		name := archive
		if name == "" {
			name = "shared default root"
		}
		t.Run(name, func(t *testing.T) {
			root := t.TempDir()
			t.Setenv("HOME", root)
			var ran []string
			var fail error
			stubAptHost(t, root, &ran, &fail)
			var srv *httptest.Server
			mux := http.NewServeMux()
			files := map[string]string{}
			mux.HandleFunc("GET /client/plan", func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Query().Get("codename") != "ubuntu/noble" || r.URL.Query().Get("archives") != archive+"/noble" {
					t.Errorf("unexpected plan query: %s", r.URL.RawQuery)
				}
				var plan clientconf.Plan
				for path, body := range files {
					sum := sha256.Sum256([]byte(body))
					plan.Records = append(plan.Records, clientconf.PlanRecord{
						Identity: "ubuntu-host", System: manifest.TypeApt, Action: clientconf.PlanInstall,
						Path: "~" + path, URL: srv.URL + path, SHA256: hex.EncodeToString(sum[:]),
					})
				}
				_ = json.NewEncoder(w).Encode(plan)
			})
			mux.HandleFunc("GET /", func(w http.ResponseWriter, r *http.Request) {
				_, _ = io.WriteString(w, files[r.URL.Path])
			})
			srv = httptest.NewServer(mux)
			t.Cleanup(srv.Close)
			distro := "Types: deb\nURIs: " + srv.URL + "/apt/ubuntu/\nSuites: noble\nComponents: main\n"
			old := clientconf.AptArchiveIn(srv.URL, archive, "jammy", []string{"main"})
			next := clientconf.AptArchiveIn(srv.URL, archive, "noble", []string{"main"})
			grafana := clientconf.AptArchiveIn(srv.URL, "", "stable", []string{"main"})
			writeAptTree(t, root, map[string]string{
				clientconf.AptSourcesPath:        distro,
				old.Path(clientconf.OSLinux):     old.Content,
				grafana.Path(clientconf.OSLinux): grafana.Content,
			})
			files[clientconf.AptSourcesPath] = distro
			files[next.Path(clientconf.OSLinux)] = next.Content
			out, err := runDoctor(t, "--configure", "apt", "--suite", "ubuntu/noble", "--archive", archive+"/noble",
				"--apply", "--url", srv.URL, "--allow-plaintext")
			if err != nil {
				t.Fatalf("documented vendor upgrade command: %v\n%s", err, out)
			}
			if got, err := os.ReadFile(filepath.Join(root, grafana.Path(clientconf.OSLinux))); err != nil || string(got) != grafana.Content {
				t.Errorf("re-pointing the release vendor removed or changed Grafana's stable source: %v\n%s", err, out)
			}
			entries, err := clientconf.LoadAptSources(root)
			if err != nil {
				t.Fatal(err)
			}
			foundStable := false
			for _, entry := range entries {
				for _, suite := range entry.Suites {
					foundStable = foundStable || suite == "stable"
				}
			}
			if !foundStable {
				t.Error("apt no longer reads the unrelated stable vendor suite")
			}
		})
	}
}

// Within one archive, only another release of the planned codename's
// distribution is the old release: a channel such as stable, or another
// distribution's release, stays.
func TestRetiredArchiveIsOnlyAnotherReleaseOfTheSameDistribution(t *testing.T) {
	root := t.TempDir()
	base := "https://bodega.example"
	var write []string
	tree := map[string]string{}
	for _, key := range []string{"vendor/jammy", "vendor/stable", "vendor/bookworm", "vendor/nightly"} {
		f := clientconf.AptArchiveIn(base, "vendor", key, []string{"main"})
		tree[f.Path(clientconf.OSLinux)] = f.Content
		write = append(write, f.Path(clientconf.OSLinux))
	}
	writeAptTree(t, root, tree)
	next := clientconf.AptArchiveIn(base, "vendor", "vendor/noble", []string{"main"})
	path := next.Path(clientconf.OSLinux)
	c := clientconf.Change{
		Record: clientconf.PlanRecord{System: manifest.TypeApt, Path: "~" + path},
		Target: filepath.Join(root, path),
		New:    []byte(next.Content),
	}
	swaps, err := aptRetiredArchives(c, "noble")
	if err != nil {
		t.Fatal(err)
	}
	if len(swaps) != 1 || swaps[0].remove != clientconf.AptArchiveSourcesPath("vendor/jammy") {
		t.Fatalf("want only vendor/jammy retired from %v, got %+v", write, swaps)
	}
}

// A source naming bodega that names nothing the plan's own file does not is
// a duplicate apt warns about on every update, so it is disabled like a
// public archive; one naming any target the plan leaves out is kept and
// printed. Targets compare as apt expands them, trailing slash or not.
func TestDoctorConfigureAptDisablesSourcesDuplicatingBodega(t *testing.T) {
	const (
		jammyList  = "deb http://127.0.0.1/apt/ubuntu/ jammy main\ndeb http://127.0.0.1/apt/ubuntu/ jammy-updates main\n"
		jammyHeld  = "deb http://127.0.0.1/apt/ubuntu jammy main\ndeb http://127.0.0.1/apt/ubuntu/ jammy-updates main\ndeb http://127.0.0.1/apt/ubuntu/ jammy-backports main\n"
		nobleWrite = "Types: deb\nURIs: http://127.0.0.1/apt/ubuntu/\nSuites: noble\nComponents: main universe\n\nTypes: deb\nURIs: http://127.0.0.1/apt/ubuntu/\nSuites: noble-updates\nComponents: main universe\n"
		nobleHeld  = "Types: deb\nURIs: http://127.0.0.1/apt/ubuntu\nSuites: noble noble-updates\nComponents: main universe\n"
		thirdParty = "/etc/apt/sources.list.d/third-party.sources"
	)
	for _, tc := range []struct {
		name            string
		tree            map[string]string
		planned, body   string
		want, notWant   []string
		edited, intact  string
		editedHasString string
	}{
		{
			name:    "one-line sources.list beside bodega.list",
			tree:    map[string]string{"/etc/apt/sources.list": jammyHeld},
			planned: clientconf.AptSourcesListPath, body: jammyList,
			want: []string{
				"disable    apt        /etc/apt/sources.list:1  http://127.0.0.1/apt/ubuntu duplicates " + clientconf.AptSourcesListPath + "; comments the line out",
				"disable    apt        /etc/apt/sources.list:2  http://127.0.0.1/apt/ubuntu/ duplicates " + clientconf.AptSourcesListPath + "; comments the line out",
				"keep       apt        /etc/apt/sources.list:3  http://127.0.0.1/apt/ubuntu/ names bodega for deb http://127.0.0.1/apt/ubuntu/ jammy-backports main, which no file the plan writes configures; left in place",
			},
			edited:          "/etc/apt/sources.list",
			editedHasString: "# deb http://127.0.0.1/apt/ubuntu jammy main\n# deb http://127.0.0.1/apt/ubuntu/ jammy-updates main\ndeb http://127.0.0.1/apt/ubuntu/ jammy-backports main\n",
		},
		{
			name:    "deb822 third-party.sources beside bodega.sources",
			tree:    map[string]string{thirdParty: nobleHeld},
			planned: clientconf.AptSourcesPath, body: nobleWrite,
			want: []string{
				"disable    apt        " + thirdParty + ":1  http://127.0.0.1/apt/ubuntu duplicates " + clientconf.AptSourcesPath + "; adds Enabled: no",
			},
			notWant:         []string{"keep "},
			edited:          thirdParty,
			editedHasString: "Enabled: no\n" + nobleHeld,
		},
		{
			name:    "a component the plan does not write is kept",
			tree:    map[string]string{thirdParty: strings.Replace(nobleHeld, "main universe", "main universe restricted", 1)},
			planned: clientconf.AptSourcesPath, body: nobleWrite,
			want: []string{
				"keep       apt        " + thirdParty + ":1  http://127.0.0.1/apt/ubuntu names bodega for deb http://127.0.0.1/apt/ubuntu/ noble restricted, deb http://127.0.0.1/apt/ubuntu/ noble-updates restricted, which no file the plan writes configures; left in place",
			},
			notWant: []string{"disable "},
		},
		{
			name:    "bodega's own file in the other format is removed, not disabled",
			tree:    map[string]string{clientconf.AptSourcesPath: nobleHeld},
			planned: clientconf.AptSourcesListPath, body: "deb http://127.0.0.1/apt/ubuntu/ noble main universe\ndeb http://127.0.0.1/apt/ubuntu/ noble-updates main universe\n",
			want:    []string{"bodega.list replaces it"},
			notWant: []string{"disable ", "keep "},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			home := t.TempDir()
			t.Setenv("HOME", home)
			writeAptTree(t, home, tc.tree)
			start := treeBytes(t, home)
			var ran []string
			var fail error
			stubAptHost(t, home, &ran, &fail)
			srv := aptFormatPlanServer(t, tc.planned, tc.body)
			args := []string{"--configure", "apt", "--url", srv.URL, "--allow-plaintext"}

			out, err := runDoctor(t, args...)
			if err != nil {
				t.Fatalf("dry run = %v:\n%s", err, out)
			}
			for _, want := range tc.want {
				if !strings.Contains(out, want) {
					t.Errorf("dry run lacks %q:\n%s", want, out)
				}
			}
			for _, not := range tc.notWant {
				if strings.Contains(out, not) {
					t.Errorf("dry run has %q:\n%s", not, out)
				}
			}

			out, err = runDoctor(t, append(args, "--apply")...)
			if err != nil {
				t.Fatalf("--apply = %v:\n%s", err, out)
			}
			after := treeBytes(t, home)
			for p, body := range tc.tree {
				switch {
				case p == tc.edited:
					if after[p] != tc.editedHasString {
						t.Errorf("%s after --apply = %q, want %q", p, after[p], tc.editedHasString)
					}
				case p == clientconf.AptSourcesPath || p == clientconf.AptSourcesListPath:
				case after[p] != body:
					t.Errorf("--apply edited %s: %q", p, after[p])
				}
			}
			if tc.edited != "" {
				var rec proRecord
				if b, err := os.ReadFile(aptSources.record); err != nil || json.Unmarshal(b, &rec) != nil || !slices.ContainsFunc(rec.Steps, func(s string) bool {
					e, err := host.ParseAptEdit(s)
					return err == nil && e.Path == tc.edited
				}) {
					t.Errorf("record = %+v (%v), want the edit to %s", rec, err, tc.edited)
				}
			}

			if out, err := runDoctor(t, "--restore-apt-sources"); err != nil {
				t.Fatalf("--restore-apt-sources = %v:\n%s", err, out)
			}
			if got := treeBytes(t, home); !maps.Equal(got, start) {
				t.Errorf("after restore the tree is\n%v\nwant\n%v", got, start)
			}
		})
	}
}

func TestDoctorAptDocumentedDuplicateRestore(t *testing.T) {
	usage := readDoc(t, "usage.md")
	for _, want := range []string{
		"A source naming bodega's host is compared with the files the plan writes",
		"disable    apt        /etc/apt/sources.list.d/third-party.sources:1  https://bodega.internal/apt/ubuntu duplicates /etc/apt/sources.list.d/bodega.sources; adds Enabled: no",
		"keep       apt        /etc/apt/sources.list:3  https://bodega.internal/apt/ubuntu/ names bodega for deb https://bodega.internal/apt/ubuntu/ resolute-proposed main, which no file the plan writes configures; left in place",
	} {
		if !strings.Contains(usage, want) {
			t.Errorf("usage.md lacks %q", want)
		}
	}
	for _, tc := range []struct {
		name, held, before, planned, body string
	}{
		{
			name:    "one-line",
			held:    "/etc/apt/sources.list",
			before:  "deb http://127.0.0.1/apt/ubuntu jammy main\ndeb http://127.0.0.1/apt/ubuntu/ jammy-updates main\n",
			planned: clientconf.AptSourcesListPath,
			body:    "deb http://127.0.0.1/apt/ubuntu/ jammy main\ndeb http://127.0.0.1/apt/ubuntu/ jammy-updates main\n",
		},
		{
			name:    "deb822",
			held:    "/etc/apt/sources.list.d/third-party.sources",
			before:  "Types: deb\nURIs: http://127.0.0.1/apt/ubuntu\nSuites: noble noble-updates\nComponents: main universe\n",
			planned: clientconf.AptSourcesPath,
			body:    "Types: deb\nURIs: http://127.0.0.1/apt/ubuntu/\nSuites: noble noble-updates\nComponents: main universe\n",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			home := t.TempDir()
			t.Setenv("HOME", home)
			writeAptTree(t, home, map[string]string{tc.held: tc.before})
			start := treeBytes(t, home)
			var ran []string
			var fail error
			stubAptHost(t, home, &ran, &fail)
			srv := aptFormatPlanServer(t, tc.planned, tc.body)
			args := []string{"--configure", "apt", "--url", srv.URL, "--allow-plaintext"}
			out, err := runDoctor(t, args...)
			if err != nil {
				t.Fatalf("plan: %v\n%s", err, out)
			}
			if !strings.Contains(out, "duplicates "+tc.planned) {
				t.Fatalf("plan does not name the duplicate: %s", out)
			}
			if out, err := runDoctor(t, append(args, "--apply")...); err != nil {
				t.Fatalf("apply: %v\n%s", err, out)
			}
			if out, err := runDoctor(t, "--restore-apt-sources"); err != nil {
				t.Fatalf("restore: %v\n%s", err, out)
			}
			if got := treeBytes(t, home); !maps.Equal(got, start) {
				t.Errorf("restore left %s=%q; fixture has %d files, started with %d", tc.planned, got[tc.planned], len(got), len(start))
			}
		})
	}
}
