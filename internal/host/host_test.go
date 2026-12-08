package host

import (
	"errors"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/ravinald/bodega/internal/clientconf"
	"github.com/ravinald/bodega/internal/oracletest"
)

// TestFirstHit covers the substring-scan logic that underlies every
// client-config check. The per-check functions are thin wrappers; testing
// firstHit directly avoids OS-state dependencies.
func TestFirstHit(t *testing.T) {
	dir := t.TempDir()

	clean := filepath.Join(dir, "clean.conf")
	if err := os.WriteFile(clean, []byte("index-url = http://bodega.internal/pypi/simple/\n"), 0o644); err != nil {
		t.Fatalf("write clean: %v", err)
	}

	dirty := filepath.Join(dir, "dirty.conf")
	if err := os.WriteFile(dirty, []byte("index-url = https://pypi.org/simple/\n"), 0o644); err != nil {
		t.Fatalf("write dirty: %v", err)
	}

	tests := []struct {
		name       string
		paths      []string
		markers    []string
		wantPath   string
		wantMarker string
	}{
		{
			name:    "no markers match",
			paths:   []string{clean},
			markers: publicUpstreams["pip"],
		},
		{
			name:       "first file matches",
			paths:      []string{dirty, clean},
			markers:    publicUpstreams["pip"],
			wantPath:   dirty,
			wantMarker: "pypi.org",
		},
		{
			name:       "later file matches when earlier missing",
			paths:      []string{filepath.Join(dir, "missing"), dirty},
			markers:    publicUpstreams["pip"],
			wantPath:   dirty,
			wantMarker: "pypi.org",
		},
		{
			name:    "missing files only",
			paths:   []string{filepath.Join(dir, "nope")},
			markers: publicUpstreams["pip"],
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := firstHit(tt.paths, tt.markers)
			if got.path != tt.wantPath {
				t.Errorf("path: got %q want %q", got.path, tt.wantPath)
			}
			if got.marker != tt.wantMarker {
				t.Errorf("marker: got %q want %q", got.marker, tt.wantMarker)
			}
		})
	}
}

// TestCheckGoproxyEnv exercises every branch of the GOPROXY classifier and
// of the resolution in front of it, with the environment and the user config
// directory stubbed so no developer's own go env file is read.
func TestCheckGoproxyEnv(t *testing.T) {
	dir := t.TempDir()
	write := func(name, body string) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	good := write("good", "GOPROXY=http://bodega/go\n")
	lastWins := write("last", "GOPROXY=https://proxy.golang.org\nGOPROXY=http://bodega/go\n")
	indented := write("indented", " GOPROXY=http://bodega/go\n")
	emptied := write("emptied", "GOPROXY=\n")
	fileDirect := write("direct", "GOPROXY=direct\n")
	filePipe := write("pipe", "GOPROXY=http://bodega/go|direct\n")
	fileSpaced := write("spaced", "GOPROXY=http://bodega/go , direct\n")
	fileOffFirst := write("offfirst", "GOPROXY=http://bodega/go,off,direct\n")
	cfgDir := filepath.Join(dir, "cfg")
	if err := os.MkdirAll(filepath.Join(cfgDir, "go"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(cfgDir, "go", "env"), []byte("GOPROXY=http://bodega/go\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	tests := []struct {
		name      string
		env       map[string]string
		configDir string
		dirErr    error
		want      Status
	}{
		{name: "unset, no file", env: map[string]string{"GOENV": filepath.Join(dir, "absent")}, want: StatusWarn},
		{name: "direct fallthrough", env: map[string]string{"GOPROXY": "http://bodega/go,direct"}, want: StatusWarn},
		{name: "references proxy.golang.org", env: map[string]string{"GOPROXY": "https://proxy.golang.org,direct"}, want: StatusWarn},
		{name: "bodega-only with off", env: map[string]string{"GOPROXY": "http://bodega/go,off"}, want: StatusOK},
		{name: "standalone direct", env: map[string]string{"GOPROXY": "direct"}, want: StatusWarn},
		{name: "pipe fallback to direct", env: map[string]string{"GOPROXY": "http://bodega/go|direct"}, want: StatusWarn},
		{name: "whitespace around direct", env: map[string]string{"GOPROXY": "http://bodega/go ,\tdirect "}, want: StatusWarn},
		{name: "pipe fallback to proxy.golang.org", env: map[string]string{"GOPROXY": "http://bodega/go|https://proxy.golang.org"}, want: StatusWarn},
		{name: "off stops the walk before direct", env: map[string]string{"GOPROXY": "http://bodega/go,off,direct"}, want: StatusOK},
		{name: "off stops the walk before proxy.golang.org", env: map[string]string{"GOPROXY": "http://bodega/go|off|https://proxy.golang.org"}, want: StatusOK},
		{name: "list with no entries", env: map[string]string{"GOPROXY": " , | "}, want: StatusWarn},
		{name: "file: standalone direct", env: map[string]string{"GOENV": fileDirect}, want: StatusWarn},
		{name: "file: pipe fallback to direct", env: map[string]string{"GOENV": filePipe}, want: StatusWarn},
		{name: "file: whitespace around direct", env: map[string]string{"GOENV": fileSpaced}, want: StatusWarn},
		{name: "file: off stops the walk before direct", env: map[string]string{"GOENV": fileOffFirst}, want: StatusOK},
		{name: "environment direct overrides a safe file", env: map[string]string{"GOENV": good, "GOPROXY": "direct"}, want: StatusWarn},
		{name: "environment pipe fallback overrides a safe file", env: map[string]string{"GOENV": good, "GOPROXY": "http://bodega/go|direct"}, want: StatusWarn},
		{name: "safe environment overrides an unsafe file", env: map[string]string{"GOENV": fileDirect, "GOPROXY": "http://bodega/go"}, want: StatusOK},
		{name: "env file via GOENV", env: map[string]string{"GOENV": good}, want: StatusOK},
		{name: "env file at the default path", configDir: cfgDir, want: StatusOK},
		{name: "environment overrides a safe file", env: map[string]string{"GOENV": good, "GOPROXY": "https://proxy.golang.org"}, want: StatusWarn},
		{name: "last assignment wins", env: map[string]string{"GOENV": lastWins}, want: StatusOK},
		{name: "indented line is not an assignment", env: map[string]string{"GOENV": indented}, want: StatusWarn},
		{name: "file empties the value", env: map[string]string{"GOENV": emptied}, want: StatusWarn},
		{name: "GOENV=off reads no file", env: map[string]string{"GOENV": "off"}, configDir: cfgDir, want: StatusWarn},
		{name: "a file that does not read sets nothing, as for go", env: map[string]string{"GOENV": dir}, want: StatusWarn},
		{name: "no config dir is no user file, as for go", dirErr: errors.New("$HOME is not defined"), want: StatusWarn},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			getenv := func(k string) string { return tt.env[k] }
			configDir := func() (string, error) { return tt.configDir, tt.dirErr }
			got := checkGoproxy(getenv, configDir)
			if got.Status != tt.want {
				t.Errorf("status: got %v want %v (detail=%q)", got.Status, tt.want, got.Detail)
			}
		})
	}
}

// TestGoproxyCheckAcceptsTheRenderedEnvFile installs what clientconf hands a
// Go client, through the real environment, and asks doctor about it. The file
// sets GOPROXY for the go command without any shell exporting it, so a check
// reading only the environment warned about the setup bodega itself
// advertises. go env GOPROXY is asked too, when go is on PATH, so the check
// and the toolchain are held to the same answer.
func TestGoproxyCheckAcceptsTheRenderedEnvFile(t *testing.T) {
	const base = "http://bodega.example.com"
	envFile := filepath.Join(t.TempDir(), "env")
	if err := os.WriteFile(envFile, []byte(clientconf.Gomod(base).Content), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("GOENV", envFile)
	t.Setenv("GOPROXY", "")
	_ = os.Unsetenv("GOPROXY")

	if got := CheckGoproxyEnv(); got.Status != StatusOK {
		t.Errorf("rendered env file: got %v, want OK (detail=%q)", got.Status, got.Detail)
	}
	goBin := oracletest.Go(t)
	out, err := exec.Command(goBin, "env", "GOPROXY").Output()
	if err != nil {
		t.Fatalf("go env GOPROXY: %v", err)
	}
	if got := strings.TrimSpace(string(out)); got != clientconf.GoProxy(base) {
		t.Errorf("go env GOPROXY = %q, want %q: the toolchain does not read the rendered file as doctor does", got, clientconf.GoProxy(base))
	}

	for _, override := range []string{clientconf.GoProxy(base) + ",direct", clientconf.GoProxy(base) + "|direct", "direct"} {
		t.Setenv("GOPROXY", override)
		if got := CheckGoproxyEnv(); got.Status != StatusWarn {
			t.Errorf("unsafe environment override %q: got %v, want WARN (detail=%q)", override, got.Status, got.Detail)
		}
	}
}

// TestGoEnvResolvesAsGo asks the go command running these tests, which is the
// toolchain go.mod pins, what GOPROXY it resolves under each arrangement of
// the environment, the user's go env file and GOROOT/go.env, and holds
// effectiveGoproxy to the same answer. GOROOT points at a scratch tree so the
// distribution's go.env is the test's to write.
func TestGoEnvResolvesAsGo(t *testing.T) {
	// go test puts the toolchain's own bin directory first on PATH.
	goBin := oracletest.Go(t)
	const dist = "GOPROXY=https://dist.example/go,direct\n"
	for _, tc := range []struct {
		name string
		// user is the user's go env file, "" for none written.
		user string
		// goenv is GOENV: "file" for the user file, "dir" for a directory,
		// "absent" for a path nothing is at, "" for unset, or "off".
		goenv string
		// goroot is GOROOT/go.env, and other a second GOROOT's, which the
		// user file names when it holds %s.
		goroot, other string
		proxy         string
		noHome        bool
		// onPath leaves GOROOT unset and reaches go through a symlink.
		onPath bool
	}{
		{name: "user file sets it", user: "GOPROXY=https://bodega.example/go,off\n", goenv: "file", goroot: dist},
		{name: "user file is silent, the distribution sets it", user: "GOSUMDB=off\n", goenv: "file", goroot: dist},
		{name: "an empty assignment hides the distribution", user: "GOPROXY=\n", goenv: "file", goroot: dist},
		{name: "GOENV=off still reads the distribution", user: "GOPROXY=https://bodega.example/go\n", goenv: "off", goroot: dist},
		{name: "a directory for GOENV sets nothing", goenv: "dir", goroot: dist},
		{name: "an absent GOENV sets nothing", goenv: "absent", goroot: dist},
		{name: "the environment outranks both", user: "GOPROXY=https://bodega.example/go\n", goenv: "file", goroot: dist, proxy: "https://env.example/go"},
		{name: "GOROOT in the user file picks the distribution", user: "GOROOT=%s\n", goenv: "file", goroot: dist, other: "GOPROXY=https://other.example/go\n"},
		{name: "a distribution without the key leaves it unset", goenv: "absent", goroot: "# no proxy\nGOSUMDB=sum.golang.org\n"},
		{name: "lines go skips, and the last assignment", user: " GOPROXY=https://indented.example\ngoproxy=https://lower.example\n#GOPROXY=https://comment.example\nGOPROXY=https://first.example\nGOPROXY= https://last.example , direct\n", goenv: "file", goroot: dist},
		{name: "no home directory still reads the distribution", goroot: dist, noHome: true},
		{name: "the default user file", user: "GOPROXY=https://bodega.example/go,off\n", goroot: dist},
		{name: "GOROOT found from the go on PATH", goenv: "absent", onPath: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			write := func(path, body string) {
				t.Helper()
				if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			home := filepath.Join(dir, "home")
			configDir := filepath.Join(home, ".config")
			if runtime.GOOS == "darwin" {
				configDir = filepath.Join(home, "Library", "Application Support")
			}
			oracletest.QuietGo(t, home)
			env := map[string]string{"PATH": filepath.Dir(goBin), "GOTOOLCHAIN": "local", "HOME": home}
			if tc.noHome {
				delete(env, "HOME")
			}
			if tc.onPath {
				bin := filepath.Join(dir, "bin")
				if err := os.MkdirAll(bin, 0o700); err != nil {
					t.Fatal(err)
				}
				if err := os.Symlink(goBin, filepath.Join(bin, "go")); err != nil {
					t.Fatal(err)
				}
				env["PATH"] = bin
			} else {
				env["GOROOT"] = filepath.Join(dir, "goroot")
				write(filepath.Join(env["GOROOT"], "pkg", "tool", "keep"), "")
				write(filepath.Join(env["GOROOT"], "go.env"), tc.goroot)
			}
			other := filepath.Join(dir, "other")
			if tc.other != "" {
				write(filepath.Join(other, "go.env"), tc.other)
			}
			userFile := filepath.Join(configDir, "go", "env")
			switch tc.goenv {
			case "file":
				userFile = filepath.Join(dir, "user-env")
				env["GOENV"] = userFile
			case "dir":
				env["GOENV"] = dir
			case "absent":
				env["GOENV"] = filepath.Join(dir, "absent")
			case "off":
				env["GOENV"] = "off"
			}
			if tc.user != "" {
				write(userFile, strings.ReplaceAll(tc.user, "%s", other))
			}
			if tc.proxy != "" {
				env["GOPROXY"] = tc.proxy
			}

			cmd := exec.Command(filepath.Join(env["PATH"], "go"), "env", "GOPROXY")
			for k, v := range env {
				cmd.Env = append(cmd.Env, k+"="+v)
			}
			out, err := cmd.Output()
			if err != nil {
				t.Fatalf("go env GOPROXY: %v", err)
			}
			want := strings.TrimSuffix(string(out), "\n")

			got := effectiveGoproxy(func(k string) string { return env[k] }, func() (string, error) {
				if tc.noHome {
					return "", errors.New("$HOME is not defined")
				}
				return configDir, nil
			})
			if got.val != want {
				t.Errorf("GOPROXY = %q (from %s); go resolves %q", got.val, got.source, want)
			}
		})
	}
}

// TestFindingIsFinding verifies the boolean classification used by the
// doctor command's exit-code logic.
func TestFindingIsFinding(t *testing.T) {
	cases := []struct {
		status Status
		want   bool
	}{
		{StatusOK, false},
		{StatusNA, false},
		{StatusWarn, true},
		{StatusFail, true},
	}
	for _, c := range cases {
		t.Run(string(c.status), func(t *testing.T) {
			if got := (Finding{Status: c.status}).IsFinding(); got != c.want {
				t.Errorf("IsFinding(%v) = %v want %v", c.status, got, c.want)
			}
		})
	}
}

// TestAllChecksRunCleanly exercises every registered check on the host
// running the tests. The goal is not to assert a particular status (which
// depends on the host) but to ensure no check panics, leaks file handles,
// or returns an empty Check field.
func TestAllChecksRunCleanly(t *testing.T) {
	for _, fn := range AllChecks() {
		f := fn()
		if f.Check == "" {
			t.Errorf("check returned empty Check identifier: %+v", f)
		}
		if f.Status == "" {
			t.Errorf("check %q returned empty Status: %+v", f.Check, f)
		}
		if f.Detail == "" {
			t.Errorf("check %q returned empty Detail: %+v", f.Check, f)
		}
	}
}

// rubyFixture stands in for a host's gem and bundle: which are on PATH, the
// ~/.gemrc gem reads (none when gemrc is empty), and the home Bundler's user
// config sits in. The system gemrc is a path that does not exist.
func rubyFixture(t *testing.T, tools []string, gemrc string, env map[string]string) rubyTools {
	t.Helper()
	home := t.TempDir()
	if gemrc != "" {
		if err := os.WriteFile(filepath.Join(home, ".gemrc"), []byte(gemrc), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return rubyTools{
		lookPath: func(name string) (string, error) {
			for _, tool := range tools {
				if tool == name {
					return "/usr/bin/" + name, nil
				}
			}
			return "", exec.ErrNotFound
		},
		getenv:      func(k string) string { return env[k] },
		lookupEnv:   func(k string) (string, bool) { v, ok := env[k]; return v, ok },
		home:        home,
		systemGemrc: filepath.Join(home, "etc/gemrc"),
	}
}

func TestCheckRubygemsGivesNoRowWithoutGemOrBundle(t *testing.T) {
	if f, ok := checkRubygems(rubyFixture(t, nil, "", nil)); ok {
		t.Errorf("no gem and no bundle gave a row: %+v", f)
	}
}

func TestCheckRubygemsWarnsOnRubygemsOrg(t *testing.T) {
	both := []string{"gem", "bundle"}
	configured := func(t *testing.T) rubyTools {
		r := rubyFixture(t, both, "", nil)
		for _, c := range clientconf.Rubygems("https://bodega.internal") {
			path := filepath.Join(r.home, strings.TrimPrefix(c.Path(clientconf.OSLinux), "~/"))
			if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(path, []byte(c.Content), 0o644); err != nil {
				t.Fatal(err)
			}
		}
		return r
	}

	f, ok := checkRubygems(configured(t))
	if !ok || f.Status != StatusOK {
		t.Fatalf("the files clientconf renders = %+v, want OK", f)
	}

	r := configured(t)
	if err := os.Remove(filepath.Join(r.home, ".gemrc")); err != nil {
		t.Fatal(err)
	}
	f, _ = checkRubygems(r)
	if f.Status != StatusWarn || !strings.Contains(f.Detail, "gem sources lists https://rubygems.org/") || !strings.Contains(f.Remediation, "--configure rubygems") {
		t.Errorf("gem with no gemrc = %+v, want a warning naming its default source and --configure rubygems", f)
	}

	f, _ = checkRubygems(rubyFixture(t, []string{"bundle"}, "", nil))
	if f.Status != StatusWarn || !strings.Contains(f.Detail, "Bundler has no mirror") || strings.Contains(f.Detail, "gem sources") {
		t.Errorf("bundle alone with no mirror = %+v, want a warning about Bundler alone", f)
	}

	f, _ = checkRubygems(rubyFixture(t, []string{"bundle"}, "", map[string]string{"BUNDLE_MIRROR__HTTPS://RUBYGEMS__ORG/": "https://index.rubygems.org/"}))
	if f.Status != StatusWarn || !strings.Contains(f.Detail, "the environment") {
		t.Errorf("a mirror back onto rubygems.org = %+v, want a warning naming the environment", f)
	}

	f, _ = checkRubygems(rubyFixture(t, []string{"bundle"}, "", map[string]string{"BUNDLE_MIRROR__ALL": "https://bodega.internal/rubygems/"}))
	if f.Status != StatusOK {
		t.Errorf("BUNDLE_MIRROR__ALL on bodega = %+v, want OK", f)
	}

	r = rubyFixture(t, []string{"gem"}, ":sources: [https://bodega.internal/rubygems/]\n", nil)
	f, _ = checkRubygems(r)
	if f.Status != StatusSkip || !strings.Contains(f.Detail, "unchecked") || !strings.Contains(f.Detail, filepath.Join(r.home, ".gemrc")) {
		t.Errorf("a gemrc gem cannot build a source list from = %+v, want SKIPPED, unchecked and naming the file", f)
	}
}

// TestGemSourcesLoadAsRubyGems holds gemSources to what RubyGems 3.5.22's
// Gem::ConfigFile answered for each ~/.gemrc: the sources gem runs with. An
// empty want is a file gem raises on, discards, or builds no list of URLs
// from, and both-spellings is one doctor declines to decide.
func TestGemSourcesLoadAsRubyGems(t *testing.T) {
	const def = "https://rubygems.org/"
	const a, b = "https://a.example/", "https://b.example/"
	for _, tc := range []struct {
		name, gemrc string
		want        []string
	}{
		{"rendered by clientconf", "---\n:sources:\n- https://bodega.internal/rubygems/\n", []string{"https://bodega.internal/rubygems/"}},
		{"no sources key", ":verbose: true\n", []string{def}},
		{"quoted items", ":sources:\n- \"" + a + "\"\n- '" + b + "'\n", []string{a, b}},
		{"string key", "sources:\n- " + a + "\n", []string{a}},
		{"string key with a trailing slash", "sources/:\n- " + a + "\n", []string{a}},
		{"both spellings", ":sources:\n- " + a + "\nsources:\n- " + b + "\n", nil},
		{"empty list", ":sources: []\n", []string{def}},
		{"key with nothing under it", ":sources:\n:verbose: true\n", []string{def}},
		{"items after another key", ":sources:\n:verbose: true\n- " + a + "\n", []string{a}},
		{"scalar", ":sources: " + a + "\n", nil},
		{"item with a comment", ":sources:\n- " + a + " # mirror\n", []string{a}},
		{"commented-out sources", "# :sources:\n# - https://x.example/\n:sources:\n- " + a + "\n", []string{a}},
		{"indented items", ":sources:\n  - " + a + "\n", []string{a}},
		{"flow list", ":sources: [" + a + "]\n", nil},
		{"item under no key", "- " + a + "\n", nil},
		{"key indented under nothing", "    :sources:\n- " + a + "\n", nil},
		{"sources nested under another key", "gem:\n  :sources:\n  - " + a + "\n", []string{def}},
		{"key holding a colon and a space", ":sources: " + a + ": x\n", nil},
		{"CRLF", ":sources:\r\n- " + a + "\r\n", []string{a}},
		{"quoted empty string", ":sources: \"\"\n", []string{def}},
		{"set twice", ":sources:\n- " + a + "\n:sources:\n- " + b + "\n", []string{b}},
		{"tab after the colon", ":sources:\t\n- " + a + "\n", nil},
		{"item with a port", ":sources:\n- https://a.example:8443/rubygems/\n", []string{"https://a.example:8443/rubygems/"}},
		{"item that reads as a key", ":sources:\n- " + a + " extra: thing\n", []string{def}},
		{"document end marker", ":sources:\n- " + a + "\n...\n", []string{a}},
		{"anchor", ":sources: &a\n- " + a + "\n", nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := rubyFixture(t, nil, tc.gemrc, nil)
			got, err := gemSources(gemrcEnv{lookupEnv: r.lookupEnv, home: r.home, system: r.systemGemrc})
			if tc.want == nil {
				if err == nil {
					t.Fatalf("sources = %q; want the file left undecided", got)
				}
				return
			}
			if err != nil || !slices.Equal(got, tc.want) {
				t.Errorf("sources = %q, %v; want %q", got, err, tc.want)
			}
		})
	}
}

// TestGemSourcesMergeTheFilesRubyGemsLoads holds the files gemSources reads
// to the ones RubyGems 3.5.22 merges: the system gemrc, then ~/.gemrc or its
// XDG location, then each file $GEMRC names, where a set $GEMRC, even an
// empty one, means the user's file is not read at all.
func TestGemSourcesMergeTheFilesRubyGemsLoads(t *testing.T) {
	const def = "https://rubygems.org/"
	list := func(u string) string { return ":sources:\n- " + u + "\n" }
	for _, tc := range []struct {
		name  string
		files map[string]string
		env   map[string]string
		want  []string
	}{
		{"the system gemrc alone", map[string]string{"etc/gemrc": list("https://system.example/")}, nil, []string{"https://system.example/"}},
		{"~/.gemrc over the system gemrc", map[string]string{"etc/gemrc": list("https://system.example/"), ".gemrc": list("https://home.example/")}, nil, []string{"https://home.example/"}},
		{"~/.gemrc over the XDG file", map[string]string{".gemrc": list("https://home.example/"), "xdg/gem/gemrc": list("https://xdg.example/")}, map[string]string{"XDG_CONFIG_HOME": "{home}/xdg"}, []string{"https://home.example/"}},
		{"the XDG file", map[string]string{"xdg/gem/gemrc": list("https://xdg.example/")}, map[string]string{"XDG_CONFIG_HOME": "{home}/xdg"}, []string{"https://xdg.example/"}},
		{"~/.config without XDG_CONFIG_HOME", map[string]string{".config/gem/gemrc": list("https://dotconfig.example/")}, nil, []string{"https://dotconfig.example/"}},
		{"an empty XDG_CONFIG_HOME", map[string]string{".config/gem/gemrc": list("https://dotconfig.example/")}, map[string]string{"XDG_CONFIG_HOME": ""}, []string{def}},
		{"GEMRC over ~/.gemrc", map[string]string{".gemrc": list("https://home.example/"), "env1": list("https://env.example/")}, map[string]string{"GEMRC": "{home}/env1"}, []string{"https://env.example/"}},
		{"GEMRC without sources hides ~/.gemrc", map[string]string{".gemrc": list("https://home.example/"), "env2": ":verbose: true\n"}, map[string]string{"GEMRC": "{home}/env2"}, []string{def}},
		{"an empty GEMRC hides ~/.gemrc", map[string]string{".gemrc": list("https://home.example/")}, map[string]string{"GEMRC": ""}, []string{def}},
		{"GEMRC over the system gemrc", map[string]string{"etc/gemrc": list("https://system.example/"), "env2": ":verbose: true\n"}, map[string]string{"GEMRC": "{home}/env2"}, []string{"https://system.example/"}},
		{"two GEMRC files", map[string]string{"env1": list("https://env.example/"), "env2": ":verbose: true\n"}, map[string]string{"GEMRC": "{home}/env1:{home}/env2"}, []string{"https://env.example/"}},
		{"a later GEMRC file resets sources", map[string]string{"env1": list("https://env.example/"), "reset": ":sources:\n"}, map[string]string{"GEMRC": "{home}/env1:{home}/reset"}, []string{def}},
		{"a missing GEMRC file", nil, map[string]string{"GEMRC": "{home}/missing"}, []string{def}},
		{"a GEMRC that is a directory", map[string]string{"dir/x": ""}, map[string]string{"GEMRC": "{home}/dir"}, nil},
		{"a relative GEMRC", nil, map[string]string{"GEMRC": "gemrc"}, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := rubyFixture(t, nil, "", nil)
			for name, body := range tc.files {
				path := filepath.Join(r.home, name)
				if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(path, []byte(body), 0o644); err != nil {
					t.Fatal(err)
				}
			}
			lookup := func(k string) (string, bool) {
				v, ok := tc.env[k]
				return strings.ReplaceAll(v, "{home}", r.home), ok
			}
			got, err := gemSources(gemrcEnv{lookupEnv: lookup, home: r.home, system: r.systemGemrc})
			if tc.want == nil {
				if err == nil {
					t.Fatalf("sources = %q; want the list left undecided", got)
				}
				return
			}
			if err != nil || !slices.Equal(got, tc.want) {
				t.Errorf("sources = %q, %v; want %q", got, err, tc.want)
			}
		})
	}
}

// mavenFixture stands in for a host's mvn and gradle: which are on PATH, and
// a home holding whatever files the case writes.
func mavenFixture(t *testing.T, tools []string, env map[string]string) mavenTools {
	t.Helper()
	return mavenTools{
		lookPath: func(name string) (string, error) {
			if slices.Contains(tools, name) {
				return "/usr/bin/" + name, nil
			}
			return "", exec.ErrNotFound
		},
		getenv: func(k string) string { return env[k] },
		home:   t.TempDir(),
	}
}

func writeUnder(t *testing.T, root, rel, content string) {
	t.Helper()
	p := filepath.Join(root, rel)
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

// F87 R4: no mvn and no gradle, and no distribution a wrapper downloaded,
// gives no row.
func TestCheckMavenGivesNoRowWithoutMvnOrGradle(t *testing.T) {
	m := mavenFixture(t, nil, nil)
	writeUnder(t, m.home, ".m2/settings.xml", "<settings/>")
	if f, ok := checkMaven(m); ok {
		t.Errorf("no mvn and no gradle gave a row: %+v", f)
	}
}

// F87 R4: the row warns while either tool's file is missing or does not
// point at bodega, and is OK with the files clientconf renders.
func TestCheckMavenWarnsUntilBothFilesPointAtBodega(t *testing.T) {
	configured := func(t *testing.T, tools []string) mavenTools {
		m := mavenFixture(t, tools, nil)
		for _, f := range clientconf.Maven("https://bodega.internal", nil) {
			writeUnder(t, m.home, strings.TrimPrefix(f.Path(clientconf.OSLinux), "~/"), f.Content)
		}
		return m
	}
	both := []string{"mvn", "gradle"}

	f, ok := checkMaven(configured(t, both))
	if !ok || f.Status != StatusOK || !strings.Contains(f.Detail, "https://bodega.internal/maven/") {
		t.Fatalf("the files clientconf renders = %+v, want OK naming the URL", f)
	}

	f, ok = checkMaven(mavenFixture(t, both, nil))
	if !ok || f.Status != StatusWarn || !strings.Contains(f.Detail, "settings.xml has no bodega mirror") ||
		!strings.Contains(f.Detail, "bodega.gradle, so Gradle") || !strings.Contains(f.Remediation, "--configure maven") {
		t.Errorf("neither file = %+v, want a warning naming both and --configure maven", f)
	}

	m := configured(t, both)
	writeUnder(t, m.home, ".m2/settings.xml", "<settings><mirrors>"+
		"<mirror><id>bodega</id><mirrorOf>*</mirrorOf><url>https://bodega.internal/maven/</url></mirror>"+
		"<mirror><id>nexus</id><mirrorOf>central</mirrorOf><url>https://n/</url></mirror></mirrors></settings>")
	if f, _ = checkMaven(m); f.Status != StatusWarn || !strings.Contains(f.Detail, `mirror "nexus" (mirrorOf central)`) {
		t.Errorf("a second mirror beside bodega's = %+v, want a warning naming it", f)
	}

	m = configured(t, []string{"gradle"})
	writeUnder(t, m.home, ".gradle/init.d/bodega.gradle", "// emptied by hand\n")
	if f, _ = checkMaven(m); f.Status != StatusWarn || !strings.Contains(f.Detail, "sets no bodega repository") || strings.Contains(f.Detail, "settings.xml") {
		t.Errorf("gradle alone with a hollow init script = %+v, want a warning about Gradle alone", f)
	}

	m = mavenFixture(t, []string{"gradle"}, nil)
	m.getenv = func(k string) string {
		if k == "GRADLE_USER_HOME" {
			return filepath.Join(m.home, "gh")
		}
		return ""
	}
	for _, f := range clientconf.Maven("https://bodega.internal", nil) {
		writeUnder(t, m.home, strings.TrimPrefix(f.Path(clientconf.OSLinux), "~/"), f.Content)
	}
	if f, _ = checkMaven(m); f.Status != StatusWarn || !strings.Contains(f.Detail, "GRADLE_USER_HOME") {
		t.Errorf("an init script ~/.gradle under a moved GRADLE_USER_HOME = %+v, want a warning naming the variable", f)
	}

	m = mavenFixture(t, nil, nil)
	writeUnder(t, m.home, ".m2/wrapper/dists/apache-maven-3.9.9-bin/x/README", "")
	if f, ok = checkMaven(m); !ok || f.Status != StatusWarn || !strings.Contains(f.Detail, "Maven fetches") {
		t.Errorf("a Maven a wrapper downloaded, with no settings.xml = %+v, want a warning", f)
	}

	m = mavenFixture(t, []string{"mvn"}, nil)
	writeUnder(t, m.home, ".m2/settings.xml", "<settings><mirrors>")
	if f, _ = checkMaven(m); f.Status != StatusSkip || !strings.Contains(f.Detail, "not XML Maven can read") {
		t.Errorf("an unreadable settings.xml = %+v, want SKIPPED naming the parse", f)
	}
}

func composerFixture(installed bool, dir string) composerTools {
	return composerTools{
		lookPath: func(name string) (string, error) {
			if installed && name == "composer" {
				return "/usr/bin/composer", nil
			}
			return "", exec.ErrNotFound
		},
		home: func() string { return dir },
	}
}

// F95 R3: no composer on PATH gives no row, whatever config.json says.
func TestCheckComposerGivesNoRowWithoutComposer(t *testing.T) {
	dir := t.TempDir()
	writeUnder(t, dir, "config.json", `{"repositories":{"packagist.org":true}}`)
	if f, ok := checkComposer(composerFixture(false, dir)); ok {
		t.Errorf("no composer gave a row: %+v", f)
	}
}

// F95 R3: the row warns while the global config.json is missing, names no
// bodega repository, leaves packagist.org on or lists Packagist under another
// name, and is OK with the file clientconf renders. Each warning's remediation
// is one that clears it: --configure keeps the operator's repositories, so a
// Packagist alias is named for removal instead.
func TestCheckComposerWarnsUntilConfigPointsAtBodega(t *testing.T) {
	planned := clientconf.Composer("https://bodega.internal").Content
	const configure = "--configure composer"
	const remove = "remove the composer repository at https://repo.packagist.org from "
	for _, c := range []struct {
		name, config string
		status       Status
		want         string
		fix          []string
		notFix       string
	}{
		{"missing", "", StatusWarn, "fetches every package from packagist.org", []string{configure}, ""},
		{"auth only", `{"config":{"github-oauth":{"github.com":"x"}}}`, StatusWarn, "names no composer repository at a bodega /composer route", []string{configure}, "remove"},
		{"packagist on", `{"repositories":{"bodega":{"type":"composer","url":"https://bodega.internal/composer"}}}`, StatusWarn, "leaves packagist.org enabled", []string{configure}, "remove"},
		{"packagist renamed", `{"repositories":[{"type":"composer","url":"https://bodega.internal/composer"},{"type":"composer","url":"https://repo.packagist.org"},{"packagist.org":false}]}`, StatusWarn, "Packagist under another name", []string{remove}, configure},
		{"packagist renamed and on", `{"repositories":[{"type":"composer","url":"https://repo.packagist.org"}]}`, StatusWarn, "Packagist under another name", []string{configure, ", then " + remove}, ""},
		{"unreadable", `{"repositories":`, StatusSkip, "not JSON Composer can read", nil, ""},
		{"configured", planned, StatusOK, "sends Composer to https://bodega.internal/composer with packagist.org disabled", nil, ""},
	} {
		dir := t.TempDir()
		if c.config != "" {
			writeUnder(t, dir, "config.json", c.config)
		}
		f, ok := checkComposer(composerFixture(true, dir))
		if !ok || f.Check != "composer" || f.Status != c.status || !strings.Contains(f.Detail, c.want) {
			t.Errorf("%s: %+v (row %v), want %s naming %q", c.name, f, ok, c.status, c.want)
		}
		for _, w := range c.fix {
			if !strings.Contains(f.Remediation, w) {
				t.Errorf("%s: remediation %q, want it to name %q", c.name, f.Remediation, w)
			}
		}
		if c.notFix != "" && strings.Contains(f.Remediation, c.notFix) {
			t.Errorf("%s: remediation %q names %q, which does not clear this warning", c.name, f.Remediation, c.notFix)
		}
	}
}

// F99 R4: containerd needs a hosts.toml naming bodega and a config_path that
// makes the CRI plugin read it; podman needs a registries.conf mirror at
// bodega. Each turns OK once the plan's file is in place.
func TestCheckOCIContainerdAndPodman(t *testing.T) {
	root := t.TempDir()
	on := OCIHost{Root: root, LookPath: func(name string) (string, error) { return "/usr/bin/" + name, nil }}
	write := func(p, content string) {
		t.Helper()
		if err := os.MkdirAll(filepath.Dir(filepath.Join(root, p)), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(root, p), []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	status := func() map[string]Finding {
		out := map[string]Finding{}
		for _, f := range on.Check("https://bodega.internal") {
			out[f.Check] = f
		}
		return out
	}
	got := status()
	for _, c := range []string{"oci-docker", "oci-containerd", "oci-podman"} {
		if got[c].Status != StatusWarn || !strings.Contains(got[c].Remediation, "--configure oci") {
			t.Errorf("%s on a bare host = %+v, want WARN naming --configure oci", c, got[c])
		}
	}
	for _, f := range clientconf.OCIClient("https://bodega.internal", map[string]string{"docker.io": "https://registry-1.docker.io"}) {
		write(f.Path(clientconf.OSLinux), f.Content)
	}
	write(clientconf.ContainerdConfigPath, "version = 2\n")
	if f := status()["oci-containerd"]; f.Status != StatusWarn || !strings.Contains(f.Detail, "sets no config_path") {
		t.Errorf("containerd with no config_path = %+v, want WARN", f)
	}
	write(clientconf.ContainerdConfigPath, clientconf.ContainerdConfig("https://bodega.internal").Content)
	for c, f := range status() {
		if f.Status != StatusOK {
			t.Errorf("%s after the plan's files = %+v, want OK", c, f)
		}
	}
	if f := (OCIHost{Root: root, LookPath: on.LookPath}).Check("https://other.internal")[2]; f.Status != StatusWarn {
		t.Errorf("podman mirroring another host = %+v, want WARN", f)
	}
}

// ociFixture roots a scratch host for the oci checks and writes its files.
func ociFixture(t *testing.T) (string, func(p, content string)) {
	t.Helper()
	root := t.TempDir()
	return root, func(p, content string) {
		t.Helper()
		full := p
		if !strings.HasPrefix(p, root) {
			full = filepath.Join(root, p)
		}
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
}

func ociCheck(t *testing.T, h OCIHost, check string) Finding {
	t.Helper()
	for _, f := range h.Check("https://bodega.internal") {
		if f.Check == check {
			return f
		}
	}
	t.Fatalf("no %s row", check)
	return Finding{}
}

func onlyRuntime(name string) func(string) (string, error) {
	return func(n string) (string, error) {
		if n == name {
			return "/usr/bin/" + n, nil
		}
		return "", errors.New("absent")
	}
}

// F99 R4: containerd is judged by the hosts.toml in the directory its CRI
// config_path makes it read, not by bodega's certs.d copy.
func TestCheckOCIContainerdReadsTheEffectiveConfigPath(t *testing.T) {
	bodegaHosts := clientconf.ContainerdHosts("https://bodega.internal", "docker.io", "https://registry-1.docker.io").Content
	other := "server = \"https://registry-1.docker.io\"\n\n[host.\"https://other.internal\"]\n  capabilities = [\"pull\", \"resolve\"]\n"
	cri := "version = 2\n[plugins.\"io.containerd.grpc.v1.cri\".registry]\n"
	cases := []struct {
		name   string
		files  map[string]string
		status Status
		says   string
		remedy string
	}{
		{"custom path, bodega only in certs.d", map[string]string{
			"/etc/containerd/certs.d/docker.io/hosts.toml": bodegaHosts,
			clientconf.ContainerdConfigPath:                cri + "config_path = \"/srv/certs\"\n",
		}, StatusWarn, "/srv/certs, which holds no docker.io", `config_path = "/srv/certs:/etc/containerd/certs.d"`},
		{"custom path holding bodega", map[string]string{
			"/srv/certs/docker.io/hosts.toml": bodegaHosts,
			clientconf.ContainerdConfigPath:   cri + "config_path = \"/srv/certs\"\n",
		}, StatusOK, "/srv/certs/docker.io/hosts.toml sends", ""},
		{"an earlier root shadows certs.d", map[string]string{
			"/srv/certs/docker.io/hosts.toml":              other,
			"/etc/containerd/certs.d/docker.io/hosts.toml": bodegaHosts,
			clientconf.ContainerdConfigPath:                cri + "config_path = \"/srv/certs:/etc/containerd/certs.d\"\n",
		}, StatusWarn, "to https://other.internal before bodega", "put /etc/containerd/certs.d first"},
		{"second root used when the first has no docker.io", map[string]string{
			"/srv/certs/quay.io/hosts.toml":                other,
			"/etc/containerd/certs.d/docker.io/hosts.toml": bodegaHosts,
			clientconf.ContainerdConfigPath:                cri + "config_path = \"/srv/certs:/etc/containerd/certs.d\"\n",
		}, StatusOK, "certs.d/docker.io/hosts.toml sends", ""},
		{"_default fallback", map[string]string{
			"/etc/containerd/certs.d/_default/hosts.toml": bodegaHosts,
			clientconf.ContainerdConfigPath:               cri + "config_path = \"/etc/containerd/certs.d\"\n",
		}, StatusOK, "_default/hosts.toml sends", ""},
		{"docker.io directory without hosts.toml", map[string]string{
			"/etc/containerd/certs.d/docker.io/ca.crt": "",
			clientconf.ContainerdConfigPath:            cri + "config_path = \"/etc/containerd/certs.d\"\n",
		}, StatusWarn, "no ", ociRemedy},
		{"no config.toml", map[string]string{
			"/etc/containerd/certs.d/docker.io/hosts.toml": bodegaHosts,
		}, StatusWarn, "has no config_path", ociRemedy},
		{"another plugin's config_path", map[string]string{
			"/etc/containerd/certs.d/docker.io/hosts.toml": bodegaHosts,
			clientconf.ContainerdConfigPath:                "version = 2\n[plugins.\"io.containerd.other.v1\".registry]\nconfig_path = \"/etc/containerd/certs.d\"\n",
		}, StatusWarn, "sets no config_path", ociRemedy},
		{"quoted key", map[string]string{
			"/etc/containerd/certs.d/docker.io/hosts.toml": bodegaHosts,
			clientconf.ContainerdConfigPath:                cri + "\"config_path\" = \"/etc/containerd/certs.d\" # \"x\"\n",
		}, StatusOK, "sends containerd's Docker Hub pulls to https://bodega.internal", ""},
		{"invalid config.toml", map[string]string{
			clientconf.ContainerdConfigPath: cri + "config_path = \"\"\n\"config_path\" = \"\"\n",
		}, StatusSkip, "not a config.toml containerd can load", "repair"},
		{"CRI disabled", map[string]string{
			clientconf.ContainerdConfigPath: "disabled_plugins = [\"cri\"]\n",
		}, StatusSkip, "disables the CRI plugin", ""},
		{"legacy mirrors", map[string]string{
			clientconf.ContainerdConfigPath: cri + "[plugins.\"io.containerd.grpc.v1.cri\".registry.mirrors.\"docker.io\"]\nendpoint = [\"https://bodega.internal\"]\n",
		}, StatusSkip, "deprecated mirrors", "hosts.toml"},
		{"capabilities without pull", map[string]string{
			"/etc/containerd/certs.d/docker.io/hosts.toml": "[host.\"https://bodega.internal\"]\n  capabilities = [\"resolve\"]\n",
			clientconf.ContainerdConfigPath:                cri + "config_path = \"/etc/containerd/certs.d\"\n",
		}, StatusWarn, "names no host at bodega", ociRemedy},
	}
	for _, c := range cases {
		root, write := ociFixture(t)
		for p, content := range c.files {
			write(p, content)
		}
		f := ociCheck(t, OCIHost{Root: root, LookPath: onlyRuntime("containerd")}, "oci-containerd")
		if f.Status != c.status || !strings.Contains(f.Detail, c.says) || !strings.Contains(f.Remediation, c.remedy) {
			t.Errorf("%s: %+v, want %s saying %q, remedy %q", c.name, f, c.status, c.says, c.remedy)
		}
	}
}

// F99 R4: podman is judged on the registries the runtimes resolve: a later
// file replaces a table with the same prefix whole, the longest prefix a
// pull matches is the one used, and a user's registries.conf stands in for
// every system file.
func TestCheckOCIPodmanResolvesRegistriesConfPrecedence(t *testing.T) {
	bodega := clientconf.RegistriesConf("https://bodega.internal", []string{"docker.io", "quay.io"}).Content
	direct := "[[registry]]\nprefix = \"docker.io\"\nlocation = \"docker.io\"\n"
	cases := []struct {
		name   string
		files  map[string]string
		env    string
		status Status
		says   string
		remedy string
	}{
		{"bodega alone", map[string]string{clientconf.RegistriesConfDropIn: bodega}, "", StatusOK, "99-bodega.conf mirrors docker.io through bodega.internal/docker.io", ""},
		{"a later drop-in replaces docker.io", map[string]string{
			clientconf.RegistriesConfDropIn:                    bodega,
			"/etc/containers/registries.conf.d/zz-direct.conf": direct,
		}, "", StatusWarn, "zz-direct.conf defines docker.io with no mirror", "in " + "<root>/etc/containers/registries.conf.d/zz-direct.conf"},
		{"a later drop-in for another registry", map[string]string{
			clientconf.RegistriesConfDropIn:                    bodega,
			"/etc/containers/registries.conf.d/zz-direct.conf": "[[registry]]\nlocation = \"quay.io\"\n",
		}, "", StatusOK, "mirrors docker.io", ""},
		{"an earlier drop-in is replaced by bodega's", map[string]string{
			clientconf.RegistriesConfDropIn:                    bodega,
			"/etc/containers/registries.conf.d/10-direct.conf": direct,
		}, "", StatusOK, "99-bodega.conf mirrors docker.io", ""},
		{"the main file is overridden by bodega's drop-in", map[string]string{
			clientconf.RegistriesConfDropIn:   bodega,
			"/etc/containers/registries.conf": direct,
		}, "", StatusOK, "99-bodega.conf mirrors docker.io", ""},
		{"a longer docker.io prefix with no mirror", map[string]string{
			clientconf.RegistriesConfDropIn:                     bodega,
			"/etc/containers/registries.conf.d/50-library.conf": "[[registry]]\nprefix = \"docker.io/library\"\nlocation = \"docker.io/library\"\n",
		}, "", StatusWarn, "defines docker.io/library with no mirror", "50-library.conf"},
		{"another mirror first", map[string]string{
			clientconf.RegistriesConfDropIn: "[[registry]]\nprefix = \"docker.io\"\nlocation = \"docker.io\"\n[[registry.mirror]]\nlocation = \"other.internal/docker.io\"\n[[registry.mirror]]\nlocation = \"bodega.internal/docker.io\"\n",
		}, "", StatusWarn, "other.internal/docker.io as its first mirror", ociRemedy},
		{"digest-only mirror", map[string]string{
			clientconf.RegistriesConfDropIn: "[[registry]]\nprefix = \"docker.io\"\nlocation = \"docker.io\"\n[[registry.mirror]]\nlocation = \"bodega.internal/docker.io\"\npull-from-mirror = \"digest-only\"\n",
		}, "", StatusWarn, "with no mirror a tag pull uses", ociRemedy},
		{"user registries.conf hides the system files", map[string]string{
			clientconf.RegistriesConfDropIn:             bodega,
			"<home>/.config/containers/registries.conf": "unqualified-search-registries = [\"docker.io\"]\n",
		}, "", StatusWarn, "defines docker.io", ociRemedy},
		{"user drop-in after the system ones", map[string]string{
			clientconf.RegistriesConfDropIn:                      bodega,
			"<home>/.config/containers/registries.conf.d/a.conf": direct,
		}, "", StatusWarn, "a.conf defines docker.io with no mirror", "a.conf"},
		{"CONTAINERS_REGISTRIES_CONF names a main file", map[string]string{
			"<home>/main.conf": bodega,
		}, "<home>/main.conf", StatusOK, "main.conf mirrors docker.io", ""},
		{"version 1 format", map[string]string{
			"/etc/containers/registries.conf": "[registries.search]\nregistries = [\"docker.io\"]\n",
		}, "", StatusSkip, "version 1", "rewrite"},
		{"not TOML", map[string]string{
			clientconf.RegistriesConfDropIn: "[[registry\n",
		}, "", StatusSkip, "not TOML podman can load", "repair"},
	}
	for _, c := range cases {
		root, write := ociFixture(t)
		home := filepath.Join(root, "home")
		for p, content := range c.files {
			write(strings.Replace(p, "<home>", home, 1), content)
		}
		h := OCIHost{Root: root, Home: home, RegistriesConf: strings.Replace(c.env, "<home>", home, 1), LookPath: onlyRuntime("podman")}
		f := ociCheck(t, h, "oci-podman")
		remedy := strings.Replace(c.remedy, "<root>", root, 1)
		if f.Status != c.status || !strings.Contains(f.Detail, c.says) || !strings.Contains(f.Remediation, remedy) {
			t.Errorf("%s: %+v, want %s saying %q, remedy %q", c.name, f, c.status, c.says, remedy)
		}
	}
}

// F99 R4: containerd runs with the config_path its imports leave, so a
// main file naming certs.d proves nothing while an import replaces the CRI
// table, and an import doctor cannot load or judge is reported, not skipped.
func TestCheckOCIContainerdResolvesImports(t *testing.T) {
	bodegaHosts := clientconf.ContainerdHosts("https://bodega.internal", "docker.io", "https://registry-1.docker.io").Content
	cri := "version = 2\n[plugins.\"io.containerd.grpc.v1.cri\".registry]\n"
	importing := func(imp, path string) string {
		return "version = 2\nimports = [\"" + imp + "\"]\n" + cri[len("version = 2\n"):] + "config_path = \"" + path + "\"\n"
	}
	cases := []struct {
		name   string
		files  map[string]string
		status Status
		says   string
		remedy string
	}{
		{"relative import overrides config_path", map[string]string{
			clientconf.ContainerdConfigPath:       importing("conf.d/runtime.toml", clientconf.ContainerdCertsDir),
			"/etc/containerd/conf.d/runtime.toml": cri + "config_path = \"/srv/direct\"\n",
		}, StatusWarn, "conf.d/runtime.toml names /srv/direct, which holds no docker.io", "to config_path in "},
		{"globbed import overrides config_path", map[string]string{
			clientconf.ContainerdConfigPath:    importing("/etc/containerd/conf.d/*.toml", clientconf.ContainerdCertsDir),
			"/etc/containerd/conf.d/a.toml":    "version = 2\n[plugins.\"io.containerd.grpc.v1.other\"]\n",
			"/etc/containerd/conf.d/zz.toml":   cri + "config_path = \"/srv/direct\"\n",
			"/srv/direct/docker.io/hosts.toml": "server = \"https://registry-1.docker.io\"\n",
		}, StatusWarn, "names no host at bodega", "conf.d/zz.toml and systemctl restart containerd"},
		{"import names certs.d over a direct main file", map[string]string{
			clientconf.ContainerdConfigPath:       importing("conf.d/runtime.toml", "/srv/direct"),
			"/etc/containerd/conf.d/runtime.toml": cri + "config_path = \"/etc/containerd/certs.d\"\n",
		}, StatusOK, "certs.d/docker.io/hosts.toml sends", ""},
		{"nested import resolves against its own file", map[string]string{
			clientconf.ContainerdConfigPath:   importing("conf.d/a.toml", clientconf.ContainerdCertsDir),
			"/etc/containerd/conf.d/a.toml":   "imports = [\"b/c.toml\"]\n",
			"/etc/containerd/conf.d/b/c.toml": cri + "config_path = \"/srv/direct\"\n",
		}, StatusWarn, "conf.d/b/c.toml names /srv/direct", ""},
		{"import of another plugin keeps the main file's", map[string]string{
			clientconf.ContainerdConfigPath:       importing("conf.d/runtime.toml", clientconf.ContainerdCertsDir),
			"/etc/containerd/conf.d/runtime.toml": "version = 2\n[plugins.\"io.containerd.grpc.v1.other\"]\nx = 1\n",
		}, StatusOK, "certs.d/docker.io/hosts.toml sends", ""},
		{"missing import", map[string]string{
			clientconf.ContainerdConfigPath: importing("conf.d/runtime.toml", clientconf.ContainerdCertsDir),
		}, StatusSkip, "conf.d/runtime.toml, which could not be read", "repair or remove the import"},
		{"CRI table without config_path", map[string]string{
			clientconf.ContainerdConfigPath:       importing("conf.d/runtime.toml", clientconf.ContainerdCertsDir),
			"/etc/containerd/conf.d/runtime.toml": cri + "max_concurrent_downloads = 3\n",
		}, StatusSkip, "doctor cannot tell which runs here", "set config_path"},
		{"import in another format version", map[string]string{
			clientconf.ContainerdConfigPath:       importing("conf.d/runtime.toml", clientconf.ContainerdCertsDir),
			"/etc/containerd/conf.d/runtime.toml": "version = 3\n",
		}, StatusSkip, "does not judge", ""},
		{"versionless import names the short CRI id", map[string]string{
			clientconf.ContainerdConfigPath:       importing("conf.d/runtime.toml", clientconf.ContainerdCertsDir),
			"/etc/containerd/conf.d/runtime.toml": "[plugins.cri.registry]\nconfig_path = \"/srv/direct\"\n",
		}, StatusSkip, "conf.d/runtime.toml cannot be judged: it sets no version and holds [plugins.cri]", "repair or remove the import"},
		{"versionless import in the main file's own names", map[string]string{
			clientconf.ContainerdConfigPath:       importing("conf.d/runtime.toml", clientconf.ContainerdCertsDir),
			"/etc/containerd/conf.d/runtime.toml": cri[len("version = 2\n"):] + "config_path = \"/srv/direct\"\n",
		}, StatusWarn, "conf.d/runtime.toml names /srv/direct", ""},
		{"import disables CRI", map[string]string{
			clientconf.ContainerdConfigPath:       importing("conf.d/runtime.toml", clientconf.ContainerdCertsDir),
			"/etc/containerd/conf.d/runtime.toml": "disabled_plugins = [\"io.containerd.grpc.v1.cri\"]\n",
		}, StatusSkip, "disables the CRI plugin", ""},
	}
	for _, c := range cases {
		root, write := ociFixture(t)
		write("/etc/containerd/certs.d/docker.io/hosts.toml", bodegaHosts)
		for p, content := range c.files {
			write(p, content)
		}
		f := ociCheck(t, OCIHost{Root: root, LookPath: onlyRuntime("containerd")}, "oci-containerd")
		if f.Status != c.status || !strings.Contains(f.Detail, c.says) || !strings.Contains(f.Remediation, c.remedy) {
			t.Errorf("%s: %+v, want %s saying %q, remedy %q", c.name, f, c.status, c.says, c.remedy)
		}
	}

	root, write := ociFixture(t)
	write(clientconf.ContainerdConfigPath, importing("conf.d/runtime.toml", clientconf.ContainerdCertsDir))
	write("/etc/containerd/certs.d/docker.io/hosts.toml", bodegaHosts)
	write("/etc/containerd/conf.d/runtime.toml", cri+"config_path = \"/etc/containerd/certs.d\"\n")
	if err := os.Chmod(filepath.Join(root, "/etc/containerd/conf.d/runtime.toml"), 0); err != nil {
		t.Fatal(err)
	}
	if _, err := os.ReadFile(filepath.Join(root, "/etc/containerd/conf.d/runtime.toml")); err == nil {
		t.Skip("running as root; an unreadable import cannot be staged")
	}
	if f := ociCheck(t, OCIHost{Root: root, LookPath: onlyRuntime("containerd")}, "oci-containerd"); f.Status != StatusSkip || !strings.Contains(f.Detail, "could not be read") {
		t.Errorf("unreadable import: %+v, want a skip saying it could not be read", f)
	}
}

// F99 R4: a registries.conf table covers only the names its prefix
// matches, so a docker.io/library mirror leaves the rest of Docker Hub
// direct, while a docker.io mirror with the same override covers it all.
func TestCheckOCIPodmanRequiresRegistryWideCoverage(t *testing.T) {
	library := "[[registry]]\nprefix = \"docker.io/library\"\nlocation = \"docker.io/library\"\n[[registry.mirror]]\nlocation = \"bodega.internal/docker.io/library\"\n"
	whole := clientconf.RegistriesConf("https://bodega.internal", []string{"docker.io"}).Content
	cases := []struct {
		name, content string
		status        Status
		says          string
	}{
		{"library only", library, StatusWarn, "define only docker.io/library and no table for docker.io itself"},
		{"docker.io with a library override", whole + library, StatusOK, "mirrors docker.io through bodega.internal/docker.io"},
	}
	for _, c := range cases {
		root, write := ociFixture(t)
		write(clientconf.RegistriesConfDropIn, c.content)
		f := ociCheck(t, OCIHost{Root: root, LookPath: onlyRuntime("podman")}, "oci-podman")
		if f.Status != c.status || !strings.Contains(f.Detail, c.says) {
			t.Errorf("%s: %+v, want %s saying %q", c.name, f, c.status, c.says)
		}
		if c.status == StatusWarn && f.Remediation != ociRemedy {
			t.Errorf("%s: remedy %q, want %q", c.name, f.Remediation, ociRemedy)
		}
	}
}

// F103 R2, R3: the review's reproduction. A disabled baseos in a malformed
// a.repo must not hide the enabled baseos in z.repo, since dnf skips a.repo
// whole; the check warns on z.repo's baseos and names a.repo, and the dnf
// step planned from the same read disables baseos.
func TestRpmHostMalformedRepoFileShadowsNothing(t *testing.T) {
	root := t.TempDir()
	for name, body := range map[string]string{
		"a.repo": "[baseos]\nenabled=0\n[broken\n",
		"z.repo": "[baseos]\nenabled=1\nbaseurl=https://dl.rockylinux.org/pub/rocky/9/BaseOS/x86_64/os/\n",
	} {
		if err := os.WriteFile(filepath.Join(root, name), []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	h := RpmHost{LookPath: func(string) (string, error) { return "/usr/bin/dnf", nil }, Dirs: []string{root}}
	f, ok := h.Check("https://bodega.internal")
	if !ok || f.Status != StatusWarn || !strings.Contains(f.Detail, "baseos (z.repo: https://dl.rockylinux.org") {
		t.Errorf("check = %s: %s; want WARN naming baseos from z.repo", f.Status, f.Detail)
	}
	if !strings.Contains(f.Detail, filepath.Join(root, "a.repo")+" (Missing ']' at line 3)") || !strings.Contains(f.Remediation, "repair or remove") {
		t.Errorf("check = %s: %s (%s); want a.repo named as skipped", f.Status, f.Detail, f.Remediation)
	}

	c, err := clientconf.ReadDnfConfig("", []string{root})
	if err != nil {
		t.Fatal(err)
	}
	d, _ := clientconf.RpmDistroFor("rocky", "9")
	if got := clientconf.RpmDisableIDs(d, []string{"rocky-baseos"}, c.Repos, "x86_64"); !slices.Equal(got, []string{"baseos"}) {
		t.Errorf("disable IDs = %v, want [baseos]", got)
	}

	// With nothing else wrong, the skipped file alone still warns.
	if err := os.Remove(filepath.Join(root, "z.repo")); err != nil {
		t.Fatal(err)
	}
	if f, _ := h.Check("https://bodega.internal"); f.Status != StatusWarn || !strings.Contains(f.Detail, "a.repo") {
		t.Errorf("check with only the malformed file = %s: %s; want WARN naming it", f.Status, f.Detail)
	}
}

// A dockerd that mirrors through bodega keeps its status and carries the note
// about the docker.io lookup, naming the version it stops at. doctor runs no
// dockerd to learn the version, so the note names none as read, and a
// daemon.json with no bodega mirror warns without it.
func TestCheckDockerMirrorLookupNote(t *testing.T) {
	for _, c := range []struct {
		name, daemon string
		status       Status
	}{
		{name: "bodega mirror", daemon: `{"registry-mirrors":["https://bodega.internal/"]}`, status: StatusOK},
		{name: "no bodega mirror", daemon: `{"registry-mirrors":["https://mirror.example"]}`, status: StatusWarn},
	} {
		root, write := ociFixture(t)
		write(clientconf.DockerDaemonPath, c.daemon)
		f := ociCheck(t, OCIHost{Root: root, LookPath: onlyRuntime("dockerd")}, "oci-docker")
		if f.Status != c.status {
			t.Errorf("%s: status = %s, want %s (%+v)", c.name, f.Status, c.status, f)
		}
		if hasNote := strings.Contains(f.Detail, "resolves docker.io"); hasNote != (c.status == StatusOK) {
			t.Errorf("%s: note present = %v: %q", c.name, hasNote, f.Detail)
		}
		if c.status == StatusOK {
			for _, want := range []string{"before 29.1.3", "no connection follows", "unresolvable without breaking pulls", "does not run dockerd"} {
				if !strings.Contains(f.Detail, want) {
					t.Errorf("%s: note %q does not name %q", c.name, f.Detail, want)
				}
			}
		}
		if c.status == StatusWarn && !strings.Contains(f.Detail, "none of them bodega") {
			t.Errorf("%s: warning changed: %q", c.name, f.Detail)
		}
	}
}

func TestDockerLookupDocumentation(t *testing.T) {
	data, err := os.ReadFile("../../docs/usage.md")
	if err != nil {
		t.Fatal(err)
	}
	for _, span := range []struct{ start, end string }{
		{"- **`oci-docker`**", "\n- **`oci-containerd`**"},
		{"Docker Engine mirrors Docker Hub", "\ncontainerd mirrors any registry"},
	} {
		t.Run(span.start, func(t *testing.T) {
			_, passage, ok := strings.Cut(string(data), span.start)
			if !ok {
				t.Fatalf("missing documentation passage %q", span.start)
			}
			passage, _, ok = strings.Cut(passage, span.end)
			if !ok {
				t.Fatalf("missing end of documentation passage %q", span.end)
			}
			for _, fact := range []string{"dockerd", "docker.io", "26.1.5", "29.1.3", "lookup", "unresolvable", "pulls", "succeed"} {
				if !strings.Contains(passage, fact) {
					t.Errorf("passage %q lacks %q", span.start, fact)
				}
			}
		})
	}
}

// B200 R2, R3, R7: the oci-docker row follows the image store dockerd picks.
// Under the containerd store it judges /etc/docker/certs.d/<registry>/hosts.toml
// for every oci_upstreams registry, docker.io's only where registry-mirrors
// does not name bodega; under overlay2 it says the other registries bypass
// bodega, whatever hosts.toml files sit there, and what switching costs.
func TestCheckDockerMirrorFollowsImageStore(t *testing.T) {
	registries := []string{"docker.io", "ghcr.io", "quay.io"}
	bodega := func(reg string) string {
		return clientconf.ContainerdHosts("https://bodega.internal", reg, "https://"+reg).Content
	}
	elsewhere := "server = \"https://ghcr.io\"\n\n[host.\"https://other.internal\"]\n  capabilities = [\"pull\", \"resolve\"]\n"
	pullOnly := "server = \"https://ghcr.io\"\n\n[host.\"https://bodega.internal\"]\n  capabilities = [\"pull\"]\n"
	mirrored := `{"registry-mirrors":["https://bodega.internal/"]}`
	prior := "var/lib/docker/overlay2/l/ABC"
	all := map[string]string{
		"etc/docker/certs.d/ghcr.io/hosts.toml": bodega("ghcr.io"),
		"etc/docker/certs.d/quay.io/hosts.toml": bodega("quay.io"),
	}
	with := func(extra map[string]string, drop ...string) map[string]string {
		out := maps.Clone(all)
		maps.Copy(out, extra)
		for _, d := range drop {
			delete(out, d)
		}
		return out
	}
	for _, c := range []struct {
		name, daemon string
		files        map[string]string
		status       Status
		want, not    []string
	}{
		{name: "containerd store, every file at bodega", daemon: mirrored, files: all, status: StatusOK,
			want: []string{"containerd image store", "ghcr.io, quay.io routed through bodega", "mirrors Docker Hub through https://bodega.internal/"}},
		{name: "containerd store, ghcr.io missing", daemon: mirrored, files: with(nil, "etc/docker/certs.d/ghcr.io/hosts.toml"), status: StatusWarn,
			want: []string{"ghcr.io (no ", "quay.io routed through bodega", "bypasses bodega's registry"}, not: []string{"quay.io (no"}},
		{name: "containerd store, ghcr.io names another host", daemon: mirrored, files: with(map[string]string{"etc/docker/certs.d/ghcr.io/hosts.toml": elsewhere}), status: StatusWarn,
			want: []string{"ghcr.io (", "sends pulls to https://other.internal before bodega", "bypasses bodega's registry"}},
		{name: "containerd store, bodega without resolve", daemon: mirrored, files: with(map[string]string{"etc/docker/certs.d/ghcr.io/hosts.toml": pullOnly}), status: StatusWarn,
			want: []string{"ghcr.io (", "that may pull and resolve"}},
		{name: "containerd store, no mirror and no docker.io file", daemon: `{}`, files: all, status: StatusWarn,
			want: []string{"docker.io (no ", "ghcr.io, quay.io routed"}},
		{name: "containerd store, no mirror and docker.io's file at bodega", daemon: `{}`, files: with(map[string]string{"etc/docker/certs.d/docker.io/hosts.toml": bodega("docker.io")}), status: StatusOK,
			want: []string{"docker.io, ghcr.io, quay.io routed through bodega"}},
		{name: "containerd store named by features", daemon: `{"registry-mirrors":["https://bodega.internal/"],"features":{"containerd-snapshotter":true}}`, files: with(map[string]string{prior: "x"}), status: StatusOK,
			want: []string{"containerd image store", "ghcr.io, quay.io routed"}},
		{name: "overlay2 by features, hosts.toml files present", daemon: `{"registry-mirrors":["https://bodega.internal/"],"features":{"containerd-snapshotter":false}}`, files: all, status: StatusOK,
			want: []string{"graphdriver such as overlay2", "(ghcr.io, quay.io) pull from their own registry", "containerd-snapshotter", "pulled and recreated"}, not: []string{"routed through bodega"}},
		{name: "overlay2 from a prior driver, no hosts.toml files", daemon: mirrored, files: map[string]string{prior: "x"}, status: StatusOK,
			want: []string{"graphdriver such as overlay2", "(ghcr.io, quay.io) pull from their own registry", "hides every image and container"}},
		{name: "overlay2 with no bodega mirror", daemon: `{"storage-driver":"overlay2"}`, files: all, status: StatusWarn,
			want: []string{"sets no registry-mirrors", "pull from their own registry"}},
	} {
		t.Run(c.name, func(t *testing.T) {
			root, write := ociFixture(t)
			write(clientconf.DockerDaemonPath, c.daemon)
			for p, body := range c.files {
				write(p, body)
			}
			f := ociCheck(t, OCIHost{Root: root, LookPath: onlyRuntime("dockerd"), Registries: registries}, "oci-docker")
			if f.Status != c.status {
				t.Errorf("status = %s, want %s: %s", f.Status, c.status, f.Detail)
			}
			for _, w := range c.want {
				if !strings.Contains(f.Detail, w) {
					t.Errorf("detail lacks %q: %s", w, f.Detail)
				}
			}
			for _, n := range c.not {
				if strings.Contains(f.Detail, n) {
					t.Errorf("detail holds %q: %s", n, f.Detail)
				}
			}
		})
	}
}

// B200: a registry set the server could not be asked for is not certified.
// Under the containerd store an OK on Docker Hub alone becomes a skip naming
// the error; a warning stays a warning; overlay2 says which registries it
// could not name.
func TestCheckDockerMirrorUnreadRegistries(t *testing.T) {
	hub := clientconf.ContainerdHosts("https://bodega.internal", "docker.io", "https://registry-1.docker.io").Content
	for _, c := range []struct {
		name, daemon string
		files        map[string]string
		status       Status
		want         []string
	}{
		{name: "containerd store, hub mirrored", daemon: `{"registry-mirrors":["https://bodega.internal/"]}`, status: StatusSkip,
			want: []string{"could not be read (connection refused)", "registries other than Docker Hub are unchecked"}},
		{name: "containerd store, hub through hosts.toml", daemon: `{}`, files: map[string]string{"etc/docker/certs.d/docker.io/hosts.toml": hub}, status: StatusSkip,
			want: []string{"docker.io routed through bodega", "unchecked"}},
		{name: "containerd store, hub bypassing", daemon: `{}`, status: StatusWarn,
			want: []string{"docker.io (no ", "unchecked"}},
		{name: "overlay2", daemon: `{"registry-mirrors":["https://bodega.internal/"],"features":{"containerd-snapshotter":false}}`, status: StatusOK,
			want: []string{"any registry other than Docker Hub (which ones bodega serves could not be read: connection refused)"}},
	} {
		t.Run(c.name, func(t *testing.T) {
			root, write := ociFixture(t)
			write(clientconf.DockerDaemonPath, c.daemon)
			for p, body := range c.files {
				write(p, body)
			}
			f := ociCheck(t, OCIHost{Root: root, LookPath: onlyRuntime("dockerd"), Registries: []string{"docker.io", "ghcr.io"}, RegistriesUnread: "connection refused"}, "oci-docker")
			if f.Status != c.status {
				t.Errorf("status = %s, want %s: %s", f.Status, c.status, f.Detail)
			}
			for _, w := range c.want {
				if !strings.Contains(f.Detail, w) {
					t.Errorf("detail lacks %q: %s", w, f.Detail)
				}
			}
			if strings.Contains(f.Detail, "ghcr.io") {
				t.Errorf("detail names ghcr.io from a set nobody served: %s", f.Detail)
			}
		})
	}
}

// B200 R2: on the containerd image store a docker.io hosts.toml resolving
// more than one host supersedes registry-mirrors, so a mirror naming bodega
// does not route Docker Hub when that file sends it elsewhere.
func TestCheckDockerMirrorHubHostsSupersedeMirrors(t *testing.T) {
	root := t.TempDir()
	const base = "https://bodega.example.com"
	write := func(name, body string) {
		t.Helper()
		p := filepath.Join(root, name)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write("etc/docker/daemon.json", `{"features":{"containerd-snapshotter":true},"registry-mirrors":["`+base+`/"]}`)
	write("etc/docker/certs.d/docker.io/hosts.toml", "server = \"https://registry-1.docker.io\"\n[host.\"https://mirror.example\"]\n  capabilities = [\"pull\", \"resolve\"]\n")
	f := checkDockerMirror(root, "bodega.example.com", []string{"docker.io"}, "", referrersRead{})
	if f.Status != StatusWarn || !strings.Contains(f.Detail, "docker.io (") || !strings.Contains(f.Detail, "which dockerd does not apply") {
		t.Fatalf("want WARN naming docker.io and the unapplied mirror: %+v", f)
	}
	write("etc/docker/certs.d/docker.io/hosts.toml", clientconf.ContainerdHosts(base, "docker.io", "https://registry-1.docker.io").Content)
	if f := checkDockerMirror(root, "bodega.example.com", []string{"docker.io"}, "", referrersRead{}); f.Status != StatusOK {
		t.Fatalf("want OK where docker.io's hosts.toml names bodega: %+v", f)
	}
}

func TestB216ReviewReferrersCustomPathRemedy(t *testing.T) {
	root, write := ociFixture(t)
	write(clientconf.ContainerdConfigPath, "version = 2\n[plugins.\"io.containerd.grpc.v1.cri\".registry]\nconfig_path = \"/srv/certs:/etc/containerd/certs.d\"\n")
	write("/srv/certs/docker.io/hosts.toml", clientconf.ContainerdHosts("https://bodega.internal", "docker.io", "https://registry-1.docker.io").Content)
	f := checkContainerdHosts(root, "bodega.internal", []string{"docker.io"}, "", referrersRead{support: clientconf.ReferrersParsed, what: "containerd 2.2.2"})
	if f.Status != StatusWarn || !strings.Contains(f.Detail, "not referrers") {
		t.Fatalf("expected referrers warning, got %+v", f)
	}
	if !strings.Contains(f.Remediation, "/srv/certs") ||
		(!strings.Contains(f.Remediation, "config_path") && !strings.Contains(f.Remediation, "referrers")) {
		t.Errorf("--configure oci preserves config_path and writes /etc/containerd/certs.d; the remedy must fix the selected /srv/certs file or its precedence, got %+v", f)
	}
}

func TestB216ReferrersRemedyNamesPreservedNonHubFile(t *testing.T) {
	root, write := ociFixture(t)
	write(clientconf.ContainerdConfigPath, "version = 2\n[plugins.\"io.containerd.grpc.v1.cri\".registry]\nconfig_path = \"/srv/certs:/etc/containerd/certs.d\"\n")
	write("/etc/containerd/certs.d/docker.io/hosts.toml", strings.Replace(clientconf.ContainerdHosts("https://bodega.internal", "docker.io", "https://registry-1.docker.io").Content, `"resolve"]`, `"resolve", "referrers"]`, 1))
	write("/srv/certs/ghcr.io/hosts.toml", clientconf.ContainerdHosts("https://bodega.internal", "ghcr.io", "https://ghcr.io").Content)
	f := checkContainerdHosts(root, "bodega.internal", []string{"docker.io", "ghcr.io"}, "", referrersRead{support: clientconf.ReferrersParsed, what: "containerd 2.2.2"})
	ghcr := filepath.Join(root, "/srv/certs/ghcr.io/hosts.toml")
	if f.Status != StatusWarn || !strings.Contains(f.Detail, ghcr) || strings.Contains(f.Detail, "rewrites the file") {
		t.Fatalf("want a warning naming %s without claiming --apply rewrites it, got %+v", ghcr, f)
	}
	if !strings.Contains(f.Remediation, ghcr) || !strings.Contains(f.Remediation, "config_path") || !strings.Contains(f.Remediation, "referrers") {
		t.Errorf("remedy must name the edit to %s or its config_path precedence, got %q", ghcr, f.Remediation)
	}
}

func TestB216ReviewPortDirectoryReferrersRemedy(t *testing.T) {
	for _, rt := range []string{"docker", "containerd"} {
		t.Run(rt, func(t *testing.T) {
			root, write := ociFixture(t)
			write(clientconf.DockerDaemonPath, `{"features":{"containerd-snapshotter":true}}`)
			write(clientconf.ContainerdConfigPath, clientconf.ContainerdConfig("https://bodega.internal").Content)
			selected := "/etc/" + rt + "/certs.d/registry.example_5000_/hosts.toml"
			write(selected, clientconf.ContainerdHosts("https://bodega.internal", "registry.example:5000", "https://registry.example:5000").Content)
			write("/etc/"+rt+"/certs.d/docker.io/hosts.toml", strings.Replace(clientconf.ContainerdHosts("https://bodega.internal", "docker.io", "https://registry-1.docker.io").Content, `"resolve"]`, `"resolve", "referrers"]`, 1))
			refs := referrersRead{support: clientconf.ReferrersParsed, what: "supported packaged runtime"}
			regs := []string{"docker.io", "registry.example:5000"}
			var f Finding
			if rt == "docker" {
				f = checkDockerMirror(root, "bodega.internal", regs, "", refs)
			} else {
				f = checkContainerdHosts(root, "bodega.internal", regs, "", refs)
			}
			path := filepath.Join(root, selected)
			if f.Status != StatusWarn || !strings.Contains(f.Detail, path) || !strings.Contains(f.Detail, "not referrers") {
				t.Fatalf("want the selected port directory's referrers warning, got %+v", f)
			}
			if strings.Contains(f.Detail, "rewrites the file") || !strings.Contains(f.Remediation, path) ||
				(!strings.Contains(f.Remediation, "referrers") && !strings.Contains(f.Remediation, "move")) {
				t.Errorf("configure writes registry.example:5000, which cannot replace the selected registry.example_5000_; name a capability edit or directory precedence fix, got %+v", f)
			}
		})
	}
}

func TestB216ApplyReachesNamespacePrecedence(t *testing.T) {
	certs, early, late := "/etc/containerd/certs.d", "/srv/early", "/srv/late"
	roots := []string{early, certs, late}
	for _, c := range []struct {
		registry, selected string
		want               bool
	}{
		{"registry.example:5000", certs + "/registry.example:5000", true},
		{"registry.example:5000", certs + "/registry.example_5000_", false},
		{"registry.example:5000", certs + "/_default", true},
		{"ghcr.io", early + "/ghcr.io", false},
		{"ghcr.io", early + "/_default", false},
		{"ghcr.io", late + "/ghcr.io", true},
		{"ghcr.io", "/elsewhere/ghcr.io", false},
	} {
		if got := applyReaches(roots, certs, c.registry, c.selected); got != c.want {
			t.Errorf("applyReaches(%s selected %s) = %v, want %v", c.registry, c.selected, got, c.want)
		}
	}
	if applyReaches([]string{early}, certs, "ghcr.io", early+"/ghcr.io") {
		t.Error("a config_path without the directory configure writes never reads its file")
	}
}

func TestB216ReviewReferrersRemedyWholeSelection(t *testing.T) {
	t.Run("docker shadow already has referrers", func(t *testing.T) {
		root, write := ociFixture(t)
		write(clientconf.DockerDaemonPath, `{"features":{"containerd-snapshotter":true}}`)
		hub := filepath.Join(root, clientconf.DockerCertsDir, "docker.io", "hosts.toml")
		shadow := filepath.Join(root, clientconf.DockerCertsDir, "registry.example_5000_", "hosts.toml")
		old := clientconf.ContainerdHosts("https://bodega.internal", "docker.io", "https://registry-1.docker.io").Content
		fixed := strings.Replace(old, `"resolve"]`, `"resolve", "referrers"]`, 1)
		write(clientconf.DockerCertsDir+"/docker.io/hosts.toml", old)
		write(clientconf.DockerCertsDir+"/registry.example_5000_/hosts.toml", strings.Replace(clientconf.ContainerdHosts("https://bodega.internal", "registry.example:5000", "https://registry.example:5000").Content, `"resolve"]`, `"resolve", "referrers"]`, 1))
		f := checkDockerMirror(root, "bodega.internal", []string{"docker.io", "registry.example:5000"}, "", referrersRead{support: clientconf.ReferrersParsed, what: "Docker 29.1.3"})
		if f.Status != StatusWarn || !strings.Contains(f.Detail, hub) || !strings.Contains(f.Detail, "not referrers") {
			t.Fatalf("want Docker Hub's referrers warning, got %+v", f)
		}
		target := filepath.Join(root, clientconf.DockerCertsDir, "registry.example:5000", "hosts.toml")
		if err := clientconf.DockerHostsShadowed([]clientconf.Change{{Record: clientconf.PlanRecord{System: "oci", Path: target}, Target: target, New: []byte(fixed)}}); err == nil {
			t.Fatal("fixture must block the whole configure plan")
		} else {
			t.Logf("apply guard: %v", err)
		}
		manual := strings.Contains(f.Remediation, hub) && strings.Contains(f.Remediation, "referrers")
		move := strings.Contains(f.Remediation, filepath.Dir(shadow)) && strings.Contains(f.Remediation, "move")
		if strings.Contains(f.Detail, "--apply rewrites the file") || (!manual && !move) {
			t.Errorf("a referrers-capable shadow still blocks every write; name the manual Hub edit or the directory to move, got %+v", f)
		}
	})
	t.Run("containerd root reorder reveals port shadow", func(t *testing.T) {
		root, write := ociFixture(t)
		write(clientconf.ContainerdConfigPath, "version = 2\n[plugins.\"io.containerd.grpc.v1.cri\".registry]\nconfig_path = \"/srv/certs:/etc/containerd/certs.d\"\n")
		old := clientconf.ContainerdHosts("https://bodega.internal", "registry.example:5000", "https://registry.example:5000").Content
		fixed := strings.Replace(old, `"resolve"]`, `"resolve", "referrers"]`, 1)
		write("/srv/certs/registry.example:5000/hosts.toml", old)
		write(clientconf.ContainerdCertsDir+"/registry.example_5000_/hosts.toml", old)
		write(clientconf.ContainerdCertsDir+"/docker.io/hosts.toml", strings.Replace(clientconf.ContainerdHosts("https://bodega.internal", "docker.io", "https://registry-1.docker.io").Content, `"resolve"]`, `"resolve", "referrers"]`, 1))
		f := checkContainerdHosts(root, "bodega.internal", []string{"docker.io", "registry.example:5000"}, "", referrersRead{support: clientconf.ReferrersParsed, what: "containerd 2.2.2"})
		selected := filepath.Join(root, "/srv/certs/registry.example:5000/hosts.toml")
		shadow := filepath.Join(root, clientconf.ContainerdCertsDir, "registry.example_5000_", "hosts.toml")
		if f.Status != StatusWarn || !strings.Contains(f.Detail, selected) || !strings.Contains(f.Detail, "not referrers") {
			t.Fatalf("want the currently selected file's warning, got %+v", f)
		}
		write(clientconf.ContainerdCertsDir+"/registry.example:5000/hosts.toml", fixed)
		dir, err := clientconf.DockerHostDir(filepath.Join(root, clientconf.ContainerdCertsDir), "registry.example:5000")
		if err != nil || filepath.Join(dir, "hosts.toml") != shadow || !containerdLacksReferrers(shadow, "bodega.internal") {
			t.Fatalf("fixture must still lose referrers after putting the default root first and writing the plan: dir=%s err=%v", dir, err)
		}
		if strings.Contains(f.Remediation, "put "+clientconf.ContainerdCertsDir+" first") && !strings.Contains(f.Remediation, shadow) && !strings.Contains(f.Remediation, filepath.Dir(shadow)) {
			t.Errorf("root reorder plus apply selects %s without referrers; omit that option or name its namespace repair too, got %+v", shadow, f)
		}
	})
}

// Following the move the row offers, then writing what configure plans for
// every mirrored registry, leaves no registry losing referrers.
func TestB216RemedySequenceLeavesReferrers(t *testing.T) {
	refs := referrersRead{support: clientconf.ReferrersParsed, what: "supported packaged runtime"}
	regs := []string{"docker.io", "registry.example:5000"}
	granted := func(registry, upstream string) string {
		return strings.Replace(clientconf.ContainerdHosts("https://bodega.internal", registry, upstream).Content, `"resolve"]`, `"resolve", "referrers"]`, 1)
	}
	upstreams := map[string]string{"docker.io": "https://registry-1.docker.io", "registry.example:5000": "https://registry.example:5000"}
	apply := func(t *testing.T, root, certs string, write func(p, content string)) {
		t.Helper()
		var changes []clientconf.Change
		for _, r := range regs {
			target := filepath.Join(root, certs, r, "hosts.toml")
			changes = append(changes, clientconf.Change{Record: clientconf.PlanRecord{System: "oci", Path: target}, Target: target, New: []byte(granted(r, upstreams[r]))})
		}
		if certs == clientconf.DockerCertsDir {
			if err := clientconf.DockerHostsShadowed(changes); err != nil {
				t.Fatalf("the offered sequence must clear the apply guard: %v", err)
			}
		}
		for _, c := range changes {
			write(c.Target, string(c.New))
		}
	}
	moveAside := func(t *testing.T, root, remedy, certs string) {
		t.Helper()
		shadow := filepath.Join(root, certs, "registry.example_5000_")
		if !strings.Contains(remedy, "move "+shadow) {
			t.Fatalf("remedy must move %s aside, got %q", shadow, remedy)
		}
		if err := os.Rename(shadow, filepath.Join(root, "aside")); err != nil {
			t.Fatal(err)
		}
	}
	t.Run("docker", func(t *testing.T) {
		root, write := ociFixture(t)
		write(clientconf.DockerDaemonPath, `{"features":{"containerd-snapshotter":true}}`)
		write(clientconf.DockerCertsDir+"/docker.io/hosts.toml", clientconf.ContainerdHosts("https://bodega.internal", "docker.io", upstreams["docker.io"]).Content)
		write(clientconf.DockerCertsDir+"/registry.example_5000_/hosts.toml", granted("registry.example:5000", upstreams["registry.example:5000"]))
		f := checkDockerMirror(root, "bodega.internal", regs, "", refs)
		moveAside(t, root, f.Remediation, clientconf.DockerCertsDir)
		apply(t, root, clientconf.DockerCertsDir, write)
		if f := checkDockerMirror(root, "bodega.internal", regs, "", refs); strings.Contains(f.Detail, "not referrers") {
			t.Errorf("after the offered sequence: %+v", f)
		}
	})
	t.Run("containerd reorder", func(t *testing.T) {
		root, write := ociFixture(t)
		write(clientconf.ContainerdConfigPath, "version = 2\n[plugins.\"io.containerd.grpc.v1.cri\".registry]\nconfig_path = \"/srv/certs:/etc/containerd/certs.d\"\n")
		old := clientconf.ContainerdHosts("https://bodega.internal", "registry.example:5000", upstreams["registry.example:5000"]).Content
		write("/srv/certs/registry.example:5000/hosts.toml", old)
		write(clientconf.ContainerdCertsDir+"/registry.example_5000_/hosts.toml", old)
		write(clientconf.ContainerdCertsDir+"/docker.io/hosts.toml", granted("docker.io", upstreams["docker.io"]))
		f := checkContainerdHosts(root, "bodega.internal", regs, "", refs)
		moveAside(t, root, f.Remediation, clientconf.ContainerdCertsDir)
		if !strings.Contains(f.Remediation, "put "+clientconf.ContainerdCertsDir+" first") {
			t.Fatalf("remedy must reorder config_path, got %q", f.Remediation)
		}
		write(clientconf.ContainerdConfigPath, "version = 2\n[plugins.\"io.containerd.grpc.v1.cri\".registry]\nconfig_path = \"/etc/containerd/certs.d:/srv/certs\"\n")
		apply(t, root, clientconf.ContainerdCertsDir, write)
		if f := checkContainerdHosts(root, "bodega.internal", regs, "", refs); f.Status != StatusOK || strings.Contains(f.Detail, "not referrers") {
			t.Errorf("after the offered sequence: %+v", f)
		}
	})
}

// Docker's port-shadow guard refuses the whole OCI plan, containerd's files
// included, so the containerd row promises --apply only while dockerd's
// share of the plan would write.
func TestB216ContainerdRemedyHonorsDockerGuard(t *testing.T) {
	root, write := ociFixture(t)
	grant := func(c string) string { return strings.Replace(c, `"resolve"]`, `"resolve", "referrers"]`, 1) }
	hubOld := clientconf.ContainerdHosts("https://bodega.internal", "docker.io", "https://registry-1.docker.io").Content
	port := grant(clientconf.ContainerdHosts("https://bodega.internal", "registry.example:5000", "https://registry.example:5000").Content)
	write(clientconf.DockerDaemonPath, `{"features":{"containerd-snapshotter":true}}`)
	write(clientconf.DockerCertsDir+"/docker.io/hosts.toml", grant(hubOld))
	write(clientconf.DockerCertsDir+"/registry.example_5000_/hosts.toml", port)
	write(clientconf.ContainerdConfigPath, "version = 2\n[plugins.\"io.containerd.grpc.v1.cri\".registry]\nconfig_path = \"/etc/containerd/certs.d\"\n")
	write(clientconf.ContainerdCertsDir+"/docker.io/hosts.toml", hubOld)
	write(clientconf.ContainerdCertsDir+"/registry.example:5000/hosts.toml", port)
	hub := filepath.Join(root, clientconf.ContainerdCertsDir, "docker.io", "hosts.toml")
	shadow := filepath.Join(root, clientconf.DockerCertsDir, "registry.example_5000_")
	regs := []string{"docker.io", "registry.example:5000"}
	refs := referrersRead{support: clientconf.ReferrersParsed, what: "containerd 2.2.2"}

	both := OCIHost{Root: root, Registries: regs, LookPath: func(name string) (string, error) { return "/usr/bin/" + name, nil }}
	g := both.dockerGuard()
	if g.blocked == "" || !slices.Contains(g.shadows, shadow) {
		t.Fatalf("dockerd's plan holds %s's guard, got %+v", shadow, g)
	}
	f := checkContainerdHostsPlan(root, "bodega.internal", regs, "", refs, g)
	if f.Status != StatusWarn || !strings.Contains(f.Detail, hub) || strings.Contains(f.Detail, applyRewrites) {
		t.Errorf("containerd row must not promise --apply while dockerd's guard refuses the plan, got %+v", f)
	}
	if !strings.Contains(f.Remediation, `add "referrers" to the capabilities of bodega's host in `+hub) || !strings.Contains(f.Remediation, "move "+shadow+" aside") {
		t.Errorf("want the direct edit to %s or moving %s aside, got %q", hub, shadow, f.Remediation)
	}

	if g := (OCIHost{Root: root, Registries: regs, LookPath: onlyRuntime("containerd")}).dockerGuard(); g.blocked != "" {
		t.Errorf("no dockerd on PATH plans no Docker file and so no guard, got %+v", g)
	}
	if f := checkContainerdHosts(root, "bodega.internal", regs, "", refs); !strings.Contains(f.Detail, applyRewrites) {
		t.Errorf("without dockerd's guard apply rewrites containerd's file, got %+v", f)
	}
	if g := dockerGuard(root, []string{"docker.io"}, "plan unreachable"); g.blocked == "" || len(g.shadows) != 0 {
		t.Errorf("an unread registry set cannot prove apply writes, got %+v", g)
	}
}
