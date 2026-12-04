package clientconf

import (
	"crypto/sha256"
	"encoding/hex"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/ravinald/bodega/internal/oracletest"
)

// npmInstall is where a fixture puts node and npm. nodeSrc and npmSrc are a
// real node binary and npm package directory to copy in, "" for stubs that
// NpmGlobalConfig can read and nothing can run.
type npmInstall struct {
	bin, node, npmRoot string
	builtin            string
}

// nodejsOrg is a nodejs.org tarball unpacked at prefix: bin/node, npm in
// lib/node_modules/npm and bin/npm a relative link to its npm-cli.js.
func nodejsOrg(prefix string) npmInstall {
	return npmInstall{bin: filepath.Join(prefix, "bin"), node: filepath.Join(prefix, "bin/node"), npmRoot: filepath.Join(prefix, "lib/node_modules/npm")}
}

// debianNpm is Debian's and Ubuntu's npm package under root: node in
// /usr/bin, npm in /usr/share/nodejs/npm, whose builtin npmrc names
// /etc/npmrc.
func debianNpm(root string) npmInstall {
	return npmInstall{bin: filepath.Join(root, "usr/bin"), node: filepath.Join(root, "usr/bin/node"), npmRoot: filepath.Join(root, "usr/share/nodejs/npm"),
		builtin: "globalconfig=/etc/npmrc\nprefix=/usr/local\n"}
}

func (in npmInstall) plant(t *testing.T, nodeSrc, npmSrc string) {
	t.Helper()
	for _, dir := range []string{in.bin, filepath.Join(in.npmRoot, "bin")} {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if nodeSrc == "" {
		writeExec(t, in.node, "#!/bin/sh\nexit 1\n")
	} else {
		linkOrCopy(t, nodeSrc, in.node)
		// A Homebrew node loads libnode from @loader_path/../lib.
		libs, _ := filepath.Glob(filepath.Join(filepath.Dir(nodeSrc), "../lib/libnode*"))
		for _, lib := range libs {
			dst := filepath.Join(filepath.Dir(in.node), "../lib", filepath.Base(lib))
			if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(lib, dst); err != nil {
				t.Fatal(err)
			}
		}
	}
	if npmSrc == "" {
		writeExec(t, filepath.Join(in.npmRoot, "bin/npm-cli.js"), "#!/usr/bin/env node\n")
	} else {
		copyTree(t, npmSrc, in.npmRoot)
	}
	if in.builtin != "" {
		if err := os.WriteFile(filepath.Join(in.npmRoot, "npmrc"), []byte(in.builtin), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	rel, err := filepath.Rel(in.bin, filepath.Join(in.npmRoot, "bin/npm-cli.js"))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(rel, filepath.Join(in.bin, "npm")); err != nil {
		t.Fatal(err)
	}
}

func writeExec(t *testing.T, path, body string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(body), 0o755); err != nil {
		t.Fatal(err)
	}
}

func linkOrCopy(t *testing.T, src, dst string) {
	t.Helper()
	if os.Link(src, dst) == nil {
		return
	}
	in, err := os.Open(src)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = in.Close() }()
	info, err := in.Stat()
	if err != nil {
		t.Fatal(err)
	}
	out, err := os.OpenFile(dst, os.O_CREATE|os.O_WRONLY|os.O_EXCL, info.Mode().Perm())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := io.Copy(out, in); err != nil {
		t.Fatal(err)
	}
	if err := out.Close(); err != nil {
		t.Fatal(err)
	}
}

// copyTree copies npm's package directory, leaving out the builtin npmrc a
// packager may have added, so the fixture's layout alone decides it.
func copyTree(t *testing.T, src, dst string) {
	t.Helper()
	err := filepath.WalkDir(src, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(src, p)
		to := filepath.Join(dst, rel)
		switch {
		case rel == "npmrc":
			return nil
		case d.Type()&fs.ModeSymlink != 0:
			target, err := os.Readlink(p)
			if err != nil {
				return err
			}
			return os.Symlink(target, to) //nolint:gosec // G122: copies a test fixture out of npm's own install
		case d.IsDir():
			return os.MkdirAll(to, 0o755)
		}
		if _, err := os.Lstat(to); err == nil {
			return os.Remove(to)
		}
		linkOrCopy(t, p, to)
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

func realDir(t *testing.T) string {
	t.Helper()
	d, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	return d
}

type globalConfigCase struct {
	name    string
	install func(d string) npmInstall
	env     func(d string) map[string]string
	want    func(d string) string
}

// The four layouts requirement 6 names, (a) to (d).
var globalConfigCases = []globalConfigCase{
	{"a nodejs.org prefix", nodejsOrg, nil, func(d string) string { return filepath.Join(d, "etc/npmrc") }},
	{"b Debian builtin npmrc", debianNpm, nil, func(string) string { return "/etc/npmrc" }},
	{"c npm_config_globalconfig", nodejsOrg, func(d string) map[string]string {
		return map[string]string{"npm_config_globalconfig": filepath.Join(d, "custom.npmrc")}
	}, func(d string) string { return filepath.Join(d, "custom.npmrc") }},
	{"d PREFIX", nodejsOrg, func(d string) map[string]string {
		return map[string]string{"PREFIX": filepath.Join(d, "pfx")}
	}, func(d string) string { return filepath.Join(d, "pfx/etc/npmrc") }},
}

func caseEnv(c globalConfigCase, d, bin string) map[string]string {
	env := map[string]string{"PATH": bin + string(filepath.ListSeparator) + "/usr/bin:/bin", "HOME": filepath.Join(d, "home")}
	if c.env != nil {
		for k, v := range c.env(d) {
			env[k] = v
		}
	}
	return env
}

func TestNpmGlobalConfigFixtures(t *testing.T) {
	for _, c := range globalConfigCases {
		t.Run(c.name, func(t *testing.T) {
			d := realDir(t)
			in := c.install(d)
			in.plant(t, "", "")
			env := caseEnv(c, d, in.bin)
			got, err := NpmGlobalConfig(NpmHost{Getenv: func(k string) string { return env[k] }, GOOS: OSLinux})
			if err != nil || got != c.want(d) {
				t.Fatalf("NpmGlobalConfig = %q, %v; want %q", got, err, c.want(d))
			}
		})
	}
}

// (e): no npm on PATH is an error naming npm and the override, never a path.
func TestNpmGlobalConfigNoNpm(t *testing.T) {
	d := realDir(t)
	env := map[string]string{"PATH": d}
	got, err := NpmGlobalConfig(NpmHost{Getenv: func(k string) string { return env[k] }, GOOS: OSLinux})
	if err == nil {
		t.Fatalf("NpmGlobalConfig with no npm = %q; want an error", got)
	}
	for _, want := range []string{"npm is not on PATH", "npm_config_globalconfig"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error %q does not say %q", err, want)
		}
	}
}

func TestNpmGlobalConfigNoNode(t *testing.T) {
	d := realDir(t)
	in := nodejsOrg(d)
	in.plant(t, "", "")
	if err := os.Remove(in.node); err != nil {
		t.Fatal(err)
	}
	env := map[string]string{"PATH": in.bin}
	_, err := NpmGlobalConfig(NpmHost{Getenv: func(k string) string { return env[k] }, GOOS: OSLinux})
	if err == nil || !strings.Contains(err.Error(), "node is not on PATH") || !strings.Contains(err.Error(), "npm_config_globalconfig") {
		t.Fatalf("NpmGlobalConfig with no node: %v; want an error naming node and the override", err)
	}
}

// The steps past the four required layouts, each in the order
// @npmcli/config applies them.
func TestNpmGlobalConfigPrecedence(t *testing.T) {
	for _, c := range []struct {
		name    string
		builtin string
		env     map[string]string
		want    string
	}{
		{"builtin prefix, as Homebrew's npm sets it", "prefix=/opt/homebrew\n", nil, "/opt/homebrew/etc/npmrc"},
		{"builtin prefix outranks PREFIX", "prefix=/opt/homebrew\n", map[string]string{"PREFIX": "/srv"}, "/opt/homebrew/etc/npmrc"},
		{"npm_config_prefix outranks the builtin prefix", "prefix=/opt/homebrew\n", map[string]string{"NPM_CONFIG_PREFIX": "/srv"}, "/srv/etc/npmrc"},
		{"builtin globalconfig outranks npm_config_prefix", "globalconfig=/etc/npmrc\n", map[string]string{"npm_config_prefix": "/srv"}, "/etc/npmrc"},
		{"DESTDIR before the node prefix", "", map[string]string{"DESTDIR": "/stage"}, "/stage{d}/etc/npmrc"},
		{"DESTDIR not before PREFIX", "", map[string]string{"DESTDIR": "/stage", "PREFIX": "/srv"}, "/srv/etc/npmrc"},
		{"~/ in globalconfig is HOME", "", map[string]string{"npm_config_globalconfig": "~/g.npmrc", "HOME": "/home/u"}, "/home/u/g.npmrc"},
		{"${NAME} in the builtin npmrc", "globalconfig=${ETC}/npmrc\n", map[string]string{"ETC": "/opt/etc"}, "/opt/etc/npmrc"},
	} {
		t.Run(c.name, func(t *testing.T) {
			d := realDir(t)
			in := nodejsOrg(d)
			in.builtin = c.builtin
			in.plant(t, "", "")
			env := map[string]string{"PATH": in.bin}
			for k, v := range c.env {
				env[k] = v
			}
			got, err := NpmGlobalConfig(NpmHost{Getenv: func(k string) string { return env[k] }, GOOS: OSLinux})
			if want := strings.ReplaceAll(c.want, "{d}", d); err != nil || got != want {
				t.Fatalf("NpmGlobalConfig = %q, %v; want %q", got, err, want)
			}
		})
	}
}

// Under Root, an absolute link resolves inside Root, as it would on the host
// Root stands for.
func TestNpmGlobalConfigUnderRoot(t *testing.T) {
	root := realDir(t)
	in := nodejsOrg(filepath.Join(root, "opt/node"))
	in.plant(t, "", "")
	if err := os.MkdirAll(filepath.Join(root, "usr/local/bin"), 0o755); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"node", "npm"} {
		if err := os.Symlink("/opt/node/bin/"+name, filepath.Join(root, "usr/local/bin", name)); err != nil {
			t.Fatal(err)
		}
	}
	env := map[string]string{"PATH": "/usr/local/bin"}
	got, err := NpmGlobalConfig(NpmHost{Getenv: func(k string) string { return env[k] }, GOOS: OSLinux, Root: root})
	if err != nil || got != "/opt/node/etc/npmrc" {
		t.Fatalf("NpmGlobalConfig under Root = %q, %v; want /opt/node/etc/npmrc", got, err)
	}
	files := NpmConfigFiles(NpmHost{Getenv: func(k string) string { return env[k] }, GOOS: OSLinux, Root: root}, "/home/u")
	if want := []string{filepath.Join(root, "opt/node/etc/npmrc"), "/home/u/.npmrc"}; strings.Join(files, " ") != strings.Join(want, " ") {
		t.Errorf("NpmConfigFiles = %v; want %v", files, want)
	}
}

// For (a) to (d), npm itself, copied into the fixture with the node that
// runs it, answers `npm config get globalconfig` the same way. The last case
// holds the one step whose order differs from what the npm docs suggest:
// the builtin npmrc's prefix replaces the default PREFIX gave.
func TestNpmGlobalConfigMatchesNpm(t *testing.T) {
	npmBin := oracletest.Npm(t)
	cli, err := filepath.EvalSymlinks(npmBin)
	if err != nil {
		t.Fatal(err)
	}
	npmSrc := filepath.Dir(filepath.Dir(cli))
	nodeBin, err := exec.LookPath("node")
	if err != nil {
		t.Fatalf("npm %s is on PATH and node is not: %v", oracletest.NpmVersion, err)
	}
	nodeSrc, err := filepath.EvalSymlinks(nodeBin)
	if err != nil {
		t.Fatal(err)
	}
	builtinPrefix := globalConfigCase{"builtin prefix outranks PREFIX", func(d string) npmInstall {
		in := nodejsOrg(d)
		in.builtin = "prefix=" + filepath.Join(d, "brew") + "\n"
		return in
	}, func(d string) map[string]string {
		return map[string]string{"PREFIX": filepath.Join(d, "pfx")}
	}, nil}
	for _, c := range append(slices.Clone(globalConfigCases), builtinPrefix) {
		t.Run(c.name, func(t *testing.T) {
			d := realDir(t)
			in := c.install(d)
			in.plant(t, nodeSrc, npmSrc)
			env := caseEnv(c, d, in.bin)
			work := filepath.Join(d, "work")
			for _, dir := range []string{env["HOME"], work} {
				if err := os.MkdirAll(dir, 0o755); err != nil {
					t.Fatal(err)
				}
			}
			env["npm_config_cache"] = filepath.Join(d, "cache")
			env["npm_config_update_notifier"] = "false"
			cmd := exec.Command(filepath.Join(in.bin, "npm"), "config", "get", "globalconfig")
			cmd.Dir = work
			for k, v := range env {
				cmd.Env = append(cmd.Env, k+"="+v)
			}
			out, err := cmd.CombinedOutput()
			if err != nil {
				t.Fatalf("npm config get globalconfig: %v\n%s", err, out)
			}
			native := strings.TrimSpace(string(out))
			ours, err := NpmGlobalConfig(NpmHost{Getenv: func(k string) string { return env[k] }, GOOS: OSLinux})
			if c.want != nil && native != c.want(d) {
				t.Errorf("the fixture expects %q and npm says %q", c.want(d), native)
			}
			if err != nil || ours != native {
				t.Fatalf("NpmGlobalConfig = %q, %v; npm %s says %q", ours, err, oracletest.NpmVersion, native)
			}
		})
	}
}

// hostNpmAt makes this process's environment the host npm's: npm and node
// from a nodejs.org prefix at d, and no variable naming a file or prefix.
func hostNpmAt(t *testing.T, d string) {
	t.Helper()
	in := nodejsOrg(d)
	in.plant(t, "", "")
	for _, k := range []string{"npm_config_globalconfig", "NPM_CONFIG_GLOBALCONFIG", "npm_config_prefix", "NPM_CONFIG_PREFIX", "PREFIX", "DESTDIR", "npm_config_userconfig", "NPM_CONFIG_USERCONFIG"} {
		t.Setenv(k, "")
	}
	t.Setenv("PATH", in.bin+string(filepath.ListSeparator)+os.Getenv("PATH"))
}

// B207 R4: the plan's npm global path resolves through NpmGlobalConfig, and
// a host whose npm cannot be found refuses the record with its reason.
func TestTargetPathResolvesNpmGlobalConfig(t *testing.T) {
	d := realDir(t)
	hostNpmAt(t, d)
	got, err := TargetPath(NpmGlobalConfigPath, "/home/u")
	if want := filepath.Join(d, "etc/npmrc"); err != nil || got != want {
		t.Fatalf("TargetPath(%q) = %q, %v; want %q", NpmGlobalConfigPath, got, err, want)
	}

	t.Setenv("PATH", realDir(t))
	content := []byte("registry=https://bodega.internal/npm/\n")
	sum := sha256Hex(content)
	_, err = NewChange(PlanRecord{System: "npm", Action: PlanInstall, Path: NpmGlobalConfigPath, SHA256: sum}, content, "/home/u")
	if err == nil || !strings.Contains(err.Error(), "npm is not on PATH") || !strings.Contains(err.Error(), "npm_config_globalconfig") {
		t.Fatalf("NewChange with no npm: %v; want the refusal naming npm and the override", err)
	}
}

// B207 R5: under root, --ca-file puts npm's cafile line into the global
// npmrc beside the registry line, not into ~/.npmrc.
func TestAddCAPutsNpmCAFileInTheGlobalConfig(t *testing.T) {
	d := realDir(t)
	hostNpmAt(t, d)
	home := realDir(t)
	caPEM, _, _ := testCA(t, "bodega.example.com")
	ca, err := ParseCA(caPEM)
	if err != nil {
		t.Fatal(err)
	}
	f := Npm(testBase, nil)
	content := []byte(f.Content)
	c, err := NewChange(PlanRecord{System: f.System, Action: PlanInstall, Path: NpmGlobalConfigPath, SHA256: sha256Hex(content)}, content, home)
	if err != nil {
		t.Fatal(err)
	}
	in, err := AddCA([]Change{c}, ca, CAHost{Base: testBase, Home: home, GOOS: OSLinux, Getenv: os.Getenv})
	if err != nil {
		t.Fatal(err)
	}
	global := changeAt(t, in.Changes, filepath.Join(d, "etc/npmrc"))
	if body := string(global.New); !strings.Contains(body, "registry=") || !strings.Contains(body, "cafile="+CASharedPath) {
		t.Errorf("the global npmrc gets %q; want the registry and cafile=%s", body, CASharedPath)
	}
	for _, c := range in.Changes {
		if strings.HasPrefix(c.Target, home) {
			t.Errorf("a run writing npm's global npmrc also writes %s", c.Target)
		}
	}
}

func sha256Hex(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

func TestB207ReviewR2NoNodeWithPrefix(t *testing.T) {
	d := realDir(t)
	in := nodejsOrg(d)
	in.plant(t, "", "")
	if err := os.Remove(in.node); err != nil {
		t.Fatal(err)
	}
	env := map[string]string{"PATH": in.bin, "PREFIX": filepath.Join(d, "prefix")}
	got, err := NpmGlobalConfig(NpmHost{GOOS: OSLinux, Getenv: func(k string) string { return env[k] }})
	if err == nil || !strings.Contains(err.Error(), "node is not on PATH") || !strings.Contains(err.Error(), "npm_config_globalconfig") {
		t.Fatalf("got %q, %v; want missing node error naming npm_config_globalconfig", got, err)
	}
}

func TestB207ReviewR3GlobalOverrideExpansion(t *testing.T) {
	d := realDir(t)
	env := map[string]string{"HOME": d, "npm_config_globalconfig": "~/etc/npmrc"}
	h := NpmHost{GOOS: OSLinux, Getenv: func(k string) string { return env[k] }}
	want, err := NpmGlobalConfig(h)
	if err != nil {
		t.Fatal(err)
	}
	files := NpmConfigFiles(h, d)
	if len(files) == 0 || files[0] != want {
		t.Fatalf("NpmConfigFiles = %q; resolver selects %q", files, want)
	}
}

func TestB207ReviewR1EmptyEnvironmentMatchesNpm(t *testing.T) {
	npm := oracletest.Npm(t)
	t.Setenv("NPM_CONFIG_GLOBALCONFIG", "")
	t.Setenv("npm_config_globalconfig", "${B207_EMPTY}/etc/npmrc")
	t.Setenv("B207_EMPTY", "")
	t.Setenv("HOME", realDir(t))
	cmd := exec.Command(npm, "config", "get", "globalconfig")
	out, err := cmd.Output()
	if err != nil {
		t.Fatal(err)
	}
	want := strings.TrimSpace(string(out))
	got, err := NpmGlobalConfig(HostNpm())
	if err != nil || got != want {
		t.Fatalf("Go = %q, %v; npm %s = %q", got, err, oracletest.NpmVersion, want)
	}
}

func TestB207AuditRelativeGlobalConfigFromSymlinkedCWD(t *testing.T) {
	npm := oracletest.Npm(t)
	d := realDir(t)
	physical := filepath.Join(d, "physical", "work")
	if err := os.MkdirAll(physical, 0755); err != nil {
		t.Fatal(err)
	}
	linked := filepath.Join(d, "work")
	if err := os.Symlink(physical, linked); err != nil {
		t.Fatal(err)
	}
	t.Chdir(linked)
	t.Setenv("npm_config_globalconfig", "../npmrc")
	t.Setenv("NPM_CONFIG_GLOBALCONFIG", "")
	t.Setenv("HOME", d)
	cmd := exec.Command(npm, "config", "get", "globalconfig")
	out, err := cmd.Output()
	if err != nil {
		t.Fatal(err)
	}
	want := strings.TrimSpace(string(out))
	got, err := NpmGlobalConfig(HostNpm())
	if err != nil || got != want {
		t.Fatalf("Go = %q, %v; npm %s = %q", got, err, oracletest.NpmVersion, want)
	}
}

func TestB207AuditGlobalCAUsesOnlyNativeResolvedOverride(t *testing.T) {
	npm := oracletest.Npm(t)
	d := realDir(t)
	physical := filepath.Join(d, "physical", "work")
	if err := os.MkdirAll(physical, 0755); err != nil {
		t.Fatal(err)
	}
	linked := filepath.Join(d, "work")
	if err := os.Symlink(physical, linked); err != nil {
		t.Fatal(err)
	}
	t.Chdir(linked)
	t.Setenv("PWD", linked)
	t.Setenv("HOME", d)
	t.Setenv("npm_config_globalconfig", "../npmrc")
	for _, k := range []string{"NPM_CONFIG_GLOBALCONFIG", "npm_config_userconfig", "NPM_CONFIG_USERCONFIG", "npm_config_ca", "NPM_CONFIG_CA", "npm_config_cafile", "NPM_CONFIG_CAFILE"} {
		t.Setenv(k, "")
	}
	unrelated := filepath.Join(d, "npmrc")
	if err := os.WriteFile(unrelated, []byte("registry=https://unrelated.example/\n"), 0600); err != nil {
		t.Fatal(err)
	}
	out, err := exec.Command(npm, "config", "get", "globalconfig").Output()
	if err != nil {
		t.Fatal(err)
	}
	want := strings.TrimSpace(string(out))
	content := []byte(Npm(testBase, nil).Content)
	c, err := NewChange(PlanRecord{System: "npm", Action: PlanInstall, Path: NpmGlobalConfigPath, SHA256: sha256Hex(content)}, content, d)
	if err != nil {
		t.Fatal(err)
	}
	if c.Target != want {
		t.Fatalf("target = %q; npm %s = %q", c.Target, oracletest.NpmVersion, want)
	}
	pem, _, _ := testCA(t, "bodega.example.com")
	ca, err := ParseCA(pem)
	if err != nil {
		t.Fatal(err)
	}
	in, err := AddCA([]Change{c}, ca, CAHost{Base: testBase, Home: d, GOOS: OSLinux, Getenv: os.Getenv, LookupEnv: os.LookupEnv})
	if err != nil {
		t.Fatal(err)
	}
	for _, change := range in.Changes {
		if change.Record.System == "npm" && change.Target != want {
			t.Fatalf("--ca-file plans an npm write to %q containing %q; npm %s reads only %q", change.Target, change.New, oracletest.NpmVersion, want)
		}
	}
}

func TestB207AuditGlobalConfigWithoutHOMEUsesNpmHome(t *testing.T) {
	npm := oracletest.Npm(t)
	d := realDir(t)
	t.Chdir(d)
	for _, k := range []string{"HOME", "NPM_CONFIG_GLOBALCONFIG", "NPM_CONFIG_USERCONFIG"} {
		old, set := os.LookupEnv(k)
		if err := os.Unsetenv(k); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			if set {
				_ = os.Setenv(k, old)
			} else {
				_ = os.Unsetenv(k)
			}
		})
	}
	t.Setenv("npm_config_globalconfig", "~/.b207-npmrc")
	t.Setenv("npm_config_userconfig", filepath.Join(d, "user.npmrc"))
	t.Setenv("npm_config_cache", filepath.Join(d, "cache"))
	out, err := exec.Command(npm, "config", "get", "globalconfig").Output()
	if err != nil {
		t.Fatal(err)
	}
	want := strings.TrimSpace(string(out))
	content := []byte(Npm(testBase, nil).Content)
	c, err := NewChange(PlanRecord{System: "npm", Action: PlanInstall, Path: NpmGlobalConfigPath, SHA256: sha256Hex(content)}, content, d)
	if err != nil {
		if !strings.Contains(err.Error(), "HOME") || !strings.Contains(err.Error(), "npm_config_globalconfig") {
			t.Fatalf("refusal lacks the reason and override hint: %v", err)
		}
		return
	}
	if c.Target != want {
		t.Fatalf("HOME unset: doctor plans %q; npm %s reads %q", c.Target, oracletest.NpmVersion, want)
	}
}
