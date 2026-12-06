package clientconf

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/user"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"

	"github.com/ravinald/bodega/internal/plannedfs"
)

// NpmGlobalConfigPath is the plan path of npm's global npmrc. The server
// cannot name that file: npm derives it on the host from where npm and node
// are installed and from the environment, so the host resolves this through
// NpmGlobalConfig as it writes. A client older than this path refuses it as
// a relative path rather than writing it anywhere.
const NpmGlobalConfigPath = "npm:globalconfig"

// NpmHost is what finding npm's global npmrc reads from a host.
type NpmHost struct {
	Getenv func(string) string
	// LookupEnv says whether a variable Getenv reads as empty is set at all,
	// as os.LookupEnv does: npm substitutes a set, empty variable into a
	// ${NAME} reference and leaves an unset one written. Nil reads every
	// empty variable as unset.
	LookupEnv func(string) (string, bool)
	GOOS      string
	// Root is the directory the host's absolute paths sit under, "" for the
	// host's own. The paths NpmGlobalConfig returns are the host's, without
	// Root.
	Root string
	// LookPath finds a command as the shell npm is started from does, and
	// returns the host's path to it. Nil searches Getenv("PATH") under Root.
	LookPath func(string) (string, error)
}

// HostNpm is this process's host as NpmGlobalConfig reads it.
func HostNpm() NpmHost {
	return NpmHost{Getenv: os.Getenv, LookupEnv: os.LookupEnv, GOOS: runtime.GOOS}
}

// lookupEnv is the variable key and whether it is set, as npm's process.env
// holds it.
func (h NpmHost) lookupEnv(key string) (string, bool) {
	if v := h.getenv(key); v != "" || h.LookupEnv == nil {
		return v, v != ""
	}
	_, ok := h.LookupEnv(key)
	return "", ok
}

func (h NpmHost) getenv(key string) string {
	if h.Getenv == nil {
		return ""
	}
	return h.Getenv(key)
}

// NpmAbsent says h runs no npm whose global npmrc a run could configure:
// neither spelling of npm_config_globalconfig names the file and npm is not
// on PATH. A run that names no systems skips npm there rather than refusing
// every system over a client the host does not have. An npm on PATH whose
// install cannot be followed is not absent: that host runs npm, and skipping
// it would leave npm going around bodega with the run reporting success.
// The setup script's npm_absent is the same test.
func NpmAbsent(h NpmHost) bool {
	if v, conflict := NpmEnv(h.Getenv, "globalconfig"); v != "" || conflict != "" {
		return false
	}
	_, err := h.lookPath("npm")
	return err != nil && !errors.Is(err, errNpmCwd)
}

// errNpmCwd marks a command the shell would run through a relative PATH
// entry while this process cannot name the physical working directory that
// entry hangs from: the command is installed, and where it lives is unknown.
var errNpmCwd = errors.New("the working directory cannot be resolved")

// NpmGlobalConfig is the global npmrc npm 11.20.0 loads on h. It ports
// @npmcli/config 10.13.0 as that npm bundles it (lib/index.js), reading
// files and links only: npm and node are never run, because a binary found
// on PATH proves nothing about itself and doctor often runs as root.
//
// npm loads the default layer, then the builtin npmrc, then the environment,
// and reads globalconfig after all of them (Config.load), so the first of
// these that is set decides the file:
//
//  1. npm_config_globalconfig (Config.loadEnv);
//  2. globalconfig in the builtin npmrc (Config.loadBuiltinConfig);
//  3. {prefix}/etc/npmrc, the getter Config.loadDefaults defines, with the
//     prefix from npm_config_prefix, then the builtin npmrc's prefix, then
//     the default Config.loadGlobalPrefix sets: PREFIX, else the directory
//     above the one holding node, with DESTDIR prepended.
//
// Past the environment override, npm and node must both be found whichever
// step decides the file: an npm that cannot start writes and reads no npmrc,
// and a path answered for it would be a guess.
//
// The user and project npmrc can set either option too; this reads neither.
func NpmGlobalConfig(h NpmHost) (string, error) {
	const override = "set npm_config_globalconfig to the file npm should read"
	if v, conflict := NpmEnv(h.Getenv, "globalconfig"); conflict != "" {
		return "", fmt.Errorf("npm's global config file cannot be told: %s", conflict)
	} else if v != "" {
		return h.npmPath(v)
	}
	npmBin, err := h.lookPath("npm")
	if err != nil {
		return "", fmt.Errorf("npm's global config file cannot be found: npm is not on PATH (%v); %s", err, override)
	}
	// npm-cli.js requires lib/npm.js, whose npmRoot is the directory above
	// its own; node resolves the script's symlinks before it runs it
	// (lib/npm.js, Npm constructor).
	cli, err := h.realpath(npmBin)
	if err != nil {
		return "", fmt.Errorf("npm's global config file cannot be found: %s on PATH does not resolve (%v); %s", npmBin, err, override)
	}
	if filepath.Base(cli) != "npm-cli.js" || filepath.Base(filepath.Dir(cli)) != "bin" {
		return "", fmt.Errorf("npm's global config file cannot be found: %s on PATH resolves to %s, not npm's bin/npm-cli.js, so npm's install directory is unknown; %s", npmBin, cli, override)
	}
	nodeExec, err := h.nodeExec()
	if err != nil {
		return "", fmt.Errorf("npm's global config file cannot be found: %w; %s", err, override)
	}
	builtinPath := filepath.Join(filepath.Dir(filepath.Dir(cli)), "npmrc")
	builtin, err := npmBuiltin(filepath.Join(h.Root, builtinPath))
	if err != nil {
		return "", fmt.Errorf("npm's global config file cannot be found: npm's builtin config %s exists and cannot be read (%v); %s", builtinPath, err, override)
	}
	if v := builtin["globalconfig"]; v != "" {
		return h.npmPath(v)
	}
	prefix, conflict := NpmEnv(h.Getenv, "prefix")
	if conflict != "" {
		return "", fmt.Errorf("npm's global config file cannot be told: %s", conflict)
	}
	if prefix == "" {
		prefix = builtin["prefix"]
	}
	if prefix == "" {
		prefix = h.npmDefaultPrefix(nodeExec)
	}
	p, err := h.npmPath(prefix)
	if err != nil {
		return "", err
	}
	return filepath.Join(p, "etc", "npmrc"), nil
}

// nodeExec is process.execPath of the node npm runs under, which its
// #!/usr/bin/env node shebang finds on PATH and which Node reports with its
// symlinks resolved.
func (h NpmHost) nodeExec() (string, error) {
	nodeBin, err := h.lookPath("node")
	if err != nil {
		return "", fmt.Errorf("node is not on PATH (%v)", err)
	}
	exec, err := h.realpath(nodeBin)
	if err != nil {
		return "", fmt.Errorf("%s on PATH does not resolve (%v)", nodeBin, err)
	}
	return exec, nil
}

// npmDefaultPrefix ports Config.loadGlobalPrefix, which tests PREFIX and
// DESTDIR for truth, so an empty one is ignored.
func (h NpmHost) npmDefaultPrefix(nodeExec string) string {
	if v := h.getenv("PREFIX"); v != "" {
		return v
	}
	if h.GOOS == "windows" {
		return filepath.Dir(nodeExec)
	}
	prefix := filepath.Dir(filepath.Dir(nodeExec))
	if d := h.getenv("DESTDIR"); d != "" {
		prefix = filepath.Join(d, prefix)
	}
	return prefix
}

// npmBuiltin reads the top-level globalconfig and prefix of the builtin
// npmrc at path, the last assignment winning as npm/ini's does. A missing
// file is npm's ENOENT, which it ignores. Any other read error is returned:
// the file may set globalconfig, so the prefix's npmrc would be a guess.
func npmBuiltin(path string) (map[string]string, error) {
	out := map[string]string{}
	data, err := plannedfs.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		return out, nil
	}
	if err != nil {
		return nil, err
	}
	for _, o := range NpmOptions(data) {
		if (o.Key == "globalconfig" || o.Key == "prefix") && o.Unsure == "" && !o.Array {
			out[o.Key] = o.Value
		}
	}
	return out, nil
}

// npmPath ports parse-field.js for a path option: trimmed, ${NAME} replaced
// from the environment, ~/ under npm's home (npmHome), then Node's
// path.resolve. That
// resolves a relative path against process.cwd(), which is getcwd(3) and so
// the physical directory; os.Getwd and filepath.Abs return PWD when it names
// the same directory through a symlink, whose parent is another directory.
// The cwd alone is made physical: npm cleans the rest lexically and never
// resolves links in the file it names, which need not exist yet.
func (h NpmHost) npmPath(v string) (string, error) {
	v = npmEnvReplace(strings.TrimFunc(v, isJSSpace), h.lookupEnv)
	if strings.HasPrefix(v, "~/") {
		home, err := h.npmHome()
		if err != nil {
			return "", fmt.Errorf("npm resolves %s under its home directory, which cannot be told: %w; set HOME, or set npm_config_globalconfig to the file npm should read", v, err)
		}
		v = filepath.Join(home, v[2:])
	}
	if filepath.IsAbs(v) {
		return filepath.Clean(v), nil
	}
	wd, err := os.Getwd()
	if err == nil {
		wd, err = filepath.EvalSymlinks(wd)
	}
	if err != nil {
		return "", fmt.Errorf("npm resolves %s against its working directory, which cannot be found: %w", v, err)
	}
	return filepath.Join(wd, v), nil
}

// npmHome is the home Config.loadHome gives npm: HOME, else os.homedir(),
// which libuv answers from the effective uid's passwd entry once HOME is
// unset. A HOME set but empty is refused rather than ported: libuv then
// returns "", and npm leaves ~ for path.resolve to put under the cwd, a
// directory named ~ no operator means. Under Root the account database is
// the fixture's, which this does not read.
func (h NpmHost) npmHome() (string, error) {
	home, set := h.lookupEnv("HOME")
	switch {
	case home != "":
		return home, nil
	case set:
		return "", errors.New("HOME is set but empty")
	case h.Root != "":
		return "", errors.New("HOME is unset and the account's home is not read under a root")
	}
	u, err := user.LookupId(strconv.Itoa(os.Geteuid()))
	if err != nil {
		return "", fmt.Errorf("HOME is unset and the account's home cannot be read (%v)", err)
	}
	if u.HomeDir == "" || !filepath.IsAbs(u.HomeDir) {
		return "", fmt.Errorf("HOME is unset and the account's home %q is not an absolute path", u.HomeDir)
	}
	return u.HomeDir, nil
}

var npmEnvExpr = regexp.MustCompile(`(\\*)\$\{([^${}?]+)(\?)?\}`)

// npmEnvReplace ports env-replace.js. Its pattern opens with a lookbehind
// for a backslash, which RE2 lacks; matching leftmost takes the whole run of
// backslashes instead, which is the same match. A set variable is
// substituted even when empty, as env[name] !== undefined tests.
func npmEnvReplace(f string, lookup func(string) (string, bool)) string {
	return npmEnvExpr.ReplaceAllStringFunc(f, func(orig string) string {
		m := npmEnvExpr.FindStringSubmatch(orig)
		esc, name, optional := m[1], m[2], m[3] == "?"
		val, set := lookup(name)
		if !set && !optional {
			val = "${" + name + "}"
		}
		if len(esc)%2 == 1 {
			return orig[(len(esc)+1)/2:]
		}
		return esc[len(esc)/2:] + val
	})
}

// lookPath searches PATH as a POSIX shell's command -v does: a relative
// entry, the empty one included, is taken against the working directory.
// The kernel resolves that entry from the physical directory, so the cwd is
// made physical before joining: os.Getwd returns PWD when it names the cwd
// through a symlink, and cleaning link/.. lexically lands in the link's
// parent rather than the target's. Under Root there is no host working
// directory, so relative entries are skipped there.
func (h NpmHost) lookPath(name string) (string, error) {
	if h.LookPath != nil {
		return h.LookPath(name)
	}
	for _, dir := range filepath.SplitList(h.getenv("PATH")) {
		if !filepath.IsAbs(dir) {
			if h.Root != "" {
				continue
			}
			wd, err := os.Getwd()
			if err == nil {
				wd, err = filepath.EvalSymlinks(wd)
			}
			if err != nil {
				if info, serr := os.Stat(dir + string(filepath.Separator) + name); serr == nil && info.Mode().IsRegular() && info.Mode()&0o111 != 0 {
					return "", fmt.Errorf("%s in PATH entry %q: %w (%v)", name, dir, errNpmCwd, err)
				}
				continue
			}
			dir = filepath.Join(wd, dir)
		}
		p := filepath.Join(dir, name)
		real, err := h.realpath(p)
		if err != nil {
			continue
		}
		if info, err := os.Stat(filepath.Join(h.Root, real)); err == nil && info.Mode().IsRegular() && info.Mode()&0o111 != 0 {
			return p, nil
		}
	}
	return "", fmt.Errorf("%s: %w", name, fs.ErrNotExist)
}

// realpath resolves every symlink in the host path p, treating an absolute
// link target as the host's, under Root.
func (h NpmHost) realpath(p string) (string, error) {
	rest := strings.Split(filepath.ToSlash(filepath.Clean(p)), "/")
	cur, links := "/", 0
	for len(rest) > 0 {
		c := rest[0]
		rest = rest[1:]
		switch c {
		case "", ".":
			continue
		case "..":
			cur = filepath.Dir(cur)
			continue
		}
		next := filepath.Join(cur, c)
		info, err := os.Lstat(filepath.Join(h.Root, next))
		if err != nil {
			return "", err
		}
		if info.Mode()&fs.ModeSymlink == 0 {
			cur = next
			continue
		}
		if links++; links > 255 {
			return "", errors.New(p + ": too many levels of symbolic links")
		}
		target, err := os.Readlink(filepath.Join(h.Root, next))
		if err != nil {
			return "", err
		}
		if filepath.IsAbs(target) {
			cur = "/"
		}
		rest = append(strings.Split(filepath.ToSlash(target), "/"), rest...)
	}
	return cur, nil
}
