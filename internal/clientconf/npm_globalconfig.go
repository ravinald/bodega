package clientconf

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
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
	GOOS   string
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
	return NpmHost{Getenv: os.Getenv, GOOS: runtime.GOOS}
}

func (h NpmHost) getenv(key string) string {
	if h.Getenv == nil {
		return ""
	}
	return h.Getenv(key)
}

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
	builtin := npmBuiltin(filepath.Join(h.Root, filepath.Dir(filepath.Dir(cli)), "npmrc"))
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
		if prefix, err = h.npmDefaultPrefix(); err != nil {
			return "", fmt.Errorf("npm's global config file cannot be found: %w; %s", err, override)
		}
	}
	p, err := h.npmPath(prefix)
	if err != nil {
		return "", err
	}
	return filepath.Join(p, "etc", "npmrc"), nil
}

// npmDefaultPrefix ports Config.loadGlobalPrefix. execPath is the node npm
// runs under, which its #!/usr/bin/env node shebang finds on PATH and which
// Node reports with its symlinks resolved.
func (h NpmHost) npmDefaultPrefix() (string, error) {
	if v := h.getenv("PREFIX"); v != "" {
		return v, nil
	}
	nodeBin, err := h.lookPath("node")
	if err != nil {
		return "", fmt.Errorf("node is not on PATH (%v)", err)
	}
	exec, err := h.realpath(nodeBin)
	if err != nil {
		return "", fmt.Errorf("%s on PATH does not resolve (%v)", nodeBin, err)
	}
	if h.GOOS == "windows" {
		return filepath.Dir(exec), nil
	}
	prefix := filepath.Dir(filepath.Dir(exec))
	if d := h.getenv("DESTDIR"); d != "" {
		prefix = filepath.Join(d, prefix)
	}
	return prefix, nil
}

// npmBuiltin reads the top-level globalconfig and prefix of the builtin
// npmrc at path, the last assignment winning as npm/ini's does. A missing
// file is npm's ENOENT, which it ignores.
func npmBuiltin(path string) map[string]string {
	out := map[string]string{}
	data, err := plannedfs.ReadFile(path)
	if err != nil {
		return out
	}
	for _, o := range NpmOptions(data) {
		if (o.Key == "globalconfig" || o.Key == "prefix") && o.Unsure == "" && !o.Array {
			out[o.Key] = o.Value
		}
	}
	return out
}

// npmPath ports parse-field.js for a path option: trimmed, ${NAME} replaced
// from the environment, ~/ under HOME, anything else made absolute.
func (h NpmHost) npmPath(v string) (string, error) {
	v = npmEnvReplace(strings.TrimFunc(v, isJSSpace), h.getenv)
	if home := h.getenv("HOME"); strings.HasPrefix(v, "~/") && home != "" {
		return filepath.Join(home, v[2:]), nil
	}
	return filepath.Abs(v)
}

var npmEnvExpr = regexp.MustCompile(`(\\*)\$\{([^${}?]+)(\?)?\}`)

// npmEnvReplace ports env-replace.js. Its pattern opens with a lookbehind
// for a backslash, which RE2 lacks; matching leftmost takes the whole run of
// backslashes instead, which is the same match. An empty variable reads as
// unset here, where npm would substitute the empty string.
func npmEnvReplace(f string, getenv func(string) string) string {
	return npmEnvExpr.ReplaceAllStringFunc(f, func(orig string) string {
		m := npmEnvExpr.FindStringSubmatch(orig)
		esc, name, optional := m[1], m[2], m[3] == "?"
		val := getenv(name)
		if val == "" && !optional {
			val = "${" + name + "}"
		}
		if len(esc)%2 == 1 {
			return orig[(len(esc)+1)/2:]
		}
		return esc[len(esc)/2:] + val
	})
}

func (h NpmHost) lookPath(name string) (string, error) {
	if h.LookPath != nil {
		return h.LookPath(name)
	}
	for _, dir := range filepath.SplitList(h.getenv("PATH")) {
		if !filepath.IsAbs(dir) {
			continue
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
