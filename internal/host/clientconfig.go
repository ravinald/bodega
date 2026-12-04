package host

import (
	"bufio"
	"cmp"
	"context"
	"encoding/xml"
	"errors"
	"fmt"
	"io/fs"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/BurntSushi/toml"

	"github.com/ravinald/bodega/internal/clientconf"
	"github.com/ravinald/bodega/internal/plannedfs"
)

// publicUpstreams maps each package-manager check to the substrings that, if
// present in its config file, indicate the host is configured to fetch from
// the public registry rather than a bodega instance. These are textual
// markers — not URL parsing — so the check is robust against TOML/YAML/INI
// quoting differences. apt is the exception: its sources are parsed, and each
// marker is matched against a URI's host and that host's subdomains.
var publicUpstreams = map[string][]string{
	"apt":   {"archive.ubuntu.com", "security.ubuntu.com", "deb.debian.org", "security.debian.org", "packages.debian.org", "ports.ubuntu.com"},
	"pip":   {"pypi.org", "files.pythonhosted.org"},
	"cargo": {"crates.io", "static.crates.io"},
	"npm":   {"registry.npmjs.org", "registry.npmjs.com"},
	"gomod": {"proxy.golang.org", "sum.golang.org"},
}

// CheckAptSources scans /etc/apt/sources.list and /etc/apt/sources.list.d
// for references to public Debian/Ubuntu mirrors. A locked-down host should
// have these rewritten to point at a bodega apt endpoint.
func CheckAptSources() Finding { return checkAptSources("", runtime.GOOS) }

// root prefixes every path the check reads and goos stands in for
// runtime.GOOS, so a test can drive both systems against a fixture tree.
func checkAptSources(root, goos string) Finding {
	f := Finding{Check: "apt-sources"}
	if goos != "linux" {
		f.Status = StatusNA
		f.Detail = "apt is Linux-only; check not applicable on this platform"
		return f
	}
	if _, err := plannedfs.Stat(filepath.Join(root, "/etc/apt")); errors.Is(err, fs.ErrNotExist) {
		f.Status = StatusNA
		f.Detail = "/etc/apt is absent; apt is not installed on this host"
		return f
	} else if err != nil {
		f.Status = StatusSkip
		f.Detail = "could not inspect /etc/apt: " + err.Error()
		f.Remediation = "run doctor as a user that can stat /etc/apt, or repair the path the error names"
		return f
	}

	var unread *aptMirrorError
	for _, p := range rooted(root, aptSourcePaths(root)) {
		uris, err := aptSourceURIs(p)
		if err != nil {
			continue
		}
		for _, uri := range uris {
			mirror, ok := aptMirrorFile(uri)
			if !ok {
				if m := publicHost(uri, publicUpstreams["apt"]); m != "" {
					return aptWarn(f, m, p)
				}
				continue
			}
			mpath := filepath.Join(root, mirror)
			mirrors, err := aptMirrorURIs(mpath)
			if err != nil {
				if unread == nil {
					unread = &aptMirrorError{path: mpath, source: p, err: err}
				}
				continue
			}
			for _, m := range mirrors {
				if host := publicHost(m, publicUpstreams["apt"]); host != "" {
					return aptWarn(f, host, mpath+", the mirror list "+p+" names")
				}
			}
		}
	}
	// A public host found anywhere is a measured bypass, so it outranks a
	// mirror list that could not be read.
	if unread != nil {
		f.Status = StatusSkip
		f.Detail = "could not read apt mirror list " + unread.path + " (named by mirror+file in " + unread.source + "): " + unread.err.Error()
		f.Remediation = "run doctor as a user that can read " + unread.path + ", or correct the mirror+file URI in " + unread.source
		return f
	}
	f.Status = StatusOK
	f.Detail = "no public apt mirrors referenced in /etc/apt/sources.list[.d]"
	return f
}

func aptWarn(f Finding, marker, where string) Finding {
	f.Status = StatusWarn
	f.Detail = "apt configured to fetch from " + marker + " (in " + where + "); bypasses bodega's apt proxy"
	f.Remediation = "rewrite sources to point at the bodega apt endpoint"
	return f
}

type aptMirrorError struct {
	path, source string
	err          error
}

// aptSourceURIs returns the URIs apt would fetch from in one sources file:
// deb822 stanzas for a .sources file, one-line entries for anything else.
// Comments and stanzas with Enabled: no are dropped, as apt drops them.
func aptSourceURIs(path string) ([]string, error) {
	data, err := plannedfs.ReadFile(path)
	if err != nil {
		return nil, err
	}
	if strings.HasSuffix(path, ".sources") {
		return deb822URIs(string(data)), nil
	}
	return oneLineURIs(string(data)), nil
}

func deb822URIs(text string) []string {
	var out []string
	for _, e := range deb822Stanzas(text) {
		if e.enabled {
			out = append(out, e.uris...)
		}
	}
	return out
}

// aptEntry is one source apt reads: a deb822 stanza, located by its first
// field line, or a one-line entry, located by its own line. Lines count from 1.
type aptEntry struct {
	line        int
	uris        []string
	enabled     bool
	setsEnabled bool
}

func deb822Stanzas(text string) []aptEntry {
	var out []aptEntry
	cur := aptEntry{enabled: true}
	field := ""
	flush := func() {
		if cur.line > 0 {
			out = append(out, cur)
		}
		cur, field = aptEntry{enabled: true}, ""
	}
	for i, line := range strings.Split(text, "\n") {
		line = strings.TrimRight(line, "\r")
		switch {
		case strings.TrimSpace(line) == "":
			flush()
			continue
		case strings.HasPrefix(line, "#"):
			continue
		}
		if cur.line == 0 {
			cur.line = i + 1
		}
		if line[0] == ' ' || line[0] == '\t' {
			if field == "uris" {
				cur.uris = append(cur.uris, clientconf.AptWords(line)...)
			}
			continue
		}
		name, value, ok := strings.Cut(line, ":")
		if !ok {
			field = ""
			continue
		}
		field = strings.ToLower(strings.TrimSpace(name))
		switch field {
		case "uris":
			cur.uris = append(cur.uris, clientconf.AptWords(value)...)
		case "enabled":
			cur.setsEnabled = true
			cur.enabled = !aptFalse(strings.TrimSpace(value))
		}
	}
	flush()
	return out
}

// aptFalse mirrors apt's StringToBool for the spellings that mean no.
func aptFalse(v string) bool {
	switch strings.ToLower(v) {
	case "no", "false", "without", "off", "disable":
		return true
	}
	return false
}

// oneLineURIs reads "deb [options] uri suite [component...]" entries. apt
// cuts each line at its first '#'.
func oneLineURIs(text string) []string {
	var out []string
	for _, e := range oneLineEntries(text) {
		out = append(out, e.uris...)
	}
	return out
}

func oneLineEntries(text string) []aptEntry {
	var out []aptEntry
	for i, line := range strings.Split(text, "\n") {
		line, _, _ = strings.Cut(line, "#")
		fields := clientconf.AptWords(line)
		if len(fields) < 2 || (fields[0] != "deb" && fields[0] != "deb-src") {
			continue
		}
		rest := fields[1:]
		if strings.HasPrefix(rest[0], "[") {
			for len(rest) > 0 && !strings.HasSuffix(rest[0], "]") {
				rest = rest[1:]
			}
			if len(rest) > 0 {
				rest = rest[1:]
			}
		}
		if len(rest) > 0 {
			out = append(out, aptEntry{line: i + 1, uris: rest[:1], enabled: true})
		}
	}
	return out
}

// aptMirrorFile returns the path a mirror+file URI names, which apt reads
// for the list of URIs it actually fetches from.
func aptMirrorFile(uri string) (string, bool) {
	u, err := url.Parse(uri)
	if err != nil || !strings.EqualFold(u.Scheme, "mirror+file") {
		return "", false
	}
	return u.Path, true
}

// aptMirrorURIs reads a mirror list: one URI per line, optionally followed by
// tab-separated metadata, with '#' lines as comments.
func aptMirrorURIs(path string) ([]string, error) {
	data, err := plannedfs.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var out []string
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		out = append(out, strings.Fields(line)[0])
	}
	return out, nil
}

// publicHost returns the marker that uri's host is, or is a subdomain of.
func publicHost(uri string, markers []string) string {
	u, err := url.Parse(uri)
	if err != nil {
		return ""
	}
	host := strings.TrimSuffix(strings.ToLower(u.Hostname()), ".")
	if host == "" {
		return ""
	}
	for _, m := range markers {
		if host == m || strings.HasSuffix(host, "."+m) {
			return m
		}
	}
	return ""
}

// CheckPipConfig scans pip's config files for direct PyPI references.
func CheckPipConfig() Finding {
	home, _ := os.UserHomeDir()
	return checkPipConfig("", runtime.GOOS, home)
}

// pipPaths lists the files pip reads, system-wide first, in the order pip
// loads them, so a later file's setting replaces an earlier one's. macOS
// adds the global file under /Library, where the plan writes. On FreeBSD pip's
// global search is /etc/xdg/pip/pip.conf, /etc/pip.conf and
// sys.prefix/pip.conf (measured with `pip config debug`, py312-pip 23.3.2 on
// 15.1-RELEASE). /usr/local/etc/pip.conf is read by nothing, and is scanned
// anyway because it is where the ports convention puts a file, so an operator
// who wrote one there is shown it rather than told the host is clean.
func pipPaths(goos, home string) []string {
	paths := []string{"/etc/pip.conf"}
	if goos == "freebsd" {
		paths = append(paths, "/etc/xdg/pip/pip.conf", "/usr/local/pip.conf", "/usr/local/etc/pip.conf")
	}
	if goos == "darwin" {
		paths = append(paths, "/Library/Application Support/pip/pip.conf")
	}
	if home != "" {
		paths = append(paths,
			filepath.Join(home, ".pip", "pip.conf"),
			filepath.Join(home, ".config", "pip", "pip.conf"),
			filepath.Join(home, "Library", "Application Support", "pip", "pip.conf"),
		)
	}
	return paths
}

func checkPipConfig(root, goos, home string) Finding {
	f := Finding{Check: "pip-config"}
	hit := firstHit(rooted(root, pipPaths(goos, home)), publicUpstreams["pip"])
	if hit.path == "" {
		f.Status = StatusOK
		f.Detail = "no pip config references public PyPI"
		return f
	}
	f.Status = StatusWarn
	f.Detail = "pip configured to fetch from " + hit.marker + " (in " + hit.path + "); bypasses bodega's pypi proxy"
	f.Remediation = "set index-url in " + hit.path + " to the bodega /pypi/simple endpoint"
	return f
}

// CheckCargoConfig scans Cargo's config files for crates.io references.
func CheckCargoConfig() Finding {
	f := Finding{Check: "cargo-config"}
	home, _ := os.UserHomeDir()
	var paths []string
	if home != "" {
		paths = []string{
			filepath.Join(home, ".cargo", "config.toml"),
			filepath.Join(home, ".cargo", "config"),
		}
	}

	hit := firstHit(paths, publicUpstreams["cargo"])
	if hit.path == "" {
		f.Status = StatusOK
		f.Detail = "no cargo config references crates.io directly"
		return f
	}
	f.Status = StatusWarn
	f.Detail = "cargo configured to fetch from " + hit.marker + " (in " + hit.path + "); bypasses bodega's cargo proxy"
	f.Remediation = "replace [source.crates-io] in " + hit.path + " with a [source] block pointing at the bodega /cargo endpoint"
	return f
}

// CheckNpmConfig scans .npmrc files for direct registry.npmjs.org references.
func CheckNpmConfig() Finding {
	home, _ := os.UserHomeDir()
	return checkNpmConfig("", runtime.GOOS, home)
}

// checkNpmConfig reads the npmrc files clientconf.NpmConfigFiles lists, the
// global one resolved as npm resolves it, which is also the file doctor
// writes, from this process's environment with root under every host path.
func checkNpmConfig(root, goos, home string) Finding {
	f := Finding{Check: "npm-config"}
	if home != "" {
		home = filepath.Join(root, home)
	}
	files := clientconf.NpmConfigFiles(clientconf.NpmHost{Getenv: os.Getenv, LookupEnv: os.LookupEnv, GOOS: goos, Root: root}, home)
	hit := firstHit(files, publicUpstreams["npm"])
	if hit.path == "" {
		f.Status = StatusOK
		f.Detail = "no .npmrc references public registry.npmjs.org"
		return f
	}
	f.Status = StatusWarn
	f.Detail = "npm configured to fetch from " + hit.marker + " (in " + hit.path + "); bypasses bodega's npm proxy"
	f.Remediation = "set registry= in " + hit.path + " to the bodega /npm endpoint"
	return f
}

// rubyTools is what the rubygems check reads from the host, so a test can
// stand in for which tools are on PATH and for the environment and files gem
// and Bundler resolve their config from.
type rubyTools struct {
	lookPath    func(string) (string, error)
	getenv      func(string) string
	lookupEnv   func(string) (string, bool)
	home        string
	systemGemrc string
}

// CheckRubygems reports whether gem or Bundler still fetch from
// rubygems.org. ok is false on a host with neither installed, where the row
// would describe a client nobody runs.
func CheckRubygems() (f Finding, ok bool) {
	home, _ := os.UserHomeDir()
	return checkRubygems(rubyTools{lookPath: exec.LookPath, getenv: os.Getenv, lookupEnv: os.LookupEnv, home: home, systemGemrc: systemGemrc(runtime.GOOS)})
}

func checkRubygems(t rubyTools) (Finding, bool) {
	_, gemErr := t.lookPath("gem")
	_, bundleErr := t.lookPath("bundle")
	if gemErr != nil && bundleErr != nil {
		return Finding{}, false
	}
	f := Finding{Check: "rubygems"}
	var found, unread, clean []string
	if gemErr == nil {
		switch sources, err := gemSources(gemrcEnv{lookupEnv: t.lookupEnv, home: t.home, system: t.systemGemrc}); {
		case err != nil:
			unread = append(unread, "unchecked: gem's sources cannot be decided from its gemrc files, and doctor does not run gem: "+err.Error())
		case rubygemsOrgSource(sources) != "":
			found = append(found, "gem sources lists "+rubygemsOrgSource(sources))
		default:
			clean = append(clean, "gem sources")
		}
	}
	if bundleErr == nil {
		switch mirror, from, err := bundlerMirror(t.getenv, t.home); {
		case err != nil:
			unread = append(unread, "Bundler's config could not be read: "+err.Error())
		case mirror == "":
			found = append(found, "Bundler has no mirror for https://rubygems.org, so a Gemfile naming it fetches from rubygems.org")
		case isRubygemsOrg(mirror):
			found = append(found, "Bundler's mirror for https://rubygems.org is "+mirror+" (in "+from+")")
		default:
			clean = append(clean, "Bundler's mirror ("+mirror+")")
		}
	}
	switch {
	case len(found) > 0:
		f.Status = StatusWarn
		f.Detail = strings.Join(append(found, unread...), "; ") + "; bypasses bodega's rubygems proxy"
		f.Remediation = "bodega doctor --configure rubygems --apply --url <bodega base URL>"
	case len(unread) > 0:
		f.Status = StatusSkip
		f.Detail = strings.Join(unread, "; ")
		f.Remediation = "run doctor as the user whose gem and Bundler config these are, or repair what the error names"
	default:
		f.Status = StatusOK
		f.Detail = strings.Join(clean, " and ") + " name no rubygems.org"
	}
	return f, true
}

// rubygemsOrgSource is the first of gem's sources on rubygems.org, or "".
func rubygemsOrgSource(sources []string) string {
	for _, src := range sources {
		if isRubygemsOrg(src) {
			return src
		}
	}
	return ""
}

func isRubygemsOrg(raw string) bool {
	u, err := url.Parse(raw)
	if err != nil {
		return false
	}
	host := strings.ToLower(u.Hostname())
	return host == "rubygems.org" || strings.HasSuffix(host, ".rubygems.org")
}

// Bundler's keys for a mirror of https://rubygems.org, and for one of every
// source. Bundler writes the first with the trailing slash it normalizes a
// source URL to; the second form is what a hand-edited file may hold.
var bundlerMirrorKeys = []string{
	"BUNDLE_MIRROR__HTTPS://RUBYGEMS__ORG/",
	"BUNDLE_MIRROR__HTTPS://RUBYGEMS__ORG",
	"BUNDLE_MIRROR__ALL",
}

// bundlerMirror resolves Bundler's mirror for https://rubygems.org the way
// Bundler does outside an application: the environment first, then the user
// config file, which $BUNDLE_USER_CONFIG or $BUNDLE_USER_HOME relocates. An
// application's own .bundle/config can override both, and doctor runs in no
// application. from names where the value came from.
func bundlerMirror(getenv func(string) string, home string) (mirror, from string, err error) {
	for _, k := range bundlerMirrorKeys {
		if v := getenv(k); v != "" {
			return v, "the environment", nil
		}
	}
	path := getenv("BUNDLE_USER_CONFIG")
	switch {
	case path != "":
	case getenv("BUNDLE_USER_HOME") != "":
		path = filepath.Join(getenv("BUNDLE_USER_HOME"), "config")
	case home != "":
		path = filepath.Join(home, ".bundle", "config")
	default:
		return "", "", nil
	}
	data, err := plannedfs.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		return "", "", nil
	}
	if err != nil {
		return "", "", err
	}
	values := map[string]string{}
	sc := bufio.NewScanner(strings.NewReader(string(data)))
	for sc.Scan() {
		k, v, ok := strings.Cut(sc.Text(), ": ")
		if !ok {
			continue
		}
		v = strings.TrimSpace(v)
		if uq, err := strconv.Unquote(v); err == nil {
			v = uq
		} else {
			v = strings.Trim(v, "'")
		}
		values[strings.TrimSpace(k)] = v
	}
	for _, k := range bundlerMirrorKeys {
		if v := values[k]; v != "" {
			return v, path, nil
		}
	}
	return "", "", nil
}

// mavenTools is what the maven check reads from the host, so a test can
// stand in for which build tools are on PATH and where their homes are.
type mavenTools struct {
	lookPath func(string) (string, error)
	getenv   func(string) string
	home     string
}

// CheckMaven reports whether Maven and Gradle resolve through bodega: Maven
// by a <mirror> of * in ~/.m2/settings.xml, Gradle by bodega's init script.
// ok is false on a host with neither tool, where the row would describe a
// client nobody runs. A distribution a wrapper downloaded counts as
// installed, since a CI runner building with ./mvnw or ./gradlew often has
// neither tool on PATH.
func CheckMaven() (f Finding, ok bool) {
	home, _ := os.UserHomeDir()
	return checkMaven(mavenTools{lookPath: exec.LookPath, getenv: os.Getenv, home: home})
}

func checkMaven(t mavenTools) (Finding, bool) {
	gradleHome := t.getenv("GRADLE_USER_HOME")
	if gradleHome == "" && t.home != "" {
		gradleHome = filepath.Join(t.home, ".gradle")
	}
	m2 := ""
	if t.home != "" {
		m2 = filepath.Join(t.home, ".m2")
	}
	mvn := toolPresent(t.lookPath, "mvn", m2)
	gradle := toolPresent(t.lookPath, "gradle", gradleHome)
	if !mvn && !gradle {
		return Finding{}, false
	}
	f := Finding{Check: "maven"}
	var found, unread, clean []string
	if mvn {
		path := filepath.Join(m2, "settings.xml")
		switch mirror, others, err := mavenMirror(path); {
		case err != nil:
			unread = append(unread, err.Error())
		case mirror == "":
			found = append(found, path+" has no bodega mirror of *, so Maven fetches from every repository a POM names")
		case len(others) > 0:
			found = append(found, path+" lists "+strings.Join(others, ", ")+" beside bodega's mirror, and Maven sends the repositories each names there")
		default:
			clean = append(clean, "Maven's mirror ("+mirror+")")
		}
	}
	if gradle {
		path := filepath.Join(gradleHome, "init.d", "bodega.gradle")
		switch repo, err := gradleInitURL(path); {
		case errors.Is(err, fs.ErrNotExist) && t.getenv("GRADLE_USER_HOME") != "":
			found = append(found, "no "+path+", so Gradle fetches from every repository a build names (GRADLE_USER_HOME moves init.d away from the ~/.gradle the plan writes, so copy bodega.gradle there)")
		case errors.Is(err, fs.ErrNotExist):
			found = append(found, "no "+path+", so Gradle fetches from every repository a build names")
		case err != nil:
			unread = append(unread, "Gradle's init script could not be read: "+err.Error())
		case repo == "":
			found = append(found, path+" sets no bodega repository")
		default:
			clean = append(clean, "Gradle's init script ("+repo+")")
		}
	}
	switch {
	case len(found) > 0:
		f.Status = StatusWarn
		f.Detail = strings.Join(append(found, unread...), "; ") + "; bypasses bodega's maven proxy"
		f.Remediation = "bodega doctor --configure maven --apply --url <bodega base URL>"
	case len(unread) > 0:
		f.Status = StatusSkip
		f.Detail = strings.Join(unread, "; ")
		f.Remediation = "run doctor as the user whose Maven and Gradle config these are, or repair what the error names"
	default:
		f.Status = StatusOK
		f.Detail = strings.Join(clean, " and ") + " point at bodega"
	}
	return f, true
}

// toolPresent reports whether name is on PATH, or its wrapper has downloaded
// a distribution under home/wrapper/dists.
func toolPresent(lookPath func(string) (string, error), name, home string) bool {
	if _, err := lookPath(name); err == nil {
		return true
	}
	if home == "" {
		return false
	}
	entries, err := plannedfs.ReadDir(filepath.Join(home, "wrapper", "dists"))
	return err == nil && len(entries) > 0
}

// mavenMirror reads settings.xml's mirrors: the url of the one bodega's plan
// writes (id bodega, mirrorOf *), and every other mirror, each of which takes
// the repositories it names ahead of a * pattern. A missing file has no
// mirror and is no error.
func mavenMirror(path string) (mirror string, others []string, err error) {
	data, err := plannedfs.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		return "", nil, nil
	}
	if err != nil {
		return "", nil, fmt.Errorf("%s could not be read: %w", path, err)
	}
	var doc struct {
		Mirrors []struct {
			ID       string `xml:"id"`
			MirrorOf string `xml:"mirrorOf"`
			URL      string `xml:"url"`
		} `xml:"mirrors>mirror"`
	}
	if err := xml.Unmarshal(data, &doc); err != nil {
		return "", nil, fmt.Errorf("%s is not XML Maven can read: %w", path, err)
	}
	for _, m := range doc.Mirrors {
		id, of := strings.TrimSpace(m.ID), strings.TrimSpace(m.MirrorOf)
		if id == "bodega" && of == "*" && mirror == "" {
			mirror = strings.TrimSpace(m.URL)
			continue
		}
		others = append(others, fmt.Sprintf("mirror %q (mirrorOf %s)", id, of))
	}
	return mirror, others, nil
}

// gradleInitURL is the repository bodega's init script at path sets, or ""
// when the file sets none.
func gradleInitURL(path string) (string, error) {
	data, err := plannedfs.ReadFile(path)
	if err != nil {
		return "", err
	}
	for _, line := range strings.Split(string(data), "\n") {
		if v, ok := strings.CutPrefix(strings.TrimSpace(line), "def bodegaUrl = '"); ok {
			if v, ok = strings.CutSuffix(v, "'"); ok && v != "" {
				return v, nil
			}
		}
	}
	return "", nil
}

// composerTools is what the composer check reads from the host, so a test
// can stand in for whether composer is on PATH and where its home resolves.
type composerTools struct {
	lookPath func(string) (string, error)
	home     func() string
}

// CheckComposer reports whether Composer's global config.json sends every
// project to bodega: a composer repository at a /composer route, with
// packagist.org disabled. ok is false on a host with no composer on PATH,
// where the row would describe a client nobody runs.
func CheckComposer() (f Finding, ok bool) {
	home, _ := os.UserHomeDir()
	return checkComposer(composerTools{lookPath: exec.LookPath, home: func() string { return clientconf.HostComposerHome(home) }})
}

func checkComposer(t composerTools) (Finding, bool) {
	if _, err := t.lookPath("composer"); err != nil {
		return Finding{}, false
	}
	f := Finding{Check: "composer"}
	dir := t.home()
	if dir == "" {
		f.Status = StatusSkip
		f.Detail = "neither COMPOSER_HOME nor HOME is set, so Composer's global config.json could not be located"
		f.Remediation = "run doctor with HOME set to the account whose Composer config this is"
		return f, true
	}
	path := filepath.Join(dir, "config.json")
	data, err := plannedfs.ReadFile(path)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		f.Status = StatusWarn
		f.Detail = "no " + path + ", so Composer fetches every package from packagist.org; bypasses bodega's composer proxy"
		f.Remediation = "bodega doctor --configure composer --apply --url <bodega base URL>"
		return f, true
	case err != nil:
		f.Status = StatusSkip
		f.Detail = path + " could not be read: " + err.Error()
		f.Remediation = "run doctor as the user whose Composer config this is, or repair what the error names"
		return f, true
	}
	repos, err := clientconf.ReadComposerRepos(data)
	if err != nil {
		f.Status = StatusSkip
		f.Detail = path + " is not JSON Composer can read: " + err.Error()
		f.Remediation = "repair " + path + ", then run doctor again; composer itself refuses to run with it"
		return f, true
	}
	var found []string
	if repos.Bodega == "" {
		found = append(found, path+" names no composer repository at a bodega /composer route")
	}
	if !repos.PackagistOff {
		found = append(found, path+" leaves packagist.org enabled, so a package bodega does not answer for resolves from Packagist")
	}
	var steps []string
	if len(found) > 0 {
		steps = append(steps, "bodega doctor --configure composer --apply --url <bodega base URL>")
	}
	for _, u := range repos.OnPackagist {
		found = append(found, path+" lists a composer repository at "+u+", which is Packagist under another name")
	}
	// --configure keeps every repository the operator added, so it cannot
	// clear these; only removing the entry does.
	if len(repos.OnPackagist) > 0 {
		steps = append(steps, "remove the composer repository at "+strings.Join(repos.OnPackagist, " and at ")+" from "+path)
	}
	if len(found) > 0 {
		f.Status = StatusWarn
		f.Detail = strings.Join(found, "; ") + "; bypasses bodega's composer proxy"
		f.Remediation = strings.Join(steps, ", then ")
		return f, true
	}
	f.Status = StatusOK
	f.Detail = path + " sends Composer to " + repos.Bodega + " with packagist.org disabled"
	return f, true
}

// rooted prefixes each path with root, and returns paths unchanged when root
// is empty.
func rooted(root string, paths []string) []string {
	if root == "" {
		return paths
	}
	out := make([]string, len(paths))
	for i, p := range paths {
		out[i] = filepath.Join(root, p)
	}
	return out
}

// CheckGoproxyEnv reports whether the GOPROXY the go command will use
// includes a direct or off-bodega upstream. The Go toolchain's default GOPROXY
// of "https://proxy.golang.org,direct" bypasses bodega entirely.
//
// The value is resolved the way the go command resolves it, not read from the
// environment alone: a non-empty GOPROXY in the environment wins, then the go
// env file (`go env -w`), which is the form bodega's clientconf hands out and
// which no shell exports.
func CheckGoproxyEnv() Finding {
	return checkGoproxy(os.Getenv, os.UserConfigDir)
}

func checkGoproxy(getenv func(string) string, configDir func() (string, error)) Finding {
	f := Finding{Check: "goproxy-env"}

	set := effectiveGoproxy(getenv, configDir)
	val, source := set.val, set.source
	reached := set.reached
	public, direct := "", false
	for _, entry := range reached {
		switch {
		case entry == "direct":
			direct = true
		case public == "" && strings.Contains(entry, "proxy.golang.org"):
			public = entry
		}
	}

	switch {
	case set.err != nil:
		// The value is left out of the row: it is the one thing here that
		// can hold a password, and the error names the entry redacted.
		f.Status = StatusWarn
		f.Detail = fmt.Sprintf("the go command refuses the GOPROXY list from %s (%v); it checks every entry before it asks the first proxy, so no module downloads through any of them and what the list reaches is unchecked", source, set.err)
		f.Remediation = "correct or remove the entry the error names, or go env -w GOPROXY=" + clientconf.GoProxy("http://<bodega>")
	case !set.found:
		f.Status = StatusWarn
		f.Detail = "GOPROXY unset in the environment and the go env file; Go falls back to proxy.golang.org,direct which bypasses bodega"
		f.Remediation = "go env -w GOPROXY=" + clientconf.GoProxy("http://<bodega>")
	case set.dist && (public != "" || direct):
		f.Status = StatusWarn
		f.Detail = "GOPROXY unset in the environment and the go env file; Go falls back to " + val + " (from " + source + "), which bypasses bodega"
		f.Remediation = "go env -w GOPROXY=" + clientconf.GoProxy("http://<bodega>")
	case public != "":
		f.Status = StatusWarn
		f.Detail = "GOPROXY=" + val + " (from " + source + ") reaches " + public + " directly"
		f.Remediation = "remove proxy.golang.org from GOPROXY; keep only the bodega endpoint and ,off (not ,direct)"
	case direct:
		f.Status = StatusWarn
		f.Detail = "GOPROXY=" + val + " (from " + source + ") reaches direct; Go fetches from upstream VCS instead of bodega"
		f.Remediation = "replace direct with off so cache misses fail loudly instead of bypassing bodega"
	default:
		f.Status = StatusOK
		f.Detail = "GOPROXY=" + val + " (from " + source + "; no fall-through to public upstreams)"
	}
	return f
}

// goSetting is clientconf.GoProxyPolicy under the names this package's rows
// read it by.
type goSetting struct {
	val, source string
	found, dist bool
	// reached and err are clientconf.GoProxyList's answer for val.
	reached []string
	err     error
}

// effectiveGoproxy resolves GOPROXY, and what the go command makes of the
// list, through clientconf.GoEnv: the one policy the CA install reads too.
func effectiveGoproxy(getenv func(string) string, configDir func() (string, error)) goSetting {
	p := clientconf.GoEnv{Getenv: getenv, ConfigDir: configDir}.Proxy()
	return goSetting{val: p.Value, source: p.Source, found: p.Found, dist: p.Dist, reached: p.Proxies, err: p.Err}
}

// scanHit records the first config file that contains a public-upstream
// marker and which marker matched.
type scanHit struct {
	path   string
	marker string
}

// firstHit scans each path in order and returns the first marker that
// appears in its contents. Missing or unreadable files are skipped silently
// — the check is best-effort.
func firstHit(paths, markers []string) scanHit {
	for _, p := range paths {
		data, err := plannedfs.ReadFile(p)
		if err != nil {
			continue
		}
		text := string(data)
		for _, m := range markers {
			if strings.Contains(text, m) {
				return scanHit{path: p, marker: m}
			}
		}
	}
	return scanHit{}
}

// OCIHost is what the container runtime checks read from the host: how a
// runtime's command is found, and the directory the /etc paths sit under,
// "" for the host's own. A test stands in for both.
type OCIHost struct {
	LookPath func(string) (string, error)
	Root     string
	// Home is the home directory of the user whose podman pulls the check
	// judges, and RegistriesConf CONTAINERS_REGISTRIES_CONF, which names
	// the main registries.conf in place of the system one.
	Home           string
	RegistriesConf string
	// Registries is the oci_upstreams names bodega serves, which Docker
	// Engine on the containerd image store reads a hosts.toml for each of.
	Registries []string
	// PackageRoot is the directory the dpkg database is read under, which
	// says whether dockerd and containerd parse the referrers capability.
	// Empty, it is Root: a check pointed at another tree must not judge
	// that tree's files by the packages installed on the machine running it.
	PackageRoot string
	// RegistriesUnread is why the server's registry set could not be read.
	// Set, Docker Hub is all the Docker row judges, and the row says the
	// rest is unchecked rather than certifying a set the server never named.
	RegistriesUnread string
}

const ociRemedy = "bodega doctor --configure oci --apply --url <bodega base URL>"

const applyRewrites = "bodega doctor --configure oci --apply rewrites the file"

// Check reports, for each container runtime on PATH, whether it pulls
// through bodega: Docker's registry-mirrors, containerd's hosts.toml for
// docker.io and the config_path that makes containerd read it, and a
// registries.conf mirror for podman, buildah and CRI-O. base is bodega's
// URL when doctor knows it; with none, any mirror counts, since doctor
// cannot tell bodega's from another. A runtime not on PATH gets no row.
func (t OCIHost) Check(base string) []Finding {
	host := ""
	if u, err := url.Parse(base); err == nil {
		host = u.Host
	}
	var out []Finding
	for _, rt := range []string{clientconf.RuntimeDocker, clientconf.RuntimeContainerd, clientconf.RuntimePodman} {
		present := false
		for _, bin := range clientconf.RuntimeBinaries[rt] {
			if _, err := t.LookPath(bin); err == nil {
				present = true
			}
		}
		if !present {
			continue
		}
		var f Finding
		switch rt {
		case clientconf.RuntimeDocker:
			f = checkDockerMirror(t.Root, host, t.Registries, t.RegistriesUnread, t.referrers(rt))
		case clientconf.RuntimeContainerd:
			f = checkContainerdHostsPlan(t.Root, host, t.Registries, t.RegistriesUnread, t.referrers(rt), t.dockerGuard())
		case clientconf.RuntimePodman:
			f = t.checkRegistriesConf(host)
		}
		f.Check = "oci-" + rt
		if f.IsFinding() && f.Remediation == "" {
			f.Remediation = ociRemedy
		}
		out = append(out, f)
	}
	return out
}

// dockerGuard is the guard dockerd's share of the OCI plan puts on --apply:
// none unless dockerd is on PATH and keeps its images in the containerd
// image store, which is when configure plans its hosts.toml files.
func (t OCIHost) dockerGuard() dockerApplyGuard {
	present := false
	for _, bin := range clientconf.RuntimeBinaries[clientconf.RuntimeDocker] {
		if _, err := t.LookPath(bin); err == nil {
			present = true
		}
	}
	if containerd, err := clientconf.DockerContainerdStore(t.Root); !present || err != nil || !containerd {
		return dockerApplyGuard{}
	}
	registries := t.Registries
	if len(registries) == 0 {
		registries = []string{"docker.io"}
	}
	return dockerGuard(t.Root, registries, t.RegistriesUnread)
}

// referrersRead is what the package database says of whether a runtime's
// hosts.toml parser accepts the referrers capability, and the package
// version it read or why it read none.
type referrersRead struct {
	support clientconf.ReferrersSupport
	what    string
}

func (t OCIHost) referrers(rt string) referrersRead {
	bin, err := t.LookPath(clientconf.RuntimeBinaries[rt][0])
	if err != nil {
		return referrersRead{what: err.Error()}
	}
	root := t.PackageRoot
	if root == "" {
		root = t.Root
	}
	s, what := clientconf.RuntimeReferrers(root, rt, bin)
	return referrersRead{s, what}
}

// noReferrers is what a row adds for the hosts.toml files that send pulls to
// bodega and grant it no referrers: a warning where the client sends
// referrers requests, a note where doctor cannot tell, nothing where the
// client's release has no referrers request to send. fix is how the warning
// says the files get repaired, which depends on whether configure writes them.
func (r referrersRead) noReferrers(client string, files []string, fix string) (warn bool, detail string) {
	if len(files) == 0 {
		return false, ""
	}
	list := strings.Join(files, ", ")
	switch r.support {
	case clientconf.ReferrersParsed:
		return true, "; bodega holds pull and resolve but not referrers in " + list + ", and " + client + " (" + r.what + ") sends a referrers request for every image, so one request per image goes to the registry instead of bodega; " + fix
	case clientconf.ReferrersUnknown:
		return false, "; note: doctor cannot tell whether " + client + " parses the referrers capability (" + r.what + "; containerd 2.2 and Docker 29.1 onward do), so bodega holds pull and resolve only in " + list + ", and if it does, one referrers request per image goes to the registry instead of bodega"
	}
	return false, ""
}

// RunDockerdVersion runs dockerd --version. No doctor check calls it: a
// binary found on PATH is not an admissible reader of where a client
// connects. It is exported for the test that proves the report runs nothing.
func RunDockerdVersion(dockerd string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, dockerd, "--version").Output()
	if err != nil {
		return "", fmt.Errorf("%s --version: %w", dockerd, err)
	}
	return string(out), nil
}

// dockerdLookupNote is on every mirrored dockerd's row. Whether it applies
// turns on dockerd's version, which only running dockerd reports, and doctor
// runs no client to learn where it connects: 26.1.5 (Debian 13) was measured
// asking the resolver for docker.io once per pull and connecting nowhere,
// and 29.1.3 is the earliest measured not to ask.
const dockerdLookupNote = "; note: dockerd before 29.1.3 resolves docker.io on every pull, and no connection follows while the mirror answers, so on a host allowed to reach only bodega the name may be left unresolvable without breaking pulls (doctor does not run dockerd to read its version; dockerd --version reports it)"

// mirrorIsBodega reports whether a mirror URL or location names host, or,
// with no host to compare, whether there is a mirror at all.
func mirrorIsBodega(mirror, host string) bool {
	if host == "" {
		return mirror != ""
	}
	m := strings.TrimPrefix(strings.TrimPrefix(mirror, "https://"), "http://")
	return m == host || strings.HasPrefix(m, host+"/")
}

// checkDockerMirror judges the daemon.json under root as dockerd loads it,
// whole: a file dockerd refuses over any key is one it does not start with,
// so a mirror it names routes nothing. Which image store dockerd keeps
// decides the rest: the containerd store reads a hosts.toml per registry
// under /etc/docker/certs.d, and overlay2 reads registry-mirrors alone,
// which covers Docker Hub.
func checkDockerMirror(root, host string, registries []string, scopeErr string, refs referrersRead) Finding {
	path := filepath.Join(root, clientconf.DockerDaemonPath)
	doc, err := clientconf.LoadDockerDaemonFile(path)
	var unread *fs.PathError
	switch {
	case errors.As(err, &unread):
		return Finding{Status: StatusSkip, Detail: path + " could not be read: " + err.Error(), Remediation: "run doctor as root, which owns " + path}
	case err != nil:
		return Finding{Status: StatusSkip, Detail: "dockerd refuses to load its configuration (" + err.Error() + ") and does not start, so where it pulls from is unchecked", Remediation: "repair what the error names in " + path + "; dockerd --validate repeats it"}
	case doc != nil && doc.StartError != "":
		return Finding{Status: StatusSkip, Detail: "dockerd loads its configuration and exits as it starts (" + doc.StartError + "), so where it pulls from is unchecked", Remediation: "repair what the error names in " + path + "; dockerd --validate does not repeat it, starting dockerd does"}
	}
	if len(registries) == 0 || scopeErr != "" {
		registries = []string{"docker.io"}
	}
	unchecked := ""
	if scopeErr != "" {
		unchecked = "; which registries bodega serves could not be read (" + scopeErr + "), so registries other than Docker Hub are unchecked"
	}
	containerd, err := clientconf.DockerContainerdStore(root)
	if err != nil {
		return Finding{Status: StatusSkip, Detail: "dockerd exits as it starts choosing its image store (" + err.Error() + "), so where it pulls from is unchecked", Remediation: "repair storage-driver or features.containerd-snapshotter in " + path}
	}
	mirror := ""
	var mirrors []string
	if doc != nil {
		mirrors = doc.Mirrors
	}
	for _, m := range mirrors {
		if mirrorIsBodega(m, host) {
			mirror = m
			break
		}
	}
	var hub string
	switch {
	case mirror != "":
		hub = path + " mirrors Docker Hub through " + mirror
	case doc == nil:
		hub = "no " + path + ", so dockerd pulls Docker Hub images from Docker Hub"
	case len(mirrors) == 0:
		hub = path + " sets no registry-mirrors, so dockerd pulls Docker Hub images from Docker Hub"
	default:
		hub = path + " mirrors Docker Hub through " + strings.Join(mirrors, ", ") + ", none of them bodega at " + host + ", so dockerd pulls Docker Hub images from there"
	}
	if containerd {
		lead := hub
		switch {
		case doc == nil:
			lead = "no " + path
		case mirror == "" && len(mirrors) == 0:
			lead = path + " sets no registry-mirrors"
		case mirror == "":
			lead = path + " mirrors Docker Hub through " + strings.Join(mirrors, ", ") + ", none of them bodega at " + host
		}
		// registry-mirrors reaches dockerd's docker.io hosts only where the
		// configuration it selects for docker.io resolves one host.
		if hub := clientconf.ResolveDockerRegistry(root, doc, "docker.io"); mirror != "" && hub.Unread == nil && !hub.Legacy {
			lead += ", which dockerd does not apply: " + hub.Source + " names Docker Hub's hosts itself"
		}
		f := checkDockerHostsFiles(root, host, doc, registries, scopeErr, lead, refs)
		if unchecked != "" {
			f.Detail += unchecked
			if f.Status == StatusOK {
				f.Status, f.Remediation = StatusSkip, "re-run doctor where it reaches bodega at --url with the token it is issued"
			}
		}
		return f
	}
	others := slices.DeleteFunc(slices.Clone(registries), func(r string) bool { return r == "docker.io" })
	scope := "any registry other than Docker Hub"
	if len(others) > 0 {
		scope += " (" + strings.Join(others, ", ") + ")"
	}
	if scopeErr != "" {
		scope += " (which ones bodega serves could not be read: " + scopeErr + ")"
	}
	store := "; dockerd keeps its images in a graphdriver such as overlay2 rather than the containerd image store, so images from " + scope + " pull from their own registry, bypassing bodega. " +
		"The containerd image store (\"features\": {\"containerd-snapshotter\": true} in " + path + ") is what changes that, and switching it hides every image and container the daemon already holds until each compose project or container is pulled and recreated"
	if mirror == "" {
		return Finding{Status: StatusWarn, Detail: hub + "; bypasses bodega's registry" + store}
	}
	return Finding{Status: StatusOK, Detail: hub + store + dockerdLookupNote}
}

// checkDockerHostsFiles judges, for a dockerd on the containerd image store,
// where it pulls each registry from: the configuration it resolves for that
// registry (clientconf.ResolveDockerRegistry), from the directory under
// /etc/docker/certs.d it selects, with registry-mirrors merged in where that
// resolves one host. A registry routes through bodega when its first host
// that may pull is bodega and may resolve too, which is the first request of
// a pull by tag.
func checkDockerHostsFiles(root, host string, doc *clientconf.DockerDaemonFile, registries []string, scopeErr, lead string, refs referrersRead) Finding {
	var routed, bypass, noRefs []string
	mirrored := false
	for _, r := range registries {
		cfg := clientconf.ResolveDockerRegistry(root, doc, r)
		if cfg.Unread != nil {
			return Finding{Status: StatusSkip, Detail: "what dockerd reads for " + r + " under " + filepath.Join(root, clientconf.DockerCertsDir) + " could not be read: " + cfg.Unread.Error(), Remediation: "run doctor as root, which owns " + clientconf.DockerCertsDir}
		}
		if cfg.TLSErr != nil {
			bypass = append(bypass, r+" (dockerd cannot load a certificate "+cfg.Source+" names ("+cfg.TLSErr.Error()+") and resolves no host for it, so every pull of it fails)")
			continue
		}
		var first *clientconf.DockerRegistryHost
		for i, h := range cfg.Hosts {
			if h.Pull {
				first = &cfg.Hosts[i]
				break
			}
		}
		source := cfg.Source
		if cfg.Discarded != nil {
			source += ", in place of a hosts.toml dockerd discards (" + cfg.Discarded.Error() + ")"
		}
		switch {
		case first != nil && mirrorIsBodega(first.Host, host) && first.Resolve:
			routed = append(routed, r)
			mirrored = mirrored || first.Mirror
			if !first.Referrers && !first.Mirror && !slices.Contains(noRefs, cfg.Source) {
				noRefs = append(noRefs, cfg.Source)
			}
		case cfg.Dir == "":
			bypass = append(bypass, r+" (no "+filepath.Join(root, clientconf.DockerCertsDir, r, "hosts.toml")+")")
		case first == nil || first.Implicit || mirrorIsBodega(first.Host, host):
			bypass = append(bypass, r+" ("+source+" names no host at bodega"+inHost(host)+" that may pull and resolve)")
		default:
			bypass = append(bypass, r+" ("+source+" sends pulls to "+cmp.Or(first.Key, first.URL())+" before bodega"+inHost(host)+")")
		}
	}
	detail := lead + "; dockerd keeps its images in the containerd image store and reads " + clientconf.DockerCertsDir + "/<registry>/hosts.toml for every registry"
	if len(routed) > 0 {
		detail += "; " + strings.Join(routed, ", ") + " routed through bodega"
	}
	fix, remedy := applyRewrites, ""
	if g := dockerGuard(root, registries, scopeErr); g.blocked != "" {
		fix = g.blocked
		remedy = "add \"referrers\" to the capabilities of bodega's host in " + strings.Join(noRefs, ", ")
		if len(g.shadows) > 0 {
			remedy += "; or move " + strings.Join(g.shadows, ", ") + " aside and run " + ociRemedy
		}
	}
	warn, refsDetail := refs.noReferrers("dockerd", noRefs, fix)
	detail += refsDetail
	if !warn {
		remedy = ""
	}
	if len(bypass) == 0 {
		if mirrored {
			detail += dockerdLookupNote
		}
		if warn {
			return Finding{Status: StatusWarn, Detail: detail, Remediation: remedy}
		}
		return Finding{Status: StatusOK, Detail: detail}
	}
	return Finding{Status: StatusWarn, Detail: detail + "; " + strings.Join(bypass, "; ") + ": bypasses bodega's registry", Remediation: remedy}
}

// applyReaches reports whether the hosts.toml --configure oci --apply writes
// for registry, at certs/registry, is the one the runtime selects once
// written, given the directory it selects now. Across config_path roots
// containerd reads the first holding a directory for the registry; within a
// root it tries the "_port_" spelling, then the registry as named, then
// _default (HostDirFromRoot), and configure writes only the named spelling.
// So a "_port_" directory beside it, or any directory in an earlier root,
// stays selected however the generated file reads.
func applyReaches(roots []string, certs, registry, selected string) bool {
	at := slices.Index(roots, certs)
	from := slices.Index(roots, filepath.Dir(selected))
	if at < 0 || from < 0 {
		return false
	}
	if from != at {
		return from > at
	}
	base := filepath.Base(selected)
	return base == registry || base == "_default"
}

// splitKept orders files into those --apply replaces and those it leaves
// selected, keeping each list in files' order.
func splitKept(files []string, kept map[string]bool) (written, preserved []string) {
	for _, p := range files {
		if kept[p] {
			preserved = append(preserved, p)
		} else {
			written = append(written, p)
		}
	}
	return written, preserved
}

// dockerApplyGuard is what stops --configure oci --apply writing anything.
// With dockerd on the containerd image store the plan writes a hosts.toml
// under /etc/docker/certs.d for every mirrored registry, and
// DockerHostsShadowed refuses the whole plan, containerd's files included,
// while a "_port_" directory shadows any one of them, whatever that
// directory's own file holds. blocked is why apply writes nothing, or ""
// where it writes; shadows are the directories to move aside, empty where
// doctor could not list them.
type dockerApplyGuard struct {
	blocked string
	shadows []string
}

func dockerGuard(root string, registries []string, scopeErr string) dockerApplyGuard {
	certs := filepath.Join(root, clientconf.DockerCertsDir)
	if scopeErr != "" {
		return dockerApplyGuard{blocked: "whether bodega doctor --configure oci --apply can write is unknown: dockerd's plan covers every registry bodega serves, and which ones could not be read"}
	}
	shadows, err := portShadows(certs, registries)
	switch {
	case err != nil:
		return dockerApplyGuard{blocked: "whether bodega doctor --configure oci --apply can write under " + certs + " could not be read (" + err.Error() + ")"}
	case len(shadows) > 0:
		return dockerApplyGuard{blocked: "bodega doctor --configure oci --apply writes nothing while a \"_port_\" directory dockerd reads ahead of the file it writes exists (" + strings.Join(shadows, ", ") + ")", shadows: shadows}
	}
	return dockerApplyGuard{}
}

// portShadows lists the "_port_" directories under certs that
// HostDirFromRoot selects for a registry ahead of the certs/<registry>
// directory configure writes, each once, in registries' order.
func portShadows(certs string, registries []string) ([]string, error) {
	var dirs []string
	for _, r := range registries {
		dir, err := clientconf.DockerHostDir(certs, r)
		if err != nil {
			return nil, err
		}
		if b := filepath.Base(dir); dir != "" && b != r && b != "_default" && !slices.Contains(dirs, dir) {
			dirs = append(dirs, dir)
		}
	}
	return dirs, nil
}

// containerdRepairOrder is the directory moves and config_path change after
// which --apply leaves every registry in registries reading the file it
// writes under certs, or "" where doctor cannot establish one. Putting certs
// first exposes its own "_port_" directories for every registry an earlier
// root used to answer, so a reorder moves each of them aside too, not only
// those selected now, and is offered only when every mirrored registry is
// known.
func containerdRepairOrder(certs, src string, registries, preserved []string, known bool) string {
	reorder := slices.ContainsFunc(preserved, func(p string) bool { return filepath.Dir(filepath.Dir(p)) != certs })
	var move []string
	if reorder {
		if !known {
			return ""
		}
		shadows, err := portShadows(certs, registries)
		if err != nil {
			return ""
		}
		move = shadows
	} else {
		for _, p := range preserved {
			move = append(move, filepath.Dir(p))
		}
	}
	var steps []string
	if len(move) > 0 {
		steps = append(steps, "move "+strings.Join(move, ", ")+" aside")
	}
	if reorder {
		steps = append(steps, "put "+clientconf.ContainerdCertsDir+" first in config_path in "+src+" (then systemctl restart containerd)")
	}
	return strings.Join(steps, " and ")
}

// checkContainerdHosts judges where containerd's CRI plugin pulls Docker Hub
// from, and, for every registry bodega mirrors, whether the hosts.toml
// containerd selects for it grants bodega the referrers capability.
func checkContainerdHosts(root, host string, registries []string, scopeErr string, refs referrersRead) Finding {
	return checkContainerdHostsPlan(root, host, registries, scopeErr, refs, dockerApplyGuard{})
}

// checkContainerdHostsPlan is checkContainerdHosts where docker is the guard
// dockerd's share of the same OCI plan puts on --apply.
func checkContainerdHostsPlan(root, host string, registries []string, scopeErr string, refs referrersRead, docker dockerApplyGuard) Finding {
	cfgPath := filepath.Join(root, clientconf.ContainerdConfigPath)
	data, err := plannedfs.ReadFile(cfgPath)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return Finding{Status: StatusWarn, Detail: "no " + cfgPath + ", so containerd's CRI plugin has no config_path and reads no hosts.toml; bypasses bodega's registry"}
	case err != nil:
		return Finding{Status: StatusSkip, Detail: cfgPath + " could not be read: " + err.Error(), Remediation: "run doctor as root, which owns " + cfgPath}
	}
	if _, err := clientconf.ReadContainerdConfig(data); err != nil {
		return Finding{Status: StatusSkip, Detail: cfgPath + " is not a config.toml containerd can load, so where containerd pulls from is unchecked: " + err.Error(), Remediation: "repair " + cfgPath + "; containerd refuses to start with it"}
	}
	cfg, err := clientconf.ResolveContainerdConfig(root, clientconf.ContainerdConfigPath, data)
	if err != nil {
		return Finding{Status: StatusSkip, Detail: cfgPath + " is not judged: " + err.Error(), Remediation: "repair or remove the import it names, or set config_path = \"" + clientconf.ContainerdCertsDir + "\" in that file's CRI registry table, then run " + ociRemedy}
	}
	src := filepath.Join(root, cfg.Source)
	switch {
	case cfg.CRIDisabled:
		return Finding{Status: StatusSkip, Detail: cfgPath + " disables the CRI plugin, so nothing here pulls through containerd's registry configuration; the oci-docker row covers dockerd"}
	case cfg.Invalid != "":
		return Finding{Status: StatusSkip, Detail: cfgPath + " is not a configuration containerd can load, so where containerd pulls from is unchecked: " + cfg.Invalid, Remediation: "repair " + cfgPath + " or the import the error names; containerd refuses to start with it"}
	case cfg.ConfigPath == "" && cfg.Legacy != "":
		return Finding{Status: StatusSkip, Detail: cfgPath + " routes CRI pulls through the deprecated " + cfg.Legacy + " rather than config_path, which doctor does not judge",
			Remediation: "move " + cfg.Legacy + " into hosts.toml files under " + clientconf.ContainerdCertsDir + " and remove it, then run " + ociRemedy}
	case cfg.ConfigPath == "":
		return Finding{Status: StatusWarn, Detail: src + " sets no config_path, so containerd's CRI plugin reads no hosts.toml; bypasses bodega's registry"}
	}
	var roots []string
	for _, r := range strings.Split(cfg.ConfigPath, ":") {
		if r != "" {
			roots = append(roots, r)
		}
	}
	// containerd takes the first config_path root holding a directory for
	// the registry (HostDirFromRoot, which DockerHostDir ports) and reads
	// only that one.
	hostDir := func(registry string) (string, error) {
		for _, r := range roots {
			if dir, err := clientconf.DockerHostDir(filepath.Join(root, r), registry); err != nil || dir != "" {
				return dir, err
			}
		}
		return "", nil
	}
	var noRefs []string
	certs := filepath.Join(root, clientconf.ContainerdCertsDir)
	var rootDirs []string
	for _, r := range roots {
		rootDirs = append(rootDirs, filepath.Join(root, r))
	}
	kept := map[string]bool{}
	unchecked := ""
	if scopeErr != "" {
		unchecked = "; which registries bodega serves could not be read (" + scopeErr + "), so registries other than Docker Hub are unchecked"
	}
	if len(registries) == 0 || scopeErr != "" {
		registries = []string{"docker.io"}
	}
	for _, r := range registries {
		if r == "docker.io" {
			continue
		}
		dir, err := hostDir(r)
		if err != nil || dir == "" {
			continue
		}
		if path := filepath.Join(dir, "hosts.toml"); containerdLacksReferrers(path, host) {
			if !slices.Contains(noRefs, path) {
				noRefs = append(noRefs, path)
			}
			kept[path] = kept[path] || !applyReaches(rootDirs, certs, r, dir)
		}
	}
	dir, err := hostDir("docker.io")
	var f Finding
	switch {
	case err != nil:
		f = Finding{Status: StatusSkip, Detail: "what containerd reads for docker.io under config_path " + cfg.ConfigPath + " could not be read: " + err.Error(), Remediation: "run doctor as root, which owns " + clientconf.ContainerdCertsDir}
	case dir == "":
		f = Finding{Status: StatusWarn, Detail: "config_path in " + src + " names " + cfg.ConfigPath + ", which holds no docker.io or _default directory, so containerd pulls Docker Hub images from Docker Hub; bypasses bodega's registry"}
		if !slices.Contains(roots, clientconf.ContainerdCertsDir) {
			f.Remediation = "add " + clientconf.ContainerdCertsDir + " to config_path in " + src + " (config_path = \"" + cfg.ConfigPath + ":" + clientconf.ContainerdCertsDir + "\"), run " + ociRemedy + ", then systemctl restart containerd"
		}
	default:
		path := filepath.Join(dir, "hosts.toml")
		f = judgeContainerdHosts(path, host)
		if f.IsFinding() && filepath.Dir(dir) != certs {
			f.Remediation = "containerd reads " + dir + ", the first config_path root with a directory for docker.io; name bodega in its hosts.toml, or put " + clientconf.ContainerdCertsDir + " first in config_path in " + src + " and systemctl restart containerd"
		}
		if f.Status == StatusOK && containerdLacksReferrers(path, host) {
			if !slices.Contains(noRefs, path) {
				noRefs = append([]string{path}, noRefs...)
			}
			kept[path] = kept[path] || !applyReaches(rootDirs, certs, "docker.io", dir)
		}
	}
	written, preserved := splitKept(noRefs, kept)
	fix := applyRewrites
	switch {
	case docker.blocked != "":
		fix = docker.blocked
	case len(preserved) > 0:
		fix = "bodega doctor --configure oci --apply does not rewrite " + strings.Join(preserved, ", ") + ", which containerd reads ahead of the file configure writes"
		if len(written) > 0 {
			fix += "; it rewrites " + strings.Join(written, ", ")
		}
	}
	wasFinding := f.IsFinding()
	warn, detail := refs.noReferrers("containerd", noRefs, fix)
	f.Detail += detail + unchecked
	if warn && f.Status == StatusOK {
		f.Status = StatusWarn
	}
	var edit string
	switch {
	case !warn:
	case docker.blocked != "":
		edit = "add \"referrers\" to the capabilities of bodega's host in " + strings.Join(noRefs, ", ")
		if len(docker.shadows) > 0 && len(preserved) == 0 {
			edit += ", or move " + strings.Join(docker.shadows, ", ") + " aside and run " + ociRemedy
		}
	case len(preserved) > 0:
		edit = "add \"referrers\" to the capabilities of bodega's host in " + strings.Join(preserved, ", ")
		if seq := containerdRepairOrder(certs, src, registries, preserved, scopeErr == ""); seq != "" {
			edit += ", or " + seq + " and run " + ociRemedy
		}
	}
	if edit != "" {
		switch {
		case f.Remediation != "":
			f.Remediation += "; and " + edit
		case wasFinding || (len(written) > 0 && docker.blocked == ""):
			f.Remediation = ociRemedy + "; and " + edit
		default:
			f.Remediation = edit
		}
	}
	return f
}

// judgeContainerdHosts reads the hosts.toml containerd uses for docker.io,
// loaded whole as containerd loads it. containerd tries its hosts in file
// order and the upstream server last, so bodega must be the first host that
// may pull. A file containerd discards routes nothing: containerd falls back
// to Docker Hub, whatever host the text names.
func judgeContainerdHosts(path, host string) Finding {
	doc, err := clientconf.LoadContainerdHostsFile(path)
	var unread *fs.PathError
	switch {
	case errors.As(err, &unread):
		return Finding{Status: StatusSkip, Detail: path + " could not be read: " + err.Error(), Remediation: "run doctor as root, or repair what the error names"}
	case err != nil:
		return Finding{Status: StatusWarn, Detail: "containerd discards its registry configuration (" + err.Error() + ") and pulls Docker Hub images from Docker Hub; bypasses bodega's registry",
			Remediation: "fix the field the error names in " + path + " so containerd loads the file; its log repeats the error at each pull"}
	case doc == nil:
		return Finding{Status: StatusWarn, Detail: "no " + path + ", so containerd pulls Docker Hub images from Docker Hub; bypasses bodega's registry"}
	}
	for _, h := range doc.Hosts {
		if h.Server || !h.Pull {
			continue
		}
		if !mirrorIsBodega(h.Key, host) {
			return Finding{Status: StatusWarn, Detail: path + " sends containerd's Docker Hub pulls to " + h.Key + " before bodega" + inHost(host) + "; bypasses bodega's registry"}
		}
		return Finding{Status: StatusOK, Detail: path + " sends containerd's Docker Hub pulls to " + h.Key}
	}
	return Finding{Status: StatusWarn, Detail: path + " names no host at bodega" + inHost(host) + ", so containerd pulls Docker Hub images from Docker Hub; bypasses bodega's registry"}
}

// containerdLacksReferrers reports whether the hosts.toml at path, loaded as
// containerd loads it, sends pulls first to bodega, which may resolve but not
// fetch referrers, so containerd sends each referrers request past bodega.
// A file that is missing, unreadable or discarded routes no pull to bodega
// and so loses no referrers request to the registry that a rewrite would win.
func containerdLacksReferrers(path, host string) bool {
	doc, err := clientconf.LoadContainerdHostsFile(path)
	if err != nil || doc == nil {
		return false
	}
	for _, h := range doc.Hosts {
		if h.Server || !h.Pull {
			continue
		}
		return mirrorIsBodega(h.Key, host) && h.Resolve && !h.Referrers
	}
	return false
}

// containersRegistry is the part of a containers-registries.conf(5)
// [[registry]] table that decides where a tag pull goes.
type containersRegistry struct {
	Prefix             string `toml:"prefix"`
	Location           string `toml:"location"`
	MirrorByDigestOnly bool   `toml:"mirror-by-digest-only"`
	Mirrors            []struct {
		Location       string `toml:"location"`
		PullFromMirror string `toml:"pull-from-mirror"`
	} `toml:"mirror"`
	source string
}

// registriesConfFiles lists the files podman, buildah and CRI-O read, in the
// order they apply, per containers-registries.conf.d(5): the main file, then
// the system drop-ins, then the user's. A user's own registries.conf
// replaces the main file and every system file with it.
func (t OCIHost) registriesConfFiles() []string {
	userDir := ""
	if t.Home != "" {
		userDir = filepath.Join(t.Home, ".config/containers/registries.conf.d")
		if user := filepath.Join(t.Home, ".config/containers/registries.conf"); t.RegistriesConf == "" {
			if _, err := plannedfs.Stat(user); err == nil {
				drop, _ := plannedfs.Glob(filepath.Join(userDir, "*.conf"))
				return append([]string{user}, drop...)
			}
		}
	}
	main := filepath.Join(t.Root, "/etc/containers/registries.conf")
	if t.RegistriesConf != "" {
		main = t.RegistriesConf
	}
	files := []string{main}
	drop, _ := plannedfs.Glob(filepath.Join(t.Root, filepath.Dir(clientconf.RegistriesConfDropIn), "*.conf"))
	files = append(files, drop...)
	if userDir != "" {
		drop, _ = plannedfs.Glob(filepath.Join(userDir, "*.conf"))
		files = append(files, drop...)
	}
	return files
}

// checkRegistriesConf resolves the [[registry]] tables the way the runtimes
// do (a later file replaces a table with the same prefix whole, the first
// one in a file wins inside it) and judges every table a docker.io pull can
// match, since the longest matching prefix is the one used. A table for
// docker.io itself must be among them.
func (t OCIHost) checkRegistriesConf(host string) Finding {
	effective := map[string]containersRegistry{}
	files := t.registriesConfFiles()
	for i, path := range files {
		data, err := plannedfs.ReadFile(path)
		switch {
		case i == 0 && errors.Is(err, fs.ErrNotExist):
			continue
		case err != nil:
			return Finding{Status: StatusSkip, Detail: path + " could not be read: " + err.Error(), Remediation: "run doctor as the user whose pulls it judges, or as root for " + filepath.Dir(clientconf.RegistriesConfDropIn)}
		}
		var doc struct {
			Registries []containersRegistry `toml:"registry"`
			V1         map[string]any       `toml:"registries"`
		}
		if _, err := toml.Decode(string(data), &doc); err != nil {
			return Finding{Status: StatusSkip, Detail: path + " is not TOML podman can load: " + err.Error(), Remediation: "repair " + path + "; podman refuses to pull while it stands"}
		}
		if doc.V1 != nil {
			return Finding{Status: StatusSkip, Detail: path + " uses the version 1 [registries.*] format, which doctor does not judge", Remediation: "rewrite " + path + " as [[registry]] tables, then run " + ociRemedy}
		}
		seen := map[string]bool{}
		for _, r := range doc.Registries {
			if r.Prefix == "" {
				r.Prefix = r.Location
			}
			if seen[r.Prefix] {
				continue
			}
			seen[r.Prefix] = true
			r.source = path
			effective[r.Prefix] = r
		}
	}
	var prefixes []string
	for p := range effective {
		if p == "docker.io" || strings.HasPrefix(p, "docker.io/") {
			prefixes = append(prefixes, p)
		}
	}
	sort.Strings(prefixes)
	if len(prefixes) == 0 {
		return Finding{Status: StatusWarn, Detail: "no registries.conf podman reads (" + strings.Join(files, ", ") + ") defines docker.io, so podman, buildah and CRI-O pull Docker Hub images from Docker Hub; bypasses bodega's registry"}
	}
	dropIn := filepath.Join(t.Root, clientconf.RegistriesConfDropIn)
	// A table applies only to the names its prefix matches, so only one for
	// docker.io itself covers every Docker Hub repository; narrower ones
	// are overrides inside it.
	whole, ok := effective["docker.io"]
	if !ok {
		return Finding{Status: StatusWarn, Detail: "the registries.conf files podman reads define only " + strings.Join(prefixes, ", ") + " and no table for docker.io itself, so podman, buildah and CRI-O pull every other Docker Hub repository from Docker Hub; bypasses bodega's registry"}
	}
	for _, p := range prefixes {
		r := effective[p]
		first := r.tagMirror()
		if mirrorIsBodega(first, host) {
			continue
		}
		via := "with no mirror a tag pull uses"
		if first != "" {
			via = "with " + first + " as its first mirror"
		}
		f := Finding{Status: StatusWarn, Detail: r.source + " defines " + p + " " + via + ", not bodega" + inHost(host) + ", and podman, buildah and CRI-O read it in place of any earlier table for " + p + "; bypasses bodega's registry"}
		if r.source != dropIn {
			f.Remediation = "edit or remove the [[registry]] for " + p + " in " + r.source + ", which overrides " + dropIn + ", then run " + ociRemedy
		}
		return f
	}
	return Finding{Status: StatusOK, Detail: whole.source + " mirrors " + whole.Prefix + " through " + whole.tagMirror()}
}

// tagMirror is the first mirror a tag pull tries, "" when none may serve
// one: mirror-by-digest-only and pull-from-mirror = "digest-only" each keep
// a tag pull on the registry itself.
func (r containersRegistry) tagMirror() string {
	for _, m := range r.Mirrors {
		if !r.MirrorByDigestOnly && m.PullFromMirror != "digest-only" {
			return m.Location
		}
	}
	return ""
}

func inHost(host string) string {
	if host == "" {
		return ""
	}
	return " (" + host + ")"
}

// RpmHost is what the dnf check reads, so a test can stand in for each: how
// to find dnf, dnf's main configuration file, and the directories dnf reads
// .repo files from when that file sets no reposdir.
type RpmHost struct {
	LookPath func(string) (string, error)
	MainConf string
	Dirs     []string
}

const rpmRemedy = "bodega doctor --configure rpm --apply --url <bodega base URL>"

// Check reports every enabled dnf repository that fetches from anywhere but
// bodega's /rpm/ route. With no base it cannot tell bodega's repositories
// from others, so it names the ones it could not place rather than passing
// them. ok is false on a host with no dnf, which gets no row.
func (t RpmHost) Check(base string) (f Finding, ok bool) {
	if _, err := t.LookPath("dnf"); err != nil {
		return Finding{}, false
	}
	f.Check = "dnf-repos"
	conf, err := clientconf.ReadDnfConfig(t.MainConf, t.Dirs)
	if err != nil {
		f.Status, f.Detail = StatusSkip, err.Error()
		f.Remediation = "run doctor as root, or repair the file named"
		return f, true
	}
	around, unverified := clientconf.RpmBypasses(conf.Repos, base)
	const noBase = "with no bodega URL to compare against, these may or may not be bodega's"
	switch {
	case len(around) == 0 && len(unverified) == 0:
		f.Status, f.Detail = StatusOK, "every enabled dnf repository fetches through bodega"
	case len(around) == 0:
		f.Status = StatusSkip
		f.Detail = fmt.Sprintf("%s (%d): %s", noBase, len(unverified), describeYumRepos(unverified))
		f.Remediation = "pass --url <bodega base URL>, or set public_url in the config file"
	default:
		f.Status = StatusWarn
		f.Detail = fmt.Sprintf("enabled dnf repositories fetching around bodega (%d): %s; bypasses bodega's rpm proxy",
			len(around), describeYumRepos(around))
		if len(unverified) > 0 {
			f.Detail += fmt.Sprintf("; %s (%d): %s", noBase, len(unverified), describeYumRepos(unverified))
		}
		f.Remediation = rpmRemedy + "; a repository bodega does not serve is disabled with dnf config-manager --set-disabled <id>"
	}
	// A skipped file is a warning even when everything dnf loads passes: dnf
	// warns about it on every run, and the repositories in it come back,
	// unchecked, the moment someone repairs it.
	if len(conf.Skipped) > 0 {
		skipped := make([]string, len(conf.Skipped))
		files := make([]string, len(conf.Skipped))
		for i, s := range conf.Skipped {
			skipped[i] = fmt.Sprintf("%s (%v)", s.File, s.Err)
			files[i] = s.File
		}
		detail := fmt.Sprintf("dnf skips %d malformed .repo file(s), so no repository in them is loaded or checked: %s",
			len(skipped), strings.Join(skipped, ", "))
		fix := "repair or remove " + strings.Join(files, ", ") + ", then re-run doctor"
		switch {
		case f.Status == StatusWarn:
			f.Detail, f.Remediation = f.Detail+"; "+detail, f.Remediation+"; "+fix
		case f.Remediation != "":
			f.Detail, f.Remediation = detail+"; "+f.Detail, fix+"; "+f.Remediation
		default:
			f.Detail, f.Remediation = detail+"; "+f.Detail, fix
		}
		f.Status = StatusWarn
	}
	return f, true
}

func describeYumRepos(repos []clientconf.YumRepo) string {
	parts := make([]string, len(repos))
	for i, r := range repos {
		where := "no baseurl"
		if len(r.URLs) > 0 {
			where = strings.Join(r.URLs, " ")
		}
		parts[i] = fmt.Sprintf("%s (%s: %s)", r.ID, filepath.Base(r.File), where)
	}
	return strings.Join(parts, ", ")
}
