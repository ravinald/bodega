// Package clientconf renders the configuration each package client reads to
// reach a bodega instance: the file's content, and where that file lives on
// each operating system a client runs.
//
// One renderer, for the reason internal/aptsources and internal/pkgrepos are
// one renderer each. The TUI built its client lines in Go and the web page
// built them again in JavaScript, and the two copies drifted together away
// from everything else: both appended a direct fallback to GOPROXY, which
// doctor flags as a bypass, and a [registries.bodega] cargo table that names a
// registry without redirecting crates.io to it. apt and FreeBSD pkg delegate
// to their own packages here rather than being rendered twice.
package clientconf

import (
	"fmt"
	"net/url"
	"slices"
	"sort"
	"strconv"
	"strings"

	"github.com/ravinald/bodega/internal/aptsources"
	"github.com/ravinald/bodega/internal/config"
	"github.com/ravinald/bodega/internal/manifest"
	"github.com/ravinald/bodega/internal/pkgrepos"
)

// Operating systems a path is given for. A client of bodega runs on one of
// these, and each is a GOOS value so a caller can index by runtime.GOOS.
const (
	OSLinux   = "linux"
	OSFreeBSD = "freebsd"
	OSDarwin  = "darwin"
)

// File is one client configuration file.
//
// Paths maps an operating system to where the file belongs there, and holds
// only the systems the client runs on: apt has no darwin path, make.conf has
// only a freebsd one. A download link (a binary, a stored git bundle) is no
// file at all, so its Paths is empty and Content is the URL.
type File struct {
	System string `json:"system"`

	// Label names what Content is, for the row a pane shows it in. Most of
	// these are not URLs, and a row reading "Package URL" over a TOML table
	// sends an operator looking for something to curl.
	Label string `json:"label"`

	// Scope says which variant of a package this file configures, when a
	// package has several: the apt suite, the FreeBSD ABI, the git ref, the
	// filename the read API publishes for a binary entry. Empty when the file
	// is the same for every version.
	Scope string `json:"scope,omitempty"`

	Paths   map[string]string `json:"paths,omitempty"`
	Content string            `json:"content"`

	// Notes are the consequences of the form Content took, which an operator
	// has to read before installing it: apt's trust option, a placeholder
	// host standing in for an unset public_url.
	Notes []string `json:"notes,omitempty"`
}

// Path returns where the file belongs on goos, or "" when this client does
// not run there.
func (f File) Path(goos string) string { return f.Paths[goos] }

// everywhere is a Paths map naming one path for every client OS.
func everywhere(p string) map[string]string {
	return map[string]string{OSLinux: p, OSFreeBSD: p, OSDarwin: p}
}

// GoProxy is the GOPROXY value for base, with no direct entry after it: that
// fallback sends a module bodega does not hold straight to its VCS host,
// which is the bypass doctor's goproxy-env check exists to report.
func GoProxy(base string) string { return strings.TrimRight(base, "/") + "/go" }

// Pip renders pip's global index-url, and a trusted-host naming the index's
// host when the base is plaintext: pip ignores an http index whose host is
// not trusted and reports "no matching distribution", so a pip.conf without
// it installs nothing. The host is written without its port, because pip
// matches a bare trusted-host against an index on any port, and without IPv6
// brackets, which is the form pip prints in its own --trusted-host hint.
//
// /etc/pip.conf on FreeBSD too. pip's global search there is
// /etc/xdg/pip/pip.conf, /etc/pip.conf and sys.prefix/pip.conf, measured with
// `pip config debug` from py312-pip 23.3.2 on 15.1-RELEASE; nothing reads
// /usr/local/etc/pip.conf, so a file written there by the ports convention is
// silently ignored.
func Pip(base string) File {
	return File{
		System: manifest.TypePypi,
		Label:  "pip.conf",
		Paths: map[string]string{
			OSLinux:   "/etc/pip.conf",
			OSFreeBSD: "/etc/pip.conf",
			OSDarwin:  "/Library/Application Support/pip/pip.conf",
		},
		Content: fmt.Sprintf("[global]\nindex-url = %s/pypi/simple/\n", trim(base)) + pipTrustedHost(base),
	}
}

func pipTrustedHost(base string) string {
	u, err := url.Parse(base)
	if err != nil || u.Scheme != "http" || u.Hostname() == "" {
		return ""
	}
	return "trusted-host = " + u.Hostname() + "\n"
}

// Npm renders the registry line of a user .npmrc, the file `bodega doctor
// --write-credentials` writes the path-scoped token into. The trailing slash
// is what makes the registry match that token's //host/npm/ key.
//
// node-gyp's mirror is not set here. npm forwards an unknown .npmrc key such
// as disturl to node-gyp only as npm_config_disturl, warns "Unknown user
// config" on every command it runs, and says its next major version stops
// forwarding it, at which point node-gyp falls back to nodejs.org with no
// error. NodeMirror sets the variable node-gyp reads itself instead. When a
// nodejs.org namespace exists but is not open, the file carries a note
// saying why no NodeMirror file accompanies it.
func Npm(base string, binaryUpstreams map[string]config.BinaryUpstream) File {
	f := File{
		System:  manifest.TypeNpm,
		Label:   ".npmrc",
		Paths:   everywhere("~/.npmrc"),
		Content: fmt.Sprintf("registry=%s/npm/\n", trim(base)),
	}
	if ns := NodeDistNamespace(binaryUpstreams); ns != "" && binaryUpstreams[ns].Mode != config.UpstreamModeOpen {
		f.Notes = append(f.Notes, fmt.Sprintf(
			"node-gyp is left pointing at nodejs.org: binary_upstreams[%q] is in catalog mode, so it would answer 404 for every Node header tarball no manifest entry names and fail native builds. Set \"mode\": \"open\" on it to route node-gyp through bodega", ns))
	}
	return f
}

// Where NodeMirror's file goes. The profile.d script is read by every login
// shell on the host; environment.d is read by the user's systemd manager and
// the sessions it starts. Neither reaches a system service.
const (
	NodeMirrorSystemPath = "/etc/profile.d/bodega-node.sh"
	NodeMirrorUserPath   = "~/.config/environment.d/60-bodega-node.conf"
)

// NodeMirror renders the file that sets NODEJS_ORG_MIRROR, which node-gyp
// reads in place of https://nodejs.org/dist when it fetches Node's headers
// and SHASUMS256.txt for a native build. Without it a host locked to bodega
// still reaches nodejs.org the first time a package compiles an addon.
//
// system selects the profile.d script, for a run as root, over the user's
// environment.d file. The user form has no FreeBSD path, since nothing there
// reads environment.d. Content is empty unless a nodejs.org namespace exists
// in open mode: under catalog it answers only paths a manifest names, and
// node-gyp asks for the headers of whatever Node version runs the build.
func NodeMirror(base string, binaryUpstreams map[string]config.BinaryUpstream, system bool) File {
	f := File{System: manifest.TypeNpm, Label: "node-gyp mirror"}
	if system {
		f.Paths = map[string]string{OSLinux: NodeMirrorSystemPath, OSFreeBSD: NodeMirrorSystemPath}
	} else {
		f.Paths = map[string]string{OSLinux: NodeMirrorUserPath}
	}
	ns := NodeDistNamespace(binaryUpstreams)
	if ns == "" || binaryUpstreams[ns].Mode != config.UpstreamModeOpen {
		return f
	}
	mirror := fmt.Sprintf("%s/binaries/%s/dist", trim(base), ns)
	if system {
		f.Content = "export NODEJS_ORG_MIRROR=" + shellQuote(mirror) + "\n"
	} else {
		f.Content = "NODEJS_ORG_MIRROR=" + mirror + "\n"
	}
	return f
}

// shellQuote single-quotes s for sh, so a profile script sourced by every
// login shell runs no part of a URL as code.
func shellQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

// NodeDistNamespace is the binary_upstreams namespace whose upstream is
// https://nodejs.org/, or "" when there is none. Two such namespaces resolve
// to the first in sorted order, so two renders of one config agree.
func NodeDistNamespace(binaryUpstreams map[string]config.BinaryUpstream) string {
	var found []string
	for ns, up := range binaryUpstreams {
		u, err := url.Parse(up.URL)
		if err != nil || u.Scheme != "https" || !strings.EqualFold(u.Host, "nodejs.org") || strings.Trim(u.Path, "/") != "" {
			continue
		}
		found = append(found, ns)
	}
	if len(found) == 0 {
		return ""
	}
	sort.Strings(found)
	return found[0]
}

// Cargo renders the source replacement that redirects crates.io to bodega's
// sparse index. A [registries.bodega] table alone names a second registry
// and leaves every crates.io dependency fetching from crates.io.
func Cargo(base string) File {
	return File{
		System: manifest.TypeCargo,
		Label:  "Cargo config",
		Paths:  everywhere("~/.cargo/config.toml"),
		Content: fmt.Sprintf("[source.crates-io]\nreplace-with = \"bodega\"\n\n[source.bodega]\nregistry = \"sparse+%s/cargo/\"\n",
			trim(base)),
	}
}

// Rubygems renders the two files that send gem and Bundler to bodega's
// registry. ~/.gemrc replaces gem's source list outright, since a list that
// kept rubygems.org beside bodega would let a miss here go straight there.
// Bundler reads the source a Gemfile names rather than gem's list, so the
// mirror setting rewrites https://rubygems.org to bodega without editing any
// Gemfile.
func Rubygems(base string) []File {
	root := trim(base) + "/rubygems/"
	return []File{
		{
			System:  manifest.TypeRubygems,
			Label:   "gem sources",
			Paths:   everywhere("~/.gemrc"),
			Content: fmt.Sprintf("---\n:sources:\n- %s\n", root),
		},
		{
			System:  manifest.TypeRubygems,
			Label:   "Bundler mirror",
			Paths:   everywhere("~/.bundle/config"),
			Content: fmt.Sprintf("---\nBUNDLE_MIRROR__HTTPS://RUBYGEMS__ORG/: %q\n", root),
		},
	}
}

// Gomod renders the go env file `go env -w` writes, which the toolchain reads
// on every invocation, so no shell profile has to export anything.
func Gomod(base string) File {
	return File{
		System: manifest.TypeGomod,
		Label:  "Go env",
		Paths: map[string]string{
			OSLinux:   "~/.config/go/env",
			OSFreeBSD: "~/.config/go/env",
			OSDarwin:  "~/Library/Application Support/go/env",
		},
		Content: "GOPROXY=" + GoProxy(base) + "\n",
	}
}

// Helm renders a whole repositories.yaml registering bodega, at the path helm
// uses when neither HELM_REPOSITORY_CONFIG nor XDG_CONFIG_HOME is set. helm
// unmarshals the file into a struct, so the entry alone is not a file it
// reads: `helm repo list` over a bare sequence reports no repositories.
func Helm(base string) File {
	return File{
		System: manifest.TypeHelm,
		Label:  "repositories.yaml",
		Paths: map[string]string{
			OSLinux:   "~/.config/helm/repositories.yaml",
			OSFreeBSD: "~/.config/helm/repositories.yaml",
			OSDarwin:  "~/Library/Preferences/helm/repositories.yaml",
		},
		Content: HelmDocument(HelmRepository(base)),
	}
}

// HelmRepository renders bodega's item in the repositories list. extra are
// further keys of the same item, one "key: value" each, which is how `bodega
// doctor --write-credentials` attaches the credential without a second copy
// of the name and URL.
func HelmRepository(base string, extra ...string) string {
	var sb strings.Builder
	fmt.Fprintf(&sb, "- name: bodega\n  url: %s/helm\n", trim(base))
	for _, kv := range extra {
		sb.WriteString("  " + kv + "\n")
	}
	return sb.String()
}

// HelmDocument wraps repository items in the keys helm's parser requires
// around them. The zero timestamp keeps two renders byte-identical; helm
// rewrites it on its own next write.
func HelmDocument(repositories string) string {
	return "apiVersion: \"\"\ngenerated: \"0001-01-01T00:00:00Z\"\nrepositories:\n" + repositories
}

// OCI renders the files a pane shows for pointing a container runtime at
// bodega: Docker Engine's daemon.json, which mirrors Docker Hub alone under
// the overlay2 image store, and containerd's hosts.toml for docker.io, the
// format Docker Engine on the containerd image store also reads, for every
// registry, from /etc/docker/certs.d. `bodega doctor --configure oci`
// installs the full set OCIClient renders, one hosts.toml per registry the
// server's oci_upstreams names, under each runtime that reads one.
func OCI(base string) []File {
	daemon := DockerDaemon(base, nil)
	daemon.Paths = map[string]string{OSLinux: DockerDaemonPath, OSDarwin: DockerDesktopDaemonPath}
	containerd := ContainerdHosts(base, "docker.io", "https://registry-1.docker.io")
	containerd.Notes = append(ContainerdConfig(base).Notes,
		"Copy the file to certs.d/ghcr.io/ and certs.d/quay.io/ with server set to that registry; containerd names the registry to bodega with ?ns=")
	return []File{daemon, containerd}
}

// Rpm renders /etc/yum.repos.d/bodega.repo with one section per repository
// bodega serves, sorted so two renders of one config are byte-identical. dnf
// checks bodega's signature over repomd.xml and the vendor's over each
// package, so both checks are on and the vendor's key has to be named beside
// bodega's. A server naming no repository renders the URL form as a comment,
// which dnf reads as a file with no repositories in it.
func Rpm(base string, repos []string) File {
	b := trim(base)
	var sb strings.Builder
	if len(repos) == 0 {
		fmt.Fprintf(&sb, "# rpm_upstreams on this server names no repository yet. Each one it names is served at\n# baseurl=%s/rpm/<name>/$releasever/$basearch/\n", b)
	}
	for _, name := range slices.Sorted(slices.Values(repos)) {
		fmt.Fprintf(&sb, "[bodega-%s]\nname=bodega %s\nbaseurl=%s/rpm/%s/$releasever/$basearch/\nenabled=1\ngpgcheck=1\nrepo_gpgcheck=1\ngpgkey=%s/rpm/bodega.gpg\n\n",
			name, name, b, name, b)
	}
	return File{
		System:  manifest.TypeRpm,
		Label:   "dnf repositories",
		Paths:   map[string]string{OSLinux: "/etc/yum.repos.d/bodega.repo"},
		Content: strings.TrimSuffix(sb.String(), "\n"),
		Notes: []string{
			"Append the vendor's key file to each gpgkey line (e.g. file:///etc/pki/rpm-gpg/RPM-GPG-KEY-Rocky-9): packages keep the vendor's signature, and gpgcheck verifies it",
			"Disable the vendor repositories these replace, e.g. dnf config-manager --set-disabled baseos appstream",
		},
	}
}

// Git renders one url.<base>/git/<namespace>/.insteadOf per git_upstreams
// entry, sorted by namespace so two renders of one config are byte-identical.
// A clone of the upstream URL is then rewritten onto bodega's smart-HTTP
// route with nothing else in the client changed. Content is empty when no
// namespace is configured: there is no route to rewrite onto.
func Git(base string, upstreams map[string]config.GitUpstream) File {
	names := make([]string, 0, len(upstreams))
	for ns := range upstreams {
		names = append(names, ns)
	}
	sort.Strings(names)
	var sb strings.Builder
	for _, ns := range names {
		fmt.Fprintf(&sb, "[url \"%s/git/%s/\"]\n\tinsteadOf = %s\n", trim(base), ns, upstreams[ns].URL)
	}
	return File{
		System:  manifest.TypeGit,
		Label:   "Git config",
		Paths:   everywhere("~/.gitconfig"),
		Content: sb.String(),
	}
}

// DistfilesCheckPath is where the client check fetched from
// /distfiles/@environment.mk is installed, and what MakeConf includes.
const DistfilesCheckPath = "/usr/local/etc/bodega-distfiles.mk"

// MakeConf renders the ports distfiles sites. Both, because MASTER_SITE_BACKUP
// defaults to distcache.FreeBSD.org and is the last site do-fetch.sh tries.
// The .include is last so the check sees every assignment above it.
func MakeConf(base string) File {
	site := trim(base) + "/distfiles/@${BODEGA_DISTFILES_ENV}/${DIST_SUBDIR}/"
	return File{
		System: manifest.TypeDistfiles,
		Label:  "make.conf",
		Paths:  map[string]string{OSFreeBSD: "/etc/make.conf"},
		Content: "MASTER_SITE_OVERRIDE?= " + site + "\n" +
			"MASTER_SITE_BACKUP?= " + site + "\n" +
			".include \"" + DistfilesCheckPath + "\"\n",
	}
}

// AptSourcesPath is where a client installs the deb822 stanza, and
// AptSourcesListPath where it installs the one-line form instead. A host holds
// one of the two: the other names the same suites, and apt reading both warns
// that each is configured twice.
const (
	AptSourcesPath     = "/etc/apt/sources.list.d/bodega.sources"
	AptSourcesListPath = "/etc/apt/sources.list.d/bodega.list"
)

// Apt wraps a stanza aptsources rendered, with its notes. The caller renders
// it because only the caller knows the suite, the signing state and whether
// the codename is mirrored.
func Apt(src aptsources.Sources) File {
	return File{
		System:  manifest.TypeApt,
		Label:   "Sources",
		Scope:   src.Suite,
		Paths:   map[string]string{OSLinux: AptSourcesPath},
		Content: src.Deb822 + "\n",
		Notes:   src.Notes,
	}
}

// AptList is Apt in the one-line form, for an Ubuntu release whose upgrader
// rewrites no deb822 file. Only a stanza that names no trust is valid there:
// that upgrader's python3-apt reads a bracketed option as an invalid entry,
// and its closing migration to deb822 deletes the file holding it.
func AptList(src aptsources.Sources) File {
	f := Apt(src)
	f.Paths = map[string]string{OSLinux: AptSourcesListPath}
	f.Content = src.OneLine + "\n"
	return f
}

// AptArchiveKeyPath is where a client installs a vendor archive's key, and
// what that archive's Signed-By: names. key is the apt_upstreams key, a bare
// codename or {archive}/{codename}; the slash becomes an underscore, which no
// codename carries, so two keys never share a file.
func AptArchiveKeyPath(key string) string {
	return "/etc/apt/keyrings/bodega-" + aptArchiveFileStem(key) + ".asc"
}

// AptArchiveSourcesPath is where a client installs a vendor archive's stanza,
// beside AptSourcesPath rather than in it, so configuring one archive never
// rewrites the host's distribution stanza.
func AptArchiveSourcesPath(key string) string {
	return "/etc/apt/sources.list.d/bodega-" + aptArchiveFileStem(key) + ".sources"
}

func aptArchiveFileStem(key string) string {
	return strings.ReplaceAll(key, "/", "_")
}

// AptArchive renders the stanza for a vendor archive bodega mirrors as
// codename. Signed-By: names the vendor's own key, because a mirrored
// codename forwards the upstream InRelease unchanged and no stock keyring
// carries a vendor's key.
func AptArchive(base, codename string, components []string) File {
	return AptArchiveIn(base, "", codename, components)
}

// AptArchiveIn is AptArchive for the apt_upstreams key in the named archive
// archive, whose URIs: is that archive's root, {base}/apt/{archive}/. ""
// is the default archive at {base}/apt/. A key {archive}/{codename} puts its
// codename on Suites: and keeps the key in the file names, so a vendor's
// noble and the distribution's are two stanzas, each with its own Signed-By:.
func AptArchiveIn(base, archive, key string, components []string) File {
	root := trim(base) + "/apt/"
	if archive != "" {
		root += archive + "/"
	}
	codename := key
	if _, c, ok := strings.Cut(key, "/"); ok {
		codename = c
	}
	stanza := strings.Join([]string{
		"Types: deb",
		"URIs: " + root,
		"Suites: " + codename,
		"Components: " + strings.Join(aptsources.MirroredComponentList(components), " "),
		"Signed-By: " + AptArchiveKeyPath(key),
	}, "\n")
	return File{
		System:  manifest.TypeApt,
		Label:   "Vendor archive sources",
		Scope:   key,
		Paths:   map[string]string{OSLinux: AptArchiveSourcesPath(key)},
		Content: stanza + "\n",
	}
}

// FreeBSD wraps a repository file pkgrepos rendered, overrides included.
func FreeBSD(repo pkgrepos.Repo) File {
	return File{
		System:  manifest.TypeFreeBSD,
		Label:   "Repository conf",
		Scope:   repo.ABI,
		Paths:   map[string]string{OSFreeBSD: pkgrepos.ClientConfPath},
		Content: repo.Conf,
	}
}

// BinaryLink is one binary entry's path under /binaries/, as
// manifest.BinaryLinkName resolves it. Filename is the name the read API
// publishes for the entry and becomes the file's Scope: two entries of one
// version on different backends share the version, and scoping by it would
// hand one entry's page the other's bytes.
type BinaryLink struct {
	Filename string
	Path     string
}

// NamespacedBinaryPath returns the path under /binaries/ that serves a binary
// entry named under a configured binary_upstreams key, and false for any other
// entry. That path is the name itself: the route hands /binaries/<ns>/<rest> to
// the namespace, which looks the entry up as "<ns>/<rest>", so the storage-key
// spelling BinaryLinkName composes for a hosted entry never reaches it.
func NamespacedBinaryPath(name string, upstreams map[string]config.BinaryUpstream) (string, bool) {
	ns, rest, ok := strings.Cut(name, "/")
	if !ok || rest == "" {
		return "", false
	}
	if _, configured := upstreams[ns]; !configured {
		return "", false
	}
	return name, true
}

// Binary renders a binary's download URL. A binary is fetched, not
// configured, so its File carries no path.
func Binary(base string, link BinaryLink) File {
	return File{
		System:  manifest.TypeBinary,
		Label:   "Package URL",
		Scope:   link.Filename,
		Content: trim(base) + "/binaries/" + link.Path,
	}
}

// GitBundle is one git entry version that `bodega build fetch git` stored.
type GitBundle struct {
	Name    string
	Ref     string
	Release bool
}

// GitBundleURL renders the download URL of a stored git entry: a bundle, or a
// tarball for a release. It sits beside Git rather than replacing it, because
// the bundle is served with no git_upstreams configured and the insteadOf
// rewrite is not.
func GitBundleURL(base string, b GitBundle) File {
	ext := ".bundle"
	if b.Release {
		ext = ".tar.gz"
	}
	sn := strings.ReplaceAll(b.Name, "/", "--")
	return File{
		System:  manifest.TypeGit,
		Label:   "Package URL",
		Scope:   b.Ref,
		Content: fmt.Sprintf("%s/git/%s/%s-%s%s", trim(base), sn, sn, b.Ref, ext),
	}
}

// SystemOsquery is the plan system that points osqueryd at an osquery source
// in server mode. It is no package type: the host installs osquery the way
// osquery's own guide says, and this system adds bodega's flags to the
// daemon that package installs.
const SystemOsquery = "osquery"

// OsqueryFlagsPaths is where each OS's osquery package reads its flags when
// nothing overrides it: the deb's /etc/default/osqueryd FLAG_FILE, and the
// sysutils/osquery rc script's osqueryd_flagfile default. setup.sh writes
// here only when the host names no other path; see OsqueryFlagSources.
var OsqueryFlagsPaths = map[string]string{
	OSLinux:   "/etc/osquery/osquery.flags",
	OSFreeBSD: "/usr/local/etc/osquery/osquery.flags",
}

// OsqueryFlagSources is where each OS's package names the flagfile its
// daemon reads, as the variable and either the file holding it or "sysrc"
// for rc.conf. Following it rather than OsqueryFlagsPaths alone means a host
// whose operator moved the flags gets bodega's flags where osqueryd reads
// them, not in a file nothing opens.
var OsqueryFlagSources = map[string][2]string{
	OSLinux:   {"FLAG_FILE", "/etc/default/osqueryd"},
	OSFreeBSD: {"osqueryd_flagfile", "sysrc"},
}

// osquerySecretPaths sit beside the default flags file. setup.sh reads the
// path back out of the enroll_secret_path flag rather than holding a copy of
// this table.
var osquerySecretPaths = map[string]string{
	OSLinux:   "/etc/osquery/bodega.secret",
	OSFreeBSD: "/usr/local/etc/osquery/bodega.secret",
}

// osqueryCABundles are each OS's system trust store, so a private CA added
// with update-ca-certificates or certctl reaches osqueryd too. Left unset,
// osqueryd on Linux reads the Mozilla bundle frozen into its own package,
// which trusts no private CA and never changes with the host's.
var osqueryCABundles = map[string]string{
	OSLinux:   "/etc/ssl/certs/ca-certificates.crt",
	OSFreeBSD: "/etc/ssl/cert.pem",
}

// OsqueryExtensionPaths is where bodega doctor --configure osquery links
// the bodega binary as an osquery extension. osqueryd's autoloader takes
// only a path ending in .ext, owned by root and writable by no one else.
var OsqueryExtensionPaths = map[string]string{
	OSLinux:   "/usr/local/lib/bodega/bodega.ext",
	OSFreeBSD: "/usr/local/lib/bodega/bodega.ext",
}

// OsqueryAutoloadPaths are each OS package's default extensions_autoload
// file, one extension path per line. bodega adds its line and keeps the
// rest. A flags file that already names another file keeps it, and bodega's
// line goes there: replacing the flag would drop every extension the
// operator's file lists.
var OsqueryAutoloadPaths = map[string]string{
	OSLinux:   "/etc/osquery/extensions.load",
	OSFreeBSD: "/usr/local/etc/osquery/extensions.load",
}

// How setup.sh merges one OsqueryFlag into the host's flags file.
const (
	// OsqueryFlagSet is a flag bodega needs to work: every line setting it
	// is replaced by bodega's, and it is appended when absent.
	OsqueryFlagSet = "set"
	// OsqueryFlagDefault is the operator's flag: a line setting it is kept,
	// and bodega's value is appended only when none does.
	OsqueryFlagDefault = "default"
	// OsqueryFlagInclude adds Value to the comma-separated list a line
	// setting the flag already holds, last, when it is not there. It writes
	// nothing for an absent flag; a default for the same name does that.
	OsqueryFlagInclude = "include"
)

// OsqueryFlag is one flag bodega manages in osqueryd's flags file. Name has
// no leading dashes.
type OsqueryFlag struct {
	Rule  string
	Name  string
	Value string
}

// OsqueryFlags is the flag list for one server-mode source on goos, in the
// order setup.sh appends the ones a host's file lacks. osqueryd builds every
// URL as https://<tls_hostname><endpoint>, so the hostname carries
// public_url's port and the endpoints carry its path. It is nil when base or
// the endpoint does not parse.
//
// The distributed flags let bodega ask a node for its package query between
// scheduled snapshots: at enrollment, so a new host reports within one
// distributed_interval rather than one schedule interval, and on
// `bodega inventory refresh`. bodega queues no other query.
//
// config_enable_backup defaults to true because osqueryd's refresh thread
// sleeps a full config_refresh before its first retry, even when the fetch at
// start fails: a host that boots before bodega answers would otherwise run
// with no schedule for one whole interval. With it, osqueryd keeps the last
// config bodega served and starts from that.
//
// logger_plugin is merged rather than set because a deployed host may feed
// its filesystem log, osquery's default, to something else. host_identifier
// defaults to uuid because osquery's own default, hostname, changes when a
// host is renamed, and a shipper's mapping keys on it. extensions_autoload
// defaults, and only for an origins instance, whose schedule needs the
// extension: a host already naming its own file keeps it.
func OsqueryFlags(base string, src OsqueryPlan, goos string) []OsqueryFlag {
	b, err := url.Parse(base)
	if err != nil || b.Host == "" {
		return nil
	}
	ep, err := url.Parse(src.Endpoint)
	if err != nil || ep.Path == "" {
		return nil
	}
	path := strings.TrimRight(ep.Path, "/")
	set := func(name, value string) OsqueryFlag { return OsqueryFlag{OsqueryFlagSet, name, value} }
	out := []OsqueryFlag{set("tls_hostname", b.Host)}
	if b.Scheme == "https" {
		out = append(out, set("tls_server_certs", osqueryCABundles[goos]))
	}
	out = append(out,
		set("enroll_secret_path", osquerySecretPaths[goos]),
		set("enroll_tls_endpoint", path+"/enroll"),
		set("config_plugin", "tls"),
		set("config_tls_endpoint", path+"/config"),
	)
	if src.Interval > 0 {
		out = append(out, set("config_refresh", strconv.FormatInt(src.Interval, 10)))
	}
	out = append(out,
		OsqueryFlag{OsqueryFlagDefault, "config_enable_backup", "true"},
		OsqueryFlag{OsqueryFlagDefault, "host_identifier", "uuid"},
		OsqueryFlag{OsqueryFlagDefault, "logger_plugin", "filesystem,tls"},
		OsqueryFlag{OsqueryFlagInclude, "logger_plugin", "tls"},
		set("logger_tls_endpoint", path+"/log"),
		set("disable_distributed", "false"),
		set("distributed_plugin", "tls"),
		set("distributed_tls_read_endpoint", path+"/distributed_read"),
		set("distributed_tls_write_endpoint", path+"/distributed_write"),
	)
	if src.Origins {
		out = append(out, OsqueryFlag{OsqueryFlagDefault, "extensions_autoload", OsqueryAutoloadPaths[goos]})
	}
	return out
}

// OsqueryFlagValue reads the value the last line of an osquery flags file
// setting name gives it, as setup.sh's merge recognizes such a line: "--",
// the name, then "=", a blank or the end of the line. set reports whether
// any line sets it. osqueryd's flagfile parser keeps the last setting.
func OsqueryFlagValue(body []byte, name string) (value string, set bool) {
	for _, line := range strings.Split(string(body), "\n") {
		s := strings.Trim(line, " \t\r")
		rest, ok := strings.CutPrefix(s, "--"+name)
		if !ok || (rest != "" && !strings.ContainsAny(rest[:1], "= \t")) {
			continue
		}
		value, set = strings.Trim(strings.TrimPrefix(rest, "="), " \t"), true
	}
	return value, set
}

// Osquery renders the osquery system's plan file for one server-mode
// source, one File per OS. It is no flags file but the instructions
// setup.sh merges into the host's, one tab-separated line each: first
// "from", the variable naming the flagfile and where it is set, then one
// "<rule> <name> <value>" per OsqueryFlag. Content is empty when base or the
// endpoint does not parse.
func Osquery(base string, src OsqueryPlan) []File {
	var out []File
	for _, goos := range []string{OSLinux, OSFreeBSD} {
		flags := OsqueryFlags(base, src, goos)
		if flags == nil {
			return nil
		}
		from := OsqueryFlagSources[goos]
		var sb strings.Builder
		sb.WriteString("from\t" + from[0] + "\t" + from[1] + "\n")
		for _, f := range flags {
			sb.WriteString(f.Rule + "\t" + f.Name + "\t" + f.Value + "\n")
		}
		out = append(out, File{
			System:  SystemOsquery,
			Label:   "osquery flags",
			Scope:   src.Instance + " (" + goos + ")",
			Paths:   map[string]string{goos: OsqueryFlagsPaths[goos]},
			Content: sb.String(),
		})
	}
	return out
}

// OsqueryFlagfile renders the flagfile setup.sh leaves on a goos host that
// had none: every flag OsqueryFlags sets or defaults, in that order. A host
// with a flagfile keeps its own lines beside these, so this is the file to
// write by hand, not one to install over an existing one. Content is empty
// when base or the endpoint does not parse.
func OsqueryFlagfile(base string, src OsqueryPlan, goos string) File {
	var sb strings.Builder
	for _, f := range OsqueryFlags(base, src, goos) {
		if f.Rule != OsqueryFlagInclude {
			sb.WriteString("--" + f.Name + "=" + f.Value + "\n")
		}
	}
	return File{
		System:  SystemOsquery,
		Label:   "osqueryd flagfile",
		Scope:   goos,
		Paths:   map[string]string{goos: OsqueryFlagsPaths[goos]},
		Content: sb.String(),
	}
}

// AptArchiveRef is one vendor archive a host asks for with archive=: the
// apt_upstreams key, the archive it is mirrored in ("" for the default), and
// the components its stanza lists.
type AptArchiveRef struct {
	Archive    string
	Key        string
	Components []string
}

// Inputs are the facts a type's rendering needs beyond the base URL. Apt and
// FreeBSD arrive rendered, because their state differs between the running
// server and the TUI's view of the key files, and each resolves its own.
type Inputs struct {
	Base         string
	GitUpstreams map[string]config.GitUpstream
	// BinaryUpstreams decides whether npm gets a NodeMirror file, and which
	// namespace maven's wrapper notes name.
	BinaryUpstreams map[string]config.BinaryUpstream
	GitBundles      []GitBundle
	Apt             []aptsources.Sources
	FreeBSD         []pkgrepos.Repo
	Binary          []BinaryLink
	// Osquery is the one server-mode source a host enrolls with: osqueryd
	// takes its config from exactly one server.
	Osquery *OsqueryPlan
	// RpmRepos is the rpm_upstreams keys, one dnf repository section each.
	RpmRepos []string
	// AptArchives are the vendor archives a host installs beside Apt's
	// stanzas, one stanza each.
	AptArchives []AptArchiveRef
	// RpmDistro is the distribution a host runs. Set, the rpm file is the
	// one that host's plan installs: its distribution's repositories that
	// RpmRepos configures, each naming the local key files, rather than
	// every repository with the keys as URLs.
	RpmDistro *RpmDistro
	// OCIUpstreams is oci_upstreams, registry name to fetch URL. Set, the oci
	// files are the set doctor installs for those registries rather than the
	// pane's daemon.json and one hosts.toml.
	OCIUpstreams map[string]string
}

// ForType renders every file a client of entryType installs. It is the one
// mapping from a package type to its renderer, so the TUI and the server
// cannot disagree about which file a type gets. A file with no content is
// left out.
func ForType(entryType string, in Inputs) []File {
	var out []File
	switch entryType {
	case manifest.TypePypi:
		out = append(out, Pip(in.Base))
	case manifest.TypeNpm:
		mirror := NodeMirror(in.Base, in.BinaryUpstreams, true)
		mirror.Notes = append(mirror.Notes, "For one user rather than the host: "+NodeMirrorUserPath+", holding the line without export")
		out = append(out, Npm(in.Base, in.BinaryUpstreams), mirror)
	case manifest.TypeCargo:
		out = append(out, Cargo(in.Base))
	case manifest.TypeMaven:
		out = append(out, Maven(in.Base, in.BinaryUpstreams)...)
	case manifest.TypeRubygems:
		out = append(out, Rubygems(in.Base)...)
	case manifest.TypeComposer:
		out = append(out, Composer(in.Base))
	case manifest.TypeOCI:
		if in.OCIUpstreams == nil {
			out = append(out, OCI(in.Base)...)
			break
		}
		for _, f := range OCIClient(in.Base, in.OCIUpstreams) {
			out = append(out, f.File)
		}
	case manifest.TypeRpm:
		if in.RpmDistro == nil {
			out = append(out, Rpm(in.Base, in.RpmRepos))
			break
		}
		f, _ := RpmHost(in.Base, *in.RpmDistro, func(up string) bool { return slices.Contains(in.RpmRepos, up) })
		out = append(out, f)
	case manifest.TypeGomod:
		out = append(out, Gomod(in.Base))
	case manifest.TypeHelm:
		out = append(out, Helm(in.Base))
	case manifest.TypeGit:
		out = append(out, Git(in.Base, in.GitUpstreams))
		for _, b := range in.GitBundles {
			out = append(out, GitBundleURL(in.Base, b))
		}
	case manifest.TypeDistfiles:
		out = append(out, MakeConf(in.Base))
	case manifest.TypeApt:
		for _, src := range in.Apt {
			out = append(out, Apt(src))
		}
		for _, a := range in.AptArchives {
			out = append(out, AptArchiveIn(in.Base, a.Archive, a.Key, a.Components))
		}
	case manifest.TypeFreeBSD:
		for _, repo := range in.FreeBSD {
			out = append(out, FreeBSD(repo))
		}
	case manifest.TypeBinary:
		for _, l := range in.Binary {
			out = append(out, Binary(in.Base, l))
		}
	case SystemOsquery:
		if in.Osquery != nil {
			out = append(out, Osquery(in.Base, *in.Osquery)...)
			for _, goos := range []string{OSLinux, OSFreeBSD} {
				out = append(out, OsqueryFlagfile(in.Base, *in.Osquery, goos))
			}
		}
	}
	kept := out[:0]
	for _, f := range out {
		if f.Content != "" {
			kept = append(kept, f)
		}
	}
	return kept
}

func trim(base string) string { return strings.TrimRight(base, "/") }
