package clientconf

import (
	"bytes"
	"cmp"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"maps"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"unicode"

	"github.com/ravinald/bodega/internal/manifest"
	"github.com/ravinald/bodega/internal/plannedfs"
)

// SystemCA is the system a CA file is listed under when no one client owns
// it: the anchors in the operating system's trust store, and the copy the
// clients' own settings name.
const SystemCA = "ca"

// Where a private CA goes. Each client setting that takes a path names one
// copy: CASharedPath for a file under /etc, CAUserPath for a file in a home
// directory, which an account without root can write.
const (
	CASharedPath = "/usr/local/share/bodega/ca.pem"
	CAUserPath   = "~/.config/bodega/ca.pem"
)

// CA is a PEM file of CA certificates, checked.
type CA struct {
	Certs []*x509.Certificate
	// PEM holds the certificates alone, re-encoded, so nothing else the
	// operator's file carried is copied to a world-readable path.
	PEM []byte
}

// ParseCA reads every certificate in data and refuses a file doctor should
// not install: one with no certificate, one holding anything that is not a
// certificate (a private key would be copied where every account reads it),
// and one holding a certificate that is not a CA, which no client accepts as
// a trust anchor for another certificate.
func ParseCA(data []byte) (CA, error) {
	var ca CA
	for {
		var block *pem.Block
		block, data = pem.Decode(data)
		if block == nil {
			break
		}
		if block.Type != "CERTIFICATE" {
			return CA{}, fmt.Errorf("it holds a %q block, and a CA file holds certificates only; a key in it would be copied where every account on the host reads it", block.Type)
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return CA{}, fmt.Errorf("certificate %d does not parse: %w", len(ca.Certs)+1, err)
		}
		if !cert.BasicConstraintsValid || !cert.IsCA {
			return CA{}, fmt.Errorf("certificate %d (%s) is not a CA: its basic constraints do not set CA:TRUE, so no client trusts what it signs. "+
				"Pass the certificate that issued bodega's, not bodega's own", len(ca.Certs)+1, cert.Subject)
		}
		ca.Certs = append(ca.Certs, cert)
		ca.PEM = append(ca.PEM, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Raw})...)
	}
	if len(ca.Certs) == 0 {
		return CA{}, fmt.Errorf("it holds no PEM certificate; a CA file opens with -----BEGIN CERTIFICATE-----")
	}
	return ca, nil
}

// CAHost is the host a CA is installed on.
type CAHost struct {
	// Base is the URL clients reach bodega at.
	Base string
	Home string
	// Root is the directory the absolute paths sit under, "" for the host's
	// own. A test roots them in a scratch directory.
	Root string
	GOOS string
	// OSRelease is the content of /etc/os-release, which names the Linux
	// family whose trust store command applies.
	OSRelease []byte
	// Getenv reads the environment the host's clients start in, which can
	// name a configuration file a client reads in place of, or after, the
	// one the plan writes. Nil is an environment naming none.
	Getenv func(string) string
	// LookupEnv says whether a variable Getenv reads as empty is set at all,
	// as os.LookupEnv does: git, helm and OpenSSL each act on one set and
	// empty. Nil is an environment in which no variable is.
	LookupEnv func(string) (string, bool)
	// PipPrefix is the sys.prefix of the interpreter pip runs under, "" when
	// pip was not asked: its pip.conf outranks the global and per-user files.
	PipPrefix string
}

// environ is the host's environment with presence kept, for the readers
// whose client tells a variable set and empty from one unset.
func (h CAHost) environ() Environ {
	return NewEnviron(h.Getenv, h.LookupEnv)
}

// npm is the host npm's global npmrc is resolved on.
func (h CAHost) npm() NpmHost {
	return NpmHost{Getenv: h.Getenv, LookupEnv: h.LookupEnv, GOOS: h.GOOS, Root: h.Root}
}

// npmFile is the file an npm path option set to v names, resolved as npm
// resolves it; "" for an unset option or one npm could not resolve either.
func (h CAHost) npmFile(v string) string {
	if v == "" {
		return ""
	}
	p, err := h.npm().npmPath(v)
	if err != nil {
		return ""
	}
	return p
}

// shadow is an existing configuration file, other than the one a plan
// writes, whose settings the client reads ahead of the plan's. whole says the
// client reads it for everything the plan sets, so it takes the plan's whole
// edit; otherwise only its CA setting outranks the plan's, and only that is
// corrected.
type shadow struct {
	path  string
	whole bool
}

func regularFile(path string) (os.FileInfo, bool) {
	info, err := plannedfs.Stat(path)
	return info, err == nil && info.Mode().IsRegular()
}

// shadows lists the files that would leave the client of rec on its old
// settings once the plan's file at target is written, resolved by the rules
// the client loads its configuration by. npm and git read the file an
// environment variable names in place of the per-user one, so the plan's file
// is then never opened. pip loads every file in PipConfigFiles, a later one
// replacing an earlier one's options and a command's own section outranking
// [global] from any file. git reads sslCAInfo from the section whose URL
// matches longest, whichever file holds it.
func (h CAHost) shadows(rec PlanRecord, target string, planned []byte) []shadow {
	env := func(keys ...string) string {
		for _, k := range keys {
			if h.Getenv == nil {
				break
			}
			if v := h.Getenv(k); v != "" {
				return v
			}
		}
		return ""
	}
	own, _ := plannedfs.Stat(target)
	same := func(path string, info os.FileInfo) bool {
		return path == target || own != nil && os.SameFile(info, own)
	}
	var out []shadow
	add := func(path string, whole bool) {
		if !slices.ContainsFunc(out, func(s shadow) bool { return s.path == path }) {
			out = append(out, shadow{path, whole})
		}
	}
	user := strings.HasPrefix(rec.Path, "~/")
	var sel string
	switch {
	case rec.System == manifest.TypeNpm && user:
		sel = h.npmFile(env("npm_config_userconfig", "NPM_CONFIG_USERCONFIG"))
	case rec.System == manifest.TypeNpm && rec.Path == NpmGlobalConfigPath:
		// The target is npm_config_globalconfig already resolved as npm
		// resolves it, so no other file stands in its place.
	case rec.System == manifest.TypeNpm:
		sel = h.npmFile(env("npm_config_globalconfig", "NPM_CONFIG_GLOBALCONFIG"))
	case rec.System == manifest.TypeGit && user:
		sel = env("GIT_CONFIG_GLOBAL")
	case rec.System == manifest.TypeGit:
		sel = env("GIT_CONFIG_SYSTEM")
	case rec.System == manifest.TypeHelm:
		// helm reads one repositories.yaml, which the environment can move.
		sel = HelmRepositoryFileIn(h.environ(), h.GOOS, h.Home)
	case rec.System == manifest.TypeGomod:
		// GOENV=off reads no file, which the verdict reports; there is no
		// file to edit in its place.
		if sel = env("GOENV"); sel == "off" {
			sel = ""
		}
		if dir := env("XDG_CONFIG_HOME"); sel == "" && dir != "" && h.GOOS != OSDarwin {
			sel = filepath.Join(dir, "go", "env")
		}
	}
	if sel != "" && sel != os.DevNull {
		if abs, err := filepath.Abs(sel); err == nil {
			if info, ok := regularFile(abs); ok && !same(abs, info) {
				add(abs, true)
			}
		}
	}
	switch rec.System {
	case manifest.TypeGit:
		for _, f := range GitConfigFilesIn(h.environ(), h.Home, h.Root) {
			info, ok := regularFile(f)
			if !ok || same(f, info) {
				continue
			}
			if data, err := plannedfs.ReadFile(f); err == nil && len(gitShadowHeaders(splitBody(data), h.Base)) > 0 {
				add(f, false)
			}
		}
	case manifest.TypePypi:
		files, global := PipConfigFiles(PipHost{GOOS: h.GOOS, Root: h.Root, Home: h.Home, Getenv: h.Getenv, Prefix: h.PipPrefix})
		// A target pip's own list does not name is a global file under another
		// root, so it sits where the global files do.
		at := global - 1
		for i, f := range files {
			if info, ok := regularFile(f); ok && same(f, info) {
				at = i
			}
		}
		want := PipOptions(append(slices.Clone(planned), "\ncert = x\n"...))
		for i, f := range files {
			info, ok := regularFile(f)
			if !ok || same(f, info) {
				continue
			}
			data, err := plannedfs.ReadFile(f)
			if err != nil {
				continue
			}
			for key := range PipOptions(data) {
				section, option, _ := strings.Cut(key, ".")
				_, set := want["global."+option]
				switch {
				case i > at && set:
					add(f, true)
				case i < at && option == "cert" && section != "global":
					add(f, false)
				}
			}
		}
	}
	return out
}

// npmWontStart refuses a host whose npm configuration holds what
// NpmStartError or NpmEnvInvalid names.
func npmWontStart(rec PlanRecord, bad string) error {
	return fmt.Errorf("%s: npm reads %s, so npm may never reach bodega whichever CA it is given, and the install could not be verified. "+
		"Nothing was written. Correct or remove that setting (npm config fix moves a credential under its registry), then re-run", rec.System, bad)
}

// pipCommandIndex refuses a pip configuration pip cannot load, one holding a
// value pip install exits on while converting its options (PipInstallError),
// and one whose command section sets an index the plan does not. pip reads a command's own section ahead of
// [global] from every file it loads, so an [install] index-url anywhere keeps
// pip install on that index after the plan writes bodega's under [global],
// and the CA installed for bodega would certify an endpoint pip never asks.
func (h CAHost) pipCommandIndex(rec PlanRecord, target string, planned []byte) error {
	want := PipOptions(planned)
	files, _ := PipConfigFiles(PipHost{GOOS: h.GOOS, Root: h.Root, Home: h.Home, Getenv: h.Getenv, Prefix: h.PipPrefix})
	if !slices.Contains(files, target) {
		files = append(files, target)
	}
	var layers []PipLayer
	for _, f := range files {
		data, err := plannedfs.ReadFile(f)
		if err != nil {
			continue
		}
		if err := PipLoadError(data); err != nil {
			return fmt.Errorf("%s: pip refuses to load %s (%v), so it aborts before reading any index or cert this command would write, and the install could not be verified. Nothing was written. Fix %s so pip loads it, then re-run", rec.System, f, err, f)
		}
		layers = append(layers, PipLayer{File: f, Data: data})
	}
	// The files are judged as they stand: the plan replaces only index and
	// cert options, which hold text pip converts nothing in, and keeps every
	// other option as written.
	if err := PipInstallError(layers, h.Getenv); err != nil {
		return fmt.Errorf("%s: pip install exits while it converts its configured options, before it reads any index or cert this command would write: %v. The install could not be verified. Nothing was written. Correct or remove that setting so pip starts, then re-run", rec.System, err)
	}
	// The same holds for what decides which index pip asks at all: the plan
	// writes index-url and leaves no-index and the pypi-url alias as the
	// account set them.
	if from := PipNoIndex(layers, h.Getenv); from != "" {
		return fmt.Errorf("%s: pip is told to use no index (%s), and with no-index set pip install drops index-url and every extra-index-url before its first request, so it would never ask the bodega index this command writes to %s and the CA installed for it would verify nothing. "+
			"Nothing was written, and no-index is left as it is. Remove no-index where pip should install from bodega, then re-run", rec.System, from, target)
	}
	if from := PipClientCert(layers, h.Getenv); from != "" {
		return fmt.Errorf("%s: pip is given a client certificate (%s), which it loads into every connection and fails each request on when the file or its key does not load, so whether pip would connect to bodega with the CA written to %s could not be verified. "+
			"Nothing was written, and client-cert is left as it is. Remove it where pip should be certified for bodega, or add the CA to pip's cert bundle by hand, then re-run", rec.System, from, target)
	}
	if from := PipIndexAlias(layers, h.Getenv); from != "" {
		return fmt.Errorf("%s: pip's configuration sets pypi-url (%s), a second name for index-url that this command does not interpret, so which index pip install asks once index-url is written to %s cannot be told. "+
			"Nothing was written. Write that index as index-url, or remove pypi-url, then re-run", rec.System, from, target)
	}
	base, _ := url.Parse(h.Base)
	if u := PipUncertified(layers, h.Getenv, base); u != "" {
		return uncertified(rec.System, "pip's configuration sets "+u, target)
	}
	for _, f := range files {
		data, err := plannedfs.ReadFile(f)
		if err != nil {
			continue
		}
		for key, v := range PipOptions(data) {
			section, option, _ := strings.Cut(key, ".")
			if section == "global" || (option != "index-url" && option != "extra-index-url") {
				continue
			}
			if planned, ok := want["global."+option]; ok && strings.TrimSpace(v) != strings.TrimSpace(planned) {
				v, planned := RedactLocations(v), RedactLocations(planned)
				return fmt.Errorf("%s: %s sets %s = %s under [%s], and pip reads a command's own section ahead of the [global] index this command writes to %s, so pip %s would keep fetching from %s and the CA installed for bodega would verify an index pip does not use. "+
					"Nothing was written. Remove %s from [%s] or set it to %s, then re-run", rec.System, f, option, v, section, target, section, v, option, section, planned)
			}
		}
	}
	return nil
}

// goProxyRefused refuses a plan that leaves the go command with a GOPROXY
// list it rejects: the list resolved as the host has it once the plan's go
// env file, and each file the environment has go read in its place, holds
// planned. The go command checks every entry before it asks the first proxy,
// so a valid bodega entry ahead of a bad one downloads nothing, and a system
// store rebuilt for it would report an install no fetch uses.
func (h CAHost) goProxyRefused(rec PlanRecord, target string, planned []byte) error {
	env := GoEnv{Getenv: h.Getenv, ConfigDir: h.goConfigDir, Planned: map[string][]byte{target: planned}}
	for _, s := range h.shadows(rec, target, planned) {
		env.Planned[s.path] = planned
	}
	// The go env file as the host holds it, which the plan's merge keeps
	// every other assignment of, and each file the plan writes.
	base, _ := url.Parse(h.Base)
	onDisk := GoEnv{Getenv: h.Getenv, ConfigDir: h.goConfigDir}
	u := onDisk.Uncertified(base)
	for _, file := range append([]string{target}, slices.Sorted(maps.Keys(env.Planned))...) {
		if data, err := plannedfs.ReadFile(file); u == "" && err == nil {
			u = GoEnvUncertified(file, data, base)
		}
	}
	if u != "" {
		return uncertified(rec.System, "the go env file sets "+u, target)
	}
	p := env.Proxy()
	if p.Err == nil {
		return nil
	}
	return fmt.Errorf("%s: the go command refuses the GOPROXY list it would run with, from %s (%w). It checks every entry before it asks the first proxy, so it would fetch nothing through bodega and the install could not be verified. "+
		"Nothing was written. Correct or remove the entry the error names (GOPROXY in the environment outranks the go env file), then re-run", rec.System, p.Source, p.Err)
}

// goConfigDir is os.UserConfigDir for the account and platform the plan is
// for, which is where the go command keeps its env file.
func (h CAHost) goConfigDir() (string, error) {
	if h.GOOS != OSDarwin && h.Getenv != nil {
		if dir := h.Getenv("XDG_CONFIG_HOME"); dir != "" {
			if !filepath.IsAbs(dir) {
				return "", errors.New("path in $XDG_CONFIG_HOME is relative")
			}
			return dir, nil
		}
	}
	if h.Home == "" {
		return "", errors.New("no home directory")
	}
	if h.GOOS == OSDarwin {
		return filepath.Join(h.Home, "Library", "Application Support"), nil
	}
	return filepath.Join(h.Home, ".config"), nil
}

// ignored is the error for a plan file the environment tells its client not
// to load, or to load settings beside that no file holds: writing the file
// would report an install the client never reads. An environment variable
// naming an existing file is not one of these; shadows gives that file the
// edit. It also refuses what this package detects and does not interpret: a
// git file with an include, and anything beside cafile that assigns npm's CA
// list. And it refuses a file its client cannot load: git's, helm's
// repositories.yaml, and apt's configuration.
func (h CAHost) ignored(rec PlanRecord, target string) error {
	env := func(key string) string {
		if h.Getenv == nil {
			return ""
		}
		return h.Getenv(key)
	}
	// selects is the error for a variable naming, in place of target, a file
	// the client finds nothing in.
	selects := func(client string, keys ...string) error {
		for _, key := range keys {
			v := env(key)
			if v == "" {
				continue
			}
			abs, err := filepath.Abs(v)
			if err == nil && abs == target {
				return nil
			}
			if _, ok := regularFile(abs); ok && err == nil && v != os.DevNull {
				return nil
			}
			return fmt.Errorf("%s: %s is set to %s, which is not a file %s reads settings from, and it reads that in place of %s, so it would load neither the settings nor the CA written there. "+
				"Unset %s or point it at a configuration file, then re-run", rec.System, key, v, client, target, key)
		}
		return nil
	}
	user := strings.HasPrefix(rec.Path, "~/")
	if conflict := NpmEnvConflict(h.Getenv); rec.System == manifest.TypeNpm && conflict != "" {
		return fmt.Errorf("%s: npm reads %s, so which registry npm asks, which npmrc it loads and which CA list it verifies with cannot be told. "+
			"Nothing was written. Unset one of the two, or give both the same value, then re-run", rec.System, conflict)
	}
	if rec.System == manifest.TypePypi || rec.System == manifest.TypeGit {
		// A variable naming a CA file outranks the setting this command
		// writes: PIP_CERT outranks pip.conf's cert, and requests reads
		// REQUESTS_CA_BUNDLE and CURL_CA_BUNDLE; GIT_SSL_CAINFO outranks
		// http.sslCAInfo. One naming another file decides what the client
		// trusts, so the install is refused before anything is written.
		keys := []string{"GIT_SSL_CAINFO"}
		if rec.System == manifest.TypePypi {
			keys = []string{"PIP_CERT", "REQUESTS_CA_BUNDLE", "CURL_CA_BUNDLE"}
		}
		installed, err := h.caTarget(rec.Path)
		if err != nil {
			return fmt.Errorf("%s: %w", rec.System, err)
		}
		for _, key := range keys {
			v := env(key)
			if abs, err := filepath.Abs(v); v != "" && (err != nil || abs != installed) {
				return fmt.Errorf("%s: %s is set to %s, and the client reads that file in place of the CA this command writes for %s, so it would not verify bodega's certificate with the CA installed. "+
					"Nothing was written. Unset %s, or add the CA to that file yourself and re-run without --ca-file", rec.System, key, v, target, key)
			}
		}
	}
	switch {
	case rec.System == manifest.TypePypi && env("PIP_CONFIG_FILE") == os.DevNull:
		return fmt.Errorf("%s: PIP_CONFIG_FILE is set to %s, which tells pip to load no configuration file, so it would read neither the index nor the CA written to %s. "+
			"Unset PIP_CONFIG_FILE, then re-run", rec.System, os.DevNull, target)
	case rec.System == manifest.TypeNpm && rec.Path != NodeMirrorSystemPath && rec.Path != NodeMirrorUserPath:
		// npm keeps one CA list, which ca, ca[] and cafile each replace, the
		// environment after every file. The install writes cafile alone, so
		// anything else assigning that list is refused rather than reordered.
		for _, key := range []string{"NPM_CONFIG_CA", "npm_config_ca"} {
			if env(key) != "" {
				return fmt.Errorf("%s: %s is set, and npm reads the certificates it holds in place of the cafile this command writes to %s, so npm would not verify bodega's certificate with the CA installed. "+
					"Nothing was written. Unset %s, then re-run", rec.System, key, target, key)
			}
		}
		installed, err := h.caTarget(rec.Path)
		if err != nil {
			return fmt.Errorf("%s: %w", rec.System, err)
		}
		for _, key := range []string{"NPM_CONFIG_CAFILE", "npm_config_cafile"} {
			v := env(key)
			if abs, err := filepath.Abs(v); v != "" && (err != nil || abs != installed) {
				return fmt.Errorf("%s: %s is set to %s, and npm reads that file in place of the cafile this command writes to %s, so npm would not verify bodega's certificate with the CA installed. "+
					"Nothing was written. Unset %s, or add the CA to that file yourself and re-run without --ca-file", rec.System, key, v, target, key)
			}
		}
		files := []string{target}
		if user {
			for _, key := range []string{"npm_config_userconfig", "NPM_CONFIG_USERCONFIG"} {
				if v := env(key); v != "" {
					files = append(files, v)
				}
			}
		}
		loaded := NpmConfigFiles(h.npm(), h.Home)
		// A line that cannot be told apart from a registry or CA option is
		// refused in every file npm loads and every file this edit writes,
		// ahead of the checks below, which read only lines they can name.
		for _, f := range append(slices.Clone(files), loaded...) {
			if line := NpmUnclassified(f); line != "" {
				return fmt.Errorf("%s: npm reads %s, so which option that line sets, and with it which registry npm asks and which CA list it verifies one against, cannot be told. "+
					"Nothing was written. Write that line as a plain name=value with no ${NAME} in the name, or remove it, then re-run", rec.System, line)
			}
		}
		// The registries npm asks, each read as npm reads it at the request:
		// one it refuses there, or sends somewhere this command does not
		// work out, leaves the verdict unchecked after the write.
		if unread := NpmRegistryUnread(NpmRegistries(h.Getenv, loaded)); unread != "" {
			return fmt.Errorf("%s: npm reads %s, so whether npm reaches bodega through it, and with it whether the CA written to %s is the one npm verifies bodega against, cannot be told. "+
				"Nothing was written. Write the registry as http://host[:port]/path or https://host[:port]/path, or remove it, then re-run", rec.System, unread, target)
		}
		for _, f := range files {
			if key := NpmInlineCA(f); key != "" {
				return fmt.Errorf("%s: %s sets %s, and npm keeps one CA list that %s and cafile each replace in the order the file sets them, so the cafile this command writes there would not be read alone. "+
					"Nothing was written. Move the certificates %s holds into a file of your own named by cafile, or remove the key, then re-run", rec.System, f, key, key, key)
			}
		}
		// The probe's own classifier over every file npm loads and every file
		// this edit writes. A file the edit writes is not exempt: replacing a
		// cafile line npm would not have read as written is still an edit to
		// a construct this command detects and does not interpret.
		seen := map[string]bool{}
		for _, f := range append(slices.Clone(files), loaded...) {
			if seen[f] {
				continue
			}
			seen[f] = true
			if unread := NpmUnread(f); unread != "" {
				return fmt.Errorf("%s: npm reads %s, which this command detects and does not interpret, so whether npm would verify bodega's certificate with the CA written to %s cannot be told. "+
					"Nothing was written. Leave that file one plain cafile naming a certificate file, or none, then re-run", rec.System, unread, target)
			}
			if bad := NpmStartError(f); bad != "" {
				return npmWontStart(rec, bad)
			}
		}
		if bad := NpmEnvInvalid(h.Getenv); bad != "" {
			return npmWontStart(rec, bad)
		}
		// Options npm takes one of, each valid alone.
		if bad := NpmExclusive(h.Getenv, append(slices.Clone(files), loaded...)); bad != "" {
			return npmWontStart(rec, bad)
		}
		// What stands beside the CA list: a client certificate or key, and
		// a NODE_OPTIONS doctor does not read whole. Each is left as it is.
		unmodeled := NpmClientTLS(h.Getenv, append(slices.Clone(files), loaded...))
		if unmodeled == "" {
			unmodeled = NodeOptionsUnread(h.Getenv)
		}
		if unmodeled != "" {
			return fmt.Errorf("%s: npm reads %s, so whether npm would connect to bodega with the CA written to %s could not be verified. "+
				"Nothing was written, and that setting is left as it is. Remove it where npm should be certified for bodega, or add the CA to npm's cafile by hand, then re-run", rec.System, unmodeled, target)
		}
		if u := NpmUncertified(h.Getenv, append(slices.Clone(files), loaded...)); u != "" {
			return uncertified(rec.System, "npm reads "+u, target)
		}
		if user {
			return selects("npm", "npm_config_userconfig", "NPM_CONFIG_USERCONFIG")
		}
	case rec.System == manifest.TypeGit:
		// The probe's own classifier over the probe's own file set, with the
		// file the plan edits beside it: a construct that leaves the verdict
		// unchecked after the write is refused before it.
		// The environment that selects those files comes first: git converts
		// it before it opens any of them.
		if bad := GitEnvError(h.Getenv); bad != "" {
			return fmt.Errorf("%s: git does not start with %s, so it would read neither the rewrite nor the CA written to %s, and the install could not be verified. "+
				"Nothing was written. Unset the variable or give it a value git reads as a boolean (true, false, 1, 0), then re-run", rec.System, bad, target)
		}
		// And an empty selector is taken as one: git then reads no per-user
		// file, the one this plan writes included.
		if none := GitEnvNoFile(h.environ()); user && none != "" {
			return fmt.Errorf("%s: git reads %s. It would load neither the rewrite nor the CA written to %s, and the install could not be verified. "+
				"Nothing was written. Unset GIT_CONFIG_GLOBAL or point it at a configuration file, then re-run", rec.System, none, target)
		}
		files := append(GitConfigFilesIn(h.environ(), h.Home, h.Root), target)
		if bad := GitLoadError(files); bad != "" {
			return fmt.Errorf("%s: git fetch and git clone do not run with %s. git stops on a variable it cannot convert, whichever section holds it, and doctor refuses one it does not interpret, so whether git would read the rewrite and the CA written to %s could not be verified. "+
				"Nothing was written. Correct or remove that line (git config --file <file> --list names a line git cannot parse), then re-run", rec.System, bad, target)
		}
		if unread := GitRewriteUnread(files); unread != "" {
			return fmt.Errorf("%s: git rewrites URLs to %s, so whether git reaches bodega through it, and with it whether the CA written to %s is the one git verifies bodega against, cannot be told. "+
				"Nothing was written. Write that base as a URL git normalizes (git config --get-urlmatch http.sslCAInfo <base> names the error), or remove the rewrite, then re-run", rec.System, unread, target)
		}
		if unread := GitUnread(h.Getenv, files); len(unread) > 0 {
			return fmt.Errorf("%s: git takes configuration from %s, which this command does not read, so a setting there could outrank the CA written to %s unseen. "+
				"Nothing was written. Unset the variable, move included settings into the file itself, or write the header as [name] or [name \"subsection\"] alone on its line and the value on one line, then re-run", rec.System, unread[0], target)
		}
		if unmodeled := GitEnvUnmodeledIn(h.environ()); unmodeled != "" {
			return fmt.Errorf("%s: git reads %s, so whether git would accept bodega's certificate with the CA written to %s could not be verified. "+
				"Nothing was written, and the variable is left as it is. Unset it where git should be certified for bodega, then re-run", rec.System, unmodeled, target)
		}
		if user {
			return selects("git", "GIT_CONFIG_GLOBAL")
		}
	case rec.System == manifest.TypeApt:
		// apt's whole configuration, loaded as apt loads it: a statement apt
		// refuses in any file stops every apt command, whichever option it
		// names, and a rebuilt system store does not change that.
		conf, err := LoadAptConfig(h.Root, h.Getenv)
		if err != nil {
			return fmt.Errorf("%s: apt does not load its configuration (%w) and fails every command, so it would read neither the source written to %s nor the CA this command installs, and the install could not be verified. "+
				"Nothing was written. Repair what the error names (apt-config dump repeats a syntax error), then re-run", rec.System, err, target)
		}
		// What the https method does with that configuration before the
		// handshake, for bodega's host: an option it stops on leaves the CA
		// this command installs unread.
		if base, perr := url.Parse(h.Base); perr == nil && base.Scheme == "https" {
			if err := conf.HTTPSError(base.Hostname(), h.Root); err != nil {
				return fmt.Errorf("%s: apt's https method opens no TLS connection to bodega under apt's configuration (%w), so it would never verify bodega with the CA this command installs, and the install could not be verified. "+
					"Nothing was written. Correct or remove the option the error names, then re-run", rec.System, err)
			}
			if unmodeled := conf.TLSUnmodeled(base.Hostname()); unmodeled != "" {
				return fmt.Errorf("%s: apt's configuration sets %s, so whether apt would accept bodega's certificate with the CA this command installs could not be verified. "+
					"Nothing was written, and the option is left as it is. Remove it where apt should be certified for bodega, or add the CA to apt's trust by hand, then re-run", rec.System, unmodeled)
			}
			if u := conf.Uncertified(base.Hostname()); u != "" {
				return uncertified(rec.System, "apt's configuration sets "+u, target)
			}
		}
		// And its sources, the same way: an entry apt refuses in any file
		// leaves it reading none of them, the one this plan writes included.
		if _, err := LoadAptSources(h.Root); err != nil {
			return fmt.Errorf("%s: apt does not read its sources (%w) and fails every command that needs them, so it would fetch nothing from the source written to %s, and the install could not be verified. "+
				"Nothing was written. Repair or remove the entry the error names (apt update repeats it), then re-run", rec.System, err, target)
		}
	case rec.System == manifest.TypeHelm:
		// The file helm reads and the file the plan edits, each loaded whole
		// as helm loads it: a wrong type in a field no edit touches still
		// stops helm, and the merge would carry it into the rewrite.
		if none := HelmEnvNoFile(h.environ()); none != "" {
			return fmt.Errorf("%s: helm reads %s. It would load neither the repository written to %s nor verify bodega with the CA this command installs, and the install could not be verified. "+
				"Nothing was written. Unset HELM_REPOSITORY_CONFIG or point it at a repository file, then re-run", rec.System, none, target)
		}
		for _, f := range []string{HelmRepositoryFileIn(h.environ(), h.GOOS, h.Home), target} {
			if f == "" {
				continue
			}
			doc, err := LoadHelmFile(f)
			if err != nil {
				return fmt.Errorf("%s: helm refuses to load its repository file (%w) and fails every command that reads it, so it would read neither the repository nor the CA this command installs, and the install could not be verified. "+
					"Nothing was written. Fix that field so helm loads the file (helm repo update names it), then re-run", rec.System, err)
			}
			if doc == nil {
				continue
			}
			base, _ := url.Parse(h.Base)
			if data, err := plannedfs.ReadFile(f); err == nil {
				if u := HelmUncertified(f, data, base); u != "" {
					return uncertified(rec.System, "helm reads "+u, target)
				}
			}
			// The repositories at bodega, which this plan gives a caFile:
			// helm then loads each one's client certificate with it.
			for _, r := range doc.Repositories {
				if r == nil || base == nil {
					continue
				}
				if !namesBodega(r.URL, base) {
					continue
				}
				if err := r.ClientTLSError(true); err != nil {
					return helmNoClient(rec, f, err)
				}
			}
		}
	}
	// apt, the go command and helm verify through the system trust store,
	// which this command rebuilds: a variable that has their TLS library
	// read another file in its place leaves the anchor unread.
	if !slices.Contains(ownStoreSystems, rec.System) {
		if env := SystemStoreEnvIn(h.environ(), rec.System == manifest.TypeApt); env != "" {
			return fmt.Errorf("%s: the client reads %s, so it would not load the CA this command adds to the system trust store, and the install could not be verified. "+
				"Nothing was written. Unset the variable, or add the CA to the file or directory it names by hand, then re-run", rec.System, env)
		}
	}
	return nil
}

// plannedUncertified runs the certification checks over each file as the
// plan would write it, after every merge and before anything is written. The
// checks on the host's files judge settings against the URL they hold today,
// and a merge can move an entry to bodega carrying settings scoped to it,
// such as a helm repository's insecure_skip_tls_verify; containerd and
// Docker read their merged documents again for the same reason.
func (h CAHost) plannedUncertified(changes []Change, ca CA) error {
	base, _ := url.Parse(h.Base)
	for _, c := range changes {
		what := ""
		switch c.Record.System {
		case manifest.TypeHelm:
			if u := HelmUncertified(c.Target, c.New, base); u != "" {
				what = "helm would read " + u
			} else if u := helmForeignCAFile(c.Target, c.New, base, ca); u != "" {
				what = "helm would read " + u
			}
		case manifest.TypeGomod:
			if u := GoEnvUncertified(c.Target, c.New, base); u != "" {
				what = "the go env file would set " + u
			}
		case manifest.TypePypi:
			if u := PipUncertified([]PipLayer{{File: c.Target, Data: c.New}}, h.Getenv, base); u != "" {
				what = "pip's configuration would set " + u
			}
		}
		if what != "" {
			return uncertified(c.Record.System, what, c.Target)
		}
	}
	if err := h.containerdReads(changes); err != nil {
		return err
	}
	return h.dockerReads(changes)
}

// helmForeignCAFile names a repository at bodega whose caFile holds none of
// the certificates being installed: helm verifies that repository against
// its caFile alone, not the system store this command rebuilds.
func helmForeignCAFile(file string, data []byte, base *url.URL, ca CA) string {
	doc, err := ParseHelmFile(data)
	if err != nil || doc == nil || base == nil {
		return ""
	}
	for _, r := range doc.Repositories {
		if r == nil || r.CAFile == "" || !namesBodega(r.URL, base) {
			continue
		}
		held, _ := plannedfs.ReadFile(r.CAFile)
		if inFile, err := ParseCA(held); err == nil && slices.ContainsFunc(inFile.Certs, func(c *x509.Certificate) bool {
			return slices.ContainsFunc(ca.Certs, c.Equal)
		}) {
			continue
		}
		return fmt.Sprintf("the caFile %s of the repository %s in %s, which holds none of the certificates being installed: helm verifies that repository against its caFile alone, so the CA this command installs decides nothing for it", r.CAFile, r.Name, file)
	}
	return ""
}

// uncertified is the refusal for a setting one of the modeled lists does not
// hold, or one that turns verification off: what names it, and the file the
// plan would have written.
func uncertified(system, what, target string) error {
	return fmt.Errorf("%s: %s, so a CA installed for it through %s could not be certified. Nothing was written, and the setting is left as it is. %s, then re-run", system, what, target, uncertifiedNextStep)
}

// helmDuplicate refuses a plan that edits a repository by a name the file at
// path holds more than once.
func helmDuplicate(rec PlanRecord, path string, old, planned []byte) error {
	name := HelmDuplicate(old, planned)
	if name == "" {
		return nil
	}
	return fmt.Errorf("%s: %s holds more than one repository named %s, each with settings of its own, and this command edits a repository by its name, so which of them takes bodega's URL and which keep their credentials cannot be told. "+
		"Nothing was written. Remove or rename all but one (helm repo remove %s, then helm repo add), then re-run", rec.System, path, name, name)
}

func helmNoClient(rec PlanRecord, file string, err error) error {
	return fmt.Errorf("%s: helm builds no client for a repository at bodega in %s (%w), so it would never verify bodega with the CA this command installs, and the install could not be verified. "+
		"Nothing was written. Restore the files that repository's certFile and keyFile name, or remove both settings, then re-run", rec.System, file, err)
}

// helmClientTLS refuses a plan that leaves helm unable to build a client for
// a repository at bodega: planned is the file as the plan writes it, merged
// with the host's, where an entry the plan moves to bodega from another URL
// keeps the certFile and keyFile it had.
// helm loads that pair with the caFile this command adds, and an entry whose
// pair does not load reaches no repository, whichever CA it names.
func (h CAHost) helmClientTLS(rec PlanRecord, target string, planned []byte) error {
	doc, err := ParseHelmFile(planned)
	if err != nil {
		return fmt.Errorf("%s: the repository file this command would write to %s is one helm refuses to load (%w). Nothing was written", rec.System, target, err)
	}
	base, _ := url.Parse(h.Base)
	if doc == nil || base == nil {
		return nil
	}
	for _, r := range doc.Repositories {
		if r == nil {
			continue
		}
		if !namesBodega(r.URL, base) {
			continue
		}
		if err := r.ClientTLSError(true); err != nil {
			return helmNoClient(rec, target, err)
		}
	}
	return nil
}

// dockerReads refuses a plan for Docker Engine on a host whose dockerd would
// not load its daemon.json, as the plan leaves it: dockerd does not start
// with that file, so a ca.crt under certs.d would report an install no pull
// uses. A plan carrying Docker hosts.toml files is one for a dockerd on the
// containerd image store, judged by dockerHostsRead; on overlay2 dockerd
// reads none of them, so none is judged.
func (h CAHost) dockerReads(changes []Change) error {
	if err := h.dockerDaemonReads(changes); err != nil {
		return err
	}
	if !slices.ContainsFunc(changes, func(c Change) bool {
		return c.Record.System == manifest.TypeOCI && OCIRuntimeOf(c.Record.Path) == RuntimeDocker && filepath.Base(c.Target) == "hosts.toml"
	}) {
		return nil
	}
	return h.dockerHostsRead(changes)
}

// dockerHostsRead refuses a plan for a dockerd on the containerd image store
// that leaves a CA undecided once applied, judged per registry on the
// configuration dockerd resolves for it (ResolveDockerRegistry) over the
// tree as the plan leaves it: a planned file dockerd would not read
// (DockerHostsShadowed), a planned file its resolver discards, or a registry
// reaching bodega whose hosts skip verification there or whose certificate
// files do not load. The registries judged are the plan's, docker.io, and
// each one a directory under certs.d is named for; a file in a directory
// dockerd does not select for any registry is one it never reads.
func (h CAHost) dockerHostsRead(changes []Change) error {
	if err := DockerHostsShadowed(changes); err != nil {
		return err
	}
	root := h.Root
	files := map[string][]byte{}
	var planned []string
	var daemon []byte
	for _, c := range changes {
		if c.New != nil {
			files[c.Target] = c.New
		}
		if c.Record.System != manifest.TypeOCI || OCIRuntimeOf(c.Record.Path) != RuntimeDocker {
			continue
		}
		if strings.HasSuffix(c.Target, DockerDaemonPath) {
			root, daemon = strings.TrimSuffix(c.Target, DockerDaemonPath), c.New
		}
		if filepath.Base(c.Target) == "hosts.toml" {
			if _, err := ParseContainerdHostsFile(filepath.Dir(c.Target), c.New); err != nil {
				return fmt.Errorf("%s: dockerd discards its registry configuration (%s: %w) and pulls from the registry's own server instead, so it would use neither the bodega host nor the ca this command writes, and the install could not be verified. "+
					"Nothing was written. Fix that field so dockerd loads the file (its log names the same error at each pull), then re-run", manifest.TypeOCI, c.Target, err)
			}
			planned = append(planned, filepath.Base(filepath.Dir(c.Target)))
		}
	}
	if daemon == nil {
		daemon, _ = plannedfs.ReadFile(filepath.Join(root, DockerDaemonPath))
	}
	doc, _ := ParseDockerDaemonFile(daemon)
	if len(daemon) == 0 {
		doc = nil
	}
	base, _ := url.Parse(h.Base)
	certs := filepath.Join(root, DockerCertsDir)
	plannedCA := ""
	if m := h.dockerMirrorCA(changes); m.resolved != nil {
		plannedCA = filepath.Join(m.dir, "ca.crt")
	}
	return plannedfs.With(files, func() error {
		for _, reg := range DockerRegistries(certs, planned) {
			r := ResolveDockerRegistry(root, doc, reg)
			if r.Unread != nil {
				return fmt.Errorf("%s: what dockerd reads for %s could not be read (%w), so whether it uses the CA this command installs could not be verified. Nothing was written. Run doctor as root, then re-run", manifest.TypeOCI, reg, r.Unread)
			}
			reaches := slices.Contains(planned, reg)
			for _, host := range r.Hosts {
				if base == nil || host.Implicit || !namesBodega(host.Host, base) {
					continue
				}
				reaches = true
				switch {
				case host.SkipVerify != nil && *host.SkipVerify:
					return uncertified(manifest.TypeOCI, fmt.Sprintf("%s sets skip_verify = true for the host dockerd sends %s's pulls to at bodega: dockerd then accepts any certificate that host presents, so no CA decides what it trusts", r.Source, reg), r.Dir)
				case host.Insecure != "":
					return uncertified(manifest.TypeOCI, fmt.Sprintf("%s lists %s under insecure-registries, which dockerd applies to %s through the transport %s's host at bodega shares with it: dockerd then accepts any certificate that endpoint presents, so no CA decides what it trusts", DockerDaemonPath, host.Insecure, host.InsecureHost, reg), filepath.Join(root, DockerDaemonPath))
				}
			}
			if !reaches {
				continue
			}
			if err := r.tlsError(trim(h.Base), plannedCA); err != nil {
				return fmt.Errorf("%s: dockerd cannot load a certificate %s names (%w) and resolves no host for %s while it cannot, the bodega host included, so it would not use the ca this command writes, and the install could not be verified. "+
					"Nothing was written. Restore the file the error names or remove it, then re-run", manifest.TypeOCI, r.Source, err, reg)
			}
		}
		return nil
	})
}

func (h CAHost) dockerDaemonReads(changes []Change) error {
	if !slices.ContainsFunc(changes, func(c Change) bool {
		return c.Record.System == manifest.TypeOCI && OCIRuntimeOf(c.Record.Path) == RuntimeDocker
	}) {
		return nil
	}
	path := filepath.Join(h.Root, DockerDaemonPath)
	data, err := plannedfs.ReadFile(path)
	for _, c := range changes {
		if c.Record.System == manifest.TypeOCI && strings.HasSuffix(c.Record.Path, "/docker/daemon.json") {
			path, data, err = c.Target, c.New, nil
		}
	}
	mirrorCA := h.dockerMirrorCA(changes)
	byHand := "Add the CA to " + mirrorCA.byHand + " by hand"
	switch {
	case os.IsNotExist(err):
		return nil
	case err == nil:
		var doc *DockerDaemonFile
		doc, err = ParseDockerDaemonFile(data)
		switch {
		case err != nil:
		case doc.StartError != "":
			return fmt.Errorf("%s: dockerd loads %s and exits as it starts (%s), so it would use neither the mirror nor the CA this command installs, and the install could not be verified. "+
				"Nothing was written. Repair what the error names (dockerd --validate does not repeat it; starting dockerd does), then re-run", manifest.TypeOCI, path, doc.StartError)
		case doc.StartUnmodeled != "":
			return fmt.Errorf("%s: %s sets %s, which dockerd acts on against this host as it starts and may exit over, and this command reads no such host state, so whether dockerd runs to use the CA this command installs could not be verified. "+
				"Nothing was written, and the key is left as it is. %s", manifest.TypeOCI, path, doc.StartUnmodeled, byHand)
		case doc.TLSUnmodeled != "":
			return fmt.Errorf("%s: %s sets %s, which has dockerd load TLS files for its own listeners as it starts and exit when they do not load, so whether dockerd runs to use the CA this command installs could not be verified. "+
				"Nothing was written, and the key is left as it is. %s", manifest.TypeOCI, path, doc.TLSUnmodeled, byHand)
		}
		// Neither insecure-registries nor the mirror's certs.d reaches a
		// dockerd whose docker.io hosts.toml names its hosts: the hosts.toml
		// files this plan writes carry the TLS, judged by hostsFilesRead.
		if mirrorCA.dir == "" {
			break
		}
		if base, perr := url.Parse(h.Base); err == nil && perr == nil && doc.Insecure(base) != "" {
			return uncertified(manifest.TypeOCI, fmt.Sprintf("%s lists %s under insecure-registries, which covers bodega's endpoint: dockerd then accepts any certificate that endpoint presents, so no CA decides what it trusts", path, doc.Insecure(base)), filepath.Join(filepath.Dir(path), "certs.d"))
		}
		if base, perr := url.Parse(h.Base); mirrorCA.resolved != nil && perr == nil {
			for _, host := range mirrorCA.resolved.Hosts {
				if host.Insecure != "" && namesBodega(host.Host, base) {
					return uncertified(manifest.TypeOCI, fmt.Sprintf("%s lists %s under insecure-registries, which dockerd applies to %s through the transport docker.io's host at bodega shares with it: dockerd then accepts any certificate that endpoint presents, so no CA decides what it trusts", path, host.Insecure, host.InsecureHost), path)
				}
			}
		}
		if mirrorCA.hub != "" {
			return uncertified(manifest.TypeOCI, fmt.Sprintf("%s names one host for Docker Hub, whose TLS settings dockerd verifies registry-mirrors with in place of any certs.d file", mirrorCA.hub), mirrorCA.hub)
		}
		// On overlay2 dockerd looks up certs.d by the mirror's host as
		// spelled, and this command writes only certs.d/<bodega's host>:
		// another spelling of bodega reads a directory without the CA.
		if base, perr := url.Parse(h.Base); err == nil && perr == nil && !mirrorCA.containerd {
			for _, m := range doc.Mirrors {
				if p, perr := url.Parse(m); perr == nil && namesBodega(m, base) && p.Host != base.Host {
					return uncertified(manifest.TypeOCI, fmt.Sprintf("%s lists the mirror %s, which reaches bodega under another spelling of %s, and dockerd reads certificates for it from certs.d/%s, not the certs.d/%s this command writes", path, m, base.Host, p.Host, base.Host), filepath.Join(filepath.Dir(path), "certs.d"))
				}
			}
		}
	}
	if err != nil {
		return fmt.Errorf("%s: dockerd refuses to load %s (%w) and does not start, so it would use neither the mirror nor the CA this command installs, and the install could not be verified. "+
			"Nothing was written. Repair what the error names (dockerd --validate repeats it), then re-run", manifest.TypeOCI, path, err)
	}
	// The certs.d directory the ca.crt goes into, loaded whole as dockerd
	// loads it for the mirror: a client certificate there with no key stops
	// dockerd configuring TLS for the host at all.
	if mirrorCA.resolved != nil {
		if err := mirrorCA.resolved.tlsError("", filepath.Join(mirrorCA.dir, "ca.crt")); err != nil {
			return fmt.Errorf("%s: dockerd cannot load a certificate in %s (%w) and resolves no host for Docker Hub while it cannot, its mirrors included, so it would not use the CA this command installs there, and the install could not be verified. "+
				"Nothing was written. Repair or remove the file the error names (each *.crt there must hold a PEM certificate), then re-run", manifest.TypeOCI, mirrorCA.dir, err)
		}
	} else if mirrorCA.dir != "" {
		if err := DockerCertsDirError(mirrorCA.dir, "ca.crt"); err != nil {
			return fmt.Errorf("%s: dockerd does not load the certificates in %s (%w) and sends that host nothing while it cannot, so it would not use the CA this command installs there, and the install could not be verified. "+
				"Nothing was written. Repair what the error names (a CA certificate takes the extension .crt, a client certificate a .cert with its .key beside it), then re-run", manifest.TypeOCI, mirrorCA.dir, err)
		}
	}
	return nil
}

// dockerMirror is where dockerd, as the plan leaves it, reads the CA it
// verifies a registry-mirrors host with.
type dockerMirror struct {
	// containerd reports the containerd image store.
	containerd bool
	// dir is the certs.d directory whose *.crt files dockerd adds to the
	// system roots for the mirror, "" where registry-mirrors and
	// insecure-registries do not apply (DockerRegistry.Legacy).
	dir string
	// hub is a docker.io hosts.toml with one host, whose TLS settings
	// stand in for dir's files.
	hub string
	// resolved is docker.io's configuration where dir's certificate files
	// are what containerd's loadCertFiles reads for it.
	resolved *DockerRegistry
	// byHand is where an operator adds the CA by hand.
	byHand string
}

// dockerMirrorCA decides dockerMirror for the plan: on overlay2 the mirror's
// certs.d/<bodega's host>, and on the containerd image store what
// ResolveDockerRegistry says of docker.io as the plan leaves the tree, given
// the registry-mirrors entry the plan sets. The image store is the host's,
// since the plan's daemon.json changes registry-mirrors alone.
func (h CAHost) dockerMirrorCA(changes []Change) dockerMirror {
	root := h.Root
	files := map[string][]byte{}
	var daemon []byte
	for _, c := range changes {
		if c.Record.System == manifest.TypeOCI && strings.HasSuffix(c.Target, DockerDaemonPath) {
			root, daemon = strings.TrimSuffix(c.Target, DockerDaemonPath), c.New
		}
		if c.New != nil && filepath.Base(c.Target) == "hosts.toml" {
			files[c.Target] = c.New
		}
	}
	host := "<bodega host>"
	if base, err := url.Parse(h.Base); err == nil && base.Host != "" {
		host = base.Host
	}
	containerd, err := DockerContainerdStore(root)
	if err != nil || !containerd {
		return dockerMirror{dir: filepath.Join(root, DockerCertsDir, host), byHand: DockerCertsDir + "/" + host + "/ca.crt"}
	}
	if daemon == nil {
		daemon, _ = plannedfs.ReadFile(filepath.Join(root, DockerDaemonPath))
	}
	doc, _ := ParseDockerDaemonFile(daemon)
	if doc == nil {
		doc = &DockerDaemonFile{}
	}
	// The plan's whole daemon.json, not its mirror alone: insecure-registries
	// covering any host merged with the mirror reaches the mirror too.
	if !slices.Contains(doc.Mirrors, h.Base) {
		doc.Mirrors = append(slices.Clone(doc.Mirrors), h.Base)
	}
	var hub DockerRegistry
	_ = plannedfs.With(files, func() error {
		hub = ResolveDockerRegistry(root, doc, "docker.io")
		return nil
	})
	switch {
	case !hub.Legacy:
		return dockerMirror{containerd: true, byHand: "the ca of bodega's host table in each " + DockerCertsDir + "/<registry>/hosts.toml"}
	case hub.Dir != "" && hub.Source == filepath.Join(hub.Dir, "hosts.toml"):
		return dockerMirror{containerd: true, dir: hub.Dir, hub: hub.Source, byHand: "the ca of the one host in " + hub.Source}
	}
	dir := cmp.Or(hub.Dir, filepath.Join(root, DockerHubCertsDir))
	return dockerMirror{containerd: true, dir: dir, resolved: &hub, byHand: filepath.Join(dir, "ca.crt")}
}

// containerdReads refuses a plan that writes containerd's hosts.toml on a
// host whose containerd would not read it: a config.toml, as the plan leaves
// it, that does not resolve, one that disables the CRI plugin, which is what
// reads the registry configuration, or a hosts.toml containerd discards. None
// is repaired here. Enabling a plugin its owner disabled is not this
// command's call, and a ca in a file nothing loads would report an install no
// pull uses.
func (h CAHost) containerdReads(changes []Change) error {
	if !slices.ContainsFunc(changes, func(c Change) bool {
		return c.Record.System == manifest.TypeOCI && OCIRuntimeOf(c.Record.Path) == RuntimeContainerd
	}) {
		return nil
	}
	path := filepath.Join(h.Root, ContainerdConfigPath)
	data, err := plannedfs.ReadFile(path)
	for _, c := range changes {
		if c.Record.System == manifest.TypeOCI && strings.HasSuffix(c.Record.Path, "/containerd/config.toml") {
			path, data, err = c.Target, c.New, nil
		}
	}
	var roots []string
	switch {
	case os.IsNotExist(err):
	case err != nil:
		return fmt.Errorf("%s: read %s, which says where containerd reads its registry configuration: %w. Run this command as an account that can read it", manifest.TypeOCI, path, err)
	default:
		eff, err := ResolveContainerdConfig("", path, data)
		switch {
		case err != nil:
			return fmt.Errorf("%s: containerd's configuration at %s does not resolve (%w), so which hosts.toml files containerd reads cannot be told and a CA written for it could not be verified. "+
				"Repair it, then re-run", manifest.TypeOCI, path, err)
		case eff.CRIDisabled:
			return fmt.Errorf("%s: %s disables containerd's CRI plugin (disabled_plugins), and that plugin is what reads hosts.toml and the ca this command writes there, so containerd would use neither and the install could not be verified. "+
				"Where this host pulls through containerd's CRI, remove the plugin from disabled_plugins, restart containerd and re-run; where only Docker Engine pulls here, add the CA to /etc/docker/certs.d/<bodega host>/ca.crt by hand", manifest.TypeOCI, path)
		case eff.Invalid != "":
			return fmt.Errorf("%s: containerd refuses to load its configuration at %s (%s) and does not start, so it would read neither hosts.toml nor the ca this command writes there, and the install could not be verified. "+
				"Nothing was written. Repair what the error names, then re-run", manifest.TypeOCI, path, eff.Invalid)
		case eff.ConfigPath != "":
			roots = strings.Split(eff.ConfigPath, ":")
		}
	}
	return h.hostsFilesRead(changes, RuntimeContainerd, roots)
}

// hostsFilesRead refuses a plan whose hosts.toml files for rt, under roots,
// leave a CA undecided once the plan is applied: one containerd's resolver
// discards, one that skips verification for bodega, or one naming a
// certificate file that does not load. dockerd on the containerd image store
// reads /etc/docker/certs.d through that same resolver, so it is judged the
// same way as containerd.
func (h CAHost) hostsFilesRead(changes []Change, rt string, roots []string) error {
	client := map[string]string{RuntimeContainerd: "containerd", RuntimeDocker: "dockerd"}[rt]
	// Every hosts.toml the client loads, and every one the plan edits, read
	// whole as the resolver reads it, whether or not this plan changes it: a
	// wrong type in a field no edit touches makes the resolver discard the
	// file, and the merge would carry that field into the rewrite.
	files := ContainerdHostsFiles(h.Root, roots)
	var planned []string
	for _, c := range changes {
		if c.Record.System == manifest.TypeOCI && OCIRuntimeOf(c.Record.Path) == rt && filepath.Base(c.Target) == "hosts.toml" {
			planned = append(planned, c.Target)
			if !slices.Contains(files, c.Target) {
				files = append(files, c.Target)
			}
		}
	}
	plannedData := map[string][]byte{}
	for _, c := range changes {
		if slices.Contains(planned, c.Target) && c.New != nil {
			plannedData[c.Target] = c.New
		}
	}
	base, _ := url.Parse(h.Base)
	for _, f := range files {
		doc, err := LoadContainerdHostsFile(f)
		if data, ok := plannedData[f]; ok {
			doc, err = ParseContainerdHostsFile(filepath.Dir(f), data)
		}
		// A file with no server key takes its server from the registry
		// directory it sits in, so its top-level table is bodega's when that
		// directory names bodega.
		atBodega := func(key string) bool {
			return base != nil && (namesBodega(key, base) || key == "" && namesBodega(filepath.Base(filepath.Dir(f)), base))
		}
		if err != nil {
			return fmt.Errorf("%s: %s discards its registry configuration (%w) and pulls from the registry's own server instead, so it would use neither the bodega host nor the ca this command writes, and the install could not be verified. "+
				"Nothing was written. Fix that field so %s loads the file (its log names the same error at each pull), then re-run", manifest.TypeOCI, client, err, client)
		}
		// The certificate files of each registry that reaches bodega, the
		// ones this plan edits and any that already name it, which is the set
		// the verdict reads. The ca of bodega's own host table is the plan's
		// to replace; every other file such a hosts.toml names has to load
		// as it stands.
		reaches := slices.Contains(planned, f) || doc != nil && slices.ContainsFunc(doc.Hosts, func(host ContainerdRegistryHost) bool { return atBodega(host.Key) })
		if !reaches {
			continue
		}
		if key := doc.SkipsVerify(atBodega); key != "" {
			return uncertified(manifest.TypeOCI, fmt.Sprintf("%s sets skip_verify = true for the host %s: %s then accepts any certificate that host presents, so no CA decides what it trusts", f, key, client), f)
		}
		if err := doc.TLSError(trim(h.Base)); err != nil {
			return fmt.Errorf("%s: %s cannot load a certificate %s names (%w) and resolves no host for that registry while it cannot, the bodega host included, so it would not use the ca this command writes, and the install could not be verified. "+
				"Nothing was written. Restore the file the error names or remove the setting naming it, then re-run", manifest.TypeOCI, client, f, err)
		}
	}
	return nil
}

// caTarget is where this host keeps the copy of the CA that a setting in the
// file a plan writes at planPath names: under the home directory for a
// per-user file, under Root otherwise.
func (h CAHost) caTarget(planPath string) (string, error) {
	if strings.HasPrefix(planPath, "~/") {
		return TargetPath(CAUserPath, h.Home)
	}
	target, err := TargetPath(CASharedPath, h.Home)
	if err != nil {
		return "", err
	}
	return filepath.Join(h.Root, target), nil
}

// CAInstall is a plan with a CA added to it.
type CAInstall struct {
	// Changes is the plan's changes with the CA setting merged into each
	// file a client reads one from, followed by the certificate files.
	Changes []Change
	// Step is the command that rebuilds the system trust store from the
	// anchors in Changes, or nil when the store the host's clients read
	// already holds every one of them.
	Step []string
	// System lists the systems whose anchors went into the operating
	// system's trust store. For every other system the plan left that store
	// as it was.
	System []string
}

// systemStore is where one operating system family reads trust anchors, one
// certificate to a file, the command that rebuilds its store from them, and
// the files that command writes, which are what the host's clients read.
type systemStore struct {
	dir, ext string
	step     []string
	live     []string
	// anchors lists every file under root the rebuild reads, by the
	// platform's own selection rule. Nil where that rule is not modeled: a
	// replaced anchor's roots then leave the proposed store even if another
	// file still supplies them, which can refuse a plan but never passes one
	// the rebuild would fail.
	anchors func(root string) []string
}

// systemStoreFor resolves the trust store of the host. certctl before FreeBSD
// 14 reads only *.pem from its trust path, so that is the extension there,
// and before 15 it writes hashed links and no bundle, so both are read. Two
// certificates of one subject hash to one name and take suffixes .0 and .1,
// so every numbered entry is read, not the first.
func systemStoreFor(h CAHost) (systemStore, error) {
	if h.GOOS == OSFreeBSD {
		return systemStore{"/usr/local/share/certs", ".pem", []string{"certctl", "rehash"},
			[]string{"/etc/ssl/cert.pem", "/etc/ssl/certs/*.[0-9]*"}, nil}, nil
	}
	if h.GOOS == OSLinux {
		for _, id := range osReleaseFamily(h.OSRelease) {
			switch id {
			case "debian", "ubuntu":
				return systemStore{"/usr/local/share/ca-certificates", ".crt", []string{"update-ca-certificates"},
					[]string{"/etc/ssl/certs/ca-certificates.crt"}, debianAnchors}, nil
			case "rhel", "fedora", "centos":
				return systemStore{"/etc/pki/ca-trust/source/anchors", ".pem", []string{"update-ca-trust", "extract"},
					[]string{"/etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem"}, nil}, nil
			}
		}
	}
	return systemStore{}, fmt.Errorf("doctor installs into the system trust store on Debian and Ubuntu, the RHEL family and FreeBSD, and this host is none of them")
}

// roots reads every certificate in the files the rebuild command last wrote
// under root, which are what the host's clients verify against.
func (s systemStore) roots(root string) []*x509.Certificate {
	var out []*x509.Certificate
	for _, pattern := range s.live {
		files, _ := plannedfs.Glob(filepath.Join(root, pattern))
		for _, f := range files {
			data, err := plannedfs.ReadFile(f)
			if err != nil {
				continue
			}
			out = append(out, pemCerts(data)...)
		}
	}
	return out
}

// holds reports whether the store the rebuild command last wrote under root
// carries every certificate. An anchor file in place proves nothing on its
// own: the command may have failed after the file was written.
func (s systemStore) holds(root string, certs []*x509.Certificate) bool {
	have := map[[sha256.Size]byte]bool{}
	for _, c := range s.roots(root) {
		have[sha256.Sum256(c.Raw)] = true
	}
	for _, c := range certs {
		if !have[sha256.Sum256(c.Raw)] {
			return false
		}
	}
	return true
}

// SystemRoots reads the operating system's trust store from the files its
// rebuild command writes, as they stand now. A process that loaded the store
// before a rebuild keeps the roots it loaded, so a verdict owed after one is
// reached against these. It errs on a host whose store doctor does not
// install into.
func SystemRoots(h CAHost) ([]*x509.Certificate, error) {
	store, err := systemStoreFor(h)
	if err != nil {
		return nil, err
	}
	return store.roots(h.Root), nil
}

// ProposedSystemRoots is the system trust store as its rebuild would leave
// it once changes are written. The rebuild regenerates the store from its
// anchors, so an anchor file a change rewrites takes the certificates it held
// out of the store, and every anchor changes write puts its own in. Run under
// plannedfs.With(changes), the store's other files read as they stand.
func ProposedSystemRoots(h CAHost, changes []Change) ([]*x509.Certificate, error) {
	store, err := systemStoreFor(h)
	if err != nil {
		return nil, err
	}
	dir := filepath.Join(h.Root, store.dir)
	gone := map[[sha256.Size]byte]bool{}
	var added []*x509.Certificate
	for _, c := range changes {
		if filepath.Dir(c.Target) != dir {
			continue
		}
		if c.Existed && !c.Unchanged() {
			for _, old := range pemCerts(c.Old) {
				gone[sha256.Sum256(old.Raw)] = true
			}
		}
		added = append(added, pemCerts(c.New)...)
	}
	if len(gone) > 0 && store.anchors != nil {
		// An anchor that is a file the plan rewrites in place is that file,
		// whatever name, symlink or hard link reaches it: its proposed bytes
		// are already in added, and its bytes on disk are the ones the plan
		// replaces.
		changed := map[string]bool{}
		var changedFiles []os.FileInfo
		for _, c := range changes {
			changed[resolved(c.Target)] = true
			if info, err := os.Stat(c.Target); err == nil {
				changedFiles = append(changedFiles, info)
			}
		}
		for _, f := range store.anchors(h.Root) {
			if changed[resolved(f)] || sameAsAny(f, changedFiles) {
				continue
			}
			if data, err := plannedfs.ReadFile(f); err == nil {
				for _, c := range pemCerts(data) {
					delete(gone, sha256.Sum256(c.Raw))
				}
			}
		}
	}
	var out []*x509.Certificate
	for _, r := range store.roots(h.Root) {
		if !gone[sha256.Sum256(r.Raw)] {
			out = append(out, r)
		}
	}
	return append(out, added...), nil
}

// debianAnchors is update-ca-certificates' input: each certificate
// /etc/ca-certificates.conf enables under /usr/share/ca-certificates, then
// every local *.crt.
func debianAnchors(root string) []string {
	var out []string
	if conf, err := plannedfs.ReadFile(filepath.Join(root, "etc/ca-certificates.conf")); err == nil {
		out = append(out, confAnchors(filepath.Join(root, "usr/share/ca-certificates"), conf)...)
	}
	return append(out, crtTree(filepath.Join(root, "usr/local/share/ca-certificates"))...)
}

// confAnchors reads ca-certificates.conf as update-ca-certificates does: an
// empty line, or one opening with # or !, selects nothing; any other names a
// file below dir, trimmed of the blanks read -r strips, and counts when it is
// a regular file.
func confAnchors(dir string, conf []byte) []string {
	var out []string
	for _, line := range strings.Split(string(conf), "\n") {
		if line == "" || line[0] == '#' || line[0] == '!' {
			continue
		}
		name := strings.Trim(line, " \t")
		if name == "" {
			continue
		}
		p := filepath.Join(dir, name)
		if info, err := plannedfs.Stat(p); err == nil && info.Mode().IsRegular() {
			out = append(out, p)
		}
	}
	return out
}

// sameAsAny reports whether path is, on disk, the same file as one of files.
func sameAsAny(path string, files []os.FileInfo) bool {
	info, err := os.Stat(path)
	if err != nil {
		return false
	}
	for _, f := range files {
		if os.SameFile(info, f) {
			return true
		}
	}
	return false
}

// resolved is path with every symlink on disk followed, or path cleaned when
// it does not resolve (a file the plan has yet to create).
func resolved(path string) string {
	if real, err := filepath.EvalSymlinks(path); err == nil {
		return real
	}
	return filepath.Clean(path)
}

// crtTree is update-ca-certificates' selection of local anchors: every
// regular file named *.crt below dir, symlinks followed (find -L dir -type f
// -name '*.crt').
func crtTree(dir string) []string {
	var out []string
	var walk func(d string, depth int)
	walk = func(d string, depth int) {
		if depth > 32 {
			return
		}
		entries, err := plannedfs.ReadDir(d)
		if err != nil {
			return
		}
		for _, e := range entries {
			p := filepath.Join(d, e.Name())
			info, err := plannedfs.Stat(p)
			if err != nil {
				continue
			}
			switch {
			case info.IsDir():
				walk(p, depth+1)
			case info.Mode().IsRegular() && strings.HasSuffix(e.Name(), ".crt"):
				out = append(out, p)
			}
		}
	}
	walk(dir, 0)
	return out
}

func pemCerts(data []byte) []*x509.Certificate {
	var out []*x509.Certificate
	for block, rest := pem.Decode(data); block != nil; block, rest = pem.Decode(rest) {
		if c, err := x509.ParseCertificate(block.Bytes); err == nil {
			out = append(out, c)
		}
	}
	return out
}

// osReleaseFamily is ID followed by each ID_LIKE entry, the order os-release
// gives for "what this distribution is, then what it derives from".
func osReleaseFamily(data []byte) []string {
	var id string
	var like []string
	for _, line := range strings.Split(string(data), "\n") {
		key, val, ok := strings.Cut(strings.TrimSpace(line), "=")
		if !ok {
			continue
		}
		val = strings.Trim(strings.TrimSpace(val), `"'`)
		switch key {
		case "ID":
			id = val
		case "ID_LIKE":
			like = strings.Fields(val)
		}
	}
	return append([]string{id}, like...)
}

// ownStoreSystems are the systems whose client reads a CA from its own
// setting, and systemStoreSystems the ones whose client verifies through the
// operating system's trust store. Together they are every system a CA is
// installed for.
var (
	ownStoreSystems    = []string{manifest.TypeNpm, manifest.TypePypi, manifest.TypeOCI, manifest.TypeGit}
	systemStoreSystems = []string{manifest.TypeApt, manifest.TypeGomod, manifest.TypeHelm}
)

// CAUnsupported is the error for a plan record no CA is installed for, nil
// for one that is: a system outside the two lists above, and under oci the
// registries.conf podman, buildah and CRI-O read. Each of those clients
// selects its trust by rules this package does not port, so a CA written for
// one could report an install the client never reads. A record naming only a
// system answers for the system alone.
func CAUnsupported(rec PlanRecord) error {
	supported := strings.Join(systemStoreSystems, ", ") + ", " + strings.Join(ownStoreSystems, ", ")
	switch {
	case !slices.Contains(systemStoreSystems, rec.System) && !slices.Contains(ownStoreSystems, rec.System):
		return fmt.Errorf("%s: private-CA installation for %s is not supported; --ca-file installs a CA for %s. "+
			"Configure %s in a run without --ca-file, and add the CA to the trust store its client reads by hand",
			rec.System, rec.System, supported, rec.System)
	case rec.System == manifest.TypeOCI && OCIRuntimeOf(rec.Path) == RuntimePodman:
		return fmt.Errorf("%s: private-CA installation for podman, buildah and CRI-O is not supported, and this host's plan writes %s for them; under %s, --ca-file installs a CA for Docker Engine and containerd alone. "+
			"Configure %s in a run without --ca-file, and add the CA to the certs.d directory those clients read by hand",
			rec.System, rec.Path, rec.System, rec.System)
	case rec.System == manifest.TypeOCI && rec.Path == DockerDesktopDaemonPath:
		return fmt.Errorf("%s: private-CA installation for Docker Desktop is not supported, and this host's plan writes %s for it; Docker Desktop trusts the CAs in the macOS keychain. "+
			"Configure %s in a run without --ca-file, and add the CA to the keychain by hand",
			rec.System, rec.Path, rec.System)
	}
	return nil
}

// AddCA plans the install of ca for every system changes configures: the
// client's own setting merged into the file the plan already writes for npm,
// pip, git and containerd, a ca.crt in the directory Docker reads per
// registry host, and for apt, go and helm an anchor in the operating system's
// trust store. A change for any other client is refused before an edit is
// built, as CAUnsupported words it.
//
// A client that reads an existing configuration file ahead of the plan's (a
// pip.conf pip loads later, npm's userconfig, GIT_CONFIG_GLOBAL, a git section
// scoped to a longer URL) gets the edit in that file too, as a change of its
// own: the plan's file alone would leave the client reading its old settings.
//
// Every file the plan edits that already exists keeps what the plan does not
// set, whether its client reads a CA setting or the system store: kindOf
// names how each format takes the plan's settings, where a plan without a CA
// replaces the file whole.
//
// The certificate files follow the plan's own changes, because Apply writes
// last to first: a setting naming a CA file is written only after that file.
func AddCA(changes []Change, ca CA, h CAHost) (CAInstall, error) {
	base, err := url.Parse(h.Base)
	if err != nil || base.Host == "" {
		return CAInstall{}, fmt.Errorf("%q is not a URL with a host", h.Base)
	}
	if base.Scheme != "https" {
		return CAInstall{}, fmt.Errorf("%s is plain http, where no client verifies a certificate, so there is no CA to install", h.Base)
	}
	for _, c := range changes {
		if err := CAUnsupported(c.Record); err != nil {
			return CAInstall{}, err
		}
	}
	if err := h.containerdReads(changes); err != nil {
		return CAInstall{}, err
	}
	if err := h.dockerReads(changes); err != nil {
		return CAInstall{}, err
	}
	in := CAInstall{Changes: slices.Clone(changes)}
	var files []Change
	// resolve turns a path as a plan writes it into this host's: ~/ under the
	// home directory, anything else under Root.
	resolve := func(path string) (string, error) {
		target, err := targetPath(path, h.Home, h.npm())
		if err != nil || strings.HasPrefix(path, "~/") {
			return target, err
		}
		return filepath.Join(h.Root, target), nil
	}
	addFile := func(system, target string, content []byte) error {
		if slices.ContainsFunc(files, func(c Change) bool { return c.Target == target }) {
			return nil
		}
		sum := sha256.Sum256(content)
		c, err := NewChange(PlanRecord{System: system, Action: PlanInstall, Path: target, SHA256: hex.EncodeToString(sum[:])}, content, h.Home)
		if err != nil {
			return err
		}
		files = append(files, c)
		return nil
	}
	// sharedPath is where the copy a setting in the file at planPath names
	// goes, and shared installs it.
	sharedPath := h.caTarget
	shared := func(planPath string) (string, error) {
		target, err := sharedPath(planPath)
		if err != nil {
			return "", err
		}
		return target, addFile(SystemCA, target, ca.PEM)
	}

	var system []string
	var selected []Change
	for i, c := range in.Changes {
		rec := c.Record
		if err := h.ignored(rec, c.Target); err != nil {
			return CAInstall{}, err
		}
		if rec.System == manifest.TypePypi {
			if err := h.pipCommandIndex(rec, c.Target, c.New); err != nil {
				return CAInstall{}, err
			}
		}
		if rec.System == manifest.TypeGomod {
			if err := h.goProxyRefused(rec, c.Target, c.New); err != nil {
				return CAInstall{}, err
			}
		}
		// header and line are the CA setting and the section it belongs
		// under.
		kind := kindOf(rec)
		var header string
		var line func(caPath string) string
		switch {
		case !slices.Contains(ownStoreSystems, rec.System):
			if !slices.Contains(system, rec.System) {
				system = append(system, rec.System)
			}
		case rec.System == manifest.TypeNpm && rec.Path != NodeMirrorSystemPath && rec.Path != NodeMirrorUserPath:
			line = func(caPath string) string { return "cafile=" + caPath }
		case rec.System == manifest.TypePypi:
			header = "[global]"
			line = func(caPath string) string { return "cert = " + caPath }
		case rec.System == manifest.TypeGit:
			header = fmt.Sprintf("[http %q]", trim(h.Base)+"/")
			line = func(caPath string) string { return "\tsslCAInfo = " + gitQuote(caPath) }
		case rec.System == manifest.TypeOCI && strings.HasSuffix(rec.Path, "/hosts.toml"):
			header = "[host." + jsonString(trim(h.Base)) + "]"
			line = func(caPath string) string { return "  ca = " + jsonString(caPath) }
		case rec.System == manifest.TypeOCI && OCIRuntimeOf(rec.Path) == RuntimeDocker:
			// Docker reads certs.d beside daemon.json, keyed on overlay2 by
			// the host and port of the mirror, and on the containerd image
			// store by docker.io, whose transport the mirror shares.
			dir := filepath.Join(filepath.Dir(c.Target), "certs.d", base.Host)
			if m := h.dockerMirrorCA(changes); m.containerd && m.dir != "" {
				dir = m.dir
			}
			if err := addFile(rec.System, filepath.Join(dir, "ca.crt"), ca.PEM); err != nil {
				return CAInstall{}, err
			}
		}
		// unreadSection refuses a file holding a section header the merge
		// does not match sections by, before any edit is built on it.
		unreadSection := func(target string, body []string) error {
			if kind.unread == nil {
				return nil
			}
			if stray := kind.unread(body); stray != "" {
				return fmt.Errorf("%s: %s holds the line %q, which opens a section in a form this merge does not match sections by, so a setting under it could outrank or repeat the plan's unseen. "+
					"Write the header as [name] alone on its line (git also takes [name \"subsection\"] and a trailing comment), or move the file aside, then re-run", rec.System, target, stray)
			}
			return nil
		}
		refuse := func(target string, err error) error {
			return fmt.Errorf("%s: %s with bodega's settings merged in would not read as the plan sets it (%w). "+
				"It holds a form this merge does not edit, such as a value spanning several lines or a table spelled another way; move the file aside and re-run to have it written whole", rec.System, target, err)
		}
		if line == nil {
			if rec.System == manifest.TypeHelm {
				planned := c.planned
				if planned == nil {
					planned = c.New
				}
				if err := helmDuplicate(rec, c.Target, c.Old, planned); err != nil {
					return CAInstall{}, err
				}
				for _, sh := range h.shadows(rec, c.Target, c.New) {
					if old, err := plannedfs.ReadFile(sh.path); err == nil {
						if err := helmDuplicate(rec, sh.path, old, planned); err != nil {
							return CAInstall{}, err
						}
					}
				}
			}
			switch {
			case !c.Existed || c.Unchanged():
			case kind.whole() && bytes.Equal(c.New, c.planned):
				// No merger has kept this file's other lines: the plan's
				// rendering is all c.New holds.
				kept, err := keepWhole(c.Old, c.New)
				if err != nil {
					return CAInstall{}, fmt.Errorf("%s: %s is written whole and already exists: %w, so replacing it could delete what you added. "+
						"Move the file aside and re-run to have it written whole, then add your own lines back", rec.System, c.Target, err)
				}
				in.Changes[i].New = kept
			default:
				merged, err := kind.merge(c.Old, c.New)
				if err != nil {
					return CAInstall{}, refuse(c.Target, err)
				}
				in.Changes[i].New = merged
			}
			if rec.System == manifest.TypeHelm {
				if err := h.helmClientTLS(rec, c.Target, in.Changes[i].New); err != nil {
					return CAInstall{}, err
				}
			}
			// A file the environment has this client read in place of the
			// plan's takes the same merge, whichever store the client
			// verifies through: its entry may name a CA that replaces the
			// system store, and the plan's file is never opened.
			for _, sh := range h.shadows(rec, c.Target, c.New) {
				if !sh.whole || kind.whole() || slices.ContainsFunc(selected, func(o Change) bool { return o.Target == sh.path }) {
					continue
				}
				old, err := plannedfs.ReadFile(sh.path)
				if err != nil {
					return CAInstall{}, fmt.Errorf("%s: read %s, which this client reads in place of %s: %w", rec.System, sh.path, c.Target, err)
				}
				planned := c.planned
				if planned == nil {
					planned = c.New
				}
				merged, err := kind.merge(old, planned)
				if err != nil {
					return CAInstall{}, refuse(sh.path, err)
				}
				if rec.System == manifest.TypeHelm {
					if err := h.helmClientTLS(rec, sh.path, merged); err != nil {
						return CAInstall{}, err
					}
				}
				also := rec
				also.Path = sh.path
				selected = append(selected, Change{Record: also, Target: sh.path, Old: old, Existed: true, New: merged})
			}
			continue
		}
		caPath, err := shared(rec.Path)
		if err != nil {
			return CAInstall{}, fmt.Errorf("%s: %w", rec.System, err)
		}
		// The path is written into a line-based file, where a line break
		// would end the setting and start another one the client reads.
		if strings.ContainsFunc(caPath, unicode.IsControl) {
			return CAInstall{}, fmt.Errorf("%s: the CA's path %q holds a control character, which would split the setting written to %s into lines the client reads as settings of their own. Nothing was written. Use a home directory and CA path without one, then re-run", rec.System, caPath, c.Target)
		}
		// npm/ini ends an unquoted value at # or ;, so cafile would name a
		// truncated path.
		// It also unescapes a backslash.
		if rec.System == manifest.TypeNpm && strings.ContainsAny(caPath, `#;\`) {
			return CAInstall{}, fmt.Errorf("%s: the CA's path %q holds #, ; or a backslash, which npm reads as a comment or an escape in the cafile line written to %s, so npm would look for a file that does not exist. Nothing was written. Use a home directory and CA path without them, then re-run", rec.System, caPath, c.Target)
		}
		set := []string{line(caPath)}
		// outranking lists the sections of body whose own CA setting the
		// client reads ahead of the one under header: for pip a command's
		// section, which outranks [global] (every section but [global] when
		// the file loads before the plan's), and for git a section scoped to
		// a URL at or below bodega's.
		outranking := func(body []string, earlier bool) []string {
			switch rec.System {
			case manifest.TypePypi:
				all := sectionsSetting(body, "cert", *kind.rules)
				if earlier {
					all = slices.DeleteFunc(all, func(s string) bool { return s == header })
				}
				return all
			case manifest.TypeGit:
				return gitShadowHeaders(body, h.Base)
			}
			return nil
		}
		// edit is the plan's file with the CA setting in it, merged into old
		// when the host holds a file there.
		edit := func(target string, old, planned []byte, existed bool) ([]byte, error) {
			body := splitBody(planned)
			if existed {
				if err := unreadSection(target, splitBody(old)); err != nil {
					return nil, err
				}
				// planned holds the plan's file and nothing of the host's but
				// a credential; the host's file is what the settings join.
				body = mergeSettings(splitBody(old), body, *kind.rules)
			}
			// A setting in a section leads it, so it reads beside the header
			// that scopes it; npm's file has no sections, and it ends the
			// file.
			body = setSection(body, header, set, *kind.rules, header != "")
			for _, other := range outranking(body, false) {
				if other != header {
					body = setSection(body, other, set, *kind.rules, false)
				}
			}
			merged := joinBody(body)
			if kind.holds != nil {
				if err := kind.holds(merged, planned); err != nil {
					return nil, refuse(target, err)
				}
			}
			if existed {
				// What the plan sets here is its file and the CA setting, under
				// whichever section carries one.
				sets := append(splitBody(planned), set...)
				if err := linesKeep(splitBody(old), body, sets, *kind.rules); err != nil {
					return nil, refuse(target, err)
				}
				if kind.keeps != nil {
					withCA := joinBody(setSection(splitBody(planned), header, set, *kind.rules, header != ""))
					if err := kind.keeps(old, merged, withCA); err != nil {
						return nil, refuse(target, err)
					}
				}
			}
			return merged, nil
		}
		if in.Changes[i].New, err = edit(c.Target, c.Old, c.New, c.Existed); err != nil {
			return CAInstall{}, err
		}
		// Each file this client reads ahead of the plan's takes the edit too,
		// or the client never reads what was installed. A file read in the
		// plan's place keeps its own credential: the one the plan carried
		// over belongs to the file it came from.
		for _, sh := range h.shadows(rec, c.Target, c.New) {
			if slices.ContainsFunc(selected, func(o Change) bool { return o.Target == sh.path }) {
				continue
			}
			old, err := plannedfs.ReadFile(sh.path)
			if err != nil {
				return CAInstall{}, fmt.Errorf("%s: read %s, which this client reads ahead of %s: %w", rec.System, sh.path, c.Target, err)
			}
			var merged []byte
			if sh.whole {
				planned := c.New
				if kept := npmCredential(splitLines(string(planned))); rec.System == manifest.TypeNpm && len(kept) > 0 {
					var lines []string
					for _, l := range splitLines(string(planned)) {
						if !slices.Contains(kept, l) {
							lines = append(lines, l)
						}
					}
					planned = joinBody(lines)
				}
				if merged, err = edit(sh.path, old, planned, true); err != nil {
					return CAInstall{}, err
				}
			} else {
				body := splitBody(old)
				if err := unreadSection(sh.path, body); err != nil {
					return CAInstall{}, err
				}
				var sets []string
				for _, other := range outranking(body, true) {
					body = setSection(body, other, set, *kind.rules, false)
					sets = append(append(sets, other), set...)
				}
				merged = joinBody(body)
				want := joinBody(sets)
				if kind.holds != nil {
					if err := kind.holds(merged, want); err != nil {
						return CAInstall{}, refuse(sh.path, err)
					}
				}
				if kind.keeps != nil {
					if err := kind.keeps(old, merged, want); err != nil {
						return CAInstall{}, refuse(sh.path, err)
					}
				}
			}
			also := rec
			also.Path = sh.path
			selected = append(selected, Change{Record: also, Target: sh.path, Old: old, Existed: true, New: merged})
		}
	}

	if err := h.plannedUncertified(append(slices.Clone(in.Changes), selected...), ca); err != nil {
		return CAInstall{}, err
	}
	if len(system) > 0 {
		store, err := systemStoreFor(h)
		if err != nil {
			return CAInstall{}, fmt.Errorf("%s verify through the system trust store: %w.\n"+
				"  Add the CA to this host's store by hand, then re-run without --ca-file, or name only the systems that read their own: %s",
				strings.Join(system, ", "), err, strings.Join(ownStoreSystems, ", "))
		}
		before := len(files)
		for i, cert := range ca.Certs {
			name := "bodega-ca"
			if i > 0 {
				name = fmt.Sprintf("bodega-ca-%d", i+1)
			}
			one := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Raw})
			target, err := resolve(filepath.Join(store.dir, name+store.ext))
			if err != nil {
				return CAInstall{}, err
			}
			if err := addFile(SystemCA, target, one); err != nil {
				return CAInstall{}, err
			}
		}
		if slices.ContainsFunc(files[before:], func(c Change) bool { return !c.Unchanged() }) || !store.holds(h.Root, ca.Certs) {
			in.Step = store.step
		}
		in.System = system
	}
	in.Changes = append(append(in.Changes, selected...), files...)
	return in, nil
}

func splitBody(body []byte) []string {
	s := strings.TrimRight(string(body), "\n")
	if s == "" {
		return nil
	}
	return strings.Split(s, "\n")
}

func joinBody(lines []string) []byte {
	return bytes.TrimLeft([]byte(strings.Join(lines, "\n")+"\n"), "\n")
}

// settingKey is the key of a "key = value" line of an INI, TOML or git
// config body, lowercased, and "" for a comment, a header or a blank line.
func settingKey(line string) string {
	t := strings.TrimSpace(line)
	if t == "" || strings.ContainsRune("#;[", rune(t[0])) {
		return ""
	}
	key, _, ok := strings.Cut(t, "=")
	if !ok {
		return ""
	}
	return strings.ToLower(strings.TrimSpace(key))
}

// mergeSettings sets every setting of planned in old, section by section,
// and keeps every other line of old: its other settings, sections, comments
// and their order. planned's own comments are not carried.
func mergeSettings(old, planned []string, rules lineRules) []string {
	var headers []string
	bySection := map[string][]string{}
	header := ""
	for _, l := range planned {
		if t := strings.TrimSpace(l); strings.HasPrefix(t, "[") {
			header = t
			continue
		}
		if rules.key(l) == "" {
			continue
		}
		if _, ok := bySection[header]; !ok {
			headers = append(headers, header)
		}
		bySection[header] = append(bySection[header], l)
	}
	for _, h := range headers {
		old = setSection(old, h, bySection[h], rules, false)
	}
	return old
}

func indentOf(line string) int { return len(line) - len(strings.TrimLeft(line, " \t")) }

// lineScan walks a body telling the lines that open a setting from the lines
// that continue the one above.
type lineScan struct {
	rules lineRules
	// keyIndent is the indentation of the setting a deeper line continues,
	// -1 under a header before its first setting.
	keyIndent int
	open      lineOpen
}

// continues reports whether l continues the line above it. Whether l in turn
// runs on is the format's own lexer's call, made on the line's tokens: the
// last character of a physical line says nothing where it sits in a comment.
func (s *lineScan) continues(l string) bool {
	t := strings.TrimSpace(l)
	cont := s.open.on || s.rules.indent && s.keyIndent >= 0 && t != "" && indentOf(l) > s.keyIndent
	if s.rules.runsOn != nil {
		s.open = s.rules.runsOn(l, s.open)
	}
	return cont
}

// sectionsSetting lists the headers of the sections of lines that set key.
func sectionsSetting(lines []string, key string, rules lineRules) []string {
	var out []string
	scan := lineScan{rules: rules, keyIndent: -1}
	header := ""
	for _, l := range lines {
		if scan.continues(l) {
			continue
		}
		if t := strings.TrimSpace(l); strings.HasPrefix(t, "[") {
			header, scan.keyIndent = t, -1
			continue
		}
		k := rules.key(l)
		if k == "" {
			continue
		}
		scan.keyIndent = indentOf(l)
		if k == key && !slices.Contains(out, header) {
			out = append(out, header)
		}
	}
	return out
}

// setSection sets the lines of set, each a setting, under header: every line
// in a section of that name giving one of their keys is dropped, with the
// lines continuing it, and set goes where the first of them stood. With none
// there it goes first in the section when lead is set, and after the
// section's last line otherwise. A body with no such section gains it at the
// end. An empty header is the lines above the first section, the whole body
// of a file that has none.
//
// Where indentation continues a value, set takes the indentation of the
// section's own settings: a setting written shallower than the one under it
// would swallow that one as its continuation.
//
// A key may repeat in set (git's insteadOf does), which is why the keys are
// replaced as a group rather than line by line.
func setSection(lines []string, header string, set []string, rules lineRules, lead bool) []string {
	keys := map[string]bool{}
	for _, l := range set {
		keys[rules.key(l)] = true
	}
	var out []string
	in := header == ""
	start, end, at := -1, -1, -1
	if in {
		start = 0
	}
	closeSection := func() {
		if !in || end >= 0 {
			return
		}
		for end = len(out); end > start && strings.TrimSpace(out[end-1]) == ""; end-- {
		}
	}
	scan := lineScan{rules: rules, keyIndent: -1}
	margin, dropping := "", false
	for _, l := range lines {
		if scan.continues(l) {
			if !dropping {
				out = append(out, l)
			}
			continue
		}
		if t := strings.TrimSpace(l); strings.HasPrefix(t, "[") {
			closeSection()
			in, dropping, scan.keyIndent = header != "" && t == header, false, -1
			out = append(out, l)
			if in && start < 0 {
				start = len(out)
			}
			continue
		}
		// A blank line or a comment opens nothing: the lines under it still
		// continue the setting above it.
		if k := rules.key(l); k != "" {
			if in && scan.keyIndent < 0 {
				margin = l[:indentOf(l)]
			}
			scan.keyIndent = indentOf(l)
			if dropping = in && keys[k]; dropping {
				if at < 0 {
					at = len(out)
				}
				continue
			}
		}
		out = append(out, l)
	}
	closeSection()
	if rules.indent && margin != "" {
		set = slices.Clone(set)
		for i, l := range set {
			set[i] = margin + strings.TrimLeft(l, " \t")
		}
	}
	if start < 0 {
		return append(append(out, header), set...)
	}
	if at < 0 {
		at = end
		if lead {
			at = start
		}
	}
	return slices.Insert(out, at, set...)
}
