package clientconf

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode"

	"github.com/ravinald/bodega/internal/plannedfs"
)

// The functions here answer one question for a client that can take its
// trust from several places: which of them it reads. The plan that installs
// a CA and the probe that judges one both ask here, so a certificate is never
// installed into, or counted from, a place the client passes over.

// PipHost is the host a pip runs on.
type PipHost struct {
	GOOS string
	// Root is the directory pip's absolute paths sit under, "" for the
	// host's own. Home is used as given.
	Root, Home string
	Getenv     func(string) string
	// Prefix is the sys.prefix of the interpreter pip runs under, as pip
	// reports it, "" when it was not asked. VIRTUAL_ENV names it first.
	Prefix string
}

func (h PipHost) env(key string) string {
	if h.Getenv == nil {
		return ""
	}
	return h.Getenv(key)
}

// PipConfigFiles lists the configuration files pip loads, in the order it
// loads them, a later file's option replacing an earlier one's, and how many
// of them lead the list as the global files. They are pip's own
// get_configuration_files: the global files (under each XDG_CONFIG_DIRS entry
// and then /etc, or /Library/Application Support on macOS, which reads
// neither), the per-user files (~/.pip, then the XDG directory, which on macOS
// is ~/Library/Application Support/pip only when that directory exists), the
// interpreter's own sys.prefix/pip.conf, and last the file PIP_CONFIG_FILE
// names. When that file exists pip skips the per-user files, and when it is
// the null device pip loads no file at all.
//
// The prefix is VIRTUAL_ENV, else Prefix, else where the platform's packaged
// Python lives. An interpreter installed anywhere else has a pip.conf beside
// it that only running pip finds, which doctor does not do: that file is
// outside the inputs it reads.
func PipConfigFiles(h PipHost) (files []string, global int) {
	explicit := h.env("PIP_CONFIG_FILE")
	if explicit == os.DevNull {
		return nil, 0
	}
	if h.GOOS == OSDarwin {
		files = append(files, filepath.Join(h.Root, "/Library/Application Support/pip/pip.conf"))
	} else {
		dirs := h.env("XDG_CONFIG_DIRS")
		if dirs == "" {
			dirs = "/etc/xdg"
		}
		for _, d := range strings.Split(dirs, ":") {
			if d != "" {
				files = append(files, filepath.Join(h.Root, d, "pip", "pip.conf"))
			}
		}
		files = append(files, filepath.Join(h.Root, "/etc/pip.conf"))
	}
	global = len(files)
	skipUser := false
	if explicit != "" {
		_, err := plannedfs.Stat(explicit)
		skipUser = err == nil
	}
	if h.Home != "" && !skipUser {
		user := filepath.Join(h.Home, ".config", "pip")
		mac := filepath.Join(h.Home, "Library", "Application Support", "pip")
		switch info, err := plannedfs.Stat(mac); {
		case h.GOOS == OSDarwin && err == nil && info.IsDir():
			user = mac
		case h.GOOS != OSDarwin && h.env("XDG_CONFIG_HOME") != "":
			user = filepath.Join(h.env("XDG_CONFIG_HOME"), "pip")
		}
		files = append(files, filepath.Join(h.Home, ".pip", "pip.conf"), filepath.Join(user, "pip.conf"))
	}
	prefix := h.env("VIRTUAL_ENV")
	if prefix == "" {
		prefix = h.Prefix
	}
	if prefix == "" {
		switch h.GOOS {
		case OSLinux:
			prefix = filepath.Join(h.Root, "/usr")
		case OSFreeBSD:
			prefix = filepath.Join(h.Root, "/usr/local")
		}
	}
	if prefix != "" {
		files = append(files, filepath.Join(prefix, "pip.conf"))
	}
	if explicit != "" {
		files = append(files, explicit)
	}
	return files, global
}

// GitConfigFiles lists the configuration files git reads outside a
// repository, in the order it reads them: the system file, unless
// GIT_CONFIG_NOSYSTEM turns it off, read as git's own boolean conversion
// reads it, then the per-user files, the XDG one ahead of ~/.gitconfig. A
// GIT_CONFIG_NOSYSTEM git stops on is GitEnvError's to report, ahead of any
// use of this list. GIT_CONFIG_SYSTEM and GIT_CONFIG_GLOBAL each name a
// file read in place of those. A repository's own config, the entries
// GIT_CONFIG_COUNT carries and files an [include] names are not listed;
// GitUnread reports the last two. getenv cannot tell a variable set and
// empty from one unset; GitConfigFilesIn can, and is what a plan and a
// verdict call.
func GitConfigFiles(getenv func(string) string, home, root string) []string {
	return GitConfigFilesIn(NewEnviron(getenv, nil), home, root)
}

// GitConfigFilesIn is GitConfigFiles over an environment that keeps presence.
// git_system_config and git_global_config_paths (config.c at Git 2.54.0) take
// GIT_CONFIG_SYSTEM and GIT_CONFIG_GLOBAL whenever getenv returns one: set
// and empty, each names a file git cannot open, and git falls back to neither
// /etc/gitconfig nor the per-user files. xdg_config_home reads an empty
// XDG_CONFIG_HOME as unset.
func GitConfigFilesIn(env Environ, home, root string) []string {
	value := func(key string) string {
		v, _ := env(key)
		return v
	}
	var files []string
	system, systemSet := env("GIT_CONFIG_SYSTEM")
	switch {
	case gitNoSystem(value):
	case system != "":
		files = append(files, system)
	case !systemSet:
		files = append(files, filepath.Join(root, "/etc/gitconfig"))
	}
	global, globalSet := env("GIT_CONFIG_GLOBAL")
	switch {
	case global != "":
		files = append(files, global)
	case globalSet:
	case home != "":
		xdg := value("XDG_CONFIG_HOME")
		if xdg == "" {
			xdg = filepath.Join(home, ".config")
		}
		files = append(files, filepath.Join(xdg, "git", "config"), filepath.Join(home, ".gitconfig"))
	}
	return files
}

// GitCA is one http.sslCAInfo a git configuration file sets.
type GitCA struct {
	// Value is the file it names and File the configuration file setting it.
	Value, File string
	// Header is the section's header as the file writes it, and Pattern the
	// URL it scopes the setting to, "" for a plain [http].
	Header, Pattern string
}

// gitSection is a section header in the one form the line editor matches
// sections by: the name, an optional quoted subsection, and after the closing
// bracket nothing but a # or ; comment. git also takes a setting on the
// header's own line and the dotted [section.subsection] form; a file holding
// either is reported by gitCAInfos rather than read past.
var gitSection = regexp.MustCompile(`^\[([A-Za-z0-9-]+)(?:\s+"((?:[^"\\]|\\.)*)")?\]\s*(?:[#;].*)?$`)

// gitCAInfos reads every http.sslCAInfo out of a git config body, in order,
// through ParseGitConfig. unread lists each line an edit or a verdict cannot
// be built on: the line git refuses to load the file at, a section header in
// a form the editor does not match sections by, a line the editor would not
// take the way git's grammar does, and an sslCAInfo or insteadOf that names
// no value or carries one on past its line.
func gitCAInfos(lines []string, file, home string) (out []GitCA, unread []string) {
	cfg := ParseGitConfig([]byte(strings.Join(lines, "\n")))
	text := func(line int) string {
		if line < 1 || line > len(lines) {
			return fmt.Sprintf("line %d", line)
		}
		return strings.TrimSpace(lines[line-1])
	}
	if cfg.BadLine > 0 {
		return nil, []string{text(cfg.BadLine)}
	}
	for _, h := range cfg.Headers {
		if !gitSection.MatchString(text(h.HeaderLine)) {
			unread = append(unread, text(h.HeaderLine))
		}
	}
	if line := gitEditorMisreads(lines, cfg); line != "" {
		unread = append(unread, line)
	}
	for _, e := range cfg.Entries {
		ca := e.Section == "http" && e.Name == "sslcainfo"
		if !ca && !(e.Section == "url" && (e.Name == "insteadof" || e.Name == "pushinsteadof")) {
			continue
		}
		if !e.HasValue || e.EndLine != e.Line {
			unread = append(unread, text(e.Line))
			continue
		}
		if !ca {
			continue
		}
		v := e.Value
		if rest, ok := strings.CutPrefix(v, "~/"); ok && home != "" {
			v = filepath.Join(home, rest)
		}
		out = append(out, GitCA{Value: v, File: file, Header: text(e.HeaderLine), Pattern: e.Subsection})
	}
	return out, unread
}

// gitValue reads the value of a setting from what follows its equals sign,
// through ParseGitConfig. whole is false for a value the line does not end,
// one a trailing backslash or an open quote carries on, and for one git
// refuses.
func gitValue(raw string) (value string, whole bool) {
	cfg := ParseGitConfig([]byte("v =" + raw))
	if cfg.BadLine > 0 || len(cfg.Entries) != 1 || cfg.Entries[0].EndLine != 1 {
		return "", false
	}
	return cfg.Entries[0].Value, true
}

// gitQuote writes value as a git config file reads it back: bare where git
// takes it whole, and quoted where a # or ; would open a comment or a blank
// at either end would be trimmed.
func gitQuote(value string) string {
	if !strings.ContainsAny(value, "#;\"\\\n\t") && value == strings.TrimSpace(value) {
		return value
	}
	return `"` + strings.NewReplacer(`\`, `\\`, `"`, `\"`, "\n", `\n`, "\t", `\t`).Replace(value) + `"`
}

// GitUnread names what in git's configuration this package does not follow,
// each as a phrase a diagnostic can carry: a section header in a form
// gitCAInfos does not read, by file, and the environment variables that hand
// git configuration no file holds. With any of them present, which
// http.sslCAInfo git applies cannot be told from the files.
func GitUnread(getenv func(string) string, files []string) []string {
	var out []string
	for _, key := range []string{"GIT_CONFIG_COUNT", "GIT_CONFIG_PARAMETERS"} {
		if getenv != nil && getenv(key) != "" {
			out = append(out, "the environment's "+key+", which hands git settings no file holds")
		}
	}
	for _, f := range files {
		data, err := plannedfs.ReadFile(f)
		if err != nil {
			continue
		}
		if ParseGitConfig(data).BadLine > 0 {
			// GitLoadError names it, and its callers refuse it first.
			continue
		}
		if _, unread := gitCAInfos(splitBody(data), f, ""); len(unread) > 0 {
			out = append(out, fmt.Sprintf("the line %s in %s, which opens a section in a form other than [name] or [name \"subsection\"], carries a value on past the line or names a setting with no value", unread[0], f))
		}
	}
	return append(out, GitIncludes(files)...)
}

// GitIncludes names each [include] and [includeIf] section the files hold,
// as a phrase a diagnostic can carry. git reads the files such a section
// names where the section stands, so a setting in one can outrank any this
// package reads, and none of them is opened here: a file holding one is
// refused by the install and left unchecked by the probe.
func GitIncludes(files []string) []string {
	var out []string
	for _, f := range files {
		data, err := plannedfs.ReadFile(f)
		if err != nil {
			continue
		}
		lines := strings.Split(string(data), "\n")
		for _, h := range ParseGitConfig(data).Headers {
			if h.Section == "include" || h.Section == "includeif" {
				out = append(out, fmt.Sprintf("the include section %s in %s, which has git read another file there", strings.TrimSpace(lines[h.HeaderLine-1]), f))
				break
			}
		}
	}
	return out
}

// NpmOption is one top-level line of an npmrc as npm's ini reader decodes
// it. The decoding is npm/ini 6.0.0's, the reader npm 11 bundles: the name
// and the value are each trimmed, unquoted when quoted and cut at a ; or #
// outside quotes, and name[] is the array form of name. The install's
// preflight, the editor and the trust probe all read an npmrc through this
// one decoder, so no two of them can disagree about what a line says.
type NpmOption struct {
	// Line is the line's number in the file, from 1.
	Line int
	// Key is the option's decoded name, without the [] of an array form.
	Key string
	// Value is the decoded value, "" when Bare.
	Value string
	// Array says the line was written key[], which appends to a list.
	Array bool
	// Bare says the line holds no =, which npm reads as true.
	Bare bool
	// Unsure says why the line's name is not decoded with certainty, "" when
	// it is. Such a line could name any option, a CA or registry included.
	Unsure string
	// ValueUnsure says the same of the value alone.
	ValueUnsure string

	section bool
}

// isJSSpace is the whitespace JavaScript's String.prototype.trim and \s
// strip, which differs from unicode.IsSpace at U+FEFF and U+0085.
func isJSSpace(r rune) bool {
	return strings.ContainsRune("\t\n\v\f\r \u00a0\ufeff\u2028\u2029", r) || unicode.Is(unicode.Zs, r)
}

// npmUnsafe is npm/ini's unsafe(): the text a name or value decodes to. sure
// is false where JSON.parse would give something this port does not
// reproduce: a quoted number, list or object, or a lone surrogate escape.
func npmUnsafe(val string) (out string, sure bool) {
	val = strings.TrimFunc(val, isJSSpace)
	quoted := func(q string) bool { return strings.HasPrefix(val, q) && strings.HasSuffix(val, q) }
	if !quoted(`"`) && !quoted("'") {
		var b strings.Builder
		esc := false
	walk:
		for _, c := range val {
			switch {
			case esc:
				if !strings.ContainsRune(`\;#`, c) {
					b.WriteByte('\\')
				}
				b.WriteRune(c)
				esc = false
			case c == ';' || c == '#':
				break walk
			case c == '\\':
				esc = true
			default:
				b.WriteRune(c)
			}
		}
		if esc {
			b.WriteByte('\\')
		}
		return strings.TrimFunc(b.String(), isJSSpace), true
	}
	if val[0] == '\'' {
		// A lone quote is its own opening and closing quote.
		val = val[min(1, len(val)-1) : len(val)-1]
	}
	var parsed any
	if err := json.Unmarshal([]byte(val), &parsed); err != nil {
		return val, true
	}
	text, isString := parsed.(string)
	if !isString || strings.ContainsRune(text, unicode.ReplacementChar) {
		return val, false
	}
	return text, true
}

var npmSection = regexp.MustCompile(`^\[([^\]]*)\]\s*$`)

// npmObjectAt is the top-level name npm/ini 6.0.0's decode leaves an object
// on for a section named name, or for a top-level name set to null, which
// its last pass reads as one (lib/ini.js, lines 149-180): the text before
// the first dot no backslash precedes, the outer of the objects a dotted
// name nests, and otherwise the name itself with each \. read as a dot.
// dotted says the name held such a dot.
func npmObjectAt(name string) (top string, dotted bool) {
	for i := 0; i < len(name); i++ {
		if name[i] == '.' && (i == 0 || name[i-1] != '\\') {
			return name[:i], true
		}
	}
	return strings.ReplaceAll(name, `\.`, "."), false
}

// npmObjectUnsure is why a line that builds an object at the top-level name
// top leaves npm's configuration unknown, "" when it does not. npm carries an
// object on a name it does not define and reads nothing from it. On one it
// defines, npm 11.20.0 stops before any request with "Cannot convert object
// to primitive value", or with ERR_INVALID_AUTH for a credential, and a
// scoped registry it hands to the request as written.
func npmObjectUnsure(how, top string) string {
	switch {
	case strings.Contains(top, "${"):
		return how + " whose name takes a ${NAME} reference, which npm resolves from the environment, so which option receives the object npm builds from it is not known"
	case top == "__proto__":
		return how + " that nests under __proto__, which npm's reader steps over in a way doctor does not follow"
	case npmDefined[top] || slices.Contains(npmUnscopedAuth, top) || strings.HasSuffix(top, ":registry"):
		return how + " that builds an object on " + top + ", an option npm reads, and npm stops before any request on an object there"
	}
	return ""
}

// npmDecodeLine decodes one line of an npmrc, without its line ending. ok is
// false for a line npm's reader skips: a blank, a comment, one with nothing
// before its =.
func npmDecodeLine(line string) (o NpmOption, ok bool) {
	t := strings.TrimFunc(line, isJSSpace)
	if t == "" || t[0] == ';' || t[0] == '#' {
		return o, false
	}
	switch {
	case npmSection.MatchString(line):
		o = NpmOption{section: true}
		name, sure := npmUnsafe(npmSection.FindStringSubmatch(line)[1])
		switch top, _ := npmObjectAt(name); {
		case !sure:
			o.Unsure = "opens a section and quotes its name around something other than a plain string"
		// decode keeps reading a section named __proto__ and attaches
		// nothing.
		case name != "__proto__":
			o.Unsure = npmObjectUnsure("opens a section", top)
		}
		return o, true
	case t[0] == '[':
		return NpmOption{Unsure: "opens with [ and is not a section header alone at the start of its line, so npm reads it as an option where a section reader sees a header"}, true
	case strings.ContainsAny(line, "\r\u2028\u2029"):
		return NpmOption{Unsure: "holds a line separator inside it, where npm's reader splits or drops the line"}, true
	}
	rawKey, rawValue, assigned := strings.Cut(line, "=")
	if rawKey == "" {
		return o, false
	}
	key, sure := npmUnsafe(rawKey)
	if o.Array = len(key) > 2 && strings.HasSuffix(key, "[]"); o.Array {
		key = strings.TrimSuffix(key, "[]")
	}
	switch {
	case !sure:
		return NpmOption{Unsure: "quotes its option name around something other than a plain string"}, true
	case strings.Contains(key, "${"):
		return NpmOption{Unsure: "takes part of its option name from a ${NAME} reference, which npm resolves from the environment"}, true
	case key == "__proto__":
		return o, false
	}
	o.Key, o.Bare = key, !assigned
	if assigned {
		if o.Value, sure = npmUnsafe(rawValue); !sure {
			o.ValueUnsure = "quotes its value around something other than a plain string"
		}
	}
	// decode's last pass takes a top-level name holding a dot and the value
	// null for a section written a.b, and nests it under a.
	if top, dotted := npmObjectAt(key); dotted && assigned && !o.Array && o.Value == "null" {
		if why := npmObjectUnsure("sets a dotted name to null, which npm reads as a section", top); why != "" {
			return NpmOption{Unsure: why}, true
		}
	}
	return o, true
}

// NpmOptions decodes the top-level options of the npmrc in data, in order.
// The first section header ends them: npm reads the lines under one as the
// fields of an object and takes no option from them. What the headers
// themselves build is still read to the end of the file, and one that leaves
// an object on an option npm reads is an entry with no Key and Unsure saying
// so, which every reader of the file then meets where it would otherwise
// have stopped reading without a word.
func NpmOptions(data []byte) []NpmOption {
	var out []NpmOption
	inSection := false
	for i, line := range strings.Split(string(data), "\n") {
		o, ok := npmDecodeLine(strings.TrimRight(line, "\r"))
		if !ok || inSection && !o.section {
			continue
		}
		if inSection = inSection || o.section; o.section && o.Unsure == "" {
			continue
		}
		o.Line = i + 1
		out = append(out, o)
	}
	return out
}

// npmKey is the option a line of an npmrc sets, "" for a line that sets none
// or whose name is not decoded with certainty.
func npmKey(line string) string {
	o, ok := npmDecodeLine(strings.TrimRight(line, "\r"))
	if !ok || o.section {
		return ""
	}
	return o.Key
}

// NpmCA is what the ca lines of one npmrc leave the option holding, which
// npm tells three ways. A file that never assigns it leaves a lower file's
// value standing. null, quoted or not, resets the option, so Node's default
// roots are read again. Anything else is an explicit list that replaces
// those roots, an empty string included: npm 11 types "ca=" as [""], a list
// holding no certificate, and verifies against nothing.
type NpmCA struct {
	// Set says the file assigns ca. Set with a nil List is npm's null.
	Set  bool
	List []string
	// Line and Why name the first line whose value this reader does not
	// take, 0 and "" when it takes them all: a boolean, or a null inside a
	// list, neither of which npm documents a meaning for.
	Line int
	Why  string
}

// NpmCAOf folds the ca and ca[] lines of opts the way npm/ini 6.0.0 builds
// the value: a plain ca replaces what the file held, ca[] turns it into a
// list and appends, and once it is a list a plain ca appends too. ini reads
// the words true, false and null as JSON after unquoting, so "null" in
// quotes is null as well.
func NpmCAOf(opts []NpmOption) NpmCA {
	var ca NpmCA
	list := false
	for _, o := range opts {
		if o.Key != "ca" {
			continue
		}
		null := !o.Bare && o.Value == "null"
		why := ""
		switch {
		case o.Bare || o.Value == "true" || o.Value == "false":
			why = "gives it a boolean, where npm takes certificates or null"
		case null && (list || o.Array):
			why = "puts null inside the list of certificates"
		case o.Array && !list && ca.Set && ca.List == nil:
			why = "makes a list of certificates out of an earlier null"
		}
		if why != "" && ca.Why == "" {
			ca.Line, ca.Why = o.Line, why
		}
		list = list || o.Array
		switch {
		case list:
			ca.List = append(ca.List, o.Value)
		case null:
			ca.List = nil
		default:
			ca.List = []string{o.Value}
		}
		ca.Set = true
	}
	return ca
}

func npmFileOptions(path string) []NpmOption {
	data, err := plannedfs.ReadFile(path)
	if err != nil {
		return nil
	}
	return NpmOptions(data)
}

// NpmInlineCA returns the first top-level ca or ca[] the npmrc at path
// assigns, "" when it assigns neither or cannot be read. npm keeps one CA
// list that ca and cafile both replace, in the order a file sets them, so a
// file holding either key beside cafile does not read the cafile alone.
func NpmInlineCA(path string) string {
	for _, o := range npmFileOptions(path) {
		switch {
		case o.Key == "ca" && o.Array:
			return "ca[]"
		case o.Key == "ca":
			return "ca"
		}
	}
	return ""
}

// npmEnvOptions are the npm options doctor reads from the environment.
var npmEnvOptions = []string{"registry", "cafile", "ca", "userconfig", "globalconfig"}

// NpmEnv is the value the environment gives the npm option key. npm reads
// every variable whose name opens with npm_config_ in any case as one option,
// a later entry of the environment replacing an earlier one, and ignores an
// empty one. doctor asks for the two spellings its documentation lists, all
// lowercase and all uppercase, and an environment read one name at a time
// carries no order: where both are set and differ, which one npm uses cannot
// be told, and conflict names the pair for a caller to refuse.
func NpmEnv(getenv func(string) string, key string) (value, conflict string) {
	if getenv == nil {
		return "", ""
	}
	lower, upper := "npm_config_"+key, "NPM_CONFIG_"+strings.ToUpper(key)
	a, b := getenv(lower), getenv(upper)
	switch {
	case a != "" && b != "" && a != b:
		return "", fmt.Sprintf("%s and %s in the environment, which npm reads as one option and which name different values, the later entry in the environment winning, an order this command cannot see", lower, upper)
	case a != "":
		return a, ""
	}
	return b, ""
}

// NpmEnvConflict names the first option the environment gives two values
// under its two spellings, as NpmEnv words it, "" for none.
func NpmEnvConflict(getenv func(string) string) string {
	for _, key := range npmEnvOptions {
		if _, conflict := NpmEnv(getenv, key); conflict != "" {
			return conflict
		}
	}
	return ""
}

// NpmConfigFiles lists the npmrc files npm loads on h, lowest priority
// first: the global one NpmGlobalConfig resolves, the environment's
// npm_config_globalconfig included, under h.Root, and the per-user one in
// home, or the file npm_config_userconfig names in its place, resolved as
// npm resolves a path option. Every entry is the file the writer, through
// TargetPath, would write. A host whose global file cannot be resolved has
// no npm to read one, and the list leaves it out; so does a userconfig whose
// path cannot be resolved, rather than naming its raw text against the cwd.
// A project's own .npmrc is not listed.
func NpmConfigFiles(h NpmHost, home string) []string {
	var files []string
	if global, err := NpmGlobalConfig(h); err == nil {
		files = []string{filepath.Join(h.Root, global)}
	}
	v, _ := NpmEnv(h.Getenv, "userconfig")
	switch {
	case v != "":
		if p, err := h.npmPath(v); err == nil {
			files = append(files, p)
		}
	case home != "":
		files = append(files, filepath.Join(home, ".npmrc"))
	}
	return files
}

// NpmUnclassified names the first line of the npmrc at path that cannot be
// told apart from a registry or CA option, or that sets a registry in a form
// this package does not read, as a phrase a diagnostic can carry; "" when
// there is none or the file cannot be read. The phrase names the file, the
// line number and the option name where one decoded, never the value, which
// may be a credential. Which registry npm asks is unknown with such a line
// present, so the install refuses the host and the probe leaves npm
// unchecked before either decides npm does not reach bodega.
func NpmUnclassified(path string) string {
	for _, o := range npmFileOptions(path) {
		why := o.Unsure
		registry := o.Key == "registry" || strings.HasSuffix(o.Key, ":registry")
		switch {
		case why != "":
		case !registry:
			continue
		case o.Array:
			why = "sets " + o.Key + " in its list form, " + o.Key + "[]"
		case o.Bare:
			why = "names " + o.Key + " with no value"
		case o.ValueUnsure != "":
			why = "sets " + o.Key + " and " + o.ValueUnsure
		default:
			continue
		}
		return fmt.Sprintf("line %d of %s, which %s", o.Line, path, why)
	}
	return ""
}

// NpmUnread names what the npmrc at path holds that this package detects and
// does not interpret, as a phrase a diagnostic can carry, "" when it holds
// nothing of the kind or cannot be read: a line NpmUnclassified names, a ca
// or ca[] beside cafile, which replace one CA list in the order the file sets
// them, and a ca or cafile written with no value, as a list, with a ${NAME}
// reference or quoted around something other than a string. The install
// refuses a host with one in any npmrc npm loads, and the probe leaves npm
// unchecked.
func NpmUnread(path string) string {
	if unclassified := NpmUnclassified(path); unclassified != "" {
		return unclassified
	}
	inline, cafile := "", false
	for _, o := range npmFileOptions(path) {
		if o.Key != "ca" && o.Key != "cafile" {
			continue
		}
		why := o.ValueUnsure
		switch {
		case o.Bare:
			why = "gives it no value"
		case o.Key == "cafile" && o.Array:
			why = "writes it as a list, cafile[]"
		case o.Key == "cafile" && o.Value == "":
			why = "gives it an empty value, which npm refuses to start on"
		case strings.Contains(o.Value, "${"):
			why = "takes its value from a ${NAME} reference, which npm resolves from the environment"
		}
		if why != "" {
			return fmt.Sprintf("line %d of %s, which sets %s and %s", o.Line, path, o.Key, why)
		}
		if o.Key == "cafile" {
			cafile = true
		} else if inline == "" {
			if inline = "ca"; o.Array {
				inline = "ca[]"
			}
		}
	}
	if cafile && inline != "" {
		return fmt.Sprintf("%s beside cafile in %s, which replace npm's one CA list in the order the file sets them", inline, path)
	}
	if ca := NpmCAOf(npmFileOptions(path)); ca.Why != "" {
		return fmt.Sprintf("line %d of %s, which sets ca and %s", ca.Line, path, ca.Why)
	}
	return ""
}

// gitURL is a URL as git's urlmatch compares one: what url_normalize_1 makes
// of it, with the scheme and host lowercased, the scheme's default port and
// a port's leading zeros dropped, dot segments resolved, %-escapes
// normalized, and the path ending in a slash so that a prefix test stops at
// a segment boundary. user is the user name alone: urlmatch never compares a
// password.
type gitURL struct {
	scheme, host, port, user, path string
}

const (
	gitURLAlnum    = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"
	gitURLScheme   = gitURLAlnum + "+.-"
	gitURLHost     = gitURLAlnum + ".-_[:]"
	gitURLUnsafe   = " <>\"%{}|\\^`"
	gitURLReserved = ":/?#[]@!$&'()*+,;="
)

// gitSpan is strspn and gitCSpan strcspn.
func gitSpan(s, set string) int {
	for i := 0; i < len(s); i++ {
		if strings.IndexByte(set, s[i]) < 0 {
			return i
		}
	}
	return len(s)
}

func gitCSpan(s, set string) int {
	if i := strings.IndexAny(s, set); i >= 0 {
		return i
	}
	return len(s)
}

// gitEscapes is append_normalized_escapes with no esc_extra and the reserved
// characters as esc_ok: an escaped character that need not be is unescaped,
// one that must be is escaped in uppercase hex, and a reserved one stays as
// it was written. false is a % not followed by two hex digits.
func gitEscapes(buf []byte, from string) ([]byte, bool) {
	for i := 0; i < len(from); i++ {
		ch, wasEsc := from[i], false
		if ch == '%' {
			if len(from)-i < 3 {
				return buf, false
			}
			v, err := strconv.ParseUint(from[i+1:i+3], 16, 8)
			if err != nil {
				return buf, false
			}
			ch, wasEsc = byte(v), true
			i += 2
		}
		if ch <= 0x1F || ch >= 0x7F || strings.IndexByte(gitURLUnsafe, ch) >= 0 || wasEsc && strings.IndexByte(gitURLReserved, ch) >= 0 {
			buf = fmt.Appendf(buf, "%%%02X", ch)
		} else {
			buf = append(buf, ch)
		}
	}
	return buf, true
}

// gitNormalizeURL is url_normalize_1 of Git 2.54.0's urlmatch.c, lines
// 110-452, the check git runs on the URL of every [http "<url>"] section
// (urlmatch_config_entry, lines 573-580, with globs allowed) and on the URL
// it is about to fetch (url_normalize from http.c, without). A section whose
// URL does not normalize is one git matches against nothing and reads no
// setting from; the error is the one git keeps for it. globs allows a * in
// the host, which only a section's URL may hold.
func gitNormalizeURL(raw string, globs bool) (gitURL, error) {
	var g gitURL
	s := raw
	spanned := gitSpan(s, gitURLScheme)
	if spanned == 0 || !gitAlpha(s[0]) || spanned+3 > len(s) || s[spanned:spanned+3] != "://" {
		return g, errors.New("invalid URL scheme name or missing '://' suffix")
	}
	g.scheme = strings.ToLower(s[:spanned])
	s = s[spanned+3:]

	slash := gitCSpan(s, "/?#")
	if at := strings.IndexByte(s, '@'); at >= 0 && at < slash {
		if at > 0 {
			info, ok := gitEscapes(nil, s[:at])
			if !ok {
				return g, errors.New("invalid %XX escape sequence")
			}
			g.user, _, _ = strings.Cut(string(info), ":")
		}
		s = s[at+1:]
		slash -= at + 1
	}

	hasHost := true
	if s == "" || strings.IndexByte(":/?#", s[0]) >= 0 {
		if g.scheme != "file" {
			return g, errors.New("missing host and scheme is not 'file:'")
		}
		hasHost = false
	}
	colon := slash - 1
	for colon > 0 && s[colon] != ':' && s[colon] != ']' {
		colon--
	}
	switch {
	case colon < 0 || s[colon] != ':':
		colon = slash
	case !hasHost && colon < slash && colon+1 != slash:
		return g, errors.New("a 'file:' URL may not have a port number")
	}
	hostChars := gitURLHost
	if globs {
		hostChars += "*"
	}
	if gitSpan(s, hostChars) < colon {
		return g, errors.New("invalid characters in host name")
	}
	g.host = strings.ToLower(s[:colon])

	if colon < slash {
		port := s[colon+1 : slash]
		trimmed := strings.TrimLeft(port, "0")
		if trimmed == "" && port != "" {
			trimmed = "0"
		}
		switch {
		case trimmed == "":
		case trimmed == "80" && g.scheme == "http":
		case trimmed == "443" && g.scheme == "https":
		default:
			if gitSpan(trimmed, "0123456789") < len(trimmed) {
				return g, errors.New("invalid port number")
			}
			pnum := 0
			if len(trimmed) <= 5 {
				pnum, _ = strconv.Atoi(trimmed)
			}
			if pnum == 0 || pnum > 65535 {
				return g, errors.New("invalid port number")
			}
			g.port = trimmed
		}
	}
	s = s[slash:]

	path := []byte{'/'}
	if s != "" && s[0] == '/' {
		s = s[1:]
	}
	for {
		segStart := len(path)
		next := gitCSpan(s, "/?#")
		var ok bool
		if path, ok = gitEscapes(path, s[:next]); !ok {
			return g, errors.New("invalid %XX escape sequence")
		}
		skipSlash := false
		switch string(path[segStart:]) {
		case ".":
			if segStart == 1 {
				path, skipSlash = path[:len(path)-1], true
			} else {
				path = path[:len(path)-2]
			}
		case "..":
			prev := len(path) - 3
			if prev == 0 {
				return g, errors.New("invalid '..' path segment")
			}
			for prev--; path[prev] != '/'; prev-- {
			}
			if prev == 0 {
				path, skipSlash = path[:1], true
			} else {
				path = path[:prev]
			}
		}
		s = s[next:]
		if s == "" || s[0] != '/' {
			break
		}
		s = s[1:]
		if !skipSlash {
			path = append(path, '/')
		}
	}
	if _, ok := gitEscapes(nil, s); !ok {
		return g, errors.New("invalid %XX escape sequence")
	}
	g.path = strings.TrimRight(string(path), "/") + "/"
	return g, nil
}

// parseGitURL normalizes s as git does: a section's URL when pattern is set,
// and otherwise a URL git fetches.
func parseGitURL(s string, pattern bool) (gitURL, bool) {
	g, err := gitNormalizeURL(s, pattern)
	return g, err == nil
}

// GitRewriteUnread names the first [url "<base>"] rewrite in files whose
// http or https base git does not normalize, as a phrase a diagnostic can
// carry with any URL password redacted, "" for none. git still rewrites to
// such a base and hands it to curl, but matches no [http "<url>"] section
// against it, so neither where git then connects nor which sslCAInfo it
// reads is worked out here: the install refuses a host with one, and the
// probe leaves git unchecked. A base in another scheme, or in scp form, is
// not an endpoint a certificate is verified at and is passed over.
func GitRewriteUnread(files []string) string {
	for _, f := range files {
		data, err := plannedfs.ReadFile(f)
		if err != nil {
			continue
		}
		for _, e := range ParseGitConfig(data).Entries {
			if e.Section != "url" || e.Name != "insteadof" && e.Name != "pushinsteadof" {
				continue
			}
			lower := strings.ToLower(e.Subsection)
			if !strings.HasPrefix(lower, "http://") && !strings.HasPrefix(lower, "https://") {
				continue
			}
			if _, err := gitNormalizeURL(e.Subsection, false); err != nil {
				return fmt.Sprintf("[url %q] in %s, a URL git does not normalize (%v) and so applies no [http \"<url>\"] section to", RedactLocations(e.Subsection), f, err)
			}
		}
	}
	return ""
}

// GitURLHost is the host and port git connects to for the URL raw, the port
// "" for the scheme's default, as url_normalize reads them. ok is false for
// a URL git does not normalize, which no [http "<url>"] section applies to.
func GitURLHost(raw string) (host, port string, ok bool) {
	g, err := gitNormalizeURL(raw, false)
	return g.host, g.port, err == nil
}

// hostMatch reports whether pattern names host, a * standing for one label,
// and whether it does so without one.
func (g gitURL) hostMatch(pattern string) (match, exact bool) {
	if pattern == g.host {
		return true, true
	}
	want, have := strings.Split(pattern, "."), strings.Split(g.host, ".")
	if len(want) != len(have) {
		return false, false
	}
	for i := range want {
		if want[i] != "*" && want[i] != have[i] {
			return false, false
		}
	}
	return true, false
}

// under reports whether pattern scopes a setting to URLs at or below g on
// g's own host: the sections that outrank or tie with one scoped to g for
// some URL below it.
func (g gitURL) under(pattern string) bool {
	p, ok := parseGitURL(pattern, true)
	return ok && p.scheme == g.scheme && p.host == g.host && p.port == g.port && strings.HasPrefix(p.path, g.path)
}

// GitCAInfo resolves which http.sslCAInfo git applies to URLs under base, from
// the files in the order git reads them. own is the setting git picks for
// base itself, by urlmatch's rule: an exact host outranks a wildcard, then
// the longer path wins, a scoped section outranks a plain [http], and between
// equals the later one stands. Nil means git verifies base against its
// default store. narrower holds each setting scoped more tightly than base,
// to a path below it or to one user, which git reads in own's place for the
// URLs it covers.
func GitCAInfo(files []string, base, home string) (own *GitCA, narrower []GitCA) {
	b, ok := parseGitURL(base, false)
	if !ok {
		return nil, nil
	}
	ownRank := [3]int{-1}
	byPattern := map[string]GitCA{}
	var order []string
	for _, f := range files {
		data, err := plannedfs.ReadFile(f)
		if err != nil {
			continue
		}
		cas, _ := gitCAInfos(splitBody(data), f, home)
		for _, ca := range cas {
			rank := [3]int{}
			if ca.Pattern != "" {
				p, ok := parseGitURL(ca.Pattern, true)
				if !ok || p.scheme != b.scheme || p.port != b.port {
					continue
				}
				match, exact := b.hostMatch(p.host)
				if !match {
					continue
				}
				if exact && b.under(ca.Pattern) && (p.user != "" || len(p.path) > len(b.path)) {
					if _, seen := byPattern[ca.Pattern]; !seen {
						order = append(order, ca.Pattern)
					}
					byPattern[ca.Pattern] = ca
					continue
				}
				if p.user != "" || !strings.HasPrefix(b.path, p.path) {
					continue
				}
				rank = [3]int{1, 0, len(p.path)}
				if exact {
					rank[1] = 1
				}
			}
			if slices.Compare(rank[:], ownRank[:]) >= 0 {
				ownRank, own = rank, &ca
			}
		}
	}
	for _, p := range order {
		narrower = append(narrower, byPattern[p])
	}
	return own, narrower
}

// gitShadowHeaders lists the headers of the [http "<url>"] sections of a git
// config body that set sslCAInfo for URLs at or below base: each is read in
// place of, or on equal terms with, the section a plan scopes to base.
func gitShadowHeaders(lines []string, base string) []string {
	b, ok := parseGitURL(base, false)
	if !ok {
		return nil
	}
	var out []string
	cas, _ := gitCAInfos(lines, "", "")
	for _, ca := range cas {
		if ca.Pattern != "" && b.under(ca.Pattern) && !slices.Contains(out, ca.Header) {
			out = append(out, ca.Header)
		}
	}
	return out
}
