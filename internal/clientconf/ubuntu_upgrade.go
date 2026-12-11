package clientconf

import (
	"crypto/sha256"
	"encoding/hex"
	"net/url"
	"slices"
	"strings"
	"unicode"

	"github.com/ravinald/bodega/internal/manifest"
)

// The files ubuntu-release-upgrader reads to find and run a release upgrade.
// UbuntuMetaReleasePath names where the meta-release index is fetched from;
// UbuntuUpgraderConfigPath is a drop-in DistUpgradeConfigParser reads after
// the upgrader's own DistUpgrade.cfg (CONFIG_OVERRIDE_DIR).
const (
	UbuntuMetaReleasePath    = "/etc/update-manager/meta-release"
	UbuntuUpgraderConfigPath = "/etc/update-manager/release-upgrades.d/bodega.cfg"
)

// The routes bodega serves the two meta-release indexes on. Prompt=normal
// reads the first, Prompt=lts on an LTS the second.
const (
	UbuntuMetaReleaseRoute    = "/ubuntu/meta-release"
	UbuntuMetaReleaseLTSRoute = "/ubuntu/meta-release-lts"
	// MetaReleaseDistParam names a host's release on either route, for a
	// meta-release file written by hand; the one a plan writes leaves it out.
	MetaReleaseDistParam = "dist"
	// MetaReleaseHostParam carries the opaque key the server recorded the
	// host's release under when it rendered the plan.
	MetaReleaseHostParam = "host"
)

// UbuntuMetaRelease is /etc/update-manager/meta-release pointing the
// new-release check and do-release-upgrade at bodega. The URLs name no
// release: the file outlives the upgrade it serves, since the upgrader
// rewrites apt sources and not this, so a release in it would be stale on the
// host it was written for. They name the host instead, by hostKey, an opaque
// key the server derives from the host's identity and machine and records the
// release its plan reported under; an empty key leaves the parameter out. The
// source address cannot stand in for it, since hosts behind one NAT share it.
// The other two lines are ubuntu-release-upgrader-core's
// defaults, so a host without the file gets a complete one; MergeMetaRelease
// takes only URI and URI_LTS from it into a file the host already has.
func UbuntuMetaRelease(base string) File {
	return UbuntuMetaReleaseForHost(base, "")
}

// UbuntuMetaReleaseForHost is UbuntuMetaRelease naming the host by hostKey.
func UbuntuMetaReleaseForHost(base, hostKey string) File {
	base = strings.TrimRight(base, "/")
	query := ""
	if hostKey != "" {
		query = "?" + MetaReleaseHostParam + "=" + url.QueryEscape(hostKey)
	}
	return File{
		System: manifest.TypeApt,
		Label:  "Release upgrader index",
		Paths:  map[string]string{OSLinux: UbuntuMetaReleasePath},
		Content: "[METARELEASE]\n" +
			"URI = " + base + UbuntuMetaReleaseRoute + query + "\n" +
			"URI_LTS = " + base + UbuntuMetaReleaseLTSRoute + query + "\n" +
			"URI_UNSTABLE_POSTFIX = -development\n" +
			"URI_PROPOSED_POSTFIX = -proposed\n",
	}
}

// UbuntuUpgraderConfig is the drop-in that keeps bodega's sources through a
// release upgrade. Without it DistUpgradeController.updateDeb822Sources
// disables every source whose URI is not on the upgrader's mirror list, logs
// it "was disabled (unknown mirror)", and falls back to archive.ubuntu.com,
// which on a host with egress takes the whole upgrade around bodega without
// an error.
func UbuntuUpgraderConfig() File {
	return File{
		System: manifest.TypeApt,
		Label:  "Release upgrader sources",
		Paths:  map[string]string{OSLinux: UbuntuUpgraderConfigPath},
		Content: "# Written by bodega doctor --configure apt. bodega serves this host's\n" +
			"# archive, so do-release-upgrade rewrites its sources to the new release\n" +
			"# rather than disabling them as an unknown mirror.\n" +
			"[Sources]\n" +
			"AllowThirdParty=yes\n",
	}
}

// metaReleaseKeys are the options MergeMetaRelease sets, lowercased as
// ConfigParser's optionxform reads them. No other option is touched.
var metaReleaseKeys = []string{"uri", "uri_lts"}

// MergeMetaRelease sets URI and URI_LTS in the [METARELEASE] section of old
// to the values planned carries and changes no other byte: each line keeps
// its indentation, key spelling, separator and line ending, and only the
// continuation lines of a replaced option go with its old value. An option
// old lacks is added under the section header, indented like the line after
// it so ConfigParser does not read either as a continuation of the other, and
// a file with no such section gets one appended.
func MergeMetaRelease(old, planned []byte) []byte {
	want := map[string]string{}
	for _, l := range parseCfg(string(planned)) {
		if l.kind == cfgOptionLine && l.section == "METARELEASE" && slices.Contains(metaReleaseKeys, l.key) {
			want[l.key] = l.value
		}
	}
	parsed := parseCfg(string(old))
	set := map[string]bool{}
	var out []string
	header, insertIndent := -1, ""
	for i, l := range parsed {
		_, planned := want[l.key]
		ours := l.section == "METARELEASE" && planned
		switch {
		case l.kind == cfgSectionLine:
			if l.name == "METARELEASE" && header < 0 {
				header = len(out)
				insertIndent = cfgInsertIndent(parsed, i)
			}
		case l.kind == cfgOptionLine && ours:
			set[l.key] = true
			out = append(out, cfgReplaceValue(l.text, want[l.key]))
			continue
		case l.kind == cfgContinuationLine && ours:
			continue
		}
		out = append(out, l.text)
	}
	var missing []string
	for _, key := range metaReleaseKeys {
		if value, ok := want[key]; ok && !set[key] {
			missing = append(missing, insertIndent+strings.ToUpper(key)+" = "+value+"\n")
		}
	}
	if len(missing) == 0 {
		return []byte(strings.Join(out, ""))
	}
	if header >= 0 {
		out = append(out[:header+1], append(missing, out[header+1:]...)...)
		return []byte(strings.Join(out, ""))
	}
	text := strings.Join(out, "")
	if text != "" && !strings.HasSuffix(text, "\n") {
		text += "\n"
	}
	return []byte(text + "[METARELEASE]\n" + strings.Join(missing, ""))
}

// cfgInsertIndent is the indentation for an option inserted under the
// section header at parsed[header]: that of the next option or header, so
// neither reads as a continuation of the other, or the header's own when the
// section ends the file.
func cfgInsertIndent(parsed []cfgLine, header int) string {
	for _, l := range parsed[header+1:] {
		if l.kind != cfgBlankLine {
			return l.text[:l.indent]
		}
	}
	return parsed[header].text[:parsed[header].indent]
}

// The kinds of line parseCfg tells apart.
const (
	cfgBlankLine = iota // empty, whitespace or a full-line comment
	cfgSectionLine
	cfgOptionLine
	cfgContinuationLine
	cfgOtherLine // ConfigParser reports a ParsingError for it
)

// cfgLine is one line of an INI file as Python's ConfigParser reads it.
type cfgLine struct {
	text    string
	kind    int
	indent  int    // bytes of leading whitespace
	name    string // the header's name, on a section line
	section string // the section the line sits in
	key     string // the option an option or continuation line belongs to, lowercased
	value   string // the stripped value of an option or continuation line
}

// parseCfg reads an INI file by the rules of Python 3.12's
// ConfigParser._read with its defaults, which is how ubuntu-release-upgrader
// reads /etc/update-manager/meta-release: a full-line comment opens with # or
// ; after any indentation and, like a blank line, leaves the option above
// open; a line indented deeper than the option or header that set the
// current level continues that option's value; any other line is a header or
// an option, and sets the level. An option indented under its section header
// is an option, not a continuation, because a header closes the open option.
func parseCfg(text string) []cfgLine {
	var out []cfgLine
	section, option, level := "", "", 0
	for line := range strings.Lines(text) {
		l := cfgLine{text: line, section: section}
		value := strings.TrimSpace(line)
		if value == "" || strings.HasPrefix(value, "#") || strings.HasPrefix(value, ";") {
			l.kind = cfgBlankLine
			out = append(out, l)
			continue
		}
		l.indent = strings.IndexFunc(line, func(r rune) bool { return !unicode.IsSpace(r) })
		if option != "" && l.indent > level {
			l.kind, l.key, l.value = cfgContinuationLine, option, value
			out = append(out, l)
			continue
		}
		level = l.indent
		if name, ok := cfgHeader(value); ok {
			section, option = name, ""
			l.kind, l.name, l.section = cfgSectionLine, name, name
			out = append(out, l)
			continue
		}
		i := strings.IndexAny(value, "=:")
		if i < 0 || section == "" {
			l.kind = cfgOtherLine
			out = append(out, l)
			continue
		}
		option = strings.ToLower(strings.TrimSpace(value[:i]))
		l.kind, l.key, l.value = cfgOptionLine, option, strings.TrimSpace(value[i+1:])
		out = append(out, l)
	}
	return out
}

// cfgHeader matches ConfigParser's SECTCRE, \[(?P<header>.+)\], against a
// stripped line: an opening bracket, then the name up to the last closing one.
func cfgHeader(value string) (string, bool) {
	end := strings.LastIndex(value, "]")
	if !strings.HasPrefix(value, "[") || end < 2 {
		return "", false
	}
	return value[1:end], true
}

// cfgReplaceValue swaps an option line's value, keeping everything around it.
func cfgReplaceValue(line, value string) string {
	i := strings.IndexAny(line, "=:") + 1
	j := i
	for j < len(line) && (line[j] == ' ' || line[j] == '\t') {
		j++
	}
	body := strings.TrimRight(line, "\r\n")
	return line[:j] + value + line[len(body):]
}

// MetaReleaseURIs reads URI and URI_LTS from the [METARELEASE] section of an
// /etc/update-manager/meta-release file as ConfigParser does, continuation
// lines joined to the value with a newline, which no URL parses with. Either
// is empty when the file does not set it, which leaves the upgrader on
// changelogs.ubuntu.com.
func MetaReleaseURIs(data []byte) (uri, lts string) {
	values := map[string]string{}
	for _, l := range parseCfg(string(data)) {
		if l.section != "METARELEASE" {
			continue
		}
		switch l.kind {
		case cfgOptionLine:
			values[l.key] = l.value
		case cfgContinuationLine:
			values[l.key] += "\n" + l.value
		}
	}
	return values["uri"], values["uri_lts"]
}

// MachineIDPath is systemd's machine ID, which stays the same across a
// release upgrade.
const MachineIDPath = "/etc/machine-id"

// HostID is what doctor sends as host_id: a digest of the machine ID, so
// hosts sharing one identity get their own release in the meta-release
// index without the ID itself leaving the host (machine-id(5) asks that it
// not be exposed). Empty when the file holds no ID.
func HostID(machineID []byte) string {
	id := strings.TrimSpace(string(machineID))
	if id == "" {
		return ""
	}
	sum := sha256.Sum256([]byte("bodega host_id\x00" + id))
	return hex.EncodeToString(sum[:16])
}
