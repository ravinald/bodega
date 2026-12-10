package clientconf

import (
	"strings"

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
)

// UbuntuMetaRelease is /etc/update-manager/meta-release pointing the
// new-release check and do-release-upgrade at bodega. The other two lines are
// ubuntu-release-upgrader-core's defaults, so a host without the file gets a
// complete one; MergeMetaRelease takes only URI and URI_LTS from it into a
// file the host already has.
func UbuntuMetaRelease(base string) File {
	base = strings.TrimRight(base, "/")
	return File{
		System: manifest.TypeApt,
		Label:  "Release upgrader index",
		Paths:  map[string]string{OSLinux: UbuntuMetaReleasePath},
		Content: "[METARELEASE]\n" +
			"URI = " + base + UbuntuMetaReleaseRoute + "\n" +
			"URI_LTS = " + base + UbuntuMetaReleaseLTSRoute + "\n" +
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

// metaReleaseKeys are the options MergeMetaRelease carries over, lowercased
// as ConfigParser's optionxform reads them.
var metaReleaseKeys = []string{"uri", "uri_lts"}

// MergeMetaRelease sets URI and URI_LTS in the [METARELEASE] section of old
// to the values planned carries and changes no other byte: each line keeps
// its key spelling, separator and line ending. An option old lacks is added
// under the section header, and a file with no such section gets one
// appended.
func MergeMetaRelease(old, planned []byte) []byte {
	want := map[string]string{}
	section := ""
	for line := range strings.Lines(string(planned)) {
		if s, ok := cfgSection(line); ok {
			section = s
			continue
		}
		if key, value, ok := cfgOption(line); ok && section == "METARELEASE" {
			want[key] = value
		}
	}
	set := map[string]bool{}
	var out []string
	section, header := "", -1
	for line := range strings.Lines(string(old)) {
		if s, ok := cfgSection(line); ok {
			section = s
			if s == "METARELEASE" && header < 0 {
				header = len(out)
			}
			out = append(out, line)
			continue
		}
		key, _, ok := cfgOption(line)
		value, planned := want[key]
		if !ok || section != "METARELEASE" || !planned {
			out = append(out, line)
			continue
		}
		set[key] = true
		out = append(out, cfgReplaceValue(line, value))
	}
	var missing []string
	for _, key := range metaReleaseKeys {
		if value, ok := want[key]; ok && !set[key] {
			missing = append(missing, strings.ToUpper(key)+" = "+value+"\n")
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

// cfgSection reads a ConfigParser section header, which starts at column 0.
func cfgSection(line string) (string, bool) {
	t := strings.TrimRight(line, " \t\r\n")
	if !strings.HasPrefix(t, "[") || !strings.HasSuffix(t, "]") {
		return "", false
	}
	return t[1 : len(t)-1], true
}

// cfgOption reads a ConfigParser option line: unindented (an indented line
// continues the value above), not a comment, split at the first = or :.
func cfgOption(line string) (key, value string, ok bool) {
	if line == "" || strings.ContainsRune(" \t#;[", rune(line[0])) {
		return "", "", false
	}
	i := strings.IndexAny(line, "=:")
	if i < 0 {
		return "", "", false
	}
	return strings.ToLower(strings.TrimSpace(line[:i])), strings.TrimSpace(line[i+1:]), true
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
// /etc/update-manager/meta-release file. Either is empty when the file does
// not set it, which leaves the upgrader on changelogs.ubuntu.com.
func MetaReleaseURIs(data []byte) (uri, lts string) {
	section := ""
	for line := range strings.Lines(string(data)) {
		if s, ok := cfgSection(line); ok {
			section = s
			continue
		}
		key, value, ok := cfgOption(line)
		if !ok || section != "METARELEASE" {
			continue
		}
		switch key {
		case "uri":
			uri = value
		case "uri_lts":
			lts = value
		}
	}
	return uri, lts
}
