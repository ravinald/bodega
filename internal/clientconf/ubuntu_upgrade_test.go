package clientconf

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// F133 R2: the merge changes the URI and URI_LTS values and keeps every other
// byte, each line's own spelling and separator included; a missing option or
// section is added rather than the file replaced.
func TestMergeMetaRelease(t *testing.T) {
	planned := []byte(UbuntuMetaRelease("https://pkg.example.com/").Content)
	cases := []struct{ name, old, want string }{
		{
			name: "ubuntu default with a comment",
			old:  "[METARELEASE]\n# kept\nURI = https://changelogs.ubuntu.com/meta-release\nURI_LTS = https://changelogs.ubuntu.com/meta-release-lts\nURI_UNSTABLE_POSTFIX = -development\nURI_PROPOSED_POSTFIX = -proposed\n",
			want: "[METARELEASE]\n# kept\nURI = https://pkg.example.com/ubuntu/meta-release\nURI_LTS = https://pkg.example.com/ubuntu/meta-release-lts\nURI_UNSTABLE_POSTFIX = -development\nURI_PROPOSED_POSTFIX = -proposed\n",
		},
		{
			name: "other spellings and a second section",
			old:  "[DEFAULT]\nuri=keep\n[METARELEASE]\nuri:https://x.example/m\r\nUri_Lts=https://x.example/l\n",
			want: "[DEFAULT]\nuri=keep\n[METARELEASE]\nuri:https://pkg.example.com/ubuntu/meta-release\r\nUri_Lts=https://pkg.example.com/ubuntu/meta-release-lts\n",
		},
		{
			name: "URI_LTS missing",
			old:  "[METARELEASE]\nURI = https://changelogs.ubuntu.com/meta-release\n",
			want: "[METARELEASE]\nURI_LTS = https://pkg.example.com/ubuntu/meta-release-lts\nURI = https://pkg.example.com/ubuntu/meta-release\n",
		},
		{
			name: "a replaced value's continuation lines go with it; a comment between stays",
			old:  "[METARELEASE]\nURI = https://changelogs.ubuntu.com/\n# note\n    meta-release\nURI_LTS = https://changelogs.ubuntu.com/meta-release-lts\n",
			want: "[METARELEASE]\nURI = https://pkg.example.com/ubuntu/meta-release\n# note\nURI_LTS = https://pkg.example.com/ubuntu/meta-release-lts\n",
		},
		{
			name: "a missing option takes the indentation of the options below it",
			old:  "[METARELEASE]\n  URI = https://changelogs.ubuntu.com/meta-release\n  URI_UNSTABLE_POSTFIX = -development\n",
			want: "[METARELEASE]\n  URI_LTS = https://pkg.example.com/ubuntu/meta-release-lts\n  URI = https://pkg.example.com/ubuntu/meta-release\n  URI_UNSTABLE_POSTFIX = -development\n",
		},
		{
			name: "no section",
			old:  "# empty",
			want: "# empty\n[METARELEASE]\nURI = https://pkg.example.com/ubuntu/meta-release\nURI_LTS = https://pkg.example.com/ubuntu/meta-release-lts\n",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := string(MergeMetaRelease([]byte(tc.old), planned)); got != tc.want {
				t.Errorf("merge =\n%q\nwant\n%q", got, tc.want)
			}
		})
	}
	uri, lts := MetaReleaseURIs([]byte(cases[0].old))
	if uri != "https://changelogs.ubuntu.com/meta-release" || lts != "https://changelogs.ubuntu.com/meta-release-lts" {
		t.Errorf("MetaReleaseURIs = %q, %q", uri, lts)
	}
	for _, tc := range cases {
		merged := MergeMetaRelease([]byte(tc.old), planned)
		if uri, lts := MetaReleaseURIs(merged); uri != "https://pkg.example.com/ubuntu/meta-release" || lts != "https://pkg.example.com/ubuntu/meta-release-lts" {
			t.Errorf("%s: ConfigParser would read the merge as URI %q, URI_LTS %q", tc.name, uri, lts)
		}
	}
	broken := "[METARELEASE]\nURI_LTS = https://pkg.example.com/ubuntu/meta-release-lts\n  URI_LTS = https://changelogs.ubuntu.com/meta-release-lts\n"
	if _, lts := MetaReleaseURIs([]byte(broken)); lts != "https://pkg.example.com/ubuntu/meta-release-lts\nURI_LTS = https://changelogs.ubuntu.com/meta-release-lts" {
		t.Errorf("MetaReleaseURIs read a continued value as %q", lts)
	}
}

// F133 R3, R4: the usage guide carries the upgrade section after "Mirroring
// an upstream archive", with what to mirror, the one-LTS-at-a-time rule, the
// rehearsal and what still reaches Canonical, and the release-upgrade-check
// row names Prompt=never's effect on do-release-upgrade and the way back.
func TestUsageDocumentsUbuntuReleaseUpgrades(t *testing.T) {
	b, err := os.ReadFile(filepath.Join("..", "..", "docs", "usage.md"))
	if err != nil {
		t.Fatal(err)
	}
	doc := string(b)
	mirror := strings.Index(doc, "\n### Mirroring an upstream archive\n")
	upgrade := strings.Index(doc, "\n### Upgrading hosts to the next Ubuntu release\n")
	next := strings.Index(doc, "\n### Mirroring a FreeBSD pkg repository\n")
	if mirror < 0 || upgrade < mirror || next < upgrade {
		t.Fatalf("section order: mirroring %d, upgrading %d, freebsd %d", mirror, upgrade, next)
	}
	section := doc[upgrade:next]
	for _, want := range []string{
		"`{new}`, `{new}-updates` and `{new}-security`", "every vendor archive",
		"one LTS at a time", "`noble`, `noble-updates` and `noble-security`",
		"Snapshot the host", "doctor --configure apt --apply", "do-release-upgrade -f DistUpgradeViewNonInteractive", "--suite resolute", "`unchanged`",
		"No snap store connectivity", "esm.ubuntu.com",
		UbuntuMetaReleaseRoute, UbuntuMetaReleaseLTSRoute,
	} {
		if !strings.Contains(section, want) {
			t.Errorf("the upgrade section does not say %q", want)
		}
	}
	for _, unwanted := range []string{"reports `changed`", "--suite resolute --apply"} {
		if strings.Contains(section, unwanted) {
			t.Errorf("the rehearsal expects a post-upgrade change, %q, where R4 requires every file unchanged", unwanted)
		}
	}
	for _, want := range []string{
		"`Prompt=never` also stops `do-release-upgrade`", "set `Prompt=lts`", "sudo bodega doctor --restore-os-callers", "no longer reaches Canonical",
	} {
		if !strings.Contains(doc[:mirror], want) {
			t.Errorf("the release-upgrade-check docs do not say %q", want)
		}
	}
}

func TestF133ReviewIndentedMetaReleaseOptions(t *testing.T) {
	original := "[METARELEASE]\n  URI = https://changelogs.ubuntu.com/meta-release\n  URI_LTS = https://changelogs.ubuntu.com/meta-release-lts\n  URI_UNSTABLE_POSTFIX = -development\n  URI_PROPOSED_POSTFIX = -proposed\n"
	want := strings.ReplaceAll(original, "https://changelogs.ubuntu.com/", "https://pkg.example.com/ubuntu/")
	got := string(MergeMetaRelease([]byte(original), []byte(UbuntuMetaRelease("https://pkg.example.com").Content)))
	if got != want {
		t.Fatalf("merge did not replace the two existing option lines:\ngot  %q\nwant %q", got, want)
	}
}

func TestF133ReviewMergeOnlyURIOptions(t *testing.T) {
	original := "[METARELEASE]\nURI = https://changelogs.ubuntu.com/meta-release\nURI_LTS = https://changelogs.ubuntu.com/meta-release-lts\nURI_UNSTABLE_POSTFIX = -development \nURI_PROPOSED_POSTFIX = -proposed \n"
	want := strings.ReplaceAll(original, "https://changelogs.ubuntu.com/", "https://pkg.example.com/ubuntu/")
	got := string(MergeMetaRelease([]byte(original), []byte(UbuntuMetaRelease("https://pkg.example.com").Content)))
	if got != want {
		t.Fatalf("merge changed lines other than URI and URI_LTS:\ngot  %q\nwant %q", got, want)
	}
}

// F133 R1: host_id is a fixed-length hex digest of the machine ID, the same
// for the same machine across the trailing newline systemd writes, different
// for another machine, and absent for an empty file.
func TestHostID(t *testing.T) {
	a := HostID([]byte("4f3c2b1a0e9d8c7b6a5f4e3d2c1b0a99\n"))
	if len(a) != 32 || strings.Trim(a, "0123456789abcdef") != "" {
		t.Fatalf("HostID = %q, want 32 hex digits", a)
	}
	if b := HostID([]byte("4f3c2b1a0e9d8c7b6a5f4e3d2c1b0a99")); b != a {
		t.Errorf("trailing newline changed HostID: %q != %q", b, a)
	}
	if c := HostID([]byte("00000000000000000000000000000001\n")); c == a {
		t.Errorf("two machines share HostID %q", a)
	}
	if strings.Contains(a, "4f3c2b1a") {
		t.Errorf("HostID %q carries the machine ID", a)
	}
	if got := HostID([]byte(" \n")); got != "" {
		t.Errorf("HostID of an empty file = %q", got)
	}
	if got := UbuntuMetaReleaseForHost("https://pkg.example.com/", a).Content; !strings.Contains(got, "URI_LTS = https://pkg.example.com"+UbuntuMetaReleaseLTSRoute+"?"+MetaReleaseHostParam+"="+a+"\n") {
		t.Errorf("meta-release for a host key:\n%s", got)
	}
}
