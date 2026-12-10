package clientconf

import "testing"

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
}
