package server

import (
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/ravinald/bodega/internal/audit"
	"github.com/ravinald/bodega/internal/manifest"
)

type f131MixedTagCase struct {
	name    string
	rules   []audit.ProfileTypeRule
	entries []audit.ProfileEntry
	tags    []string
}

func TestF131ThirdReviewMixedTagMembership(t *testing.T) {
	name := ociLocal + "/charts/demo"
	for _, tc := range []f131MixedTagCase{
		{
			name: "chart permitted image excluded",
			rules: []audit.ProfileTypeRule{
				closedRule(manifest.TypeOCI, audit.VersionFloating, audit.ExpansionBlock),
				closedRule(manifest.TypeHelm, audit.VersionFloating, audit.ExpansionBlock),
			},
			entries: []audit.ProfileEntry{{Type: manifest.TypeHelm, Name: name}},
			tags:    []string{"1.0.0"},
		},
		{
			name:    "image permitted chart excluded",
			rules:   []audit.ProfileTypeRule{closedRule(manifest.TypeHelm, audit.VersionFloating, audit.ExpansionBlock)},
			entries: []audit.ProfileEntry{{Type: manifest.TypeHelm, Name: ociLocal + "/charts/other"}},
			tags:    []string{"2.0.0"},
		},
		{
			name:  "expansion permits both",
			rules: []audit.ProfileTypeRule{closedRule(manifest.TypeHelm, audit.VersionFloating, audit.ExpansionIgnore)},
			tags:  []string{"1.0.0", "2.0.0"},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := newPushEnv(t)
			chart := e.f.hub.publishChart("charts/demo", "1.0.0")
			e.pushBlob(t, "charts/demo", chart.config)
			e.pushBlob(t, "charts/demo", chart.layer)
			e.pushManifest(t, "charts/demo", "1.0.0", mediaOCIManifest, chart.manifest)
			e.pushImage(t, "charts/demo", "2.0.0", []byte("image built beside the chart"))
			pf := bindProfile(t, e.s, "mixed", "web01", tc.rules, tc.entries)
			for _, tag := range []string{"1.0.0", "2.0.0"} {
				want := http.StatusForbidden
				if slices.Contains(tc.tags, tag) {
					want = http.StatusOK
				}
				if rec := pf.oci(localPath("charts/demo", "manifests/"+tag)); rec.Code != want {
					t.Fatalf("manifest %s: %d, want %d: %s", tag, rec.Code, want, rec.Body)
				}
			}
			tags := ociTagsOf(t, pf.oci(localPath("charts/demo", "tags/list")))
			if !slices.Equal(tags, tc.tags) {
				t.Fatalf("profile permits tags %v, but discovery returns %v", tc.tags, tags)
			}
		})
	}
}

func TestF131ThirdReviewHelmMixedNativePull(t *testing.T) {
	bin := os.Getenv("F131_REVIEW_HELM")
	if bin == "" {
		t.Skip("set F131_REVIEW_HELM to checksum-verified Helm v3.16.2")
	}
	e := newPushEnv(t)
	ts := httptest.NewServer(e.s.Handler())
	t.Cleanup(ts.Close)
	host := strings.TrimPrefix(ts.URL, "http://")
	dir := t.TempDir()
	run := func(stdin string, args ...string) {
		t.Helper()
		args = append(args, "--registry-config", filepath.Join(dir, "registry.json"))
		cmd := exec.CommandContext(t.Context(), bin, args...)
		cmd.Dir = dir
		cmd.Stdin = strings.NewReader(stdin)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("helm %s: %v\n%s", strings.Join(args, " "), err, out)
		}
	}
	run("", "create", "demo")
	run(ociPushToken, "registry", "login", host, "--insecure", "--username", "ci", "--password-stdin")
	run("", "package", "demo", "--version", "1.0.0")
	run("", "push", "demo-1.0.0.tgz", "oci://"+host+"/"+ociLocal+"/charts", "--plain-http")
	e.pushImage(t, "charts/demo", "2.0.0", []byte("image built beside the chart"))
	bindProfileByCIDR(t, e.s, "charts", "web01", "127.0.0.1/32",
		[]audit.ProfileTypeRule{
			closedRule(manifest.TypeOCI, audit.VersionFloating, audit.ExpansionBlock),
			closedRule(manifest.TypeHelm, audit.VersionFloating, audit.ExpansionBlock),
		},
		[]audit.ProfileEntry{{Type: manifest.TypeHelm, Name: ociLocal + "/charts/demo"}})
	ref := "oci://" + host + "/" + ociLocal + "/charts/demo"
	run("", "pull", ref, "--version", "1.0.0", "--plain-http")
	run("", "pull", ref, "--plain-http")
}
