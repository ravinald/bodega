package server

import (
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ravinald/bodega/internal/audit"
	"github.com/ravinald/bodega/internal/manifest"
	"github.com/ravinald/bodega/internal/storage"
)

func TestF131SecondReviewGCProtectsMirrorWrite(t *testing.T) {
	e := newPushEnv(t)
	root := t.TempDir()
	store := &f131RewriteAfterHead{ObjectStore: storage.NewLocal(root)}
	e.s.stores = storage.NewSingle(store)
	digest := e.f.image.indexDigest
	if rec := e.doAs("", http.MethodGet, "/v2/library/nginx/manifests/"+digest, nil); rec.Code != http.StatusOK {
		t.Fatalf("initial digest pull: %d %s", rec.Code, rec.Body)
	}
	store.key = manifest.OCIManifestKey("docker.io", "library/nginx", digest)
	old := time.Now().Add(-48 * time.Hour)
	if err := os.Chtimes(filepath.Join(root, store.key), old, old); err != nil {
		t.Fatal(err)
	}
	trigger := make(chan struct{})
	done := make(chan int, 1)
	var once sync.Once
	startPull := func() { once.Do(func() { close(trigger) }) }
	go func() {
		<-trigger
		done <- e.doAs("", http.MethodGet, "/v2/library/nginx/manifests/1.27", nil).Code
	}()
	status := 0
	store.atRecheck = func() {
		startPull()
		select {
		case status = <-done:
		case <-time.After(time.Second):
		}
	}
	rep, err := CollectOCI(t.Context(), OCIGCOptions{Stores: e.s.stores, Packages: e.s.store,
		LockDir: e.s.spool.dir, Grace: 24 * time.Hour, Apply: true})
	startPull()
	if status == 0 {
		select {
		case status = <-done:
		case <-time.After(5 * time.Second):
			t.Fatal("mirror pull did not finish after gc returned")
		}
	}
	if err != nil {
		t.Fatal(err)
	}
	if status != http.StatusOK {
		t.Fatalf("mirror tag pull = %d, want 200", status)
	}
	info, err := store.ObjectStore.Head(t.Context(), store.key)
	if err != nil {
		t.Fatal(err)
	}
	if info == nil || !info.Exists {
		t.Fatalf("gc removed the manifest refreshed by a successful mirrored tag pull after gc started: deleted=%d", rep.Manifests)
	}
}

func TestF131SecondReviewHelmTagProfile(t *testing.T) {
	e := newPushEnv(t)
	for _, version := range []string{"1.0.0", "2.0.0"} {
		chart := e.f.hub.publishChart("charts/demo", version)
		e.pushBlob(t, "charts/demo", chart.config)
		e.pushBlob(t, "charts/demo", chart.layer)
		e.pushManifest(t, "charts/demo", version, mediaOCIManifest, chart.manifest)
	}
	pf := bindProfile(t, e.s, "charts", "web01",
		[]audit.ProfileTypeRule{closedRule(manifest.TypeHelm, audit.VersionFloating, audit.ExpansionBlock)},
		[]audit.ProfileEntry{{Type: manifest.TypeHelm, Name: ociLocal + "/charts/demo", Constraint: manifest.ConstraintExact, Version: "1.0.0"}})
	if rec := pf.oci(localPath("charts/demo", "manifests/1.0.0")); rec.Code != http.StatusOK {
		t.Fatalf("permitted chart: %d %s", rec.Code, rec.Body)
	}
	if rec := pf.oci(localPath("charts/demo", "manifests/2.0.0")); rec.Code != http.StatusForbidden {
		t.Fatalf("excluded chart: %d %s", rec.Code, rec.Body)
	}
	tags := ociTagsOf(t, pf.oci(localPath("charts/demo", "tags/list")))
	if !slices.Equal(tags, []string{"1.0.0"}) {
		t.Fatalf("helm profile permits only 1.0.0, but tag discovery returns %v", tags)
	}
}

func TestF131SecondReviewHelmNativePull(t *testing.T) {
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
	for _, version := range []string{"1.0.0", "2.0.0"} {
		run("", "package", "demo", "--version", version)
		run("", "push", "demo-"+version+".tgz", "oci://"+host+"/"+ociLocal+"/charts", "--plain-http")
	}
	bindProfileByCIDR(t, e.s, "charts", "web01", "127.0.0.1/32",
		[]audit.ProfileTypeRule{closedRule(manifest.TypeHelm, audit.VersionFloating, audit.ExpansionBlock)},
		[]audit.ProfileEntry{{Type: manifest.TypeHelm, Name: ociLocal + "/charts/demo", Constraint: manifest.ConstraintExact, Version: "1.0.0"}})
	ref := "oci://" + host + "/" + ociLocal + "/charts/demo"
	run("", "pull", ref, "--version", "1.0.0", "--plain-http")
	run("", "pull", ref, "--plain-http")
}
