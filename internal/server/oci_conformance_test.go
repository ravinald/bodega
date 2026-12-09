//go:build oci_conformance

package server

import (
	"encoding/json"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

// The OCI distribution conformance suite, at the commit the distribution-spec
// v1.1.1 tag names, against the push fixture. `make oci-conformance` runs it;
// it is out of `make check` because it downloads and compiles the suite.
const (
	ociConformanceModule  = "github.com/opencontainers/distribution-spec/conformance"
	ociConformanceVersion = "v0.0.0-20250123160558-a139cc423184" // distribution-spec v1.1.1
)

func TestOCIDistributionConformance(t *testing.T) {
	e := newPushEnv(t)
	ts := httptest.NewServer(e.s.Handler())
	t.Cleanup(ts.Close)

	work := t.TempDir()
	dl := exec.CommandContext(t.Context(), "go", "mod", "download", "-json", ociConformanceModule+"@"+ociConformanceVersion)
	dl.Dir = work
	dl.Env = append(os.Environ(), "GOFLAGS=-mod=mod")
	out, err := dl.Output()
	if err != nil {
		t.Fatalf("download %s@%s: %v", ociConformanceModule, ociConformanceVersion, err)
	}
	var mod struct{ Dir string }
	if err := json.Unmarshal(out, &mod); err != nil || mod.Dir == "" {
		t.Fatalf("go mod download said %s", out)
	}
	src := filepath.Join(work, "conformance")
	if err := os.CopyFS(src, os.DirFS(mod.Dir)); err != nil {
		t.Fatal(err)
	}
	bin := filepath.Join(work, "conformance.test")
	build := exec.CommandContext(t.Context(), "go", "test", "-c", "-o", bin, ".")
	build.Dir = src
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build the conformance suite: %v\n%s", err, out)
	}

	report := work
	if dir := os.Getenv("OCI_CONFORMANCE_REPORT_DIR"); dir != "" {
		report = dir
	}
	run := exec.CommandContext(t.Context(), bin)
	run.Dir = work
	run.Env = append(os.Environ(),
		"OCI_ROOT_URL="+ts.URL,
		"OCI_NAMESPACE="+ociLocal+"/conformance/app",
		"OCI_CROSSMOUNT_NAMESPACE="+ociLocal+"/conformance/other",
		"OCI_USERNAME=ci",
		"OCI_PASSWORD="+ociPushToken,
		"OCI_TEST_PULL=1",
		"OCI_TEST_PUSH=1",
		"OCI_TEST_CONTENT_DISCOVERY=1",
		"OCI_TEST_CONTENT_MANAGEMENT=1",
		"OCI_AUTOMATIC_CROSSMOUNT=0",
		"OCI_HIDE_SKIPPED_WORKFLOWS=0",
		"OCI_DEBUG=0",
		"OCI_REPORT_DIR="+report,
	)
	out, err = run.CombinedOutput()
	t.Logf("conformance suite output:\n%s", out)
	if err != nil {
		t.Fatalf("conformance suite failed: %v (report in %s)", err, filepath.Join(report, "report.html"))
	}
}
