package server

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"

	"github.com/ravinald/bodega/internal/manifest"
	"github.com/ravinald/bodega/internal/storage"
)

// The outage this answers: the storage directory's owner was reset to root
// while bodega ran as its own account, so every fill failed to create its
// spool file and the client was told "502 pypi.org:443: unreachable". The
// upstream answered the whole time. A fill this server cannot write is its own
// fault, a 500 that says so, and no fallback upstream is asked.
func TestUnwritableSpoolIsNotReportedAsAnUnreachableUpstream(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root writes a mode 0500 directory")
	}
	allowLoopbackUpstream(t)
	const pkg = "leftpad"
	key := manifest.NpmTarballKey(pkg, "1.2.0")
	ts := largeArtifactUpstream(t, 4096)

	s := newDiscoveryServer(t)
	dir := t.TempDir()
	s.spool = newSpoolLimiter(dir, 0, 0)
	if err := os.Chmod(dir, 0o500); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(dir, 0o700) })

	req := httptest.NewRequest(http.MethodGet, "/npm/"+pkg+"/-/"+pkg+"-1.2.0.tgz", nil)
	rec := httptest.NewRecorder()
	s.proxyOrResolve(rec, req, storage.NewMemory(), key,
		func(context.Context) (string, error) { return ts.URL + "/1/leftpad.tgz", nil },
		"", nil, manifest.TypeNpm, pkg, pkg, false, true)

	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("status = %d, want 500 (%s)", rec.Code, rec.Body.String())
	}
	body := rec.Body.String()
	if strings.Contains(body, "unreachable") || !strings.Contains(body, "permission denied") || !strings.Contains(body, "upstream was not the fault") {
		t.Errorf("body = %q, want it to name the local permission fault and clear the upstream", body)
	}
	if strings.Contains(body, dir) {
		t.Errorf("body = %q names the server path %s; only the log should", body, dir)
	}
}
