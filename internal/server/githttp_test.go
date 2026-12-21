package server

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ravinald/bodega/internal/audit"
	"github.com/ravinald/bodega/internal/config"
	"github.com/ravinald/bodega/internal/logging"
	"github.com/ravinald/bodega/internal/manifest"
	"github.com/ravinald/bodega/internal/policy"
)

// The repository every end-to-end test in this file clones. "team/tool.git"
// exercises a multi-segment path, which is what a real forge URL looks like
// and what the PATH_INFO pattern has to admit.
const gitTestRepo = "team/tool.git"

// requireGitTool skips when the host has no git-http-backend. Every test below
// drives the real binary: a fake would assert bodega's idea of the CGI
// protocol rather than git's.
func requireGitTool(t *testing.T, s *Server) {
	t.Helper()
	if s.gitTool == nil {
		t.Skip("git-http-backend not found on this host; smart-HTTP is unrouted")
	}
}

// runGitCLI runs git for test setup with an explicit identity, so the test
// does not depend on the developer's global config.
func runGitCLI(t *testing.T, dir string, args ...string) string {
	t.Helper()
	full := append([]string{
		"-c", "user.name=bodega test",
		"-c", "user.email=test@bodega.invalid",
		"-c", "commit.gpgsign=false",
		"-c", "init.defaultBranch=main",
		"-c", "protocol.file.allow=always",
	}, args...)
	cmd := exec.Command("git", full...) //nolint:gosec // test-owned argv
	cmd.Dir = dir
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("git %s: %v\n%s", strings.Join(args, " "), err, out)
	}
	return strings.TrimSpace(string(out))
}

// newGitUpstream builds a bare repository at <root>/team/tool.git and returns
// the root, so a git_upstreams URL of "file://<root>/" composes onto it the
// same way "https://github.com/" composes onto "octocat/Hello-World.git".
func newGitUpstream(t *testing.T) string {
	t.Helper()
	return newGitUpstreamSubject(t, "first")
}

// newGitUpstreamSubject is newGitUpstream with the commit subject chosen, so a
// test can tell two upstreams apart by what a clone of them contains.
func newGitUpstreamSubject(t *testing.T, subject string) string {
	t.Helper()
	work := t.TempDir()
	runGitCLI(t, work, "init", "-q", ".")
	if err := os.WriteFile(filepath.Join(work, "README.md"), []byte("bodega\n"), 0o600); err != nil {
		t.Fatalf("write upstream file: %v", err)
	}
	runGitCLI(t, work, "add", "README.md")
	runGitCLI(t, work, "commit", "-q", "-m", subject)

	root := t.TempDir()
	bare := filepath.Join(root, filepath.FromSlash(gitTestRepo))
	if err := os.MkdirAll(filepath.Dir(bare), 0o750); err != nil {
		t.Fatalf("mkdir upstream parent: %v", err)
	}
	runGitCLI(t, work, "clone", "--bare", "-q", work, bare)
	return root
}

// gitTestLog sends each server log record to the test's own log and keeps it
// for assertions, so a failing git test prints the git-http-backend failure
// with its cause and stderr rather than a bare 502.
//
// Git tests leave work running after they return: a first mirror that outlives
// the request's wait keeps cloning and logs when it ends. t.Log from that point
// panics, so records arriving after the test's cleanup are dropped. Cleanup
// runs before the testing package marks the test done, and closed is read
// under the same lock that covers t.Log.
type gitTestLog struct {
	mu      sync.Mutex
	t       *testing.T
	closed  bool
	records []string
}

func newGitTestLog(t *testing.T) *slog.Logger {
	l := &gitTestLog{t: t}
	t.Cleanup(func() {
		l.mu.Lock()
		defer l.mu.Unlock()
		l.closed = true
	})
	return slog.New(gitTestLogHandler{Handler: slog.NewTextHandler(l, nil), log: l})
}

// Write receives one whole record per call: slog's text handler formats a
// record into one buffer and writes it once.
func (l *gitTestLog) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.closed {
		return len(p), nil
	}
	record := strings.TrimSuffix(string(p), "\n")
	l.records = append(l.records, record)
	l.t.Log(record)
	return len(p), nil
}

// gitTestLogHandler carries the log alongside the handler so a test can reach
// the records from the server's logger, and fails when that logger is not one.
type gitTestLogHandler struct {
	slog.Handler
	log *gitTestLog
}

// gitServerLog is the records s has logged so far.
func gitServerLog(t *testing.T, s *Server) []string {
	t.Helper()
	h, ok := s.logger.Handler().(gitTestLogHandler)
	if !ok {
		t.Fatalf("server logger handler is %T, not the test log newGitServer installs", s.logger.Handler())
	}
	h.log.mu.Lock()
	defer h.log.mu.Unlock()
	return append([]string(nil), h.log.records...)
}

// A record arriving after its test has finished is dropped rather than handed
// to t.Log, which panics once the top-level test is done.
func TestGitTestLogDropsRecordsAfterTheTest(t *testing.T) {
	var logger *slog.Logger
	var log *gitTestLog
	t.Run("owner", func(t *testing.T) {
		logger = newGitTestLog(t)
		log = logger.Handler().(gitTestLogHandler).log
		logger.Info("during")
	})
	logger.Info("after")
	log.mu.Lock()
	defer log.mu.Unlock()
	if len(log.records) != 1 || !strings.Contains(log.records[0], `msg=during`) {
		t.Errorf("records = %q, want only the one logged during the test", log.records)
	}
}

// newGitServer wires a discovery server to a file:// upstream root under one
// open namespace and one catalog namespace.
func newGitServer(t *testing.T, upstreamRoot string) *Server {
	t.Helper()
	s := newDiscoveryServer(t)
	requireGitTool(t, s)
	s.logger = newGitTestLog(t)
	url := "file://" + upstreamRoot + "/"
	s.cfg.GitUpstreams = map[string]config.GitUpstream{
		"corp":   {URL: url, Mode: config.UpstreamModeOpen},
		"vetted": {URL: url, Mode: config.UpstreamModeCatalog},
	}
	return s
}

// mirrorDir is where the handler is expected to put a namespace's mirror.
func mirrorDir(s *Server, ns string) string {
	return filepath.Join(s.gitTool.root, ns, filepath.FromSlash(gitTestRepo))
}

// A real git clone through bodega, end to end: the client speaks smart-HTTP,
// bodega mirrors the upstream on the first request, and the second clone is
// answered from that mirror with the upstream unreachable.
func TestGitSmartCloneEndToEnd(t *testing.T) {
	upstream := newGitUpstream(t)
	s := newGitServer(t, upstream)
	ts := httptest.NewServer(s.Handler())
	t.Cleanup(ts.Close)

	dest := filepath.Join(t.TempDir(), "first")
	runGitCLI(t, t.TempDir(), "clone", "-q", ts.URL+"/git/corp/"+gitTestRepo, dest)
	if got := runGitCLI(t, dest, "log", "-1", "--format=%s"); got != "first" {
		t.Errorf("cloned HEAD subject = %q, want %q", got, "first")
	}
	if _, err := os.Stat(mirrorDir(s, "corp")); err != nil {
		t.Fatalf("mirror not created at %s: %v", mirrorDir(s, "corp"), err)
	}

	// Remove the upstream. A second clone that still succeeds proves the
	// mirror served it rather than a fresh fetch from the forge.
	if err := os.RemoveAll(upstream); err != nil {
		t.Fatalf("remove upstream: %v", err)
	}
	second := filepath.Join(t.TempDir(), "second")
	runGitCLI(t, t.TempDir(), "clone", "-q", ts.URL+"/git/corp/"+gitTestRepo, second)
	if got := runGitCLI(t, second, "log", "-1", "--format=%s"); got != "first" {
		t.Errorf("second clone HEAD subject = %q, want %q", got, "first")
	}
}

// The clone leaves a discovery row with an empty version, because a clone
// negotiates over many refs and no single one names what was asked for. F1's
// promote turns that row into an entry with version_constraint "any".
func TestGitSmartRecordsVersionlessDiscoveryRow(t *testing.T) {
	upstream := newGitUpstream(t)
	s := newGitServer(t, upstream)
	ts := httptest.NewServer(s.Handler())
	t.Cleanup(ts.Close)

	runGitCLI(t, t.TempDir(), "clone", "-q", ts.URL+"/git/corp/"+gitTestRepo, filepath.Join(t.TempDir(), "c"))

	rows := waitForBinaryRows(t, s, audit.DecisionNoPolicy, 1)
	row := rows[0]
	if row.RegistryType != manifest.TypeGit {
		t.Errorf("registry_type = %q, want %q", row.RegistryType, manifest.TypeGit)
	}
	if row.PkgName != "corp/team/tool" {
		t.Errorf("pkg_name = %q, want %q — catalog mode looks the manifest up under this name", row.PkgName, "corp/team/tool")
	}
	if row.PkgVersion != "" {
		t.Errorf("pkg_version = %q, want empty", row.PkgVersion)
	}
	if !strings.HasSuffix(row.UpstreamURL, gitTestRepo) {
		t.Errorf("upstream_url = %q, want it to end in %q", row.UpstreamURL, gitTestRepo)
	}
}

// catalog mode must never trigger a clone. The status code alone would not
// prove that — a 404 written after a successful clone looks identical — so the
// assertion is on the filesystem.
func TestGitSmartCatalogModeNeverClones(t *testing.T) {
	upstream := newGitUpstream(t)
	s := newGitServer(t, upstream)
	ts := httptest.NewServer(s.Handler())
	t.Cleanup(ts.Close)

	resp, err := http.Get(ts.URL + "/git/vetted/" + gitTestRepo + "/info/refs?service=git-upload-pack") //nolint:gosec,noctx // test-owned loopback URL
	if err != nil {
		t.Fatalf("GET: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("uncataloged path = %d, want 404", resp.StatusCode)
	}
	if _, err := os.Stat(mirrorDir(s, "vetted")); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("stat mirror after a catalog 404 = %v, want not-exist — catalog mode cloned an uncataloged upstream", err)
	}
	if entries, err := os.ReadDir(s.gitTool.root); err == nil && len(entries) != 0 {
		t.Errorf("git root holds %d entries after a catalog 404, want 0", len(entries))
	}

	rows := waitForBinaryRows(t, s, audit.DecisionNoManifest, 1)
	if rows[0].PkgName != "vetted/team/tool" {
		t.Errorf("pkg_name = %q, want %q", rows[0].PkgName, "vetted/team/tool")
	}
}

// Once a manifest entry names the path, the same catalog request serves.
func TestGitSmartCatalogModeServesCatalogedRepo(t *testing.T) {
	upstream := newGitUpstream(t)
	s := newGitServer(t, upstream)
	if err := s.store.AddVersion(t.Context(), manifest.TypeGit, "vetted/team/tool", manifest.VersionEntry{
		URL:               "file://" + upstream + "/" + gitTestRepo,
		Mode:              manifest.ModeProxy,
		VersionConstraint: manifest.ConstraintAny,
	}); err != nil {
		t.Fatalf("seed manifest: %v", err)
	}
	ts := httptest.NewServer(s.Handler())
	t.Cleanup(ts.Close)

	dest := filepath.Join(t.TempDir(), "cataloged")
	runGitCLI(t, t.TempDir(), "clone", "-q", ts.URL+"/git/vetted/"+gitTestRepo, dest)
	if got := runGitCLI(t, dest, "log", "-1", "--format=%s"); got != "first" {
		t.Errorf("cloned HEAD subject = %q, want %q", got, "first")
	}
}

// A store key folds "/" to "--", so a lookup of "team--tool" resolves the
// manifest written for "team/tool". Catalog mode has to reject that or a
// request can name an upstream nobody cataloged and still be cloned.
func TestGitSmartCatalogRejectsFoldedName(t *testing.T) {
	upstream := newGitUpstream(t)
	s := newGitServer(t, upstream)
	if err := s.store.AddVersion(t.Context(), manifest.TypeGit, "vetted/team/tool", manifest.VersionEntry{
		URL:  "file://" + upstream + "/" + gitTestRepo,
		Mode: manifest.ModeProxy,
	}); err != nil {
		t.Fatalf("seed manifest: %v", err)
	}
	ts := httptest.NewServer(s.Handler())
	t.Cleanup(ts.Close)

	resp, err := http.Get(ts.URL + "/git/vetted/team--tool.git/info/refs?service=git-upload-pack") //nolint:gosec,noctx // test-owned loopback URL
	if err != nil {
		t.Fatalf("GET: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusNotFound {
		t.Errorf("folded-name request = %d, want 404 — it resolved the manifest for team/tool", resp.StatusCode)
	}
}

// Pushes are refused before the exec, on both shapes a client uses: the
// info/refs probe that asks whether receive-pack is advertised, and the POST
// that would carry the pack.
func TestGitSmartRefusesPush(t *testing.T) {
	upstream := newGitUpstream(t)
	s := newGitServer(t, upstream)
	ts := httptest.NewServer(s.Handler())
	t.Cleanup(ts.Close)

	for _, path := range []string{
		"/git/corp/" + gitTestRepo + "/info/refs?service=git-receive-pack",
		"/git/corp/" + gitTestRepo + "/git-receive-pack",
	} {
		resp, err := http.Post(ts.URL+path, "application/x-git-receive-pack-request", strings.NewReader("")) //nolint:noctx // test-owned loopback URL
		if err != nil {
			t.Fatalf("POST %s: %v", path, err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusForbidden {
			t.Errorf("POST %s = %d, want 403", path, resp.StatusCode)
		}
	}
	if _, err := os.Stat(mirrorDir(s, "corp")); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("a refused push created a mirror at %s", mirrorDir(s, "corp"))
	}

}

// The refusal is a write attempt by a caller who already passed the read gate,
// so it lands in the same table the middleware gates write to: an operator
// asking "who was turned away" asks GET /api/v1/audit one question, not one
// per gate.
//
// admin_permit_cidr covers loopback here because that is what it takes to
// reach the handler at all with a POST: MutationAuthMiddleware refuses an
// unpermitted one first, as ip_not_permitted, and never runs handleGitSmart.
// The info/refs probe is a GET and reaches the handler either way.
func TestGitPushRefusalRecordsADenialRow(t *testing.T) {
	upstream := newGitUpstream(t)
	s := newGitServer(t, upstream)
	nets, err := parseAdminPermitCIDR([]string{"127.0.0.0/8"})
	if err != nil {
		t.Fatalf("parse admin permit cidr: %v", err)
	}
	s.adminNets = nets
	_ = s.refreshACLs(t.Context()) // the chain reads a cached set, populated at startup
	ts := httptest.NewServer(s.Handler())
	t.Cleanup(ts.Close)

	probe, err := http.Get(ts.URL + "/git/corp/" + gitTestRepo + "/info/refs?service=git-receive-pack") //nolint:gosec,noctx // test-owned loopback URL
	if err != nil {
		t.Fatalf("GET info/refs: %v", err)
	}
	_ = probe.Body.Close()
	post, err := http.Post(ts.URL+"/git/corp/"+gitTestRepo+"/git-receive-pack", //nolint:noctx // test-owned loopback URL
		"application/x-git-receive-pack-request", strings.NewReader(""))
	if err != nil {
		t.Fatalf("POST git-receive-pack: %v", err)
	}
	_ = post.Body.Close()
	for _, resp := range []*http.Response{probe, post} {
		if resp.StatusCode != http.StatusForbidden {
			t.Fatalf("%s %s = %d, want 403", resp.Request.Method, resp.Request.URL.Path, resp.StatusCode)
		}
	}

	rows, err := s.auditDB.Query(t.Context(), audit.Filter{EventType: audit.EventDenied})
	if err != nil {
		t.Fatalf("query audit db: %v", err)
	}
	var refusals []audit.StoredEvent
	for _, row := range rows {
		if row.Status == audit.DenialPushRefused {
			refusals = append(refusals, row)
		}
	}
	if len(refusals) != 2 {
		t.Fatalf("push_refused rows = %d, want 2 (%+v)", len(refusals), rows)
	}
	for _, row := range refusals {
		if row.PkgType != manifest.TypeGit || row.PkgName != "corp" {
			t.Errorf("pkg = %q/%q, want %q/%q", row.PkgType, row.PkgName, manifest.TypeGit, "corp")
		}
		if !strings.Contains(row.Details, gitTestRepo) {
			t.Errorf("details = %q, want the repository path", row.Details)
		}
		if row.ClientIP != "127.0.0.1" {
			t.Errorf("client_ip = %q, want the caller that tried to push", row.ClientIP)
		}
	}
}

// Layer one of the push refusal: every mirror bodega creates carries
// http.receivepack=false, so a drifted handler still cannot accept a push.
func TestGitMirrorConfigRefusesReceivePack(t *testing.T) {
	upstream := newGitUpstream(t)
	s := newGitServer(t, upstream)
	dir := mirrorDir(s, "corp")
	if err := s.ensureGitMirror(t.Context(), "corp/"+gitTestRepo, dir, "file://"+upstream+"/"+gitTestRepo); err != nil {
		t.Fatalf("ensureGitMirror: %v", err)
	}
	if got := runGitCLI(t, dir, "config", "--get", "http.receivepack"); got != "false" {
		t.Errorf("http.receivepack = %q, want %q", got, "false")
	}
	if got := runGitCLI(t, dir, "config", "--get", "http.uploadpack"); got != "true" {
		t.Errorf("http.uploadpack = %q, want %q", got, "true")
	}
}

// Anything that is not one of the two smart-HTTP suffixes 404s, and does so
// before a mirror directory could be computed or created.
func TestGitSmartRejectsNonSmartSuffix(t *testing.T) {
	upstream := newGitUpstream(t)
	s := newGitServer(t, upstream)
	ts := httptest.NewServer(s.Handler())
	t.Cleanup(ts.Close)

	for _, path := range []string{
		"/git/corp/" + gitTestRepo + "/HEAD",
		"/git/corp/" + gitTestRepo + "/objects/info/packs",
		"/git/corp/team/tool/info/refs", // no .git suffix
		"/git/corp/team/info/refs",
	} {
		resp, err := http.Get(ts.URL + path) //nolint:gosec,noctx // test-owned loopback URL
		if err != nil {
			t.Fatalf("GET %s: %v", path, err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusNotFound {
			t.Errorf("GET %s = %d, want 404", path, resp.StatusCode)
		}
	}
	if entries, err := os.ReadDir(s.gitTool.root); err == nil && len(entries) != 0 {
		t.Errorf("git root holds %d entries after four rejected suffixes, want 0", len(entries))
	}
}

// Each smart-HTTP endpoint answers one method. info/refs is a GET and
// git-upload-pack is a POST; the other pairing is a 405, not a child process.
func TestGitSmartRejectsWrongMethod(t *testing.T) {
	upstream := newGitUpstream(t)
	s := newGitServer(t, upstream)
	ts := httptest.NewServer(s.Handler())
	t.Cleanup(ts.Close)

	resp, err := http.Get(ts.URL + "/git/corp/" + gitTestRepo + "/git-upload-pack") //nolint:gosec,noctx // test-owned loopback URL
	if err != nil {
		t.Fatalf("GET: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusMethodNotAllowed {
		t.Errorf("GET git-upload-pack = %d, want 405", resp.StatusCode)
	}
}

// The child's environment is the whole security boundary of the exec, so it is
// asserted exactly rather than described. An inherited PATH, HOME or GIT_DIR is
// invisible in review and decides what the child does in production.
func TestGitCGIEnvIsExactAndInheritsNothing(t *testing.T) {
	s := newDiscoveryServer(t)
	requireGitTool(t, s)

	r := httptest.NewRequest(http.MethodPost, "/git/corp/team/tool.git/git-upload-pack?service=git-upload-pack", nil)
	r.Header.Set("Content-Type", "application/x-git-upload-pack-request")
	r.Header.Set("Content-Encoding", "gzip")
	r.Header.Set("User-Agent", "git/2.50.1")
	r.RemoteAddr = "203.0.113.7:5555"

	want := []string{
		"GIT_PROJECT_ROOT=" + s.gitTool.root,
		"GIT_HTTP_EXPORT_ALL=1",
		"PATH_INFO=/corp/team/tool.git/git-upload-pack",
		// Empty on the POST leg: the child reads its service from PATH_INFO
		// and ignores the query, and nothing from the request is forwarded.
		"QUERY_STRING=",
		"REQUEST_METHOD=POST",
		"CONTENT_TYPE=application/x-git-upload-pack-request",
		"HTTP_CONTENT_ENCODING=gzip",
		"HTTP_USER_AGENT=git/2.50.1",
		"REMOTE_ADDR=203.0.113.7",
		"REMOTE_USER=",
		"GIT_CONFIG_COUNT=1",
		"GIT_CONFIG_KEY_0=uploadpack.allowReachableSHA1InWant",
		"GIT_CONFIG_VALUE_0=true",
	}
	query, ok := gitQueryString(gitServiceUploadPack, r.URL.Query()["service"])
	if !ok {
		t.Fatal("gitQueryString refused a git-upload-pack POST")
	}
	pathInfo := "/corp/team/tool.git/git-upload-pack"

	// No Git-Protocol header: the client speaks v0 and nothing is passed.
	got := s.gitCGIEnv(r, pathInfo, query)
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("child environment mismatch\ngot:  %q\nwant: %q", got, want)
	}

	r.Header.Set("Git-Protocol", "version=2")
	got = s.gitCGIEnv(r, pathInfo, query)
	if wantV2 := append(append([]string(nil), want...), "HTTP_GIT_PROTOCOL=version=2"); !reflect.DeepEqual(got, wantV2) {
		t.Fatalf("child environment with Git-Protocol: version=2 mismatch\ngot:  %q\nwant: %q", got, wantV2)
	}

	for _, bad := range []string{
		"version=2 ",
		"version=2;x",
		"version=2\tx",
		"version=$(id)",
		"version=2/x",
		strings.Repeat("a", 257),
	} {
		r.Header.Set("Git-Protocol", bad)
		got = s.gitCGIEnv(r, pathInfo, query)
		if !reflect.DeepEqual(got, want) {
			t.Errorf("Git-Protocol %q reached the child\ngot:  %q\nwant: %q", bad, got, want)
		}
	}
	r.Header.Set("Git-Protocol", strings.Repeat("a", 256))
	if got = s.gitCGIEnv(r, pathInfo, query); len(got) != len(want)+1 {
		t.Errorf("a 256-byte Git-Protocol was dropped, want it passed")
	}

	for _, banned := range []string{"PATH=", "HOME=", "GIT_DIR=", "GIT_CONFIG=", "GIT_CONFIG_GLOBAL=", "GIT_CONFIG_SYSTEM=", "GIT_CONFIG_PARAMETERS=", "LD_PRELOAD="} {
		for _, kv := range got {
			if strings.HasPrefix(kv, banned) {
				t.Errorf("child environment carries %q", kv)
			}
		}
	}
}

// A lockfile pins a commit its upstream branch has since moved past (#534).
// Both protocol versions fetch it by SHA through bodega, and neither fetches a
// commit that never reached the upstream's refs.
func TestGitSmartFetchesReachableNonTipCommit(t *testing.T) {
	work := t.TempDir()
	runGitCLI(t, work, "init", "-q", ".")
	runGitCLI(t, work, "commit", "-q", "--allow-empty", "-m", "pinned")
	pinned := runGitCLI(t, work, "rev-parse", "HEAD")
	runGitCLI(t, work, "commit", "-q", "--allow-empty", "-m", "moved on")
	upstream := t.TempDir()
	bare := filepath.Join(upstream, filepath.FromSlash(gitTestRepo))
	runGitCLI(t, work, "clone", "--bare", "-q", work, bare)
	runGitCLI(t, work, "commit", "-q", "--allow-empty", "-m", "never pushed")
	unpushed := runGitCLI(t, work, "rev-parse", "HEAD")

	s := newGitServer(t, upstream)
	ts := httptest.NewServer(s.Handler())
	t.Cleanup(ts.Close)
	url := ts.URL + "/git/corp/" + gitTestRepo

	// The first request creates the mirror. A commit planted in it that no ref
	// reaches is what v0's reachability check refuses; v2 upload-pack serves
	// any object the repository holds, so that half is v0 alone.
	runGitCLI(t, t.TempDir(), "ls-remote", url)
	emptyTree := runGitCLI(t, mirrorDir(s, "corp"), "mktree")
	orphan := runGitCLI(t, mirrorDir(s, "corp"), "commit-tree", "-m", "orphan", emptyTree)

	fetch := func(version, sha string) error {
		dest := t.TempDir()
		runGitCLI(t, dest, "init", "-q", ".")
		cmd := exec.Command("git", "-c", "protocol.version="+version, "fetch", "-q", url, sha) //nolint:gosec // test-owned argv
		cmd.Dir = dest
		out, err := cmd.CombinedOutput()
		if err != nil {
			return fmt.Errorf("%w: %s", err, out)
		}
		if got := runGitCLI(t, dest, "rev-parse", "FETCH_HEAD"); got != sha {
			return fmt.Errorf("FETCH_HEAD = %s, want %s", got, sha)
		}
		return nil
	}
	for _, version := range []string{"0", "2"} {
		if err := fetch(version, pinned); err != nil {
			t.Errorf("protocol v%s fetch of a reachable non-tip commit failed: %v", version, err)
		}
		if err := fetch(version, unpushed); err == nil {
			t.Errorf("protocol v%s fetched %s, which is in no ref's history", version, unpushed)
		}
	}
	if err := fetch("0", orphan); err == nil {
		t.Errorf("protocol v0 fetched %s, which no ref reaches", orphan)
	}
}

// gitSmartService and the PATH_INFO pattern are the shape half of the two
// path checks. Table-driven because the failures are all one character apart.
func TestGitSmartServiceAndPathInfoPattern(t *testing.T) {
	for _, tc := range []struct {
		rest, repo, service string
		ok                  bool
	}{
		{"team/tool.git/info/refs", "team/tool.git", gitServiceInfoRefs, true},
		{"tool.git/git-upload-pack", "tool.git", gitServiceUploadPack, true},
		{"team/tool.git/HEAD", "", "", false},
		{"team/tool/info/refs", "", "", false},
		{"team/tool.git/git-receive-pack", "", "", false},
		{".git/info/refs", "", "", false},
		{"info/refs", "", "", false},
		{"", "", "", false},
	} {
		repo, service, ok := gitSmartService(tc.rest)
		if ok != tc.ok || repo != tc.repo || service != tc.service {
			t.Errorf("gitSmartService(%q) = (%q, %q, %v), want (%q, %q, %v)",
				tc.rest, repo, service, ok, tc.repo, tc.service, tc.ok)
		}
	}

	for _, bad := range []string{
		"/ns/team/tool.git/info/refs;id",
		"/ns/team/../tool.git/info/refs",
		"/ns/team/tool.git/info/refs?x=1",
		"/ns/team/to ol.git/info/refs",
		"/ns/team/tool.git/HEAD",
		"ns/team/tool.git/info/refs",
	} {
		if gitPathInfoOK(bad) {
			t.Errorf("PATH_INFO pattern accepted %q", bad)
		}
	}
	for _, good := range []string{
		"/ns/team/tool.git/info/refs",
		"/ns/tool.git/git-upload-pack",
		"/ns/a/b/c/d.git/info/refs",
	} {
		if !gitPathInfoOK(good) {
			t.Errorf("PATH_INFO pattern rejected %q", good)
		}
	}
}

// Twenty concurrent first requests for one repository produce one mirror.
// Without the per-key lock the nineteen that lose the race run `git clone
// --mirror` into a directory the winner is filling, and git refuses.
func TestEnsureGitMirrorSerializesFirstClone(t *testing.T) {
	upstream := newGitUpstream(t)
	s := newGitServer(t, upstream)
	dir := mirrorDir(s, "corp")
	url := "file://" + upstream + "/" + gitTestRepo

	const clones = 20
	errs := make([]error, clones)
	var wg sync.WaitGroup
	start := make(chan struct{})
	for i := range clones {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			errs[i] = s.ensureGitMirror(context.Background(), "corp/"+gitTestRepo, dir, url)
		}()
	}
	close(start)
	wg.Wait()

	for i, err := range errs {
		if err != nil {
			t.Errorf("concurrent clone %d: %v", i, err)
		}
	}
	entries, err := os.ReadDir(filepath.Dir(dir))
	if err != nil {
		t.Fatalf("read mirror parent: %v", err)
	}
	if len(entries) != 1 {
		t.Errorf("mirror parent holds %d entries, want 1", len(entries))
	}
	if _, err := os.Stat(filepath.Join(dir, "HEAD")); err != nil {
		t.Errorf("mirror is not a git directory: %v", err)
	}
}

// A clone that fails leaves nothing behind. A partial mirror that survives
// answers later requests with a truncated history, which is worse than the 502
// the caller turns this error into.
func TestEnsureGitMirrorLeavesNothingOnFailure(t *testing.T) {
	s := newGitServer(t, t.TempDir())
	dir := mirrorDir(s, "corp")

	err := s.ensureGitMirror(t.Context(), "corp/"+gitTestRepo, dir, "file://"+t.TempDir()+"/nope.git")
	if err == nil {
		t.Fatal("ensureGitMirror on a missing upstream returned nil")
	}
	if _, statErr := os.Stat(dir); !errors.Is(statErr, os.ErrNotExist) {
		t.Errorf("stat after a failed clone = %v, want not-exist", statErr)
	}
}

// A mirror older than metadata_ttl re-fetches before serving info/refs, so a
// clone through bodega sees a commit pushed upstream after the mirror was made.
func TestGitSmartRefreshesStaleMirror(t *testing.T) {
	upstream := newGitUpstream(t)
	s := newGitServer(t, upstream)
	ts := httptest.NewServer(s.Handler())
	t.Cleanup(ts.Close)

	first := filepath.Join(t.TempDir(), "first")
	runGitCLI(t, t.TempDir(), "clone", "-q", ts.URL+"/git/corp/"+gitTestRepo, first)

	// Add a commit to the upstream through a working clone of it.
	work := filepath.Join(t.TempDir(), "work")
	bare := filepath.Join(upstream, filepath.FromSlash(gitTestRepo))
	runGitCLI(t, t.TempDir(), "clone", "-q", bare, work)
	if err := os.WriteFile(filepath.Join(work, "second.txt"), []byte("2\n"), 0o600); err != nil {
		t.Fatalf("write: %v", err)
	}
	runGitCLI(t, work, "add", "second.txt")
	runGitCLI(t, work, "commit", "-q", "-m", "second")
	runGitCLI(t, work, "push", "-q", "origin", "HEAD")

	// Age the fetch stamp past metadata_ttl, which defaults to one hour.
	stamp := filepath.Join(mirrorDir(s, "corp"), gitFetchStamp)
	old := time.Now().Add(-2 * time.Hour)
	if err := os.Chtimes(stamp, old, old); err != nil {
		t.Fatalf("age fetch stamp: %v", err)
	}

	second := filepath.Join(t.TempDir(), "second")
	runGitCLI(t, t.TempDir(), "clone", "-q", ts.URL+"/git/corp/"+gitTestRepo, second)
	if got := runGitCLI(t, second, "log", "-1", "--format=%s"); got != "second" {
		t.Errorf("HEAD subject after a stale refresh = %q, want %q", got, "second")
	}
}

// A failed refresh serves the history already on disk rather than failing the
// request, and stamps anyway so a dead upstream costs one fetch per TTL rather
// than one per request.
func TestGitSmartRefreshFailureStillServes(t *testing.T) {
	upstream := newGitUpstream(t)
	s := newGitServer(t, upstream)
	ts := httptest.NewServer(s.Handler())
	t.Cleanup(ts.Close)

	runGitCLI(t, t.TempDir(), "clone", "-q", ts.URL+"/git/corp/"+gitTestRepo, filepath.Join(t.TempDir(), "first"))

	if err := os.RemoveAll(upstream); err != nil {
		t.Fatalf("remove upstream: %v", err)
	}
	stamp := filepath.Join(mirrorDir(s, "corp"), gitFetchStamp)
	old := time.Now().Add(-2 * time.Hour)
	if err := os.Chtimes(stamp, old, old); err != nil {
		t.Fatalf("age fetch stamp: %v", err)
	}

	second := filepath.Join(t.TempDir(), "second")
	runGitCLI(t, t.TempDir(), "clone", "-q", ts.URL+"/git/corp/"+gitTestRepo, second)
	if got := runGitCLI(t, second, "log", "-1", "--format=%s"); got != "first" {
		t.Errorf("HEAD subject after a failed refresh = %q, want %q", got, "first")
	}
	fi, err := os.Stat(stamp)
	if err != nil {
		t.Fatalf("stat stamp: %v", err)
	}
	if time.Since(fi.ModTime()) > time.Minute {
		t.Errorf("fetch stamp was not refreshed after a failed fetch; every request would retry the dead upstream")
	}
}

// The child's stderr names filesystem paths and upstream URLs. It goes to the
// log; the response says what failed and what to try.
func TestGitSmartErrorBodyLeaksNoPaths(t *testing.T) {
	s := newGitServer(t, t.TempDir())
	ts := httptest.NewServer(s.Handler())
	t.Cleanup(ts.Close)

	resp, err := http.Get(ts.URL + "/git/corp/" + gitTestRepo + "/info/refs?service=git-upload-pack") //nolint:gosec,noctx // test-owned loopback URL
	if err != nil {
		t.Fatalf("GET: %v", err)
	}
	body := make([]byte, 4096)
	n, _ := resp.Body.Read(body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusBadGateway {
		t.Fatalf("status = %d, want 502", resp.StatusCode)
	}
	got := string(body[:n])
	for _, leak := range []string{s.gitTool.root, "file://", "fatal:"} {
		if strings.Contains(got, leak) {
			t.Errorf("error body leaks %q: %s", leak, got)
		}
	}
	if !strings.Contains(got, "bodega server log") {
		t.Errorf("error body names no next step: %s", got)
	}
}

// keyedMutex forgets a key once nothing holds it. An open namespace lets a
// client invent keys, and a map that only grows is a slow leak with a remote
// trigger.
func TestKeyedMutexReleasesKeys(t *testing.T) {
	var k keyedMutex
	for i := range 100 {
		unlock := k.lock(fmt.Sprintf("key-%d", i))
		unlock()
	}
	k.mu.Lock()
	n := len(k.m)
	k.mu.Unlock()
	if n != 0 {
		t.Errorf("keyedMutex retains %d keys after every holder released, want 0", n)
	}
}

// writeCGIResponse translates the child's header block. A Status line becomes
// the HTTP status; everything else becomes a header.
func TestWriteCGIResponse(t *testing.T) {
	rec := httptest.NewRecorder()
	body := "Status: 404 Not Found\r\nContent-Type: text/plain\r\nCache-Control: no-cache\r\n\r\nnot found\n"
	wrote, err := writeCGIResponse(rec, strings.NewReader(body))
	if err != nil || !wrote {
		t.Fatalf("writeCGIResponse = (%v, %v), want (true, nil)", wrote, err)
	}
	if rec.Code != http.StatusNotFound {
		t.Errorf("status = %d, want 404", rec.Code)
	}
	// The CGI's own "no-cache" is dropped and bodega's directive replaces it.
	// Forwarded, git-http-backend's "public, max-age=31536000" on a loose
	// object would let a shared cache serve one profile's clone to a host with
	// another.
	if got := rec.Header().Get("Cache-Control"); got != cacheNoStore {
		t.Errorf("Cache-Control = %q, want %q", got, cacheNoStore)
	}
	if got := rec.Body.String(); got != "not found\n" {
		t.Errorf("body = %q", got)
	}

	rec = httptest.NewRecorder()
	if wrote, err := writeCGIResponse(rec, strings.NewReader("")); wrote || err == nil {
		t.Errorf("empty child output = (%v, %v), want (false, error)", wrote, err)
	}
}

// hideGitBackend makes git-http-backend unfindable for the duration of the
// test: PATH holds only a git(1) shim whose --exec-path names nothing, and the
// fixed candidate list is emptied.
func hideGitBackend(t *testing.T) {
	t.Helper()
	dir := t.TempDir()
	shim := filepath.Join(dir, "git")
	body := "#!/bin/sh\nif [ \"$1\" = \"--exec-path\" ]; then echo " + filepath.Join(dir, "nowhere") + "; exit 0; fi\nexit 1\n"
	if err := os.WriteFile(shim, []byte(body), 0o700); err != nil { //nolint:gosec // test-owned shim
		t.Fatalf("write git shim: %v", err)
	}
	t.Setenv("PATH", dir)

	saved := gitBackendCandidates
	gitBackendCandidates = nil
	t.Cleanup(func() { gitBackendCandidates = saved })
}

// A host with no git-http-backend gets an ERROR naming every path searched,
// and no *gitTool. Failing per request instead would hand the operator a
// broken clone with nothing in the startup log to explain it.
//
// The handler is the one serve builds at the shipped log_level, not one this
// test raised. Unregistering a route is a startup condition that changes what
// bodega serves, so it belongs above the default floor; asserting through a
// permissive handler would pass either way.
func TestResolveGitToolLogsTheSearchAtTheDefaultLevel(t *testing.T) {
	hideGitBackend(t)

	var buf bytes.Buffer
	logger := slog.New(logging.NewHandler(&buf, logging.SlogLevel(0)))
	if got := resolveGitTool(&config.Config{StoragePath: t.TempDir()}, logger); got != nil {
		t.Fatalf("resolveGitTool = %+v, want nil when git-http-backend is absent", got)
	}
	log := buf.String()
	for _, want := range []string{"ERROR", "searched", "PATH=", "nowhere"} {
		if !strings.Contains(log, want) {
			t.Errorf("the startup log at the default level does not name %q: %s", want, log)
		}
	}
}

// With no backend the smart-HTTP route is not registered: the POST half is a
// 405 from the mux, a configured namespace 404s as it did before F4, and the
// legacy bundle route is untouched.
func TestNoGitBackendLeavesSmartHTTPUnrouted(t *testing.T) {
	hideGitBackend(t)

	s := newDiscoveryServer(t)
	if s.gitTool != nil {
		t.Fatalf("gitTool resolved despite a hidden backend: %+v", s.gitTool)
	}
	s.cfg.GitUpstreams = map[string]config.GitUpstream{
		"corp": {URL: "https://git.corp.invalid/", Mode: config.UpstreamModeOpen},
	}
	ts := httptest.NewServer(s.Handler())
	t.Cleanup(ts.Close)

	resp, err := http.Post(ts.URL+"/git/corp/"+gitTestRepo+"/git-upload-pack", "application/x-git-upload-pack-request", strings.NewReader("")) //nolint:noctx // test-owned loopback URL
	if err != nil {
		t.Fatalf("POST: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusMethodNotAllowed {
		t.Errorf("POST git-upload-pack with no backend = %d, want 405 from the unregistered route", resp.StatusCode)
	}

	getResp, err := http.Get(ts.URL + "/git/corp/" + gitTestRepo + "/info/refs?service=git-upload-pack") //nolint:gosec,noctx // test-owned loopback URL
	if err != nil {
		t.Fatalf("GET: %v", err)
	}
	_ = getResp.Body.Close()
	if getResp.StatusCode != http.StatusNotFound {
		t.Errorf("GET info/refs with no backend = %d, want 404", getResp.StatusCode)
	}

	// The bundle route keeps working: it needs no git binary at all.
	key := manifest.GitKey("widget", "v4.5.7", false)
	if err := s.typeStore(manifest.TypeGit).Put(t.Context(), key, []byte("bundle")); err != nil {
		t.Fatalf("seed bundle: %v", err)
	}
	bundleResp, err := http.Get(ts.URL + "/git/widget/widget-v4.5.7.bundle") //nolint:gosec,noctx // test-owned loopback URL
	if err != nil {
		t.Fatalf("GET bundle: %v", err)
	}
	_ = bundleResp.Body.Close()
	if bundleResp.StatusCode != http.StatusOK {
		t.Errorf("GET legacy bundle with no git backend = %d, want 200", bundleResp.StatusCode)
	}
}

// makePartialMirror reproduces what `git clone --mirror` leaves behind when it
// is killed mid-transfer, measured against a real interrupted clone of
// github.com/git/git: HEAD is present and reads "ref: refs/heads/.invalid",
// refs/ is empty, and objects/pack holds a tmp_pack_ that never became a pack.
// A check that took HEAD's presence for completeness would pass on this.
func makePartialMirror(t *testing.T, dir string) {
	t.Helper()
	for _, sub := range []string{"hooks", "info", "refs", filepath.Join("objects", "pack")} {
		if err := os.MkdirAll(filepath.Join(dir, sub), 0o750); err != nil {
			t.Fatalf("mkdir %s: %v", sub, err)
		}
	}
	files := map[string]string{
		"config":      "[core]\n\tbare = true\n",
		"description": "Unnamed repository\n",
		"HEAD":        "ref: refs/heads/.invalid\n",
		filepath.Join("objects", "pack", "tmp_pack_HMlYFb"): "not a pack\n",
	}
	for name, body := range files {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o600); err != nil {
			t.Fatalf("write %s: %v", name, err)
		}
	}
	if _, err := os.Stat(filepath.Join(dir, "HEAD")); err != nil {
		t.Fatalf("the fixture wrote no HEAD; it would not reproduce an interrupted clone: %v", err)
	}
}

// A directory a clone got partway through is not a mirror. os.Stat says it
// exists, git says nothing is in it, and before this the handler served the
// first answer forever: every later request 404d with nothing retrying.
func TestGitSmartRepairsAnInterruptedClone(t *testing.T) {
	upstream := newGitUpstream(t)
	s := newGitServer(t, upstream)
	ts := httptest.NewServer(s.Handler())
	t.Cleanup(ts.Close)

	dir := mirrorDir(s, "corp")
	if err := os.MkdirAll(dir, 0o750); err != nil {
		t.Fatalf("mkdir mirror: %v", err)
	}
	makePartialMirror(t, dir)

	dest := filepath.Join(t.TempDir(), "clone")
	runGitCLI(t, t.TempDir(), "clone", "-q", ts.URL+"/git/corp/"+gitTestRepo, dest)
	if got := runGitCLI(t, dest, "log", "-1", "--format=%s"); got != "first" {
		t.Errorf("cloned HEAD subject = %q, want %q", got, "first")
	}
	if !s.gitMirrorComplete(t.Context(), dir) {
		t.Errorf("mirror at %s is still incomplete after a request", dir)
	}
}

// The git-upload-pack POST is the leg with no refresh behind it: it arrives
// while the info/refs clone is still running, and before this it walked past a
// half-written directory into a 404 with an empty body. It has to block on the
// same key and repair the same way.
func TestGitUploadPackPostRepairsAnInterruptedClone(t *testing.T) {
	upstream := newGitUpstream(t)
	s := newGitServer(t, upstream)
	ts := httptest.NewServer(s.Handler())
	t.Cleanup(ts.Close)

	dir := mirrorDir(s, "corp")
	if err := os.MkdirAll(dir, 0o750); err != nil {
		t.Fatalf("mkdir mirror: %v", err)
	}
	makePartialMirror(t, dir)

	resp, err := http.Post(ts.URL+"/git/corp/"+gitTestRepo+"/git-upload-pack", //nolint:noctx // test-owned loopback URL
		"application/x-git-upload-pack-request", strings.NewReader(""))
	if err != nil {
		t.Fatalf("POST git-upload-pack: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode == http.StatusNotFound {
		t.Errorf("POST git-upload-pack over a partial mirror = 404; the leg skipped the repair")
	}
	if !s.gitMirrorComplete(t.Context(), dir) {
		t.Errorf("mirror at %s is still incomplete after the POST leg", dir)
	}
}

// Repointing git_upstreams[ns].url is a forge migration, a host swap or a typo
// correction. Every already-mirrored repository under that namespace has the
// old URL written into its own config, so without this check the mirror keeps
// serving the old forge's history and keeps re-fetching from it.
func TestGitMirrorReclonesWhenTheUpstreamIsRepointed(t *testing.T) {
	first := newGitUpstreamSubject(t, "old forge")
	s := newGitServer(t, first)
	before := httptest.NewServer(s.Handler())

	dest := filepath.Join(t.TempDir(), "before")
	runGitCLI(t, t.TempDir(), "clone", "-q", before.URL+"/git/corp/"+gitTestRepo, dest)
	if got := runGitCLI(t, dest, "log", "-1", "--format=%s"); got != "old forge" {
		t.Fatalf("first clone subject = %q, want %q", got, "old forge")
	}

	// Shut the listener before repointing. The handler reads cfg.GitUpstreams
	// per request and an operator repoints by editing config.json and
	// restarting, so mutating it under a live server would be a race the
	// server never runs.
	before.Close()
	second := newGitUpstreamSubject(t, "new forge")
	s.cfg.GitUpstreams["corp"] = config.GitUpstream{URL: "file://" + second + "/", Mode: config.UpstreamModeOpen}
	ts := httptest.NewServer(s.Handler())
	t.Cleanup(ts.Close)

	after := filepath.Join(t.TempDir(), "after")
	runGitCLI(t, t.TempDir(), "clone", "-q", ts.URL+"/git/corp/"+gitTestRepo, after)
	if got := runGitCLI(t, after, "log", "-1", "--format=%s"); got != "new forge" {
		t.Errorf("clone after repointing = %q, want %q — the mirror still serves the old forge", got, "new forge")
	}
	if got := runGitCLI(t, mirrorDir(s, "corp"), "config", "--get", "remote.origin.url"); got != "file://"+second+"/"+gitTestRepo {
		t.Errorf("mirror origin = %q, want the repointed upstream", got)
	}
}

// net/url keeps the first value of a repeated key and git-http-backend's
// string_list_insert keeps the last, so a duplicated parameter used to read as
// a fetch here and a push in the child.
func TestGitSmartRefusesADuplicatedServiceParameter(t *testing.T) {
	upstream := newGitUpstream(t)
	s := newGitServer(t, upstream)
	ts := httptest.NewServer(s.Handler())
	t.Cleanup(ts.Close)

	resp, err := http.Get(ts.URL + "/git/corp/" + gitTestRepo + "/info/refs?service=git-upload-pack&service=git-receive-pack") //nolint:gosec,noctx // test-owned loopback URL
	if err != nil {
		t.Fatalf("GET: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Errorf("duplicated service parameter = %d, want 403", resp.StatusCode)
	}
	if _, err := os.Stat(mirrorDir(s, "corp")); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("a refused push probe created a mirror at %s", mirrorDir(s, "corp"))
	}
}

// The child's QUERY_STRING is rebuilt from the one service the handler
// validated, so there is no repeated key left for the two parsers to disagree
// over.
func TestGitQueryStringIsRebuiltNotForwarded(t *testing.T) {
	for _, tc := range []struct {
		name, service string
		values        []string
		want          string
		ok            bool
	}{
		{"info/refs with the service", gitServiceInfoRefs, []string{gitServiceUploadPack}, "service=git-upload-pack", true},
		{"info/refs with it repeated", gitServiceInfoRefs, []string{gitServiceUploadPack, gitServiceUploadPack}, "service=git-upload-pack", true},
		{"info/refs with no service", gitServiceInfoRefs, nil, "", true},
		{"info/refs naming a service bodega does not serve", gitServiceInfoRefs, []string{"git-archive"}, "", false},
		{"the POST leg, which reads PATH_INFO", gitServiceUploadPack, []string{gitServiceUploadPack}, "", true},
	} {
		got, ok := gitQueryString(tc.service, tc.values)
		if got != tc.want || ok != tc.ok {
			t.Errorf("%s: gitQueryString(%q, %q) = (%q, %v), want (%q, %v)",
				tc.name, tc.service, tc.values, got, ok, tc.want, tc.ok)
		}
	}
}

// A namespace directory symlinked onto another volume resolves outside
// GIT_PROJECT_ROOT while filepath.Rel still answers "corp/team/tool.git".
// bodega creates its namespace directories with MkdirAll, so this is the
// operator case, not a client-plantable one.
func TestGitSmartRefusesASymlinkedNamespace(t *testing.T) {
	upstream := newGitUpstream(t)
	s := newGitServer(t, upstream)
	ts := httptest.NewServer(s.Handler())
	t.Cleanup(ts.Close)

	elsewhere := t.TempDir()
	if err := os.MkdirAll(s.gitTool.root, 0o750); err != nil {
		t.Fatalf("mkdir root: %v", err)
	}
	if err := os.Symlink(elsewhere, filepath.Join(s.gitTool.root, "corp")); err != nil {
		t.Skipf("this filesystem refuses symlinks: %v", err)
	}

	resp, err := http.Get(ts.URL + "/git/corp/" + gitTestRepo + "/info/refs?service=git-upload-pack") //nolint:gosec,noctx // test-owned loopback URL
	if err != nil {
		t.Fatalf("GET: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusNotFound {
		t.Errorf("GET through a symlinked namespace = %d, want 404", resp.StatusCode)
	}
	if _, err := os.Stat(filepath.Join(elsewhere, filepath.FromSlash(gitTestRepo))); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("the handler cloned through the symlink into %s", elsewhere)
	}
}

// gitDirWithinRoot has to answer before the mirror exists, which is every
// first clone, and it has to follow the link when it does.
func TestGitDirWithinRoot(t *testing.T) {
	root := filepath.Join(t.TempDir(), "git")
	if err := os.MkdirAll(filepath.Join(root, "corp"), 0o750); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	inside := filepath.Join(root, "corp", "team", "tool.git")
	if ok, err := gitDirWithinRoot(root, inside); err != nil || !ok {
		t.Errorf("gitDirWithinRoot(%q) = (%v, %v), want (true, nil) for a path whose leaf does not exist yet", inside, ok, err)
	}

	elsewhere := t.TempDir()
	if err := os.Symlink(elsewhere, filepath.Join(root, "linked")); err != nil {
		t.Skipf("this filesystem refuses symlinks: %v", err)
	}
	linked := filepath.Join(root, "linked", "team", "tool.git")
	if ok, err := gitDirWithinRoot(root, linked); err != nil || ok {
		t.Errorf("gitDirWithinRoot(%q) = (%v, %v), want (false, nil) — it resolves outside the root", linked, ok, err)
	}
}

// A git_upstreams key and an uploaded git package may carry the same name.
// The decision is that this is legal: the two routes coexist by depth, a
// bundle path being two segments under /git/ and a clone path at least four.
// Nothing rejects the pair at startup, because manifest names are runtime data
// and a startup check would refuse a config that was legal when written.
func TestGitBundleAndNamespaceMayShareAName(t *testing.T) {
	upstream := newGitUpstream(t)
	s := newGitServer(t, upstream)
	if err := s.store.AddVersion(t.Context(), manifest.TypeGit, "corp", manifest.VersionEntry{
		URL: "https://forge.example/corp",
		Ref: "v1.2.0",
	}); err != nil {
		t.Fatalf("seed manifest: %v", err)
	}
	if err := s.typeStore(manifest.TypeGit).Put(t.Context(), manifest.GitKey("corp", "v1.2.0", false), []byte("bundle bytes")); err != nil {
		t.Fatalf("seed bundle: %v", err)
	}
	ts := httptest.NewServer(s.Handler())
	t.Cleanup(ts.Close)

	resp, err := http.Get(ts.URL + "/git/corp/corp-v1.2.0.bundle") //nolint:gosec,noctx // test-owned loopback URL
	if err != nil {
		t.Fatalf("GET bundle: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK || string(body) != "bundle bytes" {
		t.Errorf("bundle GET = %d %q, want 200 %q — the namespace shadowed the package", resp.StatusCode, body, "bundle bytes")
	}

	dest := filepath.Join(t.TempDir(), "clone")
	runGitCLI(t, t.TempDir(), "clone", "-q", ts.URL+"/git/corp/"+gitTestRepo, dest)
	if got := runGitCLI(t, dest, "log", "-1", "--format=%s"); got != "first" {
		t.Errorf("clone under the shared name = %q, want %q — the package shadowed the namespace", got, "first")
	}
}

// writeScript writes an executable /bin/sh script. The CGI child runs with no
// PATH, so every external command in body must be absolute.
func writeScript(t *testing.T, body string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "script")
	if err := os.WriteFile(p, []byte("#!/bin/sh\n"+body), 0o700); err != nil { //nolint:gosec // test fixture must be executable
		t.Fatalf("write script: %v", err)
	}
	return p
}

func lookPath(t *testing.T, name string) string {
	t.Helper()
	p, err := exec.LookPath(name)
	if err != nil {
		t.Skipf("%s not found: %v", name, err)
	}
	return p
}

// startGitTestServer serves s under a server-wide WriteTimeout far shorter
// than the git response it is about to be handed, which is the production
// arrangement with the durations shrunk.
func startGitTestServer(t *testing.T, s *Server, writeTimeout time.Duration, http2 bool) *httptest.Server {
	t.Helper()
	ts := httptest.NewUnstartedServer(s.Handler())
	ts.Config.WriteTimeout = writeTimeout
	if http2 {
		ts.EnableHTTP2 = true
		ts.StartTLS()
	} else {
		ts.Start()
	}
	t.Cleanup(ts.Close)
	return ts
}

// gitTestStall is the backendStall for tests whose child must start before the
// stall runs out. The stall clock starts before the CGI child does, so the
// stall also bounds forking and execing /bin/sh and the script's first printf,
// which a loaded -race run has stretched past one second.
const gitTestStall = 10 * time.Second

// A git response that keeps producing output outlives the server-wide write
// timeout. A full clone of a large repository is minutes of pack, and the
// route used to die at that bound with "curl 18 transfer closed with
// outstanding read data remaining", naming neither bodega nor a timeout.
//
// Sixteen 1s gaps run past the first deadline (one stall and a quarter, 12.5s),
// so the response completes only if output moves it.
func TestGitResponseOutlivesTheServerWriteTimeout(t *testing.T) {
	sleep := lookPath(t, "sleep")
	for _, h2 := range []bool{false, true} {
		t.Run(fmt.Sprintf("http2=%v", h2), func(t *testing.T) {
			t.Parallel()
			s := newGitServer(t, newGitUpstream(t))
			s.gitTool.backendStall = gitTestStall
			s.gitTool.backend = writeScript(t, `printf 'Content-Type: application/x-git-upload-pack-advertisement\r\n\r\n'
i=0
while [ $i -lt 16 ]; do printf 'chunk%02d\n' $i; `+sleep+` 1; i=$((i+1)); done
`)
			ts := startGitTestServer(t, s, 300*time.Millisecond, h2)

			resp, err := ts.Client().Get(ts.URL + "/git/corp/" + gitTestRepo + "/info/refs?service=git-upload-pack")
			if err != nil {
				t.Fatalf("GET info/refs: %v", err)
			}
			defer func() { _ = resp.Body.Close() }()
			if h2 && resp.ProtoMajor != 2 {
				t.Fatalf("negotiated %s, want HTTP/2", resp.Proto)
			}
			body, err := io.ReadAll(resp.Body)
			if err != nil {
				t.Fatalf("read body after %d bytes: %v", len(body), err)
			}
			if resp.StatusCode != http.StatusOK || !strings.HasSuffix(string(body), "chunk15\n") {
				t.Errorf("status %d, body %q; want 200 and all sixteen chunks", resp.StatusCode, body)
			}
		})
	}
}

// A mirror step that outlasts the server-wide write timeout before the
// backend starts still gets the response served. Over HTTP/2 that timeout is
// a per-stream timer, so a clone or refresh slower than it used to reset the
// stream with INTERNAL_ERROR before any headers. The git wrapper sleeps past
// the 300ms WriteTimeout on one step, so the result does not depend on load.
func TestGitSlowMirrorStepOutlivesTheServerWriteTimeout(t *testing.T) {
	sleep := lookPath(t, "sleep")
	for _, step := range []string{"clone", "remote"} {
		for _, h2 := range []bool{false, true} {
			t.Run(fmt.Sprintf("step=%s/http2=%v", step, h2), func(t *testing.T) {
				t.Parallel()
				s := newGitServer(t, newGitUpstream(t))
				s.gitTool.git = writeScript(t, `if [ "$1" = `+step+` ]; then `+sleep+` 1; fi
exec `+s.gitTool.git+` "$@"
`)
				s.gitTool.backend = writeScript(t, `printf 'Content-Type: application/x-git-upload-pack-advertisement\r\n\r\nrefs\n'
`)
				ts := startGitTestServer(t, s, 300*time.Millisecond, h2)

				resp, err := ts.Client().Get(ts.URL + "/git/corp/" + gitTestRepo + "/info/refs?service=git-upload-pack")
				if err != nil {
					t.Fatalf("GET info/refs: %v", err)
				}
				defer func() { _ = resp.Body.Close() }()
				if h2 && resp.ProtoMajor != 2 {
					t.Fatalf("negotiated %s, want HTTP/2", resp.Proto)
				}
				body, err := io.ReadAll(resp.Body)
				if err != nil {
					t.Fatalf("read body after %d bytes: %v", len(body), err)
				}
				if resp.StatusCode != http.StatusOK || string(body) != "refs\n" {
					t.Errorf("status %d, body %q; want 200 and the backend's whole body", resp.StatusCode, body)
				}
			})
		}
	}
}

// slowManifestBackend is a manifest backend whose reads take delay, standing
// in for a catalog on S3 that answers slowly.
type slowManifestBackend struct {
	manifest.Backend
	delay time.Duration
}

func (b slowManifestBackend) Read(ctx context.Context, name string) ([]byte, error) {
	time.Sleep(b.delay)
	return b.Backend.Read(ctx, name)
}

// A catalog lookup that outlasts the server-wide write timeout still gets an
// answer. The lookup runs before the mirror steps, and the deadline used to
// move only after it, so over HTTP/2 the stream was reset with INTERNAL_ERROR
// before the handler wrote anything.
func TestGitSlowCatalogLookupOutlivesTheServerWriteTimeout(t *testing.T) {
	for _, h2 := range []bool{false, true} {
		t.Run(fmt.Sprintf("http2=%v", h2), func(t *testing.T) {
			t.Parallel()
			upstream := newGitUpstream(t)
			s := newGitServer(t, upstream)
			dir := t.TempDir()
			if err := manifest.NewLocalStore(dir).AddVersion(t.Context(), manifest.TypeGit, "vetted/team/tool", manifest.VersionEntry{
				URL:               "file://" + upstream + "/" + gitTestRepo,
				Mode:              manifest.ModeProxy,
				VersionConstraint: manifest.ConstraintAny,
			}); err != nil {
				t.Fatalf("seed manifest: %v", err)
			}
			// A store of its own over the seeded directory, so the lookup
			// misses the in-memory cache and reads through the slow backend.
			s.store = manifest.NewStore(slowManifestBackend{Backend: &manifest.LocalBackend{Dir: dir}, delay: time.Second})
			s.gitTool.backend = writeScript(t, `printf 'Content-Type: application/x-git-upload-pack-advertisement\r\n\r\nrefs\n'
`)
			ts := startGitTestServer(t, s, 300*time.Millisecond, h2)

			resp, err := ts.Client().Get(ts.URL + "/git/vetted/" + gitTestRepo + "/info/refs?service=git-upload-pack")
			if err != nil {
				t.Fatalf("GET info/refs: %v", err)
			}
			defer func() { _ = resp.Body.Close() }()
			if h2 && resp.ProtoMajor != 2 {
				t.Fatalf("negotiated %s, want HTTP/2", resp.Proto)
			}
			body, err := io.ReadAll(resp.Body)
			if err != nil {
				t.Fatalf("read body after %d bytes: %v", len(body), err)
			}
			if resp.StatusCode != http.StatusOK || string(body) != "refs\n" {
				t.Errorf("status %d, body %q; want 200 and the backend's whole body", resp.StatusCode, body)
			}
		})
	}
}

// Output that lands inside the window where the write deadline is not moved
// still counts: every gap below is shorter than the stall, so the response
// completes. "progress" arrives about halfway into the two-second coalescing
// window, and "finished" half a second before one stall after it and half a
// second after one stall from the deadline set before it; both margins exist
// so scheduling jitter can neither mask the bug nor fake it.
func TestGitResponseStallCountsFromTheLastOutput(t *testing.T) {
	sleep := lookPath(t, "sleep")
	for _, h2 := range []bool{false, true} {
		t.Run(fmt.Sprintf("http2=%v", h2), func(t *testing.T) {
			t.Parallel()
			s := newGitServer(t, newGitUpstream(t))
			s.gitTool.backendStall = 8 * time.Second
			s.gitTool.backend = writeScript(t, `printf 'Content-Type: text/plain\r\n\r\nstarted\n'
`+sleep+` 0.8
printf 'progress\n'
`+sleep+` 7.5
printf 'finished\n'
`)
			ts := startGitTestServer(t, s, time.Minute, h2)

			resp, err := ts.Client().Get(ts.URL + "/git/corp/" + gitTestRepo + "/info/refs?service=git-upload-pack")
			if err != nil {
				t.Fatalf("GET info/refs: %v", err)
			}
			defer func() { _ = resp.Body.Close() }()
			body, err := io.ReadAll(resp.Body)
			if err != nil || string(body) != "started\nprogress\nfinished\n" {
				t.Errorf("every gap between outputs is below the %s stall: body %q, error %v", s.gitTool.backendStall, body, err)
			}
		})
	}
}

// A child that stops producing output is killed one stall later, well inside
// both the ceiling and the server-wide bound. This is what keeps the per-route
// hour from being an hour for a wedged child.
func TestGitResponseStallKillsTheChild(t *testing.T) {
	t.Parallel()
	sleep := lookPath(t, "sleep")
	s := newGitServer(t, newGitUpstream(t))
	s.gitTool.backendStall = gitTestStall
	s.gitTool.backend = writeScript(t, `printf 'Content-Type: application/x-git-upload-pack-advertisement\r\n\r\nstarted\n'
exec `+sleep+` 60
`)
	ts := startGitTestServer(t, s, time.Minute, false)

	start := time.Now()
	resp, err := ts.Client().Get(ts.URL + "/git/corp/" + gitTestRepo + "/info/refs?service=git-upload-pack")
	if err != nil {
		t.Fatalf("GET info/refs: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if elapsed := time.Since(start); elapsed > 2*gitTestStall {
		t.Errorf("a silent child held the response %s; want it cut at the %s stall", elapsed, s.gitTool.backendStall)
	}
	if string(body) != "started\n" {
		t.Errorf("body = %q, want what the child wrote before it went quiet", body)
	}
	// The record is logged before the handler returns, and the chunked
	// response ends only after that, so it is in place once the body is read.
	wantCause := `cause="` + errGitBackendStalled.Error() + `"`
	logged := gitServerLog(t, s)
	for _, record := range logged {
		if strings.Contains(record, `msg="git-http-backend failed"`) && strings.Contains(record, wantCause) {
			return
		}
	}
	t.Errorf("no git-http-backend failed record with %s; server logged:\n%s", wantCause, strings.Join(logged, "\n"))
}

// A first mirror that outlives the request's wait answers 503 with
// Retry-After and a message naming the mirror, rather than holding the
// connection past the server-wide write bound and closing it with nothing.
// The clone carries on, and the next request is served from it.
func TestGitFirstMirrorOutlivingTheWaitAnswers503(t *testing.T) {
	sleep := lookPath(t, "sleep")
	for _, h2 := range []bool{false, true} {
		t.Run(fmt.Sprintf("http2=%v", h2), func(t *testing.T) {
			t.Parallel()
			s := newGitServer(t, newGitUpstream(t))
			s.gitTool.mirrorWait = 200 * time.Millisecond
			s.gitTool.git = writeScript(t, `if [ "$1" = clone ]; then `+sleep+` 1.5; fi
exec `+s.gitTool.git+` "$@"
`)
			// A WriteTimeout shorter than mirrorWait: over HTTP/2 it is a
			// per-stream timer that resets the stream before the 503 is written
			// unless the handler moved the deadline first.
			ts := startGitTestServer(t, s, 100*time.Millisecond, h2)
			url := ts.URL + "/git/corp/" + gitTestRepo

			resp, err := ts.Client().Get(url + "/info/refs?service=git-upload-pack")
			if err != nil {
				t.Fatalf("GET info/refs during the first mirror: %v", err)
			}
			body, err := io.ReadAll(resp.Body)
			_ = resp.Body.Close()
			if err != nil {
				t.Fatalf("read 503 body: %v", err)
			}
			if h2 && resp.ProtoMajor != 2 {
				t.Fatalf("negotiated %s, want HTTP/2", resp.Proto)
			}
			if resp.StatusCode != http.StatusServiceUnavailable {
				t.Fatalf("status = %d, want 503; body %q", resp.StatusCode, body)
			}
			if got := resp.Header.Get("Retry-After"); got != "60" {
				t.Errorf("Retry-After = %q, want %q", got, "60")
			}
			if !strings.Contains(string(body), "mirroring corp/"+gitTestRepo) {
				t.Errorf("body = %q, want it to name the mirror in progress", body)
			}
			if !strings.HasPrefix(resp.Header.Get("Content-Type"), "text/plain") {
				t.Errorf("Content-Type = %q; git shows the client only a text/plain body", resp.Header.Get("Content-Type"))
			}

			stamp := filepath.Join(mirrorDir(s, "corp"), gitFetchStamp)
			deadline := time.Now().Add(20 * time.Second)
			for {
				if _, err := os.Stat(stamp); err == nil {
					break
				}
				if time.Now().After(deadline) {
					t.Fatalf("the mirror never completed after the 503: %s absent", stamp)
				}
				time.Sleep(50 * time.Millisecond)
			}
			if h2 {
				// git(1) does not trust the test server's certificate, so the
				// HTTP/2 leg checks the mirror answers rather than cloning it.
				resp, err := ts.Client().Get(url + "/info/refs?service=git-upload-pack")
				if err != nil {
					t.Fatalf("GET info/refs after the mirror finished: %v", err)
				}
				_, _ = io.Copy(io.Discard, resp.Body)
				_ = resp.Body.Close()
				if resp.StatusCode != http.StatusOK {
					t.Errorf("info/refs after the mirror finished: status %d, want 200", resp.StatusCode)
				}
				return
			}
			dest := filepath.Join(t.TempDir(), "clone")
			runGitCLI(t, t.TempDir(), "clone", "-q", url, dest)
			if got := runGitCLI(t, dest, "log", "-1", "--format=%s"); got != "first" {
				t.Errorf("clone after the mirror finished: HEAD subject = %q, want %q", got, "first")
			}
		})
	}
}

// gitProfileHost binds a host whose profile closes git under block and lists
// entries, against an upstream serving team/tool.git under the open corp
// namespace.
func gitProfileHost(t *testing.T, entries ...string) *profileFixture {
	t.Helper()
	s := newGitServer(t, newGitUpstream(t))
	listed := make([]audit.ProfileEntry, 0, len(entries))
	for _, name := range entries {
		listed = append(listed, audit.ProfileEntry{Type: manifest.TypeGit, Name: name})
	}
	return bindProfile(t, s, "kuma", "kuma01", []audit.ProfileTypeRule{
		closedRule(manifest.TypeGit, audit.VersionFloating, audit.ExpansionBlock),
	}, listed)
}

// cloneAs runs a real clone through the fixture's credential, so both legs
// of the protocol (info/refs, then git-upload-pack) pass the gate.
func (f *profileFixture) cloneAs(t *testing.T, url string) {
	t.Helper()
	dest := filepath.Join(t.TempDir(), "c")
	runGitCLI(t, t.TempDir(), "-c", "http.extraHeader=Authorization: Bearer "+f.token, "clone", "-q", url, dest)
	if got := runGitCLI(t, dest, "log", "-1", "--format=%s"); got != "first" {
		t.Errorf("cloned HEAD subject = %q, want %q", got, "first")
	}
}

// gitLegs issues the two requests one clone makes, info/refs and the
// upload-pack POST, and returns their statuses.
func (f *profileFixture) gitLegs(t *testing.T, base, repo string) (infoRefs, uploadPack int) {
	t.Helper()
	do := func(method, path, body string) int {
		req, err := http.NewRequestWithContext(t.Context(), method, base+path, strings.NewReader(body))
		if err != nil {
			t.Fatalf("build %s %s: %v", method, path, err)
		}
		req.Header.Set("Authorization", "Bearer "+f.token)
		if method == http.MethodPost {
			req.Header.Set("Content-Type", "application/x-git-upload-pack-request")
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("%s %s: %v", method, path, err)
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
		return resp.StatusCode
	}
	return do(http.MethodGet, "/git/corp/"+repo+"/info/refs?service=git-upload-pack", ""),
		do(http.MethodPost, "/git/corp/"+repo+"/git-upload-pack", "0000")
}

// A repository entry is the narrow form: it admits that repository and no
// other under the same forge. Suite 56 measured the namespace form admitting
// louislam/dockge to a host learned from a clone of louislam/uptime-kuma.
func TestGitProfileRepositoryEntryAdmitsOnlyThatRepository(t *testing.T) {
	f := gitProfileHost(t, "corp/team/tool")
	ts := httptest.NewServer(f.s.Handler())
	t.Cleanup(ts.Close)

	f.cloneAs(t, ts.URL+"/git/corp/"+gitTestRepo)

	infoRefs, uploadPack := f.gitLegs(t, ts.URL, "team/other.git")
	if infoRefs != http.StatusForbidden || uploadPack != http.StatusForbidden {
		t.Fatalf("unlisted repository: info/refs = %d, git-upload-pack = %d, want 403 for both legs",
			infoRefs, uploadPack)
	}

	rows := waitForBinaryRows(t, f.s, audit.DecisionDenied, 1)
	if len(rows) != 1 {
		t.Fatalf("denied rows = %d, want 1 — both legs of one clone upsert one row (%+v)", len(rows), rows)
	}
	if rows[0].PkgName != "corp/team/other" {
		t.Errorf("pkg_name = %q, want %q — the row names the refused repository, not its forge",
			rows[0].PkgName, "corp/team/other")
	}
	if want := "bodega profile add kuma git corp/team/other"; rows[0].PatternHint != want {
		t.Errorf("pattern_hint = %q, want %q", rows[0].PatternHint, want)
	}
}

// A namespace entry keeps the meaning every profile written before repository
// entries gave it: the whole forge.
func TestGitProfileNamespaceEntryStillAdmitsEveryRepository(t *testing.T) {
	f := gitProfileHost(t, "corp")
	ts := httptest.NewServer(f.s.Handler())
	t.Cleanup(ts.Close)

	f.cloneAs(t, ts.URL+"/git/corp/"+gitTestRepo)

	// The upstream has no team/other.git, so an admitted request reaches the
	// mirror clone and fails there. Anything but 403 says the gate passed it.
	if infoRefs, _ := f.gitLegs(t, ts.URL, "team/other.git"); infoRefs == http.StatusForbidden {
		t.Errorf("a namespace entry refused team/other with 403; it lists the whole namespace")
	}
	rows, err := f.s.auditDB.ListDiscovery(t.Context(), audit.DiscoveryFilter{Decision: audit.DecisionDenied})
	if err != nil {
		t.Fatalf("list discovery: %v", err)
	}
	if len(rows) != 0 {
		t.Errorf("denied rows = %+v, want none under a namespace entry", rows)
	}
}

// The profile gate sits behind the namespace lookup, so a bound host asking
// for a namespace no config names still gets the 404 and the namespace-keyed
// row rather than a profile refusal naming a repository nobody can serve.
func TestGitProfileUnknownNamespaceStill404s(t *testing.T) {
	f := gitProfileHost(t, "corp/team/tool")
	ts := httptest.NewServer(f.s.Handler())
	t.Cleanup(ts.Close)

	status, _ := getWithToken(t, f.s, f.token, "/git/gitlab/team/tool.git/info/refs?service=git-upload-pack")
	if status != http.StatusNotFound {
		t.Fatalf("unknown namespace = %d, want 404", status)
	}
	rows := waitForNoNamespace(t, f.s)
	if len(rows) != 1 || rows[0].PkgName != "gitlab" || rows[0].PatternHint != "gitlab" {
		t.Errorf("no_namespace rows = %+v, want one keyed on %q", rows, "gitlab")
	}
}

// Every namespace shape gets a refusal whose suggested entry the CLI accepts:
// the client body's `bodega profile add` and the discovery row's pattern both
// pass ValidateGitEntryName, which is what `bodega profile add` and `bodega
// queue approve` run. The names are refused before any upstream is reached,
// so the https URLs below are never dialed.
func TestGitProfileRefusalSuggestsAnEntryTheCLIAccepts(t *testing.T) {
	f := gitProfileHost(t, "corp/team/tool")
	f.s.cfg.GitUpstreams["github"] = config.GitUpstream{URL: "https://github.com/", Mode: config.UpstreamModeOpen}
	f.s.cfg.GitUpstreams["freebsd"] = config.GitUpstream{URL: "https://github.com/freebsd/", Mode: config.UpstreamModeOpen}
	f.s.cfg.GitUpstreams["gitlab"] = config.GitUpstream{URL: "https://gitlab.com/", Mode: config.UpstreamModeOpen}
	suggested := regexp.MustCompile("`bodega profile add kuma git ([^`]+)`")

	for _, tc := range []struct{ shape, clone, want string }{
		{"host-root", "github/louislam/uptime-kuma.git", "github/louislam/uptime-kuma"},
		{"org-scoped", "freebsd/freebsd-ports.git", "freebsd/freebsd-ports"},
		{"nested-group", "gitlab/group/sub/repo.git", "gitlab/group/sub/repo"},
	} {
		t.Run(tc.shape, func(t *testing.T) {
			status, body := getWithToken(t, f.s, f.token, "/git/"+tc.clone+"/info/refs?service=git-upload-pack")
			if status != http.StatusForbidden {
				t.Fatalf("status = %d, want 403 (%s)", status, body)
			}
			m := suggested.FindStringSubmatch(body)
			if m == nil || m[1] != tc.want {
				t.Fatalf("refusal suggests %v, want %q in:\n%s", m, tc.want, body)
			}
			if err := f.s.cfg.ValidateGitEntryName(m[1]); err != nil {
				t.Errorf("the client is told to run `bodega profile add kuma git %s`, which the CLI refuses: %v", m[1], err)
			}
		})
	}

	rows := waitForBinaryRows(t, f.s, audit.DecisionDenied, 3)
	if len(rows) != 3 {
		t.Fatalf("denied rows = %d, want 3 (%+v)", len(rows), rows)
	}
	for _, row := range rows {
		entry := strings.TrimPrefix(row.PatternHint, "bodega profile add kuma git ")
		if err := f.s.cfg.ValidateGitEntryName(entry); err != nil {
			t.Errorf("pattern_hint %q suggests an entry the CLI refuses: %v", row.PatternHint, err)
		}
	}
}

// A clone path shallower than its namespace's repositories names nothing a
// profile could list, so it is a 404 with no row rather than a refusal
// suggesting an entry the CLI would reject.
func TestGitProfileUnlistablePathIs404(t *testing.T) {
	f := gitProfileHost(t, "corp/team/tool")
	f.s.cfg.GitUpstreams["github"] = config.GitUpstream{URL: "https://github.com/", Mode: config.UpstreamModeOpen}

	status, body := getWithToken(t, f.s, f.token, "/git/github/louislam.git/info/refs?service=git-upload-pack")
	if status != http.StatusNotFound {
		t.Fatalf("status = %d, want 404 (%s)", status, body)
	}
	if strings.Contains(body, "bodega profile add") {
		t.Errorf("the 404 suggests a profile entry:\n%s", body)
	}
	rows, err := f.s.auditDB.ListDiscovery(t.Context(), audit.DiscoveryFilter{Decision: audit.DecisionDenied})
	if err != nil {
		t.Fatalf("list discovery: %v", err)
	}
	if len(rows) != 0 {
		t.Errorf("denied rows = %+v, want none for a path no entry can name", rows)
	}
}

// newGitUpstreamAt is newGitUpstream with the bare repository also published
// at repo, a path under the root such as "kubernetes/kubernetes.git", so the
// similarity check sees the {owner}/{repo} a test chooses.
func newGitUpstreamAt(t *testing.T, repo string) string {
	t.Helper()
	root := newGitUpstream(t)
	runGitCLI(t, root, "clone", "--bare", "-q", filepath.Join(root, filepath.FromSlash(gitTestRepo)), filepath.Join(root, filepath.FromSlash(repo)))
	return root
}

func gitInfoRefs(t *testing.T, s *Server, ns, repo string) *httptest.ResponseRecorder {
	t.Helper()
	return doRequest(s, http.MethodGet, "/git/"+ns+"/"+repo+"/info/refs?service=git-upload-pack", nil)
}

func gitSimilarityRows(t *testing.T, s *Server, pkgName string) []audit.AdmissionCheck {
	t.Helper()
	rows, err := s.auditDB.Admissions(t.Context(), audit.AdmissionFilter{PkgType: manifest.TypeGit, PkgName: pkgName})
	if err != nil {
		t.Fatal(err)
	}
	var out []audit.AdmissionCheck
	for _, row := range rows {
		for _, c := range row.Checks {
			if c.Check == audit.CheckNameSimilarity {
				out = append(out, c)
			}
		}
	}
	return out
}

func blockGitSimilarity(t *testing.T, s *Server) {
	t.Helper()
	if err := s.auditDB.SetSimilarityPolicy(t.Context(), audit.SimilarityPolicy{Ecosystem: manifest.TypeGit, Action: policy.ActionBlock}); err != nil {
		t.Fatal(err)
	}
}

// A popular repository under a lookalike owner is refused by the similarity
// check before its first mirror, and nothing is cloned.
func TestGitSmartHoldsNearMissRepoBeforeMirroring(t *testing.T) {
	const repo = "kubernetse/kubernetes.git"
	s := newGitServer(t, newGitUpstreamAt(t, repo))
	blockGitSimilarity(t, s)

	rec := gitInfoRefs(t, s, "corp", repo)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("status %d, want 403 (%s)", rec.Code, rec.Body.String())
	}
	refusalIncident(t, rec.Header(), checkSimilarity)
	dir := filepath.Join(s.gitTool.root, "corp", filepath.FromSlash(repo))
	if _, err := os.Stat(dir); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("mirror directory %s: %v, want it never created", dir, err)
	}
	if rows := gitSimilarityRows(t, s, "corp/kubernetse/kubernetes"); len(rows) != 1 || rows[0].Status != audit.CheckBlock ||
		!strings.Contains(rows[0].Detail, "kubernetes/kubernetes") {
		t.Errorf("name_similarity rows = %+v, want one block naming kubernetes/kubernetes", rows)
	}
}

// The popular {owner}/{repo} path itself is mirrored and served under block.
func TestGitSmartAdmitsPopularRepo(t *testing.T) {
	const repo = "kubernetes/kubernetes.git"
	s := newGitServer(t, newGitUpstreamAt(t, repo))
	blockGitSimilarity(t, s)
	ts := httptest.NewServer(s.Handler())
	t.Cleanup(ts.Close)

	dest := filepath.Join(t.TempDir(), "k")
	runGitCLI(t, t.TempDir(), "clone", "-q", ts.URL+"/git/corp/"+repo, dest)
	if got := runGitCLI(t, dest, "log", "-1", "--format=%s"); got != "first" {
		t.Errorf("cloned HEAD subject = %q, want %q", got, "first")
	}
}

// Under the warn default a near-miss repository is mirrored and its admission
// row records the warn. Once mirrored it is not judged again: a block set
// afterwards leaves the next clone served from the mirror.
func TestGitSmartWarnsNearMissOnceForANewMirror(t *testing.T) {
	const repo = "kubernetse/kubernetes.git"
	s := newGitServer(t, newGitUpstreamAt(t, repo))
	ts := httptest.NewServer(s.Handler())
	t.Cleanup(ts.Close)

	runGitCLI(t, t.TempDir(), "clone", "-q", ts.URL+"/git/corp/"+repo, filepath.Join(t.TempDir(), "first"))
	rows := gitSimilarityRows(t, s, "corp/kubernetse/kubernetes")
	if len(rows) != 1 || rows[0].Status != audit.CheckWarn {
		t.Fatalf("name_similarity rows = %+v, want one warn", rows)
	}

	blockGitSimilarity(t, s)
	runGitCLI(t, t.TempDir(), "clone", "-q", ts.URL+"/git/corp/"+repo, filepath.Join(t.TempDir(), "second"))
	if rows := gitSimilarityRows(t, s, "corp/kubernetse/kubernetes"); len(rows) != 1 {
		t.Errorf("name_similarity rows = %d after a clone from the mirror, want the first mirror's one", len(rows))
	}
}

func TestReviewGitImportEscapedNearMiss(t *testing.T) {
	s := newDiscoveryServer(t)
	blockGitSimilarity(t, s)
	_, res := postImport(t, s, `[{"config_version":1,"name":"k8s","type":"git","versions":[{"ref":"main","url":"https://github.com/kubernetse/%6bubernetes.git"}]}]`, "")
	if res.Imported != 0 || len(res.Results) != 1 || res.Results[0].Outcome != ImportPolicyBlocked || !strings.Contains(res.Results[0].Reason, "name_similarity") {
		t.Fatalf("imported=%d, want 0 and a name_similarity policy_blocked result for encoded near miss; results=%+v", res.Imported, res.Results)
	}
}

func TestReviewGitImportLiteralSCPPath(t *testing.T) {
	for _, upstream := range []string{
		"git@forge.example:archive#2026/kubernetse/kubernetes.git",
		"git@forge.example:archive?2026/kubernetse/kubernetes.git",
	} {
		t.Run(upstream, func(t *testing.T) {
			s := newDiscoveryServer(t)
			blockGitSimilarity(t, s)
			body := fmt.Sprintf(`[{"config_version":1,"name":"k8s","type":"git","versions":[{"ref":"main","url":%q}]}]`, upstream)
			_, res := postImport(t, s, body, "")
			if res.Imported != 0 || len(res.Results) != 1 || res.Results[0].Outcome != ImportPolicyBlocked || !strings.Contains(res.Results[0].Reason, "name_similarity") {
				t.Fatalf("imported=%d, want 0 and a name_similarity policy_blocked result; results=%+v", res.Imported, res.Results)
			}
		})
	}
}

func TestReviewGitImportDotPath(t *testing.T) {
	root := newGitUpstreamAt(t, "kubernetse/kubernetes.git")
	upstream := "file://" + root + "/kubernetse/kubernetes.git/."
	if refs := runGitCLI(t, t.TempDir(), "ls-remote", upstream); !strings.Contains(refs, "refs/heads/main") {
		t.Fatalf("git did not resolve the repository: %q", refs)
	}
	s := newDiscoveryServer(t)
	blockGitSimilarity(t, s)
	body := fmt.Sprintf(`[{"config_version":1,"name":"k8s","type":"git","versions":[{"ref":"main","url":%q}]}]`, upstream)
	_, res := postImport(t, s, body, "")
	if res.Imported != 0 || len(res.Results) != 1 || res.Results[0].Outcome != ImportPolicyBlocked || !strings.Contains(res.Results[0].Reason, "name_similarity") {
		t.Fatalf("imported=%d, want 0 and a name_similarity policy_blocked result for a dot-path alias; results=%+v", res.Imported, res.Results)
	}
}

func TestReviewGitImportNativeURLPath(t *testing.T) {
	for _, marker := range []string{"#", "?"} {
		t.Run(marker, func(t *testing.T) {
			root := newGitUpstreamAt(t, "archive"+marker+"2026/kubernetse/kubernetes.git")
			upstream := "file://" + root + "/archive" + marker + "2026/kubernetse/%6bubernetes.git/."
			if refs := runGitCLI(t, t.TempDir(), "ls-remote", upstream); !strings.Contains(refs, "refs/heads/main") {
				t.Fatalf("git did not resolve the repository: %q", refs)
			}
			s := newDiscoveryServer(t)
			blockGitSimilarity(t, s)
			body := fmt.Sprintf(`[{"config_version":1,"name":"k8s","type":"git","versions":[{"ref":"main","url":%q}]}]`, upstream)
			_, res := postImport(t, s, body, "")
			if res.Imported != 0 || len(res.Results) != 1 || res.Results[0].Outcome != ImportPolicyBlocked || !strings.Contains(res.Results[0].Reason, "name_similarity") {
				t.Fatalf("imported=%d, want 0 and a name_similarity policy_blocked result; results=%+v", res.Imported, res.Results)
			}
		})
	}
}

func TestReviewGitSmartNativeURLPath(t *testing.T) {
	for _, marker := range []string{"#", "?"} {
		t.Run(marker, func(t *testing.T) {
			const repo = "kubernetse/kubernetes.git"
			prefix := "archive" + marker + "2026"
			root := newGitUpstreamAt(t, prefix+"/"+repo)
			s := newGitServer(t, root+"/"+prefix)
			blockGitSimilarity(t, s)
			rec := gitInfoRefs(t, s, "corp", repo)
			if rec.Code != http.StatusForbidden {
				t.Errorf("status=%d, want 403 with similarity refusal", rec.Code)
			} else {
				refusalIncident(t, rec.Header(), checkSimilarity)
			}
			dir := filepath.Join(s.gitTool.root, "corp", filepath.FromSlash(repo))
			if _, err := os.Stat(dir); !errors.Is(err, os.ErrNotExist) {
				t.Errorf("mirror directory exists or cannot be inspected: %v; want no mirror", err)
			}
		})
	}
}

func TestReviewGitImportNativeEncodedBoundary(t *testing.T) {
	root := newGitUpstreamAt(t, "kubernetse/kubernetes.git")
	upstream := "file://" + strings.ReplaceAll(root+"/kubernetse/kubernetes.git", "/", "%2F")
	if refs := runGitCLI(t, t.TempDir(), "ls-remote", upstream); !strings.Contains(refs, "refs/heads/main") {
		t.Fatalf("git did not resolve the repository: %q", refs)
	}
	s := newDiscoveryServer(t)
	blockGitSimilarity(t, s)
	body := fmt.Sprintf(`[{"config_version":1,"name":"k8s","type":"git","versions":[{"ref":"main","url":%q}]}]`, upstream)
	_, res := postImport(t, s, body, "")
	if res.Imported != 0 || len(res.Results) != 1 || res.Results[0].Outcome != ImportPolicyBlocked || !strings.Contains(res.Results[0].Reason, "name_similarity") {
		t.Fatalf("imported=%d, want 0 and a name_similarity policy_blocked result; results=%+v", res.Imported, res.Results)
	}
}

func TestReviewGitImportNativeLiteralNullEscape(t *testing.T) {
	const repo = "kubernetes/kubernetes%00.git"
	root := newGitUpstreamAt(t, repo)
	for _, suffix := range []string{"%00", "%2500"} {
		t.Run(suffix, func(t *testing.T) {
			upstream := "file://" + root + "/kubernetes/kubernetes" + suffix + ".git"
			if refs := runGitCLI(t, t.TempDir(), "ls-remote", upstream); !strings.Contains(refs, "refs/heads/main") {
				t.Fatalf("git did not resolve the literal repository name: %q", refs)
			}
			s := newDiscoveryServer(t)
			blockGitSimilarity(t, s)
			body := fmt.Sprintf(`[{"config_version":1,"name":"k8s","type":"git","versions":[{"ref":"main","url":%q}]}]`, upstream)
			_, res := postImport(t, s, body, "")
			if res.Imported != 1 || len(res.Results) != 1 || res.Results[0].Outcome != ImportImported {
				t.Fatalf("imported=%d, want 1 for kubernetes/kubernetes%%00 (three literal characters from kubernetes/kubernetes); results=%+v", res.Imported, res.Results)
			}
		})
	}
}

func TestReviewGitImportPopularSCPIPv6(t *testing.T) {
	const repo = "kubernetes/kubernetes.git"
	root := newGitUpstreamAt(t, repo)
	helper := filepath.Join(t.TempDir(), "ssh-fixture")
	if err := os.WriteFile(helper, []byte("#!/bin/sh\nfor last do :; done\nexec /bin/sh -c \"$last\"\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	for _, endpoint := range []string{"git@forge.example:", "git@[2001:db8::1]:", "[::1]:"} {
		t.Run(endpoint, func(t *testing.T) {
			upstream := endpoint + repo
			refs := runGitCLI(t, root, "-c", "core.sshCommand="+helper, "-c", "ssh.variant=ssh", "ls-remote", upstream)
			if !strings.Contains(refs, "refs/heads/main") {
				t.Fatalf("Git did not open the popular repository: %q", refs)
			}
			s := newDiscoveryServer(t)
			blockGitSimilarity(t, s)
			body := fmt.Sprintf(`[{"config_version":1,"name":"k8s","type":"git","versions":[{"ref":"main","url":%q}]}]`, upstream)
			_, res := postImport(t, s, body, "")
			if res.Imported != 1 || len(res.Results) != 1 || res.Results[0].Outcome != ImportImported {
				t.Fatalf("imported=%d, want 1 for the exact popular path %s; results=%+v", res.Imported, repo, res.Results)
			}
		})
	}
}
