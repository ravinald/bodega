package server

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/ravinald/bodega/internal/audit"
	"github.com/ravinald/bodega/internal/config"
	"github.com/ravinald/bodega/internal/manifest"
	"github.com/ravinald/bodega/internal/storage"
)

// The request bodies under testdata/publish were sent by npm 11, twine 6 and
// Maven 3.9 to testdata/publish/capture.py; capture.sh beside them recaptures
// them. Each test replays them through the full middleware chain, so the auth
// gate, the route and the handler see what a client sends.

//nolint:gosec // G101: test fixtures, not credentials.
const (
	publishWriteToken  = "bodega_ak_publishwrite"
	publishNpmToken    = "bodega_ak_publishnpmonly"
	publishReadToken   = "bodega_ak_publishread"
	publishPepper      = "publish-test-pepper"
	publishWriteLabel  = "ci-publisher"
	publishCapturedDir = "testdata/publish"
)

// publishServer is a hosted posture with every upstream dead and three tokens:
// write, write:npm and read. Its log goes to the returned buffer.
func publishServer(t *testing.T) (*Server, *bytes.Buffer) {
	t.Helper()
	dir := t.TempDir()
	dead := deadUpstream(t)
	cfg := &config.Config{
		AptCodename:     "noble",
		LogDir:          dir,
		StoragePath:     dir,
		AuditDB:         filepath.Join(dir, "audit.db"),
		AdminPermitCIDR: []string{"127.0.0.0/8"},
		NpmUpstream:     dead,
		PypiUpstream:    dead,
		MavenUpstreams:  []string{dead},
		AllowPlaintext:  true,
	}
	logs := &bytes.Buffer{}
	s := newServer(cfg, manifest.NewLocalStore(t.TempDir()), storage.NewSingle(storage.NewMemory()),
		"127.0.0.1:0", slog.New(slog.NewTextHandler(logs, &slog.HandlerOptions{Level: slog.LevelDebug})))
	if s.auditDB == nil {
		t.Fatal("audit DB not opened; the test would assert nothing")
	}
	t.Cleanup(func() { _ = s.auditDB.Close() })
	s.pepper = publishPepper
	for _, tok := range []struct{ id, label, secret, scope string }{
		{"tok-write", publishWriteLabel, publishWriteToken, "read,write"},
		{"tok-npm", "npm-only", publishNpmToken, "write:npm"},
		{"tok-read", "reader", publishReadToken, "read"},
	} {
		if err := s.auditDB.InsertScopedToken(t.Context(), tok.id, tok.label, audit.HashToken(tok.secret, s.pepper), "", tok.scope, "test", nil); err != nil {
			t.Fatal(err)
		}
	}
	allowLoopbackUpstreams(t)
	return s, logs
}

type capturedRequest struct {
	Method  string            `json:"method"`
	Path    string            `json:"path"`
	Headers map[string]string `json:"headers"`
	body    []byte
}

// loadCaptured reads every request a capture recorded, in the order sent.
func loadCaptured(t *testing.T, client string) []capturedRequest {
	t.Helper()
	dir := filepath.Join(publishCapturedDir, client)
	metas, err := filepath.Glob(filepath.Join(dir, "*.json"))
	if err != nil || len(metas) == 0 {
		t.Fatalf("no captured requests under %s: %v", dir, err)
	}
	sort.Strings(metas)
	out := make([]capturedRequest, 0, len(metas))
	for _, m := range metas {
		raw, err := os.ReadFile(m)
		if err != nil {
			t.Fatal(err)
		}
		var c capturedRequest
		if err := json.Unmarshal(raw, &c); err != nil {
			t.Fatalf("%s: %v", m, err)
		}
		if c.body, err = os.ReadFile(strings.TrimSuffix(m, ".json") + ".body"); err != nil {
			t.Fatal(err)
		}
		out = append(out, c)
	}
	return out
}

// request rebuilds the captured request carrying token the way its client
// sent one: Bearer for npm, Basic with the token as the password otherwise.
func (c capturedRequest) request(token string) *http.Request {
	req := httptest.NewRequest(c.Method, c.Path, bytes.NewReader(c.body))
	req.RemoteAddr = "127.0.0.1:40000"
	for k, v := range c.Headers {
		switch strings.ToLower(k) {
		case "content-type", "user-agent", "npm-command":
			req.Header.Set(k, v)
		}
	}
	switch {
	case token == "":
	case c.Headers["Authorization-Scheme"] == "Bearer":
		req.Header.Set("Authorization", "Bearer "+token)
	default:
		req.Header.Set("Authorization", "Basic "+base64.StdEncoding.EncodeToString([]byte("__token__:"+token)))
	}
	return req
}

func servePublish(s *Server, req *http.Request) *httptest.ResponseRecorder {
	rec := httptest.NewRecorder()
	s.handler().ServeHTTP(rec, req)
	return rec
}

// replayAll sends every captured request of a client and fails on any that is
// not accepted.
func replayAll(t *testing.T, s *Server, client string) []capturedRequest {
	t.Helper()
	reqs := loadCaptured(t, client)
	for _, c := range reqs {
		rec := servePublish(s, c.request(publishWriteToken))
		if rec.Code != http.StatusOK && rec.Code != http.StatusCreated {
			t.Fatalf("%s %s = %d %s", c.Method, c.Path, rec.Code, rec.Body)
		}
	}
	return reqs
}

func getPath(s *Server, p string, header ...string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodGet, p, nil)
	req.RemoteAddr = "127.0.0.1:40000"
	for i := 0; i+1 < len(header); i += 2 {
		req.Header.Set(header[i], header[i+1])
	}
	return servePublish(s, req)
}

// publishAdmissions is every admission row for one version.
func publishAdmissions(t *testing.T, s *Server, typ, name, version string) []audit.Admission {
	t.Helper()
	rows, err := s.auditDB.Admissions(t.Context(), audit.AdmissionFilter{PkgType: typ, PkgName: name, PkgVersion: version})
	if err != nil {
		t.Fatal(err)
	}
	return rows
}

// firstOf is the first captured request of each client: the request a refusal
// must stop before anything is stored.
func firstOf(t *testing.T) map[string]capturedRequest {
	t.Helper()
	return map[string]capturedRequest{
		manifest.TypeNpm:   loadCaptured(t, "npm11")[0],
		manifest.TypePypi:  loadCaptured(t, "twine6")[0],
		manifest.TypeMaven: loadCaptured(t, "maven39")[0],
	}
}

func TestPublishRefusesOtherWriteMethods(t *testing.T) {
	s, _ := publishServer(t)
	for _, c := range []struct{ method, path, accepts string }{
		{http.MethodDelete, "/npm/left-pad/-rev/1-abc", "PUT /npm/{package}"},
		{http.MethodPost, "/npm/left-pad", "PUT /npm/{package}"},
		{http.MethodPatch, "/maven/org/example/widget/1.0/widget-1.0.jar", "PUT /maven/{path}"},
		{http.MethodDelete, "/maven/org/example/widget/1.0/widget-1.0.jar", "PUT /maven/{path}"},
		{http.MethodPut, "/pypi/simple/six/", "POST /pypi/legacy/"},
		{http.MethodPost, "/pypi/upload/", "POST /pypi/legacy/"},
		{http.MethodDelete, "/pypi/wheels/six-1.16.0-py2.py3-none-any.whl", "POST /pypi/legacy/"},
	} {
		req := httptest.NewRequest(c.method, c.path, nil)
		req.RemoteAddr = "127.0.0.1:40000"
		rec := servePublish(s, req)
		if rec.Code != http.StatusMethodNotAllowed || !strings.Contains(rec.Body.String(), c.accepts) {
			t.Errorf("%s %s = %d %q, want 405 naming %q", c.method, c.path, rec.Code, rec.Body, c.accepts)
		}
	}
	// npm writes dist-tag and adduser with PUT under the same prefix.
	req := httptest.NewRequest(http.MethodPut, "/npm/-/package/left-pad/dist-tags/beta", strings.NewReader(`"1.0.0"`))
	req.RemoteAddr = "127.0.0.1:40000"
	req.Header.Set("Authorization", "Bearer "+publishWriteToken)
	if rec := servePublish(s, req); rec.Code != http.StatusMethodNotAllowed {
		t.Errorf("npm dist-tag PUT = %d %q, want 405", rec.Code, rec.Body)
	}
}

func TestPublishRequiresWriteScope(t *testing.T) {
	for typ, c := range firstOf(t) {
		t.Run(typ, func(t *testing.T) {
			s, _ := publishServer(t)
			for _, tc := range []struct {
				label string
				token string
				addr  string
				want  int
				says  string
			}{
				{"no credential", "", "", http.StatusUnauthorized, "needs a token holding write"},
				{"unknown token", "bodega_ak_nosuchtoken", "", http.StatusUnauthorized, "matches no token"},
				{"read-only token", publishReadToken, "", http.StatusForbidden, "write:" + typ},
				{"outside admin_permit_cidr", publishWriteToken, "203.0.113.9", http.StatusForbidden, "admin_permit_cidr"},
			} {
				req := c.request(tc.token)
				if tc.addr != "" {
					req.Header.Set("X-Real-IP", tc.addr)
				}
				rec := servePublish(s, req)
				if rec.Code != tc.want || !strings.Contains(rec.Body.String(), tc.says) {
					t.Errorf("%s: %d %q, want %d naming %q", tc.label, rec.Code, rec.Body, tc.want, tc.says)
				}
			}
			if typ != manifest.TypeNpm {
				if rec := servePublish(s, c.request(publishNpmToken)); rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), "write:"+typ) {
					t.Errorf("write:npm on %s = %d %q, want 403 naming write:%s", typ, rec.Code, rec.Body, typ)
				}
			}
			if n := len(s.store.ListPackages(typ)); n != 0 {
				t.Fatalf("refused publishes left %d %s entries", n, typ)
			}

			// Both spellings of the credential: Bearer and Basic with the token
			// as the password and any username.
			bearer := c.request("")
			bearer.Header.Set("Authorization", "Bearer "+publishWriteToken)
			if rec := servePublish(s, bearer); rec.Code != http.StatusOK && rec.Code != http.StatusCreated {
				t.Fatalf("Bearer write token = %d %q", rec.Code, rec.Body)
			}
		})
	}
	s, _ := publishServer(t)
	c := firstOf(t)[manifest.TypePypi]
	basic := c.request("")
	basic.Header.Set("Authorization", "Basic "+base64.StdEncoding.EncodeToString([]byte("anyone:"+publishWriteToken)))
	if rec := servePublish(s, basic); rec.Code != http.StatusOK {
		t.Fatalf("Basic with any username = %d %q", rec.Code, rec.Body)
	}
	npm := firstOf(t)[manifest.TypeNpm]
	if rec := servePublish(s, npm.request(publishNpmToken)); rec.Code != http.StatusCreated {
		t.Fatalf("write:npm on npm = %d %q", rec.Code, rec.Body)
	}
}

// The token appears in no log line, no audit row and no response, refusals
// included.
func TestPublishTokenNeverRecorded(t *testing.T) {
	s, logs := publishServer(t)
	var bodies strings.Builder
	for _, c := range firstOf(t) {
		for _, tok := range []string{publishWriteToken, publishReadToken, "bodega_ak_nosuchtoken"} {
			rec := servePublish(s, c.request(tok))
			bodies.WriteString(rec.Body.String())
			for k, v := range rec.Header() {
				bodies.WriteString(k + strings.Join(v, ""))
			}
		}
	}
	waitFor(t, func() bool { return len(denials(t, s)) >= 6 })
	events, err := s.auditDB.Query(context.Background(), audit.Filter{})
	if err != nil {
		t.Fatal(err)
	}
	rows, _ := json.Marshal(events)
	adm, err := s.auditDB.Admissions(context.Background(), audit.AdmissionFilter{})
	if err != nil || len(adm) == 0 {
		t.Fatalf("admissions = %d, %v; the test would read nothing", len(adm), err)
	}
	admRows, _ := json.Marshal(adm)
	for where, text := range map[string]string{"log": logs.String(), "audit events": string(rows), "admissions": string(admRows), "responses": bodies.String()} {
		for _, tok := range []string{publishWriteToken, publishReadToken, "bodega_ak_nosuchtoken"} {
			if strings.Contains(text, tok) {
				t.Errorf("the %s carry token %s", where, tok)
			}
		}
	}
}

// A body over max_publish_bytes is refused with 413 before anything is
// stored, declared or not, and a body cut short leaves nothing behind either.
func TestPublishOverLimitOrCutShortLeavesNothing(t *testing.T) {
	for typ, c := range firstOf(t) {
		t.Run(typ, func(t *testing.T) {
			s, _ := publishServer(t)
			s.cfg.MaxPublishBytes = int64(len(c.body) - 1)

			declared := c.request(publishWriteToken)
			if rec := servePublish(s, declared); rec.Code != http.StatusRequestEntityTooLarge || !strings.Contains(rec.Body.String(), "max_publish_bytes") {
				t.Errorf("declared over the limit = %d %q, want 413", rec.Code, rec.Body)
			}
			undeclared := c.request(publishWriteToken)
			undeclared.ContentLength = -1
			undeclared.Body = io.NopCloser(bytes.NewReader(c.body))
			if rec := servePublish(s, undeclared); rec.Code != http.StatusRequestEntityTooLarge {
				t.Errorf("undeclared over the limit = %d %q, want 413", rec.Code, rec.Body)
			}

			s.cfg.MaxPublishBytes = 0
			short := c.request(publishWriteToken)
			short.Body = io.NopCloser(io.MultiReader(bytes.NewReader(c.body[:len(c.body)/2]), errReader{}))
			if rec := servePublish(s, short); rec.Code < 400 {
				t.Errorf("cut-short upload = %d %q, want a refusal", rec.Code, rec.Body)
			}

			assertNothingPublished(t, s, typ)
		})
	}
}

type errReader struct{}

func (errReader) Read([]byte) (int, error) { return 0, io.ErrUnexpectedEOF }

// assertNothingPublished holds the server to an empty type: no object, no
// entry, no admission row.
func assertNothingPublished(t *testing.T, s *Server, typ string) {
	t.Helper()
	keys, err := s.typeStore(typ).List(t.Context(), "")
	if err != nil {
		t.Fatal(err)
	}
	for _, k := range keys {
		if kt, _, _ := manifest.ParseKey(k); kt == typ || strings.HasPrefix(k, typ+"/") {
			t.Errorf("object %s left behind", k)
		}
	}
	if n := len(s.store.ListPackages(typ)); n != 0 {
		t.Errorf("%d %s entries left behind", n, typ)
	}
	if rows, _ := s.auditDB.Admissions(t.Context(), audit.AdmissionFilter{PkgType: typ}); len(rows) != 0 {
		t.Errorf("%d admission rows left behind: %+v", len(rows), rows)
	}
}

// The age gate never holds a published version: the policy below would block
// any npm version younger than a week, and one published a moment ago installs.
func TestPublishSkipsTheAgeGate(t *testing.T) {
	s, _ := publishServer(t)
	if err := s.auditDB.SetAgePolicy(t.Context(), audit.AgePolicy{Ecosystem: "npm", MinAgeSeconds: int64((7 * 24 * time.Hour).Seconds()), Action: "block"}); err != nil {
		t.Fatal(err)
	}
	if err := s.auditDB.SetAgePolicy(t.Context(), audit.AgePolicy{Ecosystem: "pypi", MinAgeSeconds: int64((7 * 24 * time.Hour).Seconds()), Action: "block"}); err != nil {
		t.Fatal(err)
	}
	replayAll(t, s, "npm11")
	replayAll(t, s, "twine6")
	if rec := getPath(s, "/npm/bodega-widget/-/bodega-widget-1.0.0.tgz"); rec.Code != http.StatusOK {
		t.Errorf("tarball of a version published a moment ago = %d %q", rec.Code, rec.Body)
	}
	if rec := getPath(s, "/pypi/wheels/bodega_widget-1.0.0-py3-none-any.whl"); rec.Code != http.StatusOK {
		t.Errorf("wheel of a version published a moment ago = %d %q", rec.Code, rec.Body)
	}
	for _, row := range publishAdmissions(t, s, manifest.TypeNpm, "bodega-widget", "1.0.0") {
		for _, c := range row.Checks {
			if c.Check == audit.CheckAge && c.Status != audit.CheckNotEvaluated {
				t.Errorf("age check on a published version = %+v, want not_evaluated", c)
			}
		}
	}
}

// assertPublishAdmitted holds a published version to the hosted path: one
// admitted row whose actor is publish and whose identity is the token's
// label, every file pinned, and published_at set.
func assertPublishAdmitted(t *testing.T, s *Server, typ, name, version string, keys ...string) {
	t.Helper()
	rows := publishAdmissions(t, s, typ, name, version)
	if len(rows) == 0 {
		t.Fatalf("no admission row for %s %s@%s", typ, name, version)
	}
	pinned := map[string]bool{}
	for _, row := range rows {
		if row.Actor != publishActor || row.Identity != publishWriteLabel || row.Decision != audit.AdmissionAdmitted {
			t.Errorf("admission row %+v, want actor %q identity %q admitted", row, publishActor, publishWriteLabel)
		}
		pinned[row.ObjectKey] = true
	}
	for _, k := range keys {
		if !pinned[k] {
			t.Errorf("%s is pinned to no admission row; pinned: %v", k, pinned)
		}
	}
	pm, err := s.store.GetPackage(t.Context(), typ, name)
	if err != nil || pm == nil {
		t.Fatalf("no entry for %s %s: %v", typ, name, err)
	}
	i := entryVersion(pm, version)
	if i < 0 {
		t.Fatalf("%s %s holds no version %s", typ, name, version)
	}
	ve := pm.Versions[i]
	if _, ok := publishedTime(ve); !ok || !isPublished(ve) || ve.EffectiveMode() != manifest.ModeHosted {
		t.Errorf("version entry %+v, want hosted, published, with published_at", ve)
	}
}

// markdownSection returns the text after the first line equal to heading, up
// to the next heading at the same or a higher level. A line inside a fenced
// block is never a heading, so a shell comment does not end the section.
func markdownSection(t *testing.T, doc, heading string) string {
	t.Helper()
	level := strings.Index(heading, " ")
	_, after, ok := strings.Cut("\n"+doc, "\n"+heading+"\n")
	if !ok {
		t.Fatalf("no %q heading", heading)
	}
	offset, fenced := 0, false
	for _, line := range strings.SplitAfter(after, "\n") {
		if strings.HasPrefix(line, "```") {
			fenced = !fenced
		}
		trimmed := strings.TrimLeft(line, "#")
		if hashes := len(line) - len(trimmed); !fenced && hashes > 0 && hashes <= level && strings.HasPrefix(trimmed, " ") {
			return after[:offset]
		}
		offset += len(line)
	}
	return after
}

func readDoc(t *testing.T, path string) string {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("..", "..", path))
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	return string(raw)
}

func requireAll(t *testing.T, where, text string, wants ...string) {
	t.Helper()
	for _, want := range wants {
		if !strings.Contains(text, want) {
			t.Errorf("%s does not say %q", where, want)
		}
	}
}

// TestPublishDocumentation holds docs/clients.md, docs/usage.md and README.md
// to the publishing instructions an operator configures a client from: the
// route, the client's own configuration, the scope, CI, the refusals and the
// mutation rows.
func TestPublishDocumentation(t *testing.T) {
	clients := readDoc(t, "docs/clients.md")
	for _, c := range []struct {
		section string
		wants   []string
	}{
		{"## pip", []string{"`twine upload`", "/pypi/legacy/", "`__token__`", "`write:pypi`", "`~/.pypirc`", "`TWINE_REPOSITORY_URL`", "`TWINE_PASSWORD`", "refused", "usage.md#publishing"}},
		{"## npm", []string{"`npm publish`", "_authToken=", "`write:npm`", "never published again", "proxy-mode entry is refused", "usage.md#publishing"}},
		{"## Maven", []string{"`mvn deploy`", "/maven/", "`distributionManagement`", "`server` in `settings.xml`", "`write:maven`", "`-SNAPSHOT`", "usage.md#publishing"}},
		{"## Gradle", []string{"`maven-publish`", "/maven/", "`credentials`", "usage.md#publishing"}},
	} {
		section := markdownSection(t, clients, c.section)
		requireAll(t, "the "+c.section+" Publishing paragraph of docs/clients.md", markdownSection(t, section, "### Publishing"), c.wants...)
	}

	usage := readDoc(t, "docs/usage.md")
	publishing := markdownSection(t, usage, "## Publishing")
	requireAll(t, "## Publishing in docs/usage.md", publishing,
		"`PUT /npm/{package}`", "`POST /pypi/legacy/`", "`PUT /maven/{path}`",
		"`write:npm`", "`write:pypi`", "`write:maven`", "`Authorization: Bearer <token>`", "HTTP Basic",
		"`admin_permit_cidr`", "The token appears in no log line, audit row or response")
	requireAll(t, "### npm under Publishing", markdownSection(t, publishing, "### npm"), "_authToken=${BODEGA_TOKEN}", "npm publish")
	requireAll(t, "### PyPI under Publishing", markdownSection(t, publishing, "### PyPI"), "[distutils]", "username = __token__", "TWINE_REPOSITORY_URL=", "`sha256_digest`")
	requireAll(t, "### Maven under Publishing", markdownSection(t, publishing, "### Maven"), "<distributionManagement>", "<servers>", "**Snapshots are not supported.**")
	requireAll(t, "### Publishing from CI", markdownSection(t, publishing, "### Publishing from CI"), "(#ci-token-exchange)", "OIDC ID token", "`write:<type>`")
	requireAll(t, "### Refusals under Publishing", markdownSection(t, publishing, "### Refusals"),
		"proxy-mode entry", "`bodega pkg edit <type> <name>`", "already held", "identical bytes are refused", "`-SNAPSHOT`", "`413`", "`max_publish_bytes`", "`405`")
	requireAll(t, "### A published name is closed to upstream", markdownSection(t, publishing, "### A published name is closed to upstream"),
		"never merged in", "dependency confusion", "actor is `publish`")
	requireAll(t, "### `max_publish_bytes`", markdownSection(t, publishing, "### `max_publish_bytes`"),
		"512 MiB", "`413`", "leaves no object, no version and no admission row")
	requireAll(t, "the age gate in docs/usage.md", usage, "A version [published to bodega](#publishing) is never held by the age gate.")
	requireAll(t, "### Mutation endpoints in docs/usage.md", markdownSection(t, usage, "### Mutation endpoints"),
		"| PUT    | `/npm/{package}`", "| POST   | `/pypi/legacy/`", "| PUT    | `/maven/{path}`")

	requireAll(t, "README.md", readDoc(t, "README.md"), "`npm publish`, `twine upload` and `mvn deploy` publish to bodega")
}
