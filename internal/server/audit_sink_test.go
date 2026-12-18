package server

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/ravinald/bodega/internal/audit"
	"github.com/ravinald/bodega/internal/config"
	"github.com/ravinald/bodega/internal/logging"
	"github.com/ravinald/bodega/internal/manifest"
	"github.com/ravinald/bodega/internal/storage"
)

// newSinkServer builds a server whose event stream goes to sink, with the
// embedded store in its own temp tree.
func newSinkServer(t *testing.T, sink, dsn string) *Server {
	t.Helper()
	dir := t.TempDir()
	cfg := &config.Config{
		AptCodename:    "noble",
		LogDir:         dir,
		AuditDB:        filepath.Join(dir, "audit.db"),
		StoragePath:    dir,
		AuditSink:      sink,
		AuditSinkDSN:   dsn,
		AllowPlaintext: true,
		// config.Load supplies these; a hand-built Config does not, and the
		// admin gate runs ahead of the sink check, so without them every case
		// here would assert against a 403.
		AdminPermitCIDR: []string{"127.0.0.0/8", "::1/128"},
	}
	s := newServer(cfg, manifest.NewLocalStore(t.TempDir()), storage.NewSingle(storage.NewMemory()),
		"127.0.0.1:0", slog.New(slog.NewTextHandler(io.Discard, nil)))
	t.Cleanup(func() {
		if s.auditDB != nil {
			_ = s.auditDB.Close()
		}
	})
	return s
}

// GET /api/v1/audit must say which sink cannot answer. An empty 200 on a
// server that is recording everything is the worst available answer, and a 503
// would promise a condition that never clears.
func TestAuditAPIRefusesUnderAWriteOnlySink(t *testing.T) {
	jsonlPath := filepath.Join(t.TempDir(), "audit.jsonl")
	s := newSinkServer(t, audit.SinkJSONL, jsonlPath)
	if s.auditErr != nil {
		t.Fatalf("jsonl sink did not open: %v", s.auditErr)
	}
	token := adminReader(t, s)
	ts := httptest.NewServer(s.Handler())
	t.Cleanup(ts.Close)

	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, ts.URL+"/api/v1/audit", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+token)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("GET /api/v1/audit: %v", err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusNotImplemented {
		t.Fatalf("status = %d, want 501", resp.StatusCode)
	}
	var body map[string]string
	if err := json.NewDecoder(resp.Body).Decode(&body); err != nil {
		t.Fatalf("decode body: %v", err)
	}
	if body["sink"] != audit.SinkJSONL {
		t.Errorf("sink field = %q, want %q", body["sink"], audit.SinkJSONL)
	}
	// The operator has to be able to act on this without reading the source.
	for _, want := range []string{audit.SinkJSONL, audit.SinkPostgres, "write-only"} {
		if !strings.Contains(body["error"], want) {
			t.Errorf("error does not mention %q: %s", want, body["error"])
		}
	}
}

// The control for the case above: the same endpoint answers under the default
// sink, so the 501 is a property of the sink and not of the route.
func TestAuditAPIAnswersUnderSQLite(t *testing.T) {
	s := newSinkServer(t, audit.SinkSQLite, "")
	if s.auditErr != nil {
		t.Fatalf("sqlite sink did not open: %v", s.auditErr)
	}
	token := adminReader(t, s)
	ts := httptest.NewServer(s.Handler())
	t.Cleanup(ts.Close)

	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, ts.URL+"/api/v1/audit", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+token)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("GET /api/v1/audit: %v", err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want 200", resp.StatusCode)
	}
}

// after_id pages oldest first from the cursor, and a cursor that does not
// parse is refused rather than read as no cursor, which would hand a poller
// the newest rows and lose the ones between.
func TestAuditAPIAfterIDCursor(t *testing.T) {
	s := newSinkServer(t, audit.SinkSQLite, "")
	if s.auditErr != nil {
		t.Fatalf("sqlite sink did not open: %v", s.auditErr)
	}
	token := adminReader(t, s)
	for _, name := range []string{"first", "second", "third"} {
		if err := s.auditDB.Record(t.Context(), audit.Event{EventType: audit.EventServeFetch, PkgType: "npm", PkgName: name}); err != nil {
			t.Fatalf("Record %s: %v", name, err)
		}
	}
	ts := httptest.NewServer(s.Handler())
	t.Cleanup(ts.Close)
	get := func(query string) (int, []audit.StoredEvent) {
		t.Helper()
		req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, ts.URL+"/api/v1/audit?type=serve_fetch&"+query, nil)
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Authorization", "Bearer "+token)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("GET /api/v1/audit?%s: %v", query, err)
		}
		defer func() { _ = resp.Body.Close() }()
		var events []audit.StoredEvent
		if resp.StatusCode == http.StatusOK {
			if err := json.NewDecoder(resp.Body).Decode(&events); err != nil {
				t.Fatalf("decode: %v", err)
			}
		}
		return resp.StatusCode, events
	}

	// Without a cursor the order is by timestamp, and the three rows can
	// share one, so the cursor is read off the row by name.
	code, all := get("limit=10")
	if code != http.StatusOK || len(all) != 3 {
		t.Fatalf("without a cursor = %d %+v, want 200 with three rows", code, all)
	}
	var firstID int64
	for _, e := range all {
		if e.PkgName == "first" {
			firstID = e.ID
		}
	}
	code, page := get("limit=1&after_id=" + strconv.FormatInt(firstID, 10))
	if code != http.StatusOK || len(page) != 1 || page[0].PkgName != "second" {
		t.Fatalf("after_id=%d&limit=1 = %d %+v, want 200 with only the second row", firstID, code, page)
	}
	code, page = get("after_id=0")
	if code != http.StatusOK || len(page) != 3 || page[0].PkgName != "first" || page[2].PkgName != "third" {
		t.Fatalf("after_id=0 = %d %+v, want 200 with all three rows oldest first", code, page)
	}
	for _, bad := range []string{"abc", "-1", "1.5"} {
		if code, _ := get("after_id=" + bad); code != http.StatusBadRequest {
			t.Errorf("after_id=%s = %d, want 400", bad, code)
		}
	}
}

// kind= narrows the rows in the query, so limit counts within the kind, and
// every serve_fetch row says which kind it is in its JSON (#522).
func TestAuditAPIKind(t *testing.T) {
	s := newSinkServer(t, audit.SinkSQLite, "")
	if s.auditErr != nil {
		t.Fatalf("sqlite sink did not open: %v", s.auditErr)
	}
	token := adminReader(t, s)
	for _, e := range []audit.Event{
		{EventType: audit.EventServeFetch, PkgType: "apt", PkgName: "hello", ObjectKey: "packages/apt/pool/main/h/hello/hello_2.10-3_amd64.deb"},
		{EventType: audit.EventServeFetch, PkgType: "apt", PkgName: "dists/noble/InRelease"},
		{EventType: audit.EventServeFetch, PkgType: "apt", PkgName: "dists/noble/main/binary-amd64/Packages"},
		{EventType: audit.EventCreate, PkgType: "apt", PkgName: "hello"},
	} {
		if err := s.auditDB.Record(t.Context(), e); err != nil {
			t.Fatalf("Record: %v", err)
		}
	}
	ts := httptest.NewServer(s.Handler())
	t.Cleanup(ts.Close)
	get := func(query string) (int, string) {
		t.Helper()
		req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, ts.URL+"/api/v1/audit?"+query, nil)
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Authorization", "Bearer "+token)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("GET /api/v1/audit?%s: %v", query, err)
		}
		defer func() { _ = resp.Body.Close() }()
		b, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, string(b)
	}
	decode := func(body string) map[string]string {
		t.Helper()
		var rows []map[string]any
		if err := json.Unmarshal([]byte(body), &rows); err != nil {
			t.Fatalf("decode %s: %v", body, err)
		}
		out := map[string]string{}
		for _, r := range rows {
			k, ok := r["Kind"].(string)
			if !ok {
				k = "(absent)"
			}
			out[r["EventType"].(string)+"/"+r["PkgName"].(string)] = k
		}
		return out
	}

	code, body := get("kind=package&limit=1")
	if got := decode(body); code != http.StatusOK || len(got) != 1 || got["serve_fetch/hello"] != "package" {
		t.Errorf("kind=package&limit=1 = %d %v, want only the package row, kind package", code, got)
	}
	code, body = get("kind=index")
	if got := decode(body); code != http.StatusOK || len(got) != 2 ||
		got["serve_fetch/dists/noble/InRelease"] != "index" || got["serve_fetch/dists/noble/main/binary-amd64/Packages"] != "index" {
		t.Errorf("kind=index = %d %v, want the two index rows, kind index", code, got)
	}
	code, body = get("")
	got := decode(body)
	if code != http.StatusOK || len(got) != 4 || got["serve_fetch/hello"] != "package" || got["create/hello"] != "(absent)" {
		t.Errorf("no kind = %d %v, want every row, Kind only on serve_fetch rows", code, got)
	}
	for _, bad := range []string{"packages", "all", "INDEX"} {
		code, body := get("kind=" + bad)
		if code != http.StatusBadRequest || !strings.Contains(body, "package") || !strings.Contains(body, "index") {
			t.Errorf("kind=%s = %d %s, want 400 naming package and index", bad, code, body)
		}
	}
}

// A write-only sink still records. The refusal above is about reading back,
// and a test that only asserted the 501 would pass against a sink that dropped
// every event on the floor.
func TestWriteOnlySinkStillRecords(t *testing.T) {
	jsonlPath := filepath.Join(t.TempDir(), "audit.jsonl")
	s := newSinkServer(t, audit.SinkJSONL, jsonlPath)
	if err := s.auditDB.Record(context.Background(), audit.Event{
		EventType: audit.EventDenied,
		Status:    audit.DenialTokenExpired,
		ClientIP:  "10.9.8.7",
	}); err != nil {
		t.Fatalf("Record: %v", err)
	}
	b, err := os.ReadFile(jsonlPath) //nolint:gosec // G304: this test's own temp file.
	if err != nil {
		t.Fatalf("read jsonl: %v", err)
	}
	line := strings.TrimSpace(string(b))
	if !strings.Contains(line, `"client_ip":"10.9.8.7"`) || !strings.Contains(line, `"status":"token_expired"`) {
		t.Errorf("event did not reach the jsonl sink: %s", line)
	}
}

// A sink that will not connect is fatal for serve, held on auditErr and
// returned before the listener binds. Logging it and continuing is what left a
// server answering /healthz while dropping the record of what it refuses.
func TestUnreachableSinkIsFatalForServe(t *testing.T) {
	// Port 1 on loopback: nothing listens, and the connection is refused
	// rather than timing out, so the case does not wait on the ping bound.
	s := newSinkServer(t, audit.SinkPostgres, "postgres://bodega@127.0.0.1:1/bodega?sslmode=disable&connect_timeout=2")
	if s.auditErr == nil {
		t.Fatal("newServer accepted an unreachable postgres sink; serve would start with no audit trail")
	}
	for _, want := range []string{"audit_sink", audit.SinkPostgres, "audit_db"} {
		if !strings.Contains(s.auditErr.Error(), want) {
			t.Errorf("auditErr does not mention %q: %v", want, s.auditErr)
		}
	}
	err := s.Start(context.Background())
	if err == nil {
		t.Fatal("Start bound a listener with a failed audit sink")
	}
	if !strings.Contains(err.Error(), "audit") {
		t.Errorf("Start returned %v, want the audit refusal", err)
	}
}

// An audit_db that will not open is the same refusal as a sink that will not
// connect, and until this test nothing held it there: the sink case drives the
// DSN, so narrowing the guard to DSN sinks left the embedded store free to
// drift back to log-and-continue with the package still green.
//
// The condition is why it matters. With the store shut, token auth,
// upstream-policy enforcement and every /api/v1/audit read are off while
// /healthz answers 200 — a server that looks healthy and records nothing it
// refuses.
func TestUnopenableAuditDBIsFatalForServe(t *testing.T) {
	// A regular file where the audit directory should be: MkdirAll fails with
	// ENOTDIR, a real failure rather than a permission the test would have to
	// run as another user to produce.
	blocker := filepath.Join(t.TempDir(), "not-a-dir")
	if err := os.WriteFile(blocker, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	dbPath := filepath.Join(blocker, "audit", "audit.db")

	dir := t.TempDir()
	cfg := &config.Config{
		AptCodename:     "noble",
		LogDir:          dir,
		AuditDB:         dbPath,
		StoragePath:     dir,
		AllowPlaintext:  true,
		AdminPermitCIDR: []string{"127.0.0.0/8", "::1/128"},
	}
	// The handler serve builds, at the shipped default log_level: a line this
	// level cannot print is a line written for nobody.
	var buf strings.Builder
	s := newServer(cfg, manifest.NewLocalStore(t.TempDir()), storage.NewSingle(storage.NewMemory()),
		"127.0.0.1:0", slog.New(logging.NewHandler(&buf, logging.SlogLevel(0))))
	t.Cleanup(func() {
		if s.auditDB != nil {
			_ = s.auditDB.Close()
		}
	})

	if s.auditErr == nil {
		t.Fatal("newServer accepted an audit_db it could not open; serve would start with token auth, policy enforcement and /api/v1/audit all off")
	}
	for _, want := range []string{dbPath, "audit store unavailable"} {
		if !strings.Contains(s.auditErr.Error(), want) {
			t.Errorf("auditErr does not name %q: %v", want, s.auditErr)
		}
	}
	if s.auditDB != nil {
		t.Error("newServer kept an audit handle over a store that would not open")
	}

	err := s.Start(context.Background())
	if err == nil {
		t.Fatal("Start bound a listener over an audit_db that would not open")
	}
	if !strings.Contains(err.Error(), dbPath) {
		t.Errorf("Start returned %v, want the refusal naming %s", err, dbPath)
	}
	// Refused, not logged and continued. A line here instead of the error
	// would mean the listener came up anyway.
	if out := buf.String(); out != "" {
		t.Errorf("newServer logged and continued over an unopenable audit_db:\n%s", out)
	}
}
