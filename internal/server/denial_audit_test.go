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
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ravinald/bodega/internal/audit"
	"github.com/ravinald/bodega/internal/config"
	"github.com/ravinald/bodega/internal/manifest"
)

// newDenialServer builds a Server whose real middleware chain is what the test
// drives. A unit test on the recorder would pass against the broken tree this
// replaces: the defect was that no chain position called Record at all, so
// every assertion here goes through Handler().
func newDenialServer(t *testing.T, adminCIDR, denyList []string) *Server {
	t.Helper()
	return newDenialServerLogging(t, adminCIDR, denyList, slog.New(slog.NewTextHandler(io.Discard, nil)))
}

// newDenialServerLogging is newDenialServer with the server's logger supplied,
// for a test that reads what the denial path logs.
func newDenialServerLogging(t *testing.T, adminCIDR, denyList []string, logger *slog.Logger) *Server {
	t.Helper()
	dir := t.TempDir()
	cfg := &config.Config{
		AptCodename: "noble",
		LogDir:      dir,
		// The spool hangs off storage_path, and an unset one resolves to
		// config.DefaultStoragePath, which no test user can create: Start
		// would refuse before writing the audit rows these tests read.
		StoragePath:     dir,
		AuditDB:         filepath.Join(dir, "audit.db"),
		AdminPermitCIDR: adminCIDR,
		DenyList:        denyList,
		// Start refuses an unencrypted listener nobody requested; these tests
		// are about audit rows, so they make the request. See guardPlaintext.
		AllowPlaintext: true,
	}
	s := newServer(cfg, manifest.NewLocalStore(t.TempDir()), nil, "127.0.0.1:0", logger)
	if s.auditDB == nil {
		t.Fatal("audit DB not opened; the test would assert nothing")
	}
	t.Cleanup(func() { _ = s.auditDB.Close() })
	return s
}

// denials returns every EventDenied row, newest first.
func denials(t *testing.T, s *Server) []audit.StoredEvent {
	t.Helper()
	rows, err := s.auditDB.Query(context.Background(), audit.Filter{EventType: audit.EventDenied})
	if err != nil {
		t.Fatalf("query audit db: %v", err)
	}
	return rows
}

// wantOneDenial asserts exactly one denial row with the given reason and
// client, and returns its decoded details.
func wantOneDenial(t *testing.T, s *Server, reason, clientIP string) map[string]string {
	t.Helper()
	rows := denials(t, s)
	if len(rows) != 1 {
		t.Fatalf("denial rows = %d, want 1 (%+v)", len(rows), rows)
	}
	row := rows[0]
	if row.Status != reason {
		t.Errorf("status = %q, want %q", row.Status, reason)
	}
	if row.ClientIP != clientIP {
		t.Errorf("client_ip = %q, want %q", row.ClientIP, clientIP)
	}
	if row.Timestamp.IsZero() {
		t.Error("timestamp is zero")
	}
	details := map[string]string{}
	if err := json.Unmarshal([]byte(row.Details), &details); err != nil {
		t.Fatalf("details %q is not JSON: %v", row.Details, err)
	}
	return details
}

func doRequest(s *Server, method, path string, headers map[string]string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, path, nil)
	req.RemoteAddr = "127.0.0.1:33333"
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	rec := httptest.NewRecorder()
	s.handler().ServeHTTP(rec, req)
	return rec
}

func TestDenyListDenialRecorded(t *testing.T) {
	s := newDenialServer(t, []string{"127.0.0.0/8"}, []string{"203.0.113.0/24"})

	rec := doRequest(s, "GET", "/apt/dists/noble/Release", map[string]string{"X-Real-IP": "203.0.113.9"})
	if rec.Code != http.StatusForbidden {
		t.Fatalf("status = %d, want 403", rec.Code)
	}

	details := wantOneDenial(t, s, audit.DenialDenyList, "203.0.113.9")
	if details["path"] != "/apt/dists/noble/Release" || details["method"] != "GET" {
		t.Errorf("details = %v, want the method and path", details)
	}
}

func TestMutationDenialUnparseableIP(t *testing.T) {
	s := newDenialServer(t, []string{"127.0.0.0/8"}, nil)

	rec := doRequest(s, "DELETE", "/api/v1/packages/apt/hello", map[string]string{"X-Real-IP": "not-an-ip"})
	if rec.Code != http.StatusForbidden {
		t.Fatalf("status = %d, want 403", rec.Code)
	}

	details := wantOneDenial(t, s, audit.DenialUnparseableIP, "not-an-ip")
	if details["method"] != "DELETE" {
		t.Errorf("details = %v, want method DELETE", details)
	}
	rows := denials(t, s)
	if rows[0].PkgType != "apt" || rows[0].PkgName != "hello" {
		t.Errorf("pkg = %q/%q, want apt/hello", rows[0].PkgType, rows[0].PkgName)
	}
}

func TestMutationDenialIPNotPermitted(t *testing.T) {
	s := newDenialServer(t, []string{"127.0.0.0/8"}, nil)

	rec := doRequest(s, "DELETE", "/api/v1/packages/apt/hello", map[string]string{
		"X-Real-IP":  "203.0.113.9",
		"User-Agent": "curl/8.5.0",
	})
	if rec.Code != http.StatusForbidden {
		t.Fatalf("status = %d, want 403", rec.Code)
	}

	wantOneDenial(t, s, audit.DenialIPNotPermitted, "203.0.113.9")
	if ua := denials(t, s)[0].UserAgent; ua != "curl/8.5.0" {
		t.Errorf("user_agent = %q, want curl/8.5.0", ua)
	}
}

func TestMutationDenialNoTokensConfigured(t *testing.T) {
	s := newDenialServer(t, []string{"10.0.0.0/8"}, nil)

	rec := doRequest(s, "POST", "/api/v1/packages/apt", map[string]string{"X-Real-IP": "10.0.0.5"})
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("status = %d, want 401", rec.Code)
	}

	wantOneDenial(t, s, audit.DenialNoTokens, "10.0.0.5")
}

func TestMutationDenialTokenMissing(t *testing.T) {
	s := newDenialServer(t, []string{"10.0.0.0/8"}, nil)
	insertToken(t, s, "tok-present", "secret-token", nil)

	rec := doRequest(s, "POST", "/api/v1/packages/apt", map[string]string{"X-Real-IP": "10.0.0.5"})
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("status = %d, want 401", rec.Code)
	}

	wantOneDenial(t, s, audit.DenialTokenMissing, "10.0.0.5")
}

func TestMutationDenialTokenInvalid(t *testing.T) {
	s := newDenialServer(t, []string{"10.0.0.0/8"}, nil)
	insertToken(t, s, "tok-present", "secret-token", nil)

	rec := doRequest(s, "POST", "/api/v1/packages/apt", map[string]string{
		"X-Real-IP":     "10.0.0.5",
		"Authorization": "Bearer wrong-token",
	})
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("status = %d, want 401", rec.Code)
	}

	details := wantOneDenial(t, s, audit.DenialTokenInvalid, "10.0.0.5")
	prefix := details["hash_prefix"]
	if len(prefix) != 12 {
		t.Errorf("hash_prefix = %q, want 12 hex chars", prefix)
	}
	full := audit.HashToken("wrong-token", s.pepper)
	if !strings.HasPrefix(full, prefix) {
		t.Errorf("hash_prefix %q is not a prefix of the peppered hash", prefix)
	}
	assertNoSecret(t, s, "wrong-token", full)
}

func TestMutationDenialTokenExpired(t *testing.T) {
	s := newDenialServer(t, []string{"10.0.0.0/8"}, nil)
	expired := time.Now().Add(-time.Hour)
	insertToken(t, s, "tok-stale", "secret-token", &expired)

	rec := doRequest(s, "POST", "/api/v1/packages/apt", map[string]string{
		"X-Real-IP":     "10.0.0.5",
		"Authorization": "Bearer secret-token",
	})
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("status = %d, want 401", rec.Code)
	}

	details := wantOneDenial(t, s, audit.DenialTokenExpired, "10.0.0.5")
	if details["token_id"] != "tok-stale" {
		t.Errorf("token_id = %q, want tok-stale", details["token_id"])
	}
	assertNoSecret(t, s, "secret-token", audit.HashToken("secret-token", s.pepper))
}

// TestAdminReadDenialRecorded covers the gate the walk turned up: the
// admin-only read endpoints sit behind the mutation middleware, so a refused
// read of the audit trail was itself absent from the audit trail.
func TestAdminReadDenialRecorded(t *testing.T) {
	s := newDenialServer(t, []string{"127.0.0.0/8"}, nil)

	rec := doRequest(s, "GET", "/api/v1/audit", map[string]string{"X-Real-IP": "203.0.113.9"})
	if rec.Code != http.StatusForbidden {
		t.Fatalf("status = %d, want 403", rec.Code)
	}

	details := wantOneDenial(t, s, audit.DenialAdminOnly, "203.0.113.9")
	if details["path"] != "/api/v1/audit" || details["rule"] != "admin_permit_cidr" {
		t.Errorf("details = %v, want path /api/v1/audit and rule admin_permit_cidr", details)
	}
}

// TestTokenRouteDenialNamesTheAddressRule: a caller outside admin_permit_cidr
// is refused the token routes for its address, whatever it holds. The 403 and
// the audit row both name that rule, or the operator re-checks the user's
// scopes instead of widening the range.
func TestTokenRouteDenialNamesTheAddressRule(t *testing.T) {
	s := newDenialServer(t, []string{"127.0.0.0/8"}, nil)

	rec := doRequest(s, "GET", "/api/v1/tokens", map[string]string{"X-Real-IP": "203.0.113.9"})
	if rec.Code != http.StatusForbidden {
		t.Fatalf("status = %d, want 403", rec.Code)
	}
	if body := rec.Body.String(); !strings.Contains(body, "203.0.113.9 is outside admin_permit_cidr") {
		t.Errorf("body %q does not name the address and admin_permit_cidr", body)
	}
	if details := wantOneDenial(t, s, audit.DenialAdminOnly, "203.0.113.9"); details["rule"] != "admin_permit_cidr" {
		t.Errorf("details = %v, want rule admin_permit_cidr", details)
	}
}

// TestDenialFieldsAreCapped: the row is written before any handler has
// validated the request, so an unauthenticated caller must not choose how many
// bytes each 403 costs.
func TestDenialFieldsAreCapped(t *testing.T) {
	s := newDenialServer(t, []string{"127.0.0.0/8"}, nil)

	long := strings.Repeat("a", 4096)
	rec := doRequest(s, "DELETE", "/api/v1/packages/apt/"+long, map[string]string{
		"X-Real-IP":  "203.0.113.9",
		"User-Agent": long,
	})
	if rec.Code != http.StatusForbidden {
		t.Fatalf("status = %d, want 403", rec.Code)
	}

	row := denials(t, s)[0]
	for name, v := range map[string]string{
		"pkg_name":   row.PkgName,
		"user_agent": row.UserAgent,
		"details":    row.Details,
	} {
		if len(v) > 1024 {
			t.Errorf("%s is %d bytes, want capped", name, len(v))
		}
	}
}

// TestServeLifecycleRecorded pairs with the denial rows: a reader has to be
// able to tell "nobody was turned away" from "the server was not running".
func TestServeLifecycleRecorded(t *testing.T) {
	s := newDenialServer(t, []string{"127.0.0.0/8"}, nil)
	s.SetQuiet(true)

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- s.Start(ctx) }()

	waitFor(t, func() bool { return countEvents(t, s, audit.EventServeStart) == 1 })
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("Start returned %v", err)
		}
	case <-time.After(30 * time.Second):
		t.Fatal("server did not shut down")
	}
	waitFor(t, func() bool { return countEvents(t, s, audit.EventServeStop) == 1 })

	rows, err := s.auditDB.Query(context.Background(), audit.Filter{EventType: audit.EventServeStart})
	if err != nil {
		t.Fatalf("query: %v", err)
	}
	details := map[string]any{}
	if err := json.Unmarshal([]byte(rows[0].Details), &details); err != nil {
		t.Fatalf("details %q is not JSON: %v", rows[0].Details, err)
	}
	if addr, _ := details["addr"].(string); !strings.HasPrefix(addr, "127.0.0.1:") {
		t.Errorf("addr = %v, want the bound address", details["addr"])
	}
	if rows[0].Actor == "" {
		t.Error("actor is empty; the row cannot say who started the server")
	}
}

func insertToken(t *testing.T, s *Server, id, token string, expires *time.Time) {
	t.Helper()
	if err := s.auditDB.InsertToken(context.Background(), id, id,
		audit.HashToken(token, s.pepper), "", expires); err != nil {
		t.Fatalf("insert token: %v", err)
	}
}

// assertNoSecret fails if any column of any row carries the credential or its
// full hash. Every tool is a security tool, and an audit trail that leaks the
// token it rejected is worse than no row at all.
func assertNoSecret(t *testing.T, s *Server, token, fullHash string) {
	t.Helper()
	rows, err := s.auditDB.Query(context.Background(), audit.Filter{})
	if err != nil {
		t.Fatalf("query: %v", err)
	}
	for _, row := range rows {
		blob := strings.Join([]string{row.Details, row.Status, row.UserAgent,
			row.PkgName, row.PkgType, row.ClientIP, row.Actor}, "\x00")
		if strings.Contains(blob, token) {
			t.Errorf("row %d carries the bearer token", row.ID)
		}
		if strings.Contains(blob, fullHash) {
			t.Errorf("row %d carries the full token hash", row.ID)
		}
	}
}

func countEvents(t *testing.T, s *Server, ev audit.EventType) int64 {
	t.Helper()
	rows, err := s.auditDB.Query(context.Background(), audit.Filter{EventType: ev})
	if err != nil {
		t.Fatalf("query: %v", err)
	}
	return int64(len(rows))
}

func waitFor(t *testing.T, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("condition not met within 10s")
}

// TestDenialRecordedAfterClientHangsUp drives the context net/http cancels when
// a client closes the connection before reading the response. Firing a request
// and hanging up is ordinary scanner behavior, so a row written on the request
// context is missing exactly for the callers it exists to name. Every other
// test in this file drives a context that is never cancelled and passes either
// way (#106).
func TestDenialRecordedAfterClientHangsUp(t *testing.T) {
	s := newDenialServer(t, []string{"127.0.0.0/8"}, nil)

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	req := httptest.NewRequest("DELETE", "/api/v1/packages/apt/hello", nil).WithContext(ctx)
	req.RemoteAddr = "127.0.0.1:33333"
	req.Header.Set("X-Real-IP", "203.0.113.9")
	rec := httptest.NewRecorder()
	s.handler().ServeHTTP(rec, req)

	if rec.Code != http.StatusForbidden {
		t.Fatalf("status = %d, want 403", rec.Code)
	}
	wantOneDenial(t, s, audit.DenialIPNotPermitted, "203.0.113.9")
}

// TestFrozenDeleteDenialRecorded covers the one refusal-class 403 that lives in
// a handler rather than the middleware chain. Freeze is a protection control,
// so the row answers "who tried to remove a pinned artifact" (#107).
func TestFrozenDeleteDenialRecorded(t *testing.T) {
	s := newDenialServer(t, []string{"127.0.0.0/8"}, nil)
	if err := s.store.AddVersion(t.Context(), manifest.TypeApt, "hello", manifest.VersionEntry{
		Version: "1.0",
		Frozen:  true,
	}); err != nil {
		t.Fatalf("seed manifest: %v", err)
	}

	rec := doRequest(s, "DELETE", "/api/v1/packages/apt/hello", nil)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("status = %d, want 403 (%s)", rec.Code, rec.Body.String())
	}

	details := wantOneDenial(t, s, audit.DenialFrozenEntry, "127.0.0.1")
	if details["pkg_name"] != "hello" || details["pkg_type"] != "apt" {
		t.Errorf("details = %v, want the frozen entry named", details)
	}
	if inc := refusalIncident(t, rec.Header(), checkFrozen); details["incident"] != inc || bodyIncident(t, rec.Body.String(), checkFrozen) != inc {
		t.Errorf("the refusal's incident %s is not the row's %q", inc, details["incident"])
	}
	if row := denials(t, s)[0]; row.PkgType != "apt" || row.PkgName != "hello" {
		t.Errorf("pkg = %q/%q, want apt/hello", row.PkgType, row.PkgName)
	}
}

// TestVersionConstraintDenialsRecorded covers the two 403s a version constraint
// produces. They read as a broken client until a row names the constraint that
// refused (#104).
func TestVersionConstraintDenialsRecorded(t *testing.T) {
	for _, tc := range []struct {
		name       string
		pkgType    string
		pkgName    string
		entryVer   string
		path       string
		wantReqVer string
	}{
		{
			name: "gomod", pkgType: manifest.TypeGomod, pkgName: "example.com/mod",
			entryVer: "v1.2.0", path: "/go/example.com/mod/@v/v9.9.9.info", wantReqVer: "v9.9.9",
		},
		{
			name: "npm", pkgType: manifest.TypeNpm, pkgName: "leftpad",
			entryVer: "1.2.0", path: "/npm/leftpad/-/leftpad-9.9.9.tgz", wantReqVer: "9.9.9",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := newDenialServer(t, []string{"127.0.0.0/8"}, nil)
			if err := s.store.AddVersion(t.Context(), tc.pkgType, tc.pkgName, manifest.VersionEntry{
				Version:           tc.entryVer,
				VersionConstraint: manifest.ConstraintExact,
				Mode:              manifest.ModeProxy,
			}); err != nil {
				t.Fatalf("seed manifest: %v", err)
			}

			rec := doRequest(s, "GET", tc.path, nil)
			if rec.Code != http.StatusForbidden {
				t.Fatalf("status = %d, want 403 (%s)", rec.Code, rec.Body.String())
			}

			details := wantOneDenial(t, s, audit.DenialVersionConstraint, "127.0.0.1")
			if details["constraint"] != manifest.ConstraintExact || details["entry_version"] != tc.entryVer {
				t.Errorf("details = %v, want the constraint and the entry version", details)
			}
			if inc := refusalIncident(t, rec.Header(), checkConstraint); details["incident"] != inc || bodyIncident(t, rec.Body.String(), checkConstraint) != inc {
				t.Errorf("the refusal's incident %s is not the row's %q", inc, details["incident"])
			}
			row := denials(t, s)[0]
			if row.PkgType != tc.pkgType || row.PkgName != tc.pkgName {
				t.Errorf("pkg = %q/%q, want %q/%q", row.PkgType, row.PkgName, tc.pkgType, tc.pkgName)
			}
			if row.PkgVersion != tc.wantReqVer {
				t.Errorf("pkg_version = %q, want the refused version %q", row.PkgVersion, tc.wantReqVer)
			}
		})
	}
}

// TestServerAppliesAuditConfigToItsOwnHandle covers the split nobody could see
// from outside: newServer opened its *audit.DB and never called SetEventFilter
// or SetTimezone, so audit_events limited nothing the server wrote and timezone
// never reached GET /api/v1/audit. Only the CLI's handle was configured (#103).
func TestServerAppliesAuditConfigToItsOwnHandle(t *testing.T) {
	dir := t.TempDir()
	cfg := &config.Config{
		AptCodename:     "noble",
		LogDir:          dir,
		AuditDB:         filepath.Join(dir, "audit.db"),
		AdminPermitCIDR: []string{"127.0.0.0/8"},
		AllowPlaintext:  true,
		Timezone:        "America/New_York",
		AuditEvents:     []string{string(audit.EventServeFetch)},
	}
	s := newServer(cfg, manifest.NewLocalStore(t.TempDir()), nil, "127.0.0.1:0",
		slog.New(slog.NewTextHandler(io.Discard, nil)))
	if s.auditDB == nil {
		t.Fatal("audit DB not opened; the test would assert nothing")
	}
	t.Cleanup(func() { _ = s.auditDB.Close() })

	if loc := s.auditDB.DisplayLocation().String(); loc != "America/New_York" {
		t.Errorf("display timezone = %q, want America/New_York", loc)
	}
	if s.auditDB.ShouldRecord(audit.EventDenied) {
		t.Error("audit_events listing only serve_fetch still records denials")
	}

	// End to end: the filter has to reach the write, not just the handle.
	rec := doRequest(s, "DELETE", "/api/v1/packages/apt/hello", map[string]string{"X-Real-IP": "203.0.113.9"})
	if rec.Code != http.StatusForbidden {
		t.Fatalf("status = %d, want 403 — the filter must not change what the server answers", rec.Code)
	}
	if rows := denials(t, s); len(rows) != 0 {
		t.Errorf("denial rows = %d, want 0 — audit_events excluded the type (%+v)", len(rows), rows)
	}

	// The read-only guard is the other thing newServer does with this handle,
	// and it tested cfg.AuditSink rather than the sink the handle opened.
	// audit.newSink maps an empty Kind to sqlite, so a Config that leaves
	// audit_sink unset gets a sqlite sink the guard declined to check: Record
	// is a silent no-op on a read-only handle, and every denial, fetch and
	// lifecycle row would be dropped with nothing said. config.Load defaults
	// the key, so `bodega serve` never reached it; every hand-built Config
	// does, including newDenialServer above.
	t.Run("read-only handle", func(t *testing.T) {
		if os.Getuid() == 0 {
			t.Skip("root writes a 0444 file, so the handle would not be read-only")
		}
		for name, sink := range map[string]string{"unset": "", "explicit": audit.SinkSQLite} {
			t.Run(name, func(t *testing.T) {
				dir := t.TempDir()
				dbPath := filepath.Join(dir, "audit.db")
				// Opened once writable so the schema exists, then sealed: an
				// absent file would fail to open, which is the other guard.
				db, err := audit.Open(dbPath)
				if err != nil {
					t.Fatalf("seed audit db: %v", err)
				}
				if err := db.Close(); err != nil {
					t.Fatalf("close seed handle: %v", err)
				}
				if err := os.Chmod(dbPath, 0o444); err != nil {
					t.Fatalf("seal audit db: %v", err)
				}

				s := newServer(&config.Config{
					AptCodename:     "noble",
					LogDir:          dir,
					StoragePath:     dir,
					AuditDB:         dbPath,
					AuditSink:       sink,
					AdminPermitCIDR: []string{"127.0.0.0/8"},
					AllowPlaintext:  true,
				}, manifest.NewLocalStore(t.TempDir()), nil, "127.0.0.1:0",
					slog.New(slog.NewTextHandler(io.Discard, nil)))
				t.Cleanup(func() {
					if s.auditDB != nil {
						_ = s.auditDB.Close()
					}
				})

				if s.auditDB == nil || !s.auditDB.ReadOnly() {
					t.Fatal("handle is not read-only; the guard has nothing to fire on")
				}
				if s.auditErr == nil {
					t.Fatal("newServer accepted a read-only audit db: every denial, fetch and lifecycle row would be dropped with no error anywhere")
				}
				if !strings.Contains(s.auditErr.Error(), "not writable by this process") {
					t.Errorf("auditErr does not name the cause: %v", s.auditErr)
				}
			})
		}
	})
}

// TestDenialWritesAreBounded drives the one write path an anonymous caller
// controls. B16 landed the denial row as a synchronous insert, so N concurrent
// refusals were N goroutines contending for SQLite's single write lock, and the
// cost of refusing a request became the server's to pay. Measured on this tree
// before denialWriteSlots: 1280 refusals at 800/s against 6100/s serial, the
// slowest single 403 at 1.58s (DELETE) and 1.49s (GET). After: 8500/s, and the
// slowest 403 at 9-17ms.
//
// What this asserts is the invariant rather than the latency it produces: one
// slot in the channel, and every refusal still recorded after a flood. The
// clock is logged and never asserted. #253, #274 and #371 are three separate
// occasions where a wall-clock ceiling on this database failed on a loaded
// runner with the write path untouched, and the last of them defeated a
// ceiling calibrated in-process too: a serial pass measures per-write cost on
// an idle machine, while the concurrent worst case on a 2-core runner is
// dominated by 64 goroutines starving each other under -race. Measured, that
// ratio is 1.4x on an M-series laptop and 9.3x in CI, so no multiple of a
// serial pass separates a bounded run from an unbounded one everywhere.
//
// The cost of dropping the assertion is a regression that routes denials
// around recordDenialFor entirely, which cap() cannot see. Nothing proposes to
// do that, and a test that fails on a third of its runs catches less than one
// that fails on none.
//
// GET is here because DenyListMiddleware has no method guard: on an install
// with a non-empty deny_list, a deny-listed address floods the writer with
// reads. It reaches the writer through the same recordDenialFor funnel, so the
// bound covers it, and this asserts that rather than assuming it.
func TestDenialWritesAreBounded(t *testing.T) {
	const (
		workers = 64
		each    = 20
	)

	// The bound itself, asserted where a reader of the flood below would look
	// for it. Raising this capacity is the regression the flood used to catch
	// with a stopwatch.
	if c := cap(denialWriteSlots); c != 1 {
		t.Fatalf("cap(denialWriteSlots) = %d, want 1 — an anonymous caller's refusal is no longer serialized", c)
	}
	saved := denialWriteBudget
	denialWriteBudget = floodAuditBudget
	t.Cleanup(func() { denialWriteBudget = saved })

	for _, tc := range []struct {
		name     string
		method   string
		path     string
		denyList []string
	}{
		{name: "mutation", method: "DELETE", path: "/api/v1/packages/apt/hello"},
		{name: "read", method: "GET", path: "/apt/dists/noble/Release", denyList: []string{"203.0.113.0/24"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := newDenialServer(t, []string{"127.0.0.0/8"}, tc.denyList)
			h := s.handler()

			// Per-worker slots rather than a shared max under a mutex: the
			// lock would itself serialize the callers whose contention is the
			// thing being measured.
			worst := make([]time.Duration, workers)
			var wg sync.WaitGroup
			for w := range workers {
				wg.Add(1)
				go func(w int) {
					defer wg.Done()
					for range each {
						req := httptest.NewRequest(tc.method, tc.path, nil)
						req.RemoteAddr = "127.0.0.1:33333"
						req.Header.Set("X-Real-IP", "203.0.113.9")
						rec := httptest.NewRecorder()

						start := time.Now()
						h.ServeHTTP(rec, req)
						if d := time.Since(start); d > worst[w] {
							worst[w] = d
						}
						if rec.Code != http.StatusForbidden {
							t.Errorf("status = %d, want 403", rec.Code)
						}
					}
				}(w)
			}
			wg.Wait()

			var slowest time.Duration
			for _, d := range worst {
				slowest = max(slowest, d)
			}
			// The bound blocks; it must not drop. Count rather than Query:
			// Query caps at 1000 rows and would report loss that is paging.
			n, err := s.auditDB.Count(t.Context(), audit.Filter{EventType: audit.EventDenied})
			if err != nil {
				t.Fatalf("count denials: %v", err)
			}
			if n != workers*each {
				t.Errorf("denial rows = %d, want %d — the bound discarded refusals", n, workers*each)
			}
			t.Logf("%d refusals, slowest 403 %v", n, slowest.Round(time.Millisecond))
		})
	}
}

// wantDenialLost asserts the line recordDenialFor logs for a refusal whose row
// was not written, carrying the reason, the package, the client and cause.
func wantDenialLost(t *testing.T, logs, cause string) {
	t.Helper()
	var line string
	for _, l := range strings.Split(logs, "\n") {
		if strings.Contains(l, "audit write failed, denial not recorded") {
			line = l
			break
		}
	}
	if line == "" {
		t.Fatalf("no \"audit write failed, denial not recorded\" line; log:\n%s", logs)
	}
	for _, want := range []string{
		"level=ERROR",
		"status=" + audit.DenialIPNotPermitted,
		"pkg_type=apt",
		"pkg_name=hello",
		"client_ip=203.0.113.9",
		cause,
	} {
		if !strings.Contains(line, want) {
			t.Errorf("lost-denial line lacks %q: %s", want, line)
		}
	}
}

// TestDenialLostPastBudgetIsLogged holds the single denial write slot past the
// budget, as a flood ahead of this refusal would. The refusal still answers
// 403 and writes no row, and the row's loss is logged rather than silent:
// the race shard once counted 1,238 of 1,280 denial rows with nothing in the
// log to say where the other 42 went.
func TestDenialLostPastBudgetIsLogged(t *testing.T) {
	logs := &syncBuffer{}
	s := newDenialServerLogging(t, []string{"127.0.0.0/8"}, nil, slog.New(slog.NewTextHandler(logs, nil)))

	saved := denialWriteBudget
	denialWriteBudget = 50 * time.Millisecond
	t.Cleanup(func() { denialWriteBudget = saved })

	denialWriteSlots <- struct{}{}
	rec := doRequest(s, "DELETE", "/api/v1/packages/apt/hello", map[string]string{"X-Real-IP": "203.0.113.9"})
	<-denialWriteSlots

	if rec.Code != http.StatusForbidden {
		t.Fatalf("status = %d, want 403", rec.Code)
	}
	if rows := denials(t, s); len(rows) != 0 {
		t.Errorf("denial rows = %d, want 0: the slot was held past the budget", len(rows))
	}
	wantDenialLost(t, logs.String(), "deadline exceeded")
}

// TestDenialWriteErrorIsLogged makes the write itself fail by closing the
// audit database under the server. The refusal still answers 403, and the
// error the write returned is logged instead of discarded.
func TestDenialWriteErrorIsLogged(t *testing.T) {
	logs := &syncBuffer{}
	s := newDenialServerLogging(t, []string{"127.0.0.0/8"}, nil, slog.New(slog.NewTextHandler(logs, nil)))
	if err := s.auditDB.Close(); err != nil {
		t.Fatalf("close audit db: %v", err)
	}

	rec := doRequest(s, "DELETE", "/api/v1/packages/apt/hello", map[string]string{"X-Real-IP": "203.0.113.9"})
	if rec.Code != http.StatusForbidden {
		t.Fatalf("status = %d, want 403", rec.Code)
	}
	wantDenialLost(t, logs.String(), "closed")
}

// TestUsageDocNamesLostDenialLine holds the audit write path section of
// docs/usage.md to the line a lost denial row logs, beside the cache and fetch
// lines an operator already greps for.
func TestUsageDocNamesLostDenialLine(t *testing.T) {
	raw, err := os.ReadFile("../../docs/usage.md")
	if err != nil {
		t.Fatalf("read docs/usage.md: %v", err)
	}
	doc := string(raw)
	start := strings.Index(doc, "\n### Write path\n")
	if start < 0 {
		t.Fatal(`no "### Write path" section in docs/usage.md; the heading moved`)
	}
	section := doc[start+1:]
	if end := strings.Index(section[1:], "\n#"); end >= 0 {
		section = section[:end+1]
	}
	for _, want := range []string{
		"`audit write failed, serve_fetch not recorded`",
		"`audit write failed, denial not recorded`",
	} {
		if !strings.Contains(section, want) {
			t.Errorf("docs/usage.md write path section does not name %s", want)
		}
	}
}
