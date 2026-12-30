package server

import (
	"context"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ravinald/bodega/internal/audit"
	"github.com/ravinald/bodega/internal/config"
	"github.com/ravinald/bodega/internal/logging"
	"github.com/ravinald/bodega/internal/manifest"
	"github.com/ravinald/bodega/internal/storage"
)

//nolint:gosec // G101: test fixtures, not credentials.
const (
	sessReadToken  = "bodega_ak_session_reader"
	sessAdminToken = "bodega_ak_session_admin"
	sessSuperToken = "bodega_ak_session_super"
	sessInvToken   = "bodega_ak_session_inventory"
	sessOldToken   = "bodega_ak_session_expired"
	sessOrigin     = "https://bodega.example"
)

// newSessionServer builds a server whose admin_permit_cidr is 10.0.0.0/8, so
// a token is required there, holding a token per scope the tests need.
func newSessionServer(t *testing.T, logger *slog.Logger, edit func(*config.Config)) *Server {
	t.Helper()
	dir := t.TempDir()
	cfg := &config.Config{
		AptCodename:     "noble",
		LogDir:          dir,
		StoragePath:     dir,
		AuditDB:         filepath.Join(dir, "audit.db"),
		AdminPermitCIDR: []string{"10.0.0.0/8"},
		AllowPlaintext:  true,
	}
	if edit != nil {
		edit(cfg)
	}
	if logger == nil {
		logger = slog.New(slog.NewTextHandler(io.Discard, nil))
	}
	s := newServer(cfg, manifest.NewLocalStore(t.TempDir()), storage.NewSingle(storage.NewMemory()), "127.0.0.1:0", logger)
	if s.auditDB == nil {
		t.Fatal("server built without an audit db")
	}
	t.Cleanup(func() { _ = s.auditDB.Close() })
	s.pepper = invPepper
	ctx := context.Background()
	past := time.Now().Add(-time.Hour)
	for _, tk := range []struct {
		id, token, scope string
		exp              *time.Time
	}{
		{"reader", sessReadToken, "read", nil},
		{"admin", sessAdminToken, "read,admin", nil},
		{"super", sessSuperToken, "superadmin", nil},
		{"inv", sessInvToken, audit.ScopeInventory, nil},
		{"old", sessOldToken, "read", &past},
	} {
		if err := s.auditDB.InsertScopedToken(ctx, tk.id, tk.id, audit.HashToken(tk.token, invPepper), "", tk.scope, "test-operator", tk.exp); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := s.auditDB.AddIdentityBinding(ctx, audit.IdentityBinding{Kind: audit.BindToken, Key: "super", Identity: "ops"}); err != nil {
		t.Fatal(err)
	}
	_ = s.refreshIdentities(ctx)
	return s
}

// sessReq builds a request to path over https from remote, carrying the
// session cookie when one is given.
func sessReq(method, path, remote, cookie, body string) *http.Request {
	r := httptest.NewRequest(method, sessOrigin+path, strings.NewReader(body))
	r.RemoteAddr = remote
	if cookie != "" {
		r.AddCookie(&http.Cookie{Name: sessionCookieName, Value: cookie, Secure: true, HttpOnly: true, SameSite: http.SameSiteLaxMode})
	}
	return r
}

func serve(h http.Handler, r *http.Request) *httptest.ResponseRecorder {
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, r)
	return rec
}

// signIn posts token to the sign-in route and returns the session cookie's
// value and the decoded answer, "" when no session started.
func signIn(t *testing.T, h http.Handler, remote, token string) (string, sessionResponse, *httptest.ResponseRecorder) {
	t.Helper()
	body, _ := json.Marshal(map[string]string{"token": token})
	rec := serve(h, sessReq(http.MethodPost, authSessionPath, remote, "", string(body)))
	var out sessionResponse
	_ = json.Unmarshal(rec.Body.Bytes(), &out)
	for _, c := range rec.Result().Cookies() {
		if c.Name == sessionCookieName && c.Value != "" {
			return c.Value, out, rec
		}
	}
	return "", out, rec
}

func sessionState(t *testing.T, h http.Handler, cookie string) sessionResponse {
	t.Helper()
	rec := serve(h, sessReq(http.MethodGet, authSessionPath, outsideAddr, cookie, ""))
	if rec.Code != http.StatusOK {
		t.Fatalf("GET %s = %d %s", authSessionPath, rec.Code, rec.Body)
	}
	var out sessionResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	return out
}

func rawAuditDB(t *testing.T, s *Server) *sql.DB {
	t.Helper()
	db, err := sql.Open("sqlite", s.cfg.AuditDB+"?_pragma=busy_timeout(5000)")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	return db
}

// 7(a): a token starts a session from outside admin_permit_cidr; the cookie
// carries the attributes requirement 1 names and the store holds only its
// keyed hash. An inventory-only, an expired, a revoked and an unknown token
// start none.
func TestSessionSigninStartsSessionForToken(t *testing.T) {
	s := newSessionServer(t, nil, func(c *config.Config) { c.WebSessionTTL = "2h" })
	h := s.handler()

	id, out, rec := signIn(t, h, outsideAddr, sessReadToken)
	if rec.Code != http.StatusOK || id == "" {
		t.Fatalf("sign-in = %d %s, cookie %q; want 200 and a session", rec.Code, rec.Body, id)
	}
	if !out.Authenticated || out.TokenID != "reader" || out.Scopes != "read" || out.CSRF == "" || out.Method != audit.SessionMethodToken {
		t.Errorf("sign-in answer = %+v", out)
	}
	set := rec.Header().Get("Set-Cookie")
	for _, attr := range []string{sessionCookieName + "=", "Path=/", "HttpOnly", "Secure", "SameSite=Lax"} {
		if !strings.Contains(set, attr) {
			t.Errorf("Set-Cookie %q lacks %s", set, attr)
		}
	}
	if strings.Contains(strings.ToLower(set), "domain=") {
		t.Errorf("Set-Cookie %q names a Domain, which __Host- forbids", set)
	}
	if raw, err := decodeLen(id); err != nil || raw != 32 {
		t.Errorf("session id decodes to %d bytes (%v), want 32", raw, err)
	}
	exp, err := time.Parse(time.RFC3339, out.ExpiresAt)
	if left := time.Until(exp); err != nil || left > 2*time.Hour || left < 2*time.Hour-time.Minute {
		t.Errorf("expires_at = %q, want about 2h from now (web_session_ttl)", out.ExpiresAt)
	}

	var stored, method string
	if err := rawAuditDB(t, s).QueryRow("SELECT id_hash, method FROM web_sessions").Scan(&stored, &method); err != nil {
		t.Fatal(err)
	}
	if stored == id || stored != sessionIDHash(id, invPepper) || method != audit.SessionMethodToken {
		t.Errorf("stored id_hash %q method %q; want the peppered hash of the cookie and %q", stored, method, audit.SessionMethodToken)
	}
	if got := sessionState(t, h, id); !got.Authenticated || got.TokenID != "reader" || got.CSRF != out.CSRF {
		t.Errorf("GET with the cookie = %+v", got)
	}
	if got := sessionState(t, h, ""); got.Authenticated || got.TokenID != "" || got.CSRF != "" {
		t.Errorf("GET without a cookie = %+v, want authenticated false and nothing else", got)
	}

	if ok, err := s.auditDB.DeleteToken(context.Background(), "admin"); err != nil || !ok {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name, token string
		code        int
	}{
		{"inventory only", sessInvToken, http.StatusForbidden},
		{"expired", sessOldToken, http.StatusUnauthorized},
		{"revoked", sessAdminToken, http.StatusUnauthorized},
		{"unknown", "bodega_ak_nobody", http.StatusUnauthorized},
	} {
		id, _, rec := signIn(t, h, outsideAddr, tc.token)
		if rec.Code != tc.code || id != "" {
			t.Errorf("%s: sign-in = %d, cookie %q; want %d and none", tc.name, rec.Code, id, tc.code)
		}
	}
}

func decodeLen(id string) (int, error) {
	b, err := base64.RawURLEncoding.DecodeString(id)
	return len(b), err
}

// 7(b): a session reaches what its token reaches as a bearer credential, from
// inside and outside admin_permit_cidr, and nothing more.
func TestSessionReachesWhatItsTokenReaches(t *testing.T) {
	s := newSessionServer(t, nil, nil)
	h := s.handler()
	reader, _, _ := signIn(t, h, outsideAddr, sessReadToken)
	admin, _, _ := signIn(t, h, outsideAddr, sessAdminToken)
	if reader == "" || admin == "" {
		t.Fatal("sign-in started no session")
	}
	cases := []struct {
		name, path, remote, cookie, token string
		want                              int
	}{
		{"read token, read route, outside", "/api/v1/packages", outsideAddr, reader, sessReadToken, http.StatusOK},
		{"read token, admin route, inside", "/api/v1/config", adminAddr, reader, sessReadToken, http.StatusForbidden},
		{"admin token, admin route, inside", "/api/v1/config", adminAddr, admin, sessAdminToken, http.StatusOK},
		{"admin token, admin route, outside", "/api/v1/config", outsideAddr, admin, sessAdminToken, http.StatusForbidden},
	}
	for _, tc := range cases {
		byCookie := serve(h, sessReq(http.MethodGet, tc.path, tc.remote, tc.cookie, ""))
		bearer := sessReq(http.MethodGet, tc.path, tc.remote, "", "")
		bearer.Header.Set("Authorization", "Bearer "+tc.token)
		byBearer := serve(h, bearer)
		if byCookie.Code != tc.want || byBearer.Code != tc.want {
			t.Errorf("%s: session %d, bearer %d; want both %d (%s)", tc.name, byCookie.Code, byBearer.Code, tc.want, byCookie.Body)
		}
	}
	// The header decides when both arrive: a cookie for an admin token does
	// not lift a request whose bearer token holds read alone.
	both := sessReq(http.MethodGet, "/api/v1/config", adminAddr, admin, "")
	both.Header.Set("Authorization", "Bearer "+sessReadToken)
	if rec := serve(h, both); rec.Code != http.StatusForbidden {
		t.Errorf("admin cookie beside a read bearer token = %d, want 403: the header decides", rec.Code)
	}
}

// 7(c): revoking the token, passing the token's expiry or passing the
// session's own ends the session on the next request.
func TestSessionEndsWithTokenOrExpiry(t *testing.T) {
	s := newSessionServer(t, nil, nil)
	h := s.handler()
	db := rawAuditDB(t, s)
	ctx := context.Background()
	stillIn := func(cookie string) bool {
		t.Helper()
		return sessionState(t, h, cookie).Authenticated
	}

	revoked, _, _ := signIn(t, h, outsideAddr, sessReadToken)
	if !stillIn(revoked) {
		t.Fatal("fresh session not authenticated")
	}
	if ok, err := s.auditDB.DeleteToken(ctx, "reader"); err != nil || !ok {
		t.Fatal(err)
	}
	if stillIn(revoked) {
		t.Error("session survived its token's revocation")
	}

	tokenExpiry, _, _ := signIn(t, h, outsideAddr, sessAdminToken)
	if !stillIn(tokenExpiry) {
		t.Fatal("fresh session not authenticated")
	}
	if _, err := db.Exec("UPDATE api_tokens SET expires_at = ? WHERE id = 'admin'", time.Now().Add(-time.Second).UTC().Format(time.RFC3339)); err != nil {
		t.Fatal(err)
	}
	if stillIn(tokenExpiry) {
		t.Error("session survived its token's expiry")
	}

	own, _, _ := signIn(t, h, outsideAddr, sessSuperToken)
	if !stillIn(own) {
		t.Fatal("fresh session not authenticated")
	}
	if _, err := db.Exec("UPDATE web_sessions SET expires_at = ? WHERE id_hash = ?",
		time.Now().Add(-time.Second).UTC().Format(time.RFC3339Nano), sessionIDHash(own, invPepper)); err != nil {
		t.Fatal(err)
	}
	if stillIn(own) {
		t.Error("session survived its own expiry")
	}
}

// 7(d): a cookie-authorized mutation needs this server's Origin (or
// Sec-Fetch-Site: same-origin) and the issued CSRF value; a bearer request
// needs neither.
func TestSessionMutationNeedsCSRFAndOrigin(t *testing.T) {
	s := newSessionServer(t, nil, nil)
	h := s.handler()
	cookie, out, _ := signIn(t, h, outsideAddr, sessSuperToken)
	if cookie == "" {
		t.Fatal("no session")
	}
	n := 0
	mint := func(cookie, bearer string, hdr map[string]string) int {
		n++
		r := sessReq(http.MethodPost, "/api/v1/tokens", adminAddr, cookie,
			`{"label":"minted-`+strconv.Itoa(n)+`","scope":"read","expiry":"30d"}`)
		r.Header.Set("Content-Type", "application/json")
		if bearer != "" {
			r.Header.Set("Authorization", "Bearer "+bearer)
		}
		for k, v := range hdr {
			r.Header.Set(k, v)
		}
		return serve(h, r).Code
	}
	cases := []struct {
		name string
		hdr  map[string]string
		ok   bool
	}{
		{"no CSRF header", map[string]string{"Origin": sessOrigin}, false},
		{"wrong CSRF header", map[string]string{"Origin": sessOrigin, csrfHeader: "nope"}, false},
		{"foreign Origin", map[string]string{"Origin": "https://evil.example", csrfHeader: out.CSRF}, false},
		{"no Origin, cross-site", map[string]string{"Sec-Fetch-Site": "cross-site", csrfHeader: out.CSRF}, false},
		{"Origin and CSRF", map[string]string{"Origin": sessOrigin, csrfHeader: out.CSRF}, true},
		{"same-origin fetch and CSRF", map[string]string{"Sec-Fetch-Site": "same-origin", csrfHeader: out.CSRF}, true},
	}
	for _, tc := range cases {
		code := mint(cookie, "", tc.hdr)
		if tc.ok && (code < 200 || code > 299) || !tc.ok && code != http.StatusForbidden {
			t.Errorf("%s: cookie mutation = %d, want ok=%v", tc.name, code, tc.ok)
		}
		if !tc.ok {
			if code := mint("", sessSuperToken, tc.hdr); code < 200 || code > 299 {
				t.Errorf("%s: the same request with a bearer token = %d, want 2xx", tc.name, code)
			}
		}
	}
	// Sign-in itself refuses another site's page, so a hostile page cannot
	// sign this browser into a token its author holds.
	cross := sessReq(http.MethodPost, authSessionPath, outsideAddr, "", `{"token":"`+sessReadToken+`"}`)
	cross.Header.Set("Origin", "https://evil.example")
	if rec := serve(h, cross); rec.Code != http.StatusForbidden || rec.Header().Get("Set-Cookie") != "" {
		t.Errorf("sign-in from a foreign Origin = %d, Set-Cookie %q; want 403 and no cookie", rec.Code, rec.Header().Get("Set-Cookie"))
	}
	same := sessReq(http.MethodPost, authSessionPath, outsideAddr, "", `{"token":"`+sessReadToken+`"}`)
	same.Header.Set("Origin", sessOrigin)
	if rec := serve(h, same); rec.Code != http.StatusOK {
		t.Errorf("sign-in from this server's Origin = %d, want 200", rec.Code)
	}

	// The bound identity mints for a session exactly as for its bearer token.
	toks, err := s.auditDB.ListTokens(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	minted := 0
	for _, tk := range toks {
		if strings.HasPrefix(tk.Label, "minted-") {
			minted++
			if tk.CreatedBy != "ops" {
				t.Errorf("token %s created by %q, want the bound identity ops", tk.Label, tk.CreatedBy)
			}
		}
	}
	if minted != 6 {
		t.Errorf("%d tokens minted, want 6 (2 by session, 4 by bearer)", minted)
	}
	var rows int
	if err := rawAuditDB(t, s).QueryRow("SELECT COUNT(*) FROM events WHERE status = ?", audit.DenialSessionCSRF).Scan(&rows); err != nil {
		t.Fatal(err)
	}
	if rows != 4 {
		t.Errorf("%d session_csrf rows, want 4", rows)
	}
}

// A page a proxy publishes on an origin web_origins lists signs in and
// mutates as the page on public_url does. An origin that differs from the
// listed one in scheme, port or host is still another site's page.
func TestSessionWebOriginsCountAsOurs(t *testing.T) {
	const proxied = "https://admin.example"
	s := newSessionServer(t, nil, func(c *config.Config) {
		c.PublicURL = sessOrigin
		c.WebOrigins = []string{proxied}
	})
	h := s.handler()
	signinFrom := func(origin string) (string, int) {
		r := sessReq(http.MethodPost, authSessionPath, outsideAddr, "", `{"token":"`+sessSuperToken+`"}`)
		r.Header.Set("Origin", origin)
		rec := serve(h, r)
		for _, c := range rec.Result().Cookies() {
			if c.Name == sessionCookieName && c.Value != "" {
				return c.Value, rec.Code
			}
		}
		return "", rec.Code
	}
	for _, foreign := range []string{"http://admin.example", "https://admin.example:8443", "https://evil.admin.example", "https://evil.example"} {
		if cookie, code := signinFrom(foreign); code != http.StatusForbidden || cookie != "" {
			t.Errorf("sign-in from %s = %d, cookie %q; want 403 and no cookie", foreign, code, cookie)
		}
	}
	if _, code := signinFrom(sessOrigin); code != http.StatusOK {
		t.Errorf("sign-in from public_url = %d, want 200", code)
	}
	cookie, code := signinFrom("https://ADMIN.example:443")
	if code != http.StatusOK || cookie == "" {
		t.Fatalf("sign-in from the listed origin = %d, want 200 and a session", code)
	}
	csrf := sessionState(t, h, cookie).CSRF

	mintFrom := func(origin string) int {
		r := sessReq(http.MethodPost, "/api/v1/tokens", adminAddr, cookie, `{"label":"from-`+strings.TrimPrefix(origin, "https://")+`","scope":"read","expiry":"30d"}`)
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("Origin", origin)
		r.Header.Set(csrfHeader, csrf)
		return serve(h, r).Code
	}
	if code := mintFrom(proxied); code < 200 || code > 299 {
		t.Errorf("cookie mutation from the listed origin = %d, want 2xx", code)
	}
	if code := mintFrom("https://evil.example"); code != http.StatusForbidden {
		t.Errorf("cookie mutation from another site = %d, want 403", code)
	}
}

// A refusal for a foreign Origin names that origin and web_origins, in the
// response and in its audit row, so an operator publishing the page through
// a proxy on another origin can see which origin to list (#493).
func TestSessionForeignOriginRefusalNamesOrigin(t *testing.T) {
	const foreign = "https://admin.example.com"
	s := newSessionServer(t, nil, func(c *config.Config) { c.PublicURL = sessOrigin })
	h := s.handler()

	signin := sessReq(http.MethodPost, authSessionPath, outsideAddr, "", `{"token":"`+sessSuperToken+`"}`)
	signin.Header.Set("Origin", foreign)
	rec := serve(h, signin)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("sign-in from %s = %d, want 403", foreign, rec.Code)
	}
	if body := rec.Body.String(); !strings.Contains(body, "sign-in from "+foreign+" is refused") || !strings.Contains(body, "web_origins") {
		t.Errorf("sign-in refusal body %q names neither the origin nor web_origins", body)
	}

	cookie, _, ok := signIn(t, h, outsideAddr, sessSuperToken)
	if ok.Code != http.StatusOK {
		t.Fatalf("same-origin sign-in = %d, want 200", ok.Code)
	}
	csrf := sessionState(t, h, cookie).CSRF
	mint := sessReq(http.MethodPost, "/api/v1/tokens", adminAddr, cookie, `{"label":"from-proxy","scope":"read","expiry":"30d"}`)
	mint.Header.Set("Content-Type", "application/json")
	mint.Header.Set("Origin", foreign)
	mint.Header.Set(csrfHeader, csrf)
	rec = serve(h, mint)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("cookie mutation from %s = %d, want 403", foreign, rec.Code)
	}
	if body := rec.Body.String(); !strings.Contains(body, foreign) || !strings.Contains(body, "web_origins") {
		t.Errorf("mutation refusal body %q names neither the origin nor web_origins", body)
	}

	events, err := s.auditDB.Query(context.Background(), audit.Filter{Limit: 1000})
	if err != nil {
		t.Fatal(err)
	}
	var signinRow, mutationRow bool
	for _, e := range events {
		var d map[string]string
		_ = json.Unmarshal([]byte(e.Details), &d)
		switch {
		case e.Status == audit.DenialSessionRefused && d["reason"] == signinReasonCrossOrigin:
			signinRow = true
			if d["origin"] != foreign {
				t.Errorf("session_refused row details %v, want origin %q", d, foreign)
			}
		case e.Status == audit.DenialSessionCSRF:
			mutationRow = true
			if d["origin"] != foreign {
				t.Errorf("denied mutation row details %v, want origin %q", d, foreign)
			}
		}
	}
	if !signinRow || !mutationRow {
		t.Errorf("rows: cross_origin sign-in %v, refused mutation %v; want both", signinRow, mutationRow)
	}
}

// TestDocsDescribeWebOrigins holds the threat model and the Web sign-in
// section of usage.md to what web_origins does: a listed origin is trusted
// for sign-in and every cookie mutation, only https (or loopback http) may be
// listed, and an OIDC sign-in started on the proxy finds no flow at
// public_url's callback, so it must start on public_url.
func TestDocsDescribeWebOrigins(t *testing.T) {
	read := func(path string) string {
		raw, err := os.ReadFile(path)
		if err != nil {
			t.Fatalf("read %s: %v", path, err)
		}
		return string(raw)
	}
	threat := read("../../docs/threat-model.md")
	_, cross, ok := strings.Cut(threat, "- _Cross-site requests._")
	if !ok {
		t.Fatal("threat-model.md has no cross-site requests paragraph")
	}
	cross, _, _ = strings.Cut(cross, "\n- _")
	for _, want := range []string{
		"`public_url` or an entry of `web_origins`",
		"trusted as this server's page for sign-in and every cookie mutation",
		"only `https` origins, or `http` on a loopback host, may be listed",
	} {
		if !strings.Contains(cross, want) && !strings.Contains(docProse(cross), want) {
			t.Errorf("the cross-site paragraph of threat-model.md does not say %q", want)
		}
	}
	_, signin, ok := strings.Cut(read("../../docs/usage.md"), "\n### Web sign-in")
	if !ok {
		t.Fatal("usage.md has no Web sign-in section")
	}
	signin, _, _ = strings.Cut(signin, "\n### ")
	for _, want := range []string{
		"An entry must be `https`; `http` is accepted only for a loopback host",
		"list it in web_origins if you publish the page there",
		"`details.origin`",
		"A **sign in with** button on a proxy with a different host returns to `public_url`'s callback without the host-only login-flow cookie, so the callback refuses the flow with `no_flow` and starts no session.",
		"OIDC sign-in must start on `public_url`, and the session it starts belongs to that host and does not sign the browser in on the proxy.",
		"Token sign-in is the supported path on the proxy.",
	} {
		if !strings.Contains(signin, want) {
			t.Errorf("the Web sign-in section of usage.md does not say %q", want)
		}
	}
	for _, stale := range []string{"so the session it starts belongs to `public_url`'s origin"} {
		if strings.Contains(signin, stale) {
			t.Errorf("the Web sign-in section of usage.md still promises %q", stale)
		}
	}
}

// 7(e): ten refused sign-ins from one address in ten minutes, and the
// eleventh attempt is answered 429 with Retry-After, even with a good token.
// Another address is unaffected.
func TestSessionSigninRateLimited(t *testing.T) {
	s := newSessionServer(t, nil, nil)
	h := s.handler()
	for i := range signinFailureLimit {
		if _, _, rec := signIn(t, h, outsideAddr, "bodega_ak_guess_"+strconv.Itoa(i)); rec.Code != http.StatusUnauthorized {
			t.Fatalf("guess %d = %d, want 401", i+1, rec.Code)
		}
	}
	id, _, rec := signIn(t, h, outsideAddr, sessReadToken)
	if rec.Code != http.StatusTooManyRequests || id != "" {
		t.Fatalf("11th attempt = %d, cookie %q; want 429 and no session", rec.Code, id)
	}
	if secs, err := strconv.Atoi(rec.Header().Get("Retry-After")); err != nil || secs <= 0 || secs > int(signinFailureWindow/time.Second) {
		t.Errorf("Retry-After = %q, want seconds within the window", rec.Header().Get("Retry-After"))
	}
	if id, _, rec := signIn(t, h, "198.51.100.8:40000", sessReadToken); rec.Code != http.StatusOK || id == "" {
		t.Errorf("another address = %d, want 200", rec.Code)
	}

	var l signinLimiter
	now := time.Now()
	for range signinFailureLimit {
		l.fail("192.0.2.1", now)
	}
	if l.retryAfter("192.0.2.1", now.Add(signinFailureWindow)) != 0 {
		t.Error("the limit outlived its window")
	}
}

// 7(f): sign-in, a refused sign-in and sign-out each write one row naming the
// method, the token id and the address; neither the pasted token nor the
// session id reaches a row or a log line at trace level; and the session
// cookie is not forwarded to an upstream.
func TestSessionAuditRowsAndNoLeak(t *testing.T) {
	allowLoopbackUpstream(t)
	var mu sync.Mutex
	var upstreamCookies []string
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		upstreamCookies = append(upstreamCookies, r.Header.Get("Cookie"))
		mu.Unlock()
		w.Header().Set("Content-Type", "text/plain")
		_, _ = io.WriteString(w, `{"name":"anyhow","vers":"1.0.0","cksum":"x","deps":[],"yanked":false,"features":{}}`+"\n")
	}))
	t.Cleanup(up.Close)

	logs := &syncBuffer{}
	logger := slog.New(slog.NewTextHandler(logs, &slog.HandlerOptions{Level: logging.LevelTrace}))
	s := newSessionServer(t, logger, func(c *config.Config) {
		c.CargoUpstream = up.URL
		c.ProxyCacheEnabled = true
		c.SpoolDir = filepath.Join(c.StoragePath, "spool")
	})
	h := s.handler()

	cookie, out, _ := signIn(t, h, outsideAddr, sessReadToken)
	if cookie == "" {
		t.Fatal("no session")
	}
	if _, _, rec := signIn(t, h, outsideAddr, sessInvToken); rec.Code != http.StatusForbidden {
		t.Fatalf("inventory sign-in = %d", rec.Code)
	}
	proxied := sessReq(http.MethodGet, "/cargo/an/yh/anyhow", "127.0.0.1:40000", cookie, "")
	if rec := serve(h, proxied); rec.Code != http.StatusOK {
		t.Fatalf("proxied GET with the session cookie = %d %s", rec.Code, rec.Body)
	}
	out2 := sessReq(http.MethodDelete, authSessionPath, outsideAddr, cookie, "")
	out2.Header.Set("Origin", sessOrigin)
	out2.Header.Set(csrfHeader, out.CSRF)
	rec := serve(h, out2)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Header().Get("Set-Cookie"), "Max-Age=0") {
		t.Fatalf("sign-out = %d, Set-Cookie %q; want 200 clearing the cookie", rec.Code, rec.Header().Get("Set-Cookie"))
	}
	if sessionState(t, h, cookie).Authenticated {
		t.Error("session survived sign-out")
	}
	if probe := serve(h, func() *http.Request {
		r := sessReq(http.MethodGet, "/api/v1/packages", outsideAddr, "", "")
		r.Header.Set("Authorization", "Bearer "+sessReadToken)
		return r
	}()); probe.Code != http.StatusOK {
		t.Errorf("token after sign-out = %d, want 200: sign-out leaves the token valid", probe.Code)
	}

	mu.Lock()
	if len(upstreamCookies) == 0 {
		t.Error("the upstream saw no request; the test proved nothing")
	}
	for _, c := range upstreamCookies {
		if c != "" {
			t.Errorf("upstream received Cookie %q", c)
		}
	}
	mu.Unlock()

	events, err := s.auditDB.Query(context.Background(), audit.Filter{Limit: 1000})
	if err != nil {
		t.Fatal(err)
	}
	var created, refused, deleted int
	var all strings.Builder
	for _, e := range events {
		blob, _ := json.Marshal(e)
		all.Write(blob)
		if e.PkgType == "session" || e.Status == audit.DenialSessionRefused {
			var d map[string]string
			_ = json.Unmarshal([]byte(e.Details), &d)
			if d["session_method"] != audit.SessionMethodToken || e.ClientIP != "198.51.100.7" {
				t.Errorf("session row %+v lacks the method or the address", e)
			}
			switch {
			case e.EventType == audit.EventCreate && e.PkgName == "reader" && d["token_id"] == "reader":
				created++
			case e.EventType == audit.EventDelete && e.PkgName == "reader" && d["token_id"] == "reader":
				deleted++
			case e.Status == audit.DenialSessionRefused && d["token_id"] == "inv" && d["reason"] == signinReasonInventoryOnly:
				refused++
			}
		}
	}
	if created != 1 || refused != 1 || deleted != 1 {
		t.Errorf("rows: %d sign-in, %d refused, %d sign-out; want one each", created, refused, deleted)
	}
	if !strings.Contains(logs.String(), "web session started") {
		t.Fatal("the log captured nothing from the server; the leak check would prove nothing")
	}
	for name, secret := range map[string]string{"pasted token": sessReadToken, "refused token": sessInvToken, "session id": cookie} {
		if strings.Contains(all.String(), secret) {
			t.Errorf("the %s appears in an audit row", name)
		}
		if strings.Contains(logs.String(), secret) {
			t.Errorf("the %s appears in the log", name)
		}
	}
}

// 7(g): sign-in over plain HTTP is refused from a non-loopback address, naming
// TLS and public_url; loopback over http, and an https public_url behind a
// proxy, sign in.
func TestSessionSigninRefusedOverPlaintext(t *testing.T) {
	s := newSessionServer(t, nil, nil)
	h := s.handler()
	post := func(target, remote string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(http.MethodPost, target, strings.NewReader(`{"token":"`+sessReadToken+`"}`))
		r.RemoteAddr = remote
		return serve(h, r)
	}
	rec := post("http://bodega.example"+authSessionPath, outsideAddr)
	if rec.Code != http.StatusForbidden || rec.Header().Get("Set-Cookie") != "" {
		t.Fatalf("plain HTTP from %s = %d, Set-Cookie %q; want 403 and no cookie", outsideAddr, rec.Code, rec.Header().Get("Set-Cookie"))
	}
	for _, want := range []string{"TLS", "public_url"} {
		if !strings.Contains(rec.Body.String(), want) {
			t.Errorf("refusal %q does not name %s", rec.Body, want)
		}
	}
	if rec := post("http://127.0.0.1:8080"+authSessionPath, "127.0.0.1:40000"); rec.Code != http.StatusOK {
		t.Errorf("plain HTTP from loopback = %d %s, want 200", rec.Code, rec.Body)
	}

	proxied := newSessionServer(t, nil, func(c *config.Config) {
		c.PublicURL = "https://bodega.example"
		c.TrustedProxies = []string{"10.1.2.3/32"}
	})
	r := httptest.NewRequest(http.MethodPost, "http://bodega.example"+authSessionPath, strings.NewReader(`{"token":"`+sessReadToken+`"}`))
	r.RemoteAddr = "10.1.2.3:4567"
	r.Header.Set("X-Forwarded-Proto", "https")
	r.Header.Set("X-Real-IP", "198.51.100.7")
	if rec := serve(proxied.handler(), r); rec.Code != http.StatusOK {
		t.Errorf("behind a trusted proxy reporting https = %d %s, want 200", rec.Code, rec.Body)
	}
}

// sessionPageProbe drives the page's sign-in control against a canned
// /api/v1/auth/session: signed out, a refused token, a token signed in
// through the field, the page as the reload that follows draws it, signed
// out again. It prints each state, the reloads and every request made.
const sessionPageProbe = `
const __calls = [];
const __session = {authenticated: true, token_id: 'tok123', scopes: 'read,admin', expires_at: '2026-12-04T23:00:00Z', csrf: 'c5rf'};
let __signedIn = false;
globalThis.fetch = async (url, opts) => {
  opts = opts || {};
  const method = opts.method || 'GET';
  __calls.push({url, method, headers: opts.headers || {}, body: opts.body || ''});
  if (url === '/api/v1/auth/session' && method === 'POST') {
    if (opts.body.includes('bodega_ak_refused')) {
      return {ok: false, status: 401, json: async () => ({authenticated: false, error: 'token refused'})};
    }
    __signedIn = true;
    return {ok: true, status: 200, json: async () => __session};
  }
  if (url === '/api/v1/auth/session' && method === 'DELETE') __signedIn = false;
  if (url === '/api/v1/auth/session') return {ok: true, status: 200, json: async () => (__signedIn ? __session : {authenticated: false})};
  return {ok: false, status: 404, json: async () => null};
};
const __describe = el => (el.childNodes || []).map(c => ({tag: c.tagName, type: c.type || '', text: c.textContent || '', kids: __describe(c)}));
(async () => {
  await loadAuthState();
  const signedOut = __describe(document.getElementById('session-bar'));
  document.getElementById('session-token').value = 'bodega_ak_refused';
  await authSignIn({preventDefault() {}});
  const refused = __describe(document.getElementById('session-bar'));
  const refusedField = document.getElementById('session-token').value;
  const refusedReloads = location.reloads;
  document.getElementById('session-token').value = 'bodega_ak_pasted';
  await authSignIn({preventDefault() {}});
  const reloads = location.reloads;
  const pastedField = document.getElementById('session-token').value;
  await loadAuthState();
  const signedIn = __describe(document.getElementById('session-bar'));
  await authSignOut();
  const after = __describe(document.getElementById('session-bar'));
  console.log(JSON.stringify({signedOut, refused, refusedField, refusedReloads, reloads, pastedField, signedIn, after, calls: __calls}));
})().catch(e => { console.error(e); process.exit(1); });
`

// Requirement 6: the page offers a token field signed out, shows the token id
// and scopes with a sign-out control signed in, and its only requests that
// change server state are the sign-in and sign-out themselves.
func TestWebPageSignInControl(t *testing.T) {
	type node struct {
		Tag, Type, Text string
		Kids            []node
	}
	var got struct {
		SignedOut, Refused, SignedIn, After []node
		RefusedField, PastedField           string
		RefusedReloads, Reloads             int
		Calls                               []struct {
			URL, Method, Body string
			Headers           map[string]string
		}
	}
	if err := json.Unmarshal(runScript(t, sessionPageProbe), &got); err != nil {
		t.Fatal(err)
	}
	var flat func([]node) string
	flat = func(ns []node) string {
		var b strings.Builder
		for _, n := range ns {
			b.WriteString("<" + n.Tag + " " + n.Type + ">" + n.Text + flat(n.Kids))
		}
		return b.String()
	}
	out, in, after := flat(got.SignedOut), flat(got.SignedIn), flat(got.After)
	refused := flat(got.Refused)
	if got.RefusedReloads != 0 || got.RefusedField != "" || !strings.Contains(refused, "token refused") || !strings.Contains(refused, "<input password>") {
		t.Errorf("a refused sign-in reloaded %d times, left %q in the field, and drew %q; want no reload, an empty field and the error beside it",
			got.RefusedReloads, got.RefusedField, refused)
	}
	if got.Reloads != 1 || got.PastedField != "" {
		t.Errorf("a successful sign-in reloaded the page %d times and left %q in the field; want one reload and an empty field", got.Reloads, got.PastedField)
	}
	if !strings.Contains(out, "<input password>") || !strings.Contains(out, "sign in") || strings.Contains(out, "sign out") {
		t.Errorf("signed out, the control is %q; want a password field and a sign-in button", out)
	}
	if !strings.Contains(in, "tok123") || !strings.Contains(in, "read,admin") || !strings.Contains(in, "sign out") || strings.Contains(in, "<input") {
		t.Errorf("signed in, the control is %q; want the token id, its scopes and sign out", in)
	}
	if after != out {
		t.Errorf("after sign-out the control is %q, want the signed-out %q", after, out)
	}
	var post, del bool
	for _, c := range got.Calls {
		switch {
		case c.Method == http.MethodGet:
		case c.Method == http.MethodPost && c.URL == authSessionPath:
			post = post || strings.Contains(c.Body, `"token":"bodega_ak_pasted"`) && c.Headers["Content-Type"] == "application/json"
		case c.Method == http.MethodDelete && c.URL == authSessionPath:
			del = c.Headers[csrfHeader] == "c5rf"
		default:
			t.Errorf("the control made %s %s", c.Method, c.URL)
		}
	}
	if !post || !del {
		t.Errorf("sign-in posted the token as JSON: %v; sign-out sent the CSRF value: %v (%+v)", post, del, got.Calls)
	}

	// Nothing else on the page names a method: every other fetch is a GET.
	src := webIndex(t)

	// The reload draws every view, so the sign-in redraws none of them itself.
	start := strings.Index(src, "async function authSignIn(")
	end := strings.Index(src[start:], "\n}\n")
	if start < 0 || end < 0 {
		t.Fatal("index.html: authSignIn not found")
	}
	for _, redraw := range []string{"showStats(", "openHostLink(", "reloadCatalog(", "render("} {
		if strings.Contains(src[start:start+end], redraw) {
			t.Errorf("authSignIn still calls %s after the reload made it redundant", redraw)
		}
	}
	if strings.Contains(src, "function reloadCatalog(") || strings.Contains(src, "catalogGen") {
		t.Error("reloadCatalog and its generation counter outlived their only caller, the sign-in")
	}
	if n := strings.Count(src, "method:"); n != 2 {
		t.Errorf("index.html names a request method %d times, want 2 (sign-in and sign-out)", n)
	}
}

// inventoryPageProbe loads the page signed out, signed in without admin or
// signed in with admin (HARNESS_AUTH), under the hash HARNESS_HASH, then opens
// the hosts view, a version's detail and the dashboard's Vulnerabilities
// table directly. It reports what the pane and the navigation show and every
// URL the page requested.
// HARNESS_CIDR=1 answers every inventory read with the admin_permit_cidr 403.
const inventoryPageProbe = `
const __calls = [];
const __mode = process.env.HARNESS_AUTH;
const __ok = body => ({ok: true, status: 200, json: async () => body, text: async () => JSON.stringify(body)});
globalThis.fetch = async (url) => {
  __calls.push(url);
  if (url === '/api/v1/auth/session') {
    if (__mode === 'out') return __ok({authenticated: false});
    return __ok({authenticated: true, token_id: 't1', scopes: __mode === 'admin' ? 'read,write:npm,admin' : 'read,write:npm', csrf: 'c'});
  }
  if (url.startsWith('/api/v1/inventory')) {
    if (process.env.HARNESS_CIDR === '1') {
      return {ok: false, status: 403, json: async () => null,
        text: async () => 'Forbidden: 198.51.100.7 is outside admin_permit_cidr, which every admin read requires whatever the credential; on the bodega host, bodega acl admin add {cidr} admits it'};
    }
    if (url === '/api/v1/inventory') return __ok([
      {identity: 'web-01', alert: true, counts: {unknown: 2, served: 3}, sources: [{instance: 'cdx', last_report: '2026-12-04T10:00:00Z', stale: true}]},
      {identity: 'db-02', alert: false, counts: {served: 1}, sources: [{instance: 'cdx', last_report: '2026-12-04T11:00:00Z', stale: false}]}]);
    if (url.startsWith('/api/v1/inventory/by-package/apt/openssl')) return __ok([
      {identity: 'web-01', ecosystem: 'apt', name: 'openssl', version: '3.0.13', source: 'cdx', report_id: 7, reported_at: '2026-12-04T10:00:00Z'}]);
    if (url === '/api/v1/inventory/web-01') return __ok({identity: 'web-01', counts: {unknown: 1, served: 1}, disagreements: [],
      sources: [{instance: 'cdx', mode: 'push', interval: '1h0m0s', last_report: '2026-12-04T10:00:00Z', report_id: 7, stale: false}],
      components: [{ecosystem: 'apt', name: 'adduser', version: '3.137', class: 'unknown', sources: ['cdx'], reason: 'r1'},
                   {ecosystem: 'apt', name: 'openssl', version: '3.0.13', class: 'served', sources: ['cdx'], reason: 'r2'}]});
  }
  if (url === '/api/v1/advisories/installed') return __ok({hosts: 7, advisories: [{id: 'UBUNTU-CVE-2026-1', installed: 7}]});
  if (url.startsWith('/api/v1/advisories')) return __ok({flagged_versions: 1, captures: 2, hosts: 2, total: 1,
    advisories: [{id: 'UBUNTU-CVE-2026-1', priority: 'high', captures: 2, hosts: 2, versions: 1, packages: ['openssl']}]});
  if (url.startsWith('/api/v1/packages')) return __ok({apt: [{name: 'openssl', type: 'apt', versions: [
    {version: '3.0.13', metadata: {'vetting.osv.vulns': 'UBUNTU-CVE-2026-1'}}]}]});
  if (url.startsWith('/api/v1/status')) return __ok({entry_count: {apt: 1}});
  return {ok: false, status: 404, json: async () => null, text: async () => ''};
};
const __d = document.getElementById('detail');
const __hosts = document.createElement('div');
__d.querySelector = s => s === '.inventory-hosts' ? __hosts : null;
const __tick = async () => { for (let i = 0; i < 5; i++) await new Promise(setImmediate); };
(async () => {
  await init();
  await __tick();
  const deep = __d.textContent + __d._html;
  const nav = document.getElementById('admin-nav').childNodes.map(n => n.textContent);
  const signIn = document.getElementById('session-bar').childNodes.some(n => (n.childNodes || []).some(k => k.type === 'password'));
  await showInventoryHosts();
  const hosts = __d.textContent + __d._html;
  showDetail('apt', {name: 'openssl', type: 'apt', version: '3.0.13', metadata: {'vetting.osv.vulns': 'UBUNTU-CVE-2026-1'}});
  await __tick();
  const fleet = await fleetSection();
  console.log(JSON.stringify({deep, nav, signIn, hosts, running: __hosts._html, fleet, calls: __calls}));
})().catch(e => { console.error(e); process.exit(1); });
`

// Requirements 3 and 4, against the page's own script: signed out or signed
// in without admin, the page sends no request under /api/v1/inventory, shows
// no navigation to the host views, and a deep link to one shows the sign-in
// control and nothing about the host. Signed in with admin, it shows the
// hosts, a host's report with the flagged component first and a version's
// hosts, and a refusal for the address names admin_permit_cidr.
func TestWebPageHostViewsOnlyForAdmin(t *testing.T) {
	type result struct {
		Deep, Hosts, Running, Fleet string
		Nav                         []string
		SignIn                      bool
		Calls                       []string
	}
	run := func(t *testing.T, auth, cidr string) result {
		t.Helper()
		var got result
		out := runScript(t, inventoryPageProbe, "HARNESS_AUTH="+auth, "HARNESS_CIDR="+cidr, "HARNESS_HASH=#host%3Aweb-01")
		if err := json.Unmarshal(out, &got); err != nil {
			t.Fatalf("decode %q: %v", out, err)
		}
		return got
	}
	for _, auth := range []string{"out", "read"} {
		t.Run("signed "+auth, func(t *testing.T) {
			got := run(t, auth, "")
			for _, u := range got.Calls {
				if strings.HasPrefix(u, "/api/v1/inventory") || strings.HasPrefix(u, "/api/v1/advisories/installed") {
					t.Errorf("the page requested %s", u)
				}
			}
			if strings.Contains(got.Fleet, "Installed") || !strings.Contains(got.Fleet, "<td>2</td>") {
				t.Errorf("Vulnerabilities table = %.600s, want the 2 captures and no Installed column", got.Fleet)
			}
			if len(got.Nav) != 0 {
				t.Errorf("navigation offers %v", got.Nav)
			}
			for what, text := range map[string]string{"deep link": got.Deep, "hosts view": got.Hosts, "version detail": got.Running} {
				if strings.Contains(text, "web-01") || strings.Contains(text, "db-02") {
					t.Errorf("%s names a host: %.300s", what, text)
				}
			}
			if !strings.Contains(got.Deep, "Sign in with a token holding admin") {
				t.Errorf("deep link shows %q, want the sign-in note", got.Deep)
			}
			if auth == "out" && !got.SignIn {
				t.Error("deep link signed out: no sign-in field")
			}
		})
	}
	t.Run("signed in with admin", func(t *testing.T) {
		got := run(t, "admin", "")
		if len(got.Nav) != 1 || got.Nav[0] != "Hosts" {
			t.Errorf("navigation = %v, want Hosts", got.Nav)
		}
		if i, j := strings.Index(got.Deep, "openssl"), strings.Index(got.Deep, "adduser"); !strings.Contains(got.Deep, "web-01") || i < 0 || j < 0 || i > j {
			t.Errorf("host report should name web-01 and put openssl, which carries an advisory, first: %.600s", got.Deep)
		}
		for _, want := range []string{"web-01", "db-02", "cdx", "2026-12-04T10:00:00Z", `class="flag"`, "2 unknown, 3 served"} {
			if !strings.Contains(got.Hosts, want) {
				t.Errorf("hosts view lacks %q: %.600s", want, got.Hosts)
			}
		}
		if !strings.Contains(got.Running, "Hosts running this version") || !strings.Contains(got.Running, "web-01") {
			t.Errorf("version detail hosts = %.300s", got.Running)
		}
		var byPackage bool
		for _, u := range got.Calls {
			byPackage = byPackage || u == "/api/v1/inventory/by-package/apt/openssl?version=3.0.13"
		}
		if !byPackage {
			t.Errorf("no by-package request with the version: %v", got.Calls)
		}
		if !strings.Contains(got.Fleet, "<th>Installed</th>") || !strings.Contains(got.Fleet, ">7</a>") || !strings.Contains(got.Fleet, "<td>2</td>") {
			t.Errorf("Vulnerabilities table = %.600s, want 2 captures and an Installed column of 7", got.Fleet)
		}
	})
	t.Run("admin from outside admin_permit_cidr", func(t *testing.T) {
		got := run(t, "admin", "1")
		for what, text := range map[string]string{"deep link": got.Deep, "hosts view": got.Hosts, "version detail": got.Running} {
			if !strings.Contains(text, "outside admin_permit_cidr") || strings.Contains(strings.ToLower(text), "sign-in failed") {
				t.Errorf("%s = %.300s, want the admin_permit_cidr refusal", what, text)
			}
			if !strings.Contains(text, "bodega acl admin add {cidr}") {
				t.Errorf("%s = %.300s, want the refusal to name bodega acl admin add", what, text)
			}
		}
	})
}

// signInLinkProbe opens the page signed out under HARNESS_HASH, signs in with
// an admin token through the field, then runs init() again as the reload the
// sign-in asks for would. It prints the pane before and after and the reloads.
const signInLinkProbe = `
let __signedIn = false;
const __ok = body => ({ok: true, status: 200, json: async () => body, text: async () => JSON.stringify(body)});
const __admin = {authenticated: true, token_id: 't1', scopes: 'read,admin', csrf: 'c'};
globalThis.fetch = async (url, opts) => {
  const method = (opts && opts.method) || 'GET';
  if (url === '/api/v1/auth/session' && method === 'POST') { __signedIn = true; return __ok(__admin); }
  if (url === '/api/v1/auth/session') return __ok(__signedIn ? __admin : {authenticated: false});
  if (url === '/api/v1/inventory') return __ok([
    {identity: 'web-01', alert: false, counts: {served: 1}, sources: [{instance: 'cdx', last_report: '2026-12-04T10:00:00Z', stale: false}]}]);
  if (url === '/api/v1/inventory/web-01') return __ok({identity: 'web-01', counts: {served: 1}, disagreements: [],
    sources: [{instance: 'cdx', mode: 'push', interval: '1h0m0s', last_report: '2026-12-04T10:00:00Z', report_id: 7, stale: false}],
    components: [{ecosystem: 'apt', name: 'openssl', version: '3.0.13', class: 'served', sources: ['cdx'], reason: 'r'}]});
  if (url.startsWith('/api/v1/packages')) return __ok({apt: [{name: 'openssl', type: 'apt', versions: [
    {version: '3.0.13', metadata: __signedIn ? {_origin: 'web-01'} : {}}]}]});
  if (url.startsWith('/api/v1/status')) return __ok({entry_count: {apt: 1}});
  return {ok: false, status: 404, json: async () => null, text: async () => ''};
};
const __d = document.getElementById('detail');
const __tick = async () => { for (let i = 0; i < 5; i++) await new Promise(setImmediate); };
(async () => {
  await init();
  await __tick();
  const before = __d.textContent + __d._html;
  document.getElementById('session-token').value = 'bodega_ak_admin';
  await authSignIn({preventDefault() {}});
  const reloads = location.reloads;
  location.hash = process.env.HARNESS_HASH;
  __d.textContent = '';
  __d._html = '';
  await init();
  await __tick();
  console.log(JSON.stringify({before, reloads, after: __d.textContent + __d._html}));
})().catch(e => { console.error(e); process.exit(1); });
`

// A view that refuses a signed-out reader keeps its link, so a token sign-in
// from it reloads the page onto the view itself, drawn for the new session.
func TestWebPageSignInFromRefusedViewLandsOnIt(t *testing.T) {
	for _, tc := range []struct{ hash, want string }{
		{"#hosts", "web-01"},
		{"#host%3Aweb-01", "openssl"},
		{"#capture%3Aweb-01", "Captured from web-01"},
	} {
		t.Run(tc.hash, func(t *testing.T) {
			var got struct {
				Before, After string
				Reloads       int
			}
			if err := json.Unmarshal(runScript(t, signInLinkProbe, "HARNESS_HASH="+tc.hash), &got); err != nil {
				t.Fatal(err)
			}
			if !strings.Contains(got.Before, "Sign in with a token") && !strings.Contains(got.Before, "signed-in token holding admin") {
				t.Errorf("signed out, %s shows %.300s; want the sign-in note", tc.hash, got.Before)
			}
			if got.Reloads != 1 {
				t.Errorf("signing in from %s reloaded the page %d times, want 1", tc.hash, got.Reloads)
			}
			if !strings.Contains(got.After, tc.want) || strings.Contains(got.After, "holding admin") {
				t.Errorf("after the reload %s shows %.300s; want the view naming %q", tc.hash, got.After, tc.want)
			}
		})
	}
}

// Requirement 7(f): the script requests an inventory route in one place,
// inventoryFetch, whose first statement returns unless the session holds
// admin, and nowhere else.
func TestWebPageRequestsInventoryOnlyBehindAdmin(t *testing.T) {
	src := webIndex(t)
	start, end := strings.Index(src, "<script>"), strings.LastIndex(src, "</script>")
	script := src[start:end]
	const head = "async function inventoryFetch(path) {\n"
	i := strings.Index(script, head)
	if i < 0 {
		t.Fatal("no inventoryFetch in the page script")
	}
	body := script[i+len(head):]
	body = body[:strings.Index(body, "\n}\n")]
	if first := strings.TrimSpace(strings.SplitN(body, "\n", 2)[0]); first != "if (!isAdminSession()) return null;" {
		t.Errorf("inventoryFetch opens with %q, want the admin check", first)
	}
	if !regexp.MustCompile(`function isAdminSession\(\) \{\s*if \(!authState\) return false;\s*return String\(authState\.scopes \|\| ''\)\.split\(/\[\\s,\]\+/\)\.indexOf\('admin'\) >= 0;`).MatchString(script) {
		t.Error("isAdminSession does not read the admin scope from the session")
	}
	// Comments may name the route; code outside inventoryFetch may not.
	outside := regexp.MustCompile(`(?m)^\s*//.*$`).ReplaceAllString(strings.Replace(script, body, "", 1), "")
	for _, banned := range []string{"/api/v1/inventory", "api/v1/' + 'inventory", "'/inventory"} {
		if strings.Contains(outside, banned) {
			t.Errorf("the script names %q outside inventoryFetch", banned)
		}
	}
	if !strings.Contains(body, "fetch('/api/v1/inventory' + path") {
		t.Error("inventoryFetch does not make the request itself")
	}
	for _, m := range regexp.MustCompile(`fetch\(([^,)]*)`).FindAllStringSubmatch(outside, -1) {
		if strings.Contains(strings.ToLower(m[1]), "inventor") {
			t.Errorf("fetch(%s) outside inventoryFetch", m[1])
		}
	}
}
