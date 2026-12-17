package server

import (
	"bytes"
	"context"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/oauth2"

	"github.com/ravinald/bodega/internal/audit"
	"github.com/ravinald/bodega/internal/config"
	"github.com/ravinald/bodega/internal/idp/idptest"
)

const (
	webClientID    = "bodega-web"
	webCallbackURL = sessOrigin + authCallbackPath
)

// newBrowserOIDCServer is newOIDCServer with public_url set and client_id
// bodega-web on the provider "ci", so it offers browser sign-in, logging to
// logs when given.
func newBrowserOIDCServer(t *testing.T, logs *bytes.Buffer, edit func(*config.Config)) (*Server, *idptest.Issuer) {
	t.Helper()
	s, is := newOIDCServerAt(t, "10.0.0.0/8", func(c *config.Config) {
		c.PublicURL = sessOrigin
		c.OIDCProviders[0].ClientID = webClientID
		if edit != nil {
			edit(c)
		}
	})
	if logs != nil {
		s.logger = slog.New(slog.NewTextHandler(logs, &slog.HandlerOptions{Level: slog.LevelDebug}))
	}
	return s, is
}

// personClaims are the claims of a person the rules grant read,admin.
func personClaims() map[string]any {
	return map[string]any{"aud": webClientID, "sub": "alice", "repository": "acme/ops"}
}

// browserFlow is one run of the sign-in: the start, the provider's redirect
// back, and the callback.
type browserFlow struct {
	login, callback *httptest.ResponseRecorder
	session         string // the session cookie the callback set, "" for none
}

// runBrowserSignIn starts a sign-in through provider, lets tamper change the
// stored flow and query edit the provider's redirect back, and completes it.
func runBrowserSignIn(t *testing.T, s *Server, h http.Handler, provider string, tamper func(*oidcFlow), edit func(url.Values)) browserFlow {
	t.Helper()
	var out browserFlow
	out.login = serve(h, sessReq(http.MethodGet, authLoginPath+provider, outsideAddr, "", ""))
	if out.login.Code != http.StatusFound {
		t.Fatalf("login = %d %s", out.login.Code, out.login.Body)
	}
	var flowCookie string
	for _, c := range out.login.Result().Cookies() {
		if c.Name == oidcFlowCookie {
			flowCookie = c.Value
			if !c.Secure || !c.HttpOnly || c.SameSite != http.SameSiteLaxMode || c.Path != "/" {
				t.Errorf("flow cookie %+v: want Secure, HttpOnly, SameSite=Lax, Path=/", c)
			}
		}
	}
	if flowCookie == "" {
		t.Fatal("login set no flow cookie")
	}
	if tamper != nil {
		s.oidcFlows.mu.Lock()
		fl := s.oidcFlows.flows[flowCookie]
		tamper(&fl)
		s.oidcFlows.flows[flowCookie] = fl
		s.oidcFlows.mu.Unlock()
	}

	// The provider signs the person in and redirects back.
	noFollow := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err := noFollow.Get(out.login.Header().Get("Location"))
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	back, err := url.Parse(resp.Header.Get("Location"))
	if err != nil || resp.StatusCode != http.StatusFound {
		t.Fatalf("provider answered %d, Location %q", resp.StatusCode, resp.Header.Get("Location"))
	}
	if !strings.HasPrefix(back.String(), webCallbackURL+"?") {
		t.Fatalf("provider sent the browser to %s, want %s", back, webCallbackURL)
	}
	q := back.Query()
	if edit != nil {
		edit(q)
	}
	r := sessReq(http.MethodGet, authCallbackPath+"?"+q.Encode(), outsideAddr, "", "")
	r.AddCookie(&http.Cookie{Name: oidcFlowCookie, Value: flowCookie, Secure: true, HttpOnly: true, SameSite: http.SameSiteLaxMode})
	out.callback = serve(h, r)
	for _, c := range out.callback.Result().Cookies() {
		if c.Name == sessionCookieName && c.Value != "" {
			out.session = c.Value
		}
	}
	return out
}

func countRows(t *testing.T, s *Server, table string) int {
	t.Helper()
	var n int
	if err := rawAuditDB(t, s).QueryRow("SELECT COUNT(*) FROM " + table).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

// 7(a): the full flow starts an oidc session whose scopes, subject and issuer
// are what the exchange grants the same ID token, on a token that expires
// with the session.
func TestOIDCBrowserSignInGrantsExchangeScopes(t *testing.T) {
	s, is := newBrowserOIDCServer(t, nil, nil)
	is.CodeClaims = personClaims()
	h := s.handler()
	before := time.Now()
	fl := runBrowserSignIn(t, s, h, "ci", nil, nil)
	if fl.callback.Code != http.StatusSeeOther || fl.callback.Header().Get("Location") != sessOrigin+"/" || fl.session == "" {
		t.Fatalf("callback = %d Location %q session %q: %s", fl.callback.Code, fl.callback.Header().Get("Location"), fl.session, fl.callback.Body)
	}
	got := sessionState(t, h, fl.session)
	want, code, body := exchange(t, s, is.Token(t, personClaims()))
	if want == nil {
		t.Fatalf("exchange of the same claims = %d %s", code, body)
	}
	if !got.Authenticated || got.Method != audit.SessionMethodOIDC || got.Scopes != want.Scopes ||
		got.Subject != "alice" || got.Subject != want.Subject || got.Issuer != is.URL {
		t.Errorf("session = %+v; want method oidc, scopes %q, subject alice, issuer %s", got, want.Scopes, is.URL)
	}
	exp, err := time.Parse(time.RFC3339, got.ExpiresAt)
	if err != nil {
		t.Fatal(err)
	}
	if ttl := s.cfg.ResolveWebSessionTTL(); exp.Before(before.Add(ttl-time.Minute)) || exp.After(before.Add(ttl+time.Minute)) {
		t.Errorf("session expires %s, want about now+%s", exp, ttl)
	}
	tokens, _ := s.auditDB.ListTokens(context.Background())
	for _, tk := range tokens {
		if tk.ID == got.TokenID && (tk.ExpiresAt == nil || !tk.ExpiresAt.Equal(exp) || tk.Subject != "alice" || tk.Issuer != is.URL) {
			t.Errorf("minted token %+v; want subject alice, issuer %s, expiring with the session at %s", tk, is.URL, exp)
		}
	}
	// The session acts with its scopes: admin reads from inside the range.
	r := sessReq(http.MethodGet, "/api/v1/audit", adminAddr, fl.session, "")
	if rec := serve(h, r); rec.Code != http.StatusOK {
		t.Errorf("admin read on the oidc session = %d %s", rec.Code, rec.Body)
	}
	req := is.Redeemed()
	if len(req) != 1 || req[0].Verifier == "" || req[0].ClientID != webClientID {
		t.Errorf("redemptions = %+v; want one, by %s with a verifier", req, webClientID)
	}
}

// 7(b): a wrong state, a wrong nonce and a wrong verifier each start no
// session and mint no token.
func TestOIDCBrowserSignInRefusesMismatch(t *testing.T) {
	cases := []struct {
		name   string
		nonce  string
		tamper func(*oidcFlow)
		edit   func(url.Values)
		want   string
	}{
		{name: "state", edit: func(q url.Values) { q.Set("state", "forged") }, want: "state does not match"},
		{name: "nonce", nonce: "a-nonce-from-another-sign-in", want: "nonce that does not match"},
		{name: "verifier", tamper: func(f *oidcFlow) { f.verifier = oauth2.GenerateVerifier() }, want: "refused the authorization code: invalid_grant"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			s, is := newBrowserOIDCServer(t, nil, nil)
			is.CodeClaims, is.CodeNonce = personClaims(), tc.nonce
			fl := runBrowserSignIn(t, s, s.handler(), "ci", tc.tamper, tc.edit)
			if fl.session != "" || fl.callback.Code < 400 {
				t.Fatalf("callback = %d, session %q; want a refusal and no session", fl.callback.Code, fl.session)
			}
			if !strings.Contains(fl.callback.Body.String(), tc.want) {
				t.Errorf("refusal page %q does not say %q", fl.callback.Body, tc.want)
			}
			if n := countRows(t, s, "web_sessions"); n != 0 {
				t.Errorf("%d sessions stored", n)
			}
			if n := countRows(t, s, "api_tokens"); n != 0 {
				t.Errorf("%d tokens minted", n)
			}
		})
	}
}

// Requirement 2: an ID token no rule matches starts no session, and the page
// shows the reason the exchange gives the same token.
func TestOIDCBrowserSignInUnmatchedShowsExchangeReason(t *testing.T) {
	s, is := newBrowserOIDCServer(t, nil, nil)
	claims := map[string]any{"aud": webClientID, "sub": "mallory", "repository": "acme/fork"}
	is.CodeClaims = claims
	fl := runBrowserSignIn(t, s, s.handler(), "ci", nil, nil)
	if fl.session != "" || fl.callback.Code != http.StatusUnauthorized {
		t.Fatalf("callback = %d, session %q; want 401 and no session", fl.callback.Code, fl.session)
	}
	_, _, body := exchange(t, s, is.Token(t, claims))
	var ref struct{ Error string }
	if err := json.Unmarshal([]byte(body), &ref); err != nil || ref.Error == "" {
		t.Fatalf("exchange refusal %s", body)
	}
	page := strings.ReplaceAll(fl.callback.Body.String(), "&#34;", `"`)
	if !strings.Contains(page, ref.Error) {
		t.Errorf("refusal page %q does not carry the exchange's reason %q", page, ref.Error)
	}
	if n := countRows(t, s, "web_sessions"); n != 0 {
		t.Errorf("%d sessions stored", n)
	}
}

// 7(c): a provider with no client_id offers no browser sign-in, and its login
// route answers 404; with one, GET session lists it for a signed-out caller.
func TestOIDCBrowserSignInNeedsClientID(t *testing.T) {
	s, _ := newOIDCServerAt(t, "10.0.0.0/8", func(c *config.Config) { c.PublicURL = sessOrigin })
	h := s.handler()
	if got := sessionState(t, h, ""); len(got.Providers) != 0 {
		t.Errorf("providers = %q, want none without a client_id", got.Providers)
	}
	if rec := serve(h, sessReq(http.MethodGet, authLoginPath+"ci", outsideAddr, "", "")); rec.Code != http.StatusNotFound {
		t.Errorf("login without a client_id = %d %s, want 404", rec.Code, rec.Body)
	}
	if rec := serve(h, sessReq(http.MethodGet, authLoginPath+"nobody", outsideAddr, "", "")); rec.Code != http.StatusNotFound {
		t.Errorf("login through an unknown provider = %d, want 404", rec.Code)
	}

	web, _ := newBrowserOIDCServer(t, nil, nil)
	if got := sessionState(t, web.handler(), ""); len(got.Providers) != 1 || got.Providers[0] != "ci" {
		t.Errorf("providers = %q, want [ci]", got.Providers)
	}
}

// 7(d): the redirect URI is public_url's callback whatever Host the request
// names.
func TestOIDCBrowserRedirectURIIgnoresHost(t *testing.T) {
	s, _ := newBrowserOIDCServer(t, nil, nil)
	r := sessReq(http.MethodGet, authLoginPath+"ci", outsideAddr, "", "")
	r.Host = "attacker.example"
	r.Header.Set("X-Forwarded-Host", "attacker.example")
	rec := serve(s.handler(), r)
	loc, err := url.Parse(rec.Header().Get("Location"))
	if rec.Code != http.StatusFound || err != nil {
		t.Fatalf("login = %d %s", rec.Code, rec.Body)
	}
	q := loc.Query()
	if got := q.Get("redirect_uri"); got != webCallbackURL {
		t.Errorf("redirect_uri = %q, want %q", got, webCallbackURL)
	}
	if q.Get("code_challenge_method") != "S256" || q.Get("code_challenge") == "" || q.Get("state") == "" || q.Get("nonce") == "" {
		t.Errorf("authorization request %s lacks S256 PKCE, state or nonce", loc)
	}
}

// 7(e): signing out of an oidc session revokes the token the callback minted.
func TestOIDCBrowserSignOutRevokesToken(t *testing.T) {
	s, is := newBrowserOIDCServer(t, nil, nil)
	is.CodeClaims = personClaims()
	h := s.handler()
	fl := runBrowserSignIn(t, s, h, "ci", nil, nil)
	st := sessionState(t, h, fl.session)
	if st.TokenID == "" {
		t.Fatalf("no session: %s", fl.callback.Body)
	}
	r := sessReq(http.MethodDelete, authSessionPath, outsideAddr, fl.session, "")
	r.Header.Set("Origin", sessOrigin)
	r.Header.Set(csrfHeader, st.CSRF)
	if rec := serve(h, r); rec.Code != http.StatusOK {
		t.Fatalf("sign-out = %d %s", rec.Code, rec.Body)
	}
	tokens, _ := s.auditDB.ListTokens(context.Background())
	for _, tk := range tokens {
		if tk.ID == st.TokenID {
			t.Errorf("token %s survived sign-out", tk.ID)
		}
	}
	if got := sessionState(t, h, fl.session); got.Authenticated {
		t.Errorf("session still authenticated after sign-out: %+v", got)
	}
}

// 7(f): client_secret_file reaches the token endpoint, and the secret
// appears in no log line, audit row or API response.
func TestOIDCClientSecretFileSentToTokenEndpoint(t *testing.T) {
	const secret = "s3cret-from-a-file" //nolint:gosec // G101: test fixture, not a credential.
	path := filepath.Join(t.TempDir(), "bodega-web.secret")
	if err := os.WriteFile(path, []byte(secret+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	var logs bytes.Buffer
	s, is := newBrowserOIDCServer(t, &logs, func(c *config.Config) { c.OIDCProviders[0].ClientSecretFile = path })
	is.CodeClaims, is.ClientSecret = personClaims(), secret
	h := s.handler()
	fl := runBrowserSignIn(t, s, h, "ci", nil, nil)
	if fl.session == "" {
		t.Fatalf("confidential client sign-in = %d %s", fl.callback.Code, fl.callback.Body)
	}
	if rd := is.Redeemed(); len(rd) != 1 || rd[0].ClientSecret != secret {
		t.Errorf("token endpoint received %+v, want the secret from the file", rd)
	}
	var seen strings.Builder
	seen.WriteString(logs.String())
	seen.WriteString(fl.login.Body.String() + fl.login.Header().Get("Location") + fl.callback.Body.String())
	for _, p := range []string{authSessionPath, authPathPrefix + "providers"} {
		seen.WriteString(serve(h, sessReq(http.MethodGet, p, outsideAddr, fl.session, "")).Body.String())
	}
	events, _ := s.auditDB.Query(context.Background(), audit.Filter{Limit: 1000})
	blob, _ := json.Marshal(events)
	seen.Write(blob)
	if strings.Contains(seen.String(), secret) {
		t.Error("the client secret appears in a log line, audit row or API response")
	}

	// A wrong secret is the token endpoint's refusal, not a session.
	is.ClientSecret = "rotated"
	if fl := runBrowserSignIn(t, s, h, "ci", nil, nil); fl.session != "" || !strings.Contains(fl.callback.Body.String(), "invalid_client") {
		t.Errorf("wrong secret: callback = %d %s, want invalid_client and no session", fl.callback.Code, fl.callback.Body)
	}
}

// 7(g): a sign-in and a refused one each write the session row with the
// method oidc, the subject and the issuer, and the code, the ID token and the
// verifier appear in no log line or audit row.
func TestOIDCBrowserSignInAuditAndLogs(t *testing.T) {
	var logs bytes.Buffer
	s, is := newBrowserOIDCServer(t, &logs, nil)
	h := s.handler()
	is.CodeClaims = personClaims()
	if fl := runBrowserSignIn(t, s, h, "ci", nil, nil); fl.session == "" {
		t.Fatalf("sign-in: %d %s", fl.callback.Code, fl.callback.Body)
	}
	is.CodeClaims = map[string]any{"aud": webClientID, "sub": "mallory", "repository": "acme/fork"}
	if fl := runBrowserSignIn(t, s, h, "ci", nil, nil); fl.session != "" {
		t.Fatal("an unmatched ID token started a session")
	}

	events, err := s.auditDB.Query(context.Background(), audit.Filter{Limit: 1000})
	if err != nil {
		t.Fatal(err)
	}
	var started, refused int
	var all strings.Builder
	for _, e := range events {
		blob, _ := json.Marshal(e)
		all.Write(blob)
		var d map[string]string
		_ = json.Unmarshal([]byte(e.Details), &d)
		switch {
		case e.PkgType == "session" && e.EventType == audit.EventCreate:
			if d["session_method"] == audit.SessionMethodOIDC && d["subject"] == "alice" && d["issuer"] == is.URL && e.Actor == "alice" {
				started++
			} else {
				t.Errorf("sign-in row %+v lacks the method, subject or issuer", e)
			}
		case e.Status == audit.DenialSessionRefused:
			if d["session_method"] == audit.SessionMethodOIDC && d["subject"] == "mallory" && d["issuer"] == is.URL && d["reason"] == signinReasonOIDCRefused {
				refused++
			} else {
				t.Errorf("refusal row %+v lacks the method, subject or issuer", e)
			}
		}
	}
	if started != 1 || refused != 1 {
		t.Errorf("rows: %d sign-in, %d refused; want one each", started, refused)
	}
	if !strings.Contains(logs.String(), "web session started") || !strings.Contains(logs.String(), "web sign-in refused") {
		t.Fatalf("the log captured neither the sign-in nor the refusal; the leak check would prove nothing:\n%s", logs.String())
	}
	rd := is.Redeemed()
	if len(rd) != 2 || rd[0].IDToken == "" || rd[1].IDToken == "" {
		t.Fatalf("redemptions = %+v; want two that issued ID tokens", rd)
	}
	for i, r := range rd {
		for name, secret := range map[string]string{"code": r.Code, "ID token": r.IDToken, "verifier": r.Verifier} {
			if strings.Contains(all.String(), secret) {
				t.Errorf("sign-in %d: the %s appears in an audit row", i, name)
			}
			if strings.Contains(logs.String(), secret) {
				t.Errorf("sign-in %d: the %s appears in the log", i, name)
			}
		}
	}
}

// oidcPageProbe renders the sign-in control signed out with two providers
// listed, then signed in through one, and prints both.
const oidcPageProbe = `
globalThis.fetch = async (url) => {
  if (url === '/api/v1/auth/session' && globalThis.__signedIn) {
    return {ok: true, status: 200, json: async () => ({authenticated: true, method: 'oidc', token_id: 't1', subject: 'admin@dex.bodega.test', issuer: 'https://dex.example/dex', scopes: 'read,admin', expires_at: '2026-12-06T23:00:00Z', csrf: 'c'})};
  }
  if (url === '/api/v1/auth/session') return {ok: true, status: 200, json: async () => ({authenticated: false, providers: ['dex', 'okta corp']})};
  return {ok: false, status: 404, json: async () => null};
};
const __describe = el => (el.childNodes || []).map(c => ({tag: c.tagName, type: c.type || '', text: c.textContent || '', href: c.href || '', kids: __describe(c)}));
(async () => {
  await loadAuthState();
  const signedOut = __describe(document.getElementById('session-bar'));
  globalThis.__signedIn = true;
  await loadAuthState();
  const signedIn = __describe(document.getElementById('session-bar'));
  console.log(JSON.stringify({signedOut, signedIn}));
})().catch(e => { console.error(e); process.exit(1); });
`

// Requirement 5: signed out, the page shows one sign-in button per listed
// provider beside the token field, each starting that provider's login
// route; signed in through one, it shows the subject and issuer.
func TestWebPageOIDCSignInButtons(t *testing.T) {
	type node struct {
		Tag, Type, Text, Href string
	}
	var got struct{ SignedOut, SignedIn []node }
	if err := json.Unmarshal(runScript(t, oidcPageProbe), &got); err != nil {
		t.Fatal(err)
	}
	var links []node
	var field bool
	for _, n := range got.SignedOut {
		if n.Tag == "a" {
			links = append(links, n)
		}
		if n.Tag == "form" {
			field = true
		}
	}
	if !field || len(links) != 2 ||
		links[0].Href != authLoginPath+"dex" || links[0].Text != "sign in with dex" ||
		links[1].Href != authLoginPath+"okta%20corp" {
		t.Errorf("signed out, the control is %+v; want the token field and one button per provider", got.SignedOut)
	}
	if len(got.SignedIn) == 0 || !strings.Contains(got.SignedIn[0].Text, "admin@dex.bodega.test") ||
		!strings.Contains(got.SignedIn[0].Text, "https://dex.example/dex") {
		t.Errorf("signed in through a provider, the control is %+v; want the subject and issuer", got.SignedIn)
	}
}

// Requirement 8: docs/usage.md's OIDC providers section documents browser
// sign-in beside bodega login, the redirect URI to register and
// client_secret_file.
func TestUsageDocumentsBrowserSignIn(t *testing.T) {
	b, err := os.ReadFile(filepath.Join("..", "..", "docs", "usage.md"))
	if err != nil {
		t.Fatal(err)
	}
	doc := string(b)
	start, end := strings.Index(doc, "\n### OIDC providers\n"), strings.Index(doc, "\n### CI token exchange\n")
	if start < 0 || end < start {
		t.Fatal("docs/usage.md has no OIDC providers section ahead of CI token exchange")
	}
	section := doc[start:end]
	for _, want := range []string{
		"#### Browser sign-in", "`bodega login`", "GET " + authLoginPath + "{provider}",
		"https://bodega.example.com" + authCallbackPath, "`public_url`", "| `client_secret_file`", "`client_secret`",
	} {
		if !strings.Contains(section, want) {
			t.Errorf("the OIDC providers section does not mention %s", want)
		}
	}
}

func TestF127ReviewProviderButtonsReturnAfterSignOut(t *testing.T) {
	const probe = `
let signedIn = true;
globalThis.fetch = async (url, opts = {}) => {
  if (url !== '/api/v1/auth/session') return {ok: false, status: 404, json: async () => null};
  if (opts.method === 'DELETE') signedIn = false;
  const body = signedIn
    ? {authenticated: true, method: 'oidc', token_id: 't1', subject: 'alice', issuer: 'https://dex.example/dex', scopes: 'read', csrf: 'c'}
    : opts.method === 'DELETE' ? {authenticated: false} : {authenticated: false, providers: ['dex', 'okta corp']};
  return {ok: true, status: 200, json: async () => body};
};
document.querySelector = () => null;
(async () => {
  await loadAuthState();
  await authSignOut();
  console.log(JSON.stringify(document.getElementById('session-bar').childNodes.map(el => ({tag: el.tagName, href: el.href || ''}))));
})().catch(e => { console.error(e); process.exit(1); });
`
	var controls []struct{ Tag, Href string }
	if err := json.Unmarshal(runScript(t, probe), &controls); err != nil {
		t.Fatal(err)
	}
	var hrefs []string
	for _, control := range controls {
		if control.Tag == "a" {
			hrefs = append(hrefs, control.Href)
		}
	}
	if len(hrefs) != 2 || hrefs[0] != authLoginPath+"dex" || hrefs[1] != authLoginPath+"okta%20corp" {
		t.Errorf("after OIDC sign-out: provider links = %v; want dex and okta corp beside the token field", hrefs)
	}
}

func TestF127ReviewStartFailureAuditsRefusal(t *testing.T) {
	path := filepath.Join(t.TempDir(), "removed-client-secret")
	provider := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, "provider temporarily unavailable", http.StatusServiceUnavailable)
	}))
	defer provider.Close()
	cases := []struct {
		name, reason string
		configure    func(*config.Config)
	}{
		{"discovery unavailable", "discovery document", func(c *config.Config) { c.OIDCProviders[0].Issuer = provider.URL }},
		{"secret unavailable", "client secret", func(c *config.Config) { c.OIDCProviders[0].ClientSecretFile = path }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			s, _ := newBrowserOIDCServer(t, nil, tc.configure)
			h := s.handler()
			rec := serve(h, sessReq(http.MethodGet, authLoginPath+"ci", outsideAddr, "", ""))
			if rec.Code != http.StatusServiceUnavailable || !strings.Contains(rec.Body.String(), tc.reason) {
				t.Fatalf("login = %d %s; want refusal naming %s", rec.Code, rec.Body, tc.reason)
			}
			rows, err := s.auditDB.Query(context.Background(), audit.Filter{Limit: 1000})
			if err != nil {
				t.Fatal(err)
			}
			var refusals int
			for _, row := range rows {
				if row.Status != audit.DenialSessionRefused {
					continue
				}
				refusals++
				var details map[string]string
				if err := json.Unmarshal([]byte(row.Details), &details); err != nil {
					t.Fatal(err)
				}
				if details["session_method"] != audit.SessionMethodOIDC || details["provider"] != "ci" || details["issuer"] != s.cfg.OIDCProviders[0].Issuer || details["reason"] == "" {
					t.Errorf("refusal details = %v; want method oidc, provider ci, configured issuer and reason", details)
				}
			}
			if refusals != 1 {
				t.Errorf("login HTTP %d: session_refused rows = %d; want 1", rec.Code, refusals)
			}
			if got := countRows(t, s, "web_sessions"); got != 0 {
				t.Errorf("sessions = %d; want none", got)
			}
		})
	}
}

// A sign-in button pressed on a proxy listed in web_origins sets its
// host-only flow cookie on the proxy's host, but the provider returns the
// browser to public_url's callback, which never sees that cookie. The
// callback refuses the flow and starts no session on either host; OIDC
// sign-in has to start on public_url.
func TestOIDCBrowserProxyButtonFindsNoFlowOnPublicOrigin(t *testing.T) {
	const proxyOrigin = "https://admin.example.com"
	s, issuer := newBrowserOIDCServer(t, nil, func(c *config.Config) {
		c.WebOrigins = []string{proxyOrigin}
	})
	issuer.CodeClaims = personClaims()
	h := s.handler()
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatal(err)
	}
	loginURL, err := url.Parse(proxyOrigin + authLoginPath + "ci")
	if err != nil {
		t.Fatal(err)
	}
	login := serve(h, httptest.NewRequest(http.MethodGet, loginURL.String(), nil))
	if login.Code != http.StatusFound {
		t.Fatalf("login = %d: %s", login.Code, login.Body)
	}
	jar.SetCookies(loginURL, login.Result().Cookies())
	if len(jar.Cookies(loginURL)) == 0 {
		t.Fatal("proxy origin received no login-flow cookie")
	}
	client := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}}
	response, err := client.Get(login.Header().Get("Location"))
	if err != nil {
		t.Fatal(err)
	}
	_ = response.Body.Close()
	if response.StatusCode != http.StatusFound {
		t.Fatalf("provider = %d", response.StatusCode)
	}
	callbackURL, err := url.Parse(response.Header.Get("Location"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(callbackURL.String(), webCallbackURL+"?") {
		t.Fatalf("callback URL = %s, want public_url callback", callbackURL)
	}
	callbackRequest := httptest.NewRequest(http.MethodGet, callbackURL.String(), nil)
	for _, cookie := range jar.Cookies(callbackURL) {
		callbackRequest.AddCookie(cookie)
	}
	callback := serve(h, callbackRequest)
	if callback.Code != http.StatusBadRequest {
		t.Fatalf("proxy button callback = %d; want 400 with no flow: %s", callback.Code, callback.Body)
	}
	for _, cookie := range callback.Result().Cookies() {
		if cookie.Name == sessionCookieName && cookie.MaxAge >= 0 && cookie.Value != "" {
			t.Errorf("callback set a session cookie %q", cookie.Value)
		}
	}
	if got := countRows(t, s, "web_sessions"); got != 0 {
		t.Errorf("sessions = %d; want none", got)
	}
	rows, err := s.auditDB.Query(context.Background(), audit.Filter{Limit: 1000})
	if err != nil {
		t.Fatal(err)
	}
	var noFlow int
	for _, row := range rows {
		var details map[string]string
		_ = json.Unmarshal([]byte(row.Details), &details)
		if row.Status == audit.DenialSessionRefused && details["reason"] == signinReasonNoFlow {
			noFlow++
		}
	}
	if noFlow != 1 {
		t.Errorf("session_refused rows with reason %s = %d; want 1", signinReasonNoFlow, noFlow)
	}
}
