package server

import (
	"context"
	cryptoRand "crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/ravinald/bodega/internal/audit"
)

const (
	authSessionPath = authPathPrefix + "session"

	// The __Host- prefix makes a browser refuse the cookie unless it is
	// Secure, has Path=/ and names no Domain, so no sibling host can set or
	// shadow it.
	sessionCookieName = "__Host-bodega_session"
	csrfHeader        = "X-Bodega-CSRF"

	sessionSigninMaxBody = 16 << 10

	signinFailureLimit  = 10
	signinFailureWindow = 10 * time.Minute
)

// Refusal reasons a session_refused row carries in details.reason.
const (
	signinReasonMalformed     = "malformed_request"
	signinReasonUnknown       = "token_unknown"
	signinReasonExpired       = "token_expired"
	signinReasonInventoryOnly = "inventory_only"
	signinReasonPlaintext     = "plaintext"
	signinReasonRateLimited   = "rate_limited"
	signinReasonCrossOrigin   = "cross_origin"
)

// isAuthSession reports whether r is a sign-in or sign-out, which skip the
// admin gate: a person signs in from wherever their browser is, and the
// handler authenticates the pasted token itself.
func isAuthSession(r *http.Request) bool {
	return r.URL.Path == authSessionPath && (r.Method == http.MethodPost || r.Method == http.MethodDelete)
}

// activeSession is the session a request's cookie resolved to.
type activeSession struct {
	audit.WebSession
	idHash string
	csrf   string
}

type sessionCtxKey struct{}

func sessionOf(r *http.Request) (*activeSession, bool) {
	s, ok := r.Context().Value(sessionCtxKey{}).(*activeSession)
	return s, ok
}

// sessionTokenOf returns the token a session cookie stands in for, already
// checked for its own expiry, the session's and revocation.
func sessionTokenOf(r *http.Request) (audit.TokenHash, bool) {
	s, ok := sessionOf(r)
	if !ok {
		return audit.TokenHash{}, false
	}
	return s.Token, true
}

// sessionTokenPtr is sessionTokenOf for a caller holding a *TokenHash.
func sessionTokenPtr(r *http.Request) (*audit.TokenHash, bool) {
	tok, ok := sessionTokenOf(r)
	if !ok {
		return nil, false
	}
	return &tok, true
}

// sessionIDHash and sessionCSRF key the browser's session id under the
// pepper. The prefixes keep the two, and both from a token hash, apart.
func sessionIDHash(id, pepper string) string { return audit.HashToken("session:"+id, pepper) }
func sessionCSRF(id, pepper string) string   { return audit.HashToken("csrf:"+id, pepper) }

// sessionMiddleware resolves a session cookie to the token it stands in for,
// for every gate downstream to read in place of a bearer credential. An
// Authorization header decides when both arrive, so the cookie is not read.
// A cookie that resolves to nothing leaves the request anonymous.
func (s *Server) sessionMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if s.auditDB == nil || s.pepper == "" || r.Header.Get("Authorization") != "" ||
			(r.Method == http.MethodPost && r.URL.Path == authSessionPath) {
			next.ServeHTTP(w, r)
			return
		}
		c, err := r.Cookie(sessionCookieName)
		if err != nil || c.Value == "" {
			next.ServeHTTP(w, r)
			return
		}
		hash := sessionIDHash(c.Value, s.pepper)
		sess, ok, err := s.auditDB.LookupWebSession(r.Context(), hash, time.Now())
		if err != nil {
			s.logger.Error("web session lookup failed", "error", err)
		}
		if !ok {
			next.ServeHTTP(w, r)
			return
		}
		as := &activeSession{WebSession: sess, idHash: hash, csrf: sessionCSRF(c.Value, s.pepper)}
		next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), sessionCtxKey{}, as)))
	})
}

// sessionCSRFMiddleware refuses a cookie-authorized POST, DELETE or PATCH
// that does not come from this server's own origin carrying the CSRF value
// issued with the session: a browser attaches the cookie to a cross-site form
// post on its own, and nothing else would tell that post from the page's.
//
// It sits inside the identity and principal middleware, so the refusal's
// audit row names the person behind the token as a bearer refusal would.
func (s *Server) sessionCSRFMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		as, ok := sessionOf(r)
		if !ok || (r.Method != http.MethodPost && r.Method != http.MethodDelete && r.Method != http.MethodPatch) {
			next.ServeHTTP(w, r)
			return
		}
		if reason, origin := s.sessionMutationRefusal(r, as); reason != "" {
			s.logger.Warn("session mutation blocked", "reason", reason, "token_id", as.TokenID,
				"client_ip", ClientIP(r), "method", r.Method, "path", r.URL.Path)
			extra := map[string]string{"token_id": as.TokenID, "reason": reason}
			if origin != "" {
				extra["origin"] = origin
			}
			recordDenial(s.auditDB, r, audit.DenialSessionCSRF, extra)
			http.Error(w, "Forbidden: "+reason, http.StatusForbidden)
			return
		}
		next.ServeHTTP(w, r)
	})
}

// sessionMutationRefusal says why a cookie-authorized mutation is refused,
// or "" when its origin and CSRF header both match. origin is the Origin the
// request carried when that is what refused it.
func (s *Server) sessionMutationRefusal(r *http.Request, as *activeSession) (reason, origin string) {
	if o := r.Header.Get("Origin"); o != "" {
		if !s.originIsOurs(r) {
			return foreignOriginRefusal("a session request", o), o
		}
	} else if r.Header.Get("Sec-Fetch-Site") != "same-origin" {
		return "the request names no Origin and is not same-origin", ""
	}
	if got := r.Header.Get(csrfHeader); subtle.ConstantTimeCompare([]byte(got), []byte(as.csrf)) != 1 {
		return "the " + csrfHeader + " header does not match the session", ""
	}
	return "", ""
}

// foreignOriginRefusal names the refused Origin and the setting that would
// admit it. An operator publishing the page through a proxy on another
// origin otherwise has nothing saying which origin to list.
func foreignOriginRefusal(what, origin string) string {
	return what + " from " + truncateField(origin, maxDetailField) +
		" is refused: that Origin is not this server's; list it in web_origins if you publish the page there"
}

// originIsOurs reports whether r's Origin names this server: public_url, or
// with none set the scheme and host the request arrived on, or one of
// web_origins, the other origins an operator publishes the page on.
func (s *Server) originIsOurs(r *http.Request) bool {
	want := s.cfg.ResolvePublicURL("")
	if want == "" {
		want = requestScheme(r) + "://" + r.Host
	}
	got := originOf(r.Header.Get("Origin"))
	for _, o := range append([]string{want}, s.cfg.WebOrigins...) {
		if strings.EqualFold(got, originOf(o)) {
			return true
		}
	}
	return false
}

// originOf reduces a URL to scheme://host[:port], the form a browser sends
// in Origin. A browser omits the scheme's default port, so it is dropped here
// too: public_url https://h:443 and Origin https://h are the same origin.
func originOf(raw string) string {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Scheme == "" || u.Host == "" {
		return raw
	}
	scheme := strings.ToLower(u.Scheme)
	host, port := strings.ToLower(u.Hostname()), u.Port()
	if (scheme == "https" && port == "443") || (scheme == "http" && port == "80") {
		port = ""
	}
	switch {
	case port != "":
		host = net.JoinHostPort(host, port)
	case strings.Contains(host, ":"):
		host = "[" + host + "]"
	}
	return scheme + "://" + host
}

// sessionResponse is what GET, POST and DELETE /api/v1/auth/session answer.
type sessionResponse struct {
	Authenticated bool   `json:"authenticated"`
	Method        string `json:"method,omitempty"`
	TokenID       string `json:"token_id,omitempty"`
	Subject       string `json:"subject,omitempty"`
	Issuer        string `json:"issuer,omitempty"`
	Scopes        string `json:"scopes,omitempty"`
	ExpiresAt     string `json:"expires_at,omitempty"`
	CSRF          string `json:"csrf,omitempty"`
	// Providers names, for a signed-out caller, the OIDC providers the page
	// can offer a sign-in button for.
	Providers []string `json:"providers,omitempty"`
}

func newSessionResponse(sess audit.WebSession, csrf string) sessionResponse {
	return sessionResponse{
		Authenticated: true,
		Method:        sess.Method,
		TokenID:       sess.Token.ID,
		Subject:       sess.Token.Subject,
		Issuer:        sess.Token.Issuer,
		Scopes:        sess.Token.Scope,
		ExpiresAt:     sess.EffectiveExpiry().UTC().Format(time.RFC3339),
		CSRF:          csrf,
	}
}

// handleSessionGet answers anyone: a signed-out caller learns that, and the
// providers it could sign in through. Provider names are what the sign-in
// buttons show anyone who opens the page.
func (s *Server) handleSessionGet(w http.ResponseWriter, r *http.Request) {
	as, ok := sessionOf(r)
	if !ok {
		var out sessionResponse
		if s.auditDB != nil && s.pepper != "" && s.oidcRedirectURL() != "" {
			out.Providers = s.oidc.BrowserProviders(r.Context())
		}
		writeJSON(w, http.StatusOK, out)
		return
	}
	writeJSON(w, http.StatusOK, newSessionResponse(as.WebSession, as.csrf))
}

// handleSessionCreate is the local sign-in: a bodega token, verified exactly
// as a bearer credential is, starts a session that stands in for it.
//
// The token is never echoed or logged. A refusal names why, which tells a
// caller holding a guessed token nothing it can use beyond "wrong"; the
// limiter bounds how many guesses one address gets.
func (s *Server) handleSessionCreate(w http.ResponseWriter, r *http.Request) {
	if s.auditDB == nil || s.pepper == "" {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "sign-in needs the audit database and the pepper, and this server has not loaded both"})
		return
	}
	now := time.Now()
	ip := ClientIP(r)
	if wait := s.signins.retryAfter(ip, now); wait > 0 {
		secs := int((wait + time.Second - 1) / time.Second)
		w.Header().Set("Retry-After", strconv.Itoa(secs))
		s.refuseSignin(w, r, http.StatusTooManyRequests, signinReasonRateLimited, "",
			"too many refused sign-ins from this address; try again in "+strconv.Itoa(secs)+"s", false)
		return
	}
	// A browser always sends Origin on a POST, and a script usually sends
	// none. A foreign one is another site's page signing this browser into a
	// token its author holds.
	if origin := r.Header.Get("Origin"); origin != "" && !s.originIsOurs(r) {
		s.refuseSigninWith(w, r, http.StatusForbidden, signinReasonCrossOrigin, "", foreignOriginRefusal("sign-in", origin), false,
			map[string]string{"origin": origin})
		return
	}
	if !s.signinTransportSecure(r) {
		s.refuseSignin(w, r, http.StatusForbidden, signinReasonPlaintext, "",
			"sign-in over plain HTTP is refused from a non-loopback address, because the session cookie is Secure and the token would cross the network in clear text; "+
				"serve bodega over TLS (tls_cert and tls_key), or behind a TLS proxy listed in trusted_proxies that sends X-Forwarded-Proto: https, with public_url set to its https:// URL", false)
		return
	}
	var req struct {
		Token string `json:"token"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, sessionSigninMaxBody)).Decode(&req); err != nil || strings.TrimSpace(req.Token) == "" {
		s.refuseSignin(w, r, http.StatusBadRequest, signinReasonMalformed, "", `want a JSON body {"token": "<bodega token>"}`, true)
		return
	}
	hashes, err := s.auditDB.GetTokenHashes(r.Context())
	if err != nil {
		s.logger.Error("sign-in: load token hashes failed", "error", err)
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "internal error"})
		return
	}
	tok := findHash(hashes, audit.HashToken(strings.TrimSpace(req.Token), s.pepper))
	switch {
	case tok == nil:
		s.refuseSignin(w, r, http.StatusUnauthorized, signinReasonUnknown, "", "the token matches no token on this server; it may have been revoked", true)
		return
	case tok.ExpiresAt != nil && !now.Before(*tok.ExpiresAt):
		s.refuseSignin(w, r, http.StatusUnauthorized, signinReasonExpired, tok.ID, "the token expired at "+tok.ExpiresAt.UTC().Format(time.RFC3339), true)
		return
	case isInventoryOnly(tok.Scope):
		s.refuseSignin(w, r, http.StatusForbidden, signinReasonInventoryOnly, tok.ID,
			"token "+tok.ID+" holds only inventory, which is a host's push credential and does not sign in", true)
		return
	}

	raw := make([]byte, 32)
	if _, err := cryptoRand.Read(raw); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "internal error"})
		return
	}
	id := base64.RawURLEncoding.EncodeToString(raw)
	hash := sessionIDHash(id, s.pepper)
	expires := now.Add(s.cfg.ResolveWebSessionTTL())
	if err := s.auditDB.InsertWebSession(r.Context(), hash, tok.ID, audit.SessionMethodToken, now, expires); err != nil {
		s.logger.Error("sign-in: store session failed", "error", err)
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "internal error"})
		return
	}
	sess := audit.WebSession{TokenID: tok.ID, Method: audit.SessionMethodToken, CreatedAt: now, ExpiresAt: expires, Token: *tok}
	http.SetCookie(w, &http.Cookie{
		Name:     sessionCookieName,
		Value:    id,
		Path:     "/",
		MaxAge:   max(1, int(sess.EffectiveExpiry().Sub(now)/time.Second)),
		HttpOnly: true,
		Secure:   true,
		SameSite: http.SameSiteLaxMode,
	})
	ctx := withToken(r, *tok).Context()
	s.recordSession(ctx, r, audit.EventCreate, tok.ID, map[string]string{"expires_at": sess.EffectiveExpiry().UTC().Format(time.RFC3339)})
	s.logger.Info("web session started", "method", audit.SessionMethodToken, "token_id", tok.ID, "client_ip", ip)
	writeJSON(w, http.StatusOK, newSessionResponse(sess, sessionCSRF(id, s.pepper)))
}

// handleSessionDelete ends the caller's session and clears the cookie. The
// token a pasted-token session stood in for stays valid: signing out of a
// browser is not revoking a credential a script may also hold. The token an
// OIDC sign-in minted existed only for its session, so it is revoked with it.
//
// Every sign-out writes a row, including one whose session already ended or
// whose cookie the browser already dropped. A cookie the middleware did not
// resolve names a session that authorizes nothing, so its row is deleted here
// without the CSRF check, and its token id goes on the row when the row was
// still stored. With an Authorization header the cookie is not read, as on
// every other route.
func (s *Server) handleSessionDelete(w http.ResponseWriter, r *http.Request) {
	if s.auditDB == nil || s.pepper == "" {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "sign-out needs the audit database and the pepper, and this server has not loaded both"})
		return
	}
	var idHash string
	if as, ok := sessionOf(r); ok {
		idHash = as.idHash
	} else if c, err := r.Cookie(sessionCookieName); err == nil && c.Value != "" && r.Header.Get("Authorization") == "" {
		idHash = sessionIDHash(c.Value, s.pepper)
	}
	method, tokenID := audit.SessionMethodToken, ""
	if idHash != "" {
		ended, ok, err := s.auditDB.DeleteWebSession(r.Context(), idHash)
		if err != nil {
			s.logger.Error("sign-out: delete session failed", "error", err)
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "internal error"})
			return
		}
		if ok {
			method, tokenID = ended.Method, ended.TokenID
		}
	}
	extra := map[string]string{"session_method": method}
	if method == audit.SessionMethodOIDC && tokenID != "" {
		if _, err := s.auditDB.DeleteToken(r.Context(), tokenID); err != nil {
			s.logger.Error("sign-out: revoke the session's token failed", "token_id", tokenID, "error", err)
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "internal error"})
			return
		}
		extra["token_revoked"] = "true"
	}
	s.recordSession(r.Context(), r, audit.EventDelete, tokenID, extra)
	s.logger.Info("web session ended", "method", method, "token_id", tokenID, "client_ip", ClientIP(r))
	http.SetCookie(w, &http.Cookie{
		Name: sessionCookieName, Value: "", Path: "/", MaxAge: -1,
		HttpOnly: true, Secure: true, SameSite: http.SameSiteLaxMode,
	})
	writeJSON(w, http.StatusOK, sessionResponse{})
}

// signinTransportSecure reports whether a sign-in may set the Secure cookie
// without the token having crossed a network in clear text: the client
// reached bodega over https, or is on this host.
//
// public_url says nothing here: it names the URL a proxy publishes, and the
// same backend may still answer plain HTTP on the network. A trusted proxy's
// X-Forwarded-Proto describes the client's own hop, so it outranks this
// connection's TLS: a proxy that re-encrypts to bodega still received the
// token in clear text when it reports http. Without that header the
// connection's TLS is the only evidence.
func (s *Server) signinTransportSecure(r *http.Request) bool {
	if proto, ok := forwardedProto(r); ok {
		if proto == "https" {
			return true
		}
	} else if r.TLS != nil {
		return true
	}
	ip := net.ParseIP(ClientIP(r))
	return ip != nil && ip.IsLoopback()
}

func isInventoryOnly(scope string) bool {
	sc, err := audit.ParseScopes(scope)
	return err == nil && len(sc) == 1 && sc[0].Name == audit.ScopeInventory
}

// refuseSignin answers a refused sign-in, writes its denied row and, when
// counted, charges the failure to the client's address.
func (s *Server) refuseSignin(w http.ResponseWriter, r *http.Request, status int, reason, tokenID, msg string, counted bool) {
	s.refuseSigninWith(w, r, status, reason, tokenID, msg, counted, nil)
}

// refuseSigninWith is refuseSignin with further details for the denied row,
// such as the refused Origin, so the audit log alone shows what web_origins
// lacks.
func (s *Server) refuseSigninWith(w http.ResponseWriter, r *http.Request, status int, reason, tokenID, msg string, counted bool, details map[string]string) {
	if counted {
		s.signins.fail(ClientIP(r), time.Now())
	}
	extra := map[string]string{"session_method": audit.SessionMethodToken, "reason": reason}
	if tokenID != "" {
		extra["token_id"] = tokenID
	}
	for k, v := range details {
		extra[k] = v
	}
	s.logger.Warn("web sign-in refused", "reason", reason, "token_id", tokenID, "client_ip", ClientIP(r))
	recordDenial(s.auditDB, r, audit.DenialSessionRefused, extra)
	writeJSON(w, status, map[string]string{"error": msg})
}

func (s *Server) recordSession(ctx context.Context, r *http.Request, ev audit.EventType, tokenID string, extra map[string]string) {
	details := map[string]string{"session_method": audit.SessionMethodToken}
	if tokenID != "" {
		details["token_id"] = tokenID
	}
	if as, ok := sessionOf(r); ok {
		details["session_method"] = as.Method
	}
	for k, v := range extra {
		details[k] = v
	}
	blob, _ := json.Marshal(details)
	// A sign-out row is a write any caller can cause, so it waits on the
	// same single slot a denial row does rather than contending for SQLite's
	// write lock.
	select {
	case denialWriteSlots <- struct{}{}:
		defer func() { <-denialWriteSlots }()
	case <-ctx.Done():
		return
	}
	_ = s.auditDB.Record(ctx, audit.Event{
		EventType: ev,
		PkgType:   "session",
		PkgName:   tokenID,
		ClientIP:  ClientIP(r),
		Identity:  Identity(r),
		UserAgent: truncateField(r.UserAgent(), maxDetailField),
		Status:    "success",
		Details:   string(blob),
	})
}

// signinLimiter counts refused sign-ins per client address over a sliding
// window. It is in memory: a restart forgives every address, which costs an
// attacker a restart they cannot cause.
type signinLimiter struct {
	mu    sync.Mutex
	fails map[string][]time.Time
}

// signinLimiterSweep bounds how many addresses the limiter holds before it
// drops the ones whose window has passed.
const signinLimiterSweep = 4096

// retryAfter is how long ip must wait before its next attempt, 0 when it
// may try now.
func (l *signinLimiter) retryAfter(ip string, now time.Time) time.Duration {
	l.mu.Lock()
	defer l.mu.Unlock()
	recent := l.prune(ip, now)
	if len(recent) < signinFailureLimit {
		return 0
	}
	return recent[len(recent)-signinFailureLimit].Add(signinFailureWindow).Sub(now)
}

func (l *signinLimiter) fail(ip string, now time.Time) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.fails == nil {
		l.fails = map[string][]time.Time{}
	}
	if len(l.fails) >= signinLimiterSweep {
		for k := range l.fails {
			l.prune(k, now)
		}
	}
	l.fails[ip] = append(l.prune(ip, now), now)
}

// prune drops ip's failures older than the window and returns the rest.
// Callers hold mu.
func (l *signinLimiter) prune(ip string, now time.Time) []time.Time {
	ts := l.fails[ip]
	i := 0
	for i < len(ts) && now.Sub(ts[i]) >= signinFailureWindow {
		i++
	}
	ts = ts[i:]
	if len(ts) == 0 {
		delete(l.fails, ip)
		return nil
	}
	l.fails[ip] = ts
	return ts
}
