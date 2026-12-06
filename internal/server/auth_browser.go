package server

import (
	"context"
	cryptoRand "crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"html/template"
	"net/http"
	"sync"
	"time"

	"golang.org/x/oauth2"

	"github.com/ravinald/bodega/internal/audit"
	"github.com/ravinald/bodega/internal/idp"
)

const (
	authLoginPath    = authPathPrefix + "login/"
	authCallbackPath = authPathPrefix + "callback"

	// oidcFlowCookie binds a callback to the browser that started the
	// sign-in. SameSite=Lax still sends it on the provider's top-level
	// redirect back, which Strict would not.
	oidcFlowCookie = "__Host-bodega_oidc"

	// oidcFlowTTL is how long a person has at the provider's sign-in page.
	oidcFlowTTL = 10 * time.Minute

	// oidcFlowLimit bounds the flows held at once. Starting one needs no
	// credential, so without a bound any caller could grow the map.
	oidcFlowLimit = 10000
)

// Refusal reasons a session_refused row for an OIDC sign-in carries.
const (
	signinReasonNoFlow        = "no_flow"
	signinReasonProviderError = "provider_error"
	signinReasonStateMismatch = "state_mismatch"
	signinReasonOIDCRefused   = "oidc_refused"
	signinReasonUnavailable   = "provider_unavailable"
	signinReasonNoPublicURL   = "no_public_url"
	signinReasonInternal      = "internal_error"
)

// oidcFlow is one browser sign-in between its start and its callback. The
// verifier and nonce never leave the server except as the S256 challenge and
// the nonce the provider echoes back inside the signed ID token.
type oidcFlow struct {
	provider, state, nonce, verifier string
	expires                          time.Time
}

// oidcFlowStore holds started flows in memory, keyed by the random value in
// the browser's flow cookie. A restart, or a second bodega process behind the
// same URL, loses them: the person presses the sign-in button again.
type oidcFlowStore struct {
	mu    sync.Mutex
	flows map[string]oidcFlow
}

func (f *oidcFlowStore) put(id string, fl oidcFlow, now time.Time) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.flows == nil {
		f.flows = map[string]oidcFlow{}
	}
	if len(f.flows) >= oidcFlowLimit {
		for k, v := range f.flows {
			if !now.Before(v.expires) {
				delete(f.flows, k)
			}
		}
	}
	for k := range f.flows {
		if len(f.flows) < oidcFlowLimit {
			break
		}
		delete(f.flows, k)
	}
	f.flows[id] = fl
}

// take removes and returns the flow stored under id, so a callback can be
// completed once.
func (f *oidcFlowStore) take(id string, now time.Time) (oidcFlow, bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	fl, ok := f.flows[id]
	if !ok {
		return oidcFlow{}, false
	}
	delete(f.flows, id)
	return fl, now.Before(fl.expires)
}

func randomToken() (string, error) {
	b := make([]byte, 32)
	if _, err := cryptoRand.Read(b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

// oidcRedirectURL is the callback URL an operator registers with the
// provider. It comes from public_url alone: a Host header is whatever the
// client sent, and a redirect URI built from it would send the code there.
func (s *Server) oidcRedirectURL() string {
	base := s.cfg.ResolvePublicURL("")
	if base == "" {
		return ""
	}
	return base + authCallbackPath
}

// handleAuthLogin starts a browser sign-in through the provider the path
// names: it stores a fresh state, nonce and PKCE verifier against a cookie
// and sends the browser to the provider's authorization endpoint.
func (s *Server) handleAuthLogin(w http.ResponseWriter, r *http.Request) {
	if s.auditDB == nil || s.pepper == "" {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "sign-in needs the audit database and the pepper, and this server has not loaded both"})
		return
	}
	name := r.PathValue("provider")
	if !s.oidc.OffersBrowserSignIn(name) {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "no provider named " + name + " offers browser sign-in; it needs a client_id in oidc_providers"})
		return
	}
	who := idp.Result{Provider: name, Issuer: s.oidc.Issuer(name)}
	// refuseStart records a refused start for this configured provider and
	// answers it in JSON, as every other refusal on this route does.
	refuseStart := func(status int, reason, msg string) {
		s.recordOIDCRefusal(r, reason, who, msg)
		writeJSON(w, status, map[string]string{"error": msg})
	}
	redirect := s.oidcRedirectURL()
	if redirect == "" {
		refuseStart(http.StatusServiceUnavailable, signinReasonNoPublicURL,
			"browser sign-in needs public_url: the provider sends the browser back to public_url"+authCallbackPath+", and no other URL is trusted for that")
		return
	}
	if !s.signinTransportSecure(r) {
		s.refuseOIDCSignin(w, r, http.StatusForbidden, signinReasonPlaintext, who,
			"sign-in over plain HTTP is refused from a non-loopback address, because the session cookie is Secure; serve bodega over TLS, or behind a TLS proxy listed in trusted_proxies")
		return
	}
	flowID, err1 := randomToken()
	state, err2 := randomToken()
	nonce, err3 := randomToken()
	if err := errors.Join(err1, err2, err3); err != nil {
		refuseStart(http.StatusInternalServerError, signinReasonInternal, "internal error")
		return
	}
	verifier := oauth2.GenerateVerifier()
	target, err := s.oidc.AuthCodeURL(r.Context(), name, redirect, state, nonce, verifier)
	if err != nil {
		status, reason := http.StatusServiceUnavailable, err.Error()
		var ref *idp.Refusal
		switch {
		case errors.Is(err, idp.ErrNoBrowserSignIn):
			writeJSON(w, http.StatusNotFound, map[string]string{"error": reason})
			return
		case errors.As(err, &ref):
			status = ref.Status
		}
		refuseStart(status, signinReasonUnavailable, reason)
		return
	}
	now := time.Now()
	s.oidcFlows.put(flowID, oidcFlow{provider: name, state: state, nonce: nonce, verifier: verifier, expires: now.Add(oidcFlowTTL)}, now)
	http.SetCookie(w, &http.Cookie{
		Name: oidcFlowCookie, Value: flowID, Path: "/", MaxAge: int(oidcFlowTTL / time.Second),
		HttpOnly: true, Secure: true, SameSite: http.SameSiteLaxMode,
	})
	http.Redirect(w, r, target, http.StatusFound)
}

// handleAuthCallback completes a browser sign-in: the state must match the
// flow this browser's cookie names, the code is redeemed with that flow's
// verifier, and the ID token is verified and matched to scopes exactly as the
// token exchange does, also requiring the flow's nonce. Success mints a token
// that expires with the session and starts a session with the method oidc.
func (s *Server) handleAuthCallback(w http.ResponseWriter, r *http.Request) {
	// The query carries the authorization code; nothing it leads to should
	// hand this URL to another site as a Referer.
	w.Header().Set("Referrer-Policy", "no-referrer")
	http.SetCookie(w, &http.Cookie{
		Name: oidcFlowCookie, Value: "", Path: "/", MaxAge: -1,
		HttpOnly: true, Secure: true, SameSite: http.SameSiteLaxMode,
	})
	if s.auditDB == nil || s.pepper == "" {
		writeSigninPage(w, http.StatusServiceUnavailable, "sign-in needs the audit database and the pepper, and this server has not loaded both")
		return
	}
	now := time.Now()
	var fl oidcFlow
	var ok bool
	if c, err := r.Cookie(oidcFlowCookie); err == nil && c.Value != "" {
		fl, ok = s.oidcFlows.take(c.Value, now)
	}
	if !ok {
		s.refuseOIDCSignin(w, r, http.StatusBadRequest, signinReasonNoFlow, idp.Result{},
			"this browser has no sign-in in progress, or it took longer than "+oidcFlowTTL.String()+"; start again from the sign-in button")
		return
	}
	who := idp.Result{Provider: fl.provider, Issuer: s.oidc.Issuer(fl.provider)}
	q := r.URL.Query()
	if e := q.Get("error"); e != "" {
		msg := who.Issuer + " refused the sign-in: " + e
		if d := q.Get("error_description"); d != "" {
			msg += ": " + d
		}
		s.refuseOIDCSignin(w, r, http.StatusUnauthorized, signinReasonProviderError, who, msg)
		return
	}
	if subtle.ConstantTimeCompare([]byte(q.Get("state")), []byte(fl.state)) != 1 {
		s.refuseOIDCSignin(w, r, http.StatusBadRequest, signinReasonStateMismatch, who,
			"the callback's state does not match the sign-in this browser started; start again from the sign-in button")
		return
	}
	code := q.Get("code")
	if code == "" {
		s.refuseOIDCSignin(w, r, http.StatusBadRequest, signinReasonMalformed, who, "the provider sent the browser back with no authorization code")
		return
	}
	res, err := s.oidc.Complete(r.Context(), fl.provider, s.oidcRedirectURL(), code, fl.verifier, fl.nonce)
	if err != nil {
		status := http.StatusUnauthorized
		var ref *idp.Refusal
		if errors.As(err, &ref) {
			status = ref.Status
		}
		if res.Issuer == "" {
			res.Issuer = who.Issuer
		}
		res.Provider = fl.provider
		s.refuseOIDCSignin(w, r, status, signinReasonOIDCRefused, res, err.Error())
		return
	}

	token, tokenID, err := mintToken()
	sessionID, err2 := randomToken()
	if err := errors.Join(err, err2); err != nil {
		writeSigninPage(w, http.StatusInternalServerError, "internal error")
		return
	}
	expires := now.Add(s.cfg.ResolveWebSessionTTL())
	principal := audit.Principal{Subject: res.Subject, Issuer: res.Issuer}
	label := truncateField("oidc-web:"+res.Provider+":"+res.Subject, maxDetailField)
	scope := res.Scopes.String()
	ctx := audit.WithPrincipal(r.Context(), principal)
	if err := s.auditDB.InsertExchangedToken(ctx, tokenID, label, audit.HashToken(token, s.pepper), scope, expires, principal); err != nil {
		s.logger.Error("browser sign-in: store token failed", "error", err)
		writeSigninPage(w, http.StatusInternalServerError, "internal error")
		return
	}
	if err := s.auditDB.InsertWebSession(ctx, sessionIDHash(sessionID, s.pepper), tokenID, audit.SessionMethodOIDC, now, expires); err != nil {
		s.logger.Error("browser sign-in: store session failed", "error", err)
		_, _ = s.auditDB.DeleteToken(context.WithoutCancel(ctx), tokenID)
		writeSigninPage(w, http.StatusInternalServerError, "internal error")
		return
	}
	http.SetCookie(w, &http.Cookie{
		Name: sessionCookieName, Value: sessionID, Path: "/",
		MaxAge:   max(1, int(expires.Sub(now)/time.Second)),
		HttpOnly: true, Secure: true, SameSite: http.SameSiteLaxMode,
	})
	expiry := expires.UTC().Format(time.RFC3339)
	tok := audit.TokenHash{ID: tokenID, Scope: scope, Subject: res.Subject, Issuer: res.Issuer, ExpiresAt: &expires}
	s.recordSession(withToken(r, tok).Context(), r, audit.EventCreate, tokenID, map[string]string{
		"session_method": audit.SessionMethodOIDC, "subject": res.Subject, "issuer": res.Issuer,
		"provider": res.Provider, "scope": scope, "expires_at": expiry,
	})
	s.logger.Info("web session started", "method", audit.SessionMethodOIDC, "provider", res.Provider,
		"subject", res.Subject, "scope", scope, "token_id", tokenID, "client_ip", ClientIP(r))
	http.Redirect(w, r, s.cfg.ResolvePublicURL("")+"/", http.StatusSeeOther)
}

// refuseOIDCSignin answers a refused browser sign-in with a page naming the
// reason, and writes the session_refused row naming the subject and issuer
// as far as the refusal got.
func (s *Server) refuseOIDCSignin(w http.ResponseWriter, r *http.Request, status int, reason string, who idp.Result, msg string) {
	s.recordOIDCRefusal(r, reason, who, msg)
	writeSigninPage(w, status, msg)
}

// recordOIDCRefusal logs a refused browser sign-in and writes its
// session_refused row. msg must never carry the code, the ID token or the
// verifier: it lands in both.
func (s *Server) recordOIDCRefusal(r *http.Request, reason string, who idp.Result, msg string) {
	extra := map[string]string{"session_method": audit.SessionMethodOIDC, "reason": reason, "error": msg}
	for k, v := range map[string]string{"provider": who.Provider, "issuer": who.Issuer, "subject": who.Subject} {
		if v != "" {
			extra[k] = v
		}
	}
	s.logger.Warn("web sign-in refused", "method", audit.SessionMethodOIDC, "reason", reason, "provider", who.Provider,
		"issuer", who.Issuer, "subject", who.Subject, "error", msg, "client_ip", ClientIP(r))
	recordDenial(s.auditDB, r, audit.DenialSessionRefused, extra)
}

var signinPage = template.Must(template.New("signin").Parse(`<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><title>bodega sign-in refused</title></head>
<body><h1>Sign-in refused</h1><p>{{.}}</p><p><a href="/">Back to bodega</a></p></body></html>
`))

func writeSigninPage(w http.ResponseWriter, status int, msg string) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = signinPage.Execute(w, msg)
}
