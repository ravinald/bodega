// Package idp verifies OIDC ID tokens from the providers oidc_providers
// configures and maps their claims onto bodega token scopes.
//
// It is the verification half of POST /api/v1/auth/exchange. Minting and
// storing the bodega token is the server's; this package answers "who is this
// and what may they do", or refuses with a reason fit to send back to the
// caller. A reason never carries the token itself.
package idp

import (
	"context"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"regexp"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"golang.org/x/oauth2"

	"github.com/ravinald/bodega/internal/audit"
	"github.com/ravinald/bodega/internal/config"
)

// rediscoverAfter is how long a provider that failed discovery waits before
// the next exchange tries it again. Without a floor, every CI job naming an
// unreachable issuer would hold a request open for the full client timeout.
const rediscoverAfter = time.Minute

// Registry holds one verifier per configured provider.
type Registry struct {
	providers []*provider
	client    *http.Client
	logger    *slog.Logger
	now       func() time.Time
}

type provider struct {
	cfg config.OIDCProvider

	mu       sync.Mutex
	verifier *oidc.IDTokenVerifier
	endpoint ProviderInfo
	authURL  string
	lastErr  error
	lastTry  time.Time
}

// ProviderInfo is what a client needs to sign in through a provider with the
// device authorization flow. DeviceAuthURL is empty for an issuer that offers
// no device flow, which is every CI issuer.
type ProviderInfo struct {
	Name          string `json:"name"`
	Issuer        string `json:"issuer"`
	ClientID      string `json:"client_id,omitempty"`
	DeviceAuthURL string `json:"device_authorization_endpoint,omitempty"`
	TokenURL      string `json:"token_endpoint,omitempty"`
}

// Result is a verified ID token mapped onto bodega scopes.
type Result struct {
	Provider string
	Issuer   string
	Subject  string
	Scopes   audit.Scopes
	Rule     int // index of the rule that matched
}

// Refusal is an exchange refused for a reason the caller may read. Status is
// the HTTP status to answer with.
type Refusal struct {
	Status int
	Reason string
}

func (r *Refusal) Error() string { return r.Reason }

func refuse(format string, args ...any) error {
	return &Refusal{Status: http.StatusUnauthorized, Reason: fmt.Sprintf(format, args...)}
}

// New builds a registry and discovers every provider before returning. One
// that cannot be reached is logged at ERROR and its tokens are refused until a
// later exchange reaches it; the others, and everything else the server does,
// carry on. client may be nil.
func New(ctx context.Context, providers []config.OIDCProvider, client *http.Client, logger *slog.Logger) *Registry {
	r := NewRegistry(providers, client, logger)
	r.Discover(ctx)
	return r
}

// NewRegistry builds a registry that has read nothing from any issuer. Each
// provider is discovered by Discover or by the first request that needs it,
// whichever comes first, so a caller that must not block on an issuer (a
// server that has yet to tell its supervisor it is ready) can build one.
func NewRegistry(providers []config.OIDCProvider, client *http.Client, logger *slog.Logger) *Registry {
	if client == nil {
		client = &http.Client{Timeout: 10 * time.Second}
	}
	if logger == nil {
		logger = slog.New(slog.DiscardHandler)
	}
	r := &Registry{client: client, logger: logger, now: time.Now}
	for _, pc := range providers {
		r.providers = append(r.providers, &provider{cfg: pc})
	}
	return r
}

// Discover fetches the discovery document of every provider not yet
// discovered, concurrently, and returns when each has answered or failed. A
// provider a request already discovered is left alone.
func (r *Registry) Discover(ctx context.Context) {
	if r == nil {
		return
	}
	var wg sync.WaitGroup
	for _, p := range r.providers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			p.mu.Lock()
			defer p.mu.Unlock()
			if p.verifier == nil {
				r.discoverLocked(ctx, p)
			}
		}()
	}
	wg.Wait()
}

// SetNow replaces the clock expiry is judged against. For tests.
func (r *Registry) SetNow(now func() time.Time) { r.now = now }

// Len is the number of configured providers.
func (r *Registry) Len() int {
	if r == nil {
		return 0
	}
	return len(r.providers)
}

// discoverLocked fetches p's discovery document and builds its verifier. The
// key set behind the verifier caches the issuer's keys and refetches them
// when a token names a key it does not hold, which is how a rotation lands.
func (r *Registry) discoverLocked(ctx context.Context, p *provider) {
	p.lastTry = r.now()
	dctx, cancel := context.WithTimeout(oidc.ClientContext(ctx, r.client), r.client.Timeout+time.Second)
	defer cancel()
	op, err := oidc.NewProvider(dctx, p.cfg.Issuer)
	if err != nil {
		p.lastErr = err
		r.logger.Error("OIDC provider unreachable; tokens it issues are refused until it answers",
			"provider", p.cfg.DisplayName(), "issuer", p.cfg.Issuer, "error", err)
		return
	}
	var extra struct {
		DeviceAuthURL string `json:"device_authorization_endpoint"`
	}
	_ = op.Claims(&extra)
	p.verifier = op.VerifierContext(oidc.ClientContext(context.Background(), r.client), &oidc.Config{
		SkipClientIDCheck: true, // aud is checked against audience and client_id below
		Now:               func() time.Time { return r.now() },
	})
	p.authURL = op.Endpoint().AuthURL
	p.endpoint = ProviderInfo{
		Name: p.cfg.DisplayName(), Issuer: p.cfg.Issuer, ClientID: p.cfg.ClientID,
		DeviceAuthURL: extra.DeviceAuthURL, TokenURL: op.Endpoint().TokenURL,
	}
	p.lastErr = nil
	r.logger.Info("OIDC provider discovered", "provider", p.cfg.DisplayName(), "issuer", p.cfg.Issuer)
}

// ready returns p's verifier, retrying discovery once the floor has passed.
func (r *Registry) ready(ctx context.Context, p *provider) (*oidc.IDTokenVerifier, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.verifier == nil && r.now().Sub(p.lastTry) >= rediscoverAfter {
		r.discoverLocked(ctx, p)
	}
	if p.verifier == nil {
		return nil, p.lastErr
	}
	return p.verifier, nil
}

// Providers lists every provider bodega login can sign in through: those with
// a client_id and a device authorization endpoint. A provider whose discovery
// has not succeeded is retried here on the same floor an exchange uses.
func (r *Registry) Providers(ctx context.Context) []ProviderInfo {
	if r == nil {
		return nil
	}
	var out []ProviderInfo
	for _, p := range r.providers {
		if p.cfg.ClientID == "" {
			continue
		}
		if _, err := r.ready(ctx, p); err != nil {
			continue
		}
		p.mu.Lock()
		info := p.endpoint
		p.mu.Unlock()
		if info.DeviceAuthURL != "" {
			out = append(out, info)
		}
	}
	return out
}

// Exchange verifies rawIDToken against the provider its issuer names and
// returns the scopes the first matching rule grants. Every failure is a
// *Refusal naming the issuer, and never the token.
func (r *Registry) Exchange(ctx context.Context, rawIDToken string) (Result, error) {
	if r == nil || len(r.providers) == 0 {
		return Result{}, &Refusal{Status: http.StatusNotFound, Reason: "no oidc_providers are configured on this server"}
	}
	return r.verify(ctx, rawIDToken, nil, "")
}

// verify is the exchange's verification and rule matching. With from set,
// the token must come from that provider and carry nonce, which is how a
// browser sign-in binds the ID token to the request that started it. A
// refusal after the signature verified returns the subject and issuer
// alongside it, for the audit row.
func (r *Registry) verify(ctx context.Context, rawIDToken string, from *provider, nonce string) (Result, error) {
	iss, err := unverifiedIssuer(rawIDToken)
	if err != nil {
		return Result{}, refuse("the ID token does not parse as a JWT: %v", err)
	}
	var p *provider
	for _, c := range r.providers {
		if c.cfg.Issuer == iss {
			p = c
			break
		}
	}
	if p == nil {
		return Result{}, refuse("issuer %q is not one of this server's oidc_providers", iss)
	}
	if from != nil && p != from {
		return Result{}, refuse("the ID token was issued by %s, not by %s, where this sign-in started", iss, from.cfg.Issuer)
	}
	v, err := r.ready(ctx, p)
	if err != nil {
		return Result{}, refuse("issuer %s could not be reached for its signing keys, so its tokens are refused: %v", iss, err)
	}
	tok, err := v.Verify(ctx, rawIDToken)
	if err != nil {
		var exp *oidc.TokenExpiredError
		if errors.As(err, &exp) {
			return Result{}, refuse("ID token from %s expired at %s", iss, exp.Expiry.UTC().Format(time.RFC3339))
		}
		return Result{}, refuse("ID token from %s failed verification: %v", iss, err)
	}
	who := Result{Provider: p.cfg.DisplayName(), Issuer: iss, Subject: tok.Subject}
	want := p.cfg.Audiences()
	if !slices.ContainsFunc(tok.Audience, func(a string) bool { return slices.Contains(want, a) }) {
		return who, refuse("ID token from %s is for audience %q; this server accepts %q", iss, tok.Audience, want)
	}
	if from != nil && subtle.ConstantTimeCompare([]byte(tok.Nonce), []byte(nonce)) != 1 {
		return who, refuse("ID token from %s carries a nonce that does not match the sign-in this browser started", iss)
	}
	var claims map[string]any
	if err := tok.Claims(&claims); err != nil {
		return who, refuse("ID token from %s carries claims that do not decode: %v", iss, err)
	}
	for i, rule := range p.cfg.Rules {
		if len(unmatched(rule, claims)) > 0 {
			continue
		}
		sc, err := audit.ParseScopes(rule.Scopes)
		if err != nil {
			return who, &Refusal{Status: http.StatusInternalServerError, Reason: fmt.Sprintf("rule %d for %s has scopes that do not parse: %v", i, iss, err)}
		}
		who.Scopes, who.Rule = sc, i
		return who, nil
	}
	return who, refuse("no rule for issuer %s matched: %s", iss, describeMisses(p.cfg.Rules, claims))
}

// ErrNoBrowserSignIn is the answer for a provider name that is not
// configured, has no client_id, or whose issuer names no authorization
// endpoint.
var ErrNoBrowserSignIn = errors.New("no provider by that name offers browser sign-in")

// browserScopes are the scopes a browser sign-in requests: the ones bodega
// login requests, so the same rules see the same claims.
var browserScopes = []string{oidc.ScopeOpenID, "profile", "email"}

// BrowserProviders names the providers a person can sign in through from the
// web page: those with a client_id whose issuer names an authorization
// endpoint.
func (r *Registry) BrowserProviders(ctx context.Context) []string {
	if r == nil {
		return nil
	}
	var out []string
	for _, p := range r.providers {
		if p.cfg.ClientID == "" {
			continue
		}
		if _, err := r.ready(ctx, p); err != nil {
			continue
		}
		p.mu.Lock()
		ok := p.authURL != ""
		p.mu.Unlock()
		if ok {
			out = append(out, p.cfg.DisplayName())
		}
	}
	return out
}

// OffersBrowserSignIn reports whether name is a configured provider with a
// client_id, before any discovery: the question a 404 answers.
func (r *Registry) OffersBrowserSignIn(name string) bool {
	p := r.byName(name)
	return p != nil && p.cfg.ClientID != ""
}

// Issuer is the configured issuer of the provider called name, "" for none.
func (r *Registry) Issuer(name string) string {
	if p := r.byName(name); p != nil {
		return p.cfg.Issuer
	}
	return ""
}

func (r *Registry) byName(name string) *provider {
	if r == nil {
		return nil
	}
	for _, p := range r.providers {
		if p.cfg.DisplayName() == name {
			return p
		}
	}
	return nil
}

// authCodeConfig is the OAuth client for the provider called name, sending
// the user back to redirectURL. A public client authenticates with its
// client_id in the form; one with a secret lets the library pick the style
// the token endpoint accepts.
func (r *Registry) authCodeConfig(ctx context.Context, name, redirectURL string) (*provider, *oauth2.Config, error) {
	p := r.byName(name)
	if p == nil || p.cfg.ClientID == "" {
		return nil, nil, ErrNoBrowserSignIn
	}
	if _, err := r.ready(ctx, p); err != nil {
		return p, nil, &Refusal{Status: http.StatusServiceUnavailable, Reason: fmt.Sprintf("issuer %s could not be reached for its discovery document: %v", p.cfg.Issuer, err)}
	}
	p.mu.Lock()
	ep := oauth2.Endpoint{AuthURL: p.authURL, TokenURL: p.endpoint.TokenURL, AuthStyle: oauth2.AuthStyleInParams}
	p.mu.Unlock()
	if ep.AuthURL == "" {
		return p, nil, ErrNoBrowserSignIn
	}
	secret, err := p.cfg.ClientSecret()
	if err != nil {
		r.logger.Error("OIDC client secret unreadable; browser sign-in through this provider is refused", "provider", name, "error", err)
		return p, nil, &Refusal{Status: http.StatusServiceUnavailable, Reason: fmt.Sprintf("the client secret for %s could not be read; the server log says why", name)}
	}
	if secret != "" {
		ep.AuthStyle = oauth2.AuthStyleAutoDetect
	}
	return p, &oauth2.Config{ClientID: p.cfg.ClientID, ClientSecret: secret, Endpoint: ep, RedirectURL: redirectURL, Scopes: browserScopes}, nil
}

// AuthCodeURL is where a browser starting sign-in through name is sent: an
// authorization code request carrying state, nonce and the S256 challenge of
// verifier.
func (r *Registry) AuthCodeURL(ctx context.Context, name, redirectURL, state, nonce, verifier string) (string, error) {
	_, cfg, err := r.authCodeConfig(ctx, name, redirectURL)
	if err != nil {
		return "", err
	}
	return cfg.AuthCodeURL(state, oidc.Nonce(nonce), oauth2.S256ChallengeOption(verifier)), nil
}

// Complete redeems an authorization code with verifier, then verifies the ID
// token it returns exactly as Exchange does, also requiring that it came from
// name and carries nonce. A refusal never carries the code, the token or the
// verifier: a token endpoint's error is reduced to its error code and
// description.
func (r *Registry) Complete(ctx context.Context, name, redirectURL, code, verifier, nonce string) (Result, error) {
	p, cfg, err := r.authCodeConfig(ctx, name, redirectURL)
	if err != nil {
		return Result{Provider: name, Issuer: r.Issuer(name)}, err
	}
	who := Result{Provider: name, Issuer: p.cfg.Issuer}
	tok, err := cfg.Exchange(context.WithValue(ctx, oauth2.HTTPClient, r.client), code, oauth2.VerifierOption(verifier))
	if err != nil {
		var re *oauth2.RetrieveError
		if !errors.As(err, &re) {
			return who, refuse("the token endpoint of %s could not be reached: %v", p.cfg.Issuer, err)
		}
		reason := re.ErrorCode
		if re.ErrorDescription != "" {
			reason += ": " + re.ErrorDescription
		}
		if reason == "" && re.Response != nil {
			reason = re.Response.Status
		}
		return who, refuse("%s refused the authorization code: %s", p.cfg.Issuer, reason)
	}
	raw, _ := tok.Extra("id_token").(string)
	if raw == "" {
		return who, refuse("%s answered the authorization code with no ID token; its OAuth client must allow the openid scope", p.cfg.Issuer)
	}
	return r.verify(ctx, raw, p, nonce)
}

// unverifiedIssuer reads iss from a JWT payload without checking anything.
// It picks which provider verifies the token, and nothing else trusts it.
func unverifiedIssuer(raw string) (string, error) {
	parts := strings.Split(raw, ".")
	if len(parts) != 3 {
		return "", fmt.Errorf("want 3 dot-separated parts, got %d", len(parts))
	}
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return "", fmt.Errorf("payload: %w", err)
	}
	var c struct {
		Iss string `json:"iss"`
	}
	if err := json.Unmarshal(payload, &c); err != nil {
		return "", fmt.Errorf("payload: %w", err)
	}
	if c.Iss == "" {
		return "", errors.New("no iss claim")
	}
	return c.Iss, nil
}

// unmatched returns the claim names in rule that claims does not satisfy.
func unmatched(rule config.OIDCRule, claims map[string]any) []string {
	var out []string
	for k, want := range rule.Claims {
		if !claimMatches(claims[k], want) {
			out = append(out, k)
		}
	}
	sort.Strings(out)
	return out
}

func claimMatches(got any, want string) bool {
	switch v := got.(type) {
	case string:
		return globMatch(want, v)
	case []any:
		for _, e := range v {
			if s, ok := e.(string); ok && globMatch(want, s) {
				return true
			}
		}
	case bool, float64:
		return globMatch(want, fmt.Sprint(v))
	}
	return false
}

// globMatch matches s against pattern, where * spans any run of characters
// including "/". path.Match would stop * at a slash, and every CI claim worth
// matching (repository, ref, job_workflow_ref) is made of slashes.
func globMatch(pattern, s string) bool {
	if !strings.Contains(pattern, "*") {
		return pattern == s
	}
	parts := strings.Split(pattern, "*")
	for i := range parts {
		parts[i] = regexp.QuoteMeta(parts[i])
	}
	return regexp.MustCompile("^" + strings.Join(parts, ".*") + "$").MatchString(s)
}

// describeMisses names, per rule, each claim that failed and what the token
// carried for it. Claim values are not secrets, and an operator fixing a rule
// needs to see what the job presented.
func describeMisses(rules []config.OIDCRule, claims map[string]any) string {
	var b strings.Builder
	for i, rule := range rules {
		if i > 0 {
			b.WriteString("; ")
		}
		fmt.Fprintf(&b, "rule %d:", i)
		for _, k := range unmatched(rule, claims) {
			got, present := claims[k]
			if !present {
				fmt.Fprintf(&b, " %s absent (want %q)", k, rule.Claims[k])
				continue
			}
			fmt.Fprintf(&b, " %s=%s (want %q)", k, claimString(got), rule.Claims[k])
		}
	}
	return b.String()
}

func claimString(v any) string {
	b, err := json.Marshal(v)
	if err != nil {
		return fmt.Sprint(v)
	}
	const max = 200
	if len(b) > max {
		return string(b[:max]) + "..."
	}
	return string(b)
}
