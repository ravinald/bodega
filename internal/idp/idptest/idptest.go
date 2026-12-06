// Package idptest runs a local OIDC issuer for tests: discovery, a JWKS that
// can rotate, a device authorization endpoint, an authorization code flow
// with PKCE, and ID tokens signed with whichever key is current.
package idptest

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sync"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
)

// Issuer is a running test issuer. Its URL is the issuer string tokens carry.
type Issuer struct {
	URL    string
	Server *httptest.Server

	mu      sync.Mutex
	key     *rsa.PrivateKey
	kid     string
	keys    []jose.JSONWebKey
	serial  int
	jwksHit int

	// DeviceIDToken is what the token endpoint returns as id_token once a
	// device code is redeemed. Empty means no id_token in the response.
	DeviceIDToken string

	// CodeClaims are the claims of the ID token an authorization code
	// redeems for. The token carries the nonce its authorization request
	// sent, unless CodeNonce is set, when it carries that instead.
	CodeClaims map[string]any
	CodeNonce  string
	// ClientSecret, when set, is the secret the token endpoint requires
	// for an authorization code.
	ClientSecret string

	t         testing.TB
	codes     map[string]AuthRequest
	redeemed  []Redemption
	authCount int
}

// AuthRequest is an authorization request the issuer received.
type AuthRequest struct {
	ClientID, RedirectURI, State, Nonce, Scope string
	Challenge, ChallengeMethod                 string
}

// Redemption is an authorization code the token endpoint was asked to redeem,
// and what it answered with.
type Redemption struct {
	Code, Verifier, ClientID, ClientSecret string
	// IDToken is the ID token issued, "" when the redemption was refused.
	IDToken string
}

// New starts an issuer with one signing key. It is closed when t ends.
func New(t testing.TB) *Issuer {
	t.Helper()
	is := &Issuer{t: t, codes: map[string]AuthRequest{}}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /.well-known/openid-configuration", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, map[string]any{
			"issuer":                                is.URL,
			"jwks_uri":                              is.URL + "/jwks",
			"token_endpoint":                        is.URL + "/token",
			"authorization_endpoint":                is.URL + "/authorize",
			"device_authorization_endpoint":         is.URL + "/device",
			"id_token_signing_alg_values_supported": []string{"RS256"},
		})
	})
	mux.HandleFunc("GET /jwks", func(w http.ResponseWriter, r *http.Request) {
		is.mu.Lock()
		is.jwksHit++
		set := jose.JSONWebKeySet{Keys: append([]jose.JSONWebKey(nil), is.keys...)}
		is.mu.Unlock()
		writeJSON(w, set)
	})
	mux.HandleFunc("POST /device", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, map[string]any{
			"device_code":      "dev-code",
			"user_code":        "ABCD-EFGH",
			"verification_uri": is.URL + "/activate",
			"expires_in":       300,
			"interval":         1,
		})
	})
	mux.HandleFunc("GET /authorize", is.authorize)
	mux.HandleFunc("POST /token", func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		if r.PostForm.Get("grant_type") == "authorization_code" {
			is.redeem(w, r)
			return
		}
		if r.PostForm.Get("device_code") != "dev-code" {
			w.WriteHeader(http.StatusBadRequest)
			writeJSON(w, map[string]string{"error": "invalid_grant"})
			return
		}
		body := map[string]any{"access_token": "at", "token_type": "Bearer", "expires_in": 300}
		if is.DeviceIDToken != "" {
			body["id_token"] = is.DeviceIDToken
		}
		writeJSON(w, body)
	})
	is.Server = httptest.NewServer(mux)
	is.URL = is.Server.URL
	t.Cleanup(is.Server.Close)
	is.Rotate(false)
	return is
}

// Rotate makes a new key current. With keepOld the old public key stays in
// the JWKS, as an issuer publishes during a rollover; without it the old key
// is gone, and tokens it signed stop verifying once the key set refetches.
func (is *Issuer) Rotate(keepOld bool) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		panic(err)
	}
	is.mu.Lock()
	defer is.mu.Unlock()
	is.serial++
	is.key, is.kid = key, fmt.Sprintf("k%d", is.serial)
	pub := jose.JSONWebKey{Key: key.Public(), KeyID: is.kid, Algorithm: "RS256", Use: "sig"}
	if keepOld {
		is.keys = append(is.keys, pub)
	} else {
		is.keys = []jose.JSONWebKey{pub}
	}
}

// JWKSFetches is how many times the JWKS has been read.
func (is *Issuer) JWKSFetches() int {
	is.mu.Lock()
	defer is.mu.Unlock()
	return is.jwksHit
}

// Token signs an ID token with the current key. iss, iat and exp default to
// this issuer, now and an hour from now unless claims sets them.
func (is *Issuer) Token(t testing.TB, claims map[string]any) string {
	t.Helper()
	c := map[string]any{
		"iss": is.URL,
		"iat": time.Now().Unix(),
		"exp": time.Now().Add(time.Hour).Unix(),
	}
	for k, v := range claims {
		c[k] = v
	}
	is.mu.Lock()
	key, kid := is.key, is.kid
	is.mu.Unlock()
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.RS256, Key: key},
		(&jose.SignerOptions{}).WithType("JWT").WithHeader("kid", kid))
	if err != nil {
		t.Fatalf("signer: %v", err)
	}
	raw, err := jwt.Signed(signer).Claims(c).Serialize()
	if err != nil {
		t.Fatalf("sign: %v", err)
	}
	return raw
}

// authorize records the request, issues a code for it and sends the browser
// straight back to redirect_uri, as a provider does once the person has
// signed in.
func (is *Issuer) authorize(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	req := AuthRequest{
		ClientID: q.Get("client_id"), RedirectURI: q.Get("redirect_uri"), State: q.Get("state"),
		Nonce: q.Get("nonce"), Scope: q.Get("scope"),
		Challenge: q.Get("code_challenge"), ChallengeMethod: q.Get("code_challenge_method"),
	}
	target, err := url.Parse(req.RedirectURI)
	if err != nil || q.Get("response_type") != "code" {
		http.Error(w, "bad authorization request", http.StatusBadRequest)
		return
	}
	is.mu.Lock()
	is.authCount++
	code := fmt.Sprintf("authcode-%d-%s", is.authCount, rand.Text())
	is.codes[code] = req
	is.mu.Unlock()
	back := target.Query()
	back.Set("code", code)
	back.Set("state", req.State)
	target.RawQuery = back.Encode()
	http.Redirect(w, r, target.String(), http.StatusFound)
}

// redeem answers the authorization_code grant: the code must be one this
// issuer issued and not yet redeemed, its S256 challenge must match
// code_verifier, and with ClientSecret set the client must present it.
func (is *Issuer) redeem(w http.ResponseWriter, r *http.Request) {
	rd := Redemption{Code: r.PostForm.Get("code"), Verifier: r.PostForm.Get("code_verifier"), ClientID: r.PostForm.Get("client_id"), ClientSecret: r.PostForm.Get("client_secret")}
	if id, secret, ok := r.BasicAuth(); ok {
		rd.ClientID, _ = url.QueryUnescape(id)
		rd.ClientSecret, _ = url.QueryUnescape(secret)
	}
	is.mu.Lock()
	req, ok := is.codes[rd.Code]
	delete(is.codes, rd.Code)
	wantSecret, claims, nonce := is.ClientSecret, is.CodeClaims, is.CodeNonce
	is.mu.Unlock()
	sum := sha256.Sum256([]byte(rd.Verifier))
	fail := func(status int, code string) {
		is.mu.Lock()
		is.redeemed = append(is.redeemed, rd)
		is.mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		_ = json.NewEncoder(w).Encode(map[string]string{"error": code})
	}
	switch {
	case wantSecret != "" && rd.ClientSecret != wantSecret:
		fail(http.StatusUnauthorized, "invalid_client")
		return
	case !ok || rd.ClientID != req.ClientID || r.PostForm.Get("redirect_uri") != req.RedirectURI:
		fail(http.StatusBadRequest, "invalid_grant")
		return
	case req.ChallengeMethod != "S256" || base64.RawURLEncoding.EncodeToString(sum[:]) != req.Challenge:
		fail(http.StatusBadRequest, "invalid_grant")
		return
	}
	c := map[string]any{"nonce": req.Nonce}
	if nonce != "" {
		c["nonce"] = nonce
	}
	for k, v := range claims {
		c[k] = v
	}
	rd.IDToken = is.Token(is.t, c)
	is.mu.Lock()
	is.redeemed = append(is.redeemed, rd)
	is.mu.Unlock()
	writeJSON(w, map[string]any{"access_token": "at", "token_type": "Bearer", "expires_in": 300, "id_token": rd.IDToken})
}

// Redeemed lists every authorization code redemption, in order.
func (is *Issuer) Redeemed() []Redemption {
	is.mu.Lock()
	defer is.mu.Unlock()
	return append([]Redemption(nil), is.redeemed...)
}

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(v)
}
