package server

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/ravinald/bodega/internal/audit"
	"github.com/ravinald/bodega/internal/manifest"
)

// ---- OCI registry auth -----------------------------------------------------
//
// With oci_local_registry set, the /v2/ ping answers an unauthenticated
// client 401 with a Bearer challenge naming /v2/token. Docker Engine's
// classic push path learns challenges from that ping alone and never from
// the request that needs them, so a challenge only on the push routes leaves
// its saved credential unsent. Bearer rather than Basic, because Docker,
// containerd and podman refuse every request to a Basic-challenged host that
// they hold no credential for, which would fail the anonymous mirrored pulls
// that make up most of this route's traffic; under Bearer they fetch an
// anonymous token and carry on.
//
// The token endpoint takes a bodega token as the Basic password (any
// username), or as the password of an OAuth2 password grant, and answers with
// an opaque bearer that stands for it on this server for ociBearerTTL. The
// bearer is never the token itself, so no response carries the token.

const (
	ociTokenPath       = "/v2/token"
	ociBearerPrefix    = "bodega-oci."
	ociAnonymousBearer = ociBearerPrefix + "anonymous"
	// ociBearerTTL is how long a minted bearer resolves. Clients are told
	// ociBearerExpiresIn, shorter, so they fetch a fresh one before it lapses.
	ociBearerTTL       = 30 * time.Minute
	ociBearerExpiresIn = 15 * time.Minute
	// ociBearerCap bounds the bearers held at once. Only a valid token mints
	// one, so the bound is against a token holder looping, not a stranger.
	ociBearerCap = 10000
)

// ociBearerStore maps each bearer the token endpoint minted to the token it
// stands for. In memory: one server serves a spool_dir (lockSpoolDir), and a
// bearer lost to a restart costs the client one token fetch.
type ociBearerStore struct {
	mu sync.Mutex
	m  map[string]ociBearer
}

type ociBearer struct {
	cred    string
	expires time.Time
}

func (b *ociBearerStore) mint(cred string, now time.Time) string {
	raw := make([]byte, 24)
	_, _ = rand.Read(raw)
	id := ociBearerPrefix + hex.EncodeToString(raw)
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.m == nil {
		b.m = map[string]ociBearer{}
	}
	for k, v := range b.m {
		if now.After(v.expires) {
			delete(b.m, k)
		}
	}
	for k := range b.m {
		if len(b.m) < ociBearerCap {
			break
		}
		delete(b.m, k)
	}
	b.m[id] = ociBearer{cred: cred, expires: now.Add(ociBearerTTL)}
	return id
}

func (b *ociBearerStore) resolve(id string, now time.Time) (string, bool) {
	b.mu.Lock()
	defer b.mu.Unlock()
	v, ok := b.m[id]
	if !ok || now.After(v.expires) {
		return "", false
	}
	return v.cred, true
}

// ociAuthMiddleware answers the token endpoint, swaps a minted bearer for
// the token it stands for so every gate downstream reads the token as it
// would from any client, and challenges an unauthenticated ping. With
// oci_local_registry empty it does nothing: nothing under /v2/ needs a
// credential then, and the ping stays the bare 200 every mirror client got.
func (s *Server) ociAuthMiddleware(tokens *tokenCache) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if s.ociLocalRegistry() == "" || !strings.HasPrefix(r.URL.Path, "/v2/") {
				next.ServeHTTP(w, r)
				return
			}
			if r.URL.Path == ociTokenPath {
				s.serveOCIToken(w, r, tokens)
				return
			}
			now := time.Now()
			anonymous := false
			if bearer, ok := bearerOf(r); ok && strings.HasPrefix(bearer, ociBearerPrefix) {
				r = r.Clone(r.Context())
				if cred, ok := s.ociBearers.resolve(bearer, now); ok {
					r.Header.Set("Authorization", "Bearer "+cred)
				} else {
					r.Header.Del("Authorization")
					anonymous = true
				}
			}
			if r.URL.Path == "/v2/" && (r.Method == http.MethodGet || r.Method == http.MethodHead) && !anonymous {
				cred, _ := credentialFrom(r)
				if cred == "" || tokens.match(cred, s.pepper, now) == nil {
					s.ociChallenge(w, r, "authentication required: fetch a token from the realm this challenge names, with a bodega token as the password")
					return
				}
			}
			next.ServeHTTP(w, r)
		})
	}
}

// ociChallenge is the 401 that sends a registry client to the token endpoint.
func (s *Server) ociChallenge(w http.ResponseWriter, r *http.Request, msg string) {
	realm := requestScheme(r) + "://" + r.Host + ociTokenPath
	w.Header().Set("WWW-Authenticate", fmt.Sprintf(`Bearer realm=%q,service="bodega"`, realm))
	writeOCIAuthError(w, r, http.StatusUnauthorized, "UNAUTHORIZED", msg)
}

// writeOCIAuthError answers in the distribution spec's error form, through
// the OCI error writer when one wraps the request.
func writeOCIAuthError(w http.ResponseWriter, r *http.Request, status int, code, msg string) {
	w.Header().Set("Cache-Control", "no-store")
	if ow, ok := r.Context().Value(ociOuterKey{}).(*ociResponseWriter); ok {
		ow.writeError(status, code, msg)
		return
	}
	body, _ := json.Marshal(map[string]any{"errors": []map[string]string{{"code": code, "message": msg}}})
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_, _ = w.Write(body)
}

// serveOCIToken is the token endpoint: the distribution token protocol over
// GET with Basic credentials, and the OAuth2 password grant over POST, which
// containerd tries first.
//
// A credential matching no token is refused, so docker login fails on a bad
// password, unless every scope the client asks for is a pull: Docker Engine
// sends its Docker Hub login to a registry mirror, and refusing it would turn
// every mirrored pull into a silent fall back to Docker Hub. A valid token
// that cannot read OCI gets the anonymous bearer for a pull of a mirrored
// name, so a CI login with write:oci alone still pulls its base images.
func (s *Server) serveOCIToken(w http.ResponseWriter, r *http.Request, tokens *tokenCache) {
	var cred string
	q := r.URL.Query()
	switch r.Method {
	case http.MethodGet, http.MethodHead:
		cred, _ = credentialFrom(r)
	case http.MethodPost:
		if err := r.ParseForm(); err != nil {
			writeOCIAuthError(w, r, http.StatusBadRequest, "UNSUPPORTED", "the token request body is not a form: "+err.Error())
			return
		}
		if gt := r.PostForm.Get("grant_type"); gt != "password" {
			writeOCIAuthError(w, r, http.StatusBadRequest, "UNSUPPORTED",
				fmt.Sprintf("grant_type %q is not taken; bodega issues no refresh tokens, so send grant_type=password with a bodega token as the password.", gt))
			return
		}
		cred = r.PostForm.Get("password")
		q = r.PostForm
	default:
		w.Header().Set("Allow", "GET, HEAD, POST")
		writeOCIAuthError(w, r, http.StatusMethodNotAllowed, "UNSUPPORTED", r.Method+" is not accepted on the token endpoint.")
		return
	}
	now := time.Now()
	bearer := ociAnonymousBearer
	if cred != "" {
		pull, local := s.ociTokenScopes(q["scope"])
		tok := tokens.match(cred, s.pepper, now)
		switch {
		case tok == nil && pull:
			// Credentials for some other registry; served as anonymous.
		case tok == nil:
			recordDenialFor(s.auditDB, r, manifest.TypeOCI, "", "", audit.DenialTokenInvalid,
				map[string]string{"route": "oci-token", "hash_prefix": hashPrefix(audit.HashToken(cred, s.pepper))})
			w.Header().Set("WWW-Authenticate", `Basic realm="bodega"`)
			writeOCIAuthError(w, r, http.StatusUnauthorized, "UNAUTHORIZED", "the password matches no token on this server, or the token has expired")
			return
		case pull && !local && !ociTokenReads(*tok):
		default:
			bearer = s.ociBearers.mint(cred, now)
		}
	}
	body, _ := json.Marshal(map[string]any{
		"token": bearer, "access_token": bearer,
		"expires_in": int(ociBearerExpiresIn.Seconds()), "issued_at": now.UTC().Format(time.RFC3339),
	})
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	if r.Method != http.MethodHead {
		_, _ = w.Write(body)
	}
}

// ociTokenScopes reads the scope parameters of a token request: pull when
// there is at least one and every one asks for pull alone, and local when any
// names a repository under oci_local_registry. A request with no scope is a
// login.
func (s *Server) ociTokenScopes(scopes []string) (pull, local bool) {
	pull = len(scopes) > 0
	for _, raw := range scopes {
		for _, sc := range strings.Fields(raw) {
			kind, rest, _ := strings.Cut(sc, ":")
			i := strings.LastIndex(rest, ":")
			if kind != "repository" || i < 0 {
				pull = false
				continue
			}
			name, actions := rest[:i], rest[i+1:]
			if registry, _ := ociRegistryOf(name, ""); registry == s.ociLocalRegistry() {
				local = true
			}
			for _, a := range strings.Split(actions, ",") {
				if a != "pull" {
					pull = false
				}
			}
		}
	}
	return pull, local
}

func ociTokenReads(tok audit.TokenHash) bool {
	scopes, err := audit.ParseScopes(tok.Scope)
	return err == nil && scopes.Allows(audit.ScopeRead, manifest.TypeOCI)
}
