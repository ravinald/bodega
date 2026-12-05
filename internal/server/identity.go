package server

import (
	"context"
	"crypto/subtle"
	"encoding/base64"
	"fmt"
	"net/http"
	"net/netip"
	"sort"
	"strings"
	"time"

	"github.com/ravinald/bodega/internal/audit"
)

// Identity returns the host an identity binding resolved this request to, or
// "" when nothing bound it. Never a substitute for ClientIP: the deny list
// matched on the address, and an audit row that dropped it would lose which of
// an identity's addresses asked.
func Identity(r *http.Request) string {
	return identityMatchOf(r).Identity
}

// callerName is the name a row that records who asked carries: a token
// binding's identity, else an exchanged or device-flow token's
// <issuer>#<subject>, else whatever binding matched. That is the order the
// override quorum counts a caller in, so the requester a queue or discovery
// row names is the voter an override would name.
//
// It names and never decides. A profile, an identity hold and the client
// binding checks read Identity, because a principal was never bound to any
// of them and must not select one.
func callerName(r *http.Request) string {
	if m := identityMatchOf(r); m.Kind == audit.BindToken && m.Identity != "" {
		return m.Identity
	}
	if p, ok := audit.PrincipalFrom(r.Context()); ok {
		return p.Identity()
	}
	return Identity(r)
}

// identityMatchOf is the binding IdentityMiddleware resolved this request
// through. A handler reporting which rule matched reads it here rather than
// resolving again: a binding table reloaded in between would answer for a
// different generation than the one that decided the request's identity.
func identityMatchOf(r *http.Request) identityMatch {
	m, _ := r.Context().Value(identityKey).(identityMatch)
	return m
}

// credentialForm names how a request carried its credential. It is recorded on
// nothing and returned for the sake of the tests and error text: eight clients
// reach this server through three header shapes, and knowing which one arrived
// is how a support question about "apt sends no credential" gets answered.
type credentialForm string

const (
	formNone   credentialForm = ""
	formBearer credentialForm = "bearer" // npm _authToken, curl -H, helm --pass-credentials over Bearer
	formBasic  credentialForm = "basic"  // apt auth.conf.d, pip index URL, go .netrc, helm --username, git, curl --netrc
	formRaw    credentialForm = "raw"    // cargo: the registry token verbatim, no scheme
)

// credentialFrom pulls the candidate token out of a request's Authorization
// header. It is deliberately protocol-blind: the eight clients bodega serves
// reach it through three header shapes, and which route the request landed on
// says nothing about which shape its client chose.
//
//	Bearer <token>          npm writes _authToken; curl and helm can be told to
//	Basic  <base64 u:p>     apt, pip, go, helm, git, wget — every netrc-shaped path
//	<token>                 cargo, which sends the registry token with no scheme
//
// On Basic, the password wins and the username is the fallback. Both spellings
// are in the field: apt's auth.conf.d, go's .netrc and git's credential store
// all carry a login plus the secret, while a pip index URL of the form
// https://<token>@host/pypi/simple/ has only the user half to put it in.
func credentialFrom(r *http.Request) (string, credentialForm) {
	h := strings.TrimSpace(r.Header.Get("Authorization"))
	if h == "" {
		return "", formNone
	}
	// Cut before trimming the remainder, so "Bearer " is a scheme with an
	// empty value rather than a bare word that looks like cargo's token.
	scheme, rest, _ := strings.Cut(h, " ")
	rest = strings.TrimSpace(rest)
	switch strings.ToLower(scheme) {
	case "bearer", "token":
		if rest == "" {
			return "", formNone
		}
		return rest, formBearer
	case "basic":
		raw, err := base64.StdEncoding.DecodeString(rest)
		if err != nil {
			return "", formNone
		}
		user, pass, ok := strings.Cut(string(raw), ":")
		if !ok {
			return "", formNone
		}
		if pass != "" {
			return pass, formBasic
		}
		if user != "" {
			return user, formBasic
		}
		return "", formNone
	}
	if rest == "" && !knownScheme(scheme) {
		// One word, no scheme bodega recognizes. Cargo sends its registry
		// token exactly this way and nothing else bodega speaks to does.
		return scheme, formRaw
	}
	// Digest, Negotiate and anything else with a scheme bodega does not speak.
	// Reading the remainder as a token would attribute a request to whichever
	// identity happened to collide with a base64 blob.
	return "", formNone
}

// knownScheme names the HTTP auth schemes that mean "the value follows", so a
// scheme with nothing after it is a malformed header rather than cargo's
// credential. Digest and Negotiate are here for that reason alone: bodega
// speaks neither, and both must yield no credential either way.
func knownScheme(s string) bool {
	switch strings.ToLower(s) {
	case "bearer", "token", "basic", "digest", "negotiate", "ntlm":
		return true
	}
	return false
}

// cidrBinding is one CIDR binding parsed for matching, kept alongside the
// prefix length resolution sorts on.
type cidrBinding struct {
	prefix   netip.Prefix
	identity string
}

// identitySet is one resolved answer for the whole binding table, plus the
// token hashes a token binding is keyed through. Swapped whole for the same
// reason aclSet is: a request must never see a token binding from one
// generation and a CIDR binding from the next.
//
// cidr is sorted longest prefix first, so the first match is the answer.
type identitySet struct {
	byToken map[string]string // token id -> identity
	actors  map[string]string // token id -> who made its binding
	cidr    []cidrBinding
	tokens  []audit.TokenHash
}

// token returns the token with id, or nil when this generation of the set
// does not hold it: revoked, or no longer keyed by any binding.
func (s *identitySet) token(id string) *audit.TokenHash {
	for i := range s.tokens {
		if s.tokens[i].ID == id {
			return &s.tokens[i]
		}
	}
	return nil
}

// newIdentitySet parses the table into the shape the read path matches
// against. An unparseable CIDR row is skipped rather than emptying the set: a
// binding table that loses every row on one bad entry would attribute the
// whole fleet to nobody, silently.
func newIdentitySet(bindings []audit.IdentityBinding, tokens []audit.TokenHash) *identitySet {
	set := &identitySet{byToken: make(map[string]string, len(bindings)), actors: make(map[string]string, len(bindings)), tokens: tokens}
	for _, b := range bindings {
		switch b.Kind {
		case audit.BindToken:
			set.byToken[b.Key] = b.Identity
			set.actors[b.Key] = b.Actor
		case audit.BindCIDR:
			p, err := netip.ParsePrefix(b.Key)
			if err != nil {
				continue
			}
			set.cidr = append(set.cidr, cidrBinding{prefix: p.Masked(), identity: b.Identity})
		}
	}
	sort.SliceStable(set.cidr, func(i, j int) bool {
		return set.cidr[i].prefix.Bits() > set.cidr[j].prefix.Bits()
	})
	return set
}

// identityMatch is the binding a request resolved through: which kind, and
// the token id or CIDR it matched. A client plan names it, because a host
// resolving to the wrong name is a support question only the matched row
// answers.
type identityMatch struct {
	Identity string
	Kind     string
	Key      string
}

// String is the form a plan record carries, "token:<id>" or "cidr:<prefix>".
func (m identityMatch) String() string {
	if m.Identity == "" {
		return ""
	}
	return m.Kind + ":" + m.Key
}

// resolve answers "which host is this" in one fixed order: the bound token,
// then the longest-prefix bound CIDR, then unidentified. Nothing here reads a
// map in range order, so two requests carrying the same credential from the
// same address can never resolve differently.
//
// The token wins because it is the precise answer: an operator who issued a
// credential to one host said more about that host than the subnet it happens
// to sit in. A credential that resolves to no token, or to a token nothing is
// bound to, falls through to the CIDR rather than refusing — this path adds
// attribution, never admission, and a request that would have been served
// yesterday is served today.
//
// cidrTrusted is the caller's answer to "may this address name a host", which
// is false for an address a forwarded header asserted on an instance that has
// not said which proxies it believes. See Server.cidrAddressTrusted.
func (s *identitySet) resolve(cred, clientIP, pepper string, now time.Time, cidrTrusted bool) string {
	return s.match(cred, clientIP, pepper, now, cidrTrusted).Identity
}

// match is resolve with the binding that answered.
func (s *identitySet) match(cred, clientIP, pepper string, now time.Time, cidrTrusted bool) identityMatch {
	if s == nil {
		return identityMatch{}
	}
	if cred != "" && len(s.byToken) > 0 {
		if id, tokenID := s.identityForToken(cred, pepper, now); id != "" {
			return identityMatch{Identity: id, Kind: audit.BindToken, Key: tokenID}
		}
	}
	if !cidrTrusted {
		return identityMatch{}
	}
	addr, err := netip.ParseAddr(clientIP)
	if err != nil {
		return identityMatch{}
	}
	addr = addr.Unmap()
	for _, b := range s.cidr {
		if b.prefix.Contains(addr) {
			return identityMatch{Identity: b.identity, Kind: audit.BindCIDR, Key: b.prefix.String()}
		}
	}
	return identityMatch{}
}

// identityForToken hashes the presented credential and returns the identity
// bound to the token it matches, with that token's id. An expired token
// identifies nobody: the row that revoked it is the operator saying this host
// is no longer that host.
func (s *identitySet) identityForToken(cred, pepper string, now time.Time) (identity, tokenID string) {
	incoming := audit.HashToken(cred, pepper)
	for i := range s.tokens {
		if subtle.ConstantTimeCompare([]byte(incoming), []byte(s.tokens[i].Hash)) != 1 {
			continue
		}
		if exp := s.tokens[i].ExpiresAt; exp != nil && exp.Before(now) {
			return "", ""
		}
		if id := s.byToken[s.tokens[i].ID]; id != "" {
			return id, s.tokens[i].ID
		}
		return "", ""
	}
	return "", ""
}

// IdentityMiddleware stashes the resolved identity in the request context, so
// every audit and discovery write downstream names the host rather than only
// the address it came from.
//
// resolve is called per request rather than per chain build, on the same rule
// the ACL lists follow: a binding written on a running server takes effect
// without the chain being rebuilt.
//
// It admits nothing and refuses nothing. A request with no credential, an
// unknown credential or an expired one reaches the next handler exactly as it
// did before this middleware existed; all that changes is what the row says.
func IdentityMiddleware(resolve func(*http.Request) identityMatch) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		if resolve == nil {
			return next
		}
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			m := resolve(r)
			if m.Identity == "" {
				next.ServeHTTP(w, r)
				return
			}
			next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), identityKey, m)))
		})
	}
}

// identityNow returns the current binding set, refreshing it when the cache
// has aged out. Same TTL and same double-check as aclNow. `bodega identity
// bind` and `unbind` do not wait on the TTL: they signal the server, and
// refreshAdmission installs the new set on the signal's goroutine. The TTL
// is the floor under a write that reached the table some other way.
func (s *Server) identityNow() *identitySet {
	if set := s.identityCached(); set != nil {
		return set
	}
	s.identityMu.Lock()
	defer s.identityMu.Unlock()
	if set := s.identityCached(); set != nil {
		return set
	}
	set, _ := s.resolveIdentities(context.Background())
	return s.storeIdentities(set)
}

func (s *Server) identityCached() *identitySet {
	set := s.identity.Load()
	if set == nil {
		return nil
	}
	if time.Since(time.Unix(0, s.identityAt.Load())) >= aclCacheTTL {
		return nil
	}
	return set
}

func (s *Server) storeIdentities(set *identitySet) *identitySet {
	s.identity.Store(set)
	s.identityAt.Store(time.Now().UnixNano())
	return set
}

// refreshIdentities re-reads the binding table regardless of cache age, so
// SIGHUP lands a binding change at once rather than within the TTL. The error
// says the installed set is not the table's current contents.
func (s *Server) refreshIdentities(ctx context.Context) error {
	s.identityMu.Lock()
	defer s.identityMu.Unlock()
	set, err := s.resolveIdentities(ctx)
	s.storeIdentities(set)
	return err
}

// resolveIdentities reads the binding table and the token hashes it keys on.
// A read that fails keeps the last good set rather than emptying: attributing
// the fleet to nobody because one query timed out would read in the audit
// trail as a fleet that stopped identifying itself. Either failure is also
// returned, because the set handed back then is not the one in the table.
func (s *Server) resolveIdentities(ctx context.Context) (*identitySet, error) {
	if s.auditDB == nil {
		return newIdentitySet(nil, nil), nil
	}
	bindings, err := s.auditDB.ListIdentityBindings(ctx)
	if err != nil {
		s.logger.Error("could not read the identity bindings; keeping the last set",
			"error", err)
		err = fmt.Errorf("read identity bindings: %w", err)
		if set := s.identity.Load(); set != nil {
			return set, err
		}
		return newIdentitySet(nil, nil), err
	}
	var tokens []audit.TokenHash
	if hasTokenBinding(bindings) {
		tokens, err = s.auditDB.GetTokenHashes(ctx)
		if err != nil {
			s.logger.Error("could not read token hashes for identity resolution; token bindings are inert until this clears",
				"error", err)
			err = fmt.Errorf("read token hashes for identity bindings: %w", err)
		}
	}
	return newIdentitySet(bindings, tokens), err
}

func hasTokenBinding(bindings []audit.IdentityBinding) bool {
	for _, b := range bindings {
		if b.Kind == audit.BindToken {
			return true
		}
	}
	return false
}

// identityFunc hands the middleware a live view of the binding table.
func (s *Server) identityFunc() func(*http.Request) identityMatch {
	return s.identityMatchFor
}

// identityMatchFor resolves r against the current binding table.
func (s *Server) identityMatchFor(r *http.Request) identityMatch {
	set := s.identityNow()
	if len(set.byToken) == 0 && len(set.cidr) == 0 {
		return identityMatch{}
	}
	if tok, ok := sessionTokenOf(r); ok {
		if id := set.byToken[tok.ID]; id != "" {
			return identityMatch{Identity: id, Kind: audit.BindToken, Key: tok.ID}
		}
		return set.match("", ClientIP(r), s.pepper, time.Now(), cidrAddressTrusted(r))
	}
	cred, _ := credentialFrom(r)
	return set.match(cred, ClientIP(r), s.pepper, time.Now(), cidrAddressTrusted(r))
}

// cidrAddressTrusted reports whether this request's address may name a host.
//
// The hazard a CIDR binding carries is not the address, it is the header. With
// trusted_proxies left at the built-in default, loopback plus RFC 1918, any
// peer in that range has its X-Real-IP believed verbatim, so it can claim an
// address inside a bound network and collect that identity. An address read
// off the connection carries no such claim: it is whatever completed a
// handshake, and nothing a client writes changes it.
//
// So the gate is per request and on provenance. A forwarded address names a
// host only once the operator has answered trusted_proxies, which is them
// naming the peers whose headers they believe. A direct peer address always
// names a host, because refusing it would make CIDR bindings inert on every
// install that never put a proxy in front of bodega — the read-only hosts the
// binding kind exists for.
//
// Both halves come from the one snapshot RealIPMiddleware took. Re-reading the
// ACL set here instead would let a reload arriving between the two middlewares
// answer "was the proxy named" for a header this request had already believed
// under the old set, and an excluded peer would collect the identity with
// nothing logged.
func cidrAddressTrusted(r *http.Request) bool {
	if !clientIPForwarded(r) {
		return true
	}
	return trustedNetsConfigured(r)
}
