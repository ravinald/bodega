package server

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/ravinald/bodega/internal/audit"
	"github.com/ravinald/bodega/internal/config"
)

func TestReviewF125PublicURLDoesNotSecureHTTP(t *testing.T) {
	cases := []struct {
		name, remote, proto string
		want                int
	}{
		{"direct HTTP", outsideAddr, "", http.StatusForbidden},
		{"proxy reports HTTP", "10.1.2.3:4567", "http", http.StatusForbidden},
		{"proxy reports HTTPS", "10.1.2.3:4567", "https", http.StatusOK},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			s := newSessionServer(t, nil, func(c *config.Config) {
				c.PublicURL = sessOrigin
				c.TrustedProxies = []string{"10.1.2.3/32"}
			})
			r := httptest.NewRequest(http.MethodPost, "http://bodega.example"+authSessionPath,
				strings.NewReader(`{"token":"`+sessReadToken+`"}`))
			r.RemoteAddr = tc.remote
			if tc.proto != "" {
				r.Header.Set("X-Forwarded-Proto", tc.proto)
				r.Header.Set("X-Real-IP", "198.51.100.7")
			}
			rec := serve(s.handler(), r)
			if rec.Code != tc.want {
				t.Errorf("HTTP sign-in with public_url=https: status=%d; want %d", rec.Code, tc.want)
			}
			if tc.want == http.StatusForbidden && rec.Header().Get("Set-Cookie") != "" {
				t.Error("plaintext sign-in issued a session cookie")
			}
		})
	}
}

func TestReviewF125DefaultPortOrigin(t *testing.T) {
	s := newSessionServer(t, nil, func(c *config.Config) { c.PublicURL = sessOrigin + ":443" })
	h := s.handler()
	r := sessReq(http.MethodPost, authSessionPath, outsideAddr, "", `{"token":"`+sessReadToken+`"}`)
	r.Header.Set("Origin", sessOrigin)
	if rec := serve(h, r); rec.Code != http.StatusOK {
		t.Errorf("browser sign-in for public_url ending :443 = %d %s; want 200", rec.Code, rec.Body)
	}
	cookie, out, rec := signIn(t, h, outsideAddr, sessReadToken)
	if rec.Code != http.StatusOK || cookie == "" {
		t.Fatal("script sign-in did not create the fixture session")
	}
	r = sessReq(http.MethodDelete, authSessionPath, outsideAddr, cookie, "")
	r.Header.Set("Origin", sessOrigin)
	r.Header.Set(csrfHeader, out.CSRF)
	if rec := serve(h, r); rec.Code != http.StatusOK {
		t.Errorf("browser sign-out for public_url ending :443 = %d %s; want 200", rec.Code, rec.Body)
	}
}

func TestReviewF125NarrowSessionKeepsSignOutReachable(t *testing.T) {
	s := newSessionServer(t, nil, nil)
	h := s.handler()
	cookie, _, rec := signIn(t, h, outsideAddr, sessSuperToken)
	if rec.Code != http.StatusOK || cookie == "" {
		t.Fatal("superadmin sign-in did not start a session")
	}
	rec = serve(h, sessReq(http.MethodGet, "/", outsideAddr, cookie, ""))
	if !strings.Contains(rec.Body.String(), `id="session-bar"`) {
		t.Fatalf("page reload lost the sign-out control: status=%d body=%q", rec.Code, rec.Body.String())
	}
}

func TestReviewF125ExpiredSessionSignOutIsAudited(t *testing.T) {
	s := newSessionServer(t, nil, func(c *config.Config) { c.WebSessionTTL = "1ms" })
	h := s.handler()
	cookie, out, rec := signIn(t, h, outsideAddr, sessReadToken)
	if rec.Code != http.StatusOK || cookie == "" {
		t.Fatal("sign-in did not start a session")
	}
	time.Sleep(10 * time.Millisecond)
	r := sessReq(http.MethodDelete, authSessionPath, outsideAddr, cookie, "")
	r.Header.Set("Origin", sessOrigin)
	r.Header.Set(csrfHeader, out.CSRF)
	if rec := serve(h, r); rec.Code != http.StatusOK {
		t.Fatalf("sign-out = %d", rec.Code)
	}
	events, err := s.auditDB.Query(context.Background(), audit.Filter{Limit: 100})
	if err != nil {
		t.Fatal(err)
	}
	count := 0
	for _, e := range events {
		if e.EventType != audit.EventDelete || e.PkgType != "session" {
			continue
		}
		count++
		var details map[string]string
		if err := json.Unmarshal([]byte(e.Details), &details); err != nil {
			t.Fatal(err)
		}
		if details["session_method"] != audit.SessionMethodToken || e.ClientIP != "198.51.100.7" {
			t.Errorf("sign-out row lacks method or client: %+v", e)
		}
	}
	if count != 1 {
		t.Errorf("sign-out after expiry wrote %d session delete rows; want 1", count)
	}
}

func TestReviewF125CSRFRefusalKeepsPrincipal(t *testing.T) {
	s := newSessionServer(t, nil, nil)
	principal := audit.Principal{Subject: "alice", Issuer: "https://issuer.example"}
	token := sessReadToken + "_exchanged"
	if err := s.auditDB.InsertExchangedToken(context.Background(), "oidc-reader", "oidc-reader",
		audit.HashToken(token, invPepper), audit.ScopeRead, time.Now().Add(time.Hour), principal); err != nil {
		t.Fatal(err)
	}
	h := s.handler()
	cookie, out, rec := signIn(t, h, outsideAddr, token)
	if rec.Code != http.StatusOK || cookie == "" || out.Subject != principal.Subject || out.Issuer != principal.Issuer {
		t.Fatal("exchanged token did not start a session carrying its principal")
	}
	r := sessReq(http.MethodPost, "/api/v1/packages/npm", adminAddr, cookie, `{}`)
	r.Header.Set("Origin", sessOrigin)
	r.Header.Set(csrfHeader, "stale-tab-value")
	if rec := serve(h, r); rec.Code != http.StatusForbidden {
		t.Fatalf("stale CSRF request = %d; want 403", rec.Code)
	}
	r = sessReq(http.MethodPost, "/api/v1/packages/npm", adminAddr, "", `{}`)
	r.Header.Set("Authorization", "Bearer "+token)
	if rec := serve(h, r); rec.Code != http.StatusForbidden {
		t.Fatalf("read-only bearer mutation = %d; want 403", rec.Code)
	}
	rows, err := s.auditDB.Query(context.Background(), audit.Filter{Limit: 100})
	if err != nil {
		t.Fatal(err)
	}
	seen := map[string]bool{}
	for _, row := range rows {
		if row.Status != audit.DenialSessionCSRF && row.Status != audit.DenialTokenScope {
			continue
		}
		seen[row.Status] = true
		if row.Actor != principal.Subject || row.Identity != principal.Issuer {
			t.Errorf("%s audit actor=%q identity=%q; want %q and %q", row.Status,
				row.Actor, row.Identity, principal.Subject, principal.Issuer)
		}
	}
	if !seen[audit.DenialSessionCSRF] || !seen[audit.DenialTokenScope] {
		t.Fatalf("missing refusal rows: %v", seen)
	}
}

func TestReviewF125ReencryptedPlaintextSignin(t *testing.T) {
	s := newSessionServer(t, nil, func(c *config.Config) {
		c.PublicURL = sessOrigin
		c.TrustedProxies = []string{"127.0.0.1/32"}
	})
	backend := httptest.NewTLSServer(s.handler())
	defer backend.Close()
	target, err := url.Parse(backend.URL)
	if err != nil {
		t.Fatal(err)
	}
	proxy := &httputil.ReverseProxy{
		Transport: backend.Client().Transport,
		Rewrite: func(p *httputil.ProxyRequest) {
			p.SetURL(target)
			p.Out.Header.Set("X-Forwarded-Proto", p.In.URL.Scheme)
			p.Out.Header.Set("X-Real-IP", ClientIP(p.In))
		},
	}
	for _, tc := range []struct {
		proto string
		want  int
	}{
		{"http", http.StatusForbidden},
		{"https", http.StatusOK},
	} {
		t.Run(tc.proto, func(t *testing.T) {
			r := httptest.NewRequest(http.MethodPost, tc.proto+"://bodega.example"+authSessionPath,
				strings.NewReader(`{"token":"`+sessReadToken+`"}`))
			r.RemoteAddr = outsideAddr
			rec := serve(proxy, r)
			if rec.Code != tc.want {
				t.Errorf("TLS backend, trusted proxy reporting %s: status=%d; want %d", tc.proto, rec.Code, tc.want)
			}
			if tc.want == http.StatusForbidden && rec.Header().Get("Set-Cookie") != "" {
				t.Error("plaintext client hop issued a session cookie")
			}
		})
	}
}
