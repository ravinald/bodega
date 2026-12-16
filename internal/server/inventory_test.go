package server

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/ravinald/bodega/internal/admit"
	"github.com/ravinald/bodega/internal/audit"
	"github.com/ravinald/bodega/internal/config"
	"github.com/ravinald/bodega/internal/inventory/reconcile"
	"github.com/ravinald/bodega/internal/manifest"
)

//nolint:gosec // G101: test fixtures, not credentials.
const (
	invPepper   = "inventory-test-pepper"
	invToken    = "bodega_ak_inventory"
	fullToken   = "bodega_ak_full"
	outsideAddr = "198.51.100.7:40000"
	adminAddr   = "10.0.0.5:40000"
)

const cdxDoc = `{"bomFormat":"CycloneDX","specVersion":"1.6","metadata":{"timestamp":"2026-10-08T10:00:00Z"},
"components":[{"name":"curl","version":"8.5.0-2ubuntu10","purl":"pkg:deb/ubuntu/curl@8.5.0-2ubuntu10?arch=amd64"}]}`

// newInventoryServer builds a server with admin_permit_cidr on 10.0.0.0/8,
// so tokens are required there, and two CycloneDX instances: "hosts"
// enabled with a small body cap and "off" disabled. It mints one inventory
// token bound to web-01 and one full token bound to ops.
func newInventoryServer(t *testing.T, adminCIDR []string) *Server {
	t.Helper()
	dir := t.TempDir()
	cfg := &config.Config{
		AptCodename:     "noble",
		LogDir:          dir,
		StoragePath:     dir,
		AuditDB:         filepath.Join(dir, "audit.db"),
		AdminPermitCIDR: adminCIDR,
		AllowPlaintext:  true,
		InventorySources: map[string]config.InventorySource{
			"hosts": {"type": "cyclonedx", "enabled": true, "max_body_bytes": float64(4096)},
			"off":   {"type": "cyclonedx", "enabled": false},
		},
	}
	s := newServer(cfg, manifest.NewLocalStore(t.TempDir()), nil, "127.0.0.1:0",
		slog.New(slog.NewTextHandler(io.Discard, nil)))
	if s.auditDB == nil || s.inventory == nil {
		t.Fatalf("server built without audit db or inventory frame (inventoryErr=%v)", s.inventoryErr)
	}
	t.Cleanup(func() { _ = s.auditDB.Close() })
	s.pepper = invPepper
	ctx := context.Background()
	if err := s.auditDB.InsertScopedToken(ctx, "inv1", "web-01", audit.HashToken(invToken, invPepper), "", audit.ScopeInventory, "test-operator", nil); err != nil {
		t.Fatal(err)
	}
	if err := s.auditDB.InsertToken(ctx, "full1", "admin", audit.HashToken(fullToken, invPepper), "", nil); err != nil {
		t.Fatal(err)
	}
	for key, identity := range map[string]string{"inv1": "web-01", "full1": "ops"} {
		if _, err := s.auditDB.AddIdentityBinding(ctx, audit.IdentityBinding{Kind: audit.BindToken, Key: key, Identity: identity}); err != nil {
			t.Fatal(err)
		}
	}
	_ = s.refreshIdentities(ctx)
	return s
}

func send(s *Server, method, path, remote, token, body string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	req.RemoteAddr = remote
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	rec := httptest.NewRecorder()
	s.handler().ServeHTTP(rec, req)
	return rec
}

// A host outside admin_permit_cidr reaches the route its source registered,
// and the report lands under the identity its token is bound to.
func TestInventoryPushReachesRegisteredRouteFromOutsideAdminCIDR(t *testing.T) {
	s := newInventoryServer(t, []string{"10.0.0.0/8"})
	rec := send(s, http.MethodPost, "/api/v1/inventory/sources/hosts/bom", outsideAddr, invToken, cdxDoc)
	if rec.Code != http.StatusAccepted {
		t.Fatalf("status = %d, body %s; want 202", rec.Code, rec.Body)
	}
	reports, err := s.auditDB.InventoryReports(context.Background(), "hosts")
	if err != nil {
		t.Fatal(err)
	}
	if len(reports) != 1 || reports[0].Identity != "web-01" || reports[0].ExternalID != "web-01" {
		t.Fatalf("reports = %+v, want one for web-01", reports)
	}
	if c := reports[0].Components; len(c) != 1 || c[0].Ecosystem != manifest.TypeApt || c[0].Name != "curl" {
		t.Errorf("components = %+v, want curl as apt", c)
	}
	// The source vouched for the host, so it wrote the mapping itself.
	if id, _ := s.auditDB.InventoryHostIdentity(context.Background(), "hosts", "web-01"); id != "web-01" {
		t.Errorf("mapping = %q, want web-01", id)
	}
}

// The exemption is the registered route and nothing near it.
func TestInventoryExemptionCoversNoOtherPost(t *testing.T) {
	s := newInventoryServer(t, []string{"10.0.0.0/8"})
	for _, path := range []string{
		"/api/v1/packages/apt",                    // an ordinary mutation
		"/api/v1/tokens",                          // token minting
		"/api/v1/inventory/sources/nope/bom",      // no such instance
		"/api/v1/inventory/sources/off/bom",       // configured, disabled
		"/api/v1/inventory/sources/hosts/other",   // instance exists, route does not
		"/api/v1/inventory/sources/hosts/bom/x",   // a path below the route
		"/api/v1/inventory/sources/hosts",         // the instance itself
		"/api/v1/inventory/sources/hosts/../bom",  // traversal spelling
		"/api/v1/inventory/sources/hosts/bom?x=y", // query does not change the path, so this one is exempt
	} {
		rec := send(s, http.MethodPost, path, outsideAddr, invToken, cdxDoc)
		exempt := path == "/api/v1/inventory/sources/hosts/bom?x=y"
		if exempt {
			if rec.Code != http.StatusAccepted {
				t.Errorf("POST %s: status = %d, want 202", path, rec.Code)
			}
			continue
		}
		if rec.Code != http.StatusForbidden {
			t.Errorf("POST %s from outside admin_permit_cidr: status = %d, want 403", path, rec.Code)
		}
	}
	// DELETE and PATCH on the push path are not registered routes either.
	for _, m := range []string{http.MethodDelete, http.MethodPatch} {
		if rec := send(s, m, "/api/v1/inventory/sources/hosts/bom", outsideAddr, invToken, ""); rec.Code != http.StatusForbidden {
			t.Errorf("%s on the push route: status = %d, want 403", m, rec.Code)
		}
	}
}

// An inventory token reaches nothing but the push routes, whether or not
// the server requires tokens, and the refusal names the scope and route.
func TestInventoryTokenRefusedOnOtherMutations(t *testing.T) {
	for _, tc := range []struct {
		name   string
		admin  []string
		remote string
	}{
		{"token required", []string{"10.0.0.0/8"}, adminAddr},
		{"localhost only", []string{"127.0.0.0/8"}, "127.0.0.1:40000"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := newInventoryServer(t, tc.admin)
			rec := send(s, http.MethodPost, "/api/v1/tokens", tc.remote, invToken, `{"label":"x"}`)
			if rec.Code != http.StatusForbidden {
				t.Fatalf("status = %d, want 403", rec.Code)
			}
			body := rec.Body.String()
			if !strings.Contains(body, `"inventory"`) || !strings.Contains(body, "/api/v1/tokens") {
				t.Errorf("refusal %q does not name the scope and the route", body)
			}
			rows, _ := s.auditDB.Query(context.Background(), audit.Filter{EventType: audit.EventDenied})
			if len(rows) != 1 || rows[0].Status != audit.DenialTokenScope {
				t.Errorf("denials = %+v, want one %s", rows, audit.DenialTokenScope)
			}
			// A full token on the same route still works.
			if rec := send(s, http.MethodPost, "/api/v1/tokens", tc.remote, fullToken, `{"label":"x","scope":"read"}`); rec.Code != http.StatusCreated {
				t.Errorf("full token: status = %d, want 201", rec.Code)
			}
		})
	}
}

func TestInventoryPushRefusesFullAndMissingTokens(t *testing.T) {
	s := newInventoryServer(t, []string{"10.0.0.0/8"})
	if rec := send(s, http.MethodPost, "/api/v1/inventory/sources/hosts/bom", outsideAddr, fullToken, cdxDoc); rec.Code != http.StatusForbidden {
		t.Errorf("full token: status = %d, want 403", rec.Code)
	}
	if rec := send(s, http.MethodPost, "/api/v1/inventory/sources/hosts/bom", outsideAddr, "", cdxDoc); rec.Code != http.StatusUnauthorized {
		t.Errorf("no token: status = %d, want 401", rec.Code)
	}
	if rec := send(s, http.MethodPost, "/api/v1/inventory/sources/hosts/bom", outsideAddr, "bodega_ak_nope", cdxDoc); rec.Code != http.StatusUnauthorized {
		t.Errorf("unknown token: status = %d, want 401", rec.Code)
	}
	if reports, _ := s.auditDB.InventoryReports(context.Background(), ""); len(reports) != 0 {
		t.Errorf("refused pushes stored %d reports", len(reports))
	}
}

func TestInventoryPushBodyCap(t *testing.T) {
	s := newInventoryServer(t, []string{"10.0.0.0/8"})
	big := cdxDoc + strings.Repeat(" ", 5000)
	if rec := send(s, http.MethodPost, "/api/v1/inventory/sources/hosts/bom", outsideAddr, invToken, big); rec.Code != http.StatusRequestEntityTooLarge {
		t.Errorf("status = %d, want 413", rec.Code)
	}
	// Without a Content-Length the cap still holds while reading.
	req := httptest.NewRequest(http.MethodPost, "/api/v1/inventory/sources/hosts/bom", io.MultiReader(bytes.NewReader([]byte(big))))
	req.ContentLength = -1
	req.RemoteAddr = outsideAddr
	req.Header.Set("Authorization", "Bearer "+invToken)
	rec := httptest.NewRecorder()
	s.handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusRequestEntityTooLarge {
		t.Errorf("chunked: status = %d, want 413", rec.Code)
	}
}

func TestInventoryConfigErrorRefusesStart(t *testing.T) {
	dir := t.TempDir()
	cfg := &config.Config{
		LogDir: dir, StoragePath: dir, AuditDB: filepath.Join(dir, "audit.db"), AllowPlaintext: true,
		InventorySources: map[string]config.InventorySource{"x": {"type": "nope"}},
	}
	s := newServer(cfg, manifest.NewLocalStore(t.TempDir()), nil, "127.0.0.1:0", nil)
	t.Cleanup(func() { _ = s.auditDB.Close() })
	err := s.Start(context.Background())
	if err == nil || !strings.Contains(err.Error(), "inventory_sources.x.type") {
		t.Errorf("Start = %v, want the inventory_sources error", err)
	}
}

// A pushed report is classified on arrival, and GET /api/v1/inventory/{identity}
// returns the host's classified set to an admin address and refuses any other.
func TestInventoryReportRouteServesTheClassifiedHost(t *testing.T) {
	s := newInventoryServer(t, []string{"10.0.0.0/8"})
	if err := s.auditDB.Record(context.Background(), audit.Event{EventType: audit.EventServeFetch, PkgType: "apt",
		PkgName: "pool/main/c/curl/curl_8.5.0-2ubuntu10_amd64.deb", Identity: "web-01",
		ObjectKey: "packages/apt/pool/main/c/curl/curl_8.5.0-2ubuntu10_amd64.deb", Status: "success"}); err != nil {
		t.Fatal(err)
	}
	if rec := send(s, http.MethodPost, "/api/v1/inventory/sources/hosts/bom", outsideAddr, invToken, cdxDoc); rec.Code != http.StatusAccepted {
		t.Fatalf("push status = %d, body %s", rec.Code, rec.Body)
	}

	if rec := send(s, http.MethodGet, "/api/v1/inventory/web-01", outsideAddr, "", ""); rec.Code != http.StatusForbidden {
		t.Errorf("from outside admin_permit_cidr: status = %d, want 403", rec.Code)
	}
	if rec := send(s, http.MethodGet, "/api/v1/inventory/web-01", adminAddr, "", ""); rec.Code != http.StatusForbidden {
		t.Errorf("tokenless from inside a widened admin_permit_cidr: status = %d, want 403", rec.Code)
	}
	rec := send(s, http.MethodGet, "/api/v1/inventory/web-01", adminAddr, fullToken, "")
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, body %s; want 200", rec.Code, rec.Body)
	}
	var got struct {
		Identity   string `json:"identity"`
		Alert      bool   `json:"alert"`
		Components []struct {
			Name    string   `json:"name"`
			Class   string   `json:"class"`
			Sources []string `json:"sources"`
		} `json:"components"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if got.Identity != "web-01" || got.Alert || len(got.Components) != 1 ||
		got.Components[0].Class != "served" || got.Components[0].Sources[0] != "hosts" {
		t.Errorf("report = %s, want curl served through hosts and no alert", rec.Body)
	}
	if rec := send(s, http.MethodGet, "/api/v1/inventory/nobody", adminAddr, fullToken, ""); rec.Code != http.StatusNotFound {
		t.Errorf("unmapped identity: status = %d, want 404", rec.Code)
	}
}

//nolint:gosec // G101: test fixtures, not credentials.
const (
	hostAlpha     = "db-alpha-17.oak.example"
	hostBravo     = "web-bravo-42.oak.example"
	readOnlyToken = "bodega_ak_readonly"
	sweepVersion  = "8.5.0-2ubuntu10"
)

// newHostFixture is newInventoryServer holding two named hosts, each with a
// capture naming it in an apt version's _origin and a pushed inventory
// report, so the audit trail names them too, plus a read-only token.
func newHostFixture(t *testing.T, adminCIDR []string) *Server {
	t.Helper()
	s := newInventoryServer(t, adminCIDR)
	ctx := context.Background()
	if err := s.auditDB.InsertScopedToken(ctx, "ro", "ro", audit.HashToken(readOnlyToken, invPepper), "", audit.ScopeRead, "test-operator", nil); err != nil {
		t.Fatal(err)
	}
	hosts := []string{hostAlpha, hostBravo}
	for i, h := range hosts {
		id := fmt.Sprintf("inv-host-%d", i)
		if err := s.auditDB.InsertScopedToken(ctx, id, h, audit.HashToken("bodega_ak_"+id, invPepper), "", audit.ScopeInventory, "test-operator", nil); err != nil {
			t.Fatal(err)
		}
		if _, err := s.auditDB.AddIdentityBinding(ctx, audit.IdentityBinding{Kind: audit.BindToken, Key: id, Identity: h}); err != nil {
			t.Fatal(err)
		}
	}
	_ = s.refreshIdentities(ctx)
	if err := s.store.AddVersion(ctx, manifest.TypeApt, "curl", manifest.VersionEntry{
		Version: sweepVersion, Metadata: map[string]string{admit.MetaOrigin: hostAlpha + "," + hostBravo},
	}); err != nil {
		t.Fatal(err)
	}
	// An uncataloged component makes each report a bypass finding, whose
	// audit row names the host.
	doc := strings.Replace(cdxDoc, `"components":[`, `"components":[{"name":"zz-uncataloged","version":"0.1","purl":"pkg:pypi/zz-uncataloged@0.1"},`, 1)
	for i := range hosts {
		if rec := send(s, http.MethodPost, "/api/v1/inventory/sources/hosts/bom", outsideAddr, fmt.Sprintf("bodega_ak_inv-host-%d", i), doc); rec.Code != http.StatusAccepted {
			t.Fatalf("push for %s: %d %s", hosts[i], rec.Code, rec.Body)
		}
	}
	return s
}

// registeredRoutes is every pattern server.go registers, "METHOD /path".
func registeredRoutes(t *testing.T) []string {
	t.Helper()
	src, err := os.ReadFile("server.go")
	if err != nil {
		t.Fatal(err)
	}
	consts := map[string]string{"RevetWebhookPath": RevetWebhookPath, "authExchangePath": authExchangePath, "authPathPrefix": authPathPrefix, "authSessionPath": authSessionPath, "authLoginPath": authLoginPath, "authCallbackPath": authCallbackPath}
	re := regexp.MustCompile(`m\.HandleFunc\("([A-Z]+ [^"]*)"((?:\s*\+\s*(?:\w+|"[^"]*"))*)`)
	var out []string
	for _, m := range re.FindAllStringSubmatch(string(src), -1) {
		pattern := m[1]
		for _, part := range regexp.MustCompile(`\w+|"[^"]*"`).FindAllString(m[2], -1) {
			if lit, ok := strings.CutPrefix(part, `"`); ok {
				pattern += strings.TrimSuffix(lit, `"`)
			} else if v, ok := consts[part]; ok {
				pattern += v
			} else {
				t.Fatalf("route %q concatenates %s, which this test cannot resolve", m[0], part)
			}
		}
		out = append(out, pattern)
	}
	if len(out) < 50 {
		t.Fatalf("found %d routes in server.go; the pattern and the file have drifted", len(out))
	}
	return out
}

// concreteRoute fills a pattern's wildcards with the fixture's names, so a
// package route reads the captured version and an inventory route the host.
func concreteRoute(pattern, identity string) (method, path string) {
	method, path, _ = strings.Cut(pattern, " ")
	fill := map[string]string{"{type}": manifest.TypeApt, "{name}": "curl", "{version}": sweepVersion,
		"{identity}": identity, "{instance}": "hosts", "{route...}": "bom"}
	return method, regexp.MustCompile(`\{[^}]*\}`).ReplaceAllStringFunc(path, func(seg string) string {
		if v, ok := fill[seg]; ok {
			return v
		}
		return "x"
	})
}

// sweepBodies calls every registered route as one caller and returns each
// response body by "METHOD path". Reads share s. Every other method runs
// against a fixture from cidr that is replaced once a request through it
// succeeds, so a DELETE earlier in the sweep cannot leave a later hide or
// freeze answering 404 about a package it erased, while a run of refusals,
// which change nothing a later response names, shares one fixture.
func sweepBodies(t *testing.T, s *Server, cidr []string, remote, token string) map[string]string {
	t.Helper()
	out := map[string]string{}
	var mutable *Server
	for _, pattern := range registeredRoutes(t) {
		for _, id := range []string{hostAlpha, hostBravo} {
			method, path := concreteRoute(pattern, id)
			for _, q := range []string{"", "?summary=true&version=" + sweepVersion} {
				target := s
				if method != http.MethodGet {
					if mutable == nil {
						mutable = newHostFixture(t, cidr)
					}
					target = mutable
				}
				rec := send(target, method, path+q, remote, token, "")
				if target == mutable && rec.Code >= 200 && rec.Code < 300 {
					mutable = nil
				}
				// A refusal may quote the path it refused, which is the
				// caller's own text and not something the server knew.
				out[method+" "+path+q] = strings.ReplaceAll(rec.Body.String(), path, "{path}")
			}
		}
	}
	registered := registeredRoutes(t)
	swept := 0
	for _, pattern := range registered {
		answered := true
		for _, id := range []string{hostAlpha, hostBravo} {
			method, path := concreteRoute(pattern, id)
			for _, q := range []string{"", "?summary=true&version=" + sweepVersion} {
				_, ok := out[method+" "+path+q]
				answered = answered && ok
			}
		}
		if answered {
			swept++
		}
	}
	if swept != len(registered) {
		t.Fatalf("swept %d routes, server.go registers %d", swept, len(registered))
	}
	return out
}

// Requirement 7(a): no registered route names either host to an anonymous
// reader or a read-only token, from inside or outside admin_permit_cidr,
// in either posture. The fixture puts both names in a capture's _origin, in
// inventory reports and in the audit rows those reports wrote.
func TestNoRouteNamesAHostWithoutAdmin(t *testing.T) {
	for _, tc := range []struct {
		name   string
		cidr   []string
		remote string
		token  string
	}{
		{"anonymous inside a widened admin_permit_cidr", []string{"10.0.0.0/8"}, adminAddr, ""},
		{"anonymous outside admin_permit_cidr", []string{"10.0.0.0/8"}, outsideAddr, ""},
		{"read token inside a widened admin_permit_cidr", []string{"10.0.0.0/8"}, adminAddr, readOnlyToken},
		{"read token outside admin_permit_cidr", []string{"10.0.0.0/8"}, outsideAddr, readOnlyToken},
		{"anonymous off this host, localhost-only posture", []string{"127.0.0.1/32"}, outsideAddr, ""},
		{"anonymous on this host, localhost-only posture", []string{"127.0.0.1/32"}, "127.0.0.1:40000", ""},
		{"read token on this host, localhost-only posture", []string{"127.0.0.1/32"}, "127.0.0.1:40000", readOnlyToken},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := newHostFixture(t, tc.cidr)
			for route, body := range sweepBodies(t, s, tc.cidr, tc.remote, tc.token) {
				for _, h := range []string{hostAlpha, hostBravo} {
					if strings.Contains(body, h) {
						t.Errorf("%s names %s: %.300s", route, h, body)
					}
				}
			}
		})
	}
}

// Requirement 7(b): the same sweep with an admin token returns both hosts
// from the package reads and from every inventory read.
func TestAdminSweepNamesTheHosts(t *testing.T) {
	s := newHostFixture(t, []string{"10.0.0.0/8"})
	bodies := sweepBodies(t, s, []string{"10.0.0.0/8"}, adminAddr, fullToken)
	want := []string{
		"GET /api/v1/packages", "GET /api/v1/packages?summary=true&version=" + sweepVersion,
		"GET /api/v1/packages/apt", "GET /api/v1/packages/apt/curl", "GET /api/v1/packages/apt/curl/" + sweepVersion,
		"GET /api/v1/inventory", "GET /api/v1/inventory/by-package/apt/curl", "GET /api/v1/inventory/by-package/apt/curl?summary=true&version=" + sweepVersion,
		"GET /api/v1/audit",
	}
	for _, route := range want {
		for _, h := range []string{hostAlpha, hostBravo} {
			if !strings.Contains(bodies[route], h) {
				t.Errorf("%s does not name %s for an admin: %.300s", route, h, bodies[route])
			}
		}
	}
	for _, h := range []string{hostAlpha, hostBravo} {
		var rep struct{ Identity string }
		rec := send(s, http.MethodGet, "/api/v1/inventory/"+h, adminAddr, fullToken, "")
		if err := json.Unmarshal(rec.Body.Bytes(), &rep); err != nil || rep.Identity != h {
			t.Errorf("GET /api/v1/inventory/%s for an admin: %d %.300s", h, rec.Code, rec.Body)
		}
	}
	// An admin token on the bodega host itself, in the localhost-only
	// posture, reads them as it does from anywhere in range.
	local := newHostFixture(t, []string{"127.0.0.1/32"})
	if body := send(local, http.MethodGet, "/api/v1/packages/apt/curl", "127.0.0.1:40000", fullToken, "").Body.String(); !strings.Contains(body, hostAlpha) {
		t.Errorf("admin token on loopback, localhost-only: _origin withheld: %.300s", body)
	}
}

// Requirement 7(c), the refusals: both new reads need admin, and an
// address in admin_permit_cidr, and say which one failed.
func TestInventoryReadsRefuseWithoutAdmin(t *testing.T) {
	s := newHostFixture(t, []string{"10.0.0.0/8"})
	for _, path := range []string{"/api/v1/inventory", "/api/v1/inventory/by-package/apt/curl?version=" + sweepVersion} {
		if rec := send(s, http.MethodGet, path, adminAddr, readOnlyToken, ""); rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), `lacks scope "admin"`) {
			t.Errorf("%s with a read token: %d %s, want 403 naming admin", path, rec.Code, rec.Body)
		}
		if rec := send(s, http.MethodGet, path, adminAddr, "", ""); rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), "needs a token holding admin") {
			t.Errorf("%s tokenless inside a widened admin_permit_cidr: %d %s, want 403 naming the missing token", path, rec.Code, rec.Body)
		}
		local := newHostFixture(t, []string{"127.0.0.1/32"})
		if rec := send(local, http.MethodGet, path, localAddr, "", ""); rec.Code != http.StatusForbidden {
			t.Errorf("%s tokenless from loopback, localhost-only: %d, want 403", path, rec.Code)
		}
		rec := send(s, http.MethodGet, path, outsideAddr, fullToken, "")
		if rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), "outside admin_permit_cidr") || !strings.Contains(rec.Body.String(), "bodega acl admin add {cidr}") {
			t.Errorf("%s with admin from outside admin_permit_cidr: %d %s, want 403 naming admin_permit_cidr and bodega acl admin add", path, rec.Code, rec.Body)
		}
		if rec := send(s, http.MethodGet, path, adminAddr, fullToken, ""); rec.Code != http.StatusOK {
			t.Errorf("%s with admin: %d %s", path, rec.Code, rec.Body)
		}
	}
	var hosts []struct {
		Identity, Version, Source string
		ReportID                  int64 `json:"report_id"`
	}
	rec := send(s, http.MethodGet, "/api/v1/inventory/by-package/apt/curl?version=1:"+sweepVersion, adminAddr, fullToken, "")
	if err := json.Unmarshal(rec.Body.Bytes(), &hosts); err != nil {
		t.Fatal(err)
	}
	if len(hosts) != 2 || hosts[0].Identity != hostAlpha || hosts[1].Identity != hostBravo || hosts[0].Source != "hosts" || hosts[0].ReportID == 0 {
		t.Errorf("by-package with an epoch-spelled version = %s, want both hosts through hosts", rec.Body)
	}
	if rec := send(s, http.MethodGet, "/api/v1/inventory/by-package/apt/curl?version=9.9", adminAddr, fullToken, ""); rec.Body.String() != "[]\n" && rec.Body.String() != "[]" {
		t.Errorf("by-package for a version no host holds = %q, want []", rec.Body)
	}
}

// Requirement 7(d): each inventory read through a token or a session writes
// a row naming the reader, the route and what was asked about.
func TestInventoryReadsWriteAuditRows(t *testing.T) {
	s := newHostFixture(t, []string{"10.0.0.0/8"})
	ctx := context.Background()
	p := audit.Principal{Subject: "alice@example.com", Issuer: "https://idp.example"}
	if err := s.auditDB.InsertExchangedToken(ctx, "ex-admin", "alice", audit.HashToken("bodega_ex_admin", invPepper), "read,admin",
		time.Now().Add(time.Hour), p); err != nil {
		t.Fatal(err)
	}
	h := s.handler()
	cookie, _, rec := signIn(t, h, adminAddr, fullToken)
	if cookie == "" {
		t.Fatalf("sign-in: %d %s", rec.Code, rec.Body)
	}
	reads := []struct {
		path, token, cookie, wantName, wantVersion, wantTokenID string
	}{
		{"/api/v1/inventory", fullToken, "", "*", "", "full1"},
		{"/api/v1/inventory/" + hostAlpha, "", cookie, hostAlpha, "", "full1"},
		{"/api/v1/inventory/by-package/apt/curl?version=" + sweepVersion, "bodega_ex_admin", "", "apt/curl", sweepVersion, "ex-admin"},
	}
	for _, rd := range reads {
		r := sessReq(http.MethodGet, rd.path, adminAddr, rd.cookie, "")
		if rd.token != "" {
			r.Header.Set("Authorization", "Bearer "+rd.token)
		}
		if rec := serve(h, r); rec.Code != http.StatusOK {
			t.Fatalf("GET %s: %d %s", rd.path, rec.Code, rec.Body)
		}
	}
	events, err := s.auditDB.Query(ctx, audit.Filter{EventType: audit.EventInventory, Limit: 50})
	if err != nil {
		t.Fatal(err)
	}
	var rows []audit.StoredEvent
	for _, e := range events {
		if e.Status == audit.InventoryRead {
			rows = append(rows, e)
		}
	}
	if len(rows) != len(reads) {
		t.Fatalf("%d inventory read rows, want %d: %+v", len(rows), len(reads), rows)
	}
	for _, rd := range reads {
		var row *audit.StoredEvent
		for i := range rows {
			if rows[i].PkgName == rd.wantName {
				row = &rows[i]
			}
		}
		if row == nil {
			t.Errorf("no read row names %q", rd.wantName)
			continue
		}
		var details map[string]string
		_ = json.Unmarshal([]byte(row.Details), &details)
		if details["token_id"] != rd.wantTokenID || !strings.HasPrefix(details["route"], "GET /api/v1/inventory") || row.PkgVersion != rd.wantVersion {
			t.Errorf("row for %s: version %q details %v, want token %s and the route", rd.path, row.PkgVersion, details, rd.wantTokenID)
		}
		if rd.cookie != "" && details["session_method"] != audit.SessionMethodToken {
			t.Errorf("session read row lacks session_method: %v", details)
		}
		if rd.token == "bodega_ex_admin" && (row.Actor != p.Subject || row.Identity != p.Issuer) {
			t.Errorf("exchanged-token read row: actor %q identity %q, want the subject and issuer", row.Actor, row.Identity)
		}
	}
}

// GET /api/v1/status carries the inventory counts for a caller holding no
// token, outside admin_permit_cidr, and names no host doing it: the sweep in
// TestNoRouteNamesAHostWithoutAdmin covers the naming, this the counts.
func TestStatusCountsInventoryHostsForAnyone(t *testing.T) {
	s := newHostFixture(t, []string{"10.0.0.0/8"})
	if _, err := s.auditDB.BindInventoryHost(context.Background(), "hosts", "never-sent", "quiet-01"); err != nil {
		t.Fatal(err)
	}
	rec := send(s, http.MethodGet, "/api/v1/status", outsideAddr, "", "")
	var body struct {
		Inventory *reconcile.Health `json:"inventory"`
	}
	// The fixture has no storage backend, so status answers 503; the
	// inventory block is filled in before that check either way.
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatalf("status = %d %s", rec.Code, rec.Body)
	}
	got := body.Inventory
	if got == nil || got.Mapped != 3 || got.NeverReported != 1 || got.Stale != 0 || got.Unbound != 0 || got.OldestReportAgeSeconds > 60 {
		t.Errorf("status inventory = %+v, want 3 mapped, 1 never reported, none stale or unbound, newest reports under a minute old", got)
	}

	none := newDenialServer(t, []string{"127.0.0.0/8"}, nil)
	if rec := send(none, http.MethodGet, "/api/v1/status", outsideAddr, "", ""); strings.Contains(rec.Body.String(), `"inventory"`) {
		t.Errorf("a server with no inventory source answered an inventory block: %s", rec.Body)
	}
}
