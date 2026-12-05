package server

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/ravinald/bodega/internal/audit"
	"github.com/ravinald/bodega/internal/manifest"
)

func TestF126ReviewAnonymousLoopback(t *testing.T) {
	s := newHostFixture(t, []string{"127.0.0.1/32"})
	for _, path := range []string{
		"/api/v1/packages", "/api/v1/packages/apt", "/api/v1/packages/apt/curl",
		"/api/v1/packages/apt/curl/" + sweepVersion, "/api/v1/audit",
		"/api/v1/inventory", "/api/v1/inventory/by-package/apt/curl",
	} {
		rec := send(s, http.MethodGet, path, localAddr, "", "")
		for _, host := range []string{hostAlpha, hostBravo} {
			if strings.Contains(rec.Body.String(), host) {
				t.Errorf("anonymous GET %s = %d, names %s", path, rec.Code, host)
			}
		}
		if strings.HasPrefix(path, "/api/v1/inventory") && rec.Code != http.StatusForbidden {
			t.Errorf("anonymous GET %s = %d, want 403", path, rec.Code)
		}
	}
	widened := newHostFixture(t, []string{"10.0.0.0/8"})
	for _, path := range []string{"/api/v1/inventory", "/api/v1/inventory/by-package/apt/curl"} {
		if rec := send(widened, http.MethodGet, path, adminAddr, "", ""); rec.Code != http.StatusForbidden {
			t.Errorf("anonymous GET %s inside widened admin range = %d, want 403", path, rec.Code)
		}
	}
}

func TestF126ReviewApproverCannotReadHostIdentity(t *testing.T) {
	s := proxyingServer(t)
	if _, err := s.auditDB.SeedACL(t.Context(), audit.ACLAdmin, []string{"127.0.0.1/32"}, "operator"); err != nil {
		t.Fatal(err)
	}
	if err := s.refreshACLs(t.Context()); err != nil {
		t.Fatal(err)
	}
	seed(t, s, manifest.TypePypi, map[string]string{
		"pypi/wheels/django-5.0.0-py3-none-any.whl": "wheel",
	})
	f := bindProfile(t, s, "web", hostAlpha,
		[]audit.ProfileTypeRule{closedRule(manifest.TypePypi, audit.VersionFloating, audit.ExpansionBlock)},
		[]audit.ProfileEntry{{Type: manifest.TypePypi, Name: "requests"}})
	if status, body := f.get(t, "/pypi/wheels/django-5.0.0-py3-none-any.whl"); status != http.StatusForbidden {
		t.Fatalf("host request: %d %s", status, body)
	}
	const token = "bodega_ak_f126_approver" //nolint:gosec // G101: test fixture, not a credential.
	if err := s.auditDB.InsertScopedToken(t.Context(), "f126-approver", "approver", audit.HashToken(token, s.pepper), "", audit.ScopeApprove, "operator", nil); err != nil {
		t.Fatal(err)
	}
	rec := send(s, http.MethodGet, "/api/v1/queue", localAddr, token, "")
	if rec.Code != http.StatusOK && rec.Code != http.StatusForbidden {
		t.Fatalf("queue read: %d %s", rec.Code, rec.Body)
	}
	if strings.Contains(rec.Body.String(), hostAlpha) {
		t.Errorf("approve-only GET /api/v1/queue = %d, names host %s: %s", rec.Code, hostAlpha, rec.Body)
	}
}

func TestF126ReviewSignOutClearsCaptures(t *testing.T) {
	const probe = `
(async () => {
  document.querySelector = () => null;
  const d = document.getElementById('detail');
  Object.defineProperty(d, 'textContent', {get() { return this._text || ''; }, set(v) { this._text = v; this._html = ''; this.childNodes = []; }});
  authState = {authenticated: true, token_id: 'admin', scopes: 'read,admin', csrf: 'c'};
  allData = {apt: [{name: 'curl', versions: [{version: '8.5.0', metadata: {_origin: 'web-01'}}]}]};
  globalThis.fetch = async () => ({ok: true, status: 200, json: async () => ({authenticated: false})});
  showHost('web-01');
  await authSignOut();
  console.log(JSON.stringify({authenticated: !!authState, detail: d.textContent + d.innerHTML, captures: hostsSection()}));
})().catch(e => { console.error(e); process.exit(1); });
`
	var got struct {
		Authenticated    bool
		Detail, Captures string
	}
	if err := json.Unmarshal(runScript(t, probe), &got); err != nil {
		t.Fatal(err)
	}
	if got.Authenticated {
		t.Fatal("sign-out left an authenticated session")
	}
	for name, body := range map[string]string{"detail": got.Detail, "dashboard captures": got.Captures} {
		if strings.Contains(body, "web-01") {
			t.Errorf("signed-out %s still names web-01: %s", name, body)
		}
	}
}

func TestF126ReviewWebAdvisoryMatchesReportedEpoch(t *testing.T) {
	probe := strings.NewReplacer("openssl", "vim", "3.0.13", "9.1.0016-1ubuntu7.1").Replace(inventoryPageProbe)
	probe = strings.Replace(probe,
		"{ecosystem: 'apt', name: 'vim', version: '9.1.0016-1ubuntu7.1', class:",
		"{ecosystem: 'apt', name: 'vim', version: '2:9.1.0016-1ubuntu7.1', class:", 1)
	var got struct{ Deep string }
	if err := json.Unmarshal(runScript(t, probe, "HARNESS_AUTH=admin", "HARNESS_HASH=#host%3Aweb-01"), &got); err != nil {
		t.Fatal(err)
	}
	i, j := strings.Index(got.Deep, "vim"), strings.Index(got.Deep, "adduser")
	if i < 0 || j < 0 || i > j {
		t.Errorf("advisory-bearing vim must precede adduser despite the report's apt epoch: vim at %d, adduser at %d", i, j)
	}
}

func TestF126ReviewUnknownHostReadAudited(t *testing.T) {
	s := newHostFixture(t, []string{"10.0.0.0/8"})
	const path = "/api/v1/inventory/retired-host"
	if rec := send(s, http.MethodGet, path, adminAddr, fullToken, ""); rec.Code != http.StatusNotFound {
		t.Fatalf("unknown host: %d %s", rec.Code, rec.Body)
	}
	events, err := s.auditDB.Query(t.Context(), audit.Filter{Limit: 100})
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range events {
		if strings.Contains(e.Details, path) && strings.Contains(e.Details, "full1") {
			return
		}
	}
	t.Error("admin GET /api/v1/inventory/retired-host answered 404 without an audit row naming its route and token")
}

func TestF126ReviewAdminOnlyHostLink(t *testing.T) {
	probe := strings.Replace(inventoryPageProbe, "'read,write:npm,admin'", "'admin'", 1)
	probe = strings.Replace(probe, "  __calls.push(url);", `  __calls.push(url);
  if (url.startsWith('/api/v1/packages') || url.startsWith('/api/v1/status')) {
    return {ok: false, status: 403, json: async () => null, text: async () => 'Forbidden: token lacks scope read'};
  }`, 1)
	var got struct{ Deep string }
	if err := json.Unmarshal(runScript(t, probe, "HARNESS_AUTH=admin", "HARNESS_HASH=#host%3Aweb-01"), &got); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(got.Deep, "web-01") || !strings.Contains(got.Deep, "openssl") {
		t.Errorf("admin-only session did not open its host report: %s", got.Deep)
	}
}
