package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/ravinald/bodega/internal/audit"
	"github.com/ravinald/bodega/internal/manifest"
	"github.com/ravinald/bodega/internal/policy"
)

func TestF126Round2MutationResponseWithholdsHosts(t *testing.T) {
	for _, credential := range []string{"anonymous", "write:apt"} {
		for _, suffix := range []string{"hide", "freeze", "hide/" + sweepVersion, "freeze/" + sweepVersion} {
			t.Run(credential+"/"+suffix, func(t *testing.T) {
				s := newHostFixture(t, []string{"127.0.0.1/32"})
				token := ""
				if credential != "anonymous" {
					token = "bodega_ak_f126_writer" //nolint:gosec // G101: test fixture, not a credential.
					if err := s.auditDB.InsertScopedToken(t.Context(), "f126-writer", "writer", audit.HashToken(token, invPepper), "", "write:apt", "operator", nil); err != nil {
						t.Fatal(err)
					}
				}
				path := "/api/v1/packages/apt/curl/" + suffix
				rec := send(s, http.MethodPatch, path, localAddr, token, "")
				if rec.Code != http.StatusOK {
					t.Fatalf("PATCH %s = %d %s", path, rec.Code, rec.Body)
				}
				for _, host := range []string{hostAlpha, hostBravo} {
					if strings.Contains(rec.Body.String(), host) {
						t.Errorf("%s PATCH %s names %s in its response", credential, path, host)
					}
				}
			})
		}
	}
}

func TestF126Round2AdminOnlyReportFlagsAdvisories(t *testing.T) {
	s := newInventoryServer(t, []string{"127.0.0.1/32"})
	if err := s.store.AddVersion(t.Context(), manifest.TypeApt, "curl", manifest.VersionEntry{
		Version: sweepVersion, Metadata: map[string]string{policy.OSVMetaVulns: "CVE-2026-TEST"},
	}); err != nil {
		t.Fatal(err)
	}
	doc := strings.Replace(cdxDoc, `"components":[`, `"components":[{"name":"adduser","version":"3.137","purl":"pkg:deb/ubuntu/adduser@3.137"},`, 1)
	if rec := send(s, http.MethodPost, "/api/v1/inventory/sources/hosts/bom", outsideAddr, invToken, doc); rec.Code != http.StatusAccepted {
		t.Fatalf("report: %d %s", rec.Code, rec.Body)
	}
	const token = "bodega_ak_f126_admin_only" //nolint:gosec // G101: test fixture, not a credential.
	if err := s.auditDB.InsertScopedToken(t.Context(), "f126-admin-only", "admin-only", audit.HashToken(token, invPepper), "", audit.ScopeAdmin, "operator", nil); err != nil {
		t.Fatal(err)
	}
	h := s.handler()
	cookie, _, rec := signIn(t, h, localAddr, token)
	if cookie == "" {
		t.Fatalf("sign-in: %d %s", rec.Code, rec.Body)
	}
	ts := httptest.NewServer(h)
	t.Cleanup(ts.Close)
	const probe = `
globalThis.fetch = (path, options = {}) => new Promise((resolve, reject) => {
  const req = require('http').request(process.env.HARNESS_SERVER + path, {
    method: options.method || 'GET', headers: {Cookie: process.env.HARNESS_COOKIE}
  }, res => {
    let body = '';
    res.on('data', chunk => { body += chunk; });
    res.on('end', () => resolve({ok: res.statusCode >= 200 && res.statusCode < 300,
      status: res.statusCode, json: async () => JSON.parse(body), text: async () => body}));
  });
  req.on('error', reject);
  req.end();
});
(async () => {
  await init();
  await showInventoryHost('web-01');
  const d = document.getElementById('detail');
  console.log(JSON.stringify({deep: d.innerHTML}));
})().catch(e => { console.error(e); process.exit(1); });
`
	var got struct{ Deep string }
	if err := json.Unmarshal(runScript(t, probe, "HARNESS_SERVER="+ts.URL, "HARNESS_COOKIE="+sessionCookieName+"="+cookie, "HARNESS_HASH=#host%3Aweb-01"), &got); err != nil {
		t.Fatal(err)
	}
	i, j := strings.Index(got.Deep, "apt curl"), strings.Index(got.Deep, "apt adduser")
	flagged := false
	for _, row := range strings.Split(got.Deep, "<tr>") {
		cells, _, _ := strings.Cut(row, "</tr>")
		if strings.Contains(cells, "apt curl") {
			flagged = strings.Contains(cells, "<td>1</td>")
		}
	}
	if i < 0 || j < 0 || i > j || !flagged {
		t.Errorf("admin-only host report must flag curl and put it before adduser: curl at %d, adduser at %d, advisory marked %t; report: %s", i, j, flagged, got.Deep)
	}
}

func TestF126Round2UnknownTypeReadAudited(t *testing.T) {
	s := newHostFixture(t, []string{"10.0.0.0/8"})
	const path = "/api/v1/inventory/by-package/no-such-type/curl"
	if rec := send(s, http.MethodGet, path, adminAddr, fullToken, ""); rec.Code != http.StatusNotFound {
		t.Fatalf("unknown type: %d %s", rec.Code, rec.Body)
	}
	events, err := s.auditDB.Query(t.Context(), audit.Filter{EventType: audit.EventInventory, Limit: 100})
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range events {
		if e.Status != audit.InventoryRead {
			continue
		}
		var details map[string]string
		if err := json.Unmarshal([]byte(e.Details), &details); err != nil {
			t.Fatal(err)
		}
		if details["path"] == path && details["token_id"] == "full1" && details["http_status"] == "404" {
			return
		}
	}
	t.Fatal("unknown type read has no attributed 404 audit row")
}
