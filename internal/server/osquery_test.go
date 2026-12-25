package server

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/ravinald/bodega/internal/audit"
	"github.com/ravinald/bodega/internal/clientconf"
	"github.com/ravinald/bodega/internal/config"
	"github.com/ravinald/bodega/internal/inventory/osquery"
	"github.com/ravinald/bodega/internal/manifest"
)

var osquerySources = map[string]config.InventorySource{
	"osq":     {"type": "osquery", "enabled": true, "mode": "server", "interval": "30m"},
	"osq-b":   {"type": "osquery", "enabled": true, "mode": "shipper"},
	"osq-off": {"type": "osquery", "enabled": false, "mode": "server"},
}

func addEnrollSecret(t *testing.T, s *Server, instance, identity string) string {
	t.Helper()
	secret := "bodega_es_" + instance + identity
	if err := s.auditDB.InsertOsquerySecret(context.Background(), audit.OsquerySecret{
		ID: instance + "-" + identity, Source: instance, Label: identity, Identity: identity,
	}, audit.HashToken(secret, s.pepper)); err != nil {
		t.Fatal(err)
	}
	return secret
}

// Requirement 6, and requirement 3's link to it: the plan names each enabled
// osquery instance with the trees the host's profile declares, and the
// config endpoint schedules those same trees for a node of that identity.
func TestOsqueryPlanSection(t *testing.T) {
	s := hostedServer(t)
	f := clientProfile(t, s)
	if s.pepper == "" {
		t.Fatal("the fixture server loaded no pepper, so no enroll secret can verify")
	}
	s.cfg.InventorySources = osquerySources
	s.cfg.OsqueryScanDirs = config.OsqueryScanDirs{
		Default:  config.OsqueryDirs{Python: []string{"/usr/lib/python3/dist-packages"}},
		Profiles: map[string]config.OsqueryDirs{"web": {NPM: []string{"/srv/b", "/srv/a"}}},
	}
	s.setupInventory()
	if s.inventoryErr != nil {
		t.Fatal(s.inventoryErr)
	}

	code, body := clientGet(t, s, f.token, "/client/plan?os=linux&codename=noble")
	if code != http.StatusOK {
		t.Fatalf("plan = %d %s", code, body)
	}
	var plan clientPlan
	if err := json.Unmarshal([]byte(body), &plan); err != nil {
		t.Fatal(err)
	}
	if len(plan.Osquery) != 2 {
		t.Fatalf("osquery section = %+v, want the two enabled instances", plan.Osquery)
	}
	a, b := plan.Osquery[0], plan.Osquery[1]
	if a.Instance != "osq" || a.Mode != osquery.ModeServer || b.Instance != "osq-b" || b.Mode != osquery.ModeShipper {
		t.Errorf("instances = %+v / %+v", a, b)
	}
	if !strings.HasSuffix(a.Endpoint, "/api/v1/inventory/sources/osq") || !strings.HasPrefix(a.Endpoint, "http") {
		t.Errorf("endpoint = %q, want the instance's route base", a.Endpoint)
	}
	if a.Interval != 1800 || b.Interval != 3600 {
		t.Errorf("intervals = %d / %d, want 1800 and the 3600 default", a.Interval, b.Interval)
	}
	if a.Origins || b.Origins || strings.Contains(body, `"origins"`) {
		t.Errorf("instances without origins carry it in the plan: %s", body)
	}
	if !reflect.DeepEqual(a.NPMDirs, []string{"/srv/a", "/srv/b"}) || len(a.PythonDirs) != 0 || a.PythonDirs == nil {
		t.Errorf("dirs = python %v npm %v; want the profile's entry, sorted, replacing the default", a.PythonDirs, a.NPMDirs)
	}
	if _, txt := clientGet(t, s, f.token, "/client/plan.txt?os=linux&codename=noble"); !strings.Contains(txt, "\tosquery\tskip\t-\t-\t-\tosqueryd speaks only https") {
		t.Errorf("plan.txt over a plain-http base does not skip osquery for the reason osqueryd cannot reach it:\n%s", txt)
	}

	secret := addEnrollSecret(t, s, "osq", "web-host")
	rec := send(s, http.MethodPost, a.Endpoint[strings.Index(a.Endpoint, "/api/"):]+"/enroll", outsideAddr, "", `{"enroll_secret":"`+secret+`"}`)
	var enrolled struct {
		NodeKey string `json:"node_key"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &enrolled); err != nil || enrolled.NodeKey == "" {
		t.Fatalf("enroll = %d %s", rec.Code, rec.Body)
	}
	rec = send(s, http.MethodPost, "/api/v1/inventory/sources/osq/config", outsideAddr, "", `{"node_key":"`+enrolled.NodeKey+`"}`)
	if !strings.Contains(rec.Body.String(), `npm_packages WHERE directory IN ('/srv/a', '/srv/b')`) ||
		strings.Contains(rec.Body.String(), "python_packages") {
		t.Errorf("config does not schedule the plan's trees: %s", rec.Body)
	}

	// A host with no profile reads the server-wide default.
	if got := s.osqueryDirsForIdentity("nobody"); !reflect.DeepEqual(got.Python, []string{"/usr/lib/python3/dist-packages"}) || got.NPM != nil {
		t.Errorf("default dirs = %+v", got)
	}
}

// The osquery routes are exempt from the admin gate like every registered
// push route, and a refused enroll lands as a denied row naming the check.
func TestOsqueryRoutesFromOutsideAdminCIDR(t *testing.T) {
	dir := t.TempDir()
	cfg := &config.Config{
		AptCodename: "noble", LogDir: dir, StoragePath: dir, AuditDB: filepath.Join(dir, "audit.db"),
		AdminPermitCIDR: []string{"10.0.0.0/8"}, AllowPlaintext: true, InventorySources: osquerySources,
	}
	s := newServer(cfg, manifest.NewLocalStore(t.TempDir()), nil, "127.0.0.1:0", slog.New(slog.NewTextHandler(io.Discard, nil)))
	if s.auditDB == nil || s.inventory == nil {
		t.Fatalf("no audit db or frame (inventoryErr=%v)", s.inventoryErr)
	}
	t.Cleanup(func() { _ = s.auditDB.Close() })
	s.pepper = invPepper
	ctx := context.Background()
	if err := s.auditDB.InsertScopedToken(ctx, "inv1", "shipper", audit.HashToken(invToken, invPepper), "", audit.ScopeInventory, "test-operator", nil); err != nil {
		t.Fatal(err)
	}

	secret := addEnrollSecret(t, s, "osq", "web-01")
	rec := send(s, http.MethodPost, "/api/v1/inventory/sources/osq/enroll", outsideAddr, "", `{"enroll_secret":"`+secret+`"}`)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"node_key"`) {
		t.Fatalf("enroll from outside the admin CIDR = %d %s", rec.Code, rec.Body)
	}

	rec = send(s, http.MethodPost, "/api/v1/inventory/sources/osq/enroll", outsideAddr, "", `{"enroll_secret":"bodega_es_forged"}`)
	if rec.Code != http.StatusOK || strings.TrimSpace(rec.Body.String()) != `{"node_invalid":true}` {
		t.Errorf("forged secret = %d %s", rec.Code, rec.Body)
	}
	rows, err := s.auditDB.Query(ctx, audit.Filter{})
	if err != nil {
		t.Fatal(err)
	}
	denied := false
	for _, r := range rows {
		if r.EventType == audit.EventDenied && strings.Contains(r.Details, "unknown or revoked secret") && strings.Contains(r.Details, `"instance":"osq"`) {
			denied = true
		}
	}
	if !denied {
		t.Errorf("no denied row names the failed check: %+v", rows)
	}

	line := `{"name":"bodega_packages_linux","hostIdentifier":"db-01","unixTime":1791500000,"action":"snapshot","snapshot":[{"ecosystem":"apt","name":"curl","version":"8.5.0"}]}` + "\n"
	if rec := send(s, http.MethodPost, "/api/v1/inventory/sources/osq-b/results", outsideAddr, invToken, line); rec.Code != http.StatusAccepted {
		t.Errorf("results from outside the admin CIDR = %d %s", rec.Code, rec.Body)
	}
	if rec := send(s, http.MethodPost, "/api/v1/inventory/sources/osq-off/enroll", outsideAddr, "", `{"enroll_secret":"`+secret+`"}`); rec.Code != http.StatusForbidden {
		t.Errorf("a disabled instance's enroll = %d, want the admin gate's 403", rec.Code)
	}
	if rec := send(s, http.MethodPost, "/api/v1/inventory/sources/osq/results", outsideAddr, invToken, line); rec.Code != http.StatusForbidden {
		t.Errorf("results on a server-mode instance = %d, want the admin gate's 403", rec.Code)
	}
}

// Requirement 7: the shipper is served, and its digest is published in
// /api/v1/status and in docs/usage.md, each matching the served bytes.
func TestOsqueryShipScriptDigestIsPublished(t *testing.T) {
	s := hostedServer(t)
	f := clientProfile(t, s)

	code, body := clientGet(t, s, f.token, "/client/osquery-ship.sh")
	if code != http.StatusOK || body != string(osqueryShipScript) || !strings.HasPrefix(body, "#!/bin/sh\n") {
		t.Fatalf("GET /client/osquery-ship.sh = %d:\n%.200s", code, body)
	}
	sum := sha256.Sum256([]byte(body))
	served := hex.EncodeToString(sum[:])

	_, status := clientGet(t, s, f.token, "/api/v1/status")
	var st statusResponse
	if err := json.Unmarshal([]byte(status), &st); err != nil {
		t.Fatal(err)
	}
	if st.OsqueryShipSHA256 != served || st.ClientSetupSHA256 == "" {
		t.Errorf("status osquery_ship_sha256 = %q, want %s beside client_setup_sha256", st.OsqueryShipSHA256, served)
	}
	usage, err := os.ReadFile("../../docs/usage.md")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(usage), "SHA-256 `"+served+"`") {
		t.Errorf("docs/usage.md does not publish the shipper's digest. Write it as SHA-256 `%s`", served)
	}
	if code, _ := clientGet(t, s, "", "/client/osquery-ship.sh"); code != http.StatusForbidden {
		t.Errorf("unidentified host got the shipper: %d", code)
	}
}

// The osquery system's record is the flag list for the one server-mode
// source, rendered for the host's OS from public_url, and served at the URL
// the record names with the digest it carries. The path is the package's
// default flagfile, which setup.sh uses when the host names no other.
func TestOsquerySystemFlagsFile(t *testing.T) {
	s := hostedServer(t)
	f := clientProfile(t, s)
	s.cfg.PublicURL = "https://bodega.example.com:8443/b"
	s.cfg.InventorySources = osquerySources
	s.setupInventory()
	if s.inventoryErr != nil {
		t.Fatal(s.inventoryErr)
	}

	cases := []struct{ os, query, path, from, secret, ca string }{
		{"linux", "os=linux&codename=noble", "/etc/osquery/osquery.flags", "FLAG_FILE\t/etc/default/osqueryd", "/etc/osquery/bodega.secret", "/etc/ssl/certs/ca-certificates.crt"},
		{"freebsd", "os=freebsd&abi=FreeBSD:15:aarch64", "/usr/local/etc/osquery/osquery.flags", "osqueryd_flagfile\tsysrc", "/usr/local/etc/osquery/bodega.secret", "/etc/ssl/cert.pem"},
	}
	for _, c := range cases {
		var rec planRecord
		for _, r := range planJSON(t, s, f.token, c.query) {
			if r.System == "osquery" {
				rec = r
			}
		}
		if rec.Action != planInstall || rec.Path != c.path {
			t.Fatalf("%s: osquery record = %+v, want an install at %s", c.os, rec, c.path)
		}
		want := "from\t" + c.from + "\n" +
			"set\ttls_hostname\tbodega.example.com:8443\n" +
			"set\ttls_server_certs\t" + c.ca + "\n" +
			"set\tenroll_secret_path\t" + c.secret + "\n" +
			"set\tenroll_tls_endpoint\t/b/api/v1/inventory/sources/osq/enroll\n" +
			"set\tconfig_plugin\ttls\n" +
			"set\tconfig_tls_endpoint\t/b/api/v1/inventory/sources/osq/config\n" +
			"set\tconfig_refresh\t1800\n" +
			"default\tconfig_enable_backup\ttrue\n" +
			"default\thost_identifier\tuuid\n" +
			"default\tlogger_plugin\tfilesystem,tls\n" +
			"include\tlogger_plugin\ttls\n" +
			"set\tlogger_tls_endpoint\t/b/api/v1/inventory/sources/osq/log\n" +
			"set\tdisable_distributed\tfalse\n" +
			"set\tdistributed_plugin\ttls\n" +
			"set\tdistributed_tls_read_endpoint\t/b/api/v1/inventory/sources/osq/distributed_read\n" +
			"set\tdistributed_tls_write_endpoint\t/b/api/v1/inventory/sources/osq/distributed_write\n"
		code, body := clientGet(t, s, f.token, rec.URL[strings.Index(rec.URL, "/client/"):])
		if code != http.StatusOK || body != want {
			t.Errorf("%s: GET %s = %d\n%s\nwant\n%s", c.os, rec.URL, code, body, want)
		}
		sum := sha256.Sum256([]byte(body))
		if hex.EncodeToString(sum[:]) != rec.SHA256 {
			t.Errorf("%s: the served flags do not match the record's digest", c.os)
		}
	}

	// osqueryd takes its config from one server, so a second server-mode
	// source leaves the choice to the operator.
	s.cfg.InventorySources = map[string]config.InventorySource{
		"osq":  osquerySources["osq"],
		"osq2": {"type": "osquery", "enabled": true, "mode": "server"},
	}
	s.setupInventory()
	for _, r := range planJSON(t, s, f.token, "os=linux&codename=noble") {
		if r.System == "osquery" && (r.Action != planSkip || !strings.Contains(r.Reason, "osq, osq2")) {
			t.Errorf("two server-mode sources: %+v, want a skip naming both", r)
		}
	}

	s.cfg.InventorySources = map[string]config.InventorySource{"osq-b": osquerySources["osq-b"]}
	s.setupInventory()
	for _, r := range planJSON(t, s, f.token, "os=linux&codename=noble") {
		if r.System == "osquery" && (r.Action != planSkip || !strings.Contains(r.Reason, "no osquery source in server mode")) {
			t.Errorf("shipper mode only: %+v, want a skip", r)
		}
	}
}

// An origins instance carries the key in the plan, defaults the autoload file
// in the flags setup.sh merges, and hands its hosts a schedule joining the
// extension's tables.
func TestOsqueryOriginsPlan(t *testing.T) {
	s := hostedServer(t)
	f := clientProfile(t, s)
	s.cfg.PublicURL = "https://bodega.example.com:8443/b"
	s.cfg.InventorySources = map[string]config.InventorySource{
		"osq": {"type": "osquery", "enabled": true, "mode": "server", "interval": "30m", "origins": true},
	}
	s.cfg.OsqueryScanDirs = config.OsqueryScanDirs{Default: config.OsqueryDirs{NPM: []string{"/srv/app"}}}
	s.setupInventory()
	if s.inventoryErr != nil {
		t.Fatal(s.inventoryErr)
	}
	_, body := clientGet(t, s, f.token, "/client/plan?os=linux&codename=noble")
	var plan clientPlan
	if err := json.Unmarshal([]byte(body), &plan); err != nil {
		t.Fatal(err)
	}
	if len(plan.Osquery) != 1 || !plan.Osquery[0].Origins {
		t.Fatalf("osquery section = %+v, want origins set", plan.Osquery)
	}
	for _, r := range planJSON(t, s, f.token, "os=linux&codename=noble") {
		if r.System != "osquery" {
			continue
		}
		_, flags := clientGet(t, s, f.token, r.URL[strings.Index(r.URL, "/client/"):])
		if !strings.HasSuffix(flags, "default\textensions_autoload\t/etc/osquery/extensions.load\n") {
			t.Errorf("flags do not name the autoload file:\n%s", flags)
		}
		testOsqMergeKeepsTheAutoloadFile(t, flags)
	}

	secret := addEnrollSecret(t, s, "osq", "web-host")
	rec := send(s, http.MethodPost, "/api/v1/inventory/sources/osq/enroll", outsideAddr, "", `{"enroll_secret":"`+secret+`"}`)
	var enrolled struct {
		NodeKey string `json:"node_key"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &enrolled); err != nil || enrolled.NodeKey == "" {
		t.Fatalf("enroll = %d %s", rec.Code, rec.Body)
	}
	rec = send(s, http.MethodPost, "/api/v1/inventory/sources/osq/config", outsideAddr, "", `{"node_key":"`+enrolled.NodeKey+`"}`)
	for _, want := range []string{osquery.TableNPMOrigins, osquery.TableFreeBSDOrigins} {
		if !strings.Contains(rec.Body.String(), want) {
			t.Errorf("config names no %s: %s", want, rec.Body)
		}
	}
}

// testOsqMergeKeepsTheAutoloadFile runs setup.sh's own osq_merge over an
// origins plan. A host whose flags already name an autoload file keeps it,
// because that file lists the operator's other extensions and doctor adds
// bodega's line there; a host naming none gains the package default.
func testOsqMergeKeepsTheAutoloadFile(t *testing.T, plan string) {
	t.Helper()
	src := string(clientSetupScript)
	start := strings.Index(src, "\nosq_merge() {\n")
	end := strings.Index(src[start+1:], "\n}\n")
	if start < 0 || end < 0 {
		t.Fatal("no osq_merge() function in client_setup.sh; the test cannot reach the script's rule")
	}
	dir := t.TempDir()
	fn := dir + "/merge.sh"
	prelude := "tab=\"$(printf '\\t')\"\ndie() { echo \"$*\" >&2; exit 1; }\n"
	if err := os.WriteFile(fn, []byte(prelude+src[start+1:start+1+end+3]), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(dir+"/plan", []byte(plan), 0o600); err != nil {
		t.Fatal(err)
	}
	for existing, want := range map[string]string{
		"--extensions_autoload=/opt/fleet/extensions.load\n--verbose\n": "/opt/fleet/extensions.load",
		"--verbose\n": "/etc/osquery/extensions.load",
	} {
		if err := os.WriteFile(dir+"/flags", []byte(existing), 0o600); err != nil {
			t.Fatal(err)
		}
		out, err := exec.Command("sh", "-c", `. "$1" && osq_merge "$2" "$3" "$4" && cat "$4"`, "sh", fn, dir+"/flags", dir+"/plan", dir+"/merged").CombinedOutput()
		if err != nil {
			t.Fatalf("sh osq_merge(): %v\n%s", err, out)
		}
		if got, set := clientconf.OsqueryFlagValue(out, "extensions_autoload"); !set || got != want {
			t.Errorf("merging into %q: extensions_autoload = %q (set %v), want %q\n%s", existing, got, set, want, out)
		}
		if strings.Count(string(out), "--extensions_autoload") != 1 || !strings.Contains(string(out), "--verbose\n") {
			t.Errorf("merging into %q lost or doubled a line:\n%s", existing, out)
		}
	}
}

func TestReviewF124OsquerySuccessfulConfigHasAuditEvidence(t *testing.T) {
	dir := t.TempDir()
	cfg := &config.Config{
		AptCodename: "noble", LogDir: dir, StoragePath: dir, AuditDB: filepath.Join(dir, "audit.db"),
		AdminPermitCIDR: []string{"10.0.0.0/8"}, AllowPlaintext: true, InventorySources: osquerySources,
	}
	s := newServer(cfg, manifest.NewLocalStore(t.TempDir()), nil, "127.0.0.1:0", slog.New(slog.NewTextHandler(io.Discard, nil)))
	if s.auditDB == nil || s.inventory == nil {
		t.Fatalf("fixture: inventoryErr=%v", s.inventoryErr)
	}
	t.Cleanup(func() { _ = s.auditDB.Close() })
	s.pepper = invPepper
	secret := addEnrollSecret(t, s, "osq", "web-01")
	rec := send(s, http.MethodPost, "/api/v1/inventory/sources/osq/enroll", outsideAddr, "", `{"enroll_secret":"`+secret+`"}`)
	var node struct {
		Key string `json:"node_key"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &node); err != nil || rec.Code != http.StatusOK || node.Key == "" {
		t.Fatalf("enroll = %d %s: %v", rec.Code, rec.Body, err)
	}
	clientIP, _, _ := strings.Cut(outsideAddr, ":")
	filter := audit.Filter{ClientIP: clientIP}
	before, err := s.auditDB.Query(t.Context(), filter)
	if err != nil {
		t.Fatal(err)
	}
	rec = send(s, http.MethodPost, "/api/v1/inventory/sources/osq/config", outsideAddr, "", `{"node_key":"`+node.Key+`"}`)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"schedule"`) {
		t.Fatalf("config = %d %s", rec.Code, rec.Body)
	}
	after, err := s.auditDB.Query(t.Context(), filter)
	if err != nil {
		t.Fatal(err)
	}
	if len(after) <= len(before) {
		t.Fatalf("successful osquery config fetch wrote no audit event: before=%d after=%d HTTP=%d", len(before), len(after), rec.Code)
	}
}
