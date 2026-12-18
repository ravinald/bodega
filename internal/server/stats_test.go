package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ravinald/bodega/internal/audit"
	"github.com/ravinald/bodega/internal/manifest"
	"github.com/ravinald/bodega/internal/stats"
)

func statsGet(t *testing.T, s *Server, path, token string) (int, []byte) {
	t.Helper()
	req := httptest.NewRequest(http.MethodGet, path, nil)
	req.RemoteAddr = "127.0.0.1:1234"
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	rec := httptest.NewRecorder()
	s.Handler().ServeHTTP(rec, req)
	return rec.Code, rec.Body.Bytes()
}

// Under a write-only sink the traffic half answers 501 naming the sink, as
// GET /api/v1/audit does, and the storage half is still served.
func TestStatsAPIUnderWriteOnlySink(t *testing.T) {
	s := newSinkServer(t, audit.SinkJSONL, filepath.Join(t.TempDir(), "audit.jsonl"))
	if s.auditErr != nil {
		t.Fatalf("jsonl sink did not open: %v", s.auditErr)
	}
	s.RefreshStorageUsage(t.Context())
	token := adminReader(t, s)

	code, body := statsGet(t, s, "/api/v1/stats?window=7d", token)
	if code != http.StatusNotImplemented {
		t.Fatalf("GET /api/v1/stats = %d %s, want 501", code, body)
	}
	var rep stats.Report
	if err := json.Unmarshal(body, &rep); err != nil {
		t.Fatal(err)
	}
	if rep.Sink != audit.SinkJSONL || !strings.Contains(rep.Error, "write-only") {
		t.Errorf("501 body names sink %q, error %q", rep.Sink, rep.Error)
	}
	if rep.Totals != nil || rep.ByType != nil || rep.Series != nil {
		t.Errorf("501 body carries traffic fields: %s", body)
	}
	if rep.Storage == nil || rep.Storage.Total.Bytes == nil {
		t.Errorf("501 body dropped the storage measurement: %s", body)
	}
	if rep.Window != "7d" {
		t.Errorf("window = %q, want 7d", rep.Window)
	}

	if code, body := statsGet(t, s, "/api/v1/stats/hosts", token); code != http.StatusNotImplemented || !strings.Contains(string(body), audit.SinkJSONL) {
		t.Errorf("GET /api/v1/stats/hosts = %d %s, want 501 naming the sink", code, body)
	}
}

// /api/v1/stats names no host and opens to read; /api/v1/stats/hosts names
// every host and needs admin. The page itself is served at /stats to anyone.
func TestStatsAPIScopeGate(t *testing.T) {
	s := newSinkServer(t, audit.SinkSQLite, "")
	if s.auditErr != nil {
		t.Fatalf("sqlite sink did not open: %v", s.auditErr)
	}
	admin := adminReader(t, s)
	const read = "bodega_ak_stats_reader" //nolint:gosec // G101: test fixture, not a credential.
	if err := s.auditDB.InsertScopedToken(t.Context(), "stats-reader", "reader", audit.HashToken(read, s.pepper), "", audit.ScopeRead, "operator", nil); err != nil {
		t.Fatal(err)
	}
	if err := s.auditDB.Record(t.Context(), audit.Event{EventType: audit.EventServeFetch, PkgType: "apt", PkgName: "hello",
		ObjectKey: "packages/apt/pool/main/h/hello/hello_2.10_amd64.deb", Identity: "web-01", Bytes: new(int64)}); err != nil {
		t.Fatal(err)
	}

	code, body := statsGet(t, s, "/api/v1/stats", read)
	if code != http.StatusOK {
		t.Fatalf("GET /api/v1/stats with read = %d %s, want 200", code, body)
	}
	var rep stats.Report
	if err := json.Unmarshal(body, &rep); err != nil {
		t.Fatal(err)
	}
	if rep.Totals == nil || rep.Totals.Pulls != 1 || rep.Window != "24h" || len(rep.Series) != 25 {
		t.Errorf("report = %s", body)
	}
	if code, _ := statsGet(t, s, "/api/v1/stats?window=1y", read); code != http.StatusBadRequest {
		t.Errorf("an unknown window answered %d, want 400", code)
	}

	if code, body := statsGet(t, s, "/api/v1/stats/hosts", read); code != http.StatusForbidden {
		t.Errorf("GET /api/v1/stats/hosts with read = %d %s, want 403", code, body)
	}
	code, body = statsGet(t, s, "/api/v1/stats/hosts?pkg_type=apt&name=hello", admin)
	if code != http.StatusOK {
		t.Fatalf("GET /api/v1/stats/hosts with admin = %d %s, want 200", code, body)
	}
	var hosts stats.HostsReport
	if err := json.Unmarshal(body, &hosts); err != nil {
		t.Fatal(err)
	}
	if len(hosts.Hosts) != 1 || hosts.Hosts[0].Identity != "web-01" {
		t.Errorf("hosts = %s", body)
	}
	if code, _ := statsGet(t, s, "/api/v1/stats/hosts?name=hello", admin); code != http.StatusBadRequest {
		t.Errorf("a name with no pkg_type answered %d, want 400", code)
	}

	if code, body := statsGet(t, s, "/stats", ""); code != http.StatusOK || !strings.Contains(string(body), "showStats") {
		t.Errorf("GET /stats = %d, want the page", code)
	}
}

// A bound identity that never fetched is listed with no last_seen key at all,
// rather than Go's zero time, so a client can tell "never" from a date.
func TestStatsHostsNeverFetchedHasNoLastSeen(t *testing.T) {
	s := newSinkServer(t, audit.SinkSQLite, "")
	if s.auditErr != nil {
		t.Fatalf("sqlite sink did not open: %v", s.auditErr)
	}
	admin := adminReader(t, s)
	if _, err := s.auditDB.AddIdentityBinding(t.Context(), audit.IdentityBinding{Kind: audit.BindCIDR, Key: "10.20.0.0/24", Identity: "idle-01"}); err != nil {
		t.Fatal(err)
	}
	code, body := statsGet(t, s, "/api/v1/stats/hosts", admin)
	if code != http.StatusOK {
		t.Fatalf("GET /api/v1/stats/hosts = %d %s, want 200", code, body)
	}
	var rep struct {
		Hosts []map[string]json.RawMessage `json:"hosts"`
	}
	if err := json.Unmarshal(body, &rep); err != nil {
		t.Fatal(err)
	}
	if len(rep.Hosts) != 1 || string(rep.Hosts[0]["identity"]) != `"idle-01"` || string(rep.Hosts[0]["pulls"]) != "0" {
		t.Fatalf("hosts = %s, want idle-01 at zero pulls", body)
	}
	if v, ok := rep.Hosts[0]["last_seen"]; ok {
		t.Errorf("never-fetched host carries last_seen %s, want no key", v)
	}
}

func TestReviewF135StatsFindsCanonicalPypiPackage(t *testing.T) {
	s := newDiscoveryServer(t)
	const wheel = "typing_extensions-4.12.2-py3-none-any.whl"
	seed(t, s, manifest.TypePypi, map[string]string{manifest.PypiWheelKey(wheel): "wheel bytes"})
	if code, body := getStatusAndBody(t, s, "/pypi/wheels/"+wheel); code != http.StatusOK {
		t.Fatalf("GET wheel = %d: %s", code, body)
	}
	waitForServeFetch(t, s, 1)
	win, err := stats.Window("24h")
	if err != nil {
		t.Fatal(err)
	}
	hosts, err := s.auditDB.ServeHosts(t.Context(), win, audit.HostFilter{PkgType: manifest.TypePypi, PkgName: "typing-extensions"})
	if err != nil {
		t.Fatal(err)
	}
	if len(hosts) != 1 || hosts[0].Pulls != 1 {
		t.Fatalf("pkg:pypi/typing-extensions after serving its wheel: hosts=%+v, want one host with one pull", hosts)
	}
}

func TestReviewF135StatsEmptyWindowKeepsByType(t *testing.T) {
	s := newSinkServer(t, audit.SinkSQLite, "")
	code, body := statsGet(t, s, "/api/v1/stats?window=24h", "")
	if code != http.StatusOK {
		t.Fatalf("stats = %d: %s", code, body)
	}
	var doc map[string]json.RawMessage
	if err := json.Unmarshal(body, &doc); err != nil {
		t.Fatal(err)
	}
	raw, present := doc["by_type"]
	if !present || string(raw) != "[]" {
		t.Fatalf("empty stats window: by_type present=%t, JSON=%s; want []", present, raw)
	}
}
