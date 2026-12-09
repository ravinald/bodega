package server

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"

	"github.com/ravinald/bodega/internal/audit"
	"github.com/ravinald/bodega/internal/manifest"
)

// The REST package mutations each record the lifecycle event the CLI writes
// for the same change, naming the caller by address and resolved identity.

const (
	mutationClient   = "127.0.0.9"
	mutationIdentity = "build-07"
)

var lifecycleEvents = []audit.EventType{audit.EventCreate, audit.EventDelete, audit.EventHide, audit.EventFreeze}

func newMutationAuditServer(t *testing.T) *Server {
	t.Helper()
	return newDenialServer(t, []string{"127.0.0.0/8"}, nil)
}

func seedHello(t *testing.T, s *Server, frozen bool) {
	t.Helper()
	for _, v := range []string{"1.0", "2.0"} {
		if err := s.store.AddVersion(t.Context(), manifest.TypeApt, "hello", manifest.VersionEntry{Version: v, Frozen: frozen}); err != nil {
			t.Fatalf("seed manifest: %v", err)
		}
	}
}

func mutate(s *Server, method, path, body string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(method, path, strings.NewReader(body))
	r.RemoteAddr = mutationClient + ":40000"
	w := httptest.NewRecorder()
	s.handler().ServeHTTP(w, withIdentity(r, mutationIdentity))
	return w
}

func lifecycleRows(t *testing.T, s *Server) []audit.StoredEvent {
	t.Helper()
	var out []audit.StoredEvent
	for _, ev := range lifecycleEvents {
		rows, err := s.auditDB.Query(context.Background(), audit.Filter{EventType: ev})
		if err != nil {
			t.Fatalf("query %s: %v", ev, err)
		}
		out = append(out, rows...)
	}
	return out
}

// wantOneLifecycle asserts the only successful lifecycle row is one ev for
// apt/hello at version, written for the test's caller, and returns its
// details. Admission writes its own policy_warn create row per version, which
// is not the change's record and is left out of the count.
func wantOneLifecycle(t *testing.T, s *Server, ev audit.EventType, version string) string {
	t.Helper()
	var rows []audit.StoredEvent
	for _, row := range lifecycleRows(t, s) {
		if row.Status == "success" {
			rows = append(rows, row)
		}
	}
	if len(rows) != 1 {
		t.Fatalf("lifecycle rows = %d, want one %s (%+v)", len(rows), ev, rows)
	}
	row := rows[0]
	if row.EventType != ev || row.PkgType != manifest.TypeApt || row.PkgName != "hello" || row.PkgVersion != version {
		t.Errorf("row = %s %s/%s@%s, want %s apt/hello@%s", row.EventType, row.PkgType, row.PkgName, row.PkgVersion, ev, version)
	}
	if row.ClientIP != mutationClient || row.Identity != mutationIdentity || row.Actor != "" {
		t.Errorf("row = client %q identity %q actor %q; want %s, %s, empty",
			row.ClientIP, row.Identity, row.Actor, mutationClient, mutationIdentity)
	}
	return row.Details
}

func TestCreateEntryRecordsCreateEvent(t *testing.T) {
	s := newMutationAuditServer(t)
	w := mutate(s, http.MethodPost, "/api/v1/packages/apt", `{"name":"hello","versions":[{"version":"1.0"}]}`)
	if w.Code != http.StatusCreated {
		t.Fatalf("status = %d (%s), want 201", w.Code, w.Body.String())
	}
	details := wantOneLifecycle(t, s, audit.EventCreate, "")
	if !strings.HasPrefix(details, "created:\n") || !strings.Contains(details, `"hello"`) {
		t.Errorf("details = %q, want the created manifest", details)
	}
}

func TestDeleteEntryRecordsDeleteEvent(t *testing.T) {
	s := newMutationAuditServer(t)
	seedHello(t, s, false)
	w := mutate(s, http.MethodDelete, "/api/v1/packages/apt/hello", "")
	if w.Code != http.StatusOK {
		t.Fatalf("status = %d (%s), want 200", w.Code, w.Body.String())
	}
	details := wantOneLifecycle(t, s, audit.EventDelete, "")
	if !strings.HasPrefix(details, "deleted:\n") || !strings.Contains(details, `"hello"`) {
		t.Errorf("details = %q, want the removed manifest", details)
	}
}

func TestToggleRoutesRecordTheirEvent(t *testing.T) {
	cases := []struct {
		path    string
		ev      audit.EventType
		version string
		field   string
	}{
		{"/api/v1/packages/apt/hello/hide", audit.EventHide, "", "hidden"},
		{"/api/v1/packages/apt/hello/hide/2.0", audit.EventHide, "2.0", "hidden"},
		{"/api/v1/packages/apt/hello/freeze", audit.EventFreeze, "", "frozen"},
		{"/api/v1/packages/apt/hello/freeze/2.0", audit.EventFreeze, "2.0", "frozen"},
	}
	for _, tc := range cases {
		t.Run(strings.TrimPrefix(tc.path, "/api/v1/packages/apt/hello/"), func(t *testing.T) {
			s := newMutationAuditServer(t)
			seedHello(t, s, false)
			w := mutate(s, http.MethodPatch, tc.path, "")
			if w.Code != http.StatusOK {
				t.Fatalf("status = %d (%s), want 200", w.Code, w.Body.String())
			}
			details := wantOneLifecycle(t, s, tc.ev, tc.version)
			if !strings.Contains(details, tc.field) {
				t.Errorf("details = %q, want a diff naming %s", details, tc.field)
			}
		})
	}
}

func TestFailedMutationsRecordNoLifecycleEvent(t *testing.T) {
	cases := []struct {
		name   string
		method string
		path   string
		frozen bool
		want   int
	}{
		{"delete_missing", http.MethodDelete, "/api/v1/packages/apt/absent", false, http.StatusNotFound},
		{"hide_missing", http.MethodPatch, "/api/v1/packages/apt/absent/hide", false, http.StatusNotFound},
		{"freeze_missing", http.MethodPatch, "/api/v1/packages/apt/absent/freeze/1.0", false, http.StatusNotFound},
		{"delete_frozen", http.MethodDelete, "/api/v1/packages/apt/hello", true, http.StatusForbidden},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			s := newMutationAuditServer(t)
			seedHello(t, s, tc.frozen)
			w := mutate(s, tc.method, tc.path, "")
			if w.Code != tc.want {
				t.Fatalf("status = %d (%s), want %d", w.Code, w.Body.String(), tc.want)
			}
			if rows := lifecycleRows(t, s); len(rows) != 0 {
				t.Errorf("lifecycle rows = %+v, want none", rows)
			}
			if tc.frozen {
				wantOneDenial(t, s, audit.DenialFrozenEntry, mutationClient)
			}
		})
	}
}

func TestUsageDocumentsRESTPackageEvents(t *testing.T) {
	raw, err := os.ReadFile("../../docs/usage.md")
	if err != nil {
		t.Fatal(err)
	}
	doc := string(raw)
	start := strings.Index(doc, "\n## Audit Trail\n")
	if start < 0 {
		t.Fatal("docs/usage.md has no Audit Trail section")
	}
	section := doc[start+1:]
	if end := strings.Index(section[1:], "\n## "); end >= 0 {
		section = section[:end+1]
	}
	i := strings.Index(section, "**Package changes through the REST API.**")
	if i < 0 {
		t.Fatal("Audit Trail section does not describe package changes through the REST API")
	}
	para := section[i:]
	if j := strings.Index(para, "\n\n"); j >= 0 {
		para = para[:j]
	}
	for _, want := range []string{"`create`", "`delete`", "`hide`", "`freeze`", "client IP", "identity", "rather than an OS user"} {
		if !strings.Contains(para, want) {
			t.Errorf("REST package change paragraph does not mention %s: %s", want, para)
		}
	}
}
