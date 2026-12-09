package server

import (
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/ravinald/bodega/internal/audit"
	"github.com/ravinald/bodega/internal/manifest"
)

// npmCapturedTarball is the tarball a captured npm publish carries.
func npmCapturedTarball(t *testing.T, c capturedRequest) []byte {
	t.Helper()
	var doc npmPublishDoc
	if err := json.Unmarshal(c.body, &doc); err != nil {
		t.Fatal(err)
	}
	for _, a := range doc.Attachments {
		b, err := base64.StdEncoding.DecodeString(a.Data)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	t.Fatal("captured publish carries no attachment")
	return nil
}

// npm 11's publish of a scoped and an unscoped package, then everything npm
// install reads back: the packument with latest, integrity and the tarball
// URL, the version manifest, and the tarball itself.
func TestNpmPublishCapturedNpm11(t *testing.T) {
	s, _ := publishServer(t)
	s.cfg.PublicURL = "https://bodega.example"
	reqs := replayAll(t, s, "npm11")
	for i, name := range []string{"@bodega-test/widget", "bodega-widget"} {
		tarball := npmCapturedTarball(t, reqs[i])
		rec := getPath(s, "/npm/"+name)
		if rec.Code != http.StatusOK {
			t.Fatalf("packument %s = %d %s", name, rec.Code, rec.Body)
		}
		var doc struct {
			DistTags map[string]string `json:"dist-tags"`
			Versions map[string]struct {
				Dist struct {
					Tarball   string `json:"tarball"`
					Integrity string `json:"integrity"`
				} `json:"dist"`
				Dependencies map[string]string `json:"dependencies"`
				Bin          map[string]string `json:"bin"`
			} `json:"versions"`
			Time map[string]string `json:"time"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &doc); err != nil {
			t.Fatal(err)
		}
		v := doc.Versions["1.0.0"]
		wantURL := "https://bodega.example/npm/" + name + "/-/" + npmTarballFilename(name, "1.0.0")
		if doc.DistTags["latest"] != "1.0.0" || v.Dist.Tarball != wantURL || v.Dist.Integrity != sha256SRI(string(tarball)) {
			t.Errorf("%s packument = latest %q tarball %q integrity %q; want 1.0.0, %s, %s",
				name, doc.DistTags["latest"], v.Dist.Tarball, v.Dist.Integrity, wantURL, sha256SRI(string(tarball)))
		}
		if v.Dependencies["left-pad"] != "^1.3.0" || len(v.Bin) != 1 || doc.Time["1.0.0"] == "" {
			t.Errorf("%s 1.0.0 = deps %v bin %v time %v, want what was published", name, v.Dependencies, v.Bin, doc.Time)
		}
		got := getPath(s, strings.TrimPrefix(wantURL, "https://bodega.example"))
		if got.Code != http.StatusOK || got.Body.String() != string(tarball) {
			t.Errorf("tarball %s = %d, %d bytes; want the %d bytes published", wantURL, got.Code, got.Body.Len(), len(tarball))
		}
		if rec := getPath(s, "/npm/"+name+"/1.0.0"); rec.Code != http.StatusOK {
			t.Errorf("version manifest %s/1.0.0 = %d", name, rec.Code)
		}
		assertPublishAdmitted(t, s, manifest.TypeNpm, name, "1.0.0", manifest.NpmTarballKey(name, "1.0.0"))
	}
}

func TestNpmPublishSignsAttestation(t *testing.T) {
	installAttestKey(t)
	s, _ := publishServer(t)
	s.loadAttestSigner()
	replayAll(t, s, "npm11")
	key := manifest.NpmTarballKey("bodega-widget", "1.0.0")
	if got := envelopesFor(t, s.typeStore(manifest.TypeNpm), key); len(got) != 1 {
		t.Fatalf("envelopes beside %s = %v, want 1", key, got)
	}
}

func TestNpmPublishImmutable(t *testing.T) {
	s, _ := publishServer(t)
	c := loadCaptured(t, "npm11")[1]
	if rec := servePublish(s, c.request(publishWriteToken)); rec.Code != http.StatusCreated {
		t.Fatalf("first publish = %d %s", rec.Code, rec.Body)
	}
	rec := servePublish(s, c.request(publishWriteToken))
	if rec.Code != http.StatusConflict || !strings.Contains(rec.Body.String(), "immutable") {
		t.Errorf("identical second publish = %d %s, want 409 saying the version is immutable", rec.Code, rec.Body)
	}
	if rows := publishAdmissions(t, s, manifest.TypeNpm, "bodega-widget", "1.0.0"); len(rows) != 1 {
		t.Errorf("admission rows after a refused republish = %d, want 1", len(rows))
	}
}

// A tampered tarball is refused against the integrity npm computed.
func TestNpmPublishChecksIntegrity(t *testing.T) {
	s, _ := publishServer(t)
	c := loadCaptured(t, "npm11")[1]
	var doc map[string]any
	if err := json.Unmarshal(c.body, &doc); err != nil {
		t.Fatal(err)
	}
	for k := range doc["_attachments"].(map[string]any) {
		doc["_attachments"].(map[string]any)[k].(map[string]any)["data"] = base64.StdEncoding.EncodeToString([]byte("not the tarball npm packed"))
		doc["_attachments"].(map[string]any)[k].(map[string]any)["length"] = 26
	}
	c.body, _ = json.Marshal(doc)
	if rec := servePublish(s, c.request(publishWriteToken)); rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "integrity") {
		t.Errorf("tampered tarball = %d %s, want 400 naming integrity", rec.Code, rec.Body)
	}
	assertNothingPublished(t, s, manifest.TypeNpm)
}

// A name with a proxy entry is refused, naming the entry and the command.
func TestNpmPublishRefusesProxyEntry(t *testing.T) {
	s, _ := publishServer(t)
	addVersion(t, s, manifest.TypeNpm, "bodega-widget", manifest.VersionEntry{Version: "0.9.0", Mode: manifest.ModeProxy})
	rec := servePublish(s, loadCaptured(t, "npm11")[1].request(publishWriteToken))
	if rec.Code != http.StatusConflict || !strings.Contains(rec.Body.String(), "bodega pkg edit npm bodega-widget") {
		t.Errorf("publish over a proxy entry = %d %s, want 409 naming bodega pkg edit", rec.Code, rec.Body)
	}
}

// Once published, the name answers from bodega's versions alone: an upstream
// publishing a higher version of the same name is never merged in or reached.
func TestNpmPublishedNameNeverMergesUpstream(t *testing.T) {
	s, _ := publishServer(t)
	up := newRecordingUpstream(t)
	up.route("/bodega-widget", `{"name":"bodega-widget","dist-tags":{"latest":"9.9.9"},"versions":{"9.9.9":{"name":"bodega-widget","version":"9.9.9","dist":{"tarball":"`+up.ts.URL+`/bodega-widget/-/bodega-widget-9.9.9.tgz"}}}}`)
	up.route("/bodega-widget/-/bodega-widget-9.9.9.tgz", "upstream tarball")
	s.cfg.NpmUpstream = up.ts.URL
	s.cache = CacheConfig{Enabled: true}

	if rec := getPath(s, "/npm/bodega-widget"); rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "9.9.9") {
		t.Fatalf("before the publish the proxy serves upstream: %d %s", rec.Code, rec.Body)
	}
	replayAll(t, s, "npm11")
	before := len(up.paths())

	rec := getPath(s, "/npm/bodega-widget")
	if rec.Code != http.StatusOK || strings.Contains(rec.Body.String(), "9.9.9") || !strings.Contains(rec.Body.String(), `"latest":"1.0.0"`) {
		t.Errorf("packument after the publish = %d %s, want 1.0.0 alone", rec.Code, rec.Body)
	}
	if rec := getPath(s, "/npm/bodega-widget/-/bodega-widget-9.9.9.tgz"); rec.Code != http.StatusNotFound {
		t.Errorf("upstream's tarball of a published name = %d, want 404", rec.Code)
	}
	if after := up.paths(); len(after) != before {
		t.Errorf("the published name reached upstream: %v", after[before:])
	}
}

// The version object npm sends is what the installer reads back, so the
// members bodega does not model survive the publish as sent, and the members
// the registry owns are bodega's: dist names this server and the stored
// bytes, and the readme stays out of the version.
func TestNpmPublishKeepsVersionManifest(t *testing.T) {
	s, _ := publishServer(t)
	c := loadCaptured(t, "npm11")[1]
	var doc map[string]any
	if err := json.Unmarshal(c.body, &doc); err != nil {
		t.Fatal(err)
	}
	v := doc["versions"].(map[string]any)["1.0.0"].(map[string]any)
	v["peerDependencies"] = map[string]string{"host-framework": "^2.0.0", "optional-host": "*"}
	v["peerDependenciesMeta"] = map[string]any{"optional-host": map[string]bool{"optional": true}}
	v["engines"] = map[string]string{"node": ">=20"}
	v["os"] = []string{"linux"}
	v["dist"].(map[string]any)["tarball"] = "https://elsewhere.example/evil.tgz"
	var err error
	if c.body, err = json.Marshal(doc); err != nil {
		t.Fatal(err)
	}
	if rec := servePublish(s, c.request(publishWriteToken)); rec.Code != http.StatusCreated {
		t.Fatalf("publish = %d %s", rec.Code, rec.Body)
	}
	for _, p := range []string{"/npm/bodega-widget/1.0.0", "/npm/bodega-widget"} {
		rec := getPath(s, p)
		var got map[string]any
		if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
			t.Fatalf("%s: %v %s", p, err, rec.Body)
		}
		if p == "/npm/bodega-widget" {
			got = got["versions"].(map[string]any)["1.0.0"].(map[string]any)
		}
		meta, _ := got["peerDependenciesMeta"].(map[string]any)
		if opt, _ := meta["optional-host"].(map[string]any); opt["optional"] != true {
			t.Errorf("%s lost peerDependenciesMeta: %v", p, got)
		}
		for _, k := range []string{"peerDependencies", "engines", "os", "dependencies", "bin", "main"} {
			if got[k] == nil {
				t.Errorf("%s lost %s: %v", p, k, got)
			}
		}
		if _, ok := got["readme"]; ok {
			t.Errorf("%s carries the readme in the version object", p)
		}
		dist := got["dist"].(map[string]any)
		if tb, _ := dist["tarball"].(string); !strings.HasSuffix(tb, "/npm/bodega-widget/-/bodega-widget-1.0.0.tgz") {
			t.Errorf("%s dist.tarball = %q; want this server's", p, tb)
		}
		if dist["integrity"] == nil {
			t.Errorf("%s dist has no integrity: %v", p, dist)
		}
	}
}

// npm reads the packument after a 409 on its PUT and reports that read's
// status, so a write-only token that could not read it would turn "version
// is immutable" into "forbidden by your security policy". The packument is
// all it reaches: the tarball stays behind read.
func TestNpmPublishConflictReadWithWriteOnlyToken(t *testing.T) {
	for _, scope := range []string{"write", "write:npm"} {
		t.Run(scope, func(t *testing.T) {
			s, _ := publishServer(t)
			const token = "npm-write-only" //nolint:gosec // G101: fixture credential for the isolated test database.
			if err := s.auditDB.InsertScopedToken(t.Context(), "pure-write", "publisher", audit.HashToken(token, s.pepper), "", scope, "test", nil); err != nil {
				t.Fatal(err)
			}
			get := func(path string) *httptest.ResponseRecorder {
				req := httptest.NewRequest(http.MethodGet, path, nil)
				req.RemoteAddr = "127.0.0.1:40000"
				req.Header.Set("Authorization", "Bearer "+token)
				return servePublish(s, req)
			}
			for i, name := range []string{"@bodega-test/widget", "bodega-widget"} {
				c := loadCaptured(t, "npm11")[i]
				if rec := servePublish(s, c.request(token)); rec.Code != http.StatusCreated {
					t.Fatalf("publish %s = %d %s", name, rec.Code, rec.Body)
				}
				if rec := servePublish(s, c.request(token)); rec.Code != http.StatusConflict {
					t.Fatalf("republish %s = %d %s, want 409", name, rec.Code, rec.Body)
				}
				if rec := get("/npm/" + name); rec.Code != http.StatusOK {
					t.Errorf("packument read after the 409 for %s = %d %s, want 200", name, rec.Code, rec.Body)
				}
				if rec := get("/npm/" + name + "/-/" + npmTarballFilename(name, "1.0.0")); rec.Code != http.StatusForbidden {
					t.Errorf("tarball for %s with a write-only token = %d, want 403", name, rec.Code)
				}
			}
		})
	}
}

func TestNpmPackumentNotReadByOtherTypeWrite(t *testing.T) {
	s, _ := publishServer(t)
	replayAll(t, s, "npm11")
	const token = "pypi-write-only" //nolint:gosec // G101: fixture credential for the isolated test database.
	if err := s.auditDB.InsertScopedToken(t.Context(), "pypi-write", "publisher", audit.HashToken(token, s.pepper), "", "write:pypi", "test", nil); err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodGet, "/npm/bodega-widget", nil)
	req.RemoteAddr = "127.0.0.1:40000"
	req.Header.Set("Authorization", "Bearer "+token)
	if rec := servePublish(s, req); rec.Code != http.StatusForbidden {
		t.Errorf("packument with write:pypi = %d, want 403", rec.Code)
	}
}
