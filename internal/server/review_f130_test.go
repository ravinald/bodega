package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/ravinald/bodega/internal/audit"
	"github.com/ravinald/bodega/internal/manifest"
)

func TestReviewF130NpmInstallerMetadata(t *testing.T) {
	s, _ := publishServer(t)
	c := loadCaptured(t, "npm11")[1]
	var doc map[string]any
	if err := json.Unmarshal(c.body, &doc); err != nil {
		t.Fatal(err)
	}
	v := doc["versions"].(map[string]any)["1.0.0"].(map[string]any)
	v["peerDependencies"] = map[string]string{"host-framework": "^2.0.0"}
	v["optionalDependencies"] = map[string]string{"platform-runtime": "^1.0.0"}
	var err error
	c.body, err = json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	if rec := servePublish(s, c.request(publishWriteToken)); rec.Code != http.StatusCreated {
		t.Fatalf("publish = %d %s", rec.Code, rec.Body)
	}
	rec := getPath(s, "/npm/bodega-widget/1.0.0")
	var got map[string]json.RawMessage
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	for _, field := range []string{"peerDependencies", "optionalDependencies"} {
		if len(got[field]) == 0 {
			t.Errorf("published version manifest lost %s: %s", field, rec.Body)
		}
	}
}

func TestReviewF130PypiCachedPlatformWheel(t *testing.T) {
	s, _ := publishServer(t)
	up := newRecordingUpstream(t)
	const filename = "bodega_widget-1.0.0-cp313-cp313-win_amd64.whl"
	up.route("/simple/bodega-widget/", `<a href="`+up.ts.URL+`/files/`+filename+`">`+filename+`</a>`)
	up.route("/files/"+filename, "upstream platform wheel")
	s.cfg.PypiUpstream = up.ts.URL
	s.cache = CacheConfig{Enabled: true}
	addVersion(t, s, manifest.TypePypi, "bodega-widget", manifest.VersionEntry{Version: "1.0.0", Mode: manifest.ModeProxy})
	if rec := getPath(s, "/pypi/wheels/"+filename); rec.Code != http.StatusOK {
		t.Fatalf("cache upstream wheel = %d %s", rec.Code, rec.Body)
	}
	if err := s.store.DeletePackage(t.Context(), manifest.TypePypi, "bodega-widget"); err != nil {
		t.Fatal(err)
	}
	replayAll(t, s, "twine6")
	for _, accept := range []string{"text/html", pypiSimpleJSON} {
		rec := getPath(s, "/pypi/simple/bodega-widget/", "Accept", accept)
		if strings.Contains(rec.Body.String(), filename) {
			t.Errorf("published %s index lists the upstream platform wheel: %s", accept, rec.Body)
		}
	}
	if rec := getPath(s, "/pypi/wheels/"+filename); rec.Code != http.StatusNotFound {
		t.Errorf("unpublished upstream file = %d %s; want 404", rec.Code, rec.Body)
	}
}

func TestReviewF130MavenAssemblyClassifier(t *testing.T) {
	s, _ := publishServer(t)
	c := loadCaptured(t, "maven39")[4]
	c.Path = mvnDeployDir + "1.0.0/widget-1.0.0-bin.zip"
	if rec := servePublish(s, c.request(publishWriteToken)); rec.Code != http.StatusCreated {
		t.Fatalf("deploy attached zip = %d %s; want 201", rec.Code, rec.Body)
	}
}

func TestReviewF130MavenWriteOnlyDeployRead(t *testing.T) {
	for _, scope := range []string{"write", "write:maven"} {
		t.Run(scope, func(t *testing.T) {
			s, _ := publishServer(t)
			const token = "review-maven-write" //nolint:gosec // G101: fixture credential for the isolated test database.
			if err := s.auditDB.InsertScopedToken(t.Context(), "pure-write", "publisher", audit.HashToken(token, s.pepper), "", scope, "test", nil); err != nil {
				t.Fatal(err)
			}
			for _, c := range loadCaptured(t, "maven39")[:9] {
				if rec := servePublish(s, c.request(token)); rec.Code != http.StatusCreated {
					t.Fatalf("deploy file = %d %s", rec.Code, rec.Body)
				}
			}
			req := httptest.NewRequest(http.MethodGet, mvnDeployDir+"maven-metadata.xml", nil)
			req.RemoteAddr = "127.0.0.1:40000"
			req.SetBasicAuth("ci", token)
			if rec := servePublish(s, req); rec.Code != http.StatusOK && rec.Code != http.StatusNotFound {
				t.Fatalf("Maven's metadata GET during deploy = %d %s; want 200 or 404", rec.Code, rec.Body)
			}
		})
	}
}

func TestReviewF130MavenPublishedMetadataHonorsMembership(t *testing.T) {
	s, _ := publishServer(t)
	replayAll(t, s, "maven39")
	f := bindProfile(t, s, "restricted", "ci01",
		[]audit.ProfileTypeRule{closedRule(manifest.TypeMaven, audit.VersionFloating, audit.ExpansionBlock)},
		[]audit.ProfileEntry{{Type: manifest.TypeMaven, Name: "org.other:allowed"}})
	if status, _ := f.get(t, mvnDeployDir+"1.0.0/widget-1.0.0.jar"); status != http.StatusForbidden {
		t.Fatalf("excluded artifact = %d; want 403", status)
	}
	for _, suffix := range []string{"", ".sha1"} {
		if status, body := f.get(t, mvnDeployDir+"maven-metadata.xml"+suffix); status != http.StatusNotFound {
			t.Errorf("excluded metadata%s = %d %s; want 404", suffix, status, body)
		}
	}
}

func TestReviewF130MavenCachedClassifier(t *testing.T) {
	s, _ := publishServer(t)
	up := newRecordingUpstream(t)
	const file = "1.0.0/widget-1.0.0-linux-x86_64.jar"
	jar := loadCaptured(t, "maven39")[3].body
	sums, err := mavenFileChecksums(publishFile{data: jar})
	if err != nil {
		t.Fatal(err)
	}
	upstreamFiles := map[string]string{"": string(jar), ".sha1": sums["sha1"]}
	for suffix, body := range upstreamFiles {
		up.route("/maven2/org/example/bodega/widget/"+file+suffix, body)
	}
	s.cfg.MavenUpstreams = []string{up.ts.URL + "/maven2"}
	s.cache = CacheConfig{Enabled: true}
	addVersion(t, s, manifest.TypeMaven, mvnDeployName, manifest.VersionEntry{Version: "1.0.0", Mode: manifest.ModeProxy})
	for _, suffix := range []string{"", ".sha1"} {
		if rec := getPath(s, mvnDeployDir+file+suffix); rec.Code != http.StatusOK {
			t.Fatalf("cache upstream file%s = %d %s", suffix, rec.Code, rec.Body)
		}
	}
	if err := s.store.DeletePackage(t.Context(), manifest.TypeMaven, mvnDeployName); err != nil {
		t.Fatal(err)
	}
	replayAll(t, s, "maven39")
	before := len(up.paths())
	for _, suffix := range []string{"", ".sha1"} {
		if rec := getPath(s, mvnDeployDir+file+suffix); rec.Code != http.StatusNotFound {
			t.Errorf("unpublished upstream file%s = %d (matches cached upstream: %t); want 404", suffix, rec.Code, rec.Body.String() == upstreamFiles[suffix])
		}
	}
	if len(up.paths()) != before {
		t.Errorf("published coordinate reached upstream: %v", up.paths()[before:])
	}
}

func TestReviewF130MavenPublishKeepsHostedVersions(t *testing.T) {
	s, _ := publishServer(t)
	up := newRecordingUpstream(t)
	s.cfg.MavenUpstreams = []string{up.ts.URL + "/maven2"}
	s.cache = CacheConfig{Enabled: true}
	caps := loadCaptured(t, "maven39")
	files := map[string][]byte{
		"0.9.0/widget-0.9.0.jar": caps[3].body,
		"0.9.0/widget-0.9.0.pom": []byte(strings.ReplaceAll(string(caps[0].body), "1.0.0", "0.9.0")),
	}
	jar := newMemoryFile("", caps[3].body)
	addVersion(t, s, manifest.TypeMaven, mvnDeployName, manifest.VersionEntry{
		Version: "0.9.0", Mode: manifest.ModeHosted,
		Metadata:       map[string]string{manifest.MetaMavenExtension: "jar"},
		Checksum:       &manifest.Checksum{Algorithm: "sha256", Value: jar.sha256},
		ArtifactDigest: jar.sha256, ArtifactSize: jar.size,
	})
	for path, body := range files {
		key := manifest.MavenKey("org/example/bodega/widget/" + path)
		if err := s.typeStore(manifest.TypeMaven).Put(t.Context(), key, body); err != nil {
			t.Fatal(err)
		}
		sums, err := mavenFileChecksums(publishFile{data: body})
		if err != nil {
			t.Fatal(err)
		}
		for comp, sum := range sums {
			if err := s.typeStore(manifest.TypeMaven).Put(t.Context(), key+"."+comp, []byte(sum)); err != nil {
				t.Fatal(err)
			}
		}
	}
	assertHosted := func(stage string) {
		t.Helper()
		for path := range files {
			for _, suffix := range []string{"", ".sha1", ".md5", ".sha256", ".sha512"} {
				if rec := getPath(s, mvnDeployDir+path+suffix); rec.Code != http.StatusOK {
					t.Errorf("%s: hosted %s%s = %d; want 200", stage, path, suffix, rec.Code)
				}
			}
		}
	}
	assertHosted("before publish")
	replayAll(t, s, "maven39")
	if rec := getPath(s, mvnDeployDir+"maven-metadata.xml"); rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "<version>0.9.0</version>") {
		t.Fatalf("metadata lost the hosted version: %d %s", rec.Code, rec.Body)
	}
	assertHosted("after publish")
	if paths := up.paths(); len(paths) != 0 {
		t.Errorf("hosted files reached upstream: %v", paths)
	}
}
