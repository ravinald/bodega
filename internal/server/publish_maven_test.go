package server

import (
	"crypto/sha1" //nolint:gosec // G505: Maven's own checksum, compared in the test.
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/ravinald/bodega/internal/audit"
	"github.com/ravinald/bodega/internal/manifest"
)

const (
	mvnDeployName = "org.example.bodega:widget"
	mvnDeployDir  = "/maven/org/example/bodega/widget/"
)

// Maven 3.9's mvn deploy of a jar, its sources and its POM, then what mvn
// dependency:get reads back: maven-metadata.xml generated from what bodega
// holds, its checksum, and each file with every checksum Maven or Gradle asks
// for.
func TestMavenDeployCapturedMaven39(t *testing.T) {
	s, _ := publishServer(t)
	reqs := replayAll(t, s, "maven39")

	meta := getPath(s, mvnDeployDir+"maven-metadata.xml")
	if meta.Code != http.StatusOK || !strings.Contains(meta.Body.String(), "<version>1.0.0</version>") ||
		!strings.Contains(meta.Body.String(), "<release>1.0.0</release>") {
		t.Fatalf("maven-metadata.xml = %d %s", meta.Code, meta.Body)
	}
	for _, c := range reqs {
		if strings.HasSuffix(c.Path, "maven-metadata.xml") && meta.Body.String() == string(c.body) {
			t.Error("maven-metadata.xml is the uploaded document; bodega generates it")
		}
	}
	sum := sha1.Sum(meta.Body.Bytes()) //nolint:gosec // G401: Maven's checksum.
	if rec := getPath(s, mvnDeployDir+"maven-metadata.xml.sha1"); rec.Body.String() != hex.EncodeToString(sum[:]) {
		t.Errorf("maven-metadata.xml.sha1 = %q, want the sha1 of the document served", rec.Body)
	}
	for _, c := range reqs {
		if strings.Contains(c.Path, "maven-metadata") || strings.HasSuffix(c.Path, ".sha1") || strings.HasSuffix(c.Path, ".md5") {
			continue
		}
		got := getPath(s, c.Path)
		if got.Code != http.StatusOK || got.Body.String() != string(c.body) {
			t.Errorf("%s = %d, %d bytes; want the %d bytes deployed", c.Path, got.Code, got.Body.Len(), len(c.body))
		}
		for _, comp := range manifest.MavenChecksumCompanions {
			if rec := getPath(s, c.Path+"."+comp); rec.Code != http.StatusOK || rec.Body.Len() == 0 {
				t.Errorf("%s.%s = %d", c.Path, comp, rec.Code)
			}
		}
	}
	pm, _ := s.store.GetPackage(t.Context(), manifest.TypeMaven, mvnDeployName)
	keys, err := manifest.ArtifactKeys(pm, pm.Versions[0])
	if err != nil || keys[0] != manifest.MavenKey("org/example/bodega/widget/1.0.0/widget-1.0.0.jar") {
		t.Errorf("artifact keys = %v, %v; want the jar first", keys, err)
	}
	assertPublishAdmitted(t, s, manifest.TypeMaven, mvnDeployName, "1.0.0",
		manifest.MavenKey("org/example/bodega/widget/1.0.0/widget-1.0.0.jar"),
		manifest.MavenKey("org/example/bodega/widget/1.0.0/widget-1.0.0.pom"),
		manifest.MavenKey("org/example/bodega/widget/1.0.0/widget-1.0.0-sources.jar"))
}

// A checksum that disagrees with the stored file is refused and takes the
// file back out of the deploy.
func TestMavenDeployChecksChecksums(t *testing.T) {
	s, _ := publishServer(t)
	for _, c := range loadCaptured(t, "maven39") {
		if strings.HasSuffix(c.Path, "widget-1.0.0.jar.sha1") {
			c.body = []byte(strings.Repeat("0", 40))
			rec := servePublish(s, c.request(publishWriteToken))
			if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "withdrawn") {
				t.Fatalf("wrong .sha1 = %d %s, want 400 saying the file was withdrawn", rec.Code, rec.Body)
			}
			if got := getPath(s, mvnDeployDir+"1.0.0/widget-1.0.0.jar"); got.Code != http.StatusNotFound {
				t.Errorf("withdrawn jar = %d, want 404", got.Code)
			}
			return
		}
		if rec := servePublish(s, c.request(publishWriteToken)); rec.Code != http.StatusCreated {
			t.Fatalf("%s = %d %s", c.Path, rec.Code, rec.Body)
		}
	}
	t.Fatal("no jar.sha1 in the capture")
}

// A sealed version takes nothing more, so a second deploy is refused at its
// first file; a file sent twice inside one deploy is refused too.
func TestMavenDeployImmutable(t *testing.T) {
	s, _ := publishServer(t)
	reqs := loadCaptured(t, "maven39")
	if rec := servePublish(s, reqs[0].request(publishWriteToken)); rec.Code != http.StatusCreated {
		t.Fatalf("first file = %d %s", rec.Code, rec.Body)
	}
	if rec := servePublish(s, reqs[0].request(publishWriteToken)); rec.Code != http.StatusConflict {
		t.Errorf("the same file twice in one deploy = %d %s, want 409", rec.Code, rec.Body)
	}
	for _, c := range reqs[1:] {
		if rec := servePublish(s, c.request(publishWriteToken)); rec.Code != http.StatusCreated {
			t.Fatalf("%s = %d %s", c.Path, rec.Code, rec.Body)
		}
	}
	for _, c := range reqs[:4] {
		if strings.HasSuffix(c.Path, ".sha1") || strings.HasSuffix(c.Path, ".md5") {
			continue
		}
		rec := servePublish(s, c.request(publishWriteToken))
		if rec.Code != http.StatusConflict || !strings.Contains(rec.Body.String(), "immutable") {
			t.Errorf("redeploy %s = %d %s, want 409", c.Path, rec.Code, rec.Body)
		}
	}
}

func TestMavenDeployRefusesSnapshot(t *testing.T) {
	s, _ := publishServer(t)
	c := loadCaptured(t, "maven39")[0]
	c.Path = mvnDeployDir + "1.1.0-SNAPSHOT/widget-1.1.0-20261207.120000-1.pom"
	rec := servePublish(s, c.request(publishWriteToken))
	if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "snapshot deploys") {
		t.Errorf("SNAPSHOT deploy = %d %s, want 400 saying snapshots are not supported", rec.Code, rec.Body)
	}
	assertNothingPublished(t, s, manifest.TypeMaven)
}

func TestMavenDeployRefusesProxyEntry(t *testing.T) {
	for _, entry := range []string{mvnDeployName, "org.example.bodega:*"} {
		s, _ := publishServer(t)
		addVersion(t, s, manifest.TypeMaven, entry, manifest.VersionEntry{Version: "0.9.0", Mode: manifest.ModeProxy})
		rec := servePublish(s, loadCaptured(t, "maven39")[0].request(publishWriteToken))
		if rec.Code != http.StatusConflict || !strings.Contains(rec.Body.String(), entry) || !strings.Contains(rec.Body.String(), "bodega pkg") {
			t.Errorf("deploy under proxy entry %s = %d %s, want 409 naming it and a bodega pkg command", entry, rec.Code, rec.Body)
		}
	}
}

// Once deployed, the coordinate answers from bodega alone: the upstream's
// metadata and its other versions are never merged in or fetched.
func TestMavenPublishedNameNeverMergesUpstream(t *testing.T) {
	s, _ := publishServer(t)
	up := newRecordingUpstream(t)
	up.route("/maven2/org/example/bodega/widget/maven-metadata.xml",
		"<metadata><versioning><versions><version>9.9.9</version></versions></versioning></metadata>")
	up.route("/maven2/org/example/bodega/widget/9.9.9/widget-9.9.9.jar", "upstream jar")
	s.cfg.MavenUpstreams = []string{up.ts.URL + "/maven2"}
	s.cache = CacheConfig{Enabled: true}
	if rec := getPath(s, mvnDeployDir+"maven-metadata.xml"); !strings.Contains(rec.Body.String(), "9.9.9") {
		t.Fatalf("before the deploy the proxy serves upstream: %d %s", rec.Code, rec.Body)
	}

	replayAll(t, s, "maven39")
	before := len(up.paths())
	if rec := getPath(s, mvnDeployDir+"maven-metadata.xml"); rec.Code != http.StatusOK || strings.Contains(rec.Body.String(), "9.9.9") {
		t.Errorf("metadata after the deploy = %d %s, want 1.0.0 alone", rec.Code, rec.Body)
	}
	if rec := getPath(s, mvnDeployDir+"9.9.9/widget-9.9.9.jar"); rec.Code != http.StatusNotFound {
		t.Errorf("upstream's jar of a published coordinate = %d, want 404", rec.Code)
	}
	if after := up.paths(); len(after) != before {
		t.Errorf("the published coordinate reached upstream: %v", after[before:])
	}
}

// capturedRead is one GET or HEAD a capture recorded, after the given number
// of captured writes.
type capturedRead struct {
	Method string `json:"method"`
	Path   string `json:"path"`
	After  int    `json:"after"`
}

func loadCapturedReads(t *testing.T, client string) []capturedRead {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(publishCapturedDir, client, "reads.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	var out []capturedRead
	for line := range strings.Lines(string(raw)) {
		var c capturedRead
		if err := json.Unmarshal([]byte(line), &c); err != nil {
			t.Fatal(err)
		}
		out = append(out, c)
	}
	if len(out) == 0 {
		t.Fatalf("%s recorded no reads; Maven reads maven-metadata.xml during every deploy", client)
	}
	return out
}

// Maven's whole deploy, its metadata read in the place Maven makes it, with a
// token that holds write alone: what the docs tell CI to mint. The read is
// reachable on the deploy's own write scope, and only that read: the same
// token still cannot download an artifact, and another type's write scope
// does not reach Maven metadata at all.
func TestMavenDeployNativeReadsWithWriteOnlyToken(t *testing.T) {
	writes := loadCaptured(t, "maven39")
	reads := loadCapturedReads(t, "maven39")
	for _, scope := range []string{"write", "write:maven"} {
		t.Run(scope, func(t *testing.T) {
			s, _ := publishServer(t)
			const token = "bodega_ak_mavenwriteonly" //nolint:gosec // G101: fixture credential for the isolated test database.
			if err := s.auditDB.InsertScopedToken(t.Context(), "tok-mvn", "mvn-ci", audit.HashToken(token, s.pepper), "", scope, "test", nil); err != nil {
				t.Fatal(err)
			}
			read := func(c capturedRead) {
				req := httptest.NewRequest(c.Method, c.Path, nil)
				req.RemoteAddr = "127.0.0.1:40000"
				req.SetBasicAuth("ci", token)
				if rec := servePublish(s, req); rec.Code != http.StatusOK && rec.Code != http.StatusNotFound {
					t.Fatalf("%s %s during deploy = %d %s; want 200 or 404", c.Method, c.Path, rec.Code, rec.Body)
				}
			}
			for i, w := range writes {
				for _, c := range reads {
					if c.After == i {
						read(c)
					}
				}
				if rec := servePublish(s, w.request(token)); rec.Code != http.StatusCreated {
					t.Fatalf("%s %s = %d %s", w.Method, w.Path, rec.Code, rec.Body)
				}
			}
			for _, c := range reads {
				read(c)
			}

			req := httptest.NewRequest(http.MethodGet, mvnDeployDir+"1.0.0/widget-1.0.0.jar", nil)
			req.RemoteAddr = "127.0.0.1:40000"
			req.SetBasicAuth("ci", token)
			if rec := servePublish(s, req); rec.Code != http.StatusForbidden {
				t.Errorf("artifact download with %s = %d; want 403, a write token reads metadata only", scope, rec.Code)
			}
		})
	}
	t.Run("write:npm", func(t *testing.T) {
		s, _ := publishServer(t)
		req := httptest.NewRequest(http.MethodGet, mvnDeployDir+"maven-metadata.xml", nil)
		req.RemoteAddr = "127.0.0.1:40000"
		req.SetBasicAuth("ci", publishNpmToken)
		if rec := servePublish(s, req); rec.Code != http.StatusForbidden {
			t.Errorf("maven metadata with write:npm = %d %s; want 403", rec.Code, rec.Body)
		}
	})
}

// An assembly attaches archives beside the jar. Each is recorded as a
// classifier, checked against the checksum Maven sends, sealed with the
// version, served with its companions, and withdrawn on a wrong checksum like
// any other file.
func TestMavenDeployAssemblyArchives(t *testing.T) {
	s, _ := publishServer(t)
	caps := loadCaptured(t, "maven39")
	put := func(c capturedRequest, path string, body []byte) *httptest.ResponseRecorder {
		c.Path, c.body = path, body
		return servePublish(s, c.request(publishWriteToken))
	}
	archive := []byte("assembly archive bytes")
	sum := sha1.Sum(archive) //nolint:gosec // G401: Maven's checksum.
	for i, c := range caps {
		if strings.HasSuffix(c.Path, "/maven-metadata.xml") {
			for _, f := range []string{"widget-1.0.0-bin.zip", "widget-1.0.0-bin.tar.gz"} {
				if rec := put(caps[4], mvnDeployDir+"1.0.0/"+f, archive); rec.Code != http.StatusCreated {
					t.Fatalf("%s = %d %s", f, rec.Code, rec.Body)
				}
			}
			if rec := put(caps[5], mvnDeployDir+"1.0.0/widget-1.0.0-bin.zip.sha1", []byte(hex.EncodeToString(sum[:]))); rec.Code != http.StatusCreated {
				t.Fatalf("bin.zip.sha1 = %d %s", rec.Code, rec.Body)
			}
			if rec := put(caps[5], mvnDeployDir+"1.0.0/widget-1.0.0-bin.tar.gz.sha1", []byte(strings.Repeat("0", 40))); rec.Code != http.StatusBadRequest {
				t.Fatalf("wrong bin.tar.gz.sha1 = %d %s; want 400", rec.Code, rec.Body)
			}
		}
		if rec := servePublish(s, caps[i].request(publishWriteToken)); rec.Code != http.StatusCreated {
			t.Fatalf("%s = %d %s", c.Path, rec.Code, rec.Body)
		}
	}
	pm, _ := s.store.GetPackage(t.Context(), manifest.TypeMaven, mvnDeployName)
	if idx := entryVersion(pm, "1.0.0"); idx < 0 || !slices.Contains(pm.Versions[idx].Classifiers, "bin@zip") ||
		slices.Contains(pm.Versions[idx].Classifiers, "bin@tar.gz") {
		t.Fatalf("sealed version = %+v; want bin@zip recorded and the withdrawn bin@tar.gz gone", pm)
	}
	if rec := getPath(s, mvnDeployDir+"1.0.0/widget-1.0.0-bin.zip"); rec.Code != http.StatusOK || rec.Body.String() != string(archive) {
		t.Errorf("bin.zip = %d %q", rec.Code, rec.Body)
	}
	if rec := getPath(s, mvnDeployDir+"1.0.0/widget-1.0.0-bin.zip.sha1"); rec.Body.String() != hex.EncodeToString(sum[:]) {
		t.Errorf("bin.zip.sha1 = %d %q", rec.Code, rec.Body)
	}
	if rec := getPath(s, mvnDeployDir+"1.0.0/widget-1.0.0-bin.tar.gz"); rec.Code != http.StatusNotFound {
		t.Errorf("withdrawn bin.tar.gz = %d; want 404", rec.Code)
	}
	if rec := put(caps[4], mvnDeployDir+"1.0.0/widget-1.0.0-bin.tar.gz", archive); rec.Code != http.StatusConflict {
		t.Errorf("archive into a sealed version = %d; want 409", rec.Code)
	}
}

// A published version answers for the files its deploy stored and bodega's
// checksums of them, open or sealed. An object some other path left at a key
// under the version, and a checksum of a signature, belong to no publisher.
// The inventory that decides this outlives the seal, and a checksum sent for a
// sealed version is refused without withdrawing the file it names.
func TestMavenPublishedServesOnlyDeployedFiles(t *testing.T) {
	s, _ := publishServer(t)
	reqs := loadCaptured(t, "maven39")
	stray := []string{"widget-1.0.0-javadoc.jar", "widget-1.0.0-javadoc.jar.sha1", "widget-1.0.0.jar.asc.sha1"}
	assertServed := func(stage string) {
		t.Helper()
		for _, f := range []string{"widget-1.0.0.jar", "widget-1.0.0.jar.sha512", "widget-1.0.0.jar.asc", "widget-1.0.0-sources.jar.sha1"} {
			if rec := getPath(s, mvnDeployDir+"1.0.0/"+f); rec.Code != http.StatusOK {
				t.Errorf("%s: deployed %s = %d %s", stage, f, rec.Code, rec.Body)
			}
		}
		for _, f := range stray {
			if rec := getPath(s, mvnDeployDir+"1.0.0/"+f); rec.Code != http.StatusNotFound {
				t.Errorf("%s: undeployed %s = %d; want 404", stage, f, rec.Code)
			}
		}
	}
	for _, c := range reqs[:9] {
		if rec := servePublish(s, c.request(publishWriteToken)); rec.Code != http.StatusCreated {
			t.Fatalf("%s = %d %s", c.Path, rec.Code, rec.Body)
		}
	}
	asc := capturedRequest{Method: http.MethodPut, Path: mvnDeployDir + "1.0.0/widget-1.0.0.jar.asc", body: []byte("-----BEGIN PGP SIGNATURE-----\n")}
	if rec := servePublish(s, asc.request(publishWriteToken)); rec.Code != http.StatusCreated {
		t.Fatalf("signature = %d %s", rec.Code, rec.Body)
	}
	pm, _ := s.store.GetPackage(t.Context(), manifest.TypeMaven, mvnDeployName)
	store, err := s.stores.ByName(pm.Versions[0].Storage)
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range stray {
		if err := store.Put(t.Context(), manifest.MavenKey("org/example/bodega/widget/1.0.0/"+f), []byte("not deployed")); err != nil {
			t.Fatal(err)
		}
	}
	assertServed("open")
	for _, c := range reqs[9:] {
		if rec := servePublish(s, c.request(publishWriteToken)); rec.Code != http.StatusCreated {
			t.Fatalf("%s = %d %s", c.Path, rec.Code, rec.Body)
		}
	}
	assertServed("sealed")

	late := capturedRequest{Method: http.MethodPut, Path: mvnDeployDir + "1.0.0/widget-1.0.0.jar.sha1", body: []byte(strings.Repeat("0", 40))}
	if rec := servePublish(s, late.request(publishWriteToken)); rec.Code != http.StatusConflict {
		t.Errorf("checksum for a sealed version = %d %s; want 409", rec.Code, rec.Body)
	}
	assertServed("after a late checksum")
}

func TestMavenPublishedNameServesNoProxiedVersion(t *testing.T) {
	s, _ := publishServer(t)
	up := newRecordingUpstream(t)
	s.cfg.MavenUpstreams = []string{up.ts.URL + "/maven2"}
	s.cache = CacheConfig{Enabled: true}
	replayAll(t, s, "maven39")
	addVersion(t, s, manifest.TypeMaven, mvnDeployName, manifest.VersionEntry{Version: "0.8.0", Mode: manifest.ModeProxy})
	key := manifest.MavenKey("org/example/bodega/widget/0.8.0/widget-0.8.0.jar")
	if err := s.typeStore(manifest.TypeMaven).Put(t.Context(), key, []byte("cached from upstream")); err != nil {
		t.Fatal(err)
	}
	if rec := getPath(s, mvnDeployDir+"0.8.0/widget-0.8.0.jar"); rec.Code != http.StatusNotFound {
		t.Errorf("proxied version under a published name = %d; want 404", rec.Code)
	}
	if paths := up.paths(); len(paths) != 0 {
		t.Errorf("published name reached upstream: %v", paths)
	}
}
