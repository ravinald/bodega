package server

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/ravinald/bodega/internal/audit"
	"github.com/ravinald/bodega/internal/config"
	"github.com/ravinald/bodega/internal/manifest"
	"github.com/ravinald/bodega/internal/storage"
)

//nolint:gosec // G101: test fixtures, not credentials.
const (
	ociLocal        = "registry.example.com"
	ociPushToken    = "bodega_ak_ocipushwrite"
	ociReadToken    = "bodega_ak_ociread"
	ociNpmOnlyToken = "bodega_ak_ocinpmonly"
	ociPushLabel    = "ci-image-pusher"
)

type pushEnv struct {
	s    *Server
	f    *ociFixture
	logs *bytes.Buffer
}

// newPushEnv is the mirror fixture with oci_local_registry set and three
// tokens: write:oci, read and write:npm.
func newPushEnv(t *testing.T) *pushEnv {
	t.Helper()
	f := newOCIFixture(t)
	dir := t.TempDir()
	logs := &bytes.Buffer{}
	cfg := &config.Config{
		AptCodename:      "noble",
		LogDir:           dir,
		StoragePath:      dir,
		AuditDB:          filepath.Join(dir, "audit.db"),
		AdminPermitCIDR:  []string{"127.0.0.0/8"},
		AllowPlaintext:   true,
		OCIUpstreams:     map[string]string{"docker.io": f.hub.ts.URL, "ghcr.io": f.ghcr.ts.URL, "quay.io": f.quay.ts.URL},
		OCITokenHosts:    []string{"127.0.0.1"},
		OCILocalRegistry: ociLocal,
	}
	s := newServer(cfg, manifest.NewLocalStore(t.TempDir()), storage.NewSingle(storage.NewMemory()),
		"127.0.0.1:0", slog.New(slog.NewTextHandler(logs, &slog.HandlerOptions{Level: slog.LevelDebug})))
	if s.auditDB == nil {
		t.Fatal("audit DB not opened; the test would assert nothing")
	}
	t.Cleanup(func() { _ = s.auditDB.Close() })
	s.cache = CacheConfig{Enabled: true, MetadataTTL: time.Hour}
	allowLoopbackUpstreams(t)
	s.pepper = "oci-push-pepper"
	for _, tok := range []struct{ id, label, secret, scope string }{
		{"tok-oci", ociPushLabel, ociPushToken, "write:oci"},
		{"tok-read", "reader", ociReadToken, "read"},
		{"tok-npm", "npm-only", ociNpmOnlyToken, "write:npm"},
	} {
		if err := s.auditDB.InsertScopedToken(t.Context(), tok.id, tok.label, audit.HashToken(tok.secret, s.pepper), "", tok.scope, "test", nil); err != nil {
			t.Fatal(err)
		}
	}
	return &pushEnv{s: s, f: f, logs: logs}
}

// do sends one request through the whole middleware chain with the write
// token as the password of Basic auth, as docker sends it after login.
func (e *pushEnv) do(method, path string, body io.Reader, header ...string) *httptest.ResponseRecorder {
	return e.doAs(ociPushToken, method, path, body, header...)
}

func (e *pushEnv) doAs(token, method, path string, body io.Reader, header ...string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, path, body)
	req.RemoteAddr = "127.0.0.1:40000"
	if token != "" {
		req.Header.Set("Authorization", "Basic "+base64.StdEncoding.EncodeToString([]byte("ci:"+token)))
	}
	for i := 0; i+1 < len(header); i += 2 {
		req.Header.Set(header[i], header[i+1])
	}
	rec := httptest.NewRecorder()
	e.s.handler().ServeHTTP(rec, req)
	return rec
}

func localPath(repo, tail string) string { return "/v2/" + ociLocal + "/" + repo + "/" + tail }

// pushBlob uploads data in one POST and fails the test on anything but 201.
func (e *pushEnv) pushBlob(t *testing.T, repo string, data []byte) string {
	t.Helper()
	d := ociDigest(data)
	rec := e.do(http.MethodPost, localPath(repo, "blobs/uploads/?digest="+d), bytes.NewReader(data))
	if rec.Code != http.StatusCreated {
		t.Fatalf("monolithic upload of %s = %d %s", d, rec.Code, rec.Body)
	}
	return d
}

func (e *pushEnv) pushManifest(t *testing.T, repo, ref, mediaType string, body []byte) string {
	t.Helper()
	rec := e.do(http.MethodPut, localPath(repo, "manifests/"+ref), bytes.NewReader(body), "Content-Type", mediaType)
	if rec.Code != http.StatusCreated {
		t.Fatalf("PUT manifest %s:%s = %d %s", repo, ref, rec.Code, rec.Body)
	}
	if got := rec.Header().Get(ociDigestHeader); got != ociDigest(body) {
		t.Fatalf("Docker-Content-Digest %q, want %q", got, ociDigest(body))
	}
	return ociDigest(body)
}

func (e *pushEnv) blobStored(t *testing.T, digest string) bool {
	t.Helper()
	info, err := e.s.typeStore(manifest.TypeOCI).Head(t.Context(), manifest.OCIBlobKey(digest))
	return err == nil && info != nil && info.Exists
}

func (e *pushEnv) pullBlob(t *testing.T, repo, digest string) []byte {
	t.Helper()
	rec := e.do(http.MethodGet, localPath(repo, "blobs/"+digest), nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET blob %s = %d %s", digest, rec.Code, rec.Body)
	}
	return rec.Body.Bytes()
}

func pushedManifestDoc(mediaType, artifactType string, config ociDescriptor, layers []ociDescriptor, subject *ociDescriptor) []byte {
	doc := map[string]any{"schemaVersion": 2, "mediaType": mediaType, "config": config, "layers": layers}
	if artifactType != "" {
		doc["artifactType"] = artifactType
	}
	if subject != nil {
		doc["subject"] = subject
	}
	b, _ := json.Marshal(doc)
	return b
}

func desc(mediaType string, data []byte) ociDescriptor {
	return ociDescriptor{MediaType: mediaType, Digest: ociDigest(data), Size: int64(len(data))}
}

// pushImage pushes a config and one layer and the image manifest naming them
// under tag, and returns the manifest's digest and bytes.
func (e *pushEnv) pushImage(t *testing.T, repo, tag string, layer []byte) (string, []byte) {
	t.Helper()
	cfg := []byte(`{"architecture":"amd64","os":"linux","layer":"` + ociDigest(layer) + `"}`)
	e.pushBlob(t, repo, cfg)
	e.pushBlob(t, repo, layer)
	body := pushedManifestDoc(mediaOCIManifest, "", desc("application/vnd.oci.image.config.v1+json", cfg),
		[]ociDescriptor{desc("application/vnd.oci.image.layer.v1.tar+gzip", layer)}, nil)
	if tag == "" {
		tag = ociDigest(body)
	}
	return e.pushManifest(t, repo, tag, mediaOCIManifest, body), body
}

// 9(a): a monolithic, a chunked and a mounted upload each store a blob a pull
// reads back byte for byte.
func TestOCIPushMonolithicChunkedMountedUploads(t *testing.T) {
	e := newPushEnv(t)
	mono := bytes.Repeat([]byte("monolithic layer "), 1000)
	d := e.pushBlob(t, "team/app", mono)
	if got := e.pullBlob(t, "team/app", d); !bytes.Equal(got, mono) {
		t.Fatalf("monolithic blob read back %d bytes, want %d", len(got), len(mono))
	}

	chunked := bytes.Repeat([]byte("0123456789"), 3000)
	start := e.do(http.MethodPost, localPath("team/app", "blobs/uploads/"), nil)
	if start.Code != http.StatusAccepted || start.Header().Get("Location") == "" {
		t.Fatalf("upload start = %d %s, want 202 with a Location", start.Code, start.Body)
	}
	loc := start.Header().Get("Location")
	for _, part := range []struct {
		from, to int
	}{{0, 12000}, {12000, 30000}} {
		chunk := chunked[part.from:part.to]
		rec := e.do(http.MethodPatch, loc, bytes.NewReader(chunk),
			"Content-Range", strings.Join([]string{strconv.Itoa(part.from), strconv.Itoa(part.to - 1)}, "-"), "Content-Type", "application/octet-stream")
		if rec.Code != http.StatusAccepted {
			t.Fatalf("PATCH %d-%d = %d %s", part.from, part.to-1, rec.Code, rec.Body)
		}
		if got, want := rec.Header().Get("Range"), "0-"+strconv.Itoa(part.to-1); got != want {
			t.Errorf("Range after chunk = %q, want %q", got, want)
		}
		loc = rec.Header().Get("Location")
	}
	if rec := e.do(http.MethodGet, loc, nil); rec.Code != http.StatusNoContent || rec.Header().Get("Range") != "0-29999" {
		t.Errorf("GET on the session = %d Range %q, want 204 0-29999", rec.Code, rec.Header().Get("Range"))
	}
	cd := ociDigest(chunked)
	if e.blobStored(t, cd) {
		t.Fatal("a blob is readable under OCIBlobKey before its upload finished")
	}
	if rec := e.do(http.MethodPut, loc+"?digest="+cd, nil); rec.Code != http.StatusCreated {
		t.Fatalf("final PUT = %d %s", rec.Code, rec.Body)
	}
	if got := e.pullBlob(t, "team/app", cd); !bytes.Equal(got, chunked) {
		t.Fatalf("chunked blob read back %d bytes, want %d", len(got), len(chunked))
	}

	rec := e.do(http.MethodPost, localPath("team/other", "blobs/uploads/?mount="+d+"&from="+ociLocal+"/team/app"), nil)
	if rec.Code != http.StatusCreated || rec.Header().Get(ociDigestHeader) != d {
		t.Fatalf("mount = %d %s, want 201 naming %s", rec.Code, rec.Body, d)
	}
	if got := e.pullBlob(t, "team/other", d); !bytes.Equal(got, mono) {
		t.Fatal("mounted blob does not read back byte for byte")
	}
	// A mount from outside the local namespace falls back to a session.
	if rec := e.do(http.MethodPost, localPath("team/other", "blobs/uploads/?mount="+d+"&from=docker.io/library/nginx"), nil); rec.Code != http.StatusAccepted {
		t.Errorf("mount from a mirrored name = %d, want 202 and an upload session", rec.Code)
	}
}

// 9(b): Docker Engine streams a layer as one PATCH with neither
// Content-Range nor Content-Length.
func TestOCIPushStreamedPatchWithoutLength(t *testing.T) {
	e := newPushEnv(t)
	layer := bytes.Repeat([]byte("streamed by docker "), 5000)
	start := e.do(http.MethodPost, localPath("team/app", "blobs/uploads/"), nil)
	if start.Code != http.StatusAccepted {
		t.Fatalf("upload start = %d %s", start.Code, start.Body)
	}
	req := httptest.NewRequest(http.MethodPatch, start.Header().Get("Location"), io.NopCloser(struct{ io.Reader }{bytes.NewReader(layer)}))
	req.ContentLength = -1
	req.RemoteAddr = "127.0.0.1:40000"
	req.Header.Set("Authorization", "Basic "+base64.StdEncoding.EncodeToString([]byte("ci:"+ociPushToken)))
	rec := httptest.NewRecorder()
	e.s.handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusAccepted {
		t.Fatalf("streamed PATCH = %d %s", rec.Code, rec.Body)
	}
	d := ociDigest(layer)
	if rec := e.do(http.MethodPut, rec.Header().Get("Location")+"?digest="+d, nil); rec.Code != http.StatusCreated {
		t.Fatalf("final PUT = %d %s", rec.Code, rec.Body)
	}
	if got := e.pullBlob(t, "team/app", d); !bytes.Equal(got, layer) {
		t.Fatal("streamed blob does not read back byte for byte")
	}
}

// 9(c): a wrong digest, a chunk at the wrong offset and an oversize body
// each store nothing.
func TestOCIPushStoresNothingOnBadUpload(t *testing.T) {
	e := newPushEnv(t)
	data := []byte("the bytes the client sent")
	wrong := ociDigest([]byte("some other bytes"))
	rec := e.do(http.MethodPost, localPath("team/app", "blobs/uploads/?digest="+wrong), bytes.NewReader(data))
	assertOCIError(t, rec, http.StatusBadRequest, "DIGEST_INVALID", "hash to")
	if e.blobStored(t, wrong) || e.blobStored(t, ociDigest(data)) {
		t.Fatal("a mismatched upload left a blob")
	}

	start := e.do(http.MethodPost, localPath("team/app", "blobs/uploads/"), nil)
	loc := start.Header().Get("Location")
	if rec := e.do(http.MethodPatch, loc, bytes.NewReader(data[:10]), "Content-Range", "0-9"); rec.Code != http.StatusAccepted {
		t.Fatalf("first chunk = %d %s", rec.Code, rec.Body)
	}
	rec = e.do(http.MethodPatch, loc, bytes.NewReader(data[5:]), "Content-Range", "5-"+strconv.Itoa(len(data)-1))
	assertOCIError(t, rec, http.StatusRequestedRangeNotSatisfiable, "BLOB_UPLOAD_INVALID", "from byte 10")
	if got := rec.Header().Get("Range"); got != "0-9" {
		t.Errorf("416 Range = %q, want 0-9", got)
	}
	if rec := e.do(http.MethodPut, loc+"?digest="+ociDigest(data), nil); rec.Code != http.StatusBadRequest {
		t.Errorf("finishing a session holding a prefix = %d, want 400", rec.Code)
	}
	if e.blobStored(t, ociDigest(data)) {
		t.Fatal("an upload with a refused chunk left a blob")
	}

	e.s.cfg.OCIMaxBlobBytes = 64
	big := bytes.Repeat([]byte("x"), 65)
	rec = e.do(http.MethodPost, localPath("team/app", "blobs/uploads/?digest="+ociDigest(big)), bytes.NewReader(big))
	assertOCIError(t, rec, http.StatusRequestEntityTooLarge, "SIZE_INVALID", "oci_max_blob_bytes")
	start = e.do(http.MethodPost, localPath("team/app", "blobs/uploads/"), nil)
	req := httptest.NewRequest(http.MethodPatch, start.Header().Get("Location"), io.NopCloser(struct{ io.Reader }{bytes.NewReader(big)}))
	req.ContentLength = -1
	req.RemoteAddr = "127.0.0.1:40000"
	req.Header.Set("Authorization", "Basic "+base64.StdEncoding.EncodeToString([]byte("ci:"+ociPushToken)))
	streamed := httptest.NewRecorder()
	e.s.handler().ServeHTTP(streamed, req)
	if streamed.Code != http.StatusRequestEntityTooLarge {
		t.Errorf("oversize streamed PATCH = %d, want 413", streamed.Code)
	}
	if e.blobStored(t, ociDigest(big)) {
		t.Fatal("an oversize upload left a blob")
	}
	if entries, _ := os.ReadDir(e.s.ociUploadDir()); len(entries) != 0 {
		t.Errorf("upload directory holds %d sessions after every upload was refused, want 0", len(entries))
	}
}

// 9(d): a manifest naming a blob bodega does not hold is refused.
func TestOCIPushRefusesManifestNamingMissingBlob(t *testing.T) {
	e := newPushEnv(t)
	cfg := []byte(`{"os":"linux"}`)
	e.pushBlob(t, "team/app", cfg)
	missing := []byte("never uploaded")
	body := pushedManifestDoc(mediaOCIManifest, "", desc("application/vnd.oci.image.config.v1+json", cfg),
		[]ociDescriptor{desc("application/vnd.oci.image.layer.v1.tar+gzip", missing)}, nil)
	rec := e.do(http.MethodPut, localPath("team/app", "manifests/v1"), bytes.NewReader(body), "Content-Type", mediaOCIManifest)
	assertOCIError(t, rec, http.StatusBadRequest, "MANIFEST_BLOB_UNKNOWN", ociDigest(missing))
	if rec := e.do(http.MethodGet, localPath("team/app", "manifests/v1"), nil); rec.Code != http.StatusNotFound {
		t.Errorf("refused manifest is served: %d", rec.Code)
	}
}

// 9(e): an artifact of any type round-trips with the bytes and Content-Type it
// was pushed with, and a schema 1 manifest, a disagreeing Content-Type and a
// body that is no manifest are each refused.
func TestOCIPushArtifactRoundTripAndRefusesSchema1(t *testing.T) {
	e := newPushEnv(t)
	payload := []byte("an install bundle, opaque to bodega")
	e.pushBlob(t, "team/bundle", payload)
	body := pushedManifestDoc(mediaOCIManifest, "application/vnd.example.bundle.v1",
		ociDescriptor{MediaType: mediaOCIEmpty, Digest: ociEmptyDigest, Size: 2},
		[]ociDescriptor{desc("application/octet-stream", payload)}, nil)
	d := e.pushManifest(t, "team/bundle", "1.0", mediaOCIManifest, body)
	for _, ref := range []string{"1.0", d} {
		rec := e.do(http.MethodGet, localPath("team/bundle", "manifests/"+ref), nil, "Accept", mediaOCIManifest)
		if rec.Code != http.StatusOK || !bytes.Equal(rec.Body.Bytes(), body) {
			t.Fatalf("GET %s = %d, body equal %v", ref, rec.Code, bytes.Equal(rec.Body.Bytes(), body))
		}
		if ct := rec.Header().Get("Content-Type"); ct != mediaOCIManifest {
			t.Errorf("GET %s Content-Type %q, want %q", ref, ct, mediaOCIManifest)
		}
	}
	if got := e.pullBlob(t, "team/bundle", ociEmptyDigest); string(got) != "{}" {
		t.Errorf("empty config reads back %q", got)
	}
	if got := e.pullBlob(t, "team/bundle", ociDigest(payload)); !bytes.Equal(got, payload) {
		t.Error("layer does not read back byte for byte")
	}

	schema1 := []byte(`{"schemaVersion":1,"name":"team/bundle","tag":"old","fsLayers":[]}`)
	for _, tc := range []struct{ label, ct string }{
		{"schema 1 by type", mediaDockerSchema1JW},
		{"schema 1 by body", "application/json"},
	} {
		rec := e.do(http.MethodPut, localPath("team/bundle", "manifests/old"), bytes.NewReader(schema1), "Content-Type", tc.ct)
		assertOCIError(t, rec, http.StatusBadRequest, "MANIFEST_INVALID", "schema 1")
	}
	rec := e.do(http.MethodPut, localPath("team/bundle", "manifests/mixed"), bytes.NewReader(body), "Content-Type", mediaDockerManifest)
	assertOCIError(t, rec, http.StatusBadRequest, "MANIFEST_INVALID", "disagrees")
	rec = e.do(http.MethodPut, localPath("team/bundle", "manifests/junk"), strings.NewReader(`{"hello":"world"}`), "Content-Type", "application/json")
	assertOCIError(t, rec, http.StatusBadRequest, "MANIFEST_INVALID")
	for _, tag := range []string{"old", "mixed", "junk"} {
		if rec := e.do(http.MethodGet, localPath("team/bundle", "manifests/"+tag), nil); rec.Code != http.StatusNotFound {
			t.Errorf("refused %s is served: %d", tag, rec.Code)
		}
	}
}

// 9(f): an index of two platform manifests pushed children first is pulled
// whole and by child digest, and an index naming an absent child is refused.
func TestOCIPushIndexChildrenFirst(t *testing.T) {
	e := newPushEnv(t)
	amd, amdBody := e.pushImage(t, "team/multi", "", []byte("amd64 layer"))
	arm, armBody := e.pushImage(t, "team/multi", "", []byte("arm64 layer"))
	idx, _ := json.Marshal(map[string]any{
		"schemaVersion": 2, "mediaType": mediaOCIIndex,
		"manifests": []map[string]any{
			{"mediaType": mediaOCIManifest, "digest": amd, "size": len(amdBody), "platform": map[string]string{"os": "linux", "architecture": "amd64"}},
			{"mediaType": mediaOCIManifest, "digest": arm, "size": len(armBody), "platform": map[string]string{"os": "linux", "architecture": "arm64"}},
		},
	})
	e.pushManifest(t, "team/multi", "2.0", mediaOCIIndex, idx)
	rec := e.do(http.MethodGet, localPath("team/multi", "manifests/2.0"), nil)
	if rec.Code != http.StatusOK || !bytes.Equal(rec.Body.Bytes(), idx) || rec.Header().Get("Content-Type") != mediaOCIIndex {
		t.Fatalf("GET index = %d %q", rec.Code, rec.Header().Get("Content-Type"))
	}
	rec = e.do(http.MethodGet, localPath("team/multi", "manifests/"+arm), nil)
	if rec.Code != http.StatusOK || !bytes.Equal(rec.Body.Bytes(), armBody) {
		t.Fatalf("GET child by digest = %d", rec.Code)
	}
	orphan, _ := json.Marshal(map[string]any{"schemaVersion": 2, "mediaType": mediaOCIIndex,
		"manifests": []map[string]any{{"mediaType": mediaOCIManifest, "digest": ociDigest([]byte("absent")), "size": 6}}})
	rec = e.do(http.MethodPut, localPath("team/multi", "manifests/broken"), bytes.NewReader(orphan), "Content-Type", mediaOCIIndex)
	assertOCIError(t, rec, http.StatusBadRequest, "MANIFEST_UNKNOWN")
}

// 9(g): a push outside oci_local_registry, and any push with the key empty,
// answers 405; a read of an absent local object answers 404 and asks no
// upstream.
func TestOCIPushOutsideLocalNamespaceRefused(t *testing.T) {
	e := newPushEnv(t)
	for _, p := range []string{"/v2/library/alpine/blobs/uploads/", "/v2/docker.io/library/alpine/manifests/3", "/v2/ghcr.io/team/app/blobs/uploads/"} {
		method := http.MethodPost
		if strings.Contains(p, "manifests") {
			method = http.MethodPut
		}
		rec := e.do(method, p, strings.NewReader("{}"))
		assertOCIError(t, rec, http.StatusMethodNotAllowed, "UNSUPPORTED", "pull-only", "oci_local_registry", ociLocal)
	}
	e.s.cfg.OCILocalRegistry = ""
	rec := e.do(http.MethodPost, localPath("team/app", "blobs/uploads/"), nil)
	assertOCIError(t, rec, http.StatusMethodNotAllowed, "UNSUPPORTED", "oci_local_registry is not set")
	e.s.cfg.OCILocalRegistry = ociLocal

	absent := ociDigest([]byte("not here"))
	for _, tc := range []struct {
		method, path, code string
	}{
		{http.MethodHead, localPath("team/app", "blobs/"+absent), "BLOB_UNKNOWN"},
		{http.MethodGet, localPath("team/app", "blobs/"+absent), "BLOB_UNKNOWN"},
		{http.MethodGet, localPath("team/app", "manifests/latest"), "MANIFEST_UNKNOWN"},
		{http.MethodGet, localPath("team/app", "manifests/"+absent), "MANIFEST_UNKNOWN"},
		{http.MethodGet, localPath("team/app", "tags/list"), "NAME_UNKNOWN"},
	} {
		rec := e.doAs("", tc.method, tc.path, nil)
		if rec.Code != http.StatusNotFound {
			t.Errorf("%s %s = %d, want 404", tc.method, tc.path, rec.Code)
			continue
		}
		if tc.method == http.MethodGet {
			assertOCIError(t, rec, http.StatusNotFound, tc.code)
		}
	}
	if rec := e.doAs("", http.MethodGet, localPath("team/app", "referrers/"+absent), nil); rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"manifests":[]`) {
		t.Errorf("referrers of an absent local manifest = %d %s, want the empty index", rec.Code, rec.Body)
	}
	for _, g := range []*ociRegistry{e.f.hub, e.f.ghcr, e.f.quay} {
		g.mu.Lock()
		hits := len(g.hits)
		g.mu.Unlock()
		if hits != 0 {
			t.Errorf("a local read reached an upstream: %v", g.hits)
		}
	}
	if n := e.f.tokens.count(); n != 0 {
		t.Errorf("a local read asked a token service %d times", n)
	}
}

// 9(h): no token answers 401 with the Basic challenge, a read token and a
// write token for another type 403, and write:oci succeeds over Basic and
// over Bearer. The token is in no log line, audit row or response.
func TestOCIPushRequiresWriteOCIToken(t *testing.T) {
	e := newPushEnv(t)
	up := localPath("team/app", "blobs/uploads/")
	var seen strings.Builder
	record := func(rec *httptest.ResponseRecorder) {
		seen.WriteString(rec.Body.String())
		for k, v := range rec.Header() {
			seen.WriteString(k + strings.Join(v, ""))
		}
	}
	rec := e.doAs("", http.MethodPost, up, nil)
	record(rec)
	if rec.Code != http.StatusUnauthorized || rec.Header().Get("WWW-Authenticate") != `Basic realm="bodega"` {
		t.Fatalf("no credential = %d WWW-Authenticate %q, want 401 Basic realm=\"bodega\"", rec.Code, rec.Header().Get("WWW-Authenticate"))
	}
	assertOCIError(t, rec, http.StatusUnauthorized, "UNAUTHORIZED", "write")
	for _, tok := range []string{ociReadToken, ociNpmOnlyToken} {
		rec := e.doAs(tok, http.MethodPost, up, nil)
		record(rec)
		assertOCIError(t, rec, http.StatusForbidden, "DENIED", "write:oci")
	}
	rec = e.doAs("bodega_ak_nosuchtoken", http.MethodPost, up, nil)
	record(rec)
	if rec.Code != http.StatusUnauthorized {
		t.Errorf("unknown token = %d, want 401", rec.Code)
	}
	rec = e.do(http.MethodPost, up, nil)
	record(rec)
	if rec.Code != http.StatusAccepted {
		t.Fatalf("write:oci over Basic = %d %s", rec.Code, rec.Body)
	}
	req := httptest.NewRequest(http.MethodPost, up, nil)
	req.RemoteAddr = "127.0.0.1:40000"
	req.Header.Set("Authorization", "Bearer "+ociPushToken)
	bearer := httptest.NewRecorder()
	e.s.handler().ServeHTTP(bearer, req)
	record(bearer)
	if bearer.Code != http.StatusAccepted {
		t.Fatalf("write:oci over Bearer = %d %s", bearer.Code, bearer.Body)
	}
	// The pushing client reads with the same token: the ping and the local
	// namespace, never a mirrored name.
	if rec := e.do(http.MethodGet, "/v2/", nil); rec.Code != http.StatusOK {
		t.Errorf("ping with the write token = %d, want 200", rec.Code)
	}
	if rec := e.do(http.MethodHead, localPath("team/app", "blobs/"+ociDigest([]byte("x"))), nil); rec.Code != http.StatusNotFound {
		t.Errorf("local HEAD with the write token = %d, want 404", rec.Code)
	}
	if rec := e.do(http.MethodGet, "/v2/library/nginx/manifests/1.27", nil); rec.Code != http.StatusForbidden {
		t.Errorf("mirrored pull with only write:oci = %d, want 403", rec.Code)
	}

	waitFor(t, func() bool { return len(denials(t, e.s)) >= 3 })
	rows, err := e.s.auditDB.Query(t.Context(), audit.Filter{})
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(rows)
	for _, tok := range []string{ociPushToken, ociReadToken, ociNpmOnlyToken, "bodega_ak_nosuchtoken"} {
		for where, text := range map[string]string{"log": e.logs.String(), "response": seen.String(), "audit": string(raw)} {
			if strings.Contains(text, tok) {
				t.Errorf("token %s appears in the %s", tok, where)
			}
		}
	}
}

// 9(i): a re-pushed tag records the digest it replaced, the tag list shows a
// tag once its push answers 201 and drops it once its delete answers 202, and
// the delete records its own row.
func TestOCIPushRepushedTagRecordsReplacedDigest(t *testing.T) {
	installAttestKey(t)
	e := newPushEnv(t)
	e.s.loadAttestSigner()
	first, _ := e.pushImage(t, "team/app", "stable", []byte("first build"))
	listed := func() []string {
		rec := e.do(http.MethodGet, localPath("team/app", "tags/list"), nil)
		if rec.Code == http.StatusNotFound {
			return nil
		}
		var l ociTagList
		if err := json.Unmarshal(rec.Body.Bytes(), &l); err != nil {
			t.Fatalf("tag list %d %s", rec.Code, rec.Body)
		}
		return l.Tags
	}
	if got := listed(); len(got) != 1 || got[0] != "stable" {
		t.Fatalf("tags after push = %v, want [stable]", got)
	}
	second, _ := e.pushImage(t, "team/app", "stable", []byte("second build"))
	e.pushImage(t, "team/app", "edge", []byte("edge build"))
	if got := listed(); strings.Join(got, ",") != "edge,stable" {
		t.Fatalf("tags = %v, want [edge stable]", got)
	}
	if rec := e.do(http.MethodGet, localPath("team/app", "tags/list?n=1"), nil); !strings.Contains(rec.Header().Get("Link"), "last=edge") {
		t.Errorf("paged tag list Link = %q, want a next page after edge", rec.Header().Get("Link"))
	}

	rows := publishAdmissions(t, e.s, manifest.TypeOCI, ociLocal+"/team/app", second)
	if len(rows) != 1 {
		t.Fatalf("admission rows for the re-push = %d, want 1", len(rows))
	}
	row := rows[0]
	if row.Actor != publishActor || row.Identity != ociPushLabel {
		t.Errorf("actor %q identity %q, want %q %q", row.Actor, row.Identity, publishActor, ociPushLabel)
	}
	if row.ObjectKey != manifest.OCIManifestKey(ociLocal, "team/app", second) {
		t.Errorf("pinned key %q", row.ObjectKey)
	}
	var detail string
	for _, c := range row.Checks {
		if c.Check == audit.CheckAllowList {
			detail = c.Detail
		}
	}
	for _, want := range []string{"tag stable", "media type " + mediaOCIManifest, "artifactType application/vnd.oci.image.config.v1+json", "replaced " + first} {
		if !strings.Contains(detail, want) {
			t.Errorf("admission detail %q does not name %q", detail, want)
		}
	}
	if got := envelopesFor(t, e.s.typeStore(manifest.TypeOCI), manifest.OCIManifestKey(ociLocal, "team/app", second)); len(got) != 1 {
		t.Errorf("attestations beside the pushed manifest = %v, want 1", got)
	}
	if rec := e.do(http.MethodGet, localPath("team/app", "manifests/stable"), nil); ociDigest(rec.Body.Bytes()) != second {
		t.Error("the tag still serves the first push")
	}
	if rec := e.do(http.MethodGet, localPath("team/app", "manifests/"+first), nil); rec.Code != http.StatusOK {
		t.Errorf("the replaced digest is no longer served by digest: %d", rec.Code)
	}

	if rec := e.do(http.MethodDelete, localPath("team/app", "manifests/stable"), nil); rec.Code != http.StatusAccepted {
		t.Fatalf("DELETE tag = %d %s", rec.Code, rec.Body)
	}
	if got := listed(); strings.Join(got, ",") != "edge" {
		t.Fatalf("tags after delete = %v, want [edge]", got)
	}
	if rec := e.do(http.MethodDelete, localPath("team/app", "manifests/stable"), nil); rec.Code != http.StatusNotFound {
		t.Errorf("second DELETE of the tag = %d, want 404", rec.Code)
	}
	if rec := e.do(http.MethodDelete, localPath("team/app", "manifests/"+first), nil); rec.Code != http.StatusAccepted {
		t.Fatalf("DELETE by digest = %d %s", rec.Code, rec.Body)
	}
	if rec := e.do(http.MethodGet, localPath("team/app", "manifests/"+first), nil); rec.Code != http.StatusNotFound {
		t.Errorf("deleted digest still served: %d", rec.Code)
	}
	waitFor(t, func() bool {
		evs, _ := e.s.auditDB.Query(t.Context(), audit.Filter{EventType: audit.EventDelete})
		return len(evs) >= 2
	})
	evs, _ := e.s.auditDB.Query(t.Context(), audit.Filter{EventType: audit.EventDelete})
	for _, ev := range evs {
		if ev.PkgType != manifest.TypeOCI || ev.Actor != publishActor || ev.Identity != ociPushLabel {
			t.Errorf("delete row %+v, want oci by %s as %s", ev, publishActor, ociPushLabel)
		}
	}
}

// 9(k): the subject of a pushed manifest lists it as a referrer, filtered by
// artifactType, and a delete of the referrer takes it off the list.
func TestOCIPushSubjectListsReferrer(t *testing.T) {
	e := newPushEnv(t)
	subject, subjectBody := e.pushImage(t, "team/app", "1.0", []byte("signed layer"))
	sig := []byte("a signature")
	e.pushBlob(t, "team/app", sig)
	sigManifest := pushedManifestDoc(mediaOCIManifest, "application/vnd.dev.cosign.artifact.sig.v1+json",
		ociDescriptor{MediaType: mediaOCIEmpty, Digest: ociEmptyDigest, Size: 2},
		[]ociDescriptor{desc("application/vnd.dev.cosign.simplesigning.v1+json", sig)},
		&ociDescriptor{MediaType: mediaOCIManifest, Digest: subject, Size: int64(len(subjectBody))})
	rec := e.do(http.MethodPut, localPath("team/app", "manifests/"+ociDigest(sigManifest)), bytes.NewReader(sigManifest), "Content-Type", mediaOCIManifest)
	if rec.Code != http.StatusCreated || rec.Header().Get(ociSubjectHeader) != subject {
		t.Fatalf("PUT referrer = %d OCI-Subject %q", rec.Code, rec.Header().Get(ociSubjectHeader))
	}
	referrers := func(query string) []ociDescriptor {
		rec := e.do(http.MethodGet, localPath("team/app", "referrers/"+subject+query), nil)
		if rec.Code != http.StatusOK || rec.Header().Get("Content-Type") != mediaOCIIndex {
			t.Fatalf("referrers = %d %q", rec.Code, rec.Header().Get("Content-Type"))
		}
		var idx struct {
			Manifests []ociDescriptor `json:"manifests"`
		}
		_ = json.Unmarshal(rec.Body.Bytes(), &idx)
		return idx.Manifests
	}
	got := referrers("")
	if len(got) != 1 || got[0].Digest != ociDigest(sigManifest) || got[0].ArtifactType != "application/vnd.dev.cosign.artifact.sig.v1+json" {
		t.Fatalf("referrers = %+v", got)
	}
	if got := referrers("?artifactType=application/vnd.dev.cosign.artifact.sig.v1%2Bjson"); len(got) != 1 {
		t.Errorf("filtered by its type = %d referrers, want 1", len(got))
	}
	if got := referrers("?artifactType=application/spdx%2Bjson"); len(got) != 0 {
		t.Errorf("filtered by another type = %d referrers, want 0", len(got))
	}
	if rec := e.do(http.MethodDelete, localPath("team/app", "manifests/"+ociDigest(sigManifest)), nil); rec.Code != http.StatusAccepted {
		t.Fatalf("DELETE referrer = %d", rec.Code)
	}
	if got := referrers(""); len(got) != 0 {
		t.Errorf("referrers after delete = %+v", got)
	}
}

// R7: a manifest over 4 MiB answers 413, and a session idle past
// oci_upload_ttl is abandoned.
func TestOCIPushUploadBounds(t *testing.T) {
	e := newPushEnv(t)
	huge := append([]byte(`{"schemaVersion":2,"mediaType":"`+mediaOCIManifest+`","pad":"`), bytes.Repeat([]byte("a"), ociMaxManifest)...)
	huge = append(huge, []byte(`"}`)...)
	rec := e.do(http.MethodPut, localPath("team/app", "manifests/big"), bytes.NewReader(huge), "Content-Type", mediaOCIManifest)
	if rec.Code != http.StatusRequestEntityTooLarge {
		t.Errorf("manifest over 4 MiB = %d, want 413", rec.Code)
	}

	e.s.cfg.OCIUploadTTL = "1h"
	start := e.do(http.MethodPost, localPath("team/app", "blobs/uploads/"), nil)
	loc := start.Header().Get("Location")
	id := loc[strings.LastIndex(loc, "/")+1:]
	old := time.Now().Add(-2 * time.Hour)
	if err := os.Chtimes(filepath.Join(e.s.ociUploadDir(), id), old, old); err != nil {
		t.Fatal(err)
	}
	rec = e.do(http.MethodPatch, loc, strings.NewReader("late"), "Content-Range", "0-3")
	assertOCIError(t, rec, http.StatusNotFound, "BLOB_UPLOAD_UNKNOWN", "oci_upload_ttl")
	if _, err := os.Stat(filepath.Join(e.s.ociUploadDir(), id)); !os.IsNotExist(err) {
		t.Errorf("abandoned session still on disk: %v", err)
	}
}

// 9(j): gc keeps everything a live manifest reaches, removes an orphaned blob
// and an untagged manifest past the grace period, keeps both inside it, and
// keeps a blob a cached pull's manifest names.
func TestOCIGCCollectsUnreferenced(t *testing.T) {
	e := newPushEnv(t)
	ctx := t.Context()
	// A cached pull: its tag record names a manifest whose blobs are kept.
	if rec := e.doAs("", http.MethodGet, "/v2/library/nginx/manifests/1.27", nil); rec.Code != http.StatusOK {
		t.Fatalf("cached pull = %d %s", rec.Code, rec.Body)
	}
	if rec := e.doAs("", http.MethodGet, "/v2/library/nginx/manifests/"+e.f.image.amd64Digest, nil); rec.Code != http.StatusOK {
		t.Fatalf("cached platform manifest pull = %d %s", rec.Code, rec.Body)
	}
	if rec := e.doAs("", http.MethodGet, "/v2/library/nginx/blobs/"+e.f.image.amd64LayerD, nil); rec.Code != http.StatusOK {
		t.Fatalf("cached layer pull = %d %s", rec.Code, rec.Body)
	}

	tagged, _ := e.pushImage(t, "team/app", "1.0", []byte("tagged layer"))
	untagged, _ := e.pushImage(t, "team/app", "", []byte("untagged layer"))
	sig := []byte("signature")
	e.pushBlob(t, "team/app", sig)
	ref := pushedManifestDoc(mediaOCIManifest, "application/vnd.example.sig", ociDescriptor{MediaType: mediaOCIEmpty, Digest: ociEmptyDigest, Size: 2},
		[]ociDescriptor{desc("application/octet-stream", sig)}, &ociDescriptor{MediaType: mediaOCIManifest, Digest: tagged})
	referrer := e.pushManifest(t, "team/app", ociDigest(ref), mediaOCIManifest, ref)
	orphan := e.pushBlob(t, "team/app", []byte("uploaded and never named"))
	untaggedLayer := ociDigest([]byte("untagged layer"))
	// An entry's ref pins a manifest no tag names.
	pinned, _ := e.pushImage(t, "team/pinned", "", []byte("pinned layer"))
	if err := e.s.store.SavePackage(ctx, &manifest.PackageManifest{Type: manifest.TypeOCI, Name: ociLocal + "/team/pinned",
		Versions: []manifest.VersionEntry{{Version: "prod", Ref: pinned, Mode: manifest.ModeHosted}}}); err != nil {
		t.Fatal(err)
	}
	if err := e.s.store.SaveIndex(ctx); err != nil {
		t.Fatal(err)
	}

	run := func(apply bool, at time.Time) OCIGCReport {
		t.Helper()
		rep, err := CollectOCI(ctx, OCIGCOptions{Stores: e.s.stores, Packages: e.s.store, UploadDir: e.s.ociUploadDir(),
			UploadTTL: time.Hour, Grace: 24 * time.Hour, Apply: apply, AuditDB: e.s.auditDB, Now: func() time.Time { return at }})
		if err != nil {
			t.Fatal(err)
		}
		return rep
	}
	// Inside the grace period nothing goes.
	if rep := run(true, time.Now()); rep.Manifests+rep.Blobs != 0 {
		t.Fatalf("inside the grace period gc removed %+v", rep.Items)
	}
	later := time.Now().Add(48 * time.Hour)
	dry := run(false, later)
	// The orphan, and the config and layer only the untagged manifest named.
	if dry.Manifests != 1 || dry.Blobs != 3 {
		t.Fatalf("dry run would remove %d manifests %d blobs, want 1 and 3: %+v", dry.Manifests, dry.Blobs, dry.Items)
	}
	if !e.blobStored(t, orphan) {
		t.Fatal("a dry run removed a blob")
	}
	rep := run(true, later)
	if rep.Manifests != 1 || rep.Blobs != 3 || rep.BlobBytes == 0 {
		t.Fatalf("gc removed %d manifests %d blobs, want 1 and 3: %+v", rep.Manifests, rep.Blobs, rep.Items)
	}
	st := e.s.typeStore(manifest.TypeOCI)
	has := func(key string) bool {
		info, err := st.Head(ctx, key)
		return err == nil && info != nil && info.Exists
	}
	if has(manifest.OCIManifestKey(ociLocal, "team/app", untagged)) || e.blobStored(t, orphan) || e.blobStored(t, untaggedLayer) {
		t.Error("gc left the untagged manifest, the orphan or the layer only it named")
	}
	for _, kept := range []string{
		manifest.OCIManifestKey(ociLocal, "team/app", tagged),
		manifest.OCIManifestKey(ociLocal, "team/app", referrer),
		manifest.OCIManifestKey(ociLocal, "team/pinned", pinned),
		manifest.OCIBlobKey(e.f.image.amd64LayerD),
		manifest.OCIBlobKey(ociDigest([]byte("tagged layer"))),
		manifest.OCIBlobKey(ociDigest(sig)),
		manifest.OCIBlobKey(ociDigest([]byte("pinned layer"))),
	} {
		if !has(kept) {
			t.Errorf("gc removed %s, which a live manifest reaches", kept)
		}
	}
	// A blob written after the run started is never removed by it.
	fresh := e.pushBlob(t, "team/app", []byte("written after start"))
	if rep := run(true, time.Now().Add(-time.Minute)); rep.Blobs != 0 || !e.blobStored(t, fresh) {
		t.Errorf("a run started before a write removed it: %+v", rep.Items)
	}
	waitFor(t, func() bool {
		evs, _ := e.s.auditDB.Query(ctx, audit.Filter{EventType: audit.EventGC})
		return len(evs) >= 4
	})
	evs, _ := e.s.auditDB.Query(ctx, audit.Filter{EventType: audit.EventGC})
	var applied map[string]any
	for _, ev := range evs {
		var d map[string]any
		_ = json.Unmarshal([]byte(ev.Details), &d)
		if ev.Status == "success" && d["blobs"] == float64(3) {
			applied = d
		}
	}
	if applied == nil || applied["manifests"] != float64(1) || applied["blob_bytes"] == float64(0) {
		t.Errorf("no gc audit row carries the applied run's counts: %+v", evs)
	}
}

// The /v2/ ping challenges for a Bearer token when push is on, and the token
// endpoint keeps mirrored pulls anonymous while a bodega token pushes.
func TestOCIPushTokenExchange(t *testing.T) {
	e := newPushEnv(t)
	ts := httptest.NewServer(e.s.Handler())
	t.Cleanup(ts.Close)
	send := func(method, path, auth string, body io.Reader, header ...string) (*http.Response, []byte) {
		t.Helper()
		req, err := http.NewRequestWithContext(t.Context(), method, ts.URL+path, body)
		if err != nil {
			t.Fatal(err)
		}
		if auth != "" {
			req.Header.Set("Authorization", auth)
		}
		for i := 0; i+1 < len(header); i += 2 {
			req.Header.Set(header[i], header[i+1])
		}
		resp, err := ts.Client().Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = resp.Body.Close() }()
		b, _ := io.ReadAll(resp.Body)
		return resp, b
	}
	basic := func(pass string) string {
		return "Basic " + base64.StdEncoding.EncodeToString([]byte("ci:"+pass))
	}
	token := func(resp *http.Response, b []byte) string {
		t.Helper()
		var doc struct {
			Token       string `json:"token"`
			AccessToken string `json:"access_token"`
		}
		if resp.StatusCode != http.StatusOK || json.Unmarshal(b, &doc) != nil || doc.Token == "" || doc.Token != doc.AccessToken {
			t.Fatalf("token endpoint = %d %s", resp.StatusCode, b)
		}
		return doc.Token
	}
	pullScope := "?service=bodega&scope=" + url.QueryEscape("repository:library/nginx:pull")
	pushScope := "?service=bodega&scope=" + url.QueryEscape("repository:"+ociLocal+"/team/app:push,pull")

	resp, _ := send(http.MethodGet, "/v2/", "", nil)
	if resp.StatusCode != http.StatusUnauthorized || resp.Header.Get("WWW-Authenticate") != `Bearer realm="`+ts.URL+`/v2/token",service="bodega"` {
		t.Fatalf("unauthenticated ping = %d %q", resp.StatusCode, resp.Header.Get("WWW-Authenticate"))
	}

	anon := token(send(http.MethodGet, "/v2/token"+pullScope, "", nil))
	if anon != ociAnonymousBearer {
		t.Fatalf("anonymous token = %q", anon)
	}
	if resp, b := send(http.MethodGet, "/v2/", "Bearer "+anon, nil); resp.StatusCode != http.StatusOK {
		t.Fatalf("ping with the anonymous bearer = %d %s", resp.StatusCode, b)
	}
	if resp, b := send(http.MethodGet, "/v2/library/nginx/manifests/1.27", "Bearer "+anon, nil); resp.StatusCode != http.StatusOK {
		t.Fatalf("mirrored pull with the anonymous bearer = %d %s", resp.StatusCode, b)
	}
	// Docker Engine sends its Docker Hub login to a mirror; a pull with it
	// stays anonymous rather than falling back to Docker Hub.
	if got := token(send(http.MethodGet, "/v2/token"+pullScope, basic("docker-hub-password"), nil)); got != ociAnonymousBearer {
		t.Fatalf("another registry's login on a pull = %q, want the anonymous bearer", got)
	}
	for _, q := range []string{"?service=bodega", pushScope} {
		if resp, b := send(http.MethodGet, "/v2/token"+q, basic("not-a-token"), nil); resp.StatusCode != http.StatusUnauthorized {
			t.Fatalf("bad password at token%s = %d %s", q, resp.StatusCode, b)
		}
	}
	// A write:oci login still pulls mirrored images, anonymously.
	if got := token(send(http.MethodGet, "/v2/token"+pullScope, basic(ociPushToken), nil)); got != ociAnonymousBearer {
		t.Fatalf("write:oci token on a mirrored pull = %q, want the anonymous bearer", got)
	}

	resp, b := send(http.MethodGet, "/v2/token"+pushScope, basic(ociPushToken), nil)
	if strings.Contains(string(b), ociPushToken) {
		t.Fatalf("the token endpoint echoed the token: %s", b)
	}
	bearer := token(resp, b)
	if resp, b := send(http.MethodGet, "/v2/", "Bearer "+bearer, nil); resp.StatusCode != http.StatusOK {
		t.Fatalf("login check with the minted bearer = %d %s", resp.StatusCode, b)
	}
	if resp, b := send(http.MethodPost, localPath("team/app", "blobs/uploads/"), "Bearer "+bearer, nil); resp.StatusCode != http.StatusAccepted {
		t.Fatalf("upload start with the minted bearer = %d %s", resp.StatusCode, b)
	}
	if resp, b := send(http.MethodPost, localPath("team/app", "blobs/uploads/"), "Bearer "+anon, nil); resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("upload start with the anonymous bearer = %d %s", resp.StatusCode, b)
	}

	form := url.Values{"grant_type": {"password"}, "username": {"ci"}, "password": {ociPushToken}, "service": {"bodega"},
		"scope": {"repository:" + ociLocal + "/team/app:push,pull"}, "client_id": {"containerd"}}
	grant := token(send(http.MethodPost, "/v2/token", "", strings.NewReader(form.Encode()), "Content-Type", "application/x-www-form-urlencoded"))
	if grant == ociAnonymousBearer || strings.Contains(grant, ociPushToken) {
		t.Fatalf("password grant = %q", grant)
	}
	if resp, b := send(http.MethodPost, localPath("team/app", "blobs/uploads/"), "Bearer "+grant, nil); resp.StatusCode != http.StatusAccepted {
		t.Fatalf("upload start with the granted bearer = %d %s", resp.StatusCode, b)
	}
	if strings.Contains(e.logs.String(), ociPushToken) {
		t.Fatal("a log line carries the token")
	}

	e.s.cfg.OCILocalRegistry = ""
	if resp, _ := send(http.MethodGet, "/v2/", "", nil); resp.StatusCode != http.StatusOK || resp.Header.Get("WWW-Authenticate") != "" {
		t.Fatalf("ping with push off = %d %q, want the bare 200", resp.StatusCode, resp.Header.Get("WWW-Authenticate"))
	}
}

// gc and the server are separate processes: a lock on another open file
// description of the lock file stands in for the other one, in each
// direction.
func TestOCIGCHoldsServerWritesOff(t *testing.T) {
	e := newPushEnv(t)
	dir := e.s.spool.dir
	lock := func(how int) func() {
		t.Helper()
		f, err := os.OpenFile(filepath.Join(dir, ociGCLockName), os.O_RDONLY|os.O_CREATE, 0o644)
		if err != nil {
			t.Fatal(err)
		}
		if err := syscall.Flock(int(f.Fd()), how); err != nil {
			t.Fatal(err)
		}
		return func() { _ = f.Close() }
	}
	held := func(done <-chan int, what string) {
		t.Helper()
		select {
		case c := <-done:
			t.Fatalf("%s finished (%d) while the other process held the lock", what, c)
		case <-time.After(300 * time.Millisecond):
		}
	}
	finished := func(done <-chan int, what string) int {
		t.Helper()
		select {
		case c := <-done:
			return c
		case <-time.After(5 * time.Second):
			t.Fatalf("%s did not finish once the lock was released", what)
			return 0
		}
	}

	release := lock(syscall.LOCK_EX)
	payload := []byte("pushed while gc removes")
	done := make(chan int, 1)
	go func() {
		done <- e.do(http.MethodPost, localPath("team/app", "blobs/uploads/?digest="+ociDigest(payload)), bytes.NewReader(payload)).Code
	}()
	held(done, "a blob upload")
	release()
	if c := finished(done, "the blob upload"); c != http.StatusCreated {
		t.Fatalf("upload after gc released = %d", c)
	}

	release = lock(syscall.LOCK_SH)
	gc := make(chan int, 1)
	go func() {
		rep, err := CollectOCI(context.Background(), OCIGCOptions{Stores: e.s.stores, Packages: e.s.store, LockDir: dir, Grace: time.Hour, Apply: true})
		if err != nil {
			gc <- -1
			return
		}
		gc <- rep.Blobs
	}()
	held(gc, "gc --apply")
	release()
	if c := finished(gc, "gc --apply"); c < 0 {
		t.Fatal("gc failed after the writer released")
	}
}

// A manifest that lands while gc marks keeps what it reaches: an index
// pushed naming an old untagged child, and an old untagged manifest tagged
// by a push of its own bytes.
func TestOCIGCKeepsWhatLandsWhileMarking(t *testing.T) {
	e := newPushEnv(t)
	child, childBody := e.pushImage(t, "team/app", "", []byte("child layer"))
	retag, retagBody := e.pushImage(t, "team/app", "", []byte("retagged layer"))
	index, _ := json.Marshal(map[string]any{"schemaVersion": 2, "mediaType": mediaOCIIndex,
		"manifests": []ociDescriptor{{MediaType: mediaOCIManifest, Digest: child, Size: int64(len(childBody))}}})
	hooked := &f131ListHook{ObjectStore: e.s.typeStore(manifest.TypeOCI), prefix: manifest.OCITagsRoot}
	hooked.hook = func() {
		e.pushManifest(t, "team/app", "multi", mediaOCIIndex, index)
		e.pushManifest(t, "team/app", "late", mediaOCIManifest, retagBody)
	}
	e.s.stores = storage.NewSingle(hooked)
	rep, err := CollectOCI(t.Context(), OCIGCOptions{Stores: e.s.stores, Packages: e.s.store, Grace: 24 * time.Hour, Apply: true,
		Now: func() time.Time { return time.Now().Add(48 * time.Hour) }})
	if err != nil {
		t.Fatal(err)
	}
	if !hooked.fired {
		t.Fatal("the pushes never ran during the mark")
	}
	if rep.Manifests != 0 || rep.Blobs != 0 {
		t.Fatalf("gc removed what a manifest pushed during the run reaches: %+v", rep.Items)
	}
	for _, d := range []string{child, retag} {
		if rec := e.do(http.MethodGet, localPath("team/app", "manifests/"+d), nil); rec.Code != http.StatusOK {
			t.Errorf("manifest %s = %d after gc", d, rec.Code)
		}
	}
	for _, layer := range []string{"child layer", "retagged layer"} {
		if !e.blobStored(t, ociDigest([]byte(layer))) {
			t.Errorf("gc removed the %s", layer)
		}
	}
}

type f131ListHook struct {
	storage.ObjectStore
	prefix string
	hook   func()
	fired  bool
}

func (s *f131ListHook) List(ctx context.Context, prefix string) ([]string, error) {
	keys, err := s.ObjectStore.List(ctx, prefix)
	if prefix == s.prefix && !s.fired && s.hook != nil {
		s.fired = true
		s.hook()
	}
	return keys, err
}

// A digest is judged by the tags naming it now: once a tag moves off it, a
// profile pinned to that tag refuses it and its referrers.
func TestOCIPushLocalReadsFollowCurrentTags(t *testing.T) {
	e := newPushEnv(t)
	before, _ := e.pushImage(t, "team/app", "1.0", []byte("first 1.0"))
	after, _ := e.pushImage(t, "team/app", "1.0", []byte("second 1.0"))
	pf := bindProfile(t, e.s, "prod", "prod01",
		[]audit.ProfileTypeRule{closedRule(manifest.TypeOCI, audit.VersionFloating, audit.ExpansionBlock)},
		[]audit.ProfileEntry{{Type: manifest.TypeOCI, Name: ociLocal + "/team/app", Constraint: manifest.ConstraintExact, Version: "1.0"}})
	for _, c := range []struct {
		tail string
		want int
	}{
		{"manifests/" + after, http.StatusOK},
		{"referrers/" + after, http.StatusOK},
		{"manifests/" + before, http.StatusForbidden},
		{"referrers/" + before, http.StatusForbidden},
	} {
		if rec := pf.oci(localPath("team/app", c.tail)); rec.Code != c.want {
			t.Errorf("GET %s = %d, want %d: %s", c.tail, rec.Code, c.want, rec.Body)
		}
	}
	other := bindProfile(t, e.s, "elsewhere", "web02",
		[]audit.ProfileTypeRule{closedRule(manifest.TypeOCI, audit.VersionFloating, audit.ExpansionBlock)},
		[]audit.ProfileEntry{{Type: manifest.TypeOCI, Name: ociLocal + "/team/other"}})
	if rec := other.oci(localPath("team/app", "tags/list")); rec.Code != http.StatusNotFound {
		t.Errorf("tag list for a host whose profile excludes the repository = %d, want 404", rec.Code)
	}
}
