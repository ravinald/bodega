package server

import (
	"bytes"
	"encoding/json"
	"io"
	"mime"
	"mime/multipart"
	"net/http"
	"strings"
	"testing"

	"github.com/ravinald/bodega/internal/manifest"
)

const (
	twineWheel = "bodega_widget-1.0.0-py3-none-any.whl"
	twineSdist = "bodega_widget-1.0.0.tar.gz"
)

// pypiCapturedFile is the file a captured twine upload carries.
func pypiCapturedFile(t *testing.T, c capturedRequest) []byte {
	t.Helper()
	_, params, err := mime.ParseMediaType(c.Headers["Content-Type"])
	if err != nil {
		t.Fatal(err)
	}
	mr := multipart.NewReader(bytes.NewReader(c.body), params["boundary"])
	for {
		part, err := mr.NextPart()
		if err != nil {
			t.Fatalf("no content part: %v", err)
		}
		if part.FormName() == "content" {
			b, err := io.ReadAll(part)
			if err != nil {
				t.Fatal(err)
			}
			return b
		}
	}
}

// rewritePypiField returns a copy of a captured upload with one form field
// replaced, keeping the boundary twine chose.
func rewritePypiField(t *testing.T, c capturedRequest, field, value string) capturedRequest {
	t.Helper()
	_, params, err := mime.ParseMediaType(c.Headers["Content-Type"])
	if err != nil {
		t.Fatal(err)
	}
	mr := multipart.NewReader(bytes.NewReader(c.body), params["boundary"])
	var out bytes.Buffer
	mw := multipart.NewWriter(&out)
	if err := mw.SetBoundary(params["boundary"]); err != nil {
		t.Fatal(err)
	}
	for {
		part, err := mr.NextPart()
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		b, _ := io.ReadAll(part)
		if part.FormName() == field {
			b = []byte(value)
		}
		w, err := mw.CreatePart(part.Header)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = w.Write(b)
	}
	_ = mw.Close()
	c.body = out.Bytes()
	return c
}

// twine 6's upload of a wheel and an sdist, then what pip reads back: the PEP
// 503 page and its PEP 691 JSON form listing both, and each file.
func TestPypiUploadCapturedTwine6(t *testing.T) {
	s, _ := publishServer(t)
	reqs := replayAll(t, s, "twine6")

	page := getPath(s, "/pypi/simple/bodega-widget/")
	if page.Code != http.StatusOK || !strings.Contains(page.Body.String(), twineWheel) || !strings.Contains(page.Body.String(), twineSdist) {
		t.Fatalf("simple page = %d %s, want both files", page.Code, page.Body)
	}
	js := getPath(s, "/pypi/simple/bodega-widget/", "Accept", pypiSimpleJSON)
	var doc pypiJSONPage
	if err := json.Unmarshal(js.Body.Bytes(), &doc); err != nil || len(doc.Files) != 2 {
		t.Fatalf("JSON page = %d %s, want two files", js.Code, js.Body)
	}
	for _, f := range doc.Files {
		if f.UploadTime == "" {
			t.Errorf("%s carries no upload-time", f.Filename)
		}
	}
	for i, name := range []string{twineWheel, twineSdist} {
		want := pypiCapturedFile(t, reqs[i])
		got := getPath(s, "/pypi/wheels/"+name)
		if got.Code != http.StatusOK || !bytes.Equal(got.Body.Bytes(), want) {
			t.Errorf("%s = %d, %d bytes; want the %d bytes uploaded", name, got.Code, got.Body.Len(), len(want))
		}
	}
	assertPublishAdmitted(t, s, manifest.TypePypi, "bodega-widget", "1.0.0",
		manifest.PypiWheelKey(twineWheel), manifest.PypiWheelKey(twineSdist))
}

// sha256_digest is checked against the bytes received, and a mismatch stores
// nothing.
func TestPypiUploadChecksDigest(t *testing.T) {
	s, _ := publishServer(t)
	c := rewritePypiField(t, loadCaptured(t, "twine6")[0], "sha256_digest", strings.Repeat("0", 64))
	if rec := servePublish(s, c.request(publishWriteToken)); rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "sha256_digest") {
		t.Errorf("wrong sha256_digest = %d %s, want 400 naming sha256_digest", rec.Code, rec.Body)
	}
	assertNothingPublished(t, s, manifest.TypePypi)

	c = rewritePypiField(t, loadCaptured(t, "twine6")[0], ":action", "remove_pkg")
	if rec := servePublish(s, c.request(publishWriteToken)); rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "file_upload") {
		t.Errorf(":action remove_pkg = %d %s, want 400 naming file_upload", rec.Code, rec.Body)
	}
}

func TestPypiUploadImmutable(t *testing.T) {
	s, _ := publishServer(t)
	replayAll(t, s, "twine6")
	for _, c := range loadCaptured(t, "twine6") {
		rec := servePublish(s, c.request(publishWriteToken))
		if rec.Code != http.StatusConflict || !strings.Contains(rec.Body.String(), "immutable") {
			t.Errorf("identical second upload = %d %s, want 409", rec.Code, rec.Body)
		}
	}
}

func TestPypiUploadRefusesProxyEntry(t *testing.T) {
	s, _ := publishServer(t)
	addVersion(t, s, manifest.TypePypi, "bodega-widget", manifest.VersionEntry{Version: "0.9.0", Mode: manifest.ModeProxy})
	rec := servePublish(s, loadCaptured(t, "twine6")[0].request(publishWriteToken))
	if rec.Code != http.StatusConflict || !strings.Contains(rec.Body.String(), "bodega pkg edit pypi bodega-widget") {
		t.Errorf("upload over a proxy entry = %d %s, want 409 naming bodega pkg edit", rec.Code, rec.Body)
	}
}

// Once published, the page lists bodega's versions alone. A wheel of the
// same name already in storage (left by an earlier proxy-mode entry) is
// neither listed nor served, and the upstream index is never read.
func TestPypiPublishedNameNeverMergesUpstream(t *testing.T) {
	s, _ := publishServer(t)
	up := newRecordingUpstream(t)
	up.route("/simple/bodega-widget/", `<a href="`+up.ts.URL+`/files/bodega_widget-9.9.9-py3-none-any.whl">bodega_widget-9.9.9-py3-none-any.whl</a>`)
	s.cfg.PypiUpstream = up.ts.URL
	s.cache = CacheConfig{Enabled: true}
	stale := manifest.PypiWheelKey("bodega_widget-9.9.9-py3-none-any.whl")
	if err := s.typeStore(manifest.TypePypi).Put(t.Context(), stale, []byte("upstream wheel")); err != nil {
		t.Fatal(err)
	}

	replayAll(t, s, "twine6")
	page := getPath(s, "/pypi/simple/bodega-widget/")
	if page.Code != http.StatusOK || strings.Contains(page.Body.String(), "9.9.9") || !strings.Contains(page.Body.String(), twineWheel) {
		t.Errorf("page after the publish = %d %s, want 1.0.0 alone", page.Code, page.Body)
	}
	if rec := getPath(s, "/pypi/wheels/bodega_widget-9.9.9-py3-none-any.whl"); rec.Code != http.StatusNotFound {
		t.Errorf("a stored wheel of an unpublished version = %d, want 404", rec.Code)
	}
	if got := up.paths(); len(got) != 0 {
		t.Errorf("the published name reached upstream: %v", got)
	}
}

// An object the proxy cache left at a filename a release later uploads is not
// a published file: the upload replaces it, rather than being refused as a
// second upload of a file nobody published, and the published bytes are what
// is listed and served. A filename the release was sent stays immutable.
func TestPypiUploadOverStaleCacheObject(t *testing.T) {
	s, _ := publishServer(t)
	caps := loadCaptured(t, "twine6")
	if rec := servePublish(s, caps[0].request(publishWriteToken)); rec.Code != http.StatusOK {
		t.Fatalf("first upload = %d %s", rec.Code, rec.Body)
	}
	second := pypiCapturedFile(t, caps[1])
	var stale string
	for _, f := range []string{twineWheel, twineSdist} {
		if rec := getPath(s, "/pypi/wheels/"+f); rec.Code == http.StatusNotFound {
			stale = f
		}
	}
	if stale == "" {
		t.Fatal("both captured files served after one upload")
	}
	if err := s.typeStore(manifest.TypePypi).Put(t.Context(), manifest.PypiWheelKey(stale), []byte("stale cached bytes")); err != nil {
		t.Fatal(err)
	}
	if rec := getPath(s, "/pypi/wheels/"+stale); rec.Code != http.StatusNotFound {
		t.Errorf("unpublished object at %s = %d before its upload; want 404", stale, rec.Code)
	}
	if rec := servePublish(s, caps[1].request(publishWriteToken)); rec.Code != http.StatusOK {
		t.Fatalf("upload over a stale cache object = %d %s", rec.Code, rec.Body)
	}
	if rec := getPath(s, "/pypi/wheels/"+stale); rec.Code != http.StatusOK || !bytes.Equal(rec.Body.Bytes(), second) {
		t.Errorf("%s = %d, want the published bytes", stale, rec.Code)
	}
	page := getPath(s, "/pypi/simple/bodega-widget/").Body.String()
	for _, f := range []string{twineWheel, twineSdist} {
		if !strings.Contains(page, f) {
			t.Errorf("simple page lacks %s: %s", f, page)
		}
	}
	if rec := servePublish(s, caps[1].request(publishWriteToken)); rec.Code != http.StatusConflict {
		t.Errorf("second upload of %s = %d; want 409", stale, rec.Code)
	}
}
