package server

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"net/http"
	"net/http/httptest"
	"os"
	"reflect"
	"runtime"
	"runtime/debug"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ProtonMail/go-crypto/openpgp"
	"github.com/ProtonMail/go-crypto/openpgp/clearsign"

	"github.com/ravinald/bodega/internal/aptsign"
	"github.com/ravinald/bodega/internal/aptsources"
	"github.com/ravinald/bodega/internal/audit"
	"github.com/ravinald/bodega/internal/config"
	"github.com/ravinald/bodega/internal/deb822"
	"github.com/ravinald/bodega/internal/manifest"
	"github.com/ravinald/bodega/internal/policy"
	"github.com/ravinald/bodega/internal/storage"
)

// The fixture archive stands in for archive.ubuntu.com: one Release signed by
// a key the test holds, one Packages, one by-hash copy of it, and one .deb.
// A live archive would make the assertions depend on what Canonical published
// this morning, and there is nothing about the protocol these bytes cannot
// exercise. The end-to-end run against a real archive is in the PR report.
const (
	mirroredCodename = "fixture"
	fixtureDeb       = "pool/main/n/nginx/nginx_1.24.0-2ubuntu7.1_amd64.deb"
	fixtureDebBody   = "\x21<arch>\nfixture nginx package bytes"
	fallbackDeb      = "pool/universe/h/htop/htop_3.3.0-4build1_amd64.deb"
	fallbackDebBody  = "\x21<arch>\nfixture htop package bytes"
	packagesPath     = "main/binary-amd64/Packages"
)

// fixtureArchive is one upstream Debian archive over httptest, counting the
// requests it served so a test can prove a fetch happened once rather than
// once per client.
type fixtureArchive struct {
	ts      *httptest.Server
	mu      sync.RWMutex // guards objects; setObject writes from the test goroutine
	objects map[string]string
	hits    sync.Map // path -> *atomic.Int64
	delay   time.Duration
	// gate, while set, parks every GET until it is closed: an upstream slow
	// enough that a rebuild reading it is still running when the test looks.
	gate chan struct{}
	// head, while set, answers every HEAD in place of the archive.
	head http.HandlerFunc
}

// answerHead hands every HEAD from here on to fn, or back to the archive when
// fn is nil.
func (a *fixtureArchive) answerHead(fn http.HandlerFunc) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.head = fn
}

func (a *fixtureArchive) headHandler() http.HandlerFunc {
	a.mu.RLock()
	defer a.mu.RUnlock()
	return a.head
}

// hold parks every GET from here on until release is called.
func (a *fixtureArchive) hold(t testing.TB) (release func()) {
	t.Helper()
	gate := make(chan struct{})
	a.mu.Lock()
	a.gate = gate
	a.mu.Unlock()
	var once sync.Once
	release = func() { once.Do(func() { close(gate) }) }
	t.Cleanup(release)
	return release
}

func (a *fixtureArchive) gated() chan struct{} {
	a.mu.RLock()
	defer a.mu.RUnlock()
	return a.gate
}

// setObject replaces what the archive serves at rel, which is an upstream
// republishing different bytes under a path it already served.
func (a *fixtureArchive) setObject(rel, body string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.objects[rel] = body
}

// removeObject withdraws a path the archive was serving, which is an archive
// that publishes a digest for something it does not carry.
func (a *fixtureArchive) removeObject(rel string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	delete(a.objects, rel)
}

func (a *fixtureArchive) object(rel string) (string, bool) {
	a.mu.RLock()
	defer a.mu.RUnlock()
	body, ok := a.objects[rel]
	return body, ok
}

func (a *fixtureArchive) count(path string) int64 {
	v, ok := a.hits.Load(path)
	if !ok {
		return 0
	}
	//nolint:forcetypeassert // only *atomic.Int64 is ever stored here.
	return v.(*atomic.Int64).Load()
}

// URL is the archive root, the directory holding dists/ and pool/.
func (a *fixtureArchive) URL() string { return a.ts.URL + "/ubuntu" }

// newFixtureArchive serves objects under /ubuntu/ and answers HEAD, which is
// what the pool probe uses.
func newFixtureArchive(t testing.TB, objects map[string]string) *fixtureArchive {
	t.Helper()
	a := &fixtureArchive{objects: objects}
	a.ts = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if fn := a.headHandler(); fn != nil && r.Method == http.MethodHead {
			fn(w, r)
			return
		}
		rel := strings.TrimPrefix(r.URL.Path, "/ubuntu/")
		body, ok := a.object(rel)
		if !ok {
			http.NotFound(w, r)
			return
		}
		if r.Method == http.MethodGet {
			ctr, _ := a.hits.LoadOrStore(rel, &atomic.Int64{})
			//nolint:forcetypeassert // only *atomic.Int64 is ever stored here.
			ctr.(*atomic.Int64).Add(1)
			if a.delay > 0 {
				time.Sleep(a.delay)
			}
			if gate := a.gated(); gate != nil {
				<-gate
			}
		}
		w.Header().Set("Content-Type", "application/octet-stream")
		w.Header().Set("Content-Length", fmt.Sprintf("%d", len(body)))
		if r.Method == http.MethodHead {
			w.WriteHeader(http.StatusOK)
			return
		}
		_, _ = io.WriteString(w, body)
	}))
	t.Cleanup(a.ts.Close)
	return a
}

// fixtureDists builds a Release naming the Packages body beside it, signs it
// into an InRelease with kr, and returns the object map an archive serves.
//
// Release and InRelease are generated together from one Packages body on
// purpose: that is the invariant a client checks, and a fixture that hardcoded
// a digest would keep passing after the server started serving different bytes.
func fixtureDists(t *testing.T, kr *aptsign.KeyRing, packages string) map[string]string {
	t.Helper()
	return fixtureDistsArch(t, kr, packages, "amd64")
}

// fixtureDistsArch is fixtureDists for an archive publishing an architecture
// other than amd64, which is what a test driving a real apt in a container
// needs: the client reads binary-<its own arch>/Packages and nothing else, so
// an arm64 host handed an amd64-only Release reports a suite that does not
// support the architecture rather than the outcome under test.
//
// alsoDeclared names architectures the Release declares and publishes a digest
// for while the archive serves no body: archive.ubuntu.com is that archive,
// with one Release per suite naming all seven and amd64 and i386 alone served
// there. Deriving the Release from the one body written is what makes declared
// and published agree in a fixture and nowhere else, so a generator that takes
// a 404 on a declared architecture passes here and fails on Ubuntu.
func fixtureDistsArch(t *testing.T, kr *aptsign.KeyRing, packages, arch string, alsoDeclared ...string) map[string]string {
	t.Helper()
	return fixtureDistsFor(t, kr, mirroredCodename, packages, arch, alsoDeclared...)
}

// fixtureDistsFor is fixtureDistsArch for a codename other than the fixture's.
func fixtureDistsFor(t *testing.T, kr *aptsign.KeyRing, codename, packages, arch string, alsoDeclared ...string) map[string]string {
	t.Helper()
	packagesPath := "main/binary-" + arch + "/Packages"
	sum := sha256.Sum256([]byte(packages))
	digest := hex.EncodeToString(sum[:])
	// A real archive publishes both forms and lists both digests, and the
	// filtered-index generator reads the compressed one. A fixture that
	// published only the plain form would make every profile suite fail for a
	// reason no archive produces.
	gzBody := gzipFixture(packages)
	gzSum := sha256.Sum256(gzBody)

	digests := []string{
		fmt.Sprintf(" %s %d %s", digest, len(packages), packagesPath),
		fmt.Sprintf(" %s %d %s.gz", hex.EncodeToString(gzSum[:]), len(gzBody), packagesPath),
	}
	for _, other := range alsoDeclared {
		rest := "main/binary-" + other + "/Packages"
		digests = append(digests,
			fmt.Sprintf(" %s %d %s", strings.Repeat("0", 64), 1, rest),
			fmt.Sprintf(" %s %d %s", strings.Repeat("0", 64), 1, rest+".gz"))
	}

	release := strings.Join(append([]string{
		"Origin: Ubuntu",
		"Label: Ubuntu",
		"Suite: " + codename,
		"Codename: " + codename,
		"Components: main",
		"Architectures: " + strings.Join(append([]string{arch}, alsoDeclared...), " "),
		"Acquire-By-Hash: yes",
		"SHA256:",
	}, append(digests, "")...), "\n")

	inRelease, err := kr.ClearSign([]byte(release))
	if err != nil {
		t.Fatalf("clearsign fixture Release: %v", err)
	}
	detached, err := kr.DetachSign([]byte(release))
	if err != nil {
		t.Fatalf("detach-sign fixture Release: %v", err)
	}

	base := "dists/" + codename + "/"
	return map[string]string{
		base + "Release":            release,
		base + "InRelease":          string(inRelease),
		base + "Release.gpg":        string(detached),
		base + packagesPath:         packages,
		base + packagesPath + ".gz": string(gzBody),
		base + "main/binary-" + arch + "/by-hash/SHA256/" + digest: packages,
	}
}

// gzipFixture compresses an index the way an archive publishes it.
func gzipFixture(body string) []byte {
	var buf bytes.Buffer
	gw := gzip.NewWriter(&buf)
	_, _ = gw.Write([]byte(body))
	_ = gw.Close()
	return buf.Bytes()
}

// fixturePackages is the one-stanza index whose Filename points at the pool
// object the archive also serves, which is the hop apt makes on its own.
func fixturePackages(poolPath, body string) string {
	sum := sha256.Sum256([]byte(body))
	return strings.Join([]string{
		"Package: nginx",
		"Version: 1.24.0-2ubuntu7.1",
		"Architecture: amd64",
		"Depends: libc6",
		"Filename: " + poolPath,
		fmt.Sprintf("Size: %d", len(body)),
		"SHA256: " + hex.EncodeToString(sum[:]),
		"Description: fixture web server",
		"",
		"",
	}, "\n")
}

// mirrorServer wires a discovery server to one or more fixture archives and
// lifts the SSRF guard, which refuses a loopback listener by design.
func mirrorServer(t testing.TB, archives ...*fixtureArchive) *Server {
	t.Helper()
	s := newDiscoveryServer(t)
	s.cfg.AptCodename = "local"
	s.cfg.AptSuites = []string{"local"}
	s.cache = CacheConfig{Enabled: true, MetadataTTL: time.Hour}

	list := make([]config.AptUpstream, 0, len(archives))
	for _, a := range archives {
		list = append(list, config.AptUpstream{URL: a.URL()})
	}
	s.cfg.AptUpstreams = map[string][]config.AptUpstream{mirroredCodename: list}

	// The real guard rejects loopback, which is the whole point of it. A
	// fixture archive can only run there, so the test swaps it for the scheme
	// check alone and restores it.
	saved := upstreamGuard
	upstreamGuard = func(rawURL string) error {
		if !strings.HasPrefix(rawURL, "http://127.0.0.1:") && !strings.HasPrefix(rawURL, "http://[::1]:") {
			return saved(rawURL)
		}
		return nil
	}
	t.Cleanup(func() { upstreamGuard = saved })
	// Registered after the restore, so it runs first: a pool index rebuild a
	// request started in the background reads upstreamGuard on every fetch,
	// and restoring it under a running one is a data race.
	t.Cleanup(func() { waitAptPoolRebuilds(s) })
	return s
}

// waitAptPoolRebuilds returns once every background pool index rebuild s has
// started is finished.
func waitAptPoolRebuilds(s *Server) {
	s.aptPoolIdx.mu.Lock()
	caches := make([]*aptPoolIndexCache, 0, len(s.aptPoolIdx.byArchive))
	for _, c := range s.aptPoolIdx.byArchive {
		caches = append(caches, c)
	}
	s.aptPoolIdx.mu.Unlock()
	for _, c := range caches {
		c.mu.Lock()
		done := c.rebuilding
		c.mu.Unlock()
		if done != nil {
			<-done
		}
	}
}

// TestMirrorServerCleanupOutwaitsAPoolRebuild ends a server with a pool index
// rebuild parked on its upstream. The race detector fails the test if the
// guard is restored while the rebuild can still read it (#537).
func TestMirrorServerCleanupOutwaitsAPoolRebuild(t *testing.T) {
	var rebuild chan struct{}
	t.Run("server", func(t *testing.T) {
		kr, err := aptsign.Generate("fixture archive", "archive@fixture.invalid", aptsign.KeyEd25519)
		if err != nil {
			t.Fatal(err)
		}
		objects := fixtureDists(t, kr, fixturePackages(fixtureDeb, fixtureDebBody))
		objects[fixtureDeb] = fixtureDebBody
		archive := newFixtureArchive(t, objects)
		s := mirrorServer(t, archive)
		if code, body := mirrorGet(t, s, "/apt/"+fixtureDeb); code != http.StatusOK {
			t.Fatalf("first .deb = %d %q", code, body)
		}
		s.aptUpstreamIdx.Clear()
		c := s.aptPoolIdx.cache("")
		c.mu.Lock()
		c.idx.at = time.Time{}
		c.mu.Unlock()
		archive.hold(t)
		s.aptPoolIndexNow(t.Context(), "")
		c.mu.Lock()
		rebuild = c.rebuilding
		c.mu.Unlock()
		if rebuild == nil {
			t.Fatal("an expired pool index started no background rebuild")
		}
	})
	if rebuild != nil {
		<-rebuild
	}
}

// waitForAptRows polls until want rows with the given decision are visible.
// The recorder writes off the request goroutine, so presence needs a window.
func waitForAptRows(t *testing.T, s *Server, decision string, want int) []audit.DiscoveryRow {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	var rows []audit.DiscoveryRow
	for time.Now().Before(deadline) {
		var err error
		rows, err = s.auditDB.ListDiscovery(t.Context(), audit.DiscoveryFilter{Decision: decision})
		if err != nil {
			t.Fatalf("list discovery: %v", err)
		}
		if len(rows) >= want {
			return rows
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("%s rows = %d after 3s, want %d (%+v)", decision, len(rows), want, rows)
	return nil
}

// mirrorGetHeader is mirrorGet for a test that asserts on response headers
// rather than on the body.
func mirrorGetHeader(t *testing.T, s *Server, path string) (int, http.Header) {
	t.Helper()
	ts := httptest.NewServer(s.Handler())
	t.Cleanup(ts.Close)
	resp, err := http.Get(ts.URL + path) //nolint:gosec,noctx // test-owned loopback URL
	if err != nil {
		t.Fatalf("GET %s: %v", path, err)
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, resp.Body)
	return resp.StatusCode, resp.Header
}

func mirrorGet(t *testing.T, s *Server, path string) (int, []byte) {
	t.Helper()
	ts := httptest.NewServer(s.Handler())
	t.Cleanup(ts.Close)
	resp, err := http.Get(ts.URL + path) //nolint:gosec,noctx // test-owned loopback URL
	if err != nil {
		t.Fatalf("GET %s: %v", path, err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	return resp.StatusCode, body
}

// TestMirroredInReleaseCoversTheServedPackages is requirement 1's guard, and
// the reason mirrored and generated codenames are disjoint.
//
// It does not trust that forwarding the bytes preserves the signature — it
// fetches the InRelease bodega serves, verifies it against the archive's key,
// then fetches the Packages bodega serves and checks its digest against the
// one the verified document names. A client that got an InRelease from one
// generation and a Packages from another is exactly the failure this rules out.
func TestMirroredInReleaseCoversTheServedPackages(t *testing.T) {
	kr, err := aptsign.Generate("fixture archive", "archive@fixture.invalid", aptsign.KeyEd25519)
	if err != nil {
		t.Fatalf("generate fixture key: %v", err)
	}
	packages := fixturePackages(fixtureDeb, fixtureDebBody)
	objects := fixtureDists(t, kr, packages)
	objects[fixtureDeb] = fixtureDebBody
	s := mirrorServer(t, newFixtureArchive(t, objects))

	code, inRelease := mirrorGet(t, s, "/apt/dists/"+mirroredCodename+"/InRelease")
	if code != http.StatusOK {
		t.Fatalf("InRelease = %d, want 200", code)
	}

	block, rest := clearsign.Decode(inRelease)
	if block == nil {
		t.Fatalf("served InRelease is not clearsigned (trailing %d bytes)", len(rest))
	}
	pub, err := kr.PublicKey()
	if err != nil {
		t.Fatalf("fixture public key: %v", err)
	}
	ring, err := openpgp.ReadArmoredKeyRing(bytes.NewReader(pub))
	if err != nil {
		t.Fatalf("read fixture keyring: %v", err)
	}
	if _, err := openpgp.CheckDetachedSignature(ring, bytes.NewReader(block.Bytes), block.ArmoredSignature.Body, nil); err != nil {
		t.Fatalf("served InRelease does not verify against the upstream key: %v", err)
	}

	code, served := mirrorGet(t, s, "/apt/dists/"+mirroredCodename+"/"+packagesPath)
	if code != http.StatusOK {
		t.Fatalf("Packages = %d, want 200", code)
	}
	sum := sha256.Sum256(served)
	want := " " + hex.EncodeToString(sum[:]) + " " + fmt.Sprintf("%d", len(served)) + " " + packagesPath
	if !strings.Contains(string(block.Plaintext), want) {
		t.Fatalf("the verified InRelease does not name the Packages bodega served.\nwant line: %q\nsigned body:\n%s", want, block.Plaintext)
	}
}

// A signing key of bodega's own must not change what a mirrored suite serves.
// The tempting bug is signing everything under /apt/dists/, which would put
// bodega's signature over an index whose digests it never computed.
func TestBodegaKeyDoesNotTouchAMirroredSuite(t *testing.T) {
	kr, err := aptsign.Generate("fixture archive", "archive@fixture.invalid", aptsign.KeyEd25519)
	if err != nil {
		t.Fatalf("generate fixture key: %v", err)
	}
	objects := fixtureDists(t, kr, fixturePackages(fixtureDeb, fixtureDebBody))
	s := mirrorServer(t, newFixtureArchive(t, objects))

	own, err := aptsign.Generate("bodega", "bodega@example.invalid", aptsign.KeyEd25519)
	if err != nil {
		t.Fatalf("generate bodega key: %v", err)
	}
	pub, _ := own.PublicKey()
	ringBytes, _ := own.Keyring()
	s.aptSign.Store(&aptSigning{signer: own, pubArmored: pub, keyring: ringBytes})

	_, served := mirrorGet(t, s, "/apt/dists/"+mirroredCodename+"/InRelease")
	if !bytes.Equal(served, []byte(objects["dists/"+mirroredCodename+"/InRelease"])) {
		t.Fatal("a mirrored InRelease was rewritten; it must be forwarded byte-for-byte")
	}
}

// The pool row is the one that records the dependency closure, so its package
// and version have to survive the trip through the object key.
func TestMirroredPoolFetchRecordsPackageAndVersion(t *testing.T) {
	kr, err := aptsign.Generate("fixture archive", "archive@fixture.invalid", aptsign.KeyEd25519)
	if err != nil {
		t.Fatalf("generate fixture key: %v", err)
	}
	objects := fixtureDists(t, kr, fixturePackages(fixtureDeb, fixtureDebBody))
	objects[fixtureDeb] = fixtureDebBody
	archive := newFixtureArchive(t, objects)
	s := mirrorServer(t, archive)

	code, body := mirrorGet(t, s, "/apt/"+fixtureDeb)
	if code != http.StatusOK {
		t.Fatalf("pool fetch = %d, want 200", code)
	}
	if string(body) != fixtureDebBody {
		t.Fatalf("pool body = %q, want the archive's bytes", body)
	}

	rows := waitForAptRows(t, s, audit.DecisionNoPolicy, 1)
	var found *audit.DiscoveryRow
	for i := range rows {
		if rows[i].PkgName == "nginx" {
			found = &rows[i]
		}
	}
	if found == nil {
		t.Fatalf("no discovery row for the pooled .deb: %+v", rows)
	}
	if found.PkgVersion != "1.24.0-2ubuntu7.1" {
		t.Errorf("pkg_version = %q, want the version parsed from the filename", found.PkgVersion)
	}
	if found.RegistryType != manifest.TypeApt {
		t.Errorf("type = %q, want apt", found.RegistryType)
	}
	// pattern_hint is the host, which is what `policy add apt <host>` takes.
	if found.PatternHint != "127.0.0.1" || found.Host != "127.0.0.1" {
		t.Errorf("hint/host = %q/%q, want the archive host", found.PatternHint, found.Host)
	}

	// Second request, no second upstream GET: a .deb is immutable and the
	// first fetch cached it. Getting this wrong re-downloads the whole
	// dependency closure on every install in the fleet.
	if code, _ := mirrorGet(t, s, "/apt/"+fixtureDeb); code != http.StatusOK {
		t.Fatalf("second pool fetch = %d", code)
	}
	if got := archive.count(fixtureDeb); got != 1 {
		t.Errorf("upstream GETs = %d, want 1 — a cached .deb was refetched", got)
	}
}

// A Packages file is republished in place, a by-hash entry never is. Treating
// the index as immutable freezes a suite forever; treating by-hash as mutable
// refetches every artifact on every install.
func TestMirroredIndexIsMutableAndByHashIsNot(t *testing.T) {
	kr, err := aptsign.Generate("fixture archive", "archive@fixture.invalid", aptsign.KeyEd25519)
	if err != nil {
		t.Fatalf("generate fixture key: %v", err)
	}
	packages := fixturePackages(fixtureDeb, fixtureDebBody)
	objects := fixtureDists(t, kr, packages)
	archive := newFixtureArchive(t, objects)
	s := mirrorServer(t, archive)
	// Every mutable object re-checks upstream. A zero or negative TTL is
	// isCacheStale's "never expire", so the smallest positive value is what
	// expresses "always stale" here.
	s.cache.MetadataTTL = time.Nanosecond

	sum := sha256.Sum256([]byte(packages))
	byHash := "main/binary-amd64/by-hash/SHA256/" + hex.EncodeToString(sum[:])

	for range 2 {
		if code, _ := mirrorGet(t, s, "/apt/dists/"+mirroredCodename+"/"+packagesPath); code != http.StatusOK {
			t.Fatal("Packages fetch failed")
		}
		if code, _ := mirrorGet(t, s, "/apt/dists/"+mirroredCodename+"/"+byHash); code != http.StatusOK {
			t.Fatal("by-hash fetch failed")
		}
	}
	if got := archive.count("dists/" + mirroredCodename + "/" + packagesPath); got != 2 {
		t.Errorf("Packages upstream GETs = %d, want 2 — the index must be refetched past metadata_ttl", got)
	}
	if got := archive.count("dists/" + mirroredCodename + "/" + byHash); got != 1 {
		t.Errorf("by-hash upstream GETs = %d, want 1 — a content-addressed path never changes", got)
	}
}

// A pool path carries no codename, so bodega probes the configured archives in
// sorted order. The second one holds the .deb and has to be reached.
func TestPoolFallsBackToTheSecondArchive(t *testing.T) {
	first := newFixtureArchive(t, map[string]string{})
	second := newFixtureArchive(t, map[string]string{fallbackDeb: fallbackDebBody})
	s := mirrorServer(t, first, second)

	code, body := mirrorGet(t, s, "/apt/"+fallbackDeb)
	if code != http.StatusOK {
		t.Fatalf("pool fetch = %d, want 200 from the second archive", code)
	}
	if string(body) != fallbackDebBody {
		t.Fatalf("body = %q, want the second archive's bytes", body)
	}

	// A path in no archive is a 404 and is remembered as one. apt retries a
	// failed download, and without the negative entry each retry fans back out
	// across every configured host.
	missing := "pool/main/z/zzz/zzz_1.0-1_amd64.deb"
	if code, _ := mirrorGet(t, s, "/apt/"+missing); code != http.StatusNotFound {
		t.Fatalf("missing pool path = %d, want 404", code)
	}
	if url, fresh := s.aptRoutes.get(manifest.AptKey(missing)); !fresh || url != "" {
		t.Errorf("route cache holds %q/%v for a path no archive has; the next retry re-probes everything", url, fresh)
	}
}

// An archive that errors on the probe has not said the path is absent. The
// client gets 502, the log at Error says why, and nothing is remembered, so the
// path answers as soon as the archive does.
func TestPoolProbeErrorIsNotRememberedAsAbsent(t *testing.T) {
	archive := newFixtureArchive(t, map[string]string{fixtureDeb: fixtureDebBody})
	s := mirrorServer(t, archive)
	var logged syncBuffer
	s.logger = slog.New(slog.NewTextHandler(&logged, &slog.HandlerOptions{Level: slog.LevelError}))
	archive.answerHead(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	})

	code, body := mirrorGet(t, s, "/apt/"+fixtureDeb)
	if code != http.StatusBadGateway {
		t.Fatalf("pool fetch with the archive failing = %d, want 502", code)
	}
	if !strings.Contains(string(body), fixtureDeb) {
		t.Errorf("502 body %q does not name the pool path", body)
	}
	if _, fresh := s.aptRoutes.get(manifest.AptKey(fixtureDeb)); fresh {
		t.Error("a probe that errored left a route behind")
	}
	line := logged.String()
	for _, want := range []string{"level=ERROR", fixtureDeb, archive.URL(), "probe returned 500"} {
		if !strings.Contains(line, want) {
			t.Errorf("Error log %q lacks %q", line, want)
		}
	}

	archive.answerHead(nil)
	if code, body := mirrorGet(t, s, "/apt/"+fixtureDeb); code != http.StatusOK || string(body) != fixtureDebBody {
		t.Fatalf("pool fetch once the archive answers = %d %q, want 200 and its bytes", code, body)
	}
}

// repo.powerdns.com answers HEAD with 403 and serves the .deb to a GET. The
// probe asks again with a GET, so the package resolves, and a path the
// archive lacks is still a 404 rather than a 502.
func TestPoolProbeRetriesAGETWhenHEADIsForbidden(t *testing.T) {
	archive := newFixtureArchive(t, map[string]string{fixtureDeb: fixtureDebBody})
	s := mirrorServer(t, archive)
	archive.answerHead(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusForbidden)
	})

	if code, body := mirrorGet(t, s, "/apt/"+fixtureDeb); code != http.StatusOK || string(body) != fixtureDebBody {
		t.Fatalf("pool fetch with HEAD forbidden = %d %q, want 200 and the archive's bytes", code, body)
	}

	missing := "pool/main/z/zzz/zzz_1.0-1_amd64.deb"
	if code, _ := mirrorGet(t, s, "/apt/"+missing); code != http.StatusNotFound {
		t.Fatalf("missing pool path with HEAD forbidden = %d, want 404", code)
	}
}

// writeWatcher records whether a handler wrote anything to its client.
type writeWatcher struct {
	header http.Header
	wrote  bool
}

func (ww *writeWatcher) Header() http.Header         { return ww.header }
func (ww *writeWatcher) WriteHeader(int)             { ww.wrote = true }
func (ww *writeWatcher) Write(b []byte) (int, error) { ww.wrote = true; return len(b), nil }

// A client that hangs up while bodega is probing leaves no verdict: its
// abandoned probe is not an archive saying "not here", and the next client
// gets the file.
func TestPoolProbeCanceledByTheClientLeavesNoRoute(t *testing.T) {
	archive := newFixtureArchive(t, map[string]string{fixtureDeb: fixtureDebBody})
	s := mirrorServer(t, archive)
	probing := make(chan struct{})
	var once sync.Once
	archive.answerHead(func(_ http.ResponseWriter, r *http.Request) {
		once.Do(func() { close(probing) })
		<-r.Context().Done()
	})

	ctx, cancel := context.WithCancel(t.Context())
	req := httptest.NewRequestWithContext(ctx, http.MethodGet, "/apt/"+fixtureDeb, nil)
	ww := &writeWatcher{header: http.Header{}}
	done := make(chan struct{})
	go func() {
		defer close(done)
		s.Handler().ServeHTTP(ww, req)
	}()
	<-probing
	cancel()
	<-done

	if ww.wrote {
		t.Error("the handler wrote to a client that had gone away")
	}
	if _, fresh := s.aptRoutes.get(manifest.AptKey(fixtureDeb)); fresh {
		t.Error("a canceled probe left a route behind")
	}
	archive.answerHead(nil)
	if code, body := mirrorGet(t, s, "/apt/"+fixtureDeb); code != http.StatusOK || string(body) != fixtureDebBody {
		t.Fatalf("pool fetch after the canceled one = %d %q, want 200 and the archive's bytes", code, body)
	}
}

// A miss is an answer about the roots that were asked. One recorded over a
// single root does not answer a request that adds a root holding the path.
func TestPoolNegativeRouteDoesNotAnswerAWiderList(t *testing.T) {
	first := newFixtureArchive(t, map[string]string{})
	second := newFixtureArchive(t, map[string]string{fallbackDeb: fallbackDebBody})
	s := mirrorServer(t, first, second)
	key := manifest.AptKey(fallbackDeb)

	req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/apt/"+fallbackDeb, nil)
	if base, ok := s.aptResolvePoolUpstreamAmong(httptest.NewRecorder(), req, key, []string{first.URL()}); !ok || base != "" {
		t.Fatalf("resolve over the first root = %q/%v, want a miss", base, ok)
	}
	if url, fresh := s.aptRoutes.get(key); !fresh || url != "" {
		t.Fatalf("route after the narrow miss = %q/%v, want a fresh negative", url, fresh)
	}

	code, body := mirrorGet(t, s, "/apt/"+fallbackDeb)
	if code != http.StatusOK || string(body) != fallbackDebBody {
		t.Fatalf("pool fetch over both roots = %d %q, want 200 and the second archive's bytes", code, body)
	}
}

// A fleet running `apt install` at the same minute must produce one upstream
// fetch of a .deb, not one per host.
func TestConcurrentPoolRequestsMakeOneUpstreamFetch(t *testing.T) {
	archive := newFixtureArchive(t, map[string]string{fixtureDeb: fixtureDebBody})
	archive.delay = 50 * time.Millisecond
	s := mirrorServer(t, archive)

	ts := httptest.NewServer(s.Handler())
	t.Cleanup(ts.Close)

	const clients = 8
	var wg sync.WaitGroup
	codes := make([]int, clients)
	for i := range clients {
		wg.Add(1)
		go func() {
			defer wg.Done()
			resp, err := http.Get(ts.URL + "/apt/" + fixtureDeb) //nolint:gosec,noctx // test-owned loopback URL
			if err != nil {
				return
			}
			defer resp.Body.Close()
			_, _ = io.Copy(io.Discard, resp.Body)
			codes[i] = resp.StatusCode
		}()
	}
	wg.Wait()

	for i, code := range codes {
		if code != http.StatusOK {
			t.Errorf("client %d got %d, want 200", i, code)
		}
	}
	if got := archive.count(fixtureDeb); got != 1 {
		t.Errorf("upstream GETs = %d for %d concurrent clients, want 1", got, clients)
	}
}

// Requirement 10: a refused archive is never contacted. The allow-list check
// has to run before the probe as well as before the fetch — a probe that asks
// first has already made the request the rule exists to prevent.
func TestDeniedArchiveIsNeverContacted(t *testing.T) {
	archive := newFixtureArchive(t, map[string]string{fixtureDeb: fixtureDebBody})
	s := mirrorServer(t, archive)
	if err := s.auditDB.InsertPolicy(t.Context(), audit.PolicyInfo{
		ID:           "apt-allow-elsewhere",
		RegistryType: manifest.TypeApt,
		RuleKind:     policy.KindHost,
		Pattern:      "archive.ubuntu.com",
	}); err != nil {
		t.Fatalf("insert policy: %v", err)
	}
	s.policy.Invalidate()

	if code, _ := mirrorGet(t, s, "/apt/"+fixtureDeb); code != http.StatusForbidden {
		t.Fatalf("pool fetch = %d, want 403", code)
	}
	if got := archive.count(fixtureDeb); got != 0 {
		t.Fatalf("the refused archive was contacted %d times", got)
	}

	rows := waitForAptRows(t, s, audit.DecisionDenied, 1)
	if rows[0].PkgName != "nginx" {
		t.Errorf("denied row pkg_name = %q, want nginx", rows[0].PkgName)
	}
}

// Allowing one of two configured archives means "use that one". Aborting on
// whichever sorts first would refuse every pool path, including the ones the
// allowed archive serves, and the client would read a policy refusal as a
// package that does not exist.
func TestRefusedArchiveIsSkippedNotFatal(t *testing.T) {
	allowed := newFixtureArchive(t, map[string]string{fixtureDeb: fixtureDebBody})
	s := mirrorServer(t, allowed)

	// A second archive that sorts ahead of the fixture, so it is the first
	// candidate the probe loop reaches. The leading "0" is what puts it there:
	// AptPoolUpstreams sorts, and "0-denied" precedes "127.0.0.1".
	s.cfg.AptUpstreams[mirroredCodename] = append(
		[]config.AptUpstream{{URL: "http://0-denied.invalid/ubuntu"}},
		s.cfg.AptUpstreams[mirroredCodename]...)

	if err := s.auditDB.InsertPolicy(t.Context(), audit.PolicyInfo{
		ID:           "apt-allow-loopback-only",
		RegistryType: manifest.TypeApt,
		RuleKind:     policy.KindHost,
		Pattern:      "127.0.0.1",
	}); err != nil {
		t.Fatalf("insert policy: %v", err)
	}
	s.policy.Invalidate()

	// Aborting at the first refusal would make this a 403 and leave a package
	// the allowed archive serves unreachable.
	code, body := mirrorGet(t, s, "/apt/"+fixtureDeb)
	if code != http.StatusOK {
		t.Fatalf("pool fetch = %d, want 200 from the allowed archive", code)
	}
	if string(body) != fixtureDebBody {
		t.Fatalf("body = %q, want the allowed archive's bytes", body)
	}

	// The refusal is still recorded. Skipping it silently would leave an
	// operator with no way to see that an archive they configured is off the
	// list, since the request succeeded.
	rows := waitForAptRows(t, s, audit.DecisionDenied, 1)
	if !strings.Contains(rows[0].UpstreamURL, "0-denied.invalid") {
		t.Errorf("denied row names %q, want the refused archive", rows[0].UpstreamURL)
	}
}

// Every archive off the list is a 403, not a 404. A policy refusal that reads
// as "no such package" sends the operator looking for a typo in the name.
func TestAllArchivesRefusedIs403(t *testing.T) {
	archive := newFixtureArchive(t, map[string]string{fixtureDeb: fixtureDebBody})
	s := mirrorServer(t, archive)
	if err := s.auditDB.InsertPolicy(t.Context(), audit.PolicyInfo{
		ID:           "apt-allow-elsewhere-only",
		RegistryType: manifest.TypeApt,
		RuleKind:     policy.KindHost,
		Pattern:      "archive.ubuntu.com",
	}); err != nil {
		t.Fatalf("insert policy: %v", err)
	}
	s.policy.Invalidate()

	if code, _ := mirrorGet(t, s, "/apt/"+fixtureDeb); code != http.StatusForbidden {
		t.Fatalf("pool fetch = %d, want 403", code)
	}
	if got := archive.count(fixtureDeb); got != 0 {
		t.Fatalf("the refused archive was contacted %d times", got)
	}
}

// One client download is one row. The probe checks the allow-list per
// candidate and the fetch checks it again, and recording at both would count a
// single install as two — on top of #127, which already makes the count a
// measure of the cache rather than the fleet.
func TestOnePoolFetchRecordsOneRow(t *testing.T) {
	archive := newFixtureArchive(t, map[string]string{fixtureDeb: fixtureDebBody})
	s := mirrorServer(t, archive)

	if code, _ := mirrorGet(t, s, "/apt/"+fixtureDeb); code != http.StatusOK {
		t.Fatal("pool fetch failed")
	}
	rows := waitForAptRows(t, s, audit.DecisionNoPolicy, 1)
	for _, row := range rows {
		if row.PkgName == "nginx" && row.RequestCount != 1 {
			t.Errorf("request_count = %d for one fetch, want 1", row.RequestCount)
		}
	}
}

// Requirement 8: an upstream fetch must never write over a pool path a
// manifest entry owns. The entry's Packages stanza already published a SHA256
// computed at package time, so caching another archive's artifact there serves
// bytes no client's hash check accepts.
func TestBuiltPoolPathIsNeverFetchedFromUpstream(t *testing.T) {
	archive := newFixtureArchive(t, map[string]string{fixtureDeb: "bytes from the archive, not from the build"})
	s := mirrorServer(t, archive)

	if err := s.store.AddVersion(t.Context(), manifest.TypeApt, "nginx", manifest.VersionEntry{
		Version:    "1.24.0-2ubuntu7.1",
		SourceName: "nginx",
		Metadata: map[string]string{
			"Architecture": "amd64",
			"_pool_path":   fixtureDeb,
		},
	}); err != nil {
		t.Fatalf("AddVersion: %v", err)
	}
	s.rebuildAptSnapshot(t.Context())

	// The .deb has not been uploaded yet: the entry exists and storage is
	// empty, which is the ordinary gap between `pkg create` and `pkg build`
	// and the exact window the guard is for.
	if code, _ := mirrorGet(t, s, "/apt/"+fixtureDeb); code != http.StatusNotFound {
		t.Fatalf("pool fetch = %d, want 404 for a path bodega's own manifest owns", code)
	}
	if got := archive.count(fixtureDeb); got != 0 {
		t.Fatalf("upstream was contacted %d times for a locally-owned pool path", got)
	}
}

// A generated suite keeps working beside a mirrored one, which is what makes
// the disjoint-namespace rule usable rather than a choice between the two.
func TestGeneratedSuiteStillServesBesideAMirror(t *testing.T) {
	archive := newFixtureArchive(t, map[string]string{})
	s := mirrorServer(t, archive)
	s.rebuildAptSnapshot(t.Context())

	code, body := mirrorGet(t, s, "/apt/dists/local/Release")
	if code != http.StatusOK {
		t.Fatalf("generated Release = %d, want 200", code)
	}
	if !strings.Contains(string(body), "Origin: bodega") {
		t.Errorf("generated Release lost its own identity:\n%s", body)
	}
	if code, _ := mirrorGet(t, s, "/apt/dists/nosuchsuite/Release"); code != http.StatusNotFound {
		t.Errorf("an unserved suite must 404")
	}
}

// An archive publishes no Packages for an architecture it does not carry, and
// apt reads that 404 as "not published here" and moves on. Returning 502
// instead turns every arch and component a mirror legitimately lacks into an
// error the operator has to chase: an amd64-only archive answering an arm64
// client fails `apt update` on five paths that are all working as designed.
func TestUnpublishedUpstreamPathIs404Not502(t *testing.T) {
	archive := newFixtureArchive(t, map[string]string{})
	s := mirrorServer(t, archive)

	code, _ := mirrorGet(t, s, "/apt/dists/"+mirroredCodename+"/main/binary-riscv64/Packages")
	if code != http.StatusNotFound {
		t.Errorf("unpublished index = %d, want 404", code)
	}
}

func TestAptDebIdentity(t *testing.T) {
	for _, tc := range []struct{ file, name, version string }{
		{"nginx_1.24.0-2ubuntu7.1_amd64.deb", "nginx", "1.24.0-2ubuntu7.1"},
		{"libssl3t64_3.0.13-0ubuntu3.4_arm64.deb", "libssl3t64", "3.0.13-0ubuntu3.4"},
		// An epoch's ":" is percent-encoded in a pool filename, and a row
		// carrying "1%3a2.3-1" as the version does not match the version an
		// operator reads out of `apt policy`.
		{"tzdata_2024a%3a1.0-1_all.deb", "tzdata", "2024a:1.0-1"},
		{"foo_1.0-1.udeb", "foo", "1.0-1"},
		{"nginx_1.24.0-2ubuntu7.1.dsc", "nginx", "1.24.0-2ubuntu7.1"},
		{"Packages", "", ""},
		{"nginx.deb", "", ""},
		{"_1.0_amd64.deb", "", ""},
	} {
		name, version := manifest.AptDebIdentity(tc.file)
		if name != tc.name || version != tc.version {
			t.Errorf("manifest.AptDebIdentity(%q) = (%q, %q), want (%q, %q)", tc.file, name, version, tc.name, tc.version)
		}
	}
}

func TestAptDistsImmutable(t *testing.T) {
	for _, tc := range []struct {
		path string
		want bool
	}{
		{"InRelease", false},
		{"Release", false},
		{"Release.gpg", false},
		{"main/binary-amd64/Packages", false},
		{"main/binary-amd64/Packages.xz", false},
		{"main/source/Sources.gz", false},
		{"main/i18n/Translation-en.xz", false},
		{"main/binary-amd64/by-hash/SHA256/deadbeef", true},
		{"main/by-hash/SHA256/deadbeef", true},
	} {
		if got := aptDistsImmutable(tc.path); got != tc.want {
			t.Errorf("aptDistsImmutable(%q) = %v, want %v", tc.path, got, tc.want)
		}
	}
}

// TestAuditFallbackEntryAdoptsMirroredDeb is issue #170: a manifest entry with
// no _pool_path resolves against the whole pool, which on a mirroring instance
// holds artifacts bodega never built. The stanza that results carries no
// SHA256 and no Size, so nothing client-side catches the substitution — the
// host trusts bodega's archive key and installs an upstream binary believing
// it is the operator's build.
func TestAuditFallbackEntryAdoptsMirroredDeb(t *testing.T) {
	upstreamBytes := "\x21<arch>\nbytes from ports.ubuntu.com, not from the build"
	archive := newFixtureArchive(t, map[string]string{fixtureDeb: upstreamBytes})
	s := mirrorServer(t, archive)

	// A legacy entry: name, version, arch, published to the generated suite,
	// no _pool_path and no _sha256.
	if err := s.store.AddVersion(t.Context(), manifest.TypeApt, "nginx", manifest.VersionEntry{
		Version:    "1.24.0-2ubuntu7.1",
		SourceName: "nginx",
		Suites:     []string{"local"},
		Metadata:   map[string]string{"Architecture": "amd64"},
	}); err != nil {
		t.Fatalf("AddVersion: %v", err)
	}

	// A client installs from the mirrored suite; bodega caches the upstream .deb.
	if code, _ := mirrorGet(t, s, "/apt/"+fixtureDeb); code != http.StatusOK {
		t.Fatalf("mirrored pool fetch failed")
	}
	s.rebuildAptSnapshot(t.Context())

	code, body := mirrorGet(t, s, "/apt/dists/local/main/binary-amd64/Packages")
	if code != http.StatusOK {
		t.Fatalf("generated Packages = %d, want 200", code)
	}
	if strings.Contains(string(body), "Filename: "+fixtureDeb) {
		t.Errorf("bodega's signed index publishes the cached upstream artifact:\n%s", body)
	}
}

// TestRetiringUpstreamsKeepsTheMirroredDebExcluded is #201. The exclusion used
// to be gated on len(cfg.AptUpstreams), which asks the config a question only
// the pool can answer. Mirror the .deb, drop apt_upstreams, and the cached
// upstream artifact is still in pool/ under the exact filename the fallback
// entry resolves by — so the stanza that reappears carries no SHA256 and the
// host installs archive bytes as the operator's build, which is #170 again.
func TestRetiringUpstreamsKeepsTheMirroredDebExcluded(t *testing.T) {
	upstreamBytes := "\x21<arch>\nbytes from ports.ubuntu.com, not from the build"
	archive := newFixtureArchive(t, map[string]string{fixtureDeb: upstreamBytes})
	s := mirrorServer(t, archive)

	if err := s.store.AddVersion(t.Context(), manifest.TypeApt, "nginx", manifest.VersionEntry{
		Version:    "1.24.0-2ubuntu7.1",
		SourceName: "nginx",
		Suites:     []string{"local"},
		Metadata:   map[string]string{"Architecture": "amd64"},
	}); err != nil {
		t.Fatalf("AddVersion: %v", err)
	}

	if code, _ := mirrorGet(t, s, "/apt/"+fixtureDeb); code != http.StatusOK {
		t.Fatalf("mirrored pool fetch failed")
	}

	// The operator retires mirroring. The pool listing is dropped with it, so
	// the rebuild takes a fresh one and cannot inherit the earlier exclusion.
	s.cfg.AptUpstreams = nil
	s.aptPool.Store(nil)
	s.rebuildAptSnapshot(t.Context())

	code, body := mirrorGet(t, s, "/apt/dists/local/main/binary-amd64/Packages")
	if code != http.StatusOK {
		t.Fatalf("generated Packages = %d, want 200", code)
	}
	if strings.Contains(string(body), "Filename: "+fixtureDeb) {
		t.Errorf("retiring apt_upstreams republished the cached upstream artifact:\n%s", body)
	}
}

// TestAuditFallbackEntryCrossesArchitecture is the second half of #170: the
// prefix pass in findDebInPool drops the architecture, so an arm64 entry
// resolves to the amd64 artifact sitting in the pool.
func TestAuditFallbackEntryCrossesArchitecture(t *testing.T) {
	upstreamBytes := "\x21<arch>\nbytes from ports.ubuntu.com, not from the build"
	archive := newFixtureArchive(t, map[string]string{fixtureDeb: upstreamBytes})
	s := mirrorServer(t, archive)

	if err := s.store.AddVersion(t.Context(), manifest.TypeApt, "nginx", manifest.VersionEntry{
		Version:    "1.24.0-2ubuntu7.1",
		SourceName: "nginx",
		Suites:     []string{"local"},
		Metadata:   map[string]string{"Architecture": "arm64"},
	}); err != nil {
		t.Fatalf("AddVersion: %v", err)
	}

	if code, _ := mirrorGet(t, s, "/apt/"+fixtureDeb); code != http.StatusOK {
		t.Fatalf("mirrored pool fetch failed")
	}
	s.rebuildAptSnapshot(t.Context())

	code, body := mirrorGet(t, s, "/apt/dists/local/main/binary-arm64/Packages")
	if code != http.StatusOK {
		t.Fatalf("generated arm64 Packages = %d, want 200", code)
	}
	if strings.Contains(string(body), "Filename: "+fixtureDeb) {
		t.Errorf("an arm64 entry published the amd64 artifact:\n%s", body)
	}
}

// The pool probe is the one place an allow-list refusal for a .deb can be
// observed: there is no fetch behind it to write the row. Issue #206 — it
// reached the discovery table and nothing else, so the same refusal was
// answerable from GET /api/v1/audit on the proxy path and not on this one.
func TestPoolAllowListRefusalRecordsAnAuditRow(t *testing.T) {
	archive := newFixtureArchive(t, map[string]string{fixtureDeb: fixtureDebBody})
	s := mirrorServer(t, archive)
	if err := s.auditDB.InsertPolicy(t.Context(), audit.PolicyInfo{
		ID:           "apt-allow-elsewhere",
		RegistryType: manifest.TypeApt,
		RuleKind:     policy.KindHost,
		Pattern:      "archive.ubuntu.com",
	}); err != nil {
		t.Fatalf("insert policy: %v", err)
	}
	s.policy.Invalidate()

	if code, _ := mirrorGetHeader(t, s, "/apt/"+fixtureDeb); code != http.StatusForbidden {
		t.Fatalf("pool fetch = %d, want 403", code)
	}

	rows, err := s.auditDB.Query(t.Context(), audit.Filter{EventType: audit.EventCache})
	if err != nil {
		t.Fatalf("query audit db: %v", err)
	}
	var violations []audit.StoredEvent
	for _, row := range rows {
		if row.Status == "policy_violation" {
			violations = append(violations, row)
		}
	}
	if len(violations) != 1 {
		t.Fatalf("policy_violation rows = %d, want 1 (%+v)", len(violations), rows)
	}
	if violations[0].PkgType != manifest.TypeApt {
		t.Errorf("pkg_type = %q, want %q", violations[0].PkgType, manifest.TypeApt)
	}
	if !strings.Contains(violations[0].PkgName, fixtureDeb) {
		t.Errorf("pkg_name = %q, want the refused candidate URL", violations[0].PkgName)
	}
	// The discovery row is still written: the two tables answer different
	// questions and one is not a substitute for the other.
	waitForAptRows(t, s, audit.DecisionDenied, 1)
}

// TestPoolCacheControlFollowsTheOutcome is issue #171. handleAptPool set
// Cache-Control before it knew whether the request would succeed, and
// http.Error does not clear the header map — so a refusal shipped
// "public, max-age=31536000, immutable" and any caching proxy in front of the
// client held it for a year, outliving the "bodega policy add apt <host>" that
// was supposed to fix it.
func TestPoolCacheControlFollowsTheOutcome(t *testing.T) {
	const immutable = "public, max-age=31536000, immutable"

	t.Run("denied", func(t *testing.T) {
		archive := newFixtureArchive(t, map[string]string{fixtureDeb: fixtureDebBody})
		s := mirrorServer(t, archive)
		if err := s.auditDB.InsertPolicy(t.Context(), audit.PolicyInfo{
			ID:           "apt-allow-elsewhere",
			RegistryType: manifest.TypeApt,
			RuleKind:     policy.KindHost,
			Pattern:      "archive.ubuntu.com",
		}); err != nil {
			t.Fatalf("insert policy: %v", err)
		}
		s.policy.Invalidate()

		code, hdr := mirrorGetHeader(t, s, "/apt/"+fixtureDeb)
		if code != http.StatusForbidden {
			t.Fatalf("pool fetch = %d, want 403", code)
		}
		if got := hdr.Get("Cache-Control"); got != "" {
			t.Errorf("403 carries Cache-Control %q; a caching proxy would hold the refusal", got)
		}
	})

	t.Run("no archive publishes it", func(t *testing.T) {
		archive := newFixtureArchive(t, map[string]string{fixtureDeb: fixtureDebBody})
		s := mirrorServer(t, archive)

		code, hdr := mirrorGetHeader(t, s, "/apt/"+fallbackDeb)
		if code != http.StatusNotFound {
			t.Fatalf("pool fetch = %d, want 404", code)
		}
		if got := hdr.Get("Cache-Control"); got != "" {
			t.Errorf("404 carries Cache-Control %q", got)
		}
	})

	t.Run("served", func(t *testing.T) {
		archive := newFixtureArchive(t, map[string]string{fixtureDeb: fixtureDebBody})
		s := mirrorServer(t, archive)

		code, hdr := mirrorGetHeader(t, s, "/apt/"+fixtureDeb)
		if code != http.StatusOK {
			t.Fatalf("pool fetch = %d, want 200", code)
		}
		if got := hdr.Get("Cache-Control"); got != immutable {
			t.Errorf("Cache-Control = %q, want %q — a cached .deb is still immutable", got, immutable)
		}

		// The second request is the cache-hit path through proxyS3, which
		// takes a different route to the same header.
		code, hdr = mirrorGetHeader(t, s, "/apt/"+fixtureDeb)
		if code != http.StatusOK {
			t.Fatalf("cached pool fetch = %d, want 200", code)
		}
		if got := hdr.Get("Cache-Control"); got != immutable {
			t.Errorf("cache hit Cache-Control = %q, want %q", got, immutable)
		}
	})
}

// A .deb uploaded out of band still resolves: the exclusion is on the objects
// the mirror wrote, not on the fallback path itself. Without this the fix for
// #170 would have retired the out-of-band upload route instead of protecting
// it.
//
// On a pool that has held upstream bytes the entry has to carry its own digest.
// A filename match is not evidence of provenance there, and a stanza with no
// SHA256 gives the client nothing to check the substitution against, so the
// generator refuses it — see TestOutOfBandDebWithoutDigestStaysOut.
func TestOutOfBandDebStillResolves(t *testing.T) {
	archive := newFixtureArchive(t, map[string]string{fixtureDeb: fixtureDebBody})
	s := mirrorServer(t, archive)

	if err := s.store.AddVersion(t.Context(), manifest.TypeApt, "htop", manifest.VersionEntry{
		Version:    "3.3.0-4build1",
		SourceName: "htop",
		Suites:     []string{"local"},
		Metadata: map[string]string{
			"Architecture": "amd64",
			"_sha256":      fmt.Sprintf("%x", sha256.Sum256([]byte(fallbackDebBody))),
		},
	}); err != nil {
		t.Fatalf("AddVersion: %v", err)
	}
	// Written straight to storage, which is what an out-of-band upload is: no
	// _pool_path on the entry and no checksum row for the object.
	if err := s.typeStore(manifest.TypeApt).Put(t.Context(), manifest.AptKey(fallbackDeb), []byte(fallbackDebBody)); err != nil {
		t.Fatalf("seed pool object: %v", err)
	}
	s.rebuildAptSnapshot(t.Context())

	code, body := mirrorGet(t, s, "/apt/dists/local/main/binary-amd64/Packages")
	if code != http.StatusOK {
		t.Fatalf("generated Packages = %d, want 200", code)
	}
	if !strings.Contains(string(body), "Filename: "+fallbackDeb) {
		t.Errorf("an out-of-band .deb did not reach the index:\n%s", body)
	}

	// With no audit database there is no way to tell that object from one the
	// mirror cached, so it drops out rather than being published on a guess.
	// Restored on the way out: newDiscoveryServer's own cleanup closes this
	// handle, and cleanups run last-registered-first.
	saved := s.auditDB
	t.Cleanup(func() { s.auditDB = saved })
	s.auditDB = nil
	s.aptPool.Store(nil)
	s.rebuildAptSnapshot(t.Context())

	code, body = mirrorGet(t, s, "/apt/dists/local/main/binary-amd64/Packages")
	if code != http.StatusOK {
		t.Fatalf("generated Packages = %d, want 200", code)
	}
	if strings.Contains(string(body), "Filename: "+fallbackDeb) {
		t.Errorf("an unverifiable pool object was published anyway:\n%s", body)
	}
}

// The same out-of-band upload with no digest recorded. The audit database is
// readable and says the object is not one the mirror wrote, so the exclusion
// admits it — and the stanza would still carry no SHA256, on a pool that
// demonstrably holds upstream bytes. Publishing it hands a client an
// unverifiable binary under bodega's archive key, which is #170 by a second
// route: nothing distinguishes this object from a mirrored one whose checksum
// row was never written (#225).
func TestOutOfBandDebWithoutDigestStaysOut(t *testing.T) {
	archive := newFixtureArchive(t, map[string]string{fixtureDeb: fixtureDebBody})
	s := mirrorServer(t, archive)

	if err := s.store.AddVersion(t.Context(), manifest.TypeApt, "htop", manifest.VersionEntry{
		Version:    "3.3.0-4build1",
		SourceName: "htop",
		Suites:     []string{"local"},
		Metadata:   map[string]string{"Architecture": "amd64"},
	}); err != nil {
		t.Fatalf("AddVersion: %v", err)
	}
	if err := s.typeStore(manifest.TypeApt).Put(t.Context(), manifest.AptKey(fallbackDeb), []byte(fallbackDebBody)); err != nil {
		t.Fatalf("seed pool object: %v", err)
	}
	s.rebuildAptSnapshot(t.Context())

	code, body := mirrorGet(t, s, "/apt/dists/local/main/binary-amd64/Packages")
	if code != http.StatusOK {
		t.Fatalf("generated Packages = %d, want 200", code)
	}
	if strings.Contains(string(body), "Filename: "+fallbackDeb) {
		t.Errorf("a digest-less pool match was published on a mirroring instance:\n%s", body)
	}
}

// TestPoolCacheHitCountsAsARequest is the deployment shape discovery was built
// for: point a clean host at bodega, let it install, read back what it reached
// for. Recording only misses made the second run report almost nothing —
// request_count described how badly the cache was working and last_client named
// whoever missed first, which is close to inverted for anything ranking by
// demand (#127).
func TestPoolCacheHitCountsAsARequest(t *testing.T) {
	archive := newFixtureArchive(t, map[string]string{fixtureDeb: fixtureDebBody})
	s := mirrorServer(t, archive)

	if code, _ := mirrorGet(t, s, "/apt/"+fixtureDeb); code != http.StatusOK {
		t.Fatal("pool fetch failed")
	}
	waitForAptRows(t, s, audit.DecisionNoPolicy, 1)

	for range 2 {
		if code, _ := mirrorGet(t, s, "/apt/"+fixtureDeb); code != http.StatusOK {
			t.Fatal("cached pool fetch failed")
		}
	}
	if got := archive.count(fixtureDeb); got != 1 {
		t.Fatalf("upstream GETs = %d, want 1 — the second and third requests must be hits", got)
	}

	row := waitForPoolRow(t, s, "nginx", 3)
	if row.PatternHint != "127.0.0.1" || row.Host != "127.0.0.1" {
		t.Errorf("hint/host = %q/%q, want the archive host on the hit rows too — a hit must land on the miss's row, not beside it",
			row.PatternHint, row.Host)
	}
	if row.UpstreamURL == "" {
		t.Error("upstream_url was blanked by a hit; promote needs a fetchable URL")
	}
}

// waitForPoolRow polls for one pool row's request_count to reach want, and
// fails if the package ever occupies more than one row.
func waitForPoolRow(t *testing.T, s *Server, pkgName string, want int64) audit.DiscoveryRow {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	var last audit.DiscoveryRow
	for time.Now().Before(deadline) {
		rows, err := s.auditDB.ListDiscovery(t.Context(), audit.DiscoveryFilter{})
		if err != nil {
			t.Fatalf("list discovery: %v", err)
		}
		var matched []audit.DiscoveryRow
		for _, row := range rows {
			if row.PkgName == pkgName {
				matched = append(matched, row)
			}
		}
		if len(matched) > 1 {
			t.Fatalf("%q occupies %d rows, want 1 (%+v)", pkgName, len(matched), matched)
		}
		if len(matched) == 1 {
			last = matched[0]
			if last.RequestCount >= want {
				return last
			}
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("request_count for %q = %d after 3s, want %d", pkgName, last.RequestCount, want)
	return last
}

// TestByHashRowNamesNoDigest bounds the discovery package name for a by-hash
// entry. The raw path is ~100 characters naming no package, and
// `bodega discover show apt <host>` sizes the PACKAGE column to the longest
// value — so six by-hash rows from one `apt install` push UPSTREAM URL off the
// terminal and make the pool rows beside them unreadable. The digest stays on
// the row, in the URL (#173).
func TestByHashRowNamesNoDigest(t *testing.T) {
	kr, err := aptsign.Generate("fixture archive", "archive@fixture.invalid", aptsign.KeyEd25519)
	if err != nil {
		t.Fatalf("generate fixture key: %v", err)
	}
	packages := fixturePackages(fixtureDeb, fixtureDebBody)
	objects := fixtureDists(t, kr, packages)
	archive := newFixtureArchive(t, objects)
	s := mirrorServer(t, archive)

	sum := sha256.Sum256([]byte(packages))
	digest := hex.EncodeToString(sum[:])
	byHash := "main/binary-amd64/by-hash/SHA256/" + digest

	if code, _ := mirrorGet(t, s, "/apt/dists/"+mirroredCodename+"/"+byHash); code != http.StatusOK {
		t.Fatal("by-hash fetch failed")
	}

	rows := waitForAptRows(t, s, audit.DecisionNoPolicy, 1)
	var found bool
	for _, row := range rows {
		if strings.Contains(row.PkgName, digest) {
			t.Errorf("pkg_name = %q, want no digest — it is already in the upstream URL", row.PkgName)
		}
		if row.PkgName == mirroredCodename+"/by-hash" {
			found = true
			if !strings.Contains(row.UpstreamURL, digest) {
				t.Errorf("upstream_url = %q, want the digest still recoverable", row.UpstreamURL)
			}
		}
	}
	if !found {
		t.Errorf("no row named %q: %+v", mirroredCodename+"/by-hash", rows)
	}
}

// BenchmarkCachedPoolRequest measures what recording a hit costs the path that
// serves every .deb in a warm fleet. Run it as:
//
//	go test ./internal/server -run '^$' -bench BenchmarkCachedPoolRequest -benchtime 2000x
//
// The write itself is a send on a buffered channel; the addition on top of it
// is one policy verdict, which is a read-through cache with a 30s TTL, plus
// SuggestPattern. The numbers are in the PR.
func BenchmarkCachedPoolRequest(b *testing.B) {
	for _, mode := range []string{"", "observe"} {
		name := "discover_off"
		if mode != "" {
			name = "discover_" + mode
		}
		b.Run(name, func(b *testing.B) {
			archive := newFixtureArchive(b, map[string]string{fixtureDeb: fixtureDebBody})
			s := mirrorServer(b, archive)
			s.discoverMode = mode
			h := s.Handler()

			// Warm the cache: the first request is the miss, everything the
			// benchmark measures is a hit.
			warm := httptest.NewRecorder()
			h.ServeHTTP(warm, httptest.NewRequest(http.MethodGet, "/apt/"+fixtureDeb, nil))
			if warm.Code != http.StatusOK {
				b.Fatalf("warm request = %d, want 200", warm.Code)
			}

			b.ResetTimer()
			for range b.N {
				rec := httptest.NewRecorder()
				h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/apt/"+fixtureDeb, nil))
				if rec.Code != http.StatusOK {
					b.Fatalf("request = %d, want 200", rec.Code)
				}
			}
			b.StopTimer()
			if dropped := s.discovery.dropped.Load(); dropped > 0 {
				b.Logf("discovery rows dropped: %d of %d requests", dropped, b.N)
			}
		})
	}
}

// A mirrored .deb has to land in the checksum table under its own type and
// name. Two things read that: aptMirroredPoolKeys, which asks the pkg_type
// column which pool objects came from an upstream, and `bodega pkg checksum clear
// apt <name>`, the only way out of a stale digest when an archive republishes
// bytes under a version it already served. Both matched nothing while the row
// was written by a parser that read request paths.
func TestMirroredPoolFetchIsCheckSummedUnderItsPackage(t *testing.T) {
	kr, err := aptsign.Generate("fixture archive", "archive@fixture.invalid", aptsign.KeyEd25519)
	if err != nil {
		t.Fatalf("generate fixture key: %v", err)
	}
	objects := fixtureDists(t, kr, fixturePackages(fixtureDeb, fixtureDebBody))
	objects[fixtureDeb] = fixtureDebBody
	archive := newFixtureArchive(t, objects)
	s := mirrorServer(t, archive)

	if code, _ := mirrorGet(t, s, "/apt/"+fixtureDeb); code != http.StatusOK {
		t.Fatalf("pool fetch = %d, want 200", code)
	}

	ctx := t.Context()
	rows, err := s.auditDB.ListChecksums(ctx, manifest.TypeApt, "")
	if err != nil {
		t.Fatalf("list apt checksums: %v", err)
	}
	if len(rows) != 1 {
		t.Fatalf("apt checksum rows = %d, want 1 — the mirrored .deb is not filed under its type (%+v)", len(rows), rows)
	}
	row := rows[0]
	if row.ObjectKey != manifest.AptKey(fixtureDeb) {
		t.Errorf("object_key = %q, want %q", row.ObjectKey, manifest.AptKey(fixtureDeb))
	}
	if row.PkgName != "nginx" || row.PkgVersion != "1.24.0-2ubuntu7.1" {
		t.Errorf("identity = %q/%q, want nginx/1.24.0-2ubuntu7.1", row.PkgName, row.PkgVersion)
	}
	if row.Source != "computed" {
		t.Errorf("source = %q, want computed — aptMirroredPoolKeys filters on it", row.Source)
	}

	// The recovery command's query, against the row the fetch just wrote.
	cleared, _, err := s.auditDB.ClearChecksumsByPackage(ctx, manifest.TypeApt, "nginx")
	if err != nil {
		t.Fatalf("clear apt/nginx: %v", err)
	}
	if cleared != 1 {
		t.Errorf("cleared = %d, want 1 — clear reported success over a row it never matched", cleared)
	}
	left, err := s.auditDB.ListChecksums(ctx, manifest.TypeApt, "")
	if err != nil {
		t.Fatalf("re-list apt checksums: %v", err)
	}
	// The digest goes and the row stays: it is also the record that keeps this
	// object out of the index, and the .deb is still in pool/ (#225).
	if len(left) != 1 {
		t.Fatalf("apt checksum rows after clear = %d, want 1 — the mirrored-pool record went with the digest", len(left))
	}
	if left[0].Value != "" {
		t.Errorf("value after clear = %q, want empty — the stale digest survived the remedy", left[0].Value)
	}
	if left[0].Source != "computed" || left[0].ObjectKey != row.ObjectKey {
		t.Errorf("cleared row = %q/%q, want computed/%q — aptMirroredPoolKeys reads both", left[0].Source, left[0].ObjectKey, row.ObjectKey)
	}
}

// TestClearedChecksumKeepsTheMirroredDebOutOfTheIndex is #225, and the
// reproduction the follow-up carried: TestAuditFallbackEntryAdoptsMirroredDeb with
// the documented remedy run in the middle of it. `bodega pkg checksum clear apt
// nginx` used to delete the rows aptMirroredPoolKeys reads, and the cached
// upstream .deb stayed in pool/ under the exact filename the fallback entry
// resolves by, so the next rebuild published it with no SHA256.
//
// The assertion is on the generated Packages, not on the table: the table is
// the mechanism, and a fix that kept rows while losing the serve-path outcome
// would pass a table-level check.
func TestClearedChecksumKeepsTheMirroredDebOutOfTheIndex(t *testing.T) {
	upstreamBytes := "\x21<arch>\nbytes from ports.ubuntu.com, not from the build"
	archive := newFixtureArchive(t, map[string]string{fixtureDeb: upstreamBytes})
	s := mirrorServer(t, archive)

	if err := s.store.AddVersion(t.Context(), manifest.TypeApt, "nginx", manifest.VersionEntry{
		Version:    "1.24.0-2ubuntu7.1",
		SourceName: "nginx",
		Suites:     []string{"local"},
		Metadata:   map[string]string{"Architecture": "amd64"},
	}); err != nil {
		t.Fatalf("AddVersion: %v", err)
	}
	if code, _ := mirrorGet(t, s, "/apt/"+fixtureDeb); code != http.StatusOK {
		t.Fatalf("mirrored pool fetch failed")
	}

	// The operator chases a 502 and reaches for the documented remedy.
	if _, _, err := s.auditDB.ClearChecksumsByPackage(t.Context(), manifest.TypeApt, "nginx"); err != nil {
		t.Fatalf("clear apt/nginx: %v", err)
	}
	s.aptPool.Store(nil)
	s.rebuildAptSnapshot(t.Context())

	code, body := mirrorGet(t, s, "/apt/dists/local/main/binary-amd64/Packages")
	if code != http.StatusOK {
		t.Fatalf("generated Packages = %d, want 200", code)
	}
	if strings.Contains(string(body), "Filename: "+fixtureDeb) {
		t.Errorf("clearing the checksum republished the cached upstream artifact:\n%s", body)
	}
	if strings.Contains(string(body), "Package: nginx") && !strings.Contains(string(body), "SHA256:") {
		t.Errorf("nginx published with no digest after the clear:\n%s", body)
	}
}

// The case clear is documented for, on the type where the row now survives it:
// an upstream republishes different bytes under a version it already served,
// every fetch answers 502, and clearing the digest is the way out. The row
// staying behind must not turn that remedy into a permanent 502 — a blank value
// takes the first-fetch path and stores what the next fetch computed.
func TestClearedChecksumLetsRepublishedBytesThrough(t *testing.T) {
	archive := newFixtureArchive(t, map[string]string{fixtureDeb: fixtureDebBody})
	s := mirrorServer(t, archive)

	if code, _ := mirrorGet(t, s, "/apt/"+fixtureDeb); code != http.StatusOK {
		t.Fatalf("first pool fetch failed")
	}

	// The archive republishes, and the cached object is dropped so the next
	// request goes upstream rather than being served from the pool.
	republished := "\x21<arch>\nrepublished under the same version"
	archive.setObject(fixtureDeb, republished)
	if err := s.typeStore(manifest.TypeApt).Delete(t.Context(), manifest.AptKey(fixtureDeb)); err != nil {
		t.Fatalf("drop cached object: %v", err)
	}
	code, body := mirrorGet(t, s, "/apt/"+fixtureDeb)
	if code != http.StatusBadGateway {
		t.Fatalf("republished fetch = %d, want 502 — the stored digest did not catch the change", code)
	}
	inc := bodyIncident(t, string(body), checkChecksum)
	rows, err := s.auditDB.Query(t.Context(), audit.Filter{EventType: audit.EventCache})
	if err != nil {
		t.Fatalf("query: %v", err)
	}
	matched := false
	for _, row := range rows {
		matched = matched || (row.Status == audit.CacheChecksumMismatch && strings.Contains(row.Details, `"incident":"`+inc+`"`))
	}
	if !matched {
		t.Errorf("no checksum_mismatch row carries the refusal's incident %s: %+v", inc, rows)
	}
	if strings.Contains(string(body), manifest.AptKey(fixtureDeb)) {
		t.Errorf("the refusal names the storage key: %s", body)
	}

	if _, _, err := s.auditDB.ClearChecksumsByPackage(t.Context(), manifest.TypeApt, "nginx"); err != nil {
		t.Fatalf("clear apt/nginx: %v", err)
	}
	if code, _ := mirrorGet(t, s, "/apt/"+fixtureDeb); code != http.StatusOK {
		t.Fatalf("fetch after clear = %d, want 200 — the remedy no longer clears the mismatch", code)
	}

	stored, err := s.auditDB.GetChecksum(t.Context(), manifest.AptKey(fixtureDeb))
	if err != nil {
		t.Fatalf("GetChecksum: %v", err)
	}
	if stored == nil || stored.Value != fmt.Sprintf("%x", sha256.Sum256([]byte(republished))) {
		t.Errorf("stored digest = %+v, want the republished bytes' — the next fetch recorded nothing to verify against", stored)
	}
	if stored != nil && stored.Source != "computed" {
		t.Errorf("source after re-store = %q, want computed — the mirrored-pool exclusion filters on it", stored.Source)
	}
}

// B75 R6: four mirrored codenames printed four stanzas, and an operator pasting
// the banner into /etc/apt/sources.list.d/bodega.sources gets four sources
// entries where apt wants one. The generated half already collapses its suites
// onto one Suites: line.
func TestBannerCollapsesMirroredCodenamesOntoOneStanza(t *testing.T) {
	s := mirrorServer(t)
	s.cfg.PublicURL = "https://bodega.example.com"
	s.cfg.AptUpstreams = map[string][]config.AptUpstream{
		"resolute":          {{URL: "https://archive.ubuntu.com/ubuntu"}},
		"resolute-updates":  {{URL: "https://archive.ubuntu.com/ubuntu"}},
		"resolute-security": {{URL: "https://security.ubuntu.com/ubuntu"}},
	}

	banner := s.aptSourcesBanner()
	if got := strings.Count(banner, "Suites: resolute"); got != 1 {
		t.Errorf("banner carries %d mirrored stanzas, want 1:\n%s", got, banner)
	}
	if !strings.Contains(banner, "Suites: resolute resolute-security resolute-updates") {
		t.Errorf("the mirrored codenames are not on one Suites: line:\n%s", banner)
	}
	if !strings.Contains(banner, "Components: "+aptsources.MirroredComponents) {
		t.Errorf("banner names components the codename does not serve:\n%s", banner)
	}
}

// Two codenames whose archives publish different component sets cannot share a
// stanza: a stanza carries one Components: line, and apt would request a path
// one of them 404s.
func TestBannerSplitsMirroredCodenamesByComponentSet(t *testing.T) {
	s := mirrorServer(t)
	s.cfg.PublicURL = "https://bodega.example.com"
	s.cfg.AptUpstreams = map[string][]config.AptUpstream{
		"bookworm": {{URL: "https://deb.debian.org/debian", Components: []string{"main", "contrib", "non-free"}}},
		"noble":    {{URL: "https://archive.ubuntu.com/ubuntu", Components: []string{"main", "universe"}}},
	}

	banner := s.aptSourcesBanner()
	if !strings.Contains(banner, "Suites: bookworm\n") || !strings.Contains(banner, "Components: main contrib non-free") {
		t.Errorf("the Debian codename lost its own component set:\n%s", banner)
	}
	if !strings.Contains(banner, "Suites: noble\n") || !strings.Contains(banner, "Components: main universe") {
		t.Errorf("the Ubuntu codename lost its own component set:\n%s", banner)
	}
}

// A codename declaring no components renders MirroredComponents, and one
// declaring exactly those four renders the same line. Grouping on the
// configured spelling put them in two stanzas apt cannot tell apart, and
// reordering one explicit set split it from its own twin.
func TestBannerGroupsMirroredCodenamesOnTheEffectiveComponentSet(t *testing.T) {
	s := mirrorServer(t)
	s.cfg.PublicURL = "https://bodega.example.com"
	s.cfg.AptUpstreams = map[string][]config.AptUpstream{
		"resolute":          {{URL: "https://archive.ubuntu.com/ubuntu"}},
		"resolute-updates":  {{URL: "https://archive.ubuntu.com/ubuntu", Components: []string{"main", "restricted", "universe", "multiverse"}}},
		"resolute-security": {{URL: "https://security.ubuntu.com/ubuntu", Components: []string{"multiverse", "universe", "restricted", "main"}}},
	}

	banner := s.aptSourcesBanner()
	if got := strings.Count(banner, "Components: "+aptsources.MirroredComponents); got != 1 {
		t.Errorf("banner carries %d stanzas with the same Components: line, want 1:\n%s", got, banner)
	}
	if !strings.Contains(banner, "Suites: resolute resolute-security resolute-updates") {
		t.Errorf("equivalent component sets did not share a Suites: line:\n%s", banner)
	}
}

// A codename bodega rewrites prints its components as the upstream Release
// lists them, not as the config does, and names bodega's keyring. The e2e
// harness compares that line as a set for this reason.
func TestBannerPrintsARewrittenGroupInTheReleaseOrder(t *testing.T) {
	s, archive := aptProfileServer(t)
	aptProfileAddUniverse(t, archive)
	s.cfg.AptUpstreams[mirroredCodename][0].Components = []string{"universe", "main"}
	hideMirrored(t, s, "htop", hiddenHtopVersion)
	if !s.aptMirrorRewritten(mirroredCodename) {
		t.Fatalf("the hide did not rewrite %s", mirroredCodename)
	}

	banner := s.aptSourcesBanner()
	var stanza string
	for _, block := range strings.Split(banner, "\n\n") {
		if strings.Contains(block, "Suites: "+mirroredCodename+"\n") {
			stanza = block
		}
	}
	if stanza == "" {
		t.Fatalf("the banner has no stanza for %s:\n%s", mirroredCodename, banner)
	}
	if !strings.Contains(stanza, "Components: main universe\n") {
		t.Errorf("the rewritten stanza does not name the Release's main universe:\n%s", stanza)
	}
	if !strings.Contains(stanza, "Signed-By: "+aptsources.ClientKeyringPath) {
		t.Errorf("the rewritten stanza does not name bodega's keyring:\n%s", stanza)
	}
}

const (
	// debianSSLDevDeb is the path the B176 report names; debianSecuritySSLDevDeb
	// is the one debian-security serves the same build under, a level deeper.
	debianSSLDevDeb         = "pool/main/o/openssl/libssl-dev_3.5.7-1~deb13u3_amd64.deb"
	debianSecuritySSLDevDeb = "pool/updates/main/o/openssl/libssl-dev_3.5.7-1~deb13u3_amd64.deb"
	debianSSLDevBody        = "\x21<arch>\nlibssl-dev bytes"
)

// debianMirrorServer mirrors two archives the way a Debian host's sources
// do, deb.debian.org/debian for trixie and security.debian.org/debian-security
// for trixie-security, with the .deb at debPath on the one that serves it.
func debianMirrorServer(t *testing.T, debPath string, onSecurity bool) (*Server, *fixtureArchive) {
	t.Helper()
	archive := newFixtureArchive(t, map[string]string{})
	security := newFixtureArchive(t, map[string]string{})
	serving := archive
	if onSecurity {
		serving = security
	}
	serving.setObject(debPath, debianSSLDevBody)
	s := mirrorServer(t, archive, security)
	s.cfg.AptUpstreams = map[string][]config.AptUpstream{
		"trixie":          {{URL: archive.URL()}},
		"trixie-security": {{URL: security.URL()}},
	}
	return s, serving
}

// restartedServer is a second Server over s's config, object store and audit
// database: the cache holds what s fetched, and nothing in memory says which
// archive it came from. The audit queue is drained first, as a clean stop does:
// s2 names that archive from the cache origin row, and records no discovery row
// for a hit without it.
func restartedServer(t *testing.T, s *Server) *Server {
	t.Helper()
	s.drainAuditQueue()
	s2 := newServer(s.cfg, s.store, s.stores, "127.0.0.1:0", slog.New(slog.NewTextHandler(io.Discard, nil)))
	s2.cache = s.cache
	ctx, cancel := context.WithCancel(context.Background())
	go s2.discovery.Start(ctx)
	t.Cleanup(func() {
		cancel()
		_ = s2.auditDB.Close()
	})
	return s2
}

// requireNoPoolRow fails if any discovery row carries name, which is what a
// row keyed on the binary instead of the source would.
func requireNoPoolRow(t *testing.T, s *Server, name string) {
	t.Helper()
	rows, err := s.auditDB.ListDiscovery(t.Context(), audit.DiscoveryFilter{})
	if err != nil {
		t.Fatalf("list discovery: %v", err)
	}
	for _, row := range rows {
		if row.PkgName == name {
			t.Errorf("discovery row named %q, the binary: a profile learned from it matches nothing (%+v)", name, row)
		}
	}
}

// B176. Profile membership and the pool gate close over the source package,
// so a discovery row naming the binary proposes a profile entry that matches
// nothing; on Debian that is most libraries. Both layouts are covered because
// debian-security's pool sits under pool/updates/, which is where the nightly's
// libssl-dev came from.
func TestDebianPoolDiscoveryRowsNameTheSource(t *testing.T) {
	for _, tc := range []struct {
		name       string
		debPath    string
		onSecurity bool
	}{
		{"archive", debianSSLDevDeb, false},
		{"security", debianSecuritySSLDevDeb, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, serving := debianMirrorServer(t, tc.debPath, tc.onSecurity)

			if code, body := mirrorGet(t, s, "/apt/"+tc.debPath); code != http.StatusOK || string(body) != debianSSLDevBody {
				t.Fatalf("pool miss = %d body %q, want 200 and the archive's bytes", code, body)
			}
			row := waitForPoolRow(t, s, "openssl", 1)
			if row.PkgVersion != "3.5.7-1~deb13u3" {
				t.Errorf("pkg_version = %q, want the .deb's own", row.PkgVersion)
			}
			if row.UpstreamURL != serving.URL()+"/"+tc.debPath {
				t.Errorf("upstream_url = %q, want the archive that served it", row.UpstreamURL)
			}

			s2 := restartedServer(t, s)
			if code, _ := mirrorGet(t, s2, "/apt/"+tc.debPath); code != http.StatusOK {
				t.Fatalf("pool hit on a restarted server = %d, want 200", code)
			}
			if got := serving.count(tc.debPath); got != 1 {
				t.Fatalf("upstream GETs = %d, want 1: the second request has to be a cache hit", got)
			}
			waitForPoolRow(t, s2, "openssl", 2)
			requireNoPoolRow(t, s2, "libssl-dev")

			// The audit trail records the file a client fetched.
			rows := cacheRows(t, s2)
			if len(rows) == 0 {
				t.Fatal("no cache rows in the audit trail")
			}
			for _, ev := range rows {
				if ev.PkgName != "libssl-dev" {
					t.Errorf("audit %s row pkg_name = %q, want the binary libssl-dev", ev.Status, ev.PkgName)
				}
			}
		})
	}
}

// B176's refusal half: the denied row a profile writes, and the hint it
// carries, name what `bodega profile add` has to list for the gate to pass.
func TestDebianPoolRefusalProposesTheSource(t *testing.T) {
	for _, tc := range []struct {
		name       string
		debPath    string
		onSecurity bool
	}{
		{"archive", debianSSLDevDeb, false},
		{"security", debianSecuritySSLDevDeb, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, serving := debianMirrorServer(t, tc.debPath, tc.onSecurity)
			f := bindProfile(t, s, "web", "web-host",
				[]audit.ProfileTypeRule{closedRule(manifest.TypeApt, audit.VersionFloating, audit.ExpansionBlock)},
				[]audit.ProfileEntry{{Type: manifest.TypeApt, Name: "curl"}})

			if code, body := f.get(t, "/apt/"+tc.debPath); code != http.StatusForbidden {
				t.Fatalf("pool fetch outside the profile = %d, want 403:\n%s", code, body)
			}
			if got := serving.count(tc.debPath); got != 0 {
				t.Errorf("upstream GETs = %d, want 0", got)
			}
			rows := waitForAptRows(t, s, audit.DecisionDenied, 1)
			if len(rows) != 1 || rows[0].PkgName != "openssl" {
				t.Fatalf("denied rows = %+v, want one named openssl", rows)
			}
			if want := "bodega profile add web apt openssl"; rows[0].PatternHint != want {
				t.Errorf("hint = %q, want %q", rows[0].PatternHint, want)
			}

			// Listing what the hint proposed is what admits the fetch.
			f = bindProfile(t, s, "web2", "web2-host",
				[]audit.ProfileTypeRule{closedRule(manifest.TypeApt, audit.VersionFloating, audit.ExpansionBlock)},
				[]audit.ProfileEntry{{Type: manifest.TypeApt, Name: "openssl"}})
			if code, body := f.get(t, "/apt/"+tc.debPath); code != http.StatusOK {
				t.Fatalf("pool fetch after listing openssl = %d, want 200:\n%s", code, body)
			}
		})
	}
}

// A generated suite lays its pool out under the binary name, so the path's
// segment four is the binary and the row keeps it: libexpat1, not expat.
func TestGeneratedPoolRefusalKeepsTheBinaryName(t *testing.T) {
	s := generatedSuiteServer(t)
	const deb = "pool/main/l/libexpat1/libexpat1_2.7.1-2_amd64.deb"
	body := "\x21<arch>\nlibexpat1 bytes"
	sum := sha256.Sum256([]byte(body))
	if err := s.store.AddVersion(t.Context(), manifest.TypeApt, "libexpat1", manifest.VersionEntry{
		Version:       "2.7.1-2",
		SourceName:    "libexpat1",
		SourcePackage: "expat",
		ArtifactSize:  int64(len(body)),
		Metadata: map[string]string{
			"Architecture": "amd64",
			"_pool_path":   deb,
			"_sha256":      hex.EncodeToString(sum[:]),
		},
	}); err != nil {
		t.Fatalf("add libexpat1: %v", err)
	}
	pool, ok := s.stores.ForType(manifest.TypeApt).(*storage.Memory)
	if !ok {
		t.Fatal("the apt object store is not the in-memory one")
	}
	pool.Seed(manifest.AptKey(deb), body)
	if err := s.store.SaveIndex(t.Context()); err != nil {
		t.Fatalf("save index: %v", err)
	}
	f := generatedSuiteBind(t, s, "web", "curl")

	if code, out := f.get(t, "/apt/"+deb); code != http.StatusForbidden {
		t.Fatalf("pool fetch outside the profile = %d, want 403:\n%s", code, out)
	}
	rows := waitForAptRows(t, s, audit.DecisionDenied, 1)
	if len(rows) != 1 || rows[0].PkgName != "libexpat1" {
		t.Fatalf("denied rows = %+v, want one named libexpat1", rows)
	}
	if want := "bodega profile add web apt libexpat1"; rows[0].PatternHint != want {
		t.Errorf("hint = %q, want %q", rows[0].PatternHint, want)
	}
}

// The age gate on mirrored apt dates a source version by the Release of the
// first index bodega read that lists it. These fixtures publish php8.5-fpm
// builds under the fixture codename, one index at a time.
const (
	ageDebOld    = "pool/universe/p/php8.5/php8.5-fpm_8.5.4-0ubuntu1_amd64.deb"
	ageDebNew    = "pool/universe/p/php8.5/php8.5-fpm_8.5.4-0ubuntu2_amd64.deb"
	ageDebSeed   = "pool/universe/p/php8.5/php8.5-fpm_8.5.3-0ubuntu1_amd64.deb"
	ageDebLatest = "pool/universe/p/php8.5/php8.5-fpm_8.5.4-0ubuntu3_amd64.deb"
)

func ageDeb(pool, version string) mirrorOSVDeb {
	return mirrorOSVDeb{pool, "php8.5-fpm", "php8.5", version, "deb " + version}
}

// publishAptIndex has the archive serve one index for the fixture codename,
// its Release dated generated, and has bodega read it as its next rebuild
// would: the cached Release and Packages and the pool index are dropped first.
func publishAptIndex(t *testing.T, s *Server, archive *fixtureArchive, generated time.Time, debs ...mirrorOSVDeb) {
	t.Helper()
	for rel, body := range mirrorOSVDists(mirroredCodename, debs...) {
		if strings.HasSuffix(rel, "/Release") {
			body = strings.Replace(body, "Codename: ", "Date: "+generated.UTC().Format(time.RFC1123)+"\nCodename: ", 1)
		}
		archive.setObject(rel, body)
	}
	s.aptUpstreamIdx.Clear()
	s.aptPoolIdx.cache("").mu.Lock()
	s.aptPoolIdx.cache("").idx = nil
	s.aptPoolIdx.cache("").mu.Unlock()
	if idx := s.buildAptPoolIndex(t.Context(), s.cfg.MirroredAptCodenames()); len(idx.failed) > 0 {
		t.Fatalf("read the fixture index: %v", idx.failed)
	}
}

func ageMirrorServer(t *testing.T) (*Server, *fixtureArchive) {
	t.Helper()
	archive := newFixtureArchive(t, map[string]string{})
	return mirrorServer(t, archive), archive
}

func aptDateOf(t *testing.T, s *Server, version string) audit.AptVersionDate {
	t.Helper()
	d, ok, err := s.auditDB.GetAptVersionDate(t.Context(), s.aptArchiveCodenames(""), "php8.5", version)
	if err != nil || !ok {
		t.Fatalf("no date recorded for php8.5 %s (ok=%v, err=%v)", version, ok, err)
	}
	return d
}

func setAptAge(t *testing.T, s *Server, action string) {
	t.Helper()
	if err := s.auditDB.SetAgePolicy(t.Context(), audit.AgePolicy{Ecosystem: manifest.TypeApt,
		MinAgeSeconds: int64((7 * 24 * time.Hour).Seconds()), Action: action}); err != nil {
		t.Fatalf("set age policy: %v", err)
	}
}

// ageChecksFor is the age entry of every admission row for php8.5-fpm@version.
func ageChecksFor(t *testing.T, s *Server, version string) []audit.AdmissionCheck {
	t.Helper()
	rows, err := s.auditDB.Admissions(t.Context(), audit.AdmissionFilter{PkgType: manifest.TypeApt, PkgName: "php8.5-fpm", PkgVersion: version})
	if err != nil {
		t.Fatalf("Admissions: %v", err)
	}
	var out []audit.AdmissionCheck
	for _, r := range rows {
		for _, c := range r.Checks {
			if c.Check == audit.CheckAge {
				out = append(out, c)
			}
		}
	}
	return out
}

func lastAgeCheck(t *testing.T, s *Server, version string) audit.AdmissionCheck {
	t.Helper()
	checks := ageChecksFor(t, s, version)
	if len(checks) == 0 {
		t.Fatalf("no admission row for php8.5-fpm@%s carries an age check", version)
	}
	return checks[len(checks)-1]
}

// TestAptVersionDatesKeepTheFirstIndexThatListedThem is F112 requirement 1.
func TestAptVersionDatesKeepTheFirstIndexThatListedThem(t *testing.T) {
	s, archive := ageMirrorServer(t)
	first := time.Date(2026, 11, 1, 6, 0, 0, 0, time.UTC)
	second := time.Date(2026, 11, 8, 6, 0, 0, 0, time.UTC)

	publishAptIndex(t, s, archive, first, ageDeb(ageDebSeed, "8.5.3-0ubuntu1"), ageDeb(ageDebOld, "8.5.4-0ubuntu1"))
	publishAptIndex(t, s, archive, second, ageDeb(ageDebOld, "8.5.4-0ubuntu1"), ageDeb(ageDebNew, "8.5.4-0ubuntu2"))

	if d := aptDateOf(t, s, "8.5.3-0ubuntu1"); d.DatedBy != audit.AptDatedByPredates || d.Codename != mirroredCodename {
		t.Errorf("a version only the first index listed = %+v, want predating %s", d, mirroredCodename)
	}
	if d := aptDateOf(t, s, "8.5.4-0ubuntu1"); d.DatedBy != audit.AptDatedByPredates || !d.PublishedAt.IsZero() {
		t.Errorf("a version both indexes listed = %+v, want the first index's record kept: predating, not dated by the second Release", d)
	}
	if d := aptDateOf(t, s, "8.5.4-0ubuntu2"); d.DatedBy != audit.AptDatedByRelease || !d.PublishedAt.Equal(second) {
		t.Errorf("a version new in the second index = %+v, want dated by the second Release's Date: %s", d, second)
	}

	// The records are the audit database's, not the pool index's: a third
	// index dropping a version and a restarted server both leave them alone.
	publishAptIndex(t, s, archive, second.Add(24*time.Hour), ageDeb(ageDebNew, "8.5.4-0ubuntu2"))
	reopened, err := audit.Open(s.cfg.AuditDB)
	if err != nil {
		t.Fatalf("reopen the audit db: %v", err)
	}
	defer reopened.Close()
	if d, ok, err := reopened.GetAptVersionDate(t.Context(), s.aptArchiveCodenames(""), "php8.5", "8.5.4-0ubuntu2"); err != nil || !ok || !d.PublishedAt.Equal(second) {
		t.Errorf("after a third index and a reopen = %+v ok=%v err=%v, want the second Release's date", d, ok, err)
	}
	if _, ok, _ := reopened.GetAptVersionDate(t.Context(), s.aptArchiveCodenames(""), "php8.5", "8.5.3-0ubuntu1"); !ok {
		t.Error("a version the latest index no longer lists lost its record")
	}
}

// TestAptMirrorAgeBlockRefusesTheNewVersionAndServesTheOld is F112
// requirement 2, through the pool route.
func TestAptMirrorAgeBlockRefusesTheNewVersionAndServesTheOld(t *testing.T) {
	s, archive := ageMirrorServer(t)
	setAptAge(t, s, policy.ActionBlock)
	now := time.Now().UTC().Truncate(time.Second)
	old, fresh := now.Add(-30*24*time.Hour), now.Add(-time.Hour)

	publishAptIndex(t, s, archive, old.Add(-24*time.Hour), ageDeb(ageDebSeed, "8.5.3-0ubuntu1"))
	publishAptIndex(t, s, archive, old, ageDeb(ageDebOld, "8.5.4-0ubuntu1"))
	publishAptIndex(t, s, archive, fresh, ageDeb(ageDebSeed, "8.5.3-0ubuntu1"), ageDeb(ageDebOld, "8.5.4-0ubuntu1"), ageDeb(ageDebNew, "8.5.4-0ubuntu2"))
	archive.setObject(ageDebLatest, "unlisted deb")

	code, body := mirrorOSVGet(t, s, ageDebNew)
	if code != http.StatusForbidden || !strings.Contains(body, "age") {
		t.Fatalf("a version an hour old under 7d block = %d %q, want a 403 age refusal", code, body)
	}
	if archive.count(ageDebNew) != 0 {
		t.Error("the refused .deb was fetched from the archive")
	}
	wantNew := "dated by the Release of " + mirroredCodename + " generated " + fresh.Format(time.RFC3339)
	if c := lastAgeCheck(t, s, "8.5.4-0ubuntu2"); c.Status != audit.CheckBlock || !strings.HasSuffix(c.Detail, wantNew) {
		t.Errorf("age check = %+v, want a block ending %q", c, wantNew)
	}

	if code, body := mirrorOSVGet(t, s, ageDebOld); code != http.StatusOK || body != "deb 8.5.4-0ubuntu1" {
		t.Fatalf("a version 30 days old = %d %q, want 200 and the archive's bytes", code, body)
	}
	wantOld := "dated by the Release of " + mirroredCodename + " generated " + old.Format(time.RFC3339)
	if c := lastAgeCheck(t, s, "8.5.4-0ubuntu1"); c.Status != audit.CheckPass || !strings.HasSuffix(c.Detail, wantOld) {
		t.Errorf("age check = %+v, want a pass ending %q", c, wantOld)
	}

	if code, _ := mirrorOSVGet(t, s, ageDebSeed); code != http.StatusOK {
		t.Fatalf("a version the first index listed = %d, want 200", code)
	}
	if c := lastAgeCheck(t, s, "8.5.3-0ubuntu1"); c.Status != audit.CheckPass || !strings.HasSuffix(c.Detail, "listed before bodega first read "+mirroredCodename) {
		t.Errorf("age check = %+v, want a pass naming the first read", c)
	}

	// No paragraph lists it, so no record dates it: served, never warn or block.
	if code, _ := mirrorOSVGet(t, s, ageDebLatest); code != http.StatusOK {
		t.Fatalf("an undated version = %d, want 200", code)
	}
	if c := lastAgeCheck(t, s, "8.5.4-0ubuntu3"); c.Status != audit.CheckNotEvaluated || !strings.Contains(c.Detail, "no Packages paragraph") {
		t.Errorf("age check = %+v, want not evaluated with the reason", c)
	}
}

// TestAptMirrorAgeCachedDebTakesItsFillsVerdict is F112 requirement 3: the
// hit does not re-judge the version. It does read the index, for B196: a
// cached .deb is served only while its pin agrees with the paragraph naming it.
func TestAptMirrorAgeCachedDebTakesItsFillsVerdict(t *testing.T) {
	s, archive := ageMirrorServer(t)
	setAptAge(t, s, policy.ActionWarn)
	now := time.Now().UTC().Truncate(time.Second)
	publishAptIndex(t, s, archive, now.Add(-48*time.Hour), ageDeb(ageDebSeed, "8.5.3-0ubuntu1"))
	publishAptIndex(t, s, archive, now.Add(-time.Hour), ageDeb(ageDebNew, "8.5.4-0ubuntu2"))

	if code, _ := mirrorOSVGet(t, s, ageDebNew); code != http.StatusOK {
		t.Fatalf("a new version under warn = %d, want 200", code)
	}
	if c := lastAgeCheck(t, s, "8.5.4-0ubuntu2"); c.Status != audit.CheckWarn {
		t.Fatalf("the fill's age check = %+v, want warn", c)
	}

	setAptAge(t, s, policy.ActionBlock)
	s.aptUpstreamIdx.Clear()
	s.aptPoolIdx.cache("").mu.Lock()
	s.aptPoolIdx.cache("").idx = nil
	s.aptPoolIdx.cache("").mu.Unlock()
	checks := len(ageChecksFor(t, s, "8.5.4-0ubuntu2"))

	if code, body := mirrorOSVGet(t, s, ageDebNew); code != http.StatusOK || body != "deb 8.5.4-0ubuntu2" {
		t.Fatalf("the cached .deb = %d %q, want 200: its fill admitted it", code, body)
	}
	if got := len(ageChecksFor(t, s, "8.5.4-0ubuntu2")); got != checks {
		t.Errorf("age checks = %d after the hit, want %d: the hit re-judged the version", got, checks)
	}
	if archive.count(ageDebNew) != 1 {
		t.Errorf("the .deb was fetched %d times, want once", archive.count(ageDebNew))
	}
}

func TestReviewF112ProfileIndexReadsRecordVersionDates(t *testing.T) {
	s, archive := aptProfileServer(t)
	setAptAge(t, s, policy.ActionBlock)
	now := time.Now().UTC().Truncate(time.Second)
	publish := func(date time.Time, debs ...mirrorOSVDeb) {
		for rel, body := range mirrorOSVDists(mirroredCodename, debs...) {
			if strings.HasSuffix(rel, "/Release") {
				body = "Date: " + date.Format(time.RFC1123) + "\n" + body
			}
			archive.setObject(rel, body)
		}
		s.aptUpstreamIdx.Clear()
	}
	publish(now.Add(-30*24*time.Hour), ageDeb(ageDebSeed, "8.5.3-0ubuntu1"))
	f := aptProfileBind(t, s, "web", audit.ExpansionBlock, "php8.5")
	if archive.count("dists/fixture/universe/binary-amd64/Packages.gz") == 0 {
		t.Fatal("profile rebuild did not read the mirrored Packages")
	}
	if d, ok, err := s.auditDB.GetAptVersionDate(t.Context(), s.aptArchiveCodenames(""), "php8.5", "8.5.3-0ubuntu1"); err != nil || !ok || d.DatedBy != audit.AptDatedByPredates {
		t.Errorf("first profile read: record=%+v ok=%v err=%v; want a predating record", d, ok, err)
	}
	fresh := now.Add(-time.Hour)
	publish(fresh, ageDeb(ageDebSeed, "8.5.3-0ubuntu1"), ageDeb(ageDebNew, "8.5.4-0ubuntu2"))
	s.rebuildAptSnapshot(t.Context())
	if d, ok, err := s.auditDB.GetAptVersionDate(t.Context(), s.aptArchiveCodenames(""), "php8.5", "8.5.4-0ubuntu2"); err != nil || !ok || d.DatedBy != audit.AptDatedByRelease || !d.PublishedAt.Equal(fresh) {
		t.Errorf("second profile read: record=%+v ok=%v err=%v; want Release date %s", d, ok, err, fresh)
	}
	if code, body := f.get(t, "/apt/"+ageDebNew); code != http.StatusForbidden {
		t.Errorf("new version after two profile index reads = %d %q; want 403 under 7d block", code, body)
	}
}

func TestReviewF112MirroredDistsReadsRecordVersionDates(t *testing.T) {
	s, archive := ageMirrorServer(t)
	s.cache.MetadataTTL = time.Nanosecond
	setAptAge(t, s, policy.ActionBlock)
	now := time.Now().UTC().Truncate(time.Second)
	for i, version := range []string{"8.5.3-0ubuntu1", "8.5.4-0ubuntu2"} {
		pool := ageDebSeed
		if i == 1 {
			pool = ageDebNew
		}
		date := now.Add(-time.Duration(24-i*23) * time.Hour)
		for rel, body := range mirrorOSVDists(mirroredCodename, ageDeb(pool, version)) {
			if strings.HasSuffix(rel, "/Release") {
				body = "Date: " + date.Format(time.RFC1123) + "\n" + body
			}
			archive.setObject(rel, body)
		}
		for _, rest := range []string{"Release", "universe/binary-amd64/Packages.gz"} {
			if code, _ := mirrorGet(t, s, "/apt/dists/fixture/"+rest); code != http.StatusOK {
				t.Fatalf("read %s = %d; want 200", rest, code)
			}
		}
		d, ok, err := s.auditDB.GetAptVersionDate(t.Context(), s.aptArchiveCodenames(""), "php8.5", version)
		if err != nil || !ok {
			t.Errorf("mirrored dists read %d: date record ok=%v err=%v; want a record for %s", i+1, ok, err, version)
		} else if i == 0 && d.DatedBy != audit.AptDatedByPredates {
			t.Errorf("first read = %+v; want predating", d)
		} else if i == 1 && (d.DatedBy != audit.AptDatedByRelease || !d.PublishedAt.Equal(date)) {
			t.Errorf("second read = %+v; want Release date %s", d, date)
		}
	}
	if code, body := mirrorOSVGet(t, s, ageDebNew); code != http.StatusForbidden {
		t.Errorf("new version after two mirrored dists reads = %d %q; want 403 under 7d block", code, body)
	}
}

func TestReviewF112PartialReadDoesNotGrandfatherLaterVersion(t *testing.T) {
	s, archive := ageMirrorServer(t)
	setAptAge(t, s, policy.ActionBlock)
	now := time.Now().UTC().Truncate(time.Second)
	broken := "not a gzip file"
	sum := sha256.Sum256([]byte(broken))
	for rel, body := range mirrorOSVDists(mirroredCodename, ageDeb(ageDebSeed, "8.5.3-0ubuntu1")) {
		if strings.HasSuffix(rel, "/Release") {
			body = "Date: " + now.Add(-24*time.Hour).Format(time.RFC1123) + "\n" + body
			body = strings.Replace(body, "Components: universe", "Components: universe main", 1)
			body += fmt.Sprintf(" %x %d main/binary-amd64/Packages.gz\n", sum, len(broken))
		}
		archive.setObject(rel, body)
	}
	archive.setObject("dists/fixture/main/binary-amd64/Packages.gz", broken)
	idx := s.buildAptPoolIndex(t.Context(), s.cfg.MirroredAptCodenames())
	if len(idx.failed) == 0 {
		t.Fatal("fixture must fail after reading universe")
	}
	if d := aptDateOf(t, s, "8.5.3-0ubuntu1"); d.DatedBy != audit.AptDatedByPredates {
		t.Fatalf("first read's version = %+v; want predating", d)
	}
	fresh := now.Add(-time.Hour)
	publishAptIndex(t, s, archive, fresh, ageDeb(ageDebSeed, "8.5.3-0ubuntu1"), ageDeb(ageDebNew, "8.5.4-0ubuntu2"))
	if d := aptDateOf(t, s, "8.5.4-0ubuntu2"); d.DatedBy != audit.AptDatedByRelease || !d.PublishedAt.Equal(fresh) {
		t.Errorf("version added after the first read = %+v; want Release date %s", d, fresh)
	}
	if code, body := mirrorOSVGet(t, s, ageDebNew); code != http.StatusForbidden {
		t.Errorf("new version after partial first read = %d %q; want 403 under 7d block", code, body)
	}
}

func TestReviewF112RemovedVersionUsesPersistedDate(t *testing.T) {
	s, archive := ageMirrorServer(t)
	setAptAge(t, s, policy.ActionBlock)
	now := time.Now().UTC().Truncate(time.Second)
	publishAptIndex(t, s, archive, now.Add(-24*time.Hour), ageDeb(ageDebSeed, "8.5.3-0ubuntu1"))
	fresh := now.Add(-time.Hour)
	publishAptIndex(t, s, archive, fresh, ageDeb(ageDebNew, "8.5.4-0ubuntu2"))
	publishAptIndex(t, s, archive, now, ageDeb(ageDebLatest, "8.5.4-0ubuntu3"))
	if d := aptDateOf(t, s, "8.5.4-0ubuntu2"); d.DatedBy != audit.AptDatedByRelease || !d.PublishedAt.Equal(fresh) {
		t.Fatalf("fixture lost its known date: %+v", d)
	}
	if code, body := mirrorOSVGet(t, s, ageDebNew); code != http.StatusForbidden {
		t.Errorf("known young version removed from the latest index = %d %q; want 403 under 7d block", code, body)
	}
	if c := lastAgeCheck(t, s, "8.5.4-0ubuntu2"); c.Status != audit.CheckBlock {
		t.Errorf("persisted version's age check = %+v; want block", c)
	}
}

func TestReviewF112ByHashDatesTheIndexActuallyServed(t *testing.T) {
	s, archive := ageMirrorServer(t)
	setAptAge(t, s, policy.ActionBlock)
	now := time.Now().UTC().Truncate(time.Second)
	objects := mirrorOSVDists(mirroredCodename, ageDeb(ageDebSeed, "8.5.3-0ubuntu1"))
	oldBody := objects["dists/fixture/universe/binary-amd64/Packages.gz"]
	sum := sha256.Sum256([]byte(oldBody))
	byHash := fmt.Sprintf("dists/fixture/universe/binary-amd64/by-hash/SHA256/%x", sum)
	for rel, body := range objects {
		if strings.HasSuffix(rel, "/Release") {
			body = "Date: " + now.Add(-24*time.Hour).Format(time.RFC1123) + "\n" + body
		}
		archive.setObject(rel, body)
	}
	archive.setObject(byHash, oldBody)
	if code, _ := mirrorGet(t, s, "/apt/dists/fixture/Release"); code != http.StatusOK {
		t.Fatalf("first Release = %d", code)
	}
	// The archive rotates after apt fetched Release; by-hash still serves its index.
	for rel, body := range mirrorOSVDists(mirroredCodename, ageDeb(ageDebNew, "8.5.4-0ubuntu2")) {
		if strings.HasSuffix(rel, "/Release") {
			body = "Date: " + now.Add(-time.Hour).Format(time.RFC1123) + "\n" + body
		}
		archive.setObject(rel, body)
	}
	if code, body := mirrorGet(t, s, "/apt/"+byHash); code != http.StatusOK || string(body) != oldBody {
		t.Fatalf("by-hash = %d; want the old index's exact bytes", code)
	}
	if d, ok, err := s.auditDB.GetAptVersionDate(t.Context(), s.aptArchiveCodenames(""), "php8.5", "8.5.3-0ubuntu1"); err != nil || !ok || d.DatedBy != audit.AptDatedByPredates {
		t.Errorf("served first index's version = %+v ok=%v err=%v; want predating", d, ok, err)
	}
	if code, body := mirrorOSVGet(t, s, ageDebNew); code != http.StatusForbidden {
		t.Errorf("version only in the later index = %d %q; want 403 under 7d block", code, body)
	}
	if d := aptDateOf(t, s, "8.5.4-0ubuntu2"); d.DatedBy != audit.AptDatedByRelease {
		t.Errorf("later index's version = %+v; want Release dated", d)
	}
}

// The pool index build reads an index as Packages.gz while apt fetches its
// Packages.xz by hash. The Release publishes both side by side, so the age
// gate records the second from the first rather than decompressing and
// parsing it again on the client's fetch (#431): even an .xz no parse gets
// past is recorded with the versions the .gz listed.
func TestAptSecondCompressionIsRecordedFromTheFirst(t *testing.T) {
	s, _ := ageMirrorServer(t)
	date := time.Now().UTC().Add(-time.Hour).Truncate(time.Second)
	objects := mirrorOSVDists(mirroredCodename, ageDeb(ageDebSeed, "8.5.3-0ubuntu1"))
	xz := []byte{0xfd, '7', 'z', 'X', 'Z', 0x00, 't', 'r', 'u', 'n', 'c'}
	xzSum := sha256.Sum256(xz)
	release := strings.Replace(objects["dists/"+mirroredCodename+"/Release"], "Codename: ", "Date: "+date.Format(time.RFC1123)+"\nCodename: ", 1)
	release += fmt.Sprintf(" %x %d universe/binary-amd64/Packages.xz\n", xzSum, len(xz))
	s.observeAptMirrorDists(t.Context(), mirroredCodename, "Release", []byte(release))
	s.observeAptMirrorDists(t.Context(), mirroredCodename, "universe/binary-amd64/Packages.gz",
		[]byte(objects["dists/"+mirroredCodename+"/universe/binary-amd64/Packages.gz"]))
	s.observeAptMirrorDists(t.Context(), mirroredCodename, fmt.Sprintf("universe/binary-amd64/by-hash/SHA256/%x", xzSum), xz)
	if seen, err := s.auditDB.AptIndexObserved(t.Context(), mirroredCodename, hex.EncodeToString(xzSum[:])); err != nil || !seen {
		t.Fatalf("by-hash Packages.xz beside an observed Packages.gz: observed=%v err=%v; want recorded from the .gz", seen, err)
	}
	if d := aptDateOf(t, s, "8.5.3-0ubuntu1"); d.DatedBy != audit.AptDatedByPredates {
		t.Errorf("version both compressions list = %+v; want predating", d)
	}
}

func TestReviewF112LaterArchitectureCannotGrandfatherNewSource(t *testing.T) {
	s, archive := ageMirrorServer(t)
	setAptAge(t, s, policy.ActionBlock)
	s.cache.MetadataTTL = time.Nanosecond
	now := time.Now().UTC().Truncate(time.Second)
	publish := func(date time.Time, version string) {
		release := "Date: " + date.Format(time.RFC1123) + "\nCodename: fixture\nComponents: universe\nArchitectures: amd64 arm64\nSHA256:\n"
		for _, arch := range []string{"amd64", "arm64"} {
			pool := "pool/universe/p/php8.5/php8.5-fpm_" + version + "_" + arch + ".deb"
			body := fmt.Sprintf("Package: php8.5-fpm\nSource: php8.5\nVersion: %s\nArchitecture: %s\nFilename: %s\n\n", version, arch, pool)
			gz := gzipFixture(body)
			sum := sha256.Sum256(gz)
			rest := "universe/binary-" + arch + "/Packages.gz"
			release += fmt.Sprintf(" %x %d %s\n", sum, len(gz), rest)
			archive.setObject("dists/fixture/"+rest, string(gz))
			archive.setObject(pool, "deb "+version)
		}
		archive.setObject("dists/fixture/Release", release)
	}
	publish(now.Add(-24*time.Hour), "8.5.3-0ubuntu1")
	if code, _ := mirrorGet(t, s, "/apt/dists/fixture/universe/binary-amd64/Packages.gz"); code != http.StatusOK {
		t.Fatalf("first amd64 index = %d", code)
	}
	if d := aptDateOf(t, s, "8.5.3-0ubuntu1"); d.DatedBy != audit.AptDatedByPredates {
		t.Fatalf("first version = %+v; want predating", d)
	}
	fresh := now.Add(-time.Hour)
	publish(fresh, "8.5.4-0ubuntu2")
	for _, arch := range []string{"arm64", "amd64"} {
		if code, _ := mirrorGet(t, s, "/apt/dists/fixture/universe/binary-"+arch+"/Packages.gz"); code != http.StatusOK {
			t.Fatalf("second %s index = %d", arch, code)
		}
	}
	if d := aptDateOf(t, s, "8.5.4-0ubuntu2"); d.DatedBy != audit.AptDatedByRelease || !d.PublishedAt.Equal(fresh) {
		t.Errorf("source added after the codename's first read = %+v; want Release date %s", d, fresh)
	}
	if code, body := mirrorOSVGet(t, s, ageDebNew); code != http.StatusForbidden {
		t.Errorf("new amd64 build after arm64's first read = %d %q; want 403 under 7d block", code, body)
	}
}

// A version only an architecture nobody read listed when bodega found the
// codename still predates bodega: the first Release's copy of that index is
// read by hash before a later copy dates anything in it.
func TestAptVersionDatesBackfillTheFirstReleasesUnreadIndex(t *testing.T) {
	s, archive := ageMirrorServer(t)
	s.cache.MetadataTTL = time.Nanosecond
	now := time.Now().UTC().Truncate(time.Second)
	publish := func(date time.Time, versions map[string]string) {
		release := "Date: " + date.Format(time.RFC1123) + "\nCodename: fixture\nComponents: universe\nArchitectures: amd64 arm64\nSHA256:\n"
		for _, arch := range []string{"amd64", "arm64"} {
			body := ""
			if v := versions[arch]; v != "" {
				body = fmt.Sprintf("Package: php8.5-fpm\nSource: php8.5\nVersion: %s\nArchitecture: %s\nFilename: pool/universe/p/php8.5/php8.5-fpm_%s_%s.deb\n\n", v, arch, v, arch)
			}
			gz := gzipFixture(body)
			sum := sha256.Sum256(gz)
			rest := "universe/binary-" + arch + "/Packages.gz"
			release += fmt.Sprintf(" %x %d %s\n", sum, len(gz), rest)
			archive.setObject("dists/fixture/"+rest, string(gz))
			archive.setObject(fmt.Sprintf("dists/fixture/universe/binary-%s/by-hash/SHA256/%x", arch, sum), string(gz))
		}
		archive.setObject("dists/fixture/Release", release)
	}
	publish(now.Add(-24*time.Hour), map[string]string{"arm64": "8.5.3-0ubuntu1"})
	if code, _ := mirrorGet(t, s, "/apt/dists/fixture/universe/binary-amd64/Packages.gz"); code != http.StatusOK {
		t.Fatalf("first amd64 index = %d", code)
	}
	fresh := now.Add(-time.Hour)
	publish(fresh, map[string]string{"arm64": "8.5.4-0ubuntu2"})
	if code, _ := mirrorGet(t, s, "/apt/dists/fixture/universe/binary-arm64/Packages.gz"); code != http.StatusOK {
		t.Fatalf("second arm64 index = %d", code)
	}
	if d := aptDateOf(t, s, "8.5.3-0ubuntu1"); d.DatedBy != audit.AptDatedByPredates {
		t.Errorf("a version the first Release's unread arm64 index listed = %+v, want predating", d)
	}
	if d := aptDateOf(t, s, "8.5.4-0ubuntu2"); d.DatedBy != audit.AptDatedByRelease || !d.PublishedAt.Equal(fresh) {
		t.Errorf("a version the later arm64 index added = %+v, want Release date %s", d, fresh)
	}
}

// An InRelease a client fetches records its Release like a plain one.
func TestAptClearsignedBodyReadsInRelease(t *testing.T) {
	kr, err := aptsign.Generate("fixture archive", "archive@fixture.invalid", aptsign.KeyEd25519)
	if err != nil {
		t.Fatal(err)
	}
	in, err := kr.ClearSign([]byte("Date: Sun, 08 Nov 2026 06:00:00 UTC\nCodename: fixture\nSHA256:\n abc 1 universe/binary-amd64/Packages.gz\n"))
	if err != nil {
		t.Fatal(err)
	}
	release, err := deb822.ParseSingle(aptClearsignedBody(in))
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if got, err := aptReleaseDate(release); err != nil || !got.Equal(time.Date(2026, 11, 8, 6, 0, 0, 0, time.UTC)) {
		t.Errorf("Date = %v %v", got, err)
	}
	if got := aptReleaseDigests(release)["universe/binary-amd64/Packages.gz"]; got != "abc" {
		t.Errorf("digest = %q, want abc", got)
	}
	if plain := []byte("Codename: x\n"); string(aptClearsignedBody(plain)) != string(plain) {
		t.Error("a plain Release was rewritten")
	}
}

func TestReviewF112BackgroundRefreshRecordsTheIndexItReads(t *testing.T) {
	s, archive := ageMirrorServer(t)
	setAptAge(t, s, policy.ActionBlock)
	s.cache.MetadataTTL = time.Nanosecond
	now := time.Now().UTC().Truncate(time.Second)
	publish := func(date time.Time, deb mirrorOSVDeb) map[string]string {
		objects := mirrorOSVDists(mirroredCodename, deb)
		for rel, body := range objects {
			if strings.HasSuffix(rel, "/Release") {
				body = "Date: " + date.Format(time.RFC1123) + "\n" + body
				objects[rel] = body
			}
			archive.setObject(rel, body)
		}
		return objects
	}
	get := func(rest string) *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		r := httptest.NewRequest(http.MethodGet, "/apt/dists/fixture/"+rest, nil)
		s.Handler().ServeHTTP(w, r)
		if w.Code != http.StatusOK {
			t.Fatalf("GET %s = %d %s", rest, w.Code, w.Body.String())
		}
		return w
	}
	const rest = "universe/binary-amd64/Packages.gz"
	first := publish(now.Add(-24*time.Hour), ageDeb(ageDebSeed, "8.5.3-0ubuntu1"))
	get("Release")
	get(rest)
	if d := aptDateOf(t, s, "8.5.3-0ubuntu1"); d.DatedBy != audit.AptDatedByPredates {
		t.Fatalf("first version = %+v; want predating", d)
	}
	fresh := now.Add(-time.Hour)
	second := publish(fresh, ageDeb(ageDebNew, "8.5.4-0ubuntu2"))
	get("Release")
	s.cache.StaleGrace = time.Millisecond
	release := archive.hold(t)
	w := get(rest)
	release()
	if w.Body.String() != first["dists/fixture/"+rest] {
		t.Fatal("the request did not take the stale response path")
	}
	store := s.typeStore(manifest.TypeApt).(*storage.Memory)
	key := manifest.AptKey("dists/fixture/" + rest)
	waitFor(t, func() bool { return cachedBody(t, store, key) == second["dists/fixture/"+rest] })
	waitFor(t, refreshIdle(s, key))
	if d, ok, err := s.auditDB.GetAptVersionDate(t.Context(), s.aptArchiveCodenames(""), "php8.5", "8.5.4-0ubuntu2"); err != nil || !ok || d.DatedBy != audit.AptDatedByRelease || !d.PublishedAt.Equal(fresh) {
		t.Errorf("completed background index read: record=%+v ok=%v err=%v; want Release date %s", d, ok, err, fresh)
	}
	// Rotation must not erase a version the completed refresh already read.
	publishAptIndex(t, s, archive, now, ageDeb(ageDebLatest, "8.5.4-0ubuntu3"))
	if code, body := mirrorOSVGet(t, s, ageDebNew); code != http.StatusForbidden {
		t.Errorf("young version read by the refresh, then rotated out = %d %q; want 403 under 7d block", code, body)
	}
	if c := lastAgeCheck(t, s, "8.5.4-0ubuntu2"); c.Status != audit.CheckBlock {
		t.Errorf("age admission = %+v; want block", c)
	}
}

type reviewF112ShortWriter struct {
	*httptest.ResponseRecorder
	remaining int
}

func (w *reviewF112ShortWriter) Write(p []byte) (int, error) {
	n := min(len(p), w.remaining)
	w.remaining -= n
	_, _ = w.ResponseRecorder.Write(p[:n])
	return n, io.ErrClosedPipe
}

func TestReviewF112IncompleteDeliveryCannotSetInitialRelease(t *testing.T) {
	s, archive := ageMirrorServer(t)
	setAptAge(t, s, policy.ActionBlock)
	now := time.Now().UTC().Truncate(time.Second)
	dateLine := "Date: " + now.Add(-time.Hour).Format(time.RFC1123) + "\n"
	objects := mirrorOSVDists(mirroredCodename, ageDeb(ageDebSeed, "8.5.3-0ubuntu1"))
	for rel, body := range objects {
		if strings.HasSuffix(rel, "/Release") {
			body = dateLine + body
			objects[rel] = body
		}
		archive.setObject(rel, body)
	}
	w := &reviewF112ShortWriter{ResponseRecorder: httptest.NewRecorder(), remaining: len(dateLine)}
	r := httptest.NewRequest(http.MethodGet, "/apt/dists/fixture/Release", nil)
	s.Handler().ServeHTTP(w, r)
	if w.Code != http.StatusOK || w.Body.String() != dateLine {
		t.Fatalf("partial response = %d %q; want only the Date line", w.Code, w.Body.String())
	}
	store := s.typeStore(manifest.TypeApt).(*storage.Memory)
	if got := cachedBody(t, store, manifest.AptKey("dists/fixture/Release")); got != objects["dists/fixture/Release"] {
		t.Fatal("the proxy did not finish reading and caching the full Release")
	}
	const rest = "universe/binary-amd64/Packages.gz"
	sum := sha256.Sum256([]byte(objects["dists/fixture/"+rest]))
	if snap, ok, err := s.auditDB.LookupAptIndex(t.Context(), mirroredCodename, fmt.Sprintf("%x", sum)); err != nil || !ok || !snap.Initial {
		t.Errorf("completed first Release: snapshot=%+v ok=%v err=%v; want initial=true", snap, ok, err)
	}
	if code, _ := mirrorGet(t, s, "/apt/dists/fixture/"+rest); code != http.StatusOK {
		t.Fatalf("first Packages = %d; want 200", code)
	}
	if d := aptDateOf(t, s, "8.5.3-0ubuntu1"); d.DatedBy != audit.AptDatedByPredates {
		t.Errorf("first index version = %+v; want predating", d)
	}
	if code, body := mirrorOSVGet(t, s, ageDebSeed); code != http.StatusOK {
		t.Errorf("first index's version under 7d block = %d %q; want 200", code, body)
	}
	if c := lastAgeCheck(t, s, "8.5.3-0ubuntu1"); c.Status != audit.CheckPass || !strings.HasSuffix(c.Detail, "listed before bodega first read "+mirroredCodename) {
		t.Errorf("age admission = %+v; want pass naming the initial read", c)
	}
}

type reviewF112ObservedShortWriter struct {
	*httptest.ResponseRecorder
	offered bytes.Buffer
}

func (w *reviewF112ObservedShortWriter) Write(p []byte) (int, error) {
	_, _ = w.offered.Write(p)
	return 0, io.ErrClosedPipe
}

func TestReviewF112CompletedReadsSurviveResponseChoice(t *testing.T) {
	for _, mode := range []string{"head-fetch", "cached-disconnect"} {
		t.Run(mode, func(t *testing.T) {
			s, archive := ageMirrorServer(t)
			setAptAge(t, s, policy.ActionBlock)
			now := time.Now().UTC().Truncate(time.Second)
			first := mirrorOSVDists(mirroredCodename, ageDeb(ageDebSeed, "8.5.3-0ubuntu1"))
			store := s.typeStore(manifest.TypeApt).(*storage.Memory)
			for rel, body := range first {
				if strings.HasSuffix(rel, "/Release") {
					body = "Date: " + now.Add(-24*time.Hour).Format(time.RFC1123) + "\n" + body
					first[rel] = body
				}
				archive.setObject(rel, body)
				if mode == "cached-disconnect" {
					store.Seed(manifest.AptKey(rel), body)
				}
			}
			for _, rest := range []string{"Release", "universe/binary-amd64/Packages.gz"} {
				rel := "dists/fixture/" + rest
				if mode == "head-fetch" {
					w := httptest.NewRecorder()
					s.Handler().ServeHTTP(w, httptest.NewRequest(http.MethodHead, "/apt/"+rel, nil))
					if w.Code != http.StatusOK || archive.count(rel) != 1 || cachedBody(t, store, manifest.AptKey(rel)) != first[rel] {
						t.Fatalf("HEAD %s did not fetch and cache the complete body: status=%d upstream_reads=%d", rest, w.Code, archive.count(rel))
					}
				} else {
					w := &reviewF112ObservedShortWriter{ResponseRecorder: httptest.NewRecorder()}
					s.Handler().ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/apt/"+rel, nil))
					if w.Code != http.StatusOK || w.offered.String() != first[rel] || archive.count(rel) != 0 {
						t.Fatalf("GET %s did not read the complete cached body before delivery failed: status=%d offered=%d want=%d upstream_reads=%d", rest, w.Code, w.offered.Len(), len(first[rel]), archive.count(rel))
					}
				}
			}
			if d, ok, err := s.auditDB.GetAptVersionDate(t.Context(), s.aptArchiveCodenames(""), "php8.5", "8.5.3-0ubuntu1"); err != nil || !ok || d.DatedBy != audit.AptDatedByPredates {
				t.Errorf("completed first Packages read: record=%+v ok=%v err=%v; want predating", d, ok, err)
			}
			fresh := now.Add(-time.Hour)
			publishAptIndex(t, s, archive, fresh, ageDeb(ageDebNew, "8.5.4-0ubuntu2"))
			if d := aptDateOf(t, s, "8.5.4-0ubuntu2"); d.DatedBy != audit.AptDatedByRelease || !d.PublishedAt.Equal(fresh) {
				t.Errorf("new version after completed first read = %+v; want Release date %s", d, fresh)
			}
			if code, body := mirrorOSVGet(t, s, ageDebNew); code != http.StatusForbidden {
				t.Errorf("new version under 7d block = %d %q; want 403", code, body)
			}
			if c := lastAgeCheck(t, s, "8.5.4-0ubuntu2"); c.Status != audit.CheckBlock {
				t.Errorf("new version's admission = %+v; want block", c)
			}
		})
	}
}

// bodega reads the apt pool index as it starts, so the first .deb request
// finds it built rather than waiting out the build for every mirrored suite
// (#430).
func TestAptPoolIndexIsBuiltAtStart(t *testing.T) {
	archive := newFixtureArchive(t, mirrorOSVDists(mirroredCodename, ageDeb(ageDebSeed, "8.5.3-0ubuntu1")))
	s := mirrorServer(t, archive)
	s.SetQuiet(true)
	startHeld(t, s)
	c := s.aptPoolIdx.cache("")
	deadline := time.Now().Add(15 * time.Second)
	for {
		c.mu.Lock()
		idx := c.idx
		c.mu.Unlock()
		if idx != nil {
			if _, ok := idx.byKey[manifest.AptKey(ageDebSeed)]; !ok {
				t.Errorf("pool index built at start lacks %s: failed=%v", ageDebSeed, idx.failed)
			}
			return
		}
		if time.Now().After(deadline) {
			t.Fatal("no apt pool index 15s after start with no .deb requested: the first request would build it and wait")
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// TestAptVersionDatesDoNotDependOnRecordingOrder is F112 requirement 1: two
// successive snapshots of one codename, recorded in either order, give the
// same dates. A version both list predates bodega, one new in the second takes
// the second Release's Date:, and an index both Releases list unchanged is
// dated by the older Release even when the newer one was recorded first.
func TestAptVersionDatesDoNotDependOnRecordingOrder(t *testing.T) {
	first := time.Date(2026, 11, 1, 6, 0, 0, 0, time.UTC)
	second := time.Date(2026, 11, 8, 6, 0, 0, 0, time.UTC)
	const packages = "universe/binary-amd64/Packages.gz"
	snapshot := func(date time.Time, debs ...mirrorOSVDeb) map[string]string {
		objects := mirrorOSVDists(mirroredCodename, debs...)
		for rel, body := range objects {
			if strings.HasSuffix(rel, "/Release") {
				objects[rel] = "Date: " + date.Format(time.RFC1123) + "\n" + body
			}
		}
		return objects
	}
	record := func(s *Server, objects map[string]string, rests ...string) {
		for _, rest := range rests {
			s.observeAptMirrorDists(t.Context(), mirroredCodename, rest, []byte(objects["dists/"+mirroredCodename+"/"+rest]))
		}
	}
	older := snapshot(first, ageDeb(ageDebSeed, "8.5.3-0ubuntu1"), ageDeb(ageDebOld, "8.5.4-0ubuntu1"))
	newer := snapshot(second, ageDeb(ageDebOld, "8.5.4-0ubuntu1"), ageDeb(ageDebNew, "8.5.4-0ubuntu2"))
	for _, order := range []string{"older-first", "newer-first"} {
		t.Run(order, func(t *testing.T) {
			s, _ := ageMirrorServer(t)
			snaps := []map[string]string{older, newer}
			if order == "newer-first" {
				snaps[0], snaps[1] = newer, older
			}
			for _, objects := range snaps {
				record(s, objects, "Release", packages)
			}
			if d := aptDateOf(t, s, "8.5.3-0ubuntu1"); d.DatedBy != audit.AptDatedByPredates {
				t.Errorf("a version only the older index listed = %+v, want predating", d)
			}
			if d := aptDateOf(t, s, "8.5.4-0ubuntu1"); d.DatedBy != audit.AptDatedByPredates {
				t.Errorf("a version both indexes listed = %+v, want predating", d)
			}
			if d := aptDateOf(t, s, "8.5.4-0ubuntu2"); d.DatedBy != audit.AptDatedByRelease || !d.PublishedAt.Equal(second) {
				t.Errorf("a version new in the newer index = %+v, want dated %s", d, second)
			}
		})
	}
	t.Run("unchanged-index-newer-first", func(t *testing.T) {
		s, archive := ageMirrorServer(t)
		same := []mirrorOSVDeb{ageDeb(ageDebSeed, "8.5.3-0ubuntu1")}
		a, b := snapshot(first, same...), snapshot(second, same...)
		gz := b["dists/"+mirroredCodename+"/"+packages]
		sum := sha256.Sum256([]byte(gz))
		archive.setObject(fmt.Sprintf("dists/%s/universe/binary-amd64/by-hash/SHA256/%x", mirroredCodename, sum), gz)
		record(s, b, "Release", packages)
		record(s, a, "Release")
		if d := aptDateOf(t, s, "8.5.3-0ubuntu1"); d.DatedBy != audit.AptDatedByPredates {
			t.Errorf("a version the older Release listed in the same bytes = %+v, want predating", d)
		}
	})
}

type reviewF112WaitingWriter struct {
	*httptest.ResponseRecorder
	entered chan struct{}
	resume  chan struct{}
	once    sync.Once
}

func (w *reviewF112WaitingWriter) Write(p []byte) (int, error) {
	w.once.Do(func() { close(w.entered) })
	<-w.resume
	return w.ResponseRecorder.Write(p)
}

func TestReviewF112CompletedFetchCannotWaitForDelivery(t *testing.T) {
	s, archive := ageMirrorServer(t)
	setAptAge(t, s, policy.ActionBlock)
	now := time.Now().UTC().Truncate(time.Second)
	first := mirrorOSVDists(mirroredCodename, ageDeb(ageDebSeed, "8.5.3-0ubuntu1"))
	store := s.typeStore(manifest.TypeApt).(*storage.Memory)
	for rel, body := range first {
		if strings.HasSuffix(rel, "/Release") {
			body = "Date: " + now.Add(-24*time.Hour).Format(time.RFC1123) + "\n" + body
			first[rel] = body
		}
		archive.setObject(rel, body)
	}
	var releases []func()
	for _, rest := range []string{"Release", "universe/binary-amd64/Packages.gz"} {
		rel := "dists/fixture/" + rest
		w := &reviewF112WaitingWriter{ResponseRecorder: httptest.NewRecorder(), entered: make(chan struct{}), resume: make(chan struct{})}
		done := make(chan struct{})
		var once sync.Once
		release := func() { once.Do(func() { close(w.resume); <-done }) }
		releases = append(releases, release)
		t.Cleanup(release)
		go func() {
			defer close(done)
			s.Handler().ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/apt/"+rel, nil))
		}()
		select {
		case <-w.entered:
		case <-time.After(10 * time.Second):
			t.Fatal("request never reached delivery")
		}
		if archive.count(rel) != 1 || cachedBody(t, store, manifest.AptKey(rel)) != first[rel] {
			t.Fatalf("%s was not fully fetched and cached before delivery", rest)
		}
	}
	fresh := now.Add(-time.Hour)
	publishAptIndex(t, s, archive, fresh, ageDeb(ageDebSeed, "8.5.3-0ubuntu1"), ageDeb(ageDebNew, "8.5.4-0ubuntu2"))
	for _, release := range releases {
		release()
	}
	if d := aptDateOf(t, s, "8.5.4-0ubuntu2"); d.DatedBy != audit.AptDatedByRelease || !d.PublishedAt.Equal(fresh) {
		t.Errorf("new version after earlier completed fetches = %+v; want Release date %s", d, fresh)
	}
	if code, body := mirrorOSVGet(t, s, ageDebNew); code != http.StatusForbidden {
		t.Errorf("new version under 7d block = %d %q; want 403", code, body)
	}
	if c := lastAgeCheck(t, s, "8.5.4-0ubuntu2"); c.Status != audit.CheckBlock {
		t.Errorf("admission = %+v; want block", c)
	}
}

func TestReviewF112EarlierReleaseUsesRecordedMembership(t *testing.T) {
	s, archive := ageMirrorServer(t)
	setAptAge(t, s, policy.ActionBlock)
	now := time.Now().UTC().Truncate(time.Second)
	earlier, later := now.Add(-8*24*time.Hour), now.Add(-time.Hour)
	publishAptIndex(t, s, archive, now.Add(-30*24*time.Hour), ageDeb(ageDebSeed, "8.5.3-0ubuntu1"))
	objects := mirrorOSVDists(mirroredCodename, ageDeb(ageDebNew, "8.5.4-0ubuntu2"))
	olderRelease := "Date: " + earlier.Format(time.RFC1123) + "\n" + objects["dists/fixture/Release"]
	publishAptIndex(t, s, archive, later, ageDeb(ageDebNew, "8.5.4-0ubuntu2"))
	publishAptIndex(t, s, archive, now, ageDeb(ageDebLatest, "8.5.4-0ubuntu3"))

	store := s.typeStore(manifest.TypeApt).(*storage.Memory)
	store.Seed(manifest.AptKey("dists/fixture/Release"), olderRelease)
	if code, body := mirrorGet(t, s, "/apt/dists/fixture/Release"); code != http.StatusOK || string(body) != olderRelease {
		t.Fatalf("cached older Release = %d %q; want its complete bytes", code, body)
	}
	sum := sha256.Sum256([]byte(objects["dists/fixture/universe/binary-amd64/Packages.gz"]))
	if snap, ok, err := s.auditDB.LookupAptIndex(t.Context(), mirroredCodename, fmt.Sprintf("%x", sum)); err != nil || !ok || !snap.ReleaseDate.Equal(earlier) {
		t.Fatalf("earlier Release was not recorded: %+v ok=%v err=%v", snap, ok, err)
	}
	reopened, err := audit.Open(s.cfg.AuditDB)
	if err != nil {
		t.Fatal(err)
	}
	defer reopened.Close()
	if d, ok, err := reopened.GetAptVersionDate(t.Context(), s.aptArchiveCodenames(""), "php8.5", "8.5.4-0ubuntu2"); err != nil || !ok || d.DatedBy != audit.AptDatedByRelease || !d.PublishedAt.Equal(earlier) {
		t.Errorf("version whose exact index bytes were already recorded = %+v ok=%v err=%v; want Release date %s after reopen", d, ok, err, earlier)
	}
	if code, body := mirrorOSVGet(t, s, ageDebNew); code != http.StatusOK {
		t.Errorf("version listed eight days ago under 7d block = %d %q; want 200", code, body)
	}
	if c := lastAgeCheck(t, s, "8.5.4-0ubuntu2"); c.Status != audit.CheckPass {
		t.Errorf("admission = %+v; want pass", c)
	}
}

func TestReviewF112PackagesBeforeReleaseRetainsMembership(t *testing.T) {
	s, archive := ageMirrorServer(t)
	setAptAge(t, s, policy.ActionBlock)
	now := time.Now().UTC().Truncate(time.Second)
	fresh := now.Add(-time.Hour)
	publishAptIndex(t, s, archive, now.Add(-24*time.Hour), ageDeb(ageDebSeed, "8.5.3-0ubuntu1"))
	objects := mirrorOSVDists(mirroredCodename, ageDeb(ageDebNew, "8.5.4-0ubuntu2"))
	objects["dists/fixture/Release"] = "Date: " + fresh.Format(time.RFC1123) + "\n" + objects["dists/fixture/Release"]
	publishAptIndex(t, s, archive, now, ageDeb(ageDebLatest, "8.5.4-0ubuntu3"))
	archive.setObject(ageDebNew, "deb 8.5.4-0ubuntu2")
	store := s.typeStore(manifest.TypeApt).(*storage.Memory)
	for _, rest := range []string{"universe/binary-amd64/Packages.gz", "Release"} {
		rel := "dists/fixture/" + rest
		store.Seed(manifest.AptKey(rel), objects[rel])
		if code, body := mirrorGet(t, s, "/apt/"+rel); code != http.StatusOK || string(body) != objects[rel] {
			t.Fatalf("GET %s = %d; want the complete cached snapshot", rest, code)
		}
	}
	if d, ok, err := s.auditDB.GetAptVersionDate(t.Context(), s.aptArchiveCodenames(""), "php8.5", "8.5.4-0ubuntu2"); err != nil || !ok || d.DatedBy != audit.AptDatedByRelease || !d.PublishedAt.Equal(fresh) {
		t.Errorf("complete Packages and its Release recorded in reverse order = %+v ok=%v err=%v; want Release date %s", d, ok, err, fresh)
	}
	if code, body := mirrorOSVGet(t, s, ageDebNew); code != http.StatusForbidden {
		t.Errorf("version listed one hour ago under 7d block = %d %q; want 403", code, body)
	}
	if c := lastAgeCheck(t, s, "8.5.4-0ubuntu2"); c.Status != audit.CheckBlock {
		t.Errorf("admission = %+v; want block", c)
	}
}

// A Packages file read in full while no recorded Release publishes it leaves
// its versions listed and undated: the .deb is not evaluated, and the row says
// the index was read rather than that it never was.
func TestAptMirrorAgeNamesAnIndexReadWithNoRelease(t *testing.T) {
	s, archive := ageMirrorServer(t)
	setAptAge(t, s, policy.ActionBlock)
	now := time.Now().UTC().Truncate(time.Second)
	publishAptIndex(t, s, archive, now.Add(-24*time.Hour), ageDeb(ageDebSeed, "8.5.3-0ubuntu1"))
	objects := mirrorOSVDists(mirroredCodename, ageDeb(ageDebNew, "8.5.4-0ubuntu2"))
	publishAptIndex(t, s, archive, now, ageDeb(ageDebLatest, "8.5.4-0ubuntu3"))
	archive.setObject(ageDebNew, "deb 8.5.4-0ubuntu2")
	rel := "dists/fixture/universe/binary-amd64/Packages.gz"
	s.typeStore(manifest.TypeApt).(*storage.Memory).Seed(manifest.AptKey(rel), objects[rel])
	if code, _ := mirrorGet(t, s, "/apt/"+rel); code != http.StatusOK {
		t.Fatalf("GET cached Packages.gz = %d; want 200", code)
	}
	sum := sha256.Sum256([]byte(objects[rel]))
	if seen, err := s.auditDB.AptIndexObserved(t.Context(), mirroredCodename, fmt.Sprintf("%x", sum)); err != nil || !seen {
		t.Fatalf("a complete Packages read with no matching Release: observed=%v err=%v; want it recorded", seen, err)
	}
	if code, body := mirrorOSVGet(t, s, ageDebNew); code != http.StatusOK {
		t.Errorf("version with no dated Release under 7d block = %d %q; want 200", code, body)
	}
	c := lastAgeCheck(t, s, "8.5.4-0ubuntu2")
	if c.Status != audit.CheckNotEvaluated || !strings.Contains(c.Detail, "has recorded no Release publishing that index") {
		t.Errorf("admission = %+v; want not evaluated, naming the index read with no Release", c)
	}
}

func TestReviewF112PoolReleaseReconcilesWithoutPackagesRefetch(t *testing.T) {
	s, archive := ageMirrorServer(t)
	setAptAge(t, s, policy.ActionBlock)
	now := time.Now().UTC().Truncate(time.Second)
	earlier, later := now.Add(-8*24*time.Hour), now.Add(-time.Hour)
	publishAptIndex(t, s, archive, now.Add(-30*24*time.Hour), ageDeb(ageDebSeed, "8.5.3-0ubuntu1"))
	objects := mirrorOSVDists(mirroredCodename, ageDeb(ageDebNew, "8.5.4-0ubuntu2"))
	olderRelease := "Date: " + earlier.Format(time.RFC1123) + "\n" + objects["dists/fixture/Release"]
	publishAptIndex(t, s, archive, later, ageDeb(ageDebNew, "8.5.4-0ubuntu2"))
	publishAptIndex(t, s, archive, now, ageDeb(ageDebLatest, "8.5.4-0ubuntu3"))
	archive.setObject("dists/fixture/Release", olderRelease)
	s.aptUpstreamIdx.Clear()
	s.aptPoolIdx.cache("").mu.Lock()
	s.aptPoolIdx.cache("").idx = nil
	s.aptPoolIdx.cache("").mu.Unlock()
	before := archive.count("dists/fixture/Release")
	if code, body := mirrorOSVGet(t, s, ageDebNew); code != http.StatusOK {
		t.Errorf("version listed eight days ago under 7d block = %d %q; want 200", code, body)
	}
	if archive.count("dists/fixture/Release") != before+1 {
		t.Fatal("pool check did not read the older Release")
	}
	reopened, err := audit.Open(s.cfg.AuditDB)
	if err != nil {
		t.Fatal(err)
	}
	defer reopened.Close()
	if d, ok, err := reopened.GetAptVersionDate(t.Context(), s.aptArchiveCodenames(""), "php8.5", "8.5.4-0ubuntu2"); err != nil || !ok || d.DatedBy != audit.AptDatedByRelease || !d.PublishedAt.Equal(earlier) {
		t.Errorf("completed pool Release with membership already recorded = %+v ok=%v err=%v; want %s after reopen", d, ok, err, earlier)
	}
	if c := lastAgeCheck(t, s, "8.5.4-0ubuntu2"); c.Status != audit.CheckPass {
		t.Errorf("admission = %+v; want pass", c)
	}
}

func TestReviewF112PoolMismatchedPackagesRetainsMembership(t *testing.T) {
	s, archive := ageMirrorServer(t)
	setAptAge(t, s, policy.ActionBlock)
	now := time.Now().UTC().Truncate(time.Second)
	fresh := now.Add(-time.Hour)
	publishAptIndex(t, s, archive, now.Add(-24*time.Hour), ageDeb(ageDebSeed, "8.5.3-0ubuntu1"))
	objects := mirrorOSVDists(mirroredCodename, ageDeb(ageDebNew, "8.5.4-0ubuntu2"))
	objects["dists/fixture/Release"] = "Date: " + fresh.Format(time.RFC1123) + "\n" + objects["dists/fixture/Release"]
	publishAptIndex(t, s, archive, now, ageDeb(ageDebLatest, "8.5.4-0ubuntu3"))
	const rel = "dists/fixture/universe/binary-amd64/Packages.gz"
	archive.setObject(rel, objects[rel])
	archive.setObject(ageDebNew, "deb 8.5.4-0ubuntu2")
	s.aptUpstreamIdx.Clear()
	idx := s.buildAptPoolIndex(t.Context(), s.cfg.MirroredAptCodenames())
	if len(idx.failed) == 0 {
		t.Fatal("fixture must fail its Release digest check")
	}
	raw, ok := s.aptUpstreamCached("fixture/universe/binary-amd64/Packages.gz")
	if !ok || string(raw) != objects[rel] {
		t.Fatal("pool rebuild did not complete the Packages read")
	}
	sum := sha256.Sum256(raw)
	if seen, err := s.auditDB.AptIndexObserved(t.Context(), mirroredCodename, fmt.Sprintf("%x", sum)); err != nil || !seen {
		t.Errorf("complete Packages with no matching Release: observed=%v err=%v; want persisted membership", seen, err)
	}
	s.typeStore(manifest.TypeApt).(*storage.Memory).Seed(manifest.AptKey("dists/fixture/Release"), objects["dists/fixture/Release"])
	if code, body := mirrorGet(t, s, "/apt/dists/fixture/Release"); code != http.StatusOK || string(body) != objects["dists/fixture/Release"] {
		t.Fatal("matching cached Release was not read completely")
	}
	if d, ok, err := s.auditDB.GetAptVersionDate(t.Context(), s.aptArchiveCodenames(""), "php8.5", "8.5.4-0ubuntu2"); err != nil || !ok || d.DatedBy != audit.AptDatedByRelease || !d.PublishedAt.Equal(fresh) {
		t.Errorf("completed pool Packages then its Release = %+v ok=%v err=%v; want %s", d, ok, err, fresh)
	}
	if code, body := mirrorOSVGet(t, s, ageDebNew); code != http.StatusForbidden {
		t.Errorf("version listed one hour ago under 7d block = %d %q; want 403", code, body)
	}
	if c := lastAgeCheck(t, s, "8.5.4-0ubuntu2"); c.Status != audit.CheckBlock {
		t.Errorf("admission = %+v; want block", c)
	}
}

func TestReviewF112RejectedByHashStillRecordsCompletedInput(t *testing.T) {
	s, archive := ageMirrorServer(t)
	setAptAge(t, s, policy.ActionBlock)
	now := time.Now().UTC().Truncate(time.Second)
	publishAptIndex(t, s, archive, now.Add(-24*time.Hour), ageDeb(ageDebSeed, "8.5.3-0ubuntu1"))
	const packages = "dists/fixture/universe/binary-amd64/Packages.gz"
	oldBody, ok := archive.object(packages)
	if !ok {
		t.Fatal("fixture has no initial Packages")
	}
	oldSum := sha256.Sum256([]byte(oldBody))
	byHash := fmt.Sprintf("dists/fixture/universe/binary-amd64/by-hash/SHA256/%x", oldSum)
	archive.setObject(byHash, oldBody)
	if code, body := mirrorGet(t, s, "/apt/"+byHash); code != http.StatusOK || string(body) != oldBody {
		t.Fatal("initial by-hash read did not cache and pin the index")
	}
	store := s.typeStore(manifest.TypeApt).(*storage.Memory)
	if err := store.Delete(t.Context(), manifest.AptKey(byHash)); err != nil {
		t.Fatal(err)
	}
	fresh := now.Add(-time.Hour)
	objects := mirrorOSVDists(mirroredCodename, ageDeb(ageDebNew, "8.5.4-0ubuntu2"))
	raw := objects[packages]
	sum := sha256.Sum256([]byte(raw))
	archive.setObject(byHash, raw)
	before := archive.count(byHash)
	if code, body := mirrorGet(t, s, "/apt/"+byHash); code != http.StatusBadGateway || !strings.Contains(string(body), "checksum") {
		t.Fatalf("changed by-hash input = %d %q; want checksum refusal", code, body)
	}
	if archive.count(byHash) != before+1 {
		t.Fatal("fixture did not refetch the by-hash body")
	}
	if seen, err := s.auditDB.AptIndexObserved(t.Context(), mirroredCodename, fmt.Sprintf("%x", sum)); err != nil || !seen {
		t.Errorf("complete parseable input refused for another path's checksum: observed=%v err=%v; want membership under its actual SHA256", seen, err)
	}
	if d, ok, err := s.auditDB.GetAptVersionDate(t.Context(), s.aptArchiveCodenames(""), "php8.5", "8.5.4-0ubuntu2"); err != nil || !ok || d.DatedBy != audit.AptDatedByNothing {
		t.Errorf("input with no matching Release = %+v ok=%v err=%v; want undated membership", d, ok, err)
	}
	publishAptIndex(t, s, archive, now, ageDeb(ageDebLatest, "8.5.4-0ubuntu3"))
	matchingRelease := "Date: " + fresh.Format(time.RFC1123) + "\n" + objects["dists/fixture/Release"]
	store.Seed(manifest.AptKey("dists/fixture/Release"), matchingRelease)
	if code, body := mirrorGet(t, s, "/apt/dists/fixture/Release"); code != http.StatusOK || string(body) != matchingRelease {
		t.Fatal("matching Release was not read")
	}
	reopened, err := audit.Open(s.cfg.AuditDB)
	if err != nil {
		t.Fatal(err)
	}
	defer reopened.Close()
	if d, ok, err := reopened.GetAptVersionDate(t.Context(), s.aptArchiveCodenames(""), "php8.5", "8.5.4-0ubuntu2"); err != nil || !ok || d.DatedBy != audit.AptDatedByRelease || !d.PublishedAt.Equal(fresh) {
		t.Errorf("completed input then matching Release, after reopen = %+v ok=%v err=%v; want %s", d, ok, err, fresh)
	}
	archive.setObject(ageDebNew, "deb 8.5.4-0ubuntu2")
	if code, body := mirrorOSVGet(t, s, ageDebNew); code != http.StatusForbidden {
		t.Errorf("version listed one hour ago under 7d block = %d %q; want 403", code, body)
	}
	if c := lastAgeCheck(t, s, "8.5.4-0ubuntu2"); c.Status != audit.CheckBlock {
		t.Errorf("admission = %+v; want block", c)
	}
}

type reviewF112EOFStore struct {
	storage.ObjectStore
	completed sync.Map
}

func (s *reviewF112EOFStore) GetStream(ctx context.Context, key string) (*storage.StreamResult, error) {
	result, err := s.ObjectStore.GetStream(ctx, key)
	if err == nil && result != nil {
		result.Body = &reviewF112EOFBody{ReadCloser: result.Body, left: result.ContentLength,
			complete: func() { s.completed.Store(key, true) }}
	}
	return result, err
}

type reviewF112EOFBody struct {
	io.ReadCloser
	left     int64
	complete func()
}

func (b *reviewF112EOFBody) Read(p []byte) (int, error) {
	n, err := b.ReadCloser.Read(p)
	b.left -= int64(n)
	if b.left == 0 && (err == nil || err == io.EOF) {
		b.complete()
		return n, io.EOF
	}
	return n, err
}

func TestReviewF112CompletedCacheReadCannotWaitForDelivery(t *testing.T) {
	s, archive := ageMirrorServer(t)
	setAptAge(t, s, policy.ActionBlock)
	now := time.Now().UTC().Truncate(time.Second)
	first := mirrorOSVDists(mirroredCodename, ageDeb(ageDebSeed, "8.5.3-0ubuntu1"))
	memory := s.typeStore(manifest.TypeApt).(*storage.Memory)
	store := &reviewF112EOFStore{ObjectStore: memory}
	s.stores = storage.NewSingle(store)
	for rel, body := range first {
		if strings.HasSuffix(rel, "/Release") {
			body = "Date: " + now.Add(-24*time.Hour).Format(time.RFC1123) + "\n" + body
		}
		memory.Seed(manifest.AptKey(rel), body)
	}
	var releases []func()
	for _, rest := range []string{"Release", "universe/binary-amd64/Packages.gz"} {
		rel := "dists/fixture/" + rest
		w := &reviewF112WaitingWriter{ResponseRecorder: httptest.NewRecorder(), entered: make(chan struct{}), resume: make(chan struct{})}
		done := make(chan struct{})
		var once sync.Once
		release := func() { once.Do(func() { close(w.resume); <-done }) }
		releases = append(releases, release)
		t.Cleanup(release)
		go func() {
			defer close(done)
			s.Handler().ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/apt/"+rel, nil))
		}()
		select {
		case <-w.entered:
		case <-time.After(10 * time.Second):
			t.Fatal("cached request never reached delivery")
		}
		if _, complete := store.completed.Load(manifest.AptKey(rel)); !complete || archive.count(rel) != 0 {
			t.Fatalf("%s was not fully read to EOF from cache before delivery", rest)
		}
	}
	if d, ok, err := s.auditDB.GetAptVersionDate(t.Context(), s.aptArchiveCodenames(""), "php8.5", "8.5.3-0ubuntu1"); err != nil || !ok || d.DatedBy != audit.AptDatedByPredates {
		t.Errorf("completed cached inputs waiting on delivery = %+v ok=%v err=%v; want predating record already durable", d, ok, err)
	}
	fresh := now.Add(-time.Hour)
	publishAptIndex(t, s, archive, fresh, ageDeb(ageDebSeed, "8.5.3-0ubuntu1"), ageDeb(ageDebNew, "8.5.4-0ubuntu2"))
	if code, body := mirrorOSVGet(t, s, ageDebNew); code != http.StatusForbidden {
		t.Errorf("new version while earlier complete inputs wait on delivery = %d %q; want 403", code, body)
	}
	if c := lastAgeCheck(t, s, "8.5.4-0ubuntu2"); c.Status != audit.CheckBlock {
		t.Errorf("admission while cached delivery waits = %+v; want block", c)
	}
	for _, release := range releases {
		release()
	}
	if d := aptDateOf(t, s, "8.5.4-0ubuntu2"); d.DatedBy != audit.AptDatedByRelease || !d.PublishedAt.Equal(fresh) {
		t.Errorf("new version after delivery resumes = %+v; want %s", d, fresh)
	}
	if code, body := mirrorOSVGet(t, s, ageDebNew); code != http.StatusForbidden {
		t.Errorf("new version after earlier inputs finish delivery = %d %q; want 403", code, body)
	}
}

func TestReviewF112HideLookupRecordsCompletedInputs(t *testing.T) {
	s, archive := ageMirrorServer(t)
	setAptAge(t, s, policy.ActionBlock)
	now := time.Now().UTC().Truncate(time.Second)
	for rel, body := range mirrorOSVDists(mirroredCodename, ageDeb(ageDebSeed, "8.5.3-0ubuntu1")) {
		if strings.HasSuffix(rel, "/Release") {
			body = "Date: " + now.Add(-24*time.Hour).Format(time.RFC1123) + "\n" + body
		}
		archive.setObject(rel, body)
	}
	found, err := LocateMirroredAptVersion(t.Context(), s.cfg, s.auditDB, "php8.5-fpm", "8.5.3-0ubuntu1")
	if err != nil || len(found) != 1 || found[0] != mirroredCodename {
		t.Fatalf("hide lookup = %v err=%v; want fixture", found, err)
	}
	for _, rel := range []string{"dists/fixture/Release", "dists/fixture/universe/binary-amd64/Packages.gz"} {
		if archive.count(rel) != 1 {
			t.Fatalf("hide lookup read %s %d times; want one completed read", rel, archive.count(rel))
		}
	}
	if d, ok, err := s.auditDB.GetAptVersionDate(t.Context(), s.aptArchiveCodenames(""), "php8.5", "8.5.3-0ubuntu1"); err != nil || !ok || d.DatedBy != audit.AptDatedByPredates {
		t.Errorf("completed hide lookup with an open audit DB = %+v ok=%v err=%v; want predating record", d, ok, err)
	}
	fresh := now.Add(-time.Hour)
	publishAptIndex(t, s, archive, fresh, ageDeb(ageDebSeed, "8.5.3-0ubuntu1"), ageDeb(ageDebNew, "8.5.4-0ubuntu2"))
	if d := aptDateOf(t, s, "8.5.4-0ubuntu2"); d.DatedBy != audit.AptDatedByRelease || !d.PublishedAt.Equal(fresh) {
		t.Errorf("version added after completed hide lookup = %+v; want %s", d, fresh)
	}
	if code, body := mirrorOSVGet(t, s, ageDebNew); code != http.StatusForbidden {
		t.Errorf("new version after completed hide lookup = %d %q; want 403", code, body)
	}
	if c := lastAgeCheck(t, s, "8.5.4-0ubuntu2"); c.Status != audit.CheckBlock {
		t.Errorf("admission = %+v; want block", c)
	}
}

func TestReviewF112SignedCRLFReleaseRetainsInitialSnapshot(t *testing.T) {
	for _, newline := range []string{"\n", "\r\n"} {
		t.Run(fmt.Sprintf("newline-%x", newline), func(t *testing.T) {
			s, archive := ageMirrorServer(t)
			setAptAge(t, s, policy.ActionBlock)
			now := time.Now().UTC().Truncate(time.Second)
			firstDate := now.Add(-24 * time.Hour)
			objects := mirrorOSVDists(mirroredCodename, ageDeb(ageDebSeed, "8.5.3-0ubuntu1"))
			release := "Date: " + firstDate.Format(time.RFC1123) + "\n" + objects["dists/fixture/Release"]
			kr, err := aptsign.Generate("fixture archive", "archive@fixture.invalid", aptsign.KeyEd25519)
			if err != nil {
				t.Fatal(err)
			}
			signed, err := kr.ClearSign([]byte(release))
			if err != nil {
				t.Fatal(err)
			}
			signed = []byte(strings.ReplaceAll(strings.ReplaceAll(string(signed), "\r\n", "\n"), "\n", newline))
			block, _ := clearsign.Decode(signed)
			if block == nil {
				t.Fatal("the pinned OpenPGP decoder refused the fixture")
			}
			pub, err := kr.PublicKey()
			if err != nil {
				t.Fatal(err)
			}
			ring, err := openpgp.ReadArmoredKeyRing(bytes.NewReader(pub))
			if err != nil {
				t.Fatal(err)
			}
			if _, err := openpgp.CheckDetachedSignature(ring, bytes.NewReader(block.Bytes), block.ArmoredSignature.Body, nil); err != nil {
				t.Fatalf("fixture signature does not verify: %v", err)
			}
			archive.setObject("dists/fixture/InRelease", string(signed))
			const packages = "dists/fixture/universe/binary-amd64/Packages.gz"
			archive.setObject(packages, objects[packages])
			for _, rel := range []string{"dists/fixture/InRelease", packages} {
				if code, _ := mirrorGet(t, s, "/apt/"+rel); code != http.StatusOK {
					t.Fatalf("%s = %d", rel, code)
				}
			}
			sum := sha256.Sum256([]byte(objects[packages]))
			if snap, ok, err := s.auditDB.LookupAptIndex(t.Context(), mirroredCodename, fmt.Sprintf("%x", sum)); err != nil || !ok || !snap.Initial || !snap.ReleaseDate.Equal(firstDate) {
				t.Errorf("verified complete InRelease: snapshot=%+v ok=%v err=%v; want initial Release %s", snap, ok, err, firstDate)
			}
			fresh := now.Add(-time.Hour)
			publishAptIndex(t, s, archive, fresh, ageDeb(ageDebSeed, "8.5.3-0ubuntu1"), ageDeb(ageDebNew, "8.5.4-0ubuntu2"))
			if d := aptDateOf(t, s, "8.5.4-0ubuntu2"); d.DatedBy != audit.AptDatedByRelease || !d.PublishedAt.Equal(fresh) {
				t.Errorf("version added after the initial InRelease = %+v; want Release date %s", d, fresh)
			}
			if code, body := mirrorOSVGet(t, s, ageDebNew); code != http.StatusForbidden {
				t.Errorf("young version after the initial InRelease = %d %q; want 403", code, body)
			}
			if c := lastAgeCheck(t, s, "8.5.4-0ubuntu2"); c.Status != audit.CheckBlock {
				t.Errorf("admission = %+v; want block", c)
			}
		})
	}
}

// archiveServer mirrors two distributions that publish different bytes at one
// pool path, each in a named archive, beside a third codename left in the
// default archive.
func archiveServer(t *testing.T) (s *Server, ubuntu, debian, plain *fixtureArchive) {
	t.Helper()
	ubuntu = newFixtureArchive(t, map[string]string{
		fixtureDeb:                 "\x21<arch>\nnginx as Ubuntu rebuilt it",
		"dists/resolute/InRelease": "ubuntu InRelease",
	})
	debian = newFixtureArchive(t, map[string]string{
		fixtureDeb:               "\x21<arch>\nnginx as Debian built it",
		"dists/trixie/InRelease": "debian InRelease",
	})
	plain = newFixtureArchive(t, map[string]string{
		fallbackDeb:               fallbackDebBody,
		"dists/fixture/InRelease": "default InRelease",
	})
	s = mirrorServer(t)
	s.cfg.AptUpstreams = map[string][]config.AptUpstream{
		"resolute":       {{URL: ubuntu.URL()}},
		"trixie":         {{URL: debian.URL()}},
		mirroredCodename: {{URL: plain.URL()}},
	}
	s.cfg.AptArchives = map[string][]string{"ubuntu": {"resolute"}, "debian": {"trixie"}}
	return s, ubuntu, debian, plain
}

// TestTwoArchivesKeepOnePoolPathApart is issue #336: Ubuntu rebuilds what it
// syncs from Debian under the same version and filename, so one pool path is
// two files. Each archive's URL has to return its own bytes, on the fetch and
// from the cache, and a pin taken on one must not refuse the other.
func TestTwoArchivesKeepOnePoolPathApart(t *testing.T) {
	s, ubuntu, debian, plain := archiveServer(t)
	want := map[string]*fixtureArchive{"ubuntu": ubuntu, "debian": debian}

	for _, pass := range []string{"first fetch", "from cache"} {
		for _, archive := range []string{"ubuntu", "debian"} {
			wantBody, _ := want[archive].object(fixtureDeb)
			code, body := mirrorGet(t, s, "/apt/"+archive+"/"+fixtureDeb)
			if code != http.StatusOK || string(body) != wantBody {
				t.Fatalf("%s: GET /apt/%s/%s = %d %q, want 200 and that archive's own bytes %q", pass, archive, fixtureDeb, code, body, wantBody)
			}
		}
	}
	for archive, a := range want {
		if got := a.count(fixtureDeb); got != 1 {
			t.Errorf("%s upstream served the .deb %d times, want 1: the second request is a cache hit", archive, got)
		}
	}

	ctx := t.Context()
	keys, err := s.typeStore(manifest.TypeApt).List(ctx, manifest.AptPrefix)
	if err != nil {
		t.Fatalf("list the apt tree: %v", err)
	}
	wantKeys := map[string]bool{
		manifest.AptArchiveKey("ubuntu", fixtureDeb): true,
		manifest.AptArchiveKey("debian", fixtureDeb): true,
	}
	if len(keys) != 2 || !wantKeys[keys[0]] || !wantKeys[keys[1]] || keys[0] == keys[1] {
		t.Errorf("stored objects = %v, want one per archive: %v", keys, wantKeys)
	}

	pins, err := s.auditDB.ListChecksums(ctx, manifest.TypeApt, "nginx")
	if err != nil {
		t.Fatalf("list apt checksums: %v", err)
	}
	if len(pins) != 2 {
		t.Fatalf("pins for apt/nginx = %d, want 2: one pool path in two archives is two objects (%+v)", len(pins), pins)
	}
	digests := map[string]string{}
	for _, pin := range pins {
		if !wantKeys[pin.ObjectKey] {
			t.Errorf("pin on %q, want one of %v", pin.ObjectKey, wantKeys)
		}
		if pin.PkgName != "nginx" || pin.PkgVersion != "1.24.0-2ubuntu7.1" {
			t.Errorf("pin on %q is filed under %q/%q, want nginx/1.24.0-2ubuntu7.1", pin.ObjectKey, pin.PkgName, pin.PkgVersion)
		}
		digests[pin.ObjectKey] = pin.Value
	}
	for archive, a := range want {
		body, _ := a.object(fixtureDeb)
		sum := sha256.Sum256([]byte(body))
		key := manifest.AptArchiveKey(archive, fixtureDeb)
		if digests[key] != hex.EncodeToString(sum[:]) {
			t.Errorf("pin on %q = %q, want the digest of the %s bytes", key, digests[key], archive)
		}
	}

	// The cache-origin row is per object as well: each names its own archive.
	for archive, a := range want {
		key := manifest.AptArchiveKey(archive, fixtureDeb)
		req := httptest.NewRequest(http.MethodGet, "/apt/"+archive+"/"+fixtureDeb, nil)
		store := s.typeStore(manifest.TypeApt)
		id, _, err := identifyObject(ctx, store, key)
		if err != nil {
			t.Fatalf("%q is not cached: %v", key, err)
		}
		if got, wantOrigin := s.cachedOrigin(req, key, cachedObject{store: store, id: id}), a.URL()+"/"+fixtureDeb; got != wantOrigin {
			t.Errorf("cache origin of %q = %q, want %q", key, got, wantOrigin)
		}
		if base, fresh := s.aptRoutes.get(key); !fresh || base != a.URL() {
			t.Errorf("route cache for %q = %q/%v, want %q", key, base, fresh, a.URL())
		}
	}

	// The default pool asks the roots of codenames in no archive, and no
	// named archive answers for it.
	if code, body := mirrorGet(t, s, "/apt/"+fallbackDeb); code != http.StatusOK || string(body) != fallbackDebBody {
		t.Errorf("default pool GET = %d %q, want 200 from the codename in no archive", code, body)
	}
	if code, _ := mirrorGet(t, s, "/apt/"+fixtureDeb); code != http.StatusNotFound {
		t.Errorf("GET /apt/%s = %d, want 404: only named archives publish it", fixtureDeb, code)
	}
	if code, _ := mirrorGet(t, s, "/apt/ubuntu/"+fallbackDeb); code != http.StatusNotFound {
		t.Errorf("GET /apt/ubuntu/%s = %d, want 404: the ubuntu archive does not publish it", fallbackDeb, code)
	}
	if got := plain.count(fixtureDeb) + ubuntu.count(fallbackDeb) + debian.count(fallbackDeb); got != 0 {
		t.Errorf("%d fetches crossed an archive boundary, want 0", got)
	}
}

// TestArchiveDistsAnswerUnderTheirOwnRoot covers the dists/ half and the two
// 404 bodies an operator reads after moving a codename into an archive.
func TestArchiveDistsAnswerUnderTheirOwnRoot(t *testing.T) {
	s, _, _, _ := archiveServer(t)

	for path, want := range map[string]string{
		"/apt/ubuntu/dists/resolute/InRelease": "ubuntu InRelease",
		"/apt/debian/dists/trixie/InRelease":   "debian InRelease",
		"/apt/dists/fixture/InRelease":         "default InRelease",
	} {
		if code, body := mirrorGet(t, s, path); code != http.StatusOK || string(body) != want {
			t.Errorf("GET %s = %d %q, want 200 %q", path, code, body, want)
		}
	}
	keys, err := s.typeStore(manifest.TypeApt).List(t.Context(), manifest.AptPrefix)
	if err != nil {
		t.Fatalf("list the apt tree: %v", err)
	}
	stored := strings.Join(keys, " ")
	for _, want := range []string{
		"packages/apt/ubuntu/dists/resolute/InRelease",
		"packages/apt/debian/dists/trixie/InRelease",
		"packages/apt/dists/fixture/InRelease",
	} {
		if !strings.Contains(" "+stored+" ", " "+want+" ") {
			t.Errorf("store holds %q, want %q among them", stored, want)
		}
	}

	for path, wantIn := range map[string][]string{
		// A codename in a named archive, asked for at the default root.
		"/apt/dists/resolute/InRelease": {`"resolute"`, `archive "ubuntu"`, "/apt/ubuntu/dists/resolute/"},
		// An archive the config does not declare.
		"/apt/fedora/dists/resolute/InRelease": {`apt archive "fedora" is not declared`, "debian, ubuntu"},
		"/apt/fedora/" + fixtureDeb:            {`apt archive "fedora" is not declared`, "debian, ubuntu"},
		// A codename asked for under an archive it is not in.
		"/apt/debian/dists/resolute/InRelease": {`archive "ubuntu"`, "/apt/ubuntu/dists/resolute/"},
		"/apt/ubuntu/dists/fixture/InRelease":  {"/apt/dists/fixture/"},
	} {
		code, body := mirrorGet(t, s, path)
		if code != http.StatusNotFound {
			t.Errorf("GET %s = %d, want 404", path, code)
		}
		for _, want := range wantIn {
			if !strings.Contains(string(body), want) {
				t.Errorf("GET %s body = %q, want it to contain %q", path, body, want)
			}
		}
	}
}

// TestNoArchivesKeepsTheDefaultKeys pins the install that mirrors one
// distribution: with apt_archives unset the object, the pin and the route are
// keyed as they were before the key existed, and /apt/<name>/ is still a 404.
func TestNoArchivesKeepsTheDefaultKeys(t *testing.T) {
	archive := newFixtureArchive(t, map[string]string{fixtureDeb: fixtureDebBody})
	s := mirrorServer(t, archive)

	if code, _ := mirrorGet(t, s, "/apt/"+fixtureDeb); code != http.StatusOK {
		t.Fatalf("pool fetch = %d, want 200", code)
	}
	const key = "packages/apt/" + fixtureDeb
	keys, err := s.typeStore(manifest.TypeApt).List(t.Context(), manifest.AptPrefix)
	if err != nil || len(keys) != 1 || keys[0] != key {
		t.Errorf("stored objects = %v (%v), want [%q]", keys, err, key)
	}
	pins, err := s.auditDB.ListChecksums(t.Context(), manifest.TypeApt, "")
	if err != nil || len(pins) != 1 || pins[0].ObjectKey != key {
		t.Errorf("pins = %+v (%v), want one on %q", pins, err, key)
	}
	if base, fresh := s.aptRoutes.get(key); !fresh || base != archive.URL() {
		t.Errorf("route cache for %q = %q/%v, want %q", key, base, fresh, archive.URL())
	}
	code, body := mirrorGet(t, s, "/apt/ubuntu/"+fixtureDeb)
	if code != http.StatusNotFound || !strings.Contains(string(body), "apt_archives is not set") {
		t.Errorf("GET /apt/ubuntu/... = %d %q, want 404 saying apt_archives is not set", code, body)
	}
}

// TestNamedArchiveDiscoveryRowNamesTheSource checks the discovery row of a
// named archive's .deb against the default archive's: the source package, off
// a key that carries one more segment.
func TestNamedArchiveDiscoveryRowNamesTheSource(t *testing.T) {
	s, serving := debianMirrorServer(t, debianSSLDevDeb, false)
	s.cfg.AptArchives = map[string][]string{"debian": {"trixie", "trixie-security"}}

	if code, body := mirrorGet(t, s, "/apt/debian/"+debianSSLDevDeb); code != http.StatusOK || string(body) != debianSSLDevBody {
		t.Fatalf("pool miss = %d body %q, want 200 and the archive's bytes", code, body)
	}
	row := waitForPoolRow(t, s, "openssl", 1)
	if row.PkgVersion != "3.5.7-1~deb13u3" {
		t.Errorf("pkg_version = %q, want the .deb's own", row.PkgVersion)
	}
	if row.UpstreamURL != serving.URL()+"/"+debianSSLDevDeb {
		t.Errorf("upstream_url = %q, want the archive that served it", row.UpstreamURL)
	}
	if code, _ := mirrorGet(t, s, "/apt/debian/"+debianSSLDevDeb); code != http.StatusOK {
		t.Fatalf("pool hit = %d, want 200", code)
	}
	waitForPoolRow(t, s, "openssl", 2)
	requireNoPoolRow(t, s, "libssl-dev")
}

// TestUsageDocumentsAptArchives holds docs/usage.md to what the server does:
// the two 404 bodies an operator pastes into a search are the handler's own,
// the per-archive URL and key are shown, and neither the page nor the route
// cache's comment still says two real archives never disagree on a pool path.
func TestUsageDocumentsAptArchives(t *testing.T) {
	raw, err := os.ReadFile("../../docs/usage.md")
	if err != nil {
		t.Fatalf("read usage.md: %v", err)
	}
	doc := string(raw)

	s, _, _, _ := archiveServer(t)
	for _, path := range []string{"/apt/dists/resolute/InRelease", "/apt/fedora/dists/resolute/InRelease"} {
		code, body := mirrorGet(t, s, path)
		if code != http.StatusNotFound {
			t.Fatalf("GET %s = %d, want 404", path, code)
		}
		if msg := strings.TrimSpace(string(body)); !strings.Contains(doc, msg) {
			t.Errorf("usage.md does not carry the refusal %s answers with: %q", path, msg)
		}
	}

	section := func(heading, next string) string {
		_, after, ok := strings.Cut(doc, "\n"+heading+"\n")
		if !ok {
			t.Fatalf("usage.md has no %q heading", heading)
		}
		body, _, _ := strings.Cut(after, "\n"+next)
		return body
	}
	for _, sec := range []struct {
		heading, next string
		wants         []string
	}{
		{"### Mirroring an upstream archive", "### ", []string{
			`"apt_archives": {`,
			`"ubuntu": ["resolute", "resolute-updates", "resolute-security"]`,
			`"debian": ["trixie", "trixie-updates", "trixie-security"]`,
			"/apt/<archive>/pool/",
		}},
		{"#### Resolving a pool path", "#### ", []string{"/apt/debian/pool/", "packages/apt/debian/pool/"}},
		{"## Storage Layout", "## ", []string{"packages/apt/debian/pool/", "/apt/<archive>/"}},
	} {
		body := section(sec.heading, sec.next)
		for _, want := range sec.wants {
			if !strings.Contains(body, want) {
				t.Errorf("usage.md %q does not show %q", sec.heading, want)
			}
		}
	}
	if !strings.Contains(doc, "### bodega pkg checksum clear\n\n```text\nbodega pkg checksum clear <type> <name> [--version VER] [--archive NAME]\n```") {
		t.Error("usage.md's pkg checksum clear synopsis does not document --archive")
	}

	src, err := os.ReadFile("apt_mirror.go")
	if err != nil {
		t.Fatalf("read apt_mirror.go: %v", err)
	}
	for name, text := range map[string]string{"docs/usage.md": doc, "apt_mirror.go": string(src)} {
		for _, stale := range []string{"Real Debian and Ubuntu archives do not do", "Debian and Ubuntu archives do not do that"} {
			if strings.Contains(strings.Join(strings.Fields(strings.ReplaceAll(text, "//", "")), " "), stale) {
				t.Errorf("%s still says %q: Ubuntu rebuilds what it syncs from Debian under one filename", name, stale)
			}
		}
	}
}

// indexedArchive serves codename's dists/ tree with a Packages listing each
// pool path at the bytes listed, and serves the bytes in served from its pool.
func indexedArchive(t *testing.T, codename string, listed, served map[string]string) *fixtureArchive {
	t.Helper()
	kr, err := aptsign.Generate("fixture archive", "archive@fixture.invalid", aptsign.KeyEd25519)
	if err != nil {
		t.Fatalf("generate fixture key: %v", err)
	}
	var packages strings.Builder
	for _, poolPath := range sortedKeys(listed) {
		packages.WriteString(fixturePackages(poolPath, listed[poolPath]))
	}
	objects := fixtureDistsFor(t, kr, codename, packages.String(), "amd64")
	maps.Copy(objects, served)
	return newFixtureArchive(t, objects)
}

func sortedKeys(m map[string]string) []string {
	return slices.Sorted(maps.Keys(m))
}

func sha256Of(body string) string {
	sum := sha256.Sum256([]byte(body))
	return hex.EncodeToString(sum[:])
}

// B196 requirement 1: bytes the paragraph naming their path does not list are
// refused, recorded, and neither stored nor pinned, and the next request asks
// upstream again.
func TestPoolRefusesBytesTheParagraphDoesNotList(t *testing.T) {
	const served = "\x21<arch>\nnginx from another build"
	archive := indexedArchive(t, mirroredCodename, map[string]string{fixtureDeb: fixtureDebBody}, map[string]string{fixtureDeb: served})
	s := mirrorServer(t, archive)

	code, body := mirrorGet(t, s, "/apt/"+fixtureDeb)
	if code != http.StatusBadGateway {
		t.Fatalf("GET a .deb its paragraph does not describe = %d %q, want 502", code, body)
	}
	for _, want := range []string{fixtureDeb, archive.URL(), sha256Of(fixtureDebBody), sha256Of(served)} {
		if !strings.Contains(string(body), want) {
			t.Errorf("refusal does not name %q:\n%s", want, body)
		}
	}
	inc := bodyIncident(t, string(body), checkChecksum)
	rows, err := s.auditDB.Query(t.Context(), audit.Filter{EventType: audit.EventCache})
	if err != nil {
		t.Fatalf("query: %v", err)
	}
	matched := false
	for _, row := range rows {
		matched = matched || (row.Status == audit.CacheChecksumMismatch && strings.Contains(row.Details, `"incident":"`+inc+`"`))
	}
	if !matched {
		t.Errorf("no checksum_mismatch row carries the refusal's incident %s: %+v", inc, rows)
	}

	key := manifest.AptKey(fixtureDeb)
	if info, err := s.typeStore(manifest.TypeApt).Head(t.Context(), key); err != nil || (info != nil && info.Exists) {
		t.Errorf("the refused bytes were stored: %+v %v", info, err)
	}
	if pin, err := s.auditDB.GetChecksum(t.Context(), key); err != nil || (pin != nil && pin.Value != "") {
		t.Errorf("the refused bytes were pinned: %+v %v", pin, err)
	}

	if code, _ := mirrorGet(t, s, "/apt/"+fixtureDeb); code != http.StatusBadGateway {
		t.Errorf("second GET = %d, want 502 again", code)
	}
	if got := archive.count(fixtureDeb); got != 2 {
		t.Errorf("upstream GETs = %d, want 2: the second request asks upstream again", got)
	}

	archive.setObject(fixtureDeb, fixtureDebBody)
	if code, body := mirrorGet(t, s, "/apt/"+fixtureDeb); code != http.StatusOK || string(body) != fixtureDebBody {
		t.Errorf("GET once the pool serves the listed build = %d %q, want 200", code, body)
	}
}

// B196 requirement 2: a path one codename's paragraph names is fetched from
// that codename's roots, even when another root of the archive sorts first and
// holds a different file at the path. That other root is issue #336's Debian.
func TestPoolFetchesANamedPathFromItsCodenamesRoot(t *testing.T) {
	a := indexedArchive(t, "named", nil, nil)
	b := indexedArchive(t, "named", nil, nil)
	if a.URL() > b.URL() {
		a, b = b, a
	}
	decoy, home := a, b
	const decoyBody = "\x21<arch>\nnginx as the other distribution built it"
	kr, err := aptsign.Generate("fixture archive", "archive@fixture.invalid", aptsign.KeyEd25519)
	if err != nil {
		t.Fatalf("generate fixture key: %v", err)
	}
	for rel, body := range fixtureDistsFor(t, kr, "named", fixturePackages(fixtureDeb, fixtureDebBody), "amd64") {
		home.setObject(rel, body)
	}
	home.setObject(fixtureDeb, fixtureDebBody)
	for rel, body := range fixtureDistsFor(t, kr, "other", fixturePackages(fallbackDeb, fallbackDebBody), "amd64") {
		decoy.setObject(rel, body)
	}
	decoy.setObject(fixtureDeb, decoyBody)

	s := mirrorServer(t)
	s.cfg.AptUpstreams = map[string][]config.AptUpstream{
		"named": {{URL: home.URL()}},
		"other": {{URL: decoy.URL()}},
	}
	if got := s.cfg.AptPoolUpstreamsIn(""); len(got) != 2 || got[0] != decoy.URL() {
		t.Fatalf("pool roots = %v, want the decoy %s sorted first", got, decoy.URL())
	}

	code, body := mirrorGet(t, s, "/apt/"+fixtureDeb)
	if code != http.StatusOK || string(body) != fixtureDebBody {
		t.Fatalf("GET %s = %d %q, want 200 and the named codename's build", fixtureDeb, code, body)
	}
	if got := decoy.count(fixtureDeb); got != 0 {
		t.Errorf("the root no paragraph points at served the .deb %d times, want 0", got)
	}
}

// B196 requirement 3: two codenames of one archive listing one pool path with
// different digests is refused before any upstream is asked, the body names
// both and apt_archives, and the build logs it once at ERROR.
func TestPoolRefusesAPathTwoCodenamesListDifferently(t *testing.T) {
	const debianBody = "\x21<arch>\nnginx as Debian built it"
	ubuntu := indexedArchive(t, "resolute", map[string]string{fixtureDeb: fixtureDebBody}, map[string]string{fixtureDeb: fixtureDebBody})
	debian := indexedArchive(t, "trixie", map[string]string{fixtureDeb: debianBody}, map[string]string{fixtureDeb: debianBody})
	s := mirrorServer(t)
	s.cfg.AptUpstreams = map[string][]config.AptUpstream{
		"resolute": {{URL: ubuntu.URL()}},
		"trixie":   {{URL: debian.URL()}},
	}
	var logged syncBuffer
	s.logger = slog.New(slog.NewTextHandler(&logged, &slog.HandlerOptions{Level: slog.LevelInfo}))

	for range 2 {
		code, body := mirrorGet(t, s, "/apt/"+fixtureDeb)
		if code != http.StatusBadGateway {
			t.Fatalf("GET a path two codenames list differently = %d %q, want 502", code, body)
		}
		for _, want := range []string{fixtureDeb, "resolute", "trixie", sha256Of(fixtureDebBody), sha256Of(debianBody), "apt_archives"} {
			if !strings.Contains(string(body), want) {
				t.Errorf("refusal does not name %q:\n%s", want, body)
			}
		}
	}
	if got := ubuntu.count(fixtureDeb) + debian.count(fixtureDeb); got != 0 {
		t.Errorf("upstream GETs of the conflicting path = %d, want 0", got)
	}
	var conflictLines []string
	for line := range strings.Lines(logged.String()) {
		if strings.Contains(line, "level=ERROR") && strings.Contains(line, "apt_archives") {
			conflictLines = append(conflictLines, line)
		}
	}
	if len(conflictLines) != 1 || !strings.Contains(conflictLines[0], `codenames="resolute trixie"`) || !strings.Contains(conflictLines[0], "paths=1") {
		t.Errorf("ERROR lines naming the conflict = %q, want one with both codenames and the count", conflictLines)
	}

	// The remedy the body names: each distribution in an archive of its own.
	s.cfg.AptArchives = map[string][]string{"ubuntu": {"resolute"}, "debian": {"trixie"}}
	if code, body := mirrorGet(t, s, "/apt/debian/"+fixtureDeb); code != http.StatusOK || string(body) != debianBody {
		t.Errorf("GET /apt/debian/%s after apt_archives = %d %q, want Debian's build", fixtureDeb, code, body)
	}
}

// B196 requirement 4: a cached build whose pin disagrees with the paragraph
// naming its path is dropped with its pin and fetched again, which is how a
// server that pinned the wrong distribution's build corrects itself.
func TestPoolReplacesACachedBuildItsParagraphDisagreesWith(t *testing.T) {
	const stale = "\x21<arch>\nnginx as Debian built it"
	archive := indexedArchive(t, mirroredCodename, map[string]string{fixtureDeb: fixtureDebBody}, map[string]string{fixtureDeb: fixtureDebBody})
	s := mirrorServer(t, archive)
	var logged syncBuffer
	s.logger = slog.New(slog.NewTextHandler(&logged, &slog.HandlerOptions{Level: slog.LevelInfo}))

	ctx := t.Context()
	key := manifest.AptKey(fixtureDeb)
	if err := s.typeStore(manifest.TypeApt).Put(ctx, key, []byte(stale)); err != nil {
		t.Fatalf("seed the stale build: %v", err)
	}
	if err := s.auditDB.StoreChecksum(ctx, key, manifest.TypeApt, "nginx", "1.24.0-2ubuntu7.1", "sha256", sha256Of(stale), "computed"); err != nil {
		t.Fatalf("seed the stale pin: %v", err)
	}

	for range 2 {
		if code, body := mirrorGet(t, s, "/apt/"+fixtureDeb); code != http.StatusOK || string(body) != fixtureDebBody {
			t.Fatalf("GET = %d %q, want 200 and the listed build", code, body)
		}
	}
	if got := archive.count(fixtureDeb); got != 1 {
		t.Errorf("upstream GETs = %d, want 1: refetched once, then served from the cache", got)
	}
	if pin, err := s.auditDB.GetChecksum(ctx, key); err != nil || pin == nil || pin.Value != sha256Of(fixtureDebBody) {
		t.Errorf("pin = %+v %v, want the listed digest", pin, err)
	}
	var warned bool
	for line := range strings.Lines(logged.String()) {
		warned = warned || (strings.Contains(line, "level=WARN") && strings.Contains(line, sha256Of(stale)) && strings.Contains(line, sha256Of(fixtureDebBody)))
	}
	if !warned {
		t.Errorf("no WARN names both digests:\n%s", logged.String())
	}
}

// b196DocRefusals renders the two refusals "Resolving a pool path" quotes, at
// the example values the section uses, under a pinned incident.
func b196DocRefusals(t *testing.T) []string {
	t.Helper()
	saved := newIncident
	newIncident = func() string { return "3f2a9c1e7b04" }
	t.Cleanup(func() { newIncident = saved })
	const poolPath = "pool/main/p/pkgconf/pkgconf_2.5.1-4_amd64.deb"
	ubuntu, debian := sha256Of("pkgconf as Ubuntu built it"), sha256Of("pkgconf as Debian built it")
	s := mirrorServer(t)
	mismatch := s.aptParagraphMismatch(t.Context(), manifest.AptKey(poolPath), "http://archive.ubuntu.com/ubuntu", poolPath, "pkgconf",
		aptPoolStanza{sha256: ubuntu, size: 63542, codename: "resolute"}, debian, 64410)
	conflict := aptPoolConflictRefusal("", poolPath, "pkgconf", aptPoolConflict{codenames: [2]string{"resolute", "trixie"}, digests: [2]string{ubuntu, debian}})
	return []string{mismatch.text(), conflict.text()}
}

// TestUsageDocumentsPoolResolution is B196 requirement 6: the section says the
// index decides before the probe and quotes each refusal as a client gets it.
func TestUsageDocumentsPoolResolution(t *testing.T) {
	raw, err := os.ReadFile("../../docs/usage.md")
	if err != nil {
		t.Fatalf("read usage.md: %v", err)
	}
	_, after, ok := strings.Cut(string(raw), "\n#### Resolving a pool path\n")
	if !ok {
		t.Fatal("usage.md has no Resolving a pool path heading")
	}
	section, _, _ := strings.Cut(after, "\n#### ")
	for _, body := range b196DocRefusals(t) {
		if !strings.Contains(section, body) {
			t.Errorf("Resolving a pool path does not quote the refusal a client gets:\n%s", body)
		}
	}
	for _, want := range []string{"`Packages` paragraph", "`HEAD`", "apt_archives", "bodega pkg checksum clear"} {
		if !strings.Contains(section, want) {
			t.Errorf("Resolving a pool path does not mention %q", want)
		}
	}
}

// Every rebuild, complete or not, picks one Packages document per triple out
// of the build's own read (a cache replay included), the previous index and
// the file last served to a client, by when bodega read each from upstream,
// and files that document's paragraphs under that document's read time.
func TestPoolIndexChoosesEachDocumentByUpstreamRead(t *testing.T) {
	const triple = mirroredCodename + "/main/amd64"
	const other = mirroredCodename + "/main/arm64"
	key := manifest.AptKey(fixtureDeb)
	older := time.Date(2026, 11, 1, 0, 0, 0, 0, time.UTC)
	newer := older.Add(time.Hour)
	oldest := older.Add(-time.Hour)
	doc := func(tr, sum string, at time.Time) aptPoolDocument {
		return aptPoolDocument{triple: tr, at: at,
			stanzas: map[string]aptPoolStanza{key: {sha256: sum, size: 1, codename: mirroredCodename}}}
	}
	emptyIndex := func() *aptPoolIndex {
		return &aptPoolIndex{byKey: map[string]aptPoolStanza{}, shadow: map[string][]aptPoolStanza{},
			conflicts: map[string]aptPoolConflict{}, archives: map[string]string{mirroredCodename: ""},
			indexed: map[string]bool{}, acquired: map[string]time.Time{}, documents: map[string]map[string]aptPoolStanza{}}
	}
	type source struct {
		current, prev, served *aptPoolDocument
	}
	ptr := func(d aptPoolDocument) *aptPoolDocument { return &d }
	cases := []struct {
		name string
		src  source
		want string
		at   time.Time
	}{
		{"current cache replay vs newer previous index", source{current: ptr(doc(triple, "cur", older)), prev: ptr(doc(triple, "prev", newer))}, "prev", newer},
		{"current read vs older previous index", source{current: ptr(doc(triple, "cur", newer)), prev: ptr(doc(triple, "prev", older))}, "cur", newer},
		{"current cache replay vs newer served", source{current: ptr(doc(triple, "cur", older)), served: ptr(doc(triple, "served", newer))}, "served", newer},
		{"current read vs older served", source{current: ptr(doc(triple, "cur", newer)), served: ptr(doc(triple, "served", older))}, "cur", newer},
		{"previous index vs newer served", source{current: ptr(doc(triple, "cur", oldest)), prev: ptr(doc(triple, "prev", older)), served: ptr(doc(triple, "served", newer))}, "served", newer},
		{"previous index vs older served", source{current: ptr(doc(triple, "cur", oldest)), prev: ptr(doc(triple, "prev", newer)), served: ptr(doc(triple, "served", older))}, "prev", newer},
		{"previous index vs served replay with no read time", source{current: ptr(doc(triple, "cur", oldest)), prev: ptr(doc(triple, "prev", older)), served: ptr(doc(triple, "served", time.Time{}))}, "prev", older},
		{"broken newer current vs whole older previous index", source{current: func() *aptPoolDocument { d := doc(triple, "cur", newer); d.broken = true; return &d }(), prev: ptr(doc(triple, "prev", older))}, "prev", older},
	}
	for _, complete := range []bool{true, false} {
		for _, tc := range cases {
			t.Run(fmt.Sprintf("complete=%v/%s", complete, tc.name), func(t *testing.T) {
				var prev *aptPoolIndex
				if tc.src.prev != nil {
					prev = emptyIndex()
					prev.carryDocuments(mirroredCodename, map[string]aptPoolDocument{triple: *tc.src.prev})
				}
				served := &aptServedIndexes{}
				if tc.src.served != nil {
					served.record(mirroredCodename, "", triple, tc.src.served.stanzas, "", tc.src.served.at)
				}
				current := map[string]aptPoolDocument{triple: *tc.src.current}
				// A parse break fails the build, so a broken read is never part of a complete one.
				idx := emptyIndex()
				idx.carryDocuments(mirroredCodename, served.choose(prev, mirroredCodename, "", current, complete && !tc.src.current.broken))
				if got := idx.byKey[key].sha256; got != tc.want {
					t.Errorf("paragraph came from %q, want %q", got, tc.want)
				}
				if got := idx.acquired[triple]; !got.Equal(tc.at) {
					t.Errorf("document filed as read at %v, want %v, the read time of the copy whose paragraphs it holds", got, tc.at)
				}
			})
		}
	}

	t.Run("complete read drops a triple its Release no longer lists", func(t *testing.T) {
		prev := emptyIndex()
		prev.carryDocuments(mirroredCodename, map[string]aptPoolDocument{other: doc(other, "prev", newer)})
		idx := emptyIndex()
		idx.carryDocuments(mirroredCodename, (&aptServedIndexes{}).choose(prev, mirroredCodename, "", map[string]aptPoolDocument{}, true))
		if idx.indexed[other] {
			t.Error("a complete read kept a document its Release no longer lists")
		}
	})
	t.Run("failed read keeps every triple it could not reach", func(t *testing.T) {
		prev := emptyIndex()
		prev.carryDocuments(mirroredCodename, map[string]aptPoolDocument{other: doc(other, "prev", older)})
		idx := emptyIndex()
		idx.carryDocuments(mirroredCodename, (&aptServedIndexes{}).choose(prev, mirroredCodename, "", map[string]aptPoolDocument{triple: doc(triple, "cur", newer)}, false))
		if !idx.indexed[other] || !idx.acquired[other].Equal(older) {
			t.Error("a failed read lost a document only the previous index held, or restamped it")
		}
	})
}

// F120 requirement 5: one fetch through a named archive writes the discovery
// and admission rows the default layout writes for the same path, except the
// upstream URL, which is the root the request asked. `bodega discover` and a
// promotion into policy key on the package name and version, so a row filed
// under a name carrying the archive would be a package nobody promotes.
func TestANamedArchiveFetchWritesTheDefaultLayoutsRows(t *testing.T) {
	type rows struct {
		discovery audit.DiscoveryRow
		admission audit.Admission
	}
	fetch := func(archive string) (rows, string) {
		upstream := newFixtureArchive(t, map[string]string{fixtureDeb: fixtureDebBody})
		s := mirrorServer(t, upstream)
		s.discoverMode = "observe"
		root := "/apt/"
		if archive != "" {
			s.cfg.AptArchives = map[string][]string{archive: {mirroredCodename}}
			root += archive + "/"
		}
		if code, body := mirrorGet(t, s, root+fixtureDeb); code != http.StatusOK || string(body) != fixtureDebBody {
			t.Fatalf("GET %s%s = %d %q, want 200", root, fixtureDeb, code, body)
		}
		var got rows
		got.discovery = waitForPoolRow(t, s, "nginx", 1)
		admissions, err := s.auditDB.Admissions(t.Context(), audit.AdmissionFilter{PkgType: manifest.TypeApt})
		if err != nil || len(admissions) != 1 {
			t.Fatalf("apt admission rows = %+v %v, want one", admissions, err)
		}
		got.admission = admissions[0]
		return got, upstream.URL()
	}
	plain, plainRoot := fetch("")
	named, namedRoot := fetch("ubuntu")

	if want := plainRoot + "/" + fixtureDeb; plain.discovery.UpstreamURL != want {
		t.Errorf("default layout's upstream URL = %q, want %q", plain.discovery.UpstreamURL, want)
	}
	if want := namedRoot + "/" + fixtureDeb; named.discovery.UpstreamURL != want {
		t.Errorf("named archive's upstream URL = %q, want the root it asked, %q", named.discovery.UpstreamURL, want)
	}
	for _, c := range []struct{ what, got, want string }{
		{"discovery package", named.discovery.PkgName, plain.discovery.PkgName},
		{"discovery version", named.discovery.PkgVersion, plain.discovery.PkgVersion},
		{"discovery decision", named.discovery.Decision, plain.discovery.Decision},
		{"admission package", named.admission.PkgName, plain.admission.PkgName},
		{"admission version", named.admission.PkgVersion, plain.admission.PkgVersion},
		{"admission decision", named.admission.Decision, plain.admission.Decision},
	} {
		if c.got != c.want {
			t.Errorf("%s under archive ubuntu = %q, want the default layout's %q", c.what, c.got, c.want)
		}
	}
	if plain.admission.PkgName != "nginx" || plain.admission.PkgVersion != "1.24.0-2ubuntu7.1" {
		t.Errorf("admission names %s %s, want nginx 1.24.0-2ubuntu7.1", plain.admission.PkgName, plain.admission.PkgVersion)
	}
}

// F120 requirement 6: "apt under a profile" says where a filtered codename
// over a named archive is served, and the OSV gate's limits name the one path
// it cannot place in a release rather than a server mirroring two releases.
func TestUsageDocumentsArchiveScopedGates(t *testing.T) {
	raw, err := os.ReadFile("../../docs/usage.md")
	if err != nil {
		t.Fatalf("read usage.md: %v", err)
	}
	doc := string(raw)
	_, profile, ok := strings.Cut(doc, "\n#### apt under a profile\n")
	if !ok {
		t.Fatal(`usage.md has no "#### apt under a profile" heading`)
	}
	profile, _, _ = strings.Cut(profile, "\n#### ")
	for _, want := range []string{"[`apt_archives`](#apt_archives) archive", "`/apt/<archive>/dists/noble-web/`", "`/apt/<archive>/pool/`"} {
		if !strings.Contains(profile, want) {
			t.Errorf(`"apt under a profile" does not say %q`, want)
		}
	}
	_, osv, ok := strings.Cut(doc, "\n**A mirrored `.deb` is checked at the pool.**")
	if !ok {
		t.Fatal("usage.md has no paragraph on the OSV gate at the pool")
	}
	osv, _, _ = strings.Cut(osv, "\n**Sync fetches the aggregate archive")
	if strings.Contains(osv, "span more than one release") {
		t.Error("the OSV gate's limits still say a server mirroring two releases is served unchecked")
	}
	for _, want := range []string{
		"No mirrored `Packages` paragraph of the request's archive names the pool path.",
		"This is the one `.deb` the gate cannot place in a release",
		"refused when either lists the version as vulnerable",
	} {
		if !strings.Contains(osv, want) {
			t.Errorf("the OSV gate's limits do not say %q", want)
		}
	}
}

// archesArchive serves one codename whose Release declares each of arches
// under every component in packages, with a gzipped Packages per
// component/arch, and the objects in extra. It is the layout Debian
// publishes, where one pocket carries an index per declared architecture.
func archesArchive(t testing.TB, codename string, arches []string, packages map[string]string, extra map[string]string) *fixtureArchive {
	t.Helper()
	objects := map[string]string{}
	var digests, components []string
	for _, rel := range slices.Sorted(maps.Keys(packages)) {
		gz := gzipFixture(packages[rel])
		sum := sha256.Sum256(gz)
		digests = append(digests, fmt.Sprintf(" %s %d %s.gz", hex.EncodeToString(sum[:]), len(gz), rel))
		objects["dists/"+codename+"/"+rel+".gz"] = string(gz)
		if comp, _, ok := strings.Cut(rel, "/binary-"); ok && !slices.Contains(components, comp) {
			components = append(components, comp)
		}
	}
	objects["dists/"+codename+"/Release"] = strings.Join(append([]string{
		"Origin: Debian",
		"Codename: " + codename,
		"Components: " + strings.Join(components, " "),
		"Architectures: " + strings.Join(arches, " "),
		"SHA256:",
	}, append(digests, "")...), "\n")
	maps.Copy(objects, extra)
	return newFixtureArchive(t, objects)
}

// generatedPackages is n paragraphs for component and arch, each the size of
// a real one: a Description of several lines is most of an Ubuntu paragraph.
func generatedPackages(component, arch string, n int) string {
	var b strings.Builder
	for i := range n {
		name := fmt.Sprintf("pkg-%s-%d", component, i)
		fmt.Fprintf(&b, "Package: %s\nSource: src-%s-%d (1:%d.0-1)\nVersion: 1:%d.0-1\nArchitecture: %s\nMaintainer: Fixture Maintainers <fixture@example.invalid>\nInstalled-Size: %d\nDepends: libc6 (>= 2.38), libssl3t64 (>= 3.0.0), zlib1g (>= 1:1.2.0)\nSection: %s/net\nPriority: optional\nFilename: pool/%s/p/%s/%s_%d.0-1_%s.deb\nSize: %d\nSHA256: %064x\nDescription: generated package %d for the pool index heap test\n This paragraph is sized like one an archive publishes, so a stanza that\n kept a slice of it would keep the whole paragraph alive with it.\n .\n It carries no meaning beyond its length and its Filename.\n\n",
			name, component, i/3, i, i, arch, 100+i, component, component, name, name, i, arch, 4096+i, i, i)
	}
	return b.String()
}

// B198 requirement 3: the index holds the fields of each paragraph and
// nothing of the Packages body they came from, so what a build keeps is
// bounded by the paragraphs rather than by the bytes upstream published.
func TestPoolIndexKeepsNoPackagesBody(t *testing.T) {
	const perTriple = 50_000
	// Built inside the call so no plain body outlives the fixture, which
	// keeps only the gzipped form.
	archive := archesArchive(t, mirroredCodename, []string{"amd64", "arm64"}, func() map[string]string {
		packages := map[string]string{}
		for _, comp := range []string{"main", "universe"} {
			for _, arch := range []string{"amd64", "arm64"} {
				packages[comp+"/binary-"+arch+"/Packages"] = generatedPackages(comp, arch, perTriple)
			}
		}
		return packages
	}(), nil)
	s := mirrorServer(t, archive)
	// The audit trail records every paragraph it reads into SQLite, which is
	// its own cost and not the index's.
	db := s.auditDB
	s.auditDB = nil
	defer func() { s.auditDB = db }()

	var before, after runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&before)
	idx := s.buildAptPoolIndex(t.Context(), []string{mirroredCodename})
	runtime.GC()
	runtime.ReadMemStats(&after)

	if len(idx.failed) > 0 {
		t.Fatalf("build failed: %v", idx.failed)
	}
	if got := len(idx.byKey); got != 4*perTriple {
		t.Fatalf("index holds %d paths, want %d", got, 4*perTriple)
	}
	grewMB := (float64(after.HeapAlloc) - float64(before.HeapAlloc)) / (1 << 20)
	t.Logf("live heap grew %.1f MB across a build of %d paragraphs over 4 triples", grewMB, len(idx.byKey))
	if grewMB > 150 {
		t.Errorf("live heap grew %.1f MB, want at most 150 MB", grewMB)
	}
	runtime.KeepAlive(idx)
}

// B198 requirement 2: a host of an architecture apt_architectures leaves out
// still updates and installs. Its dists/ files forward unchanged, its .deb is
// served on the probe-and-pin path because no indexed paragraph names it,
// and every build says once which architectures it skipped.
func TestPoolServesAnArchitectureTheIndexSkips(t *testing.T) {
	const armDeb = "pool/main/n/nginx/nginx_1.24.0-2ubuntu7.1_arm64.deb"
	const armBody = "\x21<arch>\nfixture nginx arm64 bytes"
	archive := archesArchive(t, mirroredCodename, []string{"amd64", "arm64"}, map[string]string{
		"main/binary-amd64/Packages": fixturePackages(fixtureDeb, fixtureDebBody),
		"main/binary-arm64/Packages": fixturePackages(armDeb, armBody),
	}, map[string]string{fixtureDeb: fixtureDebBody, armDeb: armBody})
	s := mirrorServer(t, archive)
	s.cfg.AptArchitectures = []string{"amd64"}
	var logged syncBuffer
	s.logger = slog.New(slog.NewTextHandler(&logged, &slog.HandlerOptions{Level: slog.LevelInfo}))

	armPackages := "dists/" + mirroredCodename + "/main/binary-arm64/Packages.gz"
	want, _ := archive.object(armPackages)
	if code, body := mirrorGet(t, s, "/apt/"+armPackages); code != http.StatusOK || string(body) != want {
		t.Fatalf("GET the arm64 Packages = %d (%d bytes), want 200 and upstream's bytes", code, len(body))
	}
	if code, body := mirrorGet(t, s, "/apt/"+armDeb); code != http.StatusOK || string(body) != armBody {
		t.Fatalf("GET the arm64 .deb = %d %q, want 200 and its bytes", code, body)
	}
	idx := s.aptPoolIndexNow(t.Context(), "")
	if _, named := idx.byKey[manifest.AptKey(armDeb)]; named {
		t.Errorf("the index names %s, which only the arm64 Packages lists", armDeb)
	}
	if _, named := idx.byKey[manifest.AptKey(fixtureDeb)]; !named {
		t.Errorf("the index does not name %s, which the amd64 Packages lists", fixtureDeb)
	}

	// A second build, as metadata_ttl expiring would start.
	s.aptPoolIdx.cache("").mu.Lock()
	s.aptPoolIdx.cache("").idx = nil
	s.aptPoolIdx.cache("").mu.Unlock()
	if code, body := mirrorGet(t, s, "/apt/"+armDeb); code != http.StatusOK || string(body) != armBody {
		t.Fatalf("GET the arm64 .deb from the cache = %d %q, want 200 and its bytes", code, body)
	}

	var warns []string
	for line := range strings.Lines(logged.String()) {
		if strings.Contains(line, "level=WARN") && strings.Contains(line, "apt_architectures") {
			warns = append(warns, line)
		}
	}
	if len(warns) != 2 {
		t.Fatalf("WARN lines naming skipped architectures = %d over 2 builds, want one per build:\n%s", len(warns), strings.Join(warns, ""))
	}
	if !strings.Contains(warns[0], `skipped="`+mirroredCodename+`: arm64"`) {
		t.Errorf("WARN does not name the codename and the architecture it skipped: %s", warns[0])
	}
}

func TestReviewB198WarnsWhenAnIndexedPackagesReadFails(t *testing.T) {
	archive := archesArchive(t, mirroredCodename, []string{"amd64", "arm64"}, map[string]string{
		"main/binary-amd64/Packages": fixturePackages(fixtureDeb, fixtureDebBody),
		"main/binary-arm64/Packages": fixturePackages(fallbackDeb, fallbackDebBody),
	}, nil)
	archive.setObject("dists/"+mirroredCodename+"/main/binary-amd64/Packages.gz", "mirror is between syncs")
	s := mirrorServer(t, archive)
	s.cfg.AptArchitectures = []string{"amd64"}
	var logged syncBuffer
	s.logger = slog.New(slog.NewTextHandler(&logged, &slog.HandlerOptions{Level: slog.LevelInfo}))
	for range 2 {
		idx := s.buildAptPoolIndex(t.Context(), []string{mirroredCodename})
		if len(idx.failed) == 0 {
			t.Fatal("fixture must fail reading amd64 after reading its Release")
		}
	}
	var warns []string
	for line := range strings.Lines(logged.String()) {
		if strings.Contains(line, "level=WARN") && strings.Contains(line, "apt_architectures") {
			warns = append(warns, line)
		}
	}
	if len(warns) != 2 {
		t.Fatalf("skipped-architecture WARNs = %d over 2 builds, want 2; logs:\n%s", len(warns), logged.String())
	}
	for _, line := range warns {
		if !strings.Contains(line, `skipped="fixture: arm64"`) {
			t.Errorf("WARN omitted declared arm64: %s", line)
		}
	}
}

// pocketObjects is one codename's dists/ tree, archesArchive's layout for
// amd64 alone: a gzipped Packages per component and a Release listing each.
func pocketObjects(codename string, packages map[string]string) map[string]string {
	objects := map[string]string{}
	var digests, components []string
	for _, rel := range slices.Sorted(maps.Keys(packages)) {
		gz := gzipFixture(packages[rel])
		sum := sha256.Sum256(gz)
		digests = append(digests, fmt.Sprintf(" %s %d %s.gz", hex.EncodeToString(sum[:]), len(gz), rel))
		objects["dists/"+codename+"/"+rel+".gz"] = string(gz)
		if comp, _, ok := strings.Cut(rel, "/binary-"); ok && !slices.Contains(components, comp) {
			components = append(components, comp)
		}
	}
	objects["dists/"+codename+"/Release"] = strings.Join(append([]string{
		"Origin: Ubuntu",
		"Codename: " + codename,
		"Components: " + strings.Join(components, " "),
		"Architectures: amd64",
		"SHA256:",
	}, append(digests, "")...), "\n")
	return objects
}

const (
	updatesCodename = "fixture-updates"
	updatesDeb      = "pool/main/n/nginx/nginx_1.24.0-2ubuntu7.2_amd64.deb"
	updatesDebBody  = "\x21<arch>\nfixture nginx update bytes"
	laterDeb        = "pool/main/n/nginx/nginx_1.24.0-2ubuntu7.3_amd64.deb"
	laterDebBody    = "\x21<arch>\nfixture nginx later update bytes"
)

// twoPocketServer mirrors two pockets of one archive, each listing one .deb,
// and returns a publish that republishes updates with the paragraphs given.
func twoPocketServer(t *testing.T) (*Server, *fixtureArchive, func(paragraphs string)) {
	t.Helper()
	objects := pocketObjects(mirroredCodename, map[string]string{packagesPath: fixturePackages(fixtureDeb, fixtureDebBody)})
	maps.Copy(objects, pocketObjects(updatesCodename, map[string]string{packagesPath: fixturePackages(updatesDeb, updatesDebBody)}))
	objects[fixtureDeb], objects[updatesDeb], objects[laterDeb] = fixtureDebBody, updatesDebBody, laterDebBody
	archive := newFixtureArchive(t, objects)
	s := mirrorServer(t, archive)
	s.cfg.AptUpstreams[updatesCodename] = []config.AptUpstream{{URL: archive.URL()}}
	publish := func(paragraphs string) {
		for rel, body := range pocketObjects(updatesCodename, map[string]string{packagesPath: paragraphs}) {
			archive.setObject(rel, body)
		}
	}
	return s, archive, publish
}

// expireAptPoolIndex is metadata_ttl lapsing for the pool index and the
// upstream documents behind it.
func expireAptPoolIndex(s *Server) {
	ageAptUpstreamCache(s, 2*s.cache.MetadataTTL)
	s.aptPoolIdx.cache("").mu.Lock()
	s.aptPoolIdx.cache("").idx.at = time.Time{}
	s.aptPoolIdx.cache("").mu.Unlock()
}

// rebuildAptPoolIndexOnNextLookup makes the next lookup rebuild the pool
// index before it answers, with the held index as the one it replaces. A
// lookup past the TTL answers from the held index while the rebuild runs in
// the background, so a test asserting what the rebuilt index says on its next
// request marks the held one as built for no configuration instead.
func rebuildAptPoolIndexOnNextLookup(s *Server) {
	s.aptPoolIdx.cache("").mu.Lock()
	defer s.aptPoolIdx.cache("").mu.Unlock()
	if s.aptPoolIdx.cache("").idx != nil {
		s.aptPoolIdx.cache("").idx.ident = ""
	}
}

// rebuiltAptPoolIndex waits for the rebuild a request past the TTL started
// to land, and returns the index that replaced old.
func rebuiltAptPoolIndex(t *testing.T, s *Server, old *aptPoolIndex) *aptPoolIndex {
	t.Helper()
	var idx *aptPoolIndex
	waitFor(t, func() bool {
		s.aptPoolIdx.cache("").mu.Lock()
		defer s.aptPoolIdx.cache("").mu.Unlock()
		idx = s.aptPoolIdx.cache("").idx
		return s.aptPoolIdx.cache("").rebuilding == nil && idx != old
	})
	return idx
}

func currentAptPoolIndex(s *Server) *aptPoolIndex {
	s.aptPoolIdx.cache("").mu.Lock()
	defer s.aptPoolIdx.cache("").mu.Unlock()
	return s.aptPoolIdx.cache("").idx
}

// F123 requirement 6: a rebuild whose Release lists the digests the last
// build parsed reads no Packages, and keeps answering the same paths with the
// documents it already holds; one pocket's digest changing reads that
// pocket's Packages alone.
func TestPoolRebuildSkipsUnchangedPackages(t *testing.T) {
	s, archive, publish := twoPocketServer(t)
	mainPackages := "dists/" + mirroredCodename + "/" + packagesPath + ".gz"
	updatesPackages := "dists/" + updatesCodename + "/" + packagesPath + ".gz"
	for _, deb := range []string{fixtureDeb, updatesDeb} {
		if code, body := mirrorGet(t, s, "/apt/"+deb); code != http.StatusOK {
			t.Fatalf("GET %s = %d %q, want 200", deb, code, body)
		}
	}
	first := currentAptPoolIndex(s)
	if archive.count(mainPackages) != 1 || archive.count(updatesPackages) != 1 {
		t.Fatalf("first build read the Packages %d and %d times, want once each", archive.count(mainPackages), archive.count(updatesPackages))
	}

	expireAptPoolIndex(s)
	releases := archive.count("dists/" + mirroredCodename + "/Release")
	s.aptPoolIndexNow(t.Context(), "")
	second := rebuiltAptPoolIndex(t, s, first)
	if archive.count("dists/"+mirroredCodename+"/Release") == releases {
		t.Fatal("the rebuild read no Release, so nothing here shows it checked the digests")
	}
	if got := archive.count(mainPackages) + archive.count(updatesPackages); got != 2 {
		t.Errorf("an unchanged rebuild sent %d Packages GETs, want none", got-2)
	}
	if !slices.Equal(slices.Sorted(maps.Keys(second.byKey)), slices.Sorted(maps.Keys(first.byKey))) {
		t.Errorf("unchanged rebuild indexes %v, want %v", slices.Sorted(maps.Keys(second.byKey)), slices.Sorted(maps.Keys(first.byKey)))
	}
	for triple, doc := range first.documents {
		if reflect.ValueOf(second.documents[triple]).UnsafePointer() != reflect.ValueOf(doc).UnsafePointer() {
			t.Errorf("rebuild copied %s's document rather than sharing it", triple)
		}
	}
	for deb, body := range map[string]string{fixtureDeb: fixtureDebBody, updatesDeb: updatesDebBody} {
		if code, got := mirrorGet(t, s, "/apt/"+deb); code != http.StatusOK || string(got) != body {
			t.Errorf("GET %s after the unchanged rebuild = %d %q, want 200 and its bytes", deb, code, got)
		}
	}

	publish(fixturePackages(updatesDeb, updatesDebBody) + fixturePackages(laterDeb, laterDebBody))
	expireAptPoolIndex(s)
	s.aptPoolIndexNow(t.Context(), "")
	third := rebuiltAptPoolIndex(t, s, second)
	if got := archive.count(mainPackages); got != 1 {
		t.Errorf("the unchanged pocket's Packages was read %d times, want once", got)
	}
	if got := archive.count(updatesPackages); got != 2 {
		t.Errorf("the changed pocket's Packages was read %d times, want twice", got)
	}
	if _, ok := third.byKey[manifest.AptKey(laterDeb)]; !ok {
		t.Errorf("the rebuild after the change does not name %s", laterDeb)
	}
	if code, got := mirrorGet(t, s, "/apt/"+laterDeb); code != http.StatusOK || string(got) != laterDebBody {
		t.Errorf("GET %s = %d %q, want 200 and its bytes", laterDeb, code, got)
	}
}

// F123 requirement 7: a request past the TTL is answered from the index it
// already has while the rebuild's Packages GET is held, and the rebuild's
// index answers once upstream lets it finish.
func TestPoolAnswersFromTheOldIndexWhileItRebuilds(t *testing.T) {
	s, archive, publish := twoPocketServer(t)
	updatesPackages := "/ubuntu/dists/" + updatesCodename + "/" + packagesPath + ".gz"
	gate := make(chan struct{})
	var held atomic.Int64
	front := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet && r.URL.Path == updatesPackages && held.Load() > 0 {
			held.Add(1)
			<-gate
		}
		r2 := r.Clone(r.Context())
		r2.RequestURI = ""
		r2.URL.Scheme, r2.URL.Host = "http", strings.TrimPrefix(archive.ts.URL, "http://")
		resp, err := http.DefaultTransport.RoundTrip(r2)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadGateway)
			return
		}
		defer resp.Body.Close()
		maps.Copy(w.Header(), resp.Header)
		w.WriteHeader(resp.StatusCode)
		_, _ = io.Copy(w, resp.Body)
	}))
	var once sync.Once
	release := func() { once.Do(func() { close(gate) }) }
	t.Cleanup(front.Close)
	t.Cleanup(release)
	// A request that waits for the rebuild would otherwise wait for the
	// cleanup that releases it, and the test would hang rather than fail.
	time.AfterFunc(5*time.Second, release)
	for c := range s.cfg.AptUpstreams {
		s.cfg.AptUpstreams[c] = []config.AptUpstream{{URL: front.URL + "/ubuntu"}}
	}
	if code, body := mirrorGet(t, s, "/apt/"+updatesDeb); code != http.StatusOK {
		t.Fatalf("GET %s = %d %q, want 200", updatesDeb, code, body)
	}
	old := currentAptPoolIndex(s)

	publish(fixturePackages(updatesDeb, updatesDebBody) + fixturePackages(laterDeb, laterDebBody))
	expireAptPoolIndex(s)
	held.Store(1)
	start := time.Now()
	code, body := mirrorGet(t, s, "/apt/"+fixtureDeb)
	elapsed := time.Since(start)
	if code != http.StatusOK || string(body) != fixtureDebBody {
		t.Fatalf("GET %s during the rebuild = %d %q, want 200 and its bytes", fixtureDeb, code, body)
	}
	if elapsed > time.Second {
		t.Errorf("GET %s during the rebuild took %s, want it answered from the old index within 1s", fixtureDeb, elapsed)
	}
	// The rebuild runs behind the request, so the answer can arrive before
	// its Packages GET does.
	for deadline := time.Now().Add(2 * time.Second); held.Load() < 2 && time.Now().Before(deadline); {
		time.Sleep(time.Millisecond)
	}
	if held.Load() < 2 {
		t.Fatal("the rebuild never reached the held Packages GET, so nothing here shows the request did not wait for it")
	}
	if idx := currentAptPoolIndex(s); idx != old {
		t.Fatal("the index was replaced while its rebuild's Packages GET was still held")
	}
	if _, ok := old.byKey[manifest.AptKey(laterDeb)]; ok {
		t.Fatalf("the old index already names %s", laterDeb)
	}

	release()
	idx := rebuiltAptPoolIndex(t, s, old)
	if _, ok := idx.byKey[manifest.AptKey(laterDeb)]; !ok {
		t.Errorf("the rebuilt index does not name %s, which the republished Packages lists", laterDeb)
	}
	if code, got := mirrorGet(t, s, "/apt/"+laterDeb); code != http.StatusOK || string(got) != laterDebBody {
		t.Errorf("GET %s after the rebuild = %d %q, want 200 and its bytes", laterDeb, code, got)
	}
}

// F123 requirement 4: a memory limit below the heap a build leaves live logs
// one Warn per build naming the key, the limit, the live heap and the
// paragraphs, and a limit above it logs nothing.
func TestPoolBuildWarnsOfALimitBelowTheLiveHeap(t *testing.T) {
	archive := indexedArchive(t, mirroredCodename, map[string]string{fixtureDeb: fixtureDebBody}, nil)
	s := mirrorServer(t, archive)
	var logged syncBuffer
	s.logger = slog.New(slog.NewTextHandler(&logged, &slog.HandlerOptions{Level: slog.LevelInfo}))
	warns := func() []string {
		var out []string
		for line := range strings.Lines(logged.String()) {
			if strings.Contains(line, "level=WARN") && strings.Contains(line, "memory_limit=") {
				out = append(out, line)
			}
		}
		return out
	}

	s.SetMemoryLimit(MemoryLimit{LimitBytes: 1 << 50, Source: "config"})
	s.buildAptPoolIndex(t.Context(), []string{mirroredCodename})
	if got := warns(); len(got) != 0 {
		t.Fatalf("a limit far above the live heap warned:\n%s", strings.Join(got, ""))
	}

	s.SetMemoryLimit(MemoryLimit{LimitBytes: 1 << 20, Source: "config"})
	for range 2 {
		s.buildAptPoolIndex(t.Context(), []string{mirroredCodename})
	}
	got := warns()
	if len(got) != 2 {
		t.Fatalf("Warn lines over 2 builds under a 1 MiB limit = %d, want one per build:\n%s", len(got), logged.String())
	}
	for _, want := range []string{"memory_limit=1048576", "live_heap=", "paragraphs=1"} {
		if !strings.Contains(got[0], want) {
			t.Errorf("Warn %q does not carry %q", got[0], want)
		}
	}
}

// assertPeakStreamed fails when a pool index build's peak heap, over what the
// finished index keeps, reached three quarters of the decompressed Packages
// body. A build that buffers the body holds all of it at once, so it lands at
// or past the whole body; one that streams measured 238-240 MB of a 437 MB
// body on the FreeBSD CI runner, where a bound at half failed it about one run
// in two.
func assertPeakStreamed(t *testing.T, peak, retained uint64, size int) {
	t.Helper()
	const mb = 1 << 20
	over := (float64(peak) - float64(retained)) / mb
	t.Logf("decompressed Packages %d MB; peak HeapInuse %d MB, %.0f MB over the retained index", size/mb, peak/mb, over)
	if limit := float64(size) * 3 / 4 / mb; over >= limit {
		t.Errorf("peak HeapInuse ran %.0f MB over the retained index, want under %.0f MB, three quarters of the %d MB decompressed body", over, limit, size/mb)
	}
}

// F123 requirement 5: the build parses each Packages as it decompresses, so
// its peak heap over what the finished index keeps is a fraction of the
// decompressed body rather than the body itself.
func TestPoolIndexStreamsThePackagesBody(t *testing.T) {
	const paragraphs = 200_000
	description := strings.Repeat(" a description line padding this paragraph to an archive's size\n", 32)
	var size int
	archive := archesArchive(t, mirroredCodename, []string{"amd64"}, func() map[string]string {
		var b strings.Builder
		for i := range paragraphs {
			fmt.Fprintf(&b, "Package: pkg-%d\nVersion: 1.0-%d\nArchitecture: amd64\nFilename: pool/main/p/pkg-%d/pkg-%d_1.0-%d_amd64.deb\nSize: %d\nSHA256: %064x\nDescription: generated package %d\n%s\n",
				i, i, i, i, i, 4096+i, i, i, description)
		}
		size = b.Len()
		return map[string]string{packagesPath: b.String()}
	}(), nil)
	s := mirrorServer(t, archive)
	db := s.auditDB
	s.auditDB = nil
	defer func() { s.auditDB = db }()
	// 200,000 paragraphs of 2 KB is past the 256 MiB the decompressor is
	// bounded at, which is the size of index this test exists to stream.
	shrinkUpstreamCap(t, 1<<30)

	// HeapInuse counts garbage the collector has not reached yet, and at
	// the default GOGC that is allowed to equal the live heap: about 300 MB
	// here, more than the bound below. A low percentage holds the reading
	// to what the build keeps reachable, which is what streaming bounds.
	defer debug.SetGCPercent(debug.SetGCPercent(10))
	runtime.GC()
	var peak atomic.Uint64
	stop := make(chan struct{})
	sampled := make(chan struct{})
	go func() {
		defer close(sampled)
		tick := time.NewTicker(time.Millisecond)
		defer tick.Stop()
		var ms runtime.MemStats
		for {
			runtime.ReadMemStats(&ms)
			if ms.HeapInuse > peak.Load() {
				peak.Store(ms.HeapInuse)
			}
			select {
			case <-stop:
				return
			case <-tick.C:
			}
		}
	}()
	idx := s.buildAptPoolIndex(t.Context(), []string{mirroredCodename})
	close(stop)
	<-sampled
	runtime.GC()
	var after runtime.MemStats
	runtime.ReadMemStats(&after)

	if len(idx.failed) > 0 {
		t.Fatalf("build failed: %v", idx.failed)
	}
	if got := len(idx.byKey); got != paragraphs {
		t.Fatalf("index holds %d paths, want %d", got, paragraphs)
	}
	assertPeakStreamed(t, peak.Load(), after.HeapInuse, size)
	runtime.KeepAlive(idx)
}

// F123 requirement 5: the decompressed bound still holds when the index is
// parsed as it streams. A Packages past it fails the read with the error a
// whole-body read gave, and none of its paragraphs reach the index.
func TestPoolIndexStreamRefusesPastTheBound(t *testing.T) {
	archive := archesArchive(t, mirroredCodename, []string{"amd64"}, map[string]string{
		packagesPath: fixturePackages(fixtureDeb, fixtureDebBody) + generatedPackages("main", "amd64", 50),
	}, nil)
	s := mirrorServer(t, archive)
	shrinkUpstreamCap(t, 4096)
	idx := s.buildAptPoolIndex(t.Context(), []string{mirroredCodename})
	want := fmt.Sprintf("read the upstream Packages for %s/main/amd64: %s.gz for %s decompresses past bodega's 4096-byte buffer", mirroredCodename, packagesPath, mirroredCodename)
	if len(idx.failed) != 1 || idx.failed[0] != want {
		t.Errorf("failed = %q, want [%q]", idx.failed, want)
	}
	if len(idx.byKey) != 0 {
		t.Errorf("index names %d paths from a Packages past the bound, want none", len(idx.byKey))
	}
}

func TestReviewF123PoolStreamsWithAudit(t *testing.T) {
	const paragraphs = 200_000
	description := strings.Repeat(" a description line padding this paragraph to an archive's size\n", 32)
	var size int
	archive := archesArchive(t, mirroredCodename, []string{"amd64"}, func() map[string]string {
		var b strings.Builder
		for i := range paragraphs {
			fmt.Fprintf(&b, "Package: pkg-%d\nVersion: 1.0-%d\nArchitecture: amd64\nFilename: pool/main/p/pkg-%d/pkg-%d_1.0-%d_amd64.deb\nSize: %d\nSHA256: %064x\nDescription: generated package %d\n%s\n",
				i, i, i, i, i, 4096+i, i, i, description)
		}
		size = b.Len()
		return map[string]string{packagesPath: b.String()}
	}(), nil)
	s := mirrorServer(t, archive)
	if s.auditDB == nil {
		t.Fatal("fixture has no audit database")
	}
	// 200,000 paragraphs of 2 KB is past the 256 MiB the decompressor is
	// bounded at, which is the size of index this test exists to stream.
	shrinkUpstreamCap(t, 1<<30)

	// HeapInuse counts garbage the collector has not reached yet, and at
	// the default GOGC that is allowed to equal the live heap: about 300 MB
	// here, more than the bound below. A low percentage holds the reading
	// to what the build keeps reachable, which is what streaming bounds.
	defer debug.SetGCPercent(debug.SetGCPercent(10))
	runtime.GC()
	var peak atomic.Uint64
	stop := make(chan struct{})
	sampled := make(chan struct{})
	go func() {
		defer close(sampled)
		tick := time.NewTicker(time.Millisecond)
		defer tick.Stop()
		var ms runtime.MemStats
		for {
			runtime.ReadMemStats(&ms)
			if ms.HeapInuse > peak.Load() {
				peak.Store(ms.HeapInuse)
			}
			select {
			case <-stop:
				return
			case <-tick.C:
			}
		}
	}()
	idx := s.buildAptPoolIndex(t.Context(), []string{mirroredCodename})
	close(stop)
	<-sampled
	runtime.GC()
	var after runtime.MemStats
	runtime.ReadMemStats(&after)

	if len(idx.failed) > 0 {
		t.Fatalf("build failed: %v", idx.failed)
	}
	if got := len(idx.byKey); got != paragraphs {
		t.Fatalf("index holds %d paths, want %d", got, paragraphs)
	}
	assertPeakStreamed(t, peak.Load(), after.HeapInuse, size)
	runtime.KeepAlive(idx)
}

func TestReviewF123PoolChecksBoundAfterParseError(t *testing.T) {
	body := fixturePackages(fixtureDeb, fixtureDebBody) + "malformed field\n\n" + strings.Repeat("padding\n", 40000)
	archive := archesArchive(t, mirroredCodename, []string{"amd64"}, map[string]string{packagesPath: body}, nil)
	s := mirrorServer(t, archive)
	shrinkUpstreamCap(t, 128<<10)
	idx := s.buildAptPoolIndex(t.Context(), []string{mirroredCodename})
	want := "decompresses past bodega's 131072-byte buffer"
	if len(idx.failed) != 1 || !strings.Contains(idx.failed[0], want) {
		t.Errorf("failed = %q, want decompression bound error %q", idx.failed, want)
	}
	if len(idx.byKey) != 0 {
		t.Errorf("retained %d paragraphs from a Packages exceeding the decompression bound, want none", len(idx.byKey))
	}
}

func TestReviewF123PoolReuseRetriesAgeEvidence(t *testing.T) {
	archive := newFixtureArchive(t, map[string]string{})
	s := mirrorServer(t, archive)
	setAptAge(t, s, policy.ActionBlock)
	now := time.Now().UTC().Truncate(time.Second)
	publish := func(body string, date time.Time) {
		for rel, data := range pocketObjects(mirroredCodename, map[string]string{packagesPath: body}) {
			if strings.HasSuffix(rel, "/Release") {
				data = "Date: " + date.Format(time.RFC1123Z) + "\n" + data
			}
			archive.setObject(rel, data)
		}
		s.aptUpstreamIdx.Clear()
	}
	publish(hideStanza("htop", "1.0-1", "amd64"), now.Add(-30*24*time.Hour))
	first := s.aptPoolIndexNow(t.Context(), "")
	if len(first.failed) != 0 {
		t.Fatal(first.failed)
	}
	db, err := sql.Open("sqlite", s.cfg.AuditDB)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err := db.Exec(`CREATE TRIGGER review_f123_fail_observation BEFORE INSERT ON apt_observed_indexes
        BEGIN SELECT RAISE(FAIL, 'temporary observation write failure'); END`); err != nil {
		t.Fatal(err)
	}
	publish(hideStanza("htop", "1.0-1", "amd64")+hideStanza("nginx", "1.24-1", "amd64"), now.Add(-time.Hour))
	second := s.buildAptPoolIndexFrom(t.Context(), []string{mirroredCodename}, first)
	if len(second.failed) != 0 {
		t.Fatal(second.failed)
	}
	if _, ok, err := s.auditDB.GetAptVersionDate(t.Context(), []string{mirroredCodename}, "nginx", "1.24-1"); err != nil || ok {
		t.Fatalf("failed-write setup: recorded=%v err=%v, want no date", ok, err)
	}
	if _, err := db.Exec("DROP TRIGGER review_f123_fail_observation"); err != nil {
		t.Fatal(err)
	}
	ageAptUpstreamCache(s, 2*s.cache.MetadataTTL)
	third := s.buildAptPoolIndexFrom(t.Context(), []string{mirroredCodename}, second)
	if len(third.failed) != 0 {
		t.Fatal(third.failed)
	}
	s.aptPoolIdx.cache("").mu.Lock()
	s.aptPoolIdx.cache("").idx = third
	s.aptPoolIdx.cache("").mu.Unlock()
	key := manifest.AptKey("pool/main/n/nginx/nginx_1.24-1_amd64.deb")
	if result, ran := s.aptMirrorAge(t.Context(), key); !ran || result.Action != policy.ActionBlock {
		t.Errorf("age gate after database recovery and unchanged pool rebuild: ran=%v action=%s reason=%s; want block for a one-hour-old version under the seven-day policy", ran, result.Action, result.Reason)
	}
}

func TestReviewF123StaleLookupReturnsHeldIndex(t *testing.T) {
	s, _, _ := twoPocketServer(t)
	old := s.aptPoolIndexNow(t.Context(), "")
	expireAptPoolIndex(s)
	got := s.aptPoolIndexNow(t.Context(), "")
	rebuiltAptPoolIndex(t, s, old)
	if got != old {
		t.Fatal("TTL-expired lookup waited for and returned its replacement; R7 requires it to return the held index and rebuild in the background")
	}
}

func TestReviewF123IdentChangeDoesNotOverlapRebuild(t *testing.T) {
	archive := archesArchive(t, mirroredCodename, []string{"amd64"}, map[string]string{packagesPath: fixturePackages(fixtureDeb, fixtureDebBody)}, nil)
	s := mirrorServer(t, archive)
	s.aptPoolIndexNow(t.Context(), "")
	expireAptPoolIndex(s)
	rel := "dists/" + mirroredCodename + "/Release"
	before := archive.count(rel)
	release := archive.hold(t)
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	s.aptPoolIndexNow(ctx, "")
	waitFor(t, func() bool { return archive.count(rel) == before+1 })
	s.aptPoolIdx.cache("").mu.Lock()
	firstDone := s.aptPoolIdx.cache("").rebuilding
	s.aptPoolIdx.cache("").mu.Unlock()
	s.cfg.AptArchitectures = []string{"amd64"}
	secondDone := make(chan struct{})
	go func() {
		defer close(secondDone)
		s.aptPoolIndexNow(t.Context(), "")
	}()
	defer func() { release(); <-secondDone; <-firstDone }()
	deadline := time.Now().Add(250 * time.Millisecond)
	for time.Now().Before(deadline) && archive.count(rel) < before+2 {
		time.Sleep(time.Millisecond)
	}
	if started := archive.count(rel) - before; started != 1 {
		t.Errorf("%d Release GETs entered while the first rebuild was held; want one active build across an ident change", started)
	}
}

func TestReviewF123ReusesServedFallbackDocument(t *testing.T) {
	archive := archesArchive(t, mirroredCodename, []string{"amd64"}, map[string]string{
		packagesPath: fixturePackages(fixtureDeb, fixtureDebBody),
	}, nil)
	s := mirrorServer(t, archive)
	rel := "dists/" + mirroredCodename + "/Release"
	pkg := "dists/" + mirroredCodename + "/" + packagesPath + ".gz"
	release, ok := archive.object(rel)
	if !ok {
		t.Fatal("fixture has no Release")
	}
	raw, ok := archive.object(pkg)
	if !ok {
		t.Fatal("fixture has no Packages")
	}
	for _, path := range []string{rel, pkg} {
		if code, body := mirrorGet(t, s, "/apt/"+path); code != http.StatusOK {
			t.Fatalf("client GET %s = %d %q", path, code, body)
		}
	}
	s.aptUpstreamIdx.Clear()
	archive.removeObject(rel)
	first := s.buildAptPoolIndex(t.Context(), []string{mirroredCodename})
	triple := mirroredCodename + "/main/amd64"
	if len(first.failed) == 0 || len(first.documents[triple]) != 1 {
		t.Fatalf("expected the complete served document after the Release outage: failed=%v document=%v", first.failed, first.documents[triple])
	}
	if got, want := first.digests[triple], sha256Of(raw); got != want {
		t.Errorf("fallback document SHA256 = %q, want its served Release digest %q", got, want)
	}
	archive.setObject(rel, release)
	s.aptUpstreamIdx.Clear()
	before := archive.count(pkg)
	second := s.buildAptPoolIndexFrom(t.Context(), []string{mirroredCodename}, first)
	if len(second.failed) != 0 {
		t.Fatal(second.failed)
	}
	if got := archive.count(pkg) - before; got != 0 {
		t.Errorf("unchanged fallback document fetched Packages %d times during rebuild, want 0", got)
	}
	if reflect.ValueOf(second.documents[triple]).UnsafePointer() != reflect.ValueOf(first.documents[triple]).UnsafePointer() {
		t.Error("unchanged fallback document was parsed into a different map, want the held document shared")
	}
	if !slices.Equal(slices.Sorted(maps.Keys(second.byKey)), slices.Sorted(maps.Keys(first.byKey))) {
		t.Errorf("rebuilt pool paths = %v, want %v", second.byKey, first.byKey)
	}
}

// R6: apt clients fetch a compression the pool does not, so a fallback kept
// from a client's read is reused when the Release lists its digest under a
// sibling of the path the pool would fetch.
func TestPoolReusesServedFallbackOfSiblingCompression(t *testing.T) {
	archive := archesArchive(t, mirroredCodename, []string{"amd64"}, map[string]string{
		packagesPath: fixturePackages(fixtureDeb, fixtureDebBody),
	}, nil)
	rel := "dists/" + mirroredCodename + "/Release"
	gz := "dists/" + mirroredCodename + "/" + packagesPath + ".gz"
	plain := "dists/" + mirroredCodename + "/" + packagesPath
	body := fixturePackages(fixtureDeb, fixtureDebBody)
	release, _ := archive.object(rel)
	release += fmt.Sprintf(" %s %d %s\n", sha256Of(body), len(body), packagesPath)
	archive.setObject(rel, release)
	archive.setObject(plain, body)
	s := mirrorServer(t, archive)
	for _, path := range []string{rel, plain} {
		if code, got := mirrorGet(t, s, "/apt/"+path); code != http.StatusOK {
			t.Fatalf("client GET %s = %d %q", path, code, got)
		}
	}
	s.aptUpstreamIdx.Clear()
	archive.removeObject(rel)
	first := s.buildAptPoolIndex(t.Context(), []string{mirroredCodename})
	triple := mirroredCodename + "/main/amd64"
	if got, want := first.digests[triple], sha256Of(body); got != want {
		t.Fatalf("fallback document SHA256 = %q, want the uncompressed file's %q", got, want)
	}
	archive.setObject(rel, release)
	s.aptUpstreamIdx.Clear()
	before := archive.count(gz) + archive.count(plain)
	second := s.buildAptPoolIndexFrom(t.Context(), []string{mirroredCodename}, first)
	if len(second.failed) != 0 {
		t.Fatal(second.failed)
	}
	if got := archive.count(gz) + archive.count(plain) - before; got != 0 {
		t.Errorf("rebuild fetched Packages %d times, want 0 for a document the Release lists under a sibling path", got)
	}
	if reflect.ValueOf(second.documents[triple]).UnsafePointer() != reflect.ValueOf(first.documents[triple]).UnsafePointer() {
		t.Error("rebuild parsed the document again, want the held one shared")
	}
	if second.digests[triple] != first.digests[triple] {
		t.Errorf("reused document SHA256 = %q, want %q", second.digests[triple], first.digests[triple])
	}
}

// R6: a document is reusable only as the one file it was parsed from, so
// neither a broken document nor two merged into one triple carries a digest.
func TestPoolDocumentDigestOnlyForOneWholeFile(t *testing.T) {
	triple := mirroredCodename + "/main/amd64"
	newIdx := func() *aptPoolIndex {
		return &aptPoolIndex{byKey: map[string]aptPoolStanza{}, shadow: map[string][]aptPoolStanza{},
			conflicts: map[string]aptPoolConflict{}, archives: map[string]string{}, indexed: map[string]bool{},
			owners: map[string]string{}, acquired: map[string]time.Time{},
			documents: map[string]map[string]aptPoolStanza{}, digests: map[string]string{}}
	}
	doc := func(key, sum string, broken bool) aptPoolDocument {
		return aptPoolDocument{triple: triple, stanzas: map[string]aptPoolStanza{key: {}}, at: time.Now(), sha256: sum, broken: broken}
	}
	idx := newIdx()
	idx.carryDocuments(mirroredCodename, map[string]aptPoolDocument{triple: doc("a", "aa", true)})
	if got := idx.digests[triple]; got != "" {
		t.Errorf("broken document SHA256 = %q, want none", got)
	}
	idx = newIdx()
	idx.carryDocuments(mirroredCodename, map[string]aptPoolDocument{triple: doc("a", "aa", false)})
	idx.carryDocuments(mirroredCodename, map[string]aptPoolDocument{triple: doc("b", "bb", false)})
	if got := idx.digests[triple]; got != "" {
		t.Errorf("merged document SHA256 = %q, want none", got)
	}
	if len(idx.documents[triple]) != 2 {
		t.Fatalf("merged document = %v, want both paragraphs", idx.documents[triple])
	}
}

func TestReviewF123ReuseCannotBorrowAnotherReleasesConfirmation(t *testing.T) {
	oldBody := fixturePackages(fixtureDeb, fixtureDebBody)
	freshBody := oldBody + fixturePackages(laterDeb, laterDebBody)
	objects := pocketObjects(mirroredCodename, map[string]string{packagesPath: oldBody})
	rel := "dists/" + mirroredCodename + "/Release"
	pkg := "dists/" + mirroredCodename + "/" + packagesPath + ".gz"
	objects[rel] = "Date: " + time.Now().Add(-30*24*time.Hour).Format(time.RFC1123Z) + "\n" + objects[rel]
	archive := newFixtureArchive(t, objects)
	s := mirrorServer(t, archive)
	first := s.buildAptPoolIndex(t.Context(), []string{mirroredCodename})
	if len(first.failed) != 0 {
		t.Fatal(first.failed)
	}
	fresh := pocketObjects(mirroredCodename, map[string]string{packagesPath: freshBody})
	fresh[rel] = "Date: " + time.Now().Add(-time.Hour).Format(time.RFC1123Z) + "\n" + fresh[rel]
	db, err := sql.Open("sqlite", s.cfg.AuditDB)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()
	conn, err := db.Conn(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()
	// Hold observation after the builder captured its Release, while a
	// separate upstream read replaces the shared Release cache.
	if _, err := conn.ExecContext(t.Context(), "BEGIN IMMEDIATE"); err != nil {
		t.Fatal(err)
	}
	defer func() { _, _ = conn.ExecContext(context.Background(), "ROLLBACK") }()
	s.aptUpstreamIdx.Clear()
	s.aptReleaseRecorded.Clear()
	built := make(chan *aptPoolIndex, 1)
	go func() { built <- s.buildAptPoolIndexFrom(t.Context(), []string{mirroredCodename}, first) }()
	cacheKey := mirroredCodename + "/Release"
	var releaseAt time.Time
	waitFor(t, func() bool {
		v, ok := s.aptUpstreamIdx.Load(cacheKey)
		if !ok {
			return false
		}
		releaseAt = v.(*aptUpstreamDoc).confirmed
		return true
	})
	servedAt := time.Now()
	s.retainAptServedIndex(t.Context(), mirroredCodename, "Release", []byte(fresh[rel]), servedAt)
	s.retainAptServedIndex(t.Context(), mirroredCodename, packagesPath+".gz", []byte(fresh[pkg]), servedAt)
	triple := mirroredCodename + "/main/amd64"
	key := manifest.AptKey(laterDeb)
	held := s.aptServed.choose(nil, mirroredCodename, s.cfg.AptArchiveOf(mirroredCodename), nil, false)[triple]
	if held.sha256 != sha256Of(fresh[pkg]) || held.stanzas[key].sha256 != sha256Of(laterDebBody) {
		t.Fatal("fixture did not retain the newer verified served document")
	}
	for path, body := range fresh {
		archive.setObject(path, body)
	}
	refreshed := make(chan error, 1)
	go func() { _, err := s.aptUpstreamFetchRemote(t.Context(), mirroredCodename, "Release"); refreshed <- err }()
	waitFor(t, func() bool {
		v, ok := s.aptUpstreamIdx.Load(cacheKey)
		return ok && v.(*aptUpstreamDoc).sha256 == sha256Of(fresh[rel])
	})
	if _, err := conn.ExecContext(t.Context(), "ROLLBACK"); err != nil {
		t.Fatal(err)
	}
	next := <-built
	if err := <-refreshed; err != nil {
		t.Fatal(err)
	}
	if len(next.failed) != 0 {
		t.Fatal(next.failed)
	}
	if got := next.byKey[key].sha256; got != sha256Of(laterDebBody) {
		t.Fatalf("rebuild lost the newly served pool path: digest %q, want %s; old Release confirmed %s, served document acquired %s, chosen acquired %s", got, sha256Of(laterDebBody), releaseAt.Format(time.RFC3339Nano), servedAt.Format(time.RFC3339Nano), next.acquired[triple].Format(time.RFC3339Nano))
	}
}

// poolWriteTimeoutServer serves s under a WriteTimeout far shorter than the
// upstream hold the test puts in front of the pool request, which is the
// production arrangement (a 5 minute timeout, a cold build of a large mirror)
// with the durations shrunk.
func poolWriteTimeoutServer(t *testing.T, s *Server, writeTimeout time.Duration) *httptest.Server {
	t.Helper()
	ts := httptest.NewUnstartedServer(s.Handler())
	ts.Config.WriteTimeout = writeTimeout
	ts.Start()
	t.Cleanup(ts.Close)
	return ts
}

type poolFetch struct {
	status int
	body   []byte
	err    error
}

func fetchPool(ctx context.Context, ts *httptest.Server) poolFetch {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, ts.URL+"/apt/"+fixtureDeb, nil)
	if err != nil {
		return poolFetch{err: err}
	}
	resp, err := ts.Client().Do(req)
	if err != nil {
		return poolFetch{err: err}
	}
	defer func() { _ = resp.Body.Close() }()
	body, err := io.ReadAll(resp.Body)
	return poolFetch{status: resp.StatusCode, body: body, err: err}
}

// The pool request that starts the index build waits for it, and the
// server-wide WriteTimeout counts from when the request was read. A build
// longer than that used to leave the client a closed connection and no
// status (curl's 000) once the index existed. A request answered from an
// existing index keeps the server's deadline: one held past it is still cut
// off.
func TestAptPoolRequestOutlivesWriteTimeoutOnColdIndexBuild(t *testing.T) {
	const writeTimeout = 800 * time.Millisecond
	kr, err := aptsign.Generate("fixture archive", "archive@fixture.invalid", aptsign.KeyEd25519)
	if err != nil {
		t.Fatalf("generate fixture key: %v", err)
	}
	newArchive := func() *fixtureArchive {
		objects := fixtureDists(t, kr, fixturePackages(fixtureDeb, fixtureDebBody))
		objects[fixtureDeb] = fixtureDebBody
		return newFixtureArchive(t, objects)
	}
	indexReads := func(a *fixtureArchive) int64 {
		dists := "dists/" + mirroredCodename + "/"
		return a.count(dists+"InRelease") + a.count(dists+"Release") + a.count(dists+packagesPath)
	}

	t.Run("waited on the build", func(t *testing.T) {
		archive := newArchive()
		s := mirrorServer(t, archive)
		ts := poolWriteTimeoutServer(t, s, writeTimeout)
		release := archive.hold(t)

		got := make(chan poolFetch, 1)
		go func() { got <- fetchPool(t.Context(), ts) }()
		waitFor(t, func() bool { return indexReads(archive) > 0 })
		time.Sleep(2 * writeTimeout)
		release()

		r := <-got
		if r.err != nil {
			t.Fatalf("pool request that waited %s on the index build: %v after %d bytes; want its status", 2*writeTimeout, r.err, len(r.body))
		}
		if r.status != http.StatusOK || string(r.body) != fixtureDebBody {
			t.Errorf("pool request after the index build: status %d, body %q; want 200 and the .deb", r.status, r.body)
		}
	})

	t.Run("answered from an existing index", func(t *testing.T) {
		archive := newArchive()
		s := mirrorServer(t, archive)
		s.aptPoolIndexNow(t.Context(), "")
		ts := poolWriteTimeoutServer(t, s, writeTimeout)
		release := archive.hold(t)

		got := make(chan poolFetch, 1)
		go func() { got <- fetchPool(t.Context(), ts) }()
		waitFor(t, func() bool { return archive.count(fixtureDeb) > 0 })
		time.Sleep(2 * writeTimeout)
		release()

		if r := <-got; r.err == nil && r.status != 0 {
			t.Errorf("pool request held %s past an existing index: status %d, body %q; want the WriteTimeout to cut it off", 2*writeTimeout, r.status, r.body)
		}
	})
}

// commentText is the // comment block in src that ends on the line before
// anchor, joined into one line.
func commentText(t *testing.T, src, anchor string) string {
	t.Helper()
	before, _, ok := strings.Cut(src, anchor)
	if !ok {
		t.Fatalf("%q not found", anchor)
	}
	lines := strings.Split(strings.TrimRight(before, " \t\n"), "\n")
	var block []string
	for i := len(lines) - 1; i >= 0; i-- {
		l := strings.TrimSpace(lines[i])
		text, isComment := strings.CutPrefix(l, "//")
		if !isComment {
			break
		}
		block = append([]string{strings.TrimSpace(text)}, block...)
	}
	return strings.Join(block, " ")
}

func TestServerWriteTimeoutCommentNamesPoolIndexWait(t *testing.T) {
	src, err := os.ReadFile("server.go")
	if err != nil {
		t.Fatal(err)
	}
	comment := commentText(t, string(src), "WriteTimeout: 5 * time.Minute,")
	for _, want := range []string{"git smart-HTTP", "apt pool request that waited on a pool index build", "bounded by the build, not by the client"} {
		if !strings.Contains(comment, want) {
			t.Errorf("WriteTimeout comment does not say %q:\n%s", want, comment)
		}
	}
}

func TestUsageSaysAPoolRequestWaitsOnlyForItsArchivesBuild(t *testing.T) {
	raw, err := os.ReadFile("../../docs/usage.md")
	if err != nil {
		t.Fatal(err)
	}
	_, section, _ := strings.Cut(string(raw), "#### Resolving a pool path")
	section, _, _ = strings.Cut(section, "\n#### ")
	if !strings.Contains(section, "builds each as it starts") ||
		!strings.Contains(section, "A pool request waits only when it arrives before its own archive's index is built") ||
		!strings.Contains(section, "answered when the build completes") {
		t.Error("docs/usage.md, Resolving a pool path, does not say each archive's index is built at start and a pool request waits only for its own archive's build, answered when it completes")
	}
}

func TestReviewB224RestartBannerKeepsMirrorTrust(t *testing.T) {
	s, _, _ := datedHideGroupServer(t, time.Now().UTC().Add(-24*time.Hour))
	recordHide(t, s, "htop", "1.0-1", hideGroupBase)
	s.rebuildAptSnapshot(t.Context())
	if !s.aptMirrorRewritten(hideGroupBase) {
		t.Fatal("fixture did not publish a rewrite")
	}
	restarted := restartMirrorServer(t, s)
	banner := restarted.aptSourcesBanner()
	restarted.rebuildAptSnapshot(t.Context())
	verifyBodegaInRelease(t, restarted, hideGroupBase)
	for _, stanza := range strings.Split(banner, "\n\n") {
		if !strings.Contains(stanza, "Suites: "+hideGroupBase+"\n") {
			continue
		}
		if !strings.Contains(stanza, "Signed-By: "+aptsources.ClientKeyringPath) {
			t.Fatalf("startup tells a host to trust the distro keyring for a bodega-signed rewrite:\n%s", stanza)
		}
		return
	}
	t.Fatalf("startup carries no stanza for %s:\n%s", hideGroupBase, banner)
}

func TestReviewB224BannerBeforeFirstHiddenRewrite(t *testing.T) {
	s, _, _ := datedHideGroupServer(t, time.Now().UTC().Add(-time.Hour))
	recordHide(t, s, "htop", "1.0-1", hideGroupBase)
	restarted := restartMirrorServer(t, s)
	banner := restarted.aptSourcesBanner()
	restarted.rebuildAptSnapshot(t.Context())
	verifyBodegaInRelease(t, restarted, hideGroupBase)
	for _, stanza := range strings.Split(banner, "\n\n") {
		if !strings.Contains(stanza, "Suites: "+hideGroupBase+"\n") {
			continue
		}
		if !strings.Contains(stanza, "Signed-By: "+aptsources.ClientKeyringPath) {
			t.Fatalf("startup prints distro trust for the first bodega-signed rewrite of an offline hide:\n%s", stanza)
		}
	}
}

func TestReviewB224BannerWhenUnhiddenUpstreamHasAdvanced(t *testing.T) {
	s, archive, rel := datedHideGroupServer(t, time.Now().UTC().Add(-2*time.Hour))
	ctx := t.Context()
	recordHide(t, s, "htop", "1.0-1", hideGroupBase)
	s.rebuildAptSnapshot(ctx)
	servedRewriteDate(t, s, "before unhide")
	if _, err := s.auditDB.DeleteAptMirrorHide(ctx, "htop", "1.0-1"); err != nil {
		t.Fatal(err)
	}
	s.rebuildAptSnapshot(ctx)
	servedRewriteDate(t, s, "after unhide")
	previous, _ := archive.object(rel)
	_, rest, _ := strings.Cut(previous, "\n")
	archive.setObject(rel, "Date: "+time.Now().UTC().Add(-time.Hour).Format(time.RFC1123Z)+"\n"+rest)
	restarted := restartMirrorServer(t, s)
	banner := restarted.aptSourcesBanner()
	restarted.rebuildAptSnapshot(ctx)
	if restarted.aptMirrorRewritten(hideGroupBase) || restarted.aptMirrorUnavailable(hideGroupBase) != "" {
		t.Fatal("the advanced upstream did not return the unhidden group to proxy")
	}
	for _, stanza := range strings.Split(banner, "\n\n") {
		if !strings.Contains(stanza, "Suites: "+hideGroupBase+"\n") {
			continue
		}
		if strings.Contains(stanza, "Signed-By: "+aptsources.ClientKeyringPath) {
			t.Fatalf("startup prints bodega-only trust for a group the first rebuild returns to distro signatures:\n%s", stanza)
		}
	}
}

// A cached .deb that is the listed build is served to every request for it,
// including one whose client hung up while it waited on the key's lock. That
// request's context is cancelled, and a pin read on it used to fail: both
// admits around the settle saw no pin, and the build the settle had just
// verified was refused as one that changed while it was opened, with an
// ERROR line and an incident for an object nobody touched.
func TestPoolServesTheListedBuildToEveryConcurrentRequest(t *testing.T) {
	archive := indexedArchive(t, mirroredCodename, map[string]string{fixtureDeb: fixtureDebBody}, map[string]string{fixtureDeb: fixtureDebBody})
	s := mirrorServer(t, archive)
	var logged syncBuffer
	s.logger = slog.New(slog.NewTextHandler(&logged, &slog.HandlerOptions{Level: slog.LevelInfo}))

	ctx := t.Context()
	key := manifest.AptKey(fixtureDeb)
	if err := s.typeStore(manifest.TypeApt).Put(ctx, key, []byte(fixtureDebBody)); err != nil {
		t.Fatalf("seed the listed build: %v", err)
	}
	if err := s.auditDB.StoreChecksum(ctx, key, manifest.TypeApt, "nginx", "1.24.0-2ubuntu7.1", "sha256", sha256Of(fixtureDebBody), "computed"); err != nil {
		t.Fatalf("seed its pin: %v", err)
	}
	gone, hangUp := context.WithCancel(ctx)
	hangUp()

	h := s.Handler()
	recs := make([]*httptest.ResponseRecorder, 16)
	var wg sync.WaitGroup
	for i := range recs {
		reqCtx := ctx
		if i%2 == 1 {
			reqCtx = gone
		}
		recs[i] = httptest.NewRecorder()
		wg.Go(func() {
			h.ServeHTTP(recs[i], httptest.NewRequestWithContext(reqCtx, http.MethodGet, "/apt/"+fixtureDeb, nil))
		})
	}
	wg.Wait()

	for i, rec := range recs {
		if rec.Code != http.StatusOK || rec.Body.String() != fixtureDebBody {
			t.Errorf("request %d (client gone: %t) = %d %.160q, want 200 and the listed build", i, i%2 == 1, rec.Code, rec.Body.String())
		}
	}
	if got := archive.count(fixtureDeb); got != 0 {
		t.Errorf("upstream GETs = %d, want 0: the cached build is the listed one", got)
	}
	for line := range strings.Lines(logged.String()) {
		if strings.Contains(line, "level=ERROR") {
			t.Errorf("ERROR for a cached build that is the listed one: %s", line)
		}
	}
}

// A Packages Filename may be any path under the archive root, and Docker's
// archive puts its .debs under dists/<codename>/pool/. Such a path is held to
// its paragraph the way one under pool/ is: stored under its archive's key,
// pinned, and refused when the bytes are another build.
func TestPoolObjectUnderDistsIsHeldToItsParagraph(t *testing.T) {
	const (
		filename = "dists/noble/pool/stable/amd64/docker-compose-plugin_5.8.1-1~ubuntu.24.04~noble_amd64.deb"
		listed   = "\x21<arch>\ndocker-compose-plugin as the index lists it"
		other    = "\x21<arch>\ndocker-compose-plugin from another build"
	)
	packages := strings.Join([]string{
		"Package: docker-compose-plugin",
		"Version: 5.8.1-1~ubuntu.24.04~noble",
		"Architecture: amd64",
		"Filename: " + filename,
		fmt.Sprintf("Size: %d", len(listed)),
		"SHA256: " + sha256Of(listed),
		"Description: fixture compose plugin",
		"",
		"",
	}, "\n")
	for _, tc := range []struct{ name, key, archive, root string }{
		{"default archive", "noble", "", "/apt/"},
		{"named archive", "docker/noble", "docker", "/apt/docker/"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			for _, served := range []string{listed, other} {
				kr, err := aptsign.Generate("fixture archive", "archive@fixture.invalid", aptsign.KeyEd25519)
				if err != nil {
					t.Fatalf("generate fixture key: %v", err)
				}
				objects := fixtureDistsFor(t, kr, "noble", packages, "amd64")
				objects[filename] = served
				archive := newFixtureArchive(t, objects)
				s := mirrorServer(t)
				s.cfg.AptUpstreams = map[string][]config.AptUpstream{tc.key: {{URL: archive.URL()}}}
				key := manifest.AptArchiveKey(tc.archive, filename)

				code, body := mirrorGet(t, s, tc.root+filename)
				pin, err := s.auditDB.GetChecksum(t.Context(), key)
				if err != nil {
					t.Fatalf("read the pin on %s: %v", key, err)
				}
				if served == other {
					if code != http.StatusBadGateway || !strings.Contains(string(body), sha256Of(listed)) {
						t.Errorf("GET %s serving another build = %d %q, want 502 naming the listed sha256", filename, code, body)
					}
					if info, err := s.typeStore(manifest.TypeApt).Head(t.Context(), key); err != nil || (info != nil && info.Exists) {
						t.Errorf("the refused bytes were stored: %+v %v", info, err)
					}
					if pin != nil && pin.Value != "" {
						t.Errorf("the refused bytes were pinned: %+v", pin)
					}
					continue
				}
				if code != http.StatusOK || string(body) != listed {
					t.Fatalf("GET %s = %d %q, want 200 and the listed bytes", filename, code, body)
				}
				if pin == nil || pin.Value != sha256Of(listed) || pin.Source != "computed" {
					t.Errorf("pin on %s = %+v, want the paragraph's sha256 %s, source computed", key, pin, sha256Of(listed))
				}
				if pin != nil && (pin.PkgName != "docker-compose-plugin" || pin.PkgVersion != "5.8.1-1~ubuntu.24.04~noble") {
					t.Errorf("pin identity = %q/%q, want docker-compose-plugin/5.8.1-1~ubuntu.24.04~noble", pin.PkgName, pin.PkgVersion)
				}
			}
		})
	}
}
