package server

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ProtonMail/go-crypto/openpgp"
	"github.com/ProtonMail/go-crypto/openpgp/clearsign"

	"github.com/ravinald/bodega/internal/admit"
	"github.com/ravinald/bodega/internal/aptsign"
	"github.com/ravinald/bodega/internal/aptsources"
	"github.com/ravinald/bodega/internal/audit"
	"github.com/ravinald/bodega/internal/config"
	"github.com/ravinald/bodega/internal/hostpkg"
	"github.com/ravinald/bodega/internal/manifest"
	"github.com/ravinald/bodega/internal/storage"
)

// ctxStore records the context every List was handed and can be made to
// honor cancellation, which storage.Local does not and storage.S3 does.
type ctxStore struct {
	*storage.Memory
	lastListErr atomic.Value // error or nil
	honorCtx    atomic.Bool
	failList    atomic.Bool
	listCalls   atomic.Int64
}

func (c *ctxStore) List(ctx context.Context, prefix string) ([]string, error) {
	c.listCalls.Add(1)
	err := ctx.Err()
	c.lastListErr.Store(errBox{err})
	if c.honorCtx.Load() && err != nil {
		return nil, err
	}
	if c.failList.Load() {
		return nil, errors.New("AccessDenied: user is not authorized to perform s3:ListBucket")
	}
	return c.Memory.List(ctx, prefix)
}

type errBox struct{ err error }

func (c *ctxStore) listErr() error {
	v, _ := c.lastListErr.Load().(errBox)
	return v.err
}

// refreshTestServer builds a Server over a real manifest directory on disk, so
// a test can edit a manifest out of band the way an operator does.
func refreshTestServer(t *testing.T) (*Server, *ctxStore, string) {
	t.Helper()
	dir := t.TempDir()
	store := manifest.NewLocalStore(dir)
	ctx := t.Context()
	if err := store.AddVersion(ctx, manifest.TypeApt, "hello", manifest.VersionEntry{
		Version:      "1.0.0",
		SourceName:   "hello",
		ArtifactSize: 10,
		Description:  "original",
		Metadata: map[string]string{
			"Architecture": "amd64",
			"_pool_path":   "pool/main/h/hello/hello_1.0.0_amd64.deb",
		},
	}); err != nil {
		t.Fatalf("AddVersion: %v", err)
	}
	if err := store.SaveIndex(ctx); err != nil {
		t.Fatalf("SaveIndex: %v", err)
	}

	cs := &ctxStore{Memory: storage.NewMemory()}
	cs.Seed("packages/apt/pool/main/h/hello/hello_1.0.0_amd64.deb", "\x00deb")

	cfg := &config.Config{ManifestDir: dir, AptCodename: "noble", MetadataTTL: "1h"}
	s := newServer(cfg, store, storage.NewSingle(cs), ":0", nil)
	return s, cs, dir
}

// TestRebuildAfterWriteOutlivesTheRequest covers the mutation path: the write
// has already committed when the rebuild starts, so a client that hangs up
// must not be able to cancel the index update and leave a 201 describing state
// the index does not show.
func TestRebuildAfterWriteOutlivesTheRequest(t *testing.T) {
	s, cs, _ := refreshTestServer(t)
	cs.honorCtx.Store(true)

	// Drop the cached pool listing: with it, the rebuild never reaches List
	// and the test would pass against the defect.
	s.aptPool.Store(nil)

	canceled, cancel := context.WithCancel(context.Background())
	cancel()

	s.rebuildAptIndexAfterWrite(canceled, manifest.TypeApt)

	if err := cs.listErr(); err != nil {
		t.Errorf("pool listing ran on a canceled context (%v); the rebuild must detach from the request", err)
	}
	if snap := s.aptSnap.Load(); snap == nil || snap.suites["noble"] == nil {
		t.Fatal("no snapshot after the post-write rebuild")
	}
}

// TestRefreshReloadsManifestsFromDisk is the hourly tick's contract: an edit
// made outside the process has to reach the index. Without the reload the
// tick re-stamps Valid-Until over an unchanged in-memory cache forever.
func TestRefreshReloadsManifestsFromDisk(t *testing.T) {
	s, _, dir := refreshTestServer(t)

	path := filepath.Join(dir, "apt", "hello", "manifest.json")
	raw, err := os.ReadFile(path) //nolint:gosec // test-owned temp dir
	if err != nil {
		t.Fatalf("read manifest: %v", err)
	}
	var pm map[string]any
	if err := json.Unmarshal(raw, &pm); err != nil {
		t.Fatalf("parse manifest: %v", err)
	}
	versions, _ := pm["versions"].([]any)
	if len(versions) == 0 {
		t.Fatalf("manifest has no versions: %s", raw)
	}
	v, _ := versions[0].(map[string]any)
	v["description"] = "EDITED-BY-HAND"
	edited, err := json.Marshal(pm)
	if err != nil {
		t.Fatalf("marshal manifest: %v", err)
	}
	if err := os.WriteFile(path, edited, 0o600); err != nil {
		t.Fatalf("write manifest: %v", err)
	}

	ctx := t.Context()
	s.reloadManifests(ctx)
	s.rebuildAptSnapshot(ctx)

	snap := s.aptSnap.Load()
	if snap == nil || snap.suites["noble"] == nil {
		t.Fatal("no snapshot after refresh")
	}
	packages := string(blobBytes(t, snap.suites["noble"].packages["main"]["amd64"]))
	if !strings.Contains(packages, "EDITED-BY-HAND") {
		t.Errorf("out-of-band manifest edit did not reach the index:\n%s", packages)
	}
}

// TestTickIntervalShortensWithoutASnapshot covers the 503 window: with no
// snapshot every apt request fails, and the failures that put it there
// (credentials, a network that was not up at unit start) are usually over in
// seconds rather than in an hour. It also pins the two ends of the backoff:
// the first retry stays short, and a snapshot puts the loop straight back on
// the refresh interval however far the retry had walked.
func TestTickIntervalShortensWithoutASnapshot(t *testing.T) {
	s, _, _ := refreshTestServer(t)
	s.rebuildAptSnapshot(t.Context())

	if got := s.aptNextInterval(aptRetryInterval); got != aptRefreshInterval {
		t.Errorf("interval with a snapshot = %v, want %v", got, aptRefreshInterval)
	}
	s.aptSnap.Store(nil)
	if got := s.aptNextInterval(0); got != aptRetryInterval {
		t.Errorf("first interval with no snapshot = %v, want %v", got, aptRetryInterval)
	}
	if got := s.aptNextInterval(aptRetryInterval); got != aptRetryInterval*aptRetryFactor {
		t.Errorf("second interval = %v, want %v", got, aptRetryInterval*aptRetryFactor)
	}
	if got := s.aptNextInterval(aptRefreshInterval); got != aptRefreshInterval {
		t.Errorf("interval is not capped at the refresh interval: %v", got)
	}
}

// TestRetryIsCappedAgainstAPermanentFailure drives a simulated hour of the
// refresh loop over an object store whose List never succeeds — a wrong
// bucket, revoked credentials, a role without s3:ListBucket. Each attempt
// costs a full manifest reload, a pool listing and an ERROR line, so the
// assertion is on how many the backend was made to serve, not on the interval
// the loop happens to be holding.
func TestRetryIsCappedAgainstAPermanentFailure(t *testing.T) {
	s, cs, _ := refreshTestServer(t)
	seedFallbackEntry(t, s) // an entry with no _pool_path, so the listing runs
	s.aptSnap.Store(nil)
	s.aptPool.Store(nil)
	cs.failList.Store(true)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	// A virtual clock: every wait the loop takes advances it, and the hour
	// mark cancels. Called only from the loop, which this test runs inline,
	// so the counters need no synchronization.
	var elapsed time.Duration
	after := func(d time.Duration) <-chan time.Time {
		if elapsed+d > time.Hour {
			cancel()
			return make(chan time.Time) // never fires; ctx.Done wins the select
		}
		elapsed += d
		ch := make(chan time.Time, 1)
		ch <- time.Now()
		return ch
	}
	s.aptRefreshLoopClock(ctx, after)

	attempts := cs.listCalls.Load()
	flat := int64(time.Hour / aptRetryInterval)
	if attempts >= flat {
		t.Fatalf("%d listings in a simulated hour; a flat %v retry is %d, so nothing is capping it",
			attempts, aptRetryInterval, flat)
	}
	if attempts > 10 {
		t.Errorf("%d listings in a simulated hour against a permanently failing backend, want no more than 10", attempts)
	}
	if attempts < 3 {
		t.Errorf("%d listings in a simulated hour; the first retries have to stay quick enough to catch a transient failure", attempts)
	}
}

// TestRetryReturnsToRefreshIntervalOnRecovery is the other half: the backoff
// exists to stop a storm, not to punish a backend that arrives late. Once a
// snapshot builds, the loop is back on the hourly interval.
func TestRetryReturnsToRefreshIntervalOnRecovery(t *testing.T) {
	s, cs, _ := refreshTestServer(t)
	s.aptSnap.Store(nil)
	s.aptPool.Store(nil)
	cs.failList.Store(true)

	ctx := t.Context()
	interval := s.aptNextInterval(0)
	for range 4 {
		s.rebuildAptSnapshot(ctx)
		interval = s.aptNextInterval(interval)
	}
	if interval <= aptRetryInterval {
		t.Fatalf("interval after four failures = %v, want more than %v", interval, aptRetryInterval)
	}

	cs.failList.Store(false)
	s.rebuildAptSnapshot(ctx)
	if got := s.aptNextInterval(interval); got != aptRefreshInterval {
		t.Errorf("interval after recovery = %v, want %v", got, aptRefreshInterval)
	}
}

// seedFallbackEntry adds an apt entry with no _pool_path, the shape 'pkg
// create' and the mutation API both accept and the only one that makes the
// index depend on a pool listing.
func seedFallbackEntry(t *testing.T, s *Server) {
	t.Helper()
	if err := s.store.AddVersion(t.Context(), manifest.TypeApt, "late", manifest.VersionEntry{
		Version:    "2.0.0",
		SourceName: "late",
		Metadata:   map[string]string{"Architecture": "amd64"},
	}); err != nil {
		t.Fatalf("AddVersion: %v", err)
	}
	if err := s.store.SaveIndex(t.Context()); err != nil {
		t.Fatalf("SaveIndex: %v", err)
	}
}

// TestNoListingWhenEveryEntryCarriesPoolPath is the cost bound. An index built
// entirely from _pool_path never reads the listing, so walking the whole pool
// on every rebuild, once per configured backend, buys nothing.
func TestNoListingWhenEveryEntryCarriesPoolPath(t *testing.T) {
	s, cs, _ := refreshTestServer(t)
	s.aptPool.Store(nil)
	cs.listCalls.Store(0)

	s.rebuildAptSnapshot(t.Context())

	if n := cs.listCalls.Load(); n != 0 {
		t.Errorf("%d pool listings for an index every entry addresses directly, want 0", n)
	}
	snap := s.aptSnap.Load()
	if snap == nil || !strings.Contains(string(blobBytes(t, snap.suites["noble"].packages["main"]["amd64"])), "Package: hello") {
		t.Error("the entry with _pool_path did not reach the index")
	}
}

// TestLateDebIsNotHiddenByTheCachedListing is the freshness half. A .deb that
// reached the pool after the cached listing was taken used to stay out of the
// index for the whole metadata_ttl, and stay out silently.
//
// The window is now aptPoolRelistFloor rather than metadata_ttl, and the test
// drives both sides of it. Retaking the listing for every unresolved entry
// instead charged a full listing, per backend, to every apt write for as long
// as one staged entry waited for its .deb — and a staged entry waits for as
// long as the operator takes. Fifteen seconds is the price of that bound.
func TestLateDebIsNotHiddenByTheCachedListing(t *testing.T) {
	s, cs, _ := refreshTestServer(t)
	seedFallbackEntry(t, s)

	// A listing taken before the .deb landed, still well inside the TTL.
	s.aptPool.Store(&aptPoolListing{keys: []string{}, at: time.Now()})
	cs.Seed("packages/apt/pool/main/l/late/late_2.0.0_amd64.deb", "\x00deb")
	cs.listCalls.Store(0)

	s.rebuildAptSnapshot(t.Context())
	if n := cs.listCalls.Load(); n != 0 {
		t.Errorf("%d pool listings inside the relist floor, want 0: an unresolved entry is the normal state between 'pkg create' and 'pkg build', and every apt write would pay for one", n)
	}

	// The same cached listing, now older than the floor. Nothing about the
	// manifest changed; the entry being unresolved is the whole signal that
	// an object may have landed since.
	s.aptPool.Store(&aptPoolListing{keys: []string{}, at: time.Now().Add(-aptPoolRelistFloor - time.Second)})

	s.rebuildAptSnapshot(t.Context())

	snap := s.aptSnap.Load()
	if snap == nil {
		t.Fatal("no snapshot")
	}
	packages := string(blobBytes(t, snap.suites["noble"].packages["main"]["amd64"]))
	if !strings.Contains(packages, "Package: late") {
		t.Errorf("a .deb uploaded after the cached listing stayed out of the index:\n%s", packages)
	}
}

// TestColdPoolCacheListsOnce covers the startup path, which is always a cold
// cache. Consulting the cache, missing, listing, and then failing the same
// freshness check that listing was taken to answer cost two full walks of the
// pool against every configured backend on every start.
func TestColdPoolCacheListsOnce(t *testing.T) {
	s, cs, _ := refreshTestServer(t)
	seedFallbackEntry(t, s) // unresolved: no .deb for it in the pool
	s.aptPool.Store(nil)
	cs.listCalls.Store(0)

	s.rebuildAptSnapshot(t.Context())

	if n := cs.listCalls.Load(); n != 1 {
		t.Errorf("%d pool listings on a cold cache, want 1", n)
	}
}

// TestPoolListFailureStillLeavesAnErrorPath pins the 503 the operator sees
// when the very first snapshot cannot be built, message included: it names
// what failed and where to look, which the retry loop then works to clear.
func TestPoolListFailureStillLeavesAnErrorPath(t *testing.T) {
	s, _, _ := refreshTestServer(t)
	s.aptSnap.Store(nil)

	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodGet, "/apt/dists/noble/Release", nil)
	s.handleAptRelease(w, r, "noble")

	if w.Code != http.StatusServiceUnavailable {
		t.Fatalf("status = %d, want 503 with no snapshot", w.Code)
	}
	if !strings.Contains(w.Body.String(), "no snapshot has been built") {
		t.Errorf("503 body does not say what failed: %q", w.Body.String())
	}
}

// TestReloadWalksTheRotationRunbook executes docs/usage.md's rotation
// procedure against a live server: rotate, reload, retire, reload. Each reload
// stands in for the systemctl reload the runbook calls, and the assertions are
// what a client sees at each step.
//
// The failure this guards is deferred and arrives all at once. A reload that
// did not re-read the key would leave the served keyring carrying the outgoing
// key alone through the whole window, so every client that re-fetched during it
// would install old-only — and then fail apt update together at the next
// restart, when the incoming key alone starts signing.
func TestReloadWalksTheRotationRunbook(t *testing.T) {
	dir := t.TempDir()
	t.Setenv(aptsign.CredentialsEnv, dir)
	keyPath := filepath.Join(dir, aptsign.KeyFileName)

	outgoing := writeTestKey(t, keyPath)
	s, _, _ := refreshTestServer(t)

	if got := servedFingerprints(t, s); len(got) != 1 || got[0] != outgoing.Fingerprints()[0] {
		t.Fatalf("served keyring at startup = %v, want the outgoing key alone", got)
	}
	assertInReleaseVerifies(t, s, outgoing)

	// bodega apt key generate --rotate
	incoming, err := aptsign.Generate("bodega test incoming", "test@example.invalid", aptsign.KeyEd25519)
	if err != nil {
		t.Fatalf("Generate: %v", err)
	}
	outgoing.Add(incoming)
	if err := outgoing.WritePrivate(keyPath); err != nil {
		t.Fatalf("WritePrivate: %v", err)
	}

	// systemctl reload bodega
	s.reload(t.Context())

	if got := servedFingerprints(t, s); len(got) != 2 {
		t.Fatalf("served keyring after the rotate reload = %v, want both keys", got)
	}
	// Either key alone verifies, which is what carries a client that has
	// fetched only one of them.
	assertInReleaseVerifies(t, s, incoming)

	// bodega apt key retire <outgoing>, then reload again.
	if err := incoming.WritePrivate(keyPath); err != nil {
		t.Fatalf("WritePrivate: %v", err)
	}
	s.reload(t.Context())

	got := servedFingerprints(t, s)
	if len(got) != 1 || got[0] != incoming.Fingerprints()[0] {
		t.Fatalf("served keyring after the retire reload = %v, want the incoming key alone", got)
	}
	assertInReleaseVerifies(t, s, incoming)
}

// TestReloadKeepsSigningWhenTheKeyGoesBad covers the operator error mid-window.
// A client configured with Signed-By: has no unsigned fallback, so a reload
// that cannot read a key must leave the loaded one signing rather than take the
// whole archive unsigned on a transient fault.
func TestReloadKeepsSigningWhenTheKeyGoesBad(t *testing.T) {
	dir := t.TempDir()
	t.Setenv(aptsign.CredentialsEnv, dir)
	keyPath := filepath.Join(dir, aptsign.KeyFileName)

	kr := writeTestKey(t, keyPath)
	s, _, _ := refreshTestServer(t)

	if err := os.WriteFile(keyPath, []byte("not a key\n"), 0o600); err != nil {
		t.Fatalf("corrupt key: %v", err)
	}
	s.reload(t.Context())
	if got := servedFingerprints(t, s); len(got) != 1 || got[0] != kr.Fingerprints()[0] {
		t.Fatalf("served keyring after an unreadable key = %v, want the loaded key still installed", got)
	}
	assertInReleaseVerifies(t, s, kr)

	if err := os.Remove(keyPath); err != nil {
		t.Fatalf("remove key: %v", err)
	}
	s.reload(t.Context())
	if got := servedFingerprints(t, s); len(got) != 1 {
		t.Errorf("served keyring after the key was deleted = %v; going unsigned is a restart, not a reload", got)
	}
}

func writeTestKey(t *testing.T, path string) *aptsign.KeyRing {
	t.Helper()
	kr, err := aptsign.Generate("bodega test archive", "test@example.invalid", aptsign.KeyEd25519)
	if err != nil {
		t.Fatalf("Generate: %v", err)
	}
	if err := kr.WritePrivate(path); err != nil {
		t.Fatalf("WritePrivate: %v", err)
	}
	return kr
}

// servedFingerprints reads the keyring route rather than the Server field, so
// the assertion is what a client fetches.
func servedFingerprints(t *testing.T, s *Server) []string {
	t.Helper()
	w := httptest.NewRecorder()
	s.handleAptKeyring(w, httptest.NewRequest(http.MethodGet, "/apt/bodega-archive-keyring.gpg", nil))
	if w.Code != http.StatusOK {
		t.Fatalf("GET bodega-archive-keyring.gpg = %d, want 200", w.Code)
	}
	el, err := openpgp.ReadKeyRing(bytes.NewReader(w.Body.Bytes()))
	if err != nil {
		t.Fatalf("served keyring does not parse: %v", err)
	}
	out := make([]string, 0, len(el))
	for _, e := range el {
		out = append(out, strings.ToUpper(hex.EncodeToString(e.PrimaryKey.Fingerprint)))
	}
	return out
}

// assertInReleaseVerifies checks the served InRelease against one key alone,
// which is the client that holds only that half of a rotation window.
func assertInReleaseVerifies(t *testing.T, s *Server, kr *aptsign.KeyRing) {
	t.Helper()
	snap := s.aptSnap.Load()
	if snap == nil || snap.suites["noble"] == nil {
		t.Fatal("no snapshot")
	}
	signed := snap.suites["noble"].inRelease
	if len(signed) == 0 {
		t.Fatal("InRelease is empty; the suite is serving unsigned")
	}
	block, _ := clearsign.Decode(signed)
	if block == nil {
		t.Fatal("InRelease is not a clearsigned document")
	}
	pub, err := kr.PublicKey()
	if err != nil {
		t.Fatalf("PublicKey: %v", err)
	}
	el, err := openpgp.ReadArmoredKeyRing(bytes.NewReader(pub))
	if err != nil {
		t.Fatalf("ReadArmoredKeyRing: %v", err)
	}
	var sigs bytes.Buffer
	if _, err := sigs.ReadFrom(block.ArmoredSignature.Body); err != nil {
		t.Fatalf("read signature: %v", err)
	}
	if _, err := openpgp.CheckDetachedSignature(el, bytes.NewReader(block.Bytes), bytes.NewReader(sigs.Bytes()), nil); err != nil {
		t.Errorf("InRelease does not verify under %s alone: %v", kr.Fingerprints()[0], err)
	}
}

// TestUnpooledEntryIsLogged covers the third silent drop. An entry that
// reaches a served suite but matches no .deb in the pool is absent from
// Packages, and absence reads on the client as "Unable to locate package",
// which is also what a typo produces. Without a log line the operator has the
// client's word for it and nothing else.
func TestUnpooledEntryIsLogged(t *testing.T) {
	s, _, _ := refreshTestServer(t)
	var buf bytes.Buffer
	s.logger = newTestLogger(&buf, slog.LevelInfo)
	seedFallbackEntry(t, s) // no _pool_path, and no object seeded for it

	s.rebuildAptSnapshot(t.Context())

	logged := buf.String()
	if !strings.Contains(logged, "match no .deb in the pool") {
		t.Errorf("an entry that resolved to no pool object was dropped silently:\n%s", logged)
	}
	if !strings.Contains(logged, "late@2.0.0") {
		t.Errorf("the warning does not name the entry:\n%s", logged)
	}
}

// TestMutationAPIRefusesAVersionlessAptEntry is the guard at the write rather
// than at render time. A persisted version-less entry is addressable by no
// verb: remove, delete, hide and freeze all name a version, so its only exit
// is a 'bodega repair' run.
func TestMutationAPIRefusesAVersionlessAptEntry(t *testing.T) {
	s, _, _ := refreshTestServer(t)
	body := `{"name":"blank","type":"apt","versions":[{"metadata":{"Architecture":"amd64"}}]}`
	r := httptest.NewRequest(http.MethodPost, "/api/v1/packages/apt", strings.NewReader(body))
	r.SetPathValue("type", manifest.TypeApt)
	w := httptest.NewRecorder()

	s.handleCreateEntry(w, r)

	if w.Code != http.StatusBadRequest {
		t.Fatalf("status = %d, want 400 for an apt entry with no version", w.Code)
	}
	if pm, _ := s.store.GetPackage(t.Context(), manifest.TypeApt, "blank"); pm != nil {
		t.Error("the refused entry was persisted anyway")
	}
}

// TestArchitectureLessEntryIsLogged covers the fourth silent drop, and the one
// no bucket named. generateAptPackages skips an entry with no Architecture
// before it looks at the pool, and auditAptEntries excluded the same entries
// from its unserved and unpooled walks — correctly for what those walks do,
// which is what left this the one case producing "Unable to locate package"
// with nothing in the log at all (#100).
func TestArchitectureLessEntryIsLogged(t *testing.T) {
	for _, tc := range []struct{ name, poolPath string }{
		{"without a pool path", ""},
		{"with a pool path", "pool/main/b/blank/blank_3.0.0_amd64.deb"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, _, _ := refreshTestServer(t)
			var buf bytes.Buffer
			s.logger = newTestLogger(&buf, slog.LevelInfo)
			md := map[string]string{}
			if tc.poolPath != "" {
				md["_pool_path"] = tc.poolPath
			}
			if err := s.store.AddVersion(t.Context(), manifest.TypeApt, "blank", manifest.VersionEntry{
				Version:    "3.0.0",
				SourceName: "blank",
				Metadata:   md,
			}); err != nil {
				t.Fatalf("AddVersion: %v", err)
			}
			if err := s.store.SaveIndex(t.Context()); err != nil {
				t.Fatalf("SaveIndex: %v", err)
			}

			s.rebuildAptSnapshot(t.Context())

			logged := buf.String()
			if !strings.Contains(logged, "carry no Architecture metadata") {
				t.Errorf("an entry with no Architecture was dropped silently:\n%s", logged)
			}
			if !strings.Contains(logged, "blank@3.0.0") {
				t.Errorf("the warning does not name the entry:\n%s", logged)
			}
			// It belongs to one bucket, not two: an operator chasing a missing
			// package must not be sent to look for a .deb that is present.
			if strings.Contains(logged, "match no .deb in the pool") {
				t.Errorf("the entry was also reported as unpooled, which names the wrong fix:\n%s", logged)
			}
		})
	}
}

// TestOriginStaysOutOfThePackagesIndex pins the boundary the metadata key's
// underscore prefix exists to hold. The Packages file is served
// unauthenticated to every host pointed at bodega, and the extras loop copies
// any key it does not recognize into the stanza, so a bare "origin" would
// publish the internal hostnames of every machine that contributed a row.
func TestOriginStaysOutOfThePackagesIndex(t *testing.T) {
	s, cs, _ := refreshTestServer(t)
	cs.Seed("packages/apt/pool/main/c/curl/curl_8.5.0_amd64.deb", "\x00deb")
	if err := s.store.AddVersion(t.Context(), manifest.TypeApt, "curl", manifest.VersionEntry{
		Version:      "8.5.0",
		SourceName:   "curl",
		ArtifactSize: 10,
		Metadata: map[string]string{
			"Architecture":   "amd64",
			"_pool_path":     "pool/main/c/curl/curl_8.5.0_amd64.deb",
			admit.MetaOrigin: "db01,db02",
		},
	}); err != nil {
		t.Fatalf("AddVersion: %v", err)
	}
	if err := s.store.SaveIndex(t.Context()); err != nil {
		t.Fatalf("SaveIndex: %v", err)
	}

	got := string(s.generateAptPackages(t.Context(), "noble", "amd64", nil, false))

	if !strings.Contains(got, "Package: curl") {
		t.Fatalf("the entry never reached the index, so the assertions below prove nothing:\n%s", got)
	}
	for _, leak := range []string{"db01", "db02"} {
		if strings.Contains(got, leak) {
			t.Errorf("the Packages index published the hostname %q:\n%s", leak, got)
		}
	}
	// deb822 field names are case-insensitive, so an "origin:" stanza line is
	// the Origin field this generator suppresses on purpose, whatever its case.
	for _, line := range strings.Split(got, "\n") {
		field, _, ok := strings.Cut(line, ":")
		if ok && strings.EqualFold(strings.TrimPrefix(field, "_"), "Origin") {
			t.Errorf("the Packages index carries an Origin field (%q):\n%s", line, got)
		}
	}
}

// TestCaptureSuiteStaysOutOfThePublishingDecision pins the boundary between the
// release an apt entry was captured on and the suite it is published to.
//
// The documented mirror configuration names its generated suite locally:
// apt_codename "internal", built from noble upstreams. No captured host ever
// runs a suite called "internal", so recording a capture's release in suites
// drops every converted entry out of every generated index, with nothing said
// at convert, import or serve time. capture_suite carries the release for the
// OSV gate and this generator ignores it.
func TestCaptureSuiteStaysOutOfThePublishingDecision(t *testing.T) {
	dir := t.TempDir()
	store := manifest.NewLocalStore(dir)

	// The shape 'bodega pkg convert apt --suite jammy' writes, plus the
	// metadata resolution fills in before an entry can be published.
	res, err := hostpkg.ParseAptWithSuite(strings.NewReader(
		"libexpat1\t2.4.7-1ubuntu0.2\tamd64\tinstall ok installed\texpat\n"), "jammy")
	if err != nil {
		t.Fatalf("ParseAptWithSuite: %v", err)
	}
	ve := res.Packages[0].Versions[0]
	if ve.CaptureSuite != "jammy" {
		t.Fatalf("the capture recorded %q, so this test proves nothing", ve.CaptureSuite)
	}
	ve.ArtifactSize = 10
	ve.Metadata = map[string]string{
		"Architecture": "amd64",
		"_pool_path":   "pool/main/e/expat/libexpat1_2.4.7-1ubuntu0.2_amd64.deb",
	}
	if err := store.AddVersion(t.Context(), manifest.TypeApt, "libexpat1", ve); err != nil {
		t.Fatalf("AddVersion: %v", err)
	}
	if err := store.SaveIndex(t.Context()); err != nil {
		t.Fatalf("SaveIndex: %v", err)
	}

	cs := &ctxStore{Memory: storage.NewMemory()}
	cs.Seed("packages/apt/"+ve.Metadata["_pool_path"], "\x00deb")
	cfg := &config.Config{ManifestDir: dir, AptCodename: "internal",
		AptSuites: []string{"internal"}, MetadataTTL: "1h"}
	s := newServer(cfg, store, storage.NewSingle(cs), ":0", nil)

	got := string(s.generateAptPackages(t.Context(), "internal", "amd64", nil, false))
	if !strings.Contains(got, "Package: libexpat1") {
		t.Fatalf("a jammy capture served under apt_codename \"internal\" reached no index:\n%s", got)
	}
}

// heldUpstream is an archive front that holds every request until release is
// called, then forwards it to the fixture archive behind it.
type heldUpstream struct {
	URL      string
	held     atomic.Int64
	canceled atomic.Int64
	release  func()
}

func newHeldUpstream(t *testing.T, archive *fixtureArchive) *heldUpstream {
	t.Helper()
	target, err := url.Parse(archive.ts.URL)
	if err != nil {
		t.Fatalf("parse the archive URL: %v", err)
	}
	forward := httputil.NewSingleHostReverseProxy(target)
	gate := make(chan struct{})
	var once sync.Once
	h := &heldUpstream{release: func() { once.Do(func() { close(gate) }) }}
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h.held.Add(1)
		select {
		case <-gate:
		case <-r.Context().Done():
			h.canceled.Add(1)
			return
		}
		forward.ServeHTTP(w, r)
	}))
	// Cleanups run last-registered first, and Close waits on every handler,
	// so the gate opens before Close is reached.
	t.Cleanup(ts.Close)
	t.Cleanup(h.release)
	h.URL = ts.URL + "/ubuntu"
	return h
}

// heldMirrorRestart is a server holding a published rewrite of hideGroupBase,
// restarted onto an upstream that answers nothing until released. newServer
// runs with a deadline: a build that reads the upstream never returns from it.
func heldMirrorRestart(t *testing.T) (*Server, *heldUpstream, string) {
	t.Helper()
	s, archive := hideGroupServer(t, map[string]map[string]string{hideGroupBase: hideGroupIndexes()[hideGroupBase]})
	recordHide(t, s, "htop", "1.0-1", hideGroupBase)
	s.rebuildAptSnapshot(t.Context())
	if !s.aptMirrorRewritten(hideGroupBase) {
		t.Fatal("the fixture group was not rewritten, so no host could hold a rewrite of it")
	}

	up := newHeldUpstream(t, archive)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("reserve a port: %v", err)
	}
	addr := ln.Addr().String()
	_ = ln.Close()

	cfg := *s.cfg
	cfg.AptUpstreams = map[string][]config.AptUpstream{hideGroupBase: {{URL: up.URL}}}
	built := make(chan *Server, 1)
	go func() {
		built <- newServer(&cfg, manifest.NewLocalStore(t.TempDir()), storage.NewSingle(storage.NewMemory()),
			addr, slog.New(slog.NewTextHandler(io.Discard, nil)))
	}()
	var next *Server
	select {
	case next = <-built:
	case <-time.After(10 * time.Second):
		up.release()
		next = <-built
		_ = next.auditDB.Close()
		t.Fatal("newServer waited on the held upstream: the first apt snapshot read a mirrored upstream before the listener bound")
	}
	t.Cleanup(func() { _ = next.auditDB.Close() })
	next.cache = s.cache
	next.SetQuiet(true)
	return next, up, addr
}

// notifySocket listens where sdNotify writes and points NOTIFY_SOCKET at it.
func notifySocket(t *testing.T) *net.UnixConn {
	t.Helper()
	dir, err := os.MkdirTemp("", "b224")
	if err != nil {
		t.Fatalf("temp dir: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	path := filepath.Join(dir, "n")
	conn, err := net.ListenUnixgram("unixgram", &net.UnixAddr{Name: path, Net: "unixgram"})
	if err != nil {
		t.Fatalf("listen on %s: %v", path, err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	t.Setenv("NOTIFY_SOCKET", path)
	return conn
}

// startHeld runs Start until the test ends; the returned channel closes when
// Start has returned.
func startHeld(t *testing.T, s *Server) (context.CancelFunc, <-chan struct{}) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		if err := s.Start(ctx); err != nil {
			t.Errorf("Start returned %v", err)
		}
		close(done)
	}()
	t.Cleanup(func() {
		cancel()
		select {
		case <-done:
		case <-time.After(30 * time.Second):
			t.Error("server did not shut down")
		}
	})
	return cancel, done
}

func heldGet(t *testing.T, rawURL string) (*http.Response, []byte) {
	t.Helper()
	resp, err := http.Get(rawURL) //nolint:gosec,noctx // test-owned loopback URL
	if err != nil {
		t.Fatalf("GET %s: %v", rawURL, err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read %s: %v", rawURL, err)
	}
	return resp, body
}

func mirrorRewritesReady(t *testing.T, base string) bool {
	t.Helper()
	_, body := heldGet(t, base+"/api/v1/status")
	var st struct {
		Apt map[string]json.RawMessage `json:"apt"`
	}
	if err := json.Unmarshal(body, &st); err != nil {
		t.Fatalf("decode status: %v\n%s", err, body)
	}
	raw, ok := st.Apt["mirror_rewrites_ready"]
	if !ok {
		t.Fatalf("status apt block has no mirror_rewrites_ready:\n%s", body)
	}
	return string(raw) == "true"
}

// systemd kills a Type=notify start that has not sent READY=1 within
// TimeoutStartSec, so a slow upstream must not stand between start and READY.
// While the only upstream holds every request the server binds, answers, and
// signals readiness; a group hosts may hold a rewrite of answers 503 rather
// than anything signed by another key or dated earlier; and the rewrite is
// served once the upstream answers.
func TestStartSignalsReadyWhileTheMirroredUpstreamIsHeld(t *testing.T) {
	notify := notifySocket(t)
	s, up, addr := heldMirrorRestart(t)
	startHeld(t, s)
	base := "http://" + addr

	_ = notify.SetReadDeadline(time.Now().Add(10 * time.Second))
	buf := make([]byte, 256)
	n, err := notify.Read(buf)
	if err != nil {
		t.Fatalf("no notification reached NOTIFY_SOCKET: %v", err)
	}
	if got := string(buf[:n]); got != "READY=1" {
		t.Fatalf("first notification = %q, want READY=1", got)
	}
	waitFor(t, func() bool { return up.held.Load() > 0 })

	if resp, _ := heldGet(t, base+"/healthz"); resp.StatusCode != http.StatusOK {
		t.Errorf("/healthz while the upstream is held = %d, want 200", resp.StatusCode)
	}
	if resp, body := heldGet(t, base+"/apt/dists/local/InRelease"); resp.StatusCode != http.StatusOK {
		t.Errorf("a generated suite's InRelease while the upstream is held = %d, want 200:\n%s", resp.StatusCode, body)
	}
	for _, file := range []string{"InRelease", "Release", "Release.gpg"} {
		resp, body := heldGet(t, base+"/apt/dists/"+hideGroupBase+"/"+file)
		if resp.StatusCode != http.StatusServiceUnavailable {
			t.Errorf("%s of a group hosts may hold a rewrite of, while the upstream is held = %d, want 503:\n%s", file, resp.StatusCode, body)
		}
		if resp.Header.Get("Retry-After") == "" {
			t.Errorf("%s 503 carries no Retry-After", file)
		}
		if !strings.Contains(string(body), "first rewrite since bodega started is in progress") {
			t.Errorf("%s 503 body does not say the first rewrite is in progress:\n%s", file, body)
		}
	}
	if mirrorRewritesReady(t, base) {
		t.Error("status reports mirror_rewrites_ready true while the first rewrite is held")
	}

	up.release()
	waitFor(t, func() bool { return mirrorRewritesReady(t, base) })
	release := verifyBodegaInRelease(t, s, hideGroupBase)
	resp, packages := heldGet(t, base+"/apt/dists/"+hideGroupBase+"/main/binary-amd64/Packages")
	if resp.StatusCode != http.StatusOK || strings.Contains(string(packages), "Package: htop") {
		t.Errorf("rewritten Packages after release = %d, want 200 without the hidden htop:\n%s", resp.StatusCode, packages)
	}
	if got := aptReleaseDigests(release)["main/binary-amd64/Packages"]; got != sha256Hex(string(packages)) {
		t.Errorf("the served Packages is not the one the signed Release names")
	}
}

// The startup pool index build waits for the first rewrite: both parse the
// same Packages files, and docs/sizing.md's cold peak counts one at a time.
func TestAptPoolIndexWaitsForTheFirstRewrite(t *testing.T) {
	s, up, _ := heldMirrorRestart(t)
	startHeld(t, s)
	waitFor(t, func() bool { return up.held.Load() > 0 })
	c := s.aptPoolIdx.cache(s.cfg.AptArchiveOf(hideGroupBase))
	for end := time.Now().Add(time.Second); time.Now().Before(end); time.Sleep(20 * time.Millisecond) {
		if !c.build.TryLock() {
			t.Fatal("the pool index build started while the first rewrite was still reading the upstream")
		}
		c.build.Unlock()
	}
	up.release()
	waitFor(t, func() bool {
		c.mu.Lock()
		defer c.mu.Unlock()
		return c.idx != nil
	})
	if !s.aptMirrorRewritesReady() {
		t.Error("the pool index was built before the first rewrite published")
	}
}

// A stop during the first rewrite cancels its upstream reads rather than
// waiting for them.
func TestStopCancelsTheFirstMirrorRewrite(t *testing.T) {
	s, up, _ := heldMirrorRestart(t)
	cancel, done := startHeld(t, s)
	waitFor(t, func() bool { return up.held.Load() > 0 })
	cancel()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("Start did not return while the first mirror rewrite was held")
	}
	waitFor(t, func() bool { return up.canceled.Load() > 0 })
	if s.aptMirrorRewritten(hideGroupBase) {
		t.Error("a canceled first rewrite published the group as rewritten")
	}
}

// A server that mirrors nothing has nothing to wait for, and says so once the
// first rebuild after start has run.
func TestMirrorRewritesReadyWithNoMirroredGroups(t *testing.T) {
	s := newDiscoveryServer(t)
	if s.aptMirrorRewritesReady() {
		t.Fatal("ready before any rebuild after start")
	}
	if s.aptStatusFor(nil).MirrorRewritesReady {
		t.Fatal("status reports ready before any rebuild after start")
	}
	// The startup snapshot is no reason to wait an hour for the first one.
	if got := s.aptNextInterval(0); got != aptRetryInterval {
		t.Errorf("interval holding only the startup snapshot = %v, want %v", got, aptRetryInterval)
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	go s.aptRefreshLoopClock(ctx, func(time.Duration) <-chan time.Time { return nil })
	waitFor(t, func() bool { return s.aptStatusFor(nil).MirrorRewritesReady })
}

// The snapshot newServer publishes reads no upstream and still carries every
// generated suite, every profile view of one, and every filtered codename's
// route, so only the upstream-derived indexes wait for the first rebuild.
func TestLocalAptSnapshotCarriesEverySuiteAndProfileView(t *testing.T) {
	s, _ := aptProfileServer(t)
	aptProfileBind(t, s, "web", audit.ExpansionBlock, "nginx")
	full := s.aptSnap.Load()
	if len(full.profileSuites) == 0 || len(full.profileViews) == 0 {
		t.Fatal("the fixture has no filtered codename or profile view to compare")
	}

	tripwire := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Errorf("the local snapshot read upstream: %s", r.URL.Path)
		http.NotFound(w, r)
	}))
	t.Cleanup(tripwire.Close)
	for codename := range s.cfg.AptUpstreams {
		s.cfg.AptUpstreams[codename] = []config.AptUpstream{{URL: tripwire.URL + "/ubuntu"}}
	}
	s.aptUpstreamIdx.Clear()

	local, err := s.buildLocalAptSnapshot(t.Context())
	if err != nil {
		t.Fatalf("build the local snapshot: %v", err)
	}
	if !local.local {
		t.Error("the local snapshot is not marked local")
	}
	for suite := range full.suites {
		if full.profileSuites[suite] != "" || full.mirrorRewritten[suite] {
			continue
		}
		if local.suites[suite] == nil {
			t.Errorf("the local snapshot lacks generated suite %s", suite)
		}
	}
	for profile, views := range full.profileViews {
		for suite := range views {
			if local.profileViews[profile][suite] == nil {
				t.Errorf("the local snapshot lacks profile %s's view of %s", profile, suite)
			}
		}
	}
	for codename, profile := range full.profileSuites {
		if local.profileSuites[codename] != profile || local.profileBases[codename] != full.profileBases[codename] {
			t.Errorf("the local snapshot does not route filtered codename %s", codename)
		}
	}

	s.aptSnap.Store(local)
	for codename := range full.profileSuites {
		code, header := mirrorGetHeader(t, s, "/apt/dists/"+codename+"/InRelease")
		if code != http.StatusServiceUnavailable || header.Get("Retry-After") == "" {
			t.Errorf("filtered codename %s before the first rebuild = %d (Retry-After %q), want 503 with Retry-After",
				codename, code, header.Get("Retry-After"))
		}
	}
}

// A script that restarts the server learns from the apt status block when a
// mirrored index stops answering 503, so the field is documented beside the
// others in that block.
func TestUsageDocumentsMirrorRewritesReady(t *testing.T) {
	raw, err := os.ReadFile("../../docs/usage.md")
	if err != nil {
		t.Fatalf("read usage.md: %v", err)
	}
	_, after, ok := strings.Cut(string(raw), "\n#### The `apt` block on `/api/v1/status`")
	if !ok {
		t.Fatal("usage.md has no section for the apt block on /api/v1/status")
	}
	section, _, _ := strings.Cut(after, "\n#### ")
	for _, want := range []string{
		"`mirror_rewrites_ready` is `false` from start until the first rebuild that reads the mirrored upstreams has published",
		"including on a server that mirrors nothing",
		"answers `503` with `Retry-After`",
	} {
		if !strings.Contains(section, want) {
			t.Errorf("the apt status section of usage.md does not say %q", want)
		}
	}
}

// A group held for its first rewrite since start is what hosts will verify
// against bodega's key once it publishes, so the status renderer that the
// client plan reads gives it bodega's trust rather than the distro keyring's.
func TestHeldMirrorStatusKeepsBodegaTrust(t *testing.T) {
	s, _, _ := datedHideGroupServer(t, time.Now().UTC().Add(-24*time.Hour))
	recordHide(t, s, "htop", "1.0-1", hideGroupBase)
	s.rebuildAptSnapshot(t.Context())
	restarted := restartMirrorServer(t, s)
	if restarted.aptMirrorRewritesReady() || restarted.aptMirrorUnavailable(hideGroupBase) == "" {
		t.Fatal("the restarted server is not holding the group for its first rewrite")
	}
	st := restarted.aptStatusFor(httptest.NewRequest(http.MethodGet, "/api/v1/status", nil))
	for _, src := range st.Sources {
		if src.Suite != hideGroupBase {
			continue
		}
		if src.Mirrored || !strings.Contains(src.Deb822, "Signed-By: "+aptsources.ClientKeyringPath) {
			t.Fatalf("status gives a held bodega-signed group the distro trust:\n%s", src.Deb822)
		}
		return
	}
	t.Fatalf("status carries no source for %s", hideGroupBase)
}

// A group whose upstream read decides its key (here an unhidden group the
// upstream has moved past) is left out of status and the client plan until
// that read publishes, then listed with the key it settled on.
func TestUnsettledMirrorTrustWithheldUntilFirstRead(t *testing.T) {
	s, archive, rel := datedHideGroupServer(t, time.Now().UTC().Add(-2*time.Hour))
	ctx := t.Context()
	recordHide(t, s, "htop", "1.0-1", hideGroupBase)
	s.rebuildAptSnapshot(ctx)
	if _, err := s.auditDB.DeleteAptMirrorHide(ctx, "htop", "1.0-1"); err != nil {
		t.Fatal(err)
	}
	s.rebuildAptSnapshot(ctx)
	previous, _ := archive.object(rel)
	_, rest, _ := strings.Cut(previous, "\n")
	archive.setObject(rel, "Date: "+time.Now().UTC().Add(-time.Hour).Format(time.RFC1123Z)+"\n"+rest)
	restarted := restartMirrorServer(t, s)
	req := httptest.NewRequest(http.MethodGet, "/api/v1/status", nil)
	listed := func() *aptsources.Sources {
		for _, src := range restarted.aptStatusFor(req).Sources {
			if src.Suite == hideGroupBase {
				return &src
			}
		}
		return nil
	}
	if !slices.Contains(restarted.aptMirrorWithheld(), hideGroupBase) {
		t.Fatal("the group whose key the first read decides is not withheld")
	}
	if src := listed(); src != nil {
		t.Fatalf("status lists a stanza whose key the first read has not settled:\n%s", src.Deb822)
	}
	if banner := restarted.aptSourcesBanner(); !strings.Contains(banner, "Not listed yet") {
		t.Fatalf("the startup banner does not say a mirrored codename is withheld:\n%s", banner)
	}
	restarted.rebuildAptSnapshot(ctx)
	src := listed()
	if src == nil || !src.Mirrored || strings.Contains(src.Deb822, "Signed-By:") {
		t.Fatalf("after the first read status does not list the group with distro trust: %+v", src)
	}
}

func TestSlowStoreOpenExtendsTheStartTimeout(t *testing.T) {
	notify := notifySocket(t)
	stop := extendStartTimeout(20 * time.Millisecond)
	_ = notify.SetReadDeadline(time.Now().Add(10 * time.Second))
	buf := make([]byte, 256)
	n, err := notify.Read(buf)
	stop()
	if err != nil {
		t.Fatalf("no notification while the store was opening: %v", err)
	}
	if got := string(buf[:n]); got != "EXTEND_TIMEOUT_USEC=60000" {
		t.Errorf("notification = %q, want EXTEND_TIMEOUT_USEC=60000", got)
	}
}
