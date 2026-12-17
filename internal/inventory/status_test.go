package inventory_test

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ravinald/bodega/internal/inventory"
	"github.com/ravinald/bodega/internal/manifest"
	"github.com/ravinald/bodega/internal/storage"
)

// recorder wraps a real Memory store and keeps every key it was asked to Head,
// so a test can assert on what was probed as well as what came back.
type recorder struct {
	storage.ObjectStore
	mu    sync.Mutex
	heads []string
}

func (r *recorder) Head(ctx context.Context, key string) (*storage.ObjectInfo, error) {
	r.mu.Lock()
	r.heads = append(r.heads, key)
	r.mu.Unlock()
	return r.ObjectStore.Head(ctx, key)
}

// failing answers every call with an error, standing in for a backend that is
// down rather than empty.
type failing struct{ storage.ObjectStore }

func (f failing) Head(context.Context, string) (*storage.ObjectInfo, error) {
	return nil, errBackendDown
}

func (f failing) List(context.Context, string) ([]string, error) {
	return nil, errBackendDown
}

var errBackendDown = errors.New("backend down")

// TestCheckAptStatusPoolOnly pins the fix for the dead dists/ probe: a store
// holding only pool objects must report its apt entries present. Both the
// _pool_path path and the pool-listing fallback are covered.
func TestCheckAptStatusPoolOnly(t *testing.T) {
	ctx := t.Context()
	store := manifest.NewLocalStore(t.TempDir())

	if err := store.AddVersion(ctx, manifest.TypeApt, "amazon-efs-utils", manifest.VersionEntry{
		Version:    "2.4.2",
		SourceName: "amazon-efs-utils",
		Metadata: map[string]string{
			"Architecture": "amd64",
			"_pool_path":   "pool/main/a/amazon-efs-utils/amazon-efs-utils_2.4.2_amd64.deb",
		},
	}); err != nil {
		t.Fatalf("add amazon-efs-utils: %v", err)
	}
	// No _pool_path: predates the metadata key, so status must fall back to a
	// pool listing rather than report a false negative.
	if err := store.AddVersion(ctx, manifest.TypeApt, "linux-headers", manifest.VersionEntry{
		Version:    "5.15.0",
		SourceName: "linux-headers",
		Metadata:   map[string]string{"Architecture": "arm64"},
	}); err != nil {
		t.Fatalf("add linux-headers: %v", err)
	}
	// Nothing in the pool backs this one.
	if err := store.AddVersion(ctx, manifest.TypeApt, "nginx", manifest.VersionEntry{
		Version:    "1.24.0",
		SourceName: "nginx",
		Metadata:   map[string]string{"Architecture": "amd64"},
	}); err != nil {
		t.Fatalf("add nginx: %v", err)
	}

	// A healthy install: pool objects, no dists/ tree anywhere.
	mem := storage.NewMemory()
	mem.Seed("packages/apt/pool/main/a/amazon-efs-utils/amazon-efs-utils_2.4.2_amd64.deb", strings.Repeat("x", 12345))
	mem.Seed("packages/apt/pool/main/l/linux-headers/linux-headers_5.15.0_arm64.deb", strings.Repeat("y", 678))
	rec := &recorder{ObjectStore: mem}

	statuses, err := inventory.CheckStatus(ctx, storage.NewSingle(rec), store, []string{manifest.TypeApt}, inventory.StatusOptions{})
	if err != nil {
		t.Fatalf("CheckStatus: %v", err)
	}

	byName := make(map[string]inventory.EntryStatus, len(statuses))
	for _, s := range statuses {
		byName[s.Name] = s
	}
	if len(byName) != 3 {
		t.Fatalf("got %d entries, want 3: %+v", len(byName), statuses)
	}

	want := []struct {
		name    string
		key     string
		present bool
		size    int64
	}{
		{"amazon-efs-utils@2.4.2", "packages/apt/pool/main/a/amazon-efs-utils/amazon-efs-utils_2.4.2_amd64.deb", true, 12345},
		{"linux-headers@5.15.0", "packages/apt/pool/main/l/linux-headers/linux-headers_5.15.0_arm64.deb", true, 678},
		{"nginx@1.24.0", "", false, 0},
	}
	for _, w := range want {
		got, ok := byName[w.name]
		if !ok {
			t.Errorf("%s: missing from status output", w.name)
			continue
		}
		if got.Present != w.present {
			t.Errorf("%s: Present = %v, want %v", w.name, got.Present, w.present)
		}
		if got.Key != w.key {
			t.Errorf("%s: Key = %q, want %q", w.name, got.Key, w.key)
		}
		if got.Size != w.size {
			t.Errorf("%s: Size = %d, want %d", w.name, got.Size, w.size)
		}
		if got.Backend != storage.DefaultName {
			t.Errorf("%s: Backend = %q, want %q", w.name, got.Backend, storage.DefaultName)
		}
	}

	for _, key := range rec.heads {
		if strings.Contains(key, "/dists/") {
			t.Errorf("probed a generated path that is never stored: %s", key)
		}
	}
}

// TestStatusProbesTheRecordedBackend is the reason this package exists. Two
// backends hold the same package name; the entry records one of them, and a
// status walk that consulted the config hierarchy instead would report the
// artifact missing the moment a placement rule pointed elsewhere.
func TestStatusProbesTheRecordedBackend(t *testing.T) {
	ctx := t.Context()
	store := manifest.NewLocalStore(t.TempDir())
	if err := store.AddVersion(ctx, manifest.TypeBinary, "example-tool", manifest.VersionEntry{
		Version: "2.1.0",
		URL:     "https://example.com/example-tool.zip",
		Storage: "bulk",
	}); err != nil {
		t.Fatalf("AddVersion: %v", err)
	}

	def, bulk := storage.NewMemory(), storage.NewMemory()
	bulk.Seed("binaries/example-tool/2.1.0/example-tool.zip", "payload")

	statuses, err := inventory.CheckStatus(ctx, twoBackends(def, bulk), store, []string{manifest.TypeBinary}, inventory.StatusOptions{})
	if err != nil {
		t.Fatalf("CheckStatus: %v", err)
	}
	if len(statuses) != 1 {
		t.Fatalf("got %d rows, want 1", len(statuses))
	}
	if !statuses[0].Present {
		t.Fatalf("probed %q on %q and found nothing — the recorded backend was not consulted",
			statuses[0].Key, statuses[0].Backend)
	}
	if statuses[0].Backend != "bulk" {
		t.Fatalf("Backend = %q, want bulk", statuses[0].Backend)
	}
}

// TestOneFailingBackendDoesNotHideTheOthers pins the diagnostic policy, which
// is the deliberate inverse of the package indexes': an index fails the whole
// request, a diagnostic reports every backend it could reach and marks the one
// it could not.
func TestOneFailingBackendDoesNotHideTheOthers(t *testing.T) {
	ctx := t.Context()
	store := manifest.NewLocalStore(t.TempDir())
	for _, tc := range []struct{ name, backend string }{{"good", ""}, {"bad", "bulk"}} {
		if err := store.AddVersion(ctx, manifest.TypeBinary, tc.name, manifest.VersionEntry{
			Version: "1.0",
			URL:     "https://example.com/" + tc.name + ".zip",
			Storage: tc.backend,
		}); err != nil {
			t.Fatalf("AddVersion %s: %v", tc.name, err)
		}
	}

	def := storage.NewMemory()
	def.Seed("binaries/good/1.0/good.zip", "payload")

	statuses, err := inventory.CheckStatus(ctx,
		twoBackends(def, failing{storage.NewMemory()}), store, []string{manifest.TypeBinary}, inventory.StatusOptions{})
	if err != nil {
		t.Fatalf("CheckStatus returned a fatal error for one unreachable backend: %v", err)
	}
	if len(statuses) != 2 {
		t.Fatalf("got %d rows, want 2 — a failing backend swallowed the other's rows", len(statuses))
	}
	if n := inventory.Failures(statuses); n != 1 {
		t.Fatalf("Failures = %d, want 1", n)
	}
	for _, s := range statuses {
		switch s.Backend {
		case storage.DefaultName:
			if !s.Present || s.Error != "" {
				t.Errorf("default row = %+v, want present with no error", s)
			}
		case "bulk":
			if s.Error == "" {
				t.Errorf("bulk row = %+v, want the backend's error attributed to it", s)
			}
		}
	}
}

// twoBackends builds a Resolver over "default" and "bulk" without going
// through config, so a test can substitute a store that fails on demand.
func twoBackends(def, bulk storage.ObjectStore) storage.Resolver {
	return &pair{def: def, bulk: bulk}
}

type pair struct {
	def  storage.ObjectStore
	bulk storage.ObjectStore
}

func (p *pair) Default() storage.ObjectStore { return p.def }

func (p *pair) ByName(name string) (storage.ObjectStore, error) {
	switch name {
	case "", storage.DefaultName:
		return p.def, nil
	case "bulk":
		return p.bulk, nil
	}
	return nil, fmt.Errorf("unknown storage backend %q", name)
}

func (p *pair) Placement(string, string, []string) storage.Decision {
	return storage.Decision{Name: storage.DefaultName}
}

func (p *pair) ForType(string) storage.ObjectStore { return p.def }

func (p *pair) Fanout(context.Context, string, []string) []storage.NamedStore { return p.All() }

func (p *pair) All() []storage.NamedStore {
	return []storage.NamedStore{
		{Name: storage.DefaultName, Store: p.def},
		{Name: "bulk", Store: p.bulk},
	}
}

// TestAmbiguousPoolPrefixResolvesTheSameWayEveryRun is #175. The lookup used to
// fall back to a "<pkg>_<version>" prefix pass over a map, so a pool holding
// both nginx_1.0_amd64.deb and nginx_1.0.1_amd64.deb answered with whichever
// key Go's randomized iteration reached first — a different KEY column between
// two runs of `bodega build status` against one store, for an operator about to
// paste that column into `bodega pkg move`.
func TestAmbiguousPoolPrefixResolvesTheSameWayEveryRun(t *testing.T) {
	ctx := t.Context()
	store := manifest.NewLocalStore(t.TempDir())

	// Neither entry carries _pool_path: the pool listing is the only path that
	// reached the prefix pass.
	add := func(name, version, arch string) {
		t.Helper()
		if err := store.AddVersion(ctx, manifest.TypeApt, name, manifest.VersionEntry{
			Version:    version,
			SourceName: name,
			Metadata:   map[string]string{"Architecture": arch},
		}); err != nil {
			t.Fatalf("add %s %s: %v", name, version, err)
		}
	}
	add("nginx", "1.0", "amd64")
	add("nginx-extras", "2.0", "arm64")

	mem := storage.NewMemory()
	// Two basenames share the prefix "nginx_1.0", one of which is the exact
	// name the amd64 entry resolves to.
	mem.Seed("packages/apt/pool/main/n/nginx/nginx_1.0_amd64.deb", "amd64 bytes")
	mem.Seed("packages/apt/pool/main/n/nginx/nginx_1.0.1_amd64.deb", "a later version, same prefix")
	// Two more share "nginx-extras_2.0", and neither is named for arm64.
	mem.Seed("packages/apt/pool/main/n/nginx-extras/nginx-extras_2.0_amd64.deb", "wrong architecture")
	mem.Seed("packages/apt/pool/main/n/nginx-extras/nginx-extras_2.0.1_amd64.deb", "wrong architecture, later")
	stores := storage.NewSingle(mem)

	keys := func() map[string]string {
		t.Helper()
		statuses, err := inventory.CheckStatus(ctx, stores, store, []string{manifest.TypeApt}, inventory.StatusOptions{})
		if err != nil {
			t.Fatalf("CheckStatus: %v", err)
		}
		out := make(map[string]string, len(statuses))
		for _, s := range statuses {
			out[s.Name] = s.Key
		}
		return out
	}

	first := keys()
	for i := 1; i < 20; i++ {
		got := keys()
		for name, key := range got {
			if key != first[name] {
				t.Fatalf("run %d: %s resolved to %q, run 0 said %q", i, name, key, first[name])
			}
		}
	}

	want := map[string]string{
		"nginx@1.0": "packages/apt/pool/main/n/nginx/nginx_1.0_amd64.deb",
		// The prefix pass used to hand this arm64 entry an amd64 artifact. The
		// server publishes no index entry for it, so a key here would be a key
		// nothing serves.
		"nginx-extras@2.0": "",
	}
	for name, key := range want {
		if first[name] != key {
			t.Errorf("%s: Key = %q, want %q", name, first[name], key)
		}
	}
}

// poolCounter counts LISTs of the apt pool and slows every call a little, so
// concurrent probes finish out of order.
type poolCounter struct {
	storage.ObjectStore
	mu    sync.Mutex
	lists int
	fail  bool
}

func (p *poolCounter) List(ctx context.Context, prefix string) ([]string, error) {
	if prefix == manifest.AptPoolPrefix {
		p.mu.Lock()
		p.lists++
		p.mu.Unlock()
	}
	time.Sleep(time.Millisecond)
	if p.fail {
		return nil, errBackendDown
	}
	return p.ObjectStore.List(ctx, prefix)
}

func (p *poolCounter) Head(ctx context.Context, key string) (*storage.ObjectInfo, error) {
	time.Sleep(time.Duration(len(key)%5) * time.Millisecond)
	return p.ObjectStore.Head(ctx, key)
}

func (p *poolCounter) count() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.lists
}

// addAptWithoutPoolPath adds n versions of each name with no _pool_path, the
// way 'pkg convert' records an inventory capture, and seeds the even ones.
func addAptWithoutPoolPath(t *testing.T, store *manifest.Store, mem *storage.Memory, backend string, names []string, n int) {
	t.Helper()
	for _, name := range names {
		for i := range n {
			v := fmt.Sprintf("1.%d", i)
			if err := store.AddVersion(t.Context(), manifest.TypeApt, name, manifest.VersionEntry{
				Version:  v,
				Storage:  backend,
				Metadata: map[string]string{"Architecture": "amd64"},
			}); err != nil {
				t.Fatalf("add %s@%s: %v", name, v, err)
			}
			if i%2 == 0 && mem != nil {
				mem.Seed(fmt.Sprintf("packages/apt/pool/main/%c/%s/%s_%s_amd64.deb", name[0], name, name, v), "deb")
			}
		}
	}
}

// TestStatusListsEachAptPoolOnce is #495: every apt entry without _pool_path
// listed the whole pool for itself, about 5,500 LISTs against a catalog
// 'pkg convert' wrote. One listing per backend serves all of them, and a
// listing that fails is reported on every entry that needed it.
func TestStatusListsEachAptPoolOnce(t *testing.T) {
	ctx := t.Context()
	store := manifest.NewLocalStore(t.TempDir())
	defMem := storage.NewMemory()
	addAptWithoutPoolPath(t, store, defMem, "", []string{"curl", "nginx", "zsh"}, 10)
	addAptWithoutPoolPath(t, store, nil, "bulk", []string{"bigpkg"}, 7)

	def := &poolCounter{ObjectStore: defMem}
	bulk := &poolCounter{ObjectStore: storage.NewMemory(), fail: true}

	statuses, err := inventory.CheckStatus(ctx, twoBackends(def, bulk), store, []string{manifest.TypeApt}, inventory.StatusOptions{})
	if err != nil {
		t.Fatalf("CheckStatus: %v", err)
	}
	if got := def.count(); got != 1 {
		t.Errorf("default pool listed %d times for 30 versions, want 1", got)
	}
	if got := bulk.count(); got != 1 {
		t.Errorf("bulk pool listed %d times for 7 versions, want 1", got)
	}
	if len(statuses) != 37 {
		t.Fatalf("got %d rows, want 37", len(statuses))
	}
	present, failed := 0, 0
	for _, s := range statuses {
		switch {
		case s.Backend == "bulk":
			if !strings.Contains(s.Error, errBackendDown.Error()) {
				t.Errorf("%s: Error = %q, want the failed listing", s.Name, s.Error)
			}
			failed++
		case s.Present:
			present++
		}
	}
	if present != 15 || failed != 7 {
		t.Errorf("present = %d, failed = %d; want 15 and 7", present, failed)
	}
}

// TestConcurrentStatusMatchesSerial pins that probing several entries at once
// changes the speed and nothing else: the same rows, in the same order, with
// every field equal, over each kind of entry a walk meets.
func TestConcurrentStatusMatchesSerial(t *testing.T) {
	ctx := t.Context()
	store := manifest.NewLocalStore(t.TempDir())
	mem := storage.NewMemory()

	addAptWithoutPoolPath(t, store, mem, "", []string{"curl", "nginx"}, 6)
	for i := range 6 {
		v := fmt.Sprintf("2.%d", i)
		rel := "pool/main/o/openssl/openssl_" + v + "_amd64.deb"
		if err := store.AddVersion(ctx, manifest.TypeApt, "openssl", manifest.VersionEntry{
			Version:  v,
			Frozen:   i == 1,
			Metadata: map[string]string{"Architecture": "amd64", "_pool_path": rel},
		}); err != nil {
			t.Fatalf("add openssl@%s: %v", v, err)
		}
		if i != 3 {
			mem.Seed("packages/apt/"+rel, strings.Repeat("s", i+1))
		}
	}
	// Recorded on a backend whose every call fails.
	addAptWithoutPoolPath(t, store, nil, "bulk", []string{"bigpkg"}, 3)
	// Recorded on a backend no config names.
	if err := store.AddVersion(ctx, manifest.TypeApt, "stray", manifest.VersionEntry{
		Version:  "1.0",
		Storage:  "nowhere",
		Metadata: map[string]string{"Architecture": "amd64"},
	}); err != nil {
		t.Fatalf("add stray: %v", err)
	}
	for _, name := range []string{"requests", "urllib3"} {
		if err := store.AddVersion(ctx, manifest.TypePypi, name, manifest.VersionEntry{Version: "1.0"}); err != nil {
			t.Fatalf("add pypi %s: %v", name, err)
		}
	}
	mem.Seed(manifest.PypiWheelPrefix+"MANIFEST.sha256", "sums")

	run := func(workers int) []inventory.EntryStatus {
		t.Helper()
		stores := twoBackends(&poolCounter{ObjectStore: mem}, failing{storage.NewMemory()})
		got, err := inventory.CheckStatus(ctx, stores, store, []string{manifest.TypeApt, manifest.TypePypi},
			inventory.StatusOptions{Workers: workers})
		if err != nil {
			t.Fatalf("CheckStatus with %d workers: %v", workers, err)
		}
		return got
	}

	serial := run(1)
	if len(serial) != 6*2+6+3+1+2 {
		t.Fatalf("serial run returned %d rows, want 24", len(serial))
	}
	if inventory.Failures(serial) != 4 {
		t.Fatalf("serial run has %d failures, want 4 (three bulk, one stray)", inventory.Failures(serial))
	}
	for range 5 {
		if got := run(16); !reflect.DeepEqual(got, serial) {
			t.Fatalf("16 workers returned\n%+v\nwant the serial rows\n%+v", got, serial)
		}
	}
}

// phases records every report a status walk makes.
type phases struct {
	mu    sync.Mutex
	final map[string][2]int
	last  map[string]int
	back  bool
}

func (p *phases) Report(phase string, done, total int) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if done < p.last[phase] {
		p.back = true
	}
	p.last[phase] = done
	p.final[phase] = [2]int{done, total}
}

// TestCheckStatusReportsBothPhases pins what the progress line counts: every
// manifest read and every entry probed, never going backwards.
func TestCheckStatusReportsBothPhases(t *testing.T) {
	ctx := t.Context()
	store := manifest.NewLocalStore(t.TempDir())
	mem := storage.NewMemory()
	addAptWithoutPoolPath(t, store, mem, "", []string{"curl", "nginx", "zsh"}, 4)

	p := &phases{final: map[string][2]int{}, last: map[string]int{}}
	if _, err := inventory.CheckStatus(ctx, storage.NewSingle(mem), store, []string{manifest.TypeApt},
		inventory.StatusOptions{Progress: p}); err != nil {
		t.Fatalf("CheckStatus: %v", err)
	}
	if got := p.final[inventory.PhaseManifests]; got != [2]int{3, 3} {
		t.Errorf("%s ended at %d/%d, want 3/3", inventory.PhaseManifests, got[0], got[1])
	}
	if got := p.final[inventory.PhaseProbe]; got != [2]int{12, 12} {
		t.Errorf("%s ended at %d/%d, want 12/12", inventory.PhaseProbe, got[0], got[1])
	}
	if p.back {
		t.Error("a count went backwards")
	}
}

// TestTermProgressSilentOffTerminal pins that piped output is unchanged: a
// buffer or a regular file gets no progress, not even the clearing sequence.
func TestTermProgressSilentOffTerminal(t *testing.T) {
	ctx := t.Context()
	store := manifest.NewLocalStore(t.TempDir())
	mem := storage.NewMemory()
	addAptWithoutPoolPath(t, store, mem, "", []string{"curl"}, 3)

	f, err := os.Create(filepath.Join(t.TempDir(), "stderr"))
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	var buf bytes.Buffer
	for _, w := range []io.Writer{&buf, f} {
		p := inventory.NewTermProgress(w)
		if _, err := inventory.CheckStatus(ctx, storage.NewSingle(mem), store, []string{manifest.TypeApt},
			inventory.StatusOptions{Progress: p}); err != nil {
			t.Fatalf("CheckStatus: %v", err)
		}
		p.Clear()
	}
	if buf.Len() != 0 {
		t.Errorf("wrote %q to a buffer", buf.String())
	}
	if fi, err := f.Stat(); err != nil || fi.Size() != 0 {
		t.Errorf("wrote to a regular file: size %v, err %v", fi.Size(), err)
	}
}
