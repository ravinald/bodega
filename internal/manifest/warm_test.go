package manifest_test

import (
	"context"
	"sync/atomic"
	"testing"

	"github.com/ravinald/bodega/internal/manifest"
)

type countingBackend struct {
	manifest.Backend
	reads atomic.Int64
}

func (b *countingBackend) Read(ctx context.Context, name string) ([]byte, error) {
	b.reads.Add(1)
	return b.Backend.Read(ctx, name)
}

// After a reload the cache is empty, and every package-list request paid one
// backend read per package. Warm pays them once, up front.
func TestWarmReadsEachManifestOnceThenServesFromCache(t *testing.T) {
	dir := t.TempDir()
	ctx := t.Context()
	writer := manifest.NewStore(&manifest.LocalBackend{Dir: dir})
	for _, pm := range []*manifest.PackageManifest{
		{Type: manifest.TypeApt, Name: "openssl", Versions: []manifest.VersionEntry{{Version: "3.0.2"}}},
		{Type: manifest.TypeApt, Name: "curl", Versions: []manifest.VersionEntry{{Version: "8.5.0"}}},
		{Type: manifest.TypeNpm, Name: "left-pad", Versions: []manifest.VersionEntry{{Version: "1.3.0"}}},
	} {
		if err := writer.SavePackage(ctx, pm); err != nil {
			t.Fatal(err)
		}
	}
	if err := writer.SaveIndex(ctx); err != nil {
		t.Fatal(err)
	}

	backend := &countingBackend{Backend: &manifest.LocalBackend{Dir: dir}}
	store := manifest.NewStore(backend)
	if err := store.LoadIndex(ctx); err != nil {
		t.Fatal(err)
	}
	afterIndex := backend.reads.Load()

	if held := store.Warm(ctx, 4); held != 3 {
		t.Fatalf("Warm held %d packages, want 3", held)
	}
	if got := backend.reads.Load() - afterIndex; got != 3 {
		t.Errorf("Warm made %d reads, want one per manifest (3)", got)
	}
	before := backend.reads.Load()
	for _, typ := range manifest.AllTypes {
		for _, name := range store.ListPackages(typ) {
			if pm, err := store.GetPackage(ctx, typ, name); err != nil || pm == nil {
				t.Fatalf("GetPackage %s/%s after Warm: %v, %v", typ, name, pm, err)
			}
		}
	}
	if got := backend.reads.Load() - before; got != 0 {
		t.Errorf("GetPackage after Warm made %d backend reads, want 0", got)
	}
}
