package server

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"github.com/ravinald/bodega/internal/audit"
	"github.com/ravinald/bodega/internal/storage"
)

// TestCacheOriginReadsTheRowThatLandsAfterItsFirstRead pins the window in #454.
// A fill holds the key from before its bytes are readable until after its origin
// row commits, so a hit that checks the in-flight fill first names its upstream
// even when the committed row read would have raced the commit. Without that
// order the hit records upstream_origin unrecorded while the row is in the store.
func TestCacheOriginReadsTheRowThatLandsAfterItsFirstRead(t *testing.T) {
	allowLoopbackUpstream(t)
	s := proxyingServer(t)
	mem := storage.NewMemory()
	s.stores = storage.NewSingle(mem)

	const key = "gomod/example.com/mod/@v/v1.0.0.zip"
	const upstream = "http://127.0.0.1:60885/mod.zip"

	local := filepath.Join(t.TempDir(), "fetched.zip")
	if err := os.WriteFile(local, []byte("the bytes a fill published"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := mem.PutFile(t.Context(), local, key); err != nil {
		t.Fatalf("put the filled object: %v", err)
	}
	id, digest, err := identifyObject(t.Context(), mem, key)
	if err != nil || !id.Known() {
		t.Fatalf("identify the filled object: id=%+v err=%v", id, err)
	}

	release := s.fills.hold(key, upstream, digest)

	committed := cacheOriginLookup
	t.Cleanup(func() { cacheOriginLookup = committed })
	cacheOriginLookup = func(ctx context.Context, db *audit.DB, stores storage.Resolver, store storage.ObjectStore, objectKey string, obj audit.ObjectIdentity) (string, error) {
		// The fill's row becomes durable and the hold is released after this
		// read answered before the commit. On the old read-first order the
		// pending fallback then finds neither the fill nor the row.
		if err := db.StoreCacheOrigin(ctx, objectKey, upstream, obj); err != nil {
			t.Errorf("land the fill's origin row: %v", err)
		}
		release()
		return "", nil
	}

	got := s.cachedOrigin(httptest.NewRequest(http.MethodGet, "/", nil), key, cachedObject{store: mem, id: id})
	if got != upstream {
		t.Errorf("cachedOrigin = %q, want %q: the hit row would record upstream_origin unrecorded while the row is in the store", got, upstream)
	}
}
