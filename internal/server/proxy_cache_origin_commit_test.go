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
// A fill releases its hold only once its origin row is durable, so a hit whose
// committed read answered just before that commit, and whose pending fallback
// then finds the hold already gone, still names its upstream: the read is
// repeated, and the row it missed the first time is there.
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
	id, _, err := identifyObject(t.Context(), mem, key)
	if err != nil || !id.Known() {
		t.Fatalf("identify the filled object: id=%+v err=%v", id, err)
	}

	release := s.fills.hold(key, upstream, "")

	committed := cacheOriginLookup
	t.Cleanup(func() { cacheOriginLookup = committed })
	reads := 0
	cacheOriginLookup = func(ctx context.Context, db *audit.DB, stores storage.Resolver, store storage.ObjectStore, objectKey string, obj audit.ObjectIdentity) (string, error) {
		reads++
		if reads > 1 {
			return committed(ctx, db, stores, store, objectKey, obj)
		}
		// The fill's row becomes durable and the hold is released between this
		// read and the pending fallback: this read answered before the commit,
		// and the fallback now finds nothing to attribute the hit to.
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
	if reads < 2 {
		t.Errorf("cache origin reads = %d, want a second read once the fallback missed", reads)
	}
}
