package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/ravinald/bodega/internal/audit"
	"github.com/ravinald/bodega/internal/manifest"
	"github.com/ravinald/bodega/internal/storage"
)

// ---- OCI garbage collection ------------------------------------------------
//
// A manifest is live when a tag names it, when an entry's ref pins it, when
// a live index lists it, or when it is a referrer of a live manifest. Every
// other manifest past the grace period goes, and then every blob no remaining
// manifest names. Blobs are shared by every registry's manifests, cached and
// pushed alike, so the collector reads all of them before it judges one blob.
//
// Nothing written after the run started is removed by it. A run with Apply
// holds every OCI writer off while it removes (lockOCIWriters), re-reads the
// manifests that landed while it marked, and judges each candidate by a read
// taken under that lock, so no write lands between the read and the delete.

// OCIGCOptions is one collection run.
type OCIGCOptions struct {
	Stores    storage.Resolver
	Packages  *manifest.Store
	UploadDir string
	UploadTTL time.Duration
	// LockDir is spool_dir, where the server's OCI writers take the lock a
	// collection holds them off with; see lockOCIWriters.
	LockDir string
	Grace   time.Duration
	Apply   bool
	AuditDB *audit.DB
	Logger  *slog.Logger
	Now     func() time.Time
}

// OCIGCItem is one object a run removed, or would have.
type OCIGCItem struct {
	Kind    string `json:"kind"` // manifest, blob or upload
	Backend string `json:"backend,omitempty"`
	Name    string `json:"name,omitempty"`
	Digest  string `json:"digest,omitempty"`
	Key     string `json:"key"`
	Bytes   int64  `json:"bytes"`
}

// OCIGCReport is what a run found. With Applied false it removed nothing
// and the counts are what --apply would remove.
type OCIGCReport struct {
	Applied        bool        `json:"applied"`
	StartedAt      time.Time   `json:"started_at"`
	Grace          string      `json:"grace"`
	Manifests      int         `json:"manifests"`
	ManifestBytes  int64       `json:"manifest_bytes"`
	Blobs          int         `json:"blobs"`
	BlobBytes      int64       `json:"blob_bytes"`
	Uploads        int         `json:"uploads"`
	UploadBytes    int64       `json:"upload_bytes"`
	ManifestsKept  int         `json:"manifests_kept"`
	BlobsKept      int         `json:"blobs_kept"`
	SkippedChanged int         `json:"skipped_changed"`
	Items          []OCIGCItem `json:"items"`
}

type ociGCManifest struct {
	backend string
	store   storage.ObjectStore
	key     string
	name    string
	digest  string
	size    int64
	mod     time.Time
	body    []byte

	added     bool // landed after the mark: as new as a push
	candidate bool // judged removable by a read taken under the write lock
	gone      bool // removed by somebody else since the mark
}

func (m *ociGCManifest) id() string { return m.name + "@" + m.digest }

// CollectOCI runs one collection and writes its audit row.
func CollectOCI(ctx context.Context, o OCIGCOptions) (OCIGCReport, error) {
	now := time.Now
	if o.Now != nil {
		now = o.Now
	}
	logger := o.Logger
	if logger == nil {
		logger = slog.New(slog.DiscardHandler)
	}
	start := now()
	cutoff := start.Add(-o.Grace)
	rep := OCIGCReport{Applied: o.Apply, StartedAt: start.UTC(), Grace: o.Grace.String(), Items: []OCIGCItem{}}
	if o.Stores == nil {
		return rep, fmt.Errorf("no storage backend is configured")
	}
	g := &ociGCGraph{backends: o.Stores.All(), manifests: map[string][]*ociGCManifest{}, seen: map[string]bool{}}
	if err := g.readManifests(ctx); err != nil {
		return rep, err
	}
	if err := g.readRoots(ctx, o.Packages); err != nil {
		return rep, err
	}

	// The mark above reads without holding writers off, since it is most of
	// the run's reads. Removal does hold them off, so it first takes in what
	// landed while the mark ran: a manifest pushed meanwhile can name an old
	// child or blob the mark judged dead.
	if o.Apply {
		release, err := lockOCIWriters(o.LockDir, true)
		if err != nil {
			return rep, fmt.Errorf("hold OCI writers off before removing anything: %w; nothing was removed. Run gc as the user the server runs as, with the same spool_dir", err)
		}
		defer release()
		if err := g.readManifests(ctx); err != nil {
			return rep, err
		}
	}

	// A candidate rewritten since the mark is as new as a push and roots
	// whatever it reaches; one gone since was removed by somebody else.
	g.live = g.reach(nil)
	extra := []string{}
	for id, copies := range g.manifests {
		if g.live[id] {
			continue
		}
		for _, m := range copies {
			if m.added {
				extra = append(extra, id)
				continue
			}
			if !m.mod.Before(cutoff) {
				continue
			}
			info, err := m.store.Head(ctx, m.key)
			if err != nil {
				return rep, fmt.Errorf("read %s on %s again before removing it: %w", m.key, m.backend, err)
			}
			switch {
			case info == nil || !info.Exists:
				m.gone = true
			case !info.LastModified.Equal(m.mod) || info.LastModified.After(start):
				rep.SkippedChanged++
				extra = append(extra, id)
			default:
				m.candidate = true
			}
		}
	}
	g.live = g.reach(extra)

	remaining := map[string]bool{}
	for id, copies := range g.manifests {
		for _, m := range copies {
			if m.gone {
				continue
			}
			if g.live[id] || !m.candidate {
				rep.ManifestsKept++
				for _, d := range ociImageBlobs(m.body) {
					remaining[d] = true
				}
				continue
			}
			if o.Apply {
				if err := m.store.Delete(ctx, m.key); err != nil {
					return rep, fmt.Errorf("remove %s: %w", m.key, err)
				}
				ociGCDropRecords(ctx, g.backends, m, logger)
			}
			rep.Manifests++
			rep.ManifestBytes += m.size
			rep.Items = append(rep.Items, OCIGCItem{Kind: "manifest", Backend: m.backend, Name: m.name, Digest: m.digest, Key: m.key, Bytes: m.size})
		}
	}

	for _, b := range g.backends {
		keys, err := b.Store.List(ctx, manifest.OCIBlobsRoot)
		if err != nil {
			return rep, fmt.Errorf("list blobs on %s: %w", b.Name, err)
		}
		for _, k := range keys {
			digest, ok := manifest.ParseOCIBlobKey(k)
			if !ok {
				continue
			}
			if remaining[digest] {
				rep.BlobsKept++
				continue
			}
			info, err := b.Store.Head(ctx, k)
			if err != nil {
				return rep, fmt.Errorf("read %s on %s: %w", k, b.Name, err)
			}
			if info == nil || !info.Exists {
				continue
			}
			if !info.LastModified.Before(cutoff) || info.LastModified.After(start) {
				rep.BlobsKept++
				continue
			}
			if o.Apply {
				if err := b.Store.Delete(ctx, k); err != nil {
					return rep, fmt.Errorf("remove %s: %w", k, err)
				}
			}
			rep.Blobs++
			rep.BlobBytes += info.Size
			rep.Items = append(rep.Items, OCIGCItem{Kind: "blob", Backend: b.Name, Digest: digest, Key: k, Bytes: info.Size})
		}
	}

	if o.UploadDir != "" {
		n, bytes, err := SweepOCIUploads(o.UploadDir, start.Add(-o.UploadTTL), o.Apply)
		if err != nil {
			logger.Warn("oci upload sessions not swept", "dir", o.UploadDir, "error", err)
		}
		rep.Uploads, rep.UploadBytes = n, bytes
	}

	if o.AuditDB != nil {
		status := "dry_run"
		if o.Apply {
			status = "success"
		}
		details, _ := json.Marshal(map[string]any{
			"applied": rep.Applied, "grace": rep.Grace,
			"manifests": rep.Manifests, "manifest_bytes": rep.ManifestBytes,
			"blobs": rep.Blobs, "blob_bytes": rep.BlobBytes,
			"uploads": rep.Uploads, "upload_bytes": rep.UploadBytes,
			"manifests_kept": rep.ManifestsKept, "blobs_kept": rep.BlobsKept,
			"skipped_changed": rep.SkippedChanged,
		})
		if err := o.AuditDB.Record(ctx, audit.Event{
			EventType: audit.EventGC, PkgType: manifest.TypeOCI, Status: status,
			DurationMs: time.Since(start).Milliseconds(), Details: string(details), Actor: audit.CurrentActor(),
		}); err != nil {
			return rep, fmt.Errorf("record the gc run in the audit log: %w", err)
		}
	}
	return rep, nil
}

// ociGCGraph is every manifest a run read, and the roots liveness starts
// from.
type ociGCGraph struct {
	backends  []storage.NamedStore
	manifests map[string][]*ociGCManifest
	seen      map[string]bool // backend + "\x00" + key, for what a re-read adds
	marked    bool            // the first read is done; a later one adds
	roots     []string
	live      map[string]bool
}

// readManifests reads every manifest key not read before. After the first
// call, what it finds landed during the run, and is marked added.
func (g *ociGCGraph) readManifests(ctx context.Context) error {
	for _, b := range g.backends {
		keys, err := b.Store.List(ctx, manifest.OCIManifestsRoot)
		if err != nil {
			return fmt.Errorf("list manifests on %s: %w", b.Name, err)
		}
		for _, k := range keys {
			name, digest, ok := manifest.ParseOCIManifestKey(k)
			if !ok || g.seen[b.Name+"\x00"+k] {
				continue
			}
			g.seen[b.Name+"\x00"+k] = true
			info, err := b.Store.Head(ctx, k)
			if err != nil {
				return fmt.Errorf("read %s on %s: %w", k, b.Name, err)
			}
			if info == nil || !info.Exists {
				continue
			}
			body, err := b.Store.Get(ctx, k)
			if err != nil {
				// A manifest that cannot be read might name any blob, so no
				// blob can be judged unreferenced until it can be.
				return fmt.Errorf("read %s on %s: %w; nothing was removed", k, b.Name, err)
			}
			if body == nil {
				continue
			}
			m := &ociGCManifest{backend: b.Name, store: b.Store, key: k, name: name, digest: digest, size: info.Size, mod: info.LastModified, body: body, added: g.marked}
			g.manifests[m.id()] = append(g.manifests[m.id()], m)
		}
	}
	g.marked = true
	return nil
}

// readRoots reads the tags and the entries' ref pins.
func (g *ociGCGraph) readRoots(ctx context.Context, packages *manifest.Store) error {
	for _, b := range g.backends {
		tagKeys, err := b.Store.List(ctx, manifest.OCITagsRoot)
		if err != nil {
			return fmt.Errorf("list tags on %s: %w", b.Name, err)
		}
		for _, k := range tagKeys {
			name, _, ok := manifest.ParseOCITagKey(k)
			if !ok {
				continue
			}
			raw, err := b.Store.Get(ctx, k)
			if err != nil {
				return fmt.Errorf("read tag %s on %s: %w; nothing was removed", k, b.Name, err)
			}
			var doc ociTagDoc
			if json.Unmarshal(raw, &doc) == nil && manifest.OCIValidDigest(doc.Digest) {
				g.roots = append(g.roots, name+"@"+doc.Digest)
			}
		}
	}
	if packages == nil {
		return nil
	}
	for _, n := range packages.ListPackages(manifest.TypeOCI) {
		pm, err := packages.GetPackage(ctx, manifest.TypeOCI, n)
		if err != nil {
			return fmt.Errorf("read oci entry %s: %w; nothing was removed", n, err)
		}
		if pm == nil {
			continue
		}
		for _, ve := range pm.Versions {
			if manifest.OCIValidDigest(ve.Ref) {
				g.roots = append(g.roots, pm.Name+"@"+ve.Ref)
			}
		}
	}
	return nil
}

// reach is every manifest the roots, and extra, reach: the children of an
// index and the referrers of a manifest.
func (g *ociGCGraph) reach(extra []string) map[string]bool {
	referrers := map[string][]string{}
	for id, copies := range g.manifests {
		m := copies[0]
		if subject := ociSubjectOf(m.body); subject != "" {
			referrers[m.name+"@"+subject] = append(referrers[m.name+"@"+subject], id)
		}
	}
	live := map[string]bool{}
	queue := append(append([]string{}, g.roots...), extra...)
	for len(queue) > 0 {
		id := queue[0]
		queue = queue[1:]
		if live[id] {
			continue
		}
		live[id] = true
		queue = append(queue, referrers[id]...)
		if copies := g.manifests[id]; len(copies) > 0 {
			for _, c := range ociIndexChildren(copies[0].body) {
				queue = append(queue, copies[0].name+"@"+c)
			}
		}
	}
	return live
}

// ociSubjectOf is the digest a manifest's subject names, "" for none.
func ociSubjectOf(body []byte) string {
	var doc struct {
		Subject *struct {
			Digest string `json:"digest"`
		} `json:"subject"`
	}
	if json.Unmarshal(body, &doc) == nil && doc.Subject != nil && manifest.OCIValidDigest(doc.Subject.Digest) {
		return doc.Subject.Digest
	}
	return ""
}

// ociGCDropRecords removes what bodega kept about a removed manifest beside
// it: its media type, its own referrers indexes, the tags it was resolved by
// and the chart records of its blobs, and its descriptor in the referrers
// indexes of its subject on every backend, so discovery stops naming it.
// Each is regenerable, so a failure is logged and the run goes on.
func ociGCDropRecords(ctx context.Context, backends []storage.NamedStore, m *ociGCManifest, logger *slog.Logger) {
	registry, repo, _ := strings.Cut(m.name, "/")
	store := m.store
	keys := []string{manifest.OCIManifestTypeKey(registry, repo, m.digest), manifest.OCIResolvedKey(registry, repo, m.digest)}
	for _, blob := range ociChartBlobs(m.body) {
		keys = append(keys, manifest.OCIChartBlobKey(registry, repo, blob, m.digest))
	}
	for _, prefix := range []string{manifest.OCIReferrersPrefix(registry, repo, m.digest), manifest.OCIResolvedByPrefix(registry, repo, m.digest)} {
		listed, err := store.List(ctx, prefix)
		if err != nil {
			logger.Warn("records of a removed oci manifest not listed", "name", m.name, "digest", m.digest, "error", err)
			continue
		}
		keys = append(keys, listed...)
	}
	for _, k := range keys {
		if err := store.Delete(ctx, k); err != nil {
			logger.Warn("record of a removed oci manifest not deleted", "key", k, "error", err)
		}
	}
	subject := ociSubjectOf(m.body)
	if subject == "" {
		return
	}
	ociReferrersMu.Lock()
	defer ociReferrersMu.Unlock()
	for _, b := range backends {
		listed, err := b.Store.List(ctx, manifest.OCIReferrersPrefix(registry, repo, subject))
		if err != nil {
			logger.Warn("referrers of a removed oci manifest's subject not listed", "name", m.name, "subject", subject, "backend", b.Name, "error", err)
			continue
		}
		for _, k := range listed {
			if err := ociDropReferrerAt(ctx, b.Store, k, m.digest); err != nil {
				logger.Warn("removed oci manifest left in its subject's referrers", "key", k, "digest", m.digest, "error", err)
			}
		}
	}
}

// ociGCLockName is the file in spool_dir that orders OCI writes against a
// collection. The server and `bodega gc oci` are separate processes, and the
// object stores offer no conditional delete, so a Head before a Delete
// cannot prove the object deleted is the one judged: a push landing between
// the two would be erased after its 201. Writers hold the lock shared for
// each write; a collection holds it exclusive while it removes. Like the
// spool lock it is never removed, and it is opened read-only so whichever
// user created it, the other can still lock it.
const ociGCLockName = ".bodega-oci-gc.lock"

// ociCollectable reports whether key is one a collection can remove, so its
// writer has to hold the collection off: a mirrored fill or refresh of a
// manifest, a tag record or a blob as much as a push.
func ociCollectable(key string) bool {
	for _, root := range []string{manifest.OCIBlobsRoot, manifest.OCIManifestsRoot, manifest.OCITagsRoot} {
		if strings.HasPrefix(key, root) {
			return true
		}
	}
	return false
}

// ociWritersMu is the same order within one process, where the flock has no
// file to take when no spool directory is named.
var ociWritersMu sync.RWMutex

// lockOCIWriters takes the OCI write lock, exclusive for a collection and
// shared for a writer, and returns its release. dir is spool_dir; "" or a
// directory that does not exist means no server has spooled on this host,
// so only the in-process lock is taken. A shared lock whose flock fails
// still holds the in-process one and returns the error beside its release.
func lockOCIWriters(dir string, exclusive bool) (func(), error) {
	unlock := ociWritersMu.RUnlock
	how := syscall.LOCK_SH
	if exclusive {
		ociWritersMu.Lock()
		unlock, how = ociWritersMu.Unlock, syscall.LOCK_EX
	} else {
		ociWritersMu.RLock()
	}
	if dir == "" {
		return unlock, nil
	}
	f, err := os.OpenFile(filepath.Join(dir, ociGCLockName), os.O_RDONLY|os.O_CREATE|syscall.O_NOFOLLOW, 0o644)
	if errors.Is(err, os.ErrNotExist) {
		return unlock, nil
	}
	if err == nil {
		for {
			if err = syscall.Flock(int(f.Fd()), how); !errors.Is(err, syscall.EINTR) {
				break
			}
		}
		if err != nil {
			_ = f.Close()
		}
	}
	if err != nil {
		err = fmt.Errorf("lock %s: %w", filepath.Join(dir, ociGCLockName), err)
		if exclusive {
			unlock()
			return nil, err
		}
		return unlock, err
	}
	return func() { _ = f.Close(); unlock() }, nil
}
