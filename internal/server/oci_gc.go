package server

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"strings"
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
// Nothing written after the run started is removed by it: each candidate is
// read again just before it is deleted, and one modified since the start is
// kept. A push lands its blobs before its manifest, so a push racing the run
// finds its blobs younger than the grace period.

// OCIGCOptions is one collection run.
type OCIGCOptions struct {
	Stores    storage.Resolver
	Packages  *manifest.Store
	UploadDir string
	UploadTTL time.Duration
	Grace     time.Duration
	Apply     bool
	AuditDB   *audit.DB
	Logger    *slog.Logger
	Now       func() time.Time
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
	backends := o.Stores.All()

	// One manifest can be held on several backends; liveness is judged per
	// manifest and removal per copy.
	manifests := map[string][]*ociGCManifest{}
	var roots []string
	for _, b := range backends {
		keys, err := b.Store.List(ctx, manifest.OCIManifestsRoot)
		if err != nil {
			return rep, fmt.Errorf("list manifests on %s: %w", b.Name, err)
		}
		for _, k := range keys {
			name, digest, ok := manifest.ParseOCIManifestKey(k)
			if !ok {
				continue
			}
			info, err := b.Store.Head(ctx, k)
			if err != nil {
				return rep, fmt.Errorf("read %s on %s: %w", k, b.Name, err)
			}
			if info == nil || !info.Exists {
				continue
			}
			body, err := b.Store.Get(ctx, k)
			if err != nil {
				// A manifest that cannot be read might name any blob, so no
				// blob can be judged unreferenced until it can be.
				return rep, fmt.Errorf("read %s on %s: %w; nothing was removed", k, b.Name, err)
			}
			m := &ociGCManifest{backend: b.Name, store: b.Store, key: k, name: name, digest: digest, size: info.Size, mod: info.LastModified, body: body}
			manifests[m.id()] = append(manifests[m.id()], m)
		}
		tagKeys, err := b.Store.List(ctx, manifest.OCITagsRoot)
		if err != nil {
			return rep, fmt.Errorf("list tags on %s: %w", b.Name, err)
		}
		for _, k := range tagKeys {
			name, _, ok := manifest.ParseOCITagKey(k)
			if !ok {
				continue
			}
			raw, err := b.Store.Get(ctx, k)
			if err != nil {
				return rep, fmt.Errorf("read tag %s on %s: %w; nothing was removed", k, b.Name, err)
			}
			var doc ociTagDoc
			if json.Unmarshal(raw, &doc) == nil && manifest.OCIValidDigest(doc.Digest) {
				roots = append(roots, name+"@"+doc.Digest)
			}
		}
	}
	if o.Packages != nil {
		for _, n := range o.Packages.ListPackages(manifest.TypeOCI) {
			pm, err := o.Packages.GetPackage(ctx, manifest.TypeOCI, n)
			if err != nil {
				return rep, fmt.Errorf("read oci entry %s: %w; nothing was removed", n, err)
			}
			if pm == nil {
				continue
			}
			for _, ve := range pm.Versions {
				if manifest.OCIValidDigest(ve.Ref) {
					roots = append(roots, pm.Name+"@"+ve.Ref)
				}
			}
		}
	}

	referrers := map[string][]string{}
	for id, copies := range manifests {
		m := copies[0]
		var doc struct {
			Subject *struct {
				Digest string `json:"digest"`
			} `json:"subject"`
		}
		if json.Unmarshal(m.body, &doc) == nil && doc.Subject != nil && manifest.OCIValidDigest(doc.Subject.Digest) {
			subject := m.name + "@" + doc.Subject.Digest
			referrers[subject] = append(referrers[subject], id)
		}
	}
	live := map[string]bool{}
	for queue := roots; len(queue) > 0; {
		id := queue[0]
		queue = queue[1:]
		if live[id] {
			continue
		}
		live[id] = true
		queue = append(queue, referrers[id]...)
		if copies := manifests[id]; len(copies) > 0 {
			for _, c := range ociIndexChildren(copies[0].body) {
				queue = append(queue, copies[0].name+"@"+c)
			}
		}
	}

	remaining := map[string]bool{}
	for id, copies := range manifests {
		for _, m := range copies {
			if err := collectOCIManifest(ctx, o.Apply, live[id], m, cutoff, start, &rep, remaining, logger); err != nil {
				return rep, err
			}
		}
	}

	for _, b := range backends {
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
			if err != nil || info == nil || !info.Exists {
				continue
			}
			if !info.LastModified.Before(cutoff) {
				rep.BlobsKept++
				continue
			}
			removed, err := ociGCRemove(ctx, o.Apply, b.Store, k, start)
			if err != nil {
				return rep, err
			}
			if !removed {
				rep.SkippedChanged++
				rep.BlobsKept++
				continue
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

// collectOCIManifest keeps one copy of a manifest, adding the blobs it names
// to remaining, or removes it with its records.
func collectOCIManifest(ctx context.Context, apply, live bool, m *ociGCManifest, cutoff, start time.Time, rep *OCIGCReport, remaining map[string]bool, logger *slog.Logger) error {
	keep := func() {
		rep.ManifestsKept++
		for _, d := range ociImageBlobs(m.body) {
			remaining[d] = true
		}
	}
	if live || !m.mod.Before(cutoff) {
		keep()
		return nil
	}
	removed, err := ociGCRemove(ctx, apply, m.store, m.key, start)
	if err != nil {
		return err
	}
	if !removed {
		rep.SkippedChanged++
		keep()
		return nil
	}
	rep.Manifests++
	rep.ManifestBytes += m.size
	rep.Items = append(rep.Items, OCIGCItem{Kind: "manifest", Backend: m.backend, Name: m.name, Digest: m.digest, Key: m.key, Bytes: m.size})
	if apply {
		ociGCDropRecords(ctx, m.store, m.name, m.digest, logger)
	}
	return nil
}

// ociGCRemove deletes key unless it was written after the run started, and
// reports whether it was (or, in a dry run, would be) removed.
func ociGCRemove(ctx context.Context, apply bool, store storage.ObjectStore, key string, start time.Time) (bool, error) {
	info, err := store.Head(ctx, key)
	if err != nil {
		return false, fmt.Errorf("read %s again before removing it: %w", key, err)
	}
	if info == nil || !info.Exists || info.LastModified.After(start) {
		return false, nil
	}
	if !apply {
		return true, nil
	}
	if err := store.Delete(ctx, key); err != nil {
		return false, fmt.Errorf("remove %s: %w", key, err)
	}
	return true, nil
}

// ociGCDropRecords removes what bodega kept about a removed manifest beside
// it: its media type, its referrers indexes and the tags it was resolved by.
// Each is regenerable, so a failure is logged and the run goes on.
func ociGCDropRecords(ctx context.Context, store storage.ObjectStore, name, digest string, logger *slog.Logger) {
	registry, repo, _ := strings.Cut(name, "/")
	keys := []string{manifest.OCIManifestTypeKey(registry, repo, digest), manifest.OCIResolvedKey(registry, repo, digest)}
	for _, prefix := range []string{manifest.OCIReferrersPrefix(registry, repo, digest), manifest.OCIResolvedByPrefix(registry, repo, digest)} {
		listed, err := store.List(ctx, prefix)
		if err != nil {
			logger.Warn("records of a removed oci manifest not listed", "name", name, "digest", digest, "error", err)
			continue
		}
		keys = append(keys, listed...)
	}
	for _, k := range keys {
		if err := store.Delete(ctx, k); err != nil {
			logger.Warn("record of a removed oci manifest not deleted", "key", k, "error", err)
		}
	}
}
