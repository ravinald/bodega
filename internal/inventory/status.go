// Package inventory answers two questions about what exists: which object
// backs each manifest entry (this file), and which packages each host has
// installed, as reported by pluggable inventory sources (source.go, frame.go).
//
// It lives outside internal/s3 because the answer is not S3-specific: it holds
// for the local backend and for every named backend alike. Taking a concrete S3
// client was the reason 'bodega build status' could not see a local install at
// all.
//
// The keys come from manifest.ArtifactKeys. What is added here is the probe and
// the two lookups that need a backend to answer: locating an apt entry that
// predates the _pool_path metadata key, and enumerating a mirrored FreeBSD
// repository, whose object set its own catalogue decides.
//
// Placement is read from the manifest, never from the config hierarchy. An
// entry records the backend holding its bytes; probing anywhere else reports a
// present artifact as missing the moment a placement rule changes.
package inventory

import (
	"context"
	"errors"
	"fmt"
	"io"
	"path"
	"sort"
	"strings"
	"sync"

	"github.com/ravinald/bodega/internal/manifest"
	"github.com/ravinald/bodega/internal/storage"
)

// pypiSentinel is the one object a pypi upload always writes. Wheels are
// synced as a directory with no per-version key, so this stands in for the
// whole tree.
const pypiSentinel = manifest.PypiWheelPrefix + "MANIFEST.sha256"

// EntryStatus describes one manifest entry compared against the backend that
// records it.
type EntryStatus struct {
	Type    string
	Name    string
	Key     string
	Backend string
	Present bool
	Frozen  bool
	ETag    string
	Size    int64

	// Error is the backend's failure for this row, if any. A probe that fails
	// is reported here rather than aborting the walk: a diagnostic exists to
	// say which backend is broken, so it reports every backend it could reach
	// and marks the ones it could not.
	Error string
}

// StatusOptions tunes CheckStatus. The zero value is what the commands want.
type StatusOptions struct {
	// Workers bounds the manifest reads and the backend probes in flight at
	// once. Zero means manifest.WarmWorkers.
	Workers int

	// Progress, when set, is told how far each phase has got. It is called
	// from one goroutine at a time.
	Progress Progress
}

// Progress receives a running count for one phase of a status walk: done of
// total units finished.
type Progress interface {
	Report(phase string, done, total int)
}

// The phases CheckStatus reports.
const (
	PhaseManifests = "reading manifests"
	PhaseProbe     = "probing entries"
)

// CheckStatus compares the local manifests against the backends their entries
// record, one row per entry, in manifest order.
//
// The returned error covers only failures that make the report meaningless — a
// manifest that will not load. A backend that will not answer lands in the row
// it belongs to, so one unreachable backend does not hide the other's rows.
//
// On an object-store catalog every manifest read and every probe is a round
// trip, so both run opts.Workers at a time: one at a time, 1,938 manifests
// took more than five minutes on Linode Object Storage (#495).
func CheckStatus(ctx context.Context, stores storage.Resolver, store *manifest.Store, types []string, opts StatusOptions) ([]EntryStatus, error) {
	workers := opts.Workers
	if workers < 1 {
		workers = manifest.WarmWorkers
	}
	rep := &reporter{p: opts.Progress}

	total := 0
	for _, t := range types {
		total += len(store.ListPackages(t))
	}
	rep.start(PhaseManifests, total)
	store.WarmTypes(ctx, workers, types, rep.step)

	c := &checker{stores: stores, pools: map[string]*poolListing{}}
	var probes []probe
	var walkErr error
	for _, t := range types {
		got, err := c.walk(ctx, store, t)
		probes = append(probes, got...)
		if err != nil {
			walkErr = err
			break
		}
	}

	out := make([]EntryStatus, len(probes))
	rep.start(PhaseProbe, len(probes))
	jobs := make(chan int)
	var wg sync.WaitGroup
	for range min(workers, max(len(probes), 1)) {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := range jobs {
				out[i] = probes[i](ctx)
				rep.step()
			}
		}()
	}
	for i := range probes {
		jobs <- i
	}
	close(jobs)
	wg.Wait()
	return out, walkErr
}

// reporter turns completions arriving from several workers into an ordered
// count, so a Progress never sees the count go backwards.
type reporter struct {
	p     Progress
	mu    sync.Mutex
	phase string
	done  int
	total int
}

func (r *reporter) start(phase string, total int) {
	if r.p == nil {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.phase, r.done, r.total = phase, 0, total
	r.p.Report(r.phase, 0, r.total)
}

func (r *reporter) step() {
	if r.p == nil {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.done++
	r.p.Report(r.phase, r.done, r.total)
}

// Failures counts rows whose backend could not answer. Callers exit non-zero on
// a non-zero count: a status report that looks clean because half of it never
// ran is worse than no report.
func Failures(statuses []EntryStatus) int {
	n := 0
	for _, s := range statuses {
		if s.Error != "" {
			n++
		}
	}
	return n
}

// checker carries the per-run state the probes share: the resolver, and one
// lazily-built apt pool listing per backend. The listing is needed only by
// entries predating the _pool_path metadata key, so it is never fetched until
// one turns up, and then once: a catalog converted by 'pkg convert' carries
// no _pool_path at all, and listing the pool per version cost one full LIST
// per entry.
type checker struct {
	stores storage.Resolver
	mu     sync.Mutex
	pools  map[string]*poolListing
}

// poolListing is one backend's apt pool, listed at most once per run. A
// failed listing is kept too, so every entry that needed it reports the same
// error rather than each retrying the LIST.
type poolListing struct {
	once sync.Once
	pool map[string]string
	err  error
}

// aptPool returns the named backend's pool listing, listing it on first use.
func (c *checker) aptPool(ctx context.Context, backend string, store storage.ObjectStore) (map[string]string, error) {
	c.mu.Lock()
	l, ok := c.pools[backend]
	if !ok {
		l = &poolListing{}
		c.pools[backend] = l
	}
	c.mu.Unlock()
	l.once.Do(func() { l.pool, l.err = listAptPool(ctx, store) })
	return l.pool, l.err
}

// probe produces one row. The walk builds them in manifest order and the
// workers fill each row's slot, so the order never depends on which probe
// finishes first.
type probe func(context.Context) EntryStatus

func (c *checker) walk(ctx context.Context, store *manifest.Store, typ string) ([]probe, error) {
	var out []probe
	for _, name := range store.ListPackages(typ) {
		pm, err := store.GetPackage(ctx, typ, name)
		if err != nil {
			return out, fmt.Errorf("get %s/%s: %w", typ, name, err)
		}
		if pm == nil {
			continue
		}
		if typ == manifest.TypePypi {
			out = append(out, func(ctx context.Context) EntryStatus { return c.pypiRow(ctx, pm) })
			continue
		}
		for _, ve := range pm.Versions {
			out = append(out, func(ctx context.Context) EntryStatus { return c.row(ctx, pm, ve) })
		}
	}
	return out, nil
}

// row probes one version on the backend its entry records.
func (c *checker) row(ctx context.Context, pm *manifest.PackageManifest, ve manifest.VersionEntry) EntryStatus {
	status := EntryStatus{
		Type:    pm.Type,
		Name:    ve.VersionedName(pm.Name),
		Backend: EffectiveBackend(ve.Storage),
		Frozen:  ve.Frozen,
	}
	store, err := c.stores.ByName(ve.Storage)
	if err != nil {
		status.Error = err.Error()
		return status
	}
	pool := func(ctx context.Context, s storage.ObjectStore) (map[string]string, error) {
		return c.aptPool(ctx, status.Backend, s)
	}
	keys, err := artifactKeys(ctx, store, pm, ve, pool)
	if err != nil {
		status.Error = err.Error()
		return status
	}
	if len(keys) == 0 {
		// No object resolves for this entry; nothing to probe. An apt entry
		// whose .deb was never built lands here.
		return status
	}
	status.Key = keys[0]
	info, err := store.Head(ctx, status.Key)
	if err != nil {
		status.Error = err.Error()
		return status
	}
	status.Present = info.Exists
	status.ETag = info.ETag
	status.Size = info.Size
	return status
}

// pypiRow reports one row per pypi package against the wheel-tree sentinel.
// Wheels are uploaded as a directory with no per-version key, so there is no
// per-version object to probe.
func (c *checker) pypiRow(ctx context.Context, pm *manifest.PackageManifest) EntryStatus {
	recorded := ""
	if len(pm.Versions) > 0 {
		recorded = pm.Versions[0].Storage
	}
	status := EntryStatus{
		Type:    manifest.TypePypi,
		Name:    pm.Name,
		Key:     pypiSentinel,
		Backend: EffectiveBackend(recorded),
	}
	store, err := c.stores.ByName(recorded)
	if err != nil {
		status.Error = err.Error()
		return status
	}
	info, err := store.Head(ctx, pypiSentinel)
	if err != nil {
		status.Error = err.Error()
		return status
	}
	status.Present = info.Exists
	status.ETag = info.ETag
	status.Size = info.Size
	return status
}

// EffectiveBackend applies the empty-means-default rule to a recorded name.
func EffectiveBackend(recorded string) string {
	if recorded == "" {
		return storage.DefaultName
	}
	return recorded
}

// ArtifactKeys returns every object key holding this version's bytes, primary
// first. Empty (with no error) means the entry resolves to no object yet.
//
// The keys themselves come from manifest.ArtifactKeys, which is the one
// derivation the uploader and the server handlers also use. What this adds is
// the two lookups that need a backend, neither of which manifest can do
// because it cannot import storage: an apt entry written before the
// _pool_path metadata key existed can only be located by listing the pool,
// and a freebsd entry names a whole mirrored repository whose object set the
// catalogue decides.
func ArtifactKeys(ctx context.Context, store storage.ObjectStore, pm *manifest.PackageManifest, ve manifest.VersionEntry) ([]string, error) {
	return artifactKeys(ctx, store, pm, ve, listAptPool)
}

// artifactKeys is ArtifactKeys with the pool listing supplied, so a caller
// resolving many entries can list each backend's pool once.
func artifactKeys(ctx context.Context, store storage.ObjectStore, pm *manifest.PackageManifest, ve manifest.VersionEntry,
	aptPool func(context.Context, storage.ObjectStore) (map[string]string, error)) ([]string, error) {
	if pm != nil && pm.Type == manifest.TypeFreeBSD {
		return freeBSDRepoKeys(ctx, store, pm, ve)
	}
	keys, err := manifest.ArtifactKeys(pm, ve)
	if err == nil {
		return keys, nil
	}
	if errors.Is(err, manifest.ErrRpmKeysListed) {
		return rpmPackageKeys(ctx, store, pm, ve)
	}
	if !errors.Is(err, manifest.ErrAptPoolPathUnknown) {
		return nil, err
	}
	pool, err := aptPool(ctx, store)
	if err != nil {
		return nil, err
	}
	rel := aptPoolPath(pool, pm, ve)
	if rel == "" {
		return nil, nil
	}
	return []string{manifest.AptKey(rel)}, nil
}

// freeBSDRepoKeys returns every object a mirrored repository holds, the
// catalogue files first.
//
// manifest.ArtifactKeys can name the repository root — meta.conf, data.pkg,
// packagesite.pkg — and nothing else, because the packages under a repository
// live wherever each catalogue record's repopath says and no convention
// derives that from a name. Listing the prefix is how `build status` sizes a
// mirror and how `pkg delete` removes one without leaving a few thousand
// orphaned .pkg objects behind the entry that owned them.
//
// Catalogue first, which is the inverse of the write order and deliberately
// so: a delete that removed the packages first would leave a live catalogue
// naming objects that are already gone, and the window belongs on the side
// where a client gets "no such repository" rather than a failed install.
func freeBSDRepoKeys(ctx context.Context, store storage.ObjectStore, pm *manifest.PackageManifest, ve manifest.VersionEntry) ([]string, error) {
	keys, err := manifest.ArtifactKeys(pm, ve)
	if err != nil {
		return nil, err
	}
	if store == nil {
		return keys, nil
	}
	listed, err := store.List(ctx, manifest.FreeBSDRepoPrefix(ve.Version, pm.Name))
	if err != nil {
		return nil, fmt.Errorf("list the mirrored repository %s/%s: %w", ve.Version, pm.Name, err)
	}
	root := make(map[string]bool, len(keys))
	for _, k := range keys {
		root[k] = true
	}
	rest := make([]string, 0, len(listed))
	for _, k := range listed {
		if !root[k] {
			rest = append(rest, k)
		}
	}
	sort.Strings(rest)
	return append(keys, rest...), nil
}

// rpmPackageKeys lists every cached copy of one rpm version, under each
// repository, release and architecture it was pulled through.
func rpmPackageKeys(ctx context.Context, store storage.ObjectStore, pm *manifest.PackageManifest, ve manifest.VersionEntry) ([]string, error) {
	if store == nil {
		return nil, nil
	}
	listed, err := store.List(ctx, manifest.RpmPrefix)
	if err != nil {
		return nil, fmt.Errorf("list the rpm cache for %s@%s: %w", pm.Name, ve.Version, err)
	}
	var keys []string
	for _, k := range listed {
		if _, n, v := manifest.ParseKey(k); n == pm.Name && v == ve.Version {
			keys = append(keys, k)
		}
	}
	sort.Strings(keys)
	return keys, nil
}

// aptPoolPath finds a version's path relative to manifest.AptPrefix in a pool
// listing. Only entries predating the _pool_path metadata key reach here;
// everything else is answered without a round trip.
func aptPoolPath(pool map[string]string, pm *manifest.PackageManifest, ve manifest.VersionEntry) string {
	srcName := ve.SourceName
	if srcName == "" {
		srcName = pm.Name
	}
	return findDebInPool(pool, srcName, ve.Version, ve.Metadata["Architecture"])
}

// listAptPool maps each pooled .deb basename to its path relative to
// manifest.AptPrefix, matching the Filename form the server emits into Packages.
func listAptPool(ctx context.Context, store storage.ObjectStore) (map[string]string, error) {
	keys, err := store.List(ctx, manifest.AptPoolPrefix)
	if err != nil {
		return nil, err
	}
	pool := make(map[string]string, len(keys))
	for _, key := range keys {
		base := path.Base(key)
		if !strings.HasSuffix(base, ".deb") {
			continue
		}
		pool[base] = strings.TrimPrefix(key, manifest.AptPrefix)
	}
	return pool, nil
}

// findDebInPool mirrors the server's lookup so status and the served Packages
// index agree on which object backs an entry: the exact Debian binary package
// filename and nothing looser.
//
// There used to be a second pass matching on the "<pkg>_<version>" prefix. It
// dropped the architecture an amd64 and an arm64 build of one version differ
// only by, and "1.0" is a prefix of "1.0.1", so an ambiguous entry resolved to
// whichever of the candidates a map walk reached first — a different KEY in
// the status table between two runs against the same store, with nothing
// saying the lookup was a guess. The operator copying that column into
// 'bodega pkg move' or a curl got handed another artifact's key.
//
// The server dropped the same pass and publishes no index entry for these, so
// reporting them as resolved was reporting a key nothing serves. An entry the
// exact name misses is unpooled, which is what 'build status' now shows.
func findDebInPool(pool map[string]string, pkgName, version, arch string) string {
	return pool[pkgName+"_"+version+"_"+arch+".deb"]
}

// PrintStatus writes a formatted status table to out.
func PrintStatus(out io.Writer, statuses []EntryStatus) {
	_, _ = fmt.Fprintf(out, "\n%-8s %-30s %-10s %-8s %-6s %s\n",
		"TYPE", "NAME", "BACKEND", "PRESENT", "FROZEN", "KEY")
	_, _ = fmt.Fprintf(out, "%s\n", strings.Repeat("-", 96))
	for _, s := range statuses {
		present := "no"
		if s.Present {
			present = "yes"
		}
		if s.Error != "" {
			present = "ERROR"
		}
		frozen := ""
		if s.Frozen {
			frozen = "yes"
		}
		_, _ = fmt.Fprintf(out, "%-8s %-30s %-10s %-8s %-6s %s\n",
			s.Type, s.Name, s.Backend, present, frozen, s.Key)
		if s.Error != "" {
			_, _ = fmt.Fprintf(out, "%-8s %-30s %s\n", "", "", s.Error)
		}
	}
}

// CheckRelabel refuses a hand edit that repoints a version's recorded backend
// at a backend the object is not on.
//
// VersionEntry.Storage is the only thing reads consult, so changing it moves
// the record and nothing else: the bytes stay where they were and every fetch
// of that version answers 404 for content that exists. admit.CheckBackendName
// confirms the new name resolves to a configured backend, which is a different
// question — a correctly spelled name for a backend that never held the
// artifact passes it.
//
// The two edits this cannot tell apart from the manifest alone are correcting
// a wrong record and stranding an artifact, so it asks the backends. The object
// is looked for at the key the source resolves, because that is where it is: an
// apt entry predating the _pool_path metadata key can only be located by
// listing the pool it is actually in.
//
// Absent at both ends is allowed. A version created but never uploaded strands
// nothing, and refusing it would make 'pkg create' then 'pkg edit' impossible.
// A backend that will not answer is refused rather than waved through: an
// unreachable backend has not said the object is there.
//
// before and after are the same package before and after the edit, matched by
// version label. A version the edit added or removed is not a relabel and is
// left to admit's own validation.
func CheckRelabel(ctx context.Context, stores storage.Resolver, before, after *manifest.PackageManifest) error {
	if before == nil || after == nil {
		return nil
	}
	was := make(map[string]string, len(before.Versions))
	for _, ve := range before.Versions {
		if l := versionLabel(ve); l != "?" {
			was[l] = ve.Storage
		}
	}

	var stranded []string
	for _, ve := range after.Versions {
		label := versionLabel(ve)
		if label == "?" {
			continue
		}
		old, ok := was[label]
		if !ok || EffectiveBackend(old) == EffectiveBackend(ve.Storage) {
			continue
		}
		msg, err := checkOneRelabel(ctx, stores, after, ve, old)
		if err != nil {
			return err
		}
		if msg != "" {
			stranded = append(stranded, msg)
		}
	}
	if len(stranded) == 0 {
		return nil
	}
	return fmt.Errorf("storage was repointed at a backend the object is not on:\n  %s",
		strings.Join(stranded, "\n  "))
}

// checkOneRelabel probes one relabeled version. It returns a description when
// the edit strands the artifact, "" when it does not, and an error when a
// backend could not answer.
func checkOneRelabel(ctx context.Context, stores storage.Resolver, pm *manifest.PackageManifest, ve manifest.VersionEntry, old string) (string, error) {
	label := pm.Name + "@" + versionLabel(ve)
	oldName, newName := EffectiveBackend(old), EffectiveBackend(ve.Storage)

	src, err := stores.ByName(old)
	if err != nil {
		return "", fmt.Errorf("%s: %w", label, err)
	}
	dst, err := stores.ByName(ve.Storage)
	if err != nil {
		return "", fmt.Errorf("%s: %w", label, err)
	}

	key, err := relabelKey(ctx, src, pm, ve)
	if err != nil {
		return "", fmt.Errorf("%s: %w", label, err)
	}
	if key == "" {
		// Nothing resolves for this entry, so there is no object the edit can
		// separate from its record.
		return "", nil
	}

	at, err := dst.Head(ctx, key)
	if err != nil {
		return "", fmt.Errorf("%s: %q could not answer for %s: %w", label, newName, key, err)
	}
	if at.Exists {
		return "", nil
	}
	from, err := src.Head(ctx, key)
	if err != nil {
		return "", fmt.Errorf("%s: %q could not answer for %s: %w", label, oldName, key, err)
	}
	if !from.Exists {
		return "", nil
	}
	return fmt.Sprintf("%s: %s is on %q, not %q; %s",
		label, key, oldName, newName, relabelRemedy(pm.Type, pm.Name, versionLabel(ve), newName)), nil
}

// relabelKey resolves the one object to probe. pypi has no per-version key, so
// the wheel-tree sentinel stands in for the whole tree — which is also the
// granularity a pypi relabel operates at, whatever one version's entry says.
func relabelKey(ctx context.Context, src storage.ObjectStore, pm *manifest.PackageManifest, ve manifest.VersionEntry) (string, error) {
	if pm.Type == manifest.TypePypi {
		return pypiSentinel, nil
	}
	keys, err := ArtifactKeys(ctx, src, pm, ve)
	if err != nil || len(keys) == 0 {
		return "", err
	}
	return keys[0], nil
}

// relabelRemedy names what actually moves the bytes. 'pkg move' refuses a
// directory-placed type, so naming it there would hand the operator a command
// that exits non-zero.
func relabelRemedy(typ, name, version, dst string) string {
	if typ == manifest.TypePypi {
		return fmt.Sprintf("%s wheels move as a whole type: set storage_by_type.%s to %q "+
			"and re-run 'bodega build upload %s --replace-placement'", typ, typ, dst, typ)
	}
	return fmt.Sprintf("use 'bodega pkg move %s %s@%s --to %s', which copies the bytes and then repoints the record",
		typ, name, version, dst)
}

// versionLabel names an entry for an operator: Version, else Ref, else "?". It
// is also the key before and after an edit are matched on, which is why a
// manifest holding two unnamed entries matches neither.
func versionLabel(ve manifest.VersionEntry) string {
	if ve.Version != "" {
		return ve.Version
	}
	if ve.Ref != "" {
		return ve.Ref
	}
	return "?"
}
