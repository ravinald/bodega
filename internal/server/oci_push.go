package server

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/ravinald/bodega/internal/audit"
	"github.com/ravinald/bodega/internal/manifest"
	"github.com/ravinald/bodega/internal/storage"
)

// ---- OCI push --------------------------------------------------------------
//
// The push half of the distribution spec, for names under oci_local_registry
// alone. A pushed name is bodega's own: nothing under it is ever fetched from
// an upstream, so a read of something bodega does not hold is a 404 rather
// than a fill. Everything else under /v2/ stays the pull-only mirror.
//
//   POST   /v2/<name>/blobs/uploads/[?digest=|?mount=&from=]
//   PATCH  /v2/<name>/blobs/uploads/<id>
//   PUT    /v2/<name>/blobs/uploads/<id>?digest=
//   GET    /v2/<name>/blobs/uploads/<id>
//   DELETE /v2/<name>/blobs/uploads/<id>
//   PUT    /v2/<name>/manifests/<tag|digest>
//   DELETE /v2/<name>/manifests/<tag|digest>
//
// An upload is spooled to a file of its own under the spool directory and
// reaches OCIBlobKey only after its bytes hash to the digest the client names,
// so no partial or mismatched blob is ever readable.

const (
	ociUploads = "uploads"

	ociUploadUUIDHeader = "Docker-Upload-UUID"
	ociSubjectHeader    = "OCI-Subject"

	// ociUploadDirName is the spool subdirectory upload sessions live in.
	// The startup sweep removes only files named with spoolFilePrefix, so a
	// session survives a restart until oci_upload_ttl or `bodega gc oci`.
	ociUploadDirName = "oci-uploads"

	mediaOCIEmpty = "application/vnd.oci.empty.v1+json"
	// ociEmptyDigest is the digest of "{}", the empty config an artifact
	// with no config of its own names.
	ociEmptyDigest = "sha256:44136fa355b3678a1146ad16f7e8649e94fb4fc21fe77e8310c060f61caaff8a"
)

var ociUploadIDRE = regexp.MustCompile(`^[a-f0-9]{32}$`)

// ociLocalRegistry is oci_local_registry, "" when push is off.
func (s *Server) ociLocalRegistry() string {
	if s.cfg == nil {
		return ""
	}
	return strings.ToLower(strings.TrimSpace(s.cfg.OCILocalRegistry))
}

type ociLocalKey struct{}

// ociLocalMiddleware carries oci_local_registry to the auth middleware, which
// is built without the config, so it can tell a push to the local namespace
// from a push anywhere else.
func (s *Server) ociLocalMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if local := s.ociLocalRegistry(); local != "" && isOCIRoute(r.URL.Path) {
			r = r.WithContext(context.WithValue(r.Context(), ociLocalKey{}, local))
		}
		next.ServeHTTP(w, r)
	})
}

// ociLocalPath reports whether r names something under oci_local_registry.
func ociLocalPath(r *http.Request) bool {
	local, _ := r.Context().Value(ociLocalKey{}).(string)
	if local == "" {
		return false
	}
	_, ok := parseOCILocal(strings.TrimPrefix(r.URL.Path, "/v2/"), r.URL.Query().Get("ns"), local)
	return ok
}

// isOCIPush reports a write method on a name under oci_local_registry, the
// one OCI request that needs a token holding write:oci.
func isOCIPush(r *http.Request) bool {
	switch r.Method {
	case http.MethodGet, http.MethodHead, http.MethodOptions:
		return false
	}
	return isOCIRoute(r.URL.Path) && ociLocalPath(r)
}

// ociLocalRead reports a read the push clients make with their write token:
// the ping docker login and oras login send, and any read under the local
// namespace, which a push checks blobs and manifests against before it
// writes. Reads of mirrored names stay held to read alone.
func ociLocalRead(r *http.Request) bool {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		return false
	}
	return r.URL.Path == "/v2/" || ociLocalPath(r)
}

// ociLocalTarget is one request under the local namespace.
type ociLocalTarget struct {
	name string // the name as the client wrote it, for Location
	repo string // the repository under the local registry
	kind string // ociManifests, ociBlobs, ociTags, ociReferrers or ociUploads
	ref  string // tag, digest or upload id; "" for an upload start
}

func (t ociLocalTarget) identity(local string) string { return local + "/" + t.repo }

// parseOCILocal resolves a path below /v2/ against the local registry, and
// false for a path naming any other registry.
func parseOCILocal(p, ns, local string) (ociLocalTarget, bool) {
	if local == "" || p == "" {
		return ociLocalTarget{}, false
	}
	name, kind, ref, ok := splitOCILocalPath(p)
	if !ok {
		return ociLocalTarget{}, false
	}
	registry, repo := ociRegistryOf(name, ns)
	if registry != local {
		return ociLocalTarget{}, false
	}
	return ociLocalTarget{name: name, repo: repo, kind: kind, ref: ref}, true
}

// splitOCILocalPath is splitOCIPath with the upload routes added: an upload
// start ends in blobs/uploads/, and a session URL carries its id after it.
func splitOCILocalPath(p string) (name, kind, ref string, ok bool) {
	trimmed := strings.TrimSuffix(p, "/")
	if n, found := strings.CutSuffix(trimmed, "/blobs/uploads"); found && n != "" {
		return n, ociUploads, "", true
	}
	if i := strings.LastIndex(trimmed, "/blobs/uploads/"); i > 0 {
		if id := trimmed[i+len("/blobs/uploads/"):]; !strings.Contains(id, "/") {
			return trimmed[:i], ociUploads, id, true
		}
	}
	name, kind, ref, ok = splitOCIPath(p)
	if !ok {
		return "", "", "", false
	}
	if kind == ociTags && ref != "list" {
		return "", "", "", false
	}
	return name, kind, ref, true
}

// ociPushRefusal is the 405 for a push to a name bodega does not take pushes
// for.
func (s *Server) ociPushRefusal(w *ociResponseWriter, r *http.Request) {
	w.Header().Set("Allow", "GET, HEAD")
	where := "oci_local_registry is not set, so this bodega takes no pushes"
	if local := s.ociLocalRegistry(); local != "" {
		where = fmt.Sprintf("pushes are taken only under oci_local_registry, as %s/{repository}", local)
	}
	w.writeError(http.StatusMethodNotAllowed, "UNSUPPORTED",
		fmt.Sprintf("bodega is a pull-only mirror: %s is not served under /v2/ for this name. Push to the registry itself; %s.", r.Method, where))
}

// handleOCILocal answers every request under the local namespace.
func (s *Server) handleOCILocal(w *ociResponseWriter, r *http.Request, t ociLocalTarget) {
	if !manifest.OCIValidRepository(t.repo) {
		w.writeError(http.StatusBadRequest, "NAME_INVALID",
			fmt.Sprintf("%q is not a repository name: lowercase components joined by '/'.", t.repo))
		return
	}
	if s.typeStore(manifest.TypeOCI) == nil {
		w.writeError(http.StatusServiceUnavailable, "UNAVAILABLE", "bodega has no storage backend configured for oci, so it can neither take nor serve a push.")
		return
	}
	read := r.Method == http.MethodGet || r.Method == http.MethodHead
	if read && t.kind != ociUploads && !s.ociLocalReadGate(w, r, t) {
		return
	}
	switch {
	case t.kind == ociUploads && r.Method == http.MethodPost && t.ref == "":
		s.ociStartUpload(w, r, t)
	case t.kind == ociUploads && t.ref != "":
		s.ociUploadSession(w, r, t)
	case t.kind == ociManifests && read:
		s.serveOCILocalManifest(w, r, t)
	case t.kind == ociManifests && r.Method == http.MethodPut:
		s.ociPutManifest(w, r, t)
	case t.kind == ociManifests && r.Method == http.MethodDelete:
		s.ociDeleteManifest(w, r, t)
	case t.kind == ociBlobs && read:
		s.serveOCILocalBlob(w, r, t)
	case t.kind == ociTags && read:
		s.serveOCILocalTags(w, r, t)
	case t.kind == ociReferrers && read:
		s.serveOCILocalReferrers(w, r, t)
	case t.kind == ociBlobs && r.Method == http.MethodDelete:
		w.Header().Set("Allow", "GET, HEAD")
		w.writeError(http.StatusMethodNotAllowed, "UNSUPPORTED",
			"bodega does not delete blobs by request: a blob is shared by every repository that names it. Delete the manifests that name it, and `bodega gc oci --apply` removes it once nothing does.")
	default:
		w.Header().Set("Allow", "GET, HEAD")
		w.writeError(http.StatusMethodNotAllowed, "UNSUPPORTED",
			fmt.Sprintf("%s is not accepted on %s.", r.Method, r.URL.Path))
	}
}

// ociLocalReadGate judges a read under the local namespace as a mirrored
// read of the same object is judged, from bodega's own records: the entry's
// hide, its version constraint and hidden versions, and the host's profile,
// under helm for a chart and oci for anything else. A manifest by digest, its
// referrers and a chart's blobs are judged by the tags that name them now.
// The allow-list is not consulted, since its rules and its publish-age check
// judge what an upstream published, and nothing here came from one.
func (s *Server) ociLocalReadGate(w http.ResponseWriter, r *http.Request, t ociLocalTarget) bool {
	ctx := r.Context()
	local := s.ociLocalRegistry()
	store := s.typeStore(manifest.TypeOCI)
	ot := ociTarget{registry: local, repo: t.repo, kind: t.kind, ref: t.ref}
	switch t.kind {
	case ociTags:
		typ := manifest.TypeOCI
		if s.ociRepoHoldsCharts(ctx, ot) && !s.ociListEntryAdmits(r, manifest.TypeOCI, ot) && s.ociListEntryAdmits(r, manifest.TypeHelm, ot) {
			typ = manifest.TypeHelm
		}
		name := ot.name()
		pm, read := s.catalogEntry(w, r, typ, name)
		if !read {
			return false
		}
		if pm != nil && isPackageHidden(pm) {
			s.refuseHidden(w, r, typ, name, "")
			return false
		}
		return s.entitleGateAnswering(w, r, typ, name, "", http.StatusNotFound)
	case ociBlobs:
		return s.ociLocalBlobGate(w, r, ot)
	case ociReferrers:
		ot.kind = ociManifests
	}
	digest := ot.ref
	var tags []string
	if !manifest.OCIValidDigest(digest) {
		tags = []string{ot.ref}
		digest = s.ociLocalTagDoc(ctx, store, local, t.repo, ot.ref).Digest
	} else {
		tags = s.ociResolvedByTags(ctx, store, ot, "")
	}
	typ := manifest.TypeOCI
	if manifest.OCIValidDigest(digest) {
		if body, err := store.Get(ctx, manifest.OCIManifestKey(local, t.repo, digest)); err == nil && body != nil {
			typ = ociArtifactType(body)
		}
	}
	_, ok := s.ociGateEntry(w, r, typ, ot, tags, len(tags) > 0)
	return ok
}

// ociLocalBlobGate is ociBlobGate for a pushed blob, without the allow-list:
// a blob a chart of the repository names is judged as helm by that chart's
// tags, and any other blob by the repository's oci entry and the profile.
func (s *Server) ociLocalBlobGate(w http.ResponseWriter, r *http.Request, t ociTarget) bool {
	ctx := r.Context()
	name := t.name()
	owners, err := s.ociChartOwners(ctx, t)
	if err != nil {
		s.logger.Error("oci chart records unreadable", "name", name, "blob", t.ref, "error", err)
		f := newRefusal(checkSchema, manifest.TypeOCI, name, t.ref, http.StatusServiceUnavailable)
		f.reason = fmt.Sprintf("bodega could not read which charts in %s name blob %s, so it cannot say which verdict the blob follows.", name, t.ref)
		f.next = "retry; if it repeats, an operator should check that bodega's object store is reachable."
		f.write(w, r)
		return false
	}
	if len(owners) == 0 {
		pm, read := s.catalogEntry(w, r, manifest.TypeOCI, name)
		if !read {
			return false
		}
		if pm != nil && isPackageHidden(pm) {
			s.refuseHidden(w, r, manifest.TypeOCI, name, "")
			return false
		}
		return s.entitleGate(w, r, manifest.TypeOCI, name, "")
	}
	chosen := owners[0]
	for _, o := range owners {
		if tags, resolved := s.ociOwnerVersions(ctx, t, o); s.ociEntryAdmits(r, manifest.TypeHelm, ociByChart(t, o), tags, resolved) && s.ociLocalProfileAdmits(r, ociByChart(t, o), tags) {
			chosen = o
			break
		}
	}
	tags, resolved := s.ociOwnerVersions(ctx, t, chosen)
	_, ok := s.ociGateEntry(w, r, manifest.TypeHelm, ociByChart(t, chosen), tags, resolved)
	return ok
}

// ociLocalProfileAdmits answers, writing nothing, whether the profile admits
// a chart by any of the tags naming it.
func (s *Server) ociLocalProfileAdmits(r *http.Request, t ociTarget, tags []string) bool {
	p := s.profileFor(r)
	if p == nil {
		return true
	}
	d, _ := p.PermitsOneOf(manifest.TypeHelm, t.name(), tags)
	return d.Permitted
}

// ---- uploads ---------------------------------------------------------------

// ociUploadLocks serializes the requests of one upload session, so an
// offset check and the append it guards are one step.
type ociUploadLocks struct {
	mu    sync.Mutex
	locks map[string]*sync.Mutex
}

func (l *ociUploadLocks) lock(id string) func() {
	l.mu.Lock()
	if l.locks == nil {
		l.locks = map[string]*sync.Mutex{}
	}
	m := l.locks[id]
	if m == nil {
		m = &sync.Mutex{}
		l.locks[id] = m
	}
	l.mu.Unlock()
	m.Lock()
	return m.Unlock
}

func (l *ociUploadLocks) forget(id string) {
	l.mu.Lock()
	delete(l.locks, id)
	l.mu.Unlock()
}

var ociUploadLocking ociUploadLocks

// ociWriteGuard holds `bodega gc oci` off one OCI write, and returns its
// release. A write that cannot take the cross-process lock still goes ahead,
// since refusing a push over the collector's lock would fail the client for
// bodega's own housekeeping; the log says the write was not ordered.
func (s *Server) ociWriteGuard() func() {
	dir := ""
	if s.spool != nil {
		dir = s.spool.dir
	}
	release, err := lockOCIWriters(dir, false)
	if err != nil {
		s.logger.Warn("oci write not ordered against bodega gc oci", "error", err)
	}
	return release
}

// ociUploadDir is where upload sessions are spooled.
func (s *Server) ociUploadDir() string {
	return OCIUploadDir(s.spool.dir)
}

// OCIUploadDir is the directory under a spool directory that OCI upload
// sessions live in, for `bodega gc oci` to sweep.
func OCIUploadDir(spoolDir string) string { return filepath.Join(spoolDir, ociUploadDirName) }

func (s *Server) ociMaxBlob() int64 { return s.cfg.ResolveOCIMaxBlobBytes() }

func (s *Server) ociUploadPath(id string) string { return filepath.Join(s.ociUploadDir(), id) }

func newOCIUploadID() string {
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

func (t ociLocalTarget) uploadURL(id string) string {
	return "/v2/" + t.name + "/blobs/uploads/" + id
}

func (t ociLocalTarget) blobURL(digest string) string {
	return "/v2/" + t.name + "/blobs/" + digest
}

// ociStartUpload answers POST blobs/uploads/: a mount, a monolithic upload
// when the client names the digest, or a new session.
func (s *Server) ociStartUpload(w *ociResponseWriter, r *http.Request, t ociLocalTarget) {
	q := r.URL.Query()
	if mount := q.Get("mount"); mount != "" && s.ociMount(w, r, t, mount, q.Get("from")) {
		return
	}
	if err := os.MkdirAll(s.ociUploadDir(), 0o700); err != nil {
		s.logger.Error("oci upload directory not created", "dir", s.ociUploadDir(), "error", err)
		w.writeError(http.StatusInternalServerError, "UNKNOWN", "bodega could not create its upload directory under spool_dir; nothing was stored.")
		return
	}
	s.sweepOCIUploads()
	id := newOCIUploadID()
	f, err := os.OpenFile(s.ociUploadPath(id), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		s.logger.Error("oci upload session not created", "error", err)
		w.writeError(http.StatusInternalServerError, "UNKNOWN", "bodega could not open an upload session under spool_dir; nothing was stored.")
		return
	}
	_ = f.Close()
	if digest := q.Get("digest"); digest != "" {
		unlock := ociUploadLocking.lock(id)
		defer unlock()
		s.ociFinishUpload(w, r, t, id, digest)
		return
	}
	// A POST with a body and no digest has nowhere to put it: the spec's
	// monolithic upload names the digest. Draining it keeps the connection.
	_, _ = io.Copy(io.Discard, io.LimitReader(r.Body, 1<<20))
	s.ociUploadAccepted(w, t, id, 0)
}

// ociMount links a blob bodega already holds into the repository. Only a
// mount from a name under the local namespace is taken; anything else falls
// back to an upload session, as the spec has a registry do.
func (s *Server) ociMount(w *ociResponseWriter, r *http.Request, t ociLocalTarget, digest, from string) bool {
	if !manifest.OCIValidDigest(digest) || from == "" {
		return false
	}
	if registry, repo := ociRegistryOf(from, ""); registry != s.ociLocalRegistry() || !manifest.OCIValidRepository(repo) {
		return false
	}
	defer s.ociWriteGuard()()
	info, err := s.typeStore(manifest.TypeOCI).Head(r.Context(), manifest.OCIBlobKey(digest))
	if err != nil || info == nil || !info.Exists {
		return false
	}
	w.Header().Set("Location", t.blobURL(digest))
	w.Header().Set(ociDigestHeader, digest)
	w.Header().Set("Content-Length", "0")
	w.WriteHeader(http.StatusCreated)
	return true
}

func (s *Server) ociUploadAccepted(w *ociResponseWriter, t ociLocalTarget, id string, size int64) {
	h := w.Header()
	h.Set("Location", t.uploadURL(id))
	h.Set(ociUploadUUIDHeader, id)
	h.Set("Range", fmt.Sprintf("0-%d", max(size-1, 0)))
	h.Set("Content-Length", "0")
	w.WriteHeader(http.StatusAccepted)
}

// ociUploadSession answers the requests on a session URL.
func (s *Server) ociUploadSession(w *ociResponseWriter, r *http.Request, t ociLocalTarget) {
	id := t.ref
	if !ociUploadIDRE.MatchString(id) {
		w.writeError(http.StatusNotFound, "BLOB_UPLOAD_UNKNOWN", fmt.Sprintf("%q is not an upload session bodega issued.", id))
		return
	}
	unlock := ociUploadLocking.lock(id)
	defer unlock()
	size, ok := s.ociLiveUpload(id)
	if !ok {
		w.writeError(http.StatusNotFound, "BLOB_UPLOAD_UNKNOWN",
			fmt.Sprintf("upload %s is unknown or was abandoned after oci_upload_ttl (%s) idle; start the upload again.", id, s.cfg.ResolveOCIUploadTTL()))
		return
	}
	switch r.Method {
	case http.MethodGet, http.MethodHead:
		h := w.Header()
		h.Set("Location", t.uploadURL(id))
		h.Set(ociUploadUUIDHeader, id)
		h.Set("Range", fmt.Sprintf("0-%d", max(size-1, 0)))
		h.Set("Content-Length", "0")
		w.WriteHeader(http.StatusNoContent)
	case http.MethodPatch:
		size, ok := s.ociAppend(w, r, t, id, size)
		if ok {
			s.ociUploadAccepted(w, t, id, size)
		}
	case http.MethodPut:
		digest := r.URL.Query().Get("digest")
		if digest == "" {
			w.writeError(http.StatusBadRequest, "DIGEST_INVALID", "the final PUT of an upload names the blob's digest as ?digest=sha256:<64 hex>.")
			return
		}
		if r.ContentLength != 0 || r.Header.Get("Content-Range") != "" {
			if _, ok := s.ociAppend(w, r, t, id, size); !ok {
				return
			}
		}
		s.ociFinishUpload(w, r, t, id, digest)
	case http.MethodDelete:
		s.ociDropUpload(id)
		w.Header().Set("Content-Length", "0")
		w.WriteHeader(http.StatusNoContent)
	default:
		w.Header().Set("Allow", "GET, HEAD, PATCH, PUT, DELETE")
		w.writeError(http.StatusMethodNotAllowed, "UNSUPPORTED", fmt.Sprintf("%s is not accepted on an upload session.", r.Method))
	}
}

// ociLiveUpload is a session's size, and false for one that does not exist
// or has sat idle past oci_upload_ttl, which is removed here.
func (s *Server) ociLiveUpload(id string) (int64, bool) {
	fi, err := os.Lstat(s.ociUploadPath(id))
	if err != nil || !fi.Mode().IsRegular() {
		return 0, false
	}
	if time.Since(fi.ModTime()) > s.cfg.ResolveOCIUploadTTL() {
		s.ociDropUpload(id)
		return 0, false
	}
	return fi.Size(), true
}

func (s *Server) ociDropUpload(id string) {
	_ = os.Remove(s.ociUploadPath(id))
	ociUploadLocking.forget(id)
}

// sweepOCIUploads removes every session idle past oci_upload_ttl. It runs as
// a session starts, so a server that takes pushes keeps its own spool clean
// between `bodega gc oci` runs.
func (s *Server) sweepOCIUploads() {
	if _, _, err := SweepOCIUploads(s.ociUploadDir(), time.Now().Add(-s.cfg.ResolveOCIUploadTTL()), true); err != nil {
		s.logger.Warn("abandoned oci upload sessions not swept", "dir", s.ociUploadDir(), "error", err)
	}
}

// SweepOCIUploads counts, and with apply removes, every upload session in dir
// last written before cutoff. Only names bodega issues are touched.
func SweepOCIUploads(dir string, cutoff time.Time, apply bool) (count int, bytes int64, err error) {
	entries, err := os.ReadDir(dir)
	if errors.Is(err, os.ErrNotExist) {
		return 0, 0, nil
	}
	if err != nil {
		return 0, 0, err
	}
	for _, e := range entries {
		if !ociUploadIDRE.MatchString(e.Name()) || !e.Type().IsRegular() {
			continue
		}
		fi, err := e.Info()
		if err != nil || !fi.ModTime().Before(cutoff) {
			continue
		}
		if apply {
			if err := os.Remove(filepath.Join(dir, e.Name())); err != nil && !errors.Is(err, os.ErrNotExist) {
				continue
			}
		}
		count++
		bytes += fi.Size()
	}
	return count, bytes, nil
}

// ociContentRange reads a chunk's Content-Range. The spec writes it as
// <start>-<end>; the bytes unit and an instance length are accepted too.
func ociContentRange(h string) (start, end int64, ok bool) {
	h = strings.TrimSpace(h)
	h = strings.TrimPrefix(strings.TrimPrefix(h, "bytes="), "bytes ")
	h, _, _ = strings.Cut(h, "/")
	a, b, found := strings.Cut(h, "-")
	if !found {
		return 0, 0, false
	}
	start, err1 := strconv.ParseInt(strings.TrimSpace(a), 10, 64)
	end, err2 := strconv.ParseInt(strings.TrimSpace(b), 10, 64)
	if err1 != nil || err2 != nil || start < 0 || end < start {
		return 0, 0, false
	}
	return start, end, true
}

// ociAppend writes the request body to the end of a session. A chunk naming
// a start other than the session's offset is refused 416 with the session's
// range, which is how a client learns where to resume. A body with neither
// Content-Range nor Content-Length, which is how Docker Engine streams a
// layer, is appended at the offset. A body that would take the blob past
// oci_max_blob_bytes abandons the session, and one cut short leaves the
// session where it was.
func (s *Server) ociAppend(w *ociResponseWriter, r *http.Request, t ociLocalTarget, id string, size int64) (int64, bool) {
	if cr := r.Header.Get("Content-Range"); cr != "" {
		start, end, ok := ociContentRange(cr)
		if !ok || start != size || (r.ContentLength >= 0 && r.ContentLength != end-start+1) {
			w.Header().Set("Location", t.uploadURL(id))
			w.Header().Set("Range", fmt.Sprintf("0-%d", max(size-1, 0)))
			w.Header().Set(ociUploadUUIDHeader, id)
			w.writeError(http.StatusRequestedRangeNotSatisfiable, "BLOB_UPLOAD_INVALID",
				fmt.Sprintf("Content-Range %q does not continue upload %s, which holds %d bytes; send the next chunk from byte %d.", cr, id, size, size))
			return size, false
		}
	}
	limit := s.ociMaxBlob()
	if r.ContentLength > 0 && size+r.ContentLength > limit {
		s.ociDropUpload(id)
		s.ociBlobTooLarge(w, limit)
		return 0, false
	}
	f, err := os.OpenFile(s.ociUploadPath(id), os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		w.writeError(http.StatusNotFound, "BLOB_UPLOAD_UNKNOWN", fmt.Sprintf("upload %s is no longer open; start the upload again.", id))
		return 0, false
	}
	n, err := io.Copy(f, io.LimitReader(r.Body, limit-size+1))
	cerr := f.Close()
	switch {
	case size+n > limit:
		s.ociDropUpload(id)
		s.ociBlobTooLarge(w, limit)
		return 0, false
	case err != nil || cerr != nil:
		_ = os.Truncate(s.ociUploadPath(id), size)
		s.logger.Warn("oci upload chunk not written", "upload", id, "error", errors.Join(err, cerr))
		w.Header().Set("Range", fmt.Sprintf("0-%d", max(size-1, 0)))
		w.writeError(http.StatusBadRequest, "BLOB_UPLOAD_INVALID",
			fmt.Sprintf("the chunk for upload %s was cut short; the session still holds %d bytes, so resend from there.", id, size))
		return size, false
	}
	return size + n, true
}

func (s *Server) ociBlobTooLarge(w *ociResponseWriter, limit int64) {
	w.writeError(http.StatusRequestEntityTooLarge, "SIZE_INVALID",
		fmt.Sprintf("the blob is larger than oci_max_blob_bytes (%d bytes); nothing was stored and the upload is abandoned.", limit))
}

// ociFinishUpload verifies a session against the digest the client names
// and stores it under OCIBlobKey, then closes the session either way but a
// cut-short body.
func (s *Server) ociFinishUpload(w *ociResponseWriter, r *http.Request, t ociLocalTarget, id, digest string) {
	if !manifest.OCIValidDigest(digest) {
		s.ociDropUpload(id)
		w.writeError(http.StatusBadRequest, "DIGEST_INVALID", fmt.Sprintf("%q is not a sha256 digest; bodega takes blobs by sha256:<64 hex> only.", digest))
		return
	}
	path := s.ociUploadPath(id)
	if r.Method == http.MethodPost {
		if _, ok := s.ociAppend(w, r, t, id, 0); !ok {
			s.ociDropUpload(id)
			return
		}
	}
	got, err := fileDigest(path)
	if err != nil {
		s.ociDropUpload(id)
		w.writeError(http.StatusNotFound, "BLOB_UPLOAD_UNKNOWN", fmt.Sprintf("upload %s could not be read back: %v", id, err))
		return
	}
	if got != digest {
		s.ociDropUpload(id)
		w.writeError(http.StatusBadRequest, "DIGEST_INVALID",
			fmt.Sprintf("the uploaded bytes hash to %s, not %s; nothing was stored.", got, digest))
		return
	}
	release := s.ociWriteGuard()
	err = s.typeStore(manifest.TypeOCI).PutFile(r.Context(), path, manifest.OCIBlobKey(digest))
	release()
	if err != nil {
		s.logger.Error("pushed oci blob not stored", "digest", digest, "error", err)
		w.writeError(http.StatusInternalServerError, "UNKNOWN", fmt.Sprintf("bodega could not store blob %s: the storage backend failed. Retry the push.", digest))
		return
	}
	s.ociDropUpload(id)
	h := w.Header()
	h.Set("Location", t.blobURL(digest))
	h.Set(ociDigestHeader, digest)
	h.Set("Content-Length", "0")
	w.WriteHeader(http.StatusCreated)
}

func fileDigest(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer func() { _ = f.Close() }()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return manifest.OCIDigestPrefix + hex.EncodeToString(h.Sum(nil)), nil
}

// ---- manifests -------------------------------------------------------------

// ociPushedManifest is the part of a pushed manifest bodega reads: enough to
// tell the four document types apart and to find what the manifest names.
type ociPushedManifest struct {
	SchemaVersion int               `json:"schemaVersion"`
	MediaType     string            `json:"mediaType"`
	ArtifactType  string            `json:"artifactType"`
	Config        *ociDescriptor    `json:"config"`
	Layers        []ociDescriptor   `json:"layers"`
	Manifests     *[]ociDescriptor  `json:"manifests"`
	Subject       *ociDescriptor    `json:"subject"`
	Annotations   map[string]string `json:"annotations,omitempty"`
}

type ociDescriptor struct {
	MediaType    string            `json:"mediaType"`
	Digest       string            `json:"digest"`
	Size         int64             `json:"size"`
	ArtifactType string            `json:"artifactType,omitempty"`
	Annotations  map[string]string `json:"annotations,omitempty"`
}

func ociIsIndexType(mt string) bool { return mt == mediaOCIIndex || mt == mediaDockerList }

func ociIsManifestType(mt string) bool { return mt == mediaOCIManifest || mt == mediaDockerManifest }

// ociClassify checks a pushed body is one of the four documents bodega takes
// and returns its media type, or the reason it is refused.
func ociClassify(contentType string, body []byte) (ociPushedManifest, string, string) {
	var m ociPushedManifest
	ct := strings.TrimSpace(strings.SplitN(contentType, ";", 2)[0])
	if ociIsSchema1(ct, body) {
		return m, "", "schema 1 manifests are not accepted; push with a client that writes schema 2 or OCI (every docker since 1.10 does)."
	}
	if err := json.Unmarshal(body, &m); err != nil {
		return m, "", fmt.Sprintf("the body is not a JSON manifest: %v", err)
	}
	mt := m.MediaType
	switch {
	case mt != "" && ct != "" && ct != mt:
		return m, "", fmt.Sprintf("Content-Type %q disagrees with the manifest's mediaType %q.", ct, mt)
	case mt == "":
		mt = ct
	}
	if !ociIsIndexType(mt) && !ociIsManifestType(mt) {
		return m, "", fmt.Sprintf("media type %q is not an OCI image manifest, an OCI image index, a Docker schema 2 manifest or a Docker manifest list.", mt)
	}
	if m.SchemaVersion != 2 {
		return m, "", fmt.Sprintf("schemaVersion %d is not 2.", m.SchemaVersion)
	}
	if ociIsIndexType(mt) {
		if m.Manifests == nil {
			return m, "", "an index names its manifests in a manifests array, and this one has none."
		}
		for _, d := range *m.Manifests {
			if !manifest.OCIValidDigest(d.Digest) {
				return m, "", fmt.Sprintf("child manifest digest %q is not sha256:<64 hex>.", d.Digest)
			}
		}
	} else {
		if m.Config == nil || !manifest.OCIValidDigest(m.Config.Digest) {
			return m, "", "an image manifest names its config by a sha256 digest, and this one does not."
		}
		for _, d := range m.Layers {
			if !manifest.OCIValidDigest(d.Digest) {
				return m, "", fmt.Sprintf("layer digest %q is not sha256:<64 hex>.", d.Digest)
			}
		}
	}
	if m.Subject != nil && !manifest.OCIValidDigest(m.Subject.Digest) {
		return m, "", fmt.Sprintf("subject digest %q is not sha256:<64 hex>.", m.Subject.Digest)
	}
	return m, mt, ""
}

// ociPutManifest stores a pushed manifest byte for byte under its digest,
// moves the tag when the reference is one, lists it as a referrer of its
// subject, and records the push.
func (s *Server) ociPutManifest(w *ociResponseWriter, r *http.Request, t ociLocalTarget) {
	ctx := r.Context()
	local := s.ociLocalRegistry()
	store := s.typeStore(manifest.TypeOCI)
	isDigest := manifest.OCIValidDigest(t.ref)
	if !isDigest && !manifest.OCIValidTag(t.ref) {
		w.writeError(http.StatusBadRequest, "TAG_INVALID", fmt.Sprintf("%q is neither a tag nor a sha256 digest.", t.ref))
		return
	}
	if r.ContentLength > ociMaxManifest {
		w.writeError(http.StatusRequestEntityTooLarge, "MANIFEST_INVALID", fmt.Sprintf("the manifest is over %d bytes, which no registry accepts; nothing was stored.", ociMaxManifest))
		return
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, ociMaxManifest+1))
	if err != nil {
		w.writeError(http.StatusBadRequest, "MANIFEST_INVALID", fmt.Sprintf("the manifest body was cut short: %v", err))
		return
	}
	if len(body) > ociMaxManifest {
		w.writeError(http.StatusRequestEntityTooLarge, "MANIFEST_INVALID", fmt.Sprintf("the manifest is over %d bytes, which no registry accepts; nothing was stored.", ociMaxManifest))
		return
	}
	m, mediaType, why := ociClassify(r.Header.Get("Content-Type"), body)
	if why != "" {
		w.writeError(http.StatusBadRequest, "MANIFEST_INVALID", why+" Nothing was stored.")
		return
	}
	digest := ociDigest(body)
	if isDigest && digest != t.ref {
		w.writeError(http.StatusBadRequest, "DIGEST_INVALID", fmt.Sprintf("the manifest hashes to %s, not the %s it was pushed under; nothing was stored.", digest, t.ref))
		return
	}
	defer s.ociWriteGuard()()
	if code, why := s.ociManifestRefsMissing(ctx, store, local, t.repo, mediaType, m); code != "" {
		w.writeError(http.StatusBadRequest, code, why+" Push it first; nothing was stored.")
		return
	}
	ot := ociTarget{registry: local, repo: t.repo, kind: ociManifests, ref: t.ref}
	if ociArtifactType(body) == manifest.TypeHelm {
		if err := s.ociRecordChart(ctx, ot, digest, body); err != nil {
			s.logger.Error("pushed chart's blobs not recorded", "name", t.identity(local), "digest", digest, "error", err)
			w.writeError(http.StatusInternalServerError, "UNKNOWN", "bodega could not record the chart's blobs as the chart's, so it stored nothing rather than serve them under an image's rules. Retry the push.")
			return
		}
	}
	if err := s.ociWriteLocalManifest(ctx, store, local, t.repo, digest, mediaType, body); err != nil {
		s.logger.Error("pushed oci manifest not stored", "name", t.identity(local), "digest", digest, "error", err)
		w.writeError(http.StatusInternalServerError, "UNKNOWN", "bodega could not store the manifest: the storage backend failed. Retry the push.")
		return
	}
	replaced := ""
	if !isDigest {
		prev := s.ociLocalTagDoc(ctx, store, local, t.repo, t.ref)
		replaced = prev.Digest
		doc := ociTagDoc{Digest: digest, MediaType: mediaType, Size: int64(len(body)), FirstSeen: time.Now().UTC().Format(time.RFC3339)}
		if prev.Digest == digest && prev.FirstSeen != "" {
			doc.FirstSeen = prev.FirstSeen
		}
		raw, _ := json.Marshal(doc)
		if replaced != "" && replaced != digest {
			s.ociForgetTagResolution(ctx, store, local, t.repo, t.ref, replaced)
		}
		if err := store.Put(ctx, manifest.OCITagKey(local, t.repo, t.ref), raw); err != nil {
			s.logger.Error("pushed oci tag not stored", "name", t.identity(local), "tag", t.ref, "error", err)
			w.writeError(http.StatusInternalServerError, "UNKNOWN", fmt.Sprintf("bodega stored manifest %s but could not move tag %s to it. Retry the push.", digest, t.ref))
			return
		}
		s.recordOCIResolvedBy(ctx, store, ot, digest, body)
	}
	if m.Subject != nil {
		if err := s.ociAddReferrer(ctx, store, local, t.repo, m.Subject.Digest, ociReferrerDescriptor(m, mediaType, digest, int64(len(body)))); err != nil {
			s.logger.Error("pushed oci referrer not listed", "name", t.identity(local), "subject", m.Subject.Digest, "error", err)
		}
		w.Header().Set(ociSubjectHeader, m.Subject.Digest)
	}
	s.admitOCIPush(r, store, t, digest, mediaType, ociArtifactTypeOf(m), replaced, body)
	h := w.Header()
	h.Set("Location", "/v2/"+t.name+"/manifests/"+digest)
	h.Set(ociDigestHeader, digest)
	h.Set("Content-Length", "0")
	w.WriteHeader(http.StatusCreated)
}

// ociArtifactTypeOf is a manifest's artifactType as the referrers API states
// it: the field when set, else an image manifest's config media type.
func ociArtifactTypeOf(m ociPushedManifest) string {
	if m.ArtifactType != "" {
		return m.ArtifactType
	}
	if m.Config != nil {
		return m.Config.MediaType
	}
	return ""
}

func ociReferrerDescriptor(m ociPushedManifest, mediaType, digest string, size int64) ociDescriptor {
	return ociDescriptor{MediaType: mediaType, Digest: digest, Size: size, ArtifactType: ociArtifactTypeOf(m), Annotations: m.Annotations}
}

// ociManifestRefsMissing names the first blob or child manifest a pushed
// manifest names that bodega does not hold. The empty config is stored on
// the client's behalf, since its bytes are fixed by its digest.
func (s *Server) ociManifestRefsMissing(ctx context.Context, store storage.ObjectStore, local, repo, mediaType string, m ociPushedManifest) (string, string) {
	exists := func(key string) bool {
		info, err := store.Head(ctx, key)
		return err == nil && info != nil && info.Exists
	}
	if ociIsIndexType(mediaType) {
		for _, d := range *m.Manifests {
			if !exists(manifest.OCIManifestKey(local, repo, d.Digest)) {
				return "MANIFEST_UNKNOWN", fmt.Sprintf("the index names manifest %s, which %s/%s does not hold.", d.Digest, local, repo)
			}
		}
		return "", ""
	}
	for _, d := range append([]ociDescriptor{*m.Config}, m.Layers...) {
		key := manifest.OCIBlobKey(d.Digest)
		if exists(key) {
			continue
		}
		if d.Digest == ociEmptyDigest {
			if err := store.Put(ctx, key, []byte("{}")); err == nil {
				continue
			}
		}
		return "MANIFEST_BLOB_UNKNOWN", fmt.Sprintf("the manifest names blob %s, which bodega does not hold.", d.Digest)
	}
	return "", ""
}

func (s *Server) ociWriteLocalManifest(ctx context.Context, store storage.ObjectStore, local, repo, digest, mediaType string, body []byte) error {
	if err := store.Put(ctx, manifest.OCIManifestTypeKey(local, repo, digest), []byte(mediaType)); err != nil {
		return err
	}
	return store.Put(ctx, manifest.OCIManifestKey(local, repo, digest), body)
}

func (s *Server) ociLocalTagDoc(ctx context.Context, store storage.ObjectStore, local, repo, tag string) ociTagDoc {
	var doc ociTagDoc
	if b, err := store.Get(ctx, manifest.OCITagKey(local, repo, tag)); err == nil && b != nil {
		_ = json.Unmarshal(b, &doc)
	}
	return doc
}

// ociForgetTagResolution removes the record that tag resolved to digest, and
// to each child of digest when it is an index, once the tag no longer names
// it: a digest is judged by the tags naming it now, not the tags that once
// did.
func (s *Server) ociForgetTagResolution(ctx context.Context, store storage.ObjectStore, local, repo, tag, digest string) {
	if !manifest.OCIValidDigest(digest) {
		return
	}
	digests := []string{digest}
	if body, err := store.Get(ctx, manifest.OCIManifestKey(local, repo, digest)); err == nil && body != nil {
		digests = append(digests, ociIndexChildren(body)...)
	}
	for _, d := range digests {
		if err := store.Delete(ctx, manifest.OCIResolvedByKey(local, repo, d, tag)); err != nil {
			s.logger.Warn("stale oci tag resolution not removed", "name", local+"/"+repo, "tag", tag, "digest", d, "error", err)
		}
	}
}

// ociReferrersMu serializes the read-modify-write of a local referrers
// index. One process writes the local namespace, so a lock here is enough.
var ociReferrersMu sync.Mutex

func (s *Server) ociAddReferrer(ctx context.Context, store storage.ObjectStore, local, repo, subject string, d ociDescriptor) error {
	ociReferrersMu.Lock()
	defer ociReferrersMu.Unlock()
	idx := s.ociLocalReferrers(ctx, store, local, repo, subject)
	for _, raw := range idx.Manifests {
		var have ociDescriptor
		if json.Unmarshal(raw, &have) == nil && have.Digest == d.Digest {
			return nil
		}
	}
	raw, _ := json.Marshal(d)
	idx.Manifests = append(idx.Manifests, raw)
	doc, _ := json.Marshal(idx)
	return store.Put(ctx, manifest.OCIReferrersKey(local, repo, subject, ""), doc)
}

func (s *Server) ociRemoveReferrer(ctx context.Context, store storage.ObjectStore, local, repo, subject, digest string) error {
	ociReferrersMu.Lock()
	defer ociReferrersMu.Unlock()
	return ociDropReferrerAt(ctx, store, manifest.OCIReferrersKey(local, repo, subject, ""), digest)
}

// ociDropReferrerAt removes digest's descriptor from the referrers index at
// key and leaves every other descriptor and field as it was. Callers hold
// ociReferrersMu.
func ociDropReferrerAt(ctx context.Context, store storage.ObjectStore, key, digest string) error {
	b, err := store.Get(ctx, key)
	if err != nil || b == nil {
		return err
	}
	var idx ociReferrersIndex
	if err := json.Unmarshal(b, &idx); err != nil {
		return fmt.Errorf("referrers index %s does not parse: %w", key, err)
	}
	kept := []json.RawMessage{}
	for _, raw := range idx.Manifests {
		var have ociDescriptor
		if json.Unmarshal(raw, &have) == nil && have.Digest == digest {
			continue
		}
		kept = append(kept, raw)
	}
	if len(kept) == len(idx.Manifests) {
		return nil
	}
	idx.Manifests = kept
	doc, err := json.Marshal(idx)
	if err != nil {
		return err
	}
	return store.Put(ctx, key, doc)
}

func (s *Server) ociLocalReferrers(ctx context.Context, store storage.ObjectStore, local, repo, subject string) ociReferrersIndex {
	idx := emptyOCIReferrers()
	if b, err := store.Get(ctx, manifest.OCIReferrersKey(local, repo, subject, "")); err == nil && b != nil {
		var have ociReferrersIndex
		if json.Unmarshal(b, &have) == nil && have.Manifests != nil {
			idx.Manifests = have.Manifests
		}
	}
	return idx
}

// admitOCIPush records a manifest push the way every published version is
// recorded: an admission row whose actor is publish, then the pin and the
// attestation for the manifest's digest. The row names the tag, the media
// type, the artifactType and the digest the tag named before.
func (s *Server) admitOCIPush(r *http.Request, store storage.ObjectStore, t ociLocalTarget, digest, mediaType, artifactType, replaced string, body []byte) {
	name := t.identity(s.ociLocalRegistry())
	tag := ""
	if !manifest.OCIValidDigest(t.ref) {
		tag = t.ref
	}
	note := fmt.Sprintf("tag %s; media type %s; artifactType %s; replaced %s",
		orNone(tag), mediaType, orNone(artifactType), orNone(replaced))
	key := manifest.OCIManifestKey(s.ociLocalRegistry(), t.repo, digest)
	s.admitPublishedNote(r, store, manifest.TypeOCI, name, digest, note, []publishFile{newMemoryFile(key, body)})
}

func orNone(v string) string {
	if v == "" {
		return "none"
	}
	return v
}

// ociDeleteManifest removes a tag, or a manifest by digest with every tag
// naming it and its place in its subject's referrers. The blobs stay until
// `bodega gc oci` finds nothing names them.
func (s *Server) ociDeleteManifest(w *ociResponseWriter, r *http.Request, t ociLocalTarget) {
	ctx := r.Context()
	local := s.ociLocalRegistry()
	store := s.typeStore(manifest.TypeOCI)
	exists := func(key string) bool {
		info, err := store.Head(ctx, key)
		return err == nil && info != nil && info.Exists
	}
	defer s.ociWriteGuard()()
	detail := map[string]string{}
	if !manifest.OCIValidDigest(t.ref) {
		key := manifest.OCITagKey(local, t.repo, t.ref)
		if !manifest.OCIValidTag(t.ref) || !exists(key) {
			w.writeError(http.StatusNotFound, "MANIFEST_UNKNOWN", fmt.Sprintf("%s holds no tag %s.", t.identity(local), t.ref))
			return
		}
		detail["tag"] = t.ref
		detail["digest"] = s.ociLocalTagDoc(ctx, store, local, t.repo, t.ref).Digest
		if err := store.Delete(ctx, key); err != nil {
			w.writeError(http.StatusInternalServerError, "UNKNOWN", fmt.Sprintf("bodega could not delete tag %s: %v", t.ref, err))
			return
		}
		s.ociForgetTagResolution(ctx, store, local, t.repo, t.ref, detail["digest"])
	} else {
		key := manifest.OCIManifestKey(local, t.repo, t.ref)
		body, err := store.Get(ctx, key)
		if err != nil || body == nil {
			w.writeError(http.StatusNotFound, "MANIFEST_UNKNOWN", fmt.Sprintf("%s holds no manifest %s.", t.identity(local), t.ref))
			return
		}
		detail["digest"] = t.ref
		var untagged []string
		for _, tag := range s.ociLocalTags(ctx, store, local, t.repo) {
			if s.ociLocalTagDoc(ctx, store, local, t.repo, tag).Digest == t.ref {
				_ = store.Delete(ctx, manifest.OCITagKey(local, t.repo, tag))
				s.ociForgetTagResolution(ctx, store, local, t.repo, tag, t.ref)
				untagged = append(untagged, tag)
			}
		}
		if len(untagged) > 0 {
			detail["tags"] = strings.Join(untagged, ",")
		}
		var m ociPushedManifest
		if json.Unmarshal(body, &m) == nil && m.Subject != nil && manifest.OCIValidDigest(m.Subject.Digest) {
			_ = s.ociRemoveReferrer(ctx, store, local, t.repo, m.Subject.Digest, t.ref)
		}
		if err := store.Delete(ctx, key); err != nil {
			w.writeError(http.StatusInternalServerError, "UNKNOWN", fmt.Sprintf("bodega could not delete manifest %s: %v", t.ref, err))
			return
		}
		_ = store.Delete(ctx, manifest.OCIManifestTypeKey(local, t.repo, t.ref))
		if ociArtifactType(body) == manifest.TypeHelm {
			for _, blob := range ociChartBlobs(body) {
				_ = store.Delete(ctx, manifest.OCIChartBlobKey(local, t.repo, blob, t.ref))
			}
		}
	}
	s.recordOCIDelete(r, t.identity(local), t.ref, detail)
	w.Header().Set("Content-Length", "0")
	w.WriteHeader(http.StatusAccepted)
}

// recordOCIDelete writes the audit row of a delete: who, and what the tag or
// digest named.
func (s *Server) recordOCIDelete(r *http.Request, name, ref string, detail map[string]string) {
	if s.auditDB == nil {
		return
	}
	ctx, cancel := auditContext(r)
	defer cancel()
	detail["method"] = r.Method
	raw, _ := json.Marshal(detail)
	if err := s.auditDB.Record(ctx, audit.Event{
		EventType: audit.EventDelete, PkgType: manifest.TypeOCI, PkgName: name, PkgVersion: ref,
		ClientIP: ClientIP(r), UserAgent: r.UserAgent(), Status: "success",
		Details: string(raw), Actor: publishActor, Identity: publisherFrom(r),
	}); err != nil {
		s.logger.Error("audit row for an oci delete not written", "name", name, "ref", ref, "error", err)
	}
}

// ---- local reads -----------------------------------------------------------

func (s *Server) serveOCILocalManifest(w *ociResponseWriter, r *http.Request, t ociLocalTarget) {
	ctx := r.Context()
	local := s.ociLocalRegistry()
	store := s.typeStore(manifest.TypeOCI)
	digest := t.ref
	if !manifest.OCIValidDigest(digest) {
		if !manifest.OCIValidTag(t.ref) {
			w.writeError(http.StatusNotFound, "MANIFEST_UNKNOWN", fmt.Sprintf("%q is neither a tag nor a sha256 digest.", t.ref))
			return
		}
		digest = s.ociLocalTagDoc(ctx, store, local, t.repo, t.ref).Digest
		if digest == "" {
			w.writeError(http.StatusNotFound, "MANIFEST_UNKNOWN", fmt.Sprintf("%s holds no tag %s.", t.identity(local), t.ref))
			return
		}
	}
	body, err := store.Get(ctx, manifest.OCIManifestKey(local, t.repo, digest))
	if err != nil || body == nil {
		w.writeError(http.StatusNotFound, "MANIFEST_UNKNOWN", fmt.Sprintf("%s holds no manifest %s.", t.identity(local), digest))
		return
	}
	mediaType := ""
	if b, err := store.Get(ctx, manifest.OCIManifestTypeKey(local, t.repo, digest)); err == nil && len(b) > 0 {
		mediaType = string(b)
	} else {
		mediaType = ociMediaType("", body)
	}
	w.Header().Set("Cache-Control", cachePrivate)
	writeOCIManifest(w, r, mediaType, digest, body)
}

func (s *Server) serveOCILocalBlob(w *ociResponseWriter, r *http.Request, t ociLocalTarget) {
	if !manifest.OCIValidDigest(t.ref) {
		w.writeError(http.StatusBadRequest, "DIGEST_INVALID", fmt.Sprintf("%q is not a sha256 digest.", t.ref))
		return
	}
	store := s.typeStore(manifest.TypeOCI)
	key := manifest.OCIBlobKey(t.ref)
	if info, err := store.Head(r.Context(), key); err != nil || info == nil || !info.Exists {
		w.writeError(http.StatusNotFound, "BLOB_UNKNOWN", fmt.Sprintf("bodega holds no blob %s.", t.ref))
		return
	}
	w.Header().Set(ociDigestHeader, t.ref)
	dw := &cacheDirectiveWriter{ResponseWriter: w, directive: cachePrivateImmutable}
	ot := ociTarget{registry: s.ociLocalRegistry(), repo: t.repo, kind: ociBlobs, ref: t.ref}
	s.serveOCIBlobHit(dw, r, store, key, manifest.TypeOCI, ot, "")
}

// ociLocalTags is every tag of a local repository, sorted.
func (s *Server) ociLocalTags(ctx context.Context, store storage.ObjectStore, local, repo string) []string {
	prefix := manifest.OCITagKey(local, repo, "")
	keys, err := store.List(ctx, prefix)
	if err != nil {
		s.logger.Warn("oci tags not listed", "name", local+"/"+repo, "error", err)
		return nil
	}
	tags := []string{}
	for _, k := range keys {
		if tag := strings.TrimPrefix(k, prefix); manifest.OCIValidTag(tag) {
			tags = append(tags, tag)
		}
	}
	sort.Strings(tags)
	return tags
}

// ociLocalTagsPermitted keeps exactly the tags a manifest read by that tag
// would be served: each is judged under the type of the manifest it names,
// helm for a chart and oci for anything else, by that type's entry (hide,
// version constraint, hidden versions) and the profile's full decision,
// membership and version alike. Listing a tag the read then refuses sends
// helm, which picks the newest listed tag when no version is given, to a 403.
func (s *Server) ociLocalTagsPermitted(r *http.Request, store storage.ObjectStore, local string, t ociLocalTarget, all []string) []string {
	ctx := r.Context()
	p := s.profileFor(r)
	ot := ociTarget{registry: local, repo: t.repo, kind: ociManifests}
	name := ot.name()
	governs := func(typ string) bool {
		if pm, err := s.store.GetPackage(ctx, typ, name); err != nil || pm != nil {
			return true
		}
		return p != nil && p.Covers(typ, name).Governed
	}
	judged := map[string]bool{manifest.TypeOCI: governs(manifest.TypeOCI), manifest.TypeHelm: governs(manifest.TypeHelm)}
	if !judged[manifest.TypeOCI] && !judged[manifest.TypeHelm] {
		return all
	}
	kept := []string{}
	for _, tag := range all {
		typ := manifest.TypeOCI
		if d := s.ociLocalTagDoc(ctx, store, local, t.repo, tag).Digest; manifest.OCIValidDigest(d) {
			if body, err := store.Get(ctx, manifest.OCIManifestKey(local, t.repo, d)); err == nil && body != nil {
				typ = ociArtifactType(body)
			}
		}
		if !judged[typ] {
			kept = append(kept, tag)
			continue
		}
		ot.ref = tag
		if !s.ociEntryAdmits(r, typ, ot, []string{tag}, true) {
			continue
		}
		if p == nil || p.Permits(typ, name, tag).Permitted {
			kept = append(kept, tag)
		}
	}
	return kept
}

func (s *Server) serveOCILocalTags(w *ociResponseWriter, r *http.Request, t ociLocalTarget) {
	noSharedCache(w)
	page, ok := ociPageOf(r.URL.Query())
	if !ok {
		w.writeError(http.StatusBadRequest, "PAGINATION_NUMBER_INVALID",
			fmt.Sprintf("n=%q is not a count of tags; send a whole number, or leave n out for every tag.", r.URL.Query().Get("n")))
		return
	}
	local := s.ociLocalRegistry()
	store := s.typeStore(manifest.TypeOCI)
	all := s.ociLocalTags(r.Context(), store, local, t.repo)
	if len(all) == 0 {
		w.writeError(http.StatusNotFound, "NAME_UNKNOWN", fmt.Sprintf("%s holds no tags.", t.identity(local)))
		return
	}
	all = s.ociLocalTagsPermitted(r, store, local, t, all)
	tags, more := page.slice(all)
	if more {
		q := url.Values{"n": {fmt.Sprint(page.n)}, "last": {tags[len(tags)-1]}}
		w.Header().Set("Link", fmt.Sprintf(`<%s?%s>; rel="next"`, r.URL.EscapedPath(), q.Encode()))
	}
	body, _ := json.Marshal(ociTagList{Name: t.name, Tags: tags})
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Content-Length", fmt.Sprint(len(body)))
	w.WriteHeader(http.StatusOK)
	if r.Method != http.MethodHead {
		_, _ = w.Write(body)
	}
}

func (s *Server) serveOCILocalReferrers(w *ociResponseWriter, r *http.Request, t ociLocalTarget) {
	noSharedCache(w)
	if !manifest.OCIValidDigest(t.ref) {
		w.writeError(http.StatusBadRequest, "DIGEST_INVALID", fmt.Sprintf("%q is not a sha256 digest; referrers are listed for a manifest by sha256:<64 hex> only.", t.ref))
		return
	}
	artifactType := r.URL.Query().Get("artifactType")
	if artifactType != "" && !ociValidMediaType(artifactType) {
		w.writeError(http.StatusBadRequest, "UNSUPPORTED",
			fmt.Sprintf("artifactType=%q is not a media type such as application/vnd.example.sbom.v1+json; send one, or leave artifactType out for every referrer.", artifactType))
		return
	}
	idx := s.ociLocalReferrers(r.Context(), s.typeStore(manifest.TypeOCI), s.ociLocalRegistry(), t.repo, t.ref)
	if artifactType != "" {
		idx = idx.filtered(artifactType)
		w.Header().Set(ociFiltersHeader, "artifactType")
	}
	body, _ := json.Marshal(idx)
	w.Header().Set("Content-Type", mediaOCIIndex)
	w.Header().Set("Content-Length", fmt.Sprint(len(body)))
	w.WriteHeader(http.StatusOK)
	if r.Method != http.MethodHead {
		//nolint:gosec // G705: an index bodega marshaled itself, under the index media type.
		_, _ = w.Write(body)
	}
}
