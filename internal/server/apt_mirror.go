package server

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"path"
	"runtime"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/ProtonMail/go-crypto/openpgp/clearsign"

	"github.com/ravinald/bodega/internal/admit"
	"github.com/ravinald/bodega/internal/audit"
	"github.com/ravinald/bodega/internal/config"
	"github.com/ravinald/bodega/internal/deb822"
	"github.com/ravinald/bodega/internal/manifest"
	"github.com/ravinald/bodega/internal/policy"
	"github.com/ravinald/bodega/internal/storage"
)

// ---- apt transparent mirror ------------------------------------------------
//
// A codename in apt_upstreams is served entirely from upstream: the dists/
// tree is proxied byte-for-byte, InRelease and Release.gpg included, so the
// archive's own signature reaches the client intact and verifies against the
// distro keyring the client already has. bodega neither generates nor signs
// anything for such a codename.
//
// That is why config.Load refuses a codename in both apt_suites and
// apt_upstreams. bodega's signature covers the digests of bodega's Packages;
// upstream's covers the digests of upstream's. One URL can serve one Packages
// file per (component, arch), so a shared codename would necessarily hand a
// client an InRelease whose digests do not describe the index it gets next.
// docs/usage.md carries the operator-facing half under "Mirroring an upstream
// archive".
//
// Dependency awareness arrives free with the index: apt parses the proxied
// Packages locally and then asks bodega for each .deb by its Filename, so the
// pool rows in the discovery log are the closure of what the fleet installs.

const (
	// aptRouteTTL is how long a pool path's resolved archive is remembered.
	// Positive and negative results share it: without a negative entry a path
	// no archive has would re-probe every configured host on every retry, and
	// apt retries.
	aptRouteTTL = time.Hour

	// aptRouteCacheMax bounds the route cache. Its keys are pool paths from
	// the request, so a client can invent them; past the cap the whole map is
	// dropped rather than evicted one entry at a time. Re-probing a few hot
	// paths costs a HEAD each, and an LRU here would be machinery guarding a
	// few megabytes.
	aptRouteCacheMax = 8192

	// aptProbeTimeout bounds one candidate probe. The probe is a HEAD against
	// an archive that may be slow or down, and a client waits behind every
	// candidate in the list, so this is the per-candidate share of that wait
	// rather than the 90s a full fetch is allowed.
	aptProbeTimeout = 10 * time.Second
)

// aptRoute is one pool path's resolved archive and the moment it resolved. An
// empty URL is a negative result and is deliberately cacheable: "no configured
// archive has this path" is the answer that costs the most to recompute.
//
// A negative carries the roots it was resolved over, because it is only an
// answer about them. The index can send the same key through a different list
// of roots than the request that recorded the miss, and a root nobody asked
// has not said the path is absent.
type aptRoute struct {
	url   string
	among []string
	at    time.Time
}

// answers reports whether a remembered route settles a request over
// candidates without probing: a positive one when its root is among them, a
// negative one when every candidate was among the roots that said "not here".
func (rt aptRoute) answers(candidates []string) bool {
	if rt.url != "" {
		return slices.Contains(candidates, rt.url)
	}
	for _, c := range candidates {
		if !slices.Contains(rt.among, c) {
			return false
		}
	}
	return true
}

// aptRouteCache maps a pool object's key to the upstream root that answered
// for it.
//
// It exists because a pool request carries no codename. apt decided which
// suite to trust when it read a Packages file during `apt update`, and that
// decision is not recoverable from `GET /apt/pool/main/n/nginx/nginx_...deb`:
// the request looks identical whichever suite produced it. So bodega probes
// the roots of the request's archive and remembers.
//
// Keyed by object key, which carries the archive, because one pool path is
// not one package across distributions: Ubuntu rebuilds what it syncs from
// Debian under the same version and filename, so the two publish different
// bytes at one path. Inside one archive the roots (archive, updates,
// security) are one pool, and whichever answers first has the same file.
type aptRouteCache struct {
	mu     sync.Mutex
	routes map[string]aptRoute
}

// get returns the remembered archive for a pool path, and whether the answer
// is still fresh. A fresh answer with an empty URL means "no archive has it".
func (c *aptRouteCache) get(key string) (string, bool) {
	rt, fresh := c.lookup(key)
	return rt.url, fresh
}

func (c *aptRouteCache) lookup(key string) (aptRoute, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	rt, ok := c.routes[key]
	if !ok || time.Since(rt.at) > aptRouteTTL {
		return aptRoute{}, false
	}
	return rt, true
}

// put remembers a route. A negative one (an empty upstreamURL) names in among
// the roots that answered absent; with none named it answers no request.
func (c *aptRouteCache) put(key, upstreamURL string, among ...string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.routes == nil || len(c.routes) >= aptRouteCacheMax {
		c.routes = make(map[string]aptRoute, aptRouteCacheMax/8)
	}
	c.routes[key] = aptRoute{url: upstreamURL, among: slices.Clone(among), at: time.Now()}
}

// handleAptMirrorDists proxies one path under a mirrored codename's dists/
// tree.
//
// Nothing about the bytes is interpreted for the client. The upstream Release
// names the components, architectures and by-hash digests, apt reads them, and
// the next request arrives with the path already composed — so an index bodega
// does not parse is an index bodega cannot get wrong. The age gate records
// every Release or Packages object bodega reads in full for the request, from
// the cache or the archive, including a stale_grace refresh that completes
// after the client was answered from the older copy. It records the read, not
// the delivery: a client that hangs up, reads slowly or sent HEAD still made
// bodega read the whole object, and a prefix that reached a client is never
// evidence. The record takes the earliest date any observation gives, so the
// order the observations arrive in does not matter and none waits for another.
func (s *Server) handleAptMirrorDists(w http.ResponseWriter, r *http.Request, codename, rest string) {
	if rest == "" {
		http.NotFound(w, r)
		return
	}
	upstreams := s.cfg.AptUpstreams[codename]
	if len(upstreams) == 0 {
		http.NotFound(w, r)
		return
	}

	// Several archives can serve one codename (archive + security + updates),
	// and each publishes its own dists/<codename>/ tree with its own Release.
	// The first is the one whose index this codename means; the rest are
	// reachable under codenames of their own. Mixing them under one name would
	// serve a Release from one host and a Packages from another, which is the
	// hash mismatch the whole disjoint-namespace rule exists to prevent.
	dists := "dists/" + config.AptCodenameOf(codename) + "/" + rest
	upstream := upstreams[0].URL + "/" + dists
	key := manifest.AptArchiveKey(s.cfg.AptArchiveOf(codename), dists)
	immutable := aptDistsImmutable(rest)
	markIndexResponse(r)

	if s.auditDB == nil || !aptDistsObserved(rest) {
		s.serveAptMirror(w, r, s.typeStore(manifest.TypeApt), key, upstream, aptMirrorPkgName(codename, rest), immutable)
		return
	}
	observe := func(ctx context.Context, raw []byte, acquired time.Time) {
		s.observeAptMirrorDists(ctx, codename, rest, raw)
		s.retainAptServedIndex(ctx, codename, rest, raw, acquired)
	}
	r = withInputObserver(r, &inputObserver{observe: observe})
	s.serveAptMirror(w, r, s.typeStore(manifest.TypeApt), key, upstream, aptMirrorPkgName(codename, rest), immutable)
}

// aptMirrorPkgName is the discovery row's package name for a path under a
// mirrored dists/ tree.
//
// A by-hash path names its own digest and no package, so the raw path is ~100
// characters of hex that `bodega discover show apt <host>` sizes the PACKAGE
// column to — six by-hash rows from one `apt install` push UPSTREAM URL off the
// terminal and make the pool rows beside them unreadable. The digest is already
// in the upstream URL on the same row, so collapsing every by-hash entry under
// one name loses nothing and keeps the column the width of a package name.
func aptMirrorPkgName(codename, rest string) string {
	if aptByHash(rest) {
		return codename + "/by-hash"
	}
	return codename + "/" + rest
}

// handleAptMirrorPool proxies one pool artifact of an archive.
//
// The archive's Packages paragraphs are the authority for a path they name:
// the .deb is fetched from the roots of the codename that listed it and held
// to the size and SHA256 that paragraph gives, and a cached copy whose pin
// disagrees is dropped and fetched again. A path no paragraph names is probed
// across the archive's roots and pinned on first fetch, which is all a pool
// path carrying no codename allows.
func (s *Server) handleAptMirrorPool(w http.ResponseWriter, r *http.Request, archive, poolPath string, store storage.ObjectStore) {
	key := manifest.AptArchiveKey(archive, poolPath)
	name, _ := manifest.AptDebIdentity(path.Base(poolPath))
	p := s.profileFor(r)
	refused := s.aptRefusedArchiveRoots(p)
	refuse := func(base string) bool {
		codenames := refused[base]
		if len(codenames) == 0 {
			return false
		}
		s.refuseAptArchive(w, r, p, codenames[0], base+"/"+poolPath, name)
		return true
	}

	// Ahead of the cache read, so a build cached before the index could tell
	// the two apart is not served out of the cache either.
	idx, built := s.aptPoolIndexWaited(r.Context(), archive)
	if built {
		s.restartWriteDeadline(w, r)
	}
	want, conflict := idx.paragraph(key)
	if conflict != nil {
		f := aptPoolConflictRefusal(archive, poolPath, name, *conflict)
		s.logger.Warn("apt pool path refused: two codenames of one archive list different builds of it",
			"pool_path", poolPath, "archive", aptArchiveLabel(archive), "codenames", conflict.codenames[0]+" "+conflict.codenames[1],
			"incident", f.incident)
		f.write(w, r)
		return
	}

	// The audit row is unconditional. This is the only path a cached .deb is
	// served by, and it used to write through recordAptPoolHit, whose first
	// line returns on discovery being off — so on a default install every
	// mirrored .deb after the first was served with nothing in the trail
	// saying the cache answered it.
	//
	// The profile judges the cached object only once admit has said it is
	// the build this request would be served. A copy admit rejects is
	// repaired, and the origin of bytes about to be removed says nothing
	// about the build that replaces them; serveAptPoolListed authorizes that
	// one against its paragraph's codename before anything is removed.
	serveHit := func(admit func(cachedObject) bool) {
		s.serveCacheHitIf(w, r, store, key, true, func(obj cachedObject) bool {
			if !admit(obj) {
				return false
			}
			if len(refused) > 0 && !s.aptAdmitCachedDeb(w, r, p, refused, poolPath, key, obj) {
				return false
			}
			return s.aptMirrorHitGate(w, r, key)
		}, func(obj cachedObject) {
			s.recordCacheServed(r, manifest.TypeApt, "", name, key, obj)
			s.recordAptPoolHit(r, poolPath, key, obj)
		})
	}

	if want != nil {
		s.serveAptPoolListed(w, r, store, key, poolPath, name, *want, serveHit, refused, refuse)
		return
	}

	// A cached .deb needs no archive resolved for it, which is the common case
	// once a fleet is warm: the probe is per pool path and the cache read is
	// not. The exception is a host whose profile refuses a vendor archive,
	// where the archive the object came from is the whole question and
	// aptAdmitCachedDeb answers it. No paragraph names this path, so a hit has
	// nothing to be judged against and takes no lock.
	serveAny := func(cachedObject) bool { return true }
	if s.aptCached(r.Context(), store, key, true) != nil {
		serveHit(serveAny)
		return
	}

	// A fill runs under the lock a listed request repairs this key under,
	// because a paragraph naming the path can be published while this request
	// is in flight, and the cache is read again under it: the miss above is a
	// verdict on whatever sat at the key then, and a fill that trusted it would
	// land beside, or after, that repair. The lock is released once the fill
	// has stored its bytes and pin, never held for the transfer to the client.
	var once sync.Once
	locked := s.aptMirror.lock(key)
	release := func() { once.Do(locked) }
	defer release()
	base, ok := s.aptResolvePoolUpstreamAmong(w, r, key, s.cfg.AptPoolUpstreamsIn(archive))
	if !ok {
		return
	}
	if base == "" {
		http.NotFound(w, r)
		return
	}
	if refuse(base) {
		return
	}
	if s.aptCached(r.Context(), store, key, true) != nil {
		release()
		serveHit(serveAny)
		return
	}
	// The resolver answers with the archive root, which is what the route
	// cache keys on: the pool path is already in hand and re-deriving it from
	// a stored full URL would be a second parse of the same string.
	upstream := base + "/" + poolPath
	r = withFillHooks(r, fillHooks{fetchOnly: true, published: release})
	s.proxyOrCache(w, r, store, key, upstream, manifest.TypeApt, upstream, name, true, true)
}

// serveAptPoolListed serves a pool object a Packages paragraph names, and
// only ever the build that paragraph lists.
//
// The object is opened and judged under the lock every repair and fill of this
// key takes, and the lock is released only once the handle is admitted, before
// any byte is streamed. The handle is admitted on the SHA256 of the object it
// is open on (aptOpenedDigest), its length and this process's pin all equaling
// the paragraph's. The pin alone is not evidence: it belongs to the key, and a
// bodega sharing the store with its own checksum database can replace the
// object without touching it. Holding the lock for the open alone keeps
// concurrent hits on one cached .deb from queueing behind each other's
// transfers. Anything else (no copy, no pin, another digest, another length)
// is settled under the same lock, so a request that waited behind a fill
// judges what that fill left against its own paragraph.
//
// A copy that is not the listed build is repaired, and the profile is asked
// about the build the repair would fetch: when every root of the paragraph's
// codename is one the host's profile refuses, the request is refused before
// anything is removed.
func (s *Server) serveAptPoolListed(w http.ResponseWriter, r *http.Request, store storage.ObjectStore, key, poolPath, name string, want aptPoolStanza, serveHit func(admit func(cachedObject) bool), refused map[string][]string, refuse func(base string) bool) {
	var once sync.Once
	locked := s.aptMirror.lock(key)
	release := func() { once.Do(locked) }
	defer release()
	listed := func(obj cachedObject) bool {
		return want.sizeMatches(obj.id.Size) && s.aptPinned(r.Context(), key) == want.sha256 &&
			s.aptOpenedDigest(r.Context(), key, obj) == want.sha256
	}

	if s.aptCached(r.Context(), store, key, true) != nil {
		unlisted := false
		serveHit(func(obj cachedObject) bool {
			if listed(obj) {
				release()
				return true
			}
			unlisted = true
			return false
		})
		if !unlisted {
			return
		}
	}

	roots := s.aptCodenameRoots(want.codename)
	if len(refused) > 0 && len(roots) > 0 && !slices.ContainsFunc(roots, func(root string) bool { return len(refused[root]) == 0 }) {
		refuse(roots[0])
		return
	}
	cached, f := s.aptSettleListedCache(r.Context(), store, key, poolPath, name, want)
	if f != nil {
		f.write(w, r)
		return
	}
	if cached {
		// Under the lock, so this opens what the settle judged; a store some
		// other process writes can still change it, and that is refused rather
		// than served unjudged.
		serveHit(func(obj cachedObject) bool {
			if listed(obj) {
				release()
				return true
			}
			s.aptRepairRefusal(r.Context(), key, poolPath, name, want, "open the cached build it had just verified",
				fmt.Errorf("the object changed while it was opened (%d bytes)", obj.id.Size)).write(w, r)
			return false
		})
		return
	}
	base, ok := s.aptResolvePoolUpstreamAmong(w, r, key, roots)
	if !ok {
		return
	}
	if base == "" {
		http.NotFound(w, r)
		return
	}
	if refuse(base) {
		return
	}
	s.serveAptMirrorIndexed(w, r, store, key, base, poolPath, name, want, release)
}

// aptPinned is the SHA256 pinned for key, or "" when none is pinned or the
// pin cannot be read; either sends the caller to aptSettleListedCache, which
// reads it again and refuses on an error.
//
// The read outlives the request's context, as the settle's and
// aptOpenedDigest's do. A client that hangs up while its request waits on the
// key's lock cancels that context, and a pin read on it fails: the object
// then looked unpinned to both admits around a settle that had just verified
// it, and a cached build whose bytes are the listed ones was refused as one
// that changed while it was opened.
func (s *Server) aptPinned(ctx context.Context, key string) string {
	if s.auditDB == nil {
		return ""
	}
	pin, err := s.auditDB.GetChecksum(context.WithoutCancel(ctx), key)
	if err != nil || pin == nil {
		return ""
	}
	return pin.Value
}

// aptSettleListedCache brings a listed pool object's cache entry into line
// with the paragraph naming it, under the key's fill lock. It reports true
// when the cached copy is the paragraph's build and pinned as such, and false
// when there is no copy and no disagreeing pin, so a fetch may run.
//
// A copy is kept only on the digest of its own bytes, read here, whether its
// pin is blank or already the listed one: a blank pin is what an operator's
// checksum clear leaves, and a matching pin is this process's record for the
// key, which another bodega sharing the store does not update when it
// replaces the object. A copy whose pin names another build is dropped
// unread. A copy that disagrees is deleted before its pin is cleared, and a
// failed delete refuses the request and keeps the pin, because the pin is
// what makes the next request try the repair again.
func (s *Server) aptSettleListedCache(ctx context.Context, store storage.ObjectStore, key, poolPath, name string, want aptPoolStanza) (bool, *refusal) {
	if s.auditDB == nil || store == nil {
		return s.aptCached(ctx, store, key, true) != nil, nil
	}
	ctx = context.WithoutCancel(ctx)
	fail := func(what string, err error) *refusal {
		return s.aptRepairRefusal(ctx, key, poolPath, name, want, what, err)
	}
	pin, err := s.auditDB.GetChecksum(ctx, key)
	if err != nil {
		return false, fail("read the pinned checksum", err)
	}
	pinned := ""
	if pin != nil {
		pinned = pin.Value
	}
	info, err := store.Head(ctx, key)
	if err != nil {
		return false, fail("read the cached object", err)
	}
	dropped := false
	if info != nil && info.Exists {
		stored, storedSize := pinned, info.Size
		if pinned == "" || pinned == want.sha256 {
			id, sum, err := identifyObject(ctx, store, key)
			if err != nil {
				return false, fail("hash the cached object", err)
			}
			if sum == want.sha256 && want.sizeMatches(id.Size) {
				if pinned == "" {
					pkgType, pkgName, pkgVersion := manifest.ParseKey(key)
					if err := s.auditDB.StoreChecksum(ctx, key, pkgType, pkgName, pkgVersion, "sha256", sum, "computed"); err != nil {
						return false, fail("pin the unpinned cached object", err)
					}
				}
				s.aptMeasured.put(key, id, sum)
				return true, nil
			}
			stored, storedSize = sum, id.Size
		}
		s.logger.Warn("a cached .deb is not the build the Packages paragraph naming its path lists, so bodega drops the object and its pin and fetches it again",
			"key", key, "cached", stored, "cached_size", storedSize, "pinned", pinned,
			"listed", want.sha256, "listed_size", want.size, "codename", want.codename)
		if err := store.Delete(ctx, key); err != nil {
			return false, fail("remove the cached build the paragraph disagrees with", err)
		}
		dropped = true
	}
	if pinned != "" && (pinned != want.sha256 || dropped) {
		if err := s.auditDB.ClearChecksum(ctx, key); err != nil {
			return false, fail("clear the pin the paragraph disagrees with", err)
		}
	}
	return false, nil
}

// aptRepairRefusal answers a listed pool object bodega could not bring into
// line with its paragraph, naming the step that failed.
func (s *Server) aptRepairRefusal(ctx context.Context, key, poolPath, name string, want aptPoolStanza, what string, err error) *refusal {
	_, version := manifest.AptDebIdentity(path.Base(poolPath))
	f := newRefusal(checkChecksum, manifest.TypeApt, name, version, http.StatusBadGateway)
	f.reason = fmt.Sprintf("bodega could not %s for %s, whose Packages paragraph in %s lists sha256 %s, so it serves nothing for it: %v.",
		what, poolPath, want.codename, want.sha256, err)
	f.next = fmt.Sprintf("retry; if it persists, give an operator incident %s, whose ERROR line in the server log names the step that failed.", f.incident)
	s.logFor(ctx).Error("bodega could not repair a cached .deb its Packages paragraph disagrees with, so it refused the request",
		"key", key, "step", what, "listed", want.sha256, "error", err, "incident", f.incident)
	return f
}

// aptMeasuredMax bounds aptMeasuredDigests. Past it the map is dropped whole,
// as aptRouteCache is, and each cached .deb costs one more read on its next
// hit.
const aptMeasuredMax = 65536

// aptMeasuredDigest is the SHA256 bodega read off one stored object, and the
// identity the store gave that object on the read.
type aptMeasuredDigest struct {
	id     audit.ObjectIdentity
	sha256 string
}

// aptMeasuredDigests remembers what each cached pool object hashed to, so a
// hit on an object bodega has already read costs no second read. An entry
// answers only for the identity it was measured under: a replacement, by this
// process or another sharing the store, is a different identity and is read
// again.
type aptMeasuredDigests struct {
	mu   sync.Mutex
	byID map[string]aptMeasuredDigest
}

func (m *aptMeasuredDigests) get(key string, id audit.ObjectIdentity) (string, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	e, ok := m.byID[key]
	if !ok || e.id != id {
		return "", false
	}
	return e.sha256, true
}

func (m *aptMeasuredDigests) put(key string, id audit.ObjectIdentity, sum string) {
	if !id.Known() {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.byID == nil || len(m.byID) >= aptMeasuredMax {
		m.byID = make(map[string]aptMeasuredDigest, aptMeasuredMax/8)
	}
	m.byID[key] = aptMeasuredDigest{id: id, sha256: sum}
}

// aptOpenedDigest is the SHA256 of the object obj was opened on, or "" when
// bodega cannot establish it.
//
// A digest measured earlier answers when the store reports the same identity
// for this open. Otherwise the object is read through a second handle, and
// that read counts only when the store reports the same identity for it as
// for obj: a second handle onto a replacement would certify bytes this
// request is not about to send. An object the store reports no identity for
// cannot be tied to a read and is never admitted on one.
func (s *Server) aptOpenedDigest(ctx context.Context, key string, obj cachedObject) string {
	if obj.store == nil || !obj.id.Known() {
		return ""
	}
	if sum, ok := s.aptMeasured.get(key, obj.id); ok {
		return sum
	}
	id, sum, err := identifyObject(context.WithoutCancel(ctx), obj.store, key)
	if err != nil {
		s.logFor(ctx).Warn("a cached .deb could not be read back to check it against its Packages paragraph, so it is repaired rather than served",
			"key", key, "error", err)
		return ""
	}
	if id != obj.id {
		return ""
	}
	s.aptMeasured.put(key, id, sum)
	return sum
}

// aptCodenameRoots is the roots one mirrored codename is configured with, in
// the order apt_upstreams lists them, each once.
func (s *Server) aptCodenameRoots(codename string) []string {
	var out []string
	for _, up := range s.cfg.AptUpstreams[codename] {
		if up.URL != "" && !slices.Contains(out, up.URL) {
			out = append(out, up.URL)
		}
	}
	return out
}

// serveAptMirrorIndexed is serveAptMirror for a .deb a Packages paragraph
// names: the fetched bytes are held to the paragraph's size and SHA256 before
// anything is pinned, cached or served. The caller holds the key's fill lock
// and has settled the cache, so the proxy is told to fetch rather than serve a
// copy it would not hold to the paragraph, and released runs once the fill has
// stored its bytes and pin.
func (s *Server) serveAptMirrorIndexed(w http.ResponseWriter, r *http.Request, store storage.ObjectStore, key, root, poolPath, name string, want aptPoolStanza, released func()) {
	upstream := root + "/" + poolPath
	resolve := func(context.Context) (resolvedUpstream, error) {
		return resolvedUpstream{url: upstream, check: func(ctx context.Context, sum string, size int64) *refusal {
			if sum == want.sha256 && want.sizeMatches(size) {
				return nil
			}
			return s.aptParagraphMismatch(ctx, key, root, poolPath, name, want, sum, size)
		}}, nil
	}
	r = withFillHooks(r, fillHooks{fetchOnly: true, published: released})
	s.proxyOrResolveIndexed(w, r, store, key, resolve, upstream, nil, manifest.TypeApt, upstream, name, true, true)
}

// aptParagraphMismatch records and answers a .deb whose bytes are not the
// build the paragraph naming its path lists, as a checksum refusal is: an
// audit row holding both digests under the incident the body names.
func (s *Server) aptParagraphMismatch(ctx context.Context, key, root, poolPath, name string, want aptPoolStanza, sum string, size int64) *refusal {
	_, _, version := manifest.ParseKey(key)
	f := newRefusal(checkChecksum, manifest.TypeApt, name, version, http.StatusBadGateway)
	f.reason = fmt.Sprintf("%s from %s is %d bytes with sha256 %s, but the Packages paragraph of %s that names it lists %d bytes with sha256 %s; nothing was cached or pinned.",
		poolPath, manifest.PublicURL(root), size, sum, want.codename, want.size, want.sha256)
	f.next = fmt.Sprintf("retry once the archive's pool and index agree again, since the next request asks upstream again; if it persists, give an operator incident %s, whose audit row holds both digests.", f.incident)
	details, _ := json.Marshal(map[string]any{
		"expected":      want.sha256,
		"computed":      sum,
		"expected_size": want.size,
		"computed_size": size,
		"object_key":    key,
		"upstream":      manifest.PublicURL(root),
		"codename":      want.codename,
		"incident":      f.incident,
	})
	if s.auditDB != nil {
		_ = s.auditDB.Record(context.WithoutCancel(ctx), audit.Event{
			EventType:  audit.EventCache,
			PkgType:    manifest.TypeApt,
			PkgName:    name,
			PkgVersion: version,
			Status:     audit.CacheChecksumMismatch,
			Details:    string(details),
		})
	}
	s.logFor(ctx).Error("mirrored .deb differs from the Packages paragraph that names it", "key", key,
		"upstream", manifest.PublicURL(root), "listed", want.sha256, "listed_size", want.size,
		"served", sum, "served_size", size, "incident", f.incident)
	return f
}

// aptPoolConflictRefusal answers a pool path two codenames of one archive list
// with different SHA256 values. Neither build is fetched: whichever answered
// would be pinned, and the client whose index lists the other refuses it.
func aptPoolConflictRefusal(archive, poolPath, name string, c aptPoolConflict) *refusal {
	_, version := manifest.AptDebIdentity(path.Base(poolPath))
	f := newRefusal(checkChecksum, manifest.TypeApt, name, version, http.StatusBadGateway)
	f.reason = fmt.Sprintf("%s is listed by mirrored codename %s with sha256 %s and by %s with sha256 %s, and both are in %s, which shares one pool between them, so bodega cannot tell which build this client expects and fetches neither.",
		poolPath, c.codenames[0], c.digests[0], c.codenames[1], c.digests[1], aptArchiveLabel(archive))
	f.next = fmt.Sprintf("an operator separates the two distributions with apt_archives, which gives each its own /apt/{archive}/ root, and points each host's sources at its own; incident %s.", f.incident)
	return f
}

// aptMirrorOSV is the OSV gate's verdict on the mirrored .deb at key, and
// false when the apt advisory action is unset or ignore, which leaves the
// fetch exactly as ungated as it was before the gate covered apt.
//
// The question is the one a manifest entry is asked: the source package and
// version, read from the mirrored Packages paragraph whose Filename is the
// pool path, in the release of the codename that paragraph belongs to. Not
// from the filename: the archive pool drops the epoch, OSV's Ubuntu and Debian
// ranges carry it, and openssh's 9.6p1-3ubuntu13.20 compared as epoch 0 sorts
// below a fix at 1:9.6p1-3ubuntu13.3, so every patched build of a package
// with an epoch would read as vulnerable.
//
// The paragraphs are those of the key's archive alone, since another archive's
// paragraph at the same path describes another distribution's build. Where
// codenames of two releases list the path with one digest, the bytes are one
// file installed by hosts of both, so it is checked against each release and
// the worst verdict answers; a noble revision checked against resolute's
// ranges alone would sit below every resolute fix and read vulnerable.
//
// Whatever cannot be answered comes back not evaluated, never warn: the
// fetch is served, the admission row says why it went unchecked, and the log
// says so once per release. A warn per artifact would bury the advisory warns
// beside it, and a refusal would stop every install on a host whose release
// nobody has synced yet.
func (s *Server) aptMirrorOSV(ctx context.Context, key string) (policy.Result, bool) {
	if s.auditDB == nil {
		return policy.Result{}, false
	}
	switch p, err := s.auditDB.GetOSVPolicy(ctx, manifest.TypeApt); {
	case errors.Is(err, audit.ErrOSVPolicyNotFound):
		return policy.Result{}, false
	case err == nil && p.Action != policy.ActionWarn && p.Action != policy.ActionBlock:
		return policy.Result{}, false
	}
	_, poolPath, _ := manifest.SplitAptKey(key)
	name, _ := manifest.AptDebIdentity(path.Base(poolPath))
	if name == "" {
		return policy.Result{}, false
	}
	stanzas, why := s.aptMirrorStanzas(ctx, key)
	if why != "" {
		return policy.Result{Check: audit.CheckOSV, Action: policy.ActionNotEvaluated, Reason: "not run: " + why}, true
	}
	var worst policy.Result
	checked := map[string]bool{}
	for _, st := range stanzas {
		release := policy.AptOSVEcosystem(st.codename)
		if release == "" {
			worst = aptWorseOSV(worst, s.aptMirrorUnchecked(st.codename,
				fmt.Sprintf("mirrored codename %s names no release OSV publishes an Ubuntu or Debian export for", st.codename)))
			continue
		}
		if checked[release] {
			continue
		}
		checked[release] = true
		if _, err := policy.SharedOSVDatabase(s.cfg.ResolveOSVDBDir()).Meta(release); err != nil && !s.cfg.OSVAPIFallback {
			worst = aptWorseOSV(worst, s.aptMirrorUnchecked(release, fmt.Sprintf(
				"no synced OSV export for %s, the release mirrored codename %s belongs to (%v); run 'bodega policy osv sync apt'",
				release, st.codename, err)))
			continue
		}
		ve := manifest.VersionEntry{Version: st.version, SourcePackage: st.source,
			CaptureSuite: st.codename, Mode: manifest.ModeProxy}
		res := admit.OSVChecker(s.cfg, s.auditDB).Check(ctx, &manifest.PackageManifest{Type: manifest.TypeApt, Name: name}, &ve)
		if res.Action == policy.ActionWarn && res.Details["vulns"] == nil && res.Details["malware"] == nil {
			res = s.aptMirrorUnchecked(release, res.Reason)
		}
		worst = aptWorseOSV(worst, res)
	}
	return worst, true
}

// aptWorseOSV keeps whichever of two OSV verdicts on one .deb weighs more: a
// block over a warn over a release that went unchecked over a pass. An
// unchecked release outranks a clean one because a pass would claim the
// unchecked release's hosts were covered too. A tie keeps held, so the release
// checked first names the verdict.
func aptWorseOSV(held, next policy.Result) policy.Result {
	rank := func(r policy.Result) int {
		switch r.Action {
		case policy.ActionBlock:
			return 4
		case policy.ActionWarn:
			return 3
		case policy.ActionNotEvaluated:
			return 2
		case "":
			return 0
		}
		return 1
	}
	if rank(next) > rank(held) {
		return next
	}
	return held
}

// aptMirrorAge is the age gate's verdict on the mirrored .deb at key, and
// false when no apt age policy is set or it is ignore.
//
// The date is the one the audit database derives for the source version the
// mirrored paragraph names, for the epoch reason aptMirrorOSV gives, from the
// indexes of the key's codenames alone: another archive listing the same
// source version publishes another distribution's build of it, on its own
// date. A path the current index no longer lists is looked up by the source
// version an earlier index of the archive listed it under, so an upgrade
// rotating it out keeps it gated. A path no index bodega read has named, a
// version nothing recorded, or one an index listed that no recorded Release
// publishes yet, comes back not evaluated with the reason, the way
// aptMirrorOSV treats an index it cannot read.
func (s *Server) aptMirrorAge(ctx context.Context, key string) (policy.Result, bool) {
	if s.auditDB == nil {
		return policy.Result{}, false
	}
	switch p, err := s.auditDB.GetAgePolicy(ctx, manifest.TypeApt); {
	case errors.Is(err, audit.ErrAgePolicyNotFound):
		return policy.Result{}, false
	case err == nil && p.Action == policy.ActionIgnore:
		return policy.Result{}, false
	}
	archive, poolPath, _ := manifest.SplitAptKey(key)
	name, version := manifest.AptDebIdentity(path.Base(poolPath))
	if name == "" {
		return policy.Result{}, false
	}
	ve := manifest.VersionEntry{Version: version, Mode: manifest.ModeProxy, Metadata: map[string]string{}}
	var stanza aptPoolStanza
	stanzas, why := s.aptMirrorStanzas(ctx, key)
	if why == "" {
		stanza = stanzas[0]
	} else if e, ok, err := s.auditDB.GetAptPoolPath(ctx, archive, poolPath); err != nil {
		why += "; " + err.Error()
	} else if ok {
		stanza, why = aptPoolStanza{source: e.Source, version: e.Version}, ""
	}
	codenames := s.aptArchiveCodenames(archive)
	if why != "" {
		ve.Metadata[policy.AptDateErrorKey] = why
	} else if d, ok, err := s.auditDB.GetAptVersionDate(ctx, codenames, stanza.source, stanza.version); err != nil {
		ve.Metadata[policy.AptDateErrorKey] = err.Error()
	} else if !ok {
		ve.Metadata[policy.AptDateErrorKey] = fmt.Sprintf(
			"bodega holds no record of an index of %s listing source %s %s; it records one each time it reads the mirrored Packages, so this one has failed to read or to record since it was listed",
			strings.Join(codenames, " "), stanza.source, stanza.version)
	} else if d.DatedBy == audit.AptDatedByNothing {
		ve.Metadata[policy.AptDateErrorKey] = fmt.Sprintf(
			"bodega read an index of %s listing source %s %s, and has recorded no Release publishing that index; the version is dated when bodega next reads a Release that does",
			d.Codename, stanza.source, stanza.version)
	} else {
		ve.Metadata[policy.AptDatedByKey] = d.DatedBy
		ve.Metadata[policy.AptCodenameKey] = d.Codename
		if !d.PublishedAt.IsZero() {
			ve.PublishedAt = d.PublishedAt.UTC().Format(time.RFC3339)
		}
	}
	return policy.NewAgeChecker(s.auditDB).Check(ctx, &manifest.PackageManifest{Type: manifest.TypeApt, Name: name}, &ve), true
}

// aptArchiveCodenames is the mirrored codenames of one archive, sorted; ""
// is the default archive.
func (s *Server) aptArchiveCodenames(archive string) []string {
	var out []string
	for _, c := range s.cfg.MirroredAptCodenames() {
		if s.cfg.AptArchiveOf(c) == archive {
			out = append(out, c)
		}
	}
	return out
}

// aptPoolIndexRetry is how soon a pool index that could not read every
// mirrored codename is rebuilt. Short, because each path the failure hides is
// judged by an older read, or by none, until then; not zero, because the build refetches every
// Packages behind it and apt fetches .debs in bursts.
const aptPoolIndexRetry = time.Minute

// aptPoolStanza is what a mirrored Packages paragraph says about one pool
// path: the source package OSV keys on, the version it is compared at, the
// size and SHA256 the .deb must have, and the codename whose index listed it.
// sha256 is "" and size -1 when the paragraph lists none.
type aptPoolStanza struct {
	source   string
	version  string
	sha256   string
	size     int64
	codename string
}

// sizeMatches reports whether n bytes is the length the paragraph lists. A
// paragraph with no Size field, read as -1, constrains nothing.
func (st aptPoolStanza) sizeMatches(n int64) bool {
	return st.size < 0 || n == st.size
}

// aptPoolConflict is a pool path two codenames of one archive list with
// different SHA256 values. One pool namespace holds one file per path, so the
// index cannot say which build a client asking for it expects.
type aptPoolConflict struct {
	codenames [2]string
	digests   [2]string
}

// aptPoolIndex maps every Filename the mirrored codenames' Packages publish,
// as the object key of the archive the codename belongs to, to its paragraph,
// as read at one moment.
//
// Keyed by object key rather than pool path because two archives publish
// different builds at one path (issue #336), and each archive's paragraph is
// the authority for its own.
//
// shadow holds the paragraphs of later codenames at a key byKey already
// holds, so two codenames disagreeing about one path are both seen, and
// archives the archive each codename was indexed under.
type aptPoolIndex struct {
	ident     string
	byKey     map[string]aptPoolStanza
	shadow    map[string][]aptPoolStanza
	conflicts map[string]aptPoolConflict
	archives  map[string]string
	// indexed holds each codename/component/arch whose Packages this index,
	// or one it carried from, read a body for. A 404 for one of them is a
	// failed read rather than an architecture the root does not serve.
	indexed map[string]bool
	// owners is, per triple in indexed, the configured suite whose Packages it
	// is. The triple's spelling cannot say: a qualified suite stable/noble
	// writes triples that begin with the bare suite stable's prefix.
	owners map[string]string
	// acquired is, per triple in indexed, when upstream last confirmed the
	// Packages this index or one it carried from parsed for it: the read of
	// it, or a later upstream Release publishing its digest. at is when
	// the build ran, which says nothing about how old its documents were.
	acquired map[string]time.Time
	// documents is, per triple in indexed, the paragraphs of that one
	// Packages by key. A rebuild that cannot read a codename weighs each
	// triple's document against the one served for the same triple alone:
	// a newer read of arm64 says nothing about amd64.
	documents map[string]map[string]aptPoolStanza
	// digests is, per triple in documents, the SHA256 the Release listed for
	// the Packages its document was parsed from whole. A rebuild whose
	// Release lists the same one keeps the document rather than reading the
	// file again, whichever compression of it the Release lists that digest
	// under. A broken document has none, and neither does one merged from two
	// files.
	digests map[string]string
	failed  []string
	at      time.Time
	ttl     time.Duration
}

// aptPoolDocument is the paragraphs of one Packages, for one triple, and when
// upstream last confirmed it, as acquired records. broken marks a document whose parse stopped
// partway, which holds only the paragraphs before the break.
type aptPoolDocument struct {
	triple  string
	stanzas map[string]aptPoolStanza
	at      time.Time
	broken  bool
	// sha256 is the Release's digest for the file stanzas came from, "" when
	// unknown.
	sha256 string
	// parseErr is why a broken document stopped.
	parseErr error
}

// supersedes reports whether d should answer for its triple in place of held.
// A whole document outranks a broken one, since the paths past the break
// would otherwise lose the paragraph the whole one gives them; between two of
// the same kind the later upstream read wins, and a tie keeps held.
func (d aptPoolDocument) supersedes(held aptPoolDocument) bool {
	if d.broken != held.broken {
		return !d.broken
	}
	return d.at.After(held.at)
}

// read records one Packages of codename's triple read from upstream at at and
// returns the add that files its paragraphs both in the document and in the
// index.
func (idx *aptPoolIndex) read(codename, triple string, at time.Time) func(key string, st aptPoolStanza) {
	idx.acquire(codename, triple, at)
	doc := idx.documents[triple]
	if doc == nil {
		doc = map[string]aptPoolStanza{}
		idx.documents[triple] = doc
	}
	return func(key string, st aptPoolStanza) {
		if _, seen := doc[key]; !seen {
			doc[key] = st
		}
		idx.add(key, st)
	}
}

// documentsOf is every document idx holds for codename, by triple, when idx
// indexed codename under archive.
func (idx *aptPoolIndex) documentsOf(codename, archive string) map[string]aptPoolDocument {
	docs := map[string]aptPoolDocument{}
	if idx == nil || idx.archives[codename] != archive {
		return docs
	}
	for triple := range idx.indexed {
		if idx.owners[triple] == codename {
			docs[triple] = aptPoolDocument{triple: triple, stanzas: idx.documents[triple], at: idx.acquired[triple], sha256: idx.digests[triple]}
		}
	}
	return docs
}

// carryDocuments adds codename's docs, newest upstream read first, so that
// where two triples of one codename name a path, add keeps the paragraph of
// the one read more recently.
func (idx *aptPoolIndex) carryDocuments(codename string, docs map[string]aptPoolDocument) {
	ordered := make([]aptPoolDocument, 0, len(docs))
	for _, d := range docs {
		ordered = append(ordered, d)
	}
	sort.Slice(ordered, func(i, j int) bool {
		if !ordered[i].at.Equal(ordered[j].at) {
			return ordered[i].at.After(ordered[j].at)
		}
		return ordered[i].triple < ordered[j].triple
	})
	for _, d := range ordered {
		// The document is shared with the index it came from rather than
		// copied: neither index writes to it once built, and a copy per
		// rebuild is the old index and a whole new one live at once.
		if idx.documents[d.triple] == nil {
			idx.acquire(codename, d.triple, d.at)
			idx.documents[d.triple] = d.stanzas
			for k, st := range d.stanzas {
				idx.add(k, st)
			}
			if d.sha256 != "" && !d.broken {
				idx.digests[d.triple] = d.sha256
			}
		} else {
			idx.documents[d.triple] = maps.Clone(idx.documents[d.triple])
			add := idx.read(codename, d.triple, d.at)
			for k, st := range d.stanzas {
				add(k, st)
			}
			delete(idx.digests, d.triple)
		}
	}
}

// reusable is prev's document for codename's triple when the Release in hand
// lists the digest prev parsed it from, so a rebuild keeps it without
// fetching or parsing that Packages again.
func (prev *aptPoolIndex) reusable(codename, archive, triple, digest string) (aptPoolDocument, bool) {
	if prev == nil || digest == "" || prev.archives[codename] != archive || prev.owners[triple] != codename ||
		prev.digests[triple] != digest || prev.documents[triple] == nil {
		return aptPoolDocument{}, false
	}
	return aptPoolDocument{triple: triple, stanzas: prev.documents[triple], at: prev.acquired[triple], sha256: digest}, true
}

// paragraphs is how many paragraphs idx's documents hold between them.
func (idx *aptPoolIndex) paragraphs() int {
	n := 0
	for _, doc := range idx.documents {
		n += len(doc)
	}
	return n
}

// acquire records that the Packages of codename's triple read from upstream at
// at went into idx.
func (idx *aptPoolIndex) acquire(codename, triple string, at time.Time) {
	if idx.owners == nil {
		idx.owners = map[string]string{}
	}
	idx.indexed[triple] = true
	idx.owners[triple] = codename
	if at.After(idx.acquired[triple]) {
		idx.acquired[triple] = at
	}
}

// acquiredFor is when the newest Packages idx parsed for codename was read
// from upstream, zero when it parsed none.
func (idx *aptPoolIndex) acquiredFor(codename string) time.Time {
	var newest time.Time
	for triple, at := range idx.acquired {
		if idx.owners[triple] == codename && at.After(newest) {
			newest = at
		}
	}
	return newest
}

// add records one codename's paragraph for key. A path two codenames of one
// archive both publish keeps the first in byKey: the pool is one namespace, so
// agreeing paragraphs describe one file, and disagreeing ones are recorded as
// a conflict.
func (idx *aptPoolIndex) add(key string, st aptPoolStanza) {
	prev, seen := idx.byKey[key]
	if !seen {
		idx.byKey[key] = st
		return
	}
	if prev.codename == st.codename || slices.ContainsFunc(idx.shadow[key], func(o aptPoolStanza) bool { return o.codename == st.codename }) {
		return
	}
	idx.shadow[key] = append(idx.shadow[key], st)
	if _, already := idx.conflicts[key]; !already && prev.sha256 != "" && st.sha256 != "" && prev.sha256 != st.sha256 {
		idx.conflicts[key] = aptPoolConflict{codenames: [2]string{prev.codename, st.codename}, digests: [2]string{prev.sha256, st.sha256}}
	}
}

// aptPoolIndexCache holds the pool index of one apt archive. Every build of
// it, a first one, one for a new configuration or a rebuild of one that has
// only aged, holds build, so two never read that archive's codenames at once;
// mu guards idx and rebuilding alone and is never held across a build, so
// lookups answered from a held index never wait on one. rebuilding is set
// while a background rebuild is queued or running.
type aptPoolIndexCache struct {
	build      sync.Mutex
	mu         sync.Mutex
	idx        *aptPoolIndex
	rebuilding chan struct{}
}

// aptPoolIndexes holds one aptPoolIndexCache per apt archive. A .deb waits
// only on its own archive's build: one index across archives made a Debian
// .deb wait while every Ubuntu suite was read, and one Ubuntu suite failing
// its digest check held up both (#430). Two archives can build at once; the
// codenames of one never do.
type aptPoolIndexes struct {
	mu        sync.Mutex
	byArchive map[string]*aptPoolIndexCache
}

// cache is archive's index cache, created empty on first use.
func (p *aptPoolIndexes) cache(archive string) *aptPoolIndexCache {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.byArchive == nil {
		p.byArchive = map[string]*aptPoolIndexCache{}
	}
	c := p.byArchive[archive]
	if c == nil {
		c = &aptPoolIndexCache{}
		p.byArchive[archive] = c
	}
	return c
}

// aptPoolIndexIdent names the configuration an index was built for: which
// codenames are mirrored and the archive each belongs to. An index built
// under another one is rebuilt rather than read.
func (s *Server) aptPoolIndexIdent(codenames []string) string {
	parts := make([]string, len(codenames), len(codenames)+1)
	for i, c := range codenames {
		parts[i] = c + "=" + s.cfg.AptArchiveOf(c)
	}
	parts = append(parts, "arches="+strings.Join(s.cfg.AptIndexArchitectures(), ","))
	return strings.Join(parts, " ")
}

// aptIndexesArch reports whether the pool index reads arch's Packages:
// apt_architectures names it, or it is "all", whose paragraphs every
// architecture's client installs.
func (s *Server) aptIndexesArch(arch string) bool {
	return arch == "all" || slices.Contains(s.cfg.AptIndexArchitectures(), arch)
}

// aptPoolIndexNow is archive's current pool index. One built for another
// configuration, or none, is built first and the request waits for it, which
// warmAptPoolIndexes leaves only to a request arriving while bodega starts.
// One that has only passed its TTL keeps answering while one rebuild replaces
// it in the background.
func (s *Server) aptPoolIndexNow(ctx context.Context, archive string) *aptPoolIndex {
	idx, _ := s.aptPoolIndexWaited(ctx, archive)
	return idx
}

// aptPoolIndexWaited is aptPoolIndexNow, and whether the caller waited on a
// build to get it.
func (s *Server) aptPoolIndexWaited(ctx context.Context, archive string) (*aptPoolIndex, bool) {
	codenames := s.aptArchiveCodenames(archive)
	ident := s.aptPoolIndexIdent(codenames)
	c := s.aptPoolIdx.cache(archive)
	c.mu.Lock()
	idx := c.idx
	if idx == nil || idx.ident != ident {
		c.mu.Unlock()
		// Detached from the request: a client hanging up mid-build would
		// otherwise leave a failed index every other fetch is answered from.
		return s.buildAptPoolIndexFor(context.WithoutCancel(ctx), archive, codenames, ident), true
	}
	if time.Since(idx.at) < idx.ttl || c.rebuilding != nil {
		c.mu.Unlock()
		return idx, false
	}
	done := make(chan struct{})
	c.rebuilding = done
	c.mu.Unlock()
	go func() {
		defer close(done)
		c.build.Lock()
		defer c.build.Unlock()
		c.mu.Lock()
		current := c.idx
		c.mu.Unlock()
		// A build for a new configuration that ran while this one queued
		// replaced the index it was started for.
		if current == idx {
			next := s.buildAptPoolIndexFrom(context.WithoutCancel(ctx), codenames, idx)
			c.mu.Lock()
			if c.idx == idx {
				c.idx = next
			}
			c.mu.Unlock()
		}
		c.mu.Lock()
		c.rebuilding = nil
		c.mu.Unlock()
	}()
	return idx, false
}

// restartWriteDeadline gives a response the server's whole WriteTimeout from
// now. A request that waited on a pool index build spent its deadline on a
// wait the build bounds, not the client: a cold build of a large mirror runs
// past WriteTimeout, and the answer was then written to a closed connection.
func (s *Server) restartWriteDeadline(w http.ResponseWriter, r *http.Request) {
	srv, _ := r.Context().Value(http.ServerContextKey).(*http.Server)
	if srv == nil || srv.WriteTimeout <= 0 {
		return
	}
	if err := http.NewResponseController(w).SetWriteDeadline(time.Now().Add(srv.WriteTimeout)); err != nil {
		s.logger.Warn("could not restart the write deadline after the apt pool index build; a build longer than the write timeout leaves this client no answer",
			"path", r.URL.Path, "error", err)
	}
}

// buildAptPoolIndexFor builds archive's index for ident once any build of it
// in flight has finished, and returns it. A burst of requests arriving with no
// index for ident queues on the build lock and takes the index the first of
// them, or warmAptPoolIndexes, built rather than reading the archive again.
// An index built under a context canceled meanwhile, a server stopping, is
// returned and not kept.
func (s *Server) buildAptPoolIndexFor(ctx context.Context, archive string, codenames []string, ident string) *aptPoolIndex {
	c := s.aptPoolIdx.cache(archive)
	c.build.Lock()
	defer c.build.Unlock()
	c.mu.Lock()
	prev := c.idx
	c.mu.Unlock()
	if prev != nil && prev.ident == ident {
		return prev
	}
	idx := s.buildAptPoolIndexFrom(ctx, codenames, prev)
	if ctx.Err() == nil {
		c.mu.Lock()
		c.idx = idx
		c.mu.Unlock()
	}
	return idx
}

// warmAptPoolIndexes builds each apt archive's pool index once bodega's first
// rebuild has read the mirrored upstreams, one archive after another, so a
// pool request waits only when it arrives during its own archive's build
// rather than for the first .deb to start one (#430). A running server never
// rereads its configuration, so this is the only cold build a server makes;
// an archive a request reaches first is built by that request and skipped
// here.
func (s *Server) warmAptPoolIndexes(ctx context.Context) {
	var archives []string
	for _, c := range s.cfg.MirroredAptCodenames() {
		archives = append(archives, s.cfg.AptArchiveOf(c))
	}
	slices.Sort(archives)
	for _, archive := range slices.Compact(archives) {
		if ctx.Err() != nil {
			return
		}
		start := time.Now()
		codenames := s.aptArchiveCodenames(archive)
		idx := s.buildAptPoolIndexFor(ctx, archive, codenames, s.aptPoolIndexIdent(codenames))
		if ctx.Err() != nil {
			return
		}
		s.logger.Info("apt pool index ready", "archive", aptArchiveLabel(archive), "codenames", strings.Join(codenames, " "),
			"paragraphs", len(idx.byKey), "elapsed", time.Since(start).Round(time.Millisecond))
	}
}

// aptMirrorStanzas is every mirrored paragraph of key's archive naming its
// pool path with the digest the first one lists, that first, or why there is
// none. A path no paragraph names is not answered from its filename instead,
// for the epoch reason aptMirrorOSV gives: the caller records it unchecked.
// Paragraphs listing another digest are a conflict, which the pool refuses
// before any gate asks.
func (s *Server) aptMirrorStanzas(ctx context.Context, key string) ([]aptPoolStanza, string) {
	archive, poolPath, _ := manifest.SplitAptKey(key)
	idx := s.aptPoolIndexNow(ctx, archive)
	if st, ok := idx.byKey[key]; ok {
		out := []aptPoolStanza{st}
		for _, other := range idx.shadow[key] {
			if other.sha256 == st.sha256 {
				out = append(out, other)
			}
		}
		return out, ""
	}
	why := fmt.Sprintf("no Packages paragraph of mirrored %s, as read at %s, has Filename %s, and the filename's version carries no epoch to compare",
		strings.Join(s.aptArchiveCodenames(archive), " "), idx.at.UTC().Format(time.RFC3339), poolPath)
	if len(idx.failed) > 0 {
		why += "; unreadable: " + strings.Join(idx.failed, "; ")
	}
	return nil, why
}

// aptPoolParagraph is paragraph in the current pool index.
func (s *Server) aptPoolParagraph(ctx context.Context, key string) (*aptPoolStanza, *aptPoolConflict) {
	archive, _, _ := manifest.SplitAptKey(key)
	return s.aptPoolIndexNow(ctx, archive).paragraph(key)
}

// paragraph is what the index says about one pool object: the paragraph
// naming it, the conflict that keeps any paragraph from answering for it, or
// neither when no paragraph of its archive names it.
func (idx *aptPoolIndex) paragraph(key string) (*aptPoolStanza, *aptPoolConflict) {
	if c, ok := idx.conflicts[key]; ok {
		return nil, &c
	}
	if st, ok := idx.byKey[key]; ok && st.sha256 != "" {
		return &st, nil
	}
	return nil, nil
}

// buildAptPoolIndex reads every mirrored codename's Packages through the same
// cached fetch the filtered codenames use, so it shares their metadata_ttl and
// their allow-list check.
func (s *Server) buildAptPoolIndex(ctx context.Context, codenames []string) *aptPoolIndex {
	return s.buildAptPoolIndexFrom(ctx, codenames, nil)
}

// buildAptPoolIndexFrom is buildAptPoolIndex with the index it replaces. A
// codename this build cannot read keeps the paragraphs prev read for it, and
// those of the Packages files clients were served for it: a failed read does
// not make a path unnamed, and treating it as unnamed would pin whatever build
// the probe reached first.
func (s *Server) buildAptPoolIndexFrom(ctx context.Context, codenames []string, prev *aptPoolIndex) *aptPoolIndex {
	idx := &aptPoolIndex{ident: s.aptPoolIndexIdent(codenames), byKey: map[string]aptPoolStanza{},
		shadow: map[string][]aptPoolStanza{}, conflicts: map[string]aptPoolConflict{}, archives: map[string]string{},
		indexed: map[string]bool{}, owners: map[string]string{}, acquired: map[string]time.Time{}, documents: map[string]map[string]aptPoolStanza{},
		digests: map[string]string{}, at: time.Now(), ttl: s.cache.MetadataTTL}
	if idx.ttl <= 0 {
		idx.ttl = aptRouteTTL
	}
	var skipped []string
	for _, c := range codenames {
		archive := s.cfg.AptArchiveOf(c)
		idx.archives[c] = archive
		current, unread, err := s.indexAptPool(ctx, c, prev)
		if len(unread) > 0 {
			skipped = append(skipped, c+": "+strings.Join(unread, " "))
		}
		if err != nil {
			idx.failed = append(idx.failed, err.Error())
		}
		idx.carryDocuments(c, s.aptServed.choose(prev, c, archive, current, err == nil))
		if err == nil {
			s.aptServed.forget(c, idx)
		}
	}
	if len(idx.failed) > 0 {
		idx.ttl = min(idx.ttl, aptPoolIndexRetry)
		s.logger.Warn("bodega could not read every mirrored apt index, so the .debs those indexes name are judged by the last read of them that succeeded, or probed and pinned on first fetch where none has, until it reads them",
			"failed", strings.Join(idx.failed, "; "), "retry", idx.ttl)
	}
	if len(skipped) > 0 {
		s.logger.Warn("mirrored apt Releases declare architectures apt_architectures leaves out, so the pool index does not read their Packages: a host of one of them still installs, with each .deb it fetches probed and pinned on first fetch rather than checked against the paragraph naming it. Add the architecture to apt_architectures to check its .debs",
			"skipped", strings.Join(skipped, "; "), "apt_architectures", strings.Join(s.cfg.AptIndexArchitectures(), " "))
	}
	s.logAptPoolConflicts(idx)
	s.warnAptPoolMemory(idx)
	return idx
}

// aptPoolLiveHeapShare is the share of the memory limit a live heap may
// reach after a build before bodega says the limit is too low. Past it the
// collector runs nearly back to back to stay under the limit, and the server
// spends its CPU there with nothing in the log to say why.
const aptPoolLiveHeapShare = 0.9

// warnAptPoolMemory collects once after a build and logs one Warn when the
// heap still live exceeds aptPoolLiveHeapShare of the memory limit.
func (s *Server) warnAptPoolMemory(idx *aptPoolIndex) {
	limit := s.memory.LimitBytes
	if limit <= 0 {
		return
	}
	runtime.GC()
	var ms runtime.MemStats
	runtime.ReadMemStats(&ms)
	if float64(ms.HeapAlloc) <= aptPoolLiveHeapShare*float64(limit) {
		return
	}
	s.logger.Warn("the heap live after the apt pool index build exceeds 90% of the Go memory limit, so the collector runs near continuously to stay under it; raise memory_limit, or the memory available to bodega, above the live heap (docs/sizing.md)",
		"memory_limit", s.memory.LimitBytes, "source", s.memory.Source, "live_heap", ms.HeapAlloc, "paragraphs", idx.paragraphs())
}

// logAptPoolConflicts writes one ERROR per pair of codenames whose paragraphs
// disagree about paths in one pool, with how many paths, once per build.
func (s *Server) logAptPoolConflicts(idx *aptPoolIndex) {
	if len(idx.conflicts) == 0 {
		return
	}
	pairs := map[[2]string]int{}
	for _, c := range idx.conflicts {
		pairs[c.codenames]++
	}
	keys := make([][2]string, 0, len(pairs))
	for p := range pairs {
		keys = append(keys, p)
	}
	sort.Slice(keys, func(i, j int) bool { return keys[i][0]+" "+keys[i][1] < keys[j][0]+" "+keys[j][1] })
	for _, p := range keys {
		s.logger.Error("two mirrored codenames in one apt archive publish different .debs at the same pool paths, so bodega refuses those paths with 502; declare apt_archives to give each distribution its own pool",
			"codenames", p[0]+" "+p[1], "archive", aptArchiveLabel(s.cfg.AptArchiveOf(p[0])), "paths", pairs[p])
	}
}

// aptArchiveLabel names an archive in a log line or a refusal body.
func aptArchiveLabel(archive string) string {
	if archive == "" {
		return "the default archive"
	}
	return "archive " + archive
}

// indexAptPool reads one codename's Packages and returns each as a document by
// triple, for choose to weigh against the copies prev and the served files
// hold, and the architectures its Release publishes that apt_architectures
// leaves unread. A parse break keeps what came before it as a broken
// document, since each entry is a paragraph that did parse.
//
// Each Packages is parsed as it decompresses, so a build holds no
// decompressed body at all, and a triple whose Release digest is the one prev
// parsed keeps prev's document without being read.
//
// A 404 for a Packages prev read a body for is returned as an error once the
// rest are read, so the caller carries prev's paragraphs: the Release still
// lists that document, and a mirror mid-sync answering 404 for it says
// nothing about whether the paths it named are still published.
func (s *Server) indexAptPool(ctx context.Context, codename string, prev *aptPoolIndex) (map[string]aptPoolDocument, []string, error) {
	docs := map[string]aptPoolDocument{}
	release, confirmed, err := s.aptUpstreamReleaseConfirmed(ctx, codename)
	if err != nil {
		return docs, nil, fmt.Errorf("read the Release for %s: %w", codename, err)
	}
	layout, err := s.aptUpstreamComponents(codename, release)
	if err != nil {
		return docs, nil, err
	}
	archive := s.cfg.AptArchiveOf(codename)
	skipped := s.aptSkippedArches(layout)
	digests := aptReleaseDigests(release)
	var vanished []string
	for _, comp := range layout {
		for _, arch := range comp.arches {
			if !s.aptIndexesArch(arch) {
				continue
			}
			triple := codename + "/" + comp.name + "/" + arch
			digest := digests[comp.index[arch]]
			rest, held := comp.index[arch], digest
			if prev != nil && prev.digests[triple] != digest {
				if listed := aptListedCompression(digests, rest, prev.digests[triple]); listed != "" {
					rest, held = listed, prev.digests[triple]
				}
			}
			if doc, ok := prev.reusable(codename, archive, triple, held); ok {
				// The Release just read publishes this document's digest,
				// which is upstream confirming it as surely as a read.
				if confirmed.After(doc.at) {
					doc.at = confirmed
				}
				docs[triple] = doc
				s.retryAptPoolObservation(ctx, codename, archive, rest, doc)
				continue
			}
			doc, notPublished, err := s.aptPoolRead(ctx, codename, archive, comp, arch, release)
			if err != nil {
				return docs, skipped, err
			}
			if notPublished {
				if (prev != nil && prev.indexed[triple]) || s.aptServed.indexed(codename, archive, triple) {
					vanished = append(vanished, triple)
				}
				continue
			}
			doc.triple, doc.sha256 = triple, digest
			docs[triple] = doc
			if doc.broken {
				return docs, skipped, fmt.Errorf("parse the Packages for %s/%s/%s: %w", codename, comp.name, arch, doc.parseErr)
			}
		}
	}
	if len(vanished) > 0 {
		return docs, skipped, fmt.Errorf("the Release lists the Packages for %s, which bodega read before, but upstream answered 404 for it", strings.Join(vanished, " "))
	}
	return docs, skipped, nil
}

// aptListedCompression is the compression of the Packages at rest whose
// digest release lists as sum, "" when none is. The pool reads the .gz while
// apt clients fetch the .xz, so a document kept from a client's read carries
// the digest of a sibling of the file the pool would fetch, which describes
// the same paragraphs.
func aptListedCompression(digests map[string]string, rest, sum string) string {
	if sum == "" {
		return ""
	}
	base := rest
	for _, ext := range aptPackagesCompressions {
		if ext != "" && strings.HasSuffix(rest, ext) {
			base = strings.TrimSuffix(rest, ext)
			break
		}
	}
	for _, ext := range aptPackagesCompressions {
		if digests[base+ext] == sum {
			return base + ext
		}
	}
	return ""
}

// retryAptPoolObservation records the versions a reused document lists when
// the audit database holds no record of the Packages it was parsed from. The
// read that parsed it tried to record them, and that write is best effort: a
// rebuild that reuses the document reads no bytes the observer could retry
// from, so without this a version the failed write missed stays undated, and
// unchecked by the age gate, until the archive republishes that file. The
// document's own paragraphs are the membership, so the retry fetches and
// parses nothing.
func (s *Server) retryAptPoolObservation(ctx context.Context, codename, archive, rest string, doc aptPoolDocument) {
	if s.auditDB == nil {
		return
	}
	if seen, err := s.auditDB.AptIndexObserved(ctx, codename, doc.sha256); err == nil && seen {
		return
	}
	prefix := manifest.AptArchiveKey(archive, "")
	entries := make([]audit.AptIndexEntry, 0, len(doc.stanzas))
	for key, st := range doc.stanzas {
		entries = append(entries, audit.AptIndexEntry{Filename: strings.TrimPrefix(key, prefix), Source: st.source, Version: st.version})
	}
	_ = s.recordAptIndexEntries(ctx, codename, rest, doc.sha256, entries)
}

// aptPoolRead fetches one Packages of codename, checks it against release,
// and parses it as it decompresses. notPublished is a 404, the archive saying
// it carries no such architecture. A body that fails to decompress, or that
// runs past maxUpstreamBody, returns the error with none of its paragraphs;
// one that fails to parse returns a broken document of the paragraphs before
// the break.
func (s *Server) aptPoolRead(ctx context.Context, codename, archive string, comp aptUpstreamComponent, arch string, release map[string]string) (doc aptPoolDocument, notPublished bool, err error) {
	rest := comp.index[arch]
	up, err := s.aptUpstreamPackagesDoc(ctx, codename, rest, arch, release)
	if errors.Is(err, errUpstreamNotFound) {
		s.logger.Info("an apt base declares an architecture this archive does not serve, so filtered codenames over it carry the rest; the arch is served from another host (ports.ubuntu.com for Ubuntu's non-x86 ports) and reaching it needs its own apt_upstreams entry",
			"base", codename, "component", comp.name, "arch", arch)
		return aptPoolDocument{}, true, nil
	}
	if err == nil {
		var r *aptIndexReader
		if r, err = aptDecompressStream(codename, rest, up.body); err == nil {
			doc = aptPoolDocument{stanzas: map[string]aptPoolStanza{}, at: up.confirmed}
			doc.parseErr = aptPoolStanzas(r, archive, codename, func(key string, st aptPoolStanza) {
				if _, seen := doc.stanzas[key]; !seen {
					doc.stanzas[key] = st
				}
			})
			err = r.drain()
			doc.broken = doc.parseErr != nil
		}
	}
	if err != nil {
		return aptPoolDocument{}, false, fmt.Errorf("read the upstream Packages for %s/%s/%s: %w", codename, comp.name, arch, err)
	}
	return doc, false, nil
}

// aptSkippedArches is every architecture layout publishes that
// apt_architectures leaves out, sorted. It comes from the Release alone, before
// any Packages is fetched, so a build that fails reading one still reports
// what configuration excluded.
func (s *Server) aptSkippedArches(layout []aptUpstreamComponent) []string {
	var skipped []string
	for _, comp := range layout {
		for _, arch := range comp.arches {
			if !s.aptIndexesArch(arch) && !slices.Contains(skipped, arch) {
				skipped = append(skipped, arch)
			}
		}
	}
	sort.Strings(skipped)
	return skipped
}

// aptPoolStanzas hands add each paragraph of one decompressed Packages file of
// codename that names a Filename, keyed as an object of archive. A parse break
// returns the error after the paragraphs before it.
//
// Every field is cloned so a stanza owns its strings: the index outlives the
// body by a metadata_ttl, and a stanza holding a substring of whatever the
// parser handed it would keep that whole allocation alive with it.
func aptPoolStanzas(body io.Reader, archive, codename string, add func(key string, st aptPoolStanza)) error {
	return deb822.ParseStreamRaw(body, func(_ []byte, fields map[string]string) error {
		filename := strings.TrimSpace(fields["Filename"])
		if filename == "" {
			return nil
		}
		size, err := strconv.ParseInt(strings.TrimSpace(fields["Size"]), 10, 64)
		if err != nil {
			size = -1
		}
		add(manifest.AptArchiveKey(archive, filename), aptPoolStanza{source: strings.Clone(deb822.SourceName(fields)),
			version: strings.Clone(aptSourceVersion(fields)), sha256: strings.Clone(strings.ToLower(strings.TrimSpace(fields["SHA256"]))),
			size: size, codename: codename})
		return nil
	})
}

// aptServedIndexes is what each listed Packages file a client was served
// said, per codename and component/arch, for the pool index to fall back on.
//
// apt reads Release and Packages before it asks for a single .deb, and from
// then on it expects the builds those paragraphs list. The pool index reads
// the archive on its own schedule, so the first pool request after
// `apt update` can be the first build, and that build can fail; without this
// the paths apt was just told about would be judged as named by nothing.
//
// It has its own lock because the client read that fills it can run while the
// pool index builds, and the builder's lock is held across that build.
type aptServedIndexes struct {
	mu         sync.Mutex
	byCodename map[string]*aptServedCodename
}

// aptServedReleases is how many served Releases of one codename a Packages
// file is checked against: the newest, and the one before it, which a client
// that read its Release just ahead of an archive update still fetches against.
const aptServedReleases = 2

// aptServedCodename is one codename's served paragraphs: the archive they
// were keyed under, per triple (codename/component/arch) the paragraphs of the
// newest file served for it, and the Packages paths the newest served
// Releases list, by SHA256.
type aptServedCodename struct {
	archive  string
	triples  map[string]aptServedTriple
	releases []map[string]string
}

// aptServedTriple is the paragraphs of one served Packages file, the SHA256
// of that file, which a served Release listed, and when bodega read it from
// upstream. A file a client was served from the cache has a zero time:
// bodega learned nothing new about upstream by delivering it, so it ranks
// below every read that did.
type aptServedTriple struct {
	stanzas map[string]aptPoolStanza
	sha256  string
	at      time.Time
}

// entry is codename's record under archive, created or reset as needed. The
// caller holds mu.
func (sv *aptServedIndexes) entry(codename, archive string) *aptServedCodename {
	if sv.byCodename == nil {
		sv.byCodename = map[string]*aptServedCodename{}
	}
	c := sv.byCodename[codename]
	if c == nil || c.archive != archive {
		c = &aptServedCodename{archive: archive, triples: map[string]aptServedTriple{}}
		sv.byCodename[codename] = c
	}
	return c
}

// recordRelease keeps the Packages paths a Release served for codename lists,
// by SHA256.
func (sv *aptServedIndexes) recordRelease(codename, archive string, byDigest map[string]string) {
	sv.mu.Lock()
	defer sv.mu.Unlock()
	c := sv.entry(codename, archive)
	c.releases = append(c.releases, byDigest)
	if len(c.releases) > aptServedReleases {
		c.releases = slices.Clone(c.releases[len(c.releases)-aptServedReleases:])
	}
}

// releasePath is the Packages path a served Release of codename lists with
// SHA256 sum, newest first, or "" when none does.
func (sv *aptServedIndexes) releasePath(codename, archive, sum string) string {
	sv.mu.Lock()
	defer sv.mu.Unlock()
	c := sv.byCodename[codename]
	if c == nil || c.archive != archive {
		return ""
	}
	for i := len(c.releases) - 1; i >= 0; i-- {
		if rel := c.releases[i][sum]; rel != "" {
			return rel
		}
	}
	return ""
}

// record keeps stanzas, parsed whole from the file whose SHA256 is sum, as
// what triple of codename says, unless a file read from upstream after at
// already does.
func (sv *aptServedIndexes) record(codename, archive, triple string, stanzas map[string]aptPoolStanza, sum string, at time.Time) {
	sv.mu.Lock()
	defer sv.mu.Unlock()
	c := sv.entry(codename, archive)
	if held, ok := c.triples[triple]; ok && at.Before(held.at) {
		return
	}
	c.triples[triple] = aptServedTriple{stanzas: stanzas, sha256: sum, at: at}
}

// indexed reports whether a file served for triple of codename, under
// archive, named its paragraphs.
func (sv *aptServedIndexes) indexed(codename, archive, triple string) bool {
	sv.mu.Lock()
	defer sv.mu.Unlock()
	c := sv.byCodename[codename]
	if c == nil || c.archive != archive {
		return false
	}
	_, ok := c.triples[triple]
	return ok
}

// forget drops the paragraphs served for codename that idx, a build that read
// every index of codename, superseded: a triple read from upstream before idx
// read it, or before the newest file idx read for codename where idx read no
// file for that triple. The served Releases stay, since a client may still
// fetch a Packages file one of them lists.
func (sv *aptServedIndexes) forget(codename string, idx *aptPoolIndex) {
	sv.mu.Lock()
	defer sv.mu.Unlock()
	c := sv.byCodename[codename]
	if c == nil {
		return
	}
	newest := idx.acquiredFor(codename)
	for triple, t := range c.triples {
		read, ok := idx.acquired[triple]
		if !ok {
			read = newest
		}
		if t.at.Before(read) {
			delete(c.triples, triple)
		}
	}
}

// choose is, per triple of codename, the one Packages document the pool index
// takes its paragraphs from, out of three copies: current, what this build
// read (a cache hit included), prev's, and the newest file served to a
// client. The copy upstream confirmed last wins whole, with its own
// paragraphs and its own time, because a cached copy is not a newer
// observation however recently it was delivered: a pool read replaying an
// older cache entry cannot displace what prev or a client's read found, and
// one triple's fresh read lends no standing to another's replay.
//
// complete says this build read every Packages its Release lists. Then only
// the triples current holds are kept, since that Release no longer lists the
// rest; after a failed read every copy stays a candidate, because a failure
// says nothing about whether a path is still published.
func (sv *aptServedIndexes) choose(prev *aptPoolIndex, codename, archive string, current map[string]aptPoolDocument, complete bool) map[string]aptPoolDocument {
	sv.mu.Lock()
	defer sv.mu.Unlock()
	chosen := map[string]aptPoolDocument{}
	offer := func(d aptPoolDocument) {
		if _, read := current[d.triple]; complete && !read {
			return
		}
		if held, ok := chosen[d.triple]; !ok || d.supersedes(held) {
			chosen[d.triple] = d
		}
	}
	for _, d := range current {
		offer(d)
	}
	for _, d := range prev.documentsOf(codename, archive) {
		offer(d)
	}
	if c := sv.byCodename[codename]; c != nil && c.archive == archive {
		for triple, t := range c.triples {
			offer(aptPoolDocument{triple: triple, stanzas: t.stanzas, at: t.at, sha256: t.sha256})
		}
	}
	return chosen
}

// retainAptServedIndex keeps what a client was served from a mirrored
// codename's dists/ tree for the pool index to fall back on: the Packages
// digests a Release or InRelease lists, and the paragraphs of a Packages file
// one of those Releases lists, read whole. A Packages file no served Release
// lists, nor a Release the age gate recorded, is not authority and is skipped,
// as is one that does not parse whole, and one of an architecture
// apt_architectures leaves out, which the pool index does not read either.
func (s *Server) retainAptServedIndex(ctx context.Context, codename, rest string, raw []byte, acquired time.Time) {
	archive := s.cfg.AptArchiveOf(codename)
	if rest == "Release" || rest == "InRelease" {
		release, err := deb822.ParseSingle(aptClearsignedBody(raw))
		if err != nil {
			return
		}
		byDigest := map[string]string{}
		for rel, sum := range aptReleaseDigests(release) {
			if _, _, ok := aptPackagesIndexPath(rel); ok && !aptByHash(rel) {
				byDigest[strings.ToLower(sum)] = rel
			}
		}
		s.aptServed.recordRelease(codename, archive, byDigest)
		return
	}
	if _, _, ok := aptPackagesIndexPath(rest); !ok {
		return
	}
	sum := sha256.Sum256(raw)
	digest := hex.EncodeToString(sum[:])
	rel := s.aptServed.releasePath(codename, archive, digest)
	if rel == "" && s.auditDB != nil {
		if snap, listed, err := s.auditDB.LookupAptIndex(context.WithoutCancel(ctx), codename, digest); err == nil && listed {
			rel = snap.Path
		}
	}
	component, arch, ok := aptPackagesIndexPath(rel)
	if !ok || !s.aptIndexesArch(arch) {
		return
	}
	body, err := aptDecompressSniffed(codename, rest, raw)
	if err != nil {
		return
	}
	stanzas := map[string]aptPoolStanza{}
	if err := aptPoolStanzas(bytes.NewReader(body), archive, codename, func(key string, st aptPoolStanza) {
		if _, seen := stanzas[key]; !seen {
			stanzas[key] = st
		}
	}); err != nil {
		s.logger.Warn("a mirrored Packages file served to a client does not parse, so its paragraphs are not kept for the pool index to fall back on",
			"codename", codename, "index", rest, "error", err)
		return
	}
	s.aptServed.record(codename, archive, codename+"/"+component+"/"+arch, stanzas, digest, acquired)
}

// The age gate's record of a mirrored codename is built from observations: a
// dated Release bodega read, and a Packages file bodega read or served, kept
// with the versions it lists under its SHA256, which ties it to the recorded
// Releases that published those exact bytes whichever was recorded first. A
// version's date is the earliest Date: among the recorded Releases whose
// Packages listed it, and the codename's baseline is the earliest Release
// recorded for it, whose versions predate bodega. Every value is a minimum,
// so which reader records first, how fast its client reads, and whether the
// bytes came from cache or by-hash cannot change the result.

// errAptReleaseUndated is a Release with no usable Date:, which dates nothing.
var errAptReleaseUndated = errors.New("the mirrored Release carries no usable Date field")

// recordAptRelease records the Packages files a Release of codename digests,
// once per distinct Release, then reads any index the record left the gate
// needing.
func (s *Server) recordAptRelease(ctx context.Context, codename string, release map[string]string) error {
	ctx = context.WithoutCancel(ctx)
	date, dateErr := aptReleaseDate(release)
	ident := sha256.Sum256([]byte(release["Date"] + "\n" + release["SHA256"]))
	if last, ok := s.aptReleaseRecorded.Load(codename); ok && last.([sha256.Size]byte) == ident {
		if dateErr != nil {
			return errAptReleaseUndated
		}
		return nil
	}
	s.aptReleaseFiles.Store(codename, aptReleaseFilesByDigest(release))
	if dateErr != nil {
		s.logger.Warn("a mirrored Release carries no usable Date:, so the age gate dates nothing from it and the versions only it lists are not evaluated",
			"codename", codename, "error", dateErr)
		s.aptReleaseRecorded.Store(codename, ident)
		return errAptReleaseUndated
	}
	indexes := aptReleaseIndexes(release)
	if err := s.auditDB.RecordAptRelease(ctx, codename, date, indexes); err != nil {
		return err
	}
	if err := s.auditDB.RecordAptReleaseVersion(ctx, codename, date, release["Version"], release["Label"]); err != nil {
		return err
	}
	s.aptReleaseSiblings.Store(codename, aptIndexSiblings(indexes))
	s.aptReleaseRecorded.Store(codename, ident)
	s.readPendingAptIndexes(ctx, codename)
	return nil
}

// aptReleaseIndexes is every binary Packages file a Release digests.
func aptReleaseIndexes(release map[string]string) []audit.AptReleaseIndex {
	var out []audit.AptReleaseIndex
	for rel, sum := range aptReleaseDigests(release) {
		component, arch, ok := aptPackagesIndexPath(rel)
		if !ok || aptByHash(rel) {
			continue
		}
		out = append(out, audit.AptReleaseIndex{Path: rel, Index: component + "/binary-" + arch, SHA256: sum})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Path < out[j].Path })
	return out
}

// aptReleaseFilesByDigest inverts a Release's SHA256 block: each file it
// digests, by its directory and lowercase digest. A digest alone is not a key:
// identical bytes are published under several directories (an empty
// multiverse Packages.xz for every architecture), and each request names the
// one it asked for. Within one directory the lowest path wins, so a name never
// depends on map order.
func aptReleaseFilesByDigest(release map[string]string) map[string]string {
	out := map[string]string{}
	for rel, sum := range aptReleaseDigests(release) {
		if aptByHash(rel) {
			continue
		}
		k := aptReleaseFileKey(path.Dir(rel), sum)
		if have, ok := out[k]; !ok || rel < have {
			out[k] = rel
		}
	}
	return out
}

func aptReleaseFileKey(dir, sum string) string {
	if dir == "." {
		dir = ""
	}
	return dir + "\x00" + strings.ToLower(sum)
}

// aptReleaseFile is the file in dir that the last Release bodega recorded for
// codename, served under archive, digests as sum, or "" when none does.
func (s *Server) aptReleaseFile(archive, codename, dir, sum string) string {
	key, ok := s.cfg.AptSuiteAt(archive, codename)
	if !ok {
		return ""
	}
	// A rewritten codename is served bodega's Release, not the archive's, and
	// the rewritten Packages are digests only that Release names.
	if snap := s.aptSnap.Load(); snap != nil && snap.mirrorRewritten[key] {
		if idx := snap.suites[key]; idx != nil {
			return idx.fileByDigest(dir, sum)
		}
		return ""
	}
	files, ok := s.aptReleaseFiles.Load(key)
	if !ok {
		return ""
	}
	return files.(map[string]string)[aptReleaseFileKey(dir, sum)]
}

// aptIndexSiblings maps each Packages digest one Release publishes to the
// digests it publishes for the same index's other compressions.
func aptIndexSiblings(indexes []audit.AptReleaseIndex) map[string][]string {
	byIndex := map[string][]string{}
	for _, ix := range indexes {
		byIndex[ix.Index] = append(byIndex[ix.Index], ix.SHA256)
	}
	out := map[string][]string{}
	for _, sums := range byIndex {
		for _, sum := range sums {
			for _, other := range sums {
				if other != sum {
					out[sum] = append(out[sum], other)
				}
			}
		}
	}
	return out
}

// observeAptSibling records the Packages file digest of codename from another
// compression of the same index that the last recorded Release publishes
// beside it and bodega has already parsed, and reports whether it did. The
// pool index build reads Packages.gz while apt fetches Packages.xz by hash, so
// without this one index is decompressed, parsed and recorded twice, and the
// client's fetch waits on the second (#431). A digest that Release does not
// publish, or whose siblings bodega has not read, is parsed as before.
func (s *Server) observeAptSibling(ctx context.Context, codename, digest string) bool {
	v, ok := s.aptReleaseSiblings.Load(codename)
	if !ok {
		return false
	}
	for _, sibling := range v.(map[string][]string)[digest] {
		copied, err := s.auditDB.CopyAptIndexMembers(ctx, codename, sibling, digest)
		if err != nil {
			s.logger.Warn("could not record a mirrored apt index from another compression of it bodega already read, so bodega parses this one instead",
				"codename", codename, "sha256", digest, "error", err)
			return false
		}
		if copied {
			return true
		}
	}
	return false
}

// observeAptMirrorDists is the one place a completely read object from a
// mirrored codename's dists/ tree becomes age gate evidence. Both ways bodega
// reads such an object end here: a client's dists request, through the input
// observer, and aptUpstreamFetch, which the pool index, the profile rebuild
// and the hide filter read through. It runs on the raw bytes before any
// caller checks them, so a caller failing a digest match or a parse has
// already left its evidence.
//
// A Release or InRelease is recorded as a Release, and a Packages file, named
// or by hash, is recorded under the SHA256 of the exact bytes with the
// versions it lists. A digest no recorded Release publishes sends bodega to
// the archive's current Release once; when that does not publish it either,
// the versions are kept undated under the digest until a Release publishing
// it is recorded.
func (s *Server) observeAptMirrorDists(ctx context.Context, codename, rest string, raw []byte) {
	if s.auditDB == nil {
		return
	}
	ctx = context.WithoutCancel(ctx)
	if rest == "Release" || rest == "InRelease" {
		release, err := deb822.ParseSingle(aptClearsignedBody(raw))
		if err == nil {
			err = s.recordAptRelease(ctx, codename, release)
		}
		if err != nil && !errors.Is(err, errAptReleaseUndated) {
			s.logger.Warn("could not record a mirrored Release bodega read, so the age gate dates its indexes when it next reads one",
				"codename", codename, "path", rest, "error", err)
		}
		return
	}
	if _, _, ok := aptPackagesIndexPath(rest); !ok {
		return
	}
	sum := sha256.Sum256(raw)
	digest := hex.EncodeToString(sum[:])
	if seen, err := s.auditDB.AptIndexObserved(ctx, codename, digest); err == nil && seen {
		return
	}
	if s.observeAptSibling(ctx, codename, digest) {
		return
	}
	_, listed, err := s.auditDB.LookupAptIndex(ctx, codename, digest)
	if err == nil && !listed {
		var release map[string]string
		if release, err = s.aptUpstreamRelease(ctx, codename); err == nil {
			err = s.recordAptRelease(ctx, codename, release)
		}
		if err == nil {
			_, listed, err = s.auditDB.LookupAptIndex(ctx, codename, digest)
		}
	}
	if err != nil && !errors.Is(err, errAptReleaseUndated) {
		s.logger.Warn("could not tie a mirrored apt index bodega read to a Release, so the age gate dates the versions it lists when a Release publishing it is recorded",
			"codename", codename, "path", rest, "error", err)
	}
	entries, err := aptSniffedIndexEntries(codename, rest, raw)
	if !listed && (err != nil || !aptEntriesNameAVersion(entries)) {
		// apt's pdiffs and a binary-<arch>/Release reach here by hash: no
		// Release lists them as a Packages file and they list no version.
		s.logger.Debug("an object read from a mirrored index directory is no Packages file a Release bodega recorded publishes, so the age gate records nothing from it",
			"codename", codename, "path", rest, "sha256", digest, "error", err)
		return
	}
	if err != nil {
		s.logger.Warn("a mirrored apt index does not parse, so the age gate records nothing from it until a read that does",
			"codename", codename, "index", rest, "error", err)
		return
	}
	_ = s.recordAptIndexEntries(ctx, codename, rest, digest, entries)
}

func aptEntriesNameAVersion(entries []audit.AptIndexEntry) bool {
	for _, e := range entries {
		if e.Source != "" && e.Version != "" {
			return true
		}
	}
	return false
}

// aptDecompressSniffed decompresses one Packages file by its leading bytes,
// because a by-hash path carries no suffix and the Release that would name
// the compression may not be recorded yet.
func aptDecompressSniffed(codename, rest string, raw []byte) ([]byte, error) {
	body, err := aptDecompressIndex(codename, aptSniffCompression(raw), raw)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", rest, err)
	}
	return body, nil
}

// aptSniffedIndexEntries is aptIndexEntries of one Packages file still
// compressed, parsed as it decompresses: the pool index build reaches the
// observer with every Packages it fetches, and holding one decompressed whole
// here is the peak the build's own streaming parse exists to avoid. A body
// that fails to decompress, or runs past maxUpstreamBody, returns that error
// rather than a parse error the parser met first.
func aptSniffedIndexEntries(codename, rest string, raw []byte) ([]audit.AptIndexEntry, error) {
	r, err := aptDecompressStream(codename, aptSniffCompression(raw), raw)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", rest, err)
	}
	entries, parseErr := aptIndexEntriesFrom(r)
	if err := r.drain(); err != nil {
		return nil, fmt.Errorf("%s: %w", rest, err)
	}
	return entries, parseErr
}

// aptSniffCompression names raw's compression by its leading bytes as the
// Release-relative path aptDecompressStream reads it from.
func aptSniffCompression(raw []byte) string {
	switch {
	case bytes.HasPrefix(raw, []byte{0x1f, 0x8b}):
		return "Packages.gz"
	case bytes.HasPrefix(raw, []byte{0xfd, '7', 'z', 'X', 'Z', 0x00}):
		return "Packages.xz"
	}
	return "Packages"
}

// recordAptIndexEntries records the versions one Packages file lists and a
// source version for each pool path, then reads any index the record left the
// gate needing. A failure is logged and costs only those versions' coverage:
// the gate finds no record and leaves them unchecked, and the next read of
// the file tries again, as does the next mirror rewrite that reuses an index
// built from it.
func (s *Server) recordAptIndexEntries(ctx context.Context, codename, label, sum string, entries []audit.AptIndexEntry) error {
	ctx = context.WithoutCancel(ctx)
	if err := s.auditDB.RecordAptIndexMembers(ctx, s.cfg.AptArchiveOf(codename), codename, sum, entries); err != nil {
		s.logger.Warn("could not record which versions a mirrored apt index listed, so the age gate leaves the new ones unchecked until the next read or index rebuild retries",
			"codename", codename, "index", label, "error", err)
		return err
	}
	s.readPendingAptIndexes(ctx, codename)
	return nil
}

// readPendingAptIndexes reads, by hash from the archive, each Packages file
// the audit database says the gate still needs: the baseline's copy of an
// index bodega has read only a later copy of, so a version the archive listed
// when bodega found it is not dated by the later copy. These are bytes bodega
// never read, and the fetch records them as it does any other read. When the
// archive no longer has them, the versions keep the later date bodega gave
// them, which errs toward holding them.
//
// One pass per record: the reads it makes record indexes of their own, and
// those records do not start another pass, which would refetch what this one
// is already walking.
func (s *Server) readPendingAptIndexes(ctx context.Context, codename string) {
	if ctx.Value(aptPendingReadKey{}) != nil {
		return
	}
	pending, err := s.auditDB.PendingAptIndexes(ctx, codename, aptPackagesCompressions)
	if err != nil {
		s.logger.Warn("could not check which mirrored apt indexes the age gate still needs", "codename", codename, "error", err)
		return
	}
	ctx = context.WithValue(ctx, aptPendingReadKey{}, true)
	for _, ix := range pending {
		if _, err := s.aptUpstreamFetch(ctx, codename, path.Dir(ix.Path)+"/by-hash/SHA256/"+ix.SHA256); err != nil {
			s.logger.Info("an older mirrored apt index the age gate needs cannot be read, so the versions it listed keep the later date bodega gave them",
				"codename", codename, "index", ix.Path, "error", err)
		}
	}
}

// aptPendingReadKey marks a context readPendingAptIndexes is reading under.
type aptPendingReadKey struct{}

// aptIndexEntries is the pool Filename and source version of every paragraph
// of one decompressed Packages file.
func aptIndexEntries(body []byte) ([]audit.AptIndexEntry, error) {
	return aptIndexEntriesFrom(bytes.NewReader(body))
}

func aptIndexEntriesFrom(body io.Reader) ([]audit.AptIndexEntry, error) {
	var entries []audit.AptIndexEntry
	err := deb822.ParseStreamRaw(body, func(_ []byte, fields map[string]string) error {
		entries = append(entries, audit.AptIndexEntry{Filename: strings.TrimSpace(fields["Filename"]),
			Source: deb822.SourceName(fields), Version: aptSourceVersion(fields)})
		return nil
	})
	return entries, err
}

// aptClearsignedBody is the signed text of an InRelease, or raw unchanged when
// it is not clearsigned. bodega checks no signature here: the Release is read
// only for the digests and Date: it publishes. The OpenPGP decoder reads the
// armor, because an archive may sign with CRLF line endings and a split on a
// blank LF line returns the armored document instead of the Release.
func aptClearsignedBody(raw []byte) []byte {
	block, _ := clearsign.Decode(raw)
	if block == nil {
		return raw
	}
	return block.Plaintext
}

// aptDistsObserved reports whether the age gate records what a client read of
// dists/<codename>/rest served.
func aptDistsObserved(rest string) bool {
	if rest == "Release" || rest == "InRelease" {
		return true
	}
	_, _, ok := aptPackagesIndexPath(rest)
	return ok
}

// aptPackagesIndexPath is the component and architecture of a dists/ path
// naming a binary Packages index, compressed or by hash.
func aptPackagesIndexPath(rest string) (component, arch string, ok bool) {
	component, tail, ok := strings.Cut(rest, "/binary-")
	if !ok || component == "" {
		return "", "", false
	}
	arch, file, ok := strings.Cut(tail, "/")
	if !ok || arch == "" {
		return "", "", false
	}
	switch {
	case file == "Packages", file == "Packages.gz", file == "Packages.xz", strings.HasPrefix(file, "by-hash/"):
		return strings.TrimPrefix(component, "updates/"), arch, true
	}
	return "", "", false
}

// aptReleaseDate parses a Release's Date:, which Debian and Ubuntu write in
// RFC 1123 form with the zone as UTC or a numeric offset.
func aptReleaseDate(release map[string]string) (time.Time, error) {
	raw := strings.TrimSpace(release["Date"])
	if raw == "" {
		return time.Time{}, errors.New("the Release has no Date: field")
	}
	for _, layout := range []string{time.RFC1123Z, time.RFC1123} {
		if t, err := time.Parse(layout, raw); err == nil {
			return t, nil
		}
	}
	return time.Time{}, fmt.Errorf("the Release Date: %q is not an RFC 1123 time", raw)
}

// aptSourceVersion is the version of the source a paragraph was built from.
// A binNMU's Source: field names it in parentheses because the binary was
// rebuilt under a version of its own, and OSV's ranges are source versions.
func aptSourceVersion(fields map[string]string) string {
	src := fields["Source"]
	if i := strings.IndexByte(src, '('); i > 0 {
		if v, _, ok := strings.Cut(src[i+1:], ")"); ok && strings.TrimSpace(v) != "" {
			return strings.TrimSpace(v)
		}
	}
	return strings.TrimSpace(fields["Version"])
}

// aptMirrorUnchecked is the not-evaluated verdict for a mirrored .deb the gate
// cannot answer for, logged the first time each release produces one.
func (s *Server) aptMirrorUnchecked(release, reason string) policy.Result {
	if _, seen := s.aptOSVUnchecked.LoadOrStore(release, true); !seen {
		s.logger.Warn("mirrored apt is served unchecked by the OSV gate",
			"release", release, "reason", reason)
	}
	return policy.Result{Check: audit.CheckOSV, Action: policy.ActionNotEvaluated, Reason: "not run: " + reason}
}

// aptMirrorHitGate runs the OSV gate on a mirrored .deb served out of the
// cache, and returns false once it has written a refusal.
//
// The miss is gated in versionPolicyGate like every other fill. The hit is
// gated here as well because a mirrored .deb has no manifest entry for
// 'bodega policy osv rescan' to revisit, so a version cached before its
// advisory was published would otherwise be served for as long as the cache
// holds it. A row is written only for a finding: one per cached install would
// bury the decisions the rows exist for.
//
// The age gate is not run here. A version's age only grows, so the fill's
// verdict stands for the bytes it admitted, as an oci blob takes its tag's,
// and a hit costs no index read for it.
func (s *Server) aptMirrorHitGate(w http.ResponseWriter, r *http.Request, key string) bool {
	res, on := s.aptMirrorOSV(r.Context(), key)
	_, poolPath, _ := manifest.SplitAptKey(key)
	if !on || (res.Action != policy.ActionWarn && res.Action != policy.ActionBlock) {
		return true
	}
	name, version := manifest.AptDebIdentity(path.Base(poolPath))
	fill := fillAdmission{typ: manifest.TypeApt, name: name, version: version}
	allow := audit.AdmissionCheck{Check: audit.CheckAllowList, Action: audit.ActionNone, Status: audit.CheckNotEvaluated,
		Detail: "not run: served from the cache, which the allow-list ruled on when it was filled"}
	ctx, cancel := auditContext(r)
	fr := admit.Fetch(ctx, s.auditDB, []policy.VersionChecker{verdict{res}}, fill.typ, fill.name,
		manifest.VersionEntry{Version: version, Mode: manifest.ModeProxy}, allow, admit.Who{Identity: Identity(r)}, "")
	cancel()
	s.recordFillPolicyEvent(r, fill, fr)
	if fr.Block == nil {
		for _, warn := range fr.Warns {
			s.logger.Warn("cached apt fetch served with a policy warning", "package", name,
				"version", version, "check", warn.Check, "reason", warn.Reason)
		}
		return true
	}
	f := admitRefusal(fill.typ, name, admitBlock{check: fr.Block.Check, version: version,
		incident: fr.Incident, details: fr.Block.Details})
	s.logger.Warn("cached apt fetch blocked by policy", "package", name, "version", version,
		"check", fr.Block.Check, "reason", fr.Block.Reason, "incident", f.incident)
	s.queueResult(r, fill.typ, name, version, *fr.Block, f)
	f.write(w, r)
	return false
}

// recordAptPoolHit writes the discovery row alone for a .deb served out of the
// cache; the audit row is its caller's, which owes one whatever discovery is
// set to.
//
// The pool path names no archive — that is why aptRouteCache exists — and a
// cached object is served without resolving one, so the archive has to be
// recovered rather than probed: a HEAD per served .deb would undo the
// short-circuit this sits inside. A fresh route entry answers first; failing
// that, a single configured archive is unambiguous, and failing that, the
// origin recorded when the bytes were fetched names the archive. That last one
// is what a restarted server has for every .deb it cached under several
// archives, Debian's two among them.
//
// With none of the three, the row is skipped. The alternative is a row whose
// pattern hint is not the host, which would split one archive's traffic across
// two buckets in `bodega discover list` — a wrong answer where this is a
// missing one. It resolves itself on the next miss, which repopulates the
// route.
func (s *Server) recordAptPoolHit(r *http.Request, poolPath, key string, obj cachedObject) {
	if s.discovery == nil || s.discoverMode == "" {
		return
	}
	upstream := s.aptPoolHitUpstream(r, poolPath, key, obj)
	if upstream == "" {
		s.logger.Debug("apt pool cache hit not recorded: no archive resolved for this path",
			"pool_path", poolPath)
		return
	}
	name, _ := manifest.AptDebIdentity(path.Base(poolPath))
	s.recordCacheHitDiscovery(r.Context(), r, manifest.TypeApt, upstream, upstream, name, key)
}

// aptPoolHitUpstream names the archive a cached pool object came from, or ""
// when nothing short of a network probe can say. A recorded origin under no
// configured root says nothing about today's archives and is not used.
func (s *Server) aptPoolHitUpstream(r *http.Request, poolPath, key string, obj cachedObject) string {
	if base, fresh := s.aptRoutes.get(key); fresh && base != "" {
		return base + "/" + poolPath
	}
	archive, _, _ := manifest.SplitAptKey(key)
	candidates := s.cfg.AptPoolUpstreamsIn(archive)
	if len(candidates) == 1 {
		return candidates[0] + "/" + poolPath
	}
	if s.auditDB == nil {
		return ""
	}
	if origin := s.cachedOrigin(r, key, obj); origin != "" {
		for _, root := range candidates {
			if strings.HasPrefix(origin, root+"/") {
				return root + "/" + poolPath
			}
		}
	}
	return ""
}

// serveAptMirror runs one mirrored fetch through proxyOrCache, coalescing
// concurrent misses for the same object.
//
// It serves the dists/ tree; pool objects take handleAptMirrorPool's lock,
// which a listed repair shares. Coalescing is skipped on a hit. A fleet
// running apt update at the same minute should make one upstream fetch, but
// concurrent clients reading one cached index must not serialize behind each
// other, which would turn the cache into the bottleneck it exists to remove.
// The waiters re-enter proxyOrCache after the leader returns and find the
// object in storage.
func (s *Server) serveAptMirror(w http.ResponseWriter, r *http.Request, store storage.ObjectStore, key, upstream, pkgName string, immutable bool) {
	if s.aptCached(r.Context(), store, key, immutable) == nil {
		release := s.aptMirror.lock(key)
		defer release()
	}
	// policyCandidate is the upstream URL: apt is a host-scoped type, so the
	// allow-list matches its hostname. proxyOrCache runs that check before
	// fetchUpstream, which is what keeps a refused archive from being
	// contacted at all. The discovery row's name and version are read back off
	// the key by manifest.ParseKey, which parses the same filename this
	// handler did.
	s.proxyOrCache(w, r, store, key, upstream, manifest.TypeApt, upstream, pkgName, immutable, true)
}

// aptResolvePoolUpstream returns the upstream root that has the pool object
// key names, an empty string when none does, and ok=false when it has already
// written the response.
//
// The candidates are the roots of the key's own archive, so a path one
// distribution publishes is never answered by another's build of it. They are
// probed in sorted order and the winner is remembered, so a
// second request for the same .deb goes straight to it. Each candidate clears
// the allow-list before it is contacted: "bodega policy add apt <host>" means
// bodega does not talk to anything else, and a probe that asks first and
// checks the answer later has already made the request the rule forbids.
//
// A refused candidate is skipped rather than fatal. An operator allowing one
// of two configured archives means "use that one", and aborting on whichever
// sorts first would refuse every pool path including the ones the allowed
// archive serves. Only a request where every candidate was refused is a 403,
// and that distinction is what keeps a policy refusal from reading as a
// package that does not exist.
//
// The probe writes no discovery row. proxyOrCache writes one for the fetch
// that follows, and recording here as well would count one client download as
// one row per configured archive.
//
// An archive that could not be asked leaves the answer empty without a 502,
// because this serves a cached object's admission, which has the profile's
// filtered index to fall back on and the cached bytes to serve.
func (s *Server) aptResolvePoolUpstream(w http.ResponseWriter, r *http.Request, key string) (string, bool) {
	archive, _, _ := manifest.SplitAptKey(key)
	base, _, ok := s.aptLocatePoolUpstream(w, r, key, s.cfg.AptPoolUpstreamsIn(archive))
	return base, ok
}

// aptResolvePoolUpstreamAmong is aptResolvePoolUpstream over the candidates
// given, in the order given. A remembered route outside them is not used: it
// was resolved over a wider list before the index narrowed it, and may be the
// other distribution's root. A remembered miss is used only when every
// candidate was among the roots that answered it.
//
// Only an archive that answered 404 or 410 has said a path is absent. A probe
// that errored said nothing, so when one did and no archive had the path the
// client gets 502 and nothing is remembered: an archive slow during a cold
// index build is not an hour of 404s. A client that hung up mid-probe gets
// nothing written, and its abandoned probes are not a verdict either.
func (s *Server) aptResolvePoolUpstreamAmong(w http.ResponseWriter, r *http.Request, key string, candidates []string) (string, bool) {
	base, failed, ok := s.aptLocatePoolUpstream(w, r, key, candidates)
	if !ok || base != "" || len(failed) == 0 {
		return base, ok
	}
	_, poolPath, _ := manifest.SplitAptKey(key)
	s.logger.Error("apt pool path unresolved: an archive could not be asked",
		"pool_path", poolPath, "failed", strings.Join(failed, "; "),
		"archives", strings.Join(candidates, " "))
	http.Error(w, "could not reach an upstream archive to resolve "+poolPath, http.StatusBadGateway)
	return "", false
}

// aptLocatePoolUpstream is the probe behind aptResolvePoolUpstreamAmong. With
// no archive having the path it returns an empty root and, in failed, each
// candidate whose probe errored with its error; a miss is remembered only when
// failed is empty. ok=false means it wrote the response or the client is gone.
func (s *Server) aptLocatePoolUpstream(w http.ResponseWriter, r *http.Request, key string, candidates []string) (string, []string, bool) {
	if rt, fresh := s.aptRoutes.lookup(key); fresh && rt.answers(candidates) {
		return rt.url, nil, true
	}
	_, poolPath, _ := manifest.SplitAptKey(key)

	ctx := r.Context()
	// The verdict alone runs detached, for the reason
	// enforceUpstreamPolicyRecording detaches: a cold rule cache makes it a
	// database read, and a client that hung up would turn the refusal into a
	// 500 with no row. The probe below keeps the request context, so a
	// canceled client still stops the network work it was waiting on.
	verdictCtx, cancel := auditContext(r)
	defer cancel()
	name, version := manifest.AptDebIdentity(path.Base(poolPath))
	var refused, failed []string
	// One refusal, and so one incident, across every candidate row: the
	// client made one request and gets one answer.
	f := allowListRefusal(manifest.TypeApt, "", name, version)
	for _, base := range candidates {
		candidate := base + "/" + poolPath
		if s.policy != nil {
			decision, violation, err := s.upstreamPolicyVerdict(verdictCtx, manifest.TypeApt, candidate)
			if err != nil {
				s.logger.Error("policy check failed", "error", err)
				http.Error(w, "policy check failed", http.StatusInternalServerError)
				return "", nil, false
			}
			if violation {
				// Recorded here rather than left to the fetch, because for
				// this candidate there is no fetch: this is the only place the
				// refusal can be observed. Both rows, because the discovery
				// table answers what the fleet reached for and the audit table
				// answers who was turned away — the same pair
				// enforceUpstreamPolicyRecording writes on the proxy path.
				s.recordDiscovery(ctx, r, manifest.TypeApt, candidate, candidate, name, key, decision)
				s.recordPolicyViolation(r, manifest.TypeApt, candidate, candidate, f.incident)
				refused = append(refused, base)
				continue
			}
		}
		found, err := s.aptProbe(ctx, candidate)
		if err != nil {
			if ctx.Err() != nil {
				s.logger.Debug("apt pool probe abandoned: the client went away",
					"pool_path", poolPath, "upstream", candidate, "error", err)
				return "", nil, false
			}
			s.logger.Warn("apt pool probe failed; trying the next archive",
				"pool_path", poolPath, "upstream", candidate, "error", err)
			failed = append(failed, base+": "+err.Error())
			continue
		}
		if found {
			s.aptRoutes.put(key, base)
			s.logger.Debug("apt pool path resolved", "pool_path", poolPath, "upstream", base)
			return base, nil, true
		}
	}

	// Every configured archive was refused, so the client is being told "no"
	// by policy, not by the archives. Not cached either way: a rule can be
	// widened while the server runs, and a remembered refusal would outlive
	// the change that lifted it.
	if len(refused) == len(candidates) && len(candidates) > 0 {
		s.logger.Warn("apt pool path blocked: every configured archive is off the allow-list",
			"pool_path", poolPath, "archives", strings.Join(refused, " "), "incident", f.incident)
		first := candidates[0] + "/" + poolPath
		s.queueRefusal(r, audit.QueueRefusal{PkgType: manifest.TypeApt, PkgName: name, PkgVersion: version,
			Check: admit.QueueAllowList, Pattern: queuePattern(manifest.TypeApt, first, first, name),
			Detail: f.reason, Incident: f.incident})
		f.write(w, r)
		return "", nil, false
	}

	if len(failed) > 0 {
		return "", failed, true
	}

	// Negative result, remembered. apt retries a failed download, and without
	// this every retry would fan back out across every configured archive.
	s.aptRoutes.put(key, "", candidates...)
	s.logger.Info("apt pool path is in no configured archive",
		"pool_path", poolPath, "package", name, "version", version,
		"archives", strings.Join(candidates, " "))
	return "", nil, true
}

// aptProbe reports whether an archive has a path, using HEAD so resolving one
// .deb does not download it twice.
//
// An archive that refuses the method answers "yes": 405 and 501 say nothing
// about whether the path exists, and treating them as absent would make
// bodega work against Debian and silently fail against a mirror with a
// stricter front end. The GET that follows settles it.
func (s *Server) aptProbe(ctx context.Context, rawURL string) (bool, error) {
	if err := upstreamGuard(rawURL); err != nil {
		return false, err
	}
	ctx, cancel := context.WithTimeout(ctx, aptProbeTimeout)
	defer cancel()

	status, err := aptProbeStatus(ctx, http.MethodHead, rawURL)
	if err != nil {
		return false, err
	}
	// repo.powerdns.com answers HEAD with 403 and serves the same path to a
	// GET, so a 403 to HEAD says nothing about the path. A one-byte GET asks
	// the question again in the form every archive serves.
	if status == http.StatusForbidden {
		if status, err = aptProbeStatus(ctx, http.MethodGet, rawURL); err != nil {
			return false, err
		}
	}

	switch {
	case status == http.StatusMethodNotAllowed, status == http.StatusNotImplemented:
		return true, nil
	case status == http.StatusNotFound, status == http.StatusGone:
		return false, nil
	case status >= 200 && status < 300:
		return true, nil
	}
	return false, fmt.Errorf("probe returned %d", status)
}

// aptProbeStatus sends one probe request and returns the archive's status. A
// GET asks for the first byte alone, so a probe never downloads the package it
// is only locating.
func aptProbeStatus(ctx context.Context, method, rawURL string) (int, error) {
	//nolint:gosec // G704: aptProbe cleared rawURL with upstreamGuard.
	req, err := http.NewRequestWithContext(ctx, method, rawURL, nil)
	if err != nil {
		return 0, err
	}
	req.Header.Set("User-Agent", policy.UserAgent)
	if method == http.MethodGet {
		req.Header.Set("Range", "bytes=0-0")
	}
	//nolint:gosec // G704: see aptProbe; the URL is validated.
	resp, err := upstreamClient.Do(req)
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()
	return resp.StatusCode, nil
}

// aptCached reports whether the object is in storage and still good to serve.
// It mirrors the hit condition inside proxyOrCache rather than replacing it —
// this is the cheap precondition that decides whether to take the coalescing
// lock, and proxyOrCache still makes the real decision.
// aptCached returns what the store reports about a cached object fit to serve,
// or nil when there is none. The metadata comes back rather than a bool because
// the audit row for the served bytes has to name the object it is describing,
// and a second Head to recover it would be a second answer to a question this
// one already asked.
func (s *Server) aptCached(ctx context.Context, store storage.ObjectStore, key string, immutable bool) *storage.ObjectInfo {
	if store == nil {
		return nil
	}
	status, err := store.Head(ctx, key)
	if err != nil || status == nil || !status.Exists {
		return nil
	}
	if !immutable && s.isCacheStale(status) {
		return nil
	}
	return status
}

// aptPoolIsLocal reports whether a manifest entry owns this pool path, which
// makes the bytes bodega's own build rather than anything to fetch.
//
// The guard matters most in the window where the entry exists and its .deb has
// not been uploaded: without it a storage miss on bodega's own pool path would
// fall through to the mirror, cache some archive's artifact under it, and then
// serve those bytes against the SHA256 the manifest recorded at package time.
// The client's own hash check would reject them, and the operator would be
// looking at a package they built.
func (s *Server) aptPoolIsLocal(poolPath string) bool {
	snap := s.aptSnap.Load()
	if snap == nil {
		return false
	}
	_, ok := snap.poolStorage[poolPath]
	return ok
}

// aptDistsImmutable reports whether a path under dists/ names content-
// addressed bytes.
//
// by-hash entries are keyed by their own digest, so they never change and are
// cached forever. Everything else under dists/ — InRelease, Release,
// Release.gpg, Packages, Sources, Translation-*, Contents-* — is republished in
// place and is refetched after metadata_ttl. Getting this backwards in either
// direction is expensive: an immutable index is a suite frozen at whatever it
// said the first time, and a mutable by-hash entry is every .deb re-downloaded
// on every install.
func aptDistsImmutable(rest string) bool {
	return aptByHash(rest)
}

// aptByHash reports whether a path under dists/ is a by-hash entry. Two callers
// want the same test for different reasons — caching policy and the discovery
// row's package name — and one predicate keeps them from drifting apart.
func aptByHash(rest string) bool {
	return rest == "by-hash" ||
		strings.HasPrefix(rest, "by-hash/") ||
		strings.Contains(rest, "/by-hash/")
}
