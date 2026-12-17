package server

import (
	"bytes"
	"cmp"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/http"
	"net/url"
	"os"
	"path"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/ravinald/bodega/internal/admit"
	"github.com/ravinald/bodega/internal/attest"
	"github.com/ravinald/bodega/internal/audit"
	"github.com/ravinald/bodega/internal/config"
	"github.com/ravinald/bodega/internal/manifest"
	"github.com/ravinald/bodega/internal/policy"
	"github.com/ravinald/bodega/internal/storage"
)

// CacheConfig holds proxy/cache settings.
type CacheConfig struct {
	// Enabled controls whether the server fetches from upstream on cache miss.
	// When false, only S3-backed artifacts are served.
	Enabled bool
	// MetadataTTL is how long mutable resources (e.g. @v/list, index.yaml,
	// packument) are considered fresh before re-checking upstream.
	MetadataTTL time.Duration
	// StaleGrace is how long a request holding a stale cached copy waits for
	// the upstream before it is served that copy and the refresh carries on in
	// the background. Zero waits for the upstream however long it takes.
	StaleGrace time.Duration
	// NotFoundTTL is not_found_ttl by type; a type absent from it takes
	// config.DefaultNotFoundTTL.
	NotFoundTTL map[string]time.Duration
}

// proxyOrCache serves an S3 object, optionally fetching from upstream on miss.
// A miss is streamed: the upstream body goes to a spool file and out from
// there, so per-request memory is a copy buffer rather than the artifact.
//
// For immutable resources (versioned artifacts), once cached they are never
// re-fetched. For mutable resources (list files, indexes), the object is
// refreshed after the configured TTL based on S3 LastModified.
//
// regType is the manifest type (apt/git/pypi/npm/gomod/helm/binary) used for
// upstream allow-list enforcement; pass "" to skip the policy check. policyCandidate
// is the string checked against the allow-list for regType — callers pass the
// upstream URL for URL-scoped types (apt/git/helm/binary) and the package name
// or module path for name-scoped types (pypi/npm/gomod).
//
// discoveryPkgName is the human-meaningful package or module identifier used
// for the discovery log and for SuggestPattern. For name-scoped types this
// matches policyCandidate; for URL-scoped types (notably helm) callers pass
// the parsed package name separately because the candidate URL on its own
// isn't a useful aggregation key.
//
// store is the backend both the cache read and the cache write use. One
// parameter, not two lookups: that is what guarantees a miss written here is
// found by the next request's Head.
//
// If proxy/cache is disabled or upstreamURL is empty, falls back to direct
// S3 proxy.
func (s *Server) proxyOrCache(w http.ResponseWriter, r *http.Request, store storage.ObjectStore, s3Key, upstreamURL, regType, policyCandidate, discoveryPkgName string, immutable, forceProxy bool) {
	var resolve upstreamResolver
	if upstreamURL != "" {
		resolve = func(context.Context) (string, error) { return upstreamURL, nil }
	}
	s.proxyOrResolve(w, r, store, s3Key, resolve, upstreamURL, nil, regType, policyCandidate, discoveryPkgName, immutable, forceProxy)
}

// upstreamOrder is the further URLs a miss asks, in order, after the first
// one answers anything but its bytes, and what to tell once one has answered.
type upstreamOrder struct {
	fallbacks []string
	// served is told which URL supplied the bytes: 0 for the first, i+1 for
	// fallbacks[i]. Nil tells nobody.
	served func(i int)
}

// proxyOrCacheOrdered is proxyOrCache over an ordered list of upstream URLs
// for one object, as a repository list behind one route reads it: a miss asks
// each in turn until one answers 2xx, and a 404 or a failure passes to the
// next. Every URL answering 404 is a 404; otherwise the first failure that was
// not a 404 is reported as a single-upstream fetch would report it.
func (s *Server) proxyOrCacheOrdered(w http.ResponseWriter, r *http.Request, store storage.ObjectStore, s3Key string, upstreams []string, served func(int), regType, policyCandidate, discoveryPkgName string, immutable, forceProxy bool) {
	if len(upstreams) == 0 {
		s.proxyOrCache(w, r, store, s3Key, "", regType, policyCandidate, discoveryPkgName, immutable, forceProxy)
		return
	}
	first := upstreams[0]
	resolve := func(context.Context) (string, error) { return first, nil }
	order := &upstreamOrder{fallbacks: upstreams[1:], served: served}
	s.proxyOrResolve(w, r, store, s3Key, resolve, first, order, regType, policyCandidate, discoveryPkgName, immutable, forceProxy)
}

// upstreamResolver produces the URL a cache miss should fetch. It runs only
// after the cache read has missed, because pypi has to read the simple index
// to learn a wheel's content-hash path and a cache hit must not pay for a
// network round trip to a URL it will never use.
//
// A resolver that returns errUpstreamNotFound is refusing on the upstream's
// behalf: the object it was asked for is not published. Anything else is a
// failure to look.
type upstreamResolver func(ctx context.Context) (string, error)

// resolvedUpstream is what an indexed resolver found: the URL to fetch and the
// sha256 hex the upstream's own index lists for that file, "" when it lists
// none. The fill holds the spooled bytes to a non-empty indexSHA256 before
// anything is pinned, cached or served.
type resolvedUpstream struct {
	url         string
	indexSHA256 string
	// indexURL is the document that listed the digest, for the refusal.
	indexURL string
	filename string
	// check, when set, holds the spooled bytes to what the resolver's index
	// lists by their digest and size, and returns the refusal, already
	// recorded, when they differ.
	check func(ctx context.Context, sha256 string, size int64) *refusal
}

// indexedResolver is an upstreamResolver whose answer comes from an index that
// also publishes the file's digest.
type indexedResolver func(ctx context.Context) (resolvedUpstream, error)

// knownUpstream is the URL a miss would fetch when the caller already holds it,
// and "" when only the resolver can produce it. It exists for the cache-hit
// path, which records a discovery row and must not pay for a resolution it will
// never use: for pypi the row's pattern hint is the package name and the host
// column is preserved by the upsert, so "" costs the row nothing.
//
// order, when not nil, is the URLs the fetch falls back to after the resolved
// one; see proxyOrCacheOrdered.
func (s *Server) proxyOrResolve(w http.ResponseWriter, r *http.Request, store storage.ObjectStore, s3Key string, resolve upstreamResolver, knownUpstream string, order *upstreamOrder, regType, policyCandidate, discoveryPkgName string, immutable, forceProxy bool) {
	var indexed indexedResolver
	if resolve != nil {
		indexed = func(ctx context.Context) (resolvedUpstream, error) {
			u, err := resolve(ctx)
			return resolvedUpstream{url: u}, err
		}
	}
	s.proxyOrResolveIndexed(w, r, store, s3Key, indexed, knownUpstream, order, regType, policyCandidate, discoveryPkgName, immutable, forceProxy)
}

// proxyOrResolveIndexed is proxyOrResolve for a resolver that also reports the
// digest its index lists for the file.
func (s *Server) proxyOrResolveIndexed(w http.ResponseWriter, r *http.Request, store storage.ObjectStore, s3Key string, resolve indexedResolver, knownUpstream string, order *upstreamOrder, regType, policyCandidate, discoveryPkgName string, immutable, forceProxy bool) {
	if !s.requireStorage(w, store) {
		return
	}

	ctx := r.Context()
	hooks := fillHooksFor(ctx)

	var status *storage.ObjectInfo
	var err error
	if !hooks.fetchOnly {
		status, err = store.Head(ctx, s3Key)
	}
	if err != nil {
		s.logFor(r.Context()).Error("s3 head check failed", "key", s3Key, "error", err)
		// Fall through to upstream fetch if proxy enabled.
	}

	// Serve from cache if:
	// - object exists AND
	// - (immutable OR within TTL)
	if status != nil && status.Exists {
		if immutable || !s.isCacheStale(status) {
			s.logFor(r.Context()).Debug("cache hit", "key", s3Key, "immutable", immutable)
			// Before the body, not after: a client that hangs up mid-transfer
			// still asked for the artifact, and the row is the record of the
			// request rather than of the delivery.
			s.serveCacheHit(w, r, store, s3Key, immutable, func(obj cachedObject) {
				s.recordCacheHit(ctx, r, regType, knownUpstream, policyCandidate, discoveryPkgName, s3Key, obj)
			})
			return
		}
		s.logFor(r.Context()).Debug("cache stale", "key", s3Key)
	}

	// Cache miss or stale — fetch from upstream if proxy is enabled.
	if (!s.cacheEnabled() && !forceProxy) || resolve == nil {
		if status != nil && status.Exists {
			// Stale but no upstream — serve what we have. Recorded for the
			// same reason the fresh hit is: the row counts requests, and a
			// cache the request never left is still a request.
			s.serveCacheHit(w, r, store, s3Key, immutable, func(obj cachedObject) {
				s.recordCacheHit(ctx, r, regType, knownUpstream, policyCandidate, discoveryPkgName, s3Key, obj)
			})
			return
		}
		http.NotFound(w, r)
		return
	}

	// The allow-list decides before the resolver runs, not after. For pypi the
	// resolver is a read of <pypi_upstream>/simple/{dist}/, so a verdict that
	// waits for a URL only that read can produce has already let a denied
	// distribution's name reach the index host. Every other type composes its
	// URL offline, which is why the old ordering held until pypi grew a
	// resolver. The row is written below, once there is a resolved URL to put
	// in it.
	baseline := s.baselineLookup(ctx, regType, discoveryPkgName, s3Key, immutable)
	override := s.allowListOverrideLookup(ctx, regType, discoveryPkgName, s3Key, immutable)
	decision, ok := s.upstreamPolicyGate(w, r, regType, knownUpstream, policyCandidate, discoveryPkgName, s3Key, true, baseline, override)
	if !ok {
		if decision == audit.DecisionDenied && immutable {
			s.recordFillRefusal(r, regType, policyCandidate, discoveryPkgName, s3Key)
		}
		return
	}
	if !s.proxyMalwareGate(w, r, regType, policyCandidate, discoveryPkgName, s3Key, decision, immutable) {
		return
	}
	// Before the resolve and the fetch, so a refused version's bytes never
	// leave upstream; the allow-list above has already ruled on the name.
	fill, ok := s.versionPolicyGate(w, r, regType, policyCandidate, discoveryPkgName, s3Key, decision, immutable, baseline, override)
	if !ok {
		return
	}

	// A stale copy on hand changes what waiting costs: the client can be
	// answered now, so it is not made to wait out an upstream that drops
	// packets. One refresh per key, so a client retrying against a silent
	// upstream does not stack a fetch per attempt.
	graced := status != nil && status.Exists && !immutable && s.cache.StaleGrace > 0
	var release func()
	if graced {
		var claimed bool
		if release, claimed = s.claimStaleRefresh(s3Key); !claimed {
			s.logFor(r.Context()).Info("a refresh of this stale cached copy is already running, serving the cached copy", "key", s3Key)
			s.serveCacheHit(w, r, store, s3Key, immutable, func(obj cachedObject) {
				s.recordCacheHit(ctx, r, regType, knownUpstream, policyCandidate, discoveryPkgName, s3Key, obj)
			})
			return
		}
		// A refresh that outlives the request takes the claim with it, and
		// releases it once the cache is written.
		defer func() {
			if release != nil {
				release()
			}
		}()
	}

	// Before the resolve rather than after it: the resolve is itself an
	// upstream read for pypi, and a line printed after it describes the second
	// fetch while leaving the first with no trace in the log at all. The URL is
	// omitted rather than logged empty where only the resolver can produce it,
	// so an operator reading the line is not told the destination is blank; the
	// line below names it as soon as it exists.
	miss := []any{"key", s3Key}
	if knownUpstream != "" {
		miss = append(miss, "upstream", knownUpstream)
	}
	s.logFor(r.Context()).Info("cache miss, fetching upstream", miss...)

	resolved, err := resolve(ctx)
	upstreamURL := resolved.url
	if err != nil {
		var refused *resolveRefusal
		if errors.As(err, &refused) {
			// The resolver read what the request names and bodega refuses the
			// upstream it found. The log keeps the incident beside the key,
			// which the body leaves out.
			s.recordUpstreamAttempt(r, regType, knownUpstream, policyCandidate, discoveryPkgName, s3Key, decision)
			s.logFor(r.Context()).Warn("upstream resolution refused", "key", s3Key, "incident", refused.f.incident, "reason", refused.f.reason)
			refused.f.write(w, r)
			return
		}
		if status != nil && status.Exists {
			s.logFor(r.Context()).Error("upstream resolution failed, serving the stale cached copy", "key", s3Key, "error", err)
			// An outage is the window an operator reads these columns in.
			// Left unrecorded, request_count and last_client go quiet exactly
			// while the upstream is down and the cache is carrying the fleet.
			s.serveCacheHit(w, r, store, s3Key, immutable, func(obj cachedObject) {
				s.recordCacheHit(ctx, r, regType, knownUpstream, policyCandidate, discoveryPkgName, s3Key, obj)
			})
			return
		}
		// The resolution attempt is an upstream contact and gets its row. A
		// wheel the index does not list 404s here, and without this write the
		// request that named it would be absent from discovery entirely.
		s.recordUpstreamAttempt(r, regType, knownUpstream, policyCandidate, discoveryPkgName, s3Key, decision)
		if errors.Is(err, errUpstreamNotFound) {
			// The reason names the upstream URL, which a manifest may write
			// with userinfo in it, so it stays in the log: this route takes no
			// token.
			if !sinkUpstreamErr(r.Context(), err) {
				s.logFor(r.Context()).Info("upstream publishes no such artifact", "key", s3Key, "error", err)
			}
			s.recordNotFound(ctx, store, regType, s3Key)
			http.Error(w, errUpstreamNotFound.Error(), http.StatusNotFound)
			return
		}
		if s.answerRecordedNotFound(w, r, store, regType, s3Key, err) {
			return
		}
		var limited *upstreamRateLimited
		if errors.As(err, &limited) {
			if !sinkUpstreamErr(r.Context(), err) {
				s.logFor(r.Context()).Warn("upstream is rate-limiting bodega's resolution", "key", s3Key, "url", limited.url, "status", limited.status, "retry_after", limited.retryAfter)
			}
			writeRateLimited(w, err, limited)
			return
		}
		if !sinkUpstreamErr(r.Context(), err) {
			s.logFor(r.Context()).Error("upstream resolution failed", "key", s3Key, "error", err)
		}
		writeUpstreamUnreachable(w, "upstream resolution failed", err, cmp.Or(upstreamURL, knownUpstream))
		return
	}
	s.recordUpstreamAttempt(r, regType, upstreamURL, policyCandidate, discoveryPkgName, s3Key, decision)

	if upstreamURL != knownUpstream {
		s.logFor(r.Context()).Info("resolved the upstream artifact URL", "key", s3Key, "upstream", upstreamURL)
	}

	// A stale copy beats both error paths here: the upstream said something
	// went wrong, and what bodega already holds is the better answer than
	// either status code. "The upstream does not publish this" is not a
	// gateway failure, and conflating the two makes every unpublished path
	// read as an outage.
	var fetched upstreamFetch
	fail := func(err error) {
		if status != nil && status.Exists {
			s.logFor(r.Context()).Error("upstream fetch failed, serving the stale cached copy", "url", upstreamURL, "error", err)
			// The audit row, not the discovery row. This branch is below the
			// allow-list gate, which already recorded the attempt for this
			// request, and a second discovery write would bump request_count
			// twice for one client fetch — the counting error B16 fixed in the
			// other direction. The cache row has no such double: the response
			// is cached bytes, and an outage is precisely the window an
			// operator asks which artifacts the cache is carrying.
			s.serveCacheHit(w, r, store, s3Key, immutable, func(obj cachedObject) {
				s.recordCacheServed(r, regType, policyCandidate, discoveryPkgName, s3Key, obj)
			})
			return
		}
		// Ahead of the rate limit: a 503 carrying Retry-After is still the
		// upstream failing, and the record is the better answer for a path
		// it had said it lacks.
		if s.answerRecordedNotFound(w, r, store, regType, s3Key, err) {
			return
		}
		var limited *upstreamRateLimited
		if errors.As(err, &limited) {
			if !sinkUpstreamErr(r.Context(), err) {
				s.logFor(r.Context()).Warn("upstream is rate-limiting bodega", "url", limited.url, "status", limited.status, "retry_after", limited.retryAfter)
			}
			writeRateLimited(w, err, limited)
			return
		}
		var refused *resolveRefusal
		if errors.As(err, &refused) {
			// An opener read what the upstream sent and bodega refuses it:
			// bytes that do not hash to the digest asked for, a token realm
			// on an unlisted host. Nothing was cached.
			if !sinkUpstreamErr(r.Context(), err) {
				s.logFor(r.Context()).Warn("upstream fetch refused", "key", s3Key, "incident", refused.f.incident, "reason", refused.f.reason)
			}
			refused.f.write(w, r)
			return
		}
		if errors.Is(err, errUpstreamNotFound) {
			if !sinkUpstreamErr(r.Context(), err) {
				s.logFor(r.Context()).Debug("upstream has no such object", "url", upstreamURL)
			}
			// A 404 past the requested path's own 200, such as a tag list's
			// later page, says nothing about the path.
			if !fetched.answered {
				s.recordNotFound(ctx, store, regType, s3Key)
			}
			http.NotFound(w, r)
			return
		}
		var local *spoolLocalError
		if errors.As(err, &local) {
			s.logFor(r.Context()).Error("could not write the spool on this server; the upstream answered", "url", upstreamURL, "error", err)
			writeSpoolLocalFailure(w, local)
			return
		}
		if !sinkUpstreamErr(r.Context(), err) {
			s.logFor(r.Context()).Error("upstream fetch failed", "url", upstreamURL, "error", err)
		}
		writeUpstreamUnreachable(w, "upstream fetch failed", err, upstreamURL)
	}

	if graced {
		// Detached so that a client giving up does not cancel the refresh it
		// is waiting on; upstreamClient's Timeout is what bounds it instead.
		fetchCtx := context.WithoutCancel(ctx)
		results := make(chan upstreamFetch, 1)
		go func() { results <- s.fetchUpstreamInOrder(fetchCtx, upstreamURL, order, regType) }()
		timer := time.NewTimer(s.cache.StaleGrace)
		defer timer.Stop()
		answered := false
		select {
		case fetched = <-results:
			answered = true
		case <-timer.C:
		case <-ctx.Done():
		}
		if !answered {
			go s.finishStaleRefresh(fetchCtx, results, store, s3Key, release)
			release = nil
			s.logFor(r.Context()).Warn("upstream did not answer within stale_grace, serving the stale cached copy and refreshing in the background",
				"url", upstreamURL, "stale_grace", s.cache.StaleGrace)
			// Recorded as the failed-fetch fallback records it: the attempt
			// row is already written, and these are cached bytes.
			s.serveCacheHit(w, r, store, s3Key, immutable, func(obj cachedObject) {
				s.recordCacheServed(r, regType, policyCandidate, discoveryPkgName, s3Key, obj)
			})
			return
		}
	} else {
		fetched = s.fetchUpstreamInOrder(ctx, upstreamURL, order, regType)
	}
	up, spool, err := fetched.up, fetched.spool, fetched.err
	if (fetched.answered || pathAnsweredIn(ctx)) && store != nil {
		s.clearNotFound(ctx, store, s3Key)
	}
	if err != nil {
		if reason := spoolDenialReason(err); reason != "" {
			s.recordSpoolRefusal(r, regType, discoveryPkgName, s3Key, reason, err)
			if status != nil && status.Exists {
				// A cached copy beats a 503 the client has to come back for,
				// and serving it costs no spool at all — which is the point
				// when the spool is what ran out.
				//
				// Two rows for one request, and they say different things: the
				// denial names the bound that fired, the cache row names the
				// bytes the client got. Either one alone leaves a 200 response
				// whose artifact came from the cache indistinguishable from a
				// request that was simply refused.
				s.serveCacheHit(w, r, store, s3Key, immutable, func(obj cachedObject) {
					s.recordCacheServed(r, regType, policyCandidate, discoveryPkgName, s3Key, obj)
				})
				return
			}
			// 503 and Retry-After rather than the 502 fail() would give: this
			// is a bound on this host, not a fault at the upstream, and an
			// operator sent to check the upstream is being sent to the wrong
			// place. See spoolLimiter for why the answer is a refusal and not
			// a queue.
			w.Header().Set("Retry-After", spoolRetryAfter)
			http.Error(w, err.Error(), http.StatusServiceUnavailable)
			return
		}
		fail(err)
		return
	}
	defer spool.close()
	if c, ok := w.(*capturedResponse); ok {
		c.respondent = up.url
	}

	// Verification comes off the digest computed during the copy, and it comes
	// before a byte reaches the client. A tee straight to the response would
	// have already handed the client an artifact by the time the mismatch is
	// known, and a truncated response is not a refusal.
	//
	// The provenance check read the chart in a request of its own, so these
	// bytes are held to the digest it verified the publisher signed, before
	// verifyProxyChecksum pins the first digest it sees.
	if fill.signed != "" && "sha256:"+spool.sha256 != fill.signed {
		f := signedChartRefusal(regType, fill.name, fill.version)
		s.logFor(r.Context()).Error("upstream bytes differ from the digest the publisher signed", "key", s3Key,
			"url", up.url, "signed", fill.signed, "served", "sha256:"+spool.sha256, "incident", f.incident)
		f.write(w, r)
		return
	}
	//
	// The index digest is the same kind of promise, made by the index that
	// named the file, and is held at the same point for the same reason.
	if want := strings.ToLower(resolved.indexSHA256); want != "" && want != spool.sha256 {
		f := indexDigestRefusal(regType, discoveryPkgName, resolved.filename, want, spool.sha256, resolved.indexURL)
		s.logFor(r.Context()).Error("upstream bytes differ from the sha256 the index lists", "key", s3Key,
			"url", redactedURL(up.url), "index", redactedURL(resolved.indexURL), "listed", want, "served", spool.sha256, "incident", f.incident)
		f.write(w, r)
		return
	}
	if resolved.check != nil {
		if f := resolved.check(ctx, spool.sha256, spool.size); f != nil {
			f.write(w, r)
			return
		}
	}
	pinDigest, err := s.verifyProxyChecksum(ctx, s3Key, spool.sha256, immutable)
	if err != nil {
		f := checksumRefusal(regType, s3Key, discoveryPkgName, err)
		s.logFor(r.Context()).Error("checksum verification failed", "key", s3Key, "incident", f.incident, "error", err)
		f.write(w, r)
		return
	}
	if f := s.checksumDatabaseGate(ctx, r, fill, s3Key, spool.path()); f != nil {
		s.logFor(r.Context()).Error("Go module bytes disagree with the checksum database", "key", s3Key, "incident", f.incident)
		f.write(w, r)
		return
	}
	if pinDigest != nil {
		pinDigest()
	}
	s.pinFill(ctx, store, fill, s3Key, spool.sha256, immutable)

	// Cache to storage (best-effort — don't fail the response if caching fails).
	// The read above and this write take the same store parameter: resolving
	// them separately is how a cache entry lands in a backend the next Head
	// never looks at.
	if store != nil {
		s.fillCache(ctx, store, s3Key, spool.path(), up.url, spool.sha256, spool.size)
	}
	if hooks.published != nil {
		hooks.published()
	}

	// After the store write and before the body: by here the fetch has been
	// verified and cached, so the row names an upstream that actually answered
	// rather than one that was contacted. A client that hangs up during the
	// copy below still caused the fetch, and the row is the record of it.
	//
	// up.url, not upstreamURL: the row answers which host supplied these
	// bytes. The candidate bodega composed is what the allow-list ruled on and
	// what discovery aggregates, and recordUpstreamAttempt above has already
	// recorded it under both of those meanings.
	s.recordCacheEvent(r, audit.CacheMiss, regType, up.url, policyCandidate, discoveryPkgName, s3Key)
	if immutable {
		noteServed(r, s3Key, spool.sha256)
	}

	ct := up.contentType
	if ct == "" {
		ct = contentTypeForKey(s3Key)
	}
	if ct == "" {
		ct = "application/octet-stream"
	}
	if _, err := spool.file.Seek(0, io.SeekStart); err != nil {
		s.logFor(r.Context()).Error("could not rewind the spooled artifact", "key", s3Key, "error", err)
		http.Error(w, "upstream fetch failed", http.StatusBadGateway)
		return
	}
	w.Header().Set("Content-Type", ct)
	w.Header().Set("Content-Length", fmt.Sprintf("%d", spool.size))
	w.WriteHeader(http.StatusOK)
	//nolint:gosec // G705: response body is the upstream artifact bytes; Content-Type is set above.
	if _, err := io.Copy(w, spool.file); err != nil {
		// The status line is already out, so there is nothing to tell the
		// client. The object is cached and the next request serves it.
		if !failBodyTransfer(r.Context(), fmt.Errorf("stream %s from the spool: %w", s3Key, err)) {
			s.logFor(r.Context()).Warn("client read of a proxied artifact was cut short", "key", s3Key, "error", err)
		}
	}
}

// upstreamFetch is an upstream body read to the spool, or why it was not. The
// body is closed by the time it is returned; up carries the URL that answered
// and the content type.
//
// answered is set when an upstream answered 2xx, even where err is set: a
// status bodega does not serve, or a body that broke off. Either way the
// upstream has the path, so a recorded 404 for it no longer holds.
type upstreamFetch struct {
	up       *upstreamStream
	spool    *spooledUpstream
	err      error
	answered bool
}

// fetchUpstream opens upstreamURL and spools its body. A spool refusal comes
// back as the error spoolUpstream gave, so spoolDenialReason still reads it.
func (s *Server) fetchUpstream(ctx context.Context, upstreamURL, regType string) upstreamFetch {
	open := func(ctx context.Context, u string) (*upstreamStream, error) {
		return openUpstream(ctx, u, requiresIdentityEncoding(regType))
	}
	if o, ok := ctx.Value(upstreamOpenerKey{}).(upstreamOpener); ok {
		open = o
	}
	up, err := open(ctx, upstreamURL)
	if err != nil {
		return upstreamFetch{err: err, answered: upstreamAnsweredIn(err)}
	}
	defer up.body.Close()
	if obs := inputObserverFor(ctx); obs != nil && up.contentLength <= maxUpstreamBody {
		up.body = struct {
			io.Reader
			io.Closer
		}{obs.wrap(ctx, up.body, up.contentLength, time.Now()), up.body}
	}
	spool, err := s.spoolUpstream(up)
	if err != nil {
		return upstreamFetch{err: err, answered: true}
	}
	return upstreamFetch{up: up, spool: spool, answered: true}
}

// upstreamAnswered marks an opener failure that came after the requested path
// answered 200: a body that does not parse, a digest that does not match, a
// store that refused the result. The upstream has the path whatever bodega
// made of its answer, so the failure clears a recorded 404 and is never read
// as an outage.
type upstreamAnswered struct{ err error }

func (e *upstreamAnswered) Error() string { return e.err.Error() }
func (e *upstreamAnswered) Unwrap() error { return e.err }

// afterAnswer wraps err, when there is one, as a failure past a 200.
func afterAnswer(err error) error {
	if err == nil {
		return nil
	}
	return &upstreamAnswered{err: err}
}

// upstreamAnsweredIn reports an open failure whose upstream answered 2xx for
// the requested path: a 2xx bodega does not serve, or an opener's own failure
// past a 200.
func upstreamAnsweredIn(err error) bool {
	var after *upstreamAnswered
	if errors.As(err, &after) {
		return true
	}
	var status *upstreamStatusError
	return errors.As(err, &status) && status.status >= 200 && status.status < 300
}

// pathAnsweredKey marks a request whose requested path already answered 2xx
// before the proxy fetched it: a manifest fetched to classify the request.
// The observation holds for the rest of the request, so no later failure in it
// recreates a not-found record or answers from one.
type pathAnsweredKey struct{}

func withPathAnswered(ctx context.Context) context.Context {
	return context.WithValue(ctx, pathAnsweredKey{}, true)
}

func pathAnsweredIn(ctx context.Context) bool {
	answered, _ := ctx.Value(pathAnsweredKey{}).(bool)
	return answered
}

// upstreamOpener opens one upstream URL in place of openUpstream, for a
// route whose upstream speaks a protocol of its own on the way to the bytes:
// the OCI registries answer a Bearer challenge before they serve anything. It
// rides the context so that proxyOrResolve, its stale-refresh goroutine and
// fetchUpstreamInOrder all reach it without one more parameter each.
type upstreamOpener func(ctx context.Context, rawURL string) (*upstreamStream, error)

type upstreamOpenerKey struct{}

func withUpstreamOpener(ctx context.Context, open upstreamOpener) context.Context {
	return context.WithValue(ctx, upstreamOpenerKey{}, open)
}

// fetchUpstreamInOrder fetches first and, while nothing has answered with its
// bytes, each of order's fallbacks in turn. A spool refusal ends the walk at
// once: it is this host's bound, and the next upstream would meet it too. So
// does a canceled context, which every later fetch would fail on.
//
// The result is the first fetch that succeeded; failing that, the first
// failure that was not a 404, because "one repository is down" is the
// answer that tells the operator something when the rest merely lack the
// file; and failing that, the last 404.
//
// The result's answered is set when any upstream walked answered 2xx, not
// only the one returned.
func (s *Server) fetchUpstreamInOrder(ctx context.Context, first string, order *upstreamOrder, regType string) upstreamFetch {
	fetched := s.fetchUpstream(ctx, first, regType)
	if order == nil {
		return fetched
	}
	answered := false
	result := func(f upstreamFetch) upstreamFetch {
		f.answered = f.answered || answered
		return f
	}
	var failed *upstreamFetch
	for i := 0; ; i++ {
		answered = answered || fetched.answered
		if fetched.err == nil {
			if order.served != nil {
				order.served(i)
			}
			return result(fetched)
		}
		var local *spoolLocalError
		if spoolDenialReason(fetched.err) != "" || errors.As(fetched.err, &local) || ctx.Err() != nil {
			return result(fetched)
		}
		if failed == nil && !errors.Is(fetched.err, errUpstreamNotFound) {
			f := fetched
			failed = &f
		}
		if i >= len(order.fallbacks) {
			break
		}
		next := order.fallbacks[i]
		s.logFor(ctx).Info("upstream did not answer with the object, asking the next in order", "error", fetched.err, "next", next)
		fetched = s.fetchUpstream(ctx, next, regType)
	}
	if failed != nil {
		return result(*failed)
	}
	return result(fetched)
}

// claimStaleRefresh takes the one refresh slot for s3Key. It reports false
// when another request holds it, and the release it returns frees the slot.
func (s *Server) claimStaleRefresh(s3Key string) (func(), bool) {
	if _, held := s.staleRefreshes.LoadOrStore(s3Key, struct{}{}); held {
		return nil, false
	}
	return func() { s.staleRefreshes.Delete(s3Key) }, true
}

// finishStaleRefresh waits out a refresh whose request has already been
// answered from the stale copy, and caches what it fetched exactly as a
// foreground refresh does. Only mutable documents take this path, so there is
// no checksum to verify and no admission to pin.
func (s *Server) finishStaleRefresh(ctx context.Context, results <-chan upstreamFetch, store storage.ObjectStore, s3Key string, release func()) {
	defer release()
	res := <-results
	if res.answered {
		s.clearNotFound(ctx, store, s3Key)
	}
	if res.err != nil {
		s.logFor(ctx).Error("background refresh of a stale cached copy failed, the stale copy stays", "key", s3Key, "error", res.err)
		return
	}
	defer res.spool.close()
	s.fillCache(ctx, store, s3Key, res.spool.path(), res.up.url, res.spool.sha256, res.spool.size)
	s.logFor(ctx).Info("background refresh replaced the stale cached copy", "key", s3Key, "upstream", res.up.url)
}

// inputObserverCtxKey carries the func a handler wants called with every
// object bodega reads in full for its request: each upstream body
// fetchUpstream spools, including a stale refresh that finishes after the
// response went out, and each cached object serveStored reads.
//
// The call is made inside the read that completes the object, by
// observedInput, so nothing downstream of the bytes can delay or prevent it:
// not a client that reads slowly or hangs up, not a checksum that refuses to
// deliver them, not a cache write that fails. A handler recording what bodega
// read cannot learn it from the response.
type inputObserverCtxKey struct{}

// acquired is when bodega read the object from upstream, and zero for a cached
// object: delivering a copy observes nothing new about upstream, so a reader
// ordering observations by it must not rank a replay above a fresh read.
type inputObserver struct {
	observe func(ctx context.Context, raw []byte, acquired time.Time)
}

// fillHooks is what a caller holding a key's fill lock tells the proxy about
// that fill.
//
// fetchOnly is set by a caller that settled the cache under the lock and holds
// every copy of the key to a check the proxy does not know: each cache exit
// below serves what a Head found, so the proxy skips the Head and fetches.
//
// published runs once a fill has stored its bytes and pin, before the body is
// sent, so the caller can release the lock there: a slow client downloading
// the fill must not hold up readers of the entry it completed.
type fillHooks struct {
	fetchOnly bool
	published func()
}

type fillHooksCtxKey struct{}

func withFillHooks(r *http.Request, h fillHooks) *http.Request {
	return r.WithContext(context.WithValue(r.Context(), fillHooksCtxKey{}, h))
}

func fillHooksFor(ctx context.Context) fillHooks {
	h, _ := ctx.Value(fillHooksCtxKey{}).(fillHooks)
	return h
}

func withInputObserver(r *http.Request, obs *inputObserver) *http.Request {
	return r.WithContext(context.WithValue(r.Context(), inputObserverCtxKey{}, obs))
}

func inputObserverFor(ctx context.Context) *inputObserver {
	obs, _ := ctx.Value(inputObserverCtxKey{}).(*inputObserver)
	if obs == nil || obs.observe == nil {
		return nil
	}
	return obs
}

// wrap returns body as a reader that reports the whole object to the observer
// when it is read to its end. want is the declared length, negative when
// nobody declared one.
func (o *inputObserver) wrap(ctx context.Context, body io.Reader, want int64, acquired time.Time) *observedInput {
	ctx = context.WithoutCancel(ctx)
	return &observedInput{r: body, want: want, observe: func(raw []byte) { o.observe(ctx, raw, acquired) }}
}

// observedInput hands an object to its observer inside the Read that
// completes the object, before that Read returns. A storage or upstream
// reader may return its last bytes and io.EOF together, and whoever is
// copying then writes those bytes somewhere that can block or fail; observing
// after the copy would make the record of a completed read wait on that
// write.
//
// A reader that returns the last declared byte with a nil error would leave
// the same gap one Read later, so on reaching the declared length the end is
// probed for at once. A byte the probe finds is past the declared length: the
// object is not observed and the byte is returned by the next Read, so the
// consumer sees the stream unchanged.
//
// Only a whole object is observed: a read error, a length other than the
// declared one, or a body past maxUpstreamBody observes nothing, and err says
// which once the read has ended.
type observedInput struct {
	r       io.Reader
	want    int64
	observe func(raw []byte)
	buf     bytes.Buffer
	n       int64
	ended   bool
	err     error
	// held is a probed byte, and the error read with it, owed to the consumer.
	held    []byte
	heldErr error
}

func (i *observedInput) Read(p []byte) (int, error) {
	if len(i.held) > 0 {
		if len(p) == 0 {
			return 0, nil
		}
		p[0] = i.held[0]
		err := i.heldErr
		i.held, i.heldErr = nil, nil
		return 1, err
	}
	n, err := i.r.Read(p)
	if i.ended {
		return n, err
	}
	i.n += int64(n)
	if i.n > maxUpstreamBody {
		i.end(fmt.Errorf("the object runs past bodega's %d-byte buffer", maxUpstreamBody))
		return n, err
	}
	i.buf.Write(p[:n])
	if err == nil && n > 0 && i.n == i.want {
		var probe [1]byte
		m, perr := i.r.Read(probe[:])
		switch {
		case m > 0:
			i.held, i.heldErr = probe[:m], perr
			i.end(fmt.Errorf("read past a declared %d bytes", i.want))
			return n, nil
		case perr == nil:
			return n, nil
		}
		err = perr
	}
	switch {
	case err == nil:
	case err != io.EOF:
		i.end(err)
	case i.want >= 0 && i.n != i.want:
		i.end(fmt.Errorf("read %d of a declared %d bytes", i.n, i.want))
	default:
		raw := i.buf.Bytes()
		i.end(nil)
		i.observe(raw)
	}
	return n, err
}

func (i *observedInput) end(err error) {
	i.ended, i.err = true, err
	i.buf = bytes.Buffer{}
}

// drain reads whatever a refused write left unread, so an object whose
// delivery failed is still read to its end and observed.
func (i *observedInput) drain() error {
	scratch := make([]byte, 32*1024)
	for !i.ended {
		if n, err := i.Read(scratch); n == 0 && err == nil {
			return io.ErrNoProgress
		}
	}
	return i.err
}

// notFoundPrefix holds one record per path every upstream answered 404 for.
// It sits outside every type's key prefix, so no index built by listing a
// type's keys ever lists a record as an artifact.
const notFoundPrefix = "_notfound/"

// notFoundRecord is an upstream's 404 for one path, kept in the store beside
// the cache so it outlives a restart. It is read only once the upstream has
// failed to answer: a client that tolerates a 404 and not a 5xx (Gradle
// asking for a plugin marker's .jar, which is never published) would
// otherwise fail every build bodega's cache could have carried.
type notFoundRecord struct {
	Type string    `json:"type"`
	Path string    `json:"path"`
	At   time.Time `json:"at"`
}

// notFoundTTL is how long a record for regType answers 404 during an outage.
func (s *Server) notFoundTTL(regType string) time.Duration {
	if d, ok := s.cache.NotFoundTTL[regType]; ok {
		return d
	}
	d, _ := time.ParseDuration(config.DefaultNotFoundTTL)
	return d
}

func (s *Server) recordNotFound(ctx context.Context, store storage.ObjectStore, regType, s3Key string) {
	if store == nil || s.notFoundTTL(regType) <= 0 || pathAnsweredIn(ctx) {
		return
	}
	b, err := json.Marshal(notFoundRecord{Type: regType, Path: s3Key, At: time.Now().UTC()})
	if err == nil {
		err = store.Put(context.WithoutCancel(ctx), notFoundPrefix+s3Key, b)
	}
	if err != nil {
		s.logFor(ctx).Warn("could not record the upstream's 404, an outage will answer 502 for this path", "key", s3Key, "error", err)
	}
}

func (s *Server) clearNotFound(ctx context.Context, store storage.ObjectStore, s3Key string) {
	if err := store.Delete(context.WithoutCancel(ctx), notFoundPrefix+s3Key); err != nil {
		s.logFor(ctx).Warn("could not remove the record of an earlier upstream 404", "key", s3Key, "error", err)
	}
}

// answerRecordedNotFound answers 404 for a fetch that failed because the
// upstream could not be reached, when a record younger than the type's TTL
// says the upstream had answered 404 for it. Anything else is left to the
// caller: a path never seen missing is a 502, so an outage invents nothing.
func (s *Server) answerRecordedNotFound(w http.ResponseWriter, r *http.Request, store storage.ObjectStore, regType, s3Key string, err error) bool {
	if !s.recordedNotFound(r.Context(), store, regType, s3Key, err) {
		return false
	}
	http.NotFound(w, r)
	return true
}

// recordedNotFound is answerRecordedNotFound's rule without the response: the
// fetch failed to reach the upstream, and a record younger than the type's
// TTL says the upstream had answered 404 for s3Key.
func (s *Server) recordedNotFound(ctx context.Context, store storage.ObjectStore, regType, s3Key string, err error) bool {
	ttl := s.notFoundTTL(regType)
	if store == nil || ttl <= 0 || !upstreamUnreachable(err) || pathAnsweredIn(ctx) {
		return false
	}
	b, gerr := store.Get(ctx, notFoundPrefix+s3Key)
	if gerr != nil || b == nil {
		return false
	}
	var rec notFoundRecord
	if json.Unmarshal(b, &rec) != nil || rec.Path != s3Key {
		return false
	}
	age := time.Since(rec.At)
	if age < 0 || age >= ttl {
		return false
	}
	s.logFor(ctx).Warn("upstream unreachable, answering the 404 it gave for this path earlier", "key", s3Key, "recorded", rec.At, "error", err)
	return true
}

// upstreamUnreachable reports a fetch that got no answer from the upstream: a
// connection error, a failed DNS lookup, a timeout, or a 5xx, a 503 carrying
// Retry-After included. A 403, a 429, a redirect or URL the guard refused is
// the upstream answering or bodega's policy, and none of them may turn into a
// 404.
//
// url.Error is unwrapped by hand because it satisfies net.Error itself, so a
// redirect the guard refused would otherwise read as a network failure. Outside
// it, the only net.Error a fetch returns is the guard's own DNS lookup.
func upstreamUnreachable(err error) bool {
	if upstreamAnsweredIn(err) {
		return false
	}
	var status *upstreamStatusError
	if errors.As(err, &status) {
		return status.status >= 500
	}
	var limited *upstreamRateLimited
	if errors.As(err, &limited) {
		return limited.status >= 500
	}
	var ne net.Error
	var ue *url.Error
	if errors.As(err, &ue) {
		return ue.Timeout() || errors.As(ue.Err, &ne)
	}
	return errors.As(err, &ne) || errors.Is(err, context.DeadlineExceeded)
}

// cacheEnabled returns true if the proxy/cache feature is active.
func (s *Server) cacheEnabled() bool {
	return s.cache.Enabled
}

// isCacheStale checks if a cached S3 object has exceeded the metadata TTL.
func (s *Server) isCacheStale(status *storage.ObjectInfo) bool {
	if s.cache.MetadataTTL <= 0 {
		return false
	}
	return time.Since(status.LastModified) > s.cache.MetadataTTL
}

// upstreamClient is a dedicated HTTP client for upstream fetches with an
// explicit timeout so that slow or unresponsive upstreams cannot hold
// goroutines open indefinitely.
//
// CheckRedirect re-runs the SSRF guard on every hop. The guard is applied to
// the URL bodega composed, and a registry that answers 302 chooses the next
// one: without this, an upstream could walk the fetch to the metadata service
// or onto the loopback interface and the validated first hop would be the only
// address anything checked.
//
// It restates the hop count too, because supplying CheckRedirect replaces
// net/http's own limit rather than adding a second check to it. An upstream
// redirecting to itself would otherwise spend a request per hop and hold the
// client's until Timeout fires.
var upstreamClient = &http.Client{
	Timeout:   90 * time.Second,
	Transport: upstreamRoundTripper{},
	CheckRedirect: func(req *http.Request, via []*http.Request) error {
		if len(via) >= maxUpstreamRedirects {
			return fmt.Errorf("stopped after %d redirects", len(via))
		}
		return upstreamGuard(req.URL.String())
	},
}

// upstreamTransport is the transport every upstream client in this package
// dials through while upstream_tls_post_quantum is on, offering Go's default
// key-exchange groups. upstreamClassicalTransport is its twin for the opt-out.
// Both share one dialer, so upstream_connect_timeout bounds all of them.
var (
	upstreamTransport          = newUpstreamTransport(true)
	upstreamClassicalTransport = newUpstreamTransport(false)
)

// upstreamPostQuantum is upstream_tls_post_quantum, set by newServer. It
// selects a transport per request rather than rewriting one transport's
// TLSClientConfig, which a dial in flight reads without a lock.
var upstreamPostQuantum atomic.Bool

func init() { upstreamPostQuantum.Store(true) }

// upstreamTLSTransport is the transport upstream_tls_post_quantum selects.
func upstreamTLSTransport() *http.Transport {
	if upstreamPostQuantum.Load() {
		return upstreamTransport
	}
	return upstreamClassicalTransport
}

// upstreamRoundTripper is what every upstream client in this package carries:
// each request goes through the transport selected when it is sent.
type upstreamRoundTripper struct{}

func (upstreamRoundTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	return upstreamTLSTransport().RoundTrip(req)
}

// upstreamConnectTimeout is upstream_connect_timeout in nanoseconds, set by
// newServer. upstreamClient is shared by every Server in the process, so the
// dialer reads this on each connect rather than taking it at construction.
var upstreamConnectTimeout atomic.Int64

func init() {
	d, _ := time.ParseDuration(config.DefaultUpstreamConnectTimeout)
	upstreamConnectTimeout.Store(int64(d))
}

// newUpstreamTransport is http.DefaultTransport with a connect bound. Its
// dialer waits 30s on a SYN nobody answers, which outlasts every package
// client's own timeout, so a blackholed upstream held each request until the
// client had already given up. The clone keeps the environment proxy, the TLS
// handshake timeout and the idle-connection limits. postQuantum false offers
// only classical key-exchange groups.
func newUpstreamTransport(postQuantum bool) *http.Transport {
	t := http.DefaultTransport.(*http.Transport).Clone()
	t.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
		d := net.Dialer{Timeout: time.Duration(upstreamConnectTimeout.Load()), KeepAlive: 30 * time.Second}
		return d.DialContext(ctx, network, addr)
	}
	if !postQuantum {
		t.TLSClientConfig = &tls.Config{MinVersion: tls.VersionTLS12, CurvePreferences: config.UpstreamCurvePreferences(false)}
	}
	return t
}

// maxUpstreamRedirects is net/http's own default, restated because
// upstreamClient's CheckRedirect displaces it.
const maxUpstreamRedirects = 10

// validateUpstreamURL rejects URLs that use non-HTTPS schemes or resolve to
// private/loopback addresses, mitigating SSRF attacks via upstream proxying.
func validateUpstreamURL(rawURL string) error {
	u, err := url.Parse(rawURL)
	if err != nil {
		return fmt.Errorf("invalid upstream URL: %w", err)
	}
	if u.Scheme != "https" {
		return fmt.Errorf("upstream URL must use https, got %q", u.Scheme)
	}
	return checkUpstreamHost(u.Hostname())
}

// upstreamLookupHost is the resolver checkUpstreamHost asks. A variable so a
// test can answer for a hostname without real DNS.
var upstreamLookupHost = net.LookupHost

// privateUpstreamHosts is private_upstream_hosts, canonicalized, set by
// newServer. Like upstreamConnectTimeout it is process-wide because the
// redirect check on the shared upstreamClient has no Server to read.
var privateUpstreamHosts atomic.Pointer[map[string]struct{}]

func setPrivateUpstreamHosts(hosts []string) {
	m := make(map[string]struct{}, len(hosts))
	for _, h := range hosts {
		m[config.CanonicalHost(h)] = struct{}{}
	}
	privateUpstreamHosts.Store(&m)
}

func privateUpstreamListed(host string) bool {
	m := privateUpstreamHosts.Load()
	if m == nil {
		return false
	}
	_, ok := (*m)[config.CanonicalHost(host)]
	return ok
}

// checkUpstreamHost is the address half of validateUpstreamURL: it refuses a
// host that resolves to a loopback, link-local, multicast-link-local,
// unspecified or private address.
//
// A host named in private_upstream_hosts may resolve privately, and nothing
// else is relaxed for it. The list is of names rather than CIDRs because a
// range trusts whatever a public upstream's DNS chooses to point into it.
func checkUpstreamHost(host string) error {
	//nolint:gosec // G704: this lookup IS the SSRF defense — we resolve the host to inspect IPs and reject loopback / private / link-local before returning.
	ips, err := upstreamLookupHost(host)
	if err != nil {
		return fmt.Errorf("cannot resolve upstream host %q: %w", host, err)
	}
	listed := privateUpstreamListed(host)
	for _, ipStr := range ips {
		ip := net.ParseIP(ipStr)
		if ip == nil {
			continue
		}
		if ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsUnspecified() {
			return fmt.Errorf("upstream resolves to non-routable IP %s", ipStr)
		}
		if ip.IsPrivate() && !listed {
			return fmt.Errorf("upstream resolves to non-routable IP %s; add %q to private_upstream_hosts if it is an internal registry you trust", ipStr, config.CanonicalHost(host))
		}
	}
	return nil
}

// errUpstreamNotFound reports that the upstream does not publish the object,
// which is a different thing from the upstream being unreachable and has to
// reach the client as a different status.
//
// Two things produce it: a 404 from the fetch, and a pypi simple index that
// answered 200 and listed no such file. The message states the shared fact
// rather than the mechanism, because each wrapper names its own.
//
// apt makes the distinction load-bearing: an archive publishes no Packages for
// an architecture or component it does not carry, and apt treats that 404 as
// the ordinary "not published here" and moves on. A 502 in its place is a
// server fault the operator has to chase, on every arch and component a mirror
// legitimately lacks.
var errUpstreamNotFound = errors.New("the upstream does not publish this")

// requiresIdentityEncoding reports whether a type's upstream bytes have to
// arrive untransformed.
//
// freebsd is one, and it is the type whose archives carry FreeBSD's own
// signature as a tar member rather than beside it. A body the transport
// decoded is not the body that was signed, and the client reports the
// difference as a signature failure against bodega. rpm is the other: every
// file it fetches is verified against a checksum repomd.xml or primary gives
// the bytes as published, and a .gz the transport unpacked would fail it.
// Every other type verifies against a digest bodega records after the decode,
// so an encoding negotiated on the wire costs them nothing.
func requiresIdentityEncoding(regType string) bool {
	return regType == manifest.TypeFreeBSD || regType == manifest.TypeRpm
}

// maxUpstreamBody caps an upstream body a caller reads into memory whole.
//
// It covers the two metadata fetches that have to parse what they get — the
// npm packument and the pypi simple index — and no longer covers artifacts:
// proxyOrResolve spools those to disk and streams them, so their size is
// bounded by the spool filesystem rather than by process memory.
//
// Exceeding it is an error, never a truncation. io.LimitReader reports EOF at
// its limit and io.ReadAll returns that as a complete body with a nil error,
// which is indistinguishable downstream from a whole body.
//
// A variable rather than a constant so a test can drive the over-limit path
// without moving a quarter of a gigabyte through it. Nothing in the shipped
// binary assigns to it.
var maxUpstreamBody int64 = 256 << 20

// upstreamGuard is the check every upstream fetch clears before a request
// leaves the process, held in a variable so a test can point a fixture archive
// at a loopback listener — the case the real guard exists to refuse.
//
// Nothing in the shipped binary rebinds it: no config value reaches it, it is
// unexported, and internal/server has no non-test caller that assigns to it.
var upstreamGuard = validateUpstreamURL

// upstreamStream is one upstream response whose body has not been read. The
// caller closes body.
type upstreamStream struct {
	// url is the address that answered, which is the last hop of any redirect
	// chain and not necessarily the one bodega composed. The two are the same
	// artifact only in the sense that one pointed at the other: a redirector
	// supplies no bytes, so crediting it in the trail names a host an incident
	// would then go and look at for content it never held.
	url           string
	body          io.ReadCloser
	contentType   string
	contentLength int64 // -1 when the upstream declared none
}

// openUpstream performs the fetch and maps its status, leaving the body for
// the caller to read or to stream. It is the one place the SSRF guard and the
// 404-versus-outage distinction live.
func openUpstream(ctx context.Context, rawURL string, identity bool) (*upstreamStream, error) {
	return openUpstreamVia(ctx, upstreamClient, upstreamGuard, rawURL, identity)
}

// openUpstreamVia is openUpstream with the client and guard named, for the one
// route whose upstream is held to a different scheme rule. See
// distfilesGuard.
func openUpstreamVia(ctx context.Context, client *http.Client, guard func(string) error, rawURL string, identity bool) (*upstreamStream, error) {
	if err := guard(rawURL); err != nil {
		return nil, atUpstream(rawURL, err)
	}
	//nolint:gosec // G704: rawURL was just validated by validateUpstreamURL above (https-only, non-loopback, non-private).
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", policy.UserAgent)
	if identity {
		// Go's transport adds "Accept-Encoding: gzip" on its own and decodes
		// the answer transparently, so a caller that says nothing relays and
		// caches whatever the transport produced rather than what the upstream
		// served. Setting the header explicitly turns both halves off: net/http
		// leaves a request that names its own encoding alone.
		req.Header.Set("Accept-Encoding", "identity")
	}

	resp, err := doUpstream(client, req)
	if err != nil {
		return nil, err
	}

	// resp.Request is the last request in the chain, so its URL is the server
	// that produced this answer. It is nil for no response net/http returns, but
	// the fallback keeps a future transport from leaving the field empty.
	answered := answeredURL(resp, rawURL)

	// Ahead of the identity check: a rate-limit answer has no artifact body to
	// protect, and a CDN that gzips its error page would otherwise turn
	// "wait" into "misconfigured upstream".
	if resp.StatusCode == http.StatusTooManyRequests ||
		(resp.StatusCode == http.StatusServiceUnavailable && resp.Header.Get("Retry-After") != "") {
		resp.Body.Close()
		return nil, atUpstream(answered, &upstreamRateLimited{url: rawURL, status: resp.StatusCode, retryAfter: resp.Header.Get("Retry-After")})
	}

	if resp.StatusCode == http.StatusNotFound {
		resp.Body.Close()
		return nil, atUpstream(answered, fmt.Errorf("%w: %s returned 404", errUpstreamNotFound, rawURL))
	}
	if resp.StatusCode != http.StatusOK {
		resp.Body.Close()
		return nil, atUpstream(answered, &upstreamStatusError{url: rawURL, status: resp.StatusCode})
	}

	// After the status: the identity rule protects artifact bytes, and only a
	// 200 carries any. A CDN that gzips its 404 or 5xx page has still said
	// "missing" or "failing", and the not-found record reads that status.
	if identity {
		if enc := resp.Header.Get("Content-Encoding"); enc != "" && !strings.EqualFold(enc, "identity") {
			resp.Body.Close()
			return nil, atUpstream(answered, afterAnswer(fmt.Errorf("upstream answered with Content-Encoding %q after identity was asked for: %s — "+
				"these bytes carry their own signature and decoding them would cache something the repository never signed. "+
				"Point the entry at an origin rather than at a rewriting proxy", enc, rawURL)))
		}
	}

	return &upstreamStream{
		url:           answered,
		body:          resp.Body,
		contentType:   resp.Header.Get("Content-Type"),
		contentLength: resp.ContentLength,
	}, nil
}

// upstreamRateLimited is an upstream telling bodega to slow down: a 429, or a
// 503 that says when to come back. It is kept apart from the other non-200s
// because the client's right move differs: an outage is worth reporting, a
// rate limit is worth waiting out, and a 502 tells a build tool the former.
type upstreamRateLimited struct {
	url        string
	status     int
	retryAfter string // as the upstream sent it; empty when it sent none
}

func (e *upstreamRateLimited) Error() string {
	return fmt.Sprintf("upstream returned %d with Retry-After %q: %s", e.status, e.retryAfter, e.url)
}

// upstreamStatusError is an upstream answering with a status bodega neither
// serves nor relays. Its code is kept so a 5xx can be told from a 403: the
// first is the upstream failing, the second is the upstream answering.
type upstreamStatusError struct {
	url    string
	status int
}

func (e *upstreamStatusError) Error() string {
	return fmt.Sprintf("upstream returned %d: %s", e.status, e.url)
}

// upstreamEndpointError carries the host:port an upstream failure happened at
// beside the error itself. The
// public 502 is built from these fields, never from err's text, so the
// endpoint is recorded where the attempt is made: after a fallback or a
// redirect, or inside a resolver's own read, nothing downstream can recover
// which server was being talked to.
//
// Error and Unwrap pass err through unchanged, so log lines and every
// errors.Is and errors.As test read the failure as they would unwrapped.
//
// status is an HTTP answer the public body names that no upstreamStatusError
// carries, because that type steers not-found and stale-cache handling and a
// token service's or a challenge's status must not. diag, when set, is the
// error the body is classified from where err deliberately drops its identity.
type upstreamEndpointError struct {
	endpoint string
	status   int
	diag     error
	err      error
}

func (e *upstreamEndpointError) Error() string { return e.err.Error() }
func (e *upstreamEndpointError) Unwrap() error { return e.err }

// atUpstream records rawURL's endpoint on err. An error that already names
// one keeps it: the innermost attempt is the one that failed.
func atUpstream(rawURL string, err error) error {
	if err == nil {
		return nil
	}
	var known *upstreamEndpointError
	if errors.As(err, &known) {
		return err
	}
	return &upstreamEndpointError{endpoint: hostPort(rawURL), err: err}
}

// sentBy is atUpstream for a document whose respondent may be unknown, as a
// cached copy is: with none it leaves err for an outer caller to place.
func sentBy(respondent string, err error) error {
	if hostPort(respondent) == "" {
		return err
	}
	return atUpstream(respondent, err)
}

// answeredStatus is err recorded as rawURL answering HTTP status, for the
// public body alone: no errors.As test that steers the fetch can see it.
func answeredStatus(rawURL string, status int, err error) error {
	return &upstreamEndpointError{endpoint: hostPort(rawURL), status: status, err: err}
}

// detachUpstream is cause's text inside msg with none of its identity, so a
// caller suppressing errUpstreamNotFound or a rate limit still hands the
// public body the endpoint and cause it would have named.
func detachUpstream(cause error, msg string) error {
	flat := errors.New(msg + ": " + cause.Error())
	var at *upstreamEndpointError
	if !errors.As(cause, &at) {
		return flat
	}
	return &upstreamEndpointError{endpoint: at.endpoint, diag: cause, err: flat}
}

// endpointBody tags every failed read of a response body with the endpoint
// that sent it. A body is read long after the request returns, by callers that
// no longer hold the response, so this is the only place that still knows
// which server a cut transfer came from. io.EOF passes untouched: readers
// compare it with ==.
type endpointBody struct {
	io.ReadCloser
	endpoint string
}

func (b *endpointBody) Read(p []byte) (int, error) {
	n, err := b.ReadCloser.Read(p)
	if err != nil && err != io.EOF {
		err = atUpstream(b.endpoint, err)
	}
	return n, err
}

// doUpstream sends req through client and, on failure, records the endpoint
// that failed. A refused redirect carries the raw Location header in
// url.Error.URL, which may be relative, so it is resolved against the request
// that received the redirect rather than the one bodega sent first.
func doUpstream(client *http.Client, req *http.Request) (*http.Response, error) {
	//nolint:gosec // G704: every caller passed rawURL through its upstream guard, and the client guards each redirect hop.
	resp, err := client.Do(req)
	if err == nil {
		resp.Body = &endpointBody{ReadCloser: resp.Body, endpoint: answeredURL(resp, req.URL.String())}
		return resp, nil
	}
	return nil, &upstreamEndpointError{endpoint: hostPort(failedURL(req, resp, err)), err: err}
}

// failedURL is the URL of the hop err failed on. net/http returns the
// redirecting response alongside a CheckRedirect refusal, and that response's
// request is the hop the Location is relative to.
func failedURL(req *http.Request, resp *http.Response, err error) string {
	var uerr *url.Error
	if !errors.As(err, &uerr) {
		return req.URL.String()
	}
	base := req.URL
	if resp != nil && resp.Request != nil && resp.Request.URL != nil {
		base = resp.Request.URL
	}
	ref, perr := url.Parse(uerr.URL)
	if perr != nil {
		return base.String()
	}
	return base.ResolveReference(ref).String()
}

// writeUpstreamUnreachable answers a client whose upstream could not be read
// with a 502 naming the host and why, so the person at the client can tell an
// outage from a DNS or firewall fault without the server log.
//
// The body goes to anyone who can reach the route, and an upstream URL may
// carry userinfo, so it is built from parsed parts and never from err's text:
// the host and port, one fixed cause, and the next step.
func writeUpstreamUnreachable(w http.ResponseWriter, what string, err error, fallbackURL string) {
	if c, ok := w.(*capturedResponse); ok {
		c.upstreamErr = err
	}
	host := upstreamHostIn(err, fallbackURL)
	cause, step := upstreamFailureCause(err)
	http.Error(w, fmt.Sprintf("%s: %s: %s. Nothing is cached for this request; %s.", what, host, cause, step),
		http.StatusBadGateway)
}

// spoolLocalError is a fill that failed on this server's own disk: the spool
// file could not be created or written. It is not an upstream failure, and
// answering it as one (502 "pypi.org:443: unreachable") sent operators to
// check DNS and firewalls while the fault was a storage directory's owner.
type spoolLocalError struct{ err error }

func (e *spoolLocalError) Error() string { return e.err.Error() }
func (e *spoolLocalError) Unwrap() error { return e.err }

// recordingWriter keeps the first error its writer returned, so a copy that
// failed can be told apart from one whose reader failed.
type recordingWriter struct {
	w   io.Writer
	err error
}

func (rw *recordingWriter) Write(p []byte) (int, error) {
	n, err := rw.w.Write(p)
	if err != nil && rw.err == nil {
		rw.err = err
	}
	return n, err
}

// writeSpoolLocalFailure answers a fill this server could not write with a
// 500 that says so. The body names the class of fault and not the path: it
// goes to any client of the route, and the log line carries the path.
func writeSpoolLocalFailure(w http.ResponseWriter, e *spoolLocalError) {
	cause := "a local write error"
	switch {
	case errors.Is(e, fs.ErrPermission):
		cause = "permission denied"
	case errors.Is(e, syscall.ENOSPC), errors.Is(e, syscall.EDQUOT):
		cause = "no space left"
	case errors.Is(e, fs.ErrNotExist):
		cause = "the directory does not exist"
	}
	http.Error(w, fmt.Sprintf("cache write failed on this server: %s writing its spool directory (spool_dir, by default "+
		"<storage_path>/tmp). The upstream was not the fault and nothing is cached for this request; check that the serving "+
		"account owns storage_path and spool_dir, and that the filesystem has room.", cause), http.StatusInternalServerError)
}

// capturedDiagnosis is err, as a handler's caller reports a response it
// captured, carrying the upstream failure that response's 502 was built from.
// Only the public body reads it: err's text and identity are what the caller
// logs and tests, and the captured status is bodega's own, never upstream's.
func capturedDiagnosis(c *capturedResponse, err error) error {
	if c.upstreamErr == nil {
		return err
	}
	return &upstreamEndpointError{endpoint: upstreamHostFrom(c.upstreamErr), diag: c.upstreamErr, err: err}
}

// upstreamHostIn is host:port of the upstream err failed against, taken from
// the error where it carries an address, since a fallback in the fetch order or
// a resolver's index read may be a different host from fallbackURL.
func upstreamHostIn(err error, fallbackURL string) string {
	if h := upstreamHostFrom(err); h != "" {
		return h
	}
	if h := hostPort(fallbackURL); h != "" {
		return h
	}
	var dns *net.DNSError
	if errors.As(err, &dns) && dns.Name != "" && !strings.ContainsAny(dns.Name, "/@ ") {
		return dns.Name
	}
	return "the upstream"
}

// upstreamHostFrom is the host:port err itself records, or "" when it names
// none.
func upstreamHostFrom(err error) string {
	var at *upstreamEndpointError
	if errors.As(err, &at) && at.endpoint != "" {
		return at.endpoint
	}
	var status *upstreamStatusError
	if errors.As(err, &status) {
		if h := hostPort(status.url); h != "" {
			return h
		}
	}
	var uerr *url.Error
	if errors.As(err, &uerr) {
		if h := hostPort(uerr.URL); h != "" {
			return h
		}
	}
	return ""
}

// hostPort is rawURL's host and port, the scheme's port filled in when the URL
// names none. Userinfo, path and query are dropped by construction.
func hostPort(rawURL string) string {
	u, err := url.Parse(rawURL)
	if err != nil || u.Hostname() == "" {
		return ""
	}
	port := u.Port()
	if port == "" {
		switch u.Scheme {
		case "https":
			port = "443"
		case "http":
			port = "80"
		default:
			return u.Hostname()
		}
	}
	return net.JoinHostPort(u.Hostname(), port)
}

// upstreamFailureCause classifies err into a fixed phrase and the step that
// phrase calls for. DNS is tested ahead of the timeout because a lookup that
// timed out is still a resolver fault, and TLS ahead of it for the same reason.
func upstreamFailureCause(err error) (cause, step string) {
	const route = "check this server's route to that host (DNS, firewall, proxy), or retry once it is back"
	var at *upstreamEndpointError
	if errors.As(err, &at) {
		if at.diag != nil {
			return upstreamFailureCause(at.diag)
		}
		if at.status != 0 {
			return answeredStatusCause(at.status)
		}
	}
	var status *upstreamStatusError
	if errors.As(err, &status) {
		return answeredStatusCause(status.status)
	}
	var limited *upstreamRateLimited
	if errors.As(err, &limited) {
		return answeredStatusCause(limited.status)
	}
	var dns *net.DNSError
	if errors.As(err, &dns) {
		return "DNS lookup failed", route
	}
	if errors.Is(err, syscall.ECONNREFUSED) {
		return "connection refused", route
	}
	var (
		recordErr  tls.RecordHeaderError
		alertErr   tls.AlertError
		verifyErr  *tls.CertificateVerificationError
		unknownCA  x509.UnknownAuthorityError
		hostErr    x509.HostnameError
		invalidErr x509.CertificateInvalidError
	)
	if isTLSAlert(err) || errors.As(err, &recordErr) || errors.As(err, &alertErr) || errors.As(err, &verifyErr) ||
		errors.As(err, &unknownCA) || errors.As(err, &hostErr) || errors.As(err, &invalidErr) {
		return "TLS handshake failed", route
	}
	var nerr net.Error
	if errors.Is(err, context.DeadlineExceeded) || (errors.As(err, &nerr) && nerr.Timeout()) {
		return "timed out", route
	}
	return "unreachable", route
}

// isTLSAlert reports an alert crypto/tls sent or received during a handshake.
// It returns those as a net.OpError around an unexported alert type, so the
// op names it: these two are written by crypto/tls alone. Every node of the
// chain is visited because errors.As stops at the first net.OpError, and
// net/http wraps a TLS failure to an HTTPS proxy in a "proxyconnect" one. A
// bare io.EOF is never TLS here: every read on every connection returns the
// same value.
func isTLSAlert(err error) bool {
	if err == nil {
		return false
	}
	if op, ok := err.(*net.OpError); ok && (op.Op == "remote error" || op.Op == "local error") {
		return true
	}
	switch u := err.(type) {
	case interface{ Unwrap() error }:
		return isTLSAlert(u.Unwrap())
	case interface{ Unwrap() []error }:
		for _, e := range u.Unwrap() {
			if isTLSAlert(e) {
				return true
			}
		}
	}
	return false
}

func answeredStatusCause(status int) (cause, step string) {
	if text := http.StatusText(status); text != "" {
		return fmt.Sprintf("upstream answered HTTP %d %s", status, text), "retry once it is back"
	}
	return fmt.Sprintf("upstream answered HTTP %d", status), "retry once it is back"
}

// defaultRateLimitRetryAfter is the interval bodega tells a client to wait
// when the upstream rate-limited it without saying for how long.
const defaultRateLimitRetryAfter = "60"

// clientRetryAfter is the Retry-After the client is handed: the upstream's
// value as sent, so a client honoring it waits exactly as long as the upstream
// asked. net/http's client has already refused CR and LF in it, and its
// server rewrites them on output, so relaying it cannot split the response.
func (e *upstreamRateLimited) clientRetryAfter() string {
	if e.retryAfter == "" {
		return defaultRateLimitRetryAfter
	}
	return e.retryAfter
}

func isDeltaSeconds(v string) bool {
	return v != "" && strings.Trim(v, "0123456789") == ""
}

// writeRateLimited answers a client whose fetch the upstream rate-limited.
// 503 rather than 502: Maven, Gradle and pip back off and retry a 503 that
// carries Retry-After, and they report a 502 as the repository being down.
//
// The body quotes the interval only in one of RFC 9110's two forms. Anything
// else is upstream text that may name a host, and the body goes to whoever
// can reach the route, so it points at the header instead.
func writeRateLimited(w http.ResponseWriter, err error, limited *upstreamRateLimited) {
	if c, ok := w.(*capturedResponse); ok {
		c.upstreamErr = err
	}
	retry := limited.clientRetryAfter()
	wait := "the interval in its Retry-After header"
	if isDeltaSeconds(retry) {
		wait = retry + " seconds"
	} else if _, err := http.ParseTime(retry); err == nil {
		wait = retry
	}
	w.Header().Set("Retry-After", retry)
	http.Error(w, "the upstream is rate-limiting bodega and nothing is cached for this request; retry after "+wait+".",
		http.StatusServiceUnavailable)
}

// spooledUpstream is an upstream body written to a temp file, with the digest
// computed on the way through.
//
// Disk rather than memory is what removes the size ceiling: an artifact costs
// one copy buffer of process memory whatever its length, so a handful of
// concurrent large fetches no longer takes the process out. What it costs
// instead is disk under spool_dir, which spoolLimiter is the bound on.
type spooledUpstream struct {
	file   *os.File
	size   int64
	sha256 string
	res    *spoolReservation
}

func (sp *spooledUpstream) path() string { return sp.file.Name() }

// close removes the spool file and returns its bytes to the shared budget. The
// name is read before the descriptor is closed because that is the only handle
// on it: the file is not unlinked at creation, since PutFile takes a path.
func (sp *spooledUpstream) close() {
	name := sp.file.Name()
	_ = sp.file.Close()
	_ = os.Remove(name)
	sp.res.release()
}

// spoolUpstream copies an upstream body to a file under spool_dir, hashing as
// it goes, and returns it positioned at EOF. It is bounded on both axes by
// s.spool: one artifact against spool_max_artifact_bytes, every fetch in
// flight against the shared spool_max_total_bytes budget.
//
// A body shorter than the length the upstream declared is a cut transfer and
// fails here rather than being cached: chunked and transparently-decompressed
// responses report -1 and are exempt, so this only fires where the upstream
// stated a number. Caching short bytes was the failure that made every later
// fetch of the real artifact fail verification against the truncated digest.
func (s *Server) spoolUpstream(up *upstreamStream) (*spooledUpstream, error) {
	res, err := s.spool.begin(up.contentLength)
	if err != nil {
		return nil, err
	}
	f, err := os.CreateTemp(s.spool.dir, "bodega-upstream-*")
	if err != nil {
		res.release()
		return nil, &spoolLocalError{err: fmt.Errorf("create spool file in %s: %w", s.spool.dir, err)}
	}
	sp := &spooledUpstream{file: f, res: res}

	h := sha256.New()
	fw := &recordingWriter{w: f}
	sw := &spoolWriter{w: io.MultiWriter(fw, h), res: res, max: s.spool.maxArtifact}
	n, err := io.Copy(sw, up.body)
	sp.size = n
	if err != nil && fw.err != nil {
		// The disk refused the bytes, not the upstream: reported as a read
		// of the upstream body, it sent the operator to the network.
		sp.close()
		return nil, &spoolLocalError{err: fmt.Errorf("write spool file in %s after %d bytes: %w", s.spool.dir, n, fw.err)}
	}
	if err != nil {
		// A spool refusal is not a cut transfer and must not be reported as
		// one: the message below tells an operator to go and check the
		// upstream, which is the wrong place to look when the bound that
		// fired is this host's.
		if spoolDenialReason(err) != "" {
			sp.close()
			return nil, err
		}
		// net/http reports a cut transfer as ErrUnexpectedEOF here, before the
		// declared-length check below ever runs, so this message has to carry
		// the same fact: the spool is removed and nothing was cached.
		sp.close()
		return nil, atUpstream(up.url, fmt.Errorf("read upstream body from %s after %d bytes: %w — nothing was cached; retry, and check the upstream if it repeats", up.url, n, err))
	}
	if up.contentLength >= 0 && n != up.contentLength {
		sp.close()
		return nil, atUpstream(up.url, fmt.Errorf("upstream sent %d bytes against a declared Content-Length of %d: %s — the transfer was cut and nothing was cached; retry, and check the upstream if it repeats",
			n, up.contentLength, up.url))
	}
	sp.sha256 = hex.EncodeToString(h.Sum(nil))
	return sp, nil
}

// fetchUpstream downloads a URL into memory and returns the body bytes and
// content type. For a caller that has to parse what it gets; an artifact goes
// through openUpstream and spoolUpstream instead.
func fetchUpstream(ctx context.Context, rawURL string) ([]byte, string, error) {
	up, err := openUpstream(ctx, rawURL, false)
	if err != nil {
		return nil, "", err
	}
	defer up.body.Close()

	// A declared length over the cap is refusable before a byte is read.
	if up.contentLength > maxUpstreamBody {
		return nil, "", atUpstream(up.url, fmt.Errorf("upstream declares %d bytes, over bodega's %d-byte buffer: %s — nothing was cached; this response has to be parsed in memory and cannot carry that much",
			up.contentLength, maxUpstreamBody, rawURL))
	}

	// One byte past the cap. Anything read there means the body was longer
	// than the buffer, which has to fail rather than return short bytes the
	// checksum would then bless.
	data, err := io.ReadAll(io.LimitReader(up.body, maxUpstreamBody+1))
	if err != nil {
		return nil, "", atUpstream(up.url, fmt.Errorf("read upstream body: %w", err))
	}
	if int64(len(data)) > maxUpstreamBody {
		return nil, "", atUpstream(up.url, fmt.Errorf("upstream body exceeds bodega's %d-byte buffer: %s — nothing was cached; fetch this artifact out of band or serve it from storage",
			maxUpstreamBody, rawURL))
	}
	// A body shorter than the length the upstream declared is a cut transfer.
	// Chunked and transparently-decompressed responses report -1 and are
	// exempt, so this only fires where the upstream stated a number.
	if up.contentLength >= 0 && int64(len(data)) != up.contentLength {
		return nil, "", atUpstream(up.url, fmt.Errorf("upstream sent %d bytes against a declared Content-Length of %d: %s — the transfer was cut and nothing was cached; retry, and check the upstream if it repeats",
			len(data), up.contentLength, rawURL))
	}

	return data, up.contentType, nil
}

// verifyProxyChecksum verifies a fetched artifact's SHA-256 against the stored
// checksum in the audit DB. On first fetch (no stored checksum) it returns
// pin, which stores the computed digest, for the caller to run once nothing
// else refuses the bytes: a pin taken on bytes a later gate refuses would hold
// every honest fetch after it to those bytes. On mismatch, returns an error —
// the caller must NOT cache or serve the artifact.
//
// It takes the digest rather than the bytes: the artifact is streamed to a
// spool file and hashed on the way, so nothing here ever holds it.
//
// Only runs for immutable resources (versioned artifacts). Mutable resources
// (list files, indexes) change by design and are not checksummed.
func (s *Server) verifyProxyChecksum(ctx context.Context, s3Key, computed string, immutable bool) (pin func(), err error) {
	if !immutable {
		return nil, nil // mutable resources are not checksummed
	}
	if s.auditDB == nil {
		return nil, nil // no audit DB, skip verification
	}

	// Look up stored checksum.
	stored, err := s.auditDB.GetChecksum(ctx, s3Key)
	if err != nil {
		s.logFor(ctx).Error("checksum DB unavailable, refusing to serve immutable resource", "key", s3Key, "error", err)
		return nil, fmt.Errorf("checksum lookup unavailable: %w", err)
	}

	// A row with no value is a digest an operator cleared to escape an upstream
	// that republished different bytes. The row itself is kept because the apt
	// index reads it to tell a mirrored .deb from a built one, so "no digest"
	// arrives as a blank value rather than a missing row and takes the
	// first-fetch path (#225).
	if stored == nil || stored.Value == "" {
		// First fetch — store the computed checksum.
		return func() {
			pkgType, pkgName, pkgVersion := manifest.ParseKey(s3Key)
			if err := s.auditDB.StoreChecksum(ctx, s3Key, pkgType, pkgName, pkgVersion, "sha256", computed, "computed"); err != nil {
				s.logFor(ctx).Warn("failed to store checksum", "key", s3Key, "error", err)
			} else {
				s.logFor(ctx).Info("checksum stored", "key", s3Key, "sha256", computed[:12]+"...")
			}
		}, nil
	}

	// Verify against stored checksum.
	if stored.Value != computed {
		incident := audit.NewIncidentID()
		// Record the mismatch in the audit trail.
		if s.auditDB != nil {
			details, _ := json.Marshal(map[string]string{
				"expected":   stored.Value,
				"computed":   computed,
				"object_key": s3Key,
				"incident":   incident,
			})
			_ = s.auditDB.Record(ctx, audit.Event{
				EventType:  audit.EventCache,
				PkgType:    stored.PkgType,
				PkgName:    stored.PkgName,
				PkgVersion: stored.PkgVersion,
				Status:     audit.CacheChecksumMismatch,
				Details:    string(details),
			})
		}
		return nil, &checksumMismatchError{incident: incident,
			msg: fmt.Sprintf("sha256 mismatch for %s: stored=%s computed=%s", s3Key, shortDigest(stored.Value), shortDigest(computed))}
	}

	s.logFor(ctx).Debug("checksum verified", "key", s3Key)
	return nil, nil
}

// shortDigest is the leading hex of a digest, enough to name which two
// disagreed without printing two 64-character strings.
//
// It takes the whole value when it is shorter. A stored value is whatever the
// table holds, and a panic on the slice would turn the refusal into a dropped
// connection, which a client reports as a network fault rather than as the
// checksum gate saying no.
func shortDigest(v string) string {
	if len(v) <= 12 {
		return v
	}
	return v[:12] + "..."
}

// upstreamPolicyVerdict is the allow-list decision for one candidate, with no
// response written and no discovery row. Decisions are:
//
//	no_policy : the type is in open admission mode, so no rule was required
//	allowed   : a rule matched
//	denied    : the type is in listed mode and no rule matched; the caller must refuse
//
// A non-nil error means the check itself could not run, which is a 500 rather
// than a refusal — the caller decides. It is separate from
// enforceUpstreamPolicyRecording because the apt pool probe checks several candidates
// to answer one request: recording a row per candidate would count one client
// fetch as many, and the row is written once by the fetch that follows.
func (s *Server) upstreamPolicyVerdict(ctx context.Context, regType, policyCandidate string) (string, bool, error) {
	listed, listedErr := s.policy.Listed(ctx, regType)
	if listedErr != nil {
		s.logFor(ctx).Error("policy rules lookup failed", "error", listedErr)
	}
	err := s.policy.Check(ctx, regType, policyCandidate)
	violation := err != nil && policy.IsViolation(err)
	if err != nil && !violation {
		return "", false, err
	}
	return classifyDecision(listed, violation), violation, nil
}

// enforceUpstreamPolicyRecording runs the allow-list check and writes the
// discovery row for one upstream attempt, returning false when it has already
// written the response and the caller must stop.
//
// A nil checker or an empty regType means policy is disabled (opt-in feature).
// discover_mode decides whether the attempt is recorded and nothing else: a
// violation is refused at every mode.
//
// It is a method rather than inline in proxyOrCache because the git smart-HTTP
// handler never reaches proxyOrCache: it execs git-http-backend against a local
// mirror instead of fetching an object. Two copies of an allow-list gate is one
// copy that stops matching the other.
//
// record exists for a protocol whose single client operation reaches the gate
// more than once. One `git clone` is two requests, an info/refs GET and a
// git-upload-pack POST, and both have to pass the allow-list. Recording both
// would make the discovery table count protocol legs for git and requests for
// every other type, so an operator comparing counts across types reads git as
// twice as busy as it is. The refusal is unconditional; only the row is not.
//
// proxyOrResolve does not call this. It cannot name its upstream URL until
// after the gate has run, so it drives upstreamPolicyGate and
// recordUpstreamAttempt directly.
//
// It returns the decision it recorded, for an admission row written after it.
func (s *Server) enforceUpstreamPolicyRecording(w http.ResponseWriter, r *http.Request, regType, upstreamURL, policyCandidate, discoveryPkgName, s3Key string, record bool) (string, bool) {
	decision, ok := s.upstreamPolicyGate(w, r, regType, upstreamURL, policyCandidate, discoveryPkgName, s3Key, record, nil, nil)
	if !ok {
		return "", false
	}
	if record {
		s.recordUpstreamAttempt(r, regType, upstreamURL, policyCandidate, discoveryPkgName, s3Key, decision)
	}
	return decision, true
}

// upstreamPolicyGate is the refusal half of enforceUpstreamPolicyRecording: the verdict,
// the 403 and the denial row, with the allowed case's discovery row left to the
// caller. It returns the decision the caller should record and false once it
// has written the response.
//
// The split exists so a caller that cannot name its upstream URL yet can still
// be refused before it goes looking for one. proxyOrResolve is that caller: for
// pypi the URL comes back from a fetch of the simple index, so a gate that
// needed the URL first would let the denied name reach the index host.
// A refusal records what it knows, which on that path is no URL at all; the
// allowed case records once the resolver has produced one.
//
// A violation on a request an active allow-list override or baseline answers
// for is let through with decision denied, which is the allow-list's verdict
// and what the discovery row should say; versionPolicyGate records it on the
// admission row as overridden or baseline. The override is consulted first,
// the order admission uses. A nil lookup means no request on that route can
// carry the override or the mark.
func (s *Server) upstreamPolicyGate(w http.ResponseWriter, r *http.Request, regType, upstreamURL, policyCandidate, discoveryPkgName, s3Key string, record bool, baseline baselineLookup, override overrideLookup) (string, bool) {
	if s.policy == nil || regType == "" || policyCandidate == "" {
		return "", true
	}
	// Detached, for the reason recordCacheHit detaches: net/http cancels
	// r.Context() the moment the client hangs up, and on a cold rule cache the
	// verdict is a database read. Run on the request context it fails, the
	// handler answers 500 and returns above the deny branch, so the 403 and
	// its row are both lost for the scanner-shaped callers the row exists to
	// name.
	ctx, cancel := auditContext(r)
	defer cancel()
	decision, violation, err := s.upstreamPolicyVerdict(ctx, regType, policyCandidate)
	if err != nil {
		s.logFor(r.Context()).Error("policy check failed", "error", err)
		http.Error(w, "policy check failed", http.StatusInternalServerError)
		return "", false
	}
	if violation && override != nil {
		if o, ok := override(); ok {
			s.noteFor(r.Context()).Warn("upstream admitted past the allow-list by override", "type", regType,
				"candidate", policyCandidate, "key", s3Key, "override", o.ID)
			return decision, true
		}
	}
	if violation && baseline != nil {
		if _, marked := baseline(); marked {
			s.noteFor(r.Context()).Warn("upstream admitted past the allow-list as baseline", "type", regType,
				"candidate", policyCandidate, "key", s3Key)
			return decision, true
		}
	}
	if violation {
		if record {
			s.recordDiscovery(ctx, r, regType, upstreamURL, policyCandidate, discoveryPkgName, s3Key, decision)
		}
		// The URL is omitted rather than logged empty, for the reason the
		// cache-miss line above omits it: on the pypi path only the resolver
		// can produce one, and it is the refusal that stops it from running.
		// url="" reads as a bug in the refusal to whoever is holding the log.
		blocked := []any{"type", regType, "candidate", policyCandidate}
		if upstreamURL != "" {
			blocked = append(blocked, "url", upstreamURL)
		}
		f := allowListRefusal(regType, policyCandidate, discoveryPkgName, versionFromKey(s3Key))
		blocked = append(blocked, "incident", f.incident)
		s.logFor(r.Context()).Warn("upstream blocked by policy", blocked...)
		s.recordPolicyViolation(r, regType, policyCandidate, upstreamURL, f.incident)
		name := discoveryPkgName
		if name == "" {
			_, name, _ = manifest.ParseKey(s3Key)
		}
		if name == "" {
			name = policyCandidate
		}
		s.queueRefusal(r, audit.QueueRefusal{PkgType: regType, PkgName: name, PkgVersion: f.version,
			Check: admit.QueueAllowList, Pattern: queuePattern(regType, upstreamURL, policyCandidate, name),
			Detail: f.reason, Incident: f.incident})
		f.write(w, r)
		return decision, false
	}
	return decision, true
}

// fetchGatedTypes are the types whose proxy fill runs the age and OSV checks:
// the ones the age gate can date, which are also the ones whose storage key
// names the version being fetched. A freebsd key's version slot holds the ABI,
// and checking an advisory against that would answer for the wrong thing.
// rpm's key names the version too, and the time and ecosystem a fill is judged
// by arrive on the request; see withRpmFill.
var fetchGatedTypes = map[string]bool{
	manifest.TypeNpm:      true,
	manifest.TypePypi:     true,
	manifest.TypeGomod:    true,
	manifest.TypeCargo:    true,
	manifest.TypeMaven:    true,
	manifest.TypeRubygems: true,
	manifest.TypeComposer: true,
	manifest.TypeRpm:      true,
}

// fetchCheckers is admit.VersionCheckers, held in a variable because the age
// gate dates a version against the public registries: a test points it at
// checkers it controls rather than reaching the internet.
var fetchCheckers = admit.VersionCheckers

// datedThroughUpstream sends the age gate's reads through the proxy's own
// transport and guard. A gem is dated at rubygems_upstream, a Maven artifact
// at maven_upstreams and a Composer archive at composer_upstream, the hosts
// their bytes or metadata come from, so that read is held to
// upstream_connect_timeout and the redirect guard as the fetch it gates is.
func datedThroughUpstream(checkers []policy.VersionChecker) {
	for _, c := range checkers {
		if ac, ok := c.(*policy.AgeChecker); ok {
			ac.HTTP = publishTimeClient
		}
	}
}

// fillAdmission is the version a proxy fill was admitted as, carried from the
// gate to the pin so both name it the same way. Zero when no row was written.
type fillAdmission struct {
	typ, name, version string
	// signed is the sha256:{hex} the admission verified a publisher signed
	// for these bytes, held against the bytes the fill then fetches.
	signed string
	// row is the admission the gate wrote, for a fill that holds the bytes
	// to what a check recorded: the checksum database's hashes for a Go
	// module. Zero when no row was written.
	row audit.Admission
}

// fillIdentity names the version an immutable proxy request fetches. The name
// is the one the route read off the request, which is what the allow-list and
// discovery use; the key supplies the version, and for pypi the filename does,
// because ParseKey places wheels only and an sdist is fetched the same way.
func fillIdentity(regType, name, s3Key string) fillAdmission {
	keyType, keyName, version := manifest.ParseKey(s3Key)
	if regType == "" {
		regType = keyType
	}
	if name == "" {
		name = keyName
	}
	if regType == manifest.TypePypi {
		_, version = wheelIdentity(path.Base(s3Key))
	}
	return fillAdmission{typ: regType, name: name, version: version}
}

// allowListVerdict renders the decision upstreamPolicyGate reached as the
// allow-list entry of an admission row.
func allowListVerdict(decision, candidate string) audit.AdmissionCheck {
	switch decision {
	case audit.DecisionAllowed:
		return admit.AllowListCheck(true, candidate, nil)
	case audit.DecisionNoPolicy:
		return admit.AllowListCheck(false, candidate, nil)
	case audit.DecisionDenied:
		return admit.AllowListCheck(true, candidate, &policy.ViolationError{Candidate: candidate})
	}
	return audit.AdmissionCheck{Check: audit.CheckAllowList, Action: audit.ActionNone,
		Status: audit.CheckNotEvaluated, Detail: "not run: no allow-list loaded"}
}

// versionPolicyGate is the proxy fill's admission: import's age and OSV checks
// on the version an immutable request is about to fetch, with the decision
// written to the admissions table whatever it is. A block is refused before
// the fetch, so the refused bytes never leave upstream; a warn is logged and
// the fetch goes ahead, since the client fetching has nowhere to read one.
//
// Mutable resources (a packument, an index, a version list) are not admitted:
// they are not artifacts, nothing pins them, and a row per refresh would bury
// the decisions an attestation cites.
func (s *Server) versionPolicyGate(w http.ResponseWriter, r *http.Request, regType, policyCandidate, name, s3Key, decision string, immutable bool, baseline baselineLookup, override overrideLookup) (fillAdmission, bool) {
	if s.auditDB == nil || !immutable {
		return fillAdmission{}, true
	}
	fill := fillIdentity(regType, name, s3Key)
	var checkers []policy.VersionChecker
	notRun := ""
	switch {
	case fetchGatedTypes[fill.typ] && fill.version != "":
		checkers = fetchCheckers(s.cfg, s.auditDB)
		if fill.typ == manifest.TypeRubygems || fill.typ == manifest.TypeMaven || fill.typ == manifest.TypeComposer {
			datedThroughUpstream(checkers)
		}
	case fill.typ == manifest.TypeHelm && fill.name != "":
		// The .prov and the chart's name are the two things a check can read
		// of a chart: the age gate cannot date one and OSV indexes none. The
		// .prov sits beside the chart URL of a named version, which only a
		// manifest-backed fill whose archive names one carries; the name every
		// fill has, so an archive without a version is judged by it too.
		checkers = []policy.VersionChecker{policy.NewNameSimilarityChecker(s.auditDB)}
		notRun = "not run: a helm proxy fill runs the name similarity check only"
		if _, ok := helmFillFrom(r.Context()); ok && fill.version != "" {
			checkers = append([]policy.VersionChecker{admit.ProvenanceChecker(s.cfg, s.auditDB)}, checkers...)
			notRun = "not run: a helm proxy fill runs the upstream provenance and name similarity checks only"
		}
	case fill.typ == manifest.TypeApt && fill.version != "":
		// Only a mirrored .deb reaches here with a version: bodega's own pool
		// is served from storage, and a dists/ key names none.
		if res, on := s.aptMirrorAge(r.Context(), s3Key); on {
			checkers = append(checkers, verdict{res})
		}
		if res, on := s.aptMirrorOSV(r.Context(), s3Key); on {
			checkers = append(checkers, verdict{res})
		}
	}
	switch {
	case checkers != nil:
	case fill.typ == manifest.TypeOCI:
		notRun = "not run: an oci blob or manifest by digest takes the verdict of the tag that resolved it"
	default:
		notRun = "not run: a " + fill.typ + " proxy fill names no version the age and OSV checks can evaluate"
	}
	ve := manifest.VersionEntry{Version: fill.version, Mode: manifest.ModeProxy}
	if fill.typ == manifest.TypeRpm {
		rpmFillFrom(r.Context()).describe(&ve)
	}
	if hf, ok := helmFillFrom(r.Context()); ok && fill.typ == manifest.TypeHelm && hf.Version == fill.version {
		ve.URL, ve.SHA256, ve.Checksum = hf.URL, hf.SHA256, hf.Checksum
	}
	if s.gomodUnpublished(r.Context(), checkers, fill, s3Key, ve) {
		http.Error(w, errUpstreamNotFound.Error(), http.StatusNotFound)
		return fill, false
	}
	_, row, ok := s.admitFillRow(w, r, fill, ve, checkers, notRun, decision, policyCandidate, baseline, override)
	fill.row = row
	fill.signed = row.SignedSubjectDigest()
	return fill, ok
}

// admitFill writes the admission row for one version and refuses it when a
// check blocked: versionPolicyGate's second half, shared with the oci tag,
// which names its version in the tag rather than in a storage key. check is
// the check that blocked, "" when none did.
func (s *Server) admitFill(w http.ResponseWriter, r *http.Request, fill fillAdmission, ve manifest.VersionEntry, checkers []policy.VersionChecker, notRun, decision, policyCandidate string, baseline baselineLookup, override overrideLookup) (check string, ok bool) {
	check, _, ok = s.admitFillRow(w, r, fill, ve, checkers, notRun, decision, policyCandidate, baseline, override)
	return check, ok
}

// admitFillRow is admitFill returning the row it wrote as well.
func (s *Server) admitFillRow(w http.ResponseWriter, r *http.Request, fill fillAdmission, ve manifest.VersionEntry, checkers []policy.VersionChecker, notRun, decision, policyCandidate string, baseline baselineLookup, override overrideLookup) (check string, row audit.Admission, ok bool) {
	if baseline != nil {
		if stored, ok := baseline(); ok {
			ve.Baseline, ve.BaselineAt = true, stored.BaselineAt
		}
	}
	allow := allowListVerdict(decision, policyCandidate)
	if override != nil && allow.Status == audit.CheckBlock {
		if o, ok := override(); ok {
			allow = admit.OverriddenCheck(allow, o)
		}
	}
	if c, ok := admit.BaselineCheck(ve, allow); ok {
		allow = c
	}
	res := admit.Fetch(r.Context(), s.auditDB, checkers, fill.typ, fill.name, ve,
		allow, admit.Who{Identity: Identity(r)}, notRun)
	for _, warn := range res.Warns {
		s.noteFor(r.Context()).Warn("upstream fetch admitted with a policy warning", "type", fill.typ, "package", fill.name,
			"version", fill.version, "check", warn.Check, "reason", warn.Reason)
	}
	s.recordFillPolicyEvent(r, fill, res)
	if res.Block == nil {
		return "", res.Admission, true
	}
	f := admitRefusal(fill.typ, fill.name, admitBlock{check: res.Block.Check, version: fill.version,
		incident: res.Incident, details: res.Block.Details})
	s.logFor(r.Context()).Warn("upstream fetch blocked by policy", "type", fill.typ, "package", fill.name,
		"version", fill.version, "check", res.Block.Check, "reason", res.Block.Reason, "incident", f.incident)
	s.queueResult(r, fill.typ, fill.name, fill.version, *res.Block, f)
	f.write(w, r)
	return res.Block.Check, res.Admission, false
}

// baselineLookup answers whether the stored manifest marks what a proxy
// request fetches as baseline, with the marked entry. For an artifact that is
// the requested version; for an index it is any version of the package, since
// a host pinned to a baseline version reads the index before the artifact.
type baselineLookup func() (manifest.VersionEntry, bool)

// baselineLookup reads the mark from the store, never from the request, and
// at most once: the allow-list and the version gates share the answer, so a
// `policy baseline clear` landing between them cannot leave the allow-list
// passing a version the admission row then records as refused. Only the
// copied mark is used, not the stored entry, so nothing else an operator wrote
// on it changes how the fill is evaluated.
func (s *Server) baselineLookup(ctx context.Context, regType, name, s3Key string, immutable bool) baselineLookup {
	var (
		done   bool
		entry  manifest.VersionEntry
		marked bool
	)
	return func() (manifest.VersionEntry, bool) {
		if done {
			return entry, marked
		}
		done = true
		fill := fillIdentity(regType, name, s3Key)
		if fill.typ == "" || fill.name == "" || (immutable && fill.version == "") {
			return entry, marked
		}
		pm, err := s.store.GetPackage(ctx, fill.typ, fill.name)
		if err != nil || pm == nil {
			return entry, marked
		}
		for _, ve := range pm.Versions {
			if !ve.Baseline {
				continue
			}
			if !immutable || ve.Version == fill.version || (ve.Version == "" && ve.Ref == fill.version) {
				entry, marked = ve, true
				break
			}
		}
		return entry, marked
	}
}

// overrideLookup answers whether an active approved allow-list override names
// what a proxy request fetches: the requested version for an artifact, any
// version of the package for an index, for the reason baselineLookup gives.
type overrideLookup func() (audit.Override, bool)

// allowListOverrideLookup reads the override at most once per request, so
// upstreamPolicyGate and versionPolicyGate share one answer and an override
// expiring between them cannot leave the gate admitting a version the
// admission row records as refused. An override that cannot be read does not
// apply, and the failure is logged.
func (s *Server) allowListOverrideLookup(ctx context.Context, regType, name, s3Key string, immutable bool) overrideLookup {
	var (
		done bool
		o    audit.Override
		ok   bool
	)
	return func() (audit.Override, bool) {
		if done {
			return o, ok
		}
		done = true
		fill := fillIdentity(regType, name, s3Key)
		if s.auditDB == nil || fill.typ == "" || fill.name == "" || (immutable && fill.version == "") {
			return o, ok
		}
		version := fill.version
		if !immutable {
			version = ""
		}
		var err error
		o, ok, err = admit.ActiveOverride(ctx, s.auditDB, fill.typ, fill.name, version, audit.CheckAllowList, time.Now())
		if err != nil {
			s.logFor(ctx).Warn("overrides not read, so none applied to the allow-list", "type", fill.typ,
				"package", fill.name, "version", fill.version, "error", err)
		}
		return o, ok
	}
}

// recordFillPolicyEvent writes the policy_warn or policy_violation cache event
// a fill's warn or block leaves beside its admission row, in the form import's
// create event takes, so the event log reads the same whichever path admitted
// the version. A refusal stands whether or not the row lands.
func (s *Server) recordFillPolicyEvent(r *http.Request, fill fillAdmission, res admit.FetchResult) {
	if res.AuditDetails == nil {
		return
	}
	status := "policy_warn"
	if res.Block != nil {
		status = audit.CachePolicyViolation
	}
	details, err := json.Marshal(res.AuditDetails)
	if err != nil {
		details = []byte("{}")
	}
	ctx, cancel := auditContext(r)
	defer cancel()
	if err := s.auditDB.Record(ctx, audit.Event{
		EventType:  audit.EventCache,
		PkgType:    fill.typ,
		PkgName:    fill.name,
		PkgVersion: fill.version,
		Status:     status,
		Details:    string(details),
		ClientIP:   ClientIP(r),
		Identity:   Identity(r),
	}); err != nil {
		s.logFor(r.Context()).Error("audit write failed, fill policy event not recorded",
			"type", fill.typ, "package", fill.name, "version", fill.version, "status", status, "error", err)
	}
}

// recordFillRefusal writes the admission row for an immutable fetch the
// allow-list refused, so a refusal leaves a decision behind like a pass does.
func (s *Server) recordFillRefusal(r *http.Request, regType, policyCandidate, name, s3Key string) {
	if s.auditDB == nil {
		return
	}
	ctx, cancel := auditContext(r)
	defer cancel()
	fill := fillIdentity(regType, name, s3Key)
	admit.Fetch(ctx, s.auditDB, nil, fill.typ, fill.name, manifest.VersionEntry{Version: fill.version, Mode: manifest.ModeProxy},
		allowListVerdict(audit.DecisionDenied, policyCandidate), admit.Who{Identity: Identity(r)}, "")
}

// pinFill attaches the object key to the admission row once the digest is
// pinned or verified against the pin. A fill with no row of its own (no audit
// database at the gate, or a route that bypassed it) falls through to the
// not_evaluated row and the WARN, which is the honest record of bytes cached
// with no decision behind them.
//
// The attestation is written to store, the backend the fill caches into, so
// the envelope sits beside the bytes it describes.
func (s *Server) pinFill(ctx context.Context, store storage.ObjectStore, fill fillAdmission, s3Key, sha256 string, immutable bool) {
	if s.auditDB == nil || !immutable {
		return
	}
	if fill.typ == "" {
		fill = fillIdentity("", "", s3Key)
	}
	var admitted *audit.Admission
	if fill.row.Decision == audit.AdmissionAdmitted {
		admitted = &fill.row
	}
	s.pinAdmitted(ctx, store, fill.typ, fill.name, fill.version, s3Key, sha256, admitted)
}

// fillComparison is what a fill vouches for at signing: the spooled bytes,
// under the row it was admitted with. checksumDatabaseGate has compared a
// .zip or .mod with that row's hashes by the time the fill pins, and refused
// it on a disagreement; a .info is outside the log, so its row's evidence
// stands for it as it is.
func fillComparison(admitted *audit.Admission, sha256 string) *audit.ChecksumComparison {
	if admitted == nil {
		return nil
	}
	return &audit.ChecksumComparison{SHA256: sha256, Checks: admitted.Checks}
}

// pinAdmission attaches key to the newest admitted decision for the version,
// and says so at WARN when there was none to attach to, then signs the
// attestation for the pin.
func (s *Server) pinAdmission(ctx context.Context, store storage.ObjectStore, typ, name, version, key, sha256 string) {
	s.pinAdmitted(ctx, store, typ, name, version, key, sha256, nil)
}

// pinAdmitted is pinAdmission for a fill holding the decision it was admitted
// under, which the pin may not trade for one carrying other checksum database
// evidence (audit.AdmissionPin.Admitted).
func (s *Server) pinAdmitted(ctx context.Context, store storage.ObjectStore, typ, name, version, key, sha256 string, admitted *audit.Admission) {
	outcome, err := s.auditDB.PinAdmission(ctx, audit.AdmissionPin{PkgType: typ, PkgName: name, PkgVersion: version, ObjectKey: key, Admitted: admitted})
	switch {
	case err != nil:
		s.logFor(ctx).Error("admission row not updated with its object key", "type", typ, "package", name,
			"version", version, "key", key, "error", err)
		return
	case outcome == audit.PinUnadmitted:
		s.noteFor(ctx).Warn("pinned an object with no admission decision on record; recorded as not_evaluated",
			"type", typ, "package", name, "version", version, "key", key)
	}
	s.emitCompared(ctx, store, attest.Pin{
		Type: typ, Name: name, Version: version, ObjectKey: key, SHA256: sha256,
		RequiredBy: s.requiredBy(ctx, typ, name, version), Outcome: outcome,
	}, fillComparison(admitted, sha256))
}

// proxyMalwareGate refuses a cache fill for a version OSV records as malware,
// under the ecosystem's malware action, and returns false once it has written
// the response. It runs where the allow-list does, before the resolver, so a
// refused version costs no upstream read.
//
// It runs ahead of versionPolicyGate and answers to the malware action alone,
// because that gate skips itself when no audit database is open and a known
// malicious package must be refused either way. A miss is the one moment
// bodega decides to take a version in,
// so a cache hit is not re-checked: a version already cached when its record
// was published is what 'bodega policy osv rescan' is for. Only the language
// ecosystems are checked, because they are the ones OSV publishes malware
// records for, and the version comes off the object key, so an artifact whose
// key names none (an index, a packument) passes through.
//
// A refusal writes the fill's admission row here, since versionPolicyGate
// never runs to write it.
func (s *Server) proxyMalwareGate(w http.ResponseWriter, r *http.Request, regType, policyCandidate, discoveryPkgName, s3Key, decision string, immutable bool) bool {
	if policy.OSVEcosystemFor(regType) == "" {
		return true
	}
	_, keyName, version := manifest.ParseKey(s3Key)
	name := discoveryPkgName
	if name == "" {
		name = keyName
	}
	if name == "" || version == "" {
		return true
	}
	res := admit.OSVChecker(s.cfg, s.auditDB).CheckMalware(r.Context(),
		&manifest.PackageManifest{Name: name, Type: regType},
		&manifest.VersionEntry{Version: version})
	switch res.Action {
	case policy.ActionBlock:
		f := osvRefusal(regType, name, version, res.Details)
		s.logFor(r.Context()).Warn("upstream blocked by OSV malware policy", "type", regType, "package", name, "version", version,
			"reason", res.Reason, "incident", f.incident)
		s.recordMalwareRefusal(r, regType, name, version, s3Key, res, f.incident)
		s.queueResult(r, regType, name, version, res, f)
		if s.auditDB != nil && immutable {
			ctx, cancel := auditContext(r)
			fill := fillIdentity(regType, discoveryPkgName, s3Key)
			admit.Fetch(ctx, s.auditDB, []policy.VersionChecker{verdict{res}}, fill.typ, fill.name,
				manifest.VersionEntry{Version: fill.version, Mode: manifest.ModeProxy},
				allowListVerdict(decision, policyCandidate), admit.Who{Identity: Identity(r)}, "")
			cancel()
		}
		f.write(w, r)
		return false
	case policy.ActionWarn:
		s.logFor(r.Context()).Warn("OSV malware check could not clear the fill", "type", regType, "package", name, "version", version, "reason", res.Reason)
	}
	return true
}

// verdict is a check already run, replayed as a VersionChecker so admit.Fetch
// records it rather than running the check a second time.
type verdict struct{ res policy.Result }

func (v verdict) Check(context.Context, *manifest.PackageManifest, *manifest.VersionEntry) policy.Result {
	return v.res
}

// recordMalwareRefusal writes the audit row for one fill the malware action
// refused. The refusal stands whether or not the row lands, for the reason
// recordPolicyViolation gives.
func (s *Server) recordMalwareRefusal(r *http.Request, regType, name, version, s3Key string, res policy.Result, incident string) {
	if s.auditDB == nil {
		return
	}
	details, err := json.Marshal(map[string]any{
		"key":      truncateField(s3Key, maxDetailField),
		"incident": incident,
		"malware":  res.Details["malware"],
		"reason":   truncateField(res.Reason, maxDetailField),
	})
	if err != nil {
		details = []byte("{}")
	}
	ctx, cancel := auditContext(r)
	defer cancel()
	if err := s.auditDB.Record(ctx, audit.Event{
		EventType:  audit.EventCache,
		PkgType:    regType,
		PkgName:    name,
		PkgVersion: version,
		ClientIP:   ClientIP(r),
		Identity:   Identity(r),
		Status:     audit.CacheMalwareBlocked,
		Details:    string(details),
	}); err != nil {
		s.logFor(r.Context()).Error("audit write failed, malware refusal not recorded — still refusing",
			"event_type", audit.EventCache, "status", audit.CacheMalwareBlocked,
			"type", regType, "package", name, "version", version, "error", err)
	}
}

// recordUpstreamAttempt writes the discovery row for one permitted upstream
// attempt, so operators can review what the fleet reached for and later promote
// a captured host or package to an allow-list rule.
//
// An empty decision means upstreamPolicyGate found policy disabled for this
// caller and checked nothing; there is no verdict to put in the column, and a
// row claiming one would be a fabrication.
func (s *Server) recordUpstreamAttempt(r *http.Request, regType, upstreamURL, policyCandidate, discoveryPkgName, s3Key, decision string) {
	if decision == "" {
		return
	}
	ctx, cancel := auditContext(r)
	defer cancel()
	s.recordDiscovery(ctx, r, regType, upstreamURL, policyCandidate, discoveryPkgName, s3Key, decision)
}

// recordPolicyViolation writes the audit row for one candidate the allow-list
// refused. Separate from the discovery row: discovery answers "what did the
// fleet reach for", the audit table answers "who was turned away", and an
// operator asking the second question queries GET /api/v1/audit.
//
// The refusal stands whether or not the row lands: an audit database that
// cannot be written is not a reason to let a blocked upstream through. It is a
// reason to say so loudly, naming the event, so a reconstruction from the log
// is possible when the table is missing the row.
func (s *Server) recordPolicyViolation(r *http.Request, regType, policyCandidate, upstreamURL, incident string) {
	if s.auditDB == nil || isOwnRead(r) {
		return
	}
	ctx, cancel := auditContext(r)
	defer cancel()
	if err := s.auditDB.Record(ctx, audit.Event{
		EventType: audit.EventCache,
		PkgType:   regType,
		PkgName:   policyCandidate,
		Status:    audit.CachePolicyViolation,
		Details:   fmt.Sprintf("url=%s incident=%s", upstreamURL, incident),
	}); err != nil {
		s.logFor(r.Context()).Error("audit write failed, denial not recorded — still refusing",
			"event_type", audit.EventCache, "status", audit.CachePolicyViolation,
			"type", regType, "candidate", policyCandidate, "url", upstreamURL,
			"incident", incident, "error", err)
	}
}

// recordCacheEvent writes the audit row for one proxy outcome: an artifact the
// cache answered, or one this request fetched from upstream and stored.
//
// It is separate from the discovery row recordCacheHit also writes. Discovery
// answers "what did the fleet reach for" and is off unless discover_mode is
// set; the audit trail answers "which artifacts came from upstream", which is
// the first question an incident asks and has no other source. Sharing one
// guard is how the cache row went unwritten on every install that left
// discover_mode at its default.
//
// The upstream goes in details rather than a column because no column names a
// host, and an operator reading a cache_miss row needs to know which registry
// answered before anything else in the row is actionable.
func (s *Server) recordCacheEvent(r *http.Request, status, regType, upstreamURL, policyCandidate, discoveryPkgName, s3Key string) {
	noteCacheOutcome(r, status)
	if s.auditDB == nil || !s.auditDB.ShouldRecord(audit.EventCache) || isOwnRead(r) {
		return
	}
	// The key names all three, and it is the only source that agrees with what
	// was served: the version in particular exists nowhere else on this path.
	keyType, keyName, pkgVersion := manifest.ParseKey(s3Key)
	pkgType := regType
	if pkgType == "" {
		pkgType = keyType
	}
	// Same precedence recordDiscovery uses, for the same reason: the caller
	// read the name off the request path and can tell a literal "--" from an
	// encoded "/", and ParseKey cannot.
	pkgName := discoveryPkgName
	if pkgName == "" {
		pkgName = keyName
	}
	if pkgName == "" {
		pkgName = policyCandidate
	}
	fields := map[string]string{
		"upstream": truncateField(upstreamURL, maxDetailField),
		"key":      truncateField(s3Key, maxDetailField),
	}
	if status == audit.CacheHit && upstreamURL == "" {
		fields["upstream_origin"] = cacheOriginUnrecorded
	}
	details, err := json.Marshal(fields)
	if err != nil {
		details = []byte("{}")
	}
	// Queued rather than written: the response waits for nothing but room in
	// the queue. See auditQueue.
	//
	// The server's logger, not logFor's: the writer can report a refused
	// write after a sinked read has already collected its errors.
	logger := s.logger
	s.auditQueue.record(r.Context(), audit.Event{
		EventType:  audit.EventCache,
		PkgType:    pkgType,
		PkgName:    pkgName,
		PkgVersion: pkgVersion,
		ClientIP:   ClientIP(r),
		Identity:   Identity(r),
		UserAgent:  truncateField(r.UserAgent(), maxDetailField),
		Status:     status,
		Details:    string(details),
	}, func(err error) {
		logger.Error("audit write failed, proxy outcome not recorded — still serving",
			"event_type", audit.EventCache, "status", status,
			"key", s3Key, "upstream", upstreamURL, "error", err)
	})
}

// cacheOriginUnrecorded marks a cache_hit whose object's origin nothing
// recorded: cached before bodega kept origins, or filled by a path that
// fetches nothing. Named in the row rather than left silent, because an empty
// upstream field on its own reads as a write that dropped it.
const cacheOriginUnrecorded = "unrecorded"

// recordCacheServed writes the audit row for a response the cache answered,
// naming the upstream that supplied those bytes rather than the one the caller
// would fetch from today.
//
// The two differ more often than the old code assumed. The pypi wheel route
// holds no URL at all on a hit, because composing one costs a read of the
// simple index that a hit exists to avoid; an operator who edits
// gomod_upstream makes every later hit credit a host that answered nothing;
// and a restart leaves the resolved URL nowhere in memory. Reading the origin
// back is a primary-key lookup in the embedded store, so the hit still
// contacts no network.
func (s *Server) recordCacheServed(r *http.Request, regType, policyCandidate, discoveryPkgName, s3Key string, obj cachedObject) {
	noteCacheOutcome(r, audit.CacheHit)
	if s.auditDB == nil || !s.auditDB.ShouldRecord(audit.EventCache) {
		return
	}
	s.recordCacheEvent(r, audit.CacheHit, regType, s.cachedOrigin(r, s3Key, obj), policyCandidate, discoveryPkgName, s3Key)
}

// cacheOriginLookup reads the committed origin row for one key and identity.
// A variable so a test can land a fill's row in the window where cachedOrigin
// reads, finds nothing, and falls back to the in-flight attribution (#454).
var cacheOriginLookup = admit.CacheOrigin

// cachedOrigin is the upstream recorded for the object obj identifies at
// s3Key, or "" when none is.
//
// The fallback to an in-flight fill covers the window between a fetch's bytes
// becoming readable and its origin row landing. A request arriving inside it
// reads an object that exists and finds no row for it, and recording the fetch
// it is reading the result of as unrecorded would be wrong about a fetch this
// process is in the middle of making. Reading the pending attribution is a map
// lookup, so no request waits for another's store write.
//
// The fill is consulted before the row, never after. A fill holds the key from
// before its bytes are readable until after its row commits, so a hit that
// finds no matching fill is guaranteed to find the row. Reading the row first
// leaves a gap: the row is not there yet, the queue commits it and releases the
// hold, and the fallback then finds neither.
func (s *Server) cachedOrigin(r *http.Request, s3Key string, obj cachedObject) string {
	ctx, cancel := auditContext(r)
	defer cancel()
	if origin := s.pendingOrigin(ctx, s3Key, obj); origin != "" {
		return origin
	}
	origin, err := cacheOriginLookup(ctx, s.auditDB, s.stores, obj.store, s3Key, obj.id)
	if err != nil {
		// Unknown, not guessed. The row says the origin is unrecorded, which
		// is the honest answer to a lookup that could not run.
		s.logFor(r.Context()).Warn("cache origin lookup failed, the hit row cannot name its upstream",
			"key", s3Key, "error", err)
		return ""
	}
	return origin
}

// pendingOrigin is the upstream of an in-flight fill of s3Key, when the bytes
// that fill is publishing are the ones obj was opened on.
//
// Confirmed by digest, not by length: a fill is exactly the window another
// writer's artifact can arrive in, and two objects of one length at one key
// are not one object. The hash runs only where a fill of that key is open,
// which is the rare case this fallback exists for, and it is compared against
// the identity the serving handle reported so that the bytes verified are the
// bytes leaving.
func (s *Server) pendingOrigin(ctx context.Context, s3Key string, obj cachedObject) string {
	if obj.store == nil || !obj.id.Known() || !s.fills.inFlight(s3Key) {
		return ""
	}
	// A fill whose row is queued already knows the identity that row records,
	// so the hit is matched against it as the stored row would be, without a
	// read back that would find whatever has replaced the bytes since.
	if origin := s.fills.queued(s3Key, obj.id); origin != "" {
		return origin
	}
	id, digest, err := identifyObject(ctx, obj.store, s3Key)
	if err != nil {
		s.logFor(ctx).Warn("the cached object could not be read back, a fill in flight cannot be credited with it",
			"key", s3Key, "error", err)
		return ""
	}
	if id != obj.id {
		return ""
	}
	return s.fills.pending(s3Key, digest)
}

// fillCache writes the fetched artifact to the store and records which
// upstream supplied it, holding s3Key against readers until the record lands.
//
// The order is forced from both ends. Recording first would attribute bytes
// that may never land, and a hit on whatever is already at the key would read
// that attribution back. Recording after without the hold leaves the window
// this gate exists for: the object is readable the instant PutFile returns,
// and a request arriving before the row lands sees a fill it cannot name.
// Caching is best effort and a failed write is not the client's problem, which
// is why nothing here is returned.
//
// The row itself is queued rather than committed here (#432): the hold covers
// the hit that arrives before it lands, so the response waits on nothing but
// the store write and the read back.
func (s *Server) fillCache(ctx context.Context, store storage.ObjectStore, s3Key, localPath, upstreamURL, digest string, size int64) {
	release := s.fills.hold(s3Key, upstreamURL, digest)
	if ociCollectable(s3Key) {
		defer s.ociWriteGuard()()
	}

	if err := store.PutFile(ctx, localPath, s3Key); err != nil {
		release()
		s.logFor(ctx).Warn("failed to cache object", "key", s3Key, "error", err)
		return
	}
	s.logFor(ctx).Debug("cached object", "key", s3Key, "bytes", size)
	s.recordCacheOrigin(ctx, store, s3Key, upstreamURL, digest, release)
}

// recordCacheOrigin remembers which upstream supplied the bytes just written
// to s3Key. It runs only after the store write succeeded: an origin for bytes
// that never landed would be read back by a hit on somebody else's object.
//
// The read back is what binds the row to this fetch's bytes rather than to
// their key, and digest is what this fetch wrote. A Head in its place answers
// what is at the key now, so an upload that landed while the fetch was in
// flight is identified instead, and its identity is then persisted against an
// upstream that supplied none of it — after which every later comparison
// succeeds on the wrong association. Nothing in bodega can order that upload
// against this write: `pkg upload` goes through the placer, a second process
// goes through neither, and a lock held here covers neither of them.
//
// The identity comes off the same read as the digest for the same reason, and
// the store's account of the object is what a hit compares against; a backend
// that rewrites length or timestamp on ingest would make its own fills fail to
// match if this measured the spool instead.
//
// The cost is one read of the object per fill. It sits on the caching path
// rather than the serving one, where the alternative is an origin trail that
// is wrong rather than incomplete.
//
// written runs once the row is stored or will not be, which with the audit
// queue is after this returns.
func (s *Server) recordCacheOrigin(ctx context.Context, store storage.ObjectStore, s3Key, upstreamURL, digest string, written func()) {
	if s.auditDB == nil || s3Key == "" || upstreamURL == "" || digest == "" {
		written()
		return
	}
	// Detached for the reason every other write on this path is: the copy to
	// the client has not started yet, and a client that hangs up here would
	// otherwise leave a cached object nothing can attribute.
	octx, cancel := context.WithTimeout(context.WithoutCancel(ctx), auditWriteTimeout)
	defer cancel()

	id, stored, err := identifyObject(octx, store, s3Key)
	if err != nil {
		written()
		s.logFor(ctx).Warn("cached object could not be identified, a later hit cannot name its upstream",
			"key", s3Key, "error", err)
		return
	}
	if stored != digest {
		written()
		s.logFor(ctx).Warn("the cached object is not the one this fetch wrote, origin left unrecorded",
			"key", s3Key, "upstream", upstreamURL,
			"fetched", shortDigest(digest), "stored", shortDigest(stored))
		return
	}
	// The server's logger, as recordCacheEvent's: the queue reports a refused
	// write after the request is done.
	logger := s.logger
	fail := func(err error) {
		logger.Warn("cache origin not recorded, a later hit on this key cannot name its upstream",
			"key", s3Key, "upstream", upstreamURL, "error", err)
	}
	if s.auditQueue == nil {
		if err := s.auditDB.StoreCacheOrigin(octx, s3Key, upstreamURL, id); err != nil {
			fail(err)
		}
		written()
		return
	}
	s.fills.identified(s3Key, digest, id)
	s.auditQueue.recordOrigin(audit.CacheOriginRow{ObjectKey: s3Key, UpstreamURL: upstreamURL, Object: id}, fail, written)
}

// cachedObject is the object a served response came out of: the identity the
// store reported when the handle supplying the bytes was opened, and the store
// that opened it.
//
// The two travel together because a recorded origin is a claim about bytes.
// Confirming it against an in-flight fill means reading those bytes back, and
// the store that answered the open is the only one that can be asked.
type cachedObject struct {
	store storage.ObjectStore
	id    audit.ObjectIdentity
}

// streamIdentity is what the store said about the object an open handle is on,
// in the form the audit store compares. The zero value is what a caller with
// no metadata in hand produces, and it matches no recorded origin.
func streamIdentity(store storage.ObjectStore, res *storage.StreamResult) audit.ObjectIdentity {
	return admit.StreamIdentity(store, res)
}

// identifyObject reads the object at s3Key and reports both what the store
// said about that open and the digest of what it read.
//
// Both halves come off one operation on purpose. A Head answers what sits at a
// key at the moment it is asked, which is somebody else's artifact whenever a
// writer landed since, and the digest is the only field a second writer cannot
// reproduce by landing bytes of the same length in the same clock tick. It
// costs a read of the object, so the callers are the ones binding provenance:
// a fill recording where its bytes came from, and a hit arriving while that
// fill is still publishing.
func identifyObject(ctx context.Context, store storage.ObjectStore, s3Key string) (audit.ObjectIdentity, string, error) {
	res, err := store.GetStream(ctx, s3Key)
	if err != nil {
		return audit.ObjectIdentity{}, "", err
	}
	if res == nil {
		return audit.ObjectIdentity{}, "", fs.ErrNotExist
	}
	defer func() { _ = res.Body.Close() }()
	h := sha256.New()
	if _, err := io.Copy(h, res.Body); err != nil {
		return audit.ObjectIdentity{}, "", err
	}
	return streamIdentity(store, res), hex.EncodeToString(h.Sum(nil)), nil
}

// serveCacheHit records what the cache answered and then answers it, taking
// the object's identity from the handle that supplies the bytes.
//
// One open, used for both. Recording off the Head that decided the request was
// a hit names whatever sat at the key at decision time, and an upload landing
// between that Head and this open is then served under the previous tenant's
// attribution.
//
// immutable is the caller's artifact flag: a versioned object is an artifact
// the serve_fetch row names by key, and a mutable index is not.
func (s *Server) serveCacheHit(w http.ResponseWriter, r *http.Request, store storage.ObjectStore, s3Key string, immutable bool, record func(cachedObject)) {
	s.serveCacheHitIf(w, r, store, s3Key, immutable, nil, record)
}

// serveCacheHitIf is serveCacheHit with admit consulted on the opened object
// before anything is recorded or sent. admit writes its own refusal and
// returns false; a nil admit serves every hit. The decision reads the handle
// that supplies the bytes for the reason serveCacheHit records off it: a
// verdict taken on an earlier Head is a verdict on whatever sat at the key
// then.
func (s *Server) serveCacheHitIf(w http.ResponseWriter, r *http.Request, store storage.ObjectStore, s3Key string, immutable bool, admit func(cachedObject) bool, record func(cachedObject)) {
	res, ok := s.openStored(w, r, store, s3Key)
	if !ok {
		return
	}
	defer func() { _ = res.Body.Close() }()
	obj := cachedObject{store: store, id: streamIdentity(store, res)}
	if admit != nil && !admit(obj) {
		return
	}
	record(obj)
	if immutable {
		noteServed(r, s3Key, "")
	}
	s.serveStored(w, r, s3Key, res)
}

// cacheFills is the attribution for keys whose proxied bytes have reached the
// store and whose origin row has not. A hit landing in that window reads the
// pending entry, so a fill this process is making is never recorded as a fetch
// nobody can account for.
//
// Registered before the store write rather than after it, because an object
// becomes readable partway through PutFile and not when it returns; cleared
// only once the row is durable in the audit store, so the two never both miss.
// Nothing here blocks: a reader takes a map lookup, and two requests that miss
// the same key still fetch concurrently as they did before.
//
// In-process by construction, which is the scope of the window it covers. A
// second bodega's fill is invisible here, and a hit racing it finds no row and
// says unrecorded, which is a missing answer rather than a wrong one.
type cacheFills struct {
	mu   sync.Mutex
	held map[string][]*cacheFill
}

// cacheFill is one fetch being published to a key: where the bytes came from,
// and what they hash to.
type cacheFill struct {
	upstream string
	digest   string
	// id is what the store reported about these bytes once they were read
	// back and found to be them, set while the origin row waits in the audit
	// queue.
	id audit.ObjectIdentity
}

// hold registers a fetch being published to key and returns the release, which
// the caller runs once the origin row is written. Every hold must be released:
// a leaked one goes on attributing that key to a fetch that has finished.
func (c *cacheFills) hold(key, upstream, digest string) func() {
	f := &cacheFill{upstream: upstream, digest: digest}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.held == nil {
		c.held = make(map[string][]*cacheFill)
	}
	c.held[key] = append(c.held[key], f)
	return func() {
		c.mu.Lock()
		defer c.mu.Unlock()
		rest := c.held[key][:0]
		for _, other := range c.held[key] {
			if other != f {
				rest = append(rest, other)
			}
		}
		if len(rest) == 0 {
			delete(c.held, key)
			return
		}
		c.held[key] = rest
	}
}

// inFlight reports whether any fetch is publishing to key. It is the cheap
// half of the fallback: pending's answer needs the digest of what the store
// holds, and reading that back is worth doing only where a fill is open.
func (c *cacheFills) inFlight(key string) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.held[key]) > 0
}

// identified records id against the fill of key that fetched the bytes digest
// names: the identity its queued origin row carries.
func (c *cacheFills) identified(key, digest string, id audit.ObjectIdentity) {
	c.mu.Lock()
	defer c.mu.Unlock()
	fills := c.held[key]
	for i := len(fills) - 1; i >= 0; i-- {
		if fills[i].digest == digest {
			fills[i].id = id
			return
		}
	}
}

// queued is the upstream of an in-flight fill of key whose origin row, still
// in the audit queue, describes the object id names: the answer that row will
// give once it lands, matched the way the stored row is.
func (c *cacheFills) queued(key string, id audit.ObjectIdentity) string {
	c.mu.Lock()
	defer c.mu.Unlock()
	fills := c.held[key]
	for i := len(fills) - 1; i >= 0; i-- {
		if id.Matches(fills[i].id) {
			return fills[i].upstream
		}
	}
	return ""
}

// pending is the upstream of an in-flight fill of key that fetched the bytes
// digest names, or "" when none did.
//
// The digest is what keeps the fallback from crediting the wrong bytes. A
// reader can arrive after the hold and find the previous tenant of the key, or
// an artifact some other writer has just put there; neither came from this
// fetch, and length does not tell them apart from what did.
//
// Most recent first, because a key filled twice at once ends up holding the
// bytes of whichever finished last.
func (c *cacheFills) pending(key, digest string) string {
	if digest == "" {
		return ""
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	fills := c.held[key]
	for i := len(fills) - 1; i >= 0; i-- {
		if fills[i].digest == digest {
			return fills[i].upstream
		}
	}
	return ""
}
