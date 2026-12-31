package server

import (
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"path"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/ravinald/bodega/internal/admit"
	"github.com/ravinald/bodega/internal/audit"
	"github.com/ravinald/bodega/internal/builder"
	"github.com/ravinald/bodega/internal/manifest"
	"github.com/ravinald/bodega/internal/policy"
)

func (s *Server) handleNpm(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	fullPath := r.PathValue("path")

	// Tarball request: path contains "/-/"
	if idx := strings.Index(fullPath, "/-/"); idx >= 0 {
		pkgName := fullPath[:idx]   // canonical, e.g. "@example-corp/widget-cli"
		tarball := fullPath[idx+3:] // URL form, e.g. "cli-1.4.2.tgz"
		w = cachePrivateOn200(w, tarball)

		// Storage uses the safe-encoded form everywhere; the URL does not, so
		// the version has to come back out of the wire filename before a key
		// can be derived. An unparseable filename names no artifact.
		reqVersion := npmVersionFromTarball(pkgName, tarball)
		if reqVersion == "" {
			http.NotFound(w, r)
			return
		}
		storageKey := manifest.NpmTarballKey(pkgName, reqVersion)

		pm, read := s.catalogEntry(w, r, manifest.TypeNpm, pkgName)
		if !read {
			return
		}
		if pm != nil {
			if isPackageHidden(pm) {
				s.refuseHidden(w, r, manifest.TypeNpm, pkgName, "")
				return
			}
			if isVersionHidden(pm, reqVersion) {
				s.refuseHidden(w, r, manifest.TypeNpm, pkgName, reqVersion)
				return
			}
			// 403 (not 404) below — the version exists upstream, we're
			// refusing by policy. Mirrors the gomod path in versionAllowed.
			vc, baseVer := packageVersionConstraint(pm)
			if vc != "" && vc != manifest.ConstraintAny && baseVer != "" {
				if ok, ordered := versionAllowed(manifest.TypeNpm, baseVer, reqVersion, vc); !ok {
					s.refuseVersionConstraint(w, r, manifest.TypeNpm, pkgName, baseVer, reqVersion, vc, ordered)
					return
				}
			}
		}
		if holdsPublished(pm) && entryVersion(pm, reqVersion) < 0 {
			http.Error(w, fmt.Sprintf("npm %s is published to this server and holds no version %s; a published name is never fetched from an upstream", pkgName, reqVersion), http.StatusNotFound)
			return
		}
		if !s.entitleGate(w, r, manifest.TypeNpm, pkgName, reqVersion) {
			return
		}

		upstream := s.cfg.NpmUpstream + "/" + pkgName + "/-/" + tarball
		// Both upstream-filled branches below, and neither of the others: a
		// hosted tarball was admitted on import, and refusing it would be the
		// mid-install 403 the index filter exists to prevent.
		proxied := (pm == nil && s.cacheEnabled()) || (pm != nil && packageMode(pm) == manifest.ModeProxy)
		if proxied && s.refuseWithheld(w, r, manifest.TypeNpm, pkgName, reqVersion) {
			return
		}
		if pm != nil && packageMode(pm) == manifest.ModeProxy {
			s.proxyOrCache(w, r, s.typeStore(manifest.TypeNpm), storageKey, upstream, manifest.TypeNpm, pkgName, pkgName, true, true)
			return
		}
		// A package no manifest names is answered upstream when the proxy is
		// on, as the packument route does. Refusing it here is bodega 404ing a
		// URL bodega published: the packument proxied for that same
		// uncatalogued package has every dist.tarball rewritten onto this
		// route, so `npm install` resolves through the proxy and then fails on
		// the address the proxy handed it.
		//
		// Gated on the cache switch rather than forced past it the way cargo's
		// crate download is, because the packument is gated the same way. With
		// the proxy off nothing publishes a tarball URL for this package, so
		// forcing the fetch would open egress the operator switched off and
		// serve no client that could not already reach the registry itself.
		if pm == nil && s.cacheEnabled() {
			s.proxyOrCache(w, r, s.typeStore(manifest.TypeNpm), storageKey, upstream, manifest.TypeNpm, pkgName, pkgName, true, false)
			return
		}
		if pm == nil {
			s.recordNoManifest(ctx, r, manifest.TypeNpm, pkgName, reqVersion, upstream)
		}
		s.proxyVersion(w, r, manifest.TypeNpm, pkgName, reqVersion, storageKey)
		return
	}

	// Packument request: the path is the package name, followed on the
	// version-manifest route by the version segment.
	//
	// The manifest is looked up under the package rather than under the whole
	// path. Under the path, /npm/left-pad/1.3.0 finds no entry and every
	// policy below it — the hidden package, the hidden version, the
	// constraint — is decided by a lookup that was never going to hit (#319).
	noSharedCache(w)
	pkgName := npmPackageFromPath(fullPath)
	reqVersion := strings.TrimPrefix(strings.TrimPrefix(fullPath, pkgName), "/")
	pm, read := s.catalogEntry(w, r, manifest.TypeNpm, pkgName)
	if !read {
		return
	}

	if pm != nil {
		if isPackageHidden(pm) {
			s.refuseHidden(w, r, manifest.TypeNpm, pkgName, "")
			return
		}
		// The same two refusals the tarball branch makes, in the same shape:
		// 404 for a hidden version, 403 for one the constraint excludes.
		if reqVersion != "" {
			if isVersionHidden(pm, reqVersion) {
				s.refuseHidden(w, r, manifest.TypeNpm, pkgName, reqVersion)
				return
			}
			vc, baseVer := packageVersionConstraint(pm)
			if vc != "" && vc != manifest.ConstraintAny && baseVer != "" {
				if ok, ordered := versionAllowed(manifest.TypeNpm, baseVer, reqVersion, vc); !ok {
					s.refuseVersionConstraint(w, r, manifest.TypeNpm, pkgName, baseVer, reqVersion, vc, ordered)
					return
				}
			}
		}
	}
	if !s.entitleGate(w, r, manifest.TypeNpm, pkgName, reqVersion) {
		return
	}
	permit := profileVersionFilter(s.profileFor(r), manifest.TypeNpm, pkgName)

	w.Header().Set("Content-Type", "application/json")

	// An entry is bodega's own claim about the package, so the document is
	// generated from it rather than fetched. Proxying it instead is what 404s
	// every hosted npm package on an install with proxy_cache_enabled false:
	// the tarballs are already here and nothing but this document tells a
	// client where they are.
	//
	// The entry decides, not its mode. Mode records where a version's bytes
	// come from and the tarball route reads it on its own; excluding
	// proxy-mode entries here left a pinned package answering the upstream's
	// failure on the one route a client resolves through.
	if pm != nil {
		s.serveManifestPackument(w, r, pkgName, reqVersion, pm, permit)
		return
	}

	// fullPath upstream and in the key, pkgName everywhere a package is named.
	// The version-manifest route and the packument are two documents, and one
	// cache key for both would serve whichever was fetched first.
	upstream := s.cfg.NpmUpstream + "/" + fullPath
	s3Key := manifest.NpmPackumentKey(fullPath)
	rw := &npmPackumentWriter{ResponseWriter: w, base: s.npmPublicRoot(r), pkg: fullPath, permit: permit}
	if reqVersion == "" {
		rw.withhold = s.indexWithholdFor(r, manifest.TypeNpm, pkgName)
	}
	s.proxyOrCache(rw, r, s.typeStore(manifest.TypeNpm), s3Key, upstream, manifest.TypeNpm, pkgName, pkgName, false, false)
	if err := rw.flush(); err != nil {
		s.logger.Error("npm packument response failed", "package", pkgName, "error", err)
	}
}

// npmPublicRoot is the /npm route root on this bodega: the base every
// dist.tarball is rewritten onto.
//
// publicBase, not r.TLS or r.Host on their own. A client consumes these URLs
// rather than reading them, so a wrong scheme here is not cosmetic: it is
// every tarball fetch leaving TLS, which is the defect B19 fixed for cargo.
func (s *Server) npmPublicRoot(r *http.Request) string {
	return s.publicBase(r) + "/npm"
}

// @example-corp/widget-cli + widget-cli-1.5.0.tgz gives 1.5.0. "" on unexpected shape.
func npmVersionFromTarball(pkgName, tarball string) string {
	basename := pkgName
	if idx := strings.LastIndex(basename, "/"); idx >= 0 {
		basename = basename[idx+1:]
	}
	prefix := basename + "-"
	if !strings.HasPrefix(tarball, prefix) {
		return ""
	}
	v := strings.TrimPrefix(tarball, prefix)
	v = strings.TrimSuffix(v, ".tgz")
	return v
}

// Silent on unknown versions; the manifest's silence is not a hide. An empty
// version names a listing, and would otherwise match every entry that records
// no ref.
func isVersionHidden(pm *manifest.PackageManifest, version string) bool {
	if pm == nil || version == "" {
		return false
	}
	for _, ve := range pm.Versions {
		if ve.Version == version || ve.Ref == version || (pm.Type == manifest.TypePypi && pypiSameVersion(ve.Version, version)) {
			return ve.Hidden
		}
	}
	return false
}

// serveManifestPackument answers a packument out of the manifest store, with
// no upstream in the path at all.
//
// What bodega records about a version is the version, its checksum, where
// its tarball lives, and what the fetch read: dependencies, executables and
// the upstream publish time. A published version also carries the version
// object its publisher sent, which is the base its entry is built on. Anything else an upstream packument carries is
// absent rather than invented: a client resolves against this document, and a
// dependency list or a publish time bodega guessed would be a claim nobody
// uploaded. A hosted package with dependencies needs
// each of them hosted too, which is the same requirement the tarball route has
// always had.
//
// reqVersion is set on the version-manifest route, where npm asks for one
// version and expects that version's object rather than the whole document.
func (s *Server) serveManifestPackument(w http.ResponseWriter, r *http.Request, pkgName, reqVersion string, pm *manifest.PackageManifest, permit func(string) bool) {
	body, err := json.Marshal(npmPackumentFromManifest(pkgName, s.npmPublicRoot(r), pm, s.logger))
	if err != nil {
		s.logger.Error("packument generation failed", "pkg", pkgName, "error", err)
		http.Error(w, "packument generation failed", http.StatusInternalServerError)
		return
	}

	// The two filters the proxied document goes through, in the same order and
	// through the same functions. A generated document that skipped them would
	// serve a scoped host the versions its profile excludes, and would be the
	// one npm path where hiding a version did nothing.
	if body, err = filterPackumentByManifest(body, pm); err != nil {
		s.logger.Error("packument filter failed", "pkg", pkgName, "error", err)
		http.Error(w, "packument filter failed", http.StatusInternalServerError)
		return
	}
	if body, err = filterPackumentByProfile(body, permit); err != nil {
		s.logger.Error("packument profile filter failed", "pkg", pkgName, "error", err)
		http.Error(w, "packument filter failed", http.StatusInternalServerError)
		return
	}

	var doc map[string]any
	if err := json.Unmarshal(body, &doc); err != nil {
		s.logger.Error("packument reparse failed", "pkg", pkgName, "error", err)
		http.Error(w, "packument generation failed", http.StatusInternalServerError)
		return
	}
	versions, _ := doc["versions"].(map[string]any)
	npmTimeBounds(doc)

	// A proxy-mode entry's tarballs are filled from upstream through the
	// withheld-version gate, so its packument withholds the same versions:
	// listed, they are what npm picks and then gets refused. Ahead of latest
	// so the tag names a version that survived.
	var withhold *indexWithhold
	if reqVersion == "" && packageMode(pm) == manifest.ModeProxy {
		withhold = s.indexWithholdFor(r, manifest.TypeNpm, pkgName)
	}
	if withhold != nil {
		withhold.versionsMap(versions)
	}

	if reqVersion != "" {
		entry, ok := versions[reqVersion]
		if !ok {
			http.NotFound(w, r)
			return
		}
		doc = map[string]any{}
		if m, ok := entry.(map[string]any); ok {
			doc = m
		}
	} else if latest := npmLatestVersion(versions); latest != "" {
		// After the filters, never before. A dist-tag is written last because
		// latest has to name a version that survived them: pointed at one the
		// profile removed, `npm install <pkg>` resolves what this host is
		// refused and fails on the tarball.
		doc["dist-tags"] = map[string]any{"latest": latest}
	}

	body, err = json.Marshal(doc)
	if err != nil {
		s.logger.Error("packument generation failed", "pkg", pkgName, "error", err)
		http.Error(w, "packument generation failed", http.StatusInternalServerError)
		return
	}
	if withhold != nil {
		withhold.finish(w.Header())
	}
	w.Header().Set("Content-Length", strconv.Itoa(len(body)))
	w.WriteHeader(http.StatusOK)
	//nolint:gosec // G705: body is the generated JSON packument; Content-Type is set by the handler.
	_, _ = w.Write(body)
}

// npmPackumentFromManifest renders every version an entry records. base is
// npmPublicRoot, so dist.tarball composes exactly as rewriteNpmPackument
// composes it for a proxied document: a client must not be told two URLs for
// one version depending on which path answered.
//
// An entry whose version is a floating dist-tag names no artifact — the
// builder resolves it at fetch time and leaves the entry alone — so it is
// skipped rather than published as a version literally called "latest".
func npmPackumentFromManifest(pkgName, base string, pm *manifest.PackageManifest, logger *slog.Logger) map[string]any {
	versions := map[string]any{}
	times := map[string]any{}
	for _, ve := range pm.Versions {
		if ve.Version == "" || isNpmFloatingVersion(ve.Version) {
			continue
		}
		if t, ok := publishedTime(ve); ok {
			times[ve.Version] = t.Format(npmTimeLayout)
		}
		dist := map[string]any{
			"tarball": base + "/" + npmEscapeName(pkgName) + "/-/" + npmTarballFilename(pkgName, ve.Version),
		}
		if integrity := npmIntegrity(pkgName, ve, logger); integrity != "" {
			dist["integrity"] = integrity
		}
		entry := map[string]any{}
		if len(ve.NpmVersionManifest) > 0 {
			if err := json.Unmarshal(ve.NpmVersionManifest, &entry); err != nil {
				logger.Error("published npm version manifest unreadable", "pkg", pkgName, "version", ve.Version, "error", err)
				entry = map[string]any{}
			}
		}
		entry["name"] = pkgName
		entry["version"] = ve.Version
		entry["dist"] = dist
		if deps := npmDependencyMap(ve.Dependencies); len(deps) > 0 {
			entry["dependencies"] = deps
		}
		if len(ve.NpmBin) > 0 {
			entry["bin"] = ve.NpmBin
		}
		if desc := firstNonEmpty(ve.Description, pm.Description); desc != "" {
			entry["description"] = desc
		}
		versions[ve.Version] = entry
	}
	doc := map[string]any{"name": pkgName, "versions": versions}
	if len(times) > 0 {
		doc["time"] = times
	}
	if pm.Description != "" {
		doc["description"] = pm.Description
	}
	return doc
}

// npmTimeLayout is the form npmjs.org writes every time entry in. One fixed
// width also makes the entries order as strings, which npmTimeBounds relies on.
const npmTimeLayout = "2006-01-02T15:04:05.000Z"

// npmTimeBounds sets time.created and time.modified to the earliest and latest
// version time the document still carries, and drops time when it carries
// none. It runs after the filters so neither bound can date a version the
// caller was refused. A version with no recorded time stays out of time
// altogether: npm reads a missing entry as old enough, so an invented one
// would be the only way this document could lie to a release-age cooldown.
func npmTimeBounds(doc map[string]any) {
	times, ok := doc["time"].(map[string]any)
	if !ok {
		return
	}
	var first, last string
	for v, t := range times {
		ts, ok := t.(string)
		if v == "created" || v == "modified" || !ok {
			continue
		}
		if first == "" || ts < first {
			first = ts
		}
		if ts > last {
			last = ts
		}
	}
	if first == "" {
		delete(doc, "time")
		return
	}
	times["created"] = first
	times["modified"] = last
}

// isNpmFloatingVersion reports the dist-tag spellings the builder accepts in
// place of a version.
func isNpmFloatingVersion(v string) bool {
	return v == "latest"
}

// npmTarballFilename is the name the tarball route parses a version back out
// of: the package basename, so a scoped package drops its scope.
func npmTarballFilename(pkgName, version string) string {
	basename := pkgName
	if idx := strings.LastIndex(basename, "/"); idx >= 0 {
		basename = basename[idx+1:]
	}
	return basename + "-" + version + ".tgz"
}

// npmDependencyMap renders recorded dependencies into the object npm reads a
// version's requirements out of. A version that recorded none omits the key
// entirely rather than publishing an empty object, because the two say
// different things: npm reads an empty object as "needs nothing" and no key as
// "the registry declares nothing", and only the second is honest about a
// version fetched before bodega recorded any.
func npmDependencyMap(deps []manifest.Dependency) map[string]string {
	if len(deps) == 0 {
		return nil
	}
	out := make(map[string]string, len(deps))
	for _, d := range deps {
		if d.Name == "" {
			continue
		}
		out[d.Name] = d.Req
	}
	return out
}

// npmIntegrity renders the digest of the bytes this server stores as the
// subresource-integrity string npm checks a tarball against.
//
// ArtifactDigest wins over Checksum because they answer different questions:
// Checksum is what upstream or the operator declared the version should be,
// ArtifactDigest is what the fetch stage actually wrote. npm verifies the
// download, so the download is what integrity has to name. Neither is read
// from storage per request — a packument lists every version, and reading each
// stored tarball to answer one metadata request is O(versions x size).
//
// Where the two records disagree, the key is omitted and both are logged. That
// is the whole difference between an operator seeing a line naming two digests
// and a user seeing EINTEGRITY on a download that was not corrupt: npm
// installs a version carrying no integrity, so it stays resolvable.
//
// Empty for a digest under another algorithm, and for a version neither record
// covers.
func npmIntegrity(pkgName string, ve manifest.VersionEntry, logger *slog.Logger) string {
	recorded := ""
	if cs := ve.Checksum; cs != nil && cs.Algorithm == "sha256" {
		recorded = strings.ToLower(cs.Value)
	}
	stored := strings.ToLower(ve.ArtifactDigest)

	if recorded != "" && stored != "" && recorded != stored {
		if logger != nil {
			logger.Error("npm dist.integrity omitted: the recorded sha256 is not the stored tarball's",
				"package", pkgName, "version", ve.Version, "recorded", recorded, "stored", stored)
		}
		return ""
	}

	digest := stored
	if digest == "" {
		digest = recorded
	}
	raw, err := hex.DecodeString(digest)
	if err != nil || len(raw) != sha256.Size {
		return ""
	}
	return "sha256-" + base64.StdEncoding.EncodeToString(raw)
}

// npmLatestVersion is the highest version left in a generated packument.
//
// A version no semver parse can place is skipped rather than ordered by
// string, which is an ordering only by accident: with nothing placeable the
// document carries no dist-tags at all, and npm asks for an explicit version
// instead of installing whichever one sorted last.
func npmLatestVersion(versions map[string]any) string {
	best := ""
	var bestSV builder.SemVer
	for v := range versions {
		sv, ok := builder.ParseSemVer(v)
		if !ok {
			continue
		}
		if best == "" || bestSV.Less(sv) {
			best, bestSV = v, sv
		}
	}
	return best
}

// Strip hidden + out-of-constraint versions (and any dist-tags pointing at
// them) from a raw npm packument, so clients never see a version we'd
// refuse to serve.
func filterPackumentByManifest(body []byte, pm *manifest.PackageManifest) ([]byte, error) {
	hidden := make(map[string]bool)
	for _, ve := range pm.Versions {
		if ve.Hidden && ve.Version != "" {
			hidden[ve.Version] = true
		}
	}

	vc, baseVer := packageVersionConstraint(pm)
	hasConstraint := vc != "" && vc != manifest.ConstraintAny && baseVer != ""

	if len(hidden) == 0 && !hasConstraint {
		return body, nil
	}

	return filterPackumentVersions(body, func(v string) bool {
		if hidden[v] {
			return true
		}
		if !hasConstraint {
			return false
		}
		ok, _ := versionAllowed(manifest.TypeNpm, baseVer, v, vc)
		return !ok
	})
}

// npmPackumentWriter buffers a proxied packument so every dist.tarball can be
// pointed back at bodega before the client sees it.
//
// Served as it arrives, a packument names registry.npmjs.org. pacote replaces
// the origin and keeps the upstream path, so the client asks bodega for
// /<pkg>/-/<file> with no /npm prefix and gets a 404 — and on a deployment
// where the path happened to line up it would get the tarball from a request
// bodega never sees, past the hidden-package and hidden-version checks, the
// version constraint, the audit row and the cache write, all of which live in
// handleNpm's tarball branch.
//
// The rewrite runs after the cache write, not before it. Rewriting first would
// store one instance's public_url in the cached object: wrong the moment that
// key changes, wrong for every other instance the moment two share a store,
// and it would stop the cached copy being evidence of what the registry
// published. The cost is a parse per packument request, paid on the metadata
// path only — no artifact goes through here.
//
// Buffering rather than streaming: a JSON value cannot be rewritten from a
// chunk that may have split it in half. proxyOrCache has already spooled the
// bytes to disk and written them to the cache before the first Write lands
// here, so nothing about spool_max_artifact_bytes changes — a packument that
// is refused by the spool today is still refused there, and one served today
// is still served. What the buffer adds is one in-memory copy, capped at
// maxUpstreamBody so a stream bounded by the spool does not become an
// unbounded allocation. Over that cap the response is refused rather than
// relayed unrewritten, which is the same ceiling and the same answer the
// filtered path already gives through fetchUpstream.
//
// It is not an http.Flusher and has no ReadFrom. Both would defeat the buffer.
type npmPackumentWriter struct {
	http.ResponseWriter
	base string // bodega's own /npm root
	pkg  string // the package name the client asked for
	// permit is the profile's version rule for this package, nil when no
	// profile governs it. Applied before the tarball rewrite, so a version the
	// profile refuses never acquires a bodega URL to be fetched by.
	permit func(string) bool
	// withhold is the index filter's pass, nil when it is off for npm. It
	// runs after the profile filter, so it dates only versions this host
	// could have been shown.
	withhold *indexWithhold
	status   int
	body     bytes.Buffer
	tooBig   bool
}

func (p *npmPackumentWriter) WriteHeader(code int) {
	if p.status == 0 {
		p.status = code
	}
}

func (p *npmPackumentWriter) Write(b []byte) (int, error) {
	if p.status == 0 {
		p.status = http.StatusOK
	}
	if int64(p.body.Len()+len(b)) > maxUpstreamBody {
		p.tooBig = true
		p.body.Reset()
		// An error rather than a silent discard: it stops the copy at the
		// ceiling instead of reading the rest of a body nothing will use, and
		// no status line has gone out yet, so flush can still refuse.
		return 0, fmt.Errorf("packument for %s exceeds bodega's %d-byte rewrite buffer", p.pkg, maxUpstreamBody)
	}
	return p.body.Write(b)
}

// flush rewrites a successful packument and writes the buffered response
// through. A refusal or an error passes untouched: those bodies carry no
// tarball URLs, and a 403 from the allow-list must reach the client as the
// handler wrote it.
func (p *npmPackumentWriter) flush() error {
	if p.status == 0 {
		p.status = http.StatusOK
	}
	body := p.body.Bytes()
	if p.status == http.StatusOK {
		if p.tooBig {
			err := fmt.Errorf("packument for %s exceeds bodega's %d-byte rewrite buffer: serving it unrewritten would point the client at the upstream registry", p.pkg, maxUpstreamBody)
			http.Error(p.ResponseWriter, err.Error(), http.StatusBadGateway)
			return err
		}
		filtered, err := filterPackumentByProfile(body, p.permit)
		if err != nil {
			http.Error(p.ResponseWriter, "packument filter failed", http.StatusBadGateway)
			return err
		}
		if p.withhold != nil {
			if filtered, err = p.withhold.packument(filtered); err != nil {
				http.Error(p.ResponseWriter, "packument filter failed", http.StatusBadGateway)
				return err
			}
			p.withhold.finish(p.Header())
		}
		rewritten, err := rewriteNpmPackument(filtered, p.base, p.pkg)
		if err != nil {
			http.Error(p.ResponseWriter, "packument rewrite failed", http.StatusBadGateway)
			return err
		}
		body = rewritten
		// proxyS3 sets ETag from the stored object, which is the upstream
		// document rather than what is going out. Left on, it labels the
		// rewritten body with a validator for different bytes.
		p.Header().Del("ETag")
	}
	p.Header().Set("Content-Length", strconv.Itoa(len(body)))
	p.ResponseWriter.WriteHeader(p.status)
	//nolint:gosec // G705: body is the JSON packument; Content-Type is set by the handler.
	_, err := p.ResponseWriter.Write(body)
	return err
}

// npmPackageFromPath recovers the package a /npm request names, dropping the
// trailing version segment the version-manifest route carries.
//
// The shape is unambiguous because a scope is the only thing that puts a slash
// in a package name: no slash is a bare packument, one slash is either a
// scoped packument or "<pkg>/<version>" depending on the leading @, and two is
// "@scope/pkg/<version>". Go decodes %2f before PathValue, so a scoped name
// arrives here already canonical.
//
// The request path and not the document's own name. Preferring the document
// was how the version segment ended up inside a composed tarball prefix for a
// legacy uppercase name, since such a name fails npm's own pattern and fell
// back to the raw path. It also let an upstream answering /npm/victim with
// {"name":"other"} move every rewritten URL onto /npm/other/-/, which is a
// substitution no pattern catches: "other" is a perfectly legal name.
func npmPackageFromPath(fullPath string) string {
	scoped := strings.HasPrefix(fullPath, "@")
	parts := strings.Split(fullPath, "/")
	switch {
	case scoped && len(parts) > 2:
		return parts[0] + "/" + parts[1]
	case !scoped && len(parts) > 1:
		return parts[0]
	}
	return fullPath
}

// rewriteNpmPackument points every dist.tarball in a packument at this
// bodega's /npm route. base is npmPublicRoot; pkgName is the request path,
// which npmPackageFromPath reduces to the package.
//
// Both routes reach here: the packument route, whose path is the package, and
// the version-manifest route (/npm/{pkg}/{version}), whose path carries a
// version segment that must not land inside the composed prefix.
//
// Numbers survive as they were written: json.Number rather than float64, so
// re-serializing does not reformat a field bodega never read.
func rewriteNpmPackument(body []byte, base, pkgName string) ([]byte, error) {
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.UseNumber()
	var doc map[string]any
	if err := dec.Decode(&doc); err != nil {
		return nil, fmt.Errorf("parse packument for %s: %w", pkgName, err)
	}

	prefix := base + "/" + npmEscapeName(npmPackageFromPath(pkgName)) + "/-/"

	rewriteNpmDistTarball(doc, prefix)
	if versions, ok := doc["versions"].(map[string]any); ok {
		for _, v := range versions {
			if entry, ok := v.(map[string]any); ok {
				rewriteNpmDistTarball(entry, prefix)
			}
		}
	}
	return json.Marshal(doc)
}

// rewriteNpmDistTarball points one version entry's dist.tarball at bodega,
// keeping the filename the upstream published.
//
// The filename is the only part of the upstream URL that carries information
// bodega needs: its own tarball route parses the version back out of it and
// composes the upstream URL from npm_upstream. So the host and path the
// document arrived with are dropped rather than edited, and a packument whose
// tarballs already live on a private registry or a CDN rewrites the same way
// registry.npmjs.org's does.
//
// An entry naming no file is left as it stands: a rewrite that cannot name a
// target is a guess, and bodega's route would 404 it anyway.
func rewriteNpmDistTarball(entry map[string]any, prefix string) {
	dist, ok := entry["dist"].(map[string]any)
	if !ok {
		return
	}
	tarball, ok := dist["tarball"].(string)
	if !ok || tarball == "" {
		return
	}
	u, err := url.Parse(tarball)
	if err != nil {
		return
	}
	file := path.Base(u.EscapedPath())
	if file == "" || file == "." || file == "/" {
		return
	}
	dist["tarball"] = prefix + file
}

// npmEscapeName renders a package name into a URL path, leaving the scope
// separator a separator: "@scope/pkg" is two path segments on the wire and
// handleNpm splits the request back on "/-/" to recover it.
func npmEscapeName(name string) string {
	parts := strings.Split(name, "/")
	for i, seg := range parts {
		parts[i] = url.PathEscape(seg)
	}
	return strings.Join(parts, "/")
}

// publishedTime parses a version's recorded publish time into UTC. A value
// that does not parse is treated as absent, since publishing it would hand a
// client a time it cannot read and some clients refuse the whole document.
func publishedTime(ve manifest.VersionEntry) (time.Time, bool) {
	if ve.PublishedAt == "" {
		return time.Time{}, false
	}
	t, err := time.Parse(time.RFC3339Nano, ve.PublishedAt)
	if err != nil {
		return time.Time{}, false
	}
	return t.UTC(), true
}

// npmAuditBulkPath is where `npm audit`, and the audit step `npm install`
// runs by default, posts the lockfile's names and versions.
const npmAuditBulkPath = "/npm/-/npm/v1/security/advisories/bulk"

// npmAuditBodyLimit caps the request body, before and after gzip. npm's body
// is a JSON object of name to versions; a 5,000-package lockfile measures
// well under 1 MiB uncompressed.
const npmAuditBodyLimit = 4 << 20

// isNpmAuditBulk reports npm's bulk advisory request. It is a POST that reads:
// it changes nothing and answers from data every reader already reaches, so
// it takes the read access a packument GET does, never the publish gate.
func isNpmAuditBulk(r *http.Request) bool {
	return r.Method == http.MethodPost && r.URL.Path == npmAuditBulkPath
}

// handleNpmAuditBulk answers npm's bulk advisory request from bodega's own
// OSV data, the source the npm admission gate reads. The request is never
// forwarded to the npm registry: it names every package in the lockfile,
// internal ones included, and an upstream answer could disagree with the
// gate. A name published to this server is not looked up at all, the same
// rule admission applies to it, so it can never reach api.osv.dev either.
func (s *Server) handleNpmAuditBulk(w http.ResponseWriter, r *http.Request) {
	start := time.Now()
	ev := audit.Event{
		EventType: audit.EventNpmAudit, PkgType: manifest.TypeNpm,
		ClientIP: ClientIP(r), Identity: Identity(r),
		UserAgent: truncateField(r.UserAgent(), maxDetailField), Status: "success",
	}
	details := map[string]any{}
	defer func() {
		ev.DurationMs = time.Since(start).Milliseconds()
		if b, err := json.Marshal(details); err == nil {
			ev.Details = string(b)
		}
		s.recordNpmAudit(r, ev)
	}()
	fail := func(code int, body map[string]string) {
		ev.Status = "failure"
		details["http_status"] = code
		details["reason"] = body["error"]
		writeJSON(w, code, body)
	}

	raw, code, err := readNpmAuditBody(w, r)
	if err != nil {
		fail(code, map[string]string{"error": err.Error()})
		return
	}
	var req map[string][]string
	if err := json.Unmarshal(raw, &req); err != nil {
		fail(http.StatusBadRequest, map[string]string{"error": "the body is not npm's bulk advisory request, a JSON object of package name to a list of versions: " + err.Error()})
		return
	}
	details["packages"] = len(req)

	ask := make(map[string][]string, len(req))
	var published []string
	for name, versions := range req {
		// Stopped rather than asked about: the name of a package published to
		// this server goes to no advisory service.
		pm, err := s.store.GetPackage(r.Context(), manifest.TypeNpm, name)
		if err != nil {
			s.logger.Error("catalog read failed", "type", manifest.TypeNpm, "package", name, "error", err)
			fail(http.StatusBadGateway, map[string]string{"error": "catalog read failed"})
			return
		}
		if holdsPublished(pm) {
			published = append(published, name)
			continue
		}
		ask[name] = versions
	}
	if len(published) > 0 {
		details["published_skipped"] = len(published)
	}

	ck := admit.OSVChecker(s.cfg, s.auditDB)
	if s.osvAPIEndpoint != "" {
		ck.Endpoint = s.osvAPIEndpoint
	}
	out, err := ck.NpmBulkAdvisories(r.Context(), ask)
	if err != nil {
		var un *policy.OSVUnavailableError
		if errors.As(err, &un) {
			fail(http.StatusServiceUnavailable, map[string]string{
				"error": "bodega cannot answer npm audit: " + un.Reason,
				"fix":   policy.NpmOSVSyncCommand,
			})
			return
		}
		fail(http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	var ids []string
	for _, advisories := range out {
		for _, a := range advisories {
			ids = append(ids, a.ID)
		}
	}
	sort.Strings(ids)
	details["advisories"] = ids
	writeJSON(w, http.StatusOK, out)
}

// readNpmAuditBody reads the request under npmAuditBodyLimit, decompressing
// it when npm sent it gzipped, which it does by default
// (npm-registry-fetch's gzip option sets Content-Encoding: gzip). The cap
// applies to the decompressed bytes as well, so a small gzip body cannot
// expand without bound.
func readNpmAuditBody(w http.ResponseWriter, r *http.Request) ([]byte, int, error) {
	tooLarge := fmt.Errorf("the request body is over the %d MiB cap on an npm audit request", npmAuditBodyLimit>>20)
	var body io.Reader = http.MaxBytesReader(w, r.Body, npmAuditBodyLimit)
	switch enc := strings.ToLower(strings.TrimSpace(r.Header.Get("Content-Encoding"))); enc {
	case "", "identity":
	case "gzip", "x-gzip":
		zr, err := gzip.NewReader(body)
		if err != nil {
			var mbe *http.MaxBytesError
			if errors.As(err, &mbe) {
				return nil, http.StatusRequestEntityTooLarge, tooLarge
			}
			return nil, http.StatusBadRequest, fmt.Errorf("the gzip request body does not decompress: %w", err)
		}
		defer func() { _ = zr.Close() }()
		body = zr
	default:
		return nil, http.StatusUnsupportedMediaType, fmt.Errorf("content encoding %q is not accepted; send the body plain or gzipped", enc)
	}
	raw, err := io.ReadAll(io.LimitReader(body, npmAuditBodyLimit+1))
	var mbe *http.MaxBytesError
	switch {
	case errors.As(err, &mbe), err == nil && len(raw) > npmAuditBodyLimit:
		return nil, http.StatusRequestEntityTooLarge, tooLarge
	case err != nil:
		return nil, http.StatusBadRequest, fmt.Errorf("read the request body: %w", err)
	}
	return raw, 0, nil
}

// recordNpmAudit writes the request's audit row. Nothing from the body but
// counts and advisory ids goes in: the names a lockfile holds are the
// client's, and the row is read by everyone with audit access.
func (s *Server) recordNpmAudit(r *http.Request, ev audit.Event) {
	if s.auditDB == nil || !s.auditDB.ShouldRecord(audit.EventNpmAudit) {
		return
	}
	ctx, cancel := auditContext(r)
	defer cancel()
	if err := s.auditDB.Record(ctx, ev); err != nil {
		s.logger.Error("npm audit row not written", "client_ip", ev.ClientIP, "error", err)
	}
}
