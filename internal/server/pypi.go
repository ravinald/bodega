package server

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"html"
	"mime"
	"net/url"
	"path"
	"regexp"
	"strconv"
	"strings"
	"time"

	"net/http"

	"github.com/ravinald/bodega/internal/audit"
	"github.com/ravinald/bodega/internal/builder"
	"github.com/ravinald/bodega/internal/manifest"
)

// ---- PyPI ------------------------------------------------------------------

// handlePypiIndex generates a PEP 503 root index listing all packages found
// under the pypi/wheels/ S3 prefix.
func (s *Server) handlePypiIndex(w http.ResponseWriter, r *http.Request) {
	noSharedCache(w)
	if !s.requireStorage(w, s.typeStore(manifest.TypePypi)) {
		return
	}
	keys, err := s.listFanout(r.Context(), manifest.TypePypi, manifest.PypiWheelPrefix)
	if err != nil {
		s.logger.Error("list wheels failed", "error", err)
		http.Error(w, "upstream error", http.StatusBadGateway)
		return
	}

	names := uniquePackageNames(keys)

	// Filter out hidden packages, and the ones this host's profile does not
	// cover. The root index names no version, so it is decided at the
	// membership level alone.
	prof := s.profileFor(r)
	var visible []string
	for _, n := range names {
		pkg, _ := s.store.GetPackage(r.Context(), manifest.TypePypi, n)
		if pkg != nil && isPackageHidden(pkg) {
			continue
		}
		if !prof.Covers(manifest.TypePypi, n).Permitted {
			continue
		}
		visible = append(visible, n)
	}

	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_, _ = fmt.Fprintf(w, "<!DOCTYPE html>\n<html>\n  <head><title>Simple Index</title></head>\n  <body>\n")
	for _, n := range visible {
		_, _ = fmt.Fprintf(w, "    <a href=\"/pypi/simple/%s/\">%s</a>\n", html.EscapeString(n), html.EscapeString(n))
	}
	_, _ = fmt.Fprintf(w, "  </body>\n</html>\n")
}

// pypiEntryVersionFilter permits only the versions a manifest entry names, and
// is nil when nothing here constrains the set.
//
// The per-package index is generated from the keys in storage rather than from
// the manifest, so a wheel the manifest stopped naming stays installable: a
// re-pin from 1.17.0 to 1.16.0 leaves the old wheel under the same prefix, pip
// reads both links off /pypi/simple/six/ and takes the newer one. No request in
// that sequence is refused anywhere, and the version installed is one nobody
// approved.
//
// nil for a distribution with no entry, or an entry naming no version: one that
// only ever arrives as somebody else's transitive dependency is pinned by the
// resolved closure rather than by an entry here, and filtering it against an
// empty set would empty the index.
func pypiEntryVersionFilter(pm *manifest.PackageManifest) func(string) bool {
	if pm == nil {
		return nil
	}
	type pin struct{ version, constraint string }
	var pins []pin
	for _, ve := range pm.Versions {
		v := strings.TrimSpace(ve.Version)
		if v == "" || v == "*" {
			continue
		}
		pins = append(pins, pin{version: v, constraint: ve.VersionConstraint})
	}
	if len(pins) == 0 {
		return nil
	}
	return func(v string) bool {
		for _, p := range pins {
			// Literal equality before the PEP 440 filter, which drops what it
			// cannot parse: pytz shipped "2011k", and an entry may name it.
			if v == p.version {
				return true
			}
			if len(builder.FilterPypiVersions([]string{v}, p.constraint, p.version)) > 0 {
				return true
			}
		}
		return false
	}
}

// handlePypiPackage generates a PEP 503 per-package index listing wheel files.
func (s *Server) handlePypiPackage(w http.ResponseWriter, r *http.Request) {
	noSharedCache(w)
	if !s.requireStorage(w, s.typeStore(manifest.TypePypi)) {
		return
	}
	pkgName := r.PathValue("package")
	// A failed read is not a distribution no entry names: in a set pypi mode
	// that would fetch from pypi_upstream a name the catalog may hide, or hold
	// as a private package, so the request stops here.
	pkg, err := s.store.GetPackage(r.Context(), manifest.TypePypi, pkgName)
	if err != nil {
		s.logger.Error("pypi catalog read failed", "package", pkgName, "error", err)
		http.Error(w, "catalog read failed", http.StatusBadGateway)
		return
	}
	if pkg != nil && isPackageHidden(pkg) {
		s.refuseHidden(w, r, manifest.TypePypi, pkgName, "")
		return
	}
	if !s.entitleGate(w, r, manifest.TypePypi, pkgName, "") {
		return
	}
	permit := withoutHidden(pkg, profileVersionFilter(s.profileFor(r), manifest.TypePypi, pkgName))
	normalized := manifest.CanonicalPypiName(pkgName)

	// Proxy the simple index from upstream PyPI, republished onto bodega's own
	// wheel route. Served verbatim it hands pip absolute
	// files.pythonhosted.org links, so every client resolves through bodega and
	// then downloads around it: nothing is cached, the allow-list never sees
	// the artifact, and no row records the bytes that got installed. The cached
	// object stays the upstream document; the rewrite happens on the way out,
	// so a hit and a miss republish identically.
	//
	// Ahead of the cache listing rather than as its fallback: a listing built
	// from stored keys carries only what somebody has already fetched, so the
	// first wheel cached under a proxy-mode distribution would otherwise become
	// the only version of it that exists for every later client. The cached
	// copy is not lost by republishing upstream — every href lands on
	// /pypi/wheels/, which answers from storage before it reaches the network.
	//
	// PEP 691 JSON is fetched through the format query parameter rather than an
	// Accept header, which proxyOrCache does not forward. pypi.org honors it;
	// an index that ignores it answers HTML, and the writer then serves HTML,
	// which every client asking for JSON also accepts. The value goes out
	// unescaped: pypi.org matches the raw query, and answers HTML to
	// format=application%2Fvnd.pypi.simple.v1%2Bjson.
	//
	// A distribution no entry names takes the same path when an operator
	// opened pypi to it; see pypiOpenFor.
	if (pkg != nil && packageMode(pkg) == manifest.ModeProxy) || (pkg == nil && s.pypiOpenFor(r.Context(), normalized)) {
		w.Header().Add("Vary", "Accept")
		upstream := s.pypiSimpleURL(normalized)
		wantJSON := pypiWantsJSON(r.Header.Get("Accept"))
		fetch, key := upstream, pypiSimpleKey(normalized, wantJSON)
		if wantJSON {
			fetch = upstream + "?format=" + pypiSimpleJSON
		}
		rw := &pypiIndexWriter{ResponseWriter: w, indexURL: upstream, pkg: pkgName, permit: permit, wantJSON: wantJSON,
			withhold: s.indexWithholdFor(r, manifest.TypePypi, normalized)}
		s.proxyOrCache(rw, r, s.typeStore(manifest.TypePypi), key,
			fetch, manifest.TypePypi, pkgName, pkgName, false, true)
		if err := rw.flush(); err != nil {
			s.logger.Warn("client read of a republished pypi index was cut short", "package", pkgName, "error", err)
		}
		return
	}

	if pkg == nil {
		// The index read is where a pypi install first meets an uncataloged
		// distribution: pip resolves through here and never composes a wheel
		// URL, so the wheel route's recorder sees nothing and the documented
		// bootstrap (observe, install, generate-manifests) returned an empty
		// catalog on an empty store. The recorded URL is the simple index
		// rather than an artifact, for the same reason it is there: a wheel URL
		// is read out of this document, not composed.
		//
		// Ahead of the listing, and not conditional on it. `pkg delete pypi`
		// leaves the wheels in storage on purpose, so a distribution with no
		// manifest entry can still have cached bytes to list; recording only
		// the empty listing made the observation depend on what the cache
		// happened to hold rather than on what the catalog does not.
		//
		// An entry in some mode other than proxy reaches the same 404 and is
		// deliberately not recorded — see recordNoManifest.
		s.recordNoManifest(r.Context(), r, manifest.TypePypi, normalized, "", s.pypiSimpleURL(normalized))
	}

	keys, err := s.listFanout(r.Context(), manifest.TypePypi, manifest.PypiWheelPrefix)
	if err != nil {
		s.logger.Error("list wheels failed", "error", err)
		http.Error(w, "upstream error", http.StatusBadGateway)
		return
	}

	// Collect matching wheel paths. We keep the path relative to "pypi/wheels/"
	// so links work with versioned subdirs (e.g. "0.4.6/examplesdk-1.35.0-py3-none-any.whl").
	type wheelEntry struct {
		relPath    string // relative to pypi/wheels/, e.g. "0.4.6/examplesdk-1.35.0.whl"
		filename   string // base filename for display
		uploadTime string // PEP 700 upload-time; empty when no fetch recorded one
	}
	named := pypiEntryVersionFilter(pkg)
	published := holdsPublished(pkg)
	var wheels []wheelEntry
	for _, key := range keys {
		filename := path.Base(key)
		if published {
			// A published version lists the files it was sent and nothing
			// else under its name and version, sdists included: twine uploads
			// one beside the wheel, and nothing else bodega stores under this
			// prefix has ever been one.
			version := pypiPageVersion(pkgName, filename)
			if pub, sent := pypiPublishedFile(pkg, version, key); pub {
				if !sent || (permit != nil && !permit(version)) || (named != nil && !named(version)) {
					continue
				}
				wheels = append(wheels, wheelEntry{relPath: strings.TrimPrefix(key, manifest.PypiWheelPrefix),
					filename: filename, uploadTime: pypiUploadTime(pkg, version)})
				continue
			}
		}
		if !strings.HasSuffix(filename, ".whl") {
			continue
		}
		dist := wheelDistName(filename)
		if manifest.CanonicalPypiName(dist) != normalized {
			continue
		}
		if _, version := wheelIdentity(filename); version != "" {
			if permit != nil && !permit(version) {
				continue
			}
			if named != nil && !named(version) {
				continue
			}
		}
		relPath := strings.TrimPrefix(key, manifest.PypiWheelPrefix)
		_, version := wheelIdentity(filename)
		wheels = append(wheels, wheelEntry{relPath: relPath, filename: filename, uploadTime: pypiUploadTime(pkg, version)})
	}

	if len(wheels) == 0 {
		if pkg == nil {
			// pip reads this page before it composes a wheel URL, so this is
			// where an uncataloged distribution is first refused; the wheel
			// route's hint never reached a pip client. pip prints the body
			// with -v. Published like the wheel route's: no upstream userinfo.
			http.Error(w, "no manifest entry names pypi distribution "+normalized+", and bodega serves only cataloged "+
				"distributions unless pypi's admission mode is set and proxy_cache_enabled is on; catalog it first: bodega pkg create pypi "+
				normalized+", or read it back from discovery with bodega discover generate-manifests pypi",
				http.StatusNotFound)
			return
		}
		http.NotFound(w, r)
		return
	}

	w.Header().Add("Vary", "Accept")
	if pypiWantsJSON(r.Header.Get("Accept")) {
		files := make([]pypiJSONFile, 0, len(wheels))
		for _, whl := range wheels {
			files = append(files, pypiJSONFile{
				Filename:   whl.filename,
				URL:        "/pypi/wheels/" + whl.relPath,
				Hashes:     map[string]string{},
				UploadTime: whl.uploadTime,
			})
		}
		body, err := json.Marshal(pypiJSONPage{
			Meta:  pypiJSONMeta{APIVersion: "1.0"},
			Name:  normalized,
			Files: files,
		})
		if err != nil {
			s.logger.Error("pypi json index generation failed", "package", pkgName, "error", err)
			http.Error(w, "index generation failed", http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", pypiSimpleJSON)
		//nolint:gosec // G705: body is generated JSON; Content-Type is set above.
		_, _ = w.Write(body)
		return
	}

	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	escapedName := html.EscapeString(pkgName)
	_, _ = fmt.Fprintf(w, "<!DOCTYPE html>\n<html>\n  <head><title>Links for %s</title></head>\n  <body>\n", escapedName)
	_, _ = fmt.Fprintf(w, "    <h1>Links for %s</h1>\n", escapedName)
	for _, whl := range wheels {
		attr := ""
		if whl.uploadTime != "" {
			attr = ` data-upload-time="` + html.EscapeString(whl.uploadTime) + `"`
		}
		_, _ = fmt.Fprintf(w, "    <a href=\"/pypi/wheels/%s\"%s>%s</a>\n", html.EscapeString(whl.relPath), attr, html.EscapeString(whl.filename))
	}
	_, _ = fmt.Fprintf(w, "  </body>\n</html>\n")
}

// pypiSimpleJSON is the PEP 691 media type for the JSON form of a simple page.
const pypiSimpleJSON = "application/vnd.pypi.simple.v1+json"

// pypiJSONPage is a PEP 691 project page.
//
// api-version stays 1.0. PEP 700's 1.1 makes size and a versions list
// mandatory, and the page is built from a storage listing that carries
// neither. upload-time is read by pip and uv whatever version a page
// declares, and a 1.0 client ignores a key it does not know.
type pypiJSONPage struct {
	Meta  pypiJSONMeta   `json:"meta"`
	Name  string         `json:"name"`
	Files []pypiJSONFile `json:"files"`
}

type pypiJSONMeta struct {
	APIVersion string `json:"api-version"`
}

// pypiJSONFile is one file on a PEP 691 page. hashes is required and may be
// empty, which it is: the storage listing the page is built from carries no
// digest, and the HTML form never published one either.
type pypiJSONFile struct {
	Filename   string            `json:"filename"`
	URL        string            `json:"url"`
	Hashes     map[string]string `json:"hashes"`
	UploadTime string            `json:"upload-time,omitempty"`
}

// pypiUploadTime is the PEP 700 upload-time for a file of version, from the
// manifest entry naming that version. Every file of a version carries the
// version's time, which the fetch reads as the earliest upload among them.
func pypiUploadTime(pm *manifest.PackageManifest, version string) string {
	if pm == nil || version == "" {
		return ""
	}
	for _, ve := range pm.Versions {
		if !pypiSameVersion(ve.Version, version) {
			continue
		}
		if t, ok := publishedTime(ve); ok {
			return t.Format(time.RFC3339)
		}
	}
	return ""
}

// pypiSameVersion compares a manifest version with one read off a wheel
// filename, which PEP 427 writes normalized.
func pypiSameVersion(a, b string) bool {
	if a == b {
		return true
	}
	av, aOK := builder.ParsePyVersion(a)
	bv, bOK := builder.ParsePyVersion(b)
	return aOK && bOK && av.Equal(bv)
}

// handlePypiWheel proxies /pypi/wheels/{path...} → S3 pypi/wheels/{path...}
// Supports versioned subdirs (e.g. pypi/wheels/0.4.6/examplesdk-1.26.0-py3-none-any.whl).
// For proxy-mode packages, falls back to fetching from upstream PyPI.
func (s *Server) handlePypiWheel(w http.ResponseWriter, r *http.Request) {
	p := r.PathValue("path")
	if !isSafePath(p) {
		http.Error(w, "invalid path", http.StatusBadRequest)
		return
	}
	key := manifest.PypiWheelPrefix + p
	file := path.Base(p)
	// No page bodega publishes promises a PEP 658 .metadata file, so a request
	// for one is a client reading a key the republish missed. Gating it would
	// record the filename as a package, since wheelIdentity cannot place it.
	if strings.HasSuffix(file, ".metadata") {
		http.NotFound(w, r)
		return
	}
	// Wrapped rather than set: proxyOrResolve and proxyVersion below can both
	// answer 403 or 404, and http.Error leaves the header map alone.
	w = cachePrivateOn200(w, file)

	// Extract package name and version from the wheel filename
	// (e.g. "examplesdk-1.26.0-py3-none-any.whl" → "examplesdk", "1.26.0").
	dist, distVersion := wheelIdentity(file)

	// A filename wheelIdentity cannot place still names an object key, which is
	// composed from the client's path either way, so gating only the placeable
	// ones serves "-x.whl" to a profile that permits nothing. The filename
	// stands in for the package: no entry can name it, so a closed type answers
	// it as the reach it is, and its version is as unreadable as its name.
	// PEP 427 spells the distribution field of a wheel filename with
	// underscores where PEP 503 spells the name with hyphens, so everything
	// downstream of here addresses the manifest, the profile and the audit row
	// under the canonical name. Reading the raw one is what served
	// django-cors-headers its simple index and 404d every wheel that index
	// listed: 40 of the 101 distributions in a widget install.
	normalized := manifest.CanonicalPypiName(dist)
	var pkg *manifest.PackageManifest
	if dist != "" {
		// Stopped for the reason handlePypiPackage stops: a failed read must
		// not reach the hidden check or pypiOpenFor as a missing entry.
		var err error
		if pkg, err = s.store.GetPackage(r.Context(), manifest.TypePypi, normalized); err != nil {
			s.logger.Error("pypi catalog read failed", "package", normalized, "error", err)
			http.Error(w, "catalog read failed", http.StatusBadGateway)
			return
		}
		// The version as the index places it, so a file the index dropped for
		// a hidden version is the file refused here.
		version := pypiPageVersion(normalized, file)
		if s.refuseIfHidden(w, r, pkg, version, isVersionHidden(pkg, version)) {
			return
		}
	}
	gateName, gateVersion := normalized, distVersion
	if gateName == "" {
		gateName, gateVersion = file, ""
	}
	if !s.entitleGate(w, r, manifest.TypePypi, gateName, gateVersion) {
		return
	}

	if dist != "" {
		if holdsPublished(pkg) {
			version := pypiPageVersion(normalized, file)
			if pub, sent := pypiPublishedFile(pkg, version, key); !pypiHoldsVersion(pkg, version) || (pub && !sent) {
				http.Error(w, fmt.Sprintf("pypi %s is published to this server, and %s is not one of its published files", normalized, file), http.StatusNotFound)
				return
			}
		}
		if (pkg != nil && packageMode(pkg) == manifest.ModeProxy) || (pkg == nil && s.pypiOpenFor(r.Context(), normalized)) {
			if s.refuseWithheld(w, r, manifest.TypePypi, normalized, distVersion) {
				return
			}
			resolve := func(ctx context.Context) (resolvedUpstream, error) {
				return s.resolvePypiWheel(ctx, normalized, file)
			}
			s.proxyOrResolveIndexed(w, r, s.typeStore(manifest.TypePypi), key, resolve, "", nil, manifest.TypePypi, normalized, normalized, true, true)
			return
		}
		if pkg == nil {
			// The simple index, not the artifact: a wheel URL cannot be
			// composed without reading the index, so the index is the only
			// fetchable URL this branch knows. `discover promote --as manifest`
			// stores it, and manifestURL trims it back to the registry root.
			index := s.pypiSimpleURL(normalized)
			s.recordNoManifest(r.Context(), r, manifest.TypePypi, normalized, distVersion, index)

			// pypi wheels stay catalog-only by default where npm tarballs
			// proxy, and the index read is only half the reason. The other
			// half is that no client is refused by it: /pypi/simple/{dist}/
			// republishes an upstream index for a proxy-mode distribution, or
			// for one pypiOpenFor admits, and lists stored wheels otherwise,
			// so an uncatalogued distribution outside both never acquires a
			// wheel URL for anything to follow. Opening this route alone
			// would pay a simple-index fetch per request for addresses only a
			// guess produces, which is the opposite trade to npm's; the two
			// routes open together or not at all.
			//
			// The body goes to any caller, token or not, so it names the index
			// the way a manifest url is published: pypi_upstream may carry a
			// private index's credential in its userinfo. The log line is the
			// operator's and keeps the username.
			s.proxyVersionOrRefuse(w, r, manifest.TypePypi, normalized, distVersion, key,
				"no manifest entry names pypi distribution "+normalized+", and a wheel URL cannot be composed without reading "+
					manifest.PublicURL(index)+"; catalog it first: bodega pkg create pypi "+normalized,
				"index", redactedURL(index))
			return
		}
	}
	s.proxyVersion(w, r, manifest.TypePypi, normalized, distVersion, key)
}

// pypiSimpleURL is the PEP 503 index URL for one distribution under the
// configured index root.
func (s *Server) pypiSimpleURL(normalized string) string {
	return strings.TrimRight(s.cfg.PypiUpstream, "/") + "/simple/" + normalized + "/"
}

// pypiSimpleKey is the cache key one distribution's upstream simple page is
// stored under, in its JSON or its HTML form.
func pypiSimpleKey(normalized string, asJSON bool) string {
	if asJSON {
		return "pypi/simple/" + normalized + "/index.json"
	}
	return "pypi/simple/" + normalized + "/index.html"
}

// pypiOpenFor reports whether a distribution no manifest entry names is
// proxied as if it had a version-less proxy entry: its simple page republished
// from pypi_upstream and its files filled through every gate a proxy entry's
// pass. That holds only with proxy_cache_enabled on, as npm's uncataloged path
// requires, and once an operator has set pypi's admission mode with
// `bodega policy mode set`: then for every name in open mode and for a name a
// rule matches in listed mode. A cataloged proxy entry fetches whatever
// proxy_cache_enabled says, and is not decided here.
//
// A set mode rather than the mode in effect, because an ecosystem with no rules
// and no mode set is open too, and pypi stayed catalog-only there for every
// install before this existed. A name the allow-list refuses, or a mode that
// cannot be read, keeps the catalog-only 404, which names the entry to create.
func (s *Server) pypiOpenFor(ctx context.Context, normalized string) bool {
	if !s.cacheEnabled() {
		return false
	}
	m, err := s.policy.ModeFor(ctx, manifest.TypePypi)
	if err != nil {
		s.logFor(ctx).Error("pypi admission mode lookup failed, serving the catalog only", "package", normalized, "error", err)
		return false
	}
	if !m.Set {
		return false
	}
	return m.Mode == audit.ModeOpen || s.policy.Check(ctx, manifest.TypePypi, normalized) == nil
}

// redactedURL masks a URL's password for the operator log and keeps the rest,
// username included, since the username is what tells two accounts on one
// private index apart.
func redactedURL(raw string) string {
	u, err := url.Parse(raw)
	if err != nil {
		return manifest.PublicURL(raw)
	}
	return u.Redacted()
}

// pypiIndexWriter buffers a proxied simple index so its links can be pointed
// back at bodega before the client sees them.
//
// Buffering rather than streaming, deliberately: an anchor cannot be rewritten
// from a chunk that may have split it in half. What is held is one simple
// index, which runs from a few kilobytes to a couple of megabytes for the
// oldest distributions on pypi, and proxyOrCache has already spooled the same
// bytes to disk before the first Write lands here. maxUpstreamBody is the
// ceiling on that buffer, which bounds a hostile or broken upstream rather
// than any real index. Wrapping the writer rather
// than teaching proxyOrCache a transform hook keeps the cached object the
// document the upstream actually served, which is what makes it evidence.
//
// It is not an http.Flusher and has no ReadFrom. Both would defeat the buffer.
type pypiIndexWriter struct {
	http.ResponseWriter
	indexURL string
	// pkg is the distribution this page is for, which is what lets the filter
	// place a filename's version by stripping the name rather than guessing at
	// where it ends.
	pkg string
	// permit is the profile's version rule for this distribution, nil when no
	// profile governs it. Applied before the href rewrite so the two passes
	// read the upstream filenames rather than one reading the other's output.
	permit func(string) bool
	// withhold is the index filter's pass, nil when it is off for pypi. Run
	// after the profile filter and before the rewrite, for the reason permit
	// is: both read the upstream filenames.
	withhold *indexWithhold
	// wantJSON is the client preferring the PEP 691 JSON page. The body is
	// still read before it is trusted to be JSON, since an upstream may have
	// answered HTML.
	wantJSON bool
	status   int
	body     bytes.Buffer
	// tooBig records that the upstream ran past maxUpstreamBody. B33 settled
	// the same question for the npm packument: serving an unrewritten body is
	// the bypass the rewrite exists to close, so refusing is the honest answer
	// and a ceiling has to exist for refusing to be possible. Without one the
	// only bound was spool_max_artifact_bytes on the miss path, and nothing at
	// all on the cache-hit path where proxyS3 streams a stored object straight
	// in.
	tooBig bool
	// hijacked records that a refusal answered on the raw connection, past
	// this buffer, and flush has nothing left to write.
	hijacked bool
}

// Unwrap lets the allow-list refusal on this route reach the connection to
// write its own status line; see refusal.writeWithReasonPhrase.
func (p *pypiIndexWriter) Unwrap() http.ResponseWriter { return p.ResponseWriter }

func (p *pypiIndexWriter) observeHijack(int) { p.hijacked = true }

func (p *pypiIndexWriter) WriteHeader(code int) {
	if p.status == 0 {
		p.status = code
	}
}

func (p *pypiIndexWriter) Write(b []byte) (int, error) {
	if p.status == 0 {
		p.status = http.StatusOK
	}
	if int64(p.body.Len()+len(b)) > maxUpstreamBody {
		p.tooBig = true
		p.body.Reset()
		// An error rather than a silent discard: it stops the copy at the
		// ceiling instead of reading the rest of a body nothing will use, and
		// no status line has gone out yet, so flush can still refuse.
		return 0, fmt.Errorf("simple index for %s exceeds bodega's %d-byte rewrite buffer", p.pkg, maxUpstreamBody)
	}
	return p.body.Write(b)
}

// flush rewrites a successful index and writes the buffered response through.
// A refusal or an error passes untouched: those bodies carry no links, and a
// 403 from the allow-list must reach the client as the handler wrote it.
func (p *pypiIndexWriter) flush() error {
	if p.hijacked {
		return nil
	}
	body := p.body.Bytes()
	if p.status == 0 {
		p.status = http.StatusOK
	}
	if p.status == http.StatusOK {
		if p.tooBig {
			err := fmt.Errorf("simple index for %s exceeds bodega's %d-byte rewrite buffer: serving it unrewritten would point the client at the upstream index", p.pkg, maxUpstreamBody)
			http.Error(p.ResponseWriter, err.Error(), http.StatusBadGateway)
			return err
		}
		if p.wantJSON && bytes.HasPrefix(bytes.TrimSpace(body), []byte("{")) {
			out, err := republishPypiJSON(body, p.pkg, p.indexURL, p.permit, p.withhold)
			if err != nil {
				http.Error(p.ResponseWriter, err.Error(), http.StatusBadGateway)
				return err
			}
			body = out
			p.Header().Set("Content-Type", pypiSimpleJSON)
		} else {
			filtered := filterPypiSimplePage(body, p.pkg, p.permit)
			if p.withhold != nil {
				filtered = p.withhold.pypiPage(filtered)
			}
			body = rewritePypiIndex(filtered, p.indexURL)
		}
		if p.withhold != nil {
			p.withhold.finish(p.Header())
		}
		// proxyS3 sets ETag from the stored object, which is the upstream
		// document rather than what is going out. Left on, it labels the
		// republished body with a validator for different bytes.
		p.Header().Del("ETag")
	}
	p.Header().Set("Content-Length", strconv.Itoa(len(body)))
	p.ResponseWriter.WriteHeader(p.status)
	_, err := p.ResponseWriter.Write(body)
	return err
}

// pypiAnchorPattern matches one opening anchor tag and its attributes. A PEP
// 503 index is generated HTML with one anchor per file and nothing nested
// inside the tag, so rewriting the tag is safe without a parser.
var pypiAnchorPattern = regexp.MustCompile(`<a\s[^>]*>`)

// pypiMetadataAttrPattern matches the PEP 658 metadata attribute under both
// spellings: data-dist-info-metadata is the provisional name pip 22 shipped,
// data-core-metadata the one PEP 714 settled on.
var pypiMetadataAttrPattern = regexp.MustCompile(`\s+data-(?:dist-info|core)-metadata="[^"]*"`)

// rewritePypiIndex republishes an upstream simple index with every href on
// bodega's /pypi/wheels/ route, resolved against the index URL it came from so
// a relative href (which PEP 503 permits) lands on the same file an absolute
// one would.
//
// The #sha256= fragment survives the rewrite: it is pip's integrity check on
// the artifact, and dropping it would have clients install bytes they cannot
// verify.
//
// The PEP 658 metadata attribute does not. pip reads it as a promise that
// "<href>.metadata" is fetchable, and only files.pythonhosted.org publishes
// that file — bodega resolves a wheel by filename against the index, which
// lists no ".whl.metadata" entry to match. Carried forward beside a rewritten
// href it points pip at a bodega path that does not exist, and pip does not
// fall back: 26.2.1 against a republished six index answers
//
//	ERROR: 404 Client Error: Not Found for url:
//	http://127.0.0.1:8137/pypi/wheels/six-1.16.0-py2.py3-none-any.whl.metadata
//
// and installs nothing. Dropped, the same client downloads the wheel through
// the proxy, which is the fetch that fills the cache and reaches the
// allow-list. Republishing the metadata file itself would change how a wheel is
// resolved and belongs with that work, not with a rewrite of what is served.
//
// An anchor whose href names no file is left as it stands: a rewrite that
// cannot name a target is a guess, and the wheel route would 404 it anyway.
func rewritePypiIndex(body []byte, indexURL string) []byte {
	base, err := url.Parse(indexURL)
	if err != nil {
		return body
	}
	return pypiAnchorPattern.ReplaceAllFunc(body, func(tag []byte) []byte {
		m := pypiHrefPattern.FindSubmatch(tag)
		if m == nil {
			return tag
		}
		u, err := base.Parse(html.UnescapeString(string(m[1])))
		if err != nil {
			return tag
		}
		name, err := url.PathUnescape(path.Base(u.Path))
		if err != nil || name == "" || name == "." || name == "/" {
			return tag
		}
		href := "/" + manifest.PypiWheelPrefix + url.PathEscape(name)
		if u.Fragment != "" {
			href += "#" + u.Fragment
		}
		out := pypiHrefPattern.ReplaceAll(tag, []byte(`href="`+html.EscapeString(href)+`"`))
		return pypiMetadataAttrPattern.ReplaceAll(out, nil)
	})
}

// pypiWantsJSON reports whether an Accept header ranks the PEP 691 JSON page
// above HTML. A tie goes to HTML, which is what this route served before it
// spoke JSON, so a browser or a client sending */* sees no change.
func pypiWantsJSON(accept string) bool {
	var qJSON, qHTML float64
	for _, part := range strings.Split(accept, ",") {
		mt, params, err := mime.ParseMediaType(strings.TrimSpace(part))
		if err != nil {
			continue
		}
		q := 1.0
		if v, ok := params["q"]; ok {
			if f, err := strconv.ParseFloat(v, 64); err == nil {
				q = f
			}
		}
		switch mt {
		case pypiSimpleJSON, "application/vnd.pypi.simple.latest+json":
			qJSON = max(qJSON, q)
		case "application/vnd.pypi.simple.v1+html", "application/vnd.pypi.simple.latest+html", "text/html", "text/*", "*/*":
			qHTML = max(qHTML, q)
		}
	}
	return qJSON > 0 && qJSON > qHTML
}

// republishPypiJSON is filterPypiSimplePage, the index filter and
// rewritePypiIndex for a PEP 691 JSON page, with the same rules: a file whose
// version cannot be placed is kept, every url lands on /pypi/wheels/, and
// the PEP 658 metadata keys go for the reason rewritePypiIndex gives. hashes
// stays, since it is the JSON page's integrity check. The PEP 700 versions
// list loses what the files lost, so it never names a version with no file.
func republishPypiJSON(body []byte, pkg, indexURL string, permit func(string) bool, withhold *indexWithhold) ([]byte, error) {
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.UseNumber()
	var doc map[string]any
	if err := dec.Decode(&doc); err != nil {
		return nil, fmt.Errorf("parse the JSON simple page for %s: %w", pkg, err)
	}
	raw, ok := doc["files"].([]any)
	if !ok {
		return nil, fmt.Errorf("the JSON simple page for %s has no files array", pkg)
	}
	base, err := url.Parse(indexURL)
	if err != nil {
		return nil, fmt.Errorf("parse the pypi simple index URL %s: %w", indexURL, err)
	}

	type file struct {
		entry   map[string]any
		version string
	}
	var files []file
	var listed []string
	seen := map[string]bool{}
	uploaded := map[string]time.Time{}
	for _, f := range raw {
		entry, ok := f.(map[string]any)
		if !ok {
			continue
		}
		name, _ := entry["filename"].(string)
		v := pypiPageVersion(pkg, name)
		if v != "" && permit != nil && !permit(v) {
			continue
		}
		files = append(files, file{entry, v})
		if v == "" {
			continue
		}
		if !seen[v] {
			seen[v] = true
			listed = append(listed, v)
		}
		ts, _ := entry["upload-time"].(string)
		if t, err := time.Parse(time.RFC3339Nano, ts); err == nil {
			if e, ok := uploaded[v]; !ok || t.Before(e) {
				uploaded[v] = t
			}
		}
	}
	var withheld map[string]string
	if withhold != nil {
		withheld = withhold.pypiJSON(listed, uploaded)
	}
	gone := func(v string) bool {
		_, w := withheld[v]
		return v != "" && (w || (permit != nil && !permit(v)))
	}

	kept := make([]any, 0, len(files))
	for _, f := range files {
		if gone(f.version) {
			continue
		}
		rewritePypiJSONFile(f.entry, base)
		kept = append(kept, f.entry)
	}
	doc["files"] = kept
	if versions, ok := doc["versions"].([]any); ok {
		out := make([]any, 0, len(versions))
		for _, x := range versions {
			if v, _ := x.(string); !gone(v) {
				out = append(out, x)
			}
		}
		doc["versions"] = out
	}

	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(doc); err != nil {
		return nil, fmt.Errorf("encode the JSON simple page for %s: %w", pkg, err)
	}
	return buf.Bytes(), nil
}

// pypiJSONMetadataKeys are the PEP 691 spellings of the PEP 658 metadata
// promise. pypi.org sends data-dist-info-metadata beside core-metadata (PEP
// 714 kept the legacy key for older clients), and uv reads whichever it finds,
// so leaving any one of them sends a client to a .metadata file bodega 404s.
var pypiJSONMetadataKeys = []string{"core-metadata", "data-dist-info-metadata", "dist-info-metadata"}

// rewritePypiJSONFile points one PEP 691 file at bodega's wheel route. A url
// that names no file is left as it stands, as rewritePypiIndex leaves an href.
func rewritePypiJSONFile(entry map[string]any, base *url.URL) {
	for _, k := range pypiJSONMetadataKeys {
		delete(entry, k)
	}
	raw, _ := entry["url"].(string)
	u, err := base.Parse(raw)
	if err != nil {
		return
	}
	name, err := url.PathUnescape(path.Base(u.Path))
	if err != nil || name == "" || name == "." || name == "/" {
		return
	}
	href := "/" + manifest.PypiWheelPrefix + url.PathEscape(name)
	if u.Fragment != "" {
		href += "#" + u.Fragment
	}
	entry["url"] = href
}

// pypiHrefFilename recovers the filename one href names, unescaped. An href
// that does not parse yields "", which every caller reads as "this anchor
// names no file bodega can place".
func pypiHrefFilename(href string) string {
	u, err := url.Parse(html.UnescapeString(href))
	if err != nil {
		return ""
	}
	name, err := url.PathUnescape(path.Base(u.Path))
	if err != nil || name == "." || name == "/" {
		return ""
	}
	return name
}

// pypiHrefPattern pulls the link targets out of a PEP 503 index. The document
// is generated HTML with one anchor per file and no nesting, so a full parser
// buys nothing over this; the match is only a candidate, and the filename
// comparison below is what decides.
var pypiHrefPattern = regexp.MustCompile(`href="([^"]*)"`)

// resolvePypiWheel returns the upstream URL for one wheel by reading the
// simple index for its distribution.
//
// PyPI serves artifacts from files.pythonhosted.org under a path derived from
// the file's content hash, which is not recoverable from the filename. The
// index is the only document that carries the mapping, so resolution is a
// lookup rather than a concatenation, and a filename the index does not list
// is refused here instead of becoming a fetch of a URL nobody can check.
//
// The entry's #sha256= fragment comes back as indexSHA256, for the fill to
// hold the bytes to. PEP 503 lets an index name another hash or none; that
// file fills unchecked, and the log says so.
//
// The page the index route cached for this distribution is read first, in
// either form, while it is inside metadata_ttl: a client resolves through that
// page before it asks for a file, so one install costs one index fetch per
// distribution rather than one per file. A cached page that does not list the
// file falls through to the upstream, since a release published after the
// page was stored is what the fetch is for.
func (s *Server) resolvePypiWheel(ctx context.Context, normalized, filename string) (resolvedUpstream, error) {
	indexURL := s.pypiSimpleURL(normalized)
	base, err := url.Parse(indexURL)
	if err != nil {
		return resolvedUpstream{}, fmt.Errorf("parse the pypi simple index URL %s: %w", indexURL, err)
	}
	found := func(raw, sha256 string) (resolvedUpstream, error) {
		res := resolvedUpstream{url: raw, indexSHA256: sha256, indexURL: indexURL, filename: filename}
		if sha256 == "" {
			s.logFor(ctx).Warn("the pypi index named no sha256 for this file, filling it without comparing", "file", filename, "index", redactedURL(indexURL))
		}
		return res, nil
	}
	if store := s.typeStore(manifest.TypePypi); store != nil {
		for _, key := range []string{pypiSimpleKey(normalized, true), pypiSimpleKey(normalized, false)} {
			st, err := store.Head(ctx, key)
			if err != nil || st == nil || !st.Exists || s.isCacheStale(st) {
				continue
			}
			body, err := store.Get(ctx, key)
			if err != nil || body == nil {
				continue
			}
			if raw, sha256, _, ok := pypiIndexFile(body, base, filename); ok {
				return found(raw, sha256)
			}
		}
	}

	body, _, err := fetchUpstream(ctx, indexURL)
	if err != nil {
		return resolvedUpstream{}, fmt.Errorf("read the pypi simple index %s: %w", indexURL, err)
	}
	raw, sha256, listed, ok := pypiIndexFile(body, base, filename)
	if ok {
		return found(raw, sha256)
	}
	return resolvedUpstream{}, fmt.Errorf("%w: %s lists %d file(s) and none of them is %s — the index is authoritative for what pypi publishes, so check the filename and the version against it",
		errUpstreamNotFound, indexURL, listed, filename)
}

// pypiIndexFile finds filename on an upstream simple page, the PEP 691 JSON
// form or the PEP 503 HTML one, and returns the URL to fetch it from, resolved
// against base, with the sha256 the page lists for it ("" when it lists none).
// listed is how many files the page carries, for the refusal. The cached JSON
// page is the upstream's document, so it is read by its first byte rather than
// by the key it was stored under: an index that ignored the format parameter
// answered HTML there.
func pypiIndexFile(body []byte, base *url.URL, filename string) (raw, sha256 string, listed int, ok bool) {
	if bytes.HasPrefix(bytes.TrimSpace(body), []byte("{")) {
		var page struct {
			Files []struct {
				URL    string            `json:"url"`
				Hashes map[string]string `json:"hashes"`
			} `json:"files"`
		}
		if json.Unmarshal(body, &page) != nil {
			return "", "", 0, false
		}
		for _, f := range page.Files {
			u, err := base.Parse(f.URL)
			if err != nil {
				continue
			}
			listed++
			if name, err := url.PathUnescape(path.Base(u.Path)); err != nil || name != filename {
				continue
			}
			u.Fragment = ""
			return u.String(), f.Hashes["sha256"], listed, true
		}
		return "", "", listed, false
	}
	for _, m := range pypiHrefPattern.FindAllSubmatch(body, -1) {
		u, err := base.Parse(html.UnescapeString(string(m[1])))
		if err != nil {
			continue
		}
		listed++
		if name, err := url.PathUnescape(path.Base(u.Path)); err != nil || name != filename {
			continue
		}
		// The fragment is the publisher's checksum, not part of the object;
		// dropping it from the URL keeps the logged URL the thing fetched.
		if algo, sum, cut := strings.Cut(u.Fragment, "="); cut && algo == "sha256" {
			sha256 = sum
		}
		u.Fragment = ""
		return u.String(), sha256, listed, true
	}
	return "", "", listed, false
}

// pypiSdistSuffixes are the archive extensions pypi publishes source
// distributions under. setuptools writes .tar.gz, .zip on Windows, and the
// other two survive in the older half of the index.
var pypiSdistSuffixes = []string{".tar.gz", ".tar.bz2", ".tar.xz", ".zip", ".tgz"}

func pypiIsSdist(filename string) bool {
	_, ok := pypiSdistBase(filename)
	return ok
}

// pypiSdistBase is an sdist filename without its archive extension.
func pypiSdistBase(filename string) (string, bool) {
	for _, ext := range pypiSdistSuffixes {
		if base, ok := strings.CutSuffix(filename, ext); ok {
			return base, true
		}
	}
	return "", false
}

// wheelIdentity splits a distribution filename into its project and version.
// It yields an empty version for a name it cannot place, which every caller
// reads as "decide this on membership alone" rather than as a version to hold
// to a constraint, and an empty project too for an extension it does not know.
//
// A wheel is exact: PEP 427 fixes the first two hyphen-separated fields. An
// sdist is not, because the project name may carry hyphens of its own
// (PEP 625 normalizes them to underscores, and the files predating it are
// still on the index), so the split is the last hyphen that begins a version.
// Reading an sdist as a wheel is what refused django-5.0.0.tar.gz at the pin
// that named 5.0.0: the version came back as "5.0.0.tar.gz", which matches no
// constraint an operator can write.
func wheelIdentity(filename string) (dist, version string) {
	for _, ext := range pypiSdistSuffixes {
		if base, ok := strings.CutSuffix(filename, ext); ok {
			return sdistIdentity(base, filename)
		}
	}
	base, ok := strings.CutSuffix(filename, ".whl")
	if !ok {
		// An extension bodega does not know is not a wheel, and the wheel
		// split reads one anyway: msgpack-python-0.3.0.win-amd64-py2.7.exe, a
		// bdist_wininst file pypi still publishes, comes back as msgpack at
		// python — a package no profile lists and a version nobody wrote.
		// Placing neither is what makes a closed type answer the file as the
		// reach it is rather than decide about the wrong project.
		return "", ""
	}
	parts := strings.Split(base, "-")
	if len(parts) < 2 {
		return wheelDistName(filename), ""
	}
	return parts[0], parts[1]
}

// sdistIdentity splits {name}-{version} by scanning hyphens right to left and
// taking the first whose remainder opens with an all-digit release segment
// (the run up to the next '.', '-' or '_'). That places backports-abc-0.5 as
// backports-abc at 0.5, python-3parclient-4.2.10 as python-3parclient at
// 4.2.10, and foo-1.0-beta1 as foo at 1.0-beta1.
//
// Right to left rather than left to right is what places sphinxcontrib-2048
// at 0.1; scanning forward reads it as sphinxcontrib at 2048-0.1. Requiring a
// whole numeric segment rather than a leading digit is what keeps
// python-3parclient off the 3parclient-4.2.10 reading, which named the wrong
// package in both the refusal and the audit row.
//
// {name}-{version} with hyphens legal on both sides has no unambiguous
// reading, so the residual case is a post-release such as foo-1.0-1, which
// comes back as foo-1.0 at 1. The filename does not settle it. The index
// filter never has to guess, because it knows the distribution its page is
// for: see pypiPageVersion.
func sdistIdentity(base, filename string) (dist, version string) {
	for i := len(base) - 2; i > 0; i-- {
		if base[i] == '-' && opensOnRelease(base[i+1:]) {
			return base[:i], base[i+1:]
		}
	}
	return wheelDistName(filename), ""
}

// opensOnRelease reports whether a version candidate begins with a numeric
// release segment, which PEP 440 requires of every version and which the tail
// of a project name ("abc", "beta1") does not satisfy.
func opensOnRelease(v string) bool {
	n := strings.IndexAny(v, ".-_")
	if n < 0 {
		n = len(v)
	}
	if n == 0 {
		return false
	}
	for i := 0; i < n; i++ {
		if v[i] < '0' || v[i] > '9' {
			return false
		}
	}
	return true
}

// pypiPageVersion places a file's version on a per-distribution index, where
// the distribution is known and the filename does not have to be guessed at.
// It strips the page's own name off the front, which is exact for every
// project whose name carries a hyphen: python-3parclient-4.2.10.tar.gz splits
// nowhere a filename alone settles, and the heuristic split refused the
// pinned release and hid it from the page.
//
// A file that does not carry the page's name falls back to wheelIdentity. PEP
// 503 permits such an entry and nothing here can place it better than the
// artifact route will when the client comes back for it.
func pypiPageVersion(pkg, filename string) string {
	normalized := manifest.CanonicalPypiName(pkg)
	for _, ext := range pypiSdistSuffixes {
		if base, ok := strings.CutSuffix(filename, ext); ok {
			if v, ok := versionAfterName(base, normalized); ok {
				return v
			}
			_, v := sdistIdentity(base, filename)
			return v
		}
	}
	if base, ok := strings.CutSuffix(filename, ".whl"); ok {
		if v, ok := versionAfterName(base, normalized); ok {
			// PEP 427 puts the build and compatibility tags after the version,
			// and none of them is part of it.
			if i := strings.IndexByte(v, '-'); i >= 0 {
				v = v[:i]
			}
			return v
		}
	}
	_, v := wheelIdentity(filename)
	return v
}

// versionAfterName returns what follows the shortest filename prefix that
// normalizes to the distribution name. Normalizing the prefix is what makes it
// match a file published under PEP 625 (python_3parclient-4.2.10.tar.gz) as
// well as one predating it.
func versionAfterName(base, normalized string) (string, bool) {
	for i := 1; i < len(base)-1; i++ {
		if base[i] == '-' && manifest.CanonicalPypiName(base[:i]) == normalized {
			return base[i+1:], true
		}
	}
	return "", false
}
