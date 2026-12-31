package server

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"path"
	"regexp"
	"strconv"
	"strings"

	"github.com/ravinald/bodega/internal/config"
	"github.com/ravinald/bodega/internal/entitle"
	"github.com/ravinald/bodega/internal/manifest"
)

// ---- Helm chart repository -------------------------------------------------

// handleHelmIndex serves the generated chart index, with the charts and
// releases this host's profile does not permit removed.
//
// The filter runs on the way out against the live profile, as it does on the
// four indexes bodega caches from an upstream, so an operator's edit lands
// within the binding cache TTL rather than at the next build. Here the
// document is generated into storage by `bodega build` rather than cached,
// which means a filtered copy has nowhere to land even by accident.
//
// The route is not gated. A profile that permits no chart answers 200 with an
// empty `entries:` map, because a 403 on this path fails `helm repo add`
// itself and helm names neither the profile nor a chart in what it prints. An
// empty repository sends the operator to `helm search repo`, which is the
// question they can answer; the refusal with a reason attached is on the chart
// pull. See TestHelmIndexIsNotRefusedByAProfile and docs/usage.md.
func (s *Server) handleHelmIndex(w http.ResponseWriter, r *http.Request) {
	noSharedCache(w)
	covers, permit := helmProfileFilter(s.profileFor(r))
	if covers == nil {
		s.serveHelmIndex(w, r)
		return
	}
	rw := &indexFilterWriter{
		ResponseWriter: w,
		subject:        "the helm chart index",
		filter:         func(b []byte) []byte { return filterHelmIndex(b, covers, permit) },
	}
	s.serveHelmIndex(rw, r)
	if err := rw.flush(); err != nil {
		s.logger.Error("helm index response failed", "error", err)
	}
}

// helmProfileFilter is filterHelmIndex's two predicates for a host's profile,
// both nil when the host has none.
func helmProfileFilter(prof *entitle.Profile) (covers func(chart string) bool, permit func(chart, version string) bool) {
	if prof == nil {
		return nil, nil
	}
	covers = func(chart string) bool { return prof.Covers(manifest.TypeHelm, chart).Permitted }
	permit = func(chart, version string) bool {
		if f := profileVersionFilter(prof, manifest.TypeHelm, chart); f != nil {
			return f(version)
		}
		return true
	}
	return covers, permit
}

// serveHelmIndex is proxyS3 for the chart index with the miss answered. helm
// fetches index.yaml at `helm repo add`, before it names any chart, so this is
// where a repository with nothing published is first refused, and the chart
// route's hint never reached the operator, who got a bare "404 page not found".
func (s *Server) serveHelmIndex(w http.ResponseWriter, r *http.Request) {
	store := s.typeStore(manifest.TypeHelm)
	if !s.requireStorage(w, store) {
		return
	}
	result, err := store.GetStream(r.Context(), manifest.HelmIndexKey)
	if err != nil {
		s.logFor(r.Context()).Error("object proxy error", "key", manifest.HelmIndexKey, "error", err)
		http.Error(w, "upstream error", http.StatusBadGateway)
		return
	}
	if result == nil {
		http.Error(w, "no helm chart index is stored, and bodega serves index.yaml only as generated from cataloged charts "+
			"(it proxies no upstream index); catalog a chart first: bodega pkg create helm, then publish the index with "+
			"bodega build upload helm",
			http.StatusNotFound)
		return
	}
	defer func() { _ = result.Body.Close() }()
	s.serveStored(w, r, manifest.HelmIndexKey, result)
}

func (s *Server) handleHelmChart(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	file := r.PathValue("file")
	// The route serves chart archives only, and the key is rebuilt from the
	// parsed identity rather than pasted from the request. Anything that is not
	// a .tgz would produce a key the uploader never writes.
	if !strings.HasSuffix(file, ".tgz") {
		http.NotFound(w, r)
		return
	}
	w = cachePrivateOn200(w, file)

	// The whole basename as an unversioned chart yields the key the request
	// names, which ParseKey then splits the way HelmChartKey built it. Reading
	// the identity back out of the key rather than off the filename is what
	// keeps a prerelease whole: "cert-manager-1.14.0-rc.1" is the chart
	// cert-manager at 1.14.0-rc.1, not cert-manager-1.14.0 at rc.1.
	key := manifest.HelmChartKey(strings.TrimSuffix(file, ".tgz"), "")
	_, chartName, chartVersion := manifest.ParseKey(key)
	pm, read := s.catalogEntry(w, r, manifest.TypeHelm, chartName)
	if !read {
		return
	}
	if pm != nil {
		if isPackageHidden(pm) {
			s.refuseHidden(w, r, manifest.TypeHelm, chartName, "")
			return
		}
		if isVersionHidden(pm, chartVersion) {
			s.refuseHidden(w, r, manifest.TypeHelm, chartName, chartVersion)
			return
		}
	}
	if !s.entitleGate(w, r, manifest.TypeHelm, chartName, chartVersion) {
		return
	}
	if pm != nil && packageMode(pm) == manifest.ModeProxy {
		// Use the URL from the first version that has one.
		for _, ve := range pm.Versions {
			if ve.URL != "" {
				upstream := strings.TrimSuffix(ve.URL, "/") + "/" + file
				r = r.WithContext(withHelmFill(ctx, helmFillEntry(pm, chartVersion, upstream)))
				s.proxyOrCache(w, r, s.typeStore(manifest.TypeHelm), key, upstream, manifest.TypeHelm, upstream, chartName, true, true)
				return
			}
		}
	}
	if pm == nil {
		// No manifest entry means no chart repo URL either — helm upstreams are
		// recorded per version entry, not in config. The row is written with an
		// empty upstream_url, which `discover promote --as manifest` reports as
		// needing an operator-supplied URL.
		s.recordNoManifest(ctx, r, manifest.TypeHelm, chartName, chartVersion, "")

		// So this route cannot be opened by the proxy switch the way npm's
		// tarball is: there is no host to fetch from, and composing one from a
		// chart name would put an unverified URL into a supply-chain catalog.
		// What it can do is stop answering a configuration gap in the shape of
		// "no such chart", which sends an operator looking upstream for a chart
		// that is published and reachable.
		s.proxyVersionOrRefuse(w, r, manifest.TypeHelm, chartName, chartVersion, key,
			"no manifest entry names helm chart "+chartName+", and a chart repository URL is recorded per version entry rather than in config, so bodega has none to fetch from; supply one: bodega pkg create helm "+chartName)
		return
	}
	s.proxyVersion(w, r, manifest.TypeHelm, chartName, chartVersion, key)
}

type helmFillKey struct{}

// withHelmFill carries the chart a proxy fill fetches from handleHelmChart to
// versionPolicyGate, across proxyOrResolve, which reads no manifest: the
// provenance check needs the chart URL to find the .prov beside it.
func withHelmFill(ctx context.Context, ve manifest.VersionEntry) context.Context {
	return context.WithValue(ctx, helmFillKey{}, ve)
}

func helmFillFrom(ctx context.Context) (manifest.VersionEntry, bool) {
	ve, ok := ctx.Value(helmFillKey{}).(manifest.VersionEntry)
	return ve, ok
}

// helmFillEntry is the entry a helm proxy fill is admitted as: the chart URL
// the proxy fetches, and the digest the manifest records for that version,
// when it records one, so the check compares the .prov with it rather than
// downloading the chart a second time.
func helmFillEntry(pm *manifest.PackageManifest, version, chartURL string) manifest.VersionEntry {
	out := manifest.VersionEntry{Version: version, URL: chartURL, Mode: manifest.ModeProxy}
	for _, ve := range pm.Versions {
		if ve.Version == version {
			out.SHA256, out.Checksum = ve.SHA256, ve.Checksum
			break
		}
	}
	return out
}

// ---- helm_upstreams repositories --------------------------------------------

// handleHelmRepoIndex serves /helm/{repo}/index.yaml for a helm_upstreams
// repository: the upstream index, cached for metadata_ttl, with every chart URL
// rewritten to /helm/{repo}/charts/ and the charts this host may not fetch
// removed. A catalog repository also drops every chart no helm entry names, so
// `helm search repo` lists what the chart route will serve.
//
// The cached object is the upstream's document and the rewrite runs on the way
// out, so the chart route reads the upstream's own URLs and digests from it.
// The index is not put to the allow-list: an operator named the repository in
// config, and the allow-list rules each chart archive it lists. A hidden chart
// or release is left out, and a release published only as an oci:// URL too:
// the chart route serves archives, and the OCI routes serve those charts.
func (s *Server) handleHelmRepoIndex(w http.ResponseWriter, r *http.Request) {
	repo := r.PathValue("repo")
	hu, ok := s.cfg.HelmUpstreams[repo]
	if !ok || r.PathValue("file") != "index.yaml" {
		http.NotFound(w, r)
		return
	}
	noSharedCache(w)
	// covers is never nil here, so filterHelmIndex always runs and drops a
	// chart key whose every release was left out. Each chart's entry is read
	// once per request and shared with permit: the store records no miss, so
	// a read per release cost one backend read for every release of every
	// uncataloged chart.
	profileCovers, profilePermit := helmProfileFilter(s.profileFor(r))
	entries := map[string]*manifest.PackageManifest{}
	var readErr error
	entry := func(chart string) *manifest.PackageManifest {
		pm, seen := entries[chart]
		if seen {
			return pm
		}
		pm, err := s.helmEntry(r.Context(), chart)
		if err != nil && readErr == nil {
			readErr = err
		}
		entries[chart] = pm
		return pm
	}
	covers := func(chart string) bool {
		pm := entry(chart)
		switch {
		case pm == nil && hu.Mode != config.UpstreamModeOpen:
			return false
		case pm != nil && isPackageHidden(pm):
			return false
		}
		return profileCovers == nil || profileCovers(chart)
	}
	permit := func(chart, version string) bool {
		if pm := entry(chart); pm != nil && isVersionHidden(pm, version) {
			return false
		}
		return profilePermit == nil || profilePermit(chart, version)
	}
	rw := &indexFilterWriter{
		ResponseWriter: w,
		subject:        "the index of helm_upstreams[" + strconv.Quote(repo) + "]",
		rewrite:        "rewrite of its chart URLs to bodega's",
		passThrough:    "send helm to the upstream for every chart, past bodega's checks",
	}
	rw.parse = func(b []byte) ([]byte, error) {
		out, _, err := scanHelmIndex(b, helmRepoChartURL)
		if err != nil {
			return nil, err
		}
		out = filterHelmIndex(out, covers, permit)
		if readErr != nil {
			// A failed read is not a chart no entry names: in open mode that
			// reading lists a hidden chart.
			s.logFor(r.Context()).Error("helm catalog read failed", "repository", repo, "error", readErr)
			rw.rewrite, rw.passThrough = "catalog read that decides which of its charts are listed", "list charts an operator hid"
			return nil, errHelmCatalogRead
		}
		return out, nil
	}
	s.proxyOrCache(rw, r, s.typeStore(manifest.TypeHelm), manifest.HelmRepoKey(repo, "index.yaml"), hu.URL+"index.yaml",
		manifest.TypeHelm, "", "", false, true)
	if err := rw.flush(); err != nil {
		s.logFor(r.Context()).Error("helm repository index response failed", "repository", repo, "error", err)
	}
}

// errHelmCatalogRead is what a helm_upstreams route answers a failed catalog
// read with. The cause stays in the log: it can name the backend.
var errHelmCatalogRead = errors.New("catalog read failed")

// helmEntry is the helm manifest entry naming chart, compared by its recorded
// name for the reason handleBinaryUpstream gives; nil when none does.
func (s *Server) helmEntry(ctx context.Context, chart string) (*manifest.PackageManifest, error) {
	pm, err := s.store.GetPackage(ctx, manifest.TypeHelm, chart)
	if err != nil {
		return nil, err
	}
	if pm == nil || pm.Name != chart {
		return nil, nil
	}
	return pm, nil
}

// handleHelmRepoChart serves /helm/{repo}/charts/{file} for a helm_upstreams
// repository. The archive is fetched from the URL the repository's index lists
// for that file, which may be on another host, and held to the digest the index
// lists for it. The fill runs the gates a proxy entry's does: the allow-list on
// the chart URL, then the .prov and name similarity checks.
//
// A catalog repository refuses a chart no helm entry names before anything is
// fetched, and records the no_manifest row with the repository URL, which is
// what `discover promote --as manifest` writes into the entry.
func (s *Server) handleHelmRepoChart(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	repo, file := r.PathValue("repo"), r.PathValue("file")
	hu, ok := s.cfg.HelmUpstreams[repo]
	if !ok || !strings.HasSuffix(file, ".tgz") {
		http.NotFound(w, r)
		return
	}
	w = cachePrivateOn200(w, file)
	_, chartName, chartVersion := manifest.ParseKey(manifest.HelmChartKey(strings.TrimSuffix(file, ".tgz"), ""))
	if !s.entitleGate(w, r, manifest.TypeHelm, chartName, chartVersion) {
		return
	}
	pm, err := s.helmEntry(ctx, chartName)
	if err != nil {
		s.logFor(ctx).Error("helm catalog read failed", "repository", repo, "chart", chartName, "error", err)
		http.Error(w, errHelmCatalogRead.Error(), http.StatusBadGateway)
		return
	}
	if s.refuseIfHidden(w, r, pm, chartVersion, pm != nil && isVersionHidden(pm, chartVersion)) {
		return
	}
	if hu.Mode != config.UpstreamModeOpen && pm == nil {
		s.recordNoManifest(ctx, r, manifest.TypeHelm, chartName, chartVersion, strings.TrimSuffix(hu.URL, "/"))
		http.Error(w, "helm_upstreams["+strconv.Quote(repo)+"] is in catalog mode and no manifest entry names helm chart "+chartName+
			"; catalog it (bodega pkg create helm "+chartName+") or set the repository's mode to open", http.StatusNotFound)
		return
	}
	store := s.typeStore(manifest.TypeHelm)
	if !s.requireStorage(w, store) {
		return
	}
	key := manifest.HelmRepoKey(repo, file)

	// The chart URL is read before the fill rather than by its resolver,
	// because the .prov check runs before the resolver and reads the .prov
	// beside that URL. A cached chart is served without the read.
	ve := manifest.VersionEntry{Version: chartVersion, URL: hu.URL + file, Mode: manifest.ModeProxy}
	if st, err := store.Head(ctx, key); err != nil || st == nil || !st.Exists {
		ve.URL, ve.SHA256, err = s.helmRepoChart(ctx, repo, hu, file)
		switch {
		case errors.Is(err, errUpstreamNotFound):
			http.Error(w, err.Error(), http.StatusNotFound)
			return
		case err != nil:
			s.logFor(ctx).Error("helm repository index read failed", "repository", repo, "error", err)
			writeUpstreamUnreachable(w, "reading the repository's index.yaml failed", err, hu.URL+"index.yaml")
			return
		}
	}
	resolve := func(context.Context) (resolvedUpstream, error) {
		return resolvedUpstream{url: ve.URL, indexSHA256: ve.SHA256, indexURL: hu.URL + "index.yaml", filename: file}, nil
	}
	r = r.WithContext(withHelmFill(ctx, ve))
	s.proxyOrResolveIndexed(w, r, store, key, resolve, ve.URL, nil, manifest.TypeHelm, ve.URL, chartName, true, true)
}

// helmRepoChart finds file in a helm_upstreams repository's index and returns
// the URL the index lists it at and the sha256 it lists for it ("" when none).
// The index the index route cached is read first while it is inside
// metadata_ttl, so one install costs one index fetch rather than one per chart;
// a cached index that does not list the file falls through to the upstream,
// since a chart published after it was stored is what the fetch is for.
func (s *Server) helmRepoChart(ctx context.Context, repo string, hu config.HelmUpstream, file string) (chartURL, sha256 string, err error) {
	indexURL := hu.URL + "index.yaml"
	base, err := url.Parse(indexURL)
	if err != nil {
		return "", "", fmt.Errorf("parse the helm repository index URL %s: %w", indexURL, err)
	}
	if store := s.typeStore(manifest.TypeHelm); store != nil {
		key := manifest.HelmRepoKey(repo, "index.yaml")
		if st, err := store.Head(ctx, key); err == nil && st != nil && st.Exists && !s.isCacheStale(st) {
			if body, err := store.Get(ctx, key); err == nil && body != nil {
				if u, sum, ok := helmIndexChart(body, base, file); ok {
					return u, sum, nil
				}
			}
		}
	}
	body, _, err := fetchUpstream(ctx, indexURL)
	if err != nil {
		return "", "", fmt.Errorf("read the helm repository index %s: %w", indexURL, err)
	}
	if u, sum, ok := helmIndexChart(body, base, file); ok {
		return u, sum, nil
	}
	return "", "", fmt.Errorf("%w: %s lists no chart archive named %s; check the chart name and version against `helm search repo --versions`",
		errUpstreamNotFound, indexURL, file)
}

// helmIndexChart finds the release in an upstream index whose urls name file,
// resolved against base, and returns that URL with the release's digest.
func helmIndexChart(body []byte, base *url.URL, file string) (chartURL, sha256 string, ok bool) {
	_, releases, err := scanHelmIndex(body, nil)
	if err != nil {
		return "", "", false
	}
	for _, rel := range releases {
		for _, raw := range rel.urls {
			u, err := base.Parse(raw)
			if err != nil {
				continue
			}
			if name, err := url.PathUnescape(path.Base(u.Path)); err != nil || name != file {
				continue
			}
			u.Fragment = ""
			return u.String(), rel.digest, true
		}
	}
	return "", "", false
}

// helmRepoChartURL is the URL a repository index lists a chart at, rewritten
// to bodega's chart route. It is relative, as `helm repo index` writes them, so
// helm resolves it against /helm/{repo}/index.yaml and the index names no host.
func helmRepoChartURL(raw string) (string, error) {
	u, err := url.Parse(raw)
	if err != nil {
		return "", err
	}
	if strings.EqualFold(u.Scheme, "oci") {
		return "", errHelmOCIRelease
	}
	name, err := url.PathUnescape(path.Base(u.Path))
	if err != nil || name == "" || name == "." || name == "/" {
		return "", fmt.Errorf("chart URL %q names no file", raw)
	}
	return "charts/" + url.PathEscape(name), nil
}

// errHelmOCIRelease is what a rewrite returns for a release published as an
// oci:// URL, which scanHelmIndex then leaves out of the document.
var errHelmOCIRelease = errors.New("an oci:// chart URL")

// helmRelease is one release of an index.yaml: the URLs its urls field lists
// and the hex sha256 its digest field records.
type helmRelease struct {
	urls   []string
	digest string
	// read is whether a urls field was read for it, [] included.
	read bool
}

var (
	// helmURLsPattern matches a release's urls key, as its first field or a
	// later one, with whatever follows the colon.
	helmURLsPattern = regexp.MustCompile(`^(\s*)(- )?urls:\s*(.*)$`)
	// helmListItemPattern matches one block sequence item.
	helmListItemPattern = regexp.MustCompile(`^(\s*)- (.*)$`)
	// helmDigestPattern matches a release's own digest field, at the indent
	// `helm repo index` puts a release's fields at, so a digest nested in an
	// annotation is not taken for it.
	helmDigestPattern = regexp.MustCompile(`^  (?:- |  )digest:\s*["']?([0-9a-fA-F]{64})["']?\s*$`)
)

// scanHelmIndex reads the releases of an index.yaml and, when rewrite is not
// nil, returns the document with every chart URL replaced by what rewrite
// makes of it, and every release whose URL rewrite answers errHelmOCIRelease
// left out.
//
// Line-based for the reason filterHelmIndex is, over the same two-space
// layout, with CRLF line endings read as LF. It fails closed: a document with
// no entries: line it recognizes (JSON, a quoted key, a comment after it), a
// release with no urls field it could read item by item (a quoted key, a flow
// sequence other than []), or a URL that names no file is an error rather than
// a document passed through, because a URL left as the upstream wrote it sends
// helm past bodega. `entries: {}` is an empty repository.
func scanHelmIndex(body []byte, rewrite func(string) (string, error)) ([]byte, []helmRelease, error) {
	lines := strings.Split(strings.ReplaceAll(string(body), "\r\n", "\n"), "\n")
	drop := make([]bool, len(lines))
	var releases []helmRelease
	seen, inEntries, inURLs := false, false, false
	urlsIndent, start := 0, -1
	dropping := false
	// closeRelease ends the release opened at start, at line end (exclusive).
	closeRelease := func(end int) error {
		if start < 0 {
			return nil
		}
		if !releases[len(releases)-1].read {
			return fmt.Errorf("line %d: a release with no urls field bodega could read", start+1)
		}
		if dropping {
			for j := start; j < end; j++ {
				drop[j] = true
			}
		}
		start, dropping = -1, false
		return nil
	}
	for i, line := range lines {
		if !inEntries {
			switch strings.TrimRight(line, " \t") {
			case "entries:":
				seen, inEntries = true, true
			case "entries: {}":
				seen = true
			}
			continue
		}
		if line != "" && !strings.HasPrefix(line, " ") {
			if err := closeRelease(i); err != nil {
				return nil, nil, err
			}
			inEntries, inURLs = false, false
			continue
		}
		if inURLs {
			if m := helmListItemPattern.FindStringSubmatch(line); m != nil && len(m[1]) >= urlsIndent && !strings.HasPrefix(line, "  - ") {
				raw := strings.TrimSpace(m[2])
				if uq, err := strconv.Unquote(raw); err == nil {
					raw = uq
				} else if len(raw) >= 2 && raw[0] == '\'' && raw[len(raw)-1] == '\'' {
					raw = strings.ReplaceAll(raw[1:len(raw)-1], "''", "'")
				}
				rel := &releases[len(releases)-1]
				rel.urls = append(rel.urls, raw)
				if rewrite != nil {
					out, err := rewrite(raw)
					switch {
					case errors.Is(err, errHelmOCIRelease):
						dropping = true
					case err != nil:
						return nil, nil, fmt.Errorf("line %d: %w", i+1, err)
					default:
						lines[i] = m[1] + "- " + strconv.Quote(out)
					}
				}
				continue
			}
			if strings.TrimSpace(line) == "" {
				continue
			}
			inURLs = false
		}
		if strings.HasPrefix(line, "  - ") {
			if err := closeRelease(i); err != nil {
				return nil, nil, err
			}
			releases = append(releases, helmRelease{})
			start = i
		} else if helmChartKeyPattern.MatchString(line) {
			if err := closeRelease(i); err != nil {
				return nil, nil, err
			}
		} else if len(line) > 2 && line[2] != ' ' && strings.TrimSpace(line) != "" {
			// A line at the chart key's indent that is not a bare key holds
			// the chart's releases inline, as a flow list, where no URL is
			// on a line of its own to rewrite. An empty list has none.
			if _, v, _ := strings.Cut(line, ":"); strings.TrimSpace(v) != "[]" {
				return nil, nil, fmt.Errorf("line %d: a chart whose releases are written inline rather than as a block list, which bodega cannot rewrite", i+1)
			}
			if err := closeRelease(i); err != nil {
				return nil, nil, err
			}
		}
		if m := helmDigestPattern.FindStringSubmatch(line); m != nil && len(releases) > 0 {
			releases[len(releases)-1].digest = strings.ToLower(m[1])
		}
		if m := helmURLsPattern.FindStringSubmatch(line); m != nil {
			if start < 0 {
				return nil, nil, fmt.Errorf("line %d: a urls field outside any release", i+1)
			}
			switch m[3] {
			case "":
				inURLs, urlsIndent = true, len(m[1])+len(m[2])
			case "[]":
			default:
				return nil, nil, fmt.Errorf("line %d: a urls field written as %q rather than as a block list, which bodega cannot rewrite", i+1, m[3])
			}
			releases[len(releases)-1].read = true
		}
	}
	if err := closeRelease(len(lines)); err != nil {
		return nil, nil, err
	}
	if !seen {
		return nil, nil, errors.New("no entries: line bodega recognizes, so its chart URLs cannot be rewritten")
	}
	if rewrite == nil {
		return body, releases, nil
	}
	out := lines[:0]
	for i, l := range lines {
		if !drop[i] {
			out = append(out, l)
		}
	}
	return []byte(strings.Join(out, "\n")), releases, nil
}
