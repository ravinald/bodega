package server

import (
	"context"
	"net/http"
	"strings"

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
	prof := s.profileFor(r)
	if prof == nil {
		s.serveHelmIndex(w, r)
		return
	}
	covers := func(chart string) bool { return prof.Covers(manifest.TypeHelm, chart).Permitted }
	permit := func(chart, version string) bool {
		if f := profileVersionFilter(prof, manifest.TypeHelm, chart); f != nil {
			return f(version)
		}
		return true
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
	pm, _ := s.store.GetPackage(ctx, manifest.TypeHelm, chartName)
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
