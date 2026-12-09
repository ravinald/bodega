package server

import (
	"crypto/sha1" //nolint:gosec // G505: dist.shasum is npm's own field, compared, never trusted alone.
	"crypto/sha512"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"path"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/ravinald/bodega/internal/builder"
	"github.com/ravinald/bodega/internal/manifest"
)

// npmPublishDoc is the document `npm publish` PUTs to /{package}: the
// package's metadata with exactly one version under versions and that
// version's tarball, base64, under _attachments. npm 10 and 11 send the same
// form. Fields bodega does not record are not declared.
type npmPublishDoc struct {
	Name        string                       `json:"name"`
	Description string                       `json:"description"`
	Versions    map[string]npmPublishVersion `json:"versions"`
	Attachments map[string]npmAttachment     `json:"_attachments"`
}

type npmPublishVersion struct {
	Name         string            `json:"name"`
	Version      string            `json:"version"`
	Description  string            `json:"description"`
	Dependencies map[string]string `json:"dependencies"`
	Bin          json.RawMessage   `json:"bin"`
	Dist         struct {
		Integrity string `json:"integrity"`
		Shasum    string `json:"shasum"`
	} `json:"dist"`
}

type npmAttachment struct {
	Data   string `json:"data"`
	Length int64  `json:"length"`
}

// npmNewNamePattern is the rule validate-npm-package-name applies to a new
// package, scope included. bodega holds a publish to it because the registry
// it stands in for would refuse anything else, and a name past it would be one
// no npm client could install.
var npmNewNamePattern = regexp.MustCompile(`^(?:@[a-z0-9\-*~][a-z0-9\-*._~]*/)?[a-z0-9\-~][a-z0-9\-._~]*$`)

// handleNpmPublish takes `npm publish`. Go decodes the %2f npm writes into a
// scoped name before PathValue, so the path is the canonical name.
func (s *Server) handleNpmPublish(w http.ResponseWriter, r *http.Request) {
	const typ = manifest.TypeNpm
	name := r.PathValue("path")
	if strings.HasPrefix(name, "-/") || npmPackageFromPath(name) != name {
		// dist-tag, deprecate's -rev form, adduser: npm writes all of them
		// with PUT, and none is a publish.
		s.handlePublishNotAllowed(w, r)
		return
	}
	if len(name) > 214 || !npmNewNamePattern.MatchString(name) {
		publishError(w, typ, http.StatusBadRequest, fmt.Sprintf("%q is not a name npm accepts for a new package", name))
		return
	}
	if !s.limitPublishBody(w, r, typ) {
		return
	}
	body, err := io.ReadAll(r.Body)
	if err != nil {
		if isTooLarge(err) {
			s.refuseTooLarge(w, r, typ)
			return
		}
		publishError(w, typ, http.StatusBadRequest, "the body could not be read: "+err.Error())
		return
	}
	var doc npmPublishDoc
	if err := json.Unmarshal(body, &doc); err != nil {
		publishError(w, typ, http.StatusBadRequest, "the body is not the JSON document npm publish sends: "+err.Error())
		return
	}
	version, ve, data, msg := checkNpmPublish(name, doc)
	if msg != "" {
		publishError(w, typ, http.StatusBadRequest, msg)
		return
	}
	versionManifest, err := npmStoredVersionManifest(body, version)
	if err != nil {
		publishError(w, typ, http.StatusBadRequest, "versions["+strconv.Quote(version)+"] is not a JSON object: "+err.Error())
		return
	}

	ctx := r.Context()
	s.mu.Lock()
	defer s.mu.Unlock()
	pm, err := s.store.GetPackage(ctx, typ, name)
	if err != nil {
		s.logger.Error("publish: manifest read failed", "type", typ, "name", name, "error", err)
		publishError(w, typ, http.StatusInternalServerError, "the manifest store could not be read")
		return
	}
	if reason := s.publishClaimRefusal(ctx, typ, name, pm); reason != "" {
		publishError(w, typ, http.StatusConflict, reason)
		return
	}
	if entryVersion(pm, version) >= 0 {
		publishError(w, typ, http.StatusConflict, fmt.Sprintf(
			"npm %s@%s is already published here; a published version is immutable, so publish a new version", name, version))
		return
	}

	next := copyEntry(typ, name, pm)
	if next.Description == "" {
		next.Description = doc.Description
	}
	store, storageName, err := s.publishStore(next)
	if err != nil {
		s.logger.Error("publish: no storage backend", "type", typ, "name", name, "error", err)
		publishError(w, typ, http.StatusServiceUnavailable, "no storage backend is available for npm")
		return
	}
	file := newMemoryFile(manifest.NpmTarballKey(name, version), data)
	entry := publishedVersion(r, version, storageName, time.Now())
	entry.ArtifactDigest = file.sha256
	entry.ArtifactSize = file.size
	entry.Checksum = &manifest.Checksum{Algorithm: "sha256", Value: file.sha256}
	entry.Description = ve.Description
	entry.Dependencies = npmDependencies(ve.Dependencies)
	entry.NpmBin = npmBinMap(name, ve.Bin)
	entry.NpmVersionManifest = versionManifest
	next.Versions = append(next.Versions, entry)

	if err := s.storeEntry(ctx, store, next, []publishFile{file}); err != nil {
		s.logger.Error("publish failed", "type", typ, "name", name, "version", version, "error", err)
		publishError(w, typ, http.StatusInternalServerError, "the publish could not be stored; nothing was kept")
		return
	}
	s.admitPublished(r, store, typ, name, version, []publishFile{file})
	s.logger.Info("published", "type", typ, "name", name, "version", version, "by", publisherFrom(r))
	writeJSON(w, http.StatusCreated, map[string]any{"ok": true, "id": name, "version": version})
}

// checkNpmPublish holds a publish document to what npm sends, returning the
// version, its metadata and the tarball bytes, or the reason it is refused.
func checkNpmPublish(name string, doc npmPublishDoc) (string, npmPublishVersion, []byte, string) {
	if doc.Name != name {
		return "", npmPublishVersion{}, nil, fmt.Sprintf("the document names %q and the URL names %q", doc.Name, name)
	}
	if len(doc.Versions) != 1 || len(doc.Attachments) != 1 {
		return "", npmPublishVersion{}, nil, fmt.Sprintf(
			"a publish carries one version and its tarball; this one carries %d versions and %d attachments "+
				"(npm deprecate, dist-tag and unpublish are not accepted)", len(doc.Versions), len(doc.Attachments))
	}
	var version string
	var ve npmPublishVersion
	for v, e := range doc.Versions {
		version, ve = v, e
	}
	if ve.Version != version || ve.Name != name {
		return "", ve, nil, fmt.Sprintf("versions[%q] describes %s@%s", version, ve.Name, ve.Version)
	}
	if _, ok := builder.ParseSemVer(version); !ok || strings.HasPrefix(version, "v") || strings.ContainsAny(version, "/\\") {
		return "", ve, nil, fmt.Sprintf("%q is not a semver version", version)
	}
	var att npmAttachment
	for _, a := range doc.Attachments {
		att = a
	}
	data, err := base64.StdEncoding.DecodeString(att.Data)
	if err != nil || len(data) == 0 {
		return "", ve, nil, "_attachments holds no base64 tarball"
	}
	if att.Length > 0 && att.Length != int64(len(data)) {
		return "", ve, nil, fmt.Sprintf("the tarball is %d bytes and _attachments.length says %d", len(data), att.Length)
	}
	if ve.Dist.Integrity == "" && ve.Dist.Shasum == "" {
		return "", ve, nil, "dist carries neither integrity nor shasum, so the tarball cannot be checked"
	}
	if ve.Dist.Integrity != "" {
		if alg, want, ok := strings.Cut(ve.Dist.Integrity, "-"); ok && alg == "sha512" {
			sum := sha512.Sum512(data)
			if base64.StdEncoding.EncodeToString(sum[:]) != want {
				return "", ve, nil, "dist.integrity does not match the tarball received"
			}
		}
	}
	if ve.Dist.Shasum != "" {
		sum := sha1.Sum(data) //nolint:gosec // G401: npm's shasum field.
		if !strings.EqualFold(hex.EncodeToString(sum[:]), ve.Dist.Shasum) {
			return "", ve, nil, "dist.shasum does not match the tarball received"
		}
	}
	return version, ve, data, ""
}

// npmDependencies records a version's dependencies in name order, so the
// stored manifest does not change with a map walk.
func npmDependencies(deps map[string]string) []manifest.Dependency {
	if len(deps) == 0 {
		return nil
	}
	out := make([]manifest.Dependency, 0, len(deps))
	for n, req := range deps {
		out = append(out, manifest.Dependency{Name: n, Req: req})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

// npmBinMap reads bin as npm writes it: a map of command to path, or one path
// that installs under the package's basename.
func npmBinMap(name string, raw json.RawMessage) map[string]string {
	if len(raw) == 0 {
		return nil
	}
	var m map[string]string
	if json.Unmarshal(raw, &m) == nil && len(m) > 0 {
		return m
	}
	var one string
	if json.Unmarshal(raw, &one) == nil && one != "" {
		return map[string]string{path.Base(name): one}
	}
	return nil
}

// npmRegistryOwned are the members of a published version object that the
// registry writes rather than the publisher: dist names bodega's tarball URL
// and digests, and the readme is a document, not install metadata.
var npmRegistryOwned = []string{"dist", "readme", "readmeFilename"}

// npmStoredVersionManifest returns the version object a publish document
// carries for version, with the registry-owned members removed and every
// other member kept as the client sent it.
func npmStoredVersionManifest(body []byte, version string) (json.RawMessage, error) {
	var doc struct {
		Versions map[string]map[string]json.RawMessage `json:"versions"`
	}
	if err := json.Unmarshal(body, &doc); err != nil {
		return nil, err
	}
	v := doc.Versions[version]
	for _, k := range npmRegistryOwned {
		delete(v, k)
	}
	return json.Marshal(v)
}
