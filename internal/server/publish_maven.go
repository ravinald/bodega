package server

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/xml"
	"fmt"
	"hash"
	"io"
	"net/http"
	"os"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/ravinald/bodega/internal/manifest"
	"github.com/ravinald/bodega/internal/policy"
	"github.com/ravinald/bodega/internal/storage"
)

// A Maven deploy is many requests: each file, each file's checksums, then the
// artifact's maven-metadata.xml, which Maven and Gradle both write last. A
// published version is open from its first file until that metadata write,
// and sealed after it. While open it takes files it has not been sent yet;
// once sealed it takes nothing, so a second `mvn deploy` of the version is
// refused at its first file. The seal is where the version is dated,
// admitted, pinned and attested, because before it nobody knows which file is
// the main artifact. The list of files the deploy stored outlives the seal,
// because it is what the serving route answers a published version from.
const (
	metaMavenDeployOpen  = "maven_deploy_open"
	metaMavenDeployFiles = "maven_deploy_files"
)

// mavenDeployFile is what one PUT under /maven/ asks to store, read off the path.
type mavenDeployFile struct {
	path     string
	mp       manifest.MavenPath
	basename string
	// classifier is the classifiers entry the file records, "" for the main
	// artifact, the POM and Gradle module metadata.
	classifier string
}

// handleMavenPublish takes the files `mvn deploy` and Gradle's maven-publish send.
func (s *Server) handleMavenPublish(w http.ResponseWriter, r *http.Request) {
	const typ = manifest.TypeMaven
	p := r.PathValue("path")
	if slices.ContainsFunc(strings.Split(p, "/"), func(seg string) bool { return strings.HasSuffix(seg, "-SNAPSHOT") }) {
		publishError(w, typ, http.StatusBadRequest, fmt.Sprintf(
			"%s is a SNAPSHOT: bodega does not take snapshot deploys, because a published version is immutable and a SNAPSHOT is rewritten by every build; deploy a release version", p))
		return
	}
	mp, ok := manifest.ParseMavenPath(p)
	if !ok {
		publishError(w, typ, http.StatusBadRequest, p+" is not a path in the Maven repository layout")
		return
	}
	if !s.limitPublishBody(w, r, typ) {
		return
	}
	switch {
	case mp.Metadata:
		s.mavenMetadataPut(w, r, mp)
	case mp.Companion == "asc":
		s.mavenFilePut(w, r, p, mp)
	case mp.Companion != "":
		s.mavenChecksumPut(w, r, p, mp)
	default:
		s.mavenFilePut(w, r, p, mp)
	}
}

// classifyMavenFile says which part of a version a deployed file is, or why
// bodega does not take it.
func classifyMavenFile(p string, mp manifest.MavenPath) (mavenDeployFile, string) {
	f := mavenDeployFile{path: p, mp: mp, basename: p[strings.LastIndex(p, "/")+1:]}
	if mp.Companion == "asc" || mp.Classifier == "" {
		return f, ""
	}
	c := mp.Classifier
	if mp.Extension != "jar" {
		c += "@" + mp.Extension
	}
	if _, _, err := manifest.ParseMavenClassifier(c); err != nil {
		return f, fmt.Sprintf("%s is not a classified file bodega can record: %v", f.basename, err)
	}
	f.classifier = c
	return f, ""
}

func (s *Server) mavenFilePut(w http.ResponseWriter, r *http.Request, p string, mp manifest.MavenPath) {
	const typ = manifest.TypeMaven
	df, msg := classifyMavenFile(p, mp)
	if msg != "" {
		publishError(w, typ, http.StatusBadRequest, msg)
		return
	}
	file, err := s.spoolPublish(r.Body)
	if err != nil {
		if isTooLarge(err) {
			s.refuseTooLarge(w, r, typ)
			return
		}
		publishError(w, typ, http.StatusBadRequest, "the upload could not be read: "+err.Error())
		return
	}
	defer file.discard()
	file.key = manifest.MavenKey(p)

	name := mp.Name()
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
	next := copyEntry(typ, name, pm)
	idx := entryVersion(next, mp.Version)
	if idx >= 0 && next.Versions[idx].Metadata[metaMavenDeployOpen] == "" {
		publishError(w, typ, http.StatusConflict, fmt.Sprintf(
			"maven %s %s is already published here; a published version is immutable, so deploy a new version", name, mp.Version))
		return
	}
	if idx < 0 {
		_, storageName, err := s.publishStore(next)
		if err != nil {
			s.logger.Error("publish: no storage backend", "type", typ, "name", name, "error", err)
			publishError(w, typ, http.StatusServiceUnavailable, "no storage backend is available for maven")
			return
		}
		ve := publishedVersion(r, mp.Version, storageName, time.Now())
		ve.PublishedAt = ""
		ve.Metadata[metaMavenDeployOpen] = "true"
		next.Versions = append(next.Versions, ve)
		idx = len(next.Versions) - 1
	}
	ve := next.Versions[idx]
	ve.Metadata = cloneMeta(ve.Metadata)
	received := strings.Fields(ve.Metadata[metaMavenDeployFiles])
	if slices.Contains(received, df.basename) {
		publishError(w, typ, http.StatusConflict, fmt.Sprintf(
			"%s was already deployed in this version; a deployed file is immutable", df.basename))
		return
	}
	switch {
	case mp.Companion == "asc":
	case df.classifier != "":
		ve.Classifiers = append(slices.Clone(ve.Classifiers), df.classifier)
	case mp.Extension == "module":
		ve.Metadata[manifest.MetaMavenModule] = "true"
	case mp.Extension == "pom":
	default:
		if ext := ve.Metadata[manifest.MetaMavenExtension]; ext != "" && ext != mp.Extension {
			publishError(w, typ, http.StatusBadRequest, fmt.Sprintf(
				"%s %s already holds a .%s main artifact, so %s cannot be a second one", name, mp.Version, ext, df.basename))
			return
		}
		ve.Metadata[manifest.MetaMavenExtension] = mp.Extension
	}
	ve.Metadata[metaMavenDeployFiles] = strings.Join(append(received, df.basename), " ")
	next.Versions[idx] = ve

	store, err := s.stores.ByName(ve.Storage)
	if err != nil {
		s.logger.Error("publish: recorded backend missing", "type", typ, "name", name, "error", err)
		publishError(w, typ, http.StatusServiceUnavailable, "the backend this version is deployed to is not configured")
		return
	}
	files := []publishFile{file}
	if mp.Companion == "" {
		// The checksum companions are bodega's, computed from the stored
		// bytes, so a client asking for one Maven never sent (Gradle reads
		// .sha512 and .sha256, Maven 3.9 sends .sha1 and .md5) still finds it.
		sums, err := mavenFileChecksums(file)
		if err != nil {
			publishError(w, typ, http.StatusInternalServerError, "the upload could not be hashed")
			return
		}
		for _, c := range manifest.MavenChecksumCompanions {
			files = append(files, publishFile{key: file.key + "." + c, data: []byte(sums[c])})
		}
	}
	if err := s.storeEntry(ctx, store, next, files); err != nil {
		s.logger.Error("publish failed", "type", typ, "name", name, "version", mp.Version, "file", df.basename, "error", err)
		publishError(w, typ, http.StatusInternalServerError, "the upload could not be stored; nothing was kept")
		return
	}
	w.WriteHeader(http.StatusCreated)
}

func cloneMeta(m map[string]string) map[string]string {
	out := make(map[string]string, len(m)+2)
	for k, v := range m {
		out[k] = v
	}
	return out
}

// mavenFileChecksums is each checksum companion of a spooled file, as the hex
// Maven writes into one.
func mavenFileChecksums(f publishFile) (map[string]string, error) {
	var src io.Reader = bytes.NewReader(f.data)
	if f.path != "" {
		fh, err := os.Open(f.path)
		if err != nil {
			return nil, err
		}
		defer func() { _ = fh.Close() }()
		src = fh
	}
	return mavenHashes(src)
}

func mavenHashes(src io.Reader) (map[string]string, error) {
	hashes := map[string]hash.Hash{}
	var writers []io.Writer
	for _, c := range manifest.MavenChecksumCompanions {
		h := mavenChecksums[c]()
		hashes[c] = h
		writers = append(writers, h)
	}
	if _, err := io.Copy(io.MultiWriter(writers...), src); err != nil {
		return nil, err
	}
	out := make(map[string]string, len(hashes))
	for c, h := range hashes {
		out[c] = hex.EncodeToString(h.Sum(nil))
	}
	return out, nil
}

// mavenChecksumPut checks a checksum Maven sends beside a file against the file
// bodega stored. The stored companion is bodega's own, so a match stores
// nothing more. A mismatch takes the file back out of the deploy: the bytes
// that arrived are not the bytes the client built, and keeping them would
// serve them under a checksum bodega computed from the corruption.
func (s *Server) mavenChecksumPut(w http.ResponseWriter, r *http.Request, p string, mp manifest.MavenPath) {
	const typ = manifest.TypeMaven
	body, err := io.ReadAll(io.LimitReader(r.Body, 4096))
	if err != nil {
		publishError(w, typ, http.StatusBadRequest, "the checksum could not be read: "+err.Error())
		return
	}
	fields := strings.Fields(string(body))
	if len(fields) == 0 {
		publishError(w, typ, http.StatusBadRequest, "the checksum file is empty")
		return
	}
	sent := strings.ToLower(fields[0])
	filePath := strings.TrimSuffix(p, "."+mp.Companion)
	base := filePath[strings.LastIndex(filePath, "/")+1:]
	name := mp.Name()

	ctx := r.Context()
	s.mu.Lock()
	defer s.mu.Unlock()
	pm, _ := s.store.GetPackage(ctx, typ, name)
	idx := entryVersion(pm, mp.Version)
	if idx < 0 || pm.Versions[idx].Metadata[metaMavenDeployOpen] == "" ||
		!slices.Contains(strings.Fields(pm.Versions[idx].Metadata[metaMavenDeployFiles]), base) {
		publishError(w, typ, http.StatusConflict, fmt.Sprintf(
			"%s checks %s, which is not a file of a deploy in progress; send the file before its checksum", p, base))
		return
	}
	store, err := s.stores.ByName(pm.Versions[idx].Storage)
	if err != nil {
		publishError(w, typ, http.StatusServiceUnavailable, "the backend this version is deployed to is not configured")
		return
	}
	want, err := store.Get(ctx, manifest.MavenKey(filePath)+"."+mp.Companion)
	if err != nil || want == nil {
		publishError(w, typ, http.StatusInternalServerError, "the stored checksum of "+base+" could not be read")
		return
	}
	if sent == string(want) {
		w.WriteHeader(http.StatusCreated)
		return
	}
	s.withdrawMavenFile(ctx, store, pm, idx, filePath, base)
	s.logger.Warn("maven deploy: checksum disagrees with the stored file; file withdrawn",
		"name", name, "version", mp.Version, "file", base, "companion", mp.Companion)
	publishError(w, typ, http.StatusBadRequest, fmt.Sprintf(
		"%s says %s and the %s bodega received hashes to %s; the file was withdrawn, so deploy it again", p, sent, base, want))
}

// withdrawMavenFile removes one file of an open version, and the version or
// the entry once nothing is left in it.
func (s *Server) withdrawMavenFile(ctx context.Context, store storage.ObjectStore, pm *manifest.PackageManifest, idx int, filePath, base string) {
	key := manifest.MavenKey(filePath)
	_ = store.Delete(ctx, key)
	for _, c := range manifest.MavenChecksumCompanions {
		_ = store.Delete(ctx, key+"."+c)
	}
	next := copyEntry(pm.Type, pm.Name, pm)
	ve := next.Versions[idx]
	ve.Metadata = cloneMeta(ve.Metadata)
	received := slices.DeleteFunc(strings.Fields(ve.Metadata[metaMavenDeployFiles]), func(f string) bool { return f == base })
	mp, _ := manifest.ParseMavenPath(filePath)
	df, _ := classifyMavenFile(filePath, mp)
	switch {
	case df.classifier != "":
		ve.Classifiers = slices.DeleteFunc(slices.Clone(ve.Classifiers), func(c string) bool { return c == df.classifier })
	case mp.Extension == "module":
		delete(ve.Metadata, manifest.MetaMavenModule)
	case mp.Extension != "pom":
		delete(ve.Metadata, manifest.MetaMavenExtension)
	}
	ve.Metadata[metaMavenDeployFiles] = strings.Join(received, " ")
	next.Versions[idx] = ve
	if len(received) == 0 {
		next.Versions = slices.Delete(next.Versions, idx, idx+1)
	}
	var err error
	if len(next.Versions) == 0 {
		err = s.store.DeletePackage(ctx, next.Type, next.Name)
	} else {
		err = s.store.SavePackage(ctx, next)
	}
	if err != nil {
		s.logger.Error("maven deploy: withdrawing a file left the entry unchanged", "name", pm.Name, "file", base, "error", err)
	}
	_ = s.store.SaveIndex(ctx)
}

// mavenMetadataPut is the last write of a deploy. The document is read and
// dropped: bodega generates maven-metadata.xml from what it holds, so an
// upload carrying versions bodega does not hold (Maven merges in whatever the
// GET before it returned) can never list them. What it does is seal every
// version of the artifact still open.
func (s *Server) mavenMetadataPut(w http.ResponseWriter, r *http.Request, mp manifest.MavenPath) {
	const typ = manifest.TypeMaven
	if _, err := io.Copy(io.Discard, r.Body); err != nil {
		if isTooLarge(err) {
			s.refuseTooLarge(w, r, typ)
			return
		}
		publishError(w, typ, http.StatusBadRequest, "the metadata could not be read: "+err.Error())
		return
	}
	if mp.Companion != "" {
		w.WriteHeader(http.StatusCreated)
		return
	}
	name := mp.Name()
	ctx := r.Context()
	s.mu.Lock()
	defer s.mu.Unlock()
	pm, _ := s.store.GetPackage(ctx, typ, name)
	if pm == nil {
		// A group-level metadata write (a plugin's prefix) or an artifact
		// nothing was deployed under: there is nothing to seal.
		w.WriteHeader(http.StatusCreated)
		return
	}
	next := copyEntry(typ, name, pm)
	type sealed struct {
		version string
		store   storage.ObjectStore
		files   []publishFile
	}
	var done []sealed
	now := time.Now()
	for i, ve := range next.Versions {
		if ve.Metadata[metaMavenDeployOpen] == "" {
			continue
		}
		pom, _ := manifest.MavenArtifactPath(name, ve.Version)
		if !slices.Contains(strings.Fields(ve.Metadata[metaMavenDeployFiles]), pom[strings.LastIndex(pom, "/")+1:]) {
			publishError(w, typ, http.StatusConflict, fmt.Sprintf(
				"%s %s has no POM yet; a version is sealed by its maven-metadata.xml only once its POM is deployed", name, ve.Version))
			return
		}
		ve.Metadata = cloneMeta(ve.Metadata)
		if ve.Metadata[manifest.MetaMavenExtension] == "" {
			ve.Metadata[manifest.MetaMavenExtension] = "pom"
		}
		store, err := s.stores.ByName(ve.Storage)
		if err != nil {
			publishError(w, typ, http.StatusServiceUnavailable, "the backend this version is deployed to is not configured")
			return
		}
		paths, err := manifest.MavenVersionFiles(name, ve)
		if err != nil {
			publishError(w, typ, http.StatusBadRequest, err.Error())
			return
		}
		var files []publishFile
		for _, fp := range paths {
			sum, size, err := storedSHA256(ctx, store, manifest.MavenKey(fp))
			if err != nil {
				s.logger.Error("maven deploy: a deployed file could not be read to seal its version", "name", name, "file", fp, "error", err)
				publishError(w, typ, http.StatusInternalServerError, "a deployed file of "+ve.Version+" could not be read")
				return
			}
			files = append(files, publishFile{key: manifest.MavenKey(fp), sha256: sum, size: size})
		}
		ve.ArtifactDigest, ve.ArtifactSize = files[0].sha256, files[0].size
		ve.Checksum = &manifest.Checksum{Algorithm: "sha256", Value: files[0].sha256}
		ve.PublishedAt = now.UTC().Format(time.RFC3339)
		delete(ve.Metadata, metaMavenDeployOpen)
		next.Versions[i] = ve
		done = append(done, sealed{version: ve.Version, store: store, files: files})
	}
	if len(done) > 0 {
		if err := s.storeEntry(ctx, nil, next, nil); err != nil {
			s.logger.Error("maven deploy: seal not saved", "name", name, "error", err)
			publishError(w, typ, http.StatusInternalServerError, "the deploy could not be sealed")
			return
		}
	}
	for _, d := range done {
		s.admitPublished(r, d.store, typ, name, d.version, d.files)
		s.logger.Info("published", "type", typ, "name", name, "version", d.version, "by", publisherFrom(r))
	}
	w.WriteHeader(http.StatusCreated)
}

func storedSHA256(ctx context.Context, store storage.ObjectStore, key string) (string, int64, error) {
	res, err := store.GetStream(ctx, key)
	if err != nil {
		return "", 0, err
	}
	if res == nil {
		return "", 0, fmt.Errorf("%s is not stored", key)
	}
	defer func() { _ = res.Body.Close() }()
	h := sha256.New()
	n, err := io.Copy(h, res.Body)
	return hex.EncodeToString(h.Sum(nil)), n, err
}

// serveMavenPublished answers a path under an artifact that holds published
// versions, from what bodega holds and never from maven_upstreams: the
// upstream's versions of the same coordinate are exactly what a published
// name must not be merged with.
func (s *Server) serveMavenPublished(w http.ResponseWriter, r *http.Request, mp manifest.MavenPath, p string, pm *manifest.PackageManifest) {
	name := mp.Name()
	if mp.Metadata {
		noSharedCache(w)
		if mp.Version != "" {
			http.NotFound(w, r)
			return
		}
		// Membership first, as the proxied metadata route judges it, and with
		// its 404: the version filter below assumes the name is a member and
		// lets every version of a non-member through. Only the artifact
		// reading counts, because the document is that artifact's versions;
		// a profile admitting the path's groupId reading admits no artifact.
		if !s.entitleGateAnswering(w, r, manifest.TypeMaven, name, "", http.StatusNotFound) {
			return
		}
		body := mavenPublishedMetadata(pm, profileVersionFilter(s.profileFor(r), manifest.TypeMaven, name))
		if body == nil {
			http.Error(w, fmt.Sprintf("maven %s holds no sealed published version yet", name), http.StatusNotFound)
			return
		}
		switch mp.Companion {
		case "":
			w.Header().Set("Content-Type", "application/xml")
		case "asc":
			http.Error(w, "bodega generates maven-metadata.xml and does not sign it", http.StatusNotFound)
			return
		default:
			sums, err := mavenHashes(bytes.NewReader(body))
			if err != nil {
				http.Error(w, "checksum failed", http.StatusInternalServerError)
				return
			}
			body = []byte(sums[mp.Companion])
			w.Header().Set("Content-Type", "text/plain")
		}
		//nolint:gosec // G705: generated XML or a hex digest; Content-Type is set above.
		_, _ = w.Write(body)
		return
	}
	if !s.entitleGate(w, r, manifest.TypeMaven, name, mp.Version) {
		return
	}
	idx := entryVersion(pm, mp.Version)
	if idx < 0 {
		http.Error(w, fmt.Sprintf("maven %s is published to this server and holds no version %s; a published name is never fetched from an upstream", name, mp.Version), http.StatusNotFound)
		return
	}
	// A version hosted before the name's first publish (built and uploaded
	// through the catalog) carries no deploy inventory, and its stored objects
	// are what its manifest entry declares, so they are served as the hosted
	// route served them. A published version answers only for what its deploy
	// stored; a proxied version under a published name answers for nothing.
	switch ve := pm.Versions[idx]; {
	case isPublished(ve):
		if !mavenDeployed(ve, p) {
			http.Error(w, fmt.Sprintf("maven %s %s is published to this server and its deploy did not include %s", name, mp.Version, p[strings.LastIndex(p, "/")+1:]), http.StatusNotFound)
			return
		}
	case ve.EffectiveMode() != manifest.ModeHosted:
		http.Error(w, fmt.Sprintf("maven %s is published to this server and %s is not hosted here; a published name is never fetched from an upstream", name, mp.Version), http.StatusNotFound)
		return
	}
	store, err := s.stores.ByName(pm.Versions[idx].Storage)
	if err != nil {
		http.Error(w, "storage backend error", http.StatusBadGateway)
		return
	}
	w = &cacheDirectiveWriter{ResponseWriter: w, directive: cachePrivateImmutable}
	s.serveArtifact(w, r, store, manifest.MavenKey(p), "")
}

// mavenDeployed reports whether p is a file the version's deploy stored, or
// one of the checksum companions bodega stored beside it. Any other object at
// a key under the version (an upstream file cached before the name was
// published) belongs to no publisher and is never served as the version's.
func mavenDeployed(ve manifest.VersionEntry, p string) bool {
	base := p[strings.LastIndex(p, "/")+1:]
	files := strings.Fields(ve.Metadata[metaMavenDeployFiles])
	if slices.Contains(files, base) {
		return true
	}
	for _, c := range manifest.MavenChecksumCompanions {
		if file, ok := strings.CutSuffix(base, "."+c); ok {
			return !strings.HasSuffix(file, ".asc") && slices.Contains(files, file)
		}
	}
	return false
}

// mavenMetadata is the artifact-level maven-metadata.xml.
type mavenMetadata struct {
	XMLName    xml.Name `xml:"metadata"`
	GroupID    string   `xml:"groupId"`
	ArtifactID string   `xml:"artifactId"`
	Versioning struct {
		Latest      string   `xml:"latest"`
		Release     string   `xml:"release"`
		Versions    []string `xml:"versions>version"`
		LastUpdated string   `xml:"lastUpdated"`
	} `xml:"versioning"`
}

// mavenPublishedMetadata renders maven-metadata.xml from the sealed versions
// the entry holds that permit allows, in Maven's version order. nil when none.
func mavenPublishedMetadata(pm *manifest.PackageManifest, permit func(string) bool) []byte {
	group, artifact, _ := strings.Cut(pm.Name, ":")
	var versions []string
	var last time.Time
	for _, ve := range pm.Versions {
		if ve.Hidden || ve.Metadata[metaMavenDeployOpen] != "" || (permit != nil && !permit(ve.Version)) {
			continue
		}
		versions = append(versions, ve.Version)
		if t, ok := publishedTime(ve); ok && t.After(last) {
			last = t
		}
	}
	if len(versions) == 0 {
		return nil
	}
	sort.SliceStable(versions, func(i, j int) bool {
		if c, ok := policy.CompareVersions(manifest.TypeMaven, versions[i], versions[j]); ok {
			return c < 0
		}
		return versions[i] < versions[j]
	})
	var md mavenMetadata
	md.GroupID, md.ArtifactID = group, artifact
	md.Versioning.Versions = versions
	md.Versioning.Latest = versions[len(versions)-1]
	md.Versioning.Release = versions[len(versions)-1]
	if !last.IsZero() {
		md.Versioning.LastUpdated = last.UTC().Format("20060102150405")
	}
	out, err := xml.MarshalIndent(md, "", "  ")
	if err != nil {
		return nil
	}
	return append([]byte(xml.Header), append(out, '\n')...)
}
