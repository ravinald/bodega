package server

import (
	"fmt"
	"io"
	"mime/multipart"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/ravinald/bodega/internal/manifest"
)

// pypiUpload is the multipart form `twine upload` posts to the legacy upload
// API, one file per request: the file under content, beside the core
// metadata fields. Only the fields bodega checks or records are kept.
type pypiUpload struct {
	action   string
	name     string
	version  string
	filetype string
	summary  string
	sha256   string
	filename string
	file     publishFile
}

// metaPypiFiles lists, space-separated, the filenames a published version was
// sent. The listing and the download route answer a published version from
// this alone. A filename's name and version are not proof of publication: the
// proxy cache shares the pypi/wheels/ prefix, so an upstream wheel cached for
// the same name and version before the name was claimed sits beside the
// published files, and serving by name and version would hand it out as one
// of them.
const metaPypiFiles = "pypi_files"

func pypiFilesOf(ve manifest.VersionEntry) []string {
	return strings.Fields(ve.Metadata[metaPypiFiles])
}

// pypiPublishedFile says whether version of pm is a published one, and if so
// whether key is the stored object of a file that version was sent.
func pypiPublishedFile(pm *manifest.PackageManifest, version, key string) (published, sent bool) {
	if pm == nil || version == "" {
		return false, false
	}
	idx := pypiVersionIndex(pm, version)
	if idx < 0 || !isPublished(pm.Versions[idx]) {
		return false, false
	}
	return true, slices.ContainsFunc(pypiFilesOf(pm.Versions[idx]), func(f string) bool { return manifest.PypiWheelKey(f) == key })
}

// pypiFieldLimit bounds each text field of the form. The long description is
// the largest twine sends, and a README past a mebibyte is not one.
const pypiFieldLimit = 1 << 20

// handlePypiUpload takes `twine upload`. Each file of a release arrives as
// its own request, so a version takes a wheel and an sdist one after the
// other, as PyPI's does; what is immutable is each file, and a second upload
// of a filename already stored is refused whatever its bytes.
func (s *Server) handlePypiUpload(w http.ResponseWriter, r *http.Request) {
	const typ = manifest.TypePypi
	if !s.limitPublishBody(w, r, typ) {
		return
	}
	up, status, msg := s.readPypiUpload(r)
	defer up.file.discard()
	if status == http.StatusRequestEntityTooLarge {
		s.refuseTooLarge(w, r, typ)
		return
	}
	if msg != "" {
		publishError(w, typ, status, msg)
		return
	}
	name := manifest.CanonicalPypiName(up.name)
	up.file.key = manifest.PypiWheelKey(up.filename)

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
	store, storageName, err := s.publishStore(next)
	if err != nil {
		s.logger.Error("publish: no storage backend", "type", typ, "name", name, "error", err)
		publishError(w, typ, http.StatusServiceUnavailable, "no storage backend is available for pypi")
		return
	}
	idx := pypiVersionIndex(next, up.version)
	switch {
	case idx >= 0 && !isPublished(next.Versions[idx]):
		publishError(w, typ, http.StatusConflict, fmt.Sprintf(
			"pypi %s %s is already in the catalog from an upstream; a version that exists is never replaced, so publish a new version", name, up.version))
		return
	case idx >= 0:
		if store, err = s.stores.ByName(next.Versions[idx].Storage); err != nil {
			s.logger.Error("publish: recorded backend missing", "type", typ, "name", name, "error", err)
			publishError(w, typ, http.StatusServiceUnavailable, "the backend this version was published to is not configured")
			return
		}
		ve := next.Versions[idx]
		if slices.Contains(pypiFilesOf(ve), up.filename) {
			publishError(w, typ, http.StatusConflict, fmt.Sprintf(
				"%s is already published here; a published file is immutable, so publish a new version", up.filename))
			return
		}
		ve.Metadata = cloneMeta(ve.Metadata)
		ve.Metadata[metaPypiFiles] = strings.Join(append(pypiFilesOf(ve), up.filename), " ")
		next.Versions[idx] = ve
		if err := s.storeEntry(ctx, store, next, []publishFile{up.file}); err != nil {
			s.logger.Error("publish failed", "type", typ, "name", name, "version", up.version, "error", err)
			publishError(w, typ, http.StatusInternalServerError, "the upload could not be stored; nothing was kept")
			return
		}
	default:
		entry := publishedVersion(r, up.version, storageName, time.Now())
		entry.Description = up.summary
		entry.Metadata[metaPypiFiles] = up.filename
		next.Versions = append(next.Versions, entry)
		if err := s.storeEntry(ctx, store, next, []publishFile{up.file}); err != nil {
			s.logger.Error("publish failed", "type", typ, "name", name, "version", up.version, "error", err)
			publishError(w, typ, http.StatusInternalServerError, "the upload could not be stored; nothing was kept")
			return
		}
	}
	s.admitPublished(r, store, typ, name, up.version, []publishFile{up.file})
	s.logger.Info("published", "type", typ, "name", name, "version", up.version, "file", up.filename, "by", publisherFrom(r))
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	_, _ = io.WriteString(w, "OK\n")
}

// readPypiUpload reads the form and spools the file, holding it to the fields
// beside it. It answers a status and a reason when the upload is refused.
func (s *Server) readPypiUpload(r *http.Request) (pypiUpload, int, string) {
	var up pypiUpload
	mr, err := r.MultipartReader()
	if err != nil {
		return up, http.StatusBadRequest, "the body is not the multipart form twine upload sends: " + err.Error()
	}
	for {
		part, err := mr.NextPart()
		if err == io.EOF {
			break
		}
		if err != nil {
			return up, pypiReadStatus(err), "the multipart form could not be read: " + err.Error()
		}
		if status, msg := s.readPypiPart(&up, part); msg != "" {
			_ = part.Close()
			return up, status, msg
		}
		_ = part.Close()
	}
	return up, http.StatusBadRequest, checkPypiUpload(up)
}

func (s *Server) readPypiPart(up *pypiUpload, part *multipart.Part) (int, string) {
	field := part.FormName()
	if field == "content" {
		if up.file.path != "" {
			return http.StatusBadRequest, "the form carries more than one file; twine sends one per request"
		}
		up.filename = part.FileName()
		f, err := s.spoolPublish(part)
		if err != nil {
			return pypiReadStatus(err), "the file could not be read: " + err.Error()
		}
		up.file = f
		return 0, ""
	}
	b, err := io.ReadAll(io.LimitReader(part, pypiFieldLimit+1))
	if err != nil {
		return pypiReadStatus(err), "the form field " + field + " could not be read: " + err.Error()
	}
	if len(b) > pypiFieldLimit {
		return http.StatusBadRequest, fmt.Sprintf("the form field %s is over %d bytes", field, pypiFieldLimit)
	}
	v := strings.TrimSpace(string(b))
	switch field {
	case ":action":
		up.action = v
	case "name":
		up.name = v
	case "version":
		up.version = v
	case "filetype":
		up.filetype = v
	case "summary":
		up.summary = v
	case "sha256_digest":
		up.sha256 = strings.ToLower(v)
	}
	return 0, ""
}

func pypiReadStatus(err error) int {
	if isTooLarge(err) {
		return http.StatusRequestEntityTooLarge
	}
	return http.StatusBadRequest
}

// checkPypiUpload holds the file to the metadata posted beside it, and says
// why it is refused, or "".
func checkPypiUpload(up pypiUpload) string {
	switch {
	case up.action != "file_upload":
		return fmt.Sprintf(":action is %q; bodega accepts file_upload, the action twine upload sends", up.action)
	case up.name == "" || up.version == "":
		return "the form names no distribution or no version"
	case up.file.path == "":
		return "the form carries no file under content"
	case up.filename == "" || strings.ContainsAny(up.filename, "/\\ \t\r\n") || !isSafePath(up.filename):
		return fmt.Sprintf("%q is not a distribution filename", up.filename)
	case up.sha256 == "":
		return "the form carries no sha256_digest, so the file cannot be checked"
	case up.sha256 != up.file.sha256:
		return fmt.Sprintf("sha256_digest %s does not match the %d bytes received (sha256 %s); nothing was stored",
			up.sha256, up.file.size, up.file.sha256)
	}
	switch {
	case strings.HasSuffix(up.filename, ".whl"):
		if up.filetype != "bdist_wheel" {
			return fmt.Sprintf("%s is a wheel and filetype says %q", up.filename, up.filetype)
		}
	case pypiIsSdist(up.filename):
		if up.filetype != "sdist" {
			return fmt.Sprintf("%s is an sdist and filetype says %q", up.filename, up.filetype)
		}
	default:
		return fmt.Sprintf("%s is neither a wheel nor an sdist; bodega serves those two", up.filename)
	}
	name := manifest.CanonicalPypiName(up.name)
	base := strings.TrimSuffix(up.filename, ".whl")
	if b, ok := pypiSdistBase(up.filename); ok {
		base = b
	}
	if _, ok := versionAfterName(base, name); !ok {
		return fmt.Sprintf("%s is not a file of %s", up.filename, name)
	}
	if v := pypiPageVersion(name, up.filename); !pypiSameVersion(v, up.version) {
		return fmt.Sprintf("%s is version %s and the form says %s", up.filename, v, up.version)
	}
	return ""
}

// pypiVersionIndex is the entry's version equal to version under PEP 440.
func pypiVersionIndex(pm *manifest.PackageManifest, version string) int {
	for i, ve := range pm.Versions {
		if pypiSameVersion(ve.Version, version) {
			return i
		}
	}
	return -1
}

func pypiHoldsVersion(pm *manifest.PackageManifest, version string) bool {
	return version != "" && pypiVersionIndex(pm, version) >= 0
}
