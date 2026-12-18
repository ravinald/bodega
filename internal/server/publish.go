package server

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/ravinald/bodega/internal/audit"
	"github.com/ravinald/bodega/internal/config"
	"github.com/ravinald/bodega/internal/manifest"
	"github.com/ravinald/bodega/internal/placement"
	"github.com/ravinald/bodega/internal/storage"
)

// Publishing: the write half of the npm, PyPI and Maven routes, spoken in the
// protocol each native client already uses, so `npm publish`, `twine upload`
// and `mvn deploy` need only a repository URL and a token.
//
// A published version is hosted in the sense docs/design.md gives the word:
// bodega holds the bytes and nothing reaches upstream for it. The name is
// claimed in the same act. Once an entry holds a published version, the
// serving routes answer that name from the entry alone, because a registry
// that merged its own versions of a name with an upstream's would hand the
// higher upstream version to the next install (dependency confusion).

// pypiUploadPath is the legacy upload API twine posts to. PyPI's own is
// https://upload.pypi.org/legacy/, and twine appends nothing to the URL it is
// given, so the path is the one users already write.
const pypiUploadPath = "/pypi/legacy/"

// MetaPublishedBy is the metadata key marking a version a client published to
// bodega. The value names who did: the token's label, or the issuer#subject an
// OIDC exchange minted it for. Its presence is what makes a name published.
const MetaPublishedBy = "published_by"

// publishActor is the actor every admission row a publish writes carries, so
// `bodega audit admissions` separates what was published from what was fetched.
const publishActor = "publish"

// publishTypeOf names the package type a request publishes, and "" for a
// request that is not one of the three publish routes.
func publishTypeOf(r *http.Request) string {
	p := r.URL.Path
	switch {
	case r.Method == http.MethodPut && strings.HasPrefix(p, "/npm/"):
		return manifest.TypeNpm
	case r.Method == http.MethodPost && p == pypiUploadPath:
		return manifest.TypePypi
	case r.Method == http.MethodPut && strings.HasPrefix(p, "/maven/"):
		return manifest.TypeMaven
	}
	return ""
}

// isPackageWrite reports a write method under a prefix that has a publish
// route. The ones publishTypeOf does not name are answered 405 by
// handlePublishNotAllowed, and reach it without a credential: refusing a
// method bodega never accepts needs no identity, and a 401 first would tell
// the client to retry with a token that changes nothing.
func isPackageWrite(r *http.Request) bool {
	switch r.Method {
	case http.MethodGet, http.MethodHead, http.MethodOptions:
		return false
	}
	return publishPrefix(r.URL.Path) != "" && !isNpmAuditBulk(r)
}

func publishPrefix(p string) string {
	for _, pre := range []string{"/npm/", "/pypi/", "/maven/"} {
		if strings.HasPrefix(p, pre) {
			return pre
		}
	}
	return ""
}

// publishAccepts is what each prefix takes, for a 405 and for the docs.
var publishAccepts = map[string]string{
	"/npm/":   "GET and HEAD, and PUT /npm/{package} with the document npm publish sends",
	"/pypi/":  "GET and HEAD, and POST " + pypiUploadPath + " with the upload twine sends",
	"/maven/": "GET and HEAD, and PUT /maven/{path} with the files mvn deploy sends",
}

// handlePublishNotAllowed answers a write method bodega does not accept under
// a package prefix, naming what it does accept. npm unpublish, npm dist-tag
// and npm deprecate land here, as does a DELETE from a Maven repository
// manager's cleanup: published versions are immutable.
func (s *Server) handlePublishNotAllowed(w http.ResponseWriter, r *http.Request) {
	pre := publishPrefix(r.URL.Path)
	allow := "GET, HEAD, PUT"
	if pre == "/pypi/" {
		allow = "GET, HEAD, POST"
	}
	w.Header().Set("Allow", allow)
	publishError(w, strings.Trim(pre, "/"), http.StatusMethodNotAllowed,
		fmt.Sprintf("%s %s is not accepted: bodega takes %s; a published version is never changed or removed through this route",
			r.Method, r.URL.Path, publishAccepts[pre]))
}

// publishError writes a refusal in the form the type's client prints. npm
// reads the JSON error member; twine and Maven print the body as text.
func publishError(w http.ResponseWriter, typ string, code int, msg string) {
	if typ == manifest.TypeNpm {
		writeJSON(w, code, map[string]string{"error": msg})
		return
	}
	http.Error(w, msg, code)
}

type publisherKey struct{}

// publisherOf names who a publish acts for: an exchanged token's principal,
// else the label the operator minted it under, else its id.
func publisherOf(tok audit.TokenHash) string {
	if p, ok := tok.Principal(); ok {
		return p.Identity()
	}
	if tok.Label != "" {
		return tok.Label
	}
	return tok.ID
}

func publisherFrom(r *http.Request) string {
	p, _ := r.Context().Value(publisherKey{}).(string)
	return p
}

// requirePublish authenticates a publish request. It holds the request to
// admin_permit_cidr and to a token holding write for the type, in both
// postures: the tokenless mutations a localhost-only server allows would let
// any process on the host claim a package name. The token arrives as Bearer
// (npm) or as the password of HTTP Basic (twine's __token__, Maven's
// settings.xml), which credentialFrom reads.
func requirePublish(w http.ResponseWriter, r *http.Request, admin NetsFunc, tokens *tokenCache, auditDB *audit.DB, pepper string, logger *slog.Logger, typ string) (*http.Request, bool) {
	need := audit.ScopeWrite + ":" + typ
	clientIP := net.ParseIP(ClientIP(r))
	if clientIP == nil || !AdminPermits(admin.nets(), clientIP) {
		logger.Warn("publish blocked: IP not in admin_permit_cidr",
			"client_ip", ClientIP(r), "method", r.Method, "path", r.URL.Path)
		recordDenialFor(auditDB, r, typ, "", "", audit.DenialIPNotPermitted, map[string]string{"route": "publish"})
		publishError(w, typ, http.StatusForbidden, fmt.Sprintf(
			"Forbidden: publishing reaches only addresses in admin_permit_cidr, and %s is not in it", ClientIP(r)))
		return r, false
	}
	cred, _ := credentialFrom(r)
	if cred == "" {
		logger.Warn("publish blocked: no credential", "client_ip", ClientIP(r), "method", r.Method, "path", r.URL.Path)
		recordDenialFor(auditDB, r, typ, "", "", audit.DenialTokenMissing, map[string]string{"route": "publish"})
		w.Header().Set("WWW-Authenticate", `Basic realm="bodega"`)
		publishError(w, typ, http.StatusUnauthorized, fmt.Sprintf(
			"Unauthorized: publishing needs a token holding %s or %s, sent as Authorization: Bearer <token> or as the password of HTTP Basic auth with any username",
			audit.ScopeWrite, need))
		return r, false
	}
	matched := tokens.lookup(cred, pepper)
	if matched == nil {
		logger.Warn("publish blocked: invalid token", "client_ip", ClientIP(r), "method", r.Method, "path", r.URL.Path)
		recordDenialFor(auditDB, r, typ, "", "", audit.DenialTokenInvalid,
			map[string]string{"route": "publish", "hash_prefix": hashPrefix(audit.HashToken(cred, pepper))})
		w.Header().Set("WWW-Authenticate", `Basic realm="bodega"`)
		publishError(w, typ, http.StatusUnauthorized, "Unauthorized: the credential matches no token on this server")
		return r, false
	}
	if matched.ExpiresAt != nil && matched.ExpiresAt.Before(time.Now()) {
		logger.Warn("publish blocked: token expired", "token_id", matched.ID, "client_ip", ClientIP(r))
		recordDenialFor(auditDB, r, typ, "", "", audit.DenialTokenExpired, map[string]string{
			"route": "publish", "token_id": matched.ID, "expired_at": matched.ExpiresAt.UTC().Format(time.RFC3339)})
		publishError(w, typ, http.StatusUnauthorized, "Unauthorized: token "+matched.ID+" has expired")
		return r, false
	}
	if scopes, err := audit.ParseScopes(matched.Scope); err != nil || !scopes.Allows(audit.ScopeWrite, typ) {
		refuseScope(w, r, auditDB, logger, *matched, need)
		return r, false
	}
	r = withToken(r, *matched)
	r = r.WithContext(context.WithValue(r.Context(), publisherKey{}, publisherOf(*matched)))
	if auditDB != nil {
		go func(ctx context.Context, id string) {
			_ = auditDB.UpdateTokenLastUsed(ctx, id)
		}(context.WithoutCancel(r.Context()), matched.ID)
	}
	return r, true
}

// publishLimit is max_publish_bytes, or its default.
func (s *Server) publishLimit() int64 {
	if s.cfg != nil && s.cfg.MaxPublishBytes > 0 {
		return s.cfg.MaxPublishBytes
	}
	return config.DefaultMaxPublishBytes
}

// limitPublishBody refuses a declared length over max_publish_bytes before a
// byte is read, and bounds an undeclared one as it arrives.
func (s *Server) limitPublishBody(w http.ResponseWriter, r *http.Request, typ string) bool {
	limit := s.publishLimit()
	if r.ContentLength > limit {
		s.refuseTooLarge(w, r, typ)
		return false
	}
	r.Body = http.MaxBytesReader(w, r.Body, limit)
	return true
}

func (s *Server) refuseTooLarge(w http.ResponseWriter, r *http.Request, typ string) {
	s.logger.Warn("publish refused: body over max_publish_bytes", "type", typ, "path", r.URL.Path, "limit", s.publishLimit())
	publishError(w, typ, http.StatusRequestEntityTooLarge, fmt.Sprintf(
		"the upload is larger than max_publish_bytes (%d bytes); nothing was stored", s.publishLimit()))
}

func isTooLarge(err error) bool {
	var mbe *http.MaxBytesError
	return errors.As(err, &mbe)
}

// publishFile is one artifact a publish stores, held in memory or spooled to
// a file until the request has been checked in full.
type publishFile struct {
	key    string
	data   []byte
	path   string
	sha256 string
	size   int64
}

func newMemoryFile(key string, data []byte) publishFile {
	sum := sha256.Sum256(data)
	return publishFile{key: key, data: data, sha256: hex.EncodeToString(sum[:]), size: int64(len(data))}
}

// spoolPublish copies an upload to a temporary file, hashing it on the way.
// A body cut short or over the limit fails here, before anything is stored.
func (s *Server) spoolPublish(src io.Reader) (publishFile, error) {
	dir := ""
	if s.spool != nil {
		dir = s.spool.dir
	}
	f, err := os.CreateTemp(dir, "publish-*")
	if err != nil && dir != "" {
		f, err = os.CreateTemp("", "bodega-publish-*")
	}
	if err != nil {
		return publishFile{}, err
	}
	h := sha256.New()
	n, err := io.Copy(io.MultiWriter(f, h), src)
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		_ = os.Remove(f.Name())
		return publishFile{}, err
	}
	return publishFile{path: f.Name(), sha256: hex.EncodeToString(h.Sum(nil)), size: n}, nil
}

func (f publishFile) discard() {
	if f.path != "" {
		_ = os.Remove(f.path)
	}
}

func (f publishFile) put(ctx context.Context, store storage.ObjectStore) error {
	if f.path != "" {
		return store.PutFile(ctx, f.path, f.key)
	}
	return store.Put(ctx, f.key, f.data)
}

// holdsPublished reports whether any version of pm was published to bodega,
// which is what closes the name to upstream on every serving route.
func holdsPublished(pm *manifest.PackageManifest) bool {
	return pm != nil && slices.ContainsFunc(pm.Versions, isPublished)
}

func isPublished(ve manifest.VersionEntry) bool { return ve.Metadata[MetaPublishedBy] != "" }

// entryVersion returns the index of version in pm, or -1.
func entryVersion(pm *manifest.PackageManifest, version string) int {
	if pm == nil {
		return -1
	}
	return slices.IndexFunc(pm.Versions, func(ve manifest.VersionEntry) bool { return ve.Version == version })
}

// publishClaimRefusal says why a name cannot take a publish, or "" when it
// can: it has no entry, or a hosted one. A proxy entry is answered from
// upstream, so a version published under it would be merged with the
// upstream's, which is the shadowing this refusal exists to prevent.
func (s *Server) publishClaimRefusal(ctx context.Context, typ, name string, pm *manifest.PackageManifest) string {
	if pm != nil && slices.ContainsFunc(pm.Versions, func(ve manifest.VersionEntry) bool { return ve.EffectiveMode() == manifest.ModeProxy }) {
		return fmt.Sprintf("%s %s has a proxy-mode manifest entry, so its versions come from upstream and a published one would be served beside them; "+
			"convert it with `bodega pkg edit %s %s` (set every version's mode to hosted) or remove it with `bodega pkg delete %s %s`, then publish again",
			typ, name, typ, name, typ, name)
	}
	if typ == manifest.TypeMaven {
		if group, ok := manifest.MavenGroupEntry(name); ok {
			if gpm, _ := s.store.GetPackage(ctx, typ, group); gpm != nil && packageMode(gpm) == manifest.ModeProxy {
				return fmt.Sprintf("maven %s falls under the proxy-mode entry %s, which answers every artifact of that groupId from upstream; "+
					"give it a hosted entry first with `bodega pkg create maven %s`, or convert %s with `bodega pkg edit maven %s`",
					name, group, name, group, group)
			}
		}
	}
	return ""
}

// copyEntry returns pm as a new entry this publish can change without touching
// the store's cached pointer, or a fresh one when pm is nil.
func copyEntry(typ, name string, pm *manifest.PackageManifest) *manifest.PackageManifest {
	if pm == nil {
		return &manifest.PackageManifest{Type: typ, Name: name}
	}
	out := *pm
	out.Versions = append([]manifest.VersionEntry(nil), pm.Versions...)
	return &out
}

// publishStore is the backend a new version of pm is written to, and the
// name recorded on it so the read path finds it there.
func (s *Server) publishStore(pm *manifest.PackageManifest) (storage.ObjectStore, string, error) {
	if s.stores == nil {
		return nil, "", errors.New("no storage backend is configured")
	}
	d := placement.WritePlacement(s.stores, pm.Type, pm.StoragePolicy, pm.StorageGroups)
	store, err := s.stores.ByName(d.Name)
	if err != nil {
		return nil, "", err
	}
	if d.Name == storage.DefaultName {
		return store, "", nil
	}
	return store, d.Name, nil
}

// storeEntry writes files, then the entry. A failure at either step removes
// what this call stored, so a failed publish leaves no object and no version.
func (s *Server) storeEntry(ctx context.Context, store storage.ObjectStore, next *manifest.PackageManifest, files []publishFile) error {
	var stored []string
	undo := func() {
		for _, k := range stored {
			_ = store.Delete(context.WithoutCancel(ctx), k)
		}
	}
	for _, f := range files {
		if err := f.put(ctx, store); err != nil {
			undo()
			return fmt.Errorf("store %s: %w", f.key, err)
		}
		stored = append(stored, f.key)
	}
	if next == nil {
		return nil
	}
	if err := s.store.SavePackage(ctx, next); err != nil {
		undo()
		return fmt.Errorf("save %s %s: %w", next.Type, next.Name, err)
	}
	if err := s.store.SaveIndex(ctx); err != nil {
		s.logger.Error("save index failed after a publish", "type", next.Type, "name", next.Name, "error", err)
	}
	return nil
}

// admitPublished writes the admission row for a published version and pins
// and attests each of its files, the path every hosted artifact takes.
//
// The per-version checks are recorded as not evaluated rather than run. Each
// judges what an upstream published: the age gate dates a release on the
// public registry, provenance and integrations look the name up there, and a
// private name that happens to match a public one would be judged as the
// other package. A version published here was released by the token holder
// at the moment of the publish, which is what published_at records. The
// allow-list check passes on the token's write scope, the authorization that
// stands in for an allow-list rule on this route.
func (s *Server) admitPublished(r *http.Request, store storage.ObjectStore, typ, name, version string, files []publishFile) {
	s.admitPublishedNote(r, store, typ, name, version, "", files)
}

// admitPublishedNote is admitPublished with what the publish changed appended
// to the allow-list check's detail, for a route whose version alone does not
// say it: an OCI push names a tag, and the digest that tag named before.
func (s *Server) admitPublishedNote(r *http.Request, store storage.ObjectStore, typ, name, version, note string, files []publishFile) {
	if s.auditDB == nil {
		return
	}
	who := publisherFrom(r)
	ctx, cancel := auditContext(r)
	defer cancel()
	// The row names the publish as its actor and the token's principal as its
	// identity. RecordAdmission would otherwise stamp an exchanged token's
	// subject over the actor.
	ctx = audit.WithPrincipal(ctx, audit.Principal{})
	checks := audit.NotEvaluatedChecksFor(typ,
		"not run: published to bodega by "+who+"; this check judges what an upstream registry published")
	for i, c := range checks {
		if c.Check == audit.CheckAllowList {
			detail := "published by " + who + " with a token holding " + audit.ScopeWrite + ":" + typ
			if note != "" {
				detail += "; " + note
			}
			checks[i] = audit.AdmissionCheck{Check: audit.CheckAllowList, Action: audit.ActionNone, Status: audit.CheckPass, Detail: detail}
		}
	}
	if err := s.auditDB.RecordAdmission(ctx, audit.Admission{
		PkgType: typ, PkgName: name, PkgVersion: version,
		Decision: audit.AdmissionAdmitted, Checks: checks,
		Actor: publishActor, Identity: who,
	}); err != nil {
		s.logger.Error("admission row for a publish not written", "type", typ, "package", name, "version", version, "error", err)
		return
	}
	for _, f := range files {
		s.pinAdmission(ctx, store, typ, name, version, f.key, f.sha256)
	}
}

// publishedVersion is the version entry a publish records.
func publishedVersion(r *http.Request, version, storageName string, now time.Time) manifest.VersionEntry {
	return manifest.VersionEntry{
		Version:     version,
		Storage:     storageName,
		PublishedAt: now.UTC().Format(time.RFC3339),
		Metadata:    map[string]string{MetaPublishedBy: publisherFrom(r)},
	}
}
