package manifest

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net/url"
	"path"
	"regexp"
	"strings"
	"time"

	modulepath "golang.org/x/mod/module"
)

// Object keys — the one derivation of where an artifact's bytes live.
//
// The uploader (internal/builder), every server handler, 'bodega build status'
// (internal/inventory), 'bodega pkg move' and the delete path all resolve
// through this file. Four independent derivations existed before, and three of
// them probed keys nothing wrote.
//
// Two rules callers must not re-implement:
//
//   - Names arrive canonical, slashes intact ("@example-corp/widget-cli",
//     "example.com/example-corp/widget-sdk"). Each function applies the encoding its
//     ecosystem's layout needs. Passing a pre-encoded name is harmless for the
//     safe-name types (SafeName is idempotent) and wrong for gomod.
//   - gomod alone keeps its slashes. A Go client requests
//     GET /<module>/@v/<version>.zip with the module path verbatim, so there is
//     no point on the wire at which an encoded key could be rewritten back.
//
// This package cannot import internal/storage, so no key here can depend on
// what a backend happens to contain. Resolving an apt entry that predates the
// _pool_path metadata key needs a listing, and that lookup lives in
// internal/inventory behind ErrAptPoolPathUnknown rather than turning every
// other key into a round trip.

// Key prefixes shared by writers, readers and the generated indexes that sit
// alongside the artifacts.
const (
	// AptPrefix roots the whole apt tree; dists/ is generated per request and
	// only pool/ holds uploaded bytes.
	AptPrefix     = "packages/apt/"
	AptPoolPrefix = AptPrefix + "pool/"

	// PypiWheelPrefix is where wheels are synced. They upload as a directory
	// with no per-version key, which is why pypi has no ArtifactKeys answer.
	PypiWheelPrefix = "pypi/wheels/"

	// HelmIndexKey is the generated chart index: regenerable, so it is routed
	// by type rather than by any version's recorded backend.
	HelmIndexKey = "charts/index.yaml"

	// GitPrefix roots the bundle tree. Bundles are synced as a directory, so
	// the prefix is named separately from the per-version key.
	GitPrefix = "repos/"

	// BinaryPrefix roots the direct-download tree. The TUI uploads it as a
	// whole-directory sync, so the prefix is named separately from the
	// per-version key BinaryKey builds.
	BinaryPrefix = "binaries/"

	// FreeBSDPrefix roots the mirrored pkg tree. Everything under it is a
	// byte-exact copy of an upstream repository, keyed by the path that
	// repository serves it at, so the whole subtree diffs against the
	// upstream URL with no decoding step in between.
	FreeBSDPrefix = "freebsd/"

	// DistfilesPrefix roots the ports distfiles tree. What follows it is a
	// DISTDIR, byte for byte: see DistfilesKey.
	DistfilesPrefix = "distfiles/"

	// ManifestsPrefix roots the manifest tree on an object store backend.
	ManifestsPrefix = "manifests/"

	// AttestationPrefix roots the signed envelopes bodega emits for what it
	// admitted: see AttestationKey.
	AttestationPrefix = "attestations/"

	gomodPrefix      = "gomod/"
	helmPrefix       = "charts/"
	npmPrefix        = "npm/"
	cargoCratePrefix = "cargo/crates/"
	cargoIndexPrefix = "cargo/index/"
	mavenPrefix      = "maven/"

	rubygemsGemPrefix   = "rubygems/gems/"
	rubygemsSpecPrefix  = "rubygems/quick/"
	rubygemsIndexPrefix = "rubygems/index/"

	composerMetaPrefix = "composer/p2/"
	composerDistPrefix = "composer/dist/"
)

// StoragePrefixes returns the top-level key prefixes documented in the
// "Storage Layout" table of docs/usage.md, sorted, as a fresh slice callers
// may modify. A test in internal/s3 holds the two together, so a prefix added
// here without a row there (or the reverse) fails the build rather than
// drifting.
func StoragePrefixes() []string {
	return []string{
		AttestationPrefix,
		BinaryPrefix,
		cargoCratePrefix,
		cargoIndexPrefix,
		helmPrefix,
		composerDistPrefix,
		composerMetaPrefix,
		DistfilesPrefix,
		FreeBSDPrefix,
		gomodPrefix,
		ManifestsPrefix,
		mavenPrefix,
		npmPrefix,
		ociBlobPrefix,
		ociManifestPrefix,
		ociTagPrefix,
		AptPrefix,
		PypiWheelPrefix,
		GitPrefix,
		RpmPrefix,
		rubygemsGemPrefix,
		rubygemsIndexPrefix,
		rubygemsSpecPrefix,
	}
}

// StoragePrefixesByType maps each package type to the StoragePrefixes its
// objects live under, as a fresh map callers may modify. The manifests and
// attestations prefixes belong to no type and are left out; a test holds the
// union of the rest equal to StoragePrefixes.
func StoragePrefixesByType() map[string][]string {
	return map[string][]string{
		TypeApt:       {AptPrefix},
		TypeBinary:    {BinaryPrefix},
		TypeCargo:     {cargoCratePrefix, cargoIndexPrefix},
		TypeComposer:  {composerDistPrefix, composerMetaPrefix},
		TypeDistfiles: {DistfilesPrefix},
		TypeFreeBSD:   {FreeBSDPrefix},
		TypeGit:       {GitPrefix},
		TypeGomod:     {gomodPrefix},
		TypeHelm:      {helmPrefix},
		TypeMaven:     {mavenPrefix},
		TypeNpm:       {npmPrefix},
		TypeOCI:       {ociBlobPrefix, ociManifestPrefix, ociTagPrefix},
		TypePypi:      {PypiWheelPrefix},
		TypeRpm:       {RpmPrefix},
		TypeRubygems:  {rubygemsGemPrefix, rubygemsIndexPrefix, rubygemsSpecPrefix},
	}
}

// ErrPypiNoObjectKey reports that a pypi entry has no per-version object.
// Callers that delete or move an artifact must surface this rather than treat
// it as "nothing to do": the wheels exist, they just are not addressable one
// version at a time.
//
// A manifest entry is not one artifact. One approved version pulls in a whole
// dependency closure, and the closure's members are addressable one file at a
// time through PypiWheelKey — which is what the fetch pins a digest against.
// This sentinel is about the entry, not about the bytes.
var ErrPypiNoObjectKey = errors.New("pypi wheels upload as a directory and have no per-version object key")

// ErrAptPoolPathUnknown reports that an apt entry carries no _pool_path, so
// its .deb can only be found by listing the pool. internal/inventory owns that
// fallback; this package has no backend to ask.
var ErrAptPoolPathUnknown = errors.New("apt entry records no _pool_path")

// FreeBSD catalogue members, served at a repository's root. pkg asks for
// meta.conf first on every update and reads packing_format out of it; the two
// .pkg archives are zstd tarballs carrying FreeBSD's own detached signature
// as members, which is why nothing here may be regenerated.
const (
	FreeBSDMetaFile    = "meta.conf"
	FreeBSDCatalogFile = "packagesite.pkg"
	FreeBSDDataFile    = "data.pkg"
)

// FreeBSDCatalogFiles is the repository root's whole served set, catalogue
// last. Ordering is not cosmetic: a client that reads packagesite.pkg before
// the objects it names installs half a package set, so the mirror writes
// every object first and these afterwards. See FreeBSDArtifactPaths.
var FreeBSDCatalogFiles = []string{FreeBSDMetaFile, FreeBSDDataFile, FreeBSDCatalogFile}

// FreeBSDLegacyRootFiles are the repository-root paths pkg asks for on a
// repository built before 1.17, and that no current one publishes. The route
// answers them 404 by name rather than proxying somebody else's.
//
// They sit beside the served three because both halves state the same fact:
// the repository root is the mirror's own namespace. An object stored under
// one of these names is one no request can ever reach, whatever put it there.
var FreeBSDLegacyRootFiles = []string{"digests.pkg", "digests.txz", "packagesite.txz", "repo.txz"}

// FreeBSDFallbackRootFiles are the repository-root paths pkg asks for when the
// served three are missing, and that a real repository may still publish.
//
// pkg 2.7.5 (libpkg/pkg_repo.c, pkg_repo_fetch_meta and
// pkg_repo_fetch_extract_to_fd) asks for meta.conf and then meta.txz, and for
// each of data and packagesite asks for <name>.pkg and then
// <name>.<packing_format>, where packing_format is whatever meta.conf says
// (tzst, txz, tbz, tgz or tar) and tzst when there is no meta.conf. A mirrored
// repository serves only FreeBSDCatalogFiles, so a request for any of these
// means its catalogue is not there yet, and fetching one from upstream would
// serve upstream's catalogue over this mirror's objects. They are not on
// FreeBSDLegacyRootFiles because pkg 1.17 through 1.20 publish the .tzst pair
// for real, and a proxy-mode entry in front of such a repository needs them
// fetched. packagesite.txz is on that list already and stays refused there.
//
// The data and packagesite names are pkg's defaults. meta.conf's data and
// manifests keys rename them, and pkg asks for <renamed>.pkg and then
// <renamed>.<packing_format>, so a client of a mirror whose meta.conf renames
// them asks for names on no list here, and a hosted entry with
// proxy_cache_enabled fetches those from upstream like any package.
//
// Unlike FreeBSDCatalogFiles, nothing ever writes a file under one of these
// names, so only the name itself is reserved: a package under a directory
// called data.tzst collides with no file this repository serves.
var FreeBSDFallbackRootFiles = []string{
	"meta.txz",
	"data.tzst", "data.txz", "data.tbz", "data.tgz", "data.tar",
	"packagesite.tzst", "packagesite.tbz", "packagesite.tgz", "packagesite.tar",
}

// FreeBSDReservedRoot reports whether a repository-relative path belongs to
// the repository root rather than to a package, and names the file it lands on.
//
// A repopath is untrusted input: it decides an object key, a local path and an
// upstream URL, and a catalogue naming one of these turns a package into
// repository metadata. Every writer would then act on it before the ordering
// that protects a client can apply — the mirror downloads a package over the
// meta.conf in its tree, the upload puts one in the object half of its
// publication and so replaces a served catalogue ahead of the object set, and
// the move copies it out of the source root inside its object loop. Three
// writers, one admission point: the catalogue reader refuses the record, and
// the names live here because this is where the keys those writers collide in
// are built.
//
// For the served and legacy names the first segment decides it, so
// "data.pkg/x.pkg" is refused as data.pkg. A filesystem gives a name to a file
// or to a directory and not to both, and storage.Local is a filesystem. Case
// folds for the same reason: APFS answers "Meta.conf" with meta.conf, so the
// key scheme's case sensitivity is not what decides whether two paths are one
// file. A fallback name is refused as the whole path only, case folded, since
// no file is ever written under it for a directory to collide with; an object
// stored there is still one the route never serves from a hosted entry. A
// package at the repository root is an ordinary layout and stays admitted;
// these names alone are not its to take.
func FreeBSDReservedRoot(repoPath string) (string, bool) {
	first, _, _ := strings.Cut(repoPath, "/")
	for _, name := range FreeBSDCatalogFiles {
		if strings.EqualFold(first, name) {
			return name, true
		}
	}
	for _, name := range FreeBSDLegacyRootFiles {
		if strings.EqualFold(first, name) {
			return name, true
		}
	}
	for _, name := range FreeBSDFallbackRootFiles {
		if strings.EqualFold(repoPath, name) {
			return name, true
		}
	}
	return "", false
}

// FreeBSDRepoPrefix roots one mirrored repository: "freebsd/<abi>/<repo>/".
//
// abi is the ABI directory a pkg client substitutes for ${ABI}
// ("FreeBSD:14:amd64") and is a version here; repo is the repository name
// under it ("latest", "base_latest") and is the package name. Both go in
// literally. An ABI carries colons and a catalogue's repopath carries "~" and
// "$", all three of which S3 accepts in a key and every POSIX filesystem
// accepts in a path, so encoding them would buy nothing and cost a decoder in
// ParseKey, in the route, in the discovery row and in 'bodega pkg move' —
// four places where a wrong decode serves the wrong bytes under a signature
// that still verifies.
func FreeBSDRepoPrefix(abi, repo string) string {
	return FreeBSDPrefix + abi + "/" + repo + "/"
}

// freeBSDABIPattern matches an ABI directory. The colons are literal and are
// the reason this is a pattern rather than a segment check: "FreeBSD:14:amd64"
// is one path segment carrying two of them, and a scheme that rejected the
// colon would fail against every real repository.
var freeBSDABIPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:-]{0,63}$`)

// freeBSDRepoPattern matches a repository directory. One segment, no
// separators: "latest", "quarterly", "base_latest".
var freeBSDRepoPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)

// FreeBSDValidABI reports whether abi is an ABI directory this mirror can key
// and serve.
//
// It lives beside the key scheme rather than in the route, because the route
// is not the only caller: an entry created with an ABI the route will refuse
// is one whose every request 400s, and the form that created it is where that
// is cheap to say.
func FreeBSDValidABI(abi string) bool { return freeBSDABIPattern.MatchString(abi) }

// FreeBSDValidRepo reports whether repo is a repository directory this mirror
// can key and serve. It is the package name for this type.
func FreeBSDValidRepo(repo string) bool { return freeBSDRepoPattern.MatchString(repo) }

// FreeBSDValidRepoPath reports why a repository-relative path is not one this
// mirror can serve, or nil when it is.
//
// One predicate, because a path that fails it is unreachable whichever side
// produced it. The route composes an object key from the request path, and a
// generated catalogue publishes repopath as the only authority on where an
// object lives; a generator admitting a name the route refuses publishes a
// record whose download 400s after `pkg update` has already reported success.
// The two halves have to agree by construction rather than by inspection.
//
// The reserved root files are not checked here, because the route does not
// refuse them: it answers them from the catalogue instead. A caller that
// stores objects checks FreeBSDReservedRoot as well.
func FreeBSDValidRepoPath(repoPath string) error {
	switch {
	case repoPath == "":
		return errors.New("the path is empty, so it names no object")
	case strings.HasPrefix(repoPath, "/"):
		return fmt.Errorf("%q is absolute; a repository path is relative to the repository root", repoPath)
	case strings.Contains(repoPath, `\`):
		return fmt.Errorf("%q holds a backslash, which no pkg repository publishes and no request can spell", repoPath)
	}
	for _, r := range repoPath {
		if r < 0x20 || r == 0x7f {
			return fmt.Errorf("%q holds a control character at U+%04X", repoPath, r)
		}
	}
	for i, seg := range strings.Split(repoPath, "/") {
		switch seg {
		case "":
			return fmt.Errorf("%q holds an empty segment at position %d, so it names no object", repoPath, i)
		case ".", "..":
			return fmt.Errorf("%q holds a %q segment, which no request reaches and which resolves outside the repository", repoPath, seg)
		}
	}
	return nil
}

// FreeBSDKey returns the key one mirrored object is stored under. repoPath is
// the record's own repopath from packagesite.yaml, or one of
// FreeBSDCatalogFiles for a repository-root file.
//
// The layouts observed upstream differ and neither is derivable from a name
// and a version: latest/ publishes at "All/Hashed/<name>-<version>~<hash>.pkg"
// while base_latest/ publishes at the repository root. Only the catalogue
// knows, which is why this takes the path rather than composing one.
func FreeBSDKey(abi, repo, repoPath string) string {
	return FreeBSDRepoPrefix(abi, repo) + repoPath
}

// DistfilesKey returns the key one distfile is stored under. name is the
// string inside a distinfo line's parentheses, which is
// "${DIST_SUBDIR}/<file>" when the port sets DIST_SUBDIR and "<file>" when it
// does not.
//
// The name goes in whole and literally, so the tree under DistfilesPrefix is
// laid out the way ${DISTDIR} is, and the path a client composes from
// MASTER_SITE_OVERRIDE=<base>/${DIST_SUBDIR}/ is the key with the prefix
// taken off. Dropping the subdirectory would key the file under a name no
// distinfo line carries, and the digest check that is the reason for this
// type would find nothing to compare against and never fire.
//
// There is no version: a distfile's version is part of its filename, and two
// ports that name the same file name the same bytes.
func DistfilesKey(name string) string {
	return DistfilesPrefix + name
}

// DistfilesURLPath escapes each segment of a distinfo name for a URL path,
// keeping the separators, so it can be appended to an upstream base. A
// distfile name may hold characters a URL path cannot carry literally, "#",
// "?" and "%" among them.
func DistfilesURLPath(name string) string {
	segs := strings.Split(name, "/")
	for i, seg := range segs {
		segs[i] = url.PathEscape(seg)
	}
	return strings.Join(segs, "/")
}

// DistfilesValidName reports why name is not a distfile this mirror can key,
// or nil when it is. The name is untrusted twice over: it arrives on a request
// path, and it becomes both an object key and a path under a DISTDIR.
func DistfilesValidName(name string) error {
	switch {
	case name == "":
		return errors.New("the distfile name is empty")
	case len(name) > 1024:
		return fmt.Errorf("the distfile name is %d bytes, over the 1024 this mirror keys", len(name))
	case strings.HasPrefix(name, "/"):
		return fmt.Errorf("%q is absolute; a distfile name is relative to DISTDIR", name)
	case strings.Contains(name, `\`):
		return fmt.Errorf("%q holds a backslash, which no distinfo line carries", name)
	}
	for _, r := range name {
		if r < 0x20 || r == 0x7f {
			return fmt.Errorf("%q holds a control character at U+%04X", name, r)
		}
	}
	for i, seg := range strings.Split(name, "/") {
		switch seg {
		case "":
			return fmt.Errorf("%q holds an empty segment at position %d", name, i)
		case ".", "..":
			return fmt.Errorf("%q holds a %q segment, which resolves outside DISTDIR", name, seg)
		}
	}
	return nil
}

// BinaryKey returns the key for a binary artifact. A versioned entry gets its
// own directory so multiple versions coexist; an entry with no version keeps
// the two-segment layout it was uploaded under.
func BinaryKey(name, version, filename string) string {
	if version == "" {
		return BinaryPrefix + SafeName(name) + "/" + filename
	}
	return BinaryPrefix + SafeName(name) + "/" + version + "/" + filename
}

// BinaryStoredFilename maps the filename a client requested under one binary
// version to the filename its object is stored under, and reports false when
// the request names nothing that may be served.
//
// A request under BinaryAliasDir is a download alias and nothing else: it
// resolves to the entry of that version whose package, version, backend and
// stored name its tag identifies under key, or to nothing, and that entry
// comes back so the caller reads its bytes from the backend it records. Two
// entries of one version can share a stored name on different backends, so
// the object key alone does not say which entry an alias was minted for, and
// selecting a backend again by version would hand the alias to whichever of
// them comes first. Every other request is served as asked and returns no
// entry. The two never share a spelling, because BinaryPathIdentity splits a
// request into segments and an alias spans three of them, so a stored name
// is never read as an alias, and an alias is never read as a stored name,
// whatever key is in force. An alias whose entry is gone, has moved backend,
// or whose key has been rotated away, therefore answers 404 rather than
// reaching an object later stored under its spelling.
func (pm *PackageManifest) BinaryStoredFilename(key []byte, version, requested string) (string, *VersionEntry, bool) {
	rest, isAlias := strings.CutPrefix(requested, BinaryAliasDir+"/")
	if !isAlias {
		return requested, nil, true
	}
	tag, _, _ := strings.Cut(rest, "/")
	if pm == nil || len(key) == 0 || len(tag) != binaryAliasTagLen {
		return "", nil, false
	}
	for _, ve := range pm.Versions {
		if ve.Version != version {
			continue
		}
		stored := binaryStoredName(ve)
		if hmac.Equal([]byte(pm.binaryAliasTag(key, ve)), []byte(tag)) {
			if ValidateBinaryFilename(ve.Filename) != nil {
				return "", nil, false
			}
			return stored, &ve, true
		}
	}
	return "", nil, false
}

// BinaryAliasDir is the path segment every download alias starts with:
// /binaries/<name>[/<version>]/~/<tag>/<display>.
const BinaryAliasDir = "~"

// IsBinaryAlias reports whether a filename BinaryPathIdentity returned is a
// download alias rather than a stored name.
func IsBinaryAlias(filename string) bool {
	return strings.HasPrefix(filename, BinaryAliasDir+"/")
}

// IsWithheldBinaryAlias reports whether filename is the alias the read API
// publishes for a binary entry when the server has no key to mint one that
// resolves: a tag of all zeros, meaning no download link is published.
func IsWithheldBinaryAlias(filename string) bool {
	return strings.HasPrefix(filename, BinaryAliasDir+"/"+strings.Repeat("0", binaryAliasTagLen)+"/")
}

// BinaryPathIdentity recovers the manifest entry that owns a /binaries/
// request path. The uploader writes <name>/<version>/<file>, dropping the
// version segment for an entry that has none, so a two-segment path yields an
// empty version rather than mistaking the filename for one. A download alias
// adds three segments after the version, "~/<tag>/<display>", and comes back
// whole as the filename for BinaryStoredFilename to resolve. Any other segment
// count names nothing and returns an empty package.
//
// The server routes by it and BinaryLinkName predicts the route with it, so a
// link producer and the handler cannot disagree about which spelling is an
// alias.
func BinaryPathIdentity(p string) (pkg, version, filename string) {
	parts := strings.Split(p, "/")
	switch {
	case len(parts) == 2:
		return parts[0], "", parts[1]
	case len(parts) == 3:
		return parts[0], parts[1], parts[2]
	case len(parts) == 4 && parts[1] == BinaryAliasDir:
		return parts[0], "", strings.Join(parts[1:], "/")
	case len(parts) == 5 && parts[2] == BinaryAliasDir:
		return parts[0], parts[1], strings.Join(parts[2:], "/")
	}
	return "", "", ""
}

// BinaryLinkName returns the path under /binaries/ that reaches
// pm.Versions[i]. With a key that is its download alias, the name the read
// API publishes for it, because only an alias names the entry itself: a
// stored name is served from whichever entry of the version comes first, so
// an entry added ahead of it on another backend later takes the link over.
// With no key it is the stored name when the route reads that spelling back,
// today, as a request for this entry's own object on this entry's own
// backend. It reports false when neither holds.
//
// typeBackend is the backend the route serves a stored name from when no
// entry of the version it parses matches, storage_by_type's binary backend or
// the default. A stored name can fail to come back as itself several ways: it
// holds a "/" or a "~/" prefix and reads as another version or as an alias,
// it carries a "?", "#", "%" or ".." the URL parser or the route's safety
// check rewrites or refuses, or the entry that answers for its version records
// another backend.
func (pm *PackageManifest) BinaryLinkName(key []byte, typeBackend string, i int) (string, bool) {
	ve := pm.Versions[i]
	if len(key) > 0 {
		name := pm.binaryAliasName(key, ve)
		return binaryVersionPath(pm.Name, ve.Version, name), true
	}
	return pm.binaryLiteralPath(i, normalizeStorageName(typeBackend))
}

// binaryLiteralPath returns the stored-name path of pm.Versions[i] and
// whether the route would serve that path from the entry's own object on its
// own backend. typeBackend is the backend the route falls back to when the
// path matches no entry.
func (pm *PackageManifest) binaryLiteralPath(i int, typeBackend string) (string, bool) {
	ve := pm.Versions[i]
	stored := binaryStoredName(ve)
	p := binaryVersionPath(pm.Name, ve.Version, stored)
	u, err := url.Parse("/binaries/" + p)
	if err != nil || u.Path != "/binaries/"+p || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" ||
		path.Clean(u.Path) != u.Path || strings.Contains(p, "..") {
		return "", false
	}
	pkg, version, filename := BinaryPathIdentity(p)
	if pkg == "" || IsBinaryAlias(filename) || BinaryKey(pkg, version, filename) != BinaryKey(pm.Name, ve.Version, stored) {
		return "", false
	}
	// The literal route serves from the backend of the first entry of the
	// requested version, and from the type's backend when none matches.
	for j, other := range pm.Versions {
		if other.Version == version || (version != "" && other.Ref == version) {
			return p, j == i || binaryStorageName(other) == binaryStorageName(ve)
		}
	}
	return p, typeBackend == binaryStorageName(ve)
}

func binaryVersionPath(name, version, filename string) string {
	if version == "" {
		return name + "/" + filename
	}
	return name + "/" + version + "/" + filename
}

// binaryAliasTagLen is the length in hex digits of a download alias's tag:
// 128 bits, so two entries of one version sharing a tag is not a case the
// resolver has to answer.
const binaryAliasTagLen = 32

// binaryDownloadName returns the filename the read API publishes for
// pm.Versions[i] in place of its stored name, and false for any type but
// binary.
//
// Every binary entry is published by its alias, since a stored name stays
// bound to whichever entry of its version comes first rather than to this
// one, so a link built from it passes to an entry later added ahead of it.
// With no key no alias resolves, and the entry gets the withheld alias, whose
// tag is all zeros: the read API publishes no download link rather than one
// whose target depends on the order of the manifest.
func (pm *PackageManifest) binaryDownloadName(key []byte, i int) (string, bool) {
	if pm.Type != TypeBinary {
		return "", false
	}
	return pm.binaryAliasName(key, pm.Versions[i]), true
}

// binaryAliasName returns ve's download alias.
//
// The alias is "~/<tag>/<display>". display comes from the explicit filename
// or the public url and never from the raw url, so no spelling of the stored
// name can put its userinfo back, and the resolver ignores it. tag is an HMAC
// under key of the package, version, backend and stored name, and depends on
// nothing else, so removing, reordering or adding entries never hands it to
// another entry, including one holding the same key on another backend. It is
// keyed because an unkeyed hash of the stored name would let anyone holding
// the published name confirm a guessed username and password offline. With no
// key the tag is zeros, which no server resolves and IsWithheldBinaryAlias
// reports.
func (pm *PackageManifest) binaryAliasName(key []byte, ve VersionEntry) string {
	display := ve.Filename
	if display == "" {
		display = lastSegment(PublicURL(ve.URL))
	}
	display = strings.Map(func(r rune) rune {
		if r < 0x80 && (r == '.' || r == '-' || r == '_' || r == ':' ||
			'0' <= r && r <= '9' || 'a' <= r && r <= 'z' || 'A' <= r && r <= 'Z') {
			return r
		}
		return '_'
	}, display)
	for strings.Contains(display, "..") {
		display = strings.ReplaceAll(display, "..", "._")
	}
	if strings.Trim(display, ".") == "" {
		display = "download"
	}
	return BinaryAliasDir + "/" + pm.binaryAliasTag(key, ve) + "/" + display
}

func (pm *PackageManifest) binaryAliasTag(key []byte, ve VersionEntry) string {
	if len(key) == 0 {
		return strings.Repeat("0", binaryAliasTagLen)
	}
	mac := hmac.New(sha256.New, key)
	mac.Write([]byte("bodega binary download alias\x00" + pm.Name + "\x00" + ve.Version + "\x00" +
		binaryStorageName(ve) + "\x00" + binaryStoredName(ve)))
	return hex.EncodeToString(mac.Sum(nil))[:binaryAliasTagLen]
}

// binaryStorageName is the backend ve records, with the "default" a hand edit
// may spell out folded into the empty name every writer records for it, so
// the two spellings of one backend give one alias.
func binaryStorageName(ve VersionEntry) string {
	return normalizeStorageName(ve.Storage)
}

func normalizeStorageName(name string) string {
	if name == "default" {
		return ""
	}
	return name
}

func binaryStoredName(ve VersionEntry) string {
	if ve.Filename != "" {
		return ve.Filename
	}
	return lastSegment(ve.URL)
}

// GitKey returns the key for a git bundle or release archive. release selects
// the extension: a cloned repo ships as a bundle, a tagged release as the
// upstream tarball.
func GitKey(name, ref string, release bool) string {
	ext := ".bundle"
	if release {
		ext = ".tar.gz"
	}
	safe := SafeName(name)
	return GitPrefix + safe + "/" + safe + "-" + ref + ext
}

// PypiWheelKey returns the key one closure artifact is served under. filename
// is the name the index gave the file, which is what the wheels directory syncs
// under and what a client asks for by name.
func PypiWheelKey(filename string) string {
	return PypiWheelPrefix + filename
}

// AttestationDir returns the prefix every envelope signed for objectKey sits
// under. The object key goes in whole, so an envelope lives beside nothing but
// its own artifact's history and a listing of this prefix is that history.
func AttestationDir(objectKey string) string {
	return AttestationPrefix + objectKey + "/"
}

// AttestationKey returns the key of the envelope signed for objectKey under
// the admission decided at decidedAt.
//
// Named by the decision rather than by the moment of signing, for two
// reasons. A re-admission is a new decision and so a new key, which keeps
// every earlier envelope in place. A repeat pin under the same decision lands
// on the key already written, so re-verifying a cached object never stacks up
// copies of one statement. The fixed-width UTC form sorts lexically in time
// order, which is how the newest is found without reading any envelope.
func AttestationKey(objectKey string, decidedAt time.Time) string {
	return AttestationDir(objectKey) + decidedAt.UTC().Format(attestationStamp) + AttestationExt
}

// AttestationExt is the suffix of every envelope key.
const AttestationExt = ".dsse.json"

const attestationStamp = "20060102T150405.000000000Z"

// AptKey returns the key for a .deb at poolPath, which is relative to
// AptPrefix and is the same string the Packages index publishes as Filename.
func AptKey(poolPath string) string {
	return AptPrefix + poolPath
}

// AptArchiveKey returns the key for rel inside a named archive, and AptKey(rel)
// for the default archive, whose name is "". rel is "pool/..." or "dists/...".
func AptArchiveKey(archive, rel string) string {
	if archive == "" {
		return AptKey(rel)
	}
	return AptPrefix + archive + "/" + rel
}

// SplitAptKey is the inverse of AptArchiveKey: the archive a key belongs to,
// "" for the default, and the path inside it. ok is false for a key outside
// the apt tree.
//
// The first segment decides. The default archive's own trees are pool/ and
// dists/, and config.Load refuses both as archive names, so a key opening
// with anything else names an archive.
func SplitAptKey(key string) (archive, rel string, ok bool) {
	rel, ok = strings.CutPrefix(key, AptPrefix)
	if !ok {
		return "", "", false
	}
	first, rest, found := strings.Cut(rel, "/")
	if !found || first == "pool" || first == "dists" {
		return "", rel, true
	}
	return first, rest, true
}

// GomodFileKey returns the key for one file under a module's @v/ directory.
// module is the go.mod spelling and is stored escaped, as the proxy protocol
// carries it, so the key is the request path a client sends and an upstream
// response cached under it is found again; file is what the Go client asks
// for verbatim ("v1.30.0.zip", "list", "@latest").
func GomodFileKey(module, file string) string {
	return gomodPrefix + GomodEscapedPath(module) + "/@v/" + file
}

// GomodEscapedPath returns module in the proxy protocol's escaped form, an
// uppercase letter becoming "!" plus its lowercase. A path that does not escape
// (one already carrying "!", which a manifest written before names were
// refused in that form may hold) is returned unchanged, so its objects keep the
// key they were written under.
func GomodEscapedPath(module string) string {
	if escaped, err := modulepath.EscapePath(module); err == nil {
		return escaped
	}
	return module
}

// GomodSumdbKey returns the key a checksum-database response is cached under.
// "sumdb" holds no dot, so no module path can produce the same prefix.
func GomodSumdbKey(db, rest string) string {
	return gomodPrefix + "sumdb/" + db + "/" + rest
}

// GomodKey returns the key for one of a module version's three artifacts.
// ext is ".zip", ".info" or ".mod".
func GomodKey(module, version, ext string) string {
	return GomodFileKey(module, version+ext)
}

// GomodListKey returns the key for a module's version list. The list is
// regenerable and names no version, so it is routed by type.
func GomodListKey(module string) string {
	return GomodFileKey(module, "list")
}

// HelmChartKey returns the key for a chart archive. Charts live in one flat
// directory because that is what the generated index.yaml points at.
func HelmChartKey(name, version string) string {
	if version == "" {
		return helmPrefix + SafeName(name) + ".tgz"
	}
	return helmPrefix + SafeName(name) + "-" + version + ".tgz"
}

// HelmRepoKey is the key a helm_upstreams repository's index.yaml or one of
// its chart archives is cached under: a directory per repository, because two
// repositories can publish the same chart file with different bytes.
func HelmRepoKey(repo, file string) string {
	return helmPrefix + repo + "/" + file
}

// NpmTarballKey returns the key for a package tarball. The safe name appears
// twice: once as the directory and once in the filename. A scoped package is
// requested as "@scope/pkg/-/pkg-<version>.tgz" on the wire, so the filename a
// client sees never matches the one stored.
func NpmTarballKey(name, version string) string {
	safe := SafeName(name)
	return npmPrefix + safe + "/" + safe + "-" + version + ".tgz"
}

// NpmPackumentKey returns the key for a cached packument. Regenerable, routed
// by type.
func NpmPackumentKey(name string) string {
	return npmPrefix + SafeName(name) + "/packument.json"
}

// CargoCrateKey returns the key for a .crate tarball.
func CargoCrateKey(name, version string) string {
	return cargoCratePrefix + SafeName(name) + "-" + version + ".crate"
}

// CargoIndexKey returns the key for a cached sparse-index entry, keyed by the
// registry path cargo requested. Regenerable, routed by type.
func CargoIndexKey(indexPath string) string {
	return cargoIndexPrefix + indexPath
}

// RubygemsGemKey returns the key for a .gem file. version carries a platform
// build's suffix ("1.16.7-x86_64-linux"), which is how the file is named.
func RubygemsGemKey(name, version string) string {
	return rubygemsGemPrefix + SafeName(name) + "-" + version + ".gem"
}

// RubygemsSpecKey returns the key for a quick/Marshal.4.8 gemspec, keyed by
// its file name under that directory. It never changes under its name.
func RubygemsSpecKey(file string) string {
	return rubygemsSpecPrefix + "Marshal.4.8/" + file
}

// RubygemsIndexKey returns the key for a cached compact or full index
// document, keyed by the registry path the client requested. Regenerable,
// routed by type.
func RubygemsIndexKey(indexPath string) string {
	return rubygemsIndexPrefix + indexPath
}

// RubygemsGemIdentity splits a gem file name, <name>-<version>[-<platform>].gem,
// into the gem name and the version with any platform suffix kept on it:
// "nokogiri-1.16.7-x86_64-linux.gem" is "nokogiri" at "1.16.7-x86_64-linux".
// Anything that is not a .gem name yields two empty strings.
//
// The name may hold "-" and digits ("concurrent-ruby", "net-http2", "md-5"),
// so the split is at the first "-" that opens a version followed by either
// nothing or a platform. A RubyGems version never holds "-" (Gem::Version
// rewrites one to ".pre."), and every platform RubyGems names opens with a
// letter, so "md-5-1.0" is "md-5" at "1.0": the "5" cannot be the version
// because what follows it opens with a digit. A gem whose own name ends in a
// dotted digit run ("foo-2.0") is ambiguous with no rule that could tell, and
// splits there.
func RubygemsGemIdentity(filename string) (name, version string) {
	base, found := strings.CutSuffix(filename, ".gem")
	if !found {
		return "", ""
	}
	for i := 1; i < len(base)-1; i++ {
		if base[i] != '-' {
			continue
		}
		rest := base[i+1:]
		ver, platform, hasPlatform := strings.Cut(rest, "-")
		if !isGemVersion(ver) {
			continue
		}
		if hasPlatform && (platform == "" || !isASCIILetter(platform[0])) {
			continue
		}
		return base[:i], rest
	}
	return "", ""
}

// RubygemsPlatform splits a gem version as bodega records it into the release
// and the platform build: "1.16.7-x86_64-linux" is "1.16.7" for
// "x86_64-linux", and a pure-Ruby "7.1.3" has no platform. A RubyGems version
// never holds "-", so the first one opens the platform.
func RubygemsPlatform(version string) (release, platform string) {
	release, platform, _ = strings.Cut(version, "-")
	return release, platform
}

// isGemVersion reports whether s reads as a RubyGems version: dot-separated
// alphanumeric segments, the first of them all digits.
func isGemVersion(s string) bool {
	first, _, _ := strings.Cut(s, ".")
	if first == "" || strings.Trim(first, "0123456789") != "" {
		return false
	}
	for _, seg := range strings.Split(s, ".") {
		if seg == "" {
			return false
		}
		for i := 0; i < len(seg); i++ {
			if c := seg[i]; !isASCIILetter(c) && (c < '0' || c > '9') {
				return false
			}
		}
	}
	return true
}

func isASCIILetter(c byte) bool {
	return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
}

// composerNamePattern is the package name Composer's own validator accepts:
// a lowercase vendor and package, joined by one "/". Neither half can be "."
// or "..", so a name is safe to place in a key or a path as two segments.
var composerNamePattern = regexp.MustCompile(`^[a-z0-9]([_.-]?[a-z0-9]+)*/[a-z0-9](([_.]|-{1,2})?[a-z0-9]+)*$`)

// composerReferencePattern is the dist reference a key carries: a commit SHA
// or a tag, with no separator in it.
var composerReferencePattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$`)

// ComposerValidName reports whether name is a Composer package name.
func ComposerValidName(name string) bool { return composerNamePattern.MatchString(name) }

// ComposerVendorWildcard is the package half of a <vendor>/* profile entry:
// every package under that one vendor.
const ComposerVendorWildcard = "*"

var composerVendorPattern = regexp.MustCompile(`^[a-z0-9]([_.-]?[a-z0-9]+)*$`)

// ValidateComposerName refuses a profile entry that is neither a package name
// a request can carry nor <vendor>/*, so no entry is stored that the gate
// could never match.
func ValidateComposerName(name string) error {
	if ComposerValidName(name) {
		return nil
	}
	if vendor, ok := strings.CutSuffix(name, "/"+ComposerVendorWildcard); ok && composerVendorPattern.MatchString(vendor) {
		return nil
	}
	return fmt.Errorf("composer %q is not a package name; write <vendor>/<package> in lowercase (symfony/console) or <vendor>/* for every package of one vendor", name)
}

// ComposerVendorEntry is the <vendor>/* entry that covers name, and false
// when name has no vendor.
func ComposerVendorEntry(name string) (string, bool) {
	vendor, _, ok := strings.Cut(name, "/")
	if !ok || vendor == "" {
		return "", false
	}
	return vendor + "/" + ComposerVendorWildcard, true
}

var composerTagPattern = regexp.MustCompile(`(?i)^v?(\d{1,5})(\.\d+)?(\.\d+)?(\.\d+)?[._-]?(?:(stable|beta|b|rc|alpha|a|patch|pl|p)((?:[.-]?\d+)*))?([.-]?dev)?$`)

// ComposerNormalizeVersion returns the form Composer compares a tagged version
// in, following composer/semver's VersionParser::normalize: build metadata
// and one leading v dropped, four numeric components, and the stability
// suffix spelled as expandStability spells it, so v7.1.5, 7.1.5 and 7.1.5.0
// all become 7.1.5.0 and 2.0.0-rc1 becomes 2.0.0.0-RC1. A branch (dev-main,
// 1.x-dev) or anything else that is not a classical tag is returned as given,
// so it equals only itself.
func ComposerNormalizeVersion(version string) string {
	v := strings.TrimSpace(version)
	if base, _, ok := strings.Cut(v, "+"); ok && base != "" {
		v = base
	}
	m := composerTagPattern.FindStringSubmatch(v)
	if m == nil {
		return version
	}
	out := m[1]
	for _, part := range m[2:5] {
		if part == "" {
			part = ".0"
		}
		out += part
	}
	if strings.EqualFold(m[5], "stable") {
		return out
	}
	if m[5] != "" {
		out += "-" + composerExpandStability(m[5]) + strings.TrimLeft(m[6], ".-")
	}
	if m[7] != "" {
		out += "-dev"
	}
	return out
}

func composerExpandStability(s string) string {
	switch strings.ToLower(s) {
	case "a", "alpha":
		return "alpha"
	case "b", "beta":
		return "beta"
	case "p", "pl", "patch":
		return "patch"
	case "rc":
		return "RC"
	}
	return s
}

// ComposerValidReference reports whether ref can name a dist archive in a key.
func ComposerValidReference(ref string) bool { return composerReferencePattern.MatchString(ref) }

// ComposerMetadataKey returns the key for a package's p2 metadata document,
// the tagged releases or, under dev, the ~dev.json branches. Regenerable.
func ComposerMetadataKey(name string, dev bool) string {
	if dev {
		return composerMetaPrefix + name + "~dev.json"
	}
	return composerMetaPrefix + name + ".json"
}

// ComposerDistKey returns the key for one version's dist archive. The
// reference is part of it because a version names a commit, and a tag moved
// to another commit is another archive. The version is path-escaped: a
// branch version such as "dev-feature/x" holds a "/".
func ComposerDistKey(name, version, reference string) string {
	return composerDistPrefix + name + "/" + url.PathEscape(version) + "/" + reference
}

// ArtifactKeys returns every object key holding this version's bytes, primary
// first.
//
// apt returns ErrAptPoolPathUnknown when the entry predates the _pool_path
// metadata key, rpm always returns ErrRpmKeysListed, and pypi always returns
// ErrPypiNoObjectKey. Both are sentinels
// rather than an empty slice, because "no key resolved" and "the object is
// gone" are the two states a delete must never confuse.
func ArtifactKeys(pm *PackageManifest, ve VersionEntry) ([]string, error) {
	if pm == nil {
		return nil, errors.New("nil package manifest")
	}
	switch pm.Type {
	case TypeBinary:
		if err := ValidateBinaryFilename(ve.Filename); err != nil {
			return nil, fmt.Errorf("binary %s@%s: %w", pm.Name, ve.Version, err)
		}
		filename := binaryStoredName(ve)
		if filename == "" {
			return nil, fmt.Errorf("binary %s@%s has neither filename nor URL to derive one from", pm.Name, ve.Version)
		}
		return []string{BinaryKey(pm.Name, ve.Version, filename)}, nil

	case TypeGit:
		ref := ve.Ref
		if ref == "" {
			ref = ve.Version
		}
		if ref == "" {
			return nil, fmt.Errorf("git %s records neither ref nor version", pm.Name)
		}
		return []string{GitKey(pm.Name, ref, ve.IsRelease())}, nil

	case TypeApt:
		rel := ve.Metadata["_pool_path"]
		if rel == "" {
			return nil, ErrAptPoolPathUnknown
		}
		return []string{AptKey(rel)}, nil

	case TypeGomod:
		// The .zip is the artifact; .info and .mod are small siblings that must
		// travel with it or the module is unresolvable once moved.
		return []string{
			GomodKey(pm.Name, ve.Version, ".zip"),
			GomodKey(pm.Name, ve.Version, ".info"),
			GomodKey(pm.Name, ve.Version, ".mod"),
		}, nil

	case TypeHelm:
		return []string{HelmChartKey(pm.Name, ve.Version)}, nil

	case TypeNpm:
		return []string{NpmTarballKey(pm.Name, ve.Version)}, nil

	case TypeCargo:
		return []string{CargoCrateKey(pm.Name, ve.Version)}, nil

	case TypeMaven:
		// Every file a fetch recorded, each followed by its checksum
		// companions, so a delete or a move takes the .sha1 a client asks for
		// along with the jar it describes. Before a fetch records the
		// packaging, the POM is the one file every version publishes.
		files, err := MavenVersionFiles(pm.Name, ve)
		if err != nil {
			return nil, err
		}
		keys := make([]string, 0, len(files)*(1+len(MavenChecksumCompanions)))
		for _, f := range files {
			keys = append(keys, MavenKey(f))
		}
		for _, f := range files {
			for _, c := range MavenChecksumCompanions {
				keys = append(keys, MavenKey(f+"."+c))
			}
		}
		return keys, nil

	case TypeRubygems:
		return []string{RubygemsGemKey(pm.Name, ve.Version)}, nil

	case TypeComposer:
		// The archive is keyed by the dist reference the metadata names, and
		// only an entry that records it in Ref can say which one it holds.
		if ve.Ref == "" {
			return nil, fmt.Errorf("composer %s@%s records no dist reference in ref, so no archive key resolves for it", pm.Name, ve.Version)
		}
		return []string{ComposerDistKey(pm.Name, ve.Version, ve.Ref)}, nil

	case TypeOCI:
		// A tag moves, so only an entry that records the manifest digest it
		// holds in Ref names a key. Its blobs are shared with every other
		// image that carries them and are no one version's to delete.
		registry, repo, _ := strings.Cut(pm.Name, "/")
		if !OCIValidDigest(ve.Ref) || ociName(pm.Name) == "" {
			return nil, fmt.Errorf("oci %s@%s records no sha256 manifest digest in ref, so no manifest key resolves for it", pm.Name, ve.Version)
		}
		return []string{OCIManifestKey(registry, repo, ve.Ref)}, nil

	case TypeRpm:
		return nil, ErrRpmKeysListed

	case TypeFreeBSD:
		// The repository root, catalogue first: these are the keys this
		// package can name without asking a backend what it holds. The
		// mirrored packages are whatever the catalogue lists, so they are
		// enumerated by listing FreeBSDRepoPrefix — inventory.ArtifactKeys
		// owns that, for the same reason it owns apt's pool listing.
		if ve.Version == "" {
			return nil, fmt.Errorf("freebsd %s records no ABI, so no repository prefix resolves for it", pm.Name)
		}
		return []string{
			FreeBSDKey(ve.Version, pm.Name, FreeBSDCatalogFile),
			FreeBSDKey(ve.Version, pm.Name, FreeBSDDataFile),
			FreeBSDKey(ve.Version, pm.Name, FreeBSDMetaFile),
		}, nil

	case TypeDistfiles:
		// The entry's name is the distinfo name, subdirectory included, and
		// that is the whole key. ve.Filename and ve.URL do not enter it: a
		// name that disagreed with the distinfo line would store bytes where
		// no client looks.
		if err := DistfilesValidName(pm.Name); err != nil {
			return nil, fmt.Errorf("distfiles %s: %w", pm.Name, err)
		}
		return []string{DistfilesKey(pm.Name)}, nil

	case TypePypi:
		return nil, ErrPypiNoObjectKey
	}
	return nil, fmt.Errorf("unknown package type %q", pm.Type)
}

// lastSegment returns the portion of s after the final '/'.
func lastSegment(s string) string {
	if i := strings.LastIndex(s, "/"); i >= 0 {
		return s[i+1:]
	}
	return s
}

// ParseKey inverts the constructors above: given an object key, it returns the
// package type, name and version the key was built from. Names come back
// canonical, with the slashes their encoding collapsed restored, so a name
// returned here is the string the constructor was handed.
//
// A key no constructor could have produced returns three empty strings. An
// empty type is the caller's signal to record the key alone — a checksum row
// with no package identity still verifies the bytes, while a name guessed from
// an unrecognized prefix would hand `bodega pkg checksum clear <type> <name>` rows
// that belong to something else.
//
// The generated siblings each tree carries (charts/index.yaml,
// packument.json, a module's @v/list, the sparse index) come back as their
// type with no version: they are regenerable and never checksummed, but the
// type is still right and an untyped row costs the recovery command its
// filter.
//
// Two layouts are ambiguous by construction and resolve by a rule rather than
// a guess. helm and cargo put name and version in one flat filename separated
// by "-", so the split takes the first "-" that opens a version; see
// splitTrailingVersion for what qualifies and for the two shapes that stay
// ambiguous. apt's version lives inside the filename, and a name bodega never
// built returns empty rather than a guess.
func ParseKey(key string) (typ, name, version string) {
	switch {
	case strings.HasPrefix(key, AptPrefix):
		// dists/ is generated per request; only pool/ holds uploaded bytes,
		// in the default archive and in each named one, apart from a .deb a
		// mirrored Packages lists under dists/ (Docker's archive does).
		if _, rel, _ := SplitAptKey(key); !strings.HasPrefix(rel, "pool/") && !strings.HasPrefix(rel, "dists/") {
			return TypeApt, "", ""
		}
		n, v := AptDebIdentity(lastSegment(key))
		return TypeApt, n, v

	case strings.HasPrefix(key, PypiWheelPrefix):
		// <dist>-<version>-<python>-<abi>-<platform>.whl, under an optional
		// version directory the sync writes.
		base := strings.TrimSuffix(lastSegment(key), ".whl")
		if base == lastSegment(key) {
			return TypePypi, "", ""
		}
		parts := strings.SplitN(base, "-", 3)
		if len(parts) < 2 {
			return TypePypi, base, ""
		}
		return TypePypi, parts[0], parts[1]

	case strings.HasPrefix(key, GitPrefix):
		dir, file, ok := strings.Cut(strings.TrimPrefix(key, GitPrefix), "/")
		if !ok {
			return TypeGit, "", ""
		}
		for _, ext := range []string{".bundle", ".tar.gz"} {
			base, found := strings.CutSuffix(file, ext)
			if !found {
				continue
			}
			return TypeGit, unsafeName(dir), strings.TrimPrefix(base, dir+"-")
		}
		return TypeGit, unsafeName(dir), ""

	case strings.HasPrefix(key, BinaryPrefix):
		// <name>/<version>/<file> when versioned, <name>/<file> when not.
		segs := strings.Split(strings.TrimPrefix(key, BinaryPrefix), "/")
		switch len(segs) {
		case 2:
			return TypeBinary, unsafeName(segs[0]), ""
		case 3:
			return TypeBinary, unsafeName(segs[0]), segs[1]
		}
		return TypeBinary, "", ""

	case strings.HasPrefix(key, gomodPrefix):
		rest := strings.TrimPrefix(key, gomodPrefix)
		idx := strings.Index(rest, "/@v/")
		if idx < 0 {
			return TypeGomod, "", ""
		}
		// The module path keeps its slashes, so it is not a safe name. It is
		// stored escaped and read back as go.mod spells it, the name every
		// constructor above takes.
		module, file := rest[:idx], rest[idx+len("/@v/"):]
		if decoded, err := modulepath.UnescapePath(module); err == nil {
			module = decoded
		}
		for _, ext := range []string{".zip", ".info", ".mod"} {
			if base, found := strings.CutSuffix(file, ext); found {
				return TypeGomod, module, base
			}
		}
		return TypeGomod, module, "" // list, @latest

	case strings.HasPrefix(key, cargoCratePrefix):
		base, found := strings.CutSuffix(strings.TrimPrefix(key, cargoCratePrefix), ".crate")
		if !found {
			return TypeCargo, "", ""
		}
		n, v := splitTrailingVersion(base)
		// Returned as stored: a crate name holds no slash. See unsafeName.
		return TypeCargo, n, v

	case strings.HasPrefix(key, cargoIndexPrefix):
		// Keyed by the registry path cargo requested. The trailing segment is
		// the crate name by cargo's convention, not by anything constructed
		// here, and config.json sits in the same place.
		return TypeCargo, "", ""

	case strings.HasPrefix(key, mavenPrefix):
		mp, ok := ParseMavenPath(strings.TrimPrefix(key, mavenPrefix))
		if !ok {
			return TypeMaven, "", ""
		}
		return TypeMaven, mp.Name(), mp.Version

	case strings.HasPrefix(key, rubygemsGemPrefix):
		n, v := RubygemsGemIdentity(strings.TrimPrefix(key, rubygemsGemPrefix))
		if n == "" {
			return TypeRubygems, "", ""
		}
		return TypeRubygems, n, v

	case strings.HasPrefix(key, rubygemsSpecPrefix):
		// "Marshal.4.8/<name>-<version>[-<platform>].gemspec.rz", the same
		// name a gem file carries under another suffix.
		base, found := strings.CutSuffix(lastSegment(key), ".gemspec.rz")
		if !found {
			return TypeRubygems, "", ""
		}
		n, v := RubygemsGemIdentity(base + ".gem")
		if n == "" {
			return TypeRubygems, "", ""
		}
		return TypeRubygems, n, v

	case strings.HasPrefix(key, rubygemsIndexPrefix):
		// Keyed by the registry path the client requested: versions,
		// info/<gem>, the full index files, a dependency API answer. None of
		// them names a version.
		return TypeRubygems, "", ""

	case strings.HasPrefix(key, composerMetaPrefix):
		// "<vendor>/<package>.json" or "~dev.json": the package, no version.
		rest := strings.TrimPrefix(key, composerMetaPrefix)
		n, found := strings.CutSuffix(rest, ".json")
		n = strings.TrimSuffix(n, "~dev")
		if !found || !ComposerValidName(n) {
			return TypeComposer, "", ""
		}
		return TypeComposer, n, ""

	case strings.HasPrefix(key, composerDistPrefix):
		// "<vendor>/<package>/<version>/<reference>".
		parts := strings.Split(strings.TrimPrefix(key, composerDistPrefix), "/")
		if len(parts) != 4 {
			return TypeComposer, "", ""
		}
		n := parts[0] + "/" + parts[1]
		v, err := url.PathUnescape(parts[2])
		if err != nil || !ComposerValidName(n) || v == "" {
			return TypeComposer, "", ""
		}
		return TypeComposer, n, v

	case strings.HasPrefix(key, "oci/"):
		n, v := parseOCIKey(key)
		return TypeOCI, n, v

	case strings.HasPrefix(key, RpmPrefix):
		n, v := parseRpmKey(key)
		return TypeRpm, n, v

	case strings.HasPrefix(key, helmPrefix):
		if key == HelmIndexKey {
			return TypeHelm, "", ""
		}
		base, found := strings.CutSuffix(strings.TrimPrefix(key, helmPrefix), ".tgz")
		if !found {
			return TypeHelm, "", ""
		}
		n, v := splitTrailingVersion(base)
		// Returned as stored: a chart name holds no slash. See unsafeName.
		return TypeHelm, n, v

	case strings.HasPrefix(key, FreeBSDPrefix):
		// "<abi>/<repo>/<repopath>". The first two segments are fixed by the
		// route a pkg client composes from ${ABI} and its repository name;
		// everything after them is the record's own repopath and may hold any
		// number of segments.
		segs := strings.SplitN(strings.TrimPrefix(key, FreeBSDPrefix), "/", 3)
		if len(segs) < 3 || segs[0] == "" || segs[1] == "" {
			return TypeFreeBSD, "", ""
		}
		return TypeFreeBSD, segs[1], segs[0]

	case strings.HasPrefix(key, DistfilesPrefix):
		// "<distinfo name>", which is "[<DIST_SUBDIR>/]<file>". The name
		// keeps its slashes, as gomod's module path does, and there is no
		// version to split off: splitTrailingVersion would read
		// "zsh-5.9.2.tar.xz" as the package "zsh", which is not what any
		// distinfo line or manifest entry is called.
		name := strings.TrimPrefix(key, DistfilesPrefix)
		if DistfilesValidName(name) != nil {
			return TypeDistfiles, "", ""
		}
		return TypeDistfiles, name, ""

	case strings.HasPrefix(key, npmPrefix):
		dir, file, ok := strings.Cut(strings.TrimPrefix(key, npmPrefix), "/")
		if !ok {
			return TypeNpm, "", ""
		}
		base, found := strings.CutSuffix(file, ".tgz")
		if !found {
			return TypeNpm, unsafeName(dir), "" // packument.json
		}
		return TypeNpm, unsafeName(dir), strings.TrimPrefix(base, dir+"-")
	}
	return "", "", ""
}

// AptDebIdentity splits a pool filename into its package name and version.
//
// Debian names a binary package file <package>_<version>_<arch>.<ext>, with an
// epoch's ":" percent-encoded as "%3a" because ":" is not portable in a
// filename. Source artifacts drop the architecture field. Anything that fits
// neither shape yields two empty strings rather than a guess: this feeds the
// discovery rows an operator promotes from, and a wrong package name there
// produces a manifest entry for a package that does not exist.
func AptDebIdentity(filename string) (name, version string) {
	for _, ext := range []string{".deb", ".udeb", ".ddeb", ".dsc"} {
		if trimmed, found := strings.CutSuffix(filename, ext); found {
			parts := strings.Split(trimmed, "_")
			if len(parts) < 2 || parts[0] == "" || parts[1] == "" {
				return "", ""
			}
			return parts[0], strings.ReplaceAll(strings.ReplaceAll(parts[1], "%3a", ":"), "%3A", ":")
		}
	}
	return "", ""
}

// splitTrailingVersion splits "<name>-<version>" at the first "-" that opens a
// version. helm and cargo both flatten name and version into one filename with
// no separator the name cannot contain, so a rule is the most a reader of the
// key can do.
//
// The anchor is the first such "-" and not the last because a prerelease
// carries one of its own: "cert-manager-1.14.0-rc.1" split at the last "-"
// yields the name "cert-manager-1.14.0", which is a package no operator will
// ever type into `bodega pkg checksum clear`.
//
// A version opens with a digit run that ends its segment, at "." or at the end
// of the string, optionally behind a "v" or "V": helm charts are published
// under a prefixed version often enough that builder.ParseSemVer accepts both
// letters and keeps the prefix, so bodega's own builder writes a chart nothing
// here recognized, leaving "mychart-v1.2.3" whole as a package name. Demanding
// the run end the segment is what leaves a name whose own tail is numeric
// intact: "md-5-0.10.6" splits after "md-5", because "5-" continues into
// another word while "0." does not. Neither ecosystem allows "." in a package
// name, so a dotted digit run can only be the version.
//
// Two shapes stay ambiguous, both of them a name that reads as a version. An
// unversioned chart whose name ends in a digit segment ("md-5") splits, since
// a run ending the string reads the same as a version; charts are the only
// type that can omit a version at all. A name whose own tail is a dotted digit
// run splits there rather than at the version ("foo-2.0-1.0" reads as "foo" at
// "2.0-1.0"), because nothing in the key says which of the two runs the
// uploader meant.
func splitTrailingVersion(base string) (name, version string) {
	for i := 1; i < len(base)-1; i++ {
		if base[i] == '-' && opensVersion(base[i+1:]) {
			return base[:i], base[i+1:]
		}
	}
	return base, ""
}

// opensVersion reports whether s begins with a version: a digit run terminated
// by "." or by the end of s, optionally behind a "v" or "V".
//
// The prefixed form must be dotted where the bare form need not be. Both
// ecosystems version by SemVer, so no legal version is a single component, and
// demanding the "." leaves an unversioned chart named "my-v1" whole instead of
// reading its own tail as a version.
func opensVersion(s string) bool {
	dotted := false
	if len(s) > 1 && (s[0] == 'v' || s[0] == 'V') {
		s, dotted = s[1:], true
	}
	i := 0
	for i < len(s) && s[i] >= '0' && s[i] <= '9' {
		i++
	}
	if i == 0 {
		return false
	}
	if dotted {
		return i < len(s) && s[i] == '.'
	}
	return i == len(s) || s[i] == '.'
}

// unsafeName reverses SafeName, restoring the slashes a stored path segment
// collapsed to "--".
//
// Only npm, git and binary reach it, because only their names carry a slash.
// A helm chart name and a cargo crate name cannot, so SafeName is a no-op on
// the way in and this would be lossy on the way out: the chart "foo--bar"
// would come back as "foo/bar".
//
// The cost of that is the recorded identity, not the fetch. Every read path
// runs the name back through SafeName — manifestPath resolves "foo/bar" to
// helm/foo--bar/manifest.json — so the chart was still found and still served.
// What an operator read in `discover list` and promoted from was a chart name
// no repository serves.
func unsafeName(segment string) string {
	return strings.ReplaceAll(segment, "--", "/")
}
