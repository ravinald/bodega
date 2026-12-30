package policy

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"embed"
	"encoding/hex"
	"errors"
	"fmt"
	"net/url"
	"path"
	"slices"
	"strings"
	"sync"
	"unicode/utf8"

	"github.com/ravinald/bodega/internal/audit"
	"github.com/ravinald/bodega/internal/manifest"
)

// MaxSimilarityDistance is the furthest a candidate may be from a popular
// name and still count as near it. One or two edits covers the squats seen in
// the wild (a dropped, doubled, swapped or substituted character, or a
// separator added or removed) without reaching far enough to make every short
// name near every other.
const MaxSimilarityDistance = 2

// ShortNpmName is the longest npm name, counted after its scope, that is
// near a popular name at one edit only. Two edits change most of a name this
// short: 90% of three-letter names are within 2 of a top-1000 npm name,
// and 8% within 1. A pair is short when the shorter of its two names is, so
// @example/bun is short, and a one-edit squat of a short name (rect for
// react) is still caught.
const ShortNpmName = 5

// maxDistance is the furthest normalized names a and b may be apart and
// still count as near: 1 for an npm pair whose shorter name is short,
// MaxSimilarityDistance for every other pair.
func maxDistance(ecosystem, a, b string) int {
	if ecosystem == manifest.TypeNpm {
		_, an := splitNpmScope(a)
		_, bn := splitNpmScope(b)
		if min(utf8.RuneCountInString(an), utf8.RuneCountInString(bn)) <= ShortNpmName {
			return 1
		}
	}
	return MaxSimilarityDistance
}

// NearReach says how far the check reaches for ecosystem, for a detail an
// operator reads.
func NearReach(ecosystem string) string {
	if ecosystem == manifest.TypeNpm {
		return fmt.Sprintf("within distance 1 of a name of %d characters or fewer after its scope, %d of a longer one", ShortNpmName, MaxSimilarityDistance)
	}
	return fmt.Sprintf("within distance %d", MaxSimilarityDistance)
}

//go:embed popular/*.txt
var popularFS embed.FS

// SimilarityEcosystems are the types the name-similarity check compares:
// the ones whose packages are named by whoever publishes them, on a registry
// anyone can publish to. rpm is the exception in kind: a vendor's
// repositories are curated, but a host takes packages from any repository
// rpm_upstreams names, and a third-party one names its packages as it likes.
// helm and git are reached through rules no one reviews name by name: a helm
// repository rule admits every chart it serves, and a git org prefix every
// repository under it.
func SimilarityEcosystems() []string {
	return []string{manifest.TypeCargo, manifest.TypeComposer, manifest.TypeGit, manifest.TypeHelm, manifest.TypeMaven, manifest.TypeNpm, manifest.TypeOCI, manifest.TypePypi, manifest.TypeRpm, manifest.TypeRubygems}
}

// GitSimilarityName is the {owner}/{repo} path a git repository is compared
// under: the last two segments of its upstream URL's path, with the host and
// a .git suffix dropped. That is the identity a squat imitates; the catalog
// name an operator gave the entry is not. It accepts a URL with a scheme and
// the scp-like git@host:owner/repo form, and returns "" for an upstream with
// no path to compare.
func GitSimilarityName(upstream string) string {
	u := strings.TrimSpace(upstream)
	if scheme, rest, ok := strings.Cut(u, "://"); ok && gitNativeScheme(scheme) {
		// Git's own transports decode %XX across the whole URL before they
		// find where the host ends, so an encoded / separates host and path
		// as a literal one does, and ? and # stay path characters; only the
		// http transports read them as a query and a fragment.
		_, u, _ = strings.Cut(gitURLDecode(rest), "/")
	} else if ok {
		// The remote decodes the path before it resolves a repository, so
		// %6bubernetes is kubernetes there and has to be here. A path that
		// will not parse is compared as written.
		if parsed, err := url.Parse(u); err == nil {
			u = parsed.Path
		} else {
			_, u, _ = strings.Cut(rest, "/")
			u, _, _ = strings.Cut(u, "?")
			u, _, _ = strings.Cut(u, "#")
		}
	} else if host, _, ok := strings.Cut(u, ":"); ok && !strings.Contains(host, "/") {
		// scp-like and local paths reach the remote as written: ? and # are
		// path characters there, not delimiters.
		u = gitSCPPath(u)
	}
	// Git resolves . and .. before it opens a repository, so owner/repo.git/.
	// is owner/repo.git and has to be compared as that.
	u = strings.TrimSuffix(strings.Trim(path.Clean("/"+u), "/"), ".git")
	var segs []string
	for seg := range strings.SplitSeq(u, "/") {
		if seg != "" {
			segs = append(segs, seg)
		}
	}
	if len(segs) > 2 {
		segs = segs[len(segs)-2:]
	}
	return strings.Join(segs, "/")
}

// gitSCPPath returns the path of an scp-like upstream, [user@]host:path.
// A bracketed host, [::1] or git@[2001:db8::1], holds colons of its own, so
// the separator is the first colon after the closing bracket, as Git's
// host_end finds it; anywhere else it is the first colon.
func gitSCPPath(u string) string {
	start := 0
	if i := strings.Index(u, "@["); i >= 0 {
		start = i + 1
	}
	end := start
	if strings.HasPrefix(u[start:], "[") {
		if j := strings.IndexByte(u[start:], ']'); j >= 0 {
			end = start + j
		}
	} else {
		end = 0
	}
	if k := strings.IndexByte(u[end:], ':'); k >= 0 {
		return u[end+k+1:]
	}
	return u
}

// gitNativeScheme reports whether Git opens a URL with this scheme through
// its own transport rather than a remote helper.
func gitNativeScheme(scheme string) bool {
	switch scheme {
	case "file", "ssh", "git", "git+ssh", "ssh+git":
		return true
	}
	return false
}

// gitURLDecode decodes %XX escapes as Git does for a native URL's path: a
// malformed escape is kept as written, + stays a plus, and %00 stays %00,
// since Git never puts a NUL into the path it opens and resolves a
// repository with those three characters in its name instead.
func gitURLDecode(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] == '%' && i+2 < len(s) && isHex(s[i+1]) && isHex(s[i+2]) {
			if c := unhex(s[i+1])<<4 | unhex(s[i+2]); c != 0 {
				b.WriteByte(c)
				i += 2
				continue
			}
		}
		b.WriteByte(s[i])
	}
	return b.String()
}

func isHex(c byte) bool {
	return '0' <= c && c <= '9' || 'a' <= c && c <= 'f' || 'A' <= c && c <= 'F'
}

func unhex(c byte) byte {
	switch {
	case c <= '9':
		return c - '0'
	case c <= 'F':
		return c - 'A' + 10
	}
	return c - 'a' + 10
}

// SimilarityName is the part of a package name the check compares. An oci
// name is <registry>/<repository>, and the comparison takes the repository's
// last two path segments: library/nginx for docker.io/library/nginx. The
// registry is left out because the same squat works at every one of them, and
// the segments above the last two are a group's own layout, which a reader
// skims. Every other type is compared whole.
func SimilarityName(typ, name string) string {
	if typ != manifest.TypeOCI {
		return name
	}
	segs := strings.Split(strings.TrimSpace(name), "/")
	if len(segs) > 1 {
		segs = segs[1:]
	}
	if len(segs) > 2 {
		segs = segs[len(segs)-2:]
	}
	return strings.Join(segs, "/")
}

// NormalizeName is the form two names are compared in. pypi applies PEP 503,
// so `Py_Yaml` and `py-yaml` are one name; cargo lowercases and treats `_` as
// `-`, because crates.io refuses a crate differing from an existing one only
// in those ways; every other type lowercases. rubygems lowercases and folds
// nothing else: rubygems.org refuses a name differing from an existing one
// only in case, but `rest_client` and `rest-client` are two gems, so the
// separator is an edit the distance counts.
func NormalizeName(typ, name string) string {
	name = strings.TrimSpace(name)
	switch typ {
	case manifest.TypePypi:
		return manifest.CanonicalPypiName(name)
	case manifest.TypeCargo:
		return strings.ReplaceAll(strings.ToLower(name), "_", "-")
	}
	return strings.ToLower(name)
}

// PopularNames is the list one ecosystem's candidates are compared with.
type PopularNames struct {
	Ecosystem string
	// Names are as listed, most popular first; keys are their normalized
	// forms, index for index.
	Names []string
	keys  []string
	set   map[string]bool
	// sharedArtifacts are the maven artifactIds the list carries under more
	// than one groupId, or the composer package names it carries under more
	// than one vendor, that none of those carriers names, and which the
	// cross-owner case of nameDistance skips.
	sharedArtifacts map[string]bool
	// Source and Date come from the list's header; Loaded says an operator
	// replaced the embedded list.
	Source string
	Date   string
	Loaded bool
	SHA256 string
}

// ParsePopularNames reads a list: one name per line, `#` comments, and the
// header keys `# source:` and `# date:` when present. A name repeated after
// normalization is kept once, at its first (most popular) position.
func ParsePopularNames(ecosystem string, data []byte) (PopularNames, error) {
	sum := sha256.Sum256(data)
	p := PopularNames{Ecosystem: ecosystem, set: map[string]bool{}, SHA256: "sha256:" + hex.EncodeToString(sum[:])}
	sc := bufio.NewScanner(bytes.NewReader(data))
	line := 0
	for sc.Scan() {
		line++
		text := strings.TrimSpace(sc.Text())
		if text == "" {
			continue
		}
		if c, ok := strings.CutPrefix(text, "#"); ok {
			k, v, _ := strings.Cut(c, ":")
			switch strings.TrimSpace(k) {
			case "source":
				p.Source = strings.TrimSpace(v)
			case "date":
				p.Date = strings.TrimSpace(v)
			}
			continue
		}
		if strings.ContainsAny(text, " \t") {
			return PopularNames{}, fmt.Errorf("line %d: %q is not a package name: one name per line", line, text)
		}
		key := NormalizeName(ecosystem, text)
		if p.set[key] {
			continue
		}
		p.set[key] = true
		p.Names = append(p.Names, text)
		p.keys = append(p.keys, key)
	}
	if err := sc.Err(); err != nil {
		return PopularNames{}, err
	}
	if len(p.Names) == 0 {
		return PopularNames{}, errors.New("the list names no package")
	}
	switch ecosystem {
	case manifest.TypeMaven:
		p.sharedArtifacts = sharedMavenArtifacts(p.keys)
	case manifest.TypeComposer, manifest.TypeGit:
		p.sharedArtifacts = sharedComposerPackages(p.keys)
	}
	return p, nil
}

// sharedMavenArtifacts returns the artifactIds keys carry under more than one
// groupId where no carrier's groupId names the artifactId: equal to, or
// extended from, one of its dot-separated labels. guava under
// com.google.guava and okhttp under com.squareup.okhttp3 point at one project
// however many groupIds republish them, so they are not returned; annotations
// under org.jetbrains and com.google.code.findbugs points at none.
func sharedMavenArtifacts(keys []string) map[string]bool {
	carriers := map[string][]string{}
	for _, k := range keys {
		g, a := splitMavenName(k)
		if !slices.Contains(carriers[a], g) {
			carriers[a] = append(carriers[a], g)
		}
	}
	shared := map[string]bool{}
	for a, groups := range carriers {
		if len(groups) > 1 && !slices.ContainsFunc(groups, func(g string) bool { return groupNamesArtifact(g, a) }) {
			shared[a] = true
		}
	}
	return shared
}

// groupNamesArtifact reports whether some dot-separated label of group equals
// artifact or begins with it.
func groupNamesArtifact(group, artifact string) bool {
	for label := range strings.SplitSeq(group, ".") {
		if strings.HasPrefix(label, artifact) {
			return true
		}
	}
	return false
}

// sharedComposerPackages is sharedMavenArtifacts for Packagist: the package
// names keys carry under more than one vendor where no carrier's vendor names
// the package. A vendor's labels are split at "-", "_" and ".", so psr7
// under guzzlehttp, nyholm and slim names nothing and is returned, while
// parsedown under erusev and parsedown is named by its own vendor and is not.
func sharedComposerPackages(keys []string) map[string]bool {
	carriers := map[string][]string{}
	for _, k := range keys {
		v, pkg := splitComposerName(k)
		if !slices.Contains(carriers[pkg], v) {
			carriers[pkg] = append(carriers[pkg], v)
		}
	}
	shared := map[string]bool{}
	for pkg, vendors := range carriers {
		if len(vendors) > 1 && !slices.ContainsFunc(vendors, func(v string) bool { return vendorNamesPackage(v, pkg) }) {
			shared[pkg] = true
		}
	}
	return shared
}

// vendorNamesPackage reports whether some label of vendor, split at "-", "_"
// and ".", equals pkg or begins with it.
func vendorNamesPackage(vendor, pkg string) bool {
	for _, label := range strings.FieldsFunc(vendor, func(r rune) bool { return r == '-' || r == '_' || r == '.' }) {
		if strings.HasPrefix(label, pkg) {
			return true
		}
	}
	return false
}

var (
	embeddedOnce    sync.Once
	embeddedPopular map[string]PopularNames
)

// EmbeddedPopularNames is the list bodega ships for ecosystem, and false for
// an ecosystem it ships none for.
func EmbeddedPopularNames(ecosystem string) (PopularNames, bool) {
	embeddedOnce.Do(func() {
		embeddedPopular = map[string]PopularNames{}
		for _, eco := range SimilarityEcosystems() {
			data, err := popularFS.ReadFile("popular/" + eco + ".txt")
			if err != nil {
				panic("embedded popular list " + eco + ": " + err.Error())
			}
			p, err := ParsePopularNames(eco, data)
			if err != nil {
				panic("embedded popular list " + eco + ": " + err.Error())
			}
			embeddedPopular[eco] = p
		}
	})
	p, ok := embeddedPopular[ecosystem]
	return p, ok
}

// Contains reports whether name is itself on the list.
func (p PopularNames) Contains(name string) bool {
	return p.set[NormalizeName(p.Ecosystem, name)]
}

// Nearest returns the popular name closest to name and its distance. Ties go
// to the more popular. ok is false for an empty list.
func (p PopularNames) Nearest(name string) (popular string, distance int, ok bool) {
	key := NormalizeName(p.Ecosystem, name)
	best := -1
	for i, k := range p.keys {
		if best >= 0 && distanceFloor(p.Ecosystem, key, k) >= best {
			continue
		}
		d := nameDistance(p.Ecosystem, key, k, p.sharedArtifacts)
		if best < 0 || d < best {
			best, popular = d, p.Names[i]
		}
	}
	return popular, best, best >= 0
}

// Near returns the closest popular name that name is not equal to and is
// within reach of (maxDistance for the pair), and the distance. Ties go to
// the more popular. ok is false when there is none, or when name is itself
// popular. The reach depends on the pair, so the nearest name overall may be
// out of reach while a further one is not: a short npm name 2 from bun is
// not near it, and is still near a longer name 2 away.
func (p PopularNames) Near(name string) (popular string, distance int, ok bool) {
	if p.Contains(name) {
		return "", 0, false
	}
	key := NormalizeName(p.Ecosystem, name)
	best := MaxSimilarityDistance + 1
	for i, k := range p.keys {
		if distanceFloor(p.Ecosystem, key, k) >= best {
			continue
		}
		if d := nameDistance(p.Ecosystem, key, k, p.sharedArtifacts); d < best && d <= maxDistance(p.Ecosystem, key, k) {
			best, popular, ok = d, p.Names[i], true
		}
	}
	if !ok {
		return "", 0, false
	}
	return popular, best, true
}

// Label says which list this is, for a detail an operator reads.
func (p PopularNames) Label() string {
	origin := "embedded"
	if p.Loaded {
		origin = "loaded"
	}
	if p.Date != "" {
		return fmt.Sprintf("%s list of %d, %s", origin, len(p.Names), p.Date)
	}
	return fmt.Sprintf("%s list of %d", origin, len(p.Names))
}

// nameDistance is Damerau-Levenshtein over normalized names. An npm scope is
// compared with the other name's scope and the bare name with the bare name,
// and the two distances added, so an edit never pairs a character of the
// scope with one of the name, and `@types/node` is 1 from `@typess/node` and
// 1 from `@types/nodes`.
//
// A maven name is split at the colon the same way, and one more case is
// counted: a popular artifactId under any other groupId is distance 1, the
// groupId replaced whole. That is the squat Maven Central sees, because
// Central verifies who owns a groupId and not what artifactIds it publishes:
// org.fasterxml.jackson.core:jackson-databind is three edits from the real
// com.fasterxml.jackson.core groupId, past the reach of the summed distance,
// and still the name a hurried reader takes for Jackson. An artifactId in
// shared, one the popular list itself carries under more than one groupId and
// that none of those groupIds names, skips that case: `annotations` and `core`
// name nothing in particular, and software.amazon.awssdk:annotations is no
// squat on org.jetbrains:annotations.
//
// A composer name is split at the slash and counted the same way, vendor for
// groupId and package for artifactId. Packagist lets anyone claim an unused
// vendor, so the common squat is a lookalike vendor over a real package name:
// symfont/console is 1 from symfony/console by spelling, and acme/guzzle is 1
// from guzzlehttp/guzzle by the vendor replaced whole.
//
// A git {owner}/{repo} path is split and counted as a composer name is, owner
// for vendor: anyone can register an owner on a forge, so
// kubernetse/kubernetes is 1 from kubernetes/kubernetes, and so is
// acme/kubernetes.
func nameDistance(ecosystem, a, b string, shared map[string]bool) int {
	switch ecosystem {
	case manifest.TypeNpm:
		as, an := splitNpmScope(a)
		bs, bn := splitNpmScope(b)
		return damerauLevenshtein(as, bs) + damerauLevenshtein(an, bn)
	case manifest.TypeMaven:
		ag, aa := splitMavenName(a)
		bg, ba := splitMavenName(b)
		if aa == ba && ag == bg {
			return 0
		}
		if aa == ba && !shared[aa] {
			return 1
		}
		return damerauLevenshtein(ag, bg) + damerauLevenshtein(aa, ba)
	case manifest.TypeComposer, manifest.TypeGit:
		av, ap := splitComposerName(a)
		bv, bp := splitComposerName(b)
		if ap == bp && av != bv && !shared[ap] {
			return 1
		}
		return damerauLevenshtein(av, bv) + damerauLevenshtein(ap, bp)
	}
	return damerauLevenshtein(a, b)
}

// splitComposerName splits "<vendor>/<package>"; a name with no slash is all
// package.
func splitComposerName(name string) (vendor, pkg string) {
	if v, p, ok := strings.Cut(name, "/"); ok {
		return v, p
	}
	return "", name
}

// splitMavenName splits "<groupId>:<artifactId>"; a name with no colon is
// all artifactId.
func splitMavenName(name string) (group, artifact string) {
	if g, a, ok := strings.Cut(name, ":"); ok {
		return g, a
	}
	return "", name
}

// splitNpmScope splits "@scope/name" into "scope" and "name"; an unscoped
// name has an empty scope.
func splitNpmScope(name string) (scope, bare string) {
	if rest, ok := strings.CutPrefix(name, "@"); ok {
		if s, n, ok := strings.Cut(rest, "/"); ok {
			return s, n
		}
	}
	return "", name
}

// distanceFloor is a lower bound on nameDistance, for skipping a name that
// cannot beat the best found so far. It splits an npm name the way
// nameDistance does: the gap between the whole strings counts the `@` and
// `/` of a scope the other name lacks, so it can exceed the summed distance
// and prune the true nearest name.
func distanceFloor(ecosystem, a, b string) int {
	switch ecosystem {
	case manifest.TypeNpm:
		as, an := splitNpmScope(a)
		bs, bn := splitNpmScope(b)
		return lengthGap(as, bs) + lengthGap(an, bn)
	case manifest.TypeMaven:
		ag, aa := splitMavenName(a)
		bg, ba := splitMavenName(b)
		if aa == ba {
			return 0
		}
		return lengthGap(ag, bg) + lengthGap(aa, ba)
	case manifest.TypeComposer, manifest.TypeGit:
		av, ap := splitComposerName(a)
		bv, bp := splitComposerName(b)
		if ap == bp {
			return 0
		}
		return lengthGap(av, bv) + lengthGap(ap, bp)
	}
	return lengthGap(a, b)
}

// lengthGap is a lower bound on the Damerau-Levenshtein distance between a
// and b: every edit changes the length by at most one.
func lengthGap(a, b string) int {
	d := len([]rune(a)) - len([]rune(b))
	if d < 0 {
		return -d
	}
	return d
}

// damerauLevenshtein is the edit distance counting insertion, deletion,
// substitution and transposition of adjacent characters, each as one edit.
// It is the unrestricted form (Lowrance-Wagner), so "ca" to "abc" is 2; the
// restricted form most libraries ship calls that 3, because it never edits a
// substring twice.
func damerauLevenshtein(a, b string) int {
	ra, rb := []rune(a), []rune(b)
	la, lb := len(ra), len(rb)
	inf := la + lb
	d := make([][]int, la+2)
	for i := range d {
		d[i] = make([]int, lb+2)
	}
	d[0][0] = inf
	for i := 0; i <= la; i++ {
		d[i+1][0] = inf
		d[i+1][1] = i
	}
	for j := 0; j <= lb; j++ {
		d[0][j+1] = inf
		d[1][j+1] = j
	}
	last := map[rune]int{}
	for i := 1; i <= la; i++ {
		db := 0
		for j := 1; j <= lb; j++ {
			i1, j1 := last[rb[j-1]], db
			cost := 1
			if ra[i-1] == rb[j-1] {
				cost, db = 0, j
			}
			d[i+1][j+1] = min(
				d[i][j]+cost,
				d[i+1][j]+1,
				d[i][j+1]+1,
				d[i1][j1]+(i-i1-1)+1+(j-j1-1),
			)
		}
		last[ra[i-1]] = i
	}
	return d[la+1][lb+1]
}

// SimilarityStore is what the name-similarity check reads. *audit.DB
// satisfies it.
type SimilarityStore interface {
	GetSimilarityPolicy(ctx context.Context, ecosystem string) (audit.SimilarityPolicy, error)
	GetPopularList(ctx context.Context, ecosystem string) (audit.PopularList, error)
	GetPoliciesByType(ctx context.Context, registryType string) ([]Rule, error)
	NameBaseline(ctx context.Context) (audit.NameBaselineState, error)
	InNameBaseline(ctx context.Context, pkgType, key string) (bool, error)
	GetSimilarityExemption(ctx context.Context, ecosystem, key string) (audit.SimilarityExemption, error)
}

// SimilarityAction returns the configured action for an ecosystem: warn when
// none is set.
func SimilarityAction(ctx context.Context, store SimilarityStore, ecosystem string) (string, error) {
	if store == nil {
		return ActionWarn, nil
	}
	p, err := store.GetSimilarityPolicy(ctx, ecosystem)
	if errors.Is(err, audit.ErrSimilarityPolicyNotFound) {
		return ActionWarn, nil
	}
	if err != nil {
		return "", err
	}
	return p.Action, nil
}

// LoadPopularNames returns the list in force for ecosystem: the one an
// operator loaded, or the embedded one. false means the ecosystem has none.
func LoadPopularNames(ctx context.Context, store SimilarityStore, ecosystem string) (PopularNames, bool, error) {
	if store != nil {
		l, err := store.GetPopularList(ctx, ecosystem)
		switch {
		case err == nil:
			p, perr := ParsePopularNames(ecosystem, []byte(l.Names))
			if perr != nil {
				return PopularNames{}, false, fmt.Errorf("loaded %s popular list: %w", ecosystem, perr)
			}
			p.Loaded = true
			return p, true, nil
		case !errors.Is(err, audit.ErrPopularListNotFound):
			return PopularNames{}, false, fmt.Errorf("load %s popular list: %w", ecosystem, err)
		}
	}
	p, ok := EmbeddedPopularNames(ecosystem)
	return p, ok, nil
}

// ExactRule reports whether an allow-list rule names one package rather than
// a family of them. pypi, cargo and rubygems rules are always exact; an npm rule is
// unless it is the `@scope/*` wildcard, an oci rule unless it is a `/*`
// prefix, and a maven rule unless it is the `<groupId>:*` one. Every other kind is a host or a
// prefix, which names no package at all.
func ExactRule(typ, pattern string) bool {
	switch typ {
	case manifest.TypePypi, manifest.TypeCargo, manifest.TypeRubygems, manifest.TypeComposer:
		return true
	case manifest.TypeNpm, manifest.TypeOCI:
		return !strings.HasSuffix(pattern, "/*")
	case manifest.TypeMaven:
		return !strings.HasSuffix(pattern, ":"+manifest.MavenGroupWildcard)
	}
	return false
}

// TakeNameBaseline records every package the manifest store holds, and every
// name with an admitted row in the audit database, as a name in use before
// the check, the first time it is called against a database, and reports
// whether this call took it. all is manifest.Store.AllPackages.
func TakeNameBaseline(ctx context.Context, adb *audit.DB, all map[string][]string) (bool, error) {
	if adb == nil {
		return false, nil
	}
	var keys []audit.NameBaselineKey
	for typ, names := range all {
		for _, n := range names {
			keys = append(keys, audit.NameBaselineKey{PkgType: typ, PkgKey: NormalizeName(typ, n)})
		}
	}
	slices.SortFunc(keys, func(a, b audit.NameBaselineKey) int {
		return strings.Compare(a.PkgType+"\x00"+a.PkgKey, b.PkgType+"\x00"+b.PkgKey)
	})
	return adb.TakeNameBaseline(ctx, keys, func(typ, name string) string {
		return NormalizeName(typ, manifest.SafeName(name))
	})
}

// NameSimilarityChecker is the name_similarity admission check. Every
// version of one package gets the same verdict, so it is computed once per
// name and reused for the rest of the admission.
type NameSimilarityChecker struct {
	Store SimilarityStore
	seen  map[string]Result
}

// NewNameSimilarityChecker returns the check reading store, which may be nil.
func NewNameSimilarityChecker(store SimilarityStore) *NameSimilarityChecker {
	return &NameSimilarityChecker{Store: store}
}

// Check compares pm's name with the ecosystem's popular names. A name near
// one it is not equal to (PopularNames.Near) fails under the configured
// action, unless an exact allow-list rule names it, an operator exempted it,
// or the store held it when the baseline was taken. A git entry is compared
// by its version's upstream URL (GitSimilarityName) and exempted under its
// catalog name.
func (c *NameSimilarityChecker) Check(ctx context.Context, pm *manifest.PackageManifest, ve *manifest.VersionEntry) Result {
	r := Result{Check: audit.CheckNameSimilarity, Action: ActionPass}
	if pm == nil {
		return r
	}
	compared := SimilarityName(pm.Type, pm.Name)
	if pm.Type == manifest.TypeGit {
		compared = ""
		if ve != nil {
			compared = GitSimilarityName(ve.URL)
		}
	}
	key := pm.Type + "\x00" + pm.Name + "\x00" + compared
	if prev, ok := c.seen[key]; ok {
		return prev
	}
	r = c.check(ctx, pm.Type, pm.Name, compared)
	if c.seen == nil {
		c.seen = map[string]Result{}
	}
	c.seen[key] = r
	return r
}

func (c *NameSimilarityChecker) check(ctx context.Context, typ, name, compared string) Result {
	r := Result{Check: audit.CheckNameSimilarity, Action: ActionPass}
	if !slices.Contains(SimilarityEcosystems(), typ) {
		r.Action = ActionNotEvaluated
		r.Reason = "no popular-name list for " + typ + ": " + typ + " packages are not named by whoever publishes them on an open registry"
		return r
	}
	if c.Store == nil {
		r.Action = ActionNotEvaluated
		r.Reason = "not run: no audit database to read the policy and the name baseline from"
		return r
	}
	action, err := SimilarityAction(ctx, c.Store, typ)
	if err != nil {
		r.Action, r.Reason = ActionWarn, "load name similarity policy: "+err.Error()
		return r
	}
	list, ok, err := LoadPopularNames(ctx, c.Store, typ)
	if err != nil {
		r.Action, r.Reason = ActionWarn, err.Error()
		return r
	}
	if !ok {
		r.Action, r.Reason = ActionNotEvaluated, "no popular-name list for "+typ
		return r
	}
	if compared == "" {
		r.Action, r.Reason = ActionNotEvaluated, "not run: "+name+" names no upstream URL with an {owner}/{repo} path to compare"
		return r
	}
	subject := name
	if compared != SimilarityName(typ, name) {
		subject = name + " (" + compared + ")"
	}
	if list.Contains(compared) {
		r.Reason = subject + " is itself on the popular " + typ + " list (" + list.Label() + ")"
		return r
	}
	popular, distance, near := list.Near(compared)
	if !near {
		r.Reason = fmt.Sprintf("no popular %s name %s (%s)", typ, NearReach(typ), list.Label())
		return r
	}
	hit := fmt.Sprintf("%s is distance %d from the popular %s name %s (%s)", subject, distance, typ, popular, list.Label())
	r.Details = map[string]any{"nearest": popular, "distance": distance}

	exempt, err := c.exemption(ctx, typ, name)
	if err != nil {
		r.Action, r.Reason = ActionWarn, hit+"; exemptions could not be read: "+err.Error()
		return r
	}
	if exempt != "" {
		r.Reason = "exempt, " + exempt + ": " + hit
		return r
	}
	switch action {
	case ActionBlock:
		r.Action = ActionBlock
	case ActionIgnore:
		r.Action = ActionIgnore
	default:
		r.Action = ActionWarn
	}
	r.Reason = hit
	return r
}

// exemption says why a near name is exempt, or "" when it is not. An exact
// allow-list rule is an operator having named this package on purpose; so is
// a per-name exemption, which records who and why and leaves the admission
// mode alone; the baseline is a name already in use when the check arrived,
// which refusing now would break rather than protect.
func (c *NameSimilarityChecker) exemption(ctx context.Context, typ, name string) (string, error) {
	rules, err := c.Store.GetPoliciesByType(ctx, typ)
	if err != nil {
		return "", err
	}
	for _, rule := range rules {
		if ExactRule(typ, rule.Pattern) && NormalizeName(typ, rule.Pattern) == NormalizeName(typ, name) {
			return "allow-listed by an exact rule", nil
		}
	}
	e, err := c.Store.GetSimilarityExemption(ctx, typ, NormalizeName(typ, name))
	switch {
	case err == nil:
		return fmt.Sprintf("exempted by %s on %s (%q)", e.Actor, e.CreatedAt.UTC().Format("2006-01-02"), e.Reason), nil
	case !errors.Is(err, audit.ErrSimilarityExemptionNotFound):
		return "", err
	}
	baseline, err := c.Store.NameBaseline(ctx)
	if err != nil {
		return "", err
	}
	if !baseline.Taken {
		return "", nil
	}
	in, err := c.Store.InNameBaseline(ctx, typ, NormalizeName(typ, manifest.SafeName(name)))
	if err != nil {
		return "", err
	}
	if in {
		return "in use (in the manifest store or admitted) when the name baseline was taken on " + baseline.TakenAt.UTC().Format("2006-01-02"), nil
	}
	return "", nil
}

// NearPopularName runs the check's comparison alone, for `bodega policy add`:
// the popular name an exact rule for name would sit near
// (PopularNames.Near), and the distance. ok is false when there is none.
func NearPopularName(ctx context.Context, store SimilarityStore, typ, name string) (popular string, distance int, ok bool, err error) {
	if !slices.Contains(SimilarityEcosystems(), typ) || !ExactRule(typ, name) {
		return "", 0, false, nil
	}
	list, has, err := LoadPopularNames(ctx, store, typ)
	if err != nil || !has {
		return "", 0, false, err
	}
	popular, distance, ok = list.Near(SimilarityName(typ, name))
	return popular, distance, ok, nil
}

// NearPopularError refuses an exact rule for a name near a popular one
// (PopularNames.Near). The rule would exempt the name from
// the check that exists to catch it, so a caller with no prompt to answer
// lifts the refusal by repeating the popular name, which shows it read this
// refusal for this name rather than setting a flag once for every name.
type NearPopularError struct {
	Type     string
	Pattern  string
	Popular  string
	Distance int
}

func (e *NearPopularError) Error() string {
	return fmt.Sprintf("%s %q is distance %d from the popular package %q, and an exact rule exempts it from the name similarity check. "+
		"To add it anyway, repeat the popular name: confirm_near_popular=%q in an API request, or --confirm-near-popular %s on bodega queue approve",
		e.Type, e.Pattern, e.Distance, e.Popular, e.Popular, e.Popular)
}

// NearPopularCheck is what ConfirmNearPopular found for a rule it let
// through: a near-popular name the caller confirmed, a comparison that could
// not run, or neither.
type NearPopularCheck struct {
	Popular  string
	Distance int
	Failed   bool
}

// AuditDetails is the suffix a rule's create event carries, the same keys on
// every path that writes one.
func (c NearPopularCheck) AuditDetails() string {
	switch {
	case c.Failed:
		return " near_popular_check=failed"
	case c.Popular != "":
		return fmt.Sprintf(" near_popular=%s distance=%d confirmed=yes", c.Popular, c.Distance)
	}
	return ""
}

// ConfirmNearPopular decides whether an exact rule for pattern may be written
// given the caller's confirmation. It returns a *NearPopularError when the
// pattern is near a popular name and confirm does not name that package under
// NormalizeName. When the popular list cannot be read it returns the read
// error with Failed set, and the write goes ahead: refusing every rule while
// the list is unreadable would stop allow-list maintenance over a check that
// only protects one kind of rule.
func ConfirmNearPopular(ctx context.Context, store SimilarityStore, typ, pattern, confirm string) (NearPopularCheck, error) {
	popular, distance, near, err := NearPopularName(ctx, store, typ, pattern)
	if err != nil {
		return NearPopularCheck{Failed: true}, err
	}
	if !near {
		return NearPopularCheck{}, nil
	}
	if strings.TrimSpace(confirm) == "" || NormalizeName(typ, confirm) != NormalizeName(typ, popular) {
		return NearPopularCheck{}, &NearPopularError{Type: typ, Pattern: pattern, Popular: popular, Distance: distance}
	}
	return NearPopularCheck{Popular: popular, Distance: distance}, nil
}
