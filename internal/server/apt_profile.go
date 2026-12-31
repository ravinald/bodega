package server

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"path"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/ulikunitz/xz"

	"github.com/ravinald/bodega/internal/aptsources"
	"github.com/ravinald/bodega/internal/audit"
	"github.com/ravinald/bodega/internal/config"
	"github.com/ravinald/bodega/internal/deb822"
	"github.com/ravinald/bodega/internal/entitle"
	"github.com/ravinald/bodega/internal/manifest"
)

// ---- apt under a profile ---------------------------------------------------
//
// For the seven other types the request predicate is the control and the index
// filter is what makes a refusal legible. apt inverts that, and the inversion
// is the whole reason this file exists.
//
// apt clients decide what to request by reading a Packages index. A client
// refused at the pool has already resolved a transaction, so the 403 arrives
// mid-run: apt aborts the whole thing, and every security update in the same
// invocation is abandoned with it. The same package absent from the index
// instead produces "The following packages have been kept back", and the rest
// of the upgrade proceeds. Same policy, same verdict, opposite outcome, and
// the second one fails quietly in a cron log — so for apt the index filter is
// the enforcement and aptPoolGate is the backstop for a client that composed a
// URL without reading an index.
//
// Filtering Packages forces a matching Release, and Release is signed. Signing
// per profile on render would put a key operation on the hottest cached path
// and make InRelease uncacheable across hosts, so every filtered document is
// generated and signed once per rebuild, like any other generated suite.
//
// Where it is served from depends on what there was to filter. A profile
// naming a mirrored base gets a codename of its own, derived from that base
// and installed by `bodega doctor --write-apt-sources`. A suite bodega builds
// from its own catalog derives from nothing and has no second name to take, so
// the profile's view is served under the suite's own — the one dists/ route
// that answers two hosts differently, which aptIndex picks and no-store keeps
// out of a shared cache. Without that view a bound host read the whole catalog
// off a suite its profile entitled none of (B59).
//
// The boundary then lives in the client's sources.list, which the host can
// edit. It scopes what a correctly configured host is told exists; it
// authorizes nothing on its own. docs/threat-model.md states that limit and
// the one below it: bodega re-signs an upstream index it fetched over TLS and
// did not verify against the distro keyring, so a filtered codename's chain of
// trust ends at the archive's certificate rather than at its signing key.

const (
	// aptProfileFetchTimeout bounds one upstream index fetch. A rebuild walks
	// (profile x architecture) and runs on a timer nothing waits on, so a slow
	// archive must cost a bounded amount rather than hold the rebuild until
	// aptRebuildTimeout fires and takes every suite's regeneration with it.
	aptProfileFetchTimeout = 2 * time.Minute
)

// aptProfileSuite is one profile's filtered codename: which upstream suite it
// derives from, what it is served as, and the predicate that decides its
// contents.
//
// base is the suite this codename reads, which for a pocket is the pocket and
// not the base the profile names; scope is always the latter. They differ for
// the pockets alone, which is how a caller tells the two apart.
type aptProfileSuite struct {
	profile  string
	scope    string
	base     string
	codename string
	// key is the codename as the snapshot holds it, config.AptSuiteKey of
	// the base's archive and codename: two archives may each serve a
	// filtered codename of one spelling under their own root.
	key    string
	permit *entitle.Profile
	index  *aptSuiteIndex
	// hidden is every mirrored version an operator hid in the base's
	// archive, which a filtered codename drops whatever its profile permits.
	hidden aptMirrorHides
}

// pocket reports whether this codename filters a pocket of the profile's base
// rather than the base itself.
func (ps aptProfileSuite) pocket() bool { return ps.base != ps.scope }

// logAttrs names the profile and the suite read, with the pocket broken out so
// a log line about noble-security-web reads as a pocket of noble and not as a
// base somebody configured.
func (ps aptProfileSuite) logAttrs() []any {
	attrs := []any{"profile", ps.profile, "base", ps.scope}
	if ps.pocket() {
		attrs = append(attrs, "pocket", ps.base)
	}
	return attrs
}

// aptProfileView is one profile that governs apt and the predicate every index
// served to its hosts is filtered through.
//
// Every profile stating an apt rule produces one, whether or not it names a
// base. The base decides only whether a filtered codename can be derived from
// an upstream suite; the view decides what bodega's own generated suites carry
// for that profile's hosts, and whether the pool answers them.
type aptProfileView struct {
	profile string
	permit  *entitle.Profile
}

// aptProfileViews resolves every profile that governs apt, in the order the
// profile table lists them.
//
// Read from the profile tables directly rather than from the binding set,
// because a view exists whether or not a host is bound to it yet: an operator
// writes the profile, reads the sources line off `bodega doctor`, and binds
// the host afterwards. Requiring the binding first would mean the index the
// host is about to read is generated for the first time during exactly the
// step that installs it.
func (s *Server) aptProfileViews(ctx context.Context) []aptProfileView {
	if s.auditDB == nil {
		return nil
	}
	profiles, err := s.auditDB.ListProfiles(ctx)
	if err != nil {
		s.logger.Error("could not read the profiles, so no apt index was filtered at this rebuild", "error", err)
		return nil
	}
	var out []aptProfileView
	for _, prof := range profiles {
		d, err := s.auditDB.GetProfile(ctx, prof.Name)
		if err != nil {
			s.logger.Error("could not read a profile to filter its apt index", "profile", prof.Name, "error", err)
			continue
		}
		p := entitle.New(d)
		if !p.Governs(manifest.TypeApt) {
			continue
		}
		out = append(out, aptProfileView{profile: prof.Name, permit: p})
	}
	return out
}

// aptProfileSuites resolves every profile that scopes apt onto an upstream
// base into the codenames this server can generate, dropping the ones it
// cannot with the reason.
//
// One codename per suite the host reads: the base, and each of its pockets
// this server mirrors, as <pocket>-<profile>. A stock Ubuntu host runs packages
// from -updates and -security, so a profile served the base alone cannot
// install a -dev package whose runtime half is newer than the release, and
// stops receiving security fixes. Filtering the union of base and pockets into
// one codename was the other road, and it loses which pocket a version came
// from: the Release would describe no upstream suite, and apt's pinning by
// suite stops meaning anything on the host.
//
// A profile absent from this list is not a profile bodega stopped filtering:
// it derives no codename, and its hosts read a filtered view of the generated
// suites instead. Only a profile that named a base and lost it is a withdrawal,
// and each one is logged where it happens.
func (s *Server) aptProfileSuites(views []aptProfileView) []aptProfileSuite {
	var out []aptProfileSuite
	for _, v := range views {
		base, refused := v.permit.AptScope()
		if refused != "" {
			s.logger.Error("a profile names an apt base and has no filtered codename, because the filtered index would be the upstream document verbatim under bodega's signature; set the apt rule to membership closed with expansion block, or drop the base",
				"profile", v.profile, "reason", refused)
			continue
		}
		if base == "" {
			continue
		}
		if !s.cfg.MirrorsAptCodename(base) {
			s.logger.Error("a profile names an apt base no upstream archive serves, so it has no filtered codename; add the base to apt_upstreams or move the profile onto one that is there",
				"profile", v.profile, "base", base,
				"mirrored", strings.Join(s.cfg.MirroredAptCodenames(), " "))
			continue
		}
		for _, suite := range append([]string{base}, s.aptMirroredPockets(base)...) {
			codename := config.ProfileAptCodename(suite, v.profile)
			if err := s.cfg.ValidateProfileAptCodename(codename, suite, v.profile); err != nil {
				s.logger.Error("a profile's filtered apt codename cannot be served", "error", err)
				continue
			}
			out = append(out, aptProfileSuite{profile: v.profile, scope: base, base: suite, codename: codename,
				key: config.AptSuiteKey(s.cfg.AptArchiveOf(suite), codename), permit: v.permit})
		}
	}
	return s.dropCollidingCodenames(out)
}

// dropCollidingCodenames removes every profile whose derived codename another
// profile also derives, and names the group that lost.
//
// Neither is served rather than the last one written winning. ProfileAptCodename
// joins base and profile with a hyphen and both halves carry hyphens of their
// own, so "security-web" over noble and "web" over noble-security both derive
// noble-security-web on ordinary Ubuntu naming. Serving one of them hands the
// other profile's hosts an index filtered for a set they are not in: they are
// offered a package, request it, and aptPoolGate refuses them mid-transaction,
// which is the outcome this file exists to prevent. Dropping both instead
// fails `apt update` on both, and the log names the rename that fixes it.
//
// A pocket's codename collides the same way and is dropped by the same rule:
// "web" over noble derives noble-security-web from noble-security, which is
// the base codename of "security-web" over noble. The pocket is named in the
// log as the suite it derives from, so the pair reads as the overlap it is.
//
// ValidateProfileAptCodename cannot catch this. It is handed one profile and
// checks it against the config, and the profile it collides with is in neither.
//
// A collision is one codename under one archive root. The same codename
// derived over bases in two archives is two URLs over two pools, and both
// are served.
func (s *Server) dropCollidingCodenames(suites []aptProfileSuite) []aptProfileSuite {
	claims := map[string][]aptProfileSuite{}
	for _, ps := range suites {
		claims[ps.key] = append(claims[ps.key], ps)
	}
	out := make([]aptProfileSuite, 0, len(suites))
	for _, ps := range suites {
		group := claims[ps.key]
		if len(group) == 1 {
			out = append(out, ps)
			continue
		}
		if group[0].profile != ps.profile {
			continue
		}
		pairs := make([]string, 0, len(group))
		for _, g := range group {
			pairs = append(pairs, g.profile+" over "+g.base)
		}
		s.logger.Error("two profiles derive one filtered apt codename, so neither is served and both hosts' apt update fails; rename a profile, or move one onto a base whose name does not overlap the other's",
			"codename", ps.key, "profiles", strings.Join(pairs, ", "))
	}
	return out
}

// aptProfileIndexes generates and signs one filtered dists/ tree per profile
// that scopes apt, for the snapshot under construction.
//
// One fetch per (suite, architecture) serves every profile over that suite. Two
// profiles filtering noble read one upstream Packages between them, which is
// the difference between a linear cost in profiles and a linear cost in bases.
// A pocket is a suite like any other here, so a read that fails withdraws that
// pocket's codename alone, and planApt refuses the host naming the pocket.
func (s *Server) aptProfileIndexes(ctx context.Context, views []aptProfileView, hidden aptHidesByArchive, date, validUntil time.Time) (served []aptProfileSuite) {
	suites := s.aptProfileSuites(views)
	if len(suites) == 0 {
		return nil
	}
	releases := map[string]map[string]string{}
	cache := map[string]aptIndexRead{}
	out := make([]aptProfileSuite, 0, len(suites))
	for _, ps := range suites {
		ps.hidden = hidden.in(s.cfg.AptArchiveOf(ps.base))
		release, ok := releases[ps.base]
		if !ok {
			var err error
			if release, err = s.aptUpstreamRelease(ctx, ps.base); err != nil {
				s.logger.Error("could not read the upstream Release for a profile's apt base, so its filtered codename is not regenerated at this rebuild",
					append(ps.logAttrs(), "error", err)...)
				continue
			}
			releases[ps.base] = release
		}
		layout, err := s.aptUpstreamComponents(ps.base, release)
		if err != nil {
			s.logger.Error("could not tell which components and architectures a profile's apt base publishes, so its filtered codename is not regenerated at this rebuild",
				append(ps.logAttrs(), "error", err)...)
			continue
		}
		components, packages, err := s.aptFilteredPackages(ctx, ps, layout, release, cache)
		if err != nil {
			s.logger.Error("a profile's filtered apt codename is not regenerated at this rebuild, so it stops being served until the read succeeds",
				append(ps.logAttrs(), "codename", ps.codename, "error", err)...)
			continue
		}
		ps.index = s.aptIndexFrom(ps.codename, components, packages, date, validUntil)
		out = append(out, ps)
	}
	return out
}

// aptIndexRead is one (base, component, architecture) upstream read, shared across every
// profile deriving from that base: the decompressed index, or the fact that
// this archive publishes no such architecture. The second is cached for the
// same reason as the first — without it, a base two profiles derive from
// spends one 404 per profile per rebuild on every architecture it does not
// carry.
type aptIndexRead struct {
	body []byte
	// notPublished is set when the fetch 404d, which is the archive saying it
	// does not carry that architecture rather than that its index is wrong.
	notPublished bool
	// confirmed is the latest upstream read vouching for body: the read that
	// fetched it, or a later Release read from upstream publishing its digest.
	// A cached copy keeps it, so replaying the cache is never a newer
	// observation.
	confirmed time.Time
}

// aptFilteredPackages filters one profile's view of every component and
// architecture its base publishes, dropping the ones the archive does not
// carry and failing the whole codename when one it does carry cannot be read
// or parsed. It returns the components that kept at least one architecture,
// in the order layout lists them, and their bodies keyed component then arch.
//
// A filter that keeps nothing fails the same way, when the profile lists apt
// packages at all and the suite is the base. The count is per architecture
// across every component, because a profile listing nginx alone keeps nothing
// from main on Ubuntu and that is its baseline, not a misspelling. A pocket is
// exempt: -backports carrying none of a baseline is the ordinary case, and
// withdrawing its codename for that would refuse every host the profile
// binds. Closed with nothing listed permits nothing deliberately and serves an
// empty index; closed with entries none of which match a paragraph is a
// misspelled source or an unsatisfiable pin, and the served result is
// identical — a signed empty Packages, every package on the host kept back,
// and one Info line carrying the counts.
//
// A 404 is a different class from every other failure and has to stay apart
// from it, because Ubuntu guarantees one. archive.ubuntu.com publishes a
// single Release per suite naming all seven architectures and a SHA256 for
// each, and then serves amd64 and i386 alone: the other five live on
// ports.ubuntu.com, and nothing in the Release records the split. Failing the
// codename on the first 404 means the canonical upstream — the one
// defaultConfigContent and docs/usage.md both print — filters amd64 correctly
// and serves it to nobody. The architecture is dropped instead, and
// aptIndexFrom builds Architectures: from what survived, so an arm64 host
// reading that archive is told the suite holds nothing for it, which is true
// of that archive.
//
// Everything else is all or nothing per codename: a digest mismatch, a
// decompression failure, a parse break, any non-404 status. A Release naming
// three architectures with two filtered bodies behind it is a signed document
// telling an amd64 host the suite holds nothing for it, and apt reports that
// as a suite that does not support the architecture — a bodega failure worded
// as an archive fact. Withdrawing the codename instead fails `apt update` on
// the line the operator installed, which names the instance that stopped
// answering. Withdrawing it when no architecture survives at all is the same
// rule: an empty Release is a suite with no architectures, which apt reads the
// same way.
func (s *Server) aptFilteredPackages(ctx context.Context, ps aptProfileSuite, layout []aptUpstreamComponent, release map[string]string, cache map[string]aptIndexRead) ([]string, map[string]map[string][]byte, error) {
	out := make(map[string]map[string][]byte, len(layout))
	var components []string
	kept, dropped := map[string]int{}, map[string]int{}
	for _, comp := range layout {
		for _, arch := range comp.arches {
			read, err := s.aptUpstreamRead(ctx, ps.base, comp, arch, release, cache)
			if err != nil {
				return nil, nil, err
			}
			if read.notPublished {
				continue
			}
			filtered, k, d, err := filterAptParagraphs(read.body, func(fields map[string]string) bool {
				return ps.hidden.permits(fields) && aptProfilePermits(ps.permit, fields)
			})
			if err != nil {
				return nil, nil, fmt.Errorf("filter the upstream Packages for %s/%s/%s: %w", ps.base, comp.name, arch, err)
			}
			kept[arch] += k
			dropped[arch] += d
			s.logger.Info("filtered an upstream apt index for a profile",
				"profile", ps.profile, "codename", ps.codename, "component", comp.name, "arch", arch,
				"kept", k, "dropped", d)
			if out[comp.name] == nil {
				out[comp.name] = map[string][]byte{}
				components = append(components, comp.name)
			}
			out[comp.name][arch] = filtered
		}
	}
	if len(out) == 0 {
		return nil, nil, fmt.Errorf("%s publishes none of the architectures its Release names in any component bodega mirrors; the filtered Release would name no architecture at all, which apt reads as a suite that does not support the host",
			ps.base)
	}
	if !ps.pocket() && ps.permit.Lists(manifest.TypeApt) {
		for _, arch := range slices.Sorted(maps.Keys(kept)) {
			if kept[arch] == 0 {
				return nil, nil, fmt.Errorf("the filter kept none of the %d paragraphs %s publishes for %s across %s, and the profile lists apt packages: a name that matches no source in this base, or a pin no paragraph carries. Serving it would sign an empty Packages and report every package on the host as kept back",
					dropped[arch], ps.base, arch, strings.Join(components, " "))
			}
		}
	}
	return components, out, nil
}

// aptUpstreamRead reads one (base, component, architecture) Packages through
// cache, recording a 404 as an architecture the archive does not carry rather
// than as a failure, for the reason aptFilteredPackages gives.
func (s *Server) aptUpstreamRead(ctx context.Context, base string, comp aptUpstreamComponent, arch string, release map[string]string, cache map[string]aptIndexRead) (aptIndexRead, error) {
	component := comp.name
	key := base + "/" + component + "/" + arch
	if read, ok := cache[key]; ok {
		return read, nil
	}
	body, confirmed, err := s.aptUpstreamPackages(ctx, base, comp.index[arch], arch, release)
	var read aptIndexRead
	switch {
	case errors.Is(err, errUpstreamNotFound):
		read = aptIndexRead{notPublished: true}
		s.logger.Info("an apt base declares an architecture this archive does not serve, so filtered codenames over it carry the rest; the arch is served from another host (ports.ubuntu.com for Ubuntu's non-x86 ports) and reaching it needs its own apt_upstreams entry",
			"base", base, "component", component, "arch", arch)
	case err != nil:
		return aptIndexRead{}, fmt.Errorf("read the upstream Packages for %s/%s/%s: %w", base, component, arch, err)
	default:
		read = aptIndexRead{body: body, confirmed: confirmed}
	}
	cache[key] = read
	return read, nil
}

// filterAptPackages copies through the paragraphs a profile permits and drops
// the rest, returning the filtered index and the two counts.
//
// Membership is evaluated on the source package, not the binary. Ubuntu
// renames, splits and transitions binary packages within one stable source as
// ordinary maintenance — libfoo1 becomes libfoo1t64, a source ships a new -dev
// — and a set closed on binary names fires on every one of those until an
// operator sets the type to ignore, which is a control switched off by the
// noise it makes rather than by a decision.
//
// The kept paragraphs are the upstream's own bytes. deb822.ParseSingle answers
// with a map, so re-serializing from it would be a second grammar to get
// wrong, and it would get it wrong the way a re-serializer does: an index that
// still parses, carrying a Description that lost its continuation prefix.
// Filename is upstream's too and needs no rewrite, because it is relative to
// the archive root and bodega serves the pool at the same offset — which is
// also what keeps one pool object answering every profile.
//
// A paragraph that does not parse fails the whole filter. ParseStreamRaw stops
// where it could not read, so what the buffer holds at that point is every
// paragraph up to the break and none of the unbounded tail after it: a break
// at stanza 10 of 60,000 leaves a document the rest of this file would sign,
// serve, and log as kept=9 dropped=1, which is indistinguishable from a
// correct filter of a ten-stanza index. Every package past the break is then
// reported to the fleet as kept back, with one Info line as the only trace.
// docs/design.md names silent partial service as the reason not-signing lost;
// this is the same failure reached from the other side.
//
// The name is the source's and the version is the paragraph's own. They are
// different halves on purpose, because the version has to be the one the pool
// compares: aptPoolGate reads it off the .deb filename and has no index in
// hand, so a filter judging the source version would offer a binNMU's binary
// and let the backstop refuse it mid-transaction — the outcome the header
// above calls worse than no control. What that costs is stated where an
// operator meets it: an exact pin on a source that binNMU'd one of its
// binaries permits the binaries at that version and drops the rebuilt one, so
// apt reports the pair as kept back rather than installing half of it, and
// `bodega profile check` names the dropped binary at the write. A pin on the
// source version proper needs a capture recording ${source:Version}, which no
// catalog holds today.
func filterAptPackages(index []byte, p *entitle.Profile) (out []byte, kept, dropped int, err error) {
	return filterAptParagraphs(index, func(fields map[string]string) bool { return aptProfilePermits(p, fields) })
}

// aptProfilePermits is the profile half of the filter: the paragraph's source
// package, at the paragraph's own version.
func aptProfilePermits(p *entitle.Profile, fields map[string]string) bool {
	source := deb822.SourceName(fields)
	return source != "" && p.Permits(manifest.TypeApt, source, fields["Version"]).Permitted
}

// filterAptParagraphs copies through the paragraphs keep accepts, as upstream's
// own bytes, and fails the whole index on one that does not parse, for the
// reasons filterAptPackages gives.
func filterAptParagraphs(index []byte, keep func(fields map[string]string) bool) (out []byte, kept, dropped int, err error) {
	var buf bytes.Buffer
	if kept, dropped, err = filterAptParagraphsTo(&buf, index, keep); err != nil {
		return nil, kept, dropped, err
	}
	// The buffer grew by doubling, so its slice can hold up to twice what it
	// wrote. The caller keeps the result for as long as it serves it.
	return bytes.Clone(buf.Bytes()), kept, dropped, nil
}

// filterAptParagraphsTo is filterAptParagraphs writing to w as it goes.
func filterAptParagraphsTo(w io.Writer, index []byte, keep func(fields map[string]string) bool) (kept, dropped int, err error) {
	var writeErr error
	err = deb822.ParseStreamRaw(bytes.NewReader(index), func(raw []byte, fields map[string]string) error {
		if !keep(fields) {
			dropped++
			return nil
		}
		kept++
		if _, writeErr = w.Write(raw); writeErr == nil {
			_, writeErr = w.Write([]byte{'\n'})
		}
		return writeErr
	})
	if writeErr != nil {
		return kept, dropped, fmt.Errorf("write the filtered index: %w", writeErr)
	}
	if err != nil {
		return kept, dropped, fmt.Errorf("paragraph %d does not parse, and everything after it would be missing from an index bodega signs: %w",
			kept+dropped+1, err)
	}
	return kept, dropped, nil
}

// aptUpstreamComponent is one component a filtered codename carries, the
// architectures its base publishes a Packages digest for under it, and which
// compression of each architecture's index that digest is for.
type aptUpstreamComponent struct {
	name   string
	arches []string
	index  map[string]string // arch -> Release-relative path of the Packages to fetch
}

// aptPackagesCompressions is the order an index is chosen in when a Release
// digests more than one. Plain comes last because Debian's Release digests an
// uncompressed Packages its archive does not serve: bookworm-updates lists one
// beside the .xz, and fetching it 404s.
var aptPackagesCompressions = []string{".gz", ".xz", ""}

// aptPackagesIndex returns the Release-relative path of the Packages index to
// fetch for one component and architecture, or "" when the Release digests
// none of its compressions.
func aptPackagesIndex(published map[string]string, component, arch string) string {
	for _, ext := range aptPackagesCompressions {
		if idx := aptPackagesPath(component, arch) + ext; published[idx] != "" {
			return idx
		}
	}
	return ""
}

// aptUpstreamComponents reads the base codename's Release and returns, in the
// Release's own order, every component it declares that bodega mirrors for
// that codename, each with the architectures it both names and publishes a
// digest for.
//
// Mirrored means what MirroredComponentList resolves: the apt_upstreams
// components, or Ubuntu's four when none are configured. That is the line a
// host reading the unfiltered codename installs, so a filtered codename
// carrying less would drop packages the same host could install a moment
// before its profile named a base; on stock Ubuntu that is everything in
// universe. The Release narrows it from the other side, because a component
// the archive does not declare has no Packages to fetch.
//
// debian-security declares its components as updates/main and so on while its
// SHA256 paths and served tree use bare main/..., and apt strips the prefix
// the same way, so a component is matched, fetched and republished under the
// bare name.
//
// The SHA256 block is the second half because an index with no digest beside
// it is one bodega would sign without having checked it against anything, and
// the digest is the only thing standing between a mirror mid-sync and a signed
// Release describing stanzas the pool no longer has.
//
// It is not a list of what the archive serves, and nothing in a Release is.
// Ubuntu's names seven architectures and publishes a digest for all seven
// while archive.ubuntu.com carries two, so the answer here is an upper bound
// and aptFilteredPackages drops what 404s out of it.
func (s *Server) aptUpstreamComponents(base string, release map[string]string) ([]aptUpstreamComponent, error) {
	declared := strings.Fields(release["Architectures"])
	if len(declared) == 0 {
		return nil, fmt.Errorf("the Release for %q names no Architectures", base)
	}
	mirrored := aptsources.MirroredComponentList(s.cfg.AptComponentsFor(base))
	upstream := strings.Fields(release["Components"])
	if len(upstream) == 0 {
		upstream = mirrored
	}
	want := make(map[string]bool, len(mirrored))
	for _, c := range mirrored {
		want[c] = true
	}
	published := aptReleaseDigests(release)
	var out []aptUpstreamComponent
	var unmirrored []string
	seen := map[string]bool{}
	for _, comp := range upstream {
		comp = strings.TrimPrefix(comp, "updates/")
		if seen[comp] {
			continue
		}
		seen[comp] = true
		if !want[comp] {
			unmirrored = append(unmirrored, comp)
			continue
		}
		var arches []string
		index := map[string]string{}
		for _, arch := range declared {
			if idx := aptPackagesIndex(published, comp, arch); idx != "" {
				arches = append(arches, arch)
				index[arch] = idx
			}
		}
		if len(arches) > 0 {
			sort.Strings(arches)
			out = append(out, aptUpstreamComponent{name: comp, arches: arches, index: index})
		}
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("the Release for %q publishes no <component>/binary-*/Packages{.gz,.xz,} for any component bodega mirrors (%s) and architecture it names (%s)",
			base, strings.Join(mirrored, " "), strings.Join(declared, " "))
	}
	if len(unmirrored) > 0 {
		s.logger.Info("an apt base declares components its apt_upstreams entry does not list, so filtered codenames over it leave them out; add them to the entry's components to serve them",
			"base", base, "unmirrored", strings.Join(unmirrored, " "))
	}
	return out, nil
}

// aptUpstreamRelease fetches and parses the Release for a mirrored codename.
//
// Release rather than InRelease: bodega has no distro keyring to check a
// signature against, so the clearsigned form would only add a wrapper to
// strip. What the document is used for is the digest list — see
// aptUpstreamPackages — and docs/threat-model.md states what that does and
// does not buy.
func (s *Server) aptUpstreamRelease(ctx context.Context, base string) (map[string]string, error) {
	release, _, err := s.aptUpstreamReleaseConfirmed(ctx, base)
	return release, err
}

// aptUpstreamReleaseConfirmed is aptUpstreamRelease with when upstream
// confirmed the bytes it parsed. Both come from one read of the cache or the
// archive: another fetch can replace the cached Release at any moment, and a
// second lookup would pair this digest list with that Release's time.
func (s *Server) aptUpstreamReleaseConfirmed(ctx context.Context, base string) (map[string]string, time.Time, error) {
	doc, ok := s.aptUpstreamCachedDoc(base + "/Release")
	if ok {
		s.observeAptMirrorDists(ctx, base, "Release", doc.body)
	} else {
		var err error
		if doc, err = s.aptUpstreamFetchRemote(ctx, base, "Release"); err != nil {
			return nil, time.Time{}, err
		}
	}
	release, err := deb822.ParseSingle(doc.body)
	if err != nil {
		return nil, time.Time{}, err
	}
	return release, doc.confirmed, nil
}

// aptUpstreamPackages fetches one architecture's Packages index at rest, the
// compression aptUpstreamComponents chose, and returns it decompressed, after checking it against the digest the Release
// published for it.
//
// The digest check is not a signature and does not pretend to be one. It
// catches the failure a mirror produces on its own: a Packages body from one
// sync beside a Release from the next, which would have bodega sign an index
// whose stanzas name .deb digests the pool no longer has.
//
// A cached body is used only when its digest is the one release publishes. The
// cache keys a document by path, so it can hold a Packages from another sync
// than the Release in hand; that one is read from upstream again rather than
// failed. A body fetched from upstream that still disagrees evicts the cached
// Release, so the next read takes the digest list upstream serves now instead
// of failing against a stale one until metadata_ttl runs out.
//
// The time returned is when upstream last confirmed the body, not when it was
// read: a Release read after a client was served another Packages for the
// same path, publishing this body's digest, is the newer evidence, and the
// pool index has to weigh it as such.
func (s *Server) aptUpstreamPackages(ctx context.Context, base, rest, arch string, release map[string]string) ([]byte, time.Time, error) {
	doc, err := s.aptUpstreamPackagesDoc(ctx, base, rest, arch, release)
	if err != nil {
		return nil, time.Time{}, err
	}
	out, err := aptDecompressIndex(base, rest, doc.body)
	return out, doc.confirmed, err
}

// aptUpstreamPackagesDoc is aptUpstreamPackages before decompression: the
// body at rest, read from the cache or upstream, once its SHA256 is the one
// release publishes.
func (s *Server) aptUpstreamPackagesDoc(ctx context.Context, base, rest, arch string, release map[string]string) (aptUpstreamDoc, error) {
	want := aptReleaseDigests(release)[rest]
	key := base + "/" + rest
	doc, ok := s.aptUpstreamCachedDoc(key)
	if ok {
		s.observeAptMirrorDists(ctx, base, rest, doc.body)
	}
	if !ok || (want != "" && doc.sha256 != want) {
		var err error
		if doc, err = s.aptUpstreamFetchRemote(ctx, base, rest); err != nil {
			return aptUpstreamDoc{}, err
		}
	}
	if want != "" && doc.sha256 != want {
		s.aptUpstreamIdx.Delete(base + "/Release")
		return aptUpstreamDoc{}, fmt.Errorf("the %s served for %s/%s does not match the SHA256 its own Release publishes: the archive's index and its digest list are from different syncs, and signing it would vouch for stanzas naming artifacts the pool no longer has",
			rest, base, arch)
	}
	return doc, nil
}

// aptDecompressIndex decompresses one Packages file of base by the
// compression its Release-relative path rest names.
func aptDecompressIndex(base, rest string, body []byte) ([]byte, error) {
	r, err := aptDecompressStream(base, rest, body)
	if err != nil {
		return nil, err
	}
	out, err := io.ReadAll(r)
	if err != nil {
		return nil, err
	}
	return out, nil
}

// aptDecompressStream is aptDecompressIndex as a reader, so a caller that
// parses the index never holds it decompressed whole. A Packages file runs
// ten times its compressed size, and an Ubuntu main/binary-amd64 is tens of
// megabytes before it is parsed.
func aptDecompressStream(base, rest string, body []byte) (*aptIndexReader, error) {
	var r io.Reader = bytes.NewReader(body)
	switch {
	case strings.HasSuffix(rest, ".gz"):
		gz, err := gzip.NewReader(r)
		if err != nil {
			return nil, fmt.Errorf("decompress %s for %s: %w", rest, base, err)
		}
		r = gz
	case strings.HasSuffix(rest, ".xz"):
		xr, err := xz.NewReader(r)
		if err != nil {
			return nil, fmt.Errorf("decompress %s for %s: %w", rest, base, err)
		}
		r = xr
	}
	return &aptIndexReader{r: r, base: base, rest: rest}, nil
}

// aptIndexReader bounds a decompressing reader at maxUpstreamBody and keeps
// the first error it returned, so a caller handing it to a parser can tell a
// body that failed to decompress, or ran past the bound, from paragraphs that
// failed to parse: the parser reports both as its own error.
type aptIndexReader struct {
	r          io.Reader
	base, rest string
	n          int64
	err        error
}

func (a *aptIndexReader) Read(p []byte) (int, error) {
	if a.err != nil {
		return 0, a.err
	}
	n, err := a.r.Read(p)
	a.n += int64(n)
	if a.n > maxUpstreamBody {
		a.err = fmt.Errorf("%s for %s decompresses past bodega's %d-byte buffer", a.rest, a.base, maxUpstreamBody)
		return 0, a.err
	}
	if err != nil && !errors.Is(err, io.EOF) {
		a.err = fmt.Errorf("decompress %s for %s: %w", a.rest, a.base, err)
		return n, a.err
	}
	return n, err
}

// drain reads what a parser left unread and returns the reader's error. A
// parser stops at its first bad paragraph, and the bytes past it still decide
// whether the body decompressed within maxUpstreamBody: a body that did not
// is refused whole, whatever parsed before the break.
func (a *aptIndexReader) drain() error {
	if a.err == nil {
		_, _ = io.Copy(io.Discard, a)
	}
	return a.err
}

// aptUpstreamFetch reads one path under a mirrored codename's dists/ tree from
// the first archive configured for it, allow-list first.
//
// The first archive alone, matching handleAptMirrorDists: several archives can
// serve one codename and each publishes its own Release, so reading the digest
// list from one and the Packages from another is the hash mismatch the
// disjoint-namespace rule exists to prevent.
//
// The allow-list is checked before the request rather than after, for the
// reason aptResolvePoolUpstream states: a fetch that asks first and checks the
// answer later has already made the request the rule forbids. Nothing is
// recorded as discovery here — this is bodega reading its own index on a
// timer, not a host reaching for a package.
//
// Every complete body is handed to observeAptMirrorDists before it is
// returned, from the cache or the archive. The pool index, the profile
// rebuild and the hide filter have no other way to these bytes, so the age
// gate holds the evidence before any of them can fail a digest check or a
// parse.
func (s *Server) aptUpstreamFetch(ctx context.Context, base, rest string) ([]byte, error) {
	body, _, err := s.aptUpstreamFetchAt(ctx, base, rest)
	return body, err
}

// aptUpstreamFetchAt is aptUpstreamFetch with when the body was read from
// upstream, which for a cached body is the read that cached it.
func (s *Server) aptUpstreamFetchAt(ctx context.Context, base, rest string) ([]byte, time.Time, error) {
	if doc, ok := s.aptUpstreamCachedDoc(base + "/" + rest); ok {
		s.observeAptMirrorDists(ctx, base, rest, doc.body)
		return doc.body, doc.at, nil
	}
	doc, err := s.aptUpstreamFetchRemote(ctx, base, rest)
	return doc.body, doc.at, err
}

// aptUpstreamFetchRemote reads one document from the archive, past the cache,
// and caches it.
func (s *Server) aptUpstreamFetchRemote(ctx context.Context, base, rest string) (aptUpstreamDoc, error) {
	ups := s.cfg.AptUpstreams[base]
	if len(ups) == 0 {
		return aptUpstreamDoc{}, fmt.Errorf("no archive is configured for %q", base)
	}
	url := ups[0].URL + "/dists/" + config.AptCodenameOf(base) + "/" + rest
	if s.policy != nil {
		_, violation, err := s.upstreamPolicyVerdict(ctx, manifest.TypeApt, url)
		if err != nil {
			return aptUpstreamDoc{}, fmt.Errorf("policy check for %s: %w", url, err)
		}
		if violation {
			return aptUpstreamDoc{}, fmt.Errorf("%s is off the apt allow-list, so no filtered index can be generated from it: bodega policy add apt <host>", url)
		}
	}
	fetchCtx, cancel := context.WithTimeout(ctx, aptProfileFetchTimeout)
	defer cancel()
	body, _, err := fetchUpstream(fetchCtx, url)
	if err != nil {
		return aptUpstreamDoc{}, err
	}
	sum := sha256.Sum256(body)
	doc := aptUpstreamDoc{body: body, at: time.Now(), sha256: hex.EncodeToString(sum[:])}
	doc.confirmed = doc.at
	s.aptUpstreamIdx.Store(base+"/"+rest, &doc)
	if rest == "Release" {
		s.confirmAptUpstreamIndexes(base, body, doc.at)
	}
	s.observeAptMirrorDists(fetchCtx, base, rest, body)
	return doc, nil
}

// confirmAptUpstreamIndexes extends the cache life of every cached document of
// base that a Release just read from upstream still publishes the digest of.
//
// Without it a Release and the Packages beside it expire on separate clocks.
// A rebuild that refetches an expired Release and reuses a filtered index
// without reading its Packages leaves the cached Release younger than the
// cached Packages; once the archive republishes, the next pass that has to
// read that Packages gets the new one from upstream and checks it against the
// older Release still cached, and every reader of the base fails its digest
// check until that Release expires.
//
// at, the time of the read, is left alone, since these bytes were not read
// again. confirmed is what the pool index orders documents by, so a document
// confirmed here outranks a Packages served to a client before this Release
// was read.
func (s *Server) confirmAptUpstreamIndexes(base string, release []byte, at time.Time) {
	parsed, err := deb822.ParseSingle(release)
	if err != nil {
		return
	}
	for rest, sum := range aptReleaseDigests(parsed) {
		key := base + "/" + rest
		v, ok := s.aptUpstreamIdx.Load(key)
		if !ok {
			continue
		}
		held, ok := v.(*aptUpstreamDoc)
		if !ok || held.sha256 != sum || !held.confirmed.Before(at) {
			continue
		}
		renewed := *held
		renewed.confirmed = at
		s.aptUpstreamIdx.CompareAndSwap(key, held, &renewed)
	}
}

// aptUpstreamDoc is one cached upstream index document, its SHA256, when it was
// read, and when upstream last confirmed it: the read itself, or a later
// Release read publishing its digest. metadata_ttl runs from confirmed.
type aptUpstreamDoc struct {
	body      []byte
	sha256    string
	at        time.Time
	confirmed time.Time
}

// aptUpstreamCached answers from the last read while it is inside
// metadata_ttl, which is the same clock the mirrored dists/ tree is served
// under: these are the same documents, reached by a different caller.
//
// A rebuild is triggered by the hourly tick and by every profile write, and
// the second one arrives in bursts — an operator listing a baseline writes one
// entry per package. Refetching tens of megabytes per write from an archive
// that republishes daily is the cost this bounds, and the staleness it trades
// for is bounded by the same setting an operator already tuned for the mirror.
func (s *Server) aptUpstreamCached(key string) ([]byte, bool) {
	doc, ok := s.aptUpstreamCachedDoc(key)
	return doc.body, ok
}

// aptUpstreamCachedDoc is aptUpstreamCached with when the body was read.
func (s *Server) aptUpstreamCachedDoc(key string) (aptUpstreamDoc, bool) {
	ttl := s.cache.MetadataTTL
	if ttl <= 0 {
		return aptUpstreamDoc{}, false
	}
	v, ok := s.aptUpstreamIdx.Load(key)
	if !ok {
		return aptUpstreamDoc{}, false
	}
	doc, ok := v.(*aptUpstreamDoc)
	if !ok || time.Since(doc.confirmed) >= ttl {
		return aptUpstreamDoc{}, false
	}
	return *doc, true
}

// aptPackagesPath is the Release-relative path of one component and
// architecture's Packages index, which is both what the digest list keys on and what the fetch asks
// for. One spelling, because a mismatch between the two reads as an archive
// that publishes no digest rather than as a typo.
func aptPackagesPath(component, arch string) string {
	return component + "/binary-" + arch + "/Packages"
}

// aptReleaseDigests indexes a Release's SHA256 block by path. Each line is
// "<digest> <size> <path>", and deb822 hands the whole block over as one
// newline-joined value.
func aptReleaseDigests(release map[string]string) map[string]string {
	out := map[string]string{}
	for _, line := range strings.Split(release["SHA256"], "\n") {
		f := strings.Fields(line)
		if len(f) == 3 {
			out[f[2]] = f[0]
		}
	}
	return out
}

// ---- the backstop ----------------------------------------------------------

// aptPoolGate is the request predicate on /apt/pool/, and it answers true when
// the handler should carry on.
//
// It is the backstop rather than the control, which is the opposite of every
// other type: the filtered index has already decided what this host was told
// exists, and a request arriving here for something outside the profile came
// from a client that composed a URL without reading an index. Refusing it
// costs that client its transaction, which is the price of a request nothing
// offered.
//
// Which is also why it runs for a profile that governs apt and for no other. A
// profile stating no apt rule is ungoverned for the type, and a refusal there
// would be enforcement with no legible half — the 403 mid-transaction this
// whole shape exists to avoid, arriving on a package the index the client read
// said it could have.
//
// It runs for a governing profile that names no base as well, which is the
// disclosure B59 reported: bodega's own generated suites are filtered for that
// profile and the pool is the only control over a mirrored codename, which is
// the archive's own signed document and cannot be filtered without a base to
// derive one from. A host in that state reads the mirror unfiltered and is
// refused at the fetch. `bodega profile set <p> apt --apt-base <codename>`
// buys back the legible half.
//
// The source package comes from the pool path, with no index lookup: Debian
// lays the pool out as
// pool/<component>/<prefix>/<source>/<binary>_<version>_<arch>.deb, so segment
// four is the identity filterAptPackages closed the membership over, for every
// artifact mirrored out of an upstream archive.
//
// It is not that for a .deb bodega built. builder.PackageApt lays its pool out
// under ve.SourceName, which every importer fills with the name apt-get
// download needs — the binary's — while the real source sits in
// ve.SourcePackage. Segment four is then the binary name, so a profile listing
// sources refuses a generated-suite artifact whose two names differ. That
// fails closed and stays off the documented road: doctor --write-apt-sources
// installs the filtered stanza alone, so a host reaches those artifacts only
// after adding a generated-suite line by hand.
func (s *Server) aptPoolGate(w http.ResponseWriter, r *http.Request, poolPath string) bool {
	name, version := manifest.AptDebIdentity(path.Base(poolPath))
	if source := aptPoolSourceName(poolPath); source != "" {
		name = source
	}
	return s.entitleGate(w, r, manifest.TypeApt, name, version)
}

// aptGatesPool reports whether this request's own profile governs apt, which is
// the one condition under which the pool route is a profile-decided one.
//
// It decides the predicate and nothing else. The cache directive is a server
// fact rather than a request one — see handleAptPool — because a route that
// refuses one host and ships `public` to the next has handed the refusal to a
// proxy to overturn, and the next host is an unidentified one on every
// instance.
func (s *Server) aptGatesPool(r *http.Request) bool {
	return s.profileFor(r).Governs(manifest.TypeApt)
}

// aptScopedAnywhere reports whether any profile on this instance governs apt,
// which is the server fact the pool route's cache directive turns on. See
// handleAptPool for why that directive cannot be a per-request one.
//
// It tracks aptGatesPool exactly, and has to: the directive exists to stop a
// shared cache answering a refused host out of a permitted host's fetch, so a
// predicate narrower than the one that refuses would leave the window it
// closes half open.
//
// Two sources, because each covers a window the other leaves open. The binding
// set is live from the moment a host is bound and is what aptGatesPool itself
// reads, so the two cannot disagree about a request in flight — including
// before the first rebuild has generated any codename at all. The snapshot
// answers for a profile written and not yet bound, which is the order bodega
// documents: write the profile, read the sources line off `bodega doctor`,
// bind the host. That profile's codename is already served, and a public copy
// cached during that window outlives the binding by a year.
func (s *Server) aptScopedAnywhere() bool {
	if s.profileNow().scopesApt() {
		return true
	}
	snap := s.aptSnap.Load()
	return snap == nil || snap.profilesScopeApt
}

// aptPoolSourceName reads the source package out of a pool path, and "" from
// a path that is not laid out as a pool. A caller falling back to the binary
// name is right to: a private archive free-forming its pool is a set closed on
// whatever the path carried, which is wrong in the direction of refusing too
// much and shows up as a refusal rather than as a leak.
//
// debian-security lays its pool out one level deeper, under
// pool/updates/<component>/..., matching the updates/main components its
// Release declares, so that segment is dropped before segment four is read.
func aptPoolSourceName(poolPath string) string {
	// A path cut from a named archive's key or URL still opens with the
	// archive, which says nothing about the source package.
	if _, rel, ok := manifest.SplitAptKey(manifest.AptKey(poolPath)); ok {
		poolPath = rel
	}
	parts := strings.Split(poolPath, "/")
	if len(parts) == 6 && parts[1] == "updates" {
		parts = append(parts[:1], parts[2:]...)
	}
	if len(parts) != 5 || parts[0] != "pool" {
		return ""
	}
	return parts[3]
}

// ---- vendor archives under a scoped profile --------------------------------

// aptArchiveRefused reports whether p refuses the mirrored codename as a
// vendor archive. A profile that scopes apt reads one filtered codename, and
// a vendor archive is served unfiltered under the vendor's own key: beside the
// filtered one it is a second package source of the kind the scope exists to
// rule out, so the profile admits only the vendor codenames it lists.
//
// A vendor codename is one with a signing key configured, which is what
// archives= accepts. The profile's own base and its pockets are the host's
// distribution even when keyed, and an unscoped host keeps reading every
// mirrored codename, since nothing it reads is filtered to begin with.
func (s *Server) aptArchiveRefused(p *entitle.Profile, codename string) bool {
	base, _ := p.AptScope()
	if base == "" || codename == base {
		return false
	}
	if _, keyed := s.cfg.AptSigningKeyFor(codename); !keyed {
		return false
	}
	if of, ok := s.aptPocketBase(codename); ok && of == base {
		return false
	}
	return !slices.Contains(p.AptArchives(), codename)
}

// aptArchiveRefusalText names the codename, the profile and the command that
// would admit it, keeping what the profile already lists so running the
// command as printed does not drop another archive.
func aptArchiveRefusalText(p *entitle.Profile, codename string) (reason, next string) {
	base, _ := p.AptScope()
	reason = fmt.Sprintf("profile %q scopes apt to %s and does not list the vendor archive %s, which a host would read unfiltered beside its filtered codename.",
		p.Name(), base, codename)
	next = fmt.Sprintf("ask an operator to admit it with `bodega profile set %s apt --archives %s`.",
		p.Name(), strings.Join(append(slices.Clone(p.AptArchives()), codename), ","))
	return reason, next
}

// refuseAptArchive writes the 403 for a vendor codename the host's profile
// does not list, on the mirrored dists/ and pool routes, with the denied
// discovery row that puts the reach in front of whoever reads
// `bodega discover list apt`, and the audit row the incident names.
func (s *Server) refuseAptArchive(w http.ResponseWriter, r *http.Request, p *entitle.Profile, codename, upstreamURL, pkgName string) {
	reason, next := aptArchiveRefusalText(p, codename)
	s.refuseAptArchiveWith(w, r, p, codename, upstreamURL, pkgName, reason, next)
}

func (s *Server) refuseAptArchiveWith(w http.ResponseWriter, r *http.Request, p *entitle.Profile, codename, upstreamURL, pkgName, reason, next string) {
	f := newRefusal(checkProfile, manifest.TypeApt, pkgName, "", http.StatusForbidden)
	f.reason, f.next = reason, next
	host, _ := splitUpstreamURL(upstreamURL)
	s.recordDiscoveryRaw(r.Context(), r, manifest.TypeApt, host,
		fmt.Sprintf("bodega profile set %s apt --archives %s", p.Name(), codename),
		s.aptDiscoveryName(upstreamURL, pkgName), "", audit.DecisionDenied, upstreamURL)
	recordDenialFor(s.auditDB, r, manifest.TypeApt, pkgName, "", audit.DenialProfileMembership, map[string]string{
		"profile":  p.Name(),
		"rule":     "apt_archives",
		"archive":  codename,
		"incident": f.incident,
	})
	f.write(w, r)
}

// aptDiscoveryName is the discovery row's name for a refusal whose upstream
// URL may be a pool path under a configured archive root, and fallback for
// anything else (a dists/ path, a root no longer configured).
func (s *Server) aptDiscoveryName(upstreamURL, fallback string) string {
	for _, root := range s.cfg.AptPoolUpstreams() {
		if poolPath, ok := strings.CutPrefix(upstreamURL, root+"/"); ok && strings.HasPrefix(poolPath, "pool/") {
			if source := aptPoolSourceName(poolPath); source != "" {
				return source
			}
		}
	}
	return fallback
}

// aptRefusedArchiveRoots maps each archive root that serves only vendor
// codenames p refuses to those codenames. A pool path names no codename, so
// the root a .deb resolves to is the only thing that says which archive it
// came from, and a root that also serves a codename p admits is left alone:
// the same pool path may be the host's own distribution's.
func (s *Server) aptRefusedArchiveRoots(p *entitle.Profile) map[string][]string {
	if base, _ := p.AptScope(); base == "" {
		return nil
	}
	refused := map[string][]string{}
	admitted := map[string]bool{}
	for codename, ups := range s.cfg.AptUpstreams {
		bad := s.aptArchiveRefused(p, codename)
		for _, up := range ups {
			if bad {
				refused[up.URL] = append(refused[up.URL], codename)
			} else {
				admitted[up.URL] = true
			}
		}
	}
	for root, codenames := range refused {
		if admitted[root] {
			delete(refused, root)
			continue
		}
		sort.Strings(codenames)
	}
	return refused
}

// aptAdmitCachedDeb decides whether a cached pool object may go to a host
// whose profile refuses the vendor archives in refused, and returns false
// once it has written the refusal.
//
// The object's recorded origin answers first, because it says where these
// bytes came from without asking the network: a refusal that rested on a live
// probe failed open whenever the vendor did not answer one HEAD, had dropped
// the file, or left a negative entry in aptRoutes, and served its .deb out of
// the cache. An origin under a root no longer configured says nothing about
// today's archives, so it falls through with an unrecorded one.
//
// The probe is the fallback, and a probe that places the file nowhere is not
// a pass. It is not a refusal either: upstream drops a superseded .deb from
// the host's own distribution as routinely as a vendor does, and the cached
// copy is what a host pinned to it still needs. The profile's own filtered
// index separates the two, since it lists only what the host's base and
// pockets carry; a pool path it does not list is refused.
func (s *Server) aptAdmitCachedDeb(w http.ResponseWriter, r *http.Request, p *entitle.Profile, refused map[string][]string, poolPath, key string, obj cachedObject) bool {
	name, _ := manifest.AptDebIdentity(path.Base(poolPath))
	refuse := func(root string) bool {
		if codenames := refused[root]; len(codenames) > 0 {
			s.refuseAptArchive(w, r, p, codenames[0], root+"/"+poolPath, name)
			return true
		}
		return false
	}

	if s.auditDB != nil {
		if origin := s.cachedOrigin(r, key, obj); origin != "" {
			archive, _, _ := manifest.SplitAptKey(key)
			for _, root := range s.cfg.AptPoolUpstreamsIn(archive) {
				if strings.HasPrefix(origin, root+"/") {
					return !refuse(root)
				}
			}
		}
	}

	base, ok := s.aptResolvePoolUpstream(w, r, key)
	if !ok {
		return false
	}
	if base != "" {
		return !refuse(base)
	}
	if s.aptProfileIndexLists(p, key) {
		return true
	}

	roots := slices.Sorted(maps.Keys(refused))
	var codenames []string
	for _, root := range roots {
		codenames = append(codenames, refused[root]...)
	}
	sort.Strings(codenames)
	admit := "<codename>"
	if len(codenames) == 1 {
		admit = codenames[0]
	}
	scope, _ := p.AptScope()
	noun := "archive"
	if len(codenames) > 1 {
		noun = "archives"
	}
	reason := fmt.Sprintf("profile %q scopes apt to %s and does not list the vendor %s %s. No origin is recorded for the cached %s, no configured archive answered for it, and the profile's filtered index does not carry it, so it cannot be shown to come from the host's own distribution.",
		p.Name(), scope, noun, strings.Join(codenames, ", "), poolPath)
	next := fmt.Sprintf("retry once the archive answers again; if the package belongs to a vendor archive, admit it with `bodega profile set %s apt --archives %s`.",
		p.Name(), strings.Join(append(slices.Clone(p.AptArchives()), admit), ","))
	s.refuseAptArchiveWith(w, r, p, strings.Join(codenames, ","), roots[0]+"/"+poolPath, name, reason, next)
	return false
}

// aptProfileIndexLists reports whether a filtered codename the current
// snapshot serves to p, under the archive key belongs to, names its pool path
// as a Filename. Another archive's filtered codename listing the same path
// lists another distribution's build of it. It scans every Packages body of
// those codenames, which is why it runs only once the recorded origin and the
// probe have both failed to place the file.
func (s *Server) aptProfileIndexLists(p *entitle.Profile, key string) bool {
	snap := s.aptSnap.Load()
	if snap == nil {
		return false
	}
	archive, poolPath, _ := manifest.SplitAptKey(key)
	line := []byte("\nFilename: " + poolPath + "\n")
	for codename, profile := range snap.profileSuites {
		idx := snap.suites[codename]
		if profile != p.Name() || idx == nil || s.cfg.AptArchiveOf(snap.profileBases[codename]) != archive {
			continue
		}
		// A filtered codename is generated in memory; only a mirrored
		// rewrite is file-backed.
		for _, arches := range idx.packages {
			for _, blob := range arches {
				if body := blob.mem; bytes.HasPrefix(body, line[1:]) || bytes.Contains(body, line) {
					return true
				}
			}
		}
	}
	return false
}
