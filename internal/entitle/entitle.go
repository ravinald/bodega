// Package entitle answers one question: may this profile fetch this package at
// this version. The request path and the index generators are the same
// two-caller shape that grew two copies of one sequence and drifted before
// internal/admit existed, so the answer is computed here and nowhere else.
package entitle

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"sort"
	"strings"

	"github.com/ravinald/bodega/internal/audit"
	"github.com/ravinald/bodega/internal/builder"
	"github.com/ravinald/bodega/internal/manifest"
)

// Decision is the predicate's answer with the reasoning that produced it.
//
// Governed separates "permitted because the profile says so" from "permitted
// because the profile states no rule for this type". They are the same boolean
// and different facts: a caller enforcing profiles needs the first to log an
// admission and the second to fall through to the fleet-wide controls, and a
// bare bool would make those indistinguishable.
type Decision struct {
	Permitted bool
	Governed  bool
	Reason    string

	// Refusal names which rule said no: RefusalMembership or
	// RefusalConstraint, and "" on a permit. An operator reading a denial has
	// two opposite repairs available — widen the set, or move a pin — and a
	// single "profile refused this" leaves them guessing which.
	Refusal string

	// Outside reports a package the profile does not list under a closed type,
	// whichever expansion action followed. It is what tells Permits to skip
	// the version rule — a package the profile does not carry has no entry
	// naming a version, and holding it to the type default would turn warn
	// into block through the back door. Reportable is the narrower question of
	// whether to record it.
	Outside bool

	// Rule and Entry are the levels that decided, when one did. Entry is nil
	// when the type's default answered alone.
	Rule  *audit.ProfileTypeRule
	Entry *audit.ProfileEntry
}

// Refusal kinds. They are the response body's vocabulary as well as the audit
// row's, so a client reading an error and an operator reading a row are
// looking at the same word.
const (
	RefusalMembership = "membership"
	RefusalConstraint = "constraint"
)

// Reportable reports whether a decision is a reach outside the host's class
// that the caller should record. Every Outside decision is one except under
// ExpansionIgnore, which is the operator saying not to hear about this type.
//
// A method rather than a second boolean, so the one place that knows what
// ignore means is the package that defines it.
func (d Decision) Reportable() bool {
	return d.Outside && d.Rule != nil && d.Rule.Expansion != audit.ExpansionIgnore
}

// Profile is a profile resolved for lookup: the per-type markers and the
// entries indexed by the keys the predicate reads them with.
type Profile struct {
	name    string
	types   map[string]audit.ProfileTypeRule
	entries map[string]map[string]audit.ProfileEntry
}

// New indexes a stored profile for the predicate. A nil detail yields a nil
// Profile, which is the unprofiled host: see Permits.
func New(d *audit.ProfileDetail) *Profile {
	if d == nil {
		return nil
	}
	p := &Profile{
		name:    d.Profile.Name,
		types:   make(map[string]audit.ProfileTypeRule, len(d.Types)),
		entries: make(map[string]map[string]audit.ProfileEntry, len(d.Types)),
	}
	for _, r := range d.Types {
		p.types[r.Type] = r
	}
	for _, e := range d.Entries {
		if p.entries[e.Type] == nil {
			p.entries[e.Type] = map[string]audit.ProfileEntry{}
		}
		p.entries[e.Type][Key(e.Type, e.Name)] = e
	}
	return p
}

// Key is the form both sides of the membership comparison are held in: New
// indexes the entries with it and Covers looks one up with it, so no caller
// has to normalize a name before asking.
//
// It is exported because the CLI compares the same two sides outside the gate.
// A duplicate check, a drift report or a lookup by typed name that compares
// raw disagrees with what the server will decide, and disagrees silently.
//
// pypi needs it because the two sides carry different spellings of one
// project. An operator writes the normalized name, and the gate is handed
// whatever the URL or the filename carried: pypi publishes
// Django-4.2.11-py3-none-any.whl with the capital, and PEP 625 writes every
// sdist with underscores. Compared raw, a listed distribution is refused and a
// pin is never reached, because Permits returns at membership.
//
// Every other type is identity. gomod module paths and git namespaces are
// case-sensitive by specification, and collapsing '.' to '-' there would merge
// github.com/foo.bar/x with github.com/foo-bar/x into one entry; cargo already
// refuses a crate name that is not lowercase.
//
// The rule itself is manifest.CanonicalName, which is also what the store
// composes a path from: a gate that normalized on its own terms would permit a
// name no read resolves.
func Key(typ, name string) string {
	return manifest.CanonicalName(typ, name)
}

// AptScope is the mirrored codename this profile's filtered apt index derives
// from, and "" for a profile that does not scope apt. refused is non-empty
// only when the profile names a base and some other field disqualifies it, so
// a caller can say which rule withdrew the codename rather than reporting a
// profile that scopes nothing.
//
// Three fields, all required, and every one of them rules out the same end
// state: a filtered view that is the upstream index verbatim, re-signed under
// bodega's key. That trade is strictly worse than not filtering at all — it
// replaces a signature the host already verifies against the distro keyring
// with one covering identical bytes, and turns aptGatesPool on, which drops
// the pool from public to private for no filtering in return.
//
//   - A closed membership with no base has no upstream index to filter, so it
//     derives no codename. It still governs apt: Governs is what the pool
//     route and the generated suites read, so bodega's own manifest entries
//     are filtered per profile where they are served and the pool refuses what
//     the profile's view does not carry.
//   - An open membership admits every package the archive publishes.
//   - An expansion that permits an unlisted package reaches the same place by
//     the other road: Covers answers Permitted for everything outside the set
//     under warn and ignore, so filterAptPackages copies every paragraph
//     through. block is the one action that makes a closed set subtract.
//
// The seven other types keep warn as their fleet default, which F13 chose
// deliberately. apt alone pays a trust downgrade for the unfiltered outcome,
// and checkProfileAptBase refuses the combination at the write so an operator
// meets it as an error with a repair rather than as a codename that stopped
// being served.
func (p *Profile) AptScope() (base, refused string) {
	if p == nil {
		return "", ""
	}
	r, ok := p.types[manifest.TypeApt]
	if !ok || r.AptBase == "" {
		return "", ""
	}
	switch {
	case r.Membership != audit.MembershipClosed:
		return "", fmt.Sprintf("its apt membership is %s, which admits every package the archive publishes", r.Membership)
	case r.Expansion != audit.ExpansionBlock:
		return "", fmt.Sprintf("its apt expansion is %s, which permits a package the profile does not list, so the filtered index would carry every upstream paragraph", audit.ExpansionOrDefault(r.Expansion))
	}
	return r.AptBase, ""
}

// AptArchives returns the vendor archive codenames this profile's apt rule
// admits, sorted, and nil when it names none or states no apt rule. It is
// consulted only while AptScope answers a base: an unscoped host reads every
// mirrored codename unfiltered already, so a list there would admit nothing
// it lacked.
func (p *Profile) AptArchives() []string {
	if p == nil {
		return nil
	}
	return p.types[manifest.TypeApt].AptArchives
}

// Fingerprint identifies everything this profile says about typ: the marker
// and every entry of that type. A catalog built for the profile is stale the
// moment it changes, and a binding refresh builds a new Profile for an
// unchanged one, so pointer identity would rebuild on every refresh.
func (p *Profile) Fingerprint(typ string) string {
	if p == nil {
		return ""
	}
	h := sha256.New()
	r := p.types[typ]
	fmt.Fprintf(h, "%s\x00%s\x00%s\x00%s\x00%s\x00", p.name, r.Type, r.Membership, r.VersionDefault, r.Expansion)
	keys := make([]string, 0, len(p.entries[typ]))
	for k := range p.entries[typ] {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		e := p.entries[typ][k]
		fmt.Fprintf(h, "%s\x00%s\x00%s\x00", k, e.Constraint, e.Version)
	}
	return hex.EncodeToString(h.Sum(nil))
}

// Widens reports whether p permits every package of typ, at every version,
// that old permits, as far as the two profiles' rules show without a package
// in hand: both are the same profile with the same rule for typ, every entry
// old lists p lists unchanged, and any entry p adds names a package old
// refused outright, which only a closed type that blocks what it does not
// list does. Under any other rule an added entry can hold a package old
// permitted at every version to one, so the answer is false; false is also
// the answer for any edit these rules cannot show only widens.
func (p *Profile) Widens(typ string, old *Profile) bool {
	if p == nil || old == nil || p.name != old.name {
		return false
	}
	r, ok := p.types[typ]
	was, wasOK := old.types[typ]
	if !ok || !wasOK || r.Membership != was.Membership || r.VersionDefault != was.VersionDefault || r.Expansion != was.Expansion {
		return false
	}
	for k, e := range old.entries[typ] {
		if ne, ok := p.entries[typ][k]; !ok || ne.Constraint != e.Constraint || ne.Version != e.Version {
			return false
		}
	}
	added := len(p.entries[typ]) > len(old.entries[typ])
	return !added || (r.Membership == audit.MembershipClosed && r.Expansion == audit.ExpansionBlock)
}

// Governs reports whether the profile states a rule for typ at all.
//
// It is the question the apt pool route asks before deciding whether it is the
// one deciding: Covers answers it too, but only as one field of a verdict on a
// named package, and a route working out whether it enforces at all has no
// package in hand yet. For apt the answer also decides the cache directive, so
// it has to be askable of a profile rather than of a request.
//
// A rule with no AptBase still governs. AptScope answers the narrower question
// of whether a filtered codename can be derived from an upstream suite, and a
// profile that closes apt without naming one governs bodega's own generated
// suites and the pool while deriving nothing.
func (p *Profile) Governs(typ string) bool {
	if p == nil {
		return false
	}
	_, ok := p.types[typ]
	return ok
}

// Lists reports whether the profile names at least one package of typ.
//
// It answers the one question a closed set cannot answer from its own
// membership: closed with nothing listed permits nothing on purpose, and
// closed with entries that match nothing permits nothing by accident. The apt
// filter needs them apart, because the first is a codename that correctly
// serves an empty index and the second is a pin nothing in the base satisfies.
func (p *Profile) Lists(typ string) bool {
	if p == nil {
		return false
	}
	return len(p.entries[typ]) > 0
}

// Excludes returns why p admits no package of typ at all, or "" when some
// fetch of typ can succeed. Only one rule reaches that answer: a closed set
// that lists nothing and blocks what it does not list. Every other marker
// leaves at least one package Covers permits, so a client configured for the
// type has something to fetch.
func (p *Profile) Excludes(typ string) string {
	if p == nil {
		return ""
	}
	r, ok := p.types[typ]
	if !ok || r.Membership != audit.MembershipClosed || r.Expansion != audit.ExpansionBlock || len(p.entries[typ]) > 0 {
		return ""
	}
	return fmt.Sprintf("profile %q is closed for %s, lists no %s package and blocks the rest, so every %s fetch is refused",
		p.name, typ, typ, typ)
}

// Name returns the profile's name, empty for the nil profile.
func (p *Profile) Name() string {
	if p == nil {
		return ""
	}
	return p.name
}

// Covers answers the first two levels alone: does p govern typ, and is name
// inside the set it governs. It is what an index generator asks, because a
// listing decides which packages appear before any version is in hand, and it
// is the first half of Permits so the two cannot drift.
//
//  1. The type marker. Absent, the profile states no rule for typ and the
//     decision is ungoverned: fleet-wide controls decide it alone, exactly as
//     they did before any profile existed.
//  2. Membership. Closed admits only the packages the profile lists, so a
//     closed marker with no entries covers nothing of that type. Open admits
//     every package of that type in the catalog.
//
// A package outside a closed set is answered by the type's expansion action
// rather than by membership alone: block refuses it, warn serves it and leaves
// the decision Reportable so the caller records the reach, ignore serves it
// and reports nothing. warn is the default because a new transitive dependency
// is ordinary upstream maintenance and refusing it leaves the host unpatched.
//
// A nil profile is the host nothing binds, and it covers everything
// ungoverned. That is the state every host is in before an operator writes a
// profile, and making it a refusal would turn the first `bodega profile
// create` into a fleet-wide outage.
func (p *Profile) Covers(typ, name string) Decision {
	if p == nil {
		return Decision{Permitted: true, Reason: "no profile is bound to this host"}
	}
	rule, ok := p.types[typ]
	if !ok {
		return Decision{
			Permitted: true,
			Reason:    fmt.Sprintf("profile %q states no rule for %s", p.name, typ),
		}
	}

	if _, listed := p.entry(typ, name); listed || rule.Membership != audit.MembershipClosed {
		return Decision{Permitted: true, Governed: true, Rule: &rule}
	}

	d := Decision{Governed: true, Rule: &rule}
	switch rule.Expansion {
	case audit.ExpansionBlock:
		d.Refusal = RefusalMembership
		d.Outside = true
		d.Reason = fmt.Sprintf("profile %q is closed for %s and does not list %s",
			p.name, typ, name)
	case audit.ExpansionIgnore:
		d.Permitted = true
		d.Outside = true
		d.Reason = fmt.Sprintf("profile %q is closed for %s and ignores packages it does not list", p.name, typ)
	default:
		// Empty as well as "warn": a marker written before expansion existed
		// carries no value, and the column default says what that means.
		d.Permitted = true
		d.Outside = true
		d.Reason = fmt.Sprintf("profile %q is closed for %s and does not list %s, permitted because %s expansion is %s",
			p.name, typ, name, typ, audit.ExpansionWarn)
	}
	return d
}

// CoversMavenGroup is Covers for a groupId-level maven-metadata.xml, which
// names a groupId and no artifact. The groupId is inside the set when the
// profile lists any artifact of it or its <groupId>:* entry, so a profile
// listing one plugin can resolve that plugin by prefix; otherwise the answer
// is Covers' for <groupId>:*, which an open type or the expansion action
// decides.
func (p *Profile) CoversMavenGroup(group string) Decision {
	if p != nil {
		prefix := group + ":"
		for k := range p.entries[manifest.TypeMaven] {
			if strings.HasPrefix(k, prefix) {
				return p.Covers(manifest.TypeMaven, k)
			}
		}
	}
	return p.Covers(manifest.TypeMaven, group+":"+manifest.MavenGroupWildcard)
}

// Permits reports whether p allows typ/name at version.
//
// Covers answers the first two levels; the third is the version rule, where a
// per-entry constraint overrides the type's version default in both
// directions: one pinned package inside a floating type, and one floating
// package inside a pinned type.
//
// A package Covers permitted by expansion skips the version rule entirely. It
// is outside the set, so no entry names a version for it and the type default
// is a rule about the profile's own packages; applying a pinned default to a
// package the profile does not list would turn warn into block through the
// back door.
func (p *Profile) Permits(typ, name, version string) Decision {
	d := p.Covers(typ, name)
	if !d.Permitted || !d.Governed || d.Outside {
		return d
	}

	rule := *d.Rule
	entry, listed := p.entry(typ, name)

	kind, base := versionRule(rule, entry, listed)
	if kind == audit.VersionPinned {
		// Reachable only through an open type whose default is pinned: the
		// profile pins every version and named none for this package, so there
		// is nothing to compare against.
		return Decision{
			Governed: true,
			Rule:     d.Rule,
			Refusal:  RefusalConstraint,
			Reason: fmt.Sprintf("profile %q pins every %s version and names none for %s",
				p.name, typ, name),
		}
	}

	out := Decision{Governed: true, Rule: d.Rule}
	if listed {
		out.Entry = &entry
	}
	out.Permitted, out.Reason = matches(typ, kind, base, version)
	if out.Permitted {
		out.Reason = fmt.Sprintf("profile %q permits %s/%s at %s (%s)", p.name, typ, name, version, out.Reason)
	} else {
		out.Refusal = RefusalConstraint
		out.Reason = fmt.Sprintf("profile %q does not permit %s/%s at %s: %s", p.name, typ, name, version, out.Reason)
	}
	return out
}

// PermitsOneOf is Permits for a request that carries no version of its own,
// only the versions known to name what it asks for: an oci digest, held to
// the tags bodega resolved to it. It permits when any candidate is permitted
// and answers that candidate. With none, a version rule that admits every
// version still permits, and any other refuses outright rather than
// comparing something that is not a version against the rule, so no pin
// value can be written that admits a request no candidate supports. The
// refusal names the first candidate when there is one.
func (p *Profile) PermitsOneOf(typ, name string, candidates []string) (Decision, string) {
	d := p.Covers(typ, name)
	if !d.Permitted || !d.Governed || d.Outside {
		return d, ""
	}
	for _, v := range candidates {
		if out := p.Permits(typ, name, v); out.Permitted {
			return out, v
		}
	}
	if len(candidates) > 0 {
		return p.Permits(typ, name, candidates[0]), candidates[0]
	}
	entry, listed := p.entry(typ, name)
	kind, base := versionRule(*d.Rule, entry, listed)
	if kind == manifest.ConstraintAny {
		return Decision{Permitted: true, Governed: true, Rule: d.Rule,
			Reason: fmt.Sprintf("profile %q permits %s/%s at any version", p.name, typ, name)}, ""
	}
	out := Decision{Governed: true, Rule: d.Rule, Refusal: RefusalConstraint}
	if listed {
		out.Entry = &entry
	}
	var held string
	switch kind {
	case audit.VersionPinned:
		held = "pinned, with no version named for it"
	case manifest.ConstraintExact:
		held = "pinned to " + base
	default:
		held = kind + " " + base
	}
	out.Reason = fmt.Sprintf("profile %q does not permit %s/%s without a version to compare: %s",
		p.name, typ, name, held)
	return out, ""
}

// entry is the profile's entry for typ/name. A maven coordinate, a composer
// package or an oci repository the profile does not name falls back to its
// <groupId>:*, <vendor>/* or <registry>/<namespace>/* entry, so a wide entry
// lists every package under it and an entry naming one package still
// overrides it for that package alone.
func (p *Profile) entry(typ, name string) (audit.ProfileEntry, bool) {
	if e, ok := p.entries[typ][Key(typ, name)]; ok {
		return e, true
	}
	var wide string
	var ok bool
	switch typ {
	case manifest.TypeMaven:
		wide, ok = manifest.MavenGroupEntry(name)
	case manifest.TypeComposer:
		wide, ok = manifest.ComposerVendorEntry(name)
	case manifest.TypeOCI:
		wide, ok = manifest.OCINamespaceEntry(name)
	}
	if ok {
		e, ok := p.entries[typ][wide]
		return e, ok
	}
	return audit.ProfileEntry{}, false
}

// versionRule resolves the third level against the first. It returns a
// manifest.Constraint* kind and the version to match it against, or
// audit.VersionPinned to signal a pin with nothing to pin to.
func versionRule(rule audit.ProfileTypeRule, entry audit.ProfileEntry, listed bool) (kind, base string) {
	if listed && entry.Constraint != "" {
		return entry.Constraint, entry.Version
	}
	if rule.VersionDefault == audit.VersionFloating {
		return manifest.ConstraintAny, ""
	}
	if listed && entry.Version != "" {
		return manifest.ConstraintExact, entry.Version
	}
	return audit.VersionPinned, ""
}

// matches applies one constraint kind, returning the reason either way.
//
// exact and any are string work on purpose: an apt version carries an epoch
// and a Debian revision, and a git entry carries a ref, so parsing either as
// semver to decide equality would refuse versions that are equal. compatible
// and patch have no such shortcut and go through builder.FilterVersions, which
// is the one implementation of what "^" and "~" mean here. composer is the
// exception to exact's byte compare: Packagist publishes symfony/console as
// v7.1.5 and Composer calls that equal to 7.1.5, so both sides are compared
// in Composer's normalized form.
func matches(typ, kind, base, version string) (bool, string) {
	switch kind {
	case manifest.ConstraintAny:
		return true, "any version"
	case manifest.ConstraintExact, "":
		equal := version == base
		if typ == manifest.TypeComposer {
			equal = manifest.ComposerNormalizeVersion(version) == manifest.ComposerNormalizeVersion(base)
		}
		if equal {
			return true, "pinned to " + base
		}
		return false, "pinned to " + base
	case manifest.ConstraintCompatible, manifest.ConstraintPatch:
		if _, ok := builder.ParseSemVer(base); !ok {
			return false, fmt.Sprintf("constraint %s needs a semantic version to compare against and %q is not one", kind, base)
		}
		if _, ok := builder.ParseSemVer(version); !ok {
			return false, fmt.Sprintf("constraint %s cannot place %q, which is not a semantic version", kind, version)
		}
		if len(builder.FilterVersions([]string{version}, kind, base)) == 1 {
			return true, fmt.Sprintf("%s %s", kind, base)
		}
		return false, fmt.Sprintf("outside %s %s", kind, base)
	}
	return false, fmt.Sprintf("unknown constraint %q", kind)
}
