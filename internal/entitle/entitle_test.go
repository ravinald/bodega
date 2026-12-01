package entitle

import (
	"strings"
	"testing"

	"github.com/ravinald/bodega/internal/audit"
	"github.com/ravinald/bodega/internal/manifest"
)

// profile assembles a detail the way the store hands one back, so the tests
// exercise the same indexing the CLI and the serve path will.
func profile(name string, types []audit.ProfileTypeRule, entries []audit.ProfileEntry) *Profile {
	return New(&audit.ProfileDetail{
		Profile: audit.Profile{Name: name},
		Types:   types,
		Entries: entries,
	})
}

func rule(typ, membership, versionDefault string) audit.ProfileTypeRule {
	return audit.ProfileTypeRule{Type: typ, Membership: membership, VersionDefault: versionDefault}
}

// blocking is the marker an operator writes when a closed set is meant to
// refuse. The default expansion is warn, so a test asserting a refusal has to
// say so; one that leaves it unset is asserting the default instead.
func blocking(r audit.ProfileTypeRule) audit.ProfileTypeRule {
	r.Expansion = audit.ExpansionBlock
	return r
}

// TestOpenTypeWithOnePinnedPackage is the ordinary case the third level exists
// for: everything of a type tracks, except the one package held because a
// newer major breaks something.
func TestOpenTypeWithOnePinnedPackage(t *testing.T) {
	p := profile("web",
		[]audit.ProfileTypeRule{rule(manifest.TypeApt, audit.MembershipOpen, audit.VersionFloating)},
		[]audit.ProfileEntry{{
			Type: manifest.TypeApt, Name: "postgresql", Constraint: manifest.ConstraintExact,
			Version: "14.11", Reason: "15 breaks the config",
		}})

	if d := p.Permits(manifest.TypeApt, "nginx", "1.24.0"); !d.Permitted {
		t.Errorf("an open type refused a package it does not list: %s", d.Reason)
	}
	if d := p.Permits(manifest.TypeApt, "postgresql", "14.11"); !d.Permitted {
		t.Errorf("the pinned version was refused: %s", d.Reason)
	}
	d := p.Permits(manifest.TypeApt, "postgresql", "15.2")
	if d.Permitted {
		t.Fatal("the pin did not hold: 15.2 was permitted for a package pinned to 14.11")
	}
	if !d.Governed {
		t.Error("a refusal by a profile rule reported itself ungoverned")
	}
	if d.Entry == nil || d.Entry.Version != "14.11" {
		t.Error("the decision does not name the entry that produced it, so a caller cannot log why")
	}
	if !strings.Contains(d.Reason, "14.11") {
		t.Errorf("the reason does not name the held version: %s", d.Reason)
	}
}

// TestClosedTypeWithFloatingVersions is the other ordinary case: a fixed set
// of packages, each tracking upstream.
func TestClosedTypeWithFloatingVersions(t *testing.T) {
	p := profile("db",
		[]audit.ProfileTypeRule{blocking(rule(manifest.TypePypi, audit.MembershipClosed, audit.VersionFloating))},
		[]audit.ProfileEntry{
			{Type: manifest.TypePypi, Name: "requests"},
			{Type: manifest.TypePypi, Name: "psycopg2"},
		})

	for _, version := range []string{"2.31.0", "2.32.5", "3.0.0"} {
		if d := p.Permits(manifest.TypePypi, "requests", version); !d.Permitted {
			t.Errorf("a floating default refused requests %s: %s", version, d.Reason)
		}
	}
	d := p.Permits(manifest.TypePypi, "django", "5.0")
	if d.Permitted {
		t.Fatal("a closed type permitted a package it does not list")
	}
	if !strings.Contains(d.Reason, "closed") || !strings.Contains(d.Reason, "django") {
		t.Errorf("the refusal names neither the membership nor the package: %s", d.Reason)
	}
}

// TestClosedAndEmptyPermitsNothing is the state the CLI refuses without
// --force. It is reachable, so the predicate has to answer it the way the
// refusal text promises.
func TestClosedAndEmptyPermitsNothing(t *testing.T) {
	p := profile("locked",
		[]audit.ProfileTypeRule{blocking(rule(manifest.TypeHelm, audit.MembershipClosed, audit.VersionFloating))},
		nil)

	d := p.Permits(manifest.TypeHelm, "anything", "1.0.0")
	if d.Permitted {
		t.Fatal("a closed type with no entries permitted something")
	}
	if !d.Governed {
		t.Error("the refusal reported itself ungoverned, so a caller would fall through to the fleet-wide controls")
	}
}

// TestEntryOverridesTypeDefaultInBothDirections is the third level doing the
// work the first two cannot: one held package inside a floating type, and one
// tracking package inside a pinned one.
func TestEntryOverridesTypeDefaultInBothDirections(t *testing.T) {
	floating := profile("f",
		[]audit.ProfileTypeRule{rule(manifest.TypeNpm, audit.MembershipClosed, audit.VersionFloating)},
		[]audit.ProfileEntry{
			{Type: manifest.TypeNpm, Name: "lodash"},
			{Type: manifest.TypeNpm, Name: "express", Constraint: manifest.ConstraintExact, Version: "4.18.2"},
		})
	if d := floating.Permits(manifest.TypeNpm, "lodash", "4.17.21"); !d.Permitted {
		t.Errorf("the type default did not float: %s", d.Reason)
	}
	if d := floating.Permits(manifest.TypeNpm, "express", "5.0.0"); d.Permitted {
		t.Error("an exact entry inside a floating type did not hold")
	}

	pinned := profile("p",
		[]audit.ProfileTypeRule{rule(manifest.TypeNpm, audit.MembershipClosed, audit.VersionPinned)},
		[]audit.ProfileEntry{
			{Type: manifest.TypeNpm, Name: "lodash", Version: "4.17.21"},
			{Type: manifest.TypeNpm, Name: "express", Constraint: manifest.ConstraintAny},
		})
	if d := pinned.Permits(manifest.TypeNpm, "lodash", "4.17.22"); d.Permitted {
		t.Error("the pinned type default did not hold a package carrying no constraint of its own")
	}
	if d := pinned.Permits(manifest.TypeNpm, "lodash", "4.17.21"); !d.Permitted {
		t.Errorf("the pinned type default refused the version its entry names: %s", d.Reason)
	}
	if d := pinned.Permits(manifest.TypeNpm, "express", "5.0.0"); !d.Permitted {
		t.Errorf("an 'any' entry inside a pinned type did not float: %s", d.Reason)
	}
}

// TestTypeWithNoMarkerIsUngoverned is why the marker table exists. "No entries
// for this type" is two answers, and only one of them is a refusal.
func TestTypeWithNoMarkerIsUngoverned(t *testing.T) {
	p := profile("web",
		[]audit.ProfileTypeRule{rule(manifest.TypeApt, audit.MembershipClosed, audit.VersionFloating)},
		[]audit.ProfileEntry{{Type: manifest.TypeApt, Name: "nginx"}})

	d := p.Permits(manifest.TypeHelm, "cert-manager", "1.14.0")
	if !d.Permitted {
		t.Fatalf("a type the profile states no rule for was refused: %s", d.Reason)
	}
	if d.Governed {
		t.Error("an ungoverned permit reported itself governed; the caller would skip the fleet-wide controls")
	}

	closed := profile("web",
		[]audit.ProfileTypeRule{blocking(rule(manifest.TypeHelm, audit.MembershipClosed, audit.VersionFloating))}, nil)
	if closed.Permits(manifest.TypeHelm, "cert-manager", "1.14.0").Permitted {
		t.Error("the same absence of entries answered the same way with a marker present, so the marker records nothing")
	}
}

// TestNilProfileIsTheUnprofiledHost. Every host is in this state before the
// first profile is written, and a refusal here would make `bodega profile
// create` a fleet-wide outage.
func TestNilProfileIsTheUnprofiledHost(t *testing.T) {
	var p *Profile
	d := p.Permits(manifest.TypeApt, "nginx", "1.24.0")
	if !d.Permitted || d.Governed {
		t.Errorf("an unbound host was not permitted ungoverned: %+v", d)
	}
	if p.Name() != "" {
		t.Errorf("the nil profile named itself %q", p.Name())
	}
}

// TestRangeConstraintsUseTheOneImplementation checks that compatible and patch
// mean here what they mean everywhere else in bodega.
func TestRangeConstraintsUseTheOneImplementation(t *testing.T) {
	p := profile("r",
		[]audit.ProfileTypeRule{rule(manifest.TypeGomod, audit.MembershipClosed, audit.VersionFloating)},
		[]audit.ProfileEntry{
			{Type: manifest.TypeGomod, Name: "compat", Constraint: manifest.ConstraintCompatible, Version: "5.2.0"},
			{Type: manifest.TypeGomod, Name: "patched", Constraint: manifest.ConstraintPatch, Version: "1.26.4"},
		})

	cases := []struct {
		name, version string
		want          bool
	}{
		{"compat", "5.2.0", true},
		{"compat", "5.9.1", true},
		{"compat", "6.0.0", false},
		{"compat", "5.1.9", false},
		{"patched", "1.26.4", true},
		{"patched", "1.26.9", true},
		{"patched", "1.27.0", false},
	}
	for _, tc := range cases {
		if got := p.Permits(manifest.TypeGomod, tc.name, tc.version).Permitted; got != tc.want {
			t.Errorf("%s %s: permitted=%v, want %v", tc.name, tc.version, got, tc.want)
		}
	}
}

// TestARangeConstraintRefusesWhatItCannotPlace. An apt version carries an
// epoch and a Debian revision, so "^" has nothing to compare. Refusing names
// the version; permitting would let a range constraint mean "any" on the one
// ecosystem where versions are least comparable.
func TestARangeConstraintRefusesWhatItCannotPlace(t *testing.T) {
	p := profile("a",
		[]audit.ProfileTypeRule{rule(manifest.TypeApt, audit.MembershipClosed, audit.VersionFloating)},
		[]audit.ProfileEntry{
			{Type: manifest.TypeApt, Name: "openssl", Constraint: manifest.ConstraintCompatible, Version: "3.0.2"},
		})
	d := p.Permits(manifest.TypeApt, "openssl", "1:3.0.2-0ubuntu1.15")
	if d.Permitted {
		t.Fatal("a range constraint permitted a version it cannot place")
	}
	if !strings.Contains(d.Reason, "semantic version") {
		t.Errorf("the refusal does not say why it could not compare: %s", d.Reason)
	}
}

// TestExactMatchesByString keeps the apt and git cases working: an epoch, a
// Debian revision or a git ref is equal to itself whether or not it parses as
// semver.
func TestExactMatchesByString(t *testing.T) {
	p := profile("a",
		[]audit.ProfileTypeRule{rule(manifest.TypeApt, audit.MembershipClosed, audit.VersionFloating)},
		[]audit.ProfileEntry{
			{Type: manifest.TypeApt, Name: "openssl", Constraint: manifest.ConstraintExact, Version: "1:3.0.2-0ubuntu1.15"},
		})
	if d := p.Permits(manifest.TypeApt, "openssl", "1:3.0.2-0ubuntu1.15"); !d.Permitted {
		t.Errorf("an exact pin refused the version it names: %s", d.Reason)
	}
	if p.Permits(manifest.TypeApt, "openssl", "1:3.0.2-0ubuntu1.16").Permitted {
		t.Error("an exact pin permitted a different Debian revision")
	}
}

// TestOpenAndPinnedNamesWhatItCannotAnswer. An open type whose default pins
// every version has nothing to pin an unlisted package to, and saying so beats
// permitting it.
func TestOpenAndPinnedNamesWhatItCannotAnswer(t *testing.T) {
	p := profile("op",
		[]audit.ProfileTypeRule{rule(manifest.TypeCargo, audit.MembershipOpen, audit.VersionPinned)}, nil)
	d := p.Permits(manifest.TypeCargo, "serde", "1.0.0")
	if d.Permitted {
		t.Fatal("a pinned default permitted a package no entry names a version for")
	}
	if !strings.Contains(d.Reason, "names none") {
		t.Errorf("the refusal does not explain the state that produced it: %s", d.Reason)
	}
}

// The expansion triple, which is what decides a package outside a closed set.
// The default is warn rather than block: a new transitive dependency is
// ordinary upstream maintenance, and the cost of refusing it is a host that
// stops getting patched.
func TestExpansionDecidesAPackageOutsideAClosedSet(t *testing.T) {
	for _, tc := range []struct {
		expansion string
		permitted bool
		outside   bool
		refusal   string
	}{
		{"", true, true, ""}, // a marker written before expansion existed
		{audit.ExpansionWarn, true, true, ""},
		{audit.ExpansionBlock, false, true, RefusalMembership},
		{audit.ExpansionIgnore, true, true, ""},
	} {
		t.Run("expansion="+tc.expansion, func(t *testing.T) {
			r := rule(manifest.TypeNpm, audit.MembershipClosed, audit.VersionPinned)
			r.Expansion = tc.expansion
			p := profile("web", []audit.ProfileTypeRule{r},
				[]audit.ProfileEntry{{Type: manifest.TypeNpm, Name: "lodash", Version: "4.17.21"}})

			d := p.Permits(manifest.TypeNpm, "left-pad", "1.3.0")
			if d.Permitted != tc.permitted {
				t.Errorf("permitted = %v, want %v: %s", d.Permitted, tc.permitted, d.Reason)
			}
			if d.Outside != tc.outside {
				t.Errorf("outside = %v, want %v: the version rule is skipped on this", d.Outside, tc.outside)
			}
			wantReport := tc.expansion != audit.ExpansionIgnore
			if d.Reportable() != wantReport {
				t.Errorf("reportable = %v, want %v: ignore is the operator saying not to hear about this type",
					d.Reportable(), wantReport)
			}
			if d.Refusal != tc.refusal {
				t.Errorf("refusal = %q, want %q", d.Refusal, tc.refusal)
			}
			if !d.Governed {
				t.Error("a decision by a type marker reported itself ungoverned")
			}
		})
	}
}

// A package expansion permitted skips the version rule. The type default here
// is pinned and no entry names a version for left-pad, so applying it would
// refuse every version and turn warn into block through the back door.
func TestExpansionPermitSkipsTheVersionRule(t *testing.T) {
	r := rule(manifest.TypeNpm, audit.MembershipClosed, audit.VersionPinned)
	r.Expansion = audit.ExpansionWarn
	p := profile("web", []audit.ProfileTypeRule{r},
		[]audit.ProfileEntry{{Type: manifest.TypeNpm, Name: "lodash", Version: "4.17.21"}})

	for _, v := range []string{"1.3.0", "2.0.0", ""} {
		if d := p.Permits(manifest.TypeNpm, "left-pad", v); !d.Permitted {
			t.Errorf("warn refused left-pad at %q through the version rule: %s", v, d.Reason)
		}
	}
	// The listed package still answers to the pinned default.
	if d := p.Permits(manifest.TypeNpm, "lodash", "4.17.22"); d.Permitted {
		t.Error("the pinned default stopped holding a package the profile does list")
	}
}

// Covers is what an index generator asks, and it must agree with Permits about
// membership: a listing that shows a package the request predicate then
// refuses is the mid-install 403 the filters exist to prevent.
func TestCoversAgreesWithPermitsOnMembership(t *testing.T) {
	p := profile("web",
		[]audit.ProfileTypeRule{blocking(rule(manifest.TypePypi, audit.MembershipClosed, audit.VersionFloating))},
		[]audit.ProfileEntry{{Type: manifest.TypePypi, Name: "requests"}})

	for _, name := range []string{"requests", "django"} {
		covers := p.Covers(manifest.TypePypi, name)
		permits := p.Permits(manifest.TypePypi, name, "1.0.0")
		if covers.Permitted != permits.Permitted {
			t.Errorf("%s: Covers says %v and Permits says %v", name, covers.Permitted, permits.Permitted)
		}
	}
	// A type with no marker is ungoverned through both, which is the signal an
	// index generator reads as "leave this document alone".
	if d := p.Covers(manifest.TypeHelm, "cert-manager"); d.Governed {
		t.Error("a type the profile states no rule for reported itself governed")
	}
	// The nil profile is the unprofiled host.
	var nilProfile *Profile
	if d := nilProfile.Covers(manifest.TypeApt, "nginx"); !d.Permitted || d.Governed {
		t.Errorf("the nil profile answered permitted=%v governed=%v, want true/false", d.Permitted, d.Governed)
	}
}

// A refusal by the version rule and a refusal by membership are separable, and
// the operator's repair is opposite in each case.
func TestRefusalKindsAreSeparable(t *testing.T) {
	r := blocking(rule(manifest.TypePypi, audit.MembershipClosed, audit.VersionPinned))
	p := profile("db", []audit.ProfileTypeRule{r}, []audit.ProfileEntry{{
		Type: manifest.TypePypi, Name: "requests",
		Constraint: manifest.ConstraintExact, Version: "2.31.0",
	}})

	if d := p.Permits(manifest.TypePypi, "requests", "2.32.0"); d.Refusal != RefusalConstraint {
		t.Errorf("a version outside the pin reported refusal %q, want %q", d.Refusal, RefusalConstraint)
	}
	if d := p.Permits(manifest.TypePypi, "django", "5.0"); d.Refusal != RefusalMembership {
		t.Errorf("a package outside the set reported refusal %q, want %q", d.Refusal, RefusalMembership)
	}
}

// B75 R1: the gate and the store answer to one canonicalizer. entitle held its
// own copy, so a profile could permit a name no read resolves — and the
// difference only showed on a distribution spelled two ways.
func TestKeyCanonicalizesEverySpellingOfOneDistribution(t *testing.T) {
	cases := map[string]string{
		"Django":              "django",
		"zope.interface":      "zope-interface",
		"ruamel.yaml":         "ruamel-yaml",
		"django_cors_headers": "django-cors-headers",
		"a__b":                "a-b",
		"A.B_c":               "a-b-c",
	}
	for in, want := range cases {
		if got := Key(manifest.TypePypi, in); got != want {
			t.Errorf("Key(pypi, %q) = %q, want %q", in, got, want)
		}
		if got := Key(manifest.TypePypi, in); got != manifest.CanonicalName(manifest.TypePypi, in) {
			t.Errorf("Key(pypi, %q) = %q, and the store composes %q", in, got, manifest.CanonicalName(manifest.TypePypi, in))
		}
	}
	// Every other type is identity: an npm scope is case-sensitive and a Go
	// module path is not a distribution name.
	for _, c := range []struct{ typ, name string }{
		{manifest.TypeNpm, "@Babel/Core"},
		{manifest.TypeGomod, "github.com/Masterminds/semver"},
		{manifest.TypeCargo, "serde_json"},
	} {
		if got := Key(c.typ, c.name); got != c.name {
			t.Errorf("Key(%s, %q) = %q, want it unchanged", c.typ, c.name, got)
		}
	}
}

// Fingerprint moves with anything that changes what a filtered catalogue
// holds, and with nothing on another type.
func TestFingerprintTracksOneType(t *testing.T) {
	types := []audit.ProfileTypeRule{blocking(rule(manifest.TypeFreeBSD, audit.MembershipClosed, audit.VersionFloating))}
	base := profile("web", types, []audit.ProfileEntry{{Type: manifest.TypeFreeBSD, Name: "nginx"}}).Fingerprint(manifest.TypeFreeBSD)
	if again := profile("web", types, []audit.ProfileEntry{{Type: manifest.TypeFreeBSD, Name: "nginx"}}).Fingerprint(manifest.TypeFreeBSD); again != base {
		t.Error("two profiles saying the same thing fingerprint differently, so every binding refresh rebuilds the catalogue")
	}
	for name, entries := range map[string][]audit.ProfileEntry{
		"an added entry": {{Type: manifest.TypeFreeBSD, Name: "nginx"}, {Type: manifest.TypeFreeBSD, Name: "curl"}},
		"a pin":          {{Type: manifest.TypeFreeBSD, Name: "nginx", Constraint: manifest.ConstraintExact, Version: "1.26.2"}},
	} {
		if profile("web", types, entries).Fingerprint(manifest.TypeFreeBSD) == base {
			t.Errorf("%s left the fingerprint where it was", name)
		}
	}
	other := append([]audit.ProfileEntry{{Type: manifest.TypeFreeBSD, Name: "nginx"}}, audit.ProfileEntry{Type: manifest.TypeNpm, Name: "left-pad"})
	if profile("web", types, other).Fingerprint(manifest.TypeFreeBSD) != base {
		t.Error("an npm entry moved the freebsd fingerprint")
	}
}

// Packagist tags symfony/* with a leading v and monolog without, and Composer
// calls the two spellings one version, so an exact composer pin does too.
func TestComposerExactPinComparesTheWayComposerDoes(t *testing.T) {
	for _, tc := range []struct {
		pin, request string
		want         bool
	}{
		{"7.1.5", "v7.1.5", true},
		{"v7.1.5", "7.1.5", true},
		{"7.1", "7.1.0", true},
		{"7.1.5", "7.1.6", false},
		{"7.1.5", "v7.1.6", false},
		{"2.0.0-RC1", "v2.0.0-rc1", true},
		{"dev-main", "dev-main", true},
		{"dev-main", "dev-master", false},
		{"dev-main", "v7.1.5", false},
	} {
		p := profile("web",
			[]audit.ProfileTypeRule{rule(manifest.TypeComposer, audit.MembershipOpen, audit.VersionFloating)},
			[]audit.ProfileEntry{{Type: manifest.TypeComposer, Name: "symfony/console", Constraint: manifest.ConstraintExact, Version: tc.pin}})
		d := p.Permits(manifest.TypeComposer, "symfony/console", tc.request)
		if d.Permitted != tc.want {
			t.Errorf("pin %s, request %s: permitted=%v, want %v: %s", tc.pin, tc.request, d.Permitted, tc.want, d.Reason)
		}
		if !strings.Contains(d.Reason, "pinned to "+tc.pin) {
			t.Errorf("pin %s, request %s: the reason does not name the pin as written: %s", tc.pin, tc.request, d.Reason)
		}
	}
}

func TestOtherTypesKeepTheByteCompare(t *testing.T) {
	p := profile("web",
		[]audit.ProfileTypeRule{rule(manifest.TypeNpm, audit.MembershipOpen, audit.VersionFloating)},
		[]audit.ProfileEntry{{Type: manifest.TypeNpm, Name: "left-pad", Constraint: manifest.ConstraintExact, Version: "1.3.0"}})
	if p.Permits(manifest.TypeNpm, "left-pad", "v1.3.0").Permitted {
		t.Error("an npm exact pin of 1.3.0 permitted v1.3.0; only composer normalizes")
	}
}

// A <registry>/<namespace>/* entry admits every repository of that namespace
// at that registry, at any depth, and nothing of another namespace or another
// registry; an entry naming one repository sets its own version rule over it.
func TestOCINamespaceWideEntry(t *testing.T) {
	p := profile("web",
		[]audit.ProfileTypeRule{blocking(rule(manifest.TypeOCI, audit.MembershipClosed, audit.VersionFloating))},
		[]audit.ProfileEntry{
			{Type: manifest.TypeOCI, Name: "ghcr.io/acme-labs/*"},
			{Type: manifest.TypeOCI, Name: "ghcr.io/acme-labs/widget", Constraint: manifest.ConstraintExact, Version: "v4.1"},
		})
	for name, want := range map[string]bool{
		"ghcr.io/acme-labs/widget-worker": true,
		"ghcr.io/acme-labs/plugins/topo":  true,
		"ghcr.io/acme-labs/widget":        true,
		"ghcr.io/example-corp/widget":     false,
		"quay.io/acme-labs/widget-worker": false,
	} {
		if got := p.Covers(manifest.TypeOCI, name).Permitted; got != want {
			t.Errorf("Covers(oci, %s) = %v, want %v", name, got, want)
		}
	}
	if !p.Permits(manifest.TypeOCI, "ghcr.io/acme-labs/widget-worker", "3.0").Permitted {
		t.Error("the namespace-wide entry, floating, refused a tag of a repository it covers")
	}
	if !p.Permits(manifest.TypeOCI, "ghcr.io/acme-labs/widget", "v4.1").Permitted ||
		p.Permits(manifest.TypeOCI, "ghcr.io/acme-labs/widget", "v4.2").Permitted {
		t.Error("the repository entry's pin does not override the namespace-wide entry for that repository")
	}
}

// A tag pin is a string compare, so 17 is not 17.2 and latest is itself;
// compatible and patch order the tags that parse as semantic versions and
// refuse the ones that do not.
func TestOCITagPins(t *testing.T) {
	const pg = "docker.io/library/postgres"
	for _, tc := range []struct {
		constraint, base, tag string
		want                  bool
	}{
		{manifest.ConstraintExact, "17", "17", true},
		{manifest.ConstraintExact, "17", "17.2", false},
		{manifest.ConstraintExact, "17", "17.0.0", false},
		{manifest.ConstraintExact, "latest", "latest", true},
		{manifest.ConstraintExact, "17-alpine", "17-bookworm", false},
		{manifest.ConstraintCompatible, "17.1", "17.2", true},
		{manifest.ConstraintCompatible, "17.1", "18.0", false},
		{manifest.ConstraintPatch, "17.1", "17.1.4", true},
		{manifest.ConstraintPatch, "17.1", "17.2", false},
	} {
		p := profile("db",
			[]audit.ProfileTypeRule{blocking(rule(manifest.TypeOCI, audit.MembershipClosed, audit.VersionFloating))},
			[]audit.ProfileEntry{{Type: manifest.TypeOCI, Name: pg, Constraint: tc.constraint, Version: tc.base}})
		if d := p.Permits(manifest.TypeOCI, pg, tc.tag); d.Permitted != tc.want {
			t.Errorf("%s %s, tag %s: permitted=%v, want %v: %s", tc.constraint, tc.base, tc.tag, d.Permitted, tc.want, d.Reason)
		}
	}
	p := profile("db",
		[]audit.ProfileTypeRule{blocking(rule(manifest.TypeOCI, audit.MembershipClosed, audit.VersionFloating))},
		[]audit.ProfileEntry{{Type: manifest.TypeOCI, Name: pg, Constraint: manifest.ConstraintCompatible, Version: "17.1"}})
	d := p.Permits(manifest.TypeOCI, pg, "latest")
	if d.Permitted || !strings.Contains(d.Reason, "not a semantic version") {
		t.Errorf("compatible 17.1 judged the tag latest as %v: %s", d.Permitted, d.Reason)
	}
}

// PermitsOneOf permits on any permitted candidate and, with none, refuses
// under a version rule however the pin is spelled: an exact pin equal to the
// digest a request names admits nothing, because the digest is never compared.
// Membership, a floating rule, an ungoverned type and expansion answer as
// Permits does.
func TestOCIPermitsOneOf(t *testing.T) {
	const pg = "docker.io/library/postgres"
	const digest = "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	pinned := func(version string) *Profile {
		return profile("db",
			[]audit.ProfileTypeRule{blocking(rule(manifest.TypeOCI, audit.MembershipClosed, audit.VersionFloating))},
			[]audit.ProfileEntry{{Type: manifest.TypeOCI, Name: pg, Constraint: manifest.ConstraintExact, Version: version}})
	}

	if d, tag := pinned("17").PermitsOneOf(manifest.TypeOCI, pg, []string{"latest", "17"}); !d.Permitted || tag != "17" {
		t.Errorf("a permitted second candidate: permitted=%v tag=%q: %s", d.Permitted, tag, d.Reason)
	}
	if d, tag := pinned("17").PermitsOneOf(manifest.TypeOCI, pg, []string{"latest", "17.2"}); d.Permitted || tag != "latest" || d.Refusal != RefusalConstraint {
		t.Errorf("no permitted candidate: permitted=%v tag=%q refusal=%q, want a constraint refusal naming latest", d.Permitted, tag, d.Refusal)
	}
	d, tag := pinned(digest).PermitsOneOf(manifest.TypeOCI, pg, nil)
	if d.Permitted || tag != "" || d.Refusal != RefusalConstraint || !strings.Contains(d.Reason, "without a version to compare") {
		t.Errorf("an exact pin equal to the digest, no candidate: permitted=%v tag=%q refusal=%q: %s", d.Permitted, tag, d.Refusal, d.Reason)
	}
	if !pinned(digest).Permits(manifest.TypeOCI, pg, digest).Permitted {
		t.Error("Permits stopped comparing an exact pin as a string")
	}

	for name, p := range map[string]*Profile{
		"floating entry": profile("db",
			[]audit.ProfileTypeRule{blocking(rule(manifest.TypeOCI, audit.MembershipClosed, audit.VersionFloating))},
			[]audit.ProfileEntry{{Type: manifest.TypeOCI, Name: pg}}),
		"ungoverned type": profile("db",
			[]audit.ProfileTypeRule{blocking(rule(manifest.TypeNpm, audit.MembershipClosed, audit.VersionPinned))}, nil),
		"outside, warn": profile("db",
			[]audit.ProfileTypeRule{rule(manifest.TypeOCI, audit.MembershipClosed, audit.VersionPinned)}, nil),
		"no profile": nil,
	} {
		if d, _ := p.PermitsOneOf(manifest.TypeOCI, pg, nil); !d.Permitted {
			t.Errorf("%s refused a digest with no candidate: %s", name, d.Reason)
		}
	}
	closed := profile("db",
		[]audit.ProfileTypeRule{blocking(rule(manifest.TypeOCI, audit.MembershipClosed, audit.VersionFloating))}, nil)
	if d, _ := closed.PermitsOneOf(manifest.TypeOCI, pg, []string{"17"}); d.Permitted || d.Refusal != RefusalMembership {
		t.Errorf("a repository outside a blocking set: permitted=%v refusal=%q, want membership", d.Permitted, d.Refusal)
	}
	open := profile("db", []audit.ProfileTypeRule{rule(manifest.TypeOCI, audit.MembershipOpen, audit.VersionPinned)}, nil)
	if d, _ := open.PermitsOneOf(manifest.TypeOCI, pg, nil); d.Permitted || !strings.Contains(d.Reason, "with no version named") {
		t.Errorf("an open type pinning every version, no candidate: permitted=%v: %s", d.Permitted, d.Reason)
	}
}

// TestWidens holds the answer to edits that only add to what a profile
// grants, and to every edit that could take a package or a version away.
func TestWidens(t *testing.T) {
	closedBlock := []audit.ProfileTypeRule{blocking(rule(manifest.TypeRpm, audit.MembershipClosed, audit.VersionFloating))}
	closedWarn := []audit.ProfileTypeRule{rule(manifest.TypeRpm, audit.MembershipClosed, audit.VersionFloating)}
	open := []audit.ProfileTypeRule{rule(manifest.TypeRpm, audit.MembershipOpen, audit.VersionFloating)}
	nginx := audit.ProfileEntry{Type: manifest.TypeRpm, Name: "nginx"}
	httpd := audit.ProfileEntry{Type: manifest.TypeRpm, Name: "httpd"}
	pinned := audit.ProfileEntry{Type: manifest.TypeRpm, Name: "httpd", Constraint: manifest.ConstraintExact, Version: "2.4"}
	nginxPinned := audit.ProfileEntry{Type: manifest.TypeRpm, Name: "nginx", Constraint: manifest.ConstraintExact, Version: "1.20"}
	for _, tc := range []struct {
		name       string
		old, now   *Profile
		wantWidens bool
	}{
		{"unchanged", profile("web", closedBlock, []audit.ProfileEntry{nginx}), profile("web", closedBlock, []audit.ProfileEntry{nginx}), true},
		{"added under block", profile("web", closedBlock, []audit.ProfileEntry{nginx}), profile("web", closedBlock, []audit.ProfileEntry{nginx, httpd}), true},
		{"added pinned under block", profile("web", closedBlock, []audit.ProfileEntry{nginx}), profile("web", closedBlock, []audit.ProfileEntry{nginx, pinned}), true},
		{"removed", profile("web", closedBlock, []audit.ProfileEntry{nginx, httpd}), profile("web", closedBlock, []audit.ProfileEntry{nginx}), false},
		{"pin changed", profile("web", closedBlock, []audit.ProfileEntry{nginx}), profile("web", closedBlock, []audit.ProfileEntry{nginxPinned}), false},
		{"added under warn", profile("web", closedWarn, []audit.ProfileEntry{nginx}), profile("web", closedWarn, []audit.ProfileEntry{nginx, pinned}), false},
		{"added under open", profile("web", open, nil), profile("web", open, []audit.ProfileEntry{pinned}), false},
		{"rule changed", profile("web", closedBlock, []audit.ProfileEntry{nginx}), profile("web", closedWarn, []audit.ProfileEntry{nginx}), false},
		{"another profile", profile("db", closedBlock, []audit.ProfileEntry{nginx}), profile("web", closedBlock, []audit.ProfileEntry{nginx, httpd}), false},
		{"type newly governed", profile("web", nil, nil), profile("web", closedBlock, []audit.ProfileEntry{nginx}), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := tc.now.Widens(manifest.TypeRpm, tc.old); got != tc.wantWidens {
				t.Errorf("Widens = %v, want %v", got, tc.wantWidens)
			}
		})
	}
}
