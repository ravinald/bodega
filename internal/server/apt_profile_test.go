package server

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/ProtonMail/go-crypto/openpgp"
	"github.com/ProtonMail/go-crypto/openpgp/clearsign"
	"github.com/ulikunitz/xz"

	"github.com/ravinald/bodega/internal/aptsign"
	"github.com/ravinald/bodega/internal/aptsources"
	"github.com/ravinald/bodega/internal/audit"
	"github.com/ravinald/bodega/internal/config"
	"github.com/ravinald/bodega/internal/deb822"
	"github.com/ravinald/bodega/internal/entitle"
	"github.com/ravinald/bodega/internal/manifest"
	"github.com/ravinald/bodega/internal/storage"
)

// These drive the shape apt inverts: the filtered index is the enforcement and
// the pool predicate is the backstop. Asserting entitle.Covers on an apt name
// would pass against a tree where no index generator consults it, which is the
// state F13 deliberately left for apt and this item changes.

const (
	// The fixture archive ships three binaries from two sources. nginx and
	// nginx-common share a source and are the requirement-3 case: a profile
	// listing the source has to carry both, because a set closed on binary
	// names fires the first time Ubuntu splits one.
	profileNginxDeb = "pool/main/n/nginx/nginx_1.24.0-2ubuntu7.1_amd64.deb"
	// A binNMU: source nginx at 1.24.0-2ubuntu7.1 shipping this binary at
	// +b1. Ubuntu produces one on every no-change rebuild, and it is the one
	// shape where the version on the paragraph is not the version a pin
	// written against the source names.
	profileNginxCommonDeb = "pool/main/n/nginx/nginx-common_1.24.0-2ubuntu7.1+b1_amd64.deb"
	profileHtopDeb        = "pool/main/h/htop/htop_3.3.0-4build1_amd64.deb"

	// The source version every stanza here derives from, and what an operator
	// pinning nginx reads off the source record.
	profileNginxVersion = "1.24.0-2ubuntu7.1"
)

// aptProfilePackages is the upstream index the filter runs over: two binaries
// from source nginx and one from source htop, with nginx depending on the
// package outside the baseline that requirement 4 rests on.
func aptProfilePackages() string {
	stanza := func(pkg, source, version, depends, poolPath, desc string) string {
		lines := []string{"Package: " + pkg}
		if source != "" {
			lines = append(lines, "Source: "+source)
		}
		lines = append(lines,
			"Version: "+version,
			"Architecture: amd64")
		if depends != "" {
			lines = append(lines, "Depends: "+depends)
		}
		lines = append(lines,
			"Filename: "+poolPath,
			"Size: "+strconv.Itoa(len(aptProfilePool()[poolPath])),
			"SHA256: "+sha256Hex(aptProfilePool()[poolPath]),
			"Description: "+desc,
			" a continuation line the filter must not reflow",
			" .",
			" and a paragraph break inside the field",
			"", "")
		return strings.Join(lines, "\n")
	}
	return stanza("nginx", "", profileNginxVersion, "htop", profileNginxDeb, "fixture web server") +
		stanza("nginx-common", "nginx ("+profileNginxVersion+")", profileNginxVersion+"+b1", "", profileNginxCommonDeb, "fixture web server common files") +
		stanza("htop", "", "3.3.0-4build1", "", profileHtopDeb, "fixture process viewer")
}

// aptProfileServer is a mirroring server with a bodega signing key installed,
// which is what a filtered codename needs: it is a generated suite, and a
// generated suite with no key serves an unsigned Release that Signed-By: on
// the client would then refuse.
func aptProfileServer(t *testing.T) (*Server, *fixtureArchive) {
	t.Helper()
	return aptProfileServerWith(t, "amd64", aptProfilePackages(), aptProfilePool())
}

// aptProfilePool is the .deb body behind every Filename: the fixture index
// names, so a pool fetch resolves rather than 404ing past the predicate.
func aptProfilePool() map[string]string {
	return map[string]string{
		profileNginxDeb:       "\x21<arch>\nnginx bytes",
		profileNginxCommonDeb: "\x21<arch>\nnginx-common bytes",
		profileHtopDeb:        "\x21<arch>\nhtop bytes",
	}
}

// aptProfileServerWith is aptProfileServer over an archive the caller supplies,
// for the test that builds its index and its .debs with dpkg rather than
// writing them out by hand, and for the one whose Release declares
// architectures the archive does not serve.
func aptProfileServerWith(t *testing.T, arch, packages string, pool map[string]string, alsoDeclared ...string) (*Server, *fixtureArchive) {
	t.Helper()
	dir := t.TempDir()
	t.Setenv(aptsign.CredentialsEnv, dir)
	kr, err := aptsign.Generate("bodega test archive", "test@example.invalid", aptsign.KeyEd25519)
	if err != nil {
		t.Fatalf("generate signing key: %v", err)
	}
	if err := kr.WritePrivate(filepath.Join(dir, aptsign.KeyFileName)); err != nil {
		t.Fatalf("write signing key: %v", err)
	}

	upstreamKR, err := aptsign.Generate("fixture archive", "archive@fixture.invalid", aptsign.KeyEd25519)
	if err != nil {
		t.Fatalf("generate upstream key: %v", err)
	}
	objects := fixtureDistsArch(t, upstreamKR, packages, arch, alsoDeclared...)
	for rel, body := range pool {
		objects[rel] = body
	}

	archive := newFixtureArchive(t, objects)
	s := mirrorServer(t, archive)
	if s.aptSign.Load() == nil {
		t.Fatal("no apt signing key loaded; every filtered Release would be unsigned")
	}
	return s, archive
}

// aptProfileBind writes a profile that scopes apt over the fixture codename
// and rebuilds the index, which is when a filtered codename comes into being.
func aptProfileBind(t *testing.T, s *Server, name string, expansion string, packages ...string) *profileFixture {
	t.Helper()
	return aptProfileBindBase(t, s, name, mirroredCodename, expansion, packages...)
}

// aptProfileBindBase is aptProfileBind with the base named, for the cases
// where which upstream suite a profile derives from is what is under test.
func aptProfileBindBase(t *testing.T, s *Server, name, base, expansion string, packages ...string) *profileFixture {
	t.Helper()
	rule := closedRule(manifest.TypeApt, audit.VersionFloating, expansion)
	rule.AptBase = base
	entries := make([]audit.ProfileEntry, 0, len(packages))
	for _, p := range packages {
		entries = append(entries, audit.ProfileEntry{Type: manifest.TypeApt, Name: p})
	}
	f := bindProfile(t, s, name, name+"-host", []audit.ProfileTypeRule{rule}, entries)
	s.rebuildAptSnapshot(context.Background())
	return f
}

// aptProfileIndex reads one filtered codename's Packages off the served tree.
func aptProfileIndex(t *testing.T, s *Server, codename string) string {
	t.Helper()
	code, body := mirrorGet(t, s, "/apt/dists/"+codename+"/main/binary-amd64/Packages")
	if code != http.StatusOK {
		t.Fatalf("GET the filtered Packages for %s = %d, want 200", codename, code)
	}
	return string(body)
}

// Requirement 1 and 3, and the first half of 8. The profile lists one source
// package; the codename it is served under carries that source's binaries and
// omits everything else, and the Release beside it is bodega's own signature
// over exactly those bytes.
func TestFilteredCodenameOmitsAPackageAndKeepsTheSourcesBinaries(t *testing.T) {
	s, _ := aptProfileServer(t)
	aptProfileBind(t, s, "web", audit.ExpansionBlock, "nginx")

	index := aptProfileIndex(t, s, "fixture-web")
	for _, want := range []string{"Package: nginx\n", "Package: nginx-common\n"} {
		if !strings.Contains(index, want) {
			t.Errorf("filtered index is missing %q; membership closed on the source has to carry every binary it builds:\n%s", want, index)
		}
	}
	if strings.Contains(index, "Package: htop") {
		t.Errorf("filtered index carries htop, which the profile does not list:\n%s", index)
	}
	// The paragraph is the upstream's own bytes. A re-serializer is what
	// flattens a Description's continuation onto one line, and apt reads the
	// result without complaining about it.
	if !strings.Contains(index, "\n a continuation line the filter must not reflow\n .\n") {
		t.Errorf("the kept paragraph lost its continuation layout, so it was rewritten rather than copied:\n%s", index)
	}

	// The signature covers what is served. Fetching the InRelease, verifying
	// it against bodega's own key and checking the digest it names against
	// the Packages body is the invariant a client applies.
	code, inRelease := mirrorGet(t, s, "/apt/dists/fixture-web/InRelease")
	if code != http.StatusOK {
		t.Fatalf("GET the filtered InRelease = %d, want 200: a filtered index nobody signed needs [trusted=yes]", code)
	}
	block, rest := clearsign.Decode(inRelease)
	if block == nil {
		t.Fatalf("the filtered InRelease is not a clearsigned document (trailing %q)", rest)
	}
	ring, err := openpgp.ReadArmoredKeyRing(strings.NewReader(string(s.aptSign.Load().pub())))
	if err != nil {
		t.Fatalf("read bodega's published key: %v", err)
	}
	if _, err := openpgp.CheckDetachedSignature(ring, bytesReader(block.Bytes), block.ArmoredSignature.Body, nil); err != nil {
		t.Fatalf("the filtered InRelease does not verify against the key bodega publishes: %v", err)
	}
	if !strings.Contains(string(block.Plaintext), "Codename: fixture-web") {
		t.Errorf("the signed Release does not name the codename it is served under:\n%s", block.Plaintext)
	}
	if got := aptReleaseDigests(mustParseRelease(t, block.Plaintext))["main/binary-amd64/Packages"]; got != sha256Hex(index) {
		t.Errorf("the signed Release names %s for Packages and the served body hashes to %s", got, sha256Hex(index))
	}
}

// Requirement 5 and 8's fourth case. The predicate is the backstop, so a
// client that composed a pool URL for a package the index never offered is
// refused there, with the row that names which rule said no.
func TestPoolPredicateRefusesAnArtifactOutsideTheProfile(t *testing.T) {
	s, archive := aptProfileServer(t)
	f := aptProfileBind(t, s, "web", audit.ExpansionBlock, "nginx")

	code, body := f.get(t, "/apt/"+profileHtopDeb)
	if code != http.StatusForbidden {
		t.Fatalf("pool fetch outside the profile = %d, want 403", code)
	}
	if !strings.Contains(body, entitle.RefusalMembership) {
		t.Errorf("the refusal does not name which rule said no, so the operator cannot tell widen-the-set from move-the-pin:\n%s", body)
	}
	if got := archive.count(profileHtopDeb); got != 0 {
		t.Errorf("upstream GETs for a refused artifact = %d, want 0: the predicate has to run before the fetch", got)
	}
	if ev := profileDenial(t, s, audit.DenialProfileMembership); ev.PkgName != "htop" {
		t.Errorf("denial row names package %q, want the source htop", ev.PkgName)
	}

	// The same host's own package still serves, which is the difference
	// between a backstop and an outage.
	if code, _ := f.get(t, "/apt/"+profileNginxDeb); code != http.StatusOK {
		t.Fatalf("pool fetch inside the profile = %d, want 200", code)
	}
}

// Requirement 6 and 8's third case. Two profiles are two views over one
// catalog: they are told different things exist and are answered from the
// same object when they both fetch one.
func TestTwoProfilesShareOnePoolObject(t *testing.T) {
	s, archive := aptProfileServer(t)
	web := aptProfileBind(t, s, "web", audit.ExpansionBlock, "nginx")
	// A second profile listing both sources, so the two are told different
	// things and reach for the same .deb.
	edge := aptProfileBind(t, s, "edge", audit.ExpansionBlock, "nginx", "htop")

	if idx := aptProfileIndex(t, s, "fixture-edge"); !strings.Contains(idx, "Package: htop") {
		t.Errorf("the second profile's index omits a package it lists:\n%s", idx)
	}
	if idx := aptProfileIndex(t, s, "fixture-web"); strings.Contains(idx, "Package: htop") {
		t.Errorf("the first profile's index carries a package it does not list:\n%s", idx)
	}

	code, first := getWithToken(t, s, web.token, "/apt/"+profileNginxDeb)
	if code != http.StatusOK {
		t.Fatalf("web pool fetch = %d, want 200", code)
	}
	code, second := getWithToken(t, s, edge.token, "/apt/"+profileNginxDeb)
	if code != http.StatusOK {
		t.Fatalf("edge pool fetch = %d, want 200", code)
	}
	if first != second {
		t.Errorf("two profiles were served different bytes for one pool path")
	}
	if got := archive.count(profileNginxDeb); got != 1 {
		t.Errorf("upstream GETs = %d for two profiles fetching one .deb, want 1: the filtered index decides what a profile is told exists, not where the bytes live", got)
	}
	// One key, not one per profile. A forked object store is what gives one
	// artifact two checksum identities, which 011 refused at the storage level.
	keys, err := s.typeStore(manifest.TypeApt).List(t.Context(), manifest.AptPoolPrefix)
	if err != nil {
		t.Fatalf("list the apt pool: %v", err)
	}
	if len(keys) != 1 || keys[0] != manifest.AptKey(profileNginxDeb) {
		t.Errorf("pool objects after two profiles fetched one .deb = %v, want exactly %s", keys, manifest.AptKey(profileNginxDeb))
	}
}

// Requirement 8's last case. An open apt membership lists nothing to be
// outside of, so there is nothing to filter and nothing to re-sign: the host
// reads the mirrored codename, upstream signature intact.
func TestOpenAptMembershipGetsTheMirroredCodenameUnchanged(t *testing.T) {
	s, _ := aptProfileServer(t)
	rule := audit.ProfileTypeRule{
		Type: manifest.TypeApt, Membership: audit.MembershipOpen,
		VersionDefault: audit.VersionFloating,
	}
	f := bindProfile(t, s, "open", "open-host", []audit.ProfileTypeRule{rule}, nil)
	s.rebuildAptSnapshot(context.Background())

	if code, _ := mirrorGet(t, s, "/apt/dists/fixture-open/Release"); code != http.StatusNotFound {
		t.Errorf("an open apt membership was given a filtered codename; there is nothing to filter and re-signing would replace the archive's signature with one over identical bytes")
	}
	code, served := f.get(t, "/apt/dists/"+mirroredCodename+"/main/binary-amd64/Packages")
	if code != http.StatusOK {
		t.Fatalf("GET the mirrored Packages = %d, want 200", code)
	}
	if string(served) != aptProfilePackages() {
		t.Errorf("the mirrored index was altered for a profile that scopes nothing:\n%s", served)
	}
	// And the pool is not gated for it either: a refusal with no filtered
	// index behind it is the mid-transaction 403 this whole shape avoids.
	if code, _ := f.get(t, "/apt/"+profileHtopDeb); code != http.StatusOK {
		t.Fatalf("pool fetch under an open apt membership = %d, want 200", code)
	}
}

// poolCacheControl is the Cache-Control one pool fetch comes back with, under
// the identity the caller names or none at all.
func poolCacheControl(t *testing.T, s *Server, token, poolPath string) string {
	t.Helper()
	ts := httptest.NewServer(s.Handler())
	t.Cleanup(ts.Close)
	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, ts.URL+"/apt/"+poolPath, nil)
	if err != nil {
		t.Fatalf("build request: %v", err)
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("GET the pool: %v", err)
	}
	defer func() { _ = resp.Body.Close() }()
	_, _ = io.Copy(io.Discard, resp.Body)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET the pool = %d, want 200", resp.StatusCode)
	}
	return resp.Header.Get("Cache-Control")
}

// A refusal a proxy can overturn is not a refusal, and the requesting host's
// own profile cannot decide the directive that prevents it. An unidentified
// request — every host before it is bound, and every host under an open apt
// membership — reaches this route ungated by design, so gated on the requester
// it fills a shared cache with a year-long public copy of the object the next
// profiled request is refused, and the predicate never runs. The instance
// answers instead, on the same fact the predicate reads: any profile scoping
// apt at all costs the whole route its shared grant, and an instance with none
// keeps it. Deciding it on the codenames actually served instead is the same
// hole one door along, because every fail-closed path here withdraws a
// codename and leaves the predicate refusing.
func TestAGatedPoolRouteLosesTheSharedCacheGrant(t *testing.T) {
	t.Run("an instance serving a filtered codename", func(t *testing.T) {
		s, _ := aptProfileServer(t)
		f := aptProfileBind(t, s, "web", audit.ExpansionBlock, "nginx")

		if got := poolCacheControl(t, s, f.token, profileNginxDeb); strings.Contains(got, "public") || !strings.Contains(got, "private") {
			t.Errorf("Cache-Control for a profile-gated pool fetch = %q, want private", got)
		}
		// The object web is refused, fetched with no identity at all. This is
		// the response a shared cache would hold and hand back to web.
		if got := poolCacheControl(t, s, "", profileHtopDeb); strings.Contains(got, "public") {
			t.Errorf("Cache-Control for an unidentified fetch of an object a profile is refused = %q: a shared cache stores that and answers the refused host out of it", got)
		}
	})

	t.Run("an instance serving none", func(t *testing.T) {
		s, _ := aptProfileServer(t)
		if got := poolCacheControl(t, s, "", profileHtopDeb); !strings.Contains(got, "public") {
			t.Errorf("Cache-Control for a pool fetch where nothing is gated = %q, want public: apt pays nothing where no profile scopes it", got)
		}
	})

	// A profile that scopes apt whose codename the rebuild withdrew. Its
	// hosts are still refused, because the predicate reads the profile tables
	// and not the served codenames; a directive read off the codenames sees
	// none and hands a proxy the year-long copy of what was just refused.
	// Every fail-closed road in this file arrives in this state: a collision,
	// a digest mismatch, a parse break, kept == 0, an unmirrored base.
	t.Run("a profile whose codename the rebuild withdrew", func(t *testing.T) {
		s, _ := aptProfileServer(t)
		rule := closedRule(manifest.TypeApt, audit.VersionFloating, audit.ExpansionBlock)
		rule.AptBase = "nosuchcodename"
		f := bindProfile(t, s, "stray", "stray-host", []audit.ProfileTypeRule{rule},
			[]audit.ProfileEntry{{Type: manifest.TypeApt, Name: "nginx"}})
		s.rebuildAptSnapshot(context.Background())

		if names, _ := s.aptFilteredSuites(); len(names) != 0 {
			t.Fatalf("filtered codenames = %v, want none: nothing mirrors the base", names)
		}
		if code, _ := f.get(t, "/apt/"+profileHtopDeb); code != http.StatusForbidden {
			t.Fatalf("the profiled host's pool fetch = %d, want 403: the predicate still refuses it", code)
		}
		if got := poolCacheControl(t, s, "", profileHtopDeb); strings.Contains(got, "public") {
			t.Errorf("Cache-Control for an unidentified fetch of an object a profile was just refused = %q: no codename is served, and the refusal is still real", got)
		}
	})

	// No snapshot at all: the first rebuild has not landed, or it failed. The
	// binding set still answers for a bound host, but a profile written and
	// not yet bound is invisible until a rebuild reads the profile tables, so
	// the route pays one restart's worth of unshared .deb fetches rather than
	// guess in the direction of a year-long public copy.
	t.Run("before any snapshot exists", func(t *testing.T) {
		s, _ := aptProfileServer(t)
		s.aptSnap.Store(nil)
		if got := poolCacheControl(t, s, "", profileHtopDeb); strings.Contains(got, "public") {
			t.Errorf("Cache-Control with no snapshot built = %q: nothing has read the profile tables yet", got)
		}
	})

	// A profile written and not yet bound to a host, over a base nothing
	// mirrors. Nothing is refused this second, which is the whole trap: the
	// operator writes the profile, reads the sources line off `bodega doctor`
	// and binds the host afterwards, and a public copy cached in that window
	// outlives the binding by a year. The base is unmirrored so that the
	// codename is withdrawn too, which is the state a snapshot fact recorded
	// after the withdrawals would answer no to.
	t.Run("a profile written before any host is bound to it", func(t *testing.T) {
		s, _ := aptProfileServer(t)
		rule := closedRule(manifest.TypeApt, audit.VersionFloating, audit.ExpansionBlock)
		rule.Profile, rule.AptBase = "unbound", "nosuchcodename"
		if err := s.auditDB.CreateProfileWith(context.Background(), audit.Profile{Name: "unbound"},
			[]audit.ProfileTypeRule{rule},
			[]audit.ProfileEntry{{Profile: "unbound", Type: manifest.TypeApt, Name: "nginx"}}); err != nil {
			t.Fatalf("create the unbound profile: %v", err)
		}
		_ = s.refreshProfiles(context.Background())
		s.rebuildAptSnapshot(context.Background())

		if got := poolCacheControl(t, s, "", profileHtopDeb); strings.Contains(got, "public") {
			t.Errorf("Cache-Control while a profile that scopes apt waits for its first binding = %q: the cache entry outlives the binding", got)
		}
	})

	// The startup window, and the workflow bodega documents: the profile is
	// written and bound, the rebuild that generates its codename has not run
	// yet. This one is every restart of a healthy instance rather than a
	// misconfiguration, so a fix that reads only a rebuilt snapshot passes the
	// case above and fails here.
	t.Run("before the rebuild that generates the codename", func(t *testing.T) {
		s, _ := aptProfileServer(t)
		rule := closedRule(manifest.TypeApt, audit.VersionFloating, audit.ExpansionBlock)
		rule.AptBase = mirroredCodename
		f := bindProfile(t, s, "web", "web-host", []audit.ProfileTypeRule{rule},
			[]audit.ProfileEntry{{Type: manifest.TypeApt, Name: "nginx"}})

		if names, _ := s.aptFilteredSuites(); len(names) != 0 {
			t.Fatalf("filtered codenames = %v, want none before the first rebuild", names)
		}
		if code, _ := f.get(t, "/apt/"+profileHtopDeb); code != http.StatusForbidden {
			t.Fatalf("the profiled host's pool fetch = %d, want 403", code)
		}
		if got := poolCacheControl(t, s, "", profileHtopDeb); strings.Contains(got, "public") {
			t.Errorf("Cache-Control in the window between binding a profile and the rebuild = %q: the predicate is live from the binding, so the directive has to be too", got)
		}
	})
}

// Requirement 1 against the archive the documentation tells an operator to
// write. archive.ubuntu.com publishes one Release per suite naming all seven
// architectures and a SHA256 for each, then serves amd64 and i386 alone —
// ports.ubuntu.com carries the rest, and nothing in the Release records the
// split. Failing the codename on the first 404 means amd64 filters correctly
// and is served to nobody.
func TestADeclaredArchitectureTheArchiveDoesNotServeDropsItselfNotTheCodename(t *testing.T) {
	s, _ := aptProfileServerWith(t, "amd64", aptProfilePackages(), aptProfilePool(), "arm64")
	aptProfileBind(t, s, "web", audit.ExpansionBlock, "nginx")

	names, _ := s.aptFilteredSuites()
	if len(names) != 1 || names[0] != "fixture-web" {
		t.Fatalf("filtered codenames = %v, want [fixture-web]: the archive serves amd64 and the filter succeeded on it", names)
	}
	if idx := aptProfileIndex(t, s, "fixture-web"); !strings.Contains(idx, "Package: nginx\n") {
		t.Errorf("the served architecture's filtered index is missing what the profile lists:\n%s", idx)
	}

	// The Release names what survived and nothing else. Declaring arm64 with
	// no Packages behind it is a signed document apt reads as an archive
	// fault, which is the failure the drop is avoiding.
	code, release := mirrorGet(t, s, "/apt/dists/fixture-web/Release")
	if code != http.StatusOK {
		t.Fatalf("GET the filtered Release = %d, want 200", code)
	}
	if got := mustParseRelease(t, release)["Architectures"]; got != "amd64" {
		t.Errorf("the filtered Release names Architectures %q, want amd64 alone: the archive publishes no arm64 body", got)
	}
	if code, _ := mirrorGet(t, s, "/apt/dists/fixture-web/main/binary-arm64/Packages"); code != http.StatusNotFound {
		t.Errorf("GET the dropped architecture's Packages = %d, want 404", code)
	}
}

// The other half of the same split: a 404 is the archive saying it does not
// carry that architecture, and anything else is the index being wrong. A body
// that does not verify against the digest its own Release published withdraws
// the codename however many architectures are healthy beside it, because
// serving it would sign stanzas naming artifacts the pool no longer has.
func TestAServedArchitectureThatDoesNotVerifyWithdrawsTheCodename(t *testing.T) {
	gzPath := func(arch string) string {
		return "dists/" + mirroredCodename + "/main/binary-" + arch + "/Packages.gz"
	}

	// One architecture, and it is the broken one: nothing survives, and a
	// Release naming no architecture at all is a suite apt reads as not
	// supporting the host.
	t.Run("the only architecture the archive serves", func(t *testing.T) {
		s, archive := aptProfileServerWith(t, "amd64", aptProfilePackages(), aptProfilePool(), "arm64")
		archive.setObject(gzPath("amd64"), "a body from a different sync")
		aptProfileBind(t, s, "web", audit.ExpansionBlock, "nginx")

		if names, _ := s.aptFilteredSuites(); len(names) != 0 {
			t.Fatalf("filtered codenames = %v, want none: the one architecture served did not verify", names)
		}
		if code, _ := mirrorGet(t, s, "/apt/dists/fixture-web/Release"); code != http.StatusNotFound {
			t.Errorf("GET the withdrawn codename's Release = %d, want 404", code)
		}
	})

	// Every declared architecture 404s, which a mirror produces by publishing
	// a Release ahead of the indexes it names. Dropping each in turn leaves a
	// Release carrying no Architectures: at all, and apt reads that the same
	// way it reads a suite that does not support the host.
	t.Run("every architecture the Release names", func(t *testing.T) {
		s, archive := aptProfileServerWith(t, "amd64", aptProfilePackages(), aptProfilePool(), "arm64")
		archive.removeObject(gzPath("amd64"))
		aptProfileBind(t, s, "web", audit.ExpansionBlock, "nginx")

		if names, _ := s.aptFilteredSuites(); len(names) != 0 {
			t.Fatalf("filtered codenames = %v, want none: the archive serves no architecture its Release names", names)
		}
	})

	// One broken beside one healthy, which is the case that separates the two
	// classes. Dropping arm64 here and serving amd64 alone is the outcome a
	// drop rule that tested err != nil rather than errUpstreamNotFound would
	// produce, and it signs a suite an operator was never told is short.
	t.Run("one architecture beside a healthy one", func(t *testing.T) {
		s, archive := aptProfileServerWith(t, "amd64", aptProfilePackages(), aptProfilePool(), "arm64")
		// The Release publishes a placeholder digest for arm64, so any body
		// at all under that path is an index against a digest it fails.
		archive.setObject(gzPath("arm64"), string(gzipFixture(aptProfilePackages())))
		aptProfileBind(t, s, "web", audit.ExpansionBlock, "nginx")

		if names, _ := s.aptFilteredSuites(); len(names) != 0 {
			t.Fatalf("filtered codenames = %v, want none: one architecture's index did not match the digest its own Release published", names)
		}
	})
}

// Requirement 7's server half: which codename a host reads is a fact only the
// running instance holds, so it answers with the stanza rather than leaving a
// client to pick one out of a list. Signed-By: is on it because the filtered
// index is signed, and [trusted=yes] would discard the reason it is.
func TestStatusNamesTheHostsOwnFilteredStanza(t *testing.T) {
	s, _ := aptProfileServer(t)
	f := aptProfileBind(t, s, "web", audit.ExpansionBlock, "nginx")

	code, body := f.get(t, "/api/v1/status")
	if code != http.StatusOK {
		t.Fatalf("GET /api/v1/status = %d, want 200", code)
	}
	var payload struct {
		Apt struct {
			Filtered []string            `json:"filtered"`
			Profile  string              `json:"profile"`
			Host     *aptsources.Sources `json:"host"`
		} `json:"apt"`
	}
	if err := json.Unmarshal([]byte(body), &payload); err != nil {
		t.Fatalf("parse status: %v", err)
	}
	if len(payload.Apt.Filtered) != 1 || payload.Apt.Filtered[0] != "fixture-web" {
		t.Fatalf("filtered codenames = %v, want [fixture-web]", payload.Apt.Filtered)
	}
	if payload.Apt.Profile != "web" {
		t.Errorf("status names profile %q for a host bound to web", payload.Apt.Profile)
	}
	if payload.Apt.Host == nil {
		t.Fatal("status names no stanza for a host whose profile scopes apt; bodega doctor --write-apt-sources has nothing to install")
	}
	if payload.Apt.Host.Suite != "fixture-web" {
		t.Errorf("the stanza names suite %q, want the host's own filtered codename", payload.Apt.Host.Suite)
	}
	if !strings.Contains(payload.Apt.Host.Deb822, "Signed-By: "+aptsources.ClientKeyringPath) {
		t.Errorf("the stanza carries no Signed-By:, so the client would need [trusted=yes]:\n%s", payload.Apt.Host.Deb822)
	}
	if strings.Contains(payload.Apt.Host.Deb822, "Trusted: yes") {
		t.Errorf("the stanza turns verification off for the source:\n%s", payload.Apt.Host.Deb822)
	}

	// An unidentified request is not handed a host's stanza. This instance
	// serves a generated suite, a mirrored codename and a filtered one, and
	// picking between them is nobody's guess to make.
	code, anon := mirrorGet(t, s, "/api/v1/status")
	if code != http.StatusOK {
		t.Fatalf("GET /api/v1/status unidentified = %d, want 200", code)
	}
	// A second decode into the same value would keep the pointer the first one
	// set, which is the shape of the bug this assertion exists to catch.
	var unidentified struct {
		Apt struct {
			Profile string              `json:"profile"`
			Host    *aptsources.Sources `json:"host"`
		} `json:"apt"`
	}
	if err := json.Unmarshal(anon, &unidentified); err != nil {
		t.Fatalf("parse status: %v", err)
	}
	if unidentified.Apt.Profile != "" {
		t.Errorf("an unidentified request resolved to profile %q", unidentified.Apt.Profile)
	}
	if unidentified.Apt.Host != nil {
		t.Errorf("an unidentified request was named a suite to read: %q", unidentified.Apt.Host.Suite)
	}
}

// A pin becomes real for apt through the index, not through a 403. The
// paragraph at the version the profile does not permit is simply absent, which
// is what apt reports as a package held back.
//
// htop is listed beside it and floats, so the filter keeps something: a
// profile whose every entry refuses every paragraph withdraws the codename
// instead, which is the case below this one.
func TestAConstraintDropsTheVersionFromTheFilteredIndex(t *testing.T) {
	s, _ := aptProfileServer(t)
	rule := closedRule(manifest.TypeApt, audit.VersionFloating, audit.ExpansionBlock)
	rule.AptBase = mirroredCodename
	bindProfile(t, s, "pinned", "pinned-host", []audit.ProfileTypeRule{rule}, []audit.ProfileEntry{
		{Type: manifest.TypeApt, Name: "nginx", Constraint: manifest.ConstraintExact, Version: "1.20.0-1"},
		{Type: manifest.TypeApt, Name: "htop"},
	})
	s.rebuildAptSnapshot(context.Background())

	index := aptProfileIndex(t, s, "fixture-pinned")
	if strings.Contains(index, "Package: nginx") {
		t.Errorf("the filtered index carries a version the profile's pin refuses:\n%s", index)
	}
	if !strings.Contains(index, "Package: htop") {
		t.Errorf("one entry's pin took another entry's package with it:\n%s", index)
	}
}

// A profile that lists apt packages and keeps no paragraph is a name matching
// no source in the base, or a pin no paragraph carries. Served, it is an empty
// Packages under bodega's signature: every package on the host reported kept
// back, and one Info line carrying the counts as the only trace. The codename
// is withdrawn instead, which fails apt update on the source line the operator
// installed.
//
// Closed with nothing listed is the case this must not catch. It permits
// nothing on purpose, and an empty index is the correct service of it.
func TestAPinNoParagraphCarriesWithdrawsTheCodename(t *testing.T) {
	s, _ := aptProfileServer(t)
	var logged bytes.Buffer
	s.logger = slog.New(slog.NewTextHandler(&logged, &slog.HandlerOptions{Level: slog.LevelError}))
	rule := closedRule(manifest.TypeApt, audit.VersionFloating, audit.ExpansionBlock)
	rule.AptBase = mirroredCodename
	bindProfile(t, s, "pinned", "pinned-host", []audit.ProfileTypeRule{rule}, []audit.ProfileEntry{
		{Type: manifest.TypeApt, Name: "nginx", Constraint: manifest.ConstraintExact, Version: "1.20.0-1"},
	})
	s.rebuildAptSnapshot(context.Background())

	code, body := mirrorGet(t, s, "/apt/dists/fixture-pinned/main/binary-amd64/Packages")
	if code == http.StatusOK && len(bytes.TrimSpace(body)) == 0 {
		t.Fatalf("an empty Packages was signed and served: the host is told its whole installed set no longer exists")
	}
	if code != http.StatusNotFound {
		t.Errorf("GET the filtered Packages for a profile whose pin matches nothing = %d, want 404", code)
	}
	if !strings.Contains(logged.String(), "kept none") {
		t.Errorf("the withdrawal was not logged at Error, so nothing tells the operator why apt update started failing:\n%s", logged.String())
	}
}

// Closed with nothing listed is the deliberate empty set, and it still serves:
// the guard above must separate "permits nothing on purpose" from "permits
// nothing by accident".
func TestAClosedAptRuleWithNoEntriesStillServesItsEmptyIndex(t *testing.T) {
	s, _ := aptProfileServer(t)
	rule := closedRule(manifest.TypeApt, audit.VersionFloating, audit.ExpansionBlock)
	rule.AptBase = mirroredCodename
	bindProfile(t, s, "none", "none-host", []audit.ProfileTypeRule{rule}, nil)
	s.rebuildAptSnapshot(context.Background())

	code, body := mirrorGet(t, s, "/apt/dists/fixture-none/main/binary-amd64/Packages")
	if code != http.StatusOK {
		t.Fatalf("GET the filtered Packages for a profile listing nothing = %d, want 200", code)
	}
	if len(bytes.TrimSpace(body)) != 0 {
		t.Errorf("a profile listing no apt package was served paragraphs:\n%s", body)
	}
}

// A base no upstream archive serves is a control the operator believes they
// set. It has to leave no codename behind rather than a half-built one.
func TestAProfileOverAnUnmirroredBaseServesNothing(t *testing.T) {
	s, _ := aptProfileServer(t)
	rule := closedRule(manifest.TypeApt, audit.VersionFloating, audit.ExpansionBlock)
	rule.AptBase = "nosuchcodename"
	bindProfile(t, s, "stray", "stray-host", []audit.ProfileTypeRule{rule},
		[]audit.ProfileEntry{{Type: manifest.TypeApt, Name: "nginx"}})
	s.rebuildAptSnapshot(context.Background())

	if code, _ := mirrorGet(t, s, "/apt/dists/nosuchcodename-stray/Release"); code != http.StatusNotFound {
		t.Errorf("a profile over a base nothing mirrors was served a codename = %d, want 404", code)
	}
	if names, _ := s.aptFilteredSuites(); len(names) != 0 {
		t.Errorf("filtered codenames = %v, want none", names)
	}
}

// filterAptPackages is the one place binary and source identity could
// disagree, so it gets a direct case as well as the served ones above.
func TestFilterKeepsASourcesBinariesAndDropsTheRest(t *testing.T) {
	d := &audit.ProfileDetail{
		Profile: audit.Profile{Name: "web"},
		Types: []audit.ProfileTypeRule{{
			Type: manifest.TypeApt, Membership: audit.MembershipClosed,
			VersionDefault: audit.VersionFloating, Expansion: audit.ExpansionBlock,
			AptBase: mirroredCodename,
		}},
		Entries: []audit.ProfileEntry{{Type: manifest.TypeApt, Name: "nginx"}},
	}
	out, kept, dropped, err := filterAptPackages([]byte(aptProfilePackages()), entitle.New(d))
	if err != nil {
		t.Fatalf("filter a well-formed index: %v", err)
	}
	if kept != 2 || dropped != 1 {
		t.Errorf("kept/dropped = %d/%d, want 2/1", kept, dropped)
	}
	// Package:, not a bare "htop": the kept nginx paragraph names htop in its
	// Depends:, which the filter leaves alone for apt to fail to resolve.
	if strings.Contains(string(out), "Package: htop") {
		t.Errorf("filtered output carries a package outside the set:\n%s", out)
	}
	if !strings.Contains(string(out), "Package: nginx-common") {
		t.Errorf("filtered output dropped a binary of a source the profile lists:\n%s", out)
	}
}

// Requirement 4 and 8's second case, on the document. The apt-visible outcome
// is TestRealAptHoldsBackTheDependentPackage, which drives a real apt under
// the apt_integration tag; this is the cheap half, and it is the assertion
// that fails the day the filter starts pulling a dependency in behind the
// profile's back rather than leaving apt to hold the dependent package.
func TestADependencyOutsideTheBaselineIsFilteredOut(t *testing.T) {
	s, _ := aptProfileServer(t)
	aptProfileBind(t, s, "web", audit.ExpansionBlock, "nginx")

	index := aptProfileIndex(t, s, "fixture-web")
	if !strings.Contains(index, "\nDepends: htop\n") {
		t.Errorf("the dependent paragraph lost its Depends:, so the filter rewrote a dependency rather than leaving it for apt to resolve:\n%s", index)
	}
	if strings.Contains(index, "Package: htop") {
		t.Errorf("the filtered index offers the dependency the profile does not list, so apt installs it instead of holding nginx back:\n%s", index)
	}
	if !strings.Contains(index, "Package: nginx-common") {
		t.Errorf("the package with no dependency outside the baseline was dropped too, which is the whole upgrade failing rather than one package held:\n%s", index)
	}
}

// Requirement 1 has one derivation per profile, and ProfileAptCodename joins
// two names that each carry hyphens: "security-web" over noble and "web" over
// noble-security both derive noble-security-web. Serving one of them hands the
// other profile's hosts an index filtered for a set they are not in, and the
// 403 arrives at the pool mid-transaction, which is what this file exists to
// avoid. Neither is served, and the log names the rename that fixes it.
func TestTwoProfilesDerivingOneCodenameServeNeither(t *testing.T) {
	s, archive := aptProfileServer(t)
	var logged bytes.Buffer
	s.logger = slog.New(slog.NewTextHandler(&logged, &slog.HandlerOptions{Level: slog.LevelError}))
	s.cfg.AptUpstreams["fixture-a"] = []config.AptUpstream{{URL: archive.URL()}}

	aptProfileBindBase(t, s, "a-b", mirroredCodename, audit.ExpansionBlock, "nginx")
	aptProfileBindBase(t, s, "b", "fixture-a", audit.ExpansionBlock, "htop")

	if names, _ := s.aptFilteredSuites(); len(names) != 0 {
		t.Errorf("filtered codenames = %v, want none: one of the two profiles is being served the other's filter", names)
	}
	if code, _ := mirrorGet(t, s, "/apt/dists/fixture-a-b/InRelease"); code != http.StatusNotFound {
		t.Errorf("GET the colliding codename = %d, want 404", code)
	}
	for _, want := range []string{"fixture-a-b", "a-b over fixture", "b over fixture-a"} {
		if !strings.Contains(logged.String(), want) {
			t.Errorf("the log does not name %q, so an operator reading it cannot tell which two profiles to rename:\n%s", want, logged.String())
		}
	}
}

// A truncated index is the failure mode this file's opening paragraph calls
// worse than no control: every package past the break is reported to the fleet
// as kept back, and the counts read exactly like a correct run of a shorter
// index. The codename is withdrawn instead, which fails apt update on the line
// the operator installed.
func TestAMalformedParagraphWithdrawsTheCodenameRatherThanTruncatingIt(t *testing.T) {
	s, archive := aptProfileServer(t)
	aptProfileBind(t, s, "all", audit.ExpansionBlock, "nginx", "htop")
	if index := aptProfileIndex(t, s, "fixture-all"); !strings.Contains(index, "Package: htop") {
		t.Fatalf("the profile lists every source and its index is already short:\n%s", index)
	}

	// An orphan continuation line ahead of the last stanza: ParseStreamRaw
	// stops there, so a filter that returned what it had would drop htop and
	// log kept=2 dropped=1, which is what a correct filter of this fixture
	// logs for the profile that lists nginx alone.
	good := aptProfilePackages()
	broken := strings.Replace(good, "Package: htop", " orphan continuation\nPackage: htop", 1)
	if broken == good {
		t.Fatal("the fixture no longer carries the stanza this test corrupts")
	}
	kr, err := aptsign.Generate("fixture archive", "archive@fixture.invalid", aptsign.KeyEd25519)
	if err != nil {
		t.Fatalf("generate upstream key: %v", err)
	}
	for rel, body := range fixtureDists(t, kr, broken) {
		archive.setObject(rel, body)
	}
	// The upstream documents are cached for metadata_ttl, and this is the same
	// rebuild from apt's point of view.
	s.cache.MetadataTTL = 0
	s.rebuildAptSnapshot(context.Background())

	code, body := mirrorGet(t, s, "/apt/dists/fixture-all/main/binary-amd64/Packages")
	if code == http.StatusOK && !strings.Contains(string(body), "Package: htop") {
		t.Fatalf("a truncated index was signed and served: htop is absent from a document bodega vouches for, with no error anywhere:\n%s", body)
	}
	if code != http.StatusNotFound {
		t.Errorf("GET the filtered Packages after an unparsable upstream = %d, want 404", code)
	}
}

// The filtered index and the pool predicate answer one question, so they have
// to compare one version. The filter closes the name over the source and the
// version over the paragraph's own Version:, because the pool has a .deb
// filename and no index to resolve a source version in; a filter judging the
// source version instead offers a binNMU's binary and lets the backstop refuse
// it after apt has resolved a transaction, which is the outcome this whole
// shape exists to avoid.
//
// Asserted as an invariant over the served document rather than on a package
// list: every Filename the index offers is served, and every artifact it
// dropped is refused, whichever version the operator pinned.
func TestEveryArtifactTheFilteredIndexOffersIsServedFromThePool(t *testing.T) {
	for _, pin := range []string{profileNginxVersion, profileNginxVersion + "+b1"} {
		t.Run("pin="+pin, func(t *testing.T) {
			s, _ := aptProfileServer(t)
			rule := closedRule(manifest.TypeApt, audit.VersionFloating, audit.ExpansionBlock)
			rule.AptBase = mirroredCodename
			f := bindProfile(t, s, "pinned", "pinned-host", []audit.ProfileTypeRule{rule}, []audit.ProfileEntry{
				{Type: manifest.TypeApt, Name: "nginx", Constraint: manifest.ConstraintExact, Version: pin},
				{Type: manifest.TypeApt, Name: "htop"},
			})
			s.rebuildAptSnapshot(context.Background())

			index := aptProfileIndex(t, s, "fixture-pinned")
			offered := map[string]bool{}
			for _, line := range strings.Split(index, "\n") {
				if rest, ok := strings.CutPrefix(line, "Filename: "); ok {
					offered[rest] = true
				}
			}
			if len(offered) == 0 {
				t.Fatalf("the filtered index offers nothing, so the invariant below is vacuous:\n%s", index)
			}
			for _, deb := range []string{profileNginxDeb, profileNginxCommonDeb, profileHtopDeb} {
				code, _ := f.get(t, "/apt/"+deb)
				switch {
				case offered[deb] && code != http.StatusOK:
					t.Errorf("the index offers %s and the pool answered %d: apt resolves a transaction against the index and takes that refusal mid-run", deb, code)
				case !offered[deb] && code != http.StatusForbidden:
					t.Errorf("the index omits %s and the pool answered %d, so the backstop is not behind the filter", deb, code)
				}
			}
			// The binNMU is the one artifact whose two versions differ, so a
			// pin naming either one has to leave it on a single side of the
			// line rather than offered here and refused there.
			if offered[profileNginxCommonDeb] != (pin == profileNginxVersion+"+b1") {
				t.Errorf("pin %s offered the binNMU binary = %v; the index and the .deb filename carry one version between them",
					pin, offered[profileNginxCommonDeb])
			}
		})
	}
}

// sha256Hex, bytesReader and mustParseRelease are the three small readers the
// signature assertion needs; each is one line at the call site and unreadable
// there.
func sha256Hex(body string) string {
	sum := sha256.Sum256([]byte(body))
	return hex.EncodeToString(sum[:])
}

func bytesReader(b []byte) io.Reader { return bytes.NewReader(b) }

func mustParseRelease(t *testing.T, body []byte) map[string]string {
	t.Helper()
	fields, err := deb822.ParseSingle(body)
	if err != nil {
		t.Fatalf("parse the signed Release: %v", err)
	}
	return fields
}

// aptPoolSourceName is what makes the backstop close over the same identity
// the filter did, and it reads a path rather than an index.
func TestAptPoolSourceName(t *testing.T) {
	cases := map[string]string{
		profileNginxCommonDeb:                             "nginx",
		"pool/universe/libf/libfoo/libfoo1_1.0_all.deb":   "libfoo",
		debianSecuritySSLDevDeb:                           "openssl",
		"pool/updates/main/o/openssl/x/libssl3_1_all.deb": "",
		"pool/extra/main/o/openssl/libssl3_1_all.deb":     "",
		"pool/main/n/nginx":                               "",
		"nginx_1.0_amd64.deb":                             "",
		// A named archive's path gives what the default path gives.
		"ubuntu/" + profileNginxCommonDeb:                    "nginx",
		"debian/" + debianSecuritySSLDevDeb:                  "openssl",
		"debian/pool/extra/main/o/openssl/libssl3_1_all.deb": "",
	}
	for in, want := range cases {
		if got := aptPoolSourceName(in); got != want {
			t.Errorf("aptPoolSourceName(%q) = %q, want %q", in, got, want)
		}
	}
}

// A closed membership at the default expansion reaches the same end state the
// open-membership refusal above exists to prevent, by the other road: Covers
// permits every package the profile does not list under warn and ignore, so
// the filter keeps every paragraph and the codename would serve the archive's
// own index byte for byte under bodega's signature. The host would stop
// verifying against the distro keyring it already trusts, and the pool would
// drop from public to private, for no filtering at all.
func TestAClosedAptRuleAtTheDefaultExpansionServesNoFilteredCodename(t *testing.T) {
	for _, expansion := range []string{audit.ExpansionWarn, audit.ExpansionIgnore, ""} {
		t.Run("expansion="+expansionLabel(expansion), func(t *testing.T) {
			s, _ := aptProfileServer(t)
			var logged bytes.Buffer
			s.logger = slog.New(slog.NewTextHandler(&logged, &slog.HandlerOptions{Level: slog.LevelError}))
			f := aptProfileBind(t, s, "web", expansion, "nginx")

			if names, _ := s.aptFilteredSuites(); len(names) != 0 {
				t.Errorf("filtered codenames = %v, want none: the document under them is the upstream index re-signed", names)
			}
			if code, _ := mirrorGet(t, s, "/apt/dists/"+mirroredCodename+"-web/InRelease"); code != http.StatusNotFound {
				t.Errorf("GET the filtered codename = %d, want 404", code)
			}
			if !strings.Contains(logged.String(), "web") || !strings.Contains(logged.String(), "expansion") {
				t.Errorf("the withdrawal is not in the log, so the operator sees a codename that never appears:\n%s", logged.String())
			}

			// The mirrored codename still serves, upstream signature intact,
			// and the pool keeps its shared-cache grant: nothing gates it.
			code, served := f.get(t, "/apt/dists/"+mirroredCodename+"/main/binary-amd64/Packages")
			if code != http.StatusOK || string(served) != aptProfilePackages() {
				t.Errorf("the mirrored index was not left alone: code=%d", code)
			}
			if code, _ := f.get(t, "/apt/"+profileHtopDeb); code != http.StatusOK {
				t.Errorf("pool fetch = %d, want 200: the pool is gated for a profile with no filtered index behind it", code)
			}
		})
	}
}

// The mechanism behind the withdrawal above, asserted on the filter itself so
// the reason cannot drift from the rule: under warn the permitted set is every
// package in the archive, and what comes out is the bytes that went in.
func TestTheFilterUnderTheDefaultExpansionWouldCopyTheUpstreamIndexVerbatim(t *testing.T) {
	upstream := aptProfilePackages()
	for _, expansion := range []string{audit.ExpansionWarn, audit.ExpansionIgnore, ""} {
		d := &audit.ProfileDetail{
			Profile: audit.Profile{Name: "web"},
			Types: []audit.ProfileTypeRule{{
				Type: manifest.TypeApt, Membership: audit.MembershipClosed,
				VersionDefault: audit.VersionFloating, Expansion: expansion,
				AptBase: mirroredCodename,
			}},
			Entries: []audit.ProfileEntry{{Type: manifest.TypeApt, Name: "nginx"}},
		}
		p := entitle.New(d)
		if base, refused := p.AptScope(); base != "" || refused == "" {
			t.Fatalf("expansion %q: AptScope = (%q, %q), want no base and a reason", expansion, base, refused)
		}
		filtered, _, dropped, err := filterAptPackages([]byte(upstream), p)
		if err != nil {
			t.Fatalf("expansion %q: filter: %v", expansion, err)
		}
		if dropped != 0 || string(filtered) != upstream {
			t.Errorf("expansion %q: the filter dropped %d paragraphs; this case is a refusal precisely because it drops none", expansion, dropped)
		}
	}
}

// expansionLabel names the empty expansion in a subtest title, where "" would
// render as a bare slash.
func expansionLabel(s string) string {
	if s == "" {
		return "unset"
	}
	return s
}

// ---- a suite bodega built from its own catalog ------------------------------
//
// The filtered-codename tests above all derive from a mirrored base. A suite
// built from bodega's own manifest entries derives from nothing, has no second
// name to be served under, and is what the fleet actually reads: B59 measured a
// bound host reading the whole catalog off one its profile entitled none of.

const (
	generatedHelloDeb = "pool/main/h/hello/hello_2.10-5build1_amd64.deb"
	generatedHtopDeb  = "pool/main/h/htop/htop_3.3.0-4build1_amd64.deb"
)

// generatedSuiteServer serves one manifest-built suite holding two packages
// from two sources, each with its .deb in bodega's own pool.
//
// Two, because a profile listing one of them is the only fixture that tells a
// filter apart from a server that serves nothing: an index filtered to empty
// and an index that was never generated read the same from the client side.
func generatedSuiteServer(t *testing.T) *Server {
	t.Helper()
	s := newDiscoveryServer(t)
	s.cache = CacheConfig{Enabled: true, MetadataTTL: time.Hour}

	pool, ok := s.stores.ForType(manifest.TypeApt).(*storage.Memory)
	if !ok {
		t.Fatal("the apt object store is not the in-memory one; the pool fetch below would have nothing to answer from")
	}
	for name, spec := range map[string]struct{ version, poolPath string }{
		"hello": {"2.10-5build1", generatedHelloDeb},
		"htop":  {"3.3.0-4build1", generatedHtopDeb},
	} {
		body := "\x21<arch>\n" + name + " bytes"
		sum := sha256.Sum256([]byte(body))
		if err := s.store.AddVersion(t.Context(), manifest.TypeApt, name, manifest.VersionEntry{
			Version:      spec.version,
			SourceName:   name,
			ArtifactSize: int64(len(body)),
			Metadata: map[string]string{
				"Architecture": "amd64",
				"_pool_path":   spec.poolPath,
				"_sha256":      hex.EncodeToString(sum[:]),
			},
		}); err != nil {
			t.Fatalf("add %s: %v", name, err)
		}
		pool.Seed(manifest.AptKey(spec.poolPath), body)
	}
	if err := s.store.SaveIndex(t.Context()); err != nil {
		t.Fatalf("save index: %v", err)
	}
	s.rebuildAptSnapshot(t.Context())
	return s
}

// generatedSuiteBind writes a profile that closes apt with no base at all,
// which is the shape an operator gets from `bodega profile set <p> apt
// --membership closed --expansion block` on an instance that mirrors nothing.
func generatedSuiteBind(t *testing.T, s *Server, name string, packages ...string) *profileFixture {
	t.Helper()
	entries := make([]audit.ProfileEntry, 0, len(packages))
	for _, p := range packages {
		entries = append(entries, audit.ProfileEntry{Type: manifest.TypeApt, Name: p})
	}
	f := bindProfile(t, s, name, name+"-host",
		[]audit.ProfileTypeRule{closedRule(manifest.TypeApt, audit.VersionFloating, audit.ExpansionBlock)}, entries)
	s.rebuildAptSnapshot(t.Context())
	return f
}

// Requirement 1. The generated Packages and the Release that vouches for it
// carry one stanza per entitled package and no others, for the host whose
// profile says so and for that host alone.
func TestGeneratedSuiteCarriesOnlyWhatTheProfileEntitles(t *testing.T) {
	s := generatedSuiteServer(t)
	f := generatedSuiteBind(t, s, "web", "hello")

	code, index := f.get(t, "/apt/dists/noble/main/binary-amd64/Packages")
	if code != http.StatusOK {
		t.Fatalf("GET the generated Packages as a bound host = %d, want 200", code)
	}
	if !strings.Contains(index, "Package: hello\n") {
		t.Errorf("the profile's own package is missing from its index:\n%s", index)
	}
	if strings.Contains(index, "Package: htop") {
		t.Errorf("the index publishes htop, which the profile does not list:\n%s", index)
	}
	if got := strings.Count("\n"+index, "\nPackage: "); got != 1 {
		t.Errorf("the index carries %d stanzas, want one per entitled package:\n%s", got, index)
	}

	// The Release a client checks the body against has to be the same host's.
	// A filtered Packages under a Release digesting the unfiltered one is a
	// hash mismatch, which apt reports as a corrupt archive.
	code, release := f.get(t, "/apt/dists/noble/Release")
	if code != http.StatusOK {
		t.Fatalf("GET the generated Release as a bound host = %d, want 200", code)
	}
	if got := aptReleaseDigests(mustParseRelease(t, []byte(release)))["main/binary-amd64/Packages"]; got != sha256Hex(index) {
		t.Errorf("the Release names %s for Packages and the body this host was served hashes to %s", got, sha256Hex(index))
	}

	// An unbound host is governed by nothing and still reads the catalog. The
	// filter is a profile's view, not a new fleet-wide subtraction.
	if _, body := mirrorGet(t, s, "/apt/dists/noble/main/binary-amd64/Packages"); !strings.Contains(string(body), "Package: htop") {
		t.Errorf("an unprofiled host lost htop; the view must not replace the suite:\n%s", body)
	}
}

// Requirement 2 and 4. The backstop behind that index: a client that composed
// the pool URL without reading one is refused, and the refusal is answerable
// from the server rather than only from whatever the client printed.
func TestPoolRefusesADebOutsideAProfileThatNamesNoBase(t *testing.T) {
	s := generatedSuiteServer(t)
	f := generatedSuiteBind(t, s, "web", "hello")

	code, body := f.get(t, "/apt/"+generatedHtopDeb)
	if code != http.StatusForbidden {
		t.Fatalf("pool fetch outside the profile = %d, want 403", code)
	}
	if !strings.Contains(body, entitle.RefusalMembership) {
		t.Errorf("the refusal does not name which rule said no:\n%s", body)
	}
	row := profileDenial(t, s, audit.DenialProfileMembership)
	if row.PkgName != "htop" {
		t.Errorf("denial row names package %q, want htop", row.PkgName)
	}
	if got := denialDetails(t, row)["profile"]; got != "web" {
		t.Errorf("denial row names profile %q, want web: a 403 a client reports as a download failure has to be answerable from the row", got)
	}

	// The entitled package still serves, which is the difference between a
	// backstop and an outage.
	if code, _ := f.get(t, "/apt/"+generatedHelloDeb); code != http.StatusOK {
		t.Fatalf("pool fetch inside the profile = %d, want 200", code)
	}
}

const (
	// The pocket republishes both sources at a newer version, which is what
	// -updates is: the fix a stock host already runs and the base never sees.
	pocketNginxVersion = "1.24.0-2ubuntu7.2"
	pocketNginxDeb     = "pool/main/n/nginx/nginx_1.24.0-2ubuntu7.2_amd64.deb"
	pocketHtopDeb      = "pool/main/h/htop/htop_3.3.0-4ubuntu0.1_amd64.deb"
)

// aptProfilePocketPackages is the base fixture's index at the pocket's
// versions, with Filename moved to match, so nothing in it is published by
// the base.
func aptProfilePocketPackages() string {
	return strings.NewReplacer(profileNginxVersion, pocketNginxVersion, "3.3.0-4build1", "3.3.0-4ubuntu0.1").Replace(aptProfilePackages())
}

// aptProfileAddPocket publishes pocket's dists/ tree on archive with the
// pocket's own index, serves its pool objects, and mirrors it.
func aptProfileAddPocket(t *testing.T, s *Server, archive *fixtureArchive, pocket string) {
	t.Helper()
	kr, err := aptsign.Generate("fixture archive", "archive@fixture.invalid", aptsign.KeyEd25519)
	if err != nil {
		t.Fatalf("generate upstream key: %v", err)
	}
	for rel, body := range fixtureDistsArch(t, kr, aptProfilePocketPackages(), "amd64") {
		archive.setObject(strings.Replace(rel, "dists/"+mirroredCodename+"/", "dists/"+pocket+"/", 1), body)
	}
	// The pocket's paragraphs are the base's with the versions rewritten, so
	// they list the base's digests, and its .debs are those bytes.
	archive.setObject(pocketNginxDeb, aptProfilePool()[profileNginxDeb])
	archive.setObject(pocketHtopDeb, aptProfilePool()[profileHtopDeb])
	s.cfg.AptUpstreams[pocket] = []config.AptUpstream{{URL: archive.URL()}}
}

// aptProfileAddDebianPocket publishes pocket's dists/ tree the way Debian
// does: a Release whose Components: line is components, digesting the pocket's
// index under main/ in each compression exts names and serving only those.
func aptProfileAddDebianPocket(t *testing.T, s *Server, archive *fixtureArchive, pocket, components string, exts ...string) {
	t.Helper()
	packages := aptProfilePocketPackages()
	rest := "main/binary-amd64/Packages"
	digests := []string{}
	for _, ext := range exts {
		var body []byte
		switch ext {
		case ".gz":
			body = gzipFixture(packages)
		case ".xz":
			var buf bytes.Buffer
			xw, err := xz.NewWriter(&buf)
			if err != nil {
				t.Fatalf("xz writer: %v", err)
			}
			_, _ = io.WriteString(xw, packages)
			if err := xw.Close(); err != nil {
				t.Fatalf("xz close: %v", err)
			}
			body = buf.Bytes()
		default:
			body = []byte(packages)
		}
		sum := sha256.Sum256(body)
		digests = append(digests, fmt.Sprintf(" %s %d %s%s", hex.EncodeToString(sum[:]), len(body), rest, ext))
		archive.setObject("dists/"+pocket+"/"+rest+ext, string(body))
	}
	archive.setObject("dists/"+pocket+"/Release", strings.Join(append([]string{
		"Origin: Debian",
		"Suite: " + pocket,
		"Codename: " + pocket,
		"Components: " + components,
		"Architectures: amd64",
		"SHA256:",
	}, append(digests, "")...), "\n"))
	// The pocket's paragraphs are the base's with the versions rewritten, so
	// they list the base's digests, and its .debs are those bytes.
	archive.setObject(pocketNginxDeb, aptProfilePool()[profileNginxDeb])
	archive.setObject(pocketHtopDeb, aptProfilePool()[profileHtopDeb])
	s.cfg.AptUpstreams[pocket] = []config.AptUpstream{{URL: archive.URL()}}
}

// B151: Debian's -updates and -security pockets digest Packages.xz and no .gz,
// and debian-security names its components updates/main over a bare main/
// tree. Each derives a filtered codename carrying the bare component and the
// pocket's own index, and a Release digesting every compression builds the
// same one.
func TestFilteredCodenameReadsADebianPocket(t *testing.T) {
	for _, tc := range []struct {
		name, pocket, components string
		exts                     []string
	}{
		{"xz alone", mirroredCodename + "-updates", "main", []string{".xz"}},
		{"updates/ components", mirroredCodename + "-security", "updates/main", []string{".xz"}},
		{"every compression", mirroredCodename + "-backports", "main", []string{"", ".gz", ".xz"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, archive := aptProfileServer(t)
			aptProfileBind(t, s, "web", audit.ExpansionBlock, "nginx")
			aptProfileAddDebianPocket(t, s, archive, tc.pocket, tc.components, tc.exts...)
			s.rebuildAptSnapshot(context.Background())

			codename := tc.pocket + "-web"
			if _, byCodename := s.aptFilteredSuites(); byCodename[codename] != "web" {
				t.Fatalf("filtered codenames = %v, want %s for web", byCodename, codename)
			}
			code, release := mirrorGet(t, s, "/apt/dists/"+codename+"/Release")
			if code != http.StatusOK {
				t.Fatalf("GET the %s Release = %d, want 200", codename, code)
			}
			if got := mustParseRelease(t, release)["Components"]; got != "main" {
				t.Errorf("the %s Release names Components %q, want main", codename, got)
			}
			if index := aptProfileIndex(t, s, codename); !strings.Contains(index, "Version: "+pocketNginxVersion+"\n") || strings.Contains(index, "Package: htop") {
				t.Errorf("%s Packages =\n%s\nwant the pocket's nginx and no htop", codename, index)
			}
		})
	}
}

// B145 R1, R5: a profile over a base derives one codename for the base and one
// for each pocket mirrored beside it, each filtered from its own suite. The
// pocket's codename carries the pocket's version of a permitted source and
// none of the base's, which is what makes a -dev package installable.
func TestFilteredCodenamesCoverTheBasesPockets(t *testing.T) {
	s, archive := aptProfileServer(t)
	aptProfileBind(t, s, "web", audit.ExpansionBlock, "nginx")
	aptProfileAddPocket(t, s, archive, mirroredCodename+"-updates")
	s.rebuildAptSnapshot(context.Background())

	_, byCodename := s.aptFilteredSuites()
	if len(byCodename) != 2 || byCodename["fixture-web"] != "web" || byCodename["fixture-updates-web"] != "web" {
		t.Fatalf("filtered codenames = %v, want fixture-web and fixture-updates-web for web", byCodename)
	}
	for _, ps := range s.aptProfileSuites(s.aptProfileViews(context.Background())) {
		want := strings.TrimSuffix(ps.codename, "-web")
		if ps.base != want || ps.scope != mirroredCodename {
			t.Errorf("%s reads %s scoped to %s, want %s scoped to %s", ps.codename, ps.base, ps.scope, want, mirroredCodename)
		}
	}

	pocket := aptProfileIndex(t, s, "fixture-updates-web")
	if !strings.Contains(pocket, "Version: "+pocketNginxVersion+"\n") || strings.Contains(pocket, "Package: htop") {
		t.Errorf("fixture-updates-web Packages =\n%s\nwant the pocket's nginx and no htop", pocket)
	}
	if strings.Contains(pocket, "Version: "+profileNginxVersion+"\n") {
		t.Errorf("fixture-updates-web carries the base's nginx: it was filtered from the wrong suite")
	}
	if base := aptProfileIndex(t, s, "fixture-web"); strings.Contains(base, pocketNginxVersion) {
		t.Errorf("fixture-web carries the pocket's nginx: it was filtered from the wrong suite")
	}
}

// B145 R4, R5: the plan for a profile-bound host writes the base's filtered
// codename and each pocket's, in Ubuntu's order, as one signed stanza. The
// file at the record's URL is the one whose digest the record carries.
func TestClientAptPlanWritesThePocketsFilteredCodenames(t *testing.T) {
	s, archive := aptProfileServer(t)
	f := aptProfileBind(t, s, "web", audit.ExpansionBlock, "nginx")
	aptProfileAddPocket(t, s, archive, mirroredCodename+"-security")
	aptProfileAddPocket(t, s, archive, mirroredCodename+"-updates")
	s.rebuildAptSnapshot(context.Background())

	recs := planRecordFor(planJSON(t, s, f.token, "os=linux"), manifest.TypeApt)
	if len(recs) == 0 || recs[0].Action != planInstall {
		t.Fatalf("plan = %+v, want the filtered stanza installed", recs)
	}
	u, err := url.Parse(recs[0].URL)
	if err != nil {
		t.Fatalf("parse record URL %q: %v", recs[0].URL, err)
	}
	code, body := clientGet(t, s, f.token, u.RequestURI())
	if code != http.StatusOK {
		t.Fatalf("GET %s = %d: %s", u.RequestURI(), code, body)
	}
	if sum := sha256.Sum256([]byte(body)); hex.EncodeToString(sum[:]) != recs[0].SHA256 {
		t.Errorf("the file at %s does not match the digest its record carries", recs[0].URL)
	}
	if !strings.Contains(body, "Suites: fixture-web fixture-updates-web fixture-security-web\n") || !strings.Contains(body, "Signed-By: ") {
		t.Errorf("sources file =\n%s\nwant Suites: fixture-web fixture-updates-web fixture-security-web, signed", body)
	}
}

// B145 R3, R4: a pocket whose upstream read fails withdraws that pocket's
// codename alone, logged with the pocket it read, and the plan refuses the
// host naming it rather than write a stanza that stops its security fixes.
func TestAFailedPocketReadWithdrawsThatPocketAlone(t *testing.T) {
	s, archive := aptProfileServer(t)
	f := aptProfileBind(t, s, "web", audit.ExpansionBlock, "nginx")
	aptProfileAddPocket(t, s, archive, mirroredCodename+"-updates")
	// Mirrored and never published: the Release read 404s.
	s.cfg.AptUpstreams[mirroredCodename+"-security"] = []config.AptUpstream{{URL: archive.URL()}}
	var logged bytes.Buffer
	s.logger = slog.New(slog.NewTextHandler(&logged, &slog.HandlerOptions{Level: slog.LevelInfo}))
	s.rebuildAptSnapshot(context.Background())

	_, byCodename := s.aptFilteredSuites()
	if byCodename["fixture-web"] != "web" || byCodename["fixture-updates-web"] != "web" {
		t.Errorf("filtered codenames = %v, want fixture-web and fixture-updates-web kept", byCodename)
	}
	if _, ok := byCodename["fixture-security-web"]; ok {
		t.Errorf("fixture-security-web served from a pocket whose Release did not read")
	}
	var line string
	for _, l := range strings.Split(logged.String(), "\n") {
		if strings.Contains(l, "pocket=fixture-security") {
			line = l
		}
	}
	if !strings.Contains(line, "profile=web") || !strings.Contains(line, "error=") {
		t.Errorf("no log line names profile, pocket and error together:\n%s", logged.String())
	}

	recs := planRecordFor(planJSON(t, s, f.token, "os=linux"), manifest.TypeApt)
	if len(recs) != 1 || recs[0].Action != planRefuse {
		t.Fatalf("plan = %+v, want one refusal", recs)
	}
	if !strings.Contains(recs[0].Reason, "fixture-security") || strings.Contains(recs[0].Reason, "fixture-updates,") {
		t.Errorf("reason = %q, want it to name fixture-security alone", recs[0].Reason)
	}
}

// B145 R2: a pocket's codename collides like a base's. "web" over noble
// derives noble-security-web from noble-security, which is "security-web"
// over noble's own base codename, so neither is served and the log names both.
func TestAPocketCodenameCollisionDropsBothProfiles(t *testing.T) {
	s, archive := aptProfileServer(t)
	for _, c := range []string{"noble", "noble-security"} {
		s.cfg.AptUpstreams[c] = []config.AptUpstream{{URL: archive.URL()}}
	}
	aptProfileBindBase(t, s, "web", "noble", audit.ExpansionBlock, "nginx")
	aptProfileBindBase(t, s, "security-web", "noble", audit.ExpansionBlock, "nginx")
	var logged bytes.Buffer
	s.logger = slog.New(slog.NewTextHandler(&logged, &slog.HandlerOptions{Level: slog.LevelInfo}))

	got := map[string]string{}
	for _, ps := range s.aptProfileSuites(s.aptProfileViews(context.Background())) {
		got[ps.codename] = ps.profile + " over " + ps.base
	}
	if _, ok := got["noble-security-web"]; ok {
		t.Errorf("noble-security-web served as %s; two profiles derive it", got["noble-security-web"])
	}
	if got["noble-web"] != "web over noble" || got["noble-security-security-web"] != "security-web over noble-security" {
		t.Errorf("derived = %v, want each profile's other codenames kept", got)
	}
	for _, want := range []string{"codename=noble-security-web", "web over noble-security", "security-web over noble"} {
		if !strings.Contains(logged.String(), want) {
			t.Errorf("collision log missing %q:\n%s", want, logged.String())
		}
	}
}

// B145 R6: the pool gate admits a version only a pocket publishes when the
// profile permits its source, and refuses one it does not. The filtered
// codename is what told the host the version exists; the gate keys on the
// source and version alone, so a pocket is no wider a door than the base.
func TestPoolGateDecidesAPocketOnlyVersionByTheProfile(t *testing.T) {
	s, archive := aptProfileServer(t)
	f := aptProfileBind(t, s, "web", audit.ExpansionBlock, "nginx")
	aptProfileAddPocket(t, s, archive, mirroredCodename+"-updates")
	s.rebuildAptSnapshot(context.Background())

	if base := aptProfileIndex(t, s, "fixture-web"); strings.Contains(base, pocketNginxDeb) {
		t.Fatalf("the base publishes %s; the case needs a version the pocket alone carries", pocketNginxDeb)
	}
	if code, body := f.get(t, "/apt/"+pocketNginxDeb); code != http.StatusOK {
		t.Errorf("pool fetch of the pocket's nginx = %d, want 200: %s", code, body)
	}
	if code, _ := f.get(t, "/apt/"+pocketHtopDeb); code != http.StatusForbidden {
		t.Errorf("pool fetch of the pocket's htop = %d, want 403: the profile does not list it", code)
	}
}

const (
	universePdnsDeb  = "pool/universe/p/pdns/pdns-server_4.9.4-1_amd64.deb"
	universeRedisDeb = "pool/universe/r/redis/redis-server_7.0.15-1_amd64.deb"
)

// aptProfileAddUniverse republishes the fixture base with a universe
// component beside main, carrying pdns-server and redis-server, and serves
// both .debs. Stock Ubuntu keeps most of a server's stack there, which is why
// a filtered codename carrying main alone drops it.
func aptProfileAddUniverse(t *testing.T, archive *fixtureArchive) {
	t.Helper()
	stanza := func(pkg, source, version, poolPath string) string {
		return strings.Join([]string{
			"Package: " + pkg, "Source: " + source, "Version: " + version, "Architecture: amd64",
			"Filename: " + poolPath, "Size: " + strconv.Itoa(len("\x21<arch>\n"+pkg+" bytes")),
			"SHA256: " + sha256Hex("\x21<arch>\n"+pkg+" bytes"),
			"Description: fixture universe package", "", "",
		}, "\n")
	}
	universe := stanza("pdns-server", "pdns", "4.9.4-1", universePdnsDeb) + stanza("redis-server", "redis", "7.0.15-1", universeRedisDeb)
	main := aptProfilePackages()

	var digests []string
	base := "dists/" + mirroredCodename + "/"
	for _, c := range []struct{ comp, body string }{{"main", main}, {"universe", universe}} {
		rel := c.comp + "/binary-amd64/Packages"
		gz := gzipFixture(c.body)
		digests = append(digests,
			" "+sha256Hex(c.body)+" "+strconv.Itoa(len(c.body))+" "+rel,
			" "+sha256Hex(string(gz))+" "+strconv.Itoa(len(gz))+" "+rel+".gz")
		archive.setObject(base+rel, c.body)
		archive.setObject(base+rel+".gz", string(gz))
	}
	archive.setObject(base+"Release", strings.Join(append([]string{
		"Origin: Ubuntu", "Label: Ubuntu",
		"Suite: " + mirroredCodename, "Codename: " + mirroredCodename,
		"Components: main universe",
		"Architectures: amd64",
		"SHA256:",
	}, append(digests, "")...), "\n"))
	archive.setObject(universePdnsDeb, "\x21<arch>\npdns-server bytes")
	archive.setObject(universeRedisDeb, "\x21<arch>\nredis-server bytes")
}

// B150 R1, R2, R4: a base publishing main and universe yields a filtered
// codename carrying both, each filtered by the profile under its own path and
// each named in the signed Release, and the plan's stanza names both in the
// upstream's order. A profile permitting nginx from main and pdns from
// universe would otherwise lose pdns-server on the host it was learned from.
func TestAFilteredCodenameCarriesEveryComponentItsBaseMirrors(t *testing.T) {
	s, archive := aptProfileServer(t)
	aptProfileAddUniverse(t, archive)
	f := aptProfileBind(t, s, "web", audit.ExpansionBlock, "nginx", "pdns")

	mainIdx := aptProfileIndex(t, s, "fixture-web")
	if !strings.Contains(mainIdx, "Package: nginx\n") || strings.Contains(mainIdx, "Package: htop") {
		t.Errorf("main Packages =\n%s\nwant nginx and no htop", mainIdx)
	}
	code, universe := mirrorGet(t, s, "/apt/dists/fixture-web/universe/binary-amd64/Packages")
	if code != http.StatusOK {
		t.Fatalf("GET the filtered universe Packages = %d, want 200", code)
	}
	if !strings.Contains(string(universe), "Package: pdns-server\n") || strings.Contains(string(universe), "redis-server") {
		t.Errorf("universe Packages =\n%s\nwant pdns-server and no redis-server", universe)
	}

	code, release := mirrorGet(t, s, "/apt/dists/fixture-web/Release")
	if code != http.StatusOK {
		t.Fatalf("GET the filtered Release = %d, want 200", code)
	}
	parsed := mustParseRelease(t, release)
	if parsed["Components"] != "main universe" {
		t.Errorf("Release Components = %q, want %q", parsed["Components"], "main universe")
	}
	digests := aptReleaseDigests(parsed)
	if got := digests["main/binary-amd64/Packages"]; got != sha256Hex(mainIdx) {
		t.Errorf("Release digest for main = %s, served body hashes to %s", got, sha256Hex(mainIdx))
	}
	if got := digests["universe/binary-amd64/Packages"]; got != sha256Hex(string(universe)) {
		t.Errorf("Release digest for universe = %s, served body hashes to %s", got, sha256Hex(string(universe)))
	}

	recs := planRecordFor(planJSON(t, s, f.token, "os=linux"), manifest.TypeApt)
	if len(recs) == 0 || recs[0].Action != planInstall {
		t.Fatalf("plan = %+v, want the filtered stanza installed", recs)
	}
	u, err := url.Parse(recs[0].URL)
	if err != nil {
		t.Fatalf("parse record URL %q: %v", recs[0].URL, err)
	}
	code, body := clientGet(t, s, f.token, u.RequestURI())
	if code != http.StatusOK {
		t.Fatalf("GET %s = %d: %s", u.RequestURI(), code, body)
	}
	if !strings.Contains(body, "Suites: fixture-web\nComponents: main universe\n") {
		t.Errorf("sources file =\n%s\nwant Components: main universe on the filtered stanza", body)
	}
}

// B150 R3: the pool gate decides a universe .deb the way it decides a main
// one, by the source in the path and the profile, so a permitted package
// outside main installs and an unlisted one is refused before any fetch.
func TestPoolGateDecidesANonMainDebByTheProfile(t *testing.T) {
	s, archive := aptProfileServer(t)
	aptProfileAddUniverse(t, archive)
	f := aptProfileBind(t, s, "web", audit.ExpansionBlock, "nginx", "pdns")

	if code, body := f.get(t, "/apt/"+universePdnsDeb); code != http.StatusOK {
		t.Errorf("pool fetch of universe pdns-server = %d, want 200: %s", code, body)
	}
	code, body := f.get(t, "/apt/"+universeRedisDeb)
	if code != http.StatusForbidden {
		t.Fatalf("pool fetch of universe redis-server = %d, want 403: the profile does not list it", code)
	}
	if !strings.Contains(body, entitle.RefusalMembership) {
		t.Errorf("the refusal does not name the membership rule:\n%s", body)
	}
	if got := archive.count(universeRedisDeb); got != 0 {
		t.Errorf("upstream GETs for a refused universe artifact = %d, want 0", got)
	}
}

// TestReloadEnforcesAProfileChangeBeforeTheAptRebuild holds the apt rebuild on
// an upstream that does not answer and asserts a rebinding reload is already
// enforced. Admission state installed after the rebuild leaves every non-apt
// route serving what the operator just forbade for as long as the rebuild
// runs, which on a server mirroring several components is tens of seconds.
func TestReloadEnforcesAProfileChangeBeforeTheAptRebuild(t *testing.T) {
	s, archive := aptProfileServer(t)
	aptProfileBind(t, s, "before", "block", "nginx")
	writeProfile(t, s, "after",
		[]audit.ProfileTypeRule{closedRule(manifest.TypePypi, audit.VersionFloating, "block")}, nil)

	req := withIdentity(httptest.NewRequest(http.MethodGet, "/", nil), "before-host")
	if p := s.profileFor(req); p == nil || p.Name() != "before" {
		t.Fatalf("profile before the rebind = %v, want before", p)
	}

	if _, err := s.auditDB.BindProfile(t.Context(), audit.ProfileBinding{Identity: "before-host", Profile: "after"}); err != nil {
		t.Fatalf("rebind: %v", err)
	}
	release := archive.hold(t)
	s.aptUpstreamIdx.Clear()
	snap := s.aptSnap.Load()

	done := make(chan struct{})
	go func() {
		s.reload(t.Context())
		close(done)
	}()

	deadline := time.Now().Add(5 * time.Second)
	for {
		if p := s.profileFor(req); p != nil && p.Name() == "after" {
			break
		}
		if time.Now().After(deadline) {
			release()
			<-done
			t.Fatal("the rebinding reload was not enforced while the apt rebuild was still running; admission state has to land before the rebuild")
		}
		time.Sleep(10 * time.Millisecond)
	}
	select {
	case <-done:
		t.Fatal("reload returned while the upstream was held, so nothing here proves the rebuild was still running")
	default:
	}
	if s.aptSnap.Load() != snap {
		t.Fatal("the apt snapshot changed while the upstream was held")
	}

	release()
	select {
	case <-done:
	case <-time.After(30 * time.Second):
		t.Fatal("reload did not return after the upstream was released")
	}
	if s.aptSnap.Load() == snap {
		t.Error("the rebuild never published, so the held upstream was not what it was waiting on")
	}
}

// F120 requirement 3: a profile over a codename in a named archive is served
// its filtered index at that archive's root, which is where the pool paths its
// paragraphs name resolve, and the pool there refuses and serves exactly as
// the default layout does.
func TestAProfileOverANamedArchiveIsServedAtTheArchiveRoot(t *testing.T) {
	pinIncident(t)
	refusal := func(archive string) (string, *Server, *profileFixture) {
		s, _ := aptProfileServer(t)
		root := "/apt/"
		if archive != "" {
			s.cfg.AptArchives = map[string][]string{archive: {mirroredCodename}}
			root += archive + "/"
		}
		f := aptProfileBind(t, s, "web", audit.ExpansionBlock, "nginx")
		code, body := f.get(t, root+profileHtopDeb)
		if code != http.StatusForbidden || !strings.Contains(body, entitle.RefusalMembership) {
			t.Fatalf("GET %s%s outside the profile = %d, want 403 naming the membership rule:\n%s", root, profileHtopDeb, code, body)
		}
		return body, s, f
	}
	want, _, _ := refusal("")
	got, _, f := refusal("ubuntu")
	if got != want {
		t.Errorf("the refusal under archive ubuntu differs from the default layout's:\n got: %s\nwant: %s", got, want)
	}

	code, index := f.get(t, "/apt/ubuntu/dists/fixture-web/main/binary-amd64/Packages")
	if code != http.StatusOK || !strings.Contains(index, "Filename: "+profileNginxDeb) || strings.Contains(index, "Package: htop") {
		t.Fatalf("GET the filtered Packages at the archive root = %d, want 200 carrying nginx alone:\n%s", code, index)
	}
	if code, body := f.get(t, "/apt/dists/fixture-web/main/binary-amd64/Packages"); code != http.StatusNotFound || !strings.Contains(body, "/apt/ubuntu/dists/fixture-web/") {
		t.Errorf("GET the filtered Packages at the default root = %d %q, want 404 naming the archive root", code, body)
	}
	if code, body := f.get(t, "/apt/ubuntu/"+profileNginxDeb); code != http.StatusOK || body != aptProfilePool()[profileNginxDeb] {
		t.Errorf("GET a listed .deb under the archive = %d %q, want 200 and the archive's bytes", code, body)
	}
	_, status := f.get(t, "/api/v1/status")
	var payload struct {
		Apt struct {
			Host *aptsources.Sources `json:"host"`
		} `json:"apt"`
	}
	if err := json.Unmarshal([]byte(status), &payload); err != nil {
		t.Fatalf("parse status: %v", err)
	}
	if host := payload.Apt.Host; host == nil || !strings.Contains(host.Deb822, "/apt/ubuntu/") {
		t.Errorf("the host's stanza does not point at the archive root:\n%+v", host)
	}
}
