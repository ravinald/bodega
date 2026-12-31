package server

import (
	"bytes"
	"context"
	"database/sql"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ProtonMail/go-crypto/openpgp"
	"github.com/ProtonMail/go-crypto/openpgp/clearsign"
	"github.com/ProtonMail/go-crypto/openpgp/packet"

	"github.com/ravinald/bodega/internal/aptsign"
	"github.com/ravinald/bodega/internal/aptsources"
	"github.com/ravinald/bodega/internal/audit"
	"github.com/ravinald/bodega/internal/config"
	"github.com/ravinald/bodega/internal/manifest"
	"github.com/ravinald/bodega/internal/policy"
	"github.com/ravinald/bodega/internal/storage"
)

// The fixture archive's htop is the vulnerable build being withdrawn: a binary
// in the mirrored codename with no manifest entry anywhere.
const hiddenHtopVersion = "3.3.0-4build1"

// hideMirrored records a hide the way the CLI does, then installs admission
// and rebuilds, which is what the SIGHUP the CLI sends triggers on a running
// server.
func hideMirrored(t *testing.T, s *Server, name, version string) {
	t.Helper()
	if err := s.auditDB.InsertAptMirrorHide(context.Background(), audit.AptMirrorHide{
		Name: name, Version: version, Codenames: []string{mirroredCodename}, HiddenBy: "tester",
	}); err != nil {
		t.Fatalf("record the hide: %v", err)
	}
	_ = s.refreshAdmission(context.Background())
	s.rebuildAptSnapshot(context.Background())
}

// verifyBodegaInRelease checks a served InRelease against bodega's published
// key and returns the signed Release.
func verifyBodegaInRelease(t *testing.T, s *Server, codename string) map[string]string {
	t.Helper()
	code, inRelease := mirrorGet(t, s, "/apt/dists/"+codename+"/InRelease")
	if code != http.StatusOK {
		t.Fatalf("GET InRelease for %s = %d, want 200", codename, code)
	}
	block, _ := clearsign.Decode(inRelease)
	if block == nil {
		t.Fatalf("InRelease for %s is not clearsigned", codename)
	}
	ring, err := openpgp.ReadArmoredKeyRing(strings.NewReader(string(s.aptSign.Load().pub())))
	if err != nil {
		t.Fatalf("read bodega's published key: %v", err)
	}
	if _, err := openpgp.CheckDetachedSignature(ring, bytesReader(block.Bytes), block.ArmoredSignature.Body, nil); err != nil {
		t.Fatalf("InRelease for %s does not verify against bodega's key: %v", codename, err)
	}
	return mustParseRelease(t, block.Plaintext)
}

func TestMirroredHideDropsTheStanzaAndReSignsTheCodename(t *testing.T) {
	s, _ := aptProfileServer(t)
	hideMirrored(t, s, "htop", hiddenHtopVersion)

	code, body := mirrorGet(t, s, "/apt/dists/"+mirroredCodename+"/"+packagesPath)
	if code != http.StatusOK {
		t.Fatalf("GET the mirrored Packages = %d, want 200", code)
	}
	index := string(body)
	if strings.Contains(index, "Package: htop") {
		t.Errorf("the mirrored Packages still lists the hidden htop:\n%s", index)
	}
	if !strings.Contains(index, "Package: nginx\n") || !strings.Contains(index, "\n a continuation line the filter must not reflow\n") {
		t.Errorf("the rewrite lost or reflowed a stanza nobody hid:\n%s", index)
	}

	release := verifyBodegaInRelease(t, s, mirroredCodename)
	if got := aptReleaseDigests(release)[packagesPath]; got != sha256Hex(index) {
		t.Errorf("the signed Release names %s for Packages and the served body hashes to %s", got, sha256Hex(index))
	}
	// apt refuses an update whose Origin or Label changed, so the rewrite has
	// to keep the archive's.
	for field, want := range map[string]string{"Origin": "Ubuntu", "Label": "Ubuntu", "Codename": mirroredCodename, "Suite": mirroredCodename} {
		if release[field] != want {
			t.Errorf("rewritten Release %s = %q, want the archive's %q", field, release[field], want)
		}
	}

	// The sources stanza for the codename now names bodega's keyring.
	var stanza *aptsources.Sources
	for _, src := range s.aptStatusFor(nil).Sources {
		if src.Suite == mirroredCodename {
			stanza = &src
		}
	}
	if stanza == nil {
		t.Fatalf("no sources stanza for %s", mirroredCodename)
	}
	if stanza.Mirrored || !strings.Contains(stanza.Deb822, "Signed-By: "+aptsources.ClientKeyringPath) {
		t.Errorf("the stanza for a rewritten codename does not name bodega's keyring:\n%s", stanza.Deb822)
	}
}

// restartMirrorServer is a new server process on s's audit database and
// upstreams, with nothing else carried over: no snapshot, no cached upstream
// document, no cached dists/ object.
func restartMirrorServer(t *testing.T, s *Server) *Server {
	t.Helper()
	cfg := *s.cfg
	next := newServer(&cfg, manifest.NewLocalStore(t.TempDir()), storage.NewSingle(storage.NewMemory()),
		"127.0.0.1:0", slog.New(slog.NewTextHandler(io.Discard, nil)))
	next.cache = s.cache
	t.Cleanup(func() { _ = next.auditDB.Close() })
	if next.aptSign.Load() == nil {
		t.Fatal("the restarted server loaded no apt signing key")
	}
	return next
}

// An Ubuntu release pocket's Release is dated once and never again. apt keeps
// a stored Release over a fetched one dated earlier, so a host that read the
// hidden rewrite would keep its filtered Packages if the codename went back to
// the archive's Release when the hide was lifted.
func TestMirroredUnhideKeepsAFrozenCodenameSignedUntilUpstreamRedates(t *testing.T) {
	s, archive := hideGroupServer(t, map[string]map[string]string{
		hideGroupBase: {"amd64": hideStanza("htop", "1.0-1", "amd64") + hideStanza("nginx", "1.24-1", "amd64")},
	})
	rel := "dists/" + hideGroupBase + "/Release"
	undated, _ := archive.object(rel)
	frozen := time.Now().UTC().Add(-200 * 24 * time.Hour)
	archive.setObject(rel, "Date: "+frozen.Format(time.RFC1123Z)+"\n"+undated)
	ctx := t.Context()
	packages := "/apt/dists/" + hideGroupBase + "/main/binary-amd64/Packages"
	releaseDate := func(s *Server) time.Time {
		t.Helper()
		d, err := aptReleaseDate(verifyBodegaInRelease(t, s, hideGroupBase))
		if err != nil {
			t.Fatalf("the served rewrite: %v", err)
		}
		return d
	}

	recordHide(t, s, "htop", "1.0-1", hideGroupBase)
	s.rebuildAptSnapshot(ctx)
	if !s.aptMirrorRewritten(hideGroupBase) {
		t.Fatal("the hide did not rewrite the codename")
	}
	if got := aptIndexVersions(t, s, packages, "htop"); len(got) != 0 {
		t.Fatalf("the hidden rewrite lists htop %v", got)
	}
	hiddenDate := releaseDate(s)

	held := func(stage string, s *Server) {
		t.Helper()
		if !s.aptMirrorRewritten(hideGroupBase) {
			t.Fatalf("%s: the codename went back to proxy while its upstream Release (%s) is older than the rewrite hosts hold (%s)",
				stage, frozen.Format(time.RFC1123Z), hiddenDate.Format(time.RFC1123Z))
		}
		if got := aptIndexVersions(t, s, packages, "htop"); !slices.Equal(got, []string{"1.0-1"}) {
			t.Errorf("%s: the held rewrite lists htop %v, want the unhidden 1.0-1", stage, got)
		}
		if got := aptIndexVersions(t, s, packages, "nginx"); !slices.Equal(got, []string{"1.24-1"}) {
			t.Errorf("%s: the held rewrite lists nginx %v, want 1.24-1", stage, got)
		}
		if d := releaseDate(s); d.Before(hiddenDate) {
			t.Errorf("%s: the held rewrite is dated %s, earlier than the hidden rewrite's %s, so apt would keep the hidden one",
				stage, d.Format(time.RFC1123Z), hiddenDate.Format(time.RFC1123Z))
		}
	}

	if _, err := s.auditDB.DeleteAptMirrorHide(ctx, "htop", "1.0-1"); err != nil {
		t.Fatalf("remove the hide: %v", err)
	}
	s.rebuildAptSnapshot(ctx)
	held("after the unhide", s)

	restarted := restartMirrorServer(t, s)
	restarted.rebuildAptSnapshot(ctx)
	held("after a restart", restarted)

	redated := "Date: " + time.Now().UTC().Format(time.RFC1123Z) + "\n" + undated
	archive.setObject(rel, redated)
	restarted.aptUpstreamIdx.Clear()
	restarted.rebuildAptSnapshot(ctx)
	if restarted.aptMirrorRewritten(hideGroupBase) {
		t.Fatal("the codename stayed rewritten after its upstream Release was re-dated past the last rewrite")
	}
	if code, body := mirrorGet(t, restarted, "/apt/"+rel); code != http.StatusOK || string(body) != redated {
		t.Errorf("after upstream re-dated, Release = %d, want the archive's own bytes:\n%s", code, body)
	}
	dates, err := restarted.auditDB.AptMirrorRewriteDates(ctx)
	if err != nil {
		t.Fatalf("read the rewrite dates: %v", err)
	}
	if d, ok := dates[hideGroupBase]; ok {
		t.Errorf("the proxied codename still has a rewrite date on record: %s", d)
	}
}

func TestMirroredHideDropsTheStanzaFromAFilteredCodename(t *testing.T) {
	s, _ := aptProfileServer(t)
	aptProfileBind(t, s, "web", audit.ExpansionBlock, "nginx", "htop")
	hideMirrored(t, s, "htop", hiddenHtopVersion)

	if index := aptProfileIndex(t, s, "fixture-web"); strings.Contains(index, "Package: htop") {
		t.Errorf("the filtered codename lists the hidden htop although the profile permits it:\n%s", index)
	}
}

func TestMirroredHidePoolRefusesWithAnAuditRow(t *testing.T) {
	s, archive := aptProfileServer(t)
	hideMirrored(t, s, "htop", hiddenHtopVersion)

	code, body := mirrorGet(t, s, "/apt/"+profileHtopDeb)
	if code != http.StatusForbidden {
		t.Fatalf("pool fetch of a hidden mirrored version = %d, want 403:\n%s", code, body)
	}
	if got := archive.count(profileHtopDeb); got != 0 {
		t.Errorf("upstream GETs for a hidden version = %d, want 0", got)
	}
	ev := profileDenial(t, s, audit.DenialHidden)
	if ev.PkgName != "htop" || ev.PkgVersion != hiddenHtopVersion {
		t.Errorf("denial row names %s %s, want htop %s", ev.PkgName, ev.PkgVersion, hiddenHtopVersion)
	}

	if code, _ := mirrorGet(t, s, "/apt/"+profileNginxDeb); code != http.StatusOK {
		t.Errorf("pool fetch of a version nobody hid = %d, want 200", code)
	}
}

// The pool refuses from the set admission installs, so a hide holds from the
// moment the reload is taken even though the snapshot, built before the hide,
// still lists the version.
func TestMirroredHidePoolRefusesBeforeTheRebuild(t *testing.T) {
	s, archive := aptProfileServer(t)
	recordHide(t, s, "htop", hiddenHtopVersion, mirroredCodename)
	_ = s.refreshAdmission(t.Context())

	if got := aptIndexVersions(t, s, "/apt/dists/"+mirroredCodename+"/"+packagesPath, "htop"); !slices.Equal(got, []string{hiddenHtopVersion}) {
		t.Fatalf("the index lists htop %v; this test needs the snapshot from before the hide", got)
	}
	code, body := mirrorGet(t, s, "/apt/"+profileHtopDeb)
	if code != http.StatusForbidden {
		t.Fatalf("pool fetch of a version hidden since the last rebuild = %d, want 403:\n%s", code, body)
	}
	if got := archive.count(profileHtopDeb); got != 0 {
		t.Errorf("upstream GETs for a hidden version = %d, want 0", got)
	}
	ev := profileDenial(t, s, audit.DenialHidden)
	if ev.PkgName != "htop" || ev.PkgVersion != hiddenHtopVersion {
		t.Errorf("denial row names %s %s, want htop %s", ev.PkgName, ev.PkgVersion, hiddenHtopVersion)
	}
}

// An unhide reaches the pool the same way, whatever the loaded index still
// leaves out.
func TestMirroredUnhideReachesThePoolBeforeTheRebuild(t *testing.T) {
	s, _ := aptProfileServer(t)
	hideMirrored(t, s, "htop", hiddenHtopVersion)
	if _, err := s.auditDB.DeleteAptMirrorHide(t.Context(), "htop", hiddenHtopVersion); err != nil {
		t.Fatalf("remove the hide: %v", err)
	}
	_ = s.refreshAdmission(t.Context())

	if !s.aptMirrorRewritten(mirroredCodename) {
		t.Fatal("the codename is no longer rewritten; this test needs the snapshot from before the unhide")
	}
	if code, body := mirrorGet(t, s, "/apt/"+profileHtopDeb); code != http.StatusOK {
		t.Errorf("pool fetch after the unhide's admission step = %d, want 200:\n%s", code, body)
	}
}

// A hide read that fails during admission leaves the last set refusing: an
// empty one would open the pool to a withdrawn version over a database error.
func TestMirroredHidePoolKeepsItsSetWhenTheReadFails(t *testing.T) {
	s, _ := aptProfileServer(t)
	hideMirrored(t, s, "htop", hiddenHtopVersion)
	var logs bytes.Buffer
	s.logger = slog.New(slog.NewTextHandler(&logs, nil))

	db, err := sql.Open("sqlite", s.cfg.AuditDB)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if _, err := db.Exec("ALTER TABLE apt_mirror_hides RENAME TO apt_mirror_hides_unreadable"); err != nil {
		t.Fatal(err)
	}
	_ = s.refreshAdmission(t.Context())

	// Read before the request below: the request logger writes to logs after
	// the response is sent.
	var errs []string
	for line := range strings.Lines(logs.String()) {
		if strings.Contains(line, "level=ERROR") {
			errs = append(errs, line)
		}
	}
	if len(errs) != 1 || !strings.Contains(errs[0], "could not read the mirrored apt hides") || !strings.Contains(errs[0], "kept=1") {
		t.Errorf("a failed hide read logged %d error lines, want one naming it and the kept set:\n%s", len(errs), logs.String())
	}
	if code, body := mirrorGet(t, s, "/apt/"+profileHtopDeb); code != http.StatusForbidden {
		t.Errorf("pool fetch after a failed hide read = %d, want 403:\n%s", code, body)
	}
}

// A server starts with the recorded hides installed, and refuses them with no
// snapshot built, where every other apt request answers 503.
func TestMirroredHidePoolRefusesWithNoSnapshot(t *testing.T) {
	s, _ := aptProfileServer(t)
	recordHide(t, s, "htop", hiddenHtopVersion, mirroredCodename)
	restarted := restartMirrorServer(t, s)
	restarted.aptSnap.Store(nil)

	if code, body := mirrorGet(t, restarted, "/apt/"+profileHtopDeb); code != http.StatusForbidden {
		t.Fatalf("pool fetch of a hidden version with no snapshot = %d, want 403:\n%s", code, body)
	}
	profileDenial(t, restarted, audit.DenialHidden)
}

func TestMirroredUnhideRestoresTheUpstreamIndex(t *testing.T) {
	s, archive := aptProfileServer(t)
	hideMirrored(t, s, "htop", hiddenHtopVersion)

	if _, err := s.auditDB.DeleteAptMirrorHide(context.Background(), "htop", hiddenHtopVersion); err != nil {
		t.Fatalf("remove the hide: %v", err)
	}
	_ = s.refreshAdmission(context.Background())
	s.rebuildAptSnapshot(context.Background())

	code, body := mirrorGet(t, s, "/apt/dists/"+mirroredCodename+"/"+packagesPath)
	if code != http.StatusOK {
		t.Fatalf("GET the mirrored Packages = %d, want 200", code)
	}
	upstream, _ := archive.object("dists/" + mirroredCodename + "/" + packagesPath)
	if string(body) != upstream {
		t.Errorf("after unhide the Packages is not the archive's bytes:\n%s", body)
	}
	_, inRelease := mirrorGet(t, s, "/apt/dists/"+mirroredCodename+"/InRelease")
	if want, _ := archive.object("dists/" + mirroredCodename + "/InRelease"); string(inRelease) != want {
		t.Errorf("after unhide the InRelease is not the archive's signed document")
	}
	if code, _ := mirrorGet(t, s, "/apt/"+profileHtopDeb); code != http.StatusOK {
		t.Errorf("pool fetch after unhide = %d, want 200", code)
	}
}

func TestLocateMirroredAptVersion(t *testing.T) {
	s, _ := aptProfileServer(t)

	found, err := LocateMirroredAptVersion(context.Background(), s.cfg, nil, "htop", hiddenHtopVersion)
	if err != nil || len(found) != 1 || found[0] != mirroredCodename {
		t.Fatalf("locate a version the mirror serves = %v, %v; want [%s]", found, err, mirroredCodename)
	}

	_, err = LocateMirroredAptVersion(context.Background(), s.cfg, nil, "htop", "9.9.9-1")
	if err == nil {
		t.Fatal("a version no mirror serves was accepted")
	}
	if !strings.Contains(err.Error(), "searched "+mirroredCodename) {
		t.Errorf("the refusal does not name the codenames searched: %v", err)
	}
}

// A pool filename drops the epoch, so the pool refusal has to match a hide
// recorded with one against a path that carries none.
func TestMirroredHidePoolRefusesAnEpochVersion(t *testing.T) {
	const (
		epochVersion = "1:2.0-1"
		epochDeb     = "pool/main/e/epochpkg/epochpkg_2.0-1_amd64.deb"
		spelledDeb   = "pool/main/e/epochpkg/epochpkg_1%3a2.0-1_amd64.deb"
		otherDeb     = "pool/main/e/epochpkg/epochpkg_3%3a2.0-1_amd64.deb"
	)
	packages := aptProfilePackages() + strings.Join([]string{
		"Package: epochpkg",
		"Version: " + epochVersion,
		"Architecture: amd64",
		"Filename: " + epochDeb,
		"Size: " + strconv.Itoa(len("\x21<arch>\nepochpkg bytes")),
		"SHA256: " + sha256Hex("\x21<arch>\nepochpkg bytes"),
		"Description: fixture package with an epoch",
		"", "",
	}, "\n")
	pool := aptProfilePool()
	pool[epochDeb] = "\x21<arch>\nepochpkg bytes"
	pool[spelledDeb] = "\x21<arch>\nepochpkg bytes"
	pool[otherDeb] = "\x21<arch>\nepochpkg epoch 3 bytes"
	s, archive := aptProfileServerWith(t, "amd64", packages, pool)

	found, err := LocateMirroredAptVersion(context.Background(), s.cfg, nil, "epochpkg", epochVersion)
	if err != nil || len(found) != 1 {
		t.Fatalf("locate the epoch'd version = %v, %v; want it found", found, err)
	}
	hideMirrored(t, s, "epochpkg", epochVersion)

	if _, body := mirrorGet(t, s, "/apt/dists/"+mirroredCodename+"/"+packagesPath); strings.Contains(string(body), "Package: epochpkg") {
		t.Errorf("the mirrored Packages still lists the hidden epochpkg:\n%s", body)
	}
	for i, deb := range []string{epochDeb, spelledDeb} {
		code, body := mirrorGet(t, s, "/apt/"+deb)
		if code != http.StatusForbidden {
			t.Fatalf("pool fetch of %s = %d, want 403:\n%s", deb, code, body)
		}
		if got := archive.count(deb); got != 0 {
			t.Errorf("upstream GETs for %s = %d, want 0", deb, got)
		}
		if i > 0 {
			continue
		}
		ev := profileDenial(t, s, audit.DenialHidden)
		if ev.PkgName != "epochpkg" || ev.PkgVersion != epochVersion {
			t.Errorf("denial row names %s %s, want epochpkg %s", ev.PkgName, ev.PkgVersion, epochVersion)
		}
	}

	if code, _ := mirrorGet(t, s, "/apt/"+otherDeb); code == http.StatusForbidden {
		t.Errorf("pool fetch of a different epoch spelled in the path was refused as hidden")
	}
}

func TestAptStripEpoch(t *testing.T) {
	for in, want := range map[string]string{
		"2:9.1.0016-1ubuntu7": "9.1.0016-1ubuntu7",
		"9.1.0016-1ubuntu7":   "9.1.0016-1ubuntu7",
		"0:1.0":               "1.0",
		"1.0:2-1":             "1.0:2-1",
		":1.0":                ":1.0",
	} {
		if got := aptStripEpoch(in); got != want {
			t.Errorf("aptStripEpoch(%q) = %q, want %q", in, got, want)
		}
	}
}

// A backports pocket publishes NotAutomatic and ButAutomaticUpgrades, which
// set its default pin to 100. apt update fails on a host whose cached pin for
// the archive differs from the one it just fetched, so a rewrite that dropped
// the two fields broke apt on every host the moment a hide landed.
func TestMirroredHideKeepsTheArchiveDefaultPin(t *testing.T) {
	s, archive := aptProfileServer(t)
	rel := "dists/" + mirroredCodename + "/Release"
	upstream, ok := archive.object(rel)
	if !ok {
		t.Fatalf("the fixture archive publishes no %s", rel)
	}
	archive.setObject(rel, strings.Replace(upstream, "Components:", "NotAutomatic: yes\nButAutomaticUpgrades: yes\nComponents:", 1))
	hideMirrored(t, s, "htop", hiddenHtopVersion)

	release := verifyBodegaInRelease(t, s, mirroredCodename)
	for _, field := range []string{"NotAutomatic", "ButAutomaticUpgrades"} {
		if release[field] != "yes" {
			t.Errorf("rewritten Release %s = %q, want the archive's %q", field, release[field], "yes")
		}
	}
}

// datedHideGroupServer is a mirroring server over one codename whose upstream
// Release is dated upstream, and returns the Release path.
func datedHideGroupServer(t *testing.T, upstream time.Time) (*Server, *fixtureArchive, string) {
	t.Helper()
	s, archive := hideGroupServer(t, map[string]map[string]string{
		hideGroupBase: {"amd64": hideStanza("htop", "1.0-1", "amd64") + hideStanza("nginx", "1.24-1", "amd64")},
	})
	rel := "dists/" + hideGroupBase + "/Release"
	undated, _ := archive.object(rel)
	archive.setObject(rel, "Date: "+upstream.UTC().Format(time.RFC1123Z)+"\n"+undated)
	return s, archive, rel
}

// servedRewriteDate returns the Date of the rewrite s serves for the group's
// base, after checking it is the Date on record.
func servedRewriteDate(t *testing.T, s *Server, stage string) time.Time {
	t.Helper()
	if !s.aptMirrorRewritten(hideGroupBase) {
		t.Fatalf("%s: the codename is proxied, want a rewrite", stage)
	}
	date, err := aptReleaseDate(verifyBodegaInRelease(t, s, hideGroupBase))
	if err != nil {
		t.Fatalf("%s: the served rewrite: %v", stage, err)
	}
	recorded, err := s.auditDB.AptMirrorRewriteDates(t.Context())
	if err != nil {
		t.Fatalf("%s: read the rewrite dates: %v", stage, err)
	}
	if !recorded[hideGroupBase].Equal(date) {
		t.Errorf("%s: the served rewrite is dated %s and the record says %s", stage,
			date.Format(time.RFC1123Z), recorded[hideGroupBase].Format(time.RFC1123Z))
	}
	return date
}

// Debian republishes a pocket every few hours, so the upstream Release a host
// stored is often newer than a build date backdated by aptClockSkew. apt keeps
// the stored Release over a fetched one dated earlier, then checks bodega's
// Packages against the archive's hashes and fails with Hash Sum mismatch.
func TestMirroredRewriteIsDatedAfterARecentUpstreamRelease(t *testing.T) {
	upstream := time.Now().UTC().Add(-time.Hour).Truncate(time.Second)
	s, _, _ := datedHideGroupServer(t, upstream)

	recordHide(t, s, "htop", "1.0-1", hideGroupBase)
	s.rebuildAptSnapshot(t.Context())
	if d := servedRewriteDate(t, s, "after the hide"); !d.After(upstream) {
		t.Errorf("the rewrite after a hide is dated %s, not after the upstream Release's %s, so a host holding the archive's keeps it",
			d.Format(time.RFC1123Z), upstream.Format(time.RFC1123Z))
	}
}

func TestMirroredHeldRewriteIsDatedAfterARecentUpstreamRelease(t *testing.T) {
	upstream := time.Now().UTC().Add(-time.Hour).Truncate(time.Second)
	s, _, _ := datedHideGroupServer(t, upstream)
	ctx := t.Context()

	recordHide(t, s, "htop", "1.0-1", hideGroupBase)
	s.rebuildAptSnapshot(ctx)
	if _, err := s.auditDB.DeleteAptMirrorHide(ctx, "htop", "1.0-1"); err != nil {
		t.Fatalf("remove the hide: %v", err)
	}
	s.rebuildAptSnapshot(ctx)
	if got := aptIndexVersions(t, s, "/apt/dists/"+hideGroupBase+"/main/binary-amd64/Packages", "htop"); !slices.Equal(got, []string{"1.0-1"}) {
		t.Fatalf("the held rewrite lists htop %v, want the unhidden 1.0-1", got)
	}
	if d := servedRewriteDate(t, s, "kept bodega-signed after the unhide"); !d.After(upstream) {
		t.Errorf("the held rewrite is dated %s, not after the upstream Release's %s, so a host holding the archive's keeps it",
			d.Format(time.RFC1123Z), upstream.Format(time.RFC1123Z))
	}
}

// An upstream Release already older than the backdated build date leaves the
// rewrite dated aptClockSkew before the build, inside a slow client's clock.
func TestMirroredRewriteOfAnOldUpstreamReleaseKeepsTheBackdatedDate(t *testing.T) {
	s, _, _ := datedHideGroupServer(t, time.Now().UTC().Add(-72*time.Hour))

	recordHide(t, s, "htop", "1.0-1", hideGroupBase)
	before := time.Now().UTC().Add(-aptClockSkew).Truncate(time.Second)
	s.rebuildAptSnapshot(t.Context())
	after := time.Now().UTC().Add(-aptClockSkew)
	if d := servedRewriteDate(t, s, "after the hide"); d.Before(before) || d.After(after) {
		t.Errorf("the rewrite is dated %s, want %s before the build, between %s and %s",
			d.Format(time.RFC1123Z), aptClockSkew, before.Format(time.RFC1123Z), after.Format(time.RFC1123Z))
	}
}

// After a restart there is no previous rewrite to carry, and the archive's own
// InRelease is signed with a key hosts holding a rewrite do not trust.
func TestMirroredHeldGroupAnswers503WhenItsRewriteFailsAfterARestart(t *testing.T) {
	s, archive, rel := datedHideGroupServer(t, time.Now().UTC().Add(-time.Hour))
	ctx := t.Context()
	recordHide(t, s, "htop", "1.0-1", hideGroupBase)
	s.rebuildAptSnapshot(ctx)
	served := servedRewriteDate(t, s, "after the hide")

	const upstreamInRelease = "the archive's own InRelease, signed with its key"
	inRel := "dists/" + hideGroupBase + "/InRelease"
	dated, _ := archive.object(rel)
	archive.setObject(inRel, upstreamInRelease)
	archive.removeObject(rel)
	restarted := restartMirrorServer(t, s)
	restarted.rebuildAptSnapshot(ctx)
	for _, file := range []string{"InRelease", "Release", "Release.gpg"} {
		code, body := mirrorGet(t, restarted, "/apt/dists/"+hideGroupBase+"/"+file)
		if code != http.StatusServiceUnavailable {
			t.Errorf("%s with the rewrite failing after a restart = %d, want 503:\n%s", file, code, body)
		}
		if strings.Contains(string(body), upstreamInRelease) {
			t.Errorf("%s with the rewrite failing after a restart returned the archive's bytes", file)
		}
		if !strings.Contains(string(body), hideGroupBase) {
			t.Errorf("%s 503 body does not name the group:\n%s", file, body)
		}
	}
	if got := archive.count("/ubuntu/" + inRel); got != 0 {
		t.Errorf("upstream InRelease GETs = %d, want 0", got)
	}

	archive.setObject(rel, dated)
	restarted.aptUpstreamIdx.Clear()
	restarted.rebuildAptSnapshot(ctx)
	if d := servedRewriteDate(t, restarted, "once the upstream answers"); d.Before(served) {
		t.Errorf("the rewrite after recovery is dated %s, before the %s hosts hold", d.Format(time.RFC1123Z), served.Format(time.RFC1123Z))
	}
}

// A held group answering 503 because its first rewrite since a restart failed
// is retried on the short backoff, not at the hourly refresh: the first
// snapshot is published either way, and a transient read timeout should not
// cost every host an hour of failed apt updates.
func TestHeldGroupRetriesSoonAfterItsFirstRewriteFails(t *testing.T) {
	s, archive, rel := datedHideGroupServer(t, time.Now().UTC().Add(-time.Hour))
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	recordHide(t, s, "htop", "1.0-1", hideGroupBase)
	s.rebuildAptSnapshot(ctx)
	servedRewriteDate(t, s, "after the hide")

	dated, _ := archive.object(rel)
	archive.removeObject(rel)
	restarted := restartMirrorServer(t, s)

	// A virtual clock: the upstream recovers during the first wait, and the
	// loop stops once the group is served again or an hour has passed.
	var elapsed time.Duration
	after := func(d time.Duration) <-chan time.Time {
		if restarted.aptMirrorRewritten(hideGroupBase) || elapsed+d > aptRefreshInterval {
			cancel()
			return make(chan time.Time)
		}
		if elapsed == 0 {
			if code, body := mirrorGet(t, restarted, "/apt/dists/"+hideGroupBase+"/InRelease"); code != http.StatusServiceUnavailable {
				t.Errorf("InRelease after the failed first rewrite = %d, want 503:\n%s", code, body)
			}
			archive.setObject(rel, dated)
		}
		elapsed += d
		ch := make(chan time.Time, 1)
		ch <- time.Now()
		return ch
	}
	restarted.aptRefreshLoopClock(ctx, after)

	if !restarted.aptMirrorRewritten(hideGroupBase) {
		t.Fatalf("the held group was not rewritten within %v of the upstream recovering", elapsed)
	}
	if elapsed >= aptRefreshInterval {
		t.Errorf("the held group answered 503 for %v after its upstream recovered, want a retry well inside %v", elapsed, aptRefreshInterval)
	}
	if got := restarted.aptNextInterval(aptRetryInterval); got != aptRefreshInterval {
		t.Errorf("interval once the group is served = %v, want %v", got, aptRefreshInterval)
	}
}

// A group no host can hold a rewrite of has nothing to strand, so a failed
// rewrite leaves it proxied with only the pool refusing the hidden version.
func TestMirroredGroupWithNoRecordedDateIsProxiedWhenItsRewriteFails(t *testing.T) {
	s, archive, rel := datedHideGroupServer(t, time.Now().UTC().Add(-time.Hour))
	const upstreamInRelease = "the archive's own InRelease, signed with its key"
	inRel := "dists/" + hideGroupBase + "/InRelease"
	archive.setObject(inRel, upstreamInRelease)
	archive.removeObject(rel)

	recordHide(t, s, "htop", "1.0-1", hideGroupBase)
	s.rebuildAptSnapshot(t.Context())
	if s.aptMirrorRewritten(hideGroupBase) {
		t.Fatal("the codename is rewritten although its upstream Release is missing")
	}
	if code, body := mirrorGet(t, s, "/apt/"+inRel); code != http.StatusOK || string(body) != upstreamInRelease {
		t.Errorf("InRelease of a group with no recorded rewrite = %d, want the archive's bytes:\n%s", code, body)
	}
}

// A pocket that publishes neither field keeps the default pin of 500, so the
// rewrite must not invent one.
func TestMirroredHideAddsNoDefaultPinTheArchiveLacks(t *testing.T) {
	s, _ := aptProfileServer(t)
	hideMirrored(t, s, "htop", hiddenHtopVersion)

	release := verifyBodegaInRelease(t, s, mirroredCodename)
	for _, field := range []string{"NotAutomatic", "ButAutomaticUpgrades"} {
		if v, ok := release[field]; ok {
			t.Errorf("rewritten Release carries %s: %q, which the archive does not publish", field, v)
		}
	}
}

// ---- reuse of filtered mirror indexes across rebuilds -------------------------

const (
	hideGroupBase    = mirroredCodename
	hideGroupUpdates = mirroredCodename + "-updates"
	hideGroupOther   = "other"
)

// hideStanza is one binary paragraph of a synthetic upstream index.
func hideStanza(pkg, version, arch string) string {
	return fmt.Sprintf("Package: %s\nVersion: %s\nArchitecture: %s\nFilename: pool/main/%c/%s/%s_%s_%s.deb\nSize: 42\nSHA256: %s\nDescription: fixture %s\n a continuation line\n\n",
		pkg, version, arch, pkg[0], pkg, pkg, version, arch, strings.Repeat("0", 64), pkg)
}

// hideGroupIndexes is the upstream content the reuse tests start from,
// codename then architecture: a base and its -updates pocket carrying two
// architectures each, and a second base of its own.
func hideGroupIndexes() map[string]map[string]string {
	return map[string]map[string]string{
		hideGroupBase: {
			"amd64": hideStanza("htop", "1.0-1", "amd64") + hideStanza("nginx", "1.24-1", "amd64"),
			"arm64": hideStanza("htop", "1.0-1", "arm64") + hideStanza("nginx", "1.24-1", "arm64"),
		},
		hideGroupUpdates: {
			"amd64": hideStanza("htop", "1.0-2", "amd64") + hideStanza("curl", "8.5-1", "amd64"),
			"arm64": hideStanza("htop", "1.0-2", "arm64") + hideStanza("curl", "8.5-1", "arm64"),
		},
		hideGroupOther: {
			"amd64": hideStanza("otherpkg", "2.0-1", "amd64") + hideStanza("vim", "9.1-1", "amd64"),
		},
	}
}

// hideGroupDists renders one codename's dists/ tree the way an archive
// publishes it: plain and gzip Packages per architecture, and a Release
// naming the SHA256 of each.
func hideGroupDists(codename string, byArch map[string]string) map[string]string {
	base := "dists/" + codename + "/"
	objects := map[string]string{}
	arches := slices.Sorted(maps.Keys(byArch))
	var digests []string
	for _, arch := range arches {
		rest := "main/binary-" + arch + "/Packages"
		gz := string(gzipFixture(byArch[arch]))
		objects[base+rest] = byArch[arch]
		objects[base+rest+".gz"] = gz
		digests = append(digests,
			fmt.Sprintf(" %s %d %s", sha256Hex(byArch[arch]), len(byArch[arch]), rest),
			fmt.Sprintf(" %s %d %s.gz", sha256Hex(gz), len(gz), rest))
	}
	objects[base+"Release"] = strings.Join(append([]string{
		"Origin: Ubuntu",
		"Label: Ubuntu",
		"Suite: " + codename,
		"Codename: " + codename,
		"Components: main",
		"Architectures: " + strings.Join(arches, " "),
		"SHA256:",
	}, append(digests, "")...), "\n")
	return objects
}

// hideGroupServer is a mirroring server with a bodega signing key over the
// codenames indexes names, every one of them served by the same archive.
func hideGroupServer(tb testing.TB, indexes map[string]map[string]string) (*Server, *fixtureArchive) {
	tb.Helper()
	dir := tb.TempDir()
	tb.Setenv(aptsign.CredentialsEnv, dir)
	kr, err := aptsign.Generate("bodega test archive", "test@example.invalid", aptsign.KeyEd25519)
	if err != nil {
		tb.Fatalf("generate signing key: %v", err)
	}
	if err := kr.WritePrivate(filepath.Join(dir, aptsign.KeyFileName)); err != nil {
		tb.Fatalf("write signing key: %v", err)
	}
	objects := map[string]string{}
	for codename, byArch := range indexes {
		maps.Copy(objects, hideGroupDists(codename, byArch))
	}
	archive := newFixtureArchive(tb, objects)
	s := mirrorServer(tb, archive)
	for codename := range indexes {
		s.cfg.AptUpstreams[codename] = []config.AptUpstream{{URL: archive.URL()}}
	}
	if s.aptSign.Load() == nil {
		tb.Fatal("no apt signing key loaded; no mirrored group would be rewritten")
	}
	return s, archive
}

// recordHide records one hide without rebuilding, so the test chooses which
// snapshot the next build starts from.
func recordHide(t *testing.T, s *Server, name, version, codename string) {
	t.Helper()
	if err := s.auditDB.InsertAptMirrorHide(context.Background(), audit.AptMirrorHide{
		Name: name, Version: version, Codenames: []string{codename}, HiddenBy: "tester",
	}); err != nil {
		t.Fatalf("record the hide: %v", err)
	}
}

// buildFrom builds a snapshot with prev as the one being served, publishes
// it, and returns it. A nil prev is a cold build.
func buildFrom(t *testing.T, s *Server, prev *aptSnapshot) *aptSnapshot {
	t.Helper()
	s.aptSnap.Store(prev)
	snap, err := s.buildAptSnapshot(context.Background())
	if err != nil {
		t.Fatalf("build the apt snapshot: %v", err)
	}
	s.aptSnap.Store(snap)
	return snap
}

// countMirrorFilter counts the filter runs a rewrite makes from here on.
func countMirrorFilter(t *testing.T) *int {
	t.Helper()
	calls := new(int)
	saved := aptMirrorFilter
	aptMirrorFilter = func(dir string, index []byte, keep func(map[string]string) bool) (aptIndexBody, int, error) {
		*calls++
		return saved(dir, index, keep)
	}
	t.Cleanup(func() { aptMirrorFilter = saved })
	return calls
}

// assertSameRewrite fails unless two snapshots rewrite the same codenames and
// serve byte-identical Packages, Packages.gz and Release SHA256 blocks for
// each. Date, Valid-Until and the signature are allowed to differ.
func assertSameRewrite(t *testing.T, want, got *aptSnapshot) {
	t.Helper()
	if !maps.Equal(want.mirrorRewritten, got.mirrorRewritten) {
		t.Fatalf("rewritten codenames = %v, want %v", got.mirrorRewritten, want.mirrorRewritten)
	}
	for codename := range want.mirrorRewritten {
		w, g := want.suites[codename], got.suites[codename]
		if !slices.Equal(w.components, g.components) {
			t.Errorf("%s components = %v, want %v", codename, g.components, w.components)
		}
		for comp := range w.packages {
			for arch := range w.packages[comp] {
				if !bytes.Equal(blobBytes(t, w.packages[comp][arch]), blobBytes(t, g.packages[comp][arch])) {
					t.Errorf("%s %s/%s Packages differs from the cold build", codename, comp, arch)
				}
				if !bytes.Equal(blobBytes(t, w.packagesGz[comp][arch]), blobBytes(t, g.packagesGz[comp][arch])) {
					t.Errorf("%s %s/%s Packages.gz differs from the cold build", codename, comp, arch)
				}
			}
		}
		wr, gr := mustParseRelease(t, w.release), mustParseRelease(t, g.release)
		if wr["SHA256"] != gr["SHA256"] {
			t.Errorf("%s Release SHA256 block differs from the cold build:\n%s\nwant:\n%s", codename, gr["SHA256"], wr["SHA256"])
		}
	}
}

// sameBlob reports whether two served blobs are one: the same file, or bytes
// sharing their backing array.
func sameBlob(a, b aptIndexBlob) bool {
	if a.file != nil || b.file != nil {
		return a.file == b.file
	}
	return len(a.mem) > 0 && len(a.mem) == len(b.mem) && &a.mem[0] == &b.mem[0]
}

// blobBytes reads what a served blob holds, from memory or from its file.
func blobBytes(tb testing.TB, b aptIndexBlob) []byte {
	tb.Helper()
	if b.file == nil {
		return b.mem
	}
	out, err := io.ReadAll(io.NewSectionReader(b.file.f, 0, b.size))
	if err != nil {
		tb.Fatalf("read the rewritten index %s: %v", b.file.f.Name(), err)
	}
	return out
}

// hideGroupIndexCount is how many Packages the fixture's two rewritten
// groups carry: two architectures in each of base and pocket, one in other.
const hideGroupIndexCount = 5

func TestMirrorRewriteWarmMatchesCold(t *testing.T) {
	s, _ := hideGroupServer(t, hideGroupIndexes())
	recordHide(t, s, "htop", "1.0-1", hideGroupBase)
	recordHide(t, s, "otherpkg", "2.0-1", hideGroupOther)
	calls := countMirrorFilter(t)

	cold := buildFrom(t, s, nil)
	if *calls != hideGroupIndexCount {
		t.Fatalf("cold build filtered %d indexes, want %d", *calls, hideGroupIndexCount)
	}
	if len(cold.mirrorRewritten) != 3 || len(cold.mirrorIndexes) != hideGroupIndexCount {
		t.Fatalf("cold build rewrote %v and kept %d indexes; want 3 codenames and %d", cold.mirrorRewritten, len(cold.mirrorIndexes), hideGroupIndexCount)
	}
	if strings.Contains(string(blobBytes(t, cold.suites[hideGroupBase].packages["main"]["amd64"])), "Package: htop") {
		t.Fatal("the cold rewrite still lists the hidden htop")
	}

	*calls = 0
	warm := buildFrom(t, s, cold)
	if *calls != 0 {
		t.Errorf("warm build with nothing changed filtered %d indexes, want 0", *calls)
	}
	assertSameRewrite(t, cold, warm)
	// Reused, not rebuilt: the warm snapshot serves the cold one's bytes.
	if !sameBlob(cold.suites[hideGroupUpdates].packagesGz["main"]["arm64"], warm.suites[hideGroupUpdates].packagesGz["main"]["arm64"]) {
		t.Error("the warm build served a copy of the Packages.gz rather than the one the cold build made")
	}
}

func TestMirrorRewriteHideChangeRefiltersAndMatchesCold(t *testing.T) {
	s, _ := hideGroupServer(t, hideGroupIndexes())
	recordHide(t, s, "htop", "1.0-1", hideGroupBase)
	recordHide(t, s, "otherpkg", "2.0-1", hideGroupOther)
	first := buildFrom(t, s, nil)

	recordHide(t, s, "curl", "8.5-1", hideGroupUpdates)
	calls := countMirrorFilter(t)
	warm := buildFrom(t, s, first)
	// The hide set is one digest in every key, so a change to it reaches
	// every index of every rewritten group.
	if *calls != hideGroupIndexCount {
		t.Errorf("a hide change refiltered %d indexes, want %d", *calls, hideGroupIndexCount)
	}
	if strings.Contains(string(blobBytes(t, warm.suites[hideGroupUpdates].packages["main"]["arm64"])), "Package: curl") {
		t.Error("the rebuild after a new hide still lists the newly hidden curl")
	}
	cold := buildFrom(t, s, nil)
	assertSameRewrite(t, cold, warm)
}

func TestMirrorRewriteUpstreamChangeRefiltersOnlyThatIndex(t *testing.T) {
	indexes := hideGroupIndexes()
	s, archive := hideGroupServer(t, indexes)
	recordHide(t, s, "htop", "1.0-1", hideGroupBase)
	recordHide(t, s, "otherpkg", "2.0-1", hideGroupOther)
	first := buildFrom(t, s, nil)

	indexes[hideGroupUpdates]["arm64"] += hideStanza("jq", "1.7-1", "arm64")
	for rel, body := range hideGroupDists(hideGroupUpdates, indexes[hideGroupUpdates]) {
		archive.setObject(rel, body)
	}
	s.aptUpstreamIdx.Clear()

	calls := countMirrorFilter(t)
	warm := buildFrom(t, s, first)
	if *calls != 1 {
		t.Errorf("one changed upstream index refiltered %d indexes, want 1", *calls)
	}
	if !strings.Contains(string(blobBytes(t, warm.suites[hideGroupUpdates].packages["main"]["arm64"])), "Package: jq") {
		t.Error("the rebuild after an upstream change still serves the old index")
	}
	if !sameBlob(first.suites[hideGroupUpdates].packages["main"]["amd64"], warm.suites[hideGroupUpdates].packages["main"]["amd64"]) {
		t.Error("the unchanged index beside the changed one was rebuilt rather than reused")
	}
	cold := buildFrom(t, s, nil)
	assertSameRewrite(t, cold, warm)
}

// A path the Release publishes no SHA256 for names no particular bytes, so
// nothing recorded under it may stand in for what the archive serves now.
func TestMirrorIndexWithoutUpstreamDigestIsNeverReused(t *testing.T) {
	key := aptMirrorIndexKey{codename: hideGroupBase, path: "main/binary-amd64/Packages.gz", hides: "h"}
	pass := &aptMirrorPass{prev: map[aptMirrorIndexKey]aptMirrorIndex{key: {dropped: 1}}}
	if _, ok := pass.reuse(key); ok {
		t.Error("an index keyed with no upstream digest was reused")
	}
	key.upstreamSHA256 = strings.Repeat("a", 64)
	pass.prev[key] = aptMirrorIndex{dropped: 1}
	if _, ok := pass.reuse(key); !ok {
		t.Error("an index keyed with its upstream digest was not reused")
	}
}

func TestMirrorIndexCacheFollowsThePublishedSnapshot(t *testing.T) {
	s, archive := hideGroupServer(t, hideGroupIndexes())
	recordHide(t, s, "htop", "1.0-1", hideGroupBase)
	recordHide(t, s, "otherpkg", "2.0-1", hideGroupOther)
	first := buildFrom(t, s, nil)

	// Every entry is a byte slice the snapshot serves, not a copy of one.
	for key, idx := range first.mirrorIndexes {
		served := false
		for _, byArch := range first.suites[key.codename].packages {
			for arch, body := range byArch {
				if sameBlob(body, idx.body.plain) && sameBlob(first.suites[key.codename].packagesGz["main"][arch], idx.body.gz) {
					served = true
				}
			}
		}
		if !served {
			t.Errorf("the cache entry for %s %s holds bytes the snapshot does not serve", key.codename, key.path)
		}
	}

	// A failed group is carried with its entries.
	rel := "dists/" + hideGroupUpdates + "/Release"
	release, _ := archive.object(rel)
	archive.removeObject(rel)
	s.aptUpstreamIdx.Clear()
	carried := buildFrom(t, s, first)
	if !carried.mirrorRewritten[hideGroupUpdates] {
		t.Fatal("the group whose upstream read failed was not carried")
	}
	if !maps.EqualFunc(first.mirrorIndexes, carried.mirrorIndexes, func(a, b aptMirrorIndex) bool {
		return sameBlob(a.body.plain, b.body.plain) && sameBlob(a.body.gz, b.body.gz)
	}) {
		t.Errorf("a carried group lost or copied its cache entries: %d before, %d after", len(first.mirrorIndexes), len(carried.mirrorIndexes))
	}
	archive.setObject(rel, release)
	s.aptUpstreamIdx.Clear()

	// A group whose last hide is removed goes back to proxy and keeps only
	// that it drops nothing, with no body; the other group keeps its own.
	if _, err := s.auditDB.DeleteAptMirrorHide(context.Background(), "otherpkg", "2.0-1"); err != nil {
		t.Fatalf("remove the hide: %v", err)
	}
	proxied := buildFrom(t, s, carried)
	if proxied.mirrorRewritten[hideGroupOther] {
		t.Fatal("the group with no hide left is still rewritten")
	}
	kept := 0
	for key, idx := range proxied.mirrorIndexes {
		switch {
		case key.codename != hideGroupOther:
			kept++
		case !idx.unkept || idx.body.plain.file != nil || idx.body.gz.file != nil:
			t.Errorf("the proxied group still holds a body for %s", key.path)
		}
	}
	if kept != hideGroupIndexCount-1 {
		t.Errorf("cache holds %d rewritten entries after the other group returned to proxy, want %d", kept, hideGroupIndexCount-1)
	}
}

// A group the hide does not reach is counted once and never written to
// spool_dir, and a rebuild with nothing changed does not count it again. If
// it later has to publish, it is filtered into files then, whole.
func TestMirrorRewriteProxiedGroupIsFilteredOnceAndLeavesNoFiles(t *testing.T) {
	indexes := hideGroupIndexes()
	indexes[hideGroupOther]["arm64"] = hideStanza("otherpkg", "2.0-1", "arm64")
	s, archive := hideGroupServer(t, indexes)
	recordHide(t, s, "htop", "1.0-1", hideGroupBase)
	spoolFiles := func() int {
		files, err := filepath.Glob(filepath.Join(s.spool.dir, aptIndexFilePrefix+"*"))
		if err != nil {
			t.Fatal(err)
		}
		return len(files)
	}
	calls := countMirrorFilter(t)
	counts := 0
	savedCount := aptMirrorCount
	aptMirrorCount = func(index []byte, keep func(map[string]string) bool) (int, error) {
		counts++
		return savedCount(index, keep)
	}
	t.Cleanup(func() { aptMirrorCount = savedCount })
	cold := buildFrom(t, s, nil)
	// Both groups counted; only the base group, which drops htop, written.
	if counts != hideGroupIndexCount+1 || *calls != 4 {
		t.Fatalf("cold build counted %d indexes and wrote %d, want %d and 4", counts, *calls, hideGroupIndexCount+1)
	}
	if cold.mirrorRewritten[hideGroupOther] {
		t.Fatal("the group the hide does not reach was rewritten")
	}
	// The base group's four indexes, two files each, and none of the other's.
	if n := spoolFiles(); n != 8 {
		t.Errorf("spool_dir holds %d index files after the cold build, want 8: the proxied group's should be gone already", n)
	}

	*calls, counts = 0, 0
	warm := buildFrom(t, s, cold)
	if *calls != 0 || counts != 0 {
		t.Errorf("a rebuild with nothing changed counted %d indexes and wrote %d, want 0 and 0", counts, *calls)
	}
	if n := spoolFiles(); n != 8 {
		t.Errorf("spool_dir holds %d index files after the warm build, want 8", n)
	}

	// The archive publishes the hidden htop in one index of the proxied
	// group. That index drops it, so the group publishes, and its other
	// index, remembered as dropping nothing, is filtered again to be served.
	indexes[hideGroupOther]["arm64"] += hideStanza("htop", "1.0-1", "arm64")
	for rel, body := range hideGroupDists(hideGroupOther, indexes[hideGroupOther]) {
		archive.setObject(rel, body)
	}
	s.aptUpstreamIdx.Clear()
	*calls, counts = 0, 0
	reached := buildFrom(t, s, warm)
	if !reached.mirrorRewritten[hideGroupOther] {
		t.Fatal("the group the archive's change brought under the hide was not rewritten")
	}
	if counts != 1 || *calls != 2 {
		t.Errorf("publishing the group counted %d indexes and wrote %d, want 1 (the changed one) and 2 (both)", counts, *calls)
	}
	amd64 := string(blobBytes(t, reached.suites[hideGroupOther].packages["main"]["amd64"]))
	arm64 := string(blobBytes(t, reached.suites[hideGroupOther].packages["main"]["arm64"]))
	if !strings.Contains(amd64, "Package: vim") || !strings.Contains(arm64, "Package: otherpkg") || strings.Contains(arm64, "Package: htop") {
		t.Errorf("the newly rewritten group serves the wrong Packages:\namd64:\n%s\narm64:\n%s", amd64, arm64)
	}
}

// A rewrite serves its Packages from files under spool_dir rather than from
// the heap, charges none of them to the proxy's spool budget, and answers
// by-hash for each with the bytes the named path serves, keeping the
// archive's Acquire-By-Hash so a host that fetches by hash goes on doing so.
func TestMirrorRewriteServesFromSpoolDirAndByHash(t *testing.T) {
	s, archive := hideGroupServer(t, hideGroupIndexes())
	rel := "dists/" + hideGroupBase + "/Release"
	release, _ := archive.object(rel)
	archive.setObject(rel, "Acquire-By-Hash: yes\n"+release)
	s.aptUpstreamIdx.Clear()
	recordHide(t, s, "htop", "1.0-1", hideGroupBase)
	snap := buildFrom(t, s, nil)

	// The base and its pocket, two architectures each, a plain and a gzip
	// file per index. The other group was filtered too, to learn it drops
	// nothing, and its files leave once nothing serves them.
	waitFor(t, func() bool {
		runtime.GC()
		files, err := filepath.Glob(filepath.Join(s.spool.dir, aptIndexFilePrefix+"*"))
		return err == nil && len(files) == 8
	})
	if used := s.spool.stats().UsedBytes; used != 0 {
		t.Errorf("the rewrite charged %d bytes to spool_max_total_bytes, want 0", used)
	}
	if got := verifyBodegaInRelease(t, s, hideGroupUpdates)["Acquire-By-Hash"]; got != "" {
		t.Errorf("the pocket's rewrite says Acquire-By-Hash: %s, which its archive's Release does not", got)
	}
	signed := verifyBodegaInRelease(t, s, hideGroupBase)
	if signed["Acquire-By-Hash"] != "yes" {
		t.Errorf("the rewrite dropped the archive's Acquire-By-Hash: yes; Release:\n%v", signed)
	}

	dir := "/apt/dists/" + hideGroupBase + "/main/"
	for _, arch := range []string{"amd64", "arm64"} {
		for _, name := range []string{"Packages", "Packages.gz"} {
			blob := snap.suites[hideGroupBase].packages["main"][arch]
			if name == "Packages.gz" {
				blob = snap.suites[hideGroupBase].packagesGz["main"][arch]
			}
			if blob.file == nil || filepath.Dir(blob.file.f.Name()) != s.spool.dir {
				t.Errorf("%s/%s is not served from a file in spool_dir", arch, name)
			}
			path := "binary-" + arch + "/" + name
			code, named := mirrorGet(t, s, dir+path)
			if code != http.StatusOK || !bytes.Equal(named, blobBytes(t, blob)) {
				t.Fatalf("GET %s = %d, %d bytes; want 200 and the %d bytes of its file", path, code, len(named), blob.size)
			}
			sum := sha256Hex(string(named))
			if line := fmt.Sprintf("%s %d main/%s", sum, len(named), path); !strings.Contains(signed["SHA256"], line) {
				t.Errorf("the signed Release does not list %q", line)
			}
			code, byHash := mirrorGet(t, s, dir+"binary-"+arch+"/by-hash/SHA256/"+sum)
			if code != http.StatusOK || !bytes.Equal(byHash, named) {
				t.Errorf("by-hash for %s = %d, %d bytes; want 200 and the bytes the named path serves", path, code, len(byHash))
			}
		}
	}
	if code, _ := mirrorGet(t, s, dir+"binary-amd64/by-hash/SHA256/"+strings.Repeat("0", 64)); code != http.StatusNotFound {
		t.Errorf("by-hash for a digest the rewrite does not serve = %d, want 404", code)
	}
}

// A by-hash fetch of a rewritten Packages is recorded under the index it
// delivered. The digest is one only bodega's signed Release names, so the
// lookup reads that Release rather than the archive's.
func TestMirrorRewriteByHashRowNamesTheIndex(t *testing.T) {
	s, _ := hideGroupServer(t, hideGroupIndexes())
	recordHide(t, s, "htop", "1.0-1", hideGroupBase)
	snap := buildFrom(t, s, nil)
	idx := snap.suites[hideGroupBase]
	for name, blob := range map[string]aptIndexBlob{"Packages": idx.packages["main"]["amd64"], "Packages.gz": idx.packagesGz["main"]["amd64"]} {
		path := "/apt/dists/" + hideGroupBase + "/main/binary-amd64/by-hash/SHA256/" + blob.sum
		got, _, _ := aptFetchRow(path, s.aptReleaseFile)
		if want := hideGroupBase + "/main/binary-amd64/Packages"; got != want {
			t.Errorf("by-hash row for the rewritten %s names %q, want %q", name, got, want)
		}
	}
}

// gatedWriter holds a response at its first write until release closes, so a
// test can replace the snapshot while a client is part-way through a body.
type gatedWriter struct {
	*httptest.ResponseRecorder
	started, release chan struct{}
	once             sync.Once
}

func (g *gatedWriter) Write(p []byte) (int, error) {
	g.once.Do(func() {
		close(g.started)
		<-g.release
	})
	return g.ResponseRecorder.Write(p)
}

// A host part-way through a Packages download when a rebuild replaces the
// snapshot reads the whole of the old file, and that file leaves spool_dir
// once the request has finished.
func TestMirrorRewriteReplacedIndexOutlivesItsReader(t *testing.T) {
	// Larger than one copy buffer, so most of the body is read after the swap.
	var body strings.Builder
	body.WriteString(hideStanza("htop", "1.0-1", "amd64"))
	for i := range 2000 {
		body.WriteString(hideStanza(fmt.Sprintf("pkg%04d", i), "1.0-1", "amd64"))
	}
	s, _ := hideGroupServer(t, map[string]map[string]string{hideGroupBase: {"amd64": body.String()}})
	recordHide(t, s, "htop", "1.0-1", hideGroupBase)
	buildFrom(t, s, nil)
	first := s.aptSnap.Load().suites[hideGroupBase].packages["main"]["amd64"]
	oldPath, want := first.file.f.Name(), blobBytes(t, first)
	first = aptIndexBlob{}

	w := &gatedWriter{ResponseRecorder: httptest.NewRecorder(), started: make(chan struct{}), release: make(chan struct{})}
	r := httptest.NewRequest(http.MethodGet, "/apt/dists/"+hideGroupBase+"/main/binary-amd64/Packages", nil)
	done := make(chan struct{})
	go func() {
		defer close(done)
		s.Handler().ServeHTTP(w, r)
	}()
	<-w.started

	// A second hide changes every index of the group, so nothing is reused.
	recordHide(t, s, "pkg0001", "1.0-1", hideGroupBase)
	replaced := buildFrom(t, s, s.aptSnap.Load())
	if bytes.Equal(blobBytes(t, replaced.suites[hideGroupBase].packages["main"]["amd64"]), want) {
		t.Fatal("the rebuild served the same Packages; the test needs it to change")
	}
	for range 3 {
		runtime.GC()
	}
	time.Sleep(50 * time.Millisecond)
	if _, err := os.Stat(oldPath); err != nil {
		t.Errorf("the replaced index left spool_dir while a request was reading it: %v", err)
	}

	close(w.release)
	<-done
	if w.Code != http.StatusOK || !bytes.Equal(w.Body.Bytes(), want) {
		t.Fatalf("the request begun before the swap got %d, %d bytes; want 200 and all %d bytes of the old index", w.Code, w.Body.Len(), len(want))
	}
	waitFor(t, func() bool {
		runtime.GC()
		_, err := os.Stat(oldPath)
		return os.IsNotExist(err)
	})
}

// BenchmarkAptMirrorRewrite measures one group's rewrite over a synthetic
// archive-sized index, from nothing and from the previous rebuild. The
// upstream reads are served from the metadata cache in both, so the figures
// are the filter, compression and hashing a reuse skips.
func BenchmarkAptMirrorRewrite(b *testing.B) {
	const stanzas = 50_000
	var body strings.Builder
	for i := range stanzas {
		body.WriteString(hideStanza(fmt.Sprintf("pkg%05d", i), "1.0-1", "amd64"))
	}
	s, _ := hideGroupServer(b, map[string]map[string]string{hideGroupBase: {"amd64": body.String()}})
	hidden := aptHidesByArchive{"": {"pkg00042": {"1.0-1": true}}}
	now := time.Now().UTC()
	ctx := context.Background()

	rewrite := func(b *testing.B) (map[string]*aptSuiteIndex, map[aptMirrorIndexKey]aptMirrorIndex) {
		out, reusable, _ := s.aptMirrorRewrites(ctx, hidden, now, now.Add(aptValidity))
		if out[hideGroupBase] == nil {
			b.Fatal("the benchmark group was not rewritten")
		}
		return out, reusable
	}

	b.Run("cold", func(b *testing.B) {
		s.aptSnap.Store(nil)
		for b.Loop() {
			rewrite(b)
		}
	})
	b.Run("warm", func(b *testing.B) {
		s.aptSnap.Store(nil)
		out, reusable := rewrite(b)
		s.aptSnap.Store(&aptSnapshot{suites: out, mirrorRewritten: map[string]bool{hideGroupBase: true}, mirrorIndexes: reusable})
		for b.Loop() {
			rewrite(b)
		}
	})
}

// TestMirrorRewriteHoldsOneIndexAtATime bounds the live heap of a group's
// rewrite by the largest single Packages in it. The filtered indexes go to
// files under spool_dir as they are written, so the group the rewrite signs as
// one is never in memory together: what is live is the upstream body being
// filtered and nothing it already filtered. The heap is sampled as each filter
// starts, and once more after the rewrite returns, when the snapshot it built
// is still held.
func TestMirrorRewriteHoldsOneIndexAtATime(t *testing.T) {
	const stanzas = 25_000
	indexes := map[string]map[string]string{}
	plain := 0
	for _, codename := range []string{hideGroupBase, hideGroupUpdates} {
		indexes[codename] = map[string]string{}
		for _, arch := range []string{"amd64", "arm64"} {
			var body strings.Builder
			for i := range stanzas {
				body.WriteString(hideStanza(fmt.Sprintf("%s-pkg%05d", codename, i), "1.0-1", arch))
			}
			indexes[codename][arch] = body.String()
			plain += body.Len()
		}
	}
	s, _ := hideGroupServer(t, indexes)
	// The audit trail records every paragraph it reads into SQLite, which is
	// its own cost and not the rewrite's.
	db := s.auditDB
	s.auditDB = nil
	defer func() { s.auditDB = db }()
	hidden := aptHidesByArchive{"": {hideGroupBase + "-pkg00042": {"1.0-1": true}}}
	now := time.Now().UTC()

	var base uint64
	peak := 0.0
	sample := func() {
		var ms runtime.MemStats
		runtime.GC()
		runtime.ReadMemStats(&ms)
		peak = max(peak, float64(ms.HeapAlloc)-float64(base))
	}
	saved := aptMirrorFilter
	aptMirrorFilter = func(dir string, index []byte, keep func(map[string]string) bool) (aptIndexBody, int, error) {
		sample()
		return saved(dir, index, keep)
	}
	t.Cleanup(func() { aptMirrorFilter = saved })

	var ms runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&ms)
	base = ms.HeapAlloc
	out, reusable, _ := s.aptMirrorRewrites(t.Context(), hidden, now, now.Add(aptValidity))
	sample()
	if out[hideGroupBase] == nil || out[hideGroupUpdates] == nil {
		t.Fatal("the group was not rewritten")
	}

	plainMB := float64(plain) / (1 << 20)
	indexMB := plainMB / 4
	peakMB := peak / (1 << 20)
	t.Logf("live heap peaked %.1f MB above the start for a group serving %.1f MB of plain Packages in four indexes", peakMB, plainMB)
	if peakMB > 1.5*indexMB {
		t.Errorf("live heap peaked %.1f MB above the start, want at most %.1f MB (1.5 times one %.1f MB index; the group serves %.1f MB)",
			peakMB, 1.5*indexMB, indexMB, plainMB)
	}
	runtime.KeepAlive(out)
	runtime.KeepAlive(reusable)
}

func TestReviewE30WarmRebuildRetriesAgeEvidence(t *testing.T) {
	s, archive := hideGroupServer(t, map[string]map[string]string{
		hideGroupBase: {"amd64": hideStanza("htop", "1.0-1", "amd64")},
	})
	setAptAge(t, s, policy.ActionBlock)
	recordHide(t, s, "htop", "1.0-1", hideGroupBase)
	now := time.Now().UTC().Truncate(time.Second)
	publish := func(body string, date time.Time) {
		for rel, data := range hideGroupDists(hideGroupBase, map[string]string{"amd64": body}) {
			if strings.HasSuffix(rel, "/Release") {
				data = "Date: " + date.Format(time.RFC1123Z) + "\n" + data
			}
			archive.setObject(rel, data)
		}
		s.aptUpstreamIdx.Clear()
	}
	publish(hideStanza("htop", "1.0-1", "amd64"), now.Add(-30*24*time.Hour))
	first := buildFrom(t, s, nil)

	db, err := sql.Open("sqlite", s.cfg.AuditDB+"?_pragma=busy_timeout(5000)")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err := db.Exec(`CREATE TRIGGER review_e30_fail_observation BEFORE INSERT ON apt_observed_indexes
		BEGIN SELECT RAISE(FAIL, 'temporary observation write failure'); END`); err != nil {
		t.Fatal(err)
	}
	publish(hideStanza("htop", "1.0-1", "amd64")+hideStanza("nginx", "1.24-1", "amd64"), now.Add(-time.Hour))
	failedObservation := buildFrom(t, s, first)
	poolPath := "pool/main/n/nginx/nginx_1.24-1_amd64.deb"
	if _, why := s.aptMirrorStanzas(t.Context(), manifest.AptKey(poolPath)); why != "" {
		t.Fatal(why)
	}
	if _, ok, err := s.auditDB.GetAptVersionDate(t.Context(), s.aptArchiveCodenames(""), "nginx", "1.24-1"); err != nil || ok {
		t.Fatalf("failed-write setup: recorded=%v err=%v, want no date", ok, err)
	}
	if _, err := db.Exec("DROP TRIGGER review_e30_fail_observation"); err != nil {
		t.Fatal(err)
	}

	buildFrom(t, s, failedObservation)
	if result, ran := s.aptMirrorAge(t.Context(), manifest.AptKey(poolPath)); !ran || result.Action != policy.ActionBlock {
		t.Errorf("age gate after database recovery and warm rebuild: ran=%v action=%s reason=%s; want block for a one-hour-old version under the seven-day policy", ran, result.Action, result.Reason)
	}
}

// TestUsageDocumentsMirrorRewriteCost holds the bodega pkg hide section of
// docs/usage.md to the reuse aptMirrorRewrite performs: a hide change or an
// upstream index change refilters what it reaches, and every other rebuild
// reuses the previous filtered index.
func TestUsageDocumentsMirrorRewriteCost(t *testing.T) {
	raw, err := os.ReadFile("../../docs/usage.md")
	if err != nil {
		t.Fatalf("read usage.md: %v", err)
	}
	_, after, ok := strings.Cut(string(raw), "\n### bodega pkg hide")
	if !ok {
		t.Fatal("usage.md has no `bodega pkg hide` section")
	}
	section, _, _ := strings.Cut(after, "\n### ")
	for _, want := range []string{
		"**Rebuild cost while a hide is active.**",
		"The first rebuild after a hide is added or removed, or after the archive publishes a new `Packages`, refilters the indexes that change reaches",
		"only the changed index for an upstream change",
		"Every other rebuild, the hourly one and the one each profile write triggers, reuses the filtered `Packages`, its gzip and both digests from the previous rebuild",
		"An index is reused only while the `SHA256` its upstream `Release` publishes is unchanged.",
	} {
		if !strings.Contains(section, want) {
			t.Errorf("the `bodega pkg hide` section of usage.md does not say %q", want)
		}
	}
}

func TestUsageDocumentsWhenAnUnhiddenCodenameReturnsToProxy(t *testing.T) {
	raw, err := os.ReadFile("../../docs/usage.md")
	if err != nil {
		t.Fatalf("read usage.md: %v", err)
	}
	_, after, ok := strings.Cut(string(raw), "\n### bodega pkg hide")
	if !ok {
		t.Fatal("usage.md has no `bodega pkg hide` section")
	}
	section, _, _ := strings.Cut(after, "\n### ")
	for _, want := range []string{
		"A codename with no hidden stanza in it stays proxied byte-for-byte, unless bodega has already served a rewrite of it.",
		"returns it to the archive's own `InRelease` at the first rebuild where every codename in the group has an upstream `Release` dated later than the last rewrite bodega served for it",
		"apt treats a `Release` dated earlier than the one it holds as unchanged",
		"a host that read the rewrite would keep the filtered `Packages`",
		"once that rewrite's `Valid-Until` passed it would fail `apt update` on the codename",
		"A frozen pocket such as an Ubuntu release pocket (`resolute`) is dated once, at release, so its group stays bodega-signed after its first hide.",
	} {
		if !strings.Contains(section, want) {
			t.Errorf("the `bodega pkg hide` section of usage.md does not say %q", want)
		}
	}
}

// TestCommentsStateTheMirrorDateRuleBothWays holds the comments on
// aptClockSkew and aptMirrorHeld to the rule the rebuild enforces in both
// directions: a rewrite is dated after the upstream Release it replaces, and
// a group returns to proxy only once its upstream is dated after the rewrite.
func TestCommentsStateTheMirrorDateRuleBothWays(t *testing.T) {
	comments := func(file string) string {
		raw, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		var b strings.Builder
		for line := range strings.Lines(string(raw)) {
			if text, ok := strings.CutPrefix(strings.TrimSpace(line), "//"); ok {
				b.WriteString(strings.TrimSpace(text) + " ")
			}
		}
		return b.String()
	}
	for file, wants := range map[string][]string{
		"apt.go": {
			"it is dated after the upstream Release it replaces when that is newer than the backdated date",
			"a codename goes back to proxy only once its upstream is dated after the rewrite",
		},
		"apt_hide.go": {
			"A rewrite is dated after the upstream Release it replaces (aptMirrorRewriteDate), or a host holding the archive's Release ignores it.",
			"a group returns to proxy only once every member's upstream Date is later than the last rewrite served for it",
		},
	} {
		text := comments(file)
		for _, want := range wants {
			if !strings.Contains(text, want) {
				t.Errorf("the comments in %s do not say %q", file, want)
			}
		}
	}
}

// TestUsageDocumentsMirroredRewriteDateAndRestart503 holds docs/usage.md to
// how a mirrored rewrite is dated and to the 503 a held group answers when a
// restart cannot build its rewrite.
func TestUsageDocumentsMirroredRewriteDateAndRestart503(t *testing.T) {
	raw, err := os.ReadFile("../../docs/usage.md")
	if err != nil {
		t.Fatalf("read usage.md: %v", err)
	}
	_, after, ok := strings.Cut(string(raw), "\n### bodega pkg hide")
	if !ok {
		t.Fatal("usage.md has no `bodega pkg hide` section")
	}
	section, _, _ := strings.Cut(after, "\n### ")
	for _, want := range []string{
		"The rewritten `Release` is dated 24 hours before the rebuild, as every `Release` bodega generates is, unless the archive's own `Release` is newer than that.",
		"Then it is dated one second after the archive's, and never before the last rewrite bodega served for the codename.",
		"a host that already read the archive's `Release` would ignore an older rewrite, check bodega's `Packages` against the archive's hashes and fail `apt update` with `Hash Sum mismatch`",
		"If bodega restarts while a group is held and cannot build its rewrite",
		"it answers 503 for the group's `InRelease`, `Release` and `Release.gpg`, with the group and the cause in the body, until a rewrite succeeds.",
	} {
		if !strings.Contains(section, want) {
			t.Errorf("the `bodega pkg hide` section of usage.md does not say %q", want)
		}
	}
}

// TestUsageDocumentsMirroredHideTiming holds the mirrored-hide passage of
// docs/usage.md to the order the server enforces a hide in: refreshAdmission
// installs the pool's hide set when the reload is taken, and the indexes drop
// the version only when rebuildAptSnapshot publishes.
func TestUsageDocumentsMirroredHideTiming(t *testing.T) {
	raw, err := os.ReadFile("../../docs/usage.md")
	if err != nil {
		t.Fatalf("read usage.md: %v", err)
	}
	_, after, ok := strings.Cut(string(raw), "\n#### Mirrored apt versions\n")
	if !ok {
		t.Fatal("usage.md has no `Mirrored apt versions` passage")
	}
	passage, _, _ := strings.Cut(after, "\nWith the hide in place:")
	for _, want := range []string{
		"the server reads it at startup, at every reload and at every index rebuild",
		"The pool refuses the hidden version as soon as the server has taken the reload, before any index is rebuilt.",
		"Every index stops listing it when the rebuild the hide starts has finished",
		"Removing a hide follows the same order: the pool serves the version again once the reload is taken, and the index lists it again after the rebuild.",
	} {
		if !strings.Contains(passage, want) {
			t.Errorf("the mirrored-hide passage of usage.md does not say %q", want)
		}
	}
	if strings.Contains(passage, "which rebuilds at once.") {
		t.Error("the mirrored-hide passage of usage.md still ties enforcement to the rebuild alone")
	}
}

func TestReviewE30DelayedReadKeepsSnapshotEvidence(t *testing.T) {
	s, archive := hideGroupServer(t, map[string]map[string]string{
		hideGroupBase: {"amd64": hideStanza("htop", "1.0-1", "amd64")},
	})
	setAptAge(t, s, policy.ActionBlock)
	now := time.Now().UTC().Truncate(time.Second)
	publish := func(body string, date time.Time) {
		for rel, data := range hideGroupDists(hideGroupBase, map[string]string{"amd64": body}) {
			if strings.HasSuffix(rel, "/Release") {
				data = "Date: " + date.Format(time.RFC1123Z) + "\n" + data
			}
			archive.setObject(rel, data)
		}
		s.aptUpstreamIdx.Clear()
	}
	publish(hideStanza("htop", "1.0-1", "amd64"), now.Add(-30*24*time.Hour))
	if _, err := s.aptUpstreamFetch(t.Context(), hideGroupBase, "main/binary-amd64/Packages.gz"); err != nil {
		t.Fatal(err)
	}

	db, err := sql.Open("sqlite", s.cfg.AuditDB+"?_pragma=busy_timeout(5000)")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err := db.Exec(`CREATE TRIGGER review_e30_fail_observation BEFORE INSERT ON apt_observed_indexes
		BEGIN SELECT RAISE(FAIL, 'temporary observation write failure'); END`); err != nil {
		t.Fatal(err)
	}

	older := hideStanza("htop", "1.0-1", "amd64") + hideStanza("curl", "8.5-1", "amd64")
	publish(older, now.Add(-2*time.Hour))
	rel := "dists/" + hideGroupBase + "/main/binary-amd64/Packages.gz"
	started, unblock := make(chan struct{}), make(chan struct{})
	var first atomic.Bool
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet && r.URL.Path == "/ubuntu/"+rel && first.CompareAndSwap(false, true) {
			close(started)
			<-unblock
			_, _ = w.Write(gzipFixture(older))
			return
		}
		archive.ts.Config.Handler.ServeHTTP(w, r)
	}))
	t.Cleanup(upstream.Close)
	s.cfg.AptUpstreams[hideGroupBase] = []config.AptUpstream{{URL: upstream.URL + "/ubuntu"}}
	var releaseOnce sync.Once
	release := func() { releaseOnce.Do(func() { close(unblock) }) }
	response := httptest.NewRecorder()
	done := make(chan struct{})
	handler := s.Handler()
	go func() {
		defer close(done)
		handler.ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/apt/"+rel, nil))
	}()
	defer func() {
		release()
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			t.Error("delayed request did not exit")
		}
	}()
	select {
	case <-started:
	case <-time.After(5 * time.Second):
		t.Fatal("client request did not reach upstream")
	}

	recordHide(t, s, "htop", "1.0-1", hideGroupBase)
	publish(hideStanza("htop", "1.0-1", "amd64")+hideStanza("nginx", "1.24-1", "amd64"), now.Add(-time.Hour))
	failedObservation := buildFrom(t, s, nil)
	poolPath := "pool/main/n/nginx/nginx_1.24-1_amd64.deb"
	if _, why := s.aptMirrorStanzas(t.Context(), manifest.AptKey(poolPath)); why != "" {
		t.Fatal(why)
	}
	release()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("delayed request did not complete")
	}
	if response.Code != http.StatusOK || !bytes.Equal(response.Body.Bytes(), gzipFixture(older)) {
		t.Fatalf("delayed request = %d, want the older upstream Packages", response.Code)
	}
	if _, ok, err := s.auditDB.GetAptVersionDate(t.Context(), s.aptArchiveCodenames(""), "nginx", "1.24-1"); err != nil || ok {
		t.Fatalf("failed-write setup: recorded=%v err=%v, want no date", ok, err)
	}
	if _, err := db.Exec("DROP TRIGGER review_e30_fail_observation"); err != nil {
		t.Fatal(err)
	}

	buildFrom(t, s, failedObservation)
	if result, ran := s.aptMirrorAge(t.Context(), manifest.AptKey(poolPath)); !ran || result.Action != policy.ActionBlock {
		t.Errorf("age gate after delayed read, database recovery and warm rebuild: ran=%v action=%s reason=%s; want block for a one-hour-old version under the seven-day policy", ran, result.Action, result.Reason)
	}
}

// F120 requirement 4: Ubuntu and Debian both list htop 1.0-1 at one pool
// path. The hide the command records reaches both: each archive's pool refuses
// it, and each rebuilt index, the mirrored codenames' and a profile's filtered
// codename over resolute, is served without it at its own archive's root.
// The pool and the index read hides through one parse, so the set admission
// installs and the set a rebuild filters with agree, archive by archive.
func TestMirroredHidePoolAndIndexReadTheSameSet(t *testing.T) {
	s, _ := hideGroupServer(t, map[string]map[string]string{
		"resolute": {"amd64": hideStanza("htop", "1.0-1", "amd64")},
		"trixie":   {"amd64": hideStanza("htop", "1.0-1", "amd64") + hideStanza("vim", "9.1-1", "amd64")},
	})
	s.cfg.AptArchives = map[string][]string{"ubuntu": {"resolute"}, "debian": {"trixie"}}
	recordHide(t, s, "htop", "1.0-1", "resolute")
	recordHide(t, s, "vim", "9.1-1", "trixie")
	recordHide(t, s, "nginx", "1.24-1", "")
	_ = s.refreshAdmission(t.Context())
	s.rebuildAptSnapshot(t.Context())

	pool, index := *s.aptPoolHides.Load(), s.aptSnap.Load().hidden
	if pool.count() != 3 || !reflect.DeepEqual(pool, index) {
		t.Errorf("the pool refuses %v and the index drops %v; both should be the three recorded hides, each in its archive", pool, index)
	}
}

func TestMirroredHideReachesEveryArchiveListingTheVersion(t *testing.T) {
	s, _ := hideGroupServer(t, map[string]map[string]string{
		"resolute": {"amd64": hideStanza("htop", "1.0-1", "amd64") + hideStanza("nginx", "1.24-1", "amd64")},
		"trixie":   {"amd64": hideStanza("htop", "1.0-1", "amd64") + hideStanza("vim", "9.1-1", "amd64")},
	})
	s.cfg.AptArchives = map[string][]string{"ubuntu": {"resolute"}, "debian": {"trixie"}}
	aptProfileBindBase(t, s, "web", "resolute", audit.ExpansionBlock, "htop", "nginx")
	ctx := t.Context()
	codenames, err := s.locateMirroredAptVersion(ctx, "htop", "1.0-1")
	if err != nil || !slices.Equal(codenames, []string{"resolute", "trixie"}) {
		t.Fatalf("locate htop 1.0-1 = %v %v, want both archives' codenames", codenames, err)
	}
	if err := s.auditDB.InsertAptMirrorHide(ctx, audit.AptMirrorHide{
		Name: "htop", Version: "1.0-1", Codenames: codenames, HiddenBy: "tester",
	}); err != nil {
		t.Fatalf("record the hide: %v", err)
	}
	_ = s.refreshAdmission(ctx)
	s.rebuildAptSnapshot(ctx)

	ring, err := openpgp.ReadArmoredKeyRing(strings.NewReader(string(s.aptSign.Load().pub())))
	if err != nil {
		t.Fatalf("read bodega's published key: %v", err)
	}
	const htopDeb = "pool/main/h/htop/htop_1.0-1_amd64.deb"
	for archive, codename := range map[string]string{"ubuntu": "resolute", "debian": "trixie"} {
		root := "/apt/" + archive + "/"
		code, body := mirrorGet(t, s, root+"dists/"+codename+"/main/binary-amd64/Packages")
		if code != http.StatusOK || strings.Contains(string(body), "Package: htop") || !strings.Contains(string(body), "Package: ") {
			t.Errorf("GET %s's rewritten Packages at %s = %d, want 200 without htop:\n%s", codename, root, code, body)
		}
		code, inRelease := mirrorGet(t, s, root+"dists/"+codename+"/InRelease")
		block, _ := clearsign.Decode(inRelease)
		if code != http.StatusOK || block == nil {
			t.Fatalf("GET %s's InRelease at %s = %d, want bodega's clearsigned rewrite", codename, root, code)
		}
		if _, err := openpgp.CheckDetachedSignature(ring, bytesReader(block.Bytes), block.ArmoredSignature.Body, nil); err != nil {
			t.Errorf("%s's rewritten InRelease does not verify against bodega's key: %v", codename, err)
		}
		if got := aptReleaseDigests(mustParseRelease(t, block.Plaintext))["main/binary-amd64/Packages"]; got != sha256Hex(string(body)) {
			t.Errorf("%s's Release names %s for the Packages it serves, which hashes to %s", codename, got, sha256Hex(string(body)))
		}
		if code, body := mirrorGet(t, s, root+htopDeb); code != http.StatusForbidden {
			t.Errorf("GET %s%s = %d, want 403 for the hidden version:\n%s", root, htopDeb, code, body)
		}
	}
	code, filtered := mirrorGet(t, s, "/apt/ubuntu/dists/resolute-web/main/binary-amd64/Packages")
	if code != http.StatusOK || strings.Contains(string(filtered), "Package: htop") || !strings.Contains(string(filtered), "Package: nginx") {
		t.Errorf("GET the filtered resolute-web Packages at /apt/ubuntu/ = %d, want 200 carrying nginx without the hidden htop:\n%s", code, filtered)
	}
}

func TestReviewB201RewriteMustBeDurableBeforeItIsServed(t *testing.T) {
	s, archive := hideGroupServer(t, map[string]map[string]string{
		hideGroupBase: {"amd64": hideStanza("htop", "1.0-1", "amd64")},
	})
	rel := "dists/" + hideGroupBase + "/Release"
	original, _ := archive.object(rel)
	archive.setObject(rel, "Date: "+time.Now().UTC().Add(-200*24*time.Hour).Format(time.RFC1123Z)+"\n"+original)
	s.rebuildAptSnapshot(t.Context())
	db, err := sql.Open("sqlite", s.cfg.AuditDB+"?_pragma=busy_timeout(5000)")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err := db.Exec(`CREATE TRIGGER review_b201_fail_date BEFORE INSERT ON apt_mirror_rewrite_dates
        BEGIN SELECT RAISE(FAIL, 'temporary rewrite date write failure'); END`); err != nil {
		t.Fatal(err)
	}
	recordHide(t, s, "htop", "1.0-1", hideGroupBase)
	s.rebuildAptSnapshot(t.Context())
	published := s.aptMirrorRewritten(hideGroupBase)
	if published {
		date, err := aptReleaseDate(verifyBodegaInRelease(t, s, hideGroupBase))
		if err != nil {
			t.Fatal(err)
		}
		stored, err := s.auditDB.AptMirrorRewriteDates(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		if !stored[hideGroupBase].Equal(date) {
			t.Errorf("served rewrite Date %s without its durable record (stored %s)", date, stored[hideGroupBase])
		}
	}
	if _, err := db.Exec("DROP TRIGGER review_b201_fail_date"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.auditDB.DeleteAptMirrorHide(t.Context(), "htop", "1.0-1"); err != nil {
		t.Fatal(err)
	}
	s.rebuildAptSnapshot(t.Context())
	if published && !s.aptMirrorRewritten(hideGroupBase) {
		t.Error("the first rebuild after write recovery and unhide returned the frozen codename to proxy although a client can hold its filtered rewrite")
	}
	restarted := restartMirrorServer(t, s)
	restarted.rebuildAptSnapshot(t.Context())
	if published && !restarted.aptMirrorRewritten(hideGroupBase) {
		t.Error("restart forgot the served rewrite and proxied the older upstream Release")
	}
}

// A rewrite is served only once its Date is on record. A rebuild whose write
// fails keeps serving the group's previous rewrite, whose Date is on record,
// and the record never moves back to an earlier Date.
func TestMirroredRewriteWhoseDateWriteFailsKeepsThePreviousRewrite(t *testing.T) {
	s, archive := hideGroupServer(t, map[string]map[string]string{
		hideGroupBase: {"amd64": hideStanza("htop", "1.0-1", "amd64")},
	})
	rel := "dists/" + hideGroupBase + "/Release"
	original, _ := archive.object(rel)
	archive.setObject(rel, "Date: "+time.Now().UTC().Add(-200*24*time.Hour).Format(time.RFC1123Z)+"\n"+original)
	ctx := t.Context()
	packages := "/apt/dists/" + hideGroupBase + "/main/binary-amd64/Packages"
	servedMatchesRecord := func(stage string) time.Time {
		t.Helper()
		if !s.aptMirrorRewritten(hideGroupBase) {
			t.Fatalf("%s: the codename is proxied", stage)
		}
		date, err := aptReleaseDate(verifyBodegaInRelease(t, s, hideGroupBase))
		if err != nil {
			t.Fatal(err)
		}
		stored, err := s.auditDB.AptMirrorRewriteDates(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if !stored[hideGroupBase].Equal(date) {
			t.Fatalf("%s: served rewrite Date %s, recorded %s", stage, date, stored[hideGroupBase])
		}
		return date
	}

	recordHide(t, s, "htop", "1.0-1", hideGroupBase)
	s.rebuildAptSnapshot(ctx)
	hiddenDate := servedMatchesRecord("after the hide")

	db, err := sql.Open("sqlite", s.cfg.AuditDB+"?_pragma=busy_timeout(5000)")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err := db.Exec(`CREATE TRIGGER fail_rewrite_date BEFORE INSERT ON apt_mirror_rewrite_dates
        BEGIN SELECT RAISE(FAIL, 'rewrite date write failure'); END`); err != nil {
		t.Fatal(err)
	}
	if _, err := s.auditDB.DeleteAptMirrorHide(ctx, "htop", "1.0-1"); err != nil {
		t.Fatal(err)
	}
	s.rebuildAptSnapshot(ctx)
	if d := servedMatchesRecord("unhide with the write failing"); !d.Equal(hiddenDate) {
		t.Errorf("unhide with the write failing served a new rewrite dated %s", d)
	}
	if got := aptIndexVersions(t, s, packages, "htop"); len(got) != 0 {
		t.Errorf("the carried rewrite lists htop %v, want the previous rewrite's bytes", got)
	}

	if _, err := db.Exec("DROP TRIGGER fail_rewrite_date"); err != nil {
		t.Fatal(err)
	}
	s.rebuildAptSnapshot(ctx)
	servedMatchesRecord("after the write recovered")
	if got := aptIndexVersions(t, s, packages, "htop"); !slices.Equal(got, []string{"1.0-1"}) {
		t.Errorf("after the write recovered the rewrite lists htop %v, want 1.0-1", got)
	}

	recorded, err := s.auditDB.AptMirrorRewriteDates(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.auditDB.RecordAptMirrorRewriteDate(ctx, hideGroupBase, hiddenDate.Add(-time.Hour)); err != nil {
		t.Fatal(err)
	}
	after, err := s.auditDB.AptMirrorRewriteDates(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if !after[hideGroupBase].Equal(recorded[hideGroupBase]) {
		t.Errorf("an earlier write moved the record from %s to %s", recorded[hideGroupBase], after[hideGroupBase])
	}
}

func TestReviewB201OverlappingRebuildMustNotForgetServedRewrite(t *testing.T) {
	s, archive := hideGroupServer(t, map[string]map[string]string{
		hideGroupBase: {"amd64": hideStanza("htop", "1.0-1", "amd64")},
	})
	ctx := t.Context()
	rel := "dists/" + hideGroupBase + "/Release"
	original, _ := archive.object(rel)
	upstreamDate := time.Now().UTC().Add(-48 * time.Hour).Truncate(time.Second)
	archive.setObject(rel, "Date: "+upstreamDate.Format(time.RFC1123Z)+"\n"+original)
	s.cache.MetadataTTL = 0
	recordHide(t, s, "htop", "1.0-1", hideGroupBase)
	hidden, err := s.aptMirrorHidesFrom(ctx)
	if err != nil {
		t.Fatal(err)
	}
	seedDate := upstreamDate.Add(-24 * time.Hour)
	indexes, reusable, _ := s.aptMirrorRewrites(ctx, hidden, seedDate, seedDate.Add(aptValidity))
	if indexes[hideGroupBase] == nil {
		t.Fatal("seed rewrite missing")
	}
	s.aptSnap.Store(&aptSnapshot{suites: indexes, hidden: hidden, mirrorRewritten: map[string]bool{hideGroupBase: true}, mirrorIndexes: reusable})

	firstStarted, secondStarted := make(chan struct{}), make(chan struct{})
	releaseFirst, releaseSecond := make(chan struct{}), make(chan struct{})
	var firstOnce, secondOnce sync.Once
	first := func() { firstOnce.Do(func() { close(releaseFirst) }) }
	second := func() { secondOnce.Do(func() { close(releaseSecond) }) }
	var requests atomic.Int32
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet && r.URL.Path == "/ubuntu/"+rel {
			switch requests.Add(1) {
			case 1:
				close(firstStarted)
				<-releaseFirst
			case 2:
				close(secondStarted)
				<-releaseSecond
			}
		}
		archive.ts.Config.Handler.ServeHTTP(w, r)
	}))
	t.Cleanup(upstream.Close)
	s.cfg.AptUpstreams[hideGroupBase] = []config.AptUpstream{{URL: upstream.URL + "/ubuntu"}}
	firstDone, secondDone := make(chan struct{}), make(chan struct{})
	secondLaunched := false
	defer func() {
		first()
		second()
		<-firstDone
		if secondLaunched {
			<-secondDone
		}
	}()
	go func() { s.rebuildAptSnapshot(ctx); close(firstDone) }()
	select {
	case <-firstStarted:
	case <-time.After(5 * time.Second):
		t.Fatal("hidden rebuild did not reach upstream")
	}
	if _, err := s.auditDB.DeleteAptMirrorHide(ctx, "htop", "1.0-1"); err != nil {
		t.Fatal(err)
	}
	secondLaunched = true
	go func() { s.rebuildAptSnapshot(ctx); close(secondDone) }()
	// A serialized rebuild cannot reach upstream until the first completes.
	select {
	case <-secondStarted:
	case <-time.After(5 * time.Second):
	}
	first()
	<-firstDone
	servedDate, err := aptReleaseDate(verifyBodegaInRelease(t, s, hideGroupBase))
	if err != nil {
		t.Fatal(err)
	}
	if !servedDate.After(upstreamDate) {
		t.Fatalf("served %s must be newer than upstream %s", servedDate, upstreamDate)
	}
	second()
	<-secondDone
	dates, err := s.auditDB.AptMirrorRewriteDates(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if dates[hideGroupBase].Before(servedDate) {
		t.Errorf("overlapping unhide erased served rewrite Date %s (record now %s)", servedDate, dates[hideGroupBase])
	}
	if !s.aptMirrorRewritten(hideGroupBase) {
		t.Errorf("unhide proxied upstream Date %s although a client can hold filtered rewrite Date %s", upstreamDate, servedDate)
	}
	if s.aptMirrorRewritten(hideGroupBase) {
		got := aptIndexVersions(t, s, "/apt/dists/"+hideGroupBase+"/main/binary-amd64/Packages", "htop")
		if !slices.Equal(got, []string{"1.0-1"}) {
			t.Errorf("unhide kept filtered Packages: %v", got)
		}
	}
	restarted := restartMirrorServer(t, s)
	restarted.rebuildAptSnapshot(ctx)
	if !restarted.aptMirrorRewritten(hideGroupBase) {
		t.Error("restart forgot the concurrently served rewrite and proxied the older upstream Release")
	}
}

// ageAptUpstreamCache moves every cached upstream document back by d, which is
// what d of wall time does to it.
func ageAptUpstreamCache(s *Server, d time.Duration) {
	s.aptUpstreamIdx.Range(func(k, v any) bool {
		doc := *v.(*aptUpstreamDoc)
		doc.at = doc.at.Add(-d)
		doc.confirmed = doc.confirmed.Add(-d)
		s.aptUpstreamIdx.Store(k, &doc)
		return true
	})
}

// A held group is rewritten on every rebuild and reuses its filtered Packages
// while the Release digests are unchanged. When the hourly rebuild refetched
// an expired Release and reused the Packages without reading them, the cached
// Release became an hour younger than the cached Packages. The pocket's next
// republish then left a pass that had to read Packages (a new hide) fetching
// them fresh and checking them against the cached, older Release: the digest
// check failed, the hide never reached the index, and every profile codename
// over the same pocket failed with it, until that Release expired.
func TestReviewB201HeldRewriteKeepsReleaseAndPackagesFromOneUpstreamRead(t *testing.T) {
	s, archive := hideGroupServer(t, map[string]map[string]string{
		hideGroupBase:    {"amd64": hideStanza("htop", "1.0-1", "amd64")},
		hideGroupUpdates: {"amd64": hideStanza("curl", "8.5-1", "amd64")},
	})
	ctx := t.Context()
	rel := "dists/" + hideGroupBase + "/Release"
	undated, _ := archive.object(rel)
	archive.setObject(rel, "Date: "+time.Now().UTC().Add(-200*24*time.Hour).Format(time.RFC1123Z)+"\n"+undated)

	recordHide(t, s, "htop", "1.0-1", hideGroupBase)
	s.rebuildAptSnapshot(ctx)
	if _, err := s.auditDB.DeleteAptMirrorHide(ctx, "htop", "1.0-1"); err != nil {
		t.Fatalf("remove the hide: %v", err)
	}
	s.rebuildAptSnapshot(ctx)
	if !s.aptMirrorRewritten(hideGroupUpdates) {
		t.Fatal("the unhidden group is not held")
	}

	ageAptUpstreamCache(s, 2*s.cache.MetadataTTL)
	s.rebuildAptSnapshot(ctx)

	for rest, body := range hideGroupDists(hideGroupUpdates, map[string]string{
		"amd64": hideStanza("curl", "8.5-1", "amd64") + hideStanza("curl", "8.5-2", "amd64"),
	}) {
		archive.setObject(rest, body)
	}
	recordHide(t, s, "curl", "8.5-1", hideGroupUpdates)
	s.rebuildAptSnapshot(ctx)

	packages := "/apt/dists/" + hideGroupUpdates + "/main/binary-amd64/Packages"
	if got := aptIndexVersions(t, s, packages, "curl"); slices.Contains(got, "8.5-1") {
		t.Errorf("the hide's rebuild did not reach the index: %s lists curl %v, want 8.5-1 dropped", hideGroupUpdates, got)
	}
}

// The two other ways a path-keyed cache pairs a Packages with a Release from
// another sync: a cached Packages outliving the Release it matched, and a
// Release cached before the archive finished publishing the Packages beside
// it. Both have to recover at the next rebuild, not when metadata_ttl runs
// out.
func TestReviewB201UpstreamCachePairsPackagesWithTheReleaseInHand(t *testing.T) {
	s, archive := hideGroupServer(t, map[string]map[string]string{
		hideGroupBase:    {"amd64": hideStanza("htop", "1.0-1", "amd64")},
		hideGroupUpdates: {"amd64": hideStanza("curl", "8.5-1", "amd64")},
	})
	ctx := t.Context()
	packages := "/apt/dists/" + hideGroupUpdates + "/main/binary-amd64/Packages"
	publish := func(withRelease bool, stanzas string) {
		t.Helper()
		for rest, body := range hideGroupDists(hideGroupUpdates, map[string]string{"amd64": stanzas}) {
			if withRelease || !strings.HasSuffix(rest, "/Release") {
				archive.setObject(rest, body)
			}
		}
	}
	age := func(rest string) {
		t.Helper()
		key := hideGroupUpdates + "/" + rest
		v, ok := s.aptUpstreamIdx.Load(key)
		if !ok {
			t.Fatalf("%s is not cached", key)
		}
		doc := *v.(*aptUpstreamDoc)
		doc.confirmed = doc.confirmed.Add(-2 * s.cache.MetadataTTL)
		s.aptUpstreamIdx.Store(key, &doc)
	}

	recordHide(t, s, "curl", "8.5-1", hideGroupUpdates)
	s.rebuildAptSnapshot(ctx)

	publish(true, hideStanza("curl", "8.5-1", "amd64")+hideStanza("curl", "8.5-2", "amd64"))
	age("Release")
	s.rebuildAptSnapshot(ctx)
	if got := aptIndexVersions(t, s, packages, "curl"); !slices.Equal(got, []string{"8.5-2"}) {
		t.Errorf("after the archive republished, the rewrite lists curl %v, want 8.5-2: the cached Packages from the earlier sync stood in for the one the new Release names", got)
	}

	publish(false, hideStanza("curl", "8.5-1", "amd64")+hideStanza("curl", "8.5-2", "amd64")+hideStanza("curl", "8.5-3", "amd64"))
	age("main/binary-amd64/Packages.gz")
	recordHide(t, s, "curl", "8.5-2", hideGroupUpdates)
	s.rebuildAptSnapshot(ctx)
	publish(true, hideStanza("curl", "8.5-1", "amd64")+hideStanza("curl", "8.5-2", "amd64")+hideStanza("curl", "8.5-3", "amd64"))
	s.rebuildAptSnapshot(ctx)
	if got := aptIndexVersions(t, s, packages, "curl"); !slices.Equal(got, []string{"8.5-3"}) {
		t.Errorf("once the archive finished publishing, the rewrite lists curl %v, want 8.5-3: the Release cached mid-sync kept failing the digest check", got)
	}
}

func TestAuditB201CacheRevalidationKeepsNamedPoolAuthority(t *testing.T) {
	a := newFixtureArchive(t, map[string]string{})
	b := newFixtureArchive(t, map[string]string{})
	if a.URL() > b.URL() {
		a, b = b, a
	}
	decoy, home := a, b
	const decoyBody = "\x21<arch>\nnginx from the other archive root"
	now := time.Now().UTC().Truncate(time.Second)
	original := hideGroupDists("named", map[string]string{"amd64": fixturePackages(fixtureDeb, fixtureDebBody)})
	original["dists/named/Release"] = "Date: " + now.Add(-48*time.Hour).Format(time.RFC1123Z) + "\n" + original["dists/named/Release"]
	for rest, body := range original {
		home.setObject(rest, body)
	}
	home.setObject(fixtureDeb, fixtureDebBody)
	for rest, body := range hideGroupDists("other", map[string]string{"amd64": fixturePackages(fallbackDeb, fallbackDebBody)}) {
		decoy.setObject(rest, body)
	}
	decoy.setObject(fixtureDeb, decoyBody)
	s := mirrorServer(t)
	s.cfg.AptUpstreams = map[string][]config.AptUpstream{
		"named": {{URL: home.URL()}}, "other": {{URL: decoy.URL()}},
	}
	ctx := t.Context()
	names := s.cfg.MirroredAptCodenames()
	before := s.buildAptPoolIndex(ctx, names)
	if len(before.failed) != 0 {
		t.Fatal(before.failed)
	}
	if _, ok := before.byKey[manifest.AptKey(fixtureDeb)]; !ok {
		t.Fatal("initial paragraph missing")
	}

	for rest, body := range hideGroupDists("named", map[string]string{"amd64": ""}) {
		if strings.HasSuffix(rest, "/Release") {
			body = "Date: " + now.Add(-24*time.Hour).Format(time.RFC1123Z) + "\n" + body
		}
		home.setObject(rest, body)
	}
	for _, rest := range []string{"Release", "main/binary-amd64/Packages.gz"} {
		if code, _ := mirrorGet(t, s, "/apt/dists/named/"+rest); code != http.StatusOK {
			t.Fatalf("read temporary %s: %d", rest, code)
		}
	}
	original["dists/named/Release"] = strings.Replace(original["dists/named/Release"], now.Add(-48*time.Hour).Format(time.RFC1123Z), now.Format(time.RFC1123Z), 1)
	for rest, body := range original {
		home.setObject(rest, body)
	}
	ageAptUpstreamCache(s, 2*s.cache.MetadataTTL)
	after := s.buildAptPoolIndexFrom(ctx, names, before)
	if len(after.failed) != 0 {
		t.Fatal(after.failed)
	}
	s.aptPoolIdx.cache("").idx = after
	code, body := mirrorGet(t, s, "/apt/"+fixtureDeb)
	if code != http.StatusOK || string(body) != fixtureDebBody {
		t.Errorf("GET restored named path = %d %q, want 200 and %q from its declaring root", code, body, fixtureDebBody)
	}
	if n := decoy.count(fixtureDeb); n != 0 {
		t.Errorf("unnamed root served restored named path %d times; want 0", n)
	}
}

func TestReviewB215HeldGroupKeeps503UntilRewriteCanBePublished(t *testing.T) {
	for _, failure := range []string{"missing-signing-key", "rewrite-date-write"} {
		t.Run(failure, func(t *testing.T) {
			ctx := t.Context()
			s, archive, rel := datedHideGroupServer(t, time.Now().UTC().Add(-time.Hour))
			recordHide(t, s, "htop", "1.0-1", hideGroupBase)
			s.rebuildAptSnapshot(ctx)
			servedRewriteDate(t, s, "initial rewrite")
			dated, _ := archive.object(rel)
			archive.setObject("dists/"+hideGroupBase+"/InRelease", "upstream signature clients cannot trust")
			archive.setObject("dists/"+hideGroupBase+"/Release.gpg", "upstream detached signature")
			archive.removeObject(rel)
			restarted := restartMirrorServer(t, s)
			if code, _ := mirrorGet(t, restarted, "/apt/dists/"+hideGroupBase+"/InRelease"); code != http.StatusServiceUnavailable {
				t.Fatalf("restart during upstream outage = %d, want 503", code)
			}
			var recoverFailure func()
			if failure == "missing-signing-key" {
				keyPath := filepath.Join(os.Getenv(aptsign.CredentialsEnv), aptsign.KeyFileName)
				if err := os.Rename(keyPath, keyPath+".unavailable"); err != nil {
					t.Fatal(err)
				}
				defer os.Rename(keyPath+".unavailable", keyPath)
				cfg := *s.cfg
				restarted = newServer(&cfg, manifest.NewLocalStore(t.TempDir()), storage.NewSingle(storage.NewMemory()),
					"127.0.0.1:0", slog.New(slog.NewTextHandler(io.Discard, nil)))
				restarted.cache = s.cache
				t.Cleanup(func() { _ = restarted.auditDB.Close() })
				if restarted.aptSign.Load() != nil {
					t.Fatal("restart unexpectedly loaded a signing key")
				}
				recoverFailure = func() {
					if err := os.Rename(keyPath+".unavailable", keyPath); err != nil {
						t.Fatal(err)
					}
					restarted.loadAptSigner()
				}
			} else {
				db, err := sql.Open("sqlite", s.cfg.AuditDB+"?_pragma=busy_timeout(5000)")
				if err != nil {
					t.Fatal(err)
				}
				defer db.Close()
				if _, err := db.Exec(`CREATE TRIGGER review_b215_fail_date BEFORE INSERT ON apt_mirror_rewrite_dates
      BEGIN SELECT RAISE(FAIL, 'rewrite date write failure'); END`); err != nil {
					t.Fatal(err)
				}
				recoverFailure = func() {
					if _, err := db.Exec("DROP TRIGGER review_b215_fail_date"); err != nil {
						t.Fatal(err)
					}
				}
			}
			archive.setObject(rel, dated)
			restarted.aptUpstreamIdx.Clear()
			restarted.rebuildAptSnapshot(ctx)
			dates, err := restarted.auditDB.AptMirrorRewriteDates(ctx)
			if err != nil {
				t.Fatal(err)
			}
			upstreamDate, err := aptReleaseDate(mustParseRelease(t, []byte(dated)))
			if err != nil {
				t.Fatal(err)
			}
			if !aptMirrorHeld([]string{hideGroupBase}, dates, true, nil, map[string]time.Time{hideGroupBase: upstreamDate}) {
				t.Fatal("test requires a held group")
			}
			for _, file := range []string{"InRelease", "Release", "Release.gpg"} {
				code, body := mirrorGet(t, restarted, "/apt/dists/"+hideGroupBase+"/"+file)
				if code != http.StatusServiceUnavailable {
					t.Errorf("%s after %s = %d, want 503; body=%q", file, failure, code, body)
				}
			}
			recoverFailure()
			restarted.rebuildAptSnapshot(ctx)
			servedRewriteDate(t, restarted, "after recovery")
		})
	}
}

// TestHeldGroupStays503WhenTheRewriteDatesCannotBeRead covers a held group
// already answering 503 whose next rebuild can neither read nor write the
// recorded rewrite dates: the previous snapshot's 503 is what holds it, so the
// archive's Release is still not proxied.
func TestHeldGroupStays503WhenTheRewriteDatesCannotBeRead(t *testing.T) {
	ctx := t.Context()
	s, archive, rel := datedHideGroupServer(t, time.Now().UTC().Add(-time.Hour))
	recordHide(t, s, "htop", "1.0-1", hideGroupBase)
	s.rebuildAptSnapshot(ctx)
	servedRewriteDate(t, s, "initial rewrite")
	dated, _ := archive.object(rel)
	archive.setObject("dists/"+hideGroupBase+"/InRelease", "upstream signature clients cannot trust")
	archive.removeObject(rel)
	restarted := restartMirrorServer(t, s)
	if code, _ := mirrorGet(t, restarted, "/apt/dists/"+hideGroupBase+"/InRelease"); code != http.StatusServiceUnavailable {
		t.Fatalf("restart during upstream outage = %d, want 503", code)
	}
	db, err := sql.Open("sqlite", s.cfg.AuditDB+"?_pragma=busy_timeout(5000)")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err := db.Exec("ALTER TABLE apt_mirror_rewrite_dates RENAME TO held_dates_unreadable"); err != nil {
		t.Fatal(err)
	}
	archive.setObject(rel, dated)
	restarted.aptUpstreamIdx.Clear()
	restarted.rebuildAptSnapshot(ctx)
	if code, body := mirrorGet(t, restarted, "/apt/dists/"+hideGroupBase+"/InRelease"); code != http.StatusServiceUnavailable {
		t.Errorf("InRelease with the rewrite dates unreadable = %d, want 503; body=%q", code, body)
	}
	if _, err := db.Exec("ALTER TABLE held_dates_unreadable RENAME TO apt_mirror_rewrite_dates"); err != nil {
		t.Fatal(err)
	}
	restarted.rebuildAptSnapshot(ctx)
	servedRewriteDate(t, restarted, "after the dates are readable")
}

func TestReviewB215HeldGroupWithExpiredSignerKeeps503(t *testing.T) {
	ctx := t.Context()
	s, archive, rel := datedHideGroupServer(t, time.Now().UTC().Add(-time.Hour))
	recordHide(t, s, "htop", "1.0-1", hideGroupBase)
	s.rebuildAptSnapshot(ctx)
	servedRewriteDate(t, s, "initial rewrite")
	dated, _ := archive.object(rel)
	archive.removeObject(rel)
	restarted := restartMirrorServer(t, s)
	if code, _ := mirrorGet(t, restarted, "/apt/dists/"+hideGroupBase+"/InRelease"); code != http.StatusServiceUnavailable {
		t.Fatalf("restart during upstream outage = %d, want 503", code)
	}

	keyPath := filepath.Join(os.Getenv(aptsign.CredentialsEnv), aptsign.KeyFileName)
	originalKey, err := os.ReadFile(keyPath)
	if err != nil {
		t.Fatal(err)
	}
	keyConfig := &packet.Config{
		Algorithm:       packet.PubKeyAlgoEdDSA,
		Curve:           packet.Curve25519,
		Time:            func() time.Time { return time.Now().Add(-72 * time.Hour) },
		KeyLifetimeSecs: 60,
	}
	expired, err := openpgp.NewEntity("expired archive key", "", "archive@example.invalid", keyConfig)
	if err != nil {
		t.Fatal(err)
	}
	var key bytes.Buffer
	if err := expired.SerializePrivate(&key, keyConfig); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyPath, key.Bytes(), 0600); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := os.WriteFile(keyPath, originalKey, 0600); err != nil {
			t.Error(err)
		}
	})
	restarted.loadAptSigner()
	if _, err := restarted.aptSign.Load().signer.ClearSign([]byte("probe\n")); err == nil {
		t.Fatal("test requires an installed signer whose key has expired")
	}
	archive.setObject(rel, dated)
	restarted.aptUpstreamIdx.Clear()
	var logs bytes.Buffer
	restarted.logger = slog.New(slog.NewTextHandler(&logs, nil))
	restarted.rebuildAptSnapshot(ctx)
	for _, file := range []string{"InRelease", "Release", "Release.gpg"} {
		code, body := mirrorGet(t, restarted, "/apt/dists/"+hideGroupBase+"/"+file)
		if code != http.StatusServiceUnavailable {
			t.Errorf("%s with expired signer = %d, want 503", file, code)
		}
		if !strings.Contains(string(body), hideGroupBase) || !strings.Contains(string(body), "no usable signing key") {
			t.Errorf("%s must name the held group and signing cause; body=%q", file, body)
		}
	}
	warnings, failures := 0, 0
	for line := range strings.Lines(logs.String()) {
		if strings.Contains(line, "no usable signing key") && (strings.Contains(line, "group="+hideGroupBase) || strings.Contains(line, "suite="+hideGroupBase)) {
			failures++
		}
		if strings.Contains(line, "level=WARN") && strings.Contains(line, "group="+hideGroupBase) {
			warnings++
		}
	}
	if failures != 1 {
		t.Errorf("held-group failure logs = %d, want 1; logs=%s", failures, logs.String())
	}
	if warnings != 1 {
		t.Errorf("held-group warnings = %d, want 1; logs=%s", warnings, logs.String())
	}
	if err := os.WriteFile(keyPath, originalKey, 0600); err != nil {
		t.Fatal(err)
	}
	restarted.loadAptSigner()
	restarted.rebuildAptSnapshot(ctx)
	servedRewriteDate(t, restarted, "after replacing the expired key")
}

func TestReviewB215HeldGroupRejectsProxyWhenSnapshotFailsBeforeMirrorRebuild(t *testing.T) {
	for _, held := range []bool{true, false} {
		t.Run(fmt.Sprintf("held=%t", held), func(t *testing.T) {
			ctx := t.Context()
			s, archive, rel := datedHideGroupServer(t, time.Now().UTC().Add(-time.Hour))
			recordHide(t, s, "htop", "1.0-1", hideGroupBase)
			if held {
				s.rebuildAptSnapshot(ctx)
				servedRewriteDate(t, s, "before restart")
			}
			seedFallbackEntry(t, s)
			archive.setObject("dists/"+hideGroupBase+"/InRelease", "upstream InRelease sentinel")
			archive.setObject("dists/"+hideGroupBase+"/Release.gpg", "upstream Release.gpg sentinel")
			release, _ := archive.object(rel)
			upstream := map[string]string{
				"InRelease":   "upstream InRelease sentinel",
				"Release":     release,
				"Release.gpg": "upstream Release.gpg sentinel",
			}
			cs := &ctxStore{Memory: storage.NewMemory()}
			cs.failList.Store(true)
			cfg := *s.cfg
			var logs bytes.Buffer
			restarted := newServer(&cfg, s.store, storage.NewSingle(cs), "127.0.0.1:0", slog.New(slog.NewTextHandler(&logs, nil)))
			restarted.cache = s.cache
			t.Cleanup(func() { _ = restarted.auditDB.Close() })
			if cs.listCalls.Load() == 0 {
				t.Fatal("test requires a failed pool listing during the first snapshot build")
			}
			dates, err := restarted.auditDB.AptMirrorRewriteDates(ctx)
			if err != nil {
				t.Fatal(err)
			}
			if _, ok := dates[hideGroupBase]; ok != held {
				t.Fatalf("recorded rewrite date present=%t, want %t", ok, held)
			}
			for file, archiveBody := range upstream {
				code, body := mirrorGet(t, restarted, "/apt/dists/"+hideGroupBase+"/"+file)
				if held {
					if code != http.StatusServiceUnavailable {
						t.Errorf("%s after startup pool-list failure = %d, want 503", file, code)
					}
					if !strings.Contains(string(body), hideGroupBase) || !strings.Contains(string(body), "AccessDenied") {
						t.Errorf("%s must name the held group and pool-list cause; body=%q", file, body)
					}
					if string(body) == archiveBody {
						t.Errorf("%s returned upstream bytes while the recorded rewrite is held", file)
					}
				} else if code != http.StatusOK || string(body) != archiveBody {
					t.Errorf("unheld %s must remain proxied: code=%d body=%q", file, code, body)
				}
			}
			if code, _ := mirrorGet(t, restarted, "/apt/dists/local/Release"); code != http.StatusServiceUnavailable {
				t.Errorf("local Release before any snapshot = %d, want 503", code)
			}
			if held {
				t.Logf("startup logs: %s", logs.String())
				warnings := 0
				for line := range strings.Lines(logs.String()) {
					if strings.Contains(line, "level=WARN") && strings.Contains(line, "group="+hideGroupBase) {
						warnings++
					}
				}
				if warnings != 1 {
					t.Errorf("held-group warnings = %d, want 1", warnings)
				}
			}
			if code, _ := mirrorGet(t, restarted, "/apt/pool/main/h/htop/htop_1.0-1_amd64.deb"); code != http.StatusForbidden {
				t.Errorf("hidden pool version = %d, want 403", code)
			}
			cs.failList.Store(false)
			restarted.rebuildAptSnapshot(ctx)
			servedRewriteDate(t, restarted, "after pool listing recovers")
		})
	}
}

func TestReviewB215StartupHoldSurvivesUnreadableDates(t *testing.T) {
	for _, held := range []bool{true, false} {
		for _, poolRecovers := range []bool{false, true} {
			t.Run(fmt.Sprintf("held=%t/poolRecovers=%t", held, poolRecovers), func(t *testing.T) {
				ctx := t.Context()
				s, archive, rel := datedHideGroupServer(t, time.Now().UTC().Add(-time.Hour))
				recordHide(t, s, "htop", "1.0-1", hideGroupBase)
				if held {
					s.rebuildAptSnapshot(ctx)
					servedRewriteDate(t, s, "before restart")
				}
				seedFallbackEntry(t, s)
				archive.setObject("dists/"+hideGroupBase+"/InRelease", "upstream InRelease sentinel")
				archive.setObject("dists/"+hideGroupBase+"/Release.gpg", "upstream Release.gpg sentinel")
				release, _ := archive.object(rel)
				upstream := map[string]string{
					"InRelease":   "upstream InRelease sentinel",
					"Release":     release,
					"Release.gpg": "upstream Release.gpg sentinel",
				}
				cs := &ctxStore{Memory: storage.NewMemory()}
				cs.failList.Store(true)
				cfg := *s.cfg
				var logs bytes.Buffer
				restarted := newServer(&cfg, s.store, storage.NewSingle(cs), "127.0.0.1:0", slog.New(slog.NewTextHandler(&logs, nil)))
				restarted.cache = s.cache
				t.Cleanup(func() { _ = restarted.auditDB.Close() })
				if restarted.aptSnap.Load() != nil || cs.listCalls.Load() == 0 {
					t.Fatal("test requires startup pool failure without a snapshot")
				}
				want := http.StatusOK
				if held {
					want = http.StatusServiceUnavailable
				}
				if code, body := mirrorGet(t, restarted, "/apt/dists/"+hideGroupBase+"/InRelease"); code != want {
					t.Fatalf("initial InRelease = %d, want %d; body=%q", code, want, body)
				}
				db, err := sql.Open("sqlite", s.cfg.AuditDB+"?_pragma=busy_timeout(5000)")
				if err != nil {
					t.Fatal(err)
				}
				defer db.Close()
				if _, err := db.Exec("ALTER TABLE apt_mirror_rewrite_dates RENAME TO review_b215_saved_dates"); err != nil {
					t.Fatal(err)
				}
				logs.Reset()
				cs.failList.Store(!poolRecovers)
				restarted.rebuildAptSnapshot(ctx)
				if got := restarted.aptSnap.Load() != nil; got != poolRecovers {
					t.Errorf("complete snapshot present=%t, want %t", got, poolRecovers)
				}
				for file, archiveBody := range upstream {
					code, body := mirrorGet(t, restarted, "/apt/dists/"+hideGroupBase+"/"+file)
					if code != want {
						t.Errorf("%s after unreadable dates = %d, want %d", file, code, want)
					}
					if held {
						cause := "AccessDenied"
						if poolRecovers {
							cause = "apt_mirror_rewrite_dates"
						}
						if !strings.Contains(string(body), hideGroupBase) || !strings.Contains(string(body), cause) {
							t.Errorf("%s must name the held group and cause %q; body=%q", file, cause, body)
						}
						if string(body) == archiveBody {
							t.Errorf("%s returned upstream bytes after forgetting the startup hold", file)
						}
					} else if string(body) != archiveBody {
						t.Errorf("unheld %s must remain proxied; body=%q", file, body)
					}
				}
				if held {
					warnings := 0
					for line := range strings.Lines(logs.String()) {
						if strings.Contains(line, "level=WARN") && strings.Contains(line, "group="+hideGroupBase) {
							warnings++
						}
					}
					if warnings != 1 {
						t.Errorf("held-group warnings = %d, want 1; logs=%s", warnings, logs.String())
					}
				}
				if !poolRecovers {
					if code, _ := mirrorGet(t, restarted, "/apt/dists/local/Release"); code != http.StatusServiceUnavailable {
						t.Errorf("local Release before any snapshot = %d, want 503", code)
					}
				}
				if code, _ := mirrorGet(t, restarted, "/apt/pool/main/h/htop/htop_1.0-1_amd64.deb"); code != http.StatusForbidden {
					t.Errorf("hidden pool version = %d, want 403", code)
				}
				if _, err := db.Exec("ALTER TABLE review_b215_saved_dates RENAME TO apt_mirror_rewrite_dates"); err != nil {
					t.Fatal(err)
				}
				cs.failList.Store(false)
				restarted.rebuildAptSnapshot(ctx)
				servedRewriteDate(t, restarted, "after recovery")
			})
		}
	}
}

func TestReviewB215SnapshotHoldReportsEnclosingBuildFailure(t *testing.T) {
	for _, state := range []string{"held-unavailable", "held-rewrite", "unheld"} {
		t.Run(state, func(t *testing.T) {
			ctx := t.Context()
			s, archive, rel := datedHideGroupServer(t, time.Now().UTC().Add(-time.Hour))
			recordHide(t, s, "htop", "1.0-1", hideGroupBase)
			if state != "unheld" {
				s.rebuildAptSnapshot(ctx)
				servedRewriteDate(t, s, "before restart")
			}
			seedFallbackEntry(t, s)
			dated, _ := archive.object(rel)
			archive.setObject("dists/"+hideGroupBase+"/InRelease", "upstream InRelease sentinel")
			archive.setObject("dists/"+hideGroupBase+"/Release.gpg", "upstream Release.gpg sentinel")
			if state != "held-rewrite" {
				archive.removeObject(rel)
			}
			cs := &ctxStore{Memory: storage.NewMemory()}
			cfg := *s.cfg
			var logs bytes.Buffer
			restarted := newServer(&cfg, s.store, storage.NewSingle(cs), "127.0.0.1:0", slog.New(slog.NewTextHandler(&logs, nil)))
			restarted.cache = s.cache
			t.Cleanup(func() { _ = restarted.auditDB.Close() })
			// The rebuild Start runs once it has signaled readiness.
			restarted.rebuildAptSnapshot(ctx)
			if restarted.aptSnap.Load() == nil || cs.listCalls.Load() == 0 {
				t.Fatal("test requires a complete snapshot and a startup pool listing")
			}
			want := http.StatusOK
			if state == "held-unavailable" {
				want = http.StatusServiceUnavailable
			}
			previous := map[string][]byte{}
			for _, file := range []string{"InRelease", "Release", "Release.gpg"} {
				code, body := mirrorGet(t, restarted, "/apt/dists/"+hideGroupBase+"/"+file)
				if state != "unheld" && code != want {
					t.Fatalf("initial %s = %d, want %d", file, code, want)
				}
				previous[file] = body
			}
			archive.setObject(rel, dated)
			upstream := map[string]string{
				"InRelease":   "upstream InRelease sentinel",
				"Release":     dated,
				"Release.gpg": "upstream Release.gpg sentinel",
			}
			_, localBefore := mirrorGet(t, restarted, "/apt/dists/local/Release")
			restarted.aptUpstreamIdx.Clear()
			cs.failList.Store(true)
			for attempt := range 2 {
				restarted.reloadManifests(ctx)
				beforeCalls := cs.listCalls.Load()
				logs.Reset()
				restarted.rebuildAptSnapshot(ctx)
				if cs.listCalls.Load() <= beforeCalls || !strings.Contains(logs.String(), "AccessDenied") {
					t.Fatal("test requires the enclosing build to fail on pool listing")
				}
				for _, file := range []string{"InRelease", "Release", "Release.gpg"} {
					code, body := mirrorGet(t, restarted, "/apt/dists/"+hideGroupBase+"/"+file)
					if code != want {
						t.Errorf("attempt %d: %s = %d, want %d", attempt, file, code, want)
					}
					if state == "held-unavailable" {
						if !strings.Contains(string(body), hideGroupBase) || !strings.Contains(string(body), "AccessDenied") {
							t.Errorf("attempt %d: %s must name the held group and current build cause AccessDenied; body=%q", attempt, file, body)
						}
					} else if state == "unheld" && string(body) != upstream[file] {
						t.Errorf("attempt %d: unheld %s must remain proxied; body=%q", attempt, file, body)
					} else if state == "held-rewrite" && !bytes.Equal(body, previous[file]) {
						t.Errorf("attempt %d: %s did not retain the complete previous rewrite", attempt, file)
					}
				}
				if state == "held-unavailable" {
					warnings := 0
					for line := range strings.Lines(logs.String()) {
						if strings.Contains(line, "level=WARN") && strings.Contains(line, "group="+hideGroupBase) {
							warnings++
						}
					}
					if warnings != 1 {
						t.Errorf("attempt %d: held-group warnings = %d, want 1; logs=%s", attempt, warnings, logs.String())
					}
				}
				if code, body := mirrorGet(t, restarted, "/apt/dists/local/Release"); code != http.StatusOK || !bytes.Equal(body, localBefore) {
					t.Errorf("local Release = %d, want the previous complete snapshot's bytes with 200", code)
				}
				if code, _ := mirrorGet(t, restarted, "/apt/pool/main/h/htop/htop_1.0-1_amd64.deb"); code != http.StatusForbidden {
					t.Errorf("hidden pool version = %d, want 403", code)
				}
			}
			cs.failList.Store(false)
			restarted.rebuildAptSnapshot(ctx)
			servedRewriteDate(t, restarted, "after pool listing recovers")
		})
	}
}
