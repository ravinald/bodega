package server

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"hash"
	"io"
	"log/slog"
	"maps"
	"net/http"
	"os"
	"path"
	"runtime"
	"slices"
	"strings"
	"sync/atomic"
	"time"

	"github.com/ravinald/bodega/internal/aptsources"
	"github.com/ravinald/bodega/internal/audit"
	"github.com/ravinald/bodega/internal/config"
	"github.com/ravinald/bodega/internal/deb822"
	"github.com/ravinald/bodega/internal/manifest"
	"github.com/ravinald/bodega/internal/policy"
)

// ---- server-wide hide of a mirrored apt version -----------------------------
//
// `bodega pkg hide` withdraws a manifest entry by flagging it. A package served
// only from a mirrored codename has no entry to flag, and the index it appears
// in is the archive's own signed document, so withdrawing one version means
// rewriting that document and signing the result: the constraint the filtered
// codenames in apt_profile.go already work under.
//
// The unit rewritten is a mirrored base and every pocket of it this server
// mirrors, never one suite alone. A host reads the base and its pockets through
// one stanza (planApt), and Signed-By: applies to the whole stanza, so a
// rewritten base beside a proxied -security would leave one of the two
// verifying against a key that never signed it.
//
// A group with no hidden stanza in it is proxied byte-for-byte as before. The
// rewrite is the price of a hide, paid only where the hidden version is.
//
// The Release keeps the archive's Origin, Label, Suite, Codename and Version.
// apt refuses an update whose Origin or Label changed until the operator passes
// --allow-releaseinfo-change, so a Release stamped "bodega" would turn the hide
// into a fleet-wide apt update failure, and pin preferences written against
// o=Ubuntu would stop matching.

// aptMirrorHides is the set of hidden (binary name, version) pairs one rebuild
// read, keyed name then version.
type aptMirrorHides map[string]map[string]bool

// aptHidesByArchive is the hides one rebuild read, as each archive applies
// them, keyed by archive name with "" the default archive.
//
// A hide is recorded with the codenames its version was found in, and
// applies in the archives those codenames belong to. Two archives are two
// publishers, so a version withdrawn from a vendor's noble says nothing about
// Ubuntu's build of the same name; within one archive it reaches every
// codename, pockets included, as it always has. A hide naming no codename,
// or one this config no longer mirrors, applies in every archive: dropping a
// withdrawn version back into an index is the failure a hide exists to stop.
type aptHidesByArchive map[string]aptMirrorHides

// in is the hides applying in one archive.
func (h aptHidesByArchive) in(archive string) aptMirrorHides { return h[archive] }

// count is how many hides apply in some archive, each once.
func (h aptHidesByArchive) count() int {
	seen := map[string]bool{}
	for _, hides := range h {
		for name, versions := range hides {
			for version := range versions {
				seen[name+"\x00"+version] = true
			}
		}
	}
	return len(seen)
}

// aptHideArchives is the archives one hide applies in: those of the
// codenames it was found in, or every archive this config serves when any of
// them is no longer mirrored or none was recorded.
func aptHideArchives(cfg *config.Config, codenames []string) []string {
	every := append([]string{""}, cfg.AptArchiveNames()...)
	var out []string
	for _, c := range codenames {
		if !cfg.MirrorsAptCodename(c) {
			return every
		}
		if a := cfg.AptArchiveOf(c); !slices.Contains(out, a) {
			out = append(out, a)
		}
	}
	if len(out) == 0 {
		return every
	}
	return out
}

// hides reports whether a binary package's version is hidden.
func (h aptMirrorHides) hides(name, version string) bool {
	return h[name][version]
}

// poolHides reports which hide a pool filename's version falls under, and
// returns that hide's version as recorded, epoch included.
//
// A Debian pool filename drops the epoch: vim at 2:9.1.0016-1ubuntu7 lives at
// vim_9.1.0016-1ubuntu7_amd64.deb. A hide is keyed on the Packages version, so
// an exact lookup would miss every epoch'd version and serve the withdrawn
// .deb. Versions differing only in epoch name the same pool file, so matching
// on the version with its epoch removed is exact for the path. A filename that
// does carry one (spelled %3a, which AptDebIdentity decodes) is compared with
// the epoch, since there the path does tell the two apart.
func (h aptMirrorHides) poolHides(name, poolVersion string) (string, bool) {
	versions := h[name]
	if versions[poolVersion] {
		return poolVersion, true
	}
	if aptStripEpoch(poolVersion) != poolVersion {
		return "", false
	}
	var match string
	for v := range versions {
		if aptStripEpoch(v) == poolVersion && (match == "" || v < match) {
			match = v
		}
	}
	return match, match != ""
}

// aptStripEpoch removes a Debian version's "N:" epoch, when it has one.
func aptStripEpoch(version string) string {
	epoch, rest, found := strings.Cut(version, ":")
	if !found || epoch == "" || strings.Trim(epoch, "0123456789") != "" {
		return version
	}
	return rest
}

// permits is the filter predicate: a paragraph whose Package and Version an
// operator hid is dropped, and every other paragraph is kept.
func (h aptMirrorHides) permits(fields map[string]string) bool {
	return !h.hides(fields["Package"], fields["Version"])
}

// digest names the whole hide set, so a filtered index records which set it
// was filtered under. Any hide added or removed changes it, including one in
// a package the index never carried: telling those apart would mean parsing
// the index, which is the cost a reuse exists to skip.
func (h aptMirrorHides) digest() string {
	var pairs []string
	for name, versions := range h {
		for version, on := range versions {
			if on {
				pairs = append(pairs, name+"\x00"+version)
			}
		}
	}
	slices.Sort(pairs)
	sum := sha256.Sum256([]byte(strings.Join(pairs, "\n")))
	return hex.EncodeToString(sum[:])
}

// aptMirrorIndexKey is everything one filtered Packages of a rewritten group
// is a function of: the upstream bytes, named by the SHA256 their Release
// publishes, and the hide set. The archive and codename keep two codenames
// that publish an identical index from sharing a key across a config reload
// that moves one of them.
type aptMirrorIndexKey struct {
	archive, codename, path string
	upstreamSHA256          string
	hides                   string
}

// aptMirrorIndex is one filtered Packages as the snapshot serves it, and how
// many stanzas the filter dropped, which decides whether its group is
// rewritten at all.
//
// evidence is the full upstream membership the index was built from, held
// only while the audit database has no record of it. A reused index is never
// read again, so this is the one copy the age gate can still be told about;
// it is keyed by the immutable upstream digest through the index key, so a
// later or delayed read of the same mutable path cannot replace it.
//
// unkept marks an index of a group that went back to proxy: it dropped
// nothing, and its body was not kept, because nothing serves it. It is still
// recorded so the next rebuild learns the group drops nothing without
// filtering it again; a group that has to publish refilters it.
type aptMirrorIndex struct {
	body     aptIndexBody
	dropped  int
	evidence *aptIndexEvidence
	unkept   bool
}

// withoutBody is idx as a group back on proxy keeps it.
func (idx aptMirrorIndex) withoutBody() aptMirrorIndex {
	return aptMirrorIndex{dropped: idx.dropped, evidence: idx.evidence, unkept: true}
}

// aptIndexEvidence is the parsed membership of one upstream Packages whose
// record failed, shared by every snapshot that reuses an index built from it.
type aptIndexEvidence struct {
	codename, path, sum string
	entries             []audit.AptIndexEntry
	recorded            atomic.Bool
}

// pending returns e while its record is still owed, nil once it succeeded,
// so a reuse stops carrying membership nobody needs.
func (e *aptIndexEvidence) pending() *aptIndexEvidence {
	if e == nil || e.recorded.Load() {
		return nil
	}
	return e
}

// aptMirrorEvidence returns the membership of a freshly read upstream index
// when the audit database holds no record of its digest. The read that just
// happened already tried to record it; a database that refused that write
// usually refuses this lookup too, and either answer short of "recorded"
// keeps the membership, because losing it leaves new versions undated.
func (s *Server) aptMirrorEvidence(ctx context.Context, codename, path, sum string, body []byte) *aptIndexEvidence {
	if s.auditDB == nil || sum == "" {
		return nil
	}
	if seen, err := s.auditDB.AptIndexObserved(ctx, codename, sum); err == nil && seen {
		return nil
	}
	entries, err := aptIndexEntries(body)
	if err != nil || !aptEntriesNameAVersion(entries) {
		return nil
	}
	return &aptIndexEvidence{codename: codename, path: path, sum: sum, entries: entries}
}

// retryAptMirrorEvidence records every membership the published snapshot
// still owes the age gate. Each is tried once per rebuild; one that succeeds
// is marked so the indexes reusing it stop carrying it.
func (s *Server) retryAptMirrorEvidence(ctx context.Context, indexes map[aptMirrorIndexKey]aptMirrorIndex) {
	if s.auditDB == nil {
		return
	}
	tried := map[*aptIndexEvidence]bool{}
	for _, idx := range indexes {
		e := idx.evidence.pending()
		if e == nil || tried[e] {
			continue
		}
		tried[e] = true
		if s.recordAptIndexEntries(ctx, e.codename, e.path, e.sum, e.entries) == nil {
			e.recorded.Store(true)
		}
		if ctx.Err() != nil {
			return
		}
	}
}

// aptMirrorFilter is the filter a rewrite runs on an index it cannot reuse.
// A variable so a test can count the calls.
var aptMirrorFilter = spoolAptIndex

// aptMirrorCount is the filter a rewrite runs to learn how many stanzas an
// index drops without writing it (aptMirrorPass.countOnly). A variable so a
// test can count the calls.
var aptMirrorCount = func(index []byte, keep func(fields map[string]string) bool) (int, error) {
	_, dropped, err := filterAptParagraphsTo(io.Discard, index, keep)
	return dropped, err
}

// aptIndexFilePrefix names every file a rewrite writes in spool_dir. Nothing
// else there starts with it, which is what lets startup sweep the files a
// killed process left (sweepSpoolLeftovers).
const aptIndexFilePrefix = "bodega-apt-index-"

// aptIndexFile is one rewritten index held open in spool_dir.
//
// Nothing closes or removes it by hand. A rebuild that reuses an index shares
// the file with the snapshot before it, and a request that loaded a replaced
// snapshot may still be reading it, so the file has to outlive whichever of
// those lets go of it last. A runtime cleanup closes and removes it once
// nothing refers to it, the way the collector frees an index held in memory.
// The runtime collects at least every two minutes, so a replaced rewrite
// leaves spool_dir within minutes of its last reader.
//
// A file no snapshot ever served, one a rebuild filtered for a group that went
// back to proxy or failed, is released at once instead (release).
type aptIndexFile struct {
	f       *os.File
	cleanup runtime.Cleanup
}

// release closes and removes a file no snapshot serves. The cleanup is
// stopped first, so it cannot later remove a file a new rewrite created under
// the same name.
func (f *aptIndexFile) release() {
	if f == nil {
		return
	}
	f.cleanup.Stop()
	_ = f.f.Close()
	_ = os.Remove(f.f.Name())
}

// release frees both files of a body no snapshot serves.
func (b aptIndexBody) release() {
	b.plain.file.release()
	b.gz.file.release()
}

// aptIndexFileWriter writes one index file into spool_dir and hashes it on the
// way, so the Release gets its size and SHA256 without the bytes being held.
type aptIndexFileWriter struct {
	f   *os.File
	buf *bufio.Writer
	sum hash.Hash
	n   int64
}

func createAptIndexFile(dir string) (*aptIndexFileWriter, error) {
	f, err := os.CreateTemp(dir, aptIndexFilePrefix+"*")
	if err != nil {
		return nil, fmt.Errorf("create a rewritten apt index in spool_dir: %w", err)
	}
	return &aptIndexFileWriter{f: f, buf: bufio.NewWriterSize(f, 64<<10), sum: sha256.New()}, nil
}

func (w *aptIndexFileWriter) Write(p []byte) (int, error) {
	w.sum.Write(p)
	w.n += int64(len(p))
	return w.buf.Write(p)
}

// blob hands the written file to the snapshot, which from then on owns it.
func (w *aptIndexFileWriter) blob() aptIndexBlob {
	file := &aptIndexFile{f: w.f}
	file.cleanup = runtime.AddCleanup(file, func(f *os.File) {
		_ = f.Close()
		_ = os.Remove(f.Name())
	}, w.f)
	return aptIndexBlob{file: file, size: w.n, sum: hex.EncodeToString(w.sum.Sum(nil))}
}

func (w *aptIndexFileWriter) abort() {
	_ = w.f.Close()
	_ = os.Remove(w.f.Name())
}

// spoolAptIndex filters one upstream Packages into two files under dir, the
// plain index and its gzip, and returns them with how many paragraphs it
// dropped. Only the upstream body being filtered is in memory, so a rewrite's
// peak is one index rather than its whole group, and what the snapshot then
// serves costs disk rather than heap. A failure removes both files.
func spoolAptIndex(dir string, index []byte, keep func(fields map[string]string) bool) (aptIndexBody, int, error) {
	plain, err := createAptIndexFile(dir)
	if err != nil {
		return aptIndexBody{}, 0, err
	}
	gz, err := createAptIndexFile(dir)
	if err != nil {
		plain.abort()
		return aptIndexBody{}, 0, err
	}
	zw := gzip.NewWriter(gz)
	_, dropped, err := filterAptParagraphsTo(io.MultiWriter(plain, zw), index, keep)
	if err == nil {
		err = zw.Close()
	}
	if err == nil {
		err = plain.buf.Flush()
	}
	if err == nil {
		err = gz.buf.Flush()
	}
	if err != nil {
		plain.abort()
		gz.abort()
		return aptIndexBody{}, 0, err
	}
	return aptIndexBody{plain: plain.blob(), gz: gz.blob()}, dropped, nil
}

// aptMirrorPass is what one rebuild's rewrites share: the hide set and the
// indexes the previous snapshot served.
type aptMirrorPass struct {
	hidden  aptMirrorHides
	hideSet string
	prev    map[aptMirrorIndexKey]aptMirrorIndex

	// upstreamDate is the Date: of the upstream Release the rewrite read,
	// zero when it carries none, lastServed the Date: on record for the
	// codename's last rewrite, and servedDate the Date: this rewrite carries
	// (aptMirrorRewriteDate).
	upstreamDate time.Time
	lastServed   time.Time
	servedDate   time.Time

	// refilterUnkept makes an unkept index count as absent, for a group that
	// has to publish. Without it an unkept index is reused for its drop count
	// alone and the rewrite builds no index (partial).
	refilterUnkept bool
	partial        bool
	// countOnly counts what each index drops and writes nothing, for a
	// group not yet known to publish. A group the hide does not reach is
	// then never written to spool_dir; one that publishes is filtered again.
	countOnly bool
	// fresh collects every body this rebuild filtered for the group, so one
	// that ends up served by nothing is released at once.
	fresh *[]aptIndexBody
}

// aptMirrorRewriteDate is the Date: of a rewrite built at date from an
// upstream Release dated upstream, for a codename whose last rewrite served
// was dated last.
//
// apt keeps a stored Release over a fetched one dated earlier, and says
// nothing. A host holding the archive's own Release would ignore a rewrite
// dated before it, then check the rewrite's Packages against the archive's
// hashes and fail apt update with Hash Sum mismatch. So a rewrite is dated a
// second after the upstream Release it replaces whenever the backdated build
// date (aptClockSkew) would fall at or before it. An upstream Date already in
// a host's past is no newer, so the rewrite stays as far inside a slow
// client's clock as the archive's own Release is.
//
// Nor is a rewrite dated before the last one served, which hosts may hold for
// the same reason. The record of that Date only moves forward, so this also
// keeps it equal to the Date served.
func aptMirrorRewriteDate(date, upstream, last time.Time) time.Time {
	served := date.UTC().Truncate(time.Second)
	if !upstream.IsZero() && !upstream.Before(served) {
		served = upstream.UTC().Truncate(time.Second).Add(time.Second)
	}
	if last = last.UTC().Truncate(time.Second); served.Before(last) {
		served = last
	}
	return served
}

// reuse returns the previous snapshot's index for key. A key with no
// upstream digest names no particular bytes and is never reused.
func (p *aptMirrorPass) reuse(key aptMirrorIndexKey) (aptMirrorIndex, bool) {
	if key.upstreamSHA256 == "" {
		return aptMirrorIndex{}, false
	}
	idx, ok := p.prev[key]
	if ok && idx.unkept && p.refilterUnkept {
		return aptMirrorIndex{}, false
	}
	return idx, ok
}

// aptMirrorHidesFrom reads every hide, the one parse the pool and the index
// both apply. A caller whose read fails keeps the set it last installed rather
// than none: an empty set would put a withdrawn version back in the index and
// open the pool to it over a transient database error.
func (s *Server) aptMirrorHidesFrom(ctx context.Context) (aptHidesByArchive, error) {
	if s.auditDB == nil {
		return nil, nil
	}
	rows, err := s.auditDB.ListAptMirrorHides(ctx, "")
	if err != nil {
		return nil, err
	}
	out := aptHidesByArchive{}
	for _, h := range rows {
		for _, archive := range aptHideArchives(s.cfg, h.Codenames) {
			if out[archive] == nil {
				out[archive] = aptMirrorHides{}
			}
			if out[archive][h.Name] == nil {
				out[archive][h.Name] = map[string]bool{}
			}
			out[archive][h.Name][h.Version] = true
		}
	}
	return out, nil
}

// refreshAptPoolHides installs the hides the pool refuses. It runs with the
// rest of admission, ahead of the rebuild, so a hide is enforced at the pool
// from the moment a reload is taken while the index catches up when the
// rebuild lands. The rebuild never writes this set: one that read the hides
// before a new one was recorded would put the withdrawn version back.
//
// The lock spans read and store, so of two concurrent refreshes the later
// read is the one left installed.
func (s *Server) refreshAptPoolHides(ctx context.Context) error {
	s.aptPoolHidesMu.Lock()
	defer s.aptPoolHidesMu.Unlock()
	hidden, err := s.aptMirrorHidesFrom(ctx)
	if err != nil {
		var kept aptHidesByArchive
		if prev := s.aptPoolHides.Load(); prev != nil {
			kept = *prev
		}
		s.logger.Error("could not read the mirrored apt hides, so the pool keeps refusing the previous set",
			"error", err, "kept", kept.count())
		return fmt.Errorf("read mirrored apt hides: %w", err)
	}
	s.aptPoolHides.Store(&hidden)
	return nil
}

// aptMirrorGroups lists every mirrored base with the pockets of it this server
// mirrors. A pocket whose base is not mirrored is a group of its own.
func (s *Server) aptMirrorGroups() [][]string {
	var out [][]string
	for _, codename := range s.cfg.MirroredAptCodenames() {
		if _, ok := s.aptPocketBase(codename); ok {
			continue
		}
		out = append(out, append([]string{codename}, s.aptMirroredPockets(codename)...))
	}
	return out
}

// aptMirrorRewrites generates a bodega-signed index for every mirrored group
// carrying a hidden version, keyed by codename, and for every group a host may
// still hold a rewrite of (aptMirrorHeld).
//
// No signing key means no rewrite. An unsigned rewrite of a distro codename
// would need [trusted=yes] on the host, which replaces the archive's check
// with none, so the index stays the archive's and the pool refusal alone
// withholds the version.
//
// A group whose upstream read fails keeps the previous snapshot's rewrite when
// there was one. Falling back to the proxy would put the hidden stanza back in
// front of every host, and the pool refusal would then abort their apt runs
// mid-transaction, which is the outcome apt_profile.go explains the index
// filter exists to prevent.
//
// A group hosts may hold a rewrite of, with no rewrite published since the
// server started, has nothing to carry when this rebuild cannot publish one:
// the upstream read fails, no signing key is installed or the installed one
// cannot sign, or its Date cannot be recorded. Its archive Release is no
// substitute: those hosts trust only
// bodega's key for it, and it may be dated before the rewrite they hold. So
// the third map names its codenames, whose signed indexes answer 503 until a
// rewrite is published.
//
// The second map is every filtered Packages the returned rewrites serve, for
// the next rebuild to reuse: an index whose upstream SHA256 and hide set are
// unchanged is the same bytes, and filtering, compressing and hashing it again
// is what made each rebuild cost the size of the archive rather than the size
// of the change. A carried group carries its entries with it; a group that
// goes back to proxy has none to keep.
//
// A reused index is never read, so it never reaches the age gate observer
// that a read feeds. Each index whose record failed carries the membership it
// was built from, and the previous snapshot's are retried first, so a
// database that recovers between rebuilds still gets the evidence.
func (s *Server) aptMirrorRewrites(ctx context.Context, hidden aptHidesByArchive, date, validUntil time.Time) (map[string]*aptSuiteIndex, map[aptMirrorIndexKey]aptMirrorIndex, map[string]string) {
	served, servedKnown := s.aptMirrorRewriteDatesFrom(ctx)
	if len(hidden) == 0 && len(served) == 0 && servedKnown {
		return nil, nil, nil
	}
	unsigned := s.aptSign.Load() == nil
	if unsigned && len(hidden) > 0 {
		s.logger.Error("mirrored apt versions are hidden and no apt signing key is installed, so the mirrored indexes still list them and only the pool refuses them; run bodega apt key generate and reload",
			"hidden", hidden.count())
	}
	prev := s.aptSnap.Load()
	var prevIndexes map[aptMirrorIndexKey]aptMirrorIndex
	if prev != nil {
		prevIndexes = prev.mirrorIndexes
	}
	s.retryAptMirrorEvidence(ctx, prevIndexes)
	out := map[string]*aptSuiteIndex{}
	reusable := map[aptMirrorIndexKey]aptMirrorIndex{}
	unavailable := map[string]string{}
	for _, group := range s.aptMirrorGroups() {
		mayHold := aptMirrorMayHold(group, served, servedKnown, s.aptMirrorRemembered(group, prev))
		promised := s.aptMirrorPromisedGroup(group)
		if !mayHold && !promised && (len(hidden) == 0 || unsigned) {
			continue
		}
		var fresh []aptIndexBody
		// releaseFresh removes what this rebuild filtered for a group no
		// snapshot will serve, rather than leaving it in spool_dir until a
		// collection. A full spool volume is then at most one group over.
		releaseFresh := func() {
			for _, body := range fresh {
				body.release()
			}
			fresh = nil
		}
		// fail decides every group whose rewrite this rebuild cannot publish:
		// the previous rewrite keeps serving if there was one; a group hosts
		// may hold a rewrite of answers 503, since the archive's Release is
		// signed with a key they do not trust or dated before what they hold;
		// any other group goes back to proxy.
		fail := func(reason string, err error) {
			releaseFresh()
			if carried := prev.mirrorGroup(group); carried != nil {
				s.logger.Error(reason, "group", strings.Join(group, " "), "carried", true, "error", err)
				maps.Copy(out, carried)
				for key, idx := range prevIndexes {
					if slices.Contains(group, key.codename) {
						reusable[key] = idx
					}
				}
				return
			}
			if mayHold || promised {
				msg := fmt.Sprintf("the index of mirrored apt group %s is unavailable: bodega has served hosts a rewrite of it, signed with its own key, and could not publish one since it started (%v); the archive's own Release is signed with a key those hosts do not trust or dated before the rewrite they hold, so it is not proxied in its place",
					strings.Join(group, " "), err)
				for _, codename := range group {
					unavailable[codename] = msg
				}
				s.logger.Warn("could not publish a rewrite of a mirrored apt group hosts may hold a bodega-signed rewrite of, and none has been published since the server started, so its InRelease, Release and Release.gpg answer 503 until one is; the pool keeps refusing hidden versions",
					"group", strings.Join(group, " "), "reason", reason, "error", err)
				return
			}
			s.logger.Error(reason, "group", strings.Join(group, " "), "carried", false, "error", err)
		}
		if unsigned {
			fail("no apt signing key is installed, so a mirrored apt group hosts may hold a rewrite of cannot be re-signed; run bodega apt key generate and reload",
				errNoAptSigningKey)
			continue
		}
		indexes := make(map[string]*aptSuiteIndex, len(group))
		upstreamDates := make(map[string]time.Time, len(group))
		servedDates := make(map[string]time.Time, len(group))
		built := map[aptMirrorIndexKey]aptMirrorIndex{}
		dropped, refiltered := 0, 0
		var failed error
		// rewrite builds every member. With refilterUnkept false, an index
		// the last rebuild found drops nothing is counted without being
		// filtered, and a member reusing one builds no index (partial); with
		// countOnly, so is every index this pass filters.
		rewrite := func(refilterUnkept, countOnly bool) (partial bool) {
			dropped = 0
			// A rerun reuses what the first pass already filtered.
			from := prevIndexes
			if refilterUnkept {
				from = maps.Clone(prevIndexes)
				if from == nil {
					from = map[aptMirrorIndexKey]aptMirrorIndex{}
				}
				for key, idx := range built {
					if !idx.unkept {
						from[key] = idx
					}
				}
			}
			for _, codename := range group {
				// A pocket may sit in another archive than its base (Debian's
				// security archive), and a hide applies per archive, so each
				// member filters with its own archive's set. The group is still
				// rewritten and signed as one below, since one client stanza
				// names every member under a single Signed-By:.
				memberHidden := hidden.in(s.cfg.AptArchiveOf(codename))
				pass := &aptMirrorPass{
					hidden: memberHidden, hideSet: memberHidden.digest(), prev: from, lastServed: served[codename],
					refilterUnkept: refilterUnkept, countOnly: countOnly, fresh: &fresh,
				}
				idx, d, n, err := s.aptMirrorRewrite(ctx, codename, pass, built, date, validUntil)
				if err != nil {
					failed = fmt.Errorf("%s: %w", codename, err)
					return partial
				}
				indexes[codename] = idx
				upstreamDates[codename] = pass.upstreamDate
				servedDates[codename] = pass.servedDate
				dropped += d
				refiltered += n
				partial = partial || pass.partial
			}
			return partial
		}
		// A group not yet known to publish is counted first and written only
		// if it turns out to: the spool then holds the groups that are
		// served, not every group a rebuild reads.
		partial := rewrite(false, !mayHold && !promised)
		mustPublish := failed == nil && (dropped > 0 || (!servedKnown && mayHold) || promised ||
			aptMirrorHeld(group, served, servedKnown, prev, upstreamDates))
		if mustPublish && partial {
			rewrite(true, false)
		}
		publish := func() {
			sign := s.aptSign.Load()
			if sign == nil {
				fail("the apt signing key was removed during the rebuild, so a mirrored apt rewrite cannot be re-signed", errNoAptSigningKey)
				return
			}
			for _, codename := range group {
				if err := sign.sign(indexes[codename]); err != nil {
					fail("could not sign the rewrite of a mirrored apt group, so it is not served: hosts given it unsigned would refuse it, and those holding a rewrite trust only bodega's key",
						fmt.Errorf("%s: %w", codename, err))
					return
				}
			}
			if err := s.recordAptMirrorRewriteDates(ctx, group, servedDates); err != nil {
				fail("could not record the date of a mirrored apt rewrite, so it is not served: a rebuild or restart that forgot it would proxy an upstream Release older than what hosts hold",
					err)
				return
			}
			maps.Copy(out, indexes)
			maps.Copy(reusable, built)
			s.keepAptMirrorPromise(group)
		}
		switch {
		case failed != nil:
			fail("could not rewrite a mirrored apt group to drop its hidden versions; the previous rewrite keeps serving if there was one, otherwise the archive's index is proxied and the pool refuses the hidden versions",
				failed)
		case dropped > 0:
			s.logger.Info("rewrote and re-signed a mirrored apt group to drop hidden versions",
				"group", strings.Join(group, " "), "dropped", dropped, "refiltered", refiltered)
			publish()
		case mustPublish:
			s.logger.Info("kept a mirrored apt group bodega-signed with nothing hidden, because its upstream Release is not newer than the rewrite hosts may hold",
				"group", strings.Join(group, " "))
			publish()
		default:
			// Back to proxy. Each index is remembered as dropping nothing, so
			// the next rebuild does not filter it again, and what this one
			// wrote for it leaves spool_dir now.
			releaseFresh()
			for key, idx := range built {
				reusable[key] = idx.withoutBody()
			}
			s.clearAptMirrorRewriteDates(ctx, group, served)
		}
	}
	return out, reusable, unavailable
}

// aptPendUpstream fills in, for a snapshot that read no upstream, what
// aptMirrorRewrites and aptProfileIndexes would have from local state alone.
//
// A group hosts may hold a rewrite of answers 503 the way fail answers one
// with no rewrite published since start: the archive's Release is signed with
// a key those hosts do not trust or dated before what they hold, so proxying
// it in the meantime would break them. Every other group proxies, as it does
// whenever its rewrite cannot be built. A profile's filtered codename is
// routed under its archive with no index, which aptIndex answers 503 rather
// than the 404 a codename this server does not serve gets.
func (s *Server) aptPendUpstream(ctx context.Context, snap *aptSnapshot, views []aptProfileView) {
	snap.local = true
	served, servedKnown := s.aptMirrorRewriteDatesFrom(ctx)
	prev := s.aptSnap.Load()
	signed := s.aptSign.Load() != nil
	promised := map[string]bool{}
	for _, group := range s.aptMirrorGroups() {
		mayHold := aptMirrorMayHold(group, served, servedKnown, s.aptMirrorRemembered(group, prev))
		hides := slices.ContainsFunc(group, func(codename string) bool {
			return len(snap.hidden.in(s.cfg.AptArchiveOf(codename))) > 0
		})
		for _, codename := range group {
			switch {
			case !signed:
			case mayHold && hides:
				promised[codename] = true
			case mayHold || hides:
				if snap.mirrorPending == nil {
					snap.mirrorPending = map[string]bool{}
				}
				snap.mirrorPending[codename] = true
			}
		}
		if !mayHold {
			continue
		}
		if snap.mirrorUnavailable == nil {
			snap.mirrorUnavailable = map[string]string{}
		}
		msg := fmt.Sprintf("the index of mirrored apt group %s is unavailable: bodega has served hosts a rewrite of it, signed with its own key, and the first rewrite since bodega started is in progress; the archive's own Release is signed with a key those hosts do not trust or dated before the rewrite they hold, so it is not proxied in its place; retry shortly",
			strings.Join(group, " "))
		for _, codename := range group {
			snap.mirrorUnavailable[codename] = msg
		}
	}
	s.aptMirrorPromised.Store(&promised)
	for _, ps := range s.aptProfileSuites(views) {
		if snap.profileSuites == nil {
			snap.profileSuites = map[string]string{}
			snap.profileBases = map[string]string{}
		}
		snap.profileSuites[ps.key] = ps.profile
		snap.profileBases[ps.key] = ps.base
	}
}

// aptMirrorRewriteDatesFrom reads the Date of the latest rewrite served per
// codename, and reports false when the read failed and nothing is known.
func (s *Server) aptMirrorRewriteDatesFrom(ctx context.Context) (map[string]time.Time, bool) {
	if s.auditDB == nil {
		return nil, true
	}
	dates, err := s.auditDB.AptMirrorRewriteDates(ctx)
	if err != nil {
		s.logger.Error("could not read the mirrored apt rewrite dates, so every group served from a rewrite stays one this rebuild",
			"error", err)
		return nil, false
	}
	return dates, true
}

// aptMirrorMayHold reports whether a host may hold a rewrite of a member of
// group: one is recorded, or, with the record unreadable, this process already
// holds the group (aptMirrorRemembered). An unreadable record proves nothing
// either way, so it never releases a hold the process knows about.
func aptMirrorMayHold(group []string, served map[string]time.Time, servedKnown bool, remembered bool) bool {
	if !servedKnown {
		return remembered
	}
	for _, codename := range group {
		if _, ok := served[codename]; ok {
			return true
		}
	}
	return false
}

// aptMirrorHeld reports whether a group with nothing hidden in it has to stay
// a rewrite rather than go back to proxy.
//
// apt keeps a stored Release over a fetched one dated earlier, and says
// nothing, so the rule runs both ways. A rewrite is dated after the upstream
// Release it replaces (aptMirrorRewriteDate), or a host holding the archive's
// Release ignores it. And a group returns to proxy only once every member's
// upstream Date is later than the last rewrite served for it, or a host that
// read a rewrite keeps its filtered Packages until the rewrite's Valid-Until,
// and then fails apt update on the codename. An Ubuntu release pocket never
// re-dates, so its group stays bodega-signed after its first hide. A member
// whose upstream Release carries no Date has nothing to order by, and does
// not hold the group.
func aptMirrorHeld(group []string, served map[string]time.Time, servedKnown bool, prev *aptSnapshot, upstreamDates map[string]time.Time) bool {
	if !servedKnown {
		return prev.mirrorHeld(group)
	}
	for _, codename := range group {
		last, ok := served[codename]
		upstream := upstreamDates[codename]
		if ok && !upstream.IsZero() && !upstream.After(last) {
			return true
		}
	}
	return false
}

// recordAptMirrorRewriteDates stores the served Date in dates for every
// codename in group, before any of the group's rewrites is served. The record
// is what a later rebuild or a restart holds the group against, so a rewrite
// whose date is not on it would be one the server forgets it served. A member whose write fails
// stops the group; members already written keep a date later than what is
// served, which holds the group longer and strands no host.
func (s *Server) recordAptMirrorRewriteDates(ctx context.Context, group []string, dates map[string]time.Time) error {
	if s.auditDB == nil {
		return nil
	}
	for _, codename := range group {
		if err := s.auditDB.RecordAptMirrorRewriteDate(ctx, codename, dates[codename]); err != nil {
			return fmt.Errorf("%s: %w", codename, err)
		}
	}
	return nil
}

// clearAptMirrorRewriteDates forgets the rewrite date of every member of a
// group going back to proxy. A failed clear is only logged: the stale record
// is older than the upstream Release that sent the group to proxy, so it holds
// nothing, and the next rebuild clears it again.
func (s *Server) clearAptMirrorRewriteDates(ctx context.Context, group []string, served map[string]time.Time) {
	if s.auditDB == nil {
		return
	}
	for _, codename := range group {
		if _, ok := served[codename]; !ok {
			continue
		}
		if err := s.auditDB.ClearAptMirrorRewriteDate(ctx, codename); err != nil {
			s.logger.Error("could not clear the date of a mirrored apt rewrite for a codename back on proxy; the next rebuild clears it again",
				"codename", codename, "error", err)
		}
	}
}

// mirrorGroup returns this snapshot's rewrite of every codename in group, or
// nil when any of them was proxied. Nil-safe, for the first rebuild.
// mirrorHeld reports whether this snapshot serves group as a rewrite or
// answers 503 for it, which is what a rebuild that cannot read the recorded
// rewrite dates holds the group against.
func (snap *aptSnapshot) mirrorHeld(group []string) bool {
	if snap.mirrorGroup(group) != nil {
		return true
	}
	if snap == nil {
		return false
	}
	return slices.ContainsFunc(group, func(codename string) bool { return snap.mirrorUnavailable[codename] != "" })
}

// aptMirrorRemembered reports whether this process holds group: prev serves it
// as a rewrite or answers 503 for it, or, with no snapshot yet, a failed
// rebuild answered 503 for it. The startup hold is checked as well as the
// snapshot because the first snapshot replaces it, and a group whose rewrite
// that snapshot cannot publish has to carry the hold into it rather than be
// proxied.
func (s *Server) aptMirrorRemembered(group []string, prev *aptSnapshot) bool {
	if prev != nil {
		return prev.mirrorHeld(group)
	}
	holds := s.aptMirrorHolds.Load()
	return holds != nil && slices.ContainsFunc(group, func(codename string) bool { return (*holds)[codename] != "" })
}

func (snap *aptSnapshot) mirrorGroup(group []string) map[string]*aptSuiteIndex {
	if snap == nil {
		return nil
	}
	out := make(map[string]*aptSuiteIndex, len(group))
	for _, codename := range group {
		if !snap.mirrorRewritten[codename] || snap.suites[codename] == nil {
			return nil
		}
		out[codename] = snap.suites[codename]
	}
	return out
}

// aptMirrorRewrite builds one mirrored codename's index, unsigned, with the
// hidden stanzas dropped, records each filtered Packages it serves in built, and
// returns how many stanzas it dropped and how many indexes it had to filter
// rather than reuse.
func (s *Server) aptMirrorRewrite(ctx context.Context, codename string, pass *aptMirrorPass, built map[aptMirrorIndexKey]aptMirrorIndex, date, validUntil time.Time) (*aptSuiteIndex, int, int, error) {
	release, err := s.aptUpstreamRelease(ctx, codename)
	if err != nil {
		return nil, 0, 0, err
	}
	pass.upstreamDate, _ = aptReleaseDate(release)
	pass.servedDate = aptMirrorRewriteDate(date, pass.upstreamDate, pass.lastServed)
	layout, err := s.aptUpstreamComponents(codename, release)
	if err != nil {
		return nil, 0, 0, err
	}
	digests := aptReleaseDigests(release)
	archive := s.cfg.AptArchiveOf(codename)
	bodies := map[string]map[string]aptIndexBody{}
	var components []string
	dropped, refiltered := 0, 0
	for _, comp := range layout {
		for _, arch := range comp.arches {
			key := aptMirrorIndexKey{
				archive: archive, codename: codename, path: comp.index[arch],
				upstreamSHA256: digests[comp.index[arch]], hides: pass.hideSet,
			}
			idx, ok := pass.reuse(key)
			if !ok {
				// No other index of the rebuild reads this one, so the read is
				// not cached: a cache shared across the rebuild would keep
				// every decompressed upstream Packages alive until it ends.
				read, err := s.aptUpstreamRead(ctx, codename, comp, arch, release, map[string]aptIndexRead{})
				if err != nil {
					return nil, 0, 0, err
				}
				if read.notPublished {
					continue
				}
				evidence := s.aptMirrorEvidence(ctx, codename, key.path, key.upstreamSHA256, read.body)
				if pass.countOnly {
					d, err := aptMirrorCount(read.body, pass.hidden.permits)
					if err != nil {
						return nil, 0, 0, fmt.Errorf("filter the upstream Packages for %s/%s/%s: %w", codename, comp.name, arch, err)
					}
					idx = aptMirrorIndex{dropped: d, evidence: evidence, unkept: true}
				} else {
					body, d, err := aptMirrorFilter(s.spool.dir, read.body, pass.hidden.permits)
					if err != nil {
						return nil, 0, 0, fmt.Errorf("filter the upstream Packages for %s/%s/%s: %w", codename, comp.name, arch, err)
					}
					idx = aptMirrorIndex{body: body, dropped: d, evidence: evidence}
					if pass.fresh != nil {
						*pass.fresh = append(*pass.fresh, body)
					}
				}
				refiltered++
			}
			idx.evidence = idx.evidence.pending()
			if key.upstreamSHA256 != "" {
				built[key] = idx
			}
			dropped += idx.dropped
			if idx.unkept {
				pass.partial = true
				continue
			}
			if bodies[comp.name] == nil {
				bodies[comp.name] = map[string]aptIndexBody{}
				components = append(components, comp.name)
			}
			bodies[comp.name][arch] = idx.body
		}
	}
	if pass.partial {
		// Some index was reused for its drop count alone, so there is no
		// whole index to build; the caller refilters if the group publishes.
		return nil, dropped, refiltered, nil
	}
	if len(bodies) == 0 {
		return nil, 0, 0, fmt.Errorf("%s publishes none of the architectures its Release names in any component bodega mirrors", codename)
	}
	header := aptReleaseHeader{
		origin:   release["Origin"],
		label:    release["Label"],
		suite:    release["Suite"],
		codename: release["Codename"],
		version:  release["Version"],

		notAutomatic:         release["NotAutomatic"],
		butAutomaticUpgrades: release["ButAutomaticUpgrades"],
		acquireByHash:        release["Acquire-By-Hash"],
	}
	if header.suite == "" {
		header.suite = config.AptCodenameOf(codename)
	}
	if header.codename == "" {
		header.codename = config.AptCodenameOf(codename)
	}
	return aptUnsignedIndex(header, components, bodies, pass.servedDate, validUntil), dropped, refiltered, nil
}

// aptMirrorRewritten reports whether the loaded snapshot serves this mirrored
// codename from a bodega-signed rewrite rather than by proxy.
func (s *Server) aptMirrorRewritten(codename string) bool {
	snap := s.aptSnap.Load()
	return snap != nil && snap.mirrorRewritten[codename]
}

// aptMirrorTrust reports which key a host verifies this mirrored codename
// against, bodega's or the distro keyring, and whether that is settled. Every
// renderer of a client stanza (the startup banner, /api/v1/status, the client
// plan) prints one only for a settled codename, because a host configured
// from a stanza naming the wrong key fails apt update against the first
// index bodega serves it, with nothing to say the stanza was the cause.
//
// Settled is: a rewrite the snapshot serves (bodega); a group the startup
// snapshot promised bodega's key, which aptMirrorRewrites keeps bodega-signed
// or at 503 until a rewrite publishes (bodega); a group held at 503 with no
// signing key, which bodega cannot rewrite (distro); and a proxied group no
// upstream read is pending for (distro). Unsettled is a group held at 503 with
// a key, whose next rewrite may publish or whose upstream may have moved past
// what hosts hold and return it to proxy, and a group the startup snapshot
// proxies while the first upstream read decides whether a hide rewrites it.
func (s *Server) aptMirrorTrust(codename string) (bodega, settled bool) {
	switch {
	case s.aptMirrorRewritten(codename):
		return true, true
	case s.aptMirrorPromisedGroup([]string{codename}):
		return true, true
	case s.aptMirrorUnavailable(codename) != "":
		return false, s.aptSign.Load() == nil
	}
	snap := s.aptSnap.Load()
	return false, snap == nil || !snap.local || !snap.mirrorPending[codename]
}

// aptMirrorWithheld lists the mirrored codenames aptMirrorTrust has not
// settled.
func (s *Server) aptMirrorWithheld() []string {
	var out []string
	for _, codename := range s.cfg.MirroredAptCodenames() {
		if _, settled := s.aptMirrorTrust(codename); !settled {
			out = append(out, codename)
		}
	}
	return out
}

// aptMirrorPromisedGroup reports whether the startup snapshot promised a
// member of group bodega's key: hosts may hold a rewrite of it and a hide
// still applies, so the banner printed it bodega-signed. The promise holds
// until a rewrite of the group publishes. Until then aptMirrorRewrites
// publishes the group bodega-signed even with nothing to drop, or answers 503,
// and never proxies it: the distro-signed Release is one a host configured
// from that banner cannot verify.
func (s *Server) aptMirrorPromisedGroup(group []string) bool {
	promised := s.aptMirrorPromised.Load()
	return promised != nil && slices.ContainsFunc(group, func(codename string) bool { return (*promised)[codename] })
}

// keepAptMirrorPromise releases the promise on group once a rewrite of it
// has published; from then on the rewrite's recorded Date holds it.
func (s *Server) keepAptMirrorPromise(group []string) {
	promised := s.aptMirrorPromised.Load()
	if promised == nil || !s.aptMirrorPromisedGroup(group) {
		return
	}
	next := maps.Clone(*promised)
	for _, codename := range group {
		delete(next, codename)
	}
	s.aptMirrorPromised.Store(&next)
}

// aptMirrorSignedComponents is the Components: line of a mirrored codename
// aptMirrorTrust says bodega signs: what the rewrite declares, or,
// while the group is held with no rewrite in the snapshot, the components
// the rewrite is built from.
func (s *Server) aptMirrorSignedComponents(codename string) []string {
	if c := s.aptServedComponents([]string{codename}); len(c) > 0 {
		return c
	}
	return aptsources.MirroredComponentList(s.cfg.AptComponentsFor(codename))
}

// aptMirrorUnavailable returns why the loaded snapshot serves this mirrored
// codename's Release neither rewritten nor proxied, or "" when it serves one.
func (s *Server) aptMirrorUnavailable(codename string) string {
	snap := s.aptSnap.Load()
	if snap == nil {
		if holds := s.aptMirrorHolds.Load(); holds != nil {
			return (*holds)[codename]
		}
		return ""
	}
	return snap.mirrorUnavailable[codename]
}

// holdAptMirrorGroups answers 503, naming cause, for every mirrored group a
// failed rebuild leaves held with no rewrite to serve, and warns once per
// group. The hold belongs to the group, not to whichever structure carries it:
//
// With no snapshot, a group with a recorded rewrite Date is held. The recorded
// Date is the hold, not the snapshot: a failure before the group loop (the
// pool listing, say) would otherwise leave no snapshot and send the group to
// proxy, handing hosts that trust only bodega's key the archive's Release.
// With the record unreadable, the groups an earlier failure held stay held.
//
// With a snapshot, the groups it already answers 503 for are held, and get a
// copy of it whose only change is their 503 body: every index it publishes
// keeps its bytes and validity times, a group it serves as a rewrite keeps
// serving it, and a group it proxies stays proxied. A snapshot built from
// unrelated indexes says nothing about whether a held group has a rewrite.
func (s *Server) holdAptMirrorGroups(ctx context.Context, cause error) {
	prev := s.aptSnap.Load()
	var served map[string]time.Time
	servedKnown := true
	if prev == nil {
		served, servedKnown = s.aptMirrorRewriteDatesFrom(ctx)
	}
	holds := map[string]string{}
	for _, group := range s.aptMirrorGroups() {
		if prev != nil {
			if prev.mirrorGroup(group) != nil || !prev.mirrorHeld(group) {
				continue
			}
		} else if !aptMirrorMayHold(group, served, servedKnown, s.aptMirrorRemembered(group, nil)) {
			continue
		}
		msg := fmt.Sprintf("the index of mirrored apt group %s is unavailable: bodega has served hosts a rewrite of it, signed with its own key, and could not build its apt index since it started (%v); the archive's own Release is signed with a key those hosts do not trust or dated before the rewrite they hold, so it is not proxied in its place",
			strings.Join(group, " "), cause)
		for _, codename := range group {
			holds[codename] = msg
		}
		s.logger.Warn("could not build the apt index, so a mirrored apt group hosts may hold a bodega-signed rewrite of answers 503 for its InRelease, Release and Release.gpg until one is published; the pool keeps refusing hidden versions",
			"group", strings.Join(group, " "), "error", cause)
	}
	if prev == nil {
		s.aptMirrorHolds.Store(&holds)
		return
	}
	if len(holds) == 0 {
		return
	}
	next := *prev
	next.mirrorUnavailable = maps.Clone(prev.mirrorUnavailable)
	maps.Copy(next.mirrorUnavailable, holds)
	s.aptSnap.Store(&next)
}

// aptPoolHidden refuses a pool request for a hidden mirrored version and
// answers true when it did.
//
// 403 where a hidden manifest entry answers 404. This version exists upstream
// and every archive a client might try next still serves it, so "absent" would
// be a claim about the world that is false; the refusal says this server
// withheld it. Checked before every other gate, because a hide is the
// operator's verdict on the bytes whoever asks.
func (s *Server) aptPoolHidden(w http.ResponseWriter, r *http.Request, archive, poolPath string) bool {
	hides := s.aptPoolHides.Load()
	if hides == nil || len(*hides) == 0 {
		return false
	}
	name, poolVersion := manifest.AptDebIdentity(path.Base(poolPath))
	version, hidden := hides.in(archive).poolHides(name, poolVersion)
	if !hidden {
		return false
	}
	s.refuseMirroredDeb(w, r, poolPath, name, version, "install a version the index lists")
	return true
}

// refuseMirroredDeb answers a pool request for a hidden version an archive
// publishes. instead is what the client can do about it.
func (s *Server) refuseMirroredDeb(w http.ResponseWriter, r *http.Request, poolPath, name, version, instead string) {
	f := newRefusal(checkHidden, manifest.TypeApt, name, version, http.StatusForbidden)
	f.reason = "an operator has withdrawn this version from every host this server answers."
	f.next = fmt.Sprintf("%s; if this one should be served again, `bodega pkg hide apt %s %s` toggles the hide off.", instead, name, version)
	s.logger.Info("refused a hidden mirrored apt version at the pool",
		"pool_path", poolPath, "package", name, "version", version, "incident", f.incident)
	recordDenialFor(s.auditDB, r, manifest.TypeApt, name, version, audit.DenialHidden,
		map[string]string{"incident": f.incident, "pool_path": poolPath})
	f.write(w, r)
}

// LocateMirroredAptVersion names the mirrored codenames whose upstream Packages
// carry a binary package at a version, reading each the way the index rebuild
// does: the first archive configured for the codename, allow-list first when
// db is open, digests checked against the Release.
//
// It answers `bodega pkg hide` before a hide is recorded, so a typo in the
// version is refused at the command rather than recorded as a hide that drops
// nothing. A codename that cannot be read is named in the error rather than
// skipped, because "not found" would then be a claim about an archive nobody
// read.
func LocateMirroredAptVersion(ctx context.Context, cfg *config.Config, db *audit.DB, name, version string) ([]string, error) {
	s := &Server{cfg: cfg, logger: slog.New(slog.DiscardHandler), auditDB: db}
	if db != nil {
		s.policy = policy.NewChecker(db)
	}
	return s.locateMirroredAptVersion(ctx, name, version)
}

func (s *Server) locateMirroredAptVersion(ctx context.Context, name, version string) ([]string, error) {
	searched := s.cfg.MirroredAptCodenames()
	if len(searched) == 0 {
		return nil, fmt.Errorf("apt/%s is in no manifest and this server mirrors no apt codename, so there is no index to hide %s from", name, version)
	}
	var found, unread []string
	for _, codename := range searched {
		hit, err := s.mirroredCodenameCarries(ctx, codename, name, version)
		switch {
		case err != nil:
			unread = append(unread, fmt.Sprintf("%s (%v)", codename, err))
		case hit:
			found = append(found, codename)
		}
	}
	if len(found) > 0 {
		return found, nil
	}
	if len(unread) > 0 {
		return nil, fmt.Errorf("apt/%s %s is in no manifest and was not found in the mirrored codenames read (searched %s); these could not be read: %s",
			name, version, strings.Join(searched, " "), strings.Join(unread, "; "))
	}
	return nil, fmt.Errorf("apt/%s %s is in no manifest and in no mirrored codename's Packages (searched %s); check the version against apt-cache madison %s on a host",
		name, version, strings.Join(searched, " "), name)
}

// mirroredCodenameCarries reports whether any component and architecture of
// one mirrored codename lists the binary package at the version.
func (s *Server) mirroredCodenameCarries(ctx context.Context, codename, name, version string) (bool, error) {
	release, err := s.aptUpstreamRelease(ctx, codename)
	if err != nil {
		return false, err
	}
	layout, err := s.aptUpstreamComponents(codename, release)
	if err != nil {
		return false, err
	}
	cache := map[string]aptIndexRead{}
	for _, comp := range layout {
		for _, arch := range comp.arches {
			read, err := s.aptUpstreamRead(ctx, codename, comp, arch, release, cache)
			if err != nil {
				return false, err
			}
			if read.notPublished {
				continue
			}
			if hit, err := aptIndexCarries(read.body, name, version); err != nil || hit {
				return hit, err
			}
		}
	}
	return false, nil
}

// errAptFound stops a Packages walk at the first match.
var errAptFound = errors.New("found")

var errNoAptSigningKey = errors.New("no apt signing key is installed")

func aptIndexCarries(index []byte, name, version string) (bool, error) {
	err := deb822.ParseStreamRaw(bytes.NewReader(index), func(_ []byte, fields map[string]string) error {
		if fields["Package"] == name && fields["Version"] == version {
			return errAptFound
		}
		return nil
	})
	if errors.Is(err, errAptFound) {
		return true, nil
	}
	return false, err
}
