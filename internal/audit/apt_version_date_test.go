package audit

import (
	"context"
	"database/sql"
	"fmt"
	"path/filepath"
	"sync"
	"testing"
	"time"
)

// A Release and the Packages it publishes reach the database from different
// requests, so every interleaving has to leave the dates their join gives.
func TestAptMembershipReconcilesWithReleasesInAnyOrder(t *testing.T) {
	ctx := context.Background()
	base := time.Date(2026, 11, 1, 6, 0, 0, 0, time.UTC)
	older, newer := base.Add(24*time.Hour), base.Add(48*time.Hour)
	seed := []AptIndexEntry{{Filename: "pool/main/c/curl/curl_8.5.0-1_amd64.deb", Source: "curl", Version: "8.5.0-1"}}
	added := append([]AptIndexEntry{{Filename: "pool/main/c/curl/curl_8.5.0-2_amd64.deb", Source: "curl", Version: "8.5.0-2"}}, seed...)
	index := func(sum string) []AptReleaseIndex {
		return []AptReleaseIndex{{Path: "main/binary-amd64/Packages.gz", Index: "main/binary-amd64", SHA256: sum}}
	}
	steps := map[string]func(*DB) error{
		"baseline-release": func(db *DB) error { return db.RecordAptRelease(ctx, "noble", base, index("aaa")) },
		"baseline-members": func(db *DB) error { return db.RecordAptIndexMembers(ctx, "", "noble", "aaa", seed) },
		"older-release":    func(db *DB) error { return db.RecordAptRelease(ctx, "noble", older, index("bbb")) },
		"newer-release":    func(db *DB) error { return db.RecordAptRelease(ctx, "noble", newer, index("bbb")) },
		"added-members":    func(db *DB) error { return db.RecordAptIndexMembers(ctx, "", "noble", "bbb", added) },
	}
	check := func(t *testing.T, path string) {
		t.Helper()
		db, err := Open(path)
		if err != nil {
			t.Fatal(err)
		}
		defer db.Close()
		if d, ok, err := db.GetAptVersionDate(ctx, []string{"noble"}, "curl", "8.5.0-1"); err != nil || !ok || d.DatedBy != AptDatedByPredates {
			t.Errorf("version the baseline listed = %+v ok=%v err=%v; want predates", d, ok, err)
		}
		if d, ok, err := db.GetAptVersionDate(ctx, []string{"noble"}, "curl", "8.5.0-2"); err != nil || !ok || d.DatedBy != AptDatedByRelease || !d.PublishedAt.Equal(older) {
			t.Errorf("version added later = %+v ok=%v err=%v; want the earliest Release listing it, %s", d, ok, err, older)
		}
	}
	orders := [][]string{
		{"baseline-release", "baseline-members", "older-release", "added-members", "newer-release"},
		{"baseline-release", "baseline-members", "newer-release", "added-members", "older-release"},
		{"added-members", "baseline-members", "newer-release", "older-release", "baseline-release"},
		{"newer-release", "added-members", "older-release", "baseline-members", "baseline-release"},
		{"added-members", "older-release", "baseline-members", "baseline-release", "newer-release"},
	}
	for i, order := range orders {
		t.Run(fmt.Sprint("order-", i), func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "audit.db")
			db, err := Open(path)
			if err != nil {
				t.Fatal(err)
			}
			for _, name := range order {
				if err := steps[name](db); err != nil {
					t.Fatalf("%s: %v", name, err)
				}
			}
			db.Close()
			check(t, path)
		})
	}
	t.Run("concurrent", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "audit.db")
		db, err := Open(path)
		if err != nil {
			t.Fatal(err)
		}
		var wg sync.WaitGroup
		for round := 0; round < 4; round++ {
			for name, step := range steps {
				wg.Add(1)
				go func() {
					defer wg.Done()
					if err := step(db); err != nil {
						t.Errorf("%s: %v", name, err)
					}
				}()
			}
		}
		wg.Wait()
		db.Close()
		check(t, path)
	})
}

// A second compression of an observed index, recorded from the first's
// membership, dates its versions as a parse of it would: a Release that
// publishes only the second, recorded later and dated earlier, still moves
// them (#431). One whose first compression bodega never read is not recorded.
func TestAptIndexMembersCopyDatesLikeARead(t *testing.T) {
	ctx := context.Background()
	db, err := Open(filepath.Join(t.TempDir(), "audit.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	base := time.Date(2026, 11, 1, 6, 0, 0, 0, time.UTC)
	earlier, later := base.Add(24*time.Hour), base.Add(48*time.Hour)
	gz := AptReleaseIndex{Path: "main/binary-amd64/Packages.gz", Index: "main/binary-amd64", SHA256: "aaa"}
	xz := AptReleaseIndex{Path: "main/binary-amd64/Packages.xz", Index: "main/binary-amd64", SHA256: "bbb"}
	entries := []AptIndexEntry{{Filename: "pool/main/c/curl/curl_8.5.0-2_amd64.deb", Source: "curl", Version: "8.5.0-2"}}
	if err := db.RecordAptRelease(ctx, "noble", base, nil); err != nil {
		t.Fatal(err)
	}
	if err := db.RecordAptRelease(ctx, "noble", later, []AptReleaseIndex{gz, xz}); err != nil {
		t.Fatal(err)
	}
	if err := db.RecordAptIndexMembers(ctx, "", "noble", "aaa", entries); err != nil {
		t.Fatal(err)
	}
	if ok, err := db.CopyAptIndexMembers(ctx, "noble", "aaa", "bbb"); err != nil || !ok {
		t.Fatalf("copy from an observed index: ok=%v err=%v; want recorded", ok, err)
	}
	if err := db.RecordAptRelease(ctx, "noble", earlier, []AptReleaseIndex{xz}); err != nil {
		t.Fatal(err)
	}
	if d, ok, err := db.GetAptVersionDate(ctx, []string{"noble"}, "curl", "8.5.0-2"); err != nil || !ok || d.DatedBy != AptDatedByRelease || !d.PublishedAt.Equal(earlier) {
		t.Errorf("version of the copied index = %+v ok=%v err=%v; want the earlier Release publishing it, %s", d, ok, err, earlier)
	}
	if ok, err := db.CopyAptIndexMembers(ctx, "noble", "zzz", "ccc"); err != nil || ok {
		t.Errorf("copy from an index never read: ok=%v err=%v; want nothing recorded", ok, err)
	}
	if seen, err := db.AptIndexObserved(ctx, "noble", "ccc"); err != nil || seen {
		t.Errorf("index copied from nothing: observed=%v err=%v; want false", seen, err)
	}
}

// A Packages file read before any Release publishing it is recorded is kept,
// and is told apart from one bodega never read.
func TestAptMembersWithNoReleaseAreKeptUndated(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "audit.db")
	db, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	entries := []AptIndexEntry{{Filename: "pool/main/c/curl/curl_8.5.0-2_amd64.deb", Source: "curl", Version: "8.5.0-2"}}
	if err := db.RecordAptIndexMembers(ctx, "", "noble", "bbb", entries); err != nil {
		t.Fatal(err)
	}
	db.Close()
	if db, err = Open(path); err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if seen, err := db.AptIndexObserved(ctx, "noble", "bbb"); err != nil || !seen {
		t.Errorf("index read with no Release: observed=%v err=%v; want it kept across a reopen", seen, err)
	}
	if seen, err := db.AptIndexObserved(ctx, "noble", "ccc"); err != nil || seen {
		t.Errorf("index never read: observed=%v err=%v; want false", seen, err)
	}
	if d, ok, err := db.GetAptVersionDate(ctx, []string{"noble"}, "curl", "8.5.0-2"); err != nil || !ok || d.DatedBy != AptDatedByNothing || !d.PublishedAt.IsZero() {
		t.Errorf("version of an index no Release publishes = %+v ok=%v err=%v; want it listed and undated", d, ok, err)
	}
	if _, ok, err := db.GetAptVersionDate(ctx, []string{"noble"}, "curl", "9.0.0-1"); err != nil || ok {
		t.Errorf("version no index listed: ok=%v err=%v; want no record", ok, err)
	}
	when := time.Date(2026, 11, 3, 6, 0, 0, 0, time.UTC)
	if err := db.RecordAptRelease(ctx, "noble", when.Add(-24*time.Hour), nil); err != nil {
		t.Fatal(err)
	}
	if err := db.RecordAptRelease(ctx, "noble", when, []AptReleaseIndex{{Path: "main/binary-amd64/Packages.gz", Index: "main/binary-amd64", SHA256: "bbb"}}); err != nil {
		t.Fatal(err)
	}
	if d, ok, err := db.GetAptVersionDate(ctx, []string{"noble"}, "curl", "8.5.0-2"); err != nil || !ok || d.DatedBy != AptDatedByRelease || !d.PublishedAt.Equal(when) {
		t.Errorf("after its Release is recorded = %+v ok=%v err=%v; want %s", d, ok, err, when)
	}
}

// aptPoolPathArchiveVersion is migration 043, where apt_pool_paths started
// carrying the archive.
const aptPoolPathArchiveVersion = 43

// F120 requirement 2: the rows an age gate recorded before archives existed
// belong to the default archive after the migration, and read back the same
// source versions and dates; the down migration returns them to one row per
// path.
func TestMigration043KeepsPoolPathsInTheDefaultArchive(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "audit.db")
	raw, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = raw.Close() }()
	m := migrator(t, raw)
	if err := m.Migrate(aptPoolPathArchiveVersion - 1); err != nil {
		t.Fatalf("migrate to %d: %v", aptPoolPathArchiveVersion-1, err)
	}
	const (
		curlPath = "pool/main/c/curl/curl_8.5.0-2_amd64.deb"
		vimPath  = "pool/main/v/vim/vim_9.1.0016-1ubuntu7_amd64.deb"
	)
	for _, q := range []string{
		`INSERT INTO apt_codename_baseline (codename, release_date) VALUES ('noble', '2026-11-01T06:00:00Z')`,
		`INSERT INTO apt_version_dates (source, version, codename, published_at) VALUES
			('curl', '8.5.0-2', 'noble', '2026-11-03T06:00:00Z'),
			('vim', '2:9.1.0016-1ubuntu7', 'noble', '2026-11-01T06:00:00Z')`,
		`INSERT INTO apt_pool_paths (pool_path, source, version, codename) VALUES
			('` + curlPath + `', 'curl', '8.5.0-2', 'noble'),
			('` + vimPath + `', 'vim', '2:9.1.0016-1ubuntu7', 'noble')`,
	} {
		if _, err := raw.ExecContext(ctx, q); err != nil {
			t.Fatalf("seed: %v", err)
		}
	}
	if err := m.Migrate(aptPoolPathArchiveVersion); err != nil {
		t.Fatalf("migrate to %d: %v", aptPoolPathArchiveVersion, err)
	}

	db, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]struct {
		source, version, datedBy string
		published                time.Time
	}{
		curlPath: {"curl", "8.5.0-2", AptDatedByRelease, time.Date(2026, 11, 3, 6, 0, 0, 0, time.UTC)},
		vimPath:  {"vim", "2:9.1.0016-1ubuntu7", AptDatedByPredates, time.Time{}},
	}
	for poolPath, w := range want {
		e, ok, err := db.GetAptPoolPath(ctx, "", poolPath)
		if err != nil || !ok || e.Source != w.source || e.Version != w.version {
			t.Errorf("default archive's %s = %+v ok=%v err=%v; want %s %s", poolPath, e, ok, err, w.source, w.version)
			continue
		}
		if _, ok, err := db.GetAptPoolPath(ctx, "ubuntu", poolPath); err != nil || ok {
			t.Errorf("a named archive reads a row the default archive recorded: ok=%v err=%v", ok, err)
		}
		d, ok, err := db.GetAptVersionDate(ctx, []string{"noble"}, e.Source, e.Version)
		if err != nil || !ok || d.DatedBy != w.datedBy || !d.PublishedAt.Equal(w.published) {
			t.Errorf("date of %s %s after the migration = %+v ok=%v err=%v; want %s %s", e.Source, e.Version, d, ok, err, w.datedBy, w.published)
		}
	}
	db.Close()

	if err := m.Migrate(aptPoolPathArchiveVersion - 1); err != nil {
		t.Fatalf("migrate down to %d: %v", aptPoolPathArchiveVersion-1, err)
	}
	var n int
	if err := raw.QueryRowContext(ctx, `SELECT COUNT(*) FROM apt_pool_paths WHERE pool_path IN (?, ?)`, curlPath, vimPath).Scan(&n); err != nil || n != 2 {
		t.Errorf("rows after the down migration = %d err=%v; want 2", n, err)
	}
}

// F120 requirement 2: Debian and Ubuntu publish one pool path under one source
// version, each from its own index on its own date. Each archive reads the
// date its own codenames' Releases give, where a lookup across every codename
// gave both archives the earlier one.
func TestAptOnePoolPathInTwoArchivesHasTwoDates(t *testing.T) {
	ctx := context.Background()
	db, err := Open(filepath.Join(t.TempDir(), "audit.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	const poolPath = "pool/main/c/curl/curl_8.5.0-2_amd64.deb"
	base := time.Date(2026, 11, 1, 6, 0, 0, 0, time.UTC)
	dates := map[string]time.Time{"noble": base.Add(48 * time.Hour), "trixie": base.Add(96 * time.Hour)}
	archives := map[string]string{"noble": "ubuntu", "trixie": "debian"}
	sources := map[string]string{"noble": "8.5.0-2", "trixie": "8.5.0-2"}
	for codename, when := range dates {
		sum := codename + "-index"
		if err := db.RecordAptRelease(ctx, codename, base, nil); err != nil {
			t.Fatal(err)
		}
		if err := db.RecordAptRelease(ctx, codename, when, []AptReleaseIndex{{Path: "main/binary-amd64/Packages.gz", Index: "main/binary-amd64", SHA256: sum}}); err != nil {
			t.Fatal(err)
		}
		entries := []AptIndexEntry{{Filename: poolPath, Source: "curl", Version: sources[codename]}}
		if err := db.RecordAptIndexMembers(ctx, archives[codename], codename, sum, entries); err != nil {
			t.Fatal(err)
		}
	}
	for codename, when := range dates {
		e, ok, err := db.GetAptPoolPath(ctx, archives[codename], poolPath)
		if err != nil || !ok || e.Version != sources[codename] {
			t.Errorf("archive %s's %s = %+v ok=%v err=%v; want source version %s", archives[codename], poolPath, e, ok, err, sources[codename])
			continue
		}
		d, ok, err := db.GetAptVersionDate(ctx, []string{codename}, e.Source, e.Version)
		if err != nil || !ok || d.DatedBy != AptDatedByRelease || !d.PublishedAt.Equal(when) || d.Codename != codename {
			t.Errorf("archive %s dates curl %s = %+v ok=%v err=%v; want %s from %s", archives[codename], e.Version, d, ok, err, when, codename)
		}
	}
	if _, ok, _ := db.GetAptVersionDate(ctx, nil, "curl", "8.5.0-2"); ok {
		t.Error("an archive with no codenames read a date")
	}
}

// aptManyEntries is a Packages file of n paragraphs, two binaries for each
// source version, as a large archive index lists them.
func aptManyEntries(n int) []AptIndexEntry {
	out := make([]AptIndexEntry, n)
	for i := range out {
		src := fmt.Sprintf("src%05d", i/2)
		out[i] = AptIndexEntry{Filename: fmt.Sprintf("pool/main/s/%s/bin%05d_1.0-1_amd64.deb", src, i), Source: src, Version: "1.0-1"}
	}
	return out
}

// Every audit row bodega writes waits for the one write connection, so
// recording a large Packages file must leave it to them between chunks. In one
// transaction a row written beside the record waited for all of it, and in
// production that wait outlasted the audit queue's deadline and lost the row.
// The bound is a share of the record's own time rather than a fixed deadline,
// because a commit's fsync costs from 1 ms to 60 ms by disk.
func TestAptIndexRecordLeavesTheWriteConnectionToOthers(t *testing.T) {
	ctx := context.Background()
	db, err := Open(filepath.Join(t.TempDir(), "audit.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	done := make(chan error, 1)
	began := time.Now()
	go func() { done <- db.RecordAptIndexMembers(ctx, "", "noble", "aaa", aptManyEntries(20000)) }()
	var longest time.Duration
	for wrote := 0; ; wrote++ {
		select {
		case err := <-done:
			took := time.Since(began)
			if err != nil {
				t.Fatal(err)
			}
			if wrote < 2 {
				t.Fatalf("only %d audit writes ran beside the %s record", wrote, took)
			}
			if longest > took/10 {
				t.Errorf("an audit write beside the index record took %s of the record's %s; want under a tenth", longest, took)
			}
			if ok, err := db.AptIndexObserved(ctx, "noble", "aaa"); err != nil || !ok {
				t.Fatalf("index observed = %v err=%v; want recorded", ok, err)
			}
			return
		default:
		}
		start := time.Now()
		if _, err := db.RecordBatch(ctx, []Event{{EventType: EventCache, Status: CacheHit, PkgName: fmt.Sprint("m", wrote)}}); err != nil {
			t.Fatal(err)
		}
		longest = max(longest, time.Since(start))
	}
}

// A record cut short leaves the index unread, so the gate reads it again,
// and that read finishes the record and dates every version.
func TestAptIndexRecordCutShortCountsAsUnread(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "audit.db")
	db, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	base := time.Date(2026, 11, 1, 6, 0, 0, 0, time.UTC)
	release := func(sum string) []AptReleaseIndex {
		return []AptReleaseIndex{{Path: "main/binary-amd64/Packages.gz", Index: "main/binary-amd64", SHA256: sum}}
	}
	if err := db.RecordAptRelease(ctx, "noble", base, release("aaa")); err != nil {
		t.Fatal(err)
	}
	entries := aptManyEntries(1200)
	raw, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	last := entries[len(entries)-1]
	if last.Filename != "pool/main/s/src00599/bin01199_1.0-1_amd64.deb" {
		t.Fatalf("the trigger below names the last paragraph, now %s", last.Filename)
	}
	if _, err := raw.Exec(`CREATE TRIGGER cut_short BEFORE INSERT ON apt_pool_paths
		WHEN NEW.pool_path = 'pool/main/s/src00599/bin01199_1.0-1_amd64.deb'
		BEGIN SELECT RAISE(FAIL, 'cut short'); END`); err != nil {
		t.Fatal(err)
	}
	if err := db.RecordAptIndexMembers(ctx, "", "noble", "aaa", entries); err == nil {
		t.Fatal("record with a failing write succeeded")
	}
	if _, ok, err := db.GetAptVersionDate(ctx, []string{"noble"}, entries[0].Source, entries[0].Version); err != nil || !ok {
		t.Fatalf("setup: the first chunk is not committed (ok=%v err=%v), so nothing was cut short", ok, err)
	}
	if ok, err := db.AptIndexObserved(ctx, "noble", "aaa"); err != nil || ok {
		t.Errorf("index cut short observed = %v err=%v; want unread", ok, err)
	}
	if ok, err := db.CopyAptIndexMembers(ctx, "noble", "aaa", "aaa-xz"); err != nil || ok {
		t.Errorf("copy from an index cut short = %v err=%v; want refused", ok, err)
	}
	if err := db.RecordAptRelease(ctx, "noble", base.Add(24*time.Hour), release("bbb")); err != nil {
		t.Fatal(err)
	}
	if err := db.RecordAptIndexMembers(ctx, "", "noble", "bbb", entries[:2]); err != nil {
		t.Fatal(err)
	}
	if got, err := db.PendingAptIndexes(ctx, "noble", nil); err != nil || len(got) != 1 || got[0].SHA256 != "aaa" {
		t.Errorf("pending after a later index was read = %+v err=%v; want the baseline index cut short", got, err)
	}

	if _, err := raw.Exec(`DROP TRIGGER cut_short`); err != nil {
		t.Fatal(err)
	}
	if err := db.RecordAptIndexMembers(ctx, "", "noble", "aaa", entries); err != nil {
		t.Fatal(err)
	}
	if ok, err := db.AptIndexObserved(ctx, "noble", "aaa"); err != nil || !ok {
		t.Errorf("index observed after the second read = %v err=%v; want recorded", ok, err)
	}
	for _, e := range []AptIndexEntry{entries[0], last} {
		if d, ok, err := db.GetAptVersionDate(ctx, []string{"noble"}, e.Source, e.Version); err != nil || !ok || d.DatedBy != AptDatedByPredates {
			t.Errorf("%s %s = %+v ok=%v err=%v; want predates", e.Source, e.Version, d, ok, err)
		}
	}
	if got, err := db.PendingAptIndexes(ctx, "noble", nil); err != nil || len(got) != 0 {
		t.Errorf("pending after the second read = %+v err=%v; want none", got, err)
	}
}

// A codename's first Release cut short, then a newer one: the versions the
// archive already held must still read as predating bodega.
func TestAptReleaseCutShortKeepsNoBaseline(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "audit.db")
	db, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	raw, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	release := func(sum string) []AptReleaseIndex {
		return []AptReleaseIndex{{Path: "main/binary-amd64/Packages.gz", Index: "main/binary-amd64", SHA256: sum}}
	}
	if _, err := raw.Exec(`CREATE TRIGGER cut_short BEFORE INSERT ON apt_release_indexes
		BEGIN SELECT RAISE(FAIL, 'cut short'); END`); err != nil {
		t.Fatal(err)
	}
	base := time.Date(2026, 11, 1, 6, 0, 0, 0, time.UTC)
	if err := db.RecordAptRelease(ctx, "noble", base, release("aaa")); err == nil {
		t.Fatal("record with a failing write succeeded")
	}
	if _, err := raw.Exec(`DROP TRIGGER cut_short`); err != nil {
		t.Fatal(err)
	}
	if err := db.RecordAptRelease(ctx, "noble", base.Add(6*time.Hour), release("bbb")); err != nil {
		t.Fatal(err)
	}
	if err := db.RecordAptIndexMembers(ctx, "", "noble", "bbb", aptManyEntries(2)); err != nil {
		t.Fatal(err)
	}
	d, ok, err := db.GetAptVersionDate(ctx, []string{"noble"}, "src00000", "1.0-1")
	if err != nil || !ok || d.DatedBy != AptDatedByPredates {
		t.Errorf("dated %+v ok=%v err=%v; want predates", d, ok, err)
	}
}
