package audit

import (
	"context"
	"database/sql"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// statsSeedRow is one events row with the timestamp the test chooses, which
// Record cannot set.
type statsSeedRow struct {
	at         time.Time
	eventType  EventType
	pkgType    string
	pkgName    string
	objectKey  string
	identity   string
	clientIP   string
	status     string
	bytes      *int64
	servedFrom string
}

func n64(v int64) *int64 { return &v }

var statsNow = time.Date(2026, 12, 11, 12, 30, 0, 0, time.UTC)

const statsAptKey = "packages/apt/pool/main/h/hello/hello_2.10-3_amd64.deb"

// statsRows covers a miss then a hit, an index read, a catalog pull, a row
// whose bytes predate the column, an unbound address, both refusal kinds, a
// cache row that is not a refusal, and the window edges: since is in, a
// millisecond before it is out, and a millisecond after now is out.
func statsRows() []statsSeedRow {
	since := statsNow.Add(-24 * time.Hour)
	return []statsSeedRow{
		{at: statsNow.Add(-time.Hour), eventType: EventServeFetch, pkgType: "apt", pkgName: "pool/main/h/hello/hello_2.10-3_amd64.deb", objectKey: statsAptKey, identity: "web-01", clientIP: "10.0.0.1", bytes: n64(1000), servedFrom: ServedCacheMiss},
		{at: statsNow.Add(-30 * time.Minute), eventType: EventServeFetch, pkgType: "apt", pkgName: "pool/main/h/hello/hello_2.10-3_amd64.deb", objectKey: statsAptKey, identity: "web-01", clientIP: "10.0.0.1", bytes: n64(1000), servedFrom: ServedCacheHit},
		{at: statsNow.Add(-45 * time.Minute), eventType: EventServeFetch, pkgType: "apt", pkgName: "dists/noble/InRelease", identity: "web-01", clientIP: "10.0.0.1", bytes: n64(200)},
		{at: statsNow.Add(-2 * time.Hour), eventType: EventServeFetch, pkgType: "pypi", pkgName: "requests", objectKey: "pypi/wheels/requests-2.32.3-py3-none-any.whl", clientIP: "10.0.0.5", bytes: n64(500)},
		{at: statsNow.Add(-3 * time.Hour), eventType: EventServeFetch, pkgType: "pypi", pkgName: "requests", objectKey: "pypi/wheels/requests-2.32.3-py3-none-any.whl", clientIP: "10.0.0.6"},
		{at: statsNow.Add(-time.Hour), eventType: EventDenied, pkgType: "apt", identity: "web-02", clientIP: "10.0.0.2", status: DenialDenyList},
		{at: statsNow.Add(-time.Hour), eventType: EventCache, pkgType: "npm", pkgName: "evil", status: CachePolicyViolation},
		{at: statsNow.Add(-time.Hour), eventType: EventCache, pkgType: "apt", pkgName: "hello", status: CacheHit},
		{at: since, eventType: EventServeFetch, pkgType: "npm", pkgName: "left-pad", objectKey: "npm/left-pad/-/left-pad-1.3.0.tgz", identity: "db-01", clientIP: "10.0.0.3", bytes: n64(7)},
		{at: since.Add(-time.Millisecond), eventType: EventServeFetch, pkgType: "npm", pkgName: "left-pad", objectKey: "npm/left-pad/-/left-pad-1.3.0.tgz", identity: "db-01", clientIP: "10.0.0.3", bytes: n64(9999)},
		{at: statsNow.Add(time.Millisecond), eventType: EventServeFetch, pkgType: "npm", pkgName: "left-pad", objectKey: "npm/left-pad/-/left-pad-1.3.0.tgz", identity: "db-01", clientIP: "10.0.0.3", bytes: n64(9999)},
	}
}

// statsStore is a queryable sink plus a way to write rows at chosen times.
type statsStore struct {
	reader EventReader
	insert func(t *testing.T, r statsSeedRow)
}

func sqliteStatsStore(t *testing.T) statsStore {
	t.Helper()
	db, err := Open(filepath.Join(t.TempDir(), "audit.db"))
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	s := db.sink.(*sqliteSink)
	return statsStore{reader: s, insert: func(t *testing.T, r statsSeedRow) {
		t.Helper()
		if _, err := s.writer().Exec(`INSERT INTO events (timestamp, event_type, pkg_type, pkg_name, object_key, identity, client_ip, status, bytes, served_from)
			VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`, r.at.UTC().Format(sqliteEventTime), string(r.eventType), r.pkgType, r.pkgName,
			nullIfEmpty(r.objectKey), r.identity, r.clientIP, r.status, nullInt64(r.bytes), nullIfEmpty(r.servedFrom)); err != nil {
			t.Fatalf("seed: %v", err)
		}
	}}
}

func postgresStatsStore(t *testing.T) statsStore {
	t.Helper()
	dsn := os.Getenv("BODEGA_TEST_POSTGRES_DSN")
	if dsn == "" {
		t.Skip("set BODEGA_TEST_POSTGRES_DSN to run the postgres sink against a live server")
	}
	sink, err := newPostgresSink(dsn)
	if err != nil {
		t.Fatalf("newPostgresSink: %v", err)
	}
	t.Cleanup(func() { _ = sink.Close() })
	pg := sink.(*postgresSink)
	if _, err := pg.db.Exec("DELETE FROM events"); err != nil {
		t.Fatal(err)
	}
	return statsStore{reader: pg, insert: func(t *testing.T, r statsSeedRow) {
		t.Helper()
		if _, err := pg.db.Exec(`INSERT INTO events (timestamp, event_type, pkg_type, pkg_name, object_key, identity, client_ip, status, bytes, served_from)
			VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)`, r.at.UTC(), string(r.eventType), r.pkgType, r.pkgName,
			nullIfEmpty(r.objectKey), r.identity, r.clientIP, r.status, nullInt64(r.bytes), nullIfEmpty(r.servedFrom)); err != nil {
			t.Fatalf("seed: %v", err)
		}
	}}
}

func TestServeStatsBothSinks(t *testing.T) {
	for name, mk := range map[string]func(*testing.T) statsStore{"sqlite": sqliteStatsStore, "postgres": postgresStatsStore} {
		t.Run(name, func(t *testing.T) {
			st := mk(t)
			for _, r := range statsRows() {
				st.insert(t, r)
			}
			ctx := context.Background()
			w, err := ParseStatsWindow("24h", statsNow)
			if err != nil {
				t.Fatal(err)
			}
			got, err := st.reader.QueryServeStats(ctx, w)
			if err != nil {
				t.Fatalf("QueryServeStats: %v", err)
			}
			want := ServeCounts{Pulls: 5, IndexReads: 1, CacheHits: 1, CacheMisses: 1, BytesServed: 2707, BytesFromCache: 1000,
				BytesUnrecorded: 1, Refusals: 2, Identities: 2, UnboundClients: 2}
			if got.Totals != want {
				t.Errorf("totals = %+v\nwant     %+v", got.Totals, want)
			}
			byType := map[string]ServeCounts{}
			for _, tc := range got.ByType {
				byType[tc.Type] = tc.ServeCounts
			}
			wantByType := map[string]ServeCounts{
				"apt":  {Pulls: 2, IndexReads: 1, CacheHits: 1, CacheMisses: 1, BytesServed: 2200, BytesFromCache: 1000, Refusals: 1, Identities: 1},
				"npm":  {Pulls: 1, BytesServed: 7, Refusals: 1, Identities: 1},
				"pypi": {Pulls: 2, BytesServed: 500, BytesUnrecorded: 1, UnboundClients: 2},
			}
			for typ, w := range wantByType {
				if byType[typ] != w {
					t.Errorf("by_type[%s] = %+v\nwant          %+v", typ, byType[typ], w)
				}
			}
			if len(got.ByType) != len(wantByType) {
				t.Errorf("by_type has %d types, want %d: %+v", len(got.ByType), len(wantByType), got.ByType)
			}

			if len(got.Series) != 25 {
				t.Fatalf("24h series has %d points, want 25 hourly buckets", len(got.Series))
			}
			points := map[time.Time]SeriesPoint{}
			for _, p := range got.Series {
				points[p.Start] = p
			}
			hour := func(h int) time.Time { return time.Date(2026, 12, 11, h, 0, 0, 0, time.UTC) }
			for at, want := range map[time.Time]SeriesPoint{
				time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC): {Pulls: 1, Bytes: 7},
				hour(9):  {Pulls: 1, Bytes: 0},
				hour(10): {Pulls: 1, Bytes: 500},
				hour(11): {Pulls: 1, Bytes: 1200},
				hour(12): {Pulls: 1, Bytes: 1000},
				hour(3):  {},
			} {
				want.Start = at
				if points[at] != want {
					t.Errorf("series at %s = %+v, want %+v", at, points[at], want)
				}
			}

			// The 7d window reaches the row a millisecond before the 24h edge.
			w7, _ := ParseStatsWindow("7d", statsNow)
			wide, err := st.reader.QueryServeStats(ctx, w7)
			if err != nil {
				t.Fatal(err)
			}
			if wide.Totals.Pulls != 6 || wide.Totals.BytesServed != 2707+9999 {
				t.Errorf("7d totals = %+v, want the row before the 24h edge counted and the one after now not", wide.Totals)
			}
			if len(wide.Series) != 8 {
				t.Errorf("7d series has %d daily points, want 8", len(wide.Series))
			}
		})
	}
}

func TestServeHostsBothSinks(t *testing.T) {
	for name, mk := range map[string]func(*testing.T) statsStore{"sqlite": sqliteStatsStore, "postgres": postgresStatsStore} {
		t.Run(name, func(t *testing.T) {
			st := mk(t)
			for _, r := range statsRows() {
				st.insert(t, r)
			}
			ctx := context.Background()
			w, _ := ParseStatsWindow("24h", statsNow)
			hosts, err := st.reader.QueryServeHosts(ctx, w, HostFilter{})
			if err != nil {
				t.Fatalf("QueryServeHosts: %v", err)
			}
			type row struct {
				id, ip       string
				pulls, bytes int64
			}
			var got []row
			for _, h := range hosts {
				got = append(got, row{h.Identity, h.ClientIP, h.Pulls, h.Bytes})
			}
			want := []row{{"web-01", "", 2, 2200}, {"", "10.0.0.5", 1, 500}, {"", "10.0.0.6", 1, 0}, {"db-01", "", 1, 7}}
			if len(got) != len(want) {
				t.Fatalf("hosts = %+v, want %+v", got, want)
			}
			for i := range want {
				if got[i] != want[i] {
					t.Errorf("host %d = %+v, want %+v", i, got[i], want[i])
				}
			}
			if !hosts[0].LastSeen.Equal(statsNow.Add(-30*time.Minute)) || len(hosts[0].ByType) != 1 || hosts[0].ByType[0].Type != "apt" {
				t.Errorf("web-01 = %+v, want last seen at the hit and one apt row", hosts[0])
			}

			for _, tc := range []struct {
				name string
				f    HostFilter
				want []string
			}{
				{"identity", HostFilter{Identity: "web-01"}, []string{"web-01"}},
				{"unbound address", HostFilter{ClientIP: "10.0.0.5"}, []string{"10.0.0.5"}},
				{"apt package by key", HostFilter{PkgType: "apt", PkgName: "hello"}, []string{"web-01"}},
				{"pypi package by name", HostFilter{PkgType: "pypi", PkgName: "requests"}, []string{"10.0.0.5", "10.0.0.6"}},
				{"package nobody pulled", HostFilter{PkgType: "apt", PkgName: "curl"}, nil},
			} {
				hs, err := st.reader.QueryServeHosts(ctx, w, tc.f)
				if err != nil {
					t.Fatalf("%s: %v", tc.name, err)
				}
				var names []string
				for _, h := range hs {
					names = append(names, h.Identity+h.ClientIP)
				}
				if len(names) != len(tc.want) {
					t.Errorf("%s: hosts %v, want %v", tc.name, names, tc.want)
					continue
				}
				for i := range names {
					if names[i] != tc.want[i] {
						t.Errorf("%s: hosts %v, want %v", tc.name, names, tc.want)
					}
				}
			}
		})
	}
}

// statsDBStore is a whole store over either sink, so DB.ServeHosts reads
// bindings and inventory from the local handle and events from the sink.
func statsDBStore(t *testing.T, sink string) (*DB, func(t *testing.T, r statsSeedRow)) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "audit.db")
	var st statsStore
	var db *DB
	var err error
	switch sink {
	case "sqlite":
		db, err = Open(path)
		if err != nil {
			t.Fatalf("Open: %v", err)
		}
		t.Cleanup(func() { _ = db.Close() })
		s := db.sink.(*sqliteSink)
		st = statsStore{insert: func(t *testing.T, r statsSeedRow) {
			t.Helper()
			if _, err := s.writer().Exec(`INSERT INTO events (timestamp, event_type, pkg_type, pkg_name, object_key, identity, client_ip, status, bytes, served_from)
				VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`, r.at.UTC().Format(sqliteEventTime), string(r.eventType), r.pkgType, r.pkgName,
				nullIfEmpty(r.objectKey), r.identity, r.clientIP, r.status, nullInt64(r.bytes), nullIfEmpty(r.servedFrom)); err != nil {
				t.Fatalf("seed: %v", err)
			}
		}}
	default:
		dsn := os.Getenv("BODEGA_TEST_POSTGRES_DSN")
		if dsn == "" {
			t.Skip("set BODEGA_TEST_POSTGRES_DSN to run the postgres sink against a live server")
		}
		db, err = OpenWithSink(path, SinkConfig{Kind: SinkPostgres, DSN: dsn})
		if err != nil {
			t.Fatalf("OpenWithSink: %v", err)
		}
		t.Cleanup(func() { _ = db.Close() })
		pg := db.sink.(*postgresSink)
		if _, err := pg.db.Exec("DELETE FROM events"); err != nil {
			t.Fatal(err)
		}
		st = statsStore{insert: func(t *testing.T, r statsSeedRow) {
			t.Helper()
			if _, err := pg.db.Exec(`INSERT INTO events (timestamp, event_type, pkg_type, pkg_name, object_key, identity, client_ip, status, bytes, served_from)
				VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)`, r.at.UTC(), string(r.eventType), r.pkgType, r.pkgName,
				nullIfEmpty(r.objectKey), r.identity, r.clientIP, r.status, nullInt64(r.bytes), nullIfEmpty(r.servedFrom)); err != nil {
				t.Fatalf("seed: %v", err)
			}
		}}
	}
	return db, st.insert
}

// Hosts that never fetched, or stopped before the window, are listed from the
// bindings and the inventory mappings, ahead of the hosts that fetched (#450).
func TestServeHostsListsIdleIdentitiesBothSinks(t *testing.T) {
	for _, sink := range []string{"sqlite", "postgres"} {
		t.Run(sink, func(t *testing.T) {
			db, insert := statsDBStore(t, sink)
			ctx := context.Background()
			for _, r := range statsRows() {
				insert(t, r)
			}
			w, _ := ParseStatsWindow("24h", statsNow)
			quietAt := w.Since.Add(-48 * time.Hour)
			insert(t, statsSeedRow{at: quietAt, eventType: EventServeFetch, pkgType: "apt", pkgName: "dists/noble/InRelease", identity: "gone-quiet", clientIP: "10.9.0.4"})
			insert(t, statsSeedRow{at: quietAt.Add(-time.Hour), eventType: EventServeFetch, pkgType: "apt", pkgName: "dists/noble/InRelease", identity: "gone-quiet", clientIP: "10.9.0.4"})
			insert(t, statsSeedRow{at: quietAt, eventType: EventServeFetch, pkgType: "pypi", pkgName: "requests", objectKey: "pypi/wheels/requests-2.32.3-py3-none-any.whl", clientIP: "10.0.0.77"})
			for _, b := range []IdentityBinding{
				{Kind: BindToken, Key: "tok-never", Identity: "idle-never"},
				{Kind: BindCIDR, Key: "10.9.0.0/24", Identity: "gone-quiet"},
				{Kind: BindToken, Key: "tok-web", Identity: "web-01"},
			} {
				if _, err := db.AddIdentityBinding(ctx, b); err != nil {
					t.Fatalf("AddIdentityBinding %+v: %v", b, err)
				}
			}
			for _, m := range [][2]string{{"x-inv", "inv-only"}, {"x-quiet", "gone-quiet"}} {
				if _, err := db.BindInventoryHost(ctx, "fleet", m[0], m[1]); err != nil {
					t.Fatalf("BindInventoryHost %v: %v", m, err)
				}
			}

			hosts, err := db.ServeHosts(ctx, w, HostFilter{})
			if err != nil {
				t.Fatalf("ServeHosts: %v", err)
			}
			var names []string
			for _, h := range hosts {
				names = append(names, h.Identity+h.ClientIP)
			}
			want := []string{"idle-never", "inv-only", "gone-quiet", "web-01", "10.0.0.5", "10.0.0.6", "db-01"}
			if strings.Join(names, ",") != strings.Join(want, ",") {
				t.Fatalf("hosts = %v, want %v", names, want)
			}
			for _, h := range hosts[:3] {
				if h.Pulls != 0 || h.Bytes != 0 || h.ByType == nil || len(h.ByType) != 0 {
					t.Errorf("%s = %+v, want pulls 0, bytes 0 and an empty by_type", h.Identity, h)
				}
			}
			if !hosts[0].LastSeen.IsZero() || !hosts[1].LastSeen.IsZero() {
				t.Errorf("never-fetched last seen = %v, %v, want zero", hosts[0].LastSeen, hosts[1].LastSeen)
			}
			if !hosts[2].LastSeen.Equal(quietAt) {
				t.Errorf("gone-quiet last seen = %v, want its latest row at %v", hosts[2].LastSeen, quietAt)
			}

			for _, tc := range []struct {
				name string
				f    HostFilter
				want []string
			}{
				{"idle identity", HostFilter{Identity: "gone-quiet"}, []string{"gone-quiet"}},
				{"never-fetched identity", HostFilter{Identity: "idle-never"}, []string{"idle-never"}},
				{"active identity", HostFilter{Identity: "web-01"}, []string{"web-01"}},
				{"client", HostFilter{ClientIP: "10.0.0.5"}, []string{"10.0.0.5"}},
				{"old unbound client", HostFilter{ClientIP: "10.0.0.77"}, nil},
				{"package type", HostFilter{PkgType: "npm"}, []string{"db-01"}},
				{"package", HostFilter{PkgType: "apt", PkgName: "hello"}, []string{"web-01"}},
			} {
				hs, err := db.ServeHosts(ctx, w, tc.f)
				if err != nil {
					t.Fatalf("%s: %v", tc.name, err)
				}
				var got []string
				for _, h := range hs {
					got = append(got, h.Identity+h.ClientIP)
				}
				if strings.Join(got, ",") != strings.Join(tc.want, ",") {
					t.Errorf("%s: hosts %v, want %v", tc.name, got, tc.want)
				}
			}
		})
	}
}

func TestSortHostsPutsIdleFirst(t *testing.T) {
	since := statsNow.Add(-24 * time.Hour)
	hs := []HostStats{
		{Identity: "busy", Pulls: 9, LastSeen: statsNow},
		{ClientIP: "10.0.0.9", Pulls: 1, LastSeen: statsNow},
		{Identity: "b-quiet", LastSeen: since.Add(-time.Hour)},
		{Identity: "z-never"},
		{Identity: "a-quiet", LastSeen: since.Add(-time.Minute)},
		{Identity: "a-never"},
		{Identity: "edge", Pulls: 1, LastSeen: since},
	}
	sortHosts(hs, since)
	var got []string
	for _, h := range hs {
		got = append(got, h.Identity+h.ClientIP)
	}
	want := "a-never,z-never,a-quiet,b-quiet,busy,10.0.0.9,edge"
	if strings.Join(got, ",") != want {
		t.Errorf("order = %v, want %s", got, want)
	}
}

func TestServeStatsRefusedByWriteOnlySink(t *testing.T) {
	db, err := OpenWithSink(filepath.Join(t.TempDir(), "audit.db"), SinkConfig{Kind: SinkJSONL, DSN: filepath.Join(t.TempDir(), "events.jsonl")})
	if err != nil {
		t.Fatalf("OpenWithSink: %v", err)
	}
	defer db.Close()
	w, _ := ParseStatsWindow("", statsNow)
	if _, err := db.ServeStats(context.Background(), w); !IsUnqueryable(err) {
		t.Errorf("ServeStats under jsonl = %v, want UnqueryableSinkError", err)
	}
	if _, err := db.ServeHosts(context.Background(), w, HostFilter{}); !IsUnqueryable(err) {
		t.Errorf("ServeHosts under jsonl = %v, want UnqueryableSinkError", err)
	}
	if _, err := ParseStatsWindow("1y", statsNow); err == nil {
		t.Error("an unknown window parsed")
	}
}

const serveBytesVersion = 47

// A serve_fetch written before the columns existed reads back with unknown
// bytes, never 0, and one written after carries what Record was given.
func TestServeBytesMigrationLeavesOldRowsUnknown(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.db")
	raw, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	m := migrator(t, raw)
	if err := m.Migrate(serveBytesVersion - 1); err != nil {
		t.Fatalf("migrate to %d: %v", serveBytesVersion-1, err)
	}
	if _, err := raw.Exec(`INSERT INTO events (event_type, pkg_type, pkg_name, object_key) VALUES ('serve_fetch', 'apt', 'old', 'k')`); err != nil {
		t.Fatal(err)
	}
	_ = raw.Close()

	db, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	ctx := context.Background()
	if err := db.Record(ctx, Event{EventType: EventServeFetch, PkgType: "apt", PkgName: "new", ObjectKey: "k2", Bytes: n64(42), ServedFrom: ServedCacheHit}); err != nil {
		t.Fatal(err)
	}
	evs, err := db.Query(ctx, Filter{EventType: EventServeFetch})
	if err != nil {
		t.Fatal(err)
	}
	byName := map[string]StoredEvent{}
	for _, e := range evs {
		byName[e.PkgName] = e
	}
	if b := byName["old"].Bytes; b != nil {
		t.Errorf("pre-migration row reads bytes %d, want NULL", *b)
	}
	if b := byName["new"].Bytes; b == nil || *b != 42 || byName["new"].ServedFrom != ServedCacheHit {
		t.Errorf("new row = %+v, want 42 bytes from cache_hit", byName["new"])
	}
}

// An apt index carries no object, so a host that read one is found by the
// index's recorded name and counted as a read, never a pull; another type's
// metadata read under a package's name still lists no host.
func TestServeHostsFindsAptIndexReaders(t *testing.T) {
	for name, mk := range map[string]func(*testing.T) statsStore{"sqlite": sqliteStatsStore, "postgres": postgresStatsStore} {
		t.Run(name, func(t *testing.T) {
			st := mk(t)
			rows := append(statsRows(),
				statsSeedRow{at: statsNow.Add(-time.Hour), eventType: EventServeFetch, pkgType: "apt", pkgName: "noble/main/binary-amd64/Packages", identity: "web-01", clientIP: "10.0.0.1", bytes: n64(300)},
				statsSeedRow{at: statsNow.Add(-time.Hour), eventType: EventServeFetch, pkgType: "pypi", pkgName: "requests", clientIP: "10.0.0.9", bytes: n64(40)},
			)
			for _, r := range rows {
				st.insert(t, r)
			}
			ctx := context.Background()
			w, _ := ParseStatsWindow("24h", statsNow)
			hs, err := st.reader.QueryServeHosts(ctx, w, HostFilter{PkgType: "apt", PkgName: "noble/main/binary-amd64/Packages"})
			if err != nil {
				t.Fatal(err)
			}
			if len(hs) != 1 || hs[0].Identity != "web-01" || hs[0].Pulls != 0 || hs[0].IndexReads != 1 || hs[0].Bytes != 300 {
				t.Errorf("index readers = %+v, want web-01 with one read, no pulls, 300 bytes", hs)
			}
			hs, err = st.reader.QueryServeHosts(ctx, w, HostFilter{PkgType: "pypi", PkgName: "requests"})
			if err != nil {
				t.Fatal(err)
			}
			if len(hs) != 2 || hs[0].ClientIP != "10.0.0.5" || hs[1].ClientIP != "10.0.0.6" {
				t.Errorf("pypi requests = %+v, want only the two hosts that pulled a wheel", hs)
			}
			hs, err = st.reader.QueryServeHosts(ctx, w, HostFilter{PkgType: "apt", PkgName: "hello"})
			if err != nil {
				t.Fatal(err)
			}
			if len(hs) != 1 || hs[0].Pulls != 2 || hs[0].IndexReads != 0 {
				t.Errorf("apt hello = %+v, want web-01 with two pulls and no index reads", hs)
			}
			all, err := st.reader.QueryServeHosts(ctx, w, HostFilter{})
			if err != nil {
				t.Fatal(err)
			}
			for _, h := range all {
				if h.IndexReads != 0 {
					t.Errorf("unfiltered host %+v reports index reads", h)
				}
			}
		})
	}
}

func TestQueryEventsKindBothSinks(t *testing.T) {
	for name, mk := range map[string]func(*testing.T) statsStore{"sqlite": sqliteStatsStore, "postgres": postgresStatsStore} {
		t.Run(name, func(t *testing.T) {
			st := mk(t)
			// Newest first: three index reads after the package, the way an
			// apt update after an install leaves them.
			for i, n := range []string{"dists/noble/InRelease", "dists/noble/main/binary-amd64/Packages", "dists/noble/main/i18n/Translation-en"} {
				st.insert(t, statsSeedRow{at: statsNow.Add(time.Duration(-i) * time.Minute), eventType: EventServeFetch, pkgType: "apt", pkgName: n, identity: "web-01"})
			}
			st.insert(t, statsSeedRow{at: statsNow.Add(-time.Hour), eventType: EventServeFetch, pkgType: "apt", pkgName: "hello", objectKey: statsAptKey, identity: "web-01"})
			st.insert(t, statsSeedRow{at: statsNow.Add(-2 * time.Hour), eventType: EventServeFetch, pkgType: "npm", pkgName: "left-pad", objectKey: "npm/left-pad/-/left-pad-1.3.0.tgz", identity: "web-01"})
			// Not a serve_fetch, so not an index read even with no key.
			st.insert(t, statsSeedRow{at: statsNow, eventType: EventDenied, pkgType: "apt", identity: "web-01", status: DenialDenyList})
			ctx := context.Background()

			names := func(f Filter) []string {
				t.Helper()
				got, err := st.reader.QueryEvents(ctx, f)
				if err != nil {
					t.Fatalf("QueryEvents(%+v): %v", f, err)
				}
				var out []string
				for _, e := range got {
					out = append(out, e.PkgName)
				}
				return out
			}
			eq := func(what string, got, want []string) {
				t.Helper()
				if strings.Join(got, ",") != strings.Join(want, ",") {
					t.Errorf("%s = %v, want %v", what, got, want)
				}
			}
			eq("package, limit 1", names(Filter{Identity: "web-01", Kind: FetchKindPackage, Limit: 1}), []string{"hello"})
			eq("package", names(Filter{Identity: "web-01", Kind: FetchKindPackage}), []string{"hello", "left-pad"})
			eq("index, limit 2", names(Filter{Identity: "web-01", Kind: FetchKindIndex, Limit: 2}),
				[]string{"dists/noble/InRelease", "dists/noble/main/binary-amd64/Packages"})
			eq("index", names(Filter{Identity: "web-01", Kind: FetchKindIndex}),
				[]string{"dists/noble/InRelease", "dists/noble/main/binary-amd64/Packages", "dists/noble/main/i18n/Translation-en"})
			eq("all serve_fetch, limit 1", names(Filter{EventType: EventServeFetch, Identity: "web-01", Limit: 1}), []string{"dists/noble/InRelease"})

			_, err := st.reader.QueryEvents(ctx, Filter{Kind: "packages"})
			if err == nil || !strings.Contains(err.Error(), `"package"`) || !strings.Contains(err.Error(), `"index"`) {
				t.Errorf("unknown kind: err = %v, want a refusal naming package and index", err)
			}
		})
	}
}

func TestQueryFillsFetchKind(t *testing.T) {
	db, err := Open(filepath.Join(t.TempDir(), "audit.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	ctx := context.Background()
	for _, e := range []Event{
		{EventType: EventServeFetch, PkgType: "apt", PkgName: "dists/noble/InRelease"},
		{EventType: EventServeFetch, PkgType: "apt", PkgName: "hello", ObjectKey: statsAptKey},
		{EventType: EventCreate, PkgType: "apt", PkgName: "hello"},
	} {
		if err := db.Record(ctx, e); err != nil {
			t.Fatal(err)
		}
	}
	got, err := db.Query(ctx, Filter{})
	if err != nil {
		t.Fatal(err)
	}
	kinds := map[string]string{}
	for _, e := range got {
		kinds[string(e.EventType)+"/"+e.PkgName] = e.Kind
	}
	want := map[string]string{"serve_fetch/dists/noble/InRelease": FetchKindIndex, "serve_fetch/hello": FetchKindPackage, "create/hello": ""}
	for k, w := range want {
		if kinds[k] != w {
			t.Errorf("kind of %s = %q, want %q", k, kinds[k], w)
		}
	}
}
