package tui

import (
	"context"
	"path/filepath"
	"strings"
	"testing"
	"time"

	tea "github.com/charmbracelet/bubbletea"

	"github.com/ravinald/bodega/internal/audit"
	"github.com/ravinald/bodega/internal/config"
	"github.com/ravinald/bodega/internal/manifest"
	"github.com/ravinald/bodega/internal/stats"
	"github.com/ravinald/bodega/internal/storage"
)

func statsKey(t *testing.T, m appModel, msg tea.KeyMsg) appModel {
	t.Helper()
	next, _ := m.handleKey(msg)
	return next.(appModel)
}

func runeKey(r rune) tea.KeyMsg { return tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{r}} }

// u opens the traffic popup from the same aggregates `bodega stats` reads: w
// cycles the window, Enter opens the host under the cursor, / takes the web
// page's search terms, and Esc backs out one level, then closes.
func TestStatsPopupWindowsHostsSearchAndBack(t *testing.T) {
	ctx := context.Background()
	adb, err := audit.Open(filepath.Join(t.TempDir(), "audit.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = adb.Close() })
	debKey := manifest.AptKey("pool/main/h/hello/hello_2.10_amd64.deb")
	n := func(v int64) *int64 { return &v }
	for _, ev := range []audit.Event{
		{EventType: audit.EventServeFetch, PkgType: "apt", PkgName: "pool/main/h/hello/hello_2.10_amd64.deb", ObjectKey: debKey, Identity: "web-01", Bytes: n(2048), ServedFrom: audit.ServedCacheMiss},
		{EventType: audit.EventServeFetch, PkgType: "apt", PkgName: "pool/main/h/hello/hello_2.10_amd64.deb", ObjectKey: debKey, Identity: "web-01", Bytes: n(2048), ServedFrom: audit.ServedCacheHit},
		{EventType: audit.EventServeFetch, PkgType: "pypi", PkgName: "requests", ObjectKey: "pypi/wheels/requests-2.32.3-py3-none-any.whl", ClientIP: "10.0.0.5", Bytes: n(100)},
	} {
		if err := adb.Record(ctx, ev); err != nil {
			t.Fatal(err)
		}
	}
	mem := storage.NewMemory()
	if err := mem.Put(ctx, debKey, []byte("0123456789")); err != nil {
		t.Fatal(err)
	}

	m := newAppModel(&config.Config{}, nil, nil, storage.NewSingle(mem), adb)
	m = statsKey(t, m, runeKey('u'))
	if m.popup.kind != popupStats || m.popup.stats == nil {
		t.Fatalf("u opened popup kind %d", m.popup.kind)
	}
	view := m.popup.View(160, 50)
	for _, want := range []string{"Traffic, 24h", "Pulls 3", "Cache hit ratio 50%", "Active hosts 2 (1 unbound)", "apt", "4.0 KiB", "10 B", "web-01", "10.0.0.5 (unbound)"} {
		if !strings.Contains(view, want) {
			t.Errorf("overview lacks %q:\n%s", want, view)
		}
	}

	m = statsKey(t, m, runeKey('w'))
	if view := m.popup.View(160, 50); !strings.Contains(view, "Traffic, 7d") || !strings.Contains(view, "Pulls 3") {
		t.Errorf("w did not move to 7d:\n%s", view)
	}

	// web-01 pulled the most, so it is first under the cursor.
	m = statsKey(t, m, tea.KeyMsg{Type: tea.KeyEnter})
	view = m.popup.View(160, 50)
	for _, want := range []string{"Traffic, 7d: host web-01", "2 pulls, 4.0 KiB served", "Last 20 package fetches", "cache_hit", "cache_miss"} {
		if !strings.Contains(view, want) {
			t.Errorf("host view lacks %q:\n%s", want, view)
		}
	}
	m = statsKey(t, m, tea.KeyMsg{Type: tea.KeyEsc})
	if view := m.popup.View(160, 50); !strings.Contains(view, "Pulls 3") || strings.Contains(view, "host web-01") {
		t.Errorf("Esc on a host did not return to the overview:\n%s", view)
	}

	m = statsKey(t, m, runeKey('/'))
	for _, r := range "pkg:apt/hello" {
		m = statsKey(t, m, runeKey(r))
	}
	if view := m.popup.View(160, 50); !strings.Contains(view, "Search (host:{identity}  ip:{addr}  pkg:{type}/{name}): pkg:apt/hello_") {
		t.Errorf("search prompt not shown:\n%s", view)
	}
	m = statsKey(t, m, tea.KeyMsg{Type: tea.KeyEnter})
	view = m.popup.View(160, 50)
	if !strings.Contains(view, "hosts that pulled apt/hello") || !strings.Contains(view, "web-01") || strings.Contains(view, "10.0.0.5") {
		t.Errorf("pkg:apt/hello did not list exactly web-01:\n%s", view)
	}
	m = statsKey(t, m, tea.KeyMsg{Type: tea.KeyEsc})
	if !strings.Contains(m.popup.View(160, 50), "Pulls 3") {
		t.Error("Esc on the package view did not return to the overview")
	}
	m = statsKey(t, m, tea.KeyMsg{Type: tea.KeyEsc})
	if m.popup.kind != popupNone {
		t.Error("Esc on the overview did not close the popup")
	}
	if !strings.Contains(helpText, "\n  u ") || !strings.Contains(helpText, "Traffic") {
		t.Error("the help text does not list the u key")
	}
}

func TestReviewF135TUIShowsHeldTypesWithoutRecentTraffic(t *testing.T) {
	db, err := audit.Open(filepath.Join(t.TempDir(), "audit.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	mem := storage.NewMemory()
	if err := mem.Put(t.Context(), manifest.AptKey("pool/main/h/hello/hello_2.10_amd64.deb"), []byte("cached deb")); err != nil {
		t.Fatal(err)
	}
	m := newAppModel(&config.Config{}, nil, nil, storage.NewSingle(mem), db)
	m = statsKey(t, m, runeKey('u'))
	view := m.popup.View(160, 50)
	if !strings.Contains(view, "apt") || !strings.Contains(view, "10 B") {
		t.Fatalf("u hides a stored type with no traffic in this window:\n%s", view)
	}
}

// A host's fetch list shows package fetches first, so the index reads an apt
// update writes cannot push the package out of it, and f cycles it through
// index reads and every fetch, named in the help line (#522). Each row names
// its kind in the KIND column.
func TestStatsPopupHostFetchKind(t *testing.T) {
	ctx := context.Background()
	adb, err := audit.Open(filepath.Join(t.TempDir(), "audit.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = adb.Close() })
	debKey := manifest.AptKey("pool/main/h/hello/hello_2.10_amd64.deb")
	events := []audit.Event{{EventType: audit.EventServeFetch, PkgType: "apt", PkgName: "pool/main/h/hello/hello_2.10_amd64.deb", ObjectKey: debKey, Identity: "web-01"}}
	for range 5 {
		events = append(events, audit.Event{EventType: audit.EventServeFetch, PkgType: "apt", PkgName: "dists/noble/InRelease", Identity: "web-01"})
	}
	for _, ev := range events {
		if err := adb.Record(ctx, ev); err != nil {
			t.Fatal(err)
		}
	}
	m := newAppModel(&config.Config{}, nil, nil, storage.NewSingle(storage.NewMemory()), adb)
	m = statsKey(t, m, runeKey('u'))
	if strings.Contains(m.popup.View(160, 80), "[f]") {
		t.Error("the overview offers f, which only a host's view has")
	}
	m = statsKey(t, m, tea.KeyMsg{Type: tea.KeyEnter})

	fetchRows := func(view string) (pkg, idx int) {
		for _, line := range strings.Split(view, "\n") {
			f := strings.Fields(line)
			if len(f) < 5 || !strings.HasPrefix(f[1], "20") {
				continue
			}
			switch f[3] {
			case "package":
				pkg++
			case "index":
				idx++
			}
		}
		return pkg, idx
	}
	for _, tc := range []struct {
		heading  string
		pkg, idx int
	}{
		{"Last 20 package fetches", 1, 0},
		{"Last 20 index fetches", 0, 5},
		{"Last 20 fetches", 1, 5},
		{"Last 20 package fetches", 1, 0},
	} {
		view := m.popup.View(160, 80)
		if !strings.Contains(view, tc.heading+" ") || !strings.Contains(view, "KIND") ||
			!strings.Contains(view, "[f] packages/indexes/all") {
			t.Errorf("want %q with a KIND column and the f key in the help line:\n%s", tc.heading, view)
		}
		if pkg, idx := fetchRows(view); pkg != tc.pkg || idx != tc.idx {
			t.Errorf("%s: %d package rows and %d index rows, want %d and %d:\n%s", tc.heading, pkg, idx, tc.pkg, tc.idx, view)
		}
		m = statsKey(t, m, runeKey('f'))
	}
}

// The hosts list names a bound host that never fetched "never" and marks one
// whose fetches all predate the window, as `bodega stats` does (#450).
func TestStatsPopupLabelsIdleHosts(t *testing.T) {
	ctx := context.Background()
	adb, err := audit.Open(filepath.Join(t.TempDir(), "audit.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = adb.Close() })
	if err := adb.Record(ctx, audit.Event{EventType: audit.EventServeFetch, PkgType: "apt", PkgName: "dists/noble/InRelease", Identity: "web-01"}); err != nil {
		t.Fatal(err)
	}
	for _, b := range []audit.IdentityBinding{
		{Kind: audit.BindToken, Key: "tok-web", Identity: "web-01"},
		{Kind: audit.BindToken, Key: "tok-idle", Identity: "idle-01"},
	} {
		if _, err := adb.AddIdentityBinding(ctx, b); err != nil {
			t.Fatal(err)
		}
	}
	later := time.Now().Add(48 * time.Hour)
	prev := stats.Now
	stats.Now = func() time.Time { return later }
	t.Cleanup(func() { stats.Now = prev })

	m := newAppModel(&config.Config{}, nil, nil, storage.NewSingle(storage.NewMemory()), adb)
	m = statsKey(t, m, runeKey('u'))
	view := m.popup.View(160, 50)
	line := func(name string) string {
		for l := range strings.SplitSeq(view, "\n") {
			if strings.Contains(l, name) {
				return l
			}
		}
		return ""
	}
	if l := line("idle-01"); !strings.Contains(l, " never ") {
		t.Errorf("idle-01 row = %q, want LAST SEEN never:\n%s", l, view)
	}
	if l := line("web-01"); !strings.Contains(l, "(before window)") {
		t.Errorf("web-01 row = %q, want its date before the window:\n%s", l, view)
	}
	if strings.Index(view, "idle-01") > strings.Index(view, "web-01") {
		t.Errorf("never-fetched host is not listed first:\n%s", view)
	}
}
