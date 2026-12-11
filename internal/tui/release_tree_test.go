package tui

import (
	"path/filepath"
	"slices"
	"testing"
	"time"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/ravinald/bodega/internal/audit"
	"github.com/ravinald/bodega/internal/config"
	"github.com/ravinald/bodega/internal/manifest"
)

// releaseStore holds curl in jammy and noble, 8.6 in both, openssl only in
// noble through a pocket, tzdata in the default suite, and one git repo.
func releaseStore(t *testing.T) *manifest.Store {
	t.Helper()
	store := manifest.NewLocalStore(t.TempDir())
	ctx := t.Context()
	add := func(typ, name string, ve manifest.VersionEntry) {
		if err := store.AddVersion(ctx, typ, name, ve); err != nil {
			t.Fatalf("AddVersion %s/%s: %v", typ, name, err)
		}
	}
	add(manifest.TypeApt, "curl", manifest.VersionEntry{Version: "7.81", CaptureSuite: "jammy"})
	add(manifest.TypeApt, "curl", manifest.VersionEntry{Version: "8.5", Suites: []string{"noble", "noble-updates"}})
	add(manifest.TypeApt, "curl", manifest.VersionEntry{Version: "8.6", Suites: []string{"noble", "jammy-updates"}})
	add(manifest.TypeApt, "openssl", manifest.VersionEntry{Version: "3.0", Suites: []string{"noble-security"}})
	add(manifest.TypeApt, "tzdata", manifest.VersionEntry{Version: "2024a"})
	add(manifest.TypeGit, "repo", manifest.VersionEntry{Ref: "v1", URL: "https://example.com/repo.git"})
	return store
}

func childLabels(n TreeNode) []string {
	var out []string
	for _, c := range n.Children {
		out = append(out, c.Label)
	}
	return out
}

func TestBuildTreeGroupsAptByRelease(t *testing.T) {
	roots := BuildTree(releaseStore(t), nil, "noble", nil)
	var apt, git TreeNode
	for _, r := range roots {
		switch r.EntryType {
		case manifest.TypeApt:
			apt = r
		case manifest.TypeGit:
			git = r
		}
	}

	if got, want := childLabels(apt), []string{"jammy (1)", "noble (3)"}; !slices.Equal(got, want) {
		t.Fatalf("apt release nodes = %q, want %q", got, want)
	}
	jammy, noble := apt.Children[0], apt.Children[1]
	if jammy.Release != "jammy" || noble.Release != "noble" || !jammy.IsGroup || jammy.Name != "" {
		t.Errorf("release nodes = %+v / %+v, want groups with Release set and no Name", jammy, noble)
	}
	if got, want := childLabels(jammy), []string{"curl"}; !slices.Equal(got, want) {
		t.Errorf("jammy packages = %q, want %q", got, want)
	}
	if got, want := childLabels(noble), []string{"curl", "openssl", "tzdata"}; !slices.Equal(got, want) {
		t.Errorf("noble packages = %q, want %q", got, want)
	}
	if got, want := childLabels(jammy.Children[0]), []string{"7.81", "8.6"}; !slices.Equal(got, want) {
		t.Errorf("jammy/curl versions = %q, want %q", got, want)
	}
	if got, want := childLabels(noble.Children[0]), []string{"8.5", "8.6"}; !slices.Equal(got, want) {
		t.Errorf("noble/curl versions = %q, want %q", got, want)
	}
	for _, leaf := range noble.Children[0].Children {
		if leaf.Release != "noble" || leaf.Name != "curl" {
			t.Errorf("noble/curl leaf %+v: want Release noble, Name curl", leaf)
		}
	}

	// git keeps type > package > version.
	if got, want := childLabels(git), []string{"repo"}; !slices.Equal(got, want) {
		t.Errorf("git children = %q, want the package directly", got)
	}
	if git.Children[0].Release != "" || len(git.Children[0].Children) != 1 {
		t.Errorf("git package = %+v, want no release and one version", git.Children[0])
	}
}

func visibleRows(m sourcesModel) []string {
	var out []string
	for _, r := range m.flatList {
		out = append(out, r.node.Label)
	}
	return out
}

func TestSourcesFilterByRelease(t *testing.T) {
	m := newSourcesModel(BuildTree(releaseStore(t), nil, "noble", nil))

	m.SetFilter("release:jammy")
	if got, want := visibleRows(m), []string{"apt/", "jammy (1)", "curl", "7.81", "8.6"}; !slices.Equal(got, want) {
		t.Errorf("release:jammy rows = %q, want %q", got, want)
	}

	m.SetFilter("release:noble ssl")
	if got, want := visibleRows(m), []string{"apt/", "noble (3)", "openssl", "3.0"}; !slices.Equal(got, want) {
		t.Errorf("release:noble ssl rows = %q, want %q", got, want)
	}

	m.SetFilter("release:focal")
	if got := visibleRows(m); len(got) != 0 {
		t.Errorf("release:focal rows = %q, want none", got)
	}

	m.SetFilter("")
	if got := visibleRows(m); len(got) != len(manifest.AllTypes) {
		t.Errorf("cleared filter rows = %q, want the %d type roots back", got, len(manifest.AllTypes))
	}
}

// A link to an apt package or version opens it under its first release by
// name; a git link opens where it always did.
func TestCursorToNodeOpensUnderFirstRelease(t *testing.T) {
	m := newSourcesModel(BuildTree(releaseStore(t), nil, "noble", nil))
	cases := []struct {
		typ, name, version string
		release            string
	}{
		{manifest.TypeApt, "curl", "", "jammy"},
		{manifest.TypeApt, "curl", "8.6", "jammy"},
		{manifest.TypeApt, "curl", "8.5", "noble"},
		{manifest.TypeApt, "openssl", "3.0", "noble"},
		{manifest.TypeGit, "repo", "v1", ""},
	}
	for _, tc := range cases {
		if !m.CursorToNode(tc.typ, tc.name, tc.version) {
			t.Errorf("CursorToNode(%s, %s, %q) found nothing", tc.typ, tc.name, tc.version)
			continue
		}
		sel := m.Selected()
		if sel.Name != tc.name || sel.Version != tc.version || sel.Release != tc.release || sel.IsGroup != (tc.version == "") {
			t.Errorf("CursorToNode(%s, %s, %q) selected %+v, want release %q", tc.typ, tc.name, tc.version, sel, tc.release)
		}
	}
	if !m.CursorToEntry(manifest.TypeApt, "tzdata") || m.Selected().Release != "noble" {
		t.Errorf("CursorToEntry(apt, tzdata) selected %+v", m.Selected())
	}
}

// Marking a version listed under two releases marks one entry.
func TestMarkedEntriesCountsAVersionOnce(t *testing.T) {
	m := newSourcesModel(BuildTree(releaseStore(t), nil, "noble", nil))
	m.SetFilter("curl@8.6")
	m.SelectAll()
	got := m.MarkedEntries()
	if len(got) != 1 || got[0].Version != "8.6" {
		t.Errorf("MarkedEntries = %d entries, want curl 8.6 once", len(got))
	}
}

func TestReviewF128EnterAfterNoMatchingFilter(t *testing.T) {
	for _, query := range []string{"absent-package", "release:focal", "release:noble absent-package"} {
		t.Run(query, func(t *testing.T) {
			defer func() {
				if got := recover(); got != nil {
					t.Errorf("Enter after filter %q panicked: %v", query, got)
				}
			}()
			store := releaseStore(t)
			m := newAppModel(&config.Config{AptCodename: "noble"}, store, nil, nil, nil)
			m.sources.Refresh(store, nil)
			keys := []tea.KeyMsg{
				{Type: tea.KeyRunes, Runes: []rune("/")},
				{Type: tea.KeyRunes, Runes: []rune(query)},
				{Type: tea.KeyEnter},
				{Type: tea.KeyEnter},
			}
			for _, key := range keys {
				next, _ := m.Update(key)
				var ok bool
				m, ok = next.(appModel)
				if !ok {
					t.Fatalf("Update returned %T, want appModel", next)
				}
			}
			if m.filterMode || m.sources.filter != query {
				t.Fatalf("filter mode = %v, query = %q; want committed %q", m.filterMode, m.sources.filter, query)
			}
		})
	}
}

// TestSourcesReleaseLevelShowsVersion reads the release versions from the
// audit database the server's package routes read: noble, whose mirrored
// Release carried Version: 24.04, reads "noble 24.04"; jammy, whose carried
// none, keeps its bare name; release:noble still matches the name.
func TestSourcesReleaseLevelShowsVersion(t *testing.T) {
	adb, err := audit.Open(filepath.Join(t.TempDir(), "audit.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = adb.Close() })
	when := time.Date(2024, 4, 25, 15, 10, 33, 0, time.UTC)
	if err := adb.RecordAptReleaseVersion(t.Context(), "noble", when, "24.04", "Ubuntu"); err != nil {
		t.Fatal(err)
	}
	if err := adb.RecordAptReleaseVersion(t.Context(), "jammy", when, "", "Ubuntu"); err != nil {
		t.Fatal(err)
	}

	m := newSourcesModel(nil)
	m.aptDefault = "noble"
	m.auditDB = adb
	m.Refresh(releaseStore(t), nil)
	var apt TreeNode
	for _, r := range m.tree {
		if r.EntryType == manifest.TypeApt {
			apt = r
		}
	}
	if got, want := childLabels(apt), []string{"jammy (1)", "noble 24.04 (3)"}; !slices.Equal(got, want) {
		t.Errorf("apt release nodes = %q, want %q", got, want)
	}
	if apt.Children[1].Release != "noble" {
		t.Errorf("noble node Release = %q, want the bare name", apt.Children[1].Release)
	}
	m.SetFilter("release:noble")
	if got := visibleRows(m); len(got) < 2 || got[1] != "noble 24.04 (3)" {
		t.Errorf("release:noble rows = %q, want the noble node", got)
	}

	if got, want := childLabels(BuildTree(releaseStore(t), nil, "noble", nil)[0]), []string{"jammy (1)", "noble (3)"}; !slices.Equal(got, want) {
		t.Errorf("without versions apt release nodes = %q, want %q", got, want)
	}
}

// TestSourcesReleaseLevelIgnoresVendorVersion holds the release level to the
// server's answer when a vendor archive files a versioned suite under a
// release the default archive serves without one: jammy, mirrored without a
// Version:, and stable, generated, both stay bare beside docker/jammy and
// chrome/stable, while noble keeps its own 24.04.
func TestSourcesReleaseLevelIgnoresVendorVersion(t *testing.T) {
	adb, err := audit.Open(filepath.Join(t.TempDir(), "audit.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = adb.Close() })
	when := time.Date(2024, 4, 25, 15, 10, 33, 0, time.UTC)
	for _, r := range []struct{ key, version, label string }{
		{"noble", "24.04", "Ubuntu"},
		{"docker/noble", "9", "Docker CE"},
		{"jammy", "", "Ubuntu"},
		{"docker/jammy", "9", "Docker CE"},
		{"chrome/stable", "1.0", "Google"},
	} {
		if err := adb.RecordAptReleaseVersion(t.Context(), r.key, when, r.version, r.label); err != nil {
			t.Fatal(err)
		}
	}

	store := releaseStore(t)
	if err := store.AddVersion(t.Context(), manifest.TypeApt, "chrome", manifest.VersionEntry{Version: "1.0", CaptureSuite: "stable"}); err != nil {
		t.Fatal(err)
	}
	m := newSourcesModel(nil)
	m.aptDefault = "noble"
	m.aptSuites = []string{"stable"}
	m.auditDB = adb
	m.Refresh(store, nil)
	var apt TreeNode
	for _, r := range m.tree {
		if r.EntryType == manifest.TypeApt {
			apt = r
		}
	}
	if got, want := childLabels(apt), []string{"jammy (1)", "noble 24.04 (3)", "stable (1)"}; !slices.Equal(got, want) {
		t.Errorf("apt release nodes = %q, want %q", got, want)
	}
}

// TestSourcesReleaseLevelWaitsForUnreadDefaultRelease builds the release level
// from a config whose default archive mirrors stable, not yet read, beside
// chrome/stable, which has been: stable stays bare until its own Release is
// recorded, then shows that Release's version.
func TestSourcesReleaseLevelWaitsForUnreadDefaultRelease(t *testing.T) {
	adb, err := audit.Open(filepath.Join(t.TempDir(), "audit.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = adb.Close() })
	when := time.Date(2026, 12, 11, 18, 30, 51, 0, time.UTC)
	if err := adb.RecordAptReleaseVersion(t.Context(), "chrome/stable", when, "1.0", "Google"); err != nil {
		t.Fatal(err)
	}
	cfg := &config.Config{
		AptCodename: "local",
		AptSuites:   []string{"local"},
		AptUpstreams: map[string][]config.AptUpstream{
			"stable":        {{URL: "https://deb.debian.org/debian"}},
			"chrome/stable": {{URL: "https://dl.google.com/linux/chrome/deb"}},
		},
	}
	store := manifest.NewLocalStore(t.TempDir())
	if err := store.AddVersion(t.Context(), manifest.TypeApt, "curl", manifest.VersionEntry{Version: "1.0", CaptureSuite: "stable"}); err != nil {
		t.Fatal(err)
	}
	m := newSourcesModel(nil)
	m.aptDefault = cfg.AptCodename
	m.aptSuites = cfg.DefaultArchiveAptSuites()
	m.auditDB = adb
	labels := func() []string {
		m.Refresh(store, nil)
		for _, r := range m.tree {
			if r.EntryType == manifest.TypeApt {
				return childLabels(r)
			}
		}
		return nil
	}
	if got, want := labels(), []string{"stable (1)"}; !slices.Equal(got, want) {
		t.Errorf("before stable's Release is read: apt release nodes = %q, want %q", got, want)
	}
	if err := adb.RecordAptReleaseVersion(t.Context(), "stable", when, "13.2", "Debian"); err != nil {
		t.Fatal(err)
	}
	if got, want := labels(), []string{"stable 13.2 (1)"}; !slices.Equal(got, want) {
		t.Errorf("after stable's Release is read: apt release nodes = %q, want %q", got, want)
	}
}
