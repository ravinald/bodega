package tui

import (
	"fmt"
	"path/filepath"
	"strings"
	"testing"
	"time"

	tea "github.com/charmbracelet/bubbletea"

	"github.com/ravinald/bodega/internal/audit"
	"github.com/ravinald/bodega/internal/config"
	"github.com/ravinald/bodega/internal/manifest"
	"github.com/ravinald/bodega/internal/policy"
)

type f126ReviewInventory struct {
	db    *audit.DB
	cfg   *config.Config
	store *manifest.Store
}

func newF126ReviewInventory(t *testing.T, hosts int, comps []audit.InventoryComponent) f126ReviewInventory {
	t.Helper()
	dir := t.TempDir()
	db, err := audit.Open(filepath.Join(dir, "audit.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	for i := range hosts {
		id := fmt.Sprintf("host-%03d", i)
		if _, err := db.BindInventoryHost(t.Context(), "cdx", id, id); err != nil {
			t.Fatal(err)
		}
		if _, err := db.AppendInventoryReport(t.Context(), audit.InventoryReport{
			Source: "cdx", ExternalID: id, Identity: id, ObservedAt: time.Now(), ReceivedAt: time.Now(), Components: comps,
		}); err != nil {
			t.Fatal(err)
		}
	}
	return f126ReviewInventory{db: db, store: manifest.NewLocalStore(filepath.Join(dir, "manifests")),
		cfg: &config.Config{InventorySources: map[string]config.InventorySource{"cdx": {"type": "cyclonedx", "enabled": true}}}}
}

func TestF126ReviewTUIAdvisoryMatchesReportedEpoch(t *testing.T) {
	const version = "9.1.0016-1ubuntu7.1"
	f := newF126ReviewInventory(t, 1, []audit.InventoryComponent{
		{Ecosystem: manifest.TypeApt, Name: "adduser", Version: "3.137"},
		{Ecosystem: manifest.TypeApt, Name: "vim", Version: "2:" + version},
	})
	if err := f.store.AddVersion(t.Context(), manifest.TypeApt, "vim", manifest.VersionEntry{
		Version: version, Metadata: map[string]string{policy.OSVMetaVulns: "CVE-2024-TEST"},
	}); err != nil {
		t.Fatal(err)
	}
	m := newAppModel(f.cfg, f.store, nil, nil, f.db)
	next, _ := m.handleKey(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'i'}})
	next, _ = next.(appModel).handleKey(tea.KeyMsg{Type: tea.KeyEnter})
	am := next.(appModel)
	report := am.popup.View(160, 50)
	i, j := strings.Index(report, "apt vim"), strings.Index(report, "apt adduser")
	if i < 0 || j < 0 || i > j {
		t.Errorf("advisory-bearing vim must precede adduser despite the report's apt epoch:\n%s", report)
	}
}

func TestF126ReviewTUIHostsFitTerminal(t *testing.T) {
	f := newF126ReviewInventory(t, 40, []audit.InventoryComponent{{Ecosystem: "apt", Name: "curl", Version: "8.5.0"}})
	m := newAppModel(f.cfg, f.store, nil, nil, f.db)
	next, _ := m.handleKey(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'i'}})
	am := next.(appModel)
	const height = 30
	for i := range 40 {
		lines := strings.Split(am.popup.View(120, height), "\n")
		if len(lines) > height {
			lines = lines[len(lines)-height:]
		}
		selected := fmt.Sprintf("host-%03d", i)
		if !strings.Contains(stripAnsi(strings.Join(lines, "\n")), selected) {
			t.Fatalf("selected %q is outside the terminal's %d visible rows", selected, height)
		}
		next, _ = am.handleKey(tea.KeyMsg{Type: tea.KeyDown})
		am = next.(appModel)
	}
}

func TestF126ReviewTUIReportFitsTerminal(t *testing.T) {
	comps := []audit.InventoryComponent{{Ecosystem: manifest.TypeApt, Name: "vim", Version: "9.1"}}
	for i := range 25 {
		comps = append(comps, audit.InventoryComponent{Ecosystem: manifest.TypeApt, Name: fmt.Sprintf("zz-%02d", i), Version: "1"})
	}
	f := newF126ReviewInventory(t, 1, comps)
	if err := f.store.AddVersion(t.Context(), manifest.TypeApt, "vim", manifest.VersionEntry{
		Version: "9.1", Metadata: map[string]string{policy.OSVMetaVulns: "CVE-2024-TEST"},
	}); err != nil {
		t.Fatal(err)
	}
	m := newAppModel(f.cfg, f.store, nil, nil, f.db)
	next, _ := m.handleKey(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'i'}})
	next, _ = next.(appModel).handleKey(tea.KeyMsg{Type: tea.KeyEnter})
	am := next.(appModel)
	const height = 24
	lines := strings.Split(am.popup.View(120, height), "\n")
	if len(lines) > height {
		lines = lines[len(lines)-height:]
	}
	if !strings.Contains(stripAnsi(strings.Join(lines, "\n")), "apt vim") {
		t.Fatalf("the flagged component at the start of the report is outside the terminal's %d visible rows", height)
	}
}
