package tui

import (
	"fmt"
	"strings"
	"testing"
	"time"

	tea "github.com/charmbracelet/bubbletea"

	"github.com/ravinald/bodega/internal/audit"
	"github.com/ravinald/bodega/internal/config"
	"github.com/ravinald/bodega/internal/inventory"
	"github.com/ravinald/bodega/internal/inventory/reconcile"
	"github.com/ravinald/bodega/internal/manifest"
	"github.com/ravinald/bodega/internal/policy"
)

func TestF126Round2DisagreementsKeepFlaggedComponentVisible(t *testing.T) {
	comps := []audit.InventoryComponent{{Ecosystem: manifest.TypeApt, Name: "vim", Version: "9.1"}}
	for i := range 25 {
		comps = append(comps, audit.InventoryComponent{Ecosystem: manifest.TypeApt, Name: fmt.Sprintf("zz-%02d", i), Version: "1"})
	}
	f := newF126ReviewInventory(t, 1, comps)
	if err := f.store.AddVersion(t.Context(), manifest.TypeApt, "vim", manifest.VersionEntry{
		Version: "9.1", Metadata: map[string]string{policy.OSVMetaVulns: "CVE-2026-TEST"},
	}); err != nil {
		t.Fatal(err)
	}
	f.cfg.InventorySources["second"] = config.InventorySource{"type": "cyclonedx", "enabled": true}
	instances, err := inventory.Configure(f.cfg.InventorySources)
	if err != nil {
		t.Fatal(err)
	}
	rc := &reconcile.Reconciler{DB: f.db, Instances: instances, Catalog: f.store}
	previous, err := f.db.InventoryReports(t.Context(), "cdx")
	if err != nil || len(previous) != 1 {
		t.Fatalf("initial reports: %v, %v", previous, err)
	}
	if _, err := rc.Record(t.Context(), previous[0]); err != nil {
		t.Fatal(err)
	}
	if _, err := f.db.BindInventoryHost(t.Context(), "second", "host-000", "host-000"); err != nil {
		t.Fatal(err)
	}
	rep, err := f.db.AppendInventoryReport(t.Context(), audit.InventoryReport{
		Source: "second", ExternalID: "host-000", Identity: "host-000", ObservedAt: time.Now(), Components: comps[:1],
	})
	if err != nil {
		t.Fatal(err)
	}
	classification, err := rc.Record(t.Context(), rep)
	if err != nil {
		t.Fatal(err)
	}
	if len(classification.Disagreements) != 25 {
		t.Fatalf("fixture has %d source disagreements, want 25", len(classification.Disagreements))
	}
	m := newAppModel(f.cfg, f.store, nil, nil, f.db)
	next, _ := m.handleKey(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'i'}})
	next, _ = next.(appModel).handleKey(tea.KeyMsg{Type: tea.KeyEnter})
	am := next.(appModel)
	const height = 24
	lines := strings.Split(am.popup.View(120, height), "\n")
	total := len(lines)
	if total > height {
		lines = lines[total-height:]
	}
	if !strings.Contains(stripAnsi(strings.Join(lines, "\n")), "apt vim") {
		t.Fatalf("report with 25 source disagreements renders %d lines; flagged apt vim is outside the terminal's %d visible rows", total, height)
	}
}
