package tui

import (
	"context"
	"path/filepath"
	"strings"
	"testing"
	"time"

	tea "github.com/charmbracelet/bubbletea"

	"github.com/ravinald/bodega/internal/admit"
	"github.com/ravinald/bodega/internal/audit"
	"github.com/ravinald/bodega/internal/config"
	"github.com/ravinald/bodega/internal/manifest"
	"github.com/ravinald/bodega/internal/policy"
)

func typeKeys(v *queueView, s string) {
	for _, r := range s {
		if r == ' ' {
			v.handleKey(tea.KeyMsg{Type: tea.KeySpace, Runes: []rune{' '}})
			continue
		}
		v.handleKey(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{r}})
	}
}

// The Q view resolves the row under the cursor through the same functions as
// the CLI: a dismissal takes the reason typed at the prompt, and an approval
// of known malware is refused with the check named and the row left open.
func TestQueueViewDismissesAndRefusesMalware(t *testing.T) {
	adb, err := audit.Open(filepath.Join(t.TempDir(), "audit.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = adb.Close() })
	t0 := time.Now().Add(-time.Minute)
	for i, f := range []audit.QueueRefusal{
		{PkgType: "npm", PkgName: "evil", PkgVersion: "1.0.0", Check: admit.QueueMalware},
		{PkgType: "npm", PkgName: "lodahs", PkgVersion: "1.0.0", Check: admit.QueueAllowList, Pattern: "lodahs"},
	} {
		if err := adb.RecordRefusal(t.Context(), f, t0.Add(time.Duration(i)*time.Second)); err != nil {
			t.Fatal(err)
		}
	}
	v := newQueueView(adb, &config.Config{})
	if len(v.rows) != 2 || v.rows[0].PkgName != "lodahs" {
		t.Fatalf("rows = %+v, want lodahs first", v.rows)
	}

	v.handleKey(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'x'}})
	typeKeys(v, "typo of lodash")
	if !strings.Contains(v.render(), "Reason to dismiss: typo of lodash_") {
		t.Fatalf("prompt not shown:\n%s", v.render())
	}
	v.handleKey(tea.KeyMsg{Type: tea.KeyEnter})
	if !strings.HasPrefix(v.status, "Dismissed ") || len(v.rows) != 1 {
		t.Fatalf("after dismiss: status %q, rows %+v", v.status, v.rows)
	}

	v.handleKey(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'a'}})
	typeKeys(v, "please")
	v.handleKey(tea.KeyMsg{Type: tea.KeyEnter})
	if !strings.Contains(v.status, "refused by malware") || len(v.rows) != 1 {
		t.Errorf("approving malware: status %q, rows %+v", v.status, v.rows)
	}
	if !v.handleKey(tea.KeyMsg{Type: tea.KeyEsc}) {
		t.Error("Esc did not close the view")
	}
}

// With override_single_operator listing age, approving an age row in the Q
// view says the version is released, by whom and until when, and names no
// second approver.
func TestQueueViewReleasesAgeForOneOperator(t *testing.T) {
	adb, err := audit.Open(filepath.Join(t.TempDir(), "audit.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = adb.Close() })
	t.Setenv("SUDO_USER", "alice")
	if err := adb.RecordRefusal(t.Context(), audit.QueueRefusal{PkgType: "npm", PkgName: "minimist", PkgVersion: "1.2.0", Check: admit.QueueAge},
		time.Now().Add(-time.Minute)); err != nil {
		t.Fatal(err)
	}
	v := newQueueView(adb, &config.Config{OverrideSingleOperator: []string{config.SingleOperatorAge}})
	v.handleKey(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'a'}})
	typeKeys(v, "needed today")
	v.handleKey(tea.KeyMsg{Type: tea.KeyEnter})
	if !strings.Contains(v.status, "released past age") || !strings.Contains(v.status, "by alice alone") ||
		!strings.Contains(v.status, "until ") || strings.Contains(v.status, "another identity") {
		t.Errorf("status = %q", v.status)
	}
}

// Q from the Sources pane opens the view, and Esc closes it.
func TestQKeyOpensTheQueue(t *testing.T) {
	m := newAppModel(&config.Config{}, nil, nil, nil, nil)
	next, _ := m.handleKey(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'Q'}})
	am := next.(appModel)
	if am.popup.kind != popupQueue || am.popup.queue == nil {
		t.Fatalf("Q opened popup kind %d", am.popup.kind)
	}
	if !strings.Contains(am.popup.View(120, 40), "No audit database is open") {
		t.Errorf("with no audit db the view should say so:\n%s", am.popup.View(120, 40))
	}
	next, _ = am.handleKey(tea.KeyMsg{Type: tea.KeyEsc})
	if closed := next.(appModel); closed.popup.Active() {
		t.Error("Esc left the queue open")
	}
}

// Requirement 7(e): i opens the inventory popup, which lists both mapped
// hosts, opens the selected one's report with the component the catalog
// flags first, and steps back to the hosts on Esc.
func TestInventoryPopupListsHostsAndOpensAReport(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	adb, err := audit.Open(filepath.Join(dir, "audit.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = adb.Close() })
	store := manifest.NewLocalStore(filepath.Join(dir, "manifests"))
	if err := store.AddVersion(ctx, manifest.TypeApt, "openssl", manifest.VersionEntry{
		Version: "3.0.13", Metadata: map[string]string{policy.OSVMetaVulns: "UBUNTU-CVE-2026-1,UBUNTU-CVE-2026-2"},
	}); err != nil {
		t.Fatal(err)
	}
	for _, h := range []string{"web-01", "db-02"} {
		if _, err := adb.BindInventoryHost(ctx, "cdx", h, h); err != nil {
			t.Fatal(err)
		}
		if _, err := adb.AppendInventoryReport(ctx, audit.InventoryReport{Source: "cdx", ExternalID: h, Identity: h, ObservedAt: time.Now(),
			Components: []audit.InventoryComponent{
				{Ecosystem: manifest.TypeApt, Name: "adduser", Version: "3.137"},
				{Ecosystem: manifest.TypeApt, Name: "openssl", Version: "3.0.13"},
			}}); err != nil {
			t.Fatal(err)
		}
	}
	cfg := &config.Config{InventorySources: map[string]config.InventorySource{"cdx": {"type": "cyclonedx", "enabled": true}}}
	m := newAppModel(cfg, store, nil, nil, adb)
	next, _ := m.handleKey(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'i'}})
	am := next.(appModel)
	if am.popup.kind != popupInventory || am.popup.inventory == nil {
		t.Fatalf("i opened popup kind %d", am.popup.kind)
	}
	list := am.popup.View(160, 50)
	for _, want := range []string{"Host inventory: 2 hosts", "web-01", "db-02", "cdx"} {
		if !strings.Contains(list, want) {
			t.Errorf("hosts table lacks %q:\n%s", want, list)
		}
	}
	next, _ = am.handleKey(tea.KeyMsg{Type: tea.KeyEnter})
	am = next.(appModel)
	report := am.popup.View(160, 50)
	if !strings.Contains(report, "db-02:") {
		t.Fatalf("Enter did not open the first host's report:\n%s", report)
	}
	if i, j := strings.Index(report, "apt openssl"), strings.Index(report, "apt adduser"); i < 0 || j < 0 || i > j {
		t.Errorf("the flagged component should come first:\n%s", report)
	}
	next, _ = am.handleKey(tea.KeyMsg{Type: tea.KeyEsc})
	am = next.(appModel)
	if am.popup.kind != popupInventory || !strings.Contains(am.popup.View(160, 50), "Host inventory") {
		t.Errorf("Esc on a report should return to the hosts table")
	}
	next, _ = am.handleKey(tea.KeyMsg{Type: tea.KeyEsc})
	if next.(appModel).popup.kind != popupNone {
		t.Error("Esc on the hosts table should close the popup")
	}
	if !strings.Contains(helpText, "Host inventory") || !strings.Contains(helpText, "\n  i ") {
		t.Error("the help text does not list the i key")
	}
}
