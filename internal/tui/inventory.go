package tui

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"time"

	tea "github.com/charmbracelet/bubbletea"

	"github.com/ravinald/bodega/internal/audit"
	"github.com/ravinald/bodega/internal/config"
	"github.com/ravinald/bodega/internal/inventory"
	"github.com/ravinald/bodega/internal/inventory/reconcile"
	"github.com/ravinald/bodega/internal/manifest"
	"github.com/ravinald/bodega/internal/policy"
)

// inventoryReportRows is how many component lines the report view shows at
// once; Up and Down scroll the rest.
const inventoryReportRows = 18

// inventoryView is the i popup: the hosts the inventory mapping knows, and on
// Enter the selected host's classified report, components the catalog holds
// advisories against first. It reads through reconcile.Reconciler as
// `bodega inventory hosts` and `bodega inventory report` do, from the audit
// database the TUI already holds open, so it needs no sign-in.
type inventoryView struct {
	rc    *reconcile.Reconciler
	store *manifest.Store

	hosts  []reconcile.HostSummary
	cursor int

	// report is the open host's report, nil on the hosts table.
	report  *reconcile.HostReport
	flagged map[int]int // component index > advisory count
	order   []int       // component indexes, flagged first
	top     int
	status  string
}

func newInventoryView(db *audit.DB, cfg *config.Config, store *manifest.Store) *inventoryView {
	v := &inventoryView{store: store}
	if db == nil {
		v.status = "No audit database is open; the inventory is recorded there."
		return v
	}
	var srcs map[string]config.InventorySource
	if cfg != nil {
		srcs = cfg.InventorySources
	}
	insts, err := inventory.Configure(srcs)
	if err != nil {
		v.status = "inventory_sources does not load: " + err.Error()
		return v
	}
	v.rc = &reconcile.Reconciler{DB: db, Instances: insts}
	v.reload()
	return v
}

func (v *inventoryView) reload() {
	if v.rc == nil {
		return
	}
	hosts, err := v.rc.Hosts(context.Background())
	if err != nil {
		v.status = "Could not read the inventory: " + err.Error()
		return
	}
	v.hosts = hosts
	if v.cursor >= len(v.hosts) {
		v.cursor = max(0, len(v.hosts)-1)
	}
}

func (v *inventoryView) open() {
	if len(v.hosts) == 0 {
		return
	}
	rep, err := v.rc.Host(context.Background(), v.hosts[v.cursor].Identity)
	if err != nil {
		v.status = "Could not read " + v.hosts[v.cursor].Identity + ": " + err.Error()
		return
	}
	v.report, v.top, v.status = rep, 0, ""
	v.flagged = map[int]int{}
	v.order = make([]int, len(rep.Components))
	for i, c := range rep.Components {
		v.order[i] = i
		if n := v.advisories(c); n > 0 {
			v.flagged[i] = n
		}
	}
	slices.SortStableFunc(v.order, func(a, b int) int {
		fa, fb := v.flagged[a] > 0, v.flagged[b] > 0
		switch {
		case fa && !fb:
			return -1
		case fb && !fa:
			return 1
		}
		return 0
	})
}

// advisories counts the OSV advisories the catalog records against the
// version a host reports.
func (v *inventoryView) advisories(c reconcile.Component) int {
	if v.store == nil || !manifest.IsKnownType(c.Ecosystem) {
		return 0
	}
	pm, err := v.store.GetPackage(context.Background(), c.Ecosystem, c.Name)
	if err != nil || pm == nil {
		return 0
	}
	for _, ve := range pm.Versions {
		if ve.Version == c.Version {
			return len(splitIDs(ve.Metadata[policy.OSVMetaVulns]))
		}
	}
	return 0
}

func splitIDs(s string) []string {
	var out []string
	for _, p := range strings.Split(s, ",") {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}

// handleKey reports whether the popup should close.
func (v *inventoryView) handleKey(msg tea.KeyMsg) bool {
	key := msg.String()
	if v.report != nil {
		switch key {
		case "esc", "backspace", "left", "h":
			v.report = nil
		case "q":
			return true
		case "up", "k":
			if v.top > 0 {
				v.top--
			}
		case "down", "j":
			if v.top+inventoryReportRows < len(v.order) {
				v.top++
			}
		}
		return false
	}
	switch key {
	case "esc", "q":
		return true
	case "up", "k":
		if v.cursor > 0 {
			v.cursor--
		}
	case "down", "j":
		if v.cursor < len(v.hosts)-1 {
			v.cursor++
		}
	case "enter", "right", "l":
		v.open()
	case "r":
		v.status = ""
		v.reload()
	}
	return false
}

func (v *inventoryView) render() string {
	if v.report != nil {
		return v.renderReport()
	}
	var sb strings.Builder
	fmt.Fprintf(&sb, "Host inventory: %d hosts\n", len(v.hosts))
	sb.WriteString(strings.Repeat("─", 96) + "\n\n")
	if len(v.hosts) == 0 && v.status == "" {
		sb.WriteString("  No hosts are mapped. `bodega inventory unbound` lists the ids waiting for a binding.\n\n")
	}
	if len(v.hosts) > 0 {
		sb.WriteString("  " + padRight("IDENTITY", 28) + padRight("SOURCES", 18) + padRight("LAST REPORT", 18) +
			padRight("SILENT", 10) + "FINDINGS\n")
		for i, h := range v.hosts {
			cursor := "  "
			if i == v.cursor {
				cursor = "> "
			}
			var srcs, silent []string
			var last time.Time
			for _, st := range h.Sources {
				srcs = append(srcs, st.Instance)
				if st.Stale {
					silent = append(silent, st.Instance)
				}
				if st.LastReport != nil && st.LastReport.After(last) {
					last = *st.LastReport
				}
			}
			lastText := "never"
			if !last.IsZero() {
				lastText = last.Local().Format("2006-01-02 15:04")
			}
			sb.WriteString(cursor + padRight(h.Identity, 28) + padRight(strings.Join(srcs, ","), 18) + padRight(lastText, 18) +
				padRight(strings.Join(silent, ","), 10) + classSummary(h.Counts) + "\n")
		}
		sb.WriteByte('\n')
	}
	if v.status != "" {
		sb.WriteString("  " + v.status + "\n\n")
	}
	sb.WriteString("[Enter] report   [r] reload   [Esc] close")
	return sb.String()
}

func (v *inventoryView) renderReport() string {
	rep := v.report
	var sb strings.Builder
	fmt.Fprintf(&sb, "%s: %s, %d source-disagreement\n", rep.Identity, classSummary(rep.Counts), len(rep.Disagreements))
	sb.WriteString(strings.Repeat("─", 96) + "\n\n")
	if len(rep.Components) == 0 {
		sb.WriteString("  No components reported.\n")
	} else {
		sb.WriteString("  " + padRight("CLASS", 15) + padRight("PACKAGE", 34) + padRight("VERSION", 24) + padRight("ADV", 5) + "SOURCES\n")
		end := min(len(v.order), v.top+inventoryReportRows)
		for _, i := range v.order[v.top:end] {
			c := rep.Components[i]
			adv := ""
			if n := v.flagged[i]; n > 0 {
				adv = fmt.Sprint(n)
			}
			ver := c.Version
			if ver == "" {
				ver = "-"
			}
			sb.WriteString("  " + padRight(c.Class, 15) + padRight(c.Ecosystem+" "+c.Name, 34) + padRight(ver, 24) + padRight(adv, 5) +
				strings.Join(c.Sources, ",") + "\n")
		}
		if len(v.order) > inventoryReportRows {
			fmt.Fprintf(&sb, "  (%d-%d of %d)\n", v.top+1, end, len(v.order))
		}
	}
	sb.WriteString("\n  Sources:\n")
	for _, st := range rep.Sources {
		last := "never"
		if st.LastReport != nil {
			last = st.LastReport.Local().Format("2006-01-02 15:04")
		}
		stale := "no"
		if st.Stale {
			stale = "yes: " + st.Reason
		}
		sb.WriteString("    " + padRight(st.Instance, 16) + padRight(last, 18) + "stale " + stale + "\n")
	}
	for _, d := range rep.Disagreements {
		fmt.Fprintf(&sb, "  disagreement: %s %s %s reported by %s, absent from %s\n", d.Ecosystem, d.Name, d.Version, d.ReportedBy, d.AbsentFrom)
	}
	sb.WriteString("\n[Up/Down] scroll   [Esc] hosts   [q] close")
	return sb.String()
}

// classSummary is a host's counts in classification order, worst first,
// leaving out classes it has none of.
func classSummary(counts map[string]int) string {
	var parts []string
	for _, cl := range reconcile.Classes {
		if n := counts[cl]; n > 0 {
			parts = append(parts, fmt.Sprintf("%d %s", n, cl))
		}
	}
	if len(parts) == 0 {
		return "none"
	}
	return strings.Join(parts, ", ")
}
