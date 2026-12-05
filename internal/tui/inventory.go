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

// inventoryMinRows is the fewest table rows either view shows, however short
// the terminal. Below it the popup overflows and the renderer keeps its last
// lines, which a terminal that small has to accept.
const inventoryMinRows = 3

// inventoryChrome is the rows the popup itself takes beyond its content: the
// border and padding above and below, and the line the renderer needs below
// the box. Bubble Tea drops a frame's top lines when it is taller than the
// terminal, so a view that ignores the height loses its first rows: the
// selected host, or the first flagged component.
const inventoryChrome = 5

// inventoryView is the i popup: the hosts the inventory mapping knows, and on
// Enter the selected host's classified report, components the catalog holds
// advisories against first. It reads through reconcile.Reconciler as
// `bodega inventory hosts` and `bodega inventory report` do, from the audit
// database the TUI already holds open, so it needs no sign-in.
type inventoryView struct {
	rc    *reconcile.Reconciler
	store *manifest.Store

	hosts    []reconcile.HostSummary
	cursor   int
	hostsTop int // first host row on screen

	// report is the open host's report, nil on the hosts table.
	report  *reconcile.HostReport
	flagged map[int]int // component index > advisory count
	order   []int       // component indexes, flagged first
	top     int
	rows    int // component rows the last render had room for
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
// version a host reports, matched as classification matches the two.
func (v *inventoryView) advisories(c reconcile.Component) int {
	if v.store == nil {
		return 0
	}
	ve, err := reconcile.CatalogVersion(context.Background(), v.store, c.Ecosystem, c.Name, c.Version)
	if err != nil || ve == nil {
		return 0
	}
	return len(splitIDs(ve.Metadata[policy.OSVMetaVulns]))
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
			if v.top+max(v.rows, inventoryMinRows) < len(v.order) {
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

// render draws the view to fit a terminal height rows tall.
func (v *inventoryView) render(height int) string {
	if v.report != nil {
		return v.renderReport(height)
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
		// title, rule, blank, header, range, blank, footer; and the status
		// line with its blank.
		fixed := 7
		if v.status != "" {
			fixed += 2
		}
		rows := max(height-inventoryChrome-fixed, inventoryMinRows)
		v.hostsTop = scrollTop(v.hostsTop, v.cursor, rows, len(v.hosts))
		end := min(len(v.hosts), v.hostsTop+rows)
		for i := v.hostsTop; i < end; i++ {
			h := v.hosts[i]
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
		if len(v.hosts) > rows {
			fmt.Fprintf(&sb, "  (%d-%d of %d)\n", v.hostsTop+1, end, len(v.hosts))
		}
		sb.WriteByte('\n')
	}
	if v.status != "" {
		sb.WriteString("  " + v.status + "\n\n")
	}
	sb.WriteString("[Enter] report   [r] reload   [Esc] close")
	return sb.String()
}

func (v *inventoryView) renderReport(height int) string {
	rep := v.report
	var sb strings.Builder
	fmt.Fprintf(&sb, "%s: %s, %d source-disagreement\n", rep.Identity, classSummary(rep.Counts), len(rep.Disagreements))
	sb.WriteString(strings.Repeat("─", 96) + "\n\n")
	if len(rep.Components) == 0 {
		sb.WriteString("  No components reported.\n")
	} else {
		sb.WriteString("  " + padRight("CLASS", 15) + padRight("PACKAGE", 34) + padRight("VERSION", 24) + padRight("ADV", 5) + "SOURCES\n")
		// title, rule, blank, header, range, blank, "Sources:", one per
		// source and disagreement, blank, footer.
		fixed := 9 + len(rep.Sources) + len(rep.Disagreements)
		v.rows = max(height-inventoryChrome-fixed, inventoryMinRows)
		v.top = min(v.top, max(len(v.order)-v.rows, 0))
		end := min(len(v.order), v.top+v.rows)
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
		if len(v.order) > v.rows {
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

// scrollTop moves a window of rows lines over n so it holds cursor.
func scrollTop(top, cursor, rows, n int) int {
	switch {
	case cursor < top:
		top = cursor
	case cursor >= top+rows:
		top = cursor - rows + 1
	}
	return max(min(top, n-rows), 0)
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
