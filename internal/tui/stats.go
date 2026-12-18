package tui

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"time"

	tea "github.com/charmbracelet/bubbletea"

	"github.com/ravinald/bodega/internal/audit"
	"github.com/ravinald/bodega/internal/stats"
	"github.com/ravinald/bodega/internal/storage"
)

// statsRecentFetches is how many fetches a host's view lists.
const statsRecentFetches = 20

// statsFetchKinds are the lists the f key cycles a host's view through, in
// order: package fetches first, because after an apt update the index reads
// would otherwise push the packages out of the last 20.
var statsFetchKinds = []struct{ kind, noun string }{
	{audit.FetchKindPackage, "package fetches"},
	{audit.FetchKindIndex, "index fetches"},
	{"", "fetches"},
}

// statsLevel is one screen of the u popup: the overview when filter is empty,
// otherwise one host, one address, or the hosts that pulled one package.
type statsLevel struct {
	filter  audit.HostFilter
	hosts   []audit.HostStats
	since   time.Time
	fetches []audit.StoredEvent
	cursor  int
	top     int
}

// statsView is the u popup: what bodega served, from the same functions
// `bodega stats` and GET /api/v1/stats call, read from the audit database the
// TUI already holds open. Enter on a host opens it, / takes the web page's
// host:, ip: and pkg: terms, and Esc backs out one level.
type statsView struct {
	db     *audit.DB
	usage  *storage.UsageReport
	window int
	// kind indexes statsFetchKinds.
	kind   int
	report stats.Report
	levels []statsLevel

	searching bool
	query     string
	status    string
}

func newStatsView(db *audit.DB, stores storage.Resolver) *statsView {
	v := &statsView{db: db, levels: []statsLevel{{}}}
	// Measured once per opening, as `bodega stats` does per run: the walk is a
	// listing per type prefix per backend.
	v.usage = stats.MeasureStorage(context.Background(), stores)
	v.reload()
	return v
}

func (v *statsView) windowName() string { return audit.StatsWindowNames()[v.window] }

func (v *statsView) level() *statsLevel { return &v.levels[len(v.levels)-1] }

// reload reads the current level for the current window.
func (v *statsView) reload() {
	v.status = ""
	win, err := stats.Window(v.windowName())
	if err != nil {
		v.status = err.Error()
		return
	}
	ctx := context.Background()
	lv := v.level()
	if len(v.levels) == 1 {
		v.report, err = stats.Build(ctx, v.db, win, v.usage)
		if err != nil {
			v.status = v.report.Error
			if v.status == "" {
				v.status = "Could not read the audit database: " + err.Error()
			}
			lv.hosts = nil
			return
		}
	}
	hr, err := stats.Hosts(ctx, v.db, win, lv.filter)
	if err != nil {
		v.status = "Could not read traffic by host: " + err.Error()
		return
	}
	lv.hosts, lv.since = hr.Hosts, hr.Since
	lv.cursor = min(lv.cursor, max(len(lv.hosts)-1, 0))
	lv.fetches = nil
	if lv.filter.Identity != "" || lv.filter.ClientIP != "" {
		lv.fetches, err = v.db.Query(ctx, audit.Filter{EventType: audit.EventServeFetch, Identity: lv.filter.Identity,
			ClientIP: lv.filter.ClientIP, Kind: statsFetchKinds[v.kind].kind, Limit: statsRecentFetches})
		if err != nil {
			v.status = "Could not read recent fetches: " + err.Error()
		}
	}
}

func (v *statsView) push(f audit.HostFilter) {
	v.levels = append(v.levels, statsLevel{filter: f})
	v.reload()
}

// isHostLevel reports whether the current level is one host or address, which
// lists that host's fetches rather than a hosts table to open.
func (v *statsView) isHostLevel() bool {
	f := v.level().filter
	return f.Identity != "" || f.ClientIP != ""
}

// handleKey reports whether the popup should close.
func (v *statsView) handleKey(msg tea.KeyMsg) bool {
	if v.searching {
		switch msg.Type {
		case tea.KeyEsc:
			v.searching, v.query = false, ""
		case tea.KeyEnter:
			v.searching = false
			f, err := stats.ParseSearch(v.query)
			v.query = ""
			if err != nil {
				v.status = err.Error()
				return false
			}
			v.push(f)
		case tea.KeyBackspace:
			if v.query != "" {
				r := []rune(v.query)
				v.query = string(r[:len(r)-1])
			}
		case tea.KeySpace:
			v.query += " "
		case tea.KeyRunes:
			v.query += string(msg.Runes)
		}
		return false
	}
	lv := v.level()
	switch msg.String() {
	case "esc", "backspace", "left", "h":
		if len(v.levels) == 1 {
			return msg.String() == "esc"
		}
		v.levels = v.levels[:len(v.levels)-1]
		v.reload()
	case "q":
		return true
	case "w":
		v.window = (v.window + 1) % len(audit.StatsWindowNames())
		v.reload()
	case "f":
		if v.isHostLevel() {
			v.kind = (v.kind + 1) % len(statsFetchKinds)
			v.reload()
		}
	case "/":
		v.searching, v.query, v.status = true, "", ""
	case "up", "k":
		if lv.cursor > 0 {
			lv.cursor--
		}
	case "down", "j":
		if lv.cursor < len(lv.hosts)-1 {
			lv.cursor++
		}
	case "enter", "right", "l":
		if v.isHostLevel() || len(lv.hosts) == 0 {
			return false
		}
		h := lv.hosts[lv.cursor]
		if h.Identity != "" {
			v.push(audit.HostFilter{Identity: h.Identity})
		} else {
			v.push(audit.HostFilter{ClientIP: h.ClientIP})
		}
	case "r":
		v.reload()
	}
	return false
}

// render draws the view to fit a terminal height rows tall.
func (v *statsView) render(height int) string {
	var sb strings.Builder
	lv := v.level()
	switch f := lv.filter; {
	case f.Identity != "":
		fmt.Fprintf(&sb, "Traffic, %s: host %s\n", v.windowName(), f.Identity)
	case f.ClientIP != "":
		fmt.Fprintf(&sb, "Traffic, %s: unbound address %s\n", v.windowName(), f.ClientIP)
	case f.PkgName != "":
		fmt.Fprintf(&sb, "Traffic, %s: hosts that pulled %s/%s\n", v.windowName(), f.PkgType, f.PkgName)
	default:
		fmt.Fprintf(&sb, "Traffic, %s\n", v.windowName())
	}
	sb.WriteString(strings.Repeat("─", 96) + "\n\n")

	used := 0
	if len(v.levels) == 1 {
		used = v.renderOverview(&sb)
	}
	if v.isHostLevel() {
		v.renderHost(&sb, height)
	} else if v.report.Totals != nil || len(v.levels) > 1 {
		v.renderHosts(&sb, height-used)
	}
	if v.status != "" {
		sb.WriteString("\n  " + v.status + "\n")
	}
	sb.WriteByte('\n')
	if v.searching {
		sb.WriteString("Search (host:{identity}  ip:{addr}  pkg:{type}/{name}): " + v.query + "_")
		return sb.String()
	}
	switch {
	case len(v.levels) == 1:
		sb.WriteString("[w] window   [Enter] host   [/] search   [r] reload   [Esc] close")
	case v.isHostLevel():
		sb.WriteString("[w] window   [f] packages/indexes/all   [/] search   [Esc] back   [q] close")
	default:
		sb.WriteString("[w] window   [Enter] host   [/] search   [Esc] back   [q] close")
	}
	return sb.String()
}

// renderOverview writes the totals and the per-type table and returns the
// lines it took.
func (v *statsView) renderOverview(sb *strings.Builder) int {
	t := v.report.Totals
	if t == nil {
		// A write-only sink: storage is all there is, and no zeros stand in
		// for the counts it cannot answer.
		lines := 0
		if v.usage != nil {
			sb.WriteString("  " + padRight("TYPE", 14) + "HELD\n")
			for _, tu := range v.usage.ByType {
				if tu.Objects != nil && *tu.Objects == 0 {
					continue
				}
				sb.WriteString("  " + padRight(tu.Type, 14) + stats.StorageBytes(v.usage, tu.Type) + "\n")
				lines++
			}
		}
		return lines + 1
	}
	fmt.Fprintf(sb, "  Pulls %d   Bytes served %s   Cache hit ratio %s   Active hosts %d (%d unbound)   Refusals %d\n\n",
		t.Pulls, stats.HumanBytes(t.BytesServed), stats.HitRatio(*t), t.Identities+t.UnboundClients, t.UnboundClients, t.Refusals)
	sb.WriteString("  " + padRight("TYPE", 12) + padRight("PULLS", 9) + padRight("HITS", 8) + padRight("MISSES", 8) +
		padRight("REFUSALS", 10) + padRight("SERVED", 13) + "HELD\n")
	lines := 4
	for _, tc := range v.report.ByType {
		typ, held := tc.Type, ""
		if typ == "" {
			typ = "(no type)"
		} else {
			held = stats.StorageBytes(v.usage, tc.Type)
		}
		fmt.Fprintf(sb, "  %s%s%s%s%s%s%s\n", padRight(typ, 12), padRight(fmt.Sprint(tc.Pulls), 9), padRight(fmt.Sprint(tc.CacheHits), 8),
			padRight(fmt.Sprint(tc.CacheMisses), 8), padRight(fmt.Sprint(tc.Refusals), 10), padRight(stats.HumanBytes(tc.BytesServed), 13), held)
		lines++
	}
	for _, typ := range stats.HeldWithoutTraffic(v.report.ByType, v.usage) {
		fmt.Fprintf(sb, "  %s%s%s%s%s%s%s\n", padRight(typ, 12), padRight("0", 9), padRight("0", 8),
			padRight("0", 8), padRight("0", 10), padRight(stats.HumanBytes(0), 13), stats.StorageBytes(v.usage, typ))
		lines++
	}
	if len(v.report.ByType) == 0 {
		sb.WriteString("  Nothing served in this window.\n")
		lines++
	}
	sb.WriteByte('\n')
	return lines + 1
}

func (v *statsView) renderHosts(sb *strings.Builder, height int) {
	lv := v.level()
	fmt.Fprintf(sb, "  Hosts (%d)\n", len(lv.hosts))
	if len(lv.hosts) == 0 {
		sb.WriteString("  None in this window.\n")
		return
	}
	sb.WriteString("  " + padRight("HOST", 32) + padRight("PULLS", 9) + padRight("BYTES", 13) + padRight("TYPES", 24) + "LAST SEEN\n")
	rows := max(height-inventoryChrome-9, inventoryMinRows)
	lv.top = scrollTop(lv.top, lv.cursor, rows, len(lv.hosts))
	end := min(len(lv.hosts), lv.top+rows)
	for i := lv.top; i < end; i++ {
		h := lv.hosts[i]
		cursor := "  "
		if i == lv.cursor {
			cursor = "> "
		}
		name := h.Identity
		if name == "" {
			name = h.ClientIP + " (unbound)"
		}
		types := make([]string, 0, len(h.ByType))
		for _, t := range h.ByType {
			types = append(types, t.Type)
		}
		sb.WriteString(cursor + padRight(name, 32) + padRight(fmt.Sprint(h.Pulls), 9) + padRight(stats.HumanBytes(h.Bytes), 13) +
			padRight(strings.Join(types, ","), 24) + stats.LastSeen(h.LastSeen, lv.since) + "\n")
	}
	if len(lv.hosts) > rows {
		fmt.Fprintf(sb, "  (%d-%d of %d)\n", lv.top+1, end, len(lv.hosts))
	}
}

func (v *statsView) renderHost(sb *strings.Builder, height int) {
	lv := v.level()
	byType := map[string]*audit.HostTypeCounts{}
	var pulls, bytes int64
	for _, h := range lv.hosts {
		pulls += h.Pulls
		bytes += h.Bytes
		for _, t := range h.ByType {
			if byType[t.Type] == nil {
				byType[t.Type] = &audit.HostTypeCounts{Type: t.Type}
			}
			byType[t.Type].Pulls += t.Pulls
			byType[t.Type].Bytes += t.Bytes
		}
	}
	fmt.Fprintf(sb, "  %d pulls, %s served\n\n", pulls, stats.HumanBytes(bytes))
	sb.WriteString("  " + padRight("TYPE", 12) + padRight("PULLS", 9) + "BYTES\n")
	types := make([]string, 0, len(byType))
	for t := range byType {
		types = append(types, t)
	}
	slices.Sort(types)
	for _, t := range types {
		sb.WriteString("  " + padRight(t, 12) + padRight(fmt.Sprint(byType[t].Pulls), 9) + stats.HumanBytes(byType[t].Bytes) + "\n")
	}
	if len(types) == 0 {
		sb.WriteString("  Nothing pulled in this window.\n")
	}
	noun := statsFetchKinds[v.kind].noun
	fmt.Fprintf(sb, "\n  Last %d %s\n", statsRecentFetches, noun)
	sb.WriteString("  " + padRight("TIME", 21) + padRight("KIND", 9) + padRight("TYPE", 9) + padRight("NAME", 48) + padRight("BYTES", 12) + "FROM\n")
	rows := max(height-inventoryChrome-12-len(types), inventoryMinRows)
	for i, ev := range lv.fetches {
		if i >= rows {
			fmt.Fprintf(sb, "  (%d more; bodega stats --host lists them)\n", len(lv.fetches)-rows)
			break
		}
		b := "unrecorded"
		if ev.Bytes != nil {
			b = stats.HumanBytes(*ev.Bytes)
		}
		from := ev.ServedFrom
		if from == "" {
			from = "catalog"
			if ev.ObjectKey == "" {
				from = "index"
			}
		}
		sb.WriteString("  " + padRight(ev.Timestamp.Format("2006-01-02 15:04:05"), 21) + padRight(ev.Kind, 9) + padRight(ev.PkgType, 9) +
			padRight(ev.PkgName, 48) + padRight(b, 12) + from + "\n")
	}
	if len(lv.fetches) == 0 {
		sb.WriteString("  No " + noun + " recorded.\n")
	}
}
