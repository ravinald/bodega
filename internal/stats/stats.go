// Package stats composes the traffic report every surface shows: the
// /api/v1/stats routes, `bodega stats`, the TUI's u popup and, through the
// API, the /stats page. The counting lives in internal/audit (what bodega
// served) and internal/storage (what it holds); this package only joins the
// two into the documents those surfaces render, so no surface counts anything
// on its own and `bodega stats --json` is byte for byte what the API answers.
package stats

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/ravinald/bodega/internal/audit"
	"github.com/ravinald/bodega/internal/manifest"
	"github.com/ravinald/bodega/internal/storage"
)

// Now is the clock every report is stamped with. It is a variable so a test
// can hold the server and the CLI to one instant and compare their documents.
var Now = time.Now

// Report is GET /api/v1/stats and `bodega stats --json`. Under a sink that
// keeps no table, Totals, ByType and Series are absent and Error and Sink say
// why; Storage is served either way. Storage is null until the server's first
// measurement lands.
type Report struct {
	Window      string                  `json:"window"`
	Since       time.Time               `json:"since"`
	GeneratedAt time.Time               `json:"generated_at"`
	Totals      *audit.ServeCounts      `json:"totals,omitempty"`
	ByType      []audit.TypeServeCounts `json:"by_type,omitempty"`
	Series      []audit.SeriesPoint     `json:"series,omitempty"`
	Storage     *storage.UsageReport    `json:"storage"`
	Error       string                  `json:"error,omitempty"`
	Sink        string                  `json:"sink,omitempty"`
}

// MarshalJSON keeps by_type present, as [] when nothing was served, on every
// report that carries totals, and absent on one that carries a refusal instead.
// The field's omitempty alone would drop an empty table from a fresh install's
// answer, and without it the 501 body would gain a by_type: null.
func (r Report) MarshalJSON() ([]byte, error) {
	type wire struct {
		Window      string                   `json:"window"`
		Since       time.Time                `json:"since"`
		GeneratedAt time.Time                `json:"generated_at"`
		Totals      *audit.ServeCounts       `json:"totals,omitempty"`
		ByType      *[]audit.TypeServeCounts `json:"by_type,omitempty"`
		Series      []audit.SeriesPoint      `json:"series,omitempty"`
		Storage     *storage.UsageReport     `json:"storage"`
		Error       string                   `json:"error,omitempty"`
		Sink        string                   `json:"sink,omitempty"`
	}
	w := wire{Window: r.Window, Since: r.Since, GeneratedAt: r.GeneratedAt, Totals: r.Totals, Series: r.Series, Storage: r.Storage, Error: r.Error, Sink: r.Sink}
	if r.Totals != nil {
		byType := r.ByType
		if byType == nil {
			byType = []audit.TypeServeCounts{}
		}
		w.ByType = &byType
	}
	return json.Marshal(w)
}

// HostsReport is GET /api/v1/stats/hosts and `bodega stats --host|--client|--pkg --json`.
type HostsReport struct {
	Window      string            `json:"window"`
	Since       time.Time         `json:"since"`
	GeneratedAt time.Time         `json:"generated_at"`
	Filter      audit.HostFilter  `json:"filter"`
	Hosts       []audit.HostStats `json:"hosts"`
}

// Window resolves a window name against Now.
func Window(name string) (audit.StatsWindow, error) {
	return audit.ParseStatsWindow(name, Now())
}

// Build composes the report for w from db and a storage measurement already
// taken. The error is audit.UnqueryableSinkError under a write-only sink, and
// the report still carries the window, the storage and the refusal, so a
// caller answers with it rather than with nothing.
func Build(ctx context.Context, db *audit.DB, w audit.StatsWindow, usage *storage.UsageReport) (Report, error) {
	rep := Report{Window: w.Name, Since: w.Since, GeneratedAt: w.Until, Storage: usage}
	if db == nil {
		rep.Error = "audit database not configured: bodega records what it serves there"
		return rep, ErrNoAuditDB
	}
	st, err := db.ServeStats(ctx, w)
	if err != nil {
		if audit.IsUnqueryable(err) {
			rep.Error, rep.Sink = err.Error(), db.SinkName()
		}
		return rep, err
	}
	rep.Totals, rep.ByType, rep.Series = &st.Totals, st.ByType, st.Series
	if rep.ByType == nil {
		rep.ByType = []audit.TypeServeCounts{}
	}
	return rep, nil
}

// ErrNoAuditDB is Build's error when no audit database is open.
var ErrNoAuditDB = errors.New("audit database not configured")

// Hosts composes the per-host report for w, narrowed by f.
func Hosts(ctx context.Context, db *audit.DB, w audit.StatsWindow, f audit.HostFilter) (HostsReport, error) {
	rep := HostsReport{Window: w.Name, Since: w.Since, GeneratedAt: w.Until, Filter: f}
	if db == nil {
		return rep, ErrNoAuditDB
	}
	hosts, err := db.ServeHosts(ctx, w, f)
	if err != nil {
		return rep, err
	}
	if hosts == nil {
		hosts = []audit.HostStats{}
	}
	rep.Hosts = hosts
	return rep, nil
}

// MeasureStorage walks every distinct backend r resolves to and stamps the
// result with Now. It lists every type prefix on every backend, so the server
// runs it on a timer and never on a request.
func MeasureStorage(ctx context.Context, r storage.Resolver) *storage.UsageReport {
	if r == nil {
		return nil
	}
	rep := storage.UsageByType(ctx, r, manifest.StoragePrefixesByType())
	rep.ComputedAt = Now().UTC()
	return &rep
}

// Encode renders v the way the API writes every JSON body, so the CLI's
// --json and the route agree byte for byte.
func Encode(v any) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetIndent("", "  ")
	if err := enc.Encode(v); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// ParsePackage splits a pkg term "{type}/{name}". The name keeps any further
// slashes, which gomod, npm scopes and OCI repositories all carry.
func ParsePackage(s string) (pkgType, name string, err error) {
	pkgType, name, ok := strings.Cut(s, "/")
	if !ok || pkgType == "" || name == "" {
		return "", "", fmt.Errorf("package %q is not {type}/{name}", s)
	}
	if !manifest.IsKnownType(pkgType) {
		return "", "", fmt.Errorf("package %q names type %q, which bodega does not serve", s, pkgType)
	}
	return pkgType, name, nil
}

// ParseSearch reads a search box's term into a host filter. The page and the
// TUI take the same three forms.
func ParseSearch(term string) (audit.HostFilter, error) {
	term = strings.TrimSpace(term)
	kind, val, ok := strings.Cut(term, ":")
	if !ok || val == "" {
		return audit.HostFilter{}, fmt.Errorf("search %q: use host:{identity}, ip:{addr} or pkg:{type}/{name}", term)
	}
	switch kind {
	case "host":
		return audit.HostFilter{Identity: val}, nil
	case "ip":
		return audit.HostFilter{ClientIP: val}, nil
	case "pkg":
		t, n, err := ParsePackage(val)
		if err != nil {
			return audit.HostFilter{}, err
		}
		return audit.HostFilter{PkgType: t, PkgName: n}, nil
	}
	return audit.HostFilter{}, fmt.Errorf("search %q: use host:{identity}, ip:{addr} or pkg:{type}/{name}", term)
}

// LastSeen renders a host's last fetch for a window opening at since: "never"
// for a host that has not fetched, and the date marked "(before window)" for
// one that stopped before it, as the page's Hosts table labels them.
func LastSeen(last, since time.Time) string {
	if last.IsZero() {
		return "never"
	}
	at := last.Local().Format("2006-01-02 15:04")
	if last.Before(since) {
		return at + " (before window)"
	}
	return at
}

// HumanBytes renders a byte count the way the page's humanBytes does.
func HumanBytes(b int64) string {
	switch {
	case b >= 1<<30:
		return fmt.Sprintf("%.1f GiB", float64(b)/(1<<30))
	case b >= 1<<20:
		return fmt.Sprintf("%.1f MiB", float64(b)/(1<<20))
	case b >= 1<<10:
		return fmt.Sprintf("%.1f KiB", float64(b)/(1<<10))
	}
	return fmt.Sprintf("%d B", b)
}

// HitRatio is hits over hits plus misses, as a percentage string, or "-" when
// the cache answered nothing either way.
func HitRatio(c audit.ServeCounts) string {
	if c.CacheHits+c.CacheMisses == 0 {
		return "-"
	}
	return fmt.Sprintf("%.0f%%", 100*float64(c.CacheHits)/float64(c.CacheHits+c.CacheMisses))
}

// StorageBytes is what the storage report holds for typ, or "unknown".
func StorageBytes(u *storage.UsageReport, typ string) string {
	if u == nil {
		return "not measured yet"
	}
	for _, tu := range u.ByType {
		if tu.Type == typ {
			if tu.Bytes == nil {
				return "unknown"
			}
			return HumanBytes(*tu.Bytes)
		}
	}
	return "-"
}

// HeldWithoutTraffic names the types storage holds objects for, or cannot
// measure, that served nothing in the window, so a per-type table shows bytes
// already held without waiting for a fetch to list the type.
func HeldWithoutTraffic(byType []audit.TypeServeCounts, u *storage.UsageReport) []string {
	if u == nil {
		return nil
	}
	served := map[string]bool{}
	for _, tc := range byType {
		served[tc.Type] = true
	}
	var out []string
	for _, tu := range u.ByType {
		if !served[tu.Type] && (tu.Objects == nil || *tu.Objects > 0) {
			out = append(out, tu.Type)
		}
	}
	return out
}
