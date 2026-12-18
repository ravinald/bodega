package audit

import (
	"cmp"
	"context"
	"database/sql"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/ravinald/bodega/internal/manifest"
)

// StatsWindow is the span a traffic report covers, Since and Until both
// included, counted in buckets of Bucket for its series. Until is the caller's
// clock, so two surfaces reading one store at one instant answer the same
// document. It is inclusive because a row the store stamped in the same
// millisecond as the request is one the request should count.
type StatsWindow struct {
	Name   string
	Since  time.Time
	Until  time.Time
	Bucket time.Duration
}

// statsWindows is the closed set of report windows. An hour is the finest
// bucket worth drawing for a day and a day the finest for a month; anything
// in between would be a chart nobody asked for.
var statsWindows = []struct {
	name         string
	span, bucket time.Duration
}{
	{"24h", 24 * time.Hour, time.Hour},
	{"7d", 7 * 24 * time.Hour, 24 * time.Hour},
	{"30d", 30 * 24 * time.Hour, 24 * time.Hour},
}

// StatsWindowNames lists the windows ParseStatsWindow accepts, in order.
func StatsWindowNames() []string {
	out := make([]string, 0, len(statsWindows))
	for _, w := range statsWindows {
		out = append(out, w.name)
	}
	return out
}

// ParseStatsWindow resolves a window name against now. The empty name is 24h.
func ParseStatsWindow(name string, now time.Time) (StatsWindow, error) {
	if name == "" {
		name = statsWindows[0].name
	}
	for _, w := range statsWindows {
		if w.name == name {
			now = now.UTC()
			return StatsWindow{Name: w.name, Since: now.Add(-w.span), Until: now, Bucket: w.bucket}, nil
		}
	}
	return StatsWindow{}, fmt.Errorf("unknown window %q (want one of: %s)", name, strings.Join(StatsWindowNames(), ", "))
}

// CacheRefusalStatuses are the cache-row statuses that refused a client. The
// rest (hit, miss, policy_warn, index_filtered) answered it.
func CacheRefusalStatuses() []string {
	return []string{CacheChecksumMismatch, CachePolicyViolation, CacheMalwareBlocked}
}

// ServeCounts is what bodega served over a window. A pull is a serve_fetch
// that handed over a stored object; an index read is one that did not. Bytes
// sum only rows that measured them, and BytesUnrecorded counts the
// serve_fetch rows that did not, so a total built from older rows says how
// much it is missing instead of reading low.
type ServeCounts struct {
	Pulls           int64 `json:"pulls"`
	IndexReads      int64 `json:"index_reads"`
	CacheHits       int64 `json:"cache_hits"`
	CacheMisses     int64 `json:"cache_misses"`
	BytesServed     int64 `json:"bytes_served"`
	BytesFromCache  int64 `json:"bytes_from_cache"`
	BytesUnrecorded int64 `json:"bytes_unrecorded"`
	Refusals        int64 `json:"refusals"`
	Identities      int64 `json:"identities"`
	UnboundClients  int64 `json:"unbound_clients"`
}

// TypeServeCounts is one package type's ServeCounts. Type is "" for refusals
// on a route that names no package type.
type TypeServeCounts struct {
	Type string `json:"type"`
	ServeCounts
}

// SeriesPoint is one bucket of a window: the pulls and bytes served from
// Start until the next point's Start.
type SeriesPoint struct {
	Start time.Time `json:"start"`
	Pulls int64     `json:"pulls"`
	Bytes int64     `json:"bytes"`
}

// ServeStats is DB.ServeStats's answer.
type ServeStats struct {
	Totals ServeCounts       `json:"totals"`
	ByType []TypeServeCounts `json:"by_type"`
	Series []SeriesPoint     `json:"series"`
}

// HostFilter narrows DB.ServeHosts. Every set field must match. PkgName
// matches the name the row recorded or the name its object key resolves to,
// so an apt row, whose recorded name is the pool path, still answers to the
// package name.
type HostFilter struct {
	Identity string `json:"identity,omitempty"`
	ClientIP string `json:"client,omitempty"`
	PkgType  string `json:"pkg_type,omitempty"`
	PkgName  string `json:"name,omitempty"`
}

// HostTypeCounts is one host's traffic for one package type.
type HostTypeCounts struct {
	Type  string `json:"type"`
	Pulls int64  `json:"pulls"`
	Bytes int64  `json:"bytes"`
}

// HostStats is one host's traffic over a window. A host is an identity a
// binding resolved, or, for requests nothing bound, a client address; exactly
// one of Identity and ClientIP is set. LastSeen is the host's latest fetch at
// any time, so it precedes the window for a known identity that has gone
// quiet, and is zero for one that never fetched.
type HostStats struct {
	Identity string `json:"identity,omitempty"`
	ClientIP string `json:"client_ip,omitempty"`
	Pulls    int64  `json:"pulls"`
	// IndexReads counts the apt index files a package filter names, when the
	// filter names an index rather than a package; it is never part of Pulls.
	IndexReads int64            `json:"index_reads,omitempty"`
	Bytes      int64            `json:"bytes"`
	LastSeen   time.Time        `json:"last_seen,omitzero"`
	ByType     []HostTypeCounts `json:"by_type"`
}

// hostServeRow is one group a sink returns for ServeHosts. Name and ObjectKey
// are set only when the filter names a package, which is the one case the
// aggregation needs to see them.
type hostServeRow struct {
	Identity, ClientIP, PkgType, PkgName, ObjectKey string
	Pulls, IndexReads, Bytes                        int64
	LastSeen                                        time.Time
}

// statsDialect is what differs between the two queryable sinks for these
// queries: placeholders, how a time binds, and how a timestamp truncates to a
// bucket key. Everything else is one statement, so the sinks cannot drift on
// what a pull or a refusal is.
type statsDialect struct {
	ph       func(int) string
	bindTime func(time.Time) any
	// bucket renders the bucket key, "YYYY-MM-DDTHH" or "YYYY-MM-DD" in UTC.
	bucket    func(hourly bool) string
	parseTime func(any) time.Time
}

var sqliteStats = statsDialect{
	ph:       func(int) string { return "?" },
	bindTime: func(t time.Time) any { return t.UTC().Format(sqliteEventTime) },
	bucket: func(hourly bool) string {
		if hourly {
			return "substr(timestamp, 1, 13)"
		}
		return "substr(timestamp, 1, 10)"
	},
	parseTime: sqliteTime,
}

var postgresStats = statsDialect{
	ph:       func(i int) string { return fmt.Sprintf("$%d", i) },
	bindTime: func(t time.Time) any { return t.UTC() },
	bucket: func(hourly bool) string {
		if hourly {
			return `to_char(timestamp AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24')`
		}
		return `to_char(timestamp AT TIME ZONE 'UTC', 'YYYY-MM-DD')`
	},
	parseTime: pgTime,
}

// sqliteEventTime is the events table's stored form, '%Y-%m-%dT%H:%M:%fZ'. A
// bound limit has to be the same width, or the text comparison orders
// "…05Z" after "…05.120Z" and a row on the boundary second lands outside.
const sqliteEventTime = "2006-01-02T15:04:05.000Z"

// countsColumns is the select list behind ServeCounts. The event types and
// statuses are package constants, never input.
func countsColumns() string {
	sf, refusals := string(EventServeFetch), "'"+strings.Join(CacheRefusalStatuses(), "', '")+"'"
	return fmt.Sprintf(`
	  CAST(COALESCE(SUM(CASE WHEN event_type = '%[1]s' AND object_key IS NOT NULL THEN 1 ELSE 0 END), 0) AS BIGINT),
	  CAST(COALESCE(SUM(CASE WHEN event_type = '%[1]s' AND object_key IS NULL THEN 1 ELSE 0 END), 0) AS BIGINT),
	  CAST(COALESCE(SUM(CASE WHEN event_type = '%[1]s' AND served_from = '%[2]s' THEN 1 ELSE 0 END), 0) AS BIGINT),
	  CAST(COALESCE(SUM(CASE WHEN event_type = '%[1]s' AND served_from = '%[3]s' THEN 1 ELSE 0 END), 0) AS BIGINT),
	  CAST(COALESCE(SUM(CASE WHEN event_type = '%[1]s' THEN bytes END), 0) AS BIGINT),
	  CAST(COALESCE(SUM(CASE WHEN event_type = '%[1]s' AND served_from = '%[2]s' THEN bytes END), 0) AS BIGINT),
	  CAST(COALESCE(SUM(CASE WHEN event_type = '%[1]s' AND bytes IS NULL THEN 1 ELSE 0 END), 0) AS BIGINT),
	  CAST(COALESCE(SUM(CASE WHEN event_type = '%[4]s' OR (event_type = '%[5]s' AND status IN (%[6]s)) THEN 1 ELSE 0 END), 0) AS BIGINT),
	  COUNT(DISTINCT CASE WHEN event_type = '%[1]s' AND identity <> '' THEN identity END),
	  COUNT(DISTINCT CASE WHEN event_type = '%[1]s' AND identity = '' THEN client_ip END)`,
		sf, ServedCacheHit, ServedCacheMiss, string(EventDenied), string(EventCache), refusals)
}

func scanCounts(sc interface{ Scan(...any) error }, lead ...any) (ServeCounts, error) {
	var c ServeCounts
	dest := append(lead, &c.Pulls, &c.IndexReads, &c.CacheHits, &c.CacheMisses, &c.BytesServed,
		&c.BytesFromCache, &c.BytesUnrecorded, &c.Refusals, &c.Identities, &c.UnboundClients)
	return c, sc.Scan(dest...)
}

// queryServeStats is EventReader.QueryServeStats for either dialect.
func queryServeStats(ctx context.Context, db *sql.DB, d statsDialect, w StatsWindow) (ServeStats, error) {
	var out ServeStats
	where := fmt.Sprintf(` FROM events WHERE timestamp >= %s AND timestamp <= %s AND event_type IN ('%s', '%s', '%s')`,
		d.ph(1), d.ph(2), EventServeFetch, EventDenied, EventCache)
	args := []any{d.bindTime(w.Since), d.bindTime(w.Until)}

	//nolint:gosec // G202: the statement is assembled from package constants; the window is bound.
	totals, err := scanCounts(db.QueryRowContext(ctx, "SELECT"+countsColumns()+where, args...))
	if err != nil {
		return out, fmt.Errorf("serve totals: %w", err)
	}
	out.Totals = totals

	//nolint:gosec // G202: as above.
	rows, err := db.QueryContext(ctx, "SELECT pkg_type,"+countsColumns()+where+" GROUP BY pkg_type ORDER BY pkg_type", args...)
	if err != nil {
		return out, fmt.Errorf("serve by type: %w", err)
	}
	defer rows.Close()
	for rows.Next() {
		var typ string
		c, err := scanCounts(rows, &typ)
		if err != nil {
			return out, err
		}
		out.ByType = append(out.ByType, TypeServeCounts{Type: typ, ServeCounts: c})
	}
	if err := rows.Err(); err != nil {
		return out, err
	}

	hourly := w.Bucket < 24*time.Hour
	//nolint:gosec // G202: the bucket expression is one of two fixed strings per dialect.
	series, err := db.QueryContext(ctx, fmt.Sprintf(`SELECT %s,
	  CAST(COALESCE(SUM(CASE WHEN object_key IS NOT NULL THEN 1 ELSE 0 END), 0) AS BIGINT),
	  CAST(COALESCE(SUM(bytes), 0) AS BIGINT)
	  FROM events WHERE timestamp >= %s AND timestamp <= %s AND event_type = '%s'
	  GROUP BY 1`, d.bucket(hourly), d.ph(1), d.ph(2), EventServeFetch), args...)
	if err != nil {
		return out, fmt.Errorf("serve series: %w", err)
	}
	defer series.Close()
	got := map[time.Time]SeriesPoint{}
	layout := "2006-01-02"
	if hourly {
		layout = "2006-01-02T15"
	}
	for series.Next() {
		var key string
		var p SeriesPoint
		if err := series.Scan(&key, &p.Pulls, &p.Bytes); err != nil {
			return out, err
		}
		start, err := time.Parse(layout, key)
		if err != nil {
			return out, fmt.Errorf("serve series bucket %q: %w", key, err)
		}
		p.Start = start
		got[start] = p
	}
	if err := series.Err(); err != nil {
		return out, err
	}
	out.Series = fillSeries(w, got)
	return out, nil
}

// fillSeries lays the buckets out end to end over the window, zeros included,
// so a chart's x axis is the window rather than whichever hours had traffic.
func fillSeries(w StatsWindow, got map[time.Time]SeriesPoint) []SeriesPoint {
	var out []SeriesPoint
	last := w.Until.Truncate(w.Bucket)
	for t := w.Since.Truncate(w.Bucket); !t.After(last); t = t.Add(w.Bucket) {
		p, ok := got[t]
		if !ok {
			p = SeriesPoint{Start: t}
		}
		out = append(out, p)
	}
	return out
}

// queryServeHosts is EventReader.QueryServeHosts for either dialect.
func queryServeHosts(ctx context.Context, db *sql.DB, d statsDialect, w StatsWindow, f HostFilter) ([]hostServeRow, error) {
	var args []any
	bind := func(v any) string {
		args = append(args, v)
		return d.ph(len(args))
	}
	where := []string{
		"event_type = " + bind(string(EventServeFetch)),
		"timestamp >= " + bind(d.bindTime(w.Since)),
		"timestamp <= " + bind(d.bindTime(w.Until)),
	}
	if f.Identity != "" {
		where = append(where, "identity = "+bind(f.Identity))
	}
	if f.ClientIP != "" {
		where = append(where, "client_ip = "+bind(f.ClientIP))
	}
	if f.PkgType != "" {
		where = append(where, "pkg_type = "+bind(f.PkgType))
	}
	group := "identity, addr, pkg_type"
	cols := "'', ''"
	if f.PkgName != "" {
		// Only rows that handed over an object pulled the package. The name
		// is matched after the read, against the key as well as the column.
		// An apt index row carries no object, so it is read only by its exact
		// recorded name; other types' metadata reads share a package's name
		// and would list hosts that only browsed it.
		where = append(where, "(object_key IS NOT NULL OR (pkg_type = "+bind("apt")+" AND pkg_name = "+bind(f.PkgName)+"))")
		group += ", pkg_name, object_key"
		cols = "pkg_name, COALESCE(object_key, '')"
	}
	//nolint:gosec // G202: WHERE and GROUP BY are assembled from fixed fragments; every value is bound.
	q := `SELECT identity, CASE WHEN identity = '' THEN client_ip ELSE '' END AS addr, pkg_type, ` + cols + `,
	  CAST(COALESCE(SUM(CASE WHEN object_key IS NOT NULL THEN 1 ELSE 0 END), 0) AS BIGINT),
	  CAST(COALESCE(SUM(CASE WHEN object_key IS NULL THEN 1 ELSE 0 END), 0) AS BIGINT),
	  CAST(COALESCE(SUM(bytes), 0) AS BIGINT),
	  MAX(timestamp)
	  FROM events WHERE ` + strings.Join(where, " AND ") + ` GROUP BY ` + group
	rows, err := db.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, fmt.Errorf("serve hosts: %w", err)
	}
	defer rows.Close()
	var out []hostServeRow
	for rows.Next() {
		var r hostServeRow
		var last any
		if err := rows.Scan(&r.Identity, &r.ClientIP, &r.PkgType, &r.PkgName, &r.ObjectKey, &r.Pulls, &r.IndexReads, &r.Bytes, &last); err != nil {
			return nil, err
		}
		r.LastSeen = d.parseTime(last).UTC()
		out = append(out, r)
	}
	return out, rows.Err()
}

// pulledPackage reports whether a row handed over the named package. Both
// sides compare under the type's canonical name, because a PyPI wheel path and
// the audit row written from it carry the distribution's underscore spelling
// while operators and the serving path name it per PEP 503.
func pulledPackage(r hostServeRow, name string) bool {
	want := manifest.CanonicalName(r.PkgType, name)
	if manifest.CanonicalName(r.PkgType, r.PkgName) == want {
		return true
	}
	_, keyName, _ := manifest.ParseKey(r.ObjectKey)
	return keyName != "" && manifest.CanonicalName(r.PkgType, keyName) == want
}

// queryLastServe is EventReader.QueryLastServe for either dialect. It reads in
// chunks so a fleet's worth of identities stays under SQLite's bound-parameter
// limit.
func queryLastServe(ctx context.Context, db *sql.DB, d statsDialect, identities []string) (map[string]time.Time, error) {
	const chunk = 500
	out := map[string]time.Time{}
	for len(identities) > 0 {
		n := min(chunk, len(identities))
		part := identities[:n]
		identities = identities[n:]
		args := []any{string(EventServeFetch)}
		marks := make([]string, len(part))
		for i, id := range part {
			args = append(args, id)
			marks[i] = d.ph(len(args))
		}
		//nolint:gosec // G202: the IN list is placeholders only; every value is bound.
		q := `SELECT identity, MAX(timestamp) FROM events WHERE event_type = ` + d.ph(1) +
			` AND identity IN (` + strings.Join(marks, ", ") + `) GROUP BY identity`
		rows, err := db.QueryContext(ctx, q, args...)
		if err != nil {
			return nil, fmt.Errorf("last serve: %w", err)
		}
		for rows.Next() {
			var id string
			var last any
			if err := rows.Scan(&id, &last); err != nil {
				rows.Close()
				return nil, err
			}
			out[id] = d.parseTime(last).UTC()
		}
		err = rows.Err()
		rows.Close()
		if err != nil {
			return nil, err
		}
	}
	return out, nil
}

// sortHosts puts the hosts an operator most needs to see first: those that
// never fetched, then those whose last fetch precedes since, then the rest
// busiest first. Ties break by identity, then client address.
func sortHosts(hs []HostStats, since time.Time) {
	rank := func(h HostStats) int {
		switch {
		case h.LastSeen.IsZero():
			return 0
		case h.LastSeen.Before(since):
			return 1
		}
		return 2
	}
	slices.SortFunc(hs, func(a, b HostStats) int {
		if c := cmp.Compare(rank(a), rank(b)); c != 0 {
			return c
		}
		if c := cmp.Compare(b.Pulls, a.Pulls); c != 0 {
			return c
		}
		if c := strings.Compare(a.Identity, b.Identity); c != 0 {
			return c
		}
		return strings.Compare(a.ClientIP, b.ClientIP)
	})
}

// aggregateHosts folds sink rows into one HostStats per host, in sortHosts
// order.
func aggregateHosts(rows []hostServeRow, f HostFilter, since time.Time) []HostStats {
	type hostKey struct{ identity, addr string }
	at := map[hostKey]*HostStats{}
	var order []hostKey
	for _, r := range rows {
		if f.PkgName != "" && !pulledPackage(r, f.PkgName) {
			continue
		}
		k := hostKey{r.Identity, r.ClientIP}
		h, ok := at[k]
		if !ok {
			h = &HostStats{Identity: r.Identity, ClientIP: r.ClientIP}
			at[k] = h
			order = append(order, k)
		}
		h.Pulls += r.Pulls
		if f.PkgName != "" {
			h.IndexReads += r.IndexReads
		}
		h.Bytes += r.Bytes
		if r.LastSeen.After(h.LastSeen) {
			h.LastSeen = r.LastSeen
		}
		i := slices.IndexFunc(h.ByType, func(t HostTypeCounts) bool { return t.Type == r.PkgType })
		if i < 0 {
			h.ByType = append(h.ByType, HostTypeCounts{Type: r.PkgType})
			i = len(h.ByType) - 1
		}
		h.ByType[i].Pulls += r.Pulls
		h.ByType[i].Bytes += r.Bytes
	}
	out := make([]HostStats, 0, len(order))
	for _, k := range order {
		h := at[k]
		if f.PkgName != "" && h.Pulls == 0 && h.IndexReads == 0 {
			continue
		}
		slices.SortFunc(h.ByType, func(a, b HostTypeCounts) int { return strings.Compare(a.Type, b.Type) })
		out = append(out, *h)
	}
	sortHosts(out, since)
	return out
}

func (s *sqliteSink) QueryServeStats(ctx context.Context, w StatsWindow) (ServeStats, error) {
	return queryServeStats(ctx, s.rdb, sqliteStats, w)
}

func (s *sqliteSink) QueryServeHosts(ctx context.Context, w StatsWindow, f HostFilter) ([]HostStats, error) {
	rows, err := queryServeHosts(ctx, s.rdb, sqliteStats, w, f)
	if err != nil {
		return nil, err
	}
	return aggregateHosts(rows, f, w.Since), nil
}

func (s *sqliteSink) QueryLastServe(ctx context.Context, identities []string) (map[string]time.Time, error) {
	return queryLastServe(ctx, s.rdb, sqliteStats, identities)
}

func (s *postgresSink) QueryServeStats(ctx context.Context, w StatsWindow) (ServeStats, error) {
	return queryServeStats(ctx, s.db, postgresStats, w)
}

func (s *postgresSink) QueryServeHosts(ctx context.Context, w StatsWindow, f HostFilter) ([]HostStats, error) {
	rows, err := queryServeHosts(ctx, s.db, postgresStats, w, f)
	if err != nil {
		return nil, err
	}
	return aggregateHosts(rows, f, w.Since), nil
}

func (s *postgresSink) QueryLastServe(ctx context.Context, identities []string) (map[string]time.Time, error) {
	return queryLastServe(ctx, s.db, postgresStats, identities)
}

// ServeStats answers what bodega served over w, per package type and in
// total, with a series of pulls and bytes per bucket. It refuses with
// UnqueryableSinkError under a write-only sink, as Count does.
func (a *DB) ServeStats(ctx context.Context, w StatsWindow) (ServeStats, error) {
	a.awaitPending(ctx)
	r, err := a.reader("serve statistics")
	if err != nil {
		return ServeStats{}, err
	}
	return r.QueryServeStats(ctx, w)
}

// ServeHosts answers, per identity and per unbound client address, what each
// pulled over w, narrowed by f.
//
// With no filter, or one naming only an identity, it also lists every identity
// a binding or an inventory mapping names, at zero pulls when it sent nothing
// in w, because a host that stopped fetching is the one an operator most needs
// to see. An unbound address has no name outside its own events, so it appears
// only for a window it fetched in. A client or package filter asks who sent
// that traffic, which an idle identity did not.
//
// The merge happens here rather than in the sink query: bindings and inventory
// live in the local store, while events may live in Postgres.
func (a *DB) ServeHosts(ctx context.Context, w StatsWindow, f HostFilter) ([]HostStats, error) {
	a.awaitPending(ctx)
	r, err := a.reader("serve statistics by host")
	if err != nil {
		return nil, err
	}
	hosts, err := r.QueryServeHosts(ctx, w, f)
	if err != nil || f.ClientIP != "" || f.PkgType != "" || f.PkgName != "" {
		return hosts, err
	}
	known, err := a.knownIdentities(ctx)
	if err != nil {
		return nil, err
	}
	listed := map[string]bool{}
	for _, h := range hosts {
		if h.Identity != "" {
			listed[h.Identity] = true
		}
	}
	var idle []string
	for _, id := range known {
		if !listed[id] && (f.Identity == "" || f.Identity == id) {
			idle = append(idle, id)
		}
	}
	if len(idle) == 0 {
		return hosts, nil
	}
	last, err := r.QueryLastServe(ctx, idle)
	if err != nil {
		return nil, err
	}
	for _, id := range idle {
		hosts = append(hosts, HostStats{Identity: id, LastSeen: last[id], ByType: []HostTypeCounts{}})
	}
	sortHosts(hosts, w.Since)
	return hosts, nil
}

// knownIdentities is every identity a binding or an inventory mapping names,
// each once, sorted.
func (a *DB) knownIdentities(ctx context.Context) ([]string, error) {
	bindings, err := a.ListIdentityBindings(ctx)
	if err != nil {
		return nil, fmt.Errorf("identity bindings: %w", err)
	}
	inv, err := a.ListInventoryHosts(ctx)
	if err != nil {
		return nil, fmt.Errorf("inventory hosts: %w", err)
	}
	var out []string
	for _, b := range bindings {
		out = append(out, b.Identity)
	}
	for _, h := range inv {
		out = append(out, h.Identity)
	}
	out = slices.DeleteFunc(out, func(id string) bool { return id == "" })
	slices.Sort(out)
	return slices.Compact(out), nil
}
