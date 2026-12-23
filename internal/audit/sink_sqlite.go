package audit

import (
	"context"
	"database/sql"
	"fmt"
	"strings"
	"time"
)

// sqliteSink writes the event stream into the same file the operational state
// lives in, through the same two handles *DB uses: rdb for queries and wdb for
// writes.
//
// It shares them rather than opening the file a third time. Two unbounded
// pools on one file are two sets of connections contending for the same write
// lock, which is the loss busyTimeout exists to stop; the split that does ship
// works because exactly one of the two pools writes and it is capped at one
// connection. See DB.writer.
type sqliteSink struct {
	rdb      *sql.DB
	wdb      *sql.DB
	readOnly bool
}

func (s *sqliteSink) Name() string { return SinkSQLite }

// writer is the handle every sink write goes through, for the same reason
// DB.writer exists: a new write that names the field picks whichever handle
// its neighbour picked, and rdb is query_only. On a read-only open there is no
// write handle, so this returns the one that refuses rather than the nil the
// field holds.
func (s *sqliteSink) writer() *sql.DB {
	if s.wdb != nil {
		return s.wdb
	}
	return s.rdb
}

// Close is a no-op: the handle belongs to *DB, which closes it.
func (s *sqliteSink) Close() error { return nil }

func (s *sqliteSink) Record(ctx context.Context, ev Event) error {
	if s.readOnly {
		return nil
	}
	_, err := s.writer().ExecContext(ctx,
		`INSERT INTO events (event_type, pkg_type, pkg_name, pkg_version, client_ip, user_agent, status, duration_ms, details, actor, identity, object_key, digest, bytes, served_from)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		string(ev.EventType), ev.PkgType, ev.PkgName, ev.PkgVersion,
		ev.ClientIP, ev.UserAgent, ev.Status, ev.DurationMs, ev.Details, ev.Actor, ev.Identity,
		nullIfEmpty(ev.ObjectKey), nullIfEmpty(ev.Digest), nullInt64(ev.Bytes), nullIfEmpty(ev.ServedFrom),
	)
	return err
}

// eventInsertCols is the column count each row of a batched events INSERT
// binds; eventBatchRows x this stays under SQLite's 32,766 variable ceiling.
const (
	eventInsertCols = 15
	eventBatchRows  = 500
)

// recordEvents writes evs in one transaction, as multi-row INSERTs of at most
// eventBatchRows rows, so the batch takes the write connection once and pays
// one commit.
func (s *sqliteSink) recordEvents(ctx context.Context, evs []Event) error {
	if s.readOnly || len(evs) == 0 {
		return nil
	}
	tx, err := s.writer().BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	for start := 0; start < len(evs); start += eventBatchRows {
		chunk := evs[start:min(start+eventBatchRows, len(evs))]
		var q strings.Builder
		q.WriteString(`INSERT INTO events (event_type, pkg_type, pkg_name, pkg_version, client_ip, user_agent, status, duration_ms, details, actor, identity, object_key, digest, bytes, served_from) VALUES `)
		args := make([]any, 0, len(chunk)*eventInsertCols)
		for i, ev := range chunk {
			if i > 0 {
				q.WriteString(", ")
			}
			q.WriteString("(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)")
			args = append(args,
				string(ev.EventType), ev.PkgType, ev.PkgName, ev.PkgVersion,
				ev.ClientIP, ev.UserAgent, ev.Status, ev.DurationMs, ev.Details, ev.Actor, ev.Identity,
				nullIfEmpty(ev.ObjectKey), nullIfEmpty(ev.Digest), nullInt64(ev.Bytes), nullIfEmpty(ev.ServedFrom))
		}
		if _, err := tx.ExecContext(ctx, q.String(), args...); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// RecordDiscovery upserts the batch. One multi-row INSERT is one implicit
// transaction, so a chunk lands whole or not at all without an explicit BEGIN,
// and the drain pays one write lock per batch instead of one per observation.
func (s *sqliteSink) RecordDiscovery(ctx context.Context, rows ...DiscoveryRow) (int, error) {
	if s.readOnly || len(rows) == 0 {
		return len(rows), nil
	}
	if err := validateDiscovery(rows); err != nil {
		return 0, err
	}
	applied := 0
	for _, chunk := range chunkDiscovery(rows) {
		//nolint:gosec // G202: the statement is assembled from a generated placeholder list; every value is bound.
		q, args := buildDiscoveryUpsert(coalesceDiscovery(chunk), false)
		if _, err := s.writer().ExecContext(ctx, q, args...); err != nil {
			return applied, err
		}
		applied += len(chunk)
	}
	return applied, nil
}

// eventQuery is the statement QueryEvents runs, apart so a test can read the
// plan SQLite gives it.
func eventQuery(f Filter) (string, []any, error) {
	var where []string
	var args []interface{}

	if f.EventType != "" {
		where = append(where, "event_type = ?")
		args = append(args, string(f.EventType))
	}
	if f.PkgType != "" {
		where = append(where, "pkg_type = ?")
		args = append(args, f.PkgType)
	}
	if f.PkgName != "" {
		where = append(where, "pkg_name = ?")
		args = append(args, f.PkgName)
	}
	if f.ClientIP != "" {
		where = append(where, "client_ip = ?")
		args = append(args, f.ClientIP)
	}
	if f.Actor != "" {
		where = append(where, "actor = ?")
		args = append(args, f.Actor)
	}
	if f.Identity != "" {
		where = append(where, "identity = ?")
		args = append(args, f.Identity)
	}
	kind, err := fetchKindWhere(f.Kind, func(v any) string { args = append(args, v); return "?" })
	if err != nil {
		return "", nil, err
	}
	if kind != "" {
		where = append(where, kind)
	}
	if !f.Since.IsZero() {
		where = append(where, "timestamp >= ?")
		args = append(args, f.Since.UTC().Format(time.RFC3339Nano))
	}
	if !f.Until.IsZero() {
		where = append(where, "timestamp <= ?")
		args = append(args, f.Until.UTC().Format(time.RFC3339Nano))
	}
	if f.AfterID != nil {
		where = append(where, "id > ?")
		args = append(args, *f.AfterID)
	}

	query := "SELECT id, timestamp, event_type, pkg_type, pkg_name, pkg_version, client_ip, user_agent, status, duration_ms, details, actor, identity, COALESCE(object_key, ''), COALESCE(digest, ''), bytes, COALESCE(served_from, '') FROM events"
	if len(where) > 0 {
		//nolint:gosec // G202: WHERE clause assembled from a fixed slice of internal predicates; values are bound via ? parameters in `args`.
		query += " WHERE " + strings.Join(where, " AND ")
	}
	query += eventOrder(f)
	//nolint:gosec // G202: LIMIT clause built from a clamped int literal, no user-controlled string interpolation.
	query += fmt.Sprintf(" LIMIT %d", effectiveLimit(f.Limit))
	return query, args, nil
}

func (s *sqliteSink) QueryEvents(ctx context.Context, f Filter) ([]StoredEvent, error) {
	query, args, err := eventQuery(f)
	if err != nil {
		return nil, err
	}
	rows, err := s.rdb.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var events []StoredEvent
	for rows.Next() {
		var se StoredEvent
		var ts string
		var et string
		var bytes sql.NullInt64
		err := rows.Scan(&se.ID, &ts, &et,
			&se.PkgType, &se.PkgName, &se.PkgVersion,
			&se.ClientIP, &se.UserAgent, &se.Status,
			&se.DurationMs, &se.Details, &se.Actor, &se.Identity,
			&se.ObjectKey, &se.Digest, &bytes, &se.ServedFrom)
		if err != nil {
			return nil, err
		}
		se.EventType = EventType(et)
		se.Bytes = int64Ptr(bytes)
		se.Timestamp, _ = time.Parse(time.RFC3339Nano, ts)
		events = append(events, se)
	}
	return events, rows.Err()
}

func (s *sqliteSink) CountEvents(ctx context.Context, f Filter) (int64, error) {
	var where []string
	var args []interface{}

	if f.EventType != "" {
		where = append(where, "event_type = ?")
		args = append(args, string(f.EventType))
	}
	if f.PkgType != "" {
		where = append(where, "pkg_type = ?")
		args = append(args, f.PkgType)
	}

	query := "SELECT COUNT(*) FROM events"
	if len(where) > 0 {
		//nolint:gosec // G202: WHERE clause assembled from a fixed slice of internal predicates; values are bound via ? parameters in `args`.
		query += " WHERE " + strings.Join(where, " AND ")
	}

	var count int64
	err := s.rdb.QueryRowContext(ctx, query, args...).Scan(&count)
	return count, err
}

func (s *sqliteSink) QueryServed(ctx context.Context, identity string, since time.Time) ([]ServedArtifact, error) {
	q := `SELECT DISTINCT pkg_type, pkg_name, pkg_version, COALESCE(digest, '')
	      FROM events
	      WHERE identity = ? AND event_type = ? AND object_key IS NOT NULL`
	args := []any{identity, string(EventServeFetch)}
	if !since.IsZero() {
		q += " AND timestamp >= ?"
		args = append(args, since.UTC().Format(time.RFC3339Nano))
	}
	q += " ORDER BY 1, 2, 3, 4"

	rows, err := s.rdb.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []ServedArtifact
	for rows.Next() {
		var sa ServedArtifact
		if err := rows.Scan(&sa.PkgType, &sa.PkgName, &sa.PkgVersion, &sa.Digest); err != nil {
			return nil, err
		}
		out = append(out, sa)
	}
	return out, rows.Err()
}

func (s *sqliteSink) QueryServedObjects(ctx context.Context, identity string) ([]ServedObject, error) {
	rows, err := s.rdb.QueryContext(ctx, `SELECT DISTINCT pkg_type, pkg_name, pkg_version, object_key, COALESCE(digest, '')
	      FROM events
	      WHERE event_type = ? AND object_key IS NOT NULL AND (? = '' OR identity = ?)
	      ORDER BY 1, 2, 3, 4, 5`,
		string(EventServeFetch), identity, identity)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return scanServedObjects(rows)
}

func (s *sqliteSink) QueryServeHistory(ctx context.Context) (ServeHistory, error) {
	var out ServeHistory
	var since sql.NullString
	if err := s.rdb.QueryRowContext(ctx, `SELECT MIN(timestamp) FROM events`).Scan(&since); err != nil {
		return out, err
	}
	out.Since = sqliteTime(since.String)
	rows, err := s.rdb.QueryContext(ctx, `SELECT pkg_type, pkg_name, pkg_version, object_key, COALESCE(digest, ''),
	             COALESCE(identity, ''), COALESCE(client_ip, ''), MIN(timestamp)
	      FROM events
	      WHERE event_type = ? AND object_key IS NOT NULL
	      GROUP BY 1, 2, 3, 4, 5, 6, 7
	      ORDER BY 1, 2, 3, 4, 5, 6, 7`,
		string(EventServeFetch))
	if err != nil {
		return out, err
	}
	defer rows.Close()
	out.Records, err = scanServeRecords(rows, sqliteTime)
	return out, err
}

func (s *sqliteSink) ListDiscovery(ctx context.Context, f DiscoveryFilter) ([]DiscoveryRow, error) {
	var where []string
	var args []any

	if f.RegistryType != "" {
		where = append(where, "registry_type = ?")
		args = append(args, f.RegistryType)
	}
	if f.PatternHint != "" {
		where = append(where, "pattern_hint = ?")
		args = append(args, f.PatternHint)
	}
	if f.Decision != "" {
		where = append(where, "decision = ?")
		args = append(args, f.Decision)
	}
	if !f.Since.IsZero() {
		where = append(where, "last_seen >= ?")
		args = append(args, f.Since.UTC().Format(time.RFC3339Nano))
	}

	q := `SELECT registry_type, host, pattern_hint, pkg_name, pkg_version, decision,
	             upstream_url, first_seen, last_seen, last_client, last_identity, request_count
	      FROM upstream_discovery`
	if len(where) > 0 {
		//nolint:gosec // G202: WHERE clause assembled from a fixed slice of internal predicates; values are bound via ? parameters in `args`.
		q += " WHERE " + strings.Join(where, " AND ")
	}
	q += " ORDER BY last_seen DESC"
	//nolint:gosec // G202: LIMIT clause built from a clamped int literal, no user-controlled string interpolation.
	q += fmt.Sprintf(" LIMIT %d", effectiveLimit(f.Limit))

	rows, err := s.rdb.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []DiscoveryRow
	for rows.Next() {
		var r DiscoveryRow
		var firstSeen, lastSeen string
		if err := rows.Scan(&r.RegistryType, &r.Host, &r.PatternHint, &r.PkgName, &r.PkgVersion,
			&r.Decision, &r.UpstreamURL, &firstSeen, &lastSeen, &r.LastClient, &r.LastIdentity, &r.RequestCount); err != nil {
			return nil, err
		}
		r.FirstSeen, _ = time.Parse(time.RFC3339Nano, firstSeen)
		r.LastSeen, _ = time.Parse(time.RFC3339Nano, lastSeen)
		out = append(out, r)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("scan discovery: %w", err)
	}
	return out, nil
}

func (s *sqliteSink) AggregateDiscovery(ctx context.Context, registryType string) ([]DiscoveryAggregate, error) {
	var (
		rows *sql.Rows
		err  error
	)
	q := `SELECT registry_type, pattern_hint,
	             MAX(host)                       AS host,
	             SUM(request_count)              AS total,
	             MIN(first_seen)                 AS first_seen,
	             MAX(last_seen)                  AS last_seen,
	             GROUP_CONCAT(DISTINCT decision) AS decisions,
	             MAX(upstream_url)               AS sample_upstream
	      FROM upstream_discovery`
	if registryType != "" {
		q += " WHERE registry_type = ?"
		q += " GROUP BY registry_type, pattern_hint ORDER BY last_seen DESC"
		rows, err = s.rdb.QueryContext(ctx, q, registryType)
	} else {
		q += " GROUP BY registry_type, pattern_hint ORDER BY last_seen DESC"
		rows, err = s.rdb.QueryContext(ctx, q)
	}
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []DiscoveryAggregate
	for rows.Next() {
		var a DiscoveryAggregate
		var firstSeen, lastSeen string
		var decisions, sampleUpstream sql.NullString
		if err := rows.Scan(&a.RegistryType, &a.PatternHint, &a.Host, &a.RequestCount,
			&firstSeen, &lastSeen, &decisions, &sampleUpstream); err != nil {
			return nil, err
		}
		a.FirstSeen, _ = time.Parse(time.RFC3339Nano, firstSeen)
		a.LastSeen, _ = time.Parse(time.RFC3339Nano, lastSeen)
		if decisions.Valid {
			a.Decisions = decisions.String
		}
		if sampleUpstream.Valid {
			a.SampleUpstream = sampleUpstream.String
		}
		out = append(out, a)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("scan discovery aggregate: %w", err)
	}
	return out, nil
}

func (s *sqliteSink) ClearDiscovery(ctx context.Context, registryType string) (int64, error) {
	var (
		res sql.Result
		err error
	)
	if registryType == "" {
		res, err = s.writer().ExecContext(ctx, `DELETE FROM upstream_discovery`)
	} else {
		res, err = s.writer().ExecContext(ctx,
			`DELETE FROM upstream_discovery WHERE registry_type = ?`, registryType)
	}
	if err != nil {
		return 0, err
	}
	n, _ := res.RowsAffected()
	return n, nil
}

func (s *sqliteSink) DiscoveryCount(ctx context.Context, registryType string) (int64, error) {
	var n int64
	var err error
	if registryType == "" {
		err = s.rdb.QueryRowContext(ctx, `SELECT COUNT(*) FROM upstream_discovery`).Scan(&n)
	} else {
		err = s.rdb.QueryRowContext(ctx,
			`SELECT COUNT(*) FROM upstream_discovery WHERE registry_type = ?`,
			registryType).Scan(&n)
	}
	return n, err
}

// eventOrder is the ORDER BY both queryable sinks give QueryEvents. A cursor
// read goes by id rather than timestamp: two rows can share a timestamp, and a
// reader resuming between them would skip or repeat one.
func eventOrder(f Filter) string {
	if f.AfterID != nil {
		return " ORDER BY id ASC"
	}
	return " ORDER BY timestamp DESC"
}

// effectiveLimit clamps a filter's row cap. Every queryable sink applies the
// same default, so a query answered by postgres returns the same page size as
// the one answered by SQLite.
func effectiveLimit(limit int) int {
	if limit <= 0 {
		return 1000
	}
	return limit
}

func (s *sqliteSink) RecordAdmission(ctx context.Context, row Admission) error {
	if s.readOnly {
		return nil
	}
	checks, err := encodeChecks(row.Checks)
	if err != nil {
		return err
	}
	_, err = s.writer().ExecContext(ctx,
		`INSERT INTO admissions (pkg_type, pkg_name, pkg_version, object_key, decision, checks, policy_digest, actor, identity, decided_at)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		row.PkgType, row.PkgName, row.PkgVersion, nullKey(row.ObjectKey), row.Decision,
		checks, row.PolicyDigest, row.Actor, row.Identity, row.DecidedAt.UTC().Format(sqliteDecidedAt),
	)
	return err
}

// PinAdmission is unreachable for a queryable sink, which DB.PinAdmission
// routes through pinAdmission; it exists to satisfy EventSink.
func (s *sqliteSink) PinAdmission(ctx context.Context, p AdmissionPin) error {
	_, err := s.pinAdmission(ctx, p)
	return err
}

// pinAdmission runs on the write handle so the read and the write it decides
// are one transaction on the one connection that writes.
func (s *sqliteSink) pinAdmission(ctx context.Context, p AdmissionPin) (admissionPinResult, error) {
	tx, err := s.writer().BeginTx(ctx, nil)
	if err != nil {
		return admissionPinResult{}, err
	}
	defer func() { _ = tx.Rollback() }()
	res, err := pinTx(ctx, tx, p, func(int) string { return "?" }, "", sqliteTime)
	if err != nil {
		return admissionPinResult{}, err
	}
	return res, tx.Commit()
}

func (s *sqliteSink) QueryAdmissions(ctx context.Context, f AdmissionFilter) ([]Admission, error) {
	//nolint:gosec // G202: WHERE clause assembled from fixed column names; values are bound.
	q, args := buildAdmissionQuery(f, func(int) string { return "?" }, func(t time.Time) any { return t.Format(sqliteDecidedAt) })
	rows, err := s.rdb.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	return scanAdmissions(rows, sqliteTime)
}

func (s *sqliteSink) admittedVersions(ctx context.Context, f AdmissionFilter) ([]AdmissionPin, error) {
	//nolint:gosec // G202: WHERE clause assembled from fixed column names; values are bound.
	q, args := buildAdmittedVersionsQuery(f, func(int) string { return "?" })
	rows, err := s.rdb.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	return scanAdmittedVersions(rows)
}

// sqliteTime parses a stored timestamp column. The driver returns the TEXT
// as a string; a zero time stands for one that does not parse, as it does for
// every other timestamp read in this package.
func sqliteTime(v any) time.Time {
	s, _ := v.(string)
	t, _ := time.Parse(time.RFC3339Nano, s)
	return t
}
