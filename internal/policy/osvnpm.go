package policy

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"
)

// NpmBulkAdvisory is one advisory in the answer to npm's bulk advisory
// request (POST /-/npm/v1/security/advisories/bulk), in the fields npm's
// audit report reads: @npmcli/metavuln-calculator's Advisory takes the range
// from vulnerable_versions and tests every version of the package against it
// itself, so the range has to be one npm's semver parses.
type NpmBulkAdvisory struct {
	ID                 string   `json:"id"`
	URL                string   `json:"url"`
	Title              string   `json:"title"`
	Severity           string   `json:"severity"`
	VulnerableVersions string   `json:"vulnerable_versions"`
	CWE                []string `json:"cwe"`
	CVSS               NpmCVSS  `json:"cvss"`
}

// NpmCVSS is the score npm prints beside an advisory. The registry answers a
// record with no score as 0 and a null vector, and so does this.
type NpmCVSS struct {
	Score        float64 `json:"score"`
	VectorString *string `json:"vectorString"`
}

// OSVUnavailableError reports that the npm OSV data cannot answer at all: no
// local database, or one past osv_db_max_age, with osv_api_fallback off, or a
// fallback query that failed. An audit answered from nothing would read as
// "no vulnerabilities", so the caller refuses instead.
type OSVUnavailableError struct {
	Reason string
}

func (e *OSVUnavailableError) Error() string { return e.Reason }

// NpmOSVSyncCommand is the command that repairs an OSVUnavailableError.
const NpmOSVSyncCommand = "bodega policy osv sync npm"

// osvURLBase is where a record's own page lives.
const osvURLBase = "https://osv.dev/vulnerability/"

// npmAuditAPIWorkers bounds the api.osv.dev queries one audit runs at once
// on the fallback path: a lockfile carries hundreds of versions and each is
// its own query.
const npmAuditAPIWorkers = 8

// NpmBulkAdvisories answers npm's bulk advisory request, a map of package
// name to the versions a lockfile holds, from the source the npm admission
// gate reads: the local database while it is current, and api.osv.dev only
// when it is not and osv_api_fallback is on. A name no record covers is absent
// from the answer, as it is from the registry's.
//
// Malware records are reported with the advisories. npm has no separate
// field for them, and a lockfile naming a package published to do harm is
// the one finding an audit must not leave out.
func (c *OSVChecker) NpmBulkAdvisories(ctx context.Context, req map[string][]string) (map[string][]NpmBulkAdvisory, error) {
	const eco = "npm"
	useAPI := false
	switch meta, err := c.LocalDB.Meta(eco); {
	case err == nil && meta.Age(c.now()) <= c.maxAge():
	case c.AllowAPIFallback:
		useAPI = true
	case err == nil:
		return nil, &OSVUnavailableError{Reason: fmt.Sprintf("the local OSV database for npm is %s old (synced %s), past osv_db_max_age, and osv_api_fallback is off; run `%s`",
			ShortDuration(meta.Age(c.now())), meta.FetchedAt.UTC().Format(time.RFC3339), NpmOSVSyncCommand)}
	case errors.Is(err, ErrOSVDBMissing) && c.LocalDB == nil:
		return nil, &OSVUnavailableError{Reason: fmt.Sprintf("no local OSV database is configured (osv_db_dir) and osv_api_fallback is off; run `%s`", NpmOSVSyncCommand)}
	case errors.Is(err, ErrOSVDBMissing):
		return nil, &OSVUnavailableError{Reason: fmt.Sprintf("no local OSV database for npm in %s, and osv_api_fallback is off; run `%s`", c.LocalDB.Dir(), NpmOSVSyncCommand)}
	default:
		return nil, &OSVUnavailableError{Reason: fmt.Sprintf("the local OSV database for npm is unreadable (%v); run `%s`", err, NpmOSVSyncCommand)}
	}

	names := make([]string, 0, len(req))
	for name := range req {
		names = append(names, name)
	}
	sort.Strings(names)

	results := make(map[string][]npmMatch, len(names))
	if useAPI {
		var err error
		if results, err = c.npmAPIRecords(ctx, req); err != nil {
			return nil, err
		}
	} else {
		for _, name := range names {
			for _, version := range req[name] {
				hits, skipped, err := c.LocalDB.matchRecords(eco, name, version)
				if err != nil {
					return nil, &OSVUnavailableError{Reason: fmt.Sprintf("the local OSV database for npm is unreadable (%v); run `%s`", err, NpmOSVSyncCommand)}
				}
				results[name] = append(results[name], npmMatch{hits, skipped})
			}
		}
	}

	out := map[string][]NpmBulkAdvisory{}
	for _, name := range names {
		hit, skip := map[string]*osvRecord{}, map[string]skippedRecord{}
		for _, f := range results[name] {
			for _, rec := range f.hits {
				hit[rec.ID] = rec
			}
			for _, s := range f.skipped {
				skip[s.rec.ID] = s
			}
		}
		var advisories []NpmBulkAdvisory
		for _, rec := range hit {
			advisories = append(advisories, npmBulkAdvisory(rec, ""))
		}
		for id, s := range skip {
			if hit[id] == nil {
				advisories = append(advisories, npmBulkAdvisory(s.rec, s.bound))
			}
		}
		if len(advisories) == 0 {
			continue
		}
		sort.Slice(advisories, func(i, j int) bool { return advisories[i].ID < advisories[j].ID })
		out[name] = advisories
	}
	return out, nil
}

// npmMatch is what one version's lookup found.
type npmMatch struct {
	hits    []*osvRecord
	skipped []skippedRecord
}

// npmAPIRecords asks api.osv.dev about every (name, version), a bounded number
// at a time. One failed query fails the whole answer: an audit missing one
// package's records is a clean report about a question nobody finished.
func (c *OSVChecker) npmAPIRecords(ctx context.Context, req map[string][]string) (map[string][]npmMatch, error) {
	type job struct{ name, version string }
	var jobs []job
	for name, versions := range req {
		for _, v := range versions {
			jobs = append(jobs, job{name, v})
		}
	}
	out := map[string][]npmMatch{}
	var (
		mu       sync.Mutex
		firstErr error
		wg       sync.WaitGroup
	)
	ch := make(chan job)
	for range min(npmAuditAPIWorkers, len(jobs)) {
		wg.Go(func() {
			for j := range ch {
				recs, err := c.queryNpmRecords(ctx, j.name, j.version)
				mu.Lock()
				if err != nil && firstErr == nil {
					firstErr = err
				}
				out[j.name] = append(out[j.name], npmMatch{hits: recs})
				mu.Unlock()
			}
		})
	}
	for _, j := range jobs {
		ch <- j
	}
	close(ch)
	wg.Wait()
	if firstErr != nil {
		return nil, &OSVUnavailableError{Reason: fmt.Sprintf("the local OSV database for npm cannot answer and the osv_api_fallback query failed (%v); run `%s`", firstErr, NpmOSVSyncCommand)}
	}
	return out, nil
}

// queryNpmRecords is query for one npm version, keeping what query drops:
// the affected ranges the record gives this package, which the answer's
// vulnerable_versions is built from, and the withdrawn date, which a sync
// already filters out of the local database.
func (c *OSVChecker) queryNpmRecords(ctx context.Context, name, version string) ([]*osvRecord, error) {
	body, _ := json.Marshal(map[string]any{
		"package": map[string]string{"name": name, "ecosystem": "npm"},
		"version": version,
	})
	r, err := http.NewRequestWithContext(ctx, http.MethodPost, c.Endpoint, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	r.Header.Set("Content-Type", "application/json")
	resp, err := c.HTTP.Do(r)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("POST %s: HTTP %d", c.Endpoint, resp.StatusCode)
	}
	limit := osvAPIBodyLimit("npm")
	raw, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(raw)) > limit {
		return nil, fmt.Errorf("osv response for npm %s@%s is larger than the %d MiB cap", name, version, limit>>20)
	}
	var parsed struct {
		Vulns []struct {
			osvVuln
			Withdrawn        string                `json:"withdrawn"`
			DatabaseSpecific osvDatabaseSpecific   `json:"database_specific"`
			Affected         []osvRecordedAffected `json:"affected"`
		} `json:"vulns"`
	}
	if err := json.Unmarshal(raw, &parsed); err != nil {
		return nil, fmt.Errorf("parse osv response: %w", err)
	}
	key := osvPackageKey("npm", name)
	var recs []*osvRecord
	for _, v := range parsed.Vulns {
		if v.ID == "" || v.Withdrawn != "" {
			continue
		}
		rec := &osvRecord{ID: v.ID, Summary: v.Summary, Severity: v.Severity,
			Malicious: v.DatabaseSpecific.malicious(), Rating: osvRating(v.DatabaseSpecific.Severity)}
		for _, aff := range v.Affected {
			if aff.Package.Ecosystem != "npm" || osvPackageKey("npm", aff.Package.Name) != key {
				continue
			}
			rec.Affected = append(rec.Affected, osvAffected{Versions: aff.Versions, Ranges: aff.Ranges})
		}
		recs = append(recs, rec)
	}
	return recs, nil
}

// npmBulkAdvisory renders one record. A non-empty bound marks a record whose
// range could not be evaluated: it is reported against every version, with a
// title that says so, because dropping it would report clean a version it may
// well cover.
func npmBulkAdvisory(rec *osvRecord, bound string) NpmBulkAdvisory {
	v := rec.vuln()
	a := NpmBulkAdvisory{
		ID:       rec.ID,
		URL:      osvURLBase + rec.ID,
		Title:    rec.Summary,
		Severity: npmSeverity(v),
		CWE:      []string{},
	}
	if a.Title == "" {
		a.Title = rec.ID
	}
	if vector, score, ok := bestCVSS3(v); ok {
		a.CVSS = NpmCVSS{Score: score, VectorString: &vector}
	}
	if bound != "" {
		a.VulnerableVersions = "*"
		a.Title = fmt.Sprintf("%s (affected range could not be evaluated: bound %q has no semver ordering, so every version is reported)", a.Title, bound)
		return a
	}
	r, ok := npmRange(rec.Affected)
	if !ok {
		r = "*"
	}
	a.VulnerableVersions = r
	return a
}

// npmSeverity maps a record onto npm's four bands. medium is npm's moderate;
// a record no score or rating describes is high, which is what npm itself
// assumes for an advisory naming no severity; malware is critical.
func npmSeverity(v osvVuln) string {
	if v.isMalware() {
		return "critical"
	}
	switch band, _ := recordSeverity(v); band {
	case SeverityLow:
		return "low"
	case SeverityMedium:
		return "moderate"
	case SeverityCritical:
		return "critical"
	}
	return "high"
}

// bestCVSS3 is the highest-scoring CVSS v3 vector a record carries.
func bestCVSS3(v osvVuln) (vector string, score float64, ok bool) {
	for _, s := range v.Severity {
		if s.Type != "CVSS_V3" {
			continue
		}
		if sc, valid := cvss3BaseScore(s.Score); valid && (!ok || sc > score) {
			vector, score, ok = s.Score, sc, true
		}
	}
	return vector, score, ok
}

// npmRange writes a package's affected entries as one npm semver range: each
// enumerated version as itself, and each OSV range as the intervals its
// events open and close, joined with ||. It walks the events in the order the
// matcher does (osvRange.affects), so the range npm tests a version against
// covers what Match reports. False means a bound no semver ordering places.
func npmRange(affected []osvAffected) (string, bool) {
	var parts []string
	add := func(p string) {
		if !slices.Contains(parts, p) {
			parts = append(parts, p)
		}
	}
	for _, aff := range affected {
		for _, v := range aff.Versions {
			if !orderable(orderSemver, v) {
				return "", false
			}
			add(v)
		}
		for _, r := range aff.Ranges {
			if r.Type == "GIT" {
				continue
			}
			intervals, ok := npmIntervals(r)
			if !ok {
				return "", false
			}
			for _, p := range intervals {
				add(p)
			}
		}
	}
	if len(parts) == 0 {
		return "", false
	}
	if slices.Contains(parts, "*") {
		return "*", true
	}
	return strings.Join(parts, " || "), true
}

func npmIntervals(r osvRange) ([]string, bool) {
	events := make([]rangeEvent, 0, len(r.Events))
	for _, e := range r.Events {
		switch {
		case e.Introduced != "":
			events = append(events, rangeEvent{e.Introduced, 0, e.Introduced == "0"})
		case e.LastAffected != "":
			events = append(events, rangeEvent{e.LastAffected, 1, false})
		case e.Fixed != "":
			events = append(events, rangeEvent{e.Fixed, 2, false})
		}
	}
	for _, e := range events {
		if !e.min && !orderable(orderSemver, e.version) {
			return nil, false
		}
	}
	sort.SliceStable(events, func(i, j int) bool {
		if events[i].min != events[j].min {
			return events[i].min
		}
		if c, _ := compareVersions(orderSemver, events[i].version, events[j].version); c != 0 {
			return c < 0
		}
		return events[i].kind < events[j].kind
	})
	var out []string
	open, lower := false, ""
	closeWith := func(upper string) {
		out = append(out, strings.TrimSpace(lower+" "+upper))
		open = false
	}
	for _, e := range events {
		switch e.kind {
		case 0:
			if !open {
				open, lower = true, ""
				if !e.min {
					lower = ">=" + e.version
				}
			}
		case 1:
			if open {
				closeWith("<=" + e.version)
			}
		case 2:
			if open {
				closeWith("<" + e.version)
			}
		}
	}
	if open {
		if lower == "" {
			lower = "*"
		}
		out = append(out, lower)
	}
	return out, true
}
