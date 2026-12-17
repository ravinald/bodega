package audit

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/syslog"
	"net"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

// The event-sink conformance suite. Every sink is held to the same contract
// here, and a new one joins by adding a line to conformanceSinks.
//
// Two things the storage suite got wrong are avoided on purpose (B8 R3): the
// fixtures are chosen so a broken sink can actually fail them — every field is
// distinct and non-empty, and two carry a newline and a quote — and the cases
// where the sinks genuinely differ are pinned as differences rather than
// dropped. A queryable sink deduplicates a repeated discovery observation; a
// write-only one cannot, and `bodega discover promote` depends on the first.
// Both are asserted below rather than left to a reader of the code.

// capturedEvent and capturedDiscovery are what a sink is read back as,
// whatever it stores. Normalizing on the wire shape is what lets one set of
// assertions drive a SQL table and a log line.
type capturedEvent = wireEvent

type capturedDiscovery = wireDiscovery

type capturedAdmission = wireAdmission

// sinkHarness is one sink plus the way to read back what it received.
type sinkHarness struct {
	sink EventSink

	// queryable is true when the sink implements EventReader. It gates the
	// query and dedup cases, not the write ones.
	queryable bool

	events      func(t *testing.T) []capturedEvent
	discoveries func(t *testing.T) []capturedDiscovery
	admissions  func(t *testing.T) []capturedAdmission
	// pins is what a write-only sink emitted for PinAdmission. A queryable
	// sink applies the pin to its row instead, so it returns nil.
	pins func(t *testing.T) []wireAdmissionPin
}

// conformanceSinks builds a fresh harness per sink per case, so no assertion
// depends on the order the table happens to run in.
func conformanceSinks() map[string]func(t *testing.T) sinkHarness {
	return map[string]func(t *testing.T) sinkHarness{
		SinkSQLite:   newSQLiteHarness,
		SinkPostgres: newPostgresHarness,
		SinkSyslog:   newSyslogHarness,
		SinkJSONL:    newJSONLHarness,
	}
}

func TestEventSinkConformance(t *testing.T) {
	for name, mk := range conformanceSinks() {
		t.Run(name, func(t *testing.T) {
			testEventSink(t, mk)
		})
	}
}

func testEventSink(t *testing.T, mk func(t *testing.T) sinkHarness) {
	t.Helper()

	// A newline and a double quote in two fields: a sink that writes a line
	// format without escaping produces a second record from one event, which
	// is the log-forgery shape B16 R7 pinned for the log handler.
	fullEvent := Event{
		EventType:  EventDenied,
		PkgType:    "apt",
		PkgName:    "hello",
		PkgVersion: "2.10-3",
		ClientIP:   "10.4.5.6",
		UserAgent:  "curl/8.4.0\nDebian APT-HTTP/1.3",
		Status:     DenialTokenExpired,
		DurationMs: 4711,
		Details:    `{"note":"a \"quoted\" detail"}`,
		Actor:      "ravi",
		ObjectKey:  "packages/apt/pool/main/h/hello/hello_2.10-3_amd64.deb",
		Digest:     "5891b5b522d5df086d0ff0b110fbd9d21bb4fc7163af34d08286a2e846f6be03",
	}

	fullRow := DiscoveryRow{
		RegistryType: "gomod",
		Host:         "proxy.golang.org",
		PatternHint:  "example.com/example-corp/",
		PkgName:      "example.com/example-corp/widget-sdk",
		PkgVersion:   "v1.30.0",
		Decision:     DecisionDenied,
		UpstreamURL:  "https://proxy.golang.org/example.com/example-corp/widget-sdk/@v/v1.30.0.zip",
		LastClient:   "10.4.5.6",
	}

	// Microsecond precision, because both queryable stores keep that much
	// and no more; anything finer would fail the round trip on the store
	// rather than on the sink.
	fullAdmission := Admission{
		PkgType:    "npm",
		PkgName:    "@example-cloud/client-storage",
		PkgVersion: "4.17.21",
		Decision:   AdmissionAdmitted,
		Checks: []AdmissionCheck{
			{Check: CheckAllowList, Action: "block", Status: CheckPass, Detail: "matched: @example-cloud/client-storage"},
			{Check: CheckAge, Action: "warn", Status: CheckWarn, Detail: "published 2h ago\nunder the \"7d\" minimum"},
			{Check: CheckOSV, Action: ActionNone, Status: CheckPass, Detail: ""},
		},
		PolicyDigest: "sha256:0f1e2d3c4b5a69788796a5b4c3d2e1f00f1e2d3c4b5a69788796a5b4c3d2e1f0",
		Actor:        "ravi",
		Identity:     "build-07",
		DecidedAt:    time.Date(2026, 10, 6, 12, 34, 56, 789012000, time.UTC),
	}
	wantAdmission := capturedAdmission{
		PkgType: fullAdmission.PkgType, PkgName: fullAdmission.PkgName, PkgVersion: fullAdmission.PkgVersion,
		Decision: fullAdmission.Decision, Checks: fullAdmission.Checks, PolicyDigest: fullAdmission.PolicyDigest,
		Actor: fullAdmission.Actor, Identity: fullAdmission.Identity,
		DecidedAt: fullAdmission.DecidedAt.Format(time.RFC3339Nano),
	}

	cases := []struct {
		name string
		// budget shrinks the SQLite busy_timeout every handle in this case
		// opens with. Zero leaves the shipped value alone. It exists so a case
		// about lock contention can assert against a wait it chose rather than
		// against how fast the machine running it happens to be.
		budget time.Duration
		run    func(t *testing.T, ctx context.Context, h sinkHarness)
	}{
		{"every_event_field_survives", 0, func(t *testing.T, ctx context.Context, h sinkHarness) {
			if err := h.sink.Record(ctx, fullEvent); err != nil {
				t.Fatalf("Record: %v", err)
			}
			got := h.events(t)
			if len(got) != 1 {
				t.Fatalf("read back %d events, want 1", len(got))
			}
			want := capturedEvent{
				EventType: string(fullEvent.EventType), PkgType: fullEvent.PkgType,
				PkgName: fullEvent.PkgName, PkgVersion: fullEvent.PkgVersion,
				ClientIP: fullEvent.ClientIP, UserAgent: fullEvent.UserAgent,
				Status: fullEvent.Status, DurationMs: fullEvent.DurationMs,
				Details: fullEvent.Details, Actor: fullEvent.Actor,
				ObjectKey: fullEvent.ObjectKey, Digest: fullEvent.Digest,
			}
			if got[0] != want {
				t.Errorf("event round trip differs:\n got %+v\nwant %+v", got[0], want)
			}
		}},

		// The served set is what F54 compares a host's inventory against, so
		// the rows it must leave out are fixtures here: another identity's,
		// a metadata response with no key, a non-fetch event carrying one, and
		// a repeat of a row already counted. Two digests at one version are
		// two builds and stay two rows.
		{"served_set_is_distinct_per_identity", 0, func(t *testing.T, ctx context.Context, h sinkHarness) {
			if !h.queryable {
				t.Skip("write-only sinks answer no reads")
			}
			const d1, d2, d3 = "1111111111111111111111111111111111111111111111111111111111111111",
				"2222222222222222222222222222222222222222222222222222222222222222",
				"3333333333333333333333333333333333333333333333333333333333333333"
			fetch := func(identity, typ, name, version, key, digest string) Event {
				return Event{EventType: EventServeFetch, PkgType: typ, PkgName: name, PkgVersion: version,
					Identity: identity, ObjectKey: key, Digest: digest, Status: "success"}
			}
			for _, ev := range []Event{
				fetch("host-a", "npm", "widget", "1.0.0", "packages/npm/widget/widget-1.0.0.tgz", d1),
				fetch("host-a", "npm", "widget", "1.0.0", "packages/npm/widget/widget-1.0.0.tgz", d1),
				fetch("host-a", "npm", "widget", "1.0.0", "packages/npm/widget/widget-1.0.0.tgz", d2),
				fetch("host-a", "npm", "widget", "", "", ""),
				fetch("host-a", "apt", "hello", "2.10", "packages/apt/pool/main/h/hello/hello_2.10_amd64.deb", ""),
				fetch("host-b", "npm", "other", "2.0.0", "packages/npm/other/other-2.0.0.tgz", d3),
				{EventType: EventCache, PkgType: "npm", PkgName: "cached", PkgVersion: "9.9.9", Identity: "host-a",
					ObjectKey: "packages/npm/cached/cached-9.9.9.tgz", Digest: d3},
			} {
				if err := h.sink.Record(ctx, ev); err != nil {
					t.Fatalf("Record: %v", err)
				}
			}
			r := h.sink.(EventReader) //nolint:forcetypeassert // gated on h.queryable above.

			got, err := r.QueryServed(ctx, "host-a", time.Time{})
			if err != nil {
				t.Fatalf("QueryServed: %v", err)
			}
			want := []ServedArtifact{
				{PkgType: "apt", PkgName: "hello", PkgVersion: "2.10", Digest: ""},
				{PkgType: "npm", PkgName: "widget", PkgVersion: "1.0.0", Digest: d1},
				{PkgType: "npm", PkgName: "widget", PkgVersion: "1.0.0", Digest: d2},
			}
			if !reflect.DeepEqual(got, want) {
				t.Errorf("host-a served set:\n got %+v\nwant %+v", got, want)
			}

			got, err = r.QueryServed(ctx, "host-b", time.Time{})
			if err != nil {
				t.Fatalf("QueryServed: %v", err)
			}
			if want := []ServedArtifact{{PkgType: "npm", PkgName: "other", PkgVersion: "2.0.0", Digest: d3}}; !reflect.DeepEqual(got, want) {
				t.Errorf("host-b served set:\n got %+v\nwant %+v", got, want)
			}

			objs, err := r.QueryServedObjects(ctx, "host-b")
			if err != nil {
				t.Fatalf("QueryServedObjects: %v", err)
			}
			if want := []ServedObject{{PkgType: "npm", PkgName: "other", PkgVersion: "2.0.0", ObjectKey: "packages/npm/other/other-2.0.0.tgz", Digest: d3}}; !reflect.DeepEqual(objs, want) {
				t.Errorf("host-b served objects:\n got %+v\nwant %+v", objs, want)
			}
			objs, err = r.QueryServedObjects(ctx, "")
			if err != nil {
				t.Fatalf("QueryServedObjects: %v", err)
			}
			if len(objs) != 4 {
				t.Errorf("served objects for every identity = %d rows, want 4 (hello, widget at two digests, other): %+v", len(objs), objs)
			}

			got, err = r.QueryServed(ctx, "host-a", time.Now().Add(time.Hour))
			if err != nil {
				t.Fatalf("QueryServed: %v", err)
			}
			if len(got) != 0 {
				t.Errorf("served set since an hour from now = %+v, want none", got)
			}
		}},

		// A host's bypass report attributes a serve through the identity and the
		// address together, so a repeat collapses only when both match, the
		// earliest time survives the grouping, and the window starts at the
		// oldest event of any type rather than the oldest serve.
		{"serve_history_keeps_identity_and_address", 0, func(t *testing.T, ctx context.Context, h sinkHarness) {
			if !h.queryable {
				t.Skip("write-only sinks answer no reads")
			}
			r := h.sink.(EventReader) //nolint:forcetypeassert // gated on h.queryable above.
			empty, err := r.QueryServeHistory(ctx)
			if err != nil {
				t.Fatalf("QueryServeHistory on an empty store: %v", err)
			}
			if !empty.Since.IsZero() || len(empty.Records) != 0 {
				t.Errorf("empty store history = %+v, want a zero window and no records", empty)
			}
			const key = "packages/npm/widget/widget-1.0.0.tgz"
			fetch := func(identity, ip string) Event {
				return Event{EventType: EventServeFetch, PkgType: "npm", PkgName: "widget", PkgVersion: "1.0.0",
					Identity: identity, ClientIP: ip, ObjectKey: key, Status: "success"}
			}
			before := time.Now().Add(-time.Second)
			for _, ev := range []Event{
				{EventType: EventServeStart, Status: "success"},
				fetch("host-a", "10.0.0.5"),
				fetch("host-a", "10.0.0.5"),
				fetch("", "10.0.0.9"),
				{EventType: EventServeFetch, PkgType: "npm", PkgName: "widget", Identity: "host-a"},
			} {
				if err := h.sink.Record(ctx, ev); err != nil {
					t.Fatalf("Record: %v", err)
				}
			}
			got, err := r.QueryServeHistory(ctx)
			if err != nil {
				t.Fatalf("QueryServeHistory: %v", err)
			}
			if got.Since.Before(before) || got.Since.After(time.Now().Add(time.Second)) {
				t.Errorf("Since = %v, want the time the first event was written", got.Since)
			}
			if len(got.Records) != 2 {
				t.Fatalf("records = %+v, want one per (identity, address)", got.Records)
			}
			for i, want := range [][2]string{{"", "10.0.0.9"}, {"host-a", "10.0.0.5"}} {
				rec := got.Records[i]
				if rec.Identity != want[0] || rec.ClientIP != want[1] || rec.ObjectKey != key || rec.First.Before(before) {
					t.Errorf("record %d = %+v, want identity %q from %s first seen after %v", i, rec, want[0], want[1], before)
				}
			}
		}},

		{"every_discovery_field_survives", 0, func(t *testing.T, ctx context.Context, h sinkHarness) {
			if _, err := h.sink.RecordDiscovery(ctx, fullRow); err != nil {
				t.Fatalf("RecordDiscovery: %v", err)
			}
			got := h.discoveries(t)
			if len(got) != 1 {
				t.Fatalf("read back %d discovery rows, want 1", len(got))
			}
			want := capturedDiscovery{
				RegistryType: fullRow.RegistryType, Host: fullRow.Host,
				PatternHint: fullRow.PatternHint, PkgName: fullRow.PkgName,
				PkgVersion: fullRow.PkgVersion, Decision: fullRow.Decision,
				UpstreamURL: fullRow.UpstreamURL, LastClient: fullRow.LastClient,
			}
			if got[0] != want {
				t.Errorf("discovery round trip differs:\n got %+v\nwant %+v", got[0], want)
			}
		}},

		{"every_admission_field_survives", 0, func(t *testing.T, ctx context.Context, h sinkHarness) {
			if err := h.sink.RecordAdmission(ctx, fullAdmission); err != nil {
				t.Fatalf("RecordAdmission: %v", err)
			}
			got := h.admissions(t)
			if len(got) != 1 {
				t.Fatalf("read back %d admissions, want 1", len(got))
			}
			if !reflect.DeepEqual(got[0], wantAdmission) {
				t.Errorf("admission round trip differs:\n got %+v\nwant %+v", got[0], wantAdmission)
			}
		}},

		// A queryable sink attaches the key to the decision's row; a stream
		// cannot be updated, so a write-only sink emits the pin as a record of
		// its own for the consumer to join.
		{"a_pin_reaches_the_decision_or_the_stream", 0, func(t *testing.T, ctx context.Context, h sinkHarness) {
			if err := h.sink.RecordAdmission(ctx, fullAdmission); err != nil {
				t.Fatalf("RecordAdmission: %v", err)
			}
			pin := AdmissionPin{PkgType: fullAdmission.PkgType, PkgName: fullAdmission.PkgName,
				PkgVersion: fullAdmission.PkgVersion, ObjectKey: "npm/@example-cloud/client-storage/-/client-storage-4.17.21.tgz"}
			if err := h.sink.PinAdmission(ctx, pin); err != nil {
				t.Fatalf("PinAdmission: %v", err)
			}
			if h.queryable {
				got := h.admissions(t)
				if len(got) != 1 || got[0].ObjectKey != pin.ObjectKey {
					t.Fatalf("pin did not reach the decision's row: %+v", got)
				}
				return
			}
			pins := h.pins(t)
			want := wireAdmissionPin{PkgType: pin.PkgType, PkgName: pin.PkgName, PkgVersion: pin.PkgVersion, ObjectKey: pin.ObjectKey}
			if len(pins) != 1 || pins[0] != want {
				t.Fatalf("write-only sink emitted %+v for one pin, want [%+v]", pins, want)
			}
		}},

		// The embedded store enforces the decision set with a CHECK. A sink
		// that accepted a value the store refuses would let a swap widen what
		// the discovery table can hold, and `discover promote` filters on it.
		{"decision_outside_the_set_is_refused", 0, func(t *testing.T, ctx context.Context, h sinkHarness) {
			bad := fullRow
			bad.Decision = "would_deny" // retired by SQLite migration 010
			if _, err := h.sink.RecordDiscovery(ctx, bad); err == nil {
				t.Fatal("RecordDiscovery accepted a decision outside the set; every sink must refuse it")
			}
			if got := h.discoveries(t); len(got) != 0 {
				t.Errorf("refused write still left %d rows behind", len(got))
			}
		}},

		// One newline-carrying event must stay one record. A sink that wrote
		// the user agent raw would produce two, and the second would parse as
		// a truncated record rather than failing loudly.
		{"a_newline_cannot_forge_a_second_record", 0, func(t *testing.T, ctx context.Context, h sinkHarness) {
			if err := h.sink.Record(ctx, fullEvent); err != nil {
				t.Fatalf("Record: %v", err)
			}
			if got := h.events(t); len(got) != 1 {
				t.Fatalf("one event with an embedded newline produced %d records, want 1", len(got))
			}
		}},

		// B9 requirement 2, held against every sink: eight goroutines, fifty
		// events each, through one handle. SQLite stored 30 of 400 before the
		// busy_timeout landed, and a new sink must not ship below that bar.
		// The lock budget is 1ms rather than the shipped 5s, because 5s
		// asserts two things at once: that the sink keeps every event, and
		// that the machine is fast enough to finish inside the wait. The
		// second one is not a property of bodega, and it is the one that
		// failed — on CI, storing 397 to 399 of 400, reported as the exact
		// regression B9 exists to prevent.
		//
		// Measured on Linux under -race with only this value varied: 400 of
		// 400 at 5s, 399 at 200ms, ~390 at 50ms, ~338 at 10ms. At 1ms an
		// unbounded writer pool loses rows on any machine, so what remains
		// under test is whether the sink serializes its own writes.
		{"concurrent_writers_keep_every_event", time.Millisecond, func(t *testing.T, ctx context.Context, h sinkHarness) {
			const writers, per = 8, 50
			var wg sync.WaitGroup
			errs := make(chan error, writers*per)
			for w := 0; w < writers; w++ {
				wg.Add(1)
				go func(w int) {
					defer wg.Done()
					for i := 0; i < per; i++ {
						ev := Event{
							EventType: EventServeFetch,
							PkgType:   "apt",
							PkgName:   fmt.Sprintf("pkg-%d-%d", w, i),
							Status:    "success",
						}
						if err := h.sink.Record(ctx, ev); err != nil {
							errs <- err
						}
					}
				}(w)
			}
			wg.Wait()
			close(errs)
			var failed int
			for err := range errs {
				if failed == 0 {
					t.Errorf("first write error: %v", err)
				}
				failed++
			}
			if failed > 0 {
				t.Errorf("%d of %d writes returned an error", failed, writers*per)
			}
			if got := h.events(t); len(got) != writers*per {
				t.Errorf("stored %d of %d events under %d concurrent writers", len(got), writers*per, writers)
			}
		}},

		// Capability-scoped from here down. These are the differences between
		// the two halves of the sink set, asserted rather than assumed.
		{"repeat_observations_collapse_only_on_a_queryable_sink", 0, func(t *testing.T, ctx context.Context, h sinkHarness) {
			for i := 0; i < 3; i++ {
				if _, err := h.sink.RecordDiscovery(ctx, fullRow); err != nil {
					t.Fatalf("RecordDiscovery %d: %v", i, err)
				}
			}
			got := h.discoveries(t)
			if h.queryable {
				if len(got) != 1 {
					t.Fatalf("queryable sink kept %d rows for one upsert key, want 1", len(got))
				}
				r, ok := h.sink.(EventReader)
				if !ok {
					t.Fatal("harness says queryable but the sink is not an EventReader")
				}
				rows, err := r.ListDiscovery(ctx, DiscoveryFilter{})
				if err != nil {
					t.Fatalf("ListDiscovery: %v", err)
				}
				if rows[0].RequestCount != 3 {
					t.Errorf("request_count = %d after 3 observations, want 3", rows[0].RequestCount)
				}
				return
			}
			// A write-only sink has no upsert key to collapse on. Emitting
			// one record per request is the contract: the rollup belongs to
			// whatever consumes the stream, and `discover promote` is
			// unavailable for exactly this reason.
			if len(got) != 3 {
				t.Errorf("write-only sink emitted %d records for 3 observations, want 3", len(got))
			}
		}},

		// One batch carrying the same upsert key twice. Postgres refuses an ON
		// CONFLICT DO UPDATE that would touch one row twice in a single
		// statement, so a sink that batched without merging first would fail
		// the whole write on ordinary traffic — a live request stream repeats
		// keys constantly. The counts must come out the same as three separate
		// calls, which is the case above.
		{"a_batch_repeating_a_key_counts_the_same_as_separate_calls", 0, func(t *testing.T, ctx context.Context, h sinkHarness) {
			other := fullRow
			other.PkgName = "example.com/example-corp/widget-sdk/config"
			batch := []DiscoveryRow{fullRow, other, fullRow, fullRow}
			applied, err := h.sink.RecordDiscovery(ctx, batch...)
			if err != nil {
				t.Fatalf("RecordDiscovery batch: %v", err)
			}
			if applied != len(batch) {
				t.Fatalf("sink applied %d of %d observations", applied, len(batch))
			}
			got := h.discoveries(t)
			if !h.queryable {
				if len(got) != len(batch) {
					t.Errorf("write-only sink emitted %d records for a batch of %d, want %d", len(got), len(batch), len(batch))
				}
				return
			}
			if len(got) != 2 {
				t.Fatalf("queryable sink kept %d rows for 2 upsert keys, want 2", len(got))
			}
			rows, err := h.sink.(EventReader).ListDiscovery(ctx, DiscoveryFilter{})
			if err != nil {
				t.Fatalf("ListDiscovery: %v", err)
			}
			counts := map[string]int64{}
			for _, r := range rows {
				counts[r.PkgName] = r.RequestCount
			}
			if counts[fullRow.PkgName] != 3 {
				t.Errorf("request_count = %d for the repeated key, want 3", counts[fullRow.PkgName])
			}
			if counts[other.PkgName] != 1 {
				t.Errorf("request_count = %d for the single key, want 1", counts[other.PkgName])
			}
		}},

		{"a_write_only_sink_answers_no_query", 0, func(t *testing.T, ctx context.Context, h sinkHarness) {
			if err := h.sink.Record(ctx, fullEvent); err != nil {
				t.Fatalf("Record: %v", err)
			}
			_, isReader := h.sink.(EventReader)
			if isReader != h.queryable {
				t.Fatalf("EventReader implemented = %v, harness queryable = %v", isReader, h.queryable)
			}
			if h.queryable {
				return
			}
			// The refusal is what the CLI and GET /api/v1/audit print, so the
			// text has to name the sink and a sink that can answer.
			err := (&UnqueryableSinkError{Sink: h.sink.Name(), Op: "audit events"}).Error()
			for _, want := range []string{h.sink.Name(), SinkPostgres, "write-only"} {
				if !strings.Contains(err, want) {
					t.Errorf("refusal text does not mention %q: %s", want, err)
				}
			}
		}},

		{"admitted_versions_lists_served_versions_once", 0, func(t *testing.T, ctx context.Context, h sinkHarness) {
			if !h.queryable {
				t.Skip("write-only sink: no table to enumerate")
			}
			at := time.Now().UTC()
			for _, a := range []Admission{
				{PkgType: "npm", PkgName: "left-pad", PkgVersion: "1.3.0", Decision: AdmissionAdmitted, DecidedAt: at},
				{PkgType: "npm", PkgName: "left-pad", PkgVersion: "1.3.0", ObjectKey: "npm/left-pad/-/left-pad-1.3.0.tgz", Decision: AdmissionPolicyBlocked, DecidedAt: at},
				{PkgType: "npm", PkgName: "is-odd", PkgVersion: "3.0.1", ObjectKey: "npm/is-odd/-/is-odd-3.0.1.tgz", Decision: AdmissionPolicyBlocked, DecidedAt: at},
				{PkgType: "npm", PkgName: "is-even", PkgVersion: "1.0.0", Decision: AdmissionPolicyBlocked, DecidedAt: at},
				{PkgType: "npm", PkgName: "unversioned", Decision: AdmissionAdmitted, DecidedAt: at},
				{PkgType: "pypi", PkgName: "requests", PkgVersion: "2.31.0", Decision: AdmissionAdmitted, DecidedAt: at},
			} {
				if err := h.sink.RecordAdmission(ctx, a); err != nil {
					t.Fatalf("RecordAdmission: %v", err)
				}
			}
			l := h.sink.(admittedVersionLister)
			got, err := l.admittedVersions(ctx, AdmissionFilter{PkgType: "npm"})
			if err != nil {
				t.Fatalf("admittedVersions: %v", err)
			}
			want := []AdmissionPin{
				{PkgType: "npm", PkgName: "is-odd", PkgVersion: "3.0.1"},
				{PkgType: "npm", PkgName: "left-pad", PkgVersion: "1.3.0"},
			}
			if !slices.Equal(got, want) {
				t.Errorf("admittedVersions(npm) = %+v, want %+v", got, want)
			}
			got, err = l.admittedVersions(ctx, AdmissionFilter{PkgName: "requests", PkgVersion: "2.31.0"})
			if err != nil || len(got) != 1 || got[0].PkgType != "pypi" {
				t.Errorf("admittedVersions(requests@2.31.0) = %+v, %v", got, err)
			}
		}},

		{"filters_select_by_event_type", 0, func(t *testing.T, ctx context.Context, h sinkHarness) {
			if !h.queryable {
				t.Skip("write-only sink: no query surface to filter with")
			}
			r := h.sink.(EventReader)
			if err := h.sink.Record(ctx, fullEvent); err != nil {
				t.Fatalf("Record denied: %v", err)
			}
			if err := h.sink.Record(ctx, Event{EventType: EventServeFetch, PkgType: "apt", PkgName: "hello"}); err != nil {
				t.Fatalf("Record fetch: %v", err)
			}
			got, err := r.QueryEvents(ctx, Filter{EventType: EventDenied})
			if err != nil {
				t.Fatalf("QueryEvents: %v", err)
			}
			if len(got) != 1 || got[0].EventType != EventDenied {
				t.Fatalf("filter on %q returned %d rows, want 1 denied", EventDenied, len(got))
			}
			if got[0].Timestamp.IsZero() {
				t.Error("stored event carries a zero timestamp; the store must stamp it")
			}
			n, err := r.CountEvents(ctx, Filter{})
			if err != nil {
				t.Fatalf("CountEvents: %v", err)
			}
			if n != 2 {
				t.Errorf("CountEvents = %d, want 2", n)
			}
		}},

		{"after_id_pages_oldest_first_with_nothing_skipped_or_repeated", 0, func(t *testing.T, ctx context.Context, h sinkHarness) {
			if !h.queryable {
				t.Skip("write-only sink: no query surface to page through")
			}
			r := h.sink.(EventReader)
			// A denied row between the fetches: the cursor has to step over
			// an ID the type filter leaves out.
			for _, name := range []string{"p1", "p2", "-", "p3", "p4", "p5"} {
				ev := Event{EventType: EventServeFetch, PkgType: "npm", PkgName: name}
				if name == "-" {
					ev = Event{EventType: EventDenied, PkgType: "npm", PkgName: name}
				}
				if err := h.sink.Record(ctx, ev); err != nil {
					t.Fatalf("Record %s: %v", name, err)
				}
			}
			var read []string
			cursor := int64(0)
			for page := 0; page < 5; page++ {
				got, err := r.QueryEvents(ctx, Filter{EventType: EventServeFetch, AfterID: &cursor, Limit: 2})
				if err != nil {
					t.Fatalf("QueryEvents after %d: %v", cursor, err)
				}
				if len(got) == 0 {
					break
				}
				for _, se := range got {
					if se.ID <= cursor {
						t.Fatalf("after_id %d returned ID %d", cursor, se.ID)
					}
					read = append(read, se.PkgName)
				}
				cursor = got[len(got)-1].ID
			}
			if want := []string{"p1", "p2", "p3", "p4", "p5"}; !slices.Equal(read, want) {
				t.Errorf("paged by after_id = %v, want %v", read, want)
			}
		}},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			// Before mk: the budget is baked into the DSN at open.
			if tc.budget > 0 {
				prev := lockBudget
				lockBudget = tc.budget
				t.Cleanup(func() { lockBudget = prev })
			}
			h := mk(t)
			tc.run(t, context.Background(), h)
		})
	}
}

// ---- harnesses ---------------------------------------------------------------

func newSQLiteHarness(t *testing.T) sinkHarness {
	t.Helper()
	db, err := Open(filepath.Join(t.TempDir(), "audit.db"))
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	return sqlHarness(t, db.sink)
}

// newPostgresHarness skips unless BODEGA_TEST_POSTGRES_DSN names a live
// server. It is a skip rather than an omission: the sink is held to this file
// by running it, and the DSN is one docker run away.
func newPostgresHarness(t *testing.T) sinkHarness {
	t.Helper()
	dsn := os.Getenv("BODEGA_TEST_POSTGRES_DSN")
	if dsn == "" {
		t.Skip("set BODEGA_TEST_POSTGRES_DSN to run the postgres sink against a live server")
	}
	sink, err := newPostgresSink(dsn)
	if err != nil {
		t.Fatalf("newPostgresSink: %v", err)
	}
	t.Cleanup(func() { _ = sink.Close() })
	pg := sink.(*postgresSink)
	for _, stmt := range []string{"DELETE FROM events", "DELETE FROM upstream_discovery", "DELETE FROM admissions"} {
		if _, err := pg.db.Exec(stmt); err != nil {
			t.Fatalf("%s: %v", stmt, err)
		}
	}
	return sqlHarness(t, sink)
}

// sqlHarness reads a queryable sink back through its own EventReader, which is
// the surface the server and CLI use. Reading the tables directly would test a
// schema rather than the contract.
func sqlHarness(t *testing.T, sink EventSink) sinkHarness {
	t.Helper()
	r, ok := sink.(EventReader)
	if !ok {
		t.Fatalf("sink %q does not implement EventReader", sink.Name())
	}
	return sinkHarness{
		sink:      sink,
		queryable: true,
		events: func(t *testing.T) []capturedEvent {
			t.Helper()
			rows, err := r.QueryEvents(context.Background(), Filter{Limit: 10000})
			if err != nil {
				t.Fatalf("QueryEvents: %v", err)
			}
			out := make([]capturedEvent, 0, len(rows))
			for _, se := range rows {
				out = append(out, capturedEvent{
					EventType: string(se.EventType), PkgType: se.PkgType,
					PkgName: se.PkgName, PkgVersion: se.PkgVersion,
					ClientIP: se.ClientIP, UserAgent: se.UserAgent,
					Status: se.Status, DurationMs: se.DurationMs,
					Details: se.Details, Actor: se.Actor,
					ObjectKey: se.ObjectKey, Digest: se.Digest,
				})
			}
			return out
		},
		discoveries: func(t *testing.T) []capturedDiscovery {
			t.Helper()
			rows, err := r.ListDiscovery(context.Background(), DiscoveryFilter{Limit: 10000})
			if err != nil {
				t.Fatalf("ListDiscovery: %v", err)
			}
			out := make([]capturedDiscovery, 0, len(rows))
			for _, dr := range rows {
				out = append(out, capturedDiscovery{
					RegistryType: dr.RegistryType, Host: dr.Host,
					PatternHint: dr.PatternHint, PkgName: dr.PkgName,
					PkgVersion: dr.PkgVersion, Decision: dr.Decision,
					UpstreamURL: dr.UpstreamURL, LastClient: dr.LastClient,
				})
			}
			return out
		},
		admissions: func(t *testing.T) []capturedAdmission {
			t.Helper()
			rows, err := r.QueryAdmissions(context.Background(), AdmissionFilter{Limit: 10000})
			if err != nil {
				t.Fatalf("QueryAdmissions: %v", err)
			}
			out := make([]capturedAdmission, 0, len(rows))
			for _, a := range rows {
				out = append(out, capturedAdmission{
					PkgType: a.PkgType, PkgName: a.PkgName, PkgVersion: a.PkgVersion,
					ObjectKey: a.ObjectKey, Decision: a.Decision, Checks: a.Checks,
					PolicyDigest: a.PolicyDigest, Actor: a.Actor, Identity: a.Identity,
					DecidedAt: a.DecidedAt.UTC().Format(time.RFC3339Nano),
				})
			}
			return out
		},
		pins: func(*testing.T) []wireAdmissionPin { return nil },
	}
}

func newJSONLHarness(t *testing.T) sinkHarness {
	t.Helper()
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	sink, err := newJSONLSink(path)
	if err != nil {
		t.Fatalf("newJSONLSink: %v", err)
	}
	t.Cleanup(func() { _ = sink.Close() })
	read := func(t *testing.T) []wireRecord {
		t.Helper()
		b, err := os.ReadFile(path) //nolint:gosec // G304: path is this test's own temp file.
		if err != nil {
			t.Fatalf("read jsonl: %v", err)
		}
		return parseWireLines(t, strings.Split(strings.TrimRight(string(b), "\n"), "\n"))
	}
	return writeOnlyHarness(sink, read)
}

// newSyslogHarness dials a TCP listener standing in for the daemon, which is
// what makes the syslog sink testable without a syslogd on the machine running
// the suite. The listener keeps every line it is handed.
func newSyslogHarness(t *testing.T) sinkHarness {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	t.Cleanup(func() { _ = ln.Close() })

	var mu sync.Mutex
	var lines []string
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer func() { _ = conn.Close() }()
				sc := bufio.NewScanner(conn)
				sc.Buffer(make([]byte, 0, 64*1024), 1024*1024)
				for sc.Scan() {
					mu.Lock()
					lines = append(lines, sc.Text())
					mu.Unlock()
				}
			}()
		}
	}()

	sink, err := newSyslogSink("tcp://" + ln.Addr().String())
	if err != nil {
		t.Fatalf("newSyslogSink: %v", err)
	}
	t.Cleanup(func() { _ = sink.Close() })

	read := func(t *testing.T) []wireRecord {
		t.Helper()
		// Record returns once the bytes are on the socket, so every write is
		// already in flight by the time a case reads; what is left is the
		// listener draining them. Wait for the count to stop moving rather
		// than sleeping a fixed interval, which is either slow or flaky, and
		// this suite counts 400 records in one case.
		//
		// Quiet only counts once a line has arrived. A count that has not yet
		// moved from zero is not settled: on a slow runner the first line can
		// take longer than the quiet window to reach the listener, and reading
		// then returned nothing for a record that was on its way. An empty read
		// waits firstLine instead, which is what a refused write, expecting no
		// line at all, pays.
		const quiet = 10 // consecutive 20ms polls with no new line
		const firstLine = 2 * time.Second
		start := time.Now()
		deadline := start.Add(10 * time.Second)
		var snapshot []string
		still := 0
		for time.Now().Before(deadline) {
			mu.Lock()
			n := len(lines)
			if n != len(snapshot) {
				snapshot = append([]string(nil), lines...)
				still = 0
			} else {
				still++
			}
			mu.Unlock()
			if n > 0 && still >= quiet {
				break
			}
			if n == 0 && time.Since(start) >= firstLine {
				break
			}
			time.Sleep(20 * time.Millisecond)
		}
		return parseWireLines(t, snapshot)
	}
	return writeOnlyHarness(sink, read)
}

func writeOnlyHarness(sink EventSink, read func(t *testing.T) []wireRecord) sinkHarness {
	return sinkHarness{
		sink:      sink,
		queryable: false,
		events: func(t *testing.T) []capturedEvent {
			t.Helper()
			var out []capturedEvent
			for _, rec := range read(t) {
				if rec.Kind == "event" && rec.Event != nil {
					out = append(out, *rec.Event)
				}
			}
			return out
		},
		discoveries: func(t *testing.T) []capturedDiscovery {
			t.Helper()
			var out []capturedDiscovery
			for _, rec := range read(t) {
				if rec.Kind == "discovery" && rec.Discovery != nil {
					out = append(out, *rec.Discovery)
				}
			}
			return out
		},
		admissions: func(t *testing.T) []capturedAdmission {
			t.Helper()
			var out []capturedAdmission
			for _, rec := range read(t) {
				if rec.Kind == "admission" && rec.Admission != nil {
					out = append(out, *rec.Admission)
				}
			}
			return out
		},
		pins: func(t *testing.T) []wireAdmissionPin {
			t.Helper()
			var out []wireAdmissionPin
			for _, rec := range read(t) {
				if rec.Kind == "admission_pin" && rec.AdmissionPin != nil {
					out = append(out, *rec.AdmissionPin)
				}
			}
			return out
		},
	}
}

// parseWireLines pulls the JSON object out of each line. A syslog line carries
// a priority, timestamp, host and tag first; the record starts at the first
// brace. A line with no brace, or one that will not parse, is a failure rather
// than a skip: that is what a forged second record would look like.
func parseWireLines(t *testing.T, lines []string) []wireRecord {
	t.Helper()
	var out []wireRecord
	for _, line := range lines {
		if strings.TrimSpace(line) == "" {
			continue
		}
		i := strings.IndexByte(line, '{')
		if i < 0 {
			t.Fatalf("line carries no JSON record: %q", line)
		}
		var rec wireRecord
		if err := json.Unmarshal([]byte(line[i:]), &rec); err != nil {
			t.Fatalf("parse record %q: %v", line[i:], err)
		}
		if rec.Timestamp == "" {
			t.Errorf("record carries no timestamp: %q", line[i:])
		}
		out = append(out, rec)
	}
	return out
}

// syslogWireBody drops the timestamp, the one field two writers cannot agree
// on, from a line in either of log/syslog's forms.
var syslogWireStamp = regexp.MustCompile(`^(<\d+>)(?:\w{3} [ \d]\d \d\d:\d\d:\d\d|\S+) `)

func syslogWireBody(line string) string { return syslogWireStamp.ReplaceAllString(line, "$1") }

// The ported writer has to put the bytes on the wire that log/syslog does, or
// a collector rule written against the old stream stops matching. log/syslog
// is the oracle: both send the same message to the same kind of listener.
func TestSyslogWriterMatchesStdlibWire(t *testing.T) {
	read := func(t *testing.T, c net.Conn) string {
		t.Helper()
		_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
		buf := make([]byte, 64*1024)
		n, err := c.Read(buf)
		if err != nil {
			t.Fatalf("read: %v", err)
		}
		return string(buf[:n])
	}
	const msg = `{"kind":"event","note":"wire"}`

	t.Run("tcp", func(t *testing.T) {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = ln.Close() })
		addr := ln.Addr().String()
		accept := func() net.Conn {
			c, err := ln.Accept()
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = c.Close() })
			return c
		}
		std, err := syslog.Dial("tcp", addr, syslogFacility, syslogTag)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = std.Close() })
		stdConn := accept()
		ours := newSyslogWriter("tcp", addr)
		if err := ours.dialLocked(context.Background()); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = ours.Close() })
		ourConn := accept()

		if err := std.Info(msg); err != nil {
			t.Fatal(err)
		}
		if err := ours.info(context.Background(), msg); err != nil {
			t.Fatal(err)
		}
		want, got := syslogWireBody(read(t, stdConn)), syslogWireBody(read(t, ourConn))
		if got != want || !strings.HasSuffix(got, ": "+msg+"\n") {
			t.Fatalf("wire mismatch:\n got %q\nwant %q", got, want)
		}
	})

	t.Run("unixgram", func(t *testing.T) {
		// os.MkdirTemp rather than t.TempDir: a socket path has a ~104 byte
		// limit on darwin, and the test name in t.TempDir's path exceeds it.
		dir, err := os.MkdirTemp("", "sl")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.RemoveAll(dir) })
		listen := func(name string) (string, net.Conn) {
			p := filepath.Join(dir, name)
			c, err := net.ListenUnixgram("unixgram", &net.UnixAddr{Name: p, Net: "unixgram"})
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = c.Close() })
			return p, c
		}
		stdPath, stdConn := listen("a")
		ourPath, ourConn := listen("b")
		std, err := syslog.Dial("unixgram", stdPath, syslogFacility, syslogTag)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = std.Close() })
		ours := newSyslogWriter("unixgram", ourPath)
		if err := ours.dialLocked(context.Background()); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = ours.Close() })

		if err := std.Info(msg); err != nil {
			t.Fatal(err)
		}
		if err := ours.info(context.Background(), msg); err != nil {
			t.Fatal(err)
		}
		want, got := syslogWireBody(read(t, stdConn)), syslogWireBody(read(t, ourConn))
		if got != want || !strings.HasPrefix(got, fmt.Sprintf("<%d>%s[", syslogFacility, syslogTag)) {
			t.Fatalf("wire mismatch:\n got %q\nwant %q", got, want)
		}
	})
}

// A send waiting behind another for the writer gives up when its context
// does, instead of queuing behind a write that may never finish.
func TestSyslogWriterLockWaitHonorsContext(t *testing.T) {
	w := newSyslogWriter("tcp", "127.0.0.1:1")
	w.sem <- struct{}{} // another send holds the writer
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	if err := w.info(ctx, "queued"); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("info behind a held writer = %v, want DeadlineExceeded", err)
	}
}

// A context canceled with no deadline still ends a send blocked on a
// collector that stopped reading, and the line it cut off is terminated so
// the next one reaches the collector whole on the same connection.
func TestSyslogWriterCancelEndsBlockedSendAndKeepsFraming(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	w := newSyslogWriter("tcp", ln.Addr().String())
	if err := w.dialLocked(context.Background()); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = w.Close() })
	peer, err := ln.Accept()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = peer.Close() })
	_ = peer.(*net.TCPConn).SetReadBuffer(1024)

	ctx, cancel := context.WithCancel(context.Background())
	// The cancel waits for the line's first byte: a timer alone can fire
	// before the write starts on a slow host, and info then returns Canceled
	// having sent nothing. An 8 MiB line cannot fit in the send and receive
	// buffers of a peer that reads no further, so the write is still in
	// progress when the cancel lands.
	big := strings.Repeat("x", 8<<20)
	go func() {
		defer cancel()
		if _, err := peer.Read(make([]byte, 1)); err == nil {
			time.Sleep(100 * time.Millisecond)
		}
	}()
	if err := w.info(ctx, big); !errors.Is(err, context.Canceled) {
		t.Fatalf("blocked send after cancel = %v, want Canceled", err)
	}
	if !w.owesNewline {
		t.Fatal("the canceled send left no partial line; the fixture did not block")
	}

	lines := make(chan []string, 1)
	go func() {
		var got []string
		r := bufio.NewReaderSize(peer, 64*1024)
		for {
			s, err := r.ReadString('\n')
			if err != nil {
				lines <- got
				return
			}
			got = append(got, s)
		}
	}()
	if err := w.info(context.Background(), "after-cut"); err != nil {
		t.Fatalf("send after the cut: %v", err)
	}
	_ = w.Close()
	got := <-lines
	if len(got) != 2 {
		t.Fatalf("collector read %d lines, want the cut-off line and the next one", len(got))
	}
	if strings.HasSuffix(got[0], big+"\n") {
		t.Fatal("the canceled line arrived whole; it should have been cut off")
	}
	if !strings.HasSuffix(got[1], ": after-cut\n") || !strings.HasPrefix(got[1], "<") {
		t.Fatalf("line after the cut = %q, want a whole syslog line", got[1])
	}
}
