package admit

import (
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ravinald/bodega/internal/audit"
	"github.com/ravinald/bodega/internal/config"
	"github.com/ravinald/bodega/internal/manifest"
	"github.com/ravinald/bodega/internal/policy"
)

var queueT0 = time.Date(2026, 10, 1, 12, 0, 0, 0, time.UTC)

func openQueueStore(t *testing.T) *audit.DB {
	t.Helper()
	adb, err := audit.Open(filepath.Join(t.TempDir(), "audit.db"))
	if err != nil {
		t.Fatalf("open audit db: %v", err)
	}
	t.Cleanup(func() { _ = adb.Close() })
	return adb
}

// queued records f once and returns its row.
func queued(t *testing.T, adb *audit.DB, f audit.QueueRefusal) audit.QueueRow {
	t.Helper()
	if err := adb.RecordRefusal(t.Context(), f, queueT0); err != nil {
		t.Fatalf("RecordRefusal: %v", err)
	}
	rows, err := adb.ListQueue(t.Context(), audit.QueueFilter{PkgType: f.PkgType, Check: f.Check})
	if err != nil || len(rows) == 0 {
		t.Fatalf("ListQueue: %v %+v", err, rows)
	}
	for _, r := range rows {
		if r.PkgName == f.PkgName && r.PkgVersion == f.PkgVersion {
			return r
		}
	}
	t.Fatalf("no row for %+v in %+v", f, rows)
	return audit.QueueRow{}
}

// The queue check each blocking result lands under, and which of them no
// approval may waive.
func TestQueueCheckForAndUnwaivable(t *testing.T) {
	for _, tc := range []struct {
		name       string
		r          policy.Result
		check      string
		unwaivable bool
	}{
		{"allow-list", policy.Result{Check: audit.CheckAllowList}, QueueAllowList, false},
		{"age", policy.Result{Check: audit.CheckAge}, QueueAge, false},
		{"osv advisory", policy.Result{Check: audit.CheckOSV, Details: map[string]any{"vulns": []string{"GHSA-1"}}}, QueueOSV, false},
		{"osv malware", policy.Result{Check: audit.CheckOSV, Details: map[string]any{"malware": []string{"MAL-1"}}}, QueueMalware, true},
		{"provenance missing", policy.Result{Check: audit.CheckUpstreamProvenance,
			Provenance: &audit.UpstreamProvenance{Outcome: "missing"}}, QueueProvenance, false},
		{"provenance invalid", policy.Result{Check: audit.CheckUpstreamProvenance,
			Provenance: &audit.UpstreamProvenance{Outcome: audit.ProvenanceInvalid}}, QueueProvenance, true},
		{"name similarity", policy.Result{Check: audit.CheckNameSimilarity}, QueueSimilarity, false},
		{"integration risk", policy.Result{Check: "integration:socket", Details: map[string]any{"outcome": "flagged"}}, "integration:socket", false},
		{"integration malware", policy.Result{Check: "integration:aikido",
			Details: map[string]any{"outcome": "flagged", "malware": []string{"integration:aikido"}}}, "integration:aikido", true},
	} {
		if got := QueueCheckFor(tc.r); got != tc.check {
			t.Errorf("%s: check %q, want %q", tc.name, got, tc.check)
		}
		if got := Unwaivable(tc.r) != ""; got != tc.unwaivable {
			t.Errorf("%s: unwaivable %v, want %v", tc.name, got, tc.unwaivable)
		}
	}
}

// Approving an allow-list row adds the rule the row carries, attributed to
// the approver, and closes the row; approving it again is refused.
func TestApproveAllowListAddsTheRule(t *testing.T) {
	adb := openQueueStore(t)
	row := queued(t, adb, audit.QueueRefusal{PkgType: manifest.TypeNpm, PkgName: "leftpad", PkgVersion: "1.2.0",
		Check: QueueAllowList, Pattern: "leftpad"})
	res, err := ApproveQueued(t.Context(), adb, &config.Config{}, row.ID, "alice", QueueApproval{Reason: "INC-1"}, queueT0)
	if err != nil {
		t.Fatalf("approve: %v", err)
	}
	if res.Rule == nil || res.Rule.Pattern != "leftpad" || res.Rule.CreatedBy != "alice" || res.Row.State != audit.QueueApproved {
		t.Fatalf("resolution = %+v", res)
	}
	if err := policy.NewChecker(adb).Check(t.Context(), manifest.TypeNpm, "leftpad"); err != nil {
		t.Errorf("leftpad after approval: %v, want allowed", err)
	}
	if _, err := ApproveQueued(t.Context(), adb, &config.Config{}, row.ID, "bob", QueueApproval{Reason: "again"}, queueT0); !errors.Is(err, audit.ErrQueueRowClosed) {
		t.Errorf("approving an approved row: %v, want ErrQueueRowClosed", err)
	}
	events, _ := adb.Query(t.Context(), audit.Filter{EventType: audit.EventQueue})
	if len(events) != 1 || events[0].Actor != "alice" || events[0].Status != audit.QueueApproved {
		t.Errorf("queue events = %+v", events)
	}
}

// Every check other than allow-list and profile approves into a two-person
// override for that version and check, requested by the approver. A row that
// reopens while that override waits is approved into the same override.
func TestApproveVersionChecksRequestsAnOverride(t *testing.T) {
	for _, check := range []string{QueueAge, QueueOSV, QueueProvenance, QueueSimilarity, "integration:socket"} {
		t.Run(check, func(t *testing.T) {
			adb := openQueueStore(t)
			f := audit.QueueRefusal{PkgType: manifest.TypeNpm, PkgName: "minimist", PkgVersion: "1.2.0", Check: check}
			row := queued(t, adb, f)
			res, err := ApproveQueued(t.Context(), adb, &config.Config{}, row.ID, "alice", QueueApproval{Reason: "vendored fix", Expires: "3d"}, queueT0)
			if err != nil {
				t.Fatalf("approve: %v", err)
			}
			o := res.Override
			if o == nil || o.Check != check || o.PkgVersion != "1.2.0" || o.RequestedBy != "alice" ||
				o.Status != audit.OverrideStatusPending || !o.ExpiresAt.Equal(queueT0.Add(72*time.Hour)) {
				t.Fatalf("override = %+v", o)
			}
			if !strings.Contains(res.Row.Resolution, o.ID) {
				t.Errorf("resolution %q names no override", res.Row.Resolution)
			}

			if err := adb.RecordRefusal(t.Context(), f, queueT0.Add(time.Minute)); err != nil {
				t.Fatal(err)
			}
			again, err := ApproveQueued(t.Context(), adb, &config.Config{}, row.ID, "alice", QueueApproval{Reason: "still"}, queueT0.Add(2*time.Minute))
			if err != nil || again.Override.ID != o.ID {
				t.Errorf("reapproving a reopened row: %+v %v, want override %s again", again.Override, err, o.ID)
			}
		})
	}
}

// An osv row approved from the queue admits the version once a second
// identity approves it: the queue goes through the override flow rather than
// around it.
func TestApprovedOSVRowAdmitsAfterTheQuorum(t *testing.T) {
	f := newAdmissionFixture(t)
	row := queued(t, f.adb, audit.QueueRefusal{PkgType: manifest.TypeNpm, PkgName: "minimist", PkgVersion: "1.2.0", Check: QueueOSV})
	if _, before := admitMinimist(t, f, "1.2.0"); before.Decision != audit.AdmissionPolicyBlocked {
		t.Fatalf("fixture does not refuse 1.2.0: %+v", before)
	}
	now := time.Now()
	res, err := ApproveQueued(t.Context(), f.adb, f.synced, row.ID, "alice", QueueApproval{Reason: "vendored fix"}, now)
	if err != nil {
		t.Fatalf("approve: %v", err)
	}
	if _, pending := admitMinimist(t, f, "1.2.0"); pending.Decision != audit.AdmissionPolicyBlocked {
		t.Errorf("admitted on the approver's word alone: %+v", pending)
	}
	vote(t, f.adb, res.Override.ID, "bob", true, now)
	if _, after := admitMinimist(t, f, "1.2.0"); after.Decision == audit.AdmissionPolicyBlocked {
		t.Errorf("still refused with the quorum met: %+v", after)
	}
}

// Known malware and provenance that failed to verify are refused with the
// check named, and the row stays open to be dismissed.
func TestApproveRefusesUnwaivableChecks(t *testing.T) {
	adb := openQueueStore(t)
	for _, f := range []audit.QueueRefusal{
		{PkgType: manifest.TypeNpm, PkgName: "evil", PkgVersion: "1.0.0", Check: QueueMalware,
			Unwaivable: "known malware is never overridden"},
		{PkgType: manifest.TypeNpm, PkgName: "evil2", PkgVersion: "1.0.0", Check: QueueMalware},
		{PkgType: manifest.TypeNpm, PkgName: "forged", PkgVersion: "2.0.0", Check: QueueProvenance,
			Unwaivable: "invalid upstream provenance is never overridden"},
		{PkgType: manifest.TypeNpm, PkgName: "openai-pr-reviewer", PkgVersion: "1.0.1", Check: "integration:aikido",
			Unwaivable: "known malware is never overridden"},
	} {
		row := queued(t, adb, f)
		_, err := ApproveQueued(t.Context(), adb, &config.Config{}, row.ID, "alice", QueueApproval{Reason: "please"}, queueT0)
		if !errors.Is(err, ErrQueueUnwaivable) || !strings.Contains(err.Error(), "refused by "+f.Check) {
			t.Errorf("%s/%s: %v, want a refusal naming %s", f.PkgName, f.Check, err, f.Check)
		}
		if got, _ := adb.GetQueueRow(t.Context(), row.ID); got.State != audit.QueueOpen {
			t.Errorf("%s left %s", f.PkgName, got.State)
		}
		if _, err := DismissQueued(t.Context(), adb, row.ID, "alice", "malicious", queueT0); err != nil {
			t.Errorf("dismissing %s: %v", f.PkgName, err)
		}
	}
	if list, _ := adb.ListOverrides(t.Context(), audit.OverrideFilter{}); len(list) != 0 {
		t.Errorf("a refused approval filed overrides: %+v", list)
	}
}

// A row whose check no approval is defined for says so, names the check and
// says how to close it, and stays open.
func TestApproveUnknownCheckNamesDismiss(t *testing.T) {
	adb := openQueueStore(t)
	row := queued(t, adb, audit.QueueRefusal{PkgType: manifest.TypeNpm, PkgName: "leftpad", PkgVersion: "1.0.0", Check: "tea_leaves"})
	_, err := ApproveQueued(t.Context(), adb, &config.Config{}, row.ID, "alice", QueueApproval{Reason: "please"}, queueT0)
	want := fmt.Sprintf("bodega queue dismiss %d", row.ID)
	if !errors.Is(err, ErrInvalidQueue) || !strings.Contains(err.Error(), `"tea_leaves"`) || !strings.Contains(err.Error(), want) {
		t.Errorf("approve of an unknown check: %v, want it to name the check and %q", err, want)
	}
	if got, _ := adb.GetQueueRow(t.Context(), row.ID); got.State != audit.QueueOpen {
		t.Errorf("row left %s", got.State)
	}
}

// A profile row pins the refused version in every profile that refused it,
// keeping the entry's spelling, with the reason and the approver on it.
func TestApproveProfilePinsInEachProfile(t *testing.T) {
	adb := openQueueStore(t)
	for _, p := range []string{"web", "batch"} {
		if err := adb.CreateProfileWith(t.Context(), audit.Profile{Name: p}, nil, nil); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := adb.PutProfileEntry(t.Context(), audit.ProfileEntry{Profile: "batch", Type: manifest.TypePypi,
		Name: "Django", Constraint: manifest.ConstraintExact, Version: "4.2.0", Reason: "old"}); err != nil {
		t.Fatal(err)
	}
	f := audit.QueueRefusal{PkgType: manifest.TypePypi, PkgName: "django", PkgVersion: "5.0.0", Check: QueueProfile, Profile: "web"}
	queued(t, adb, f)
	f.Profile = "batch"
	row := queued(t, adb, f)

	res, err := ApproveQueued(t.Context(), adb, &config.Config{}, row.ID, "alice", QueueApproval{Reason: "needed"}, queueT0)
	if err != nil {
		t.Fatalf("approve: %v", err)
	}
	if len(res.Profiles) != 2 {
		t.Fatalf("profiles = %v", res.Profiles)
	}
	for _, p := range []string{"web", "batch"} {
		d, err := adb.GetProfile(t.Context(), p)
		if err != nil || len(d.Entries) != 1 {
			t.Fatalf("%s: %v %+v", p, err, d)
		}
		e := d.Entries[0]
		if e.Version != "5.0.0" || e.Constraint != manifest.ConstraintExact || e.PinnedBy != "alice" || !strings.Contains(e.Reason, "needed") {
			t.Errorf("%s entry = %+v", p, e)
		}
		if p == "batch" && e.Name != "Django" {
			t.Errorf("batch entry renamed to %q; the stored spelling is what keeps it one entry", e.Name)
		}
	}
}

// A git row is stored only under a name `bodega profile add` would accept,
// so the queue cannot write an entry the CLI refuses, and an org-scoped
// repository the CLI accepts is approved.
func TestApproveProfileGitNameMatchesCLI(t *testing.T) {
	adb := openQueueStore(t)
	if err := adb.CreateProfileWith(t.Context(), audit.Profile{Name: "web"}, nil, nil); err != nil {
		t.Fatal(err)
	}
	cfg := &config.Config{GitUpstreams: map[string]config.GitUpstream{
		"github":  {URL: "https://github.com/"},
		"freebsd": {URL: "https://github.com/freebsd/"},
	}}
	bad := queued(t, adb, audit.QueueRefusal{PkgType: manifest.TypeGit, PkgName: "github/louislam", Check: QueueProfile, Profile: "web"})
	if _, err := ApproveQueued(t.Context(), adb, cfg, bad.ID, "alice", QueueApproval{Reason: "needed"}, queueT0); !errors.Is(err, ErrInvalidQueue) {
		t.Errorf("approve github/louislam: err = %v, want ErrInvalidQueue", err)
	}
	good := queued(t, adb, audit.QueueRefusal{PkgType: manifest.TypeGit, PkgName: "freebsd/freebsd-ports", Check: QueueProfile, Profile: "web"})
	if _, err := ApproveQueued(t.Context(), adb, cfg, good.ID, "alice", QueueApproval{Reason: "needed"}, queueT0); err != nil {
		t.Fatalf("approve freebsd/freebsd-ports: %v", err)
	}
	d, err := adb.GetProfile(t.Context(), "web")
	if err != nil || len(d.Entries) != 1 || d.Entries[0].Name != "freebsd/freebsd-ports" {
		t.Errorf("web entries = %+v (%v), want only freebsd/freebsd-ports", d.Entries, err)
	}
}

// Dismissing closes the row without admitting anything, and both resolutions
// require a reason and an actor.
func TestDismissAndRequiredFields(t *testing.T) {
	adb := openQueueStore(t)
	row := queued(t, adb, audit.QueueRefusal{PkgType: manifest.TypeNpm, PkgName: "lodahs", PkgVersion: "1.0.0",
		Check: QueueAllowList, Pattern: "lodahs"})
	if _, err := ApproveQueued(t.Context(), adb, &config.Config{}, row.ID, "alice", QueueApproval{Reason: "  "}, queueT0); !errors.Is(err, ErrInvalidQueue) {
		t.Errorf("approve with no reason: %v", err)
	}
	if _, err := DismissQueued(t.Context(), adb, row.ID, "", "typo", queueT0); !errors.Is(err, ErrInvalidQueue) {
		t.Errorf("dismiss with no actor: %v", err)
	}
	got, err := DismissQueued(t.Context(), adb, row.ID, "alice", "typo of lodash", queueT0)
	if err != nil || got.State != audit.QueueDismissed || got.ResolvedBy != "alice" || got.ResolutionReason != "typo of lodash" {
		t.Fatalf("dismissed = %+v %v", got, err)
	}
	if rules, _ := adb.ListPolicies(t.Context()); len(rules) != 0 {
		t.Errorf("dismiss added rules: %+v", rules)
	}
	if _, err := ApproveQueued(t.Context(), adb, &config.Config{}, 999, "alice", QueueApproval{Reason: "x"}, queueT0); !errors.Is(err, audit.ErrQueueRowNotFound) {
		t.Errorf("unknown id: %v", err)
	}
}

// An allow-list row whose exact name sits near a popular one is refused
// before any rule is written, the row stays open, and an approval repeating
// the popular name writes the rule.
func TestApproveAllowListConfirmsANearPopularName(t *testing.T) {
	adb := openQueueStore(t)
	row := queued(t, adb, audit.QueueRefusal{PkgType: manifest.TypePypi, PkgName: "reqeusts", PkgVersion: "2.0.0",
		Check: QueueAllowList, Pattern: "reqeusts"})

	_, err := ApproveQueued(t.Context(), adb, &config.Config{}, row.ID, "alice", QueueApproval{Reason: "INC-1"}, queueT0)
	if !errors.Is(err, ErrInvalidQueue) || !strings.Contains(err.Error(), "requests") || !strings.Contains(err.Error(), "--confirm-near-popular") {
		t.Fatalf("unconfirmed approval: %v, want ErrInvalidQueue naming requests and the flag", err)
	}
	if rules, _ := adb.ListPolicies(t.Context()); len(rules) != 0 {
		t.Fatalf("rules after a refusal = %+v", rules)
	}
	if got, _ := adb.GetQueueRow(t.Context(), row.ID); got.State != audit.QueueOpen {
		t.Fatalf("row after a refusal = %+v, want open", got)
	}

	res, err := ApproveQueued(t.Context(), adb, &config.Config{}, row.ID, "alice",
		QueueApproval{Reason: "INC-1", ConfirmNearPopular: "requests"}, queueT0)
	if err != nil || res.Rule == nil || res.Rule.Pattern != "reqeusts" {
		t.Fatalf("confirmed approval = %+v, %v", res, err)
	}
	events, _ := adb.Query(t.Context(), audit.Filter{EventType: audit.EventCreate})
	if len(events) != 1 || !strings.Contains(events[0].Details, "near_popular=requests") || !strings.Contains(events[0].Details, "confirmed=yes") {
		t.Errorf("create events = %+v", events)
	}
}

// A popular list that cannot be read lets the rule through, and the
// resolution says the name was never compared so the approver reads it.
func TestApproveAllowListReportsAnUnreadPopularList(t *testing.T) {
	adb := openQueueStore(t)
	if err := adb.SetPopularList(t.Context(), audit.PopularList{Ecosystem: manifest.TypePypi, Names: "not one name"}); err != nil {
		t.Fatal(err)
	}
	row := queued(t, adb, audit.QueueRefusal{PkgType: manifest.TypePypi, PkgName: "reqeusts", PkgVersion: "2.0.0",
		Check: QueueAllowList, Pattern: "reqeusts"})

	res, err := ApproveQueued(t.Context(), adb, &config.Config{}, row.ID, "alice", QueueApproval{Reason: "INC-1"}, queueT0)
	if err != nil || res.Rule == nil {
		t.Fatalf("approval = %+v, %v", res, err)
	}
	if !strings.Contains(res.Warning, "not compared") || !strings.Contains(res.Warning, "popular list") {
		t.Errorf("warning = %q, want the read error", res.Warning)
	}
	events, _ := adb.Query(t.Context(), audit.Filter{EventType: audit.EventCreate})
	if len(events) != 1 || !strings.Contains(events[0].Details, "near_popular_check=failed") {
		t.Errorf("create events = %+v", events)
	}
}

var singleOperatorAge = &config.Config{OverrideSingleOperator: []string{config.SingleOperatorAge}}

// ageBlock is the age refusal a queue row for minimist 1.2.0 answers.
var ageBlock = policy.Result{Check: audit.CheckAge, Action: policy.ActionBlock, Reason: "published 2d ago, minimum 14d"}

func ageRow(t *testing.T, adb *audit.DB) audit.QueueRow {
	t.Helper()
	return queued(t, adb, audit.QueueRefusal{PkgType: manifest.TypeNpm, PkgName: "minimist", PkgVersion: "1.2.0", Check: QueueAge})
}

func fetchAge(t *testing.T, adb *audit.DB) FetchResult {
	t.Helper()
	return Fetch(t.Context(), adb, []policy.VersionChecker{fixed{ageBlock}}, manifest.TypeNpm, "minimist",
		manifest.VersionEntry{Version: "1.2.0"}, AllowListCheck(false, "minimist", nil), Who{}, "")
}

// With override_single_operator listing age, approving an age row releases
// the version at once: one approved override, decided at the call, requested
// by the approver, carrying the reason and the expiry and marked as one
// operator's, never on file as pending. The next admission records age
// overridden with the mark and the operator named, one override event says
// the same, and a re-vet past the expiry refuses the version again.
func TestSingleOperatorReleaseAdmitsAgeUntilExpiry(t *testing.T) {
	f := newRevetFixture(t, manifest.VersionEntry{})
	f.osv.action = policy.ActionPass
	if got := fetchAge(t, f.adb); got.Block == nil {
		t.Fatalf("fixture does not refuse on age: %+v", got.Admission)
	}
	row := ageRow(t, f.adb)
	now := time.Now()
	res, err := ApproveQueued(t.Context(), f.adb, singleOperatorAge, row.ID, "alice", QueueApproval{Reason: "INC-9: needed today", Expires: "2d"}, now)
	if err != nil {
		t.Fatalf("approve: %v", err)
	}
	o := res.Override
	if o == nil || !o.SingleOperator || o.State != audit.OverrideApproved || o.Status != audit.OverrideStatusActive ||
		o.RequestedBy != "alice" || o.Check != QueueAge || o.PkgVersion != "1.2.0" || o.DecidedAt == nil ||
		!o.DecidedAt.Equal(now.UTC()) || !o.RequestedAt.Equal(now.UTC()) || !o.ExpiresAt.Equal(now.Add(48*time.Hour).UTC()) ||
		!strings.Contains(o.Reason, "INC-9: needed today") || o.Quorum != 2 {
		t.Fatalf("release = %+v", o)
	}
	if res.Row.State != audit.QueueApproved {
		t.Errorf("row = %s, want approved", res.Row.State)
	}
	stored, err := f.adb.GetOverride(t.Context(), o.ID)
	if err != nil || !stored.SingleOperator || stored.State != audit.OverrideApproved || stored.Remaining() != 0 || len(stored.Votes) != 0 {
		t.Fatalf("stored = %+v, %v; want approved, single_operator, no votes", stored, err)
	}
	if all, _ := f.adb.ListOverrides(t.Context(), audit.OverrideFilter{}); len(all) != 1 {
		t.Errorf("overrides on file = %+v, want the one release", all)
	}
	if pending, _ := f.adb.ListOverrides(t.Context(), audit.OverrideFilter{State: audit.OverridePending}); len(pending) != 0 {
		t.Errorf("a release is on file as pending: %+v", pending)
	}

	events, _ := f.adb.Query(t.Context(), audit.Filter{EventType: audit.EventOverride})
	if len(events) != 1 || events[0].Status != "approve" || events[0].Actor != "alice" {
		t.Fatalf("override events = %+v, want one approve by alice", events)
	}
	var details map[string]any
	if err := json.Unmarshal([]byte(events[0].Details), &details); err != nil || details["single_operator"] != true ||
		!strings.Contains(fmt.Sprint(details["reason"]), "INC-9: needed today") {
		t.Errorf("event details = %s (%v), want single_operator and the reason", events[0].Details, err)
	}

	got := fetchAge(t, f.adb)
	if got.Block != nil {
		t.Fatalf("still refused after the release: %+v", got.Admission)
	}
	c := checkOf(t, got.Admission, audit.CheckAge)
	if c.Status != audit.CheckOverridden || c.Override != o.ID || !c.SingleOperator ||
		!strings.Contains(c.Detail, "released by one operator, alice") || strings.Contains(c.Detail, "approved by") {
		t.Errorf("age check = %+v, want overridden by %s, marked, naming alice", c, o.ID)
	}
	blob, _ := json.Marshal(c)
	if !strings.Contains(string(blob), `"single_operator":true`) {
		t.Errorf("admission check JSON %s carries no single_operator", blob)
	}

	r := f.revetter(config.RevetReport)
	r.Age = func() policy.VersionChecker { return &ageVerdict{action: policy.ActionBlock} }
	r.Now = func() time.Time { return now.Add(49 * time.Hour) }
	if out := r.One(t.Context(), target(), "schedule"); !out.Blocked() {
		t.Errorf("re-vet past the release's expiry = %+v, want policy_blocked", out)
	}
}

// A single-operator release keeps every refusal RequestOverride makes, and
// each leaves the row open: no reason, an expiry past override_max_ttl, and
// a version whose newest admission row records an unwaivable check. An
// omitted expiry means override_max_ttl.
func TestSingleOperatorReleaseKeepsRequestRefusals(t *testing.T) {
	adb := openQueueStore(t)
	row := ageRow(t, adb)
	for name, a := range map[string]QueueApproval{
		"blank reason": {Reason: "   "},
		"past the cap": {Reason: "needed", Expires: "31d"},
		"bad duration": {Reason: "needed", Expires: "soon"},
	} {
		if _, err := ApproveQueued(t.Context(), adb, singleOperatorAge, row.ID, "alice", a, queueT0); err == nil {
			t.Errorf("%s: released", name)
		}
	}
	if err := adb.RecordAdmission(t.Context(), audit.Admission{
		PkgType: manifest.TypeNpm, PkgName: "minimist", PkgVersion: "1.2.0", Decision: audit.AdmissionPolicyBlocked,
		Actor: "ravi", DecidedAt: queueT0,
		Checks: []audit.AdmissionCheck{
			{Check: audit.CheckAge, Action: policy.ActionBlock, Status: audit.CheckBlock},
			{Check: audit.CheckOSV, Action: policy.ActionBlock, Status: audit.CheckBlock, Unwaivable: "known malware is never overridden"},
		},
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := ApproveQueued(t.Context(), adb, singleOperatorAge, row.ID, "alice", QueueApproval{Reason: "needed"}, queueT0); !errors.Is(err, ErrInvalidOverride) ||
		!strings.Contains(err.Error(), "also refused by osv") {
		t.Errorf("beside an unwaivable osv block: %v, want the request's refusal", err)
	}
	if got, _ := adb.GetQueueRow(t.Context(), row.ID); got.State != audit.QueueOpen {
		t.Errorf("row left %s after refused releases", got.State)
	}
	if list, _ := adb.ListOverrides(t.Context(), audit.OverrideFilter{}); len(list) != 0 {
		t.Errorf("a refused release filed overrides: %+v", list)
	}

	other := queued(t, adb, audit.QueueRefusal{PkgType: manifest.TypeNpm, PkgName: "leftpad", PkgVersion: "1.0.0", Check: QueueAge})
	res, err := ApproveQueued(t.Context(), adb, singleOperatorAge, other.ID, "alice", QueueApproval{Reason: "needed"}, queueT0)
	if err != nil || !res.Override.ExpiresAt.Equal(queueT0.Add(config.DefaultOverrideMaxTTL)) {
		t.Errorf("omitted expiry: %+v, %v; want override_max_ttl", res.Override, err)
	}
}

// A request filed before the key was set stays pending and does not stand in
// for the release, so it cannot keep the version refused; an active override
// is handed back as before.
func TestSingleOperatorReleaseLeavesPendingRequest(t *testing.T) {
	adb := openQueueStore(t)
	f := audit.QueueRefusal{PkgType: manifest.TypeNpm, PkgName: "minimist", PkgVersion: "1.2.0", Check: QueueAge}
	row := queued(t, adb, f)
	before, err := ApproveQueued(t.Context(), adb, &config.Config{}, row.ID, "alice", QueueApproval{Reason: "needed"}, queueT0)
	if err != nil || before.Override.Status != audit.OverrideStatusPending || before.Override.SingleOperator {
		t.Fatalf("before the key: %+v, %v; want a pending two-person request", before.Override, err)
	}
	if err := adb.RecordRefusal(t.Context(), f, queueT0.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	res, err := ApproveQueued(t.Context(), adb, singleOperatorAge, row.ID, "alice", QueueApproval{Reason: "needed"}, queueT0.Add(2*time.Minute))
	if err != nil || res.Override.ID == before.Override.ID || !res.Override.SingleOperator || res.Override.Status != audit.OverrideStatusActive {
		t.Fatalf("with the key: %+v, %v; want a new active release", res.Override, err)
	}
	if o, _ := adb.GetOverride(t.Context(), before.Override.ID); o.State != audit.OverridePending || len(o.Votes) != 0 {
		t.Errorf("the pending request = %+v, want it left as it was", o)
	}
	if active, _, _ := ActiveOverride(t.Context(), adb, manifest.TypeNpm, "minimist", "1.2.0", QueueAge, queueT0.Add(3*time.Minute)); active.ID != res.Override.ID {
		t.Errorf("the override admission reads = %s, want the release %s", active.ID, res.Override.ID)
	}

	if err := adb.RecordRefusal(t.Context(), f, queueT0.Add(4*time.Minute)); err != nil {
		t.Fatal(err)
	}
	again, err := ApproveQueued(t.Context(), adb, singleOperatorAge, row.ID, "bob", QueueApproval{Reason: "again"}, queueT0.Add(5*time.Minute))
	if err != nil || again.Override.ID != res.Override.ID {
		t.Errorf("reapproving under an active release: %+v, %v; want %s handed back", again.Override, err, res.Override.ID)
	}
}

// With the key set, every check but age keeps the two-person flow from the
// queue, and so does an age override requested directly. A config naming
// osv that never went through Load releases nothing either.
func TestSingleOperatorKeepsOtherChecksTwoPerson(t *testing.T) {
	forged := &config.Config{OverrideSingleOperator: []string{config.SingleOperatorAge, QueueOSV, QueueProvenance}}
	for _, cfg := range []*config.Config{singleOperatorAge, forged} {
		for _, check := range []string{QueueOSV, QueueProvenance, QueueChecksumDB, QueueSimilarity, "integration:socket"} {
			adb := openQueueStore(t)
			row := queued(t, adb, audit.QueueRefusal{PkgType: manifest.TypeNpm, PkgName: "minimist", PkgVersion: "1.2.0", Check: check})
			res, err := ApproveQueued(t.Context(), adb, cfg, row.ID, "alice", QueueApproval{Reason: "needed"}, queueT0)
			if err != nil || res.Override.SingleOperator || res.Override.Status != audit.OverrideStatusPending || res.Override.ApprovalsNeeded != 1 {
				t.Errorf("%v %s: %+v, %v; want pending on a second approver", cfg.OverrideSingleOperator, check, res.Override, err)
			}
		}
	}
	adb := openQueueStore(t)
	req := OverrideRequest{Type: manifest.TypeNpm, Name: "minimist", Version: "1.2.0", Check: audit.CheckAge, Reason: "needed", Expires: "1d"}
	o, err := RequestOverride(t.Context(), adb, singleOperatorAge, req, audit.LocalOverrideCaller("alice"), queueT0)
	if err != nil || o.SingleOperator || o.State != audit.OverridePending {
		t.Errorf("override request naming age: %+v, %v; want pending", o, err)
	}
}

// The operator who released a version ends the release by rejecting it, and
// removing the key stops new releases while the recorded one runs to its
// expiry.
func TestSingleOperatorReleaseEndsOnReject(t *testing.T) {
	adb := openQueueStore(t)
	f := audit.QueueRefusal{PkgType: manifest.TypeNpm, PkgName: "minimist", PkgVersion: "1.2.0", Check: QueueAge}
	row := queued(t, adb, f)
	res, err := ApproveQueued(t.Context(), adb, singleOperatorAge, row.ID, "alice", QueueApproval{Reason: "needed", Expires: "1d"}, queueT0)
	if err != nil {
		t.Fatal(err)
	}
	if err := adb.RecordRefusal(t.Context(), f, queueT0.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	later, err := ApproveQueued(t.Context(), adb, &config.Config{}, row.ID, "alice", QueueApproval{Reason: "again"}, queueT0.Add(2*time.Minute))
	if err != nil || later.Override.ID != res.Override.ID {
		t.Fatalf("key removed: %+v, %v; want the recorded release handed back while it runs", later.Override, err)
	}
	if _, ok, _ := ActiveOverride(t.Context(), adb, manifest.TypeNpm, "minimist", "1.2.0", QueueAge, queueT0.Add(time.Hour)); !ok {
		t.Error("removing the key ended the recorded release")
	}

	o := vote(t, adb, res.Override.ID, "alice", false, queueT0.Add(3*time.Minute))
	if o.State != audit.OverrideRejected {
		t.Fatalf("after alice rejects: %+v", o)
	}
	if _, ok, _ := ActiveOverride(t.Context(), adb, manifest.TypeNpm, "minimist", "1.2.0", QueueAge, queueT0.Add(time.Hour)); ok {
		t.Error("a rejected release still applies")
	}

	other := queued(t, adb, audit.QueueRefusal{PkgType: manifest.TypeNpm, PkgName: "leftpad", PkgVersion: "1.0.0", Check: QueueAge})
	res, err = ApproveQueued(t.Context(), adb, &config.Config{}, other.ID, "alice", QueueApproval{Reason: "needed"}, queueT0)
	if err != nil || res.Override.SingleOperator || res.Override.Status != audit.OverrideStatusPending {
		t.Errorf("a new row with the key removed: %+v, %v; want a pending request", res.Override, err)
	}
}
