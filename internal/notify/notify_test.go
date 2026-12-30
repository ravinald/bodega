package notify

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ravinald/bodega/internal/admit"
	"github.com/ravinald/bodega/internal/audit"
	"github.com/ravinald/bodega/internal/config"
)

const testSecret = "notify-test-secret"

var t0 = time.Date(2026, 10, 1, 12, 0, 0, 0, time.UTC)

// delivery is one POST the receiver took.
type delivery struct {
	header  http.Header
	body    []byte
	payload Payload
}

// receiver answers status to every POST and keeps what it was sent.
// statusFor overrides status for the events naming a package.
type receiver struct {
	mu        sync.Mutex
	got       []delivery
	status    int
	statusFor map[string]int
}

func (rc *receiver) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(r.Body)
	var p Payload
	_ = json.Unmarshal(body, &p)
	rc.mu.Lock()
	rc.got = append(rc.got, delivery{header: r.Header.Clone(), body: body, payload: p})
	status := rc.status
	if c, ok := rc.statusFor[p.Package]; ok {
		status = c
	}
	rc.mu.Unlock()
	w.WriteHeader(status)
}

func (rc *receiver) deliveries() []delivery {
	rc.mu.Lock()
	defer rc.mu.Unlock()
	return append([]delivery(nil), rc.got...)
}

// fixture is an audit store with a sender registered on it, posting to a
// receiver answering status.
func fixture(t *testing.T, status int, events []string, backoff []time.Duration) (*audit.DB, *Sender, *receiver) {
	t.Helper()
	adb := openStore(t)
	rc := &receiver{status: status}
	srv := httptest.NewServer(rc)
	t.Cleanup(srv.Close)
	s, err := start(&config.Notify{WebhookURL: srv.URL + "/hook", WebhookSecretFile: keyFile(t), Events: events}, adb, nil, backoff)
	if err != nil {
		t.Fatalf("start: %v", err)
	}
	return adb, s, rc
}

func openStore(t *testing.T) *audit.DB {
	t.Helper()
	adb, err := audit.Open(filepath.Join(t.TempDir(), "audit.db"))
	if err != nil {
		t.Fatalf("open audit db: %v", err)
	}
	t.Cleanup(func() { _ = adb.Close() })
	return adb
}

// keyFile writes the secret with a trailing newline, which start trims.
func keyFile(t *testing.T) string {
	t.Helper()
	key := filepath.Join(t.TempDir(), "notify.key")
	if err := os.WriteFile(key, []byte(testSecret+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	return key
}

// dropped returns the details of every notify audit event, oldest first.
func dropped(t *testing.T, adb *audit.DB) []map[string]any {
	t.Helper()
	evs, err := adb.Query(t.Context(), audit.Filter{EventType: audit.EventNotify})
	if err != nil {
		t.Fatal(err)
	}
	var out []map[string]any
	for i := len(evs) - 1; i >= 0; i-- {
		if evs[i].Status != "dropped" {
			t.Errorf("notify event status %q, want dropped", evs[i].Status)
		}
		var d map[string]any
		if err := json.Unmarshal([]byte(evs[i].Details), &d); err != nil {
			t.Fatal(err)
		}
		d["package"] = evs[i].PkgName
		out = append(out, d)
	}
	return out
}

// drain closes s, waiting for what it queued.
func drain(t *testing.T, s *Sender) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	s.Close(ctx)
}

// A queue row sends one event when it opens, none for the refusals that
// follow while it is open, and one when a refusal reopens it after a
// dismissal. Each is signed over the exact body with the trimmed secret and
// carries the row's fields, who asked, and the command that releases it.
func TestQueueRowSendsOneSignedEventPerOpenAndReopen(t *testing.T) {
	adb, s, rc := fixture(t, http.StatusNoContent, nil, Backoff)
	f := audit.QueueRefusal{PkgType: "npm", PkgName: "left-pad", PkgVersion: "1.3.0", Check: admit.QueueAge,
		Detail: "published 2h ago, under the 7d minimum", Identity: "ci-runner", ClientIP: "10.0.0.5"}
	for i := range 3 {
		if err := adb.RecordRefusal(t.Context(), f, t0.Add(time.Duration(i)*time.Second)); err != nil {
			t.Fatal(err)
		}
	}
	rows, err := adb.ListQueue(t.Context(), audit.QueueFilter{})
	if err != nil || len(rows) != 1 {
		t.Fatalf("queue = %+v, %v", rows, err)
	}
	id := rows[0].ID
	if _, err := admit.DismissQueued(t.Context(), adb, id, "alice", "not yet", t0.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	f.Identity, f.ClientIP = "laptop", "10.0.0.9"
	if err := adb.RecordRefusal(t.Context(), f, t0.Add(2*time.Minute)); err != nil {
		t.Fatal(err)
	}
	malware := audit.QueueRefusal{PkgType: "npm", PkgName: "evil-pkg", PkgVersion: "0.0.1", Check: admit.QueueMalware,
		Detail: "MAL-2026-1", Identity: "ci-runner", ClientIP: "10.0.0.5"}
	if err := adb.RecordRefusal(t.Context(), malware, t0.Add(3*time.Minute)); err != nil {
		t.Fatal(err)
	}
	drain(t, s)

	got := rc.deliveries()
	if len(got) != 3 {
		t.Fatalf("got %d deliveries, want 3 (open, reopen, malware open): %+v", len(got), got)
	}
	want := []Payload{
		{Event: audit.NoticeQueueOpen, QueueID: id, Type: "npm", Package: "left-pad", Version: "1.3.0", Check: "age",
			Detail: f.Detail, Identity: "ci-runner", Client: "10.0.0.5", At: "2026-10-01T12:00:00Z",
			Resolve: "bodega queue approve " + itoa(id) + " --reason <text>"},
		{Event: audit.NoticeQueueReopen, QueueID: id, Type: "npm", Package: "left-pad", Version: "1.3.0", Check: "age",
			Detail: f.Detail, Identity: "laptop", Client: "10.0.0.9", At: "2026-10-01T12:02:00Z",
			Resolve: "bodega queue approve " + itoa(id) + " --reason <text>"},
		{Event: audit.NoticeQueueOpen, QueueID: id + 1, Type: "npm", Package: "evil-pkg", Version: "0.0.1", Check: "malware",
			Detail: "MAL-2026-1", Identity: "ci-runner", Client: "10.0.0.5", At: "2026-10-01T12:03:00Z",
			Resolve: "bodega queue dismiss " + itoa(id+1) + " --reason <text>"},
	}
	ids := map[string]bool{}
	for i, d := range got {
		if d.payload != want[i] {
			t.Errorf("delivery %d = %+v\nwant %+v", i, d.payload, want[i])
		}
		mac := hmac.New(sha256.New, []byte(testSecret))
		mac.Write(d.body)
		if sig := d.header.Get(SignatureHeader); sig != "sha256="+hex.EncodeToString(mac.Sum(nil)) {
			t.Errorf("delivery %d signature %q does not match the body under the trimmed secret", i, sig)
		}
		if ev := d.header.Get(EventHeader); ev != want[i].Event {
			t.Errorf("delivery %d %s = %q, want %q", i, EventHeader, ev, want[i].Event)
		}
		if ct := d.header.Get("Content-Type"); ct != "application/json" {
			t.Errorf("delivery %d Content-Type = %q", i, ct)
		}
		ids[d.header.Get(DeliveryHeader)] = true
	}
	if len(ids) != 3 || ids[""] {
		t.Errorf("delivery ids %v, want three distinct ids", ids)
	}
}

// An override request sends override_request with the approve command, and
// the vote that reaches the quorum sends override_applied. With the events
// list naming only override_applied, the queue row and the request send
// nothing.
func TestOverrideEventsAndTheEventsList(t *testing.T) {
	for _, tc := range []struct {
		name   string
		events []string
		want   []string
	}{
		{"every event", nil, []string{audit.NoticeQueueOpen, audit.NoticeOverrideRequest, audit.NoticeOverrideApplied}},
		{"applied only", []string{audit.NoticeOverrideApplied}, []string{audit.NoticeOverrideApplied}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			adb, s, rc := fixture(t, http.StatusOK, tc.events, Backoff)
			if err := adb.RecordRefusal(t.Context(), audit.QueueRefusal{PkgType: "npm", PkgName: "left-pad",
				PkgVersion: "1.3.0", Check: admit.QueueOSV, Detail: "GHSA-test"}, t0); err != nil {
				t.Fatal(err)
			}
			req := admit.OverrideRequest{Type: "npm", Name: "left-pad", Version: "1.3.0", Check: audit.CheckOSV,
				Reason: "patched in the vendored build", Expires: "7d"}
			now := time.Now()
			o, err := admit.RequestOverride(t.Context(), adb, &config.Config{}, req, audit.LocalOverrideCaller("alice"), now)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := admit.VoteOverride(t.Context(), adb, o.ID, audit.LocalOverrideCaller("bob"), true, "", now); err != nil {
				t.Fatal(err)
			}
			drain(t, s)

			got := rc.deliveries()
			var events []string
			for _, d := range got {
				events = append(events, d.payload.Event)
			}
			if strings.Join(events, ",") != strings.Join(tc.want, ",") {
				t.Fatalf("events = %v, want %v", events, tc.want)
			}
			for _, d := range got {
				p := d.payload
				switch p.Event {
				case audit.NoticeOverrideRequest:
					if p.OverrideID != o.ID || p.Identity != "alice" || p.Resolve != "bodega override approve "+o.ID ||
						p.Detail != req.Reason || p.Check != audit.CheckOSV || p.QueueID != 0 {
						t.Errorf("request = %+v", p)
					}
				case audit.NoticeOverrideApplied:
					if p.OverrideID != o.ID || p.Identity != "bob" || p.Resolve != "" || p.Version != "1.3.0" {
						t.Errorf("applied = %+v", p)
					}
				}
			}
		})
	}
}

// A delivery the webhook answers with a 5xx, a 408 or a 429 is retried, then
// dropped after the last attempt with a notify audit event naming the event,
// the attempts and the webhook's answer; every attempt carries the same
// delivery id.
func TestFailedDeliveryIsRetriedThenDropped(t *testing.T) {
	for _, status := range []int{http.StatusServiceUnavailable, http.StatusRequestTimeout, http.StatusTooManyRequests} {
		t.Run(http.StatusText(status), func(t *testing.T) {
			adb, s, rc := fixture(t, status, nil, []time.Duration{time.Millisecond, time.Millisecond})
			if err := adb.RecordRefusal(t.Context(), audit.QueueRefusal{PkgType: "npm", PkgName: "left-pad",
				PkgVersion: "1.3.0", Check: admit.QueueAge}, t0); err != nil {
				t.Fatal(err)
			}
			drain(t, s)

			got := rc.deliveries()
			if len(got) != 3 {
				t.Fatalf("got %d attempts, want 3", len(got))
			}
			id := got[0].header.Get(DeliveryHeader)
			for _, d := range got {
				if d.header.Get(DeliveryHeader) != id {
					t.Errorf("retry delivery id %q, want %q", d.header.Get(DeliveryHeader), id)
				}
			}
			ds := dropped(t, adb)
			if len(ds) != 1 {
				t.Fatalf("notify events = %v, want one", ds)
			}
			d := ds[0]
			if d["package"] != "left-pad" || d["event"] != audit.NoticeQueueOpen || d["delivery"] != id ||
				d["attempts"] != float64(3) || !strings.Contains(d["reason"].(string), strconv.Itoa(status)) {
				t.Errorf("dropped event details %v", d)
			}
		})
	}
}

// One event the receiver cannot take holds up nothing behind it. A 4xx
// other than 408 and 429 is final: dropped after its one attempt. A 503 waits
// for its retry beside the queue while the next event goes out, and a stop
// during that wait drops only the waiting one.
func TestOneBadEventHoldsUpNothing(t *testing.T) {
	for _, tc := range []struct {
		status   int
		reason   string
		waitNext bool
	}{
		{http.StatusBadRequest, "400 Bad Request, which is not retried", false},
		{http.StatusServiceUnavailable, "the process stopped before a retry", true},
	} {
		t.Run(http.StatusText(tc.status), func(t *testing.T) {
			adb, s, rc := fixture(t, http.StatusNoContent, nil, []time.Duration{time.Hour})
			rc.statusFor = map[string]int{"bad-pkg": tc.status}
			for i, name := range []string{"bad-pkg", "next-pkg"} {
				if err := adb.RecordRefusal(t.Context(), audit.QueueRefusal{PkgType: "npm", PkgName: name,
					PkgVersion: "1.0.0", Check: admit.QueueAge}, t0.Add(time.Duration(i)*time.Second)); err != nil {
					t.Fatal(err)
				}
			}
			if tc.waitNext {
				// The stop comes while bad-pkg waits an hour for its retry,
				// after next-pkg has gone out without waiting for it.
				deadline := time.Now().Add(10 * time.Second)
				for len(rc.deliveries()) < 2 && time.Now().Before(deadline) {
					time.Sleep(10 * time.Millisecond)
				}
				ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
				s.Close(ctx)
				cancel()
			} else {
				drain(t, s)
			}

			var sent []string
			for _, d := range rc.deliveries() {
				sent = append(sent, d.payload.Package)
			}
			if strings.Join(sent, ",") != "bad-pkg,next-pkg" {
				t.Fatalf("deliveries = %v, want one attempt at bad-pkg then next-pkg", sent)
			}
			ds := dropped(t, adb)
			if len(ds) != 1 || ds[0]["package"] != "bad-pkg" || ds[0]["attempts"] != float64(1) ||
				!strings.Contains(ds[0]["reason"].(string), tc.reason) {
				t.Errorf("dropped = %v, want bad-pkg alone after 1 attempt, reason containing %q", ds, tc.reason)
			}
		})
	}
}

// A webhook URL often carries the receiver's credential in its path or
// query. A delivery that cannot connect logs and records the scheme and host
// and neither of them.
func TestUnreachableWebhookNamesTheHostOnly(t *testing.T) {
	adb := openStore(t)
	srv := httptest.NewServer(http.NotFoundHandler())
	base := srv.URL
	srv.Close()
	var log bytes.Buffer
	logger := slog.New(slog.NewTextHandler(&log, nil))
	s, err := start(&config.Notify{WebhookURL: base + "/services/T0/B0/PATHTOKEN?key=QUERYTOKEN", WebhookSecretFile: keyFile(t)},
		adb, logger, []time.Duration{time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	if err := adb.RecordRefusal(t.Context(), audit.QueueRefusal{PkgType: "npm", PkgName: "left-pad",
		PkgVersion: "1.3.0", Check: admit.QueueAge}, t0); err != nil {
		t.Fatal(err)
	}
	drain(t, s)

	ds := dropped(t, adb)
	if len(ds) != 1 {
		t.Fatalf("notify events = %v, want one", ds)
	}
	reason := ds[0]["reason"].(string)
	if !strings.Contains(reason, "POST to "+base+":") {
		t.Errorf("reason %q does not name %s", reason, base)
	}
	for _, secret := range []string{"PATHTOKEN", "QUERYTOKEN", "/services/"} {
		if strings.Contains(reason, secret) || strings.Contains(log.String(), secret) {
			t.Errorf("%q leaked: reason %q, log %q", secret, reason, log.String())
		}
	}
	if !strings.Contains(log.String(), "notify delivery failed, retrying") {
		t.Errorf("log %q has no retry warning, so it proves nothing", log.String())
	}
}

func itoa(n int64) string {
	b, _ := json.Marshal(n)
	return string(b)
}
