// Package notify sends the notify block's webhook: one signed JSON POST per
// queue row that opens or reopens and per override requested or applied.
//
// Deliveries wait in a bounded in-memory queue drained by one goroutine, so
// the request path only enqueues. An event waiting for its next attempt
// waits beside the queue, never in front of it, so one event the receiver
// refuses does not hold up the events behind it. Nothing is persisted: the queue table and
// the overrides table are the record, and an event that is never delivered
// (the queue was full, every attempt failed, or the process stopped first)
// leaves a notify audit event with status dropped.
package notify

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"sync"
	"time"

	"github.com/ravinald/bodega/internal/admit"
	"github.com/ravinald/bodega/internal/audit"
	"github.com/ravinald/bodega/internal/config"
)

// The headers every delivery carries. The signature has the form
// revet_webhook_secret checks on the inbound re-vet webhook.
const (
	SignatureHeader = "X-Bodega-Signature"
	EventHeader     = "X-Bodega-Event"
	DeliveryHeader  = "X-Bodega-Delivery"
)

// QueueSize is how many events wait for delivery before a new one is
// dropped.
const QueueSize = 256

// attemptTimeout bounds one POST, connect to response headers.
const attemptTimeout = 10 * time.Second

// Backoff is the wait before each retry, so a delivery makes up to
// len(Backoff)+1 attempts.
var Backoff = []time.Duration{10 * time.Second, 40 * time.Second, 160 * time.Second, 10 * time.Minute}

// Payload is the body of one delivery. Resolve is the command that releases
// what the event names, empty when nothing does: a queue row no approval can
// release is closed with the dismiss command, and an applied override has
// nothing left to release. Identity and Client leave the server with it.
type Payload struct {
	Event      string `json:"event"`
	QueueID    int64  `json:"queue_id,omitempty"`
	OverrideID string `json:"override_id,omitempty"`
	Type       string `json:"type"`
	Package    string `json:"package"`
	Version    string `json:"version"`
	Check      string `json:"check"`
	Detail     string `json:"detail"`
	Identity   string `json:"identity"`
	Client     string `json:"client"`
	At         string `json:"at"`
	Resolve    string `json:"resolve"`
}

// Sender delivers one process's notices.
type Sender struct {
	url     string
	host    string // scheme and host of url, the most a message names
	secret  []byte
	events  map[string]bool
	client  *http.Client
	adb     *audit.DB
	logger  *slog.Logger
	backoff []time.Duration

	mu     sync.Mutex
	closed bool
	ch     chan audit.Notice
	stop   context.Context
	cancel context.CancelFunc
	done   chan struct{}
}

// Start reads the secret, registers the sender on adb and starts draining.
// Close stops it.
func Start(cfg *config.Notify, adb *audit.DB, logger *slog.Logger) (*Sender, error) {
	return start(cfg, adb, logger, Backoff)
}

func start(cfg *config.Notify, adb *audit.DB, logger *slog.Logger, backoff []time.Duration) (*Sender, error) {
	raw, err := os.ReadFile(cfg.WebhookSecretFile)
	if err != nil {
		return nil, fmt.Errorf("read notify.webhook_secret_file: %w", err)
	}
	secret := bytes.TrimSpace(raw)
	if len(secret) == 0 {
		return nil, fmt.Errorf("notify.webhook_secret_file %s is empty; it holds the HMAC key every delivery is signed with", cfg.WebhookSecretFile)
	}
	if logger == nil {
		logger = slog.New(slog.NewTextHandler(io.Discard, nil))
	}
	u, err := url.Parse(cfg.WebhookURL)
	if err != nil {
		return nil, errors.New("notify.webhook_url does not parse")
	}
	s := &Sender{
		url: cfg.WebhookURL, host: u.Scheme + "://" + u.Host, secret: secret, events: map[string]bool{}, adb: adb, logger: logger, backoff: backoff,
		// A redirect would resend the signed body somewhere it was not
		// addressed, so a 3xx is a failed attempt.
		client: &http.Client{Timeout: attemptTimeout, CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		}},
		ch:   make(chan audit.Notice, QueueSize),
		done: make(chan struct{}),
	}
	for _, ev := range cfg.NotifyEvents() {
		s.events[ev] = true
	}
	s.stop, s.cancel = context.WithCancel(context.Background())
	adb.SetNotify(s.Send)
	go s.run()
	return s, nil
}

// Send queues n when its event is one the block sends. It never blocks: a
// full queue drops n.
func (s *Sender) Send(n audit.Notice) {
	if !s.events[n.Event] {
		return
	}
	s.mu.Lock()
	queued, reason := false, "the process is stopping"
	if !s.closed {
		select {
		case s.ch <- n:
			queued = true
		default:
			reason = fmt.Sprintf("the delivery queue is full (%d events)", QueueSize)
		}
	}
	s.mu.Unlock()
	if !queued {
		s.drop(n, "", 0, reason)
	}
}

// Close stops taking events and delivers what is queued until ctx ends,
// then drops the rest. Safe on a nil Sender.
func (s *Sender) Close(ctx context.Context) {
	if s == nil {
		return
	}
	s.mu.Lock()
	if !s.closed {
		s.closed = true
		close(s.ch)
	}
	s.mu.Unlock()
	select {
	case <-s.done:
	case <-ctx.Done():
		s.cancel()
		<-s.done
	}
	s.cancel()
}

// retry is an event that failed an attempt and waits for its next one.
type retry struct {
	n        audit.Notice
	id       string
	body     []byte
	attempts int
	last     string
	due      time.Time
}

// run delivers each queued event once as it arrives and each waiting retry
// when it falls due. Attempts are one at a time, but no event waits behind
// another's backoff.
func (s *Sender) run() {
	defer close(s.done)
	ch := s.ch
	var waiting []*retry
	for ch != nil || len(waiting) > 0 {
		var wake <-chan time.Time
		var t *time.Timer
		if len(waiting) > 0 {
			next := waiting[0].due
			for _, r := range waiting[1:] {
				if r.due.Before(next) {
					next = r.due
				}
			}
			t = time.NewTimer(time.Until(next))
			wake = t.C
		}
		select {
		case n, ok := <-ch:
			if !ok {
				ch = nil
				break
			}
			if r := s.prepare(n); r != nil {
				waiting = s.attempt(r, waiting)
			}
		case <-wake:
			now := time.Now()
			var due, later []*retry
			for _, r := range waiting {
				if r.due.After(now) {
					later = append(later, r)
				} else {
					due = append(due, r)
				}
			}
			waiting = later
			for _, r := range due {
				waiting = s.attempt(r, waiting)
			}
		case <-s.stop.Done():
			for _, r := range waiting {
				s.drop(r.n, r.id, r.attempts, "the process stopped before a retry: "+r.last)
			}
			waiting = nil
			if ch != nil {
				// Close closed ch before it cancelled stop, so this ends.
				for n := range ch {
					s.drop(n, "", 0, "the process stopped before it was delivered")
				}
				ch = nil
			}
		}
		if t != nil {
			t.Stop()
		}
	}
}

// prepare gives n its delivery id and body, or drops it when the body
// cannot be built.
func (s *Sender) prepare(n audit.Notice) *retry {
	var b [16]byte
	_, _ = rand.Read(b[:])
	r := &retry{n: n, id: hex.EncodeToString(b[:])}
	body, err := json.Marshal(payloadFor(n))
	if err != nil {
		s.drop(n, r.id, 0, err.Error())
		return nil
	}
	r.body = body
	return r
}

// attempt posts r once and returns waiting with r added when it is to be
// retried. A refusal the receiver will repeat, a last attempt, or a full
// retry list drops it.
func (s *Sender) attempt(r *retry, waiting []*retry) []*retry {
	if s.stop.Err() != nil {
		s.drop(r.n, r.id, r.attempts, "the process stopped before it was delivered")
		return waiting
	}
	r.attempts++
	err := s.post(r.n.Event, r.id, r.body)
	var final *rejected
	switch {
	case err == nil:
		return waiting
	case errors.As(err, &final), r.attempts > len(s.backoff):
		s.drop(r.n, r.id, r.attempts, err.Error())
		return waiting
	case len(waiting) >= QueueSize:
		s.drop(r.n, r.id, r.attempts, fmt.Sprintf("%v, and %d events already wait for a retry", err, QueueSize))
		return waiting
	}
	s.logger.Warn("notify delivery failed, retrying", "event", r.n.Event, "delivery", r.id, "attempt", r.attempts, "error", err)
	r.last, r.due = err.Error(), time.Now().Add(s.backoff[r.attempts-1])
	return append(waiting, r)
}

// rejected is a 4xx answer other than 408 and 429: the receiver refused the
// delivery itself, and would refuse it again.
type rejected struct{ status string }

func (e *rejected) Error() string {
	return "the webhook answered " + e.status + ", which is not retried"
}

// post sends one attempt. Its errors name the webhook's scheme and host and
// never the rest of the URL, whose path or query often carries the
// receiver's credential.
func (s *Sender) post(event, id string, body []byte) error {
	req, err := http.NewRequestWithContext(s.stop, http.MethodPost, s.url, bytes.NewReader(body))
	if err != nil {
		return errors.New("could not build the request to " + s.host)
	}
	mac := hmac.New(sha256.New, s.secret)
	mac.Write(body)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set(SignatureHeader, "sha256="+hex.EncodeToString(mac.Sum(nil)))
	req.Header.Set(EventHeader, event)
	req.Header.Set(DeliveryHeader, id)
	resp, err := s.client.Do(req)
	if err != nil {
		var ue *url.Error
		if errors.As(err, &ue) {
			err = ue.Err
		}
		return fmt.Errorf("POST to %s: %w", s.host, err)
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))
	_ = resp.Body.Close()
	switch c := resp.StatusCode; {
	case c >= 200 && c <= 299:
		return nil
	case c >= 400 && c <= 499 && c != http.StatusRequestTimeout && c != http.StatusTooManyRequests:
		return &rejected{status: resp.Status}
	}
	return errors.New("the webhook answered " + resp.Status)
}

// drop writes the notify audit event for an event that was not delivered.
func (s *Sender) drop(n audit.Notice, id string, attempts int, reason string) {
	s.logger.Warn("notify event dropped", "event", n.Event, "delivery", id, "attempts", attempts, "reason", reason)
	details, _ := json.Marshal(map[string]any{"event": n.Event, "delivery": id, "queue_id": n.QueueID,
		"override_id": n.Override, "attempts": attempts, "reason": reason})
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_ = s.adb.Record(ctx, audit.Event{EventType: audit.EventNotify, PkgType: n.PkgType, PkgName: n.PkgName,
		PkgVersion: n.PkgVersion, Actor: "notify", Status: "dropped", Details: string(details)})
}

func payloadFor(n audit.Notice) Payload {
	return Payload{
		Event: n.Event, QueueID: n.QueueID, OverrideID: n.Override,
		Type: n.PkgType, Package: n.PkgName, Version: n.PkgVersion, Check: n.Check, Detail: n.Detail,
		Identity: n.Identity, Client: n.ClientIP, At: n.At.UTC().Format(time.RFC3339), Resolve: resolve(n),
	}
}

func resolve(n audit.Notice) string {
	switch n.Event {
	case audit.NoticeQueueOpen, audit.NoticeQueueReopen:
		if n.Unwaivable != "" || n.Check == admit.QueueMalware {
			return fmt.Sprintf("bodega queue dismiss %d --reason <text>", n.QueueID)
		}
		return fmt.Sprintf("bodega queue approve %d --reason <text>", n.QueueID)
	case audit.NoticeOverrideRequest:
		return "bodega override approve " + n.Override
	}
	return ""
}
