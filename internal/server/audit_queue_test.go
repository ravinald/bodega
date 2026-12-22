package server

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ravinald/bodega/internal/audit"
	"github.com/ravinald/bodega/internal/manifest"
)

// auditQueueFailAfter bounds how long a test waits for something the code
// under test should do promptly. It is a failure deadline, never a way to let
// something happen.
const auditQueueFailAfter = 30 * time.Second

const auditQueueZipBytes = 4096

var auditQueueZipPath = "/go/" + proxyAuditModule + "/@v/" + proxyAuditVersion + ".zip"

// floodAuditBudget replaces the 10-second audit write budget in a test that
// floods a writer and asserts no row is lost. Under the race detector on two
// cores one write of the flood has outlived 10 seconds, a loss production
// reports and the test does not mean to exercise (#537). A row lost without
// being reported still fails such a test; only a wait this long would pass.
const floodAuditBudget = 5 * time.Minute

// primedAuditServer is a proxying server whose cache already holds the
// fixture .zip, so the next GET of it is a hit.
func primedAuditServer(t *testing.T) *Server {
	t.Helper()
	return primedAuditServerBudget(t, auditWriteTimeout)
}

// primedAuditServerBudget is primedAuditServer whose audit queue waits budget
// for room and for a write. It is set before the priming GET starts the writer,
// which reads it.
func primedAuditServerBudget(t *testing.T, budget time.Duration) *Server {
	t.Helper()
	allowLoopbackUpstream(t)
	up := gomodUpstreamFixture(t, auditQueueZipBytes)
	s := newProxyAuditServer(t, up.URL, 0)
	s.auditQueue.wait, s.auditQueue.budget = budget, budget
	if code, body := getProxy(t, s, auditQueueZipPath); code != http.StatusOK {
		t.Fatalf("priming GET = %d (%s)", code, body)
	}
	return s
}

// eventsOf is every row of one event type, read after the queue has drained.
// It drains the queue itself rather than leaving it to Query, whose wait for
// queued rows gives up after pendingReadWait and then counts a batch still
// inside a flood's write budget as missing.
func eventsOf(t *testing.T, s *Server, ev audit.EventType, limit int) []audit.StoredEvent {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), floodAuditBudget)
	defer cancel()
	if err := s.auditQueue.flush(ctx); err != nil {
		t.Fatalf("drain the audit queue before reading %s: %v", ev, err)
	}
	rows, err := s.auditDB.Query(context.Background(), audit.Filter{EventType: ev, Limit: limit})
	if err != nil {
		t.Fatalf("query %s: %v", ev, err)
	}
	return rows
}

func countStatus(rows []audit.StoredEvent, status string) int {
	n := 0
	for _, r := range rows {
		if r.Status == status {
			n++
		}
	}
	return n
}

// rawEventCount counts rows of one type through a connection of its own, so
// nothing the server's handle does before a read can stand in for the drain
// under test.
func rawEventCount(t *testing.T, s *Server, ev audit.EventType) int {
	t.Helper()
	db, err := sql.Open("sqlite", s.cfg.AuditDB+"?_pragma=busy_timeout(5000)")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	var n int
	if err := db.QueryRow(`SELECT COUNT(*) FROM events WHERE event_type = ?`, string(ev)).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

// TestCacheHitAnswersWhileTheAuditWriterIsHeld is issue #326's failure: a 2 KB
// tarball answered in 25 s because the hit waited on the cache_hit and
// serve_fetch inserts behind whatever held the one write connection.
func TestCacheHitAnswersWhileTheAuditWriterIsHeld(t *testing.T) {
	s := primedAuditServer(t)

	tx, err := s.auditDB.BeginWrite(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	released := false
	release := func() {
		if !released {
			released = true
			_ = tx.Rollback()
		}
	}
	t.Cleanup(release)

	type answer struct {
		code int
		body []byte
	}
	got := make(chan answer, 1)
	go func() {
		req := httptest.NewRequest(http.MethodGet, auditQueueZipPath, nil)
		req.RemoteAddr = "127.0.0.1:33333"
		rec := httptest.NewRecorder()
		s.handler().ServeHTTP(rec, req)
		got <- answer{rec.Code, rec.Body.Bytes()}
	}()
	select {
	case a := <-got:
		if a.code != http.StatusOK || !bytes.Equal(a.body, bytes.Repeat([]byte("Z"), auditQueueZipBytes)) {
			t.Fatalf("hit with the writer held = %d, %d bytes; want 200 and the whole %d-byte body", a.code, len(a.body), auditQueueZipBytes)
		}
	case <-time.After(auditQueueFailAfter):
		t.Fatal("the cache hit did not answer while the audit write connection was held")
	}
	release()

	if hits := countStatus(eventsOf(t, s, audit.EventCache, 0), audit.CacheHit); hits != 1 {
		t.Errorf("cache_hit rows after release = %d, want 1", hits)
	}
	key := manifest.GomodFileKey(proxyAuditModule, proxyAuditVersion+".zip")
	var fetches int
	for _, r := range eventsOf(t, s, audit.EventServeFetch, 0) {
		if r.ObjectKey == key {
			fetches++
		}
	}
	if fetches != 2 {
		t.Errorf("serve_fetch rows for %s = %d, want 2 (the priming miss and the hit)", key, fetches)
	}
}

// TestCacheMissAnswersWhileTheAuditWriterIsHeld is issue #432: a cold npm
// packument took 2 s against 0.1 s from the registry, and twenty at once came
// back one commit apart, because each fill committed its cache origin on the
// one write connection before answering. The deadline is under
// auditWriteTimeout because a fill that waits on the connection answers once
// that budget runs out, origin unrecorded, and that is the stall.
func TestCacheMissAnswersWhileTheAuditWriterIsHeld(t *testing.T) {
	allowLoopbackUpstream(t)
	up := gomodUpstreamFixture(t, auditQueueZipBytes)
	s := newProxyAuditServer(t, up.URL, 0)
	listPath := "/go/" + proxyAuditModule + "/@v/list"
	key := manifest.GomodFileKey(proxyAuditModule, "list")

	tx, err := s.auditDB.BeginWrite(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	released := false
	release := func() {
		if !released {
			released = true
			_ = tx.Rollback()
		}
	}
	t.Cleanup(release)

	type answer struct {
		code int
		body string
	}
	got := make(chan answer, 2)
	get := func() {
		code, body := getProxy(t, s, listPath)
		got <- answer{code, body}
	}
	go get()
	select {
	case a := <-got:
		if a.code != http.StatusOK || a.body != proxyAuditVersion+"\n" {
			t.Fatalf("miss with the writer held = %d %q; want 200 and the upstream list", a.code, a.body)
		}
	case <-time.After(auditWriteTimeout / 2):
		t.Fatal("the cache miss did not answer while the audit write connection was held")
	}
	// A hit before the origin lands is credited from the fill still held.
	go get()
	select {
	case a := <-got:
		if a.code != http.StatusOK {
			t.Fatalf("hit with the origin still queued = %d %q", a.code, a.body)
		}
	case <-time.After(auditWriteTimeout / 2):
		t.Fatal("the cache hit did not answer while the audit write connection was held")
	}
	release()

	if err := s.auditQueue.flush(context.Background()); err != nil {
		t.Fatal(err)
	}
	id, _, err := identifyObject(context.Background(), s.typeStore(manifest.TypeGomod), key)
	if err != nil {
		t.Fatal(err)
	}
	if origin, err := s.auditDB.CacheOrigin(context.Background(), key, id); err != nil || origin != up.URL+"/"+proxyAuditModule+"/@v/list" {
		t.Errorf("cache origin after the queue drained = %q, %v; want the upstream list URL", origin, err)
	}
	var hitOrigins []string
	for _, r := range eventsOf(t, s, audit.EventCache, 0) {
		if r.Status == audit.CacheHit {
			hitOrigins = append(hitOrigins, r.Details)
		}
	}
	if len(hitOrigins) != 1 || !strings.Contains(hitOrigins[0], up.URL) {
		t.Errorf("cache_hit rows = %q, want one naming the upstream the queued origin records", hitOrigins)
	}
}

// TestConcurrentCacheHitsStoreEveryRow is B9's no-row-lost guarantee carried
// across the queue: the parallel install that queues hardest is the one whose
// trail must be complete.
func TestConcurrentCacheHitsStoreEveryRow(t *testing.T) {
	const n = 400
	s := primedAuditServerBudget(t, floodAuditBudget)
	h := s.handler()

	var wg sync.WaitGroup
	codes := make(chan int, n)
	for i := range n {
		wg.Add(1)
		go func() {
			defer wg.Done()
			req := httptest.NewRequest(http.MethodGet, auditQueueZipPath, nil)
			req.RemoteAddr = fmt.Sprintf("127.0.0.%d:33333", 1+i%200)
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, req)
			codes <- rec.Code
		}()
	}
	wg.Wait()
	close(codes)
	for c := range codes {
		if c != http.StatusOK {
			t.Fatalf("a concurrent hit answered %d", c)
		}
	}

	cache := eventsOf(t, s, audit.EventCache, 10*n)
	if hits := countStatus(cache, audit.CacheHit); hits != n {
		t.Errorf("cache_hit rows = %d, want %d", hits, n)
	}
	// One more for the priming miss.
	if fetches := len(eventsOf(t, s, audit.EventServeFetch, 10*n)); fetches != n+1 {
		t.Errorf("serve_fetch rows = %d, want %d", fetches, n+1)
	}
}

// TestShutdownDrainsTheAuditQueue: serve exits after Start returns without
// closing the audit database, so a row still queued then is a row nobody
// writes.
func TestShutdownDrainsTheAuditQueue(t *testing.T) {
	const n = 50
	allowLoopbackUpstream(t)
	s := newProxyAuditServer(t, "http://127.0.0.1:1", 0)
	s.SetQuiet(true)

	// The writer stops at its first batch until the test lets it go, so the
	// rows are still queued when the shutdown begins.
	gate := make(chan struct{})
	var once sync.Once
	open := func() { once.Do(func() { close(gate) }) }
	t.Cleanup(open)
	writerHeld := make(chan struct{}, 1)
	flushed := make(chan struct{}, 1)
	s.auditQueue.onWrite = func(int) {
		select {
		case writerHeld <- struct{}{}:
		default:
		}
		<-gate
	}
	s.auditQueue.onFlush = func() {
		select {
		case flushed <- struct{}{}:
		default:
		}
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- s.Start(ctx) }()

	req := httptest.NewRequest(http.MethodGet, "/go/x/@v/v1.0.0.zip", nil)
	for i := range n {
		s.auditQueue.record(req.Context(), audit.Event{
			EventType: audit.EventCache, Status: audit.CacheHit,
			PkgType: manifest.TypeGomod, PkgName: fmt.Sprintf("example.com/m%d", i),
		}, func(err error) { t.Errorf("row %d lost: %v", i, err) })
	}
	select {
	case <-writerHeld:
	case <-time.After(auditQueueFailAfter):
		t.Fatal("the writer never took a batch")
	}
	cancel()

	select {
	case <-flushed:
		open()
		select {
		case err := <-done:
			if err != nil {
				t.Fatalf("Start returned %v", err)
			}
		case <-time.After(auditQueueFailAfter):
			t.Fatal("server did not shut down")
		}
	case err := <-done:
		t.Errorf("Start returned (%v) without draining the audit queue", err)
	case <-time.After(auditQueueFailAfter):
		t.Fatal("server neither drained nor shut down")
	}

	if got := rawEventCount(t, s, audit.EventCache); got != n {
		t.Errorf("cache rows stored by the time Start returned = %d, want %d", got, n)
	}
}

// TestFullAuditQueueWaitsRatherThanDrops is where this queue parts from
// discovery's: discovery drops an observation on a full queue, and a cache or
// serve_fetch row has no second source.
func TestFullAuditQueueWaitsRatherThanDrops(t *testing.T) {
	s := newProxyAuditServer(t, "http://127.0.0.1:1", 0)
	q := newAuditQueue(s.auditDB, s.logger, 1)
	q.batch = 1
	gate := make(chan struct{})
	var once sync.Once
	open := func() { once.Do(func() { close(gate) }) }
	t.Cleanup(open)
	writerHeld := make(chan struct{}, 1)
	full := make(chan struct{}, 1)
	q.onWrite = func(int) {
		select {
		case writerHeld <- struct{}{}:
		default:
		}
		<-gate
	}
	q.onFull = func() { full <- struct{}{} }

	row := func(name string) audit.Event {
		return audit.Event{EventType: audit.EventCache, Status: audit.CacheHit, PkgType: manifest.TypeGomod, PkgName: name}
	}
	lost := func(err error) { t.Errorf("row lost: %v", err) }

	q.record(context.Background(), row("a"), lost)
	<-writerHeld // the writer holds a; the queue is empty
	q.record(context.Background(), row("b"), lost)

	returned := make(chan struct{})
	go func() {
		q.record(context.Background(), row("c"), lost)
		close(returned)
	}()
	select {
	case <-full:
	case <-returned:
		t.Fatal("an enqueue onto a full queue returned without waiting for room")
	case <-time.After(auditQueueFailAfter):
		t.Fatal("the third enqueue neither waited nor returned")
	}
	select {
	case <-returned:
		t.Fatal("the enqueue stopped waiting before the writer made room")
	default:
	}
	open()
	select {
	case <-returned:
	case <-time.After(auditQueueFailAfter):
		t.Fatal("the waiting enqueue never got room")
	}
	if err := q.flush(context.Background()); err != nil {
		t.Fatal(err)
	}
	names := map[string]bool{}
	for _, r := range eventsOf(t, s, audit.EventCache, 0) {
		names[r.PkgName] = true
	}
	for _, want := range []string{"a", "b", "c"} {
		if !names[want] {
			t.Errorf("row %q not stored; stored %v", want, names)
		}
	}
}

// TestFullAuditQueueLosesARowOnlyAtTheTimeoutAndSaysSo: a wedged database
// still costs a row once the wait budget runs out, and the log names it the
// way a failed synchronous write did. A client that hung up is not a timeout.
func TestFullAuditQueueLosesARowOnlyAtTheTimeoutAndSaysSo(t *testing.T) {
	var logs bytes.Buffer
	var mu sync.Mutex
	s := newProxyAuditServer(t, "http://127.0.0.1:1", 0)
	s.logger = slog.New(slog.NewTextHandler(lockedWriter{&mu, &logs}, nil))
	q := newAuditQueue(s.auditDB, s.logger, 1)
	q.batch = 1
	q.wait = time.Millisecond
	gate := make(chan struct{})
	writerHeld := make(chan struct{}, 1)
	q.onWrite = func(int) {
		select {
		case writerHeld <- struct{}{}:
		default:
		}
		<-gate
	}
	defer close(gate)
	s.auditQueue = q

	key := manifest.GomodFileKey(proxyAuditModule, proxyAuditVersion+".zip")
	req := httptest.NewRequest(http.MethodGet, auditQueueZipPath, nil)
	s.recordCacheEvent(req, audit.CacheHit, manifest.TypeGomod, "", "", "", key)
	<-writerHeld
	ctx, cancel := context.WithCancel(req.Context())
	cancel()
	// Canceled before it is queued, and it still takes the room left.
	s.recordCacheEvent(req.WithContext(ctx), audit.CacheHit, manifest.TypeGomod, "", "", "", key)
	if n := len(q.ch); n != 1 {
		t.Fatalf("queued rows after a hung-up client's enqueue = %d, want 1", n)
	}
	s.recordCacheEvent(req, audit.CacheHit, manifest.TypeGomod, "", "", "", key)

	mu.Lock()
	out := logs.String()
	mu.Unlock()
	if n := strings.Count(out, "audit write failed"); n != 1 {
		t.Errorf("rows reported lost = %d, want 1 (the one that timed out):\n%s", n, out)
	}
	for _, want := range []string{"level=ERROR", "audit write failed, proxy outcome not recorded", "event_type=cache", "status=cache_hit", "key=" + key, "context deadline exceeded"} {
		if !strings.Contains(out, want) {
			t.Errorf("log for the row lost to a full queue lacks %q:\n%s", want, out)
		}
	}
}

// TestQueuedRowKeepsThePrincipalItWasEnqueuedUnder: the principal lives on the
// request's context, which is gone by the time the writer runs.
func TestQueuedRowKeepsThePrincipalItWasEnqueuedUnder(t *testing.T) {
	s := primedAuditServer(t)
	p := audit.Principal{Subject: "repo:acme/app", Issuer: "https://issuer.example"}

	req := httptest.NewRequest(http.MethodGet, auditQueueZipPath, nil)
	req.RemoteAddr = "127.0.0.1:33333"
	req.Header.Set("User-Agent", "npm/10.8.2 node/v22")
	ctx, cancel := context.WithCancel(audit.WithPrincipal(req.Context(), p))
	rec := httptest.NewRecorder()
	s.handler().ServeHTTP(rec, req.WithContext(ctx))
	cancel()
	if rec.Code != http.StatusOK {
		t.Fatalf("hit = %d", rec.Code)
	}

	key := manifest.GomodFileKey(proxyAuditModule, proxyAuditVersion+".zip")
	var hit, fetch *audit.StoredEvent
	for _, r := range eventsOf(t, s, audit.EventCache, 0) {
		if r.Status == audit.CacheHit {
			hit = &r
		}
	}
	for _, r := range eventsOf(t, s, audit.EventServeFetch, 0) {
		if r.Actor == p.Subject {
			fetch = &r
		}
	}
	if hit == nil || fetch == nil {
		t.Fatalf("hit row %v, serve_fetch row under the principal %v; want both", hit, fetch)
	}
	for name, r := range map[string]*audit.StoredEvent{"cache_hit": hit, "serve_fetch": fetch} {
		if r.Actor != p.Subject || r.Identity != p.Issuer {
			t.Errorf("%s actor/identity = %q/%q, want %q/%q", name, r.Actor, r.Identity, p.Subject, p.Issuer)
		}
		if r.ClientIP != "127.0.0.1" || r.UserAgent != "npm/10.8.2 node/v22" {
			t.Errorf("%s client_ip/user_agent = %q/%q", name, r.ClientIP, r.UserAgent)
		}
		if r.PkgType != manifest.TypeGomod || r.PkgName != proxyAuditModule || r.PkgVersion != proxyAuditVersion {
			t.Errorf("%s names %s/%s/%s", name, r.PkgType, r.PkgName, r.PkgVersion)
		}
	}
	if !strings.Contains(hit.Details, key) {
		t.Errorf("cache_hit details = %q, want the key", hit.Details)
	}
	if fetch.ObjectKey != key || fetch.Status != "success" {
		t.Errorf("serve_fetch object_key/status = %q/%q, want %q/success", fetch.ObjectKey, fetch.Status, key)
	}
}

// TestSlowAuditBatchIsLogged names the cause of the next stall: a batch that
// sat behind another writer says how big it was, how long it took and how
// much was queued behind it. The threshold is lowered so any batch is slow; a
// queue at the shipped threshold says nothing about a batch that commits at
// once.
func TestSlowAuditBatchIsLogged(t *testing.T) {
	s := newProxyAuditServer(t, "http://127.0.0.1:1", 0)
	lost := func(err error) { t.Errorf("row lost: %v", err) }
	ev := audit.Event{EventType: audit.EventCache, Status: audit.CacheHit, PkgType: manifest.TypeGomod, PkgName: "m"}

	for _, tc := range []struct {
		name string
		slow time.Duration
		want bool
	}{
		{"past the threshold", 0, true},
		{"shipped threshold", auditSlowBatch, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var logs bytes.Buffer
			var mu sync.Mutex
			q := newAuditQueue(s.auditDB, slog.New(slog.NewTextHandler(lockedWriter{&mu, &logs}, nil)), 16)
			q.slow = tc.slow
			for range 3 {
				q.record(context.Background(), ev, lost)
			}
			if err := q.flush(context.Background()); err != nil {
				t.Fatal(err)
			}
			mu.Lock()
			out := logs.String()
			mu.Unlock()
			if !tc.want {
				if strings.Contains(out, "audit batch write slow") {
					t.Errorf("a batch under the threshold was logged:\n%s", out)
				}
				return
			}
			for _, want := range []string{"level=WARN", auditSlowBatchMsg, "batch=", "duration=", "queue_depth="} {
				if !strings.Contains(out, want) {
					t.Errorf("slow-batch log lacks %q:\n%s", want, out)
				}
			}
		})
	}
}

// TestRecordBatchWritesInOneTransaction: a batch past the per-statement row
// cap still lands whole, and a refused one lands nothing.
func TestRecordBatchWritesInOneTransaction(t *testing.T) {
	s := newProxyAuditServer(t, "http://127.0.0.1:1", 0)
	evs := make([]audit.Event, 700)
	for i := range evs {
		evs[i] = audit.Event{EventType: audit.EventCache, Status: audit.CacheHit, PkgName: fmt.Sprintf("m%d", i)}
	}
	if _, err := s.auditDB.RecordBatch(context.Background(), evs); err != nil {
		t.Fatal(err)
	}
	if got := rawEventCount(t, s, audit.EventCache); got != len(evs) {
		t.Fatalf("stored %d of %d", got, len(evs))
	}

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := s.auditDB.RecordBatch(ctx, evs); !errors.Is(err, context.Canceled) {
		t.Fatalf("batch on a canceled context = %v, want context.Canceled", err)
	}
	if got := rawEventCount(t, s, audit.EventCache); got != len(evs) {
		t.Errorf("a refused batch changed the count to %d", got)
	}
}

// TestUsageDescribesTheAuditWritePath: an operator reading the audit section
// has to learn that these rows are written after the response, what a crash
// costs, and which line a stall logs.
func TestUsageDescribesTheAuditWritePath(t *testing.T) {
	b, err := os.ReadFile("../../docs/usage.md")
	if err != nil {
		t.Fatal(err)
	}
	doc := string(b)
	start := strings.Index(doc, "\n### Write path\n")
	if start < 0 {
		t.Fatal("docs/usage.md has no Write path section under the audit trail")
	}
	section := doc[start+1:]
	if end := strings.Index(section[1:], "\n### "); end >= 0 {
		section = section[:end+1]
	}
	for _, want := range []string{
		"`cache_hit`, `cache_miss` and `serve_fetch` rows are written asynchronously, in batches.",
		"A crash loses the rows still queued.",
		"`" + auditSlowBatchMsg + "`",
		"`batch`", "`duration`", "`queue_depth`",
	} {
		if !strings.Contains(section, want) {
			t.Errorf("the Write path section lacks %q", want)
		}
	}
}

type lockedWriter struct {
	mu *sync.Mutex
	w  io.Writer
}

func (l lockedWriter) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.w.Write(p)
}

func TestReviewB203BusyWriterUsesTheAuditTimeout(t *testing.T) {
	s := newProxyAuditServer(t, "http://127.0.0.1:1", 0)
	outside, err := sql.Open("sqlite", s.cfg.AuditDB)
	if err != nil {
		t.Fatal(err)
	}
	defer outside.Close()
	tx, err := outside.BeginTx(context.Background(), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback() }()
	if _, err := tx.Exec("UPDATE events SET status = status"); err != nil {
		t.Fatal(err)
	}

	lost := make(chan error, 1)
	began := time.Now()
	s.auditQueue.record(context.Background(), audit.Event{
		EventType: audit.EventCache, Status: audit.CacheHit, PkgName: "held",
	}, func(err error) { lost <- err })
	select {
	case err := <-lost:
		if !errors.Is(err, context.DeadlineExceeded) || time.Since(began) < auditWriteTimeout {
			t.Errorf("row lost after %s without exhausting auditWriteTimeout (%s): %v", time.Since(began).Round(time.Millisecond), auditWriteTimeout, err)
		}
	case <-time.After(auditQueueFailAfter):
		t.Fatal("the held writer never reached its bounded failure")
	}
	_ = tx.Rollback()
	if err := s.auditQueue.flush(context.Background()); err != nil {
		t.Fatal(err)
	}
}

func TestReviewB203ClosePreservesRowsWhenDrainFails(t *testing.T) {
	s := newProxyAuditServer(t, "http://127.0.0.1:1", 0)
	q := s.auditQueue
	gate := make(chan struct{})
	started := make(chan struct{})
	var once sync.Once
	release := func() { once.Do(func() { close(gate) }) }
	defer release()
	q.onWrite = func(int) { close(started); <-gate }
	lost := make(chan error, 1)
	q.record(context.Background(), audit.Event{
		EventType: audit.EventCache, Status: audit.CacheHit, PkgName: "pending-at-close",
	}, func(err error) { lost <- err })
	<-started

	// Inject the same failure as Close's drain deadline, without a 15 s wait.
	s.auditDB.SetPending(func(context.Context) error { return context.DeadlineExceeded })
	if err := s.auditDB.Close(); err == nil {
		t.Error("Close returned nil despite a failed drain and an accepted row still pending")
	}
	s.auditDB.SetPending(q.flush)
	release()
	if err := q.flush(context.Background()); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-lost:
		t.Errorf("accepted row lost after Close: %v", err)
	default:
	}
	if n := rawEventCount(t, s, audit.EventCache); n != 1 {
		t.Errorf("stored rows after releasing the writer = %d, want 1", n)
	}
}

// TestDrainWritesABacklogOfManyBatches holds the writer until a backlog of
// several batches is queued, then drains it through each shutdown path: the
// server's own drain and audit.DB's Close. Neither may stop early or put a
// total deadline on the drain, since a backlog takes as long as its batches.
func TestDrainWritesABacklogOfManyBatches(t *testing.T) {
	for _, path := range []string{"server", "close"} {
		t.Run(path, func(t *testing.T) {
			const n, batch = 40, 4
			s := newProxyAuditServer(t, "http://127.0.0.1:1", 0)
			q := s.auditQueue
			q.batch = batch
			gate := make(chan struct{})
			var once sync.Once
			release := func() { once.Do(func() { close(gate) }) }
			t.Cleanup(release)
			started := make(chan struct{}, 1)
			var mu sync.Mutex
			batches := 0
			q.onWrite = func(int) {
				mu.Lock()
				batches++
				mu.Unlock()
				select {
				case started <- struct{}{}:
				default:
				}
				<-gate
			}
			for i := range n {
				q.record(context.Background(), audit.Event{
					EventType: audit.EventCache, Status: audit.CacheHit,
					PkgName: fmt.Sprintf("backlog-%d", i),
				}, func(err error) { t.Errorf("row %d lost: %v", i, err) })
			}
			<-started
			s.auditDB.SetPending(func(ctx context.Context) error {
				if _, ok := ctx.Deadline(); ok {
					t.Error("Close drained under a total deadline")
				}
				return q.flush(ctx)
			})
			release()
			switch path {
			case "server":
				s.drainAuditQueue()
			case "close":
				if err := s.auditDB.Close(); err != nil {
					t.Fatalf("Close: %v", err)
				}
			}
			mu.Lock()
			got := batches
			mu.Unlock()
			if got < n/batch {
				t.Errorf("backlog written in %d batches, want at least %d", got, n/batch)
			}
			if path == "close" {
				// Close released the handles, so count through a fresh one.
				s.auditDB.SetPending(nil)
			}
			if c := rawEventCount(t, s, audit.EventCache); c != n {
				t.Errorf("stored rows after the drain = %d, want %d", c, n)
			}
		})
	}
}

// TestRefusedBatchResendsAndReportsOnlyUnacknowledgedRows: a row-by-row sink
// that stored a and then refuses b for the whole budget has a in the trail, so
// no retry may resend it and the failure fan-out must not call it lost.
func TestRefusedBatchResendsAndReportsOnlyUnacknowledgedRows(t *testing.T) {
	s := newProxyAuditServer(t, "http://127.0.0.1:1", 0)
	q := newAuditQueue(s.auditDB, s.logger, 16)
	q.batch = 3
	q.budget = 50 * time.Millisecond
	refused := errors.New("injected persistent refusal")
	var sent [][]string
	q.recordBatch = func(_ context.Context, evs []audit.Event) (int, error) {
		names := make([]string, len(evs))
		for i, ev := range evs {
			names[i] = ev.PkgName
		}
		sent = append(sent, names)
		if evs[0].PkgName == "a" {
			return 1, refused
		}
		return 0, refused
	}
	gate := make(chan struct{})
	var hold sync.Once
	started := make(chan struct{})
	q.onWrite = func(int) { hold.Do(func() { close(started); <-gate }) }

	var mu sync.Mutex
	var lost []string
	fail := func(name string) func(error) {
		return func(err error) {
			if !errors.Is(err, refused) || !errors.Is(err, context.DeadlineExceeded) {
				t.Errorf("row %s lost with %v, want the refusal and the spent budget", name, err)
			}
			mu.Lock()
			lost = append(lost, name)
			mu.Unlock()
		}
	}
	q.record(context.Background(), audit.Event{EventType: audit.EventCache, PkgName: "warmup"}, fail("warmup"))
	<-started
	for _, name := range []string{"a", "b", "c"} {
		q.record(context.Background(), audit.Event{EventType: audit.EventCache, Status: audit.CacheHit, PkgName: name}, fail(name))
	}
	close(gate)
	if err := q.flush(context.Background()); err != nil {
		t.Fatal(err)
	}

	mu.Lock()
	defer mu.Unlock()
	slices.Sort(lost)
	if !slices.Equal(lost, []string{"b", "c", "warmup"}) {
		t.Errorf("rows reported lost = %v, want [b c warmup]: a was acknowledged", lost)
	}
	var abatch int
	for _, names := range sent {
		if slices.Contains(names, "a") {
			abatch++
		}
	}
	if abatch != 1 {
		t.Errorf("a was sent %d times, want 1: %v", abatch, sent)
	}
	if len(sent) < 3 {
		t.Errorf("batch was not retried past a's acknowledgement: %v", sent)
	}
}

func TestFloodAuditReadWaitsForSlowWriter(t *testing.T) {
	s := primedAuditServerBudget(t, floodAuditBudget)
	if err := s.auditQueue.flush(context.Background()); err != nil {
		t.Fatal(err)
	}
	tx, err := s.auditDB.BeginWrite(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = tx.Rollback() })

	released := make(chan struct{})
	go func() {
		defer close(released)
		time.Sleep(12 * time.Second)
		_ = tx.Rollback()
	}()
	t.Cleanup(func() { <-released })

	if code, body := getProxy(t, s, auditQueueZipPath); code != http.StatusOK {
		t.Fatalf("cache hit = %d (%s)", code, body)
	}
	if hits := countStatus(eventsOf(t, s, audit.EventCache, 0), audit.CacheHit); hits != 1 {
		t.Errorf("cache_hit rows = %d, want 1; the write is still inside floodAuditBudget", hits)
	}
	<-released
	if err := s.auditQueue.flush(context.Background()); err != nil {
		t.Fatal(err)
	}
	if hits := countStatus(eventsOf(t, s, audit.EventCache, 0), audit.CacheHit); hits != 1 {
		t.Errorf("cache_hit rows after the writer finishes = %d, want 1", hits)
	}
}
