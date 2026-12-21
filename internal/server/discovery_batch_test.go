package server

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ravinald/bodega/internal/audit"
)

// batchSink stands in for the audit store so the recorder's loss accounting
// can be driven by a store that refuses, or accepts part of, a batch. No real
// sink does either on demand, and the counters B9 R4 kept apart are only
// checkable against a store that misbehaves.
type batchSink struct {
	mu      sync.Mutex
	batches [][]audit.DiscoveryRow
	reply   func(n int) (int, error)
}

func (s *batchSink) RecordDiscovery(_ context.Context, rows ...audit.DiscoveryRow) (int, error) {
	s.mu.Lock()
	s.batches = append(s.batches, append([]audit.DiscoveryRow(nil), rows...))
	s.mu.Unlock()
	if s.reply != nil {
		return s.reply(len(rows))
	}
	return len(rows), nil
}

// sizes returns the batch sizes the sink was handed, and their total.
func (s *batchSink) sizes() ([]int, int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []int
	total := 0
	for _, b := range s.batches {
		out = append(out, len(b))
		total += len(b)
	}
	return out, total
}

// runRecorder starts a recorder over sink and returns it with a stop function
// that cancels the worker and waits for it to return.
func runRecorder(t *testing.T, sink discoverySink, logger *slog.Logger) (*DiscoveryRecorder, func()) {
	t.Helper()
	rec := &DiscoveryRecorder{db: sink, logger: logger, ch: make(chan audit.DiscoveryRow, discoveryQueueSize), wait: auditWriteTimeout}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { rec.Start(ctx); close(done) }()
	return rec, func() {
		cancel()
		select {
		case <-done:
		case <-time.After(10 * time.Second):
			t.Fatal("recorder worker did not return after its context was cancelled")
		}
	}
}

func discoveryRow(i int) audit.DiscoveryRow {
	return audit.DiscoveryRow{
		RegistryType: "apt",
		Host:         "archive.ubuntu.com",
		PatternHint:  "archive.ubuntu.com",
		PkgName:      fmt.Sprintf("pkg-%d", i),
		PkgVersion:   "2.10-3",
		Decision:     audit.DecisionAllowed,
		LastClient:   "10.0.0.9",
	}
}

func discardLogger() *slog.Logger {
	return slog.New(slog.NewTextHandler(&bytes.Buffer{}, nil))
}

// The drain hands the sink batches, not rows. A serial drain passes this test's
// row count and fails its batch-size assertion, which is the whole difference
// E4 is about.
func TestDiscoveryDrainWritesInBatches(t *testing.T) {
	const rows = 300
	sink := &batchSink{}
	rec, stop := runRecorder(t, sink, discardLogger())
	for i := range rows {
		rec.Record(discoveryRow(i))
	}
	stop()

	sizes, total := sink.sizes()
	if total != rows {
		t.Errorf("sink received %d observations, want %d", total, rows)
	}
	if dropped := rec.dropped.Load(); dropped != 0 {
		t.Errorf("dropped = %d with a queue %d deep and %d rows offered", dropped, discoveryQueueSize, rows)
	}
	biggest := 0
	for _, n := range sizes {
		if n > discoveryBatchSize {
			t.Errorf("batch of %d exceeds discoveryBatchSize %d", n, discoveryBatchSize)
		}
		biggest = max(biggest, n)
	}
	if biggest < 2 {
		t.Errorf("largest batch was %d row(s) in %d writes: the drain is still serial", biggest, len(sizes))
	}
}

// R2: whatever the worker is holding when ctx is done reaches the sink before
// Start returns. The rows go in under the batch size and the context is
// cancelled inside the flush interval, so nothing but the shutdown path can
// have written them.
func TestDiscoveryShutdownFlushesThePartialBatch(t *testing.T) {
	const rows = 5
	sink := &batchSink{}
	rec, stop := runRecorder(t, sink, discardLogger())
	for i := range rows {
		rec.Record(discoveryRow(i))
	}
	stop()

	if _, total := sink.sizes(); total != rows {
		t.Errorf("sink received %d observations after shutdown, want %d", total, rows)
	}
}

// A batch the store refuses on the shutdown flush is logged by that flush,
// before Start returns, with no periodic summary left to carry it.
func TestDiscoveryShutdownLogsTheFinalFlushLoss(t *testing.T) {
	const rows = 3
	var log bytes.Buffer
	sink := &batchSink{reply: func(int) (int, error) { return 0, errors.New("audit sink is not accepting rows") }}
	rec, stop := runRecorder(t, sink, slog.New(slog.NewTextHandler(&log, nil)))
	for i := range rows {
		rec.Record(discoveryRow(i))
	}
	stop()

	if failed := rec.failed.Load(); failed != rows {
		t.Errorf("failed = %d after shutdown, want %d", failed, rows)
	}
	got := log.String()
	if !strings.Contains(got, "discovery batch write failed") || !strings.Contains(got, "lost=3") {
		t.Errorf("shutdown flush did not log the 3 rejected rows:\n%s", got)
	}
}

// R3: a batch the store refuses is len(batch) failures and no drops. Driven
// through flush directly rather than through the worker, so the whole batch is
// one write and the arithmetic is not at the mercy of where the flush interval
// happened to fall.
func TestDiscoveryRefusedBatchCountsFailedNotDropped(t *testing.T) {
	const rows = 10
	var log bytes.Buffer
	sink := &batchSink{reply: func(int) (int, error) { return 0, errors.New("audit sink is not accepting rows") }}
	rec := &DiscoveryRecorder{db: sink, logger: slog.New(slog.NewTextHandler(&log, nil)), ch: make(chan audit.DiscoveryRow, discoveryQueueSize)}

	batch := make([]audit.DiscoveryRow, 0, rows)
	for i := range rows {
		batch = append(batch, discoveryRow(i))
	}
	if left := rec.flush(context.Background(), batch); len(left) != 0 {
		t.Errorf("flush returned %d rows still buffered, want an emptied batch", len(left))
	}

	if failed := rec.failed.Load(); failed != rows {
		t.Errorf("failed = %d after a refused batch of %d, want %d", failed, rows, rows)
	}
	if dropped := rec.dropped.Load(); dropped != 0 {
		t.Errorf("dropped = %d after a refused batch: a store saying no is not backpressure", dropped)
	}
	if got := log.String(); !strings.Contains(got, "lost=10") {
		t.Errorf("batch failure log does not say how many rows it lost:\n%s", got)
	}
}

// R3, the other half: a batch that lands in part costs the counters only the
// part that did not land, and the log names both numbers.
func TestDiscoveryPartialBatchCountsOnlyTheLostRows(t *testing.T) {
	const rows, landed = 10, 4
	var log bytes.Buffer
	sink := &batchSink{reply: func(int) (int, error) { return landed, errors.New("connection reset mid-batch") }}
	rec := &DiscoveryRecorder{db: sink, logger: slog.New(slog.NewTextHandler(&log, nil)), ch: make(chan audit.DiscoveryRow, discoveryQueueSize)}

	batch := make([]audit.DiscoveryRow, 0, rows)
	for i := range rows {
		batch = append(batch, discoveryRow(i))
	}
	rec.flush(context.Background(), batch)

	if failed := rec.failed.Load(); failed != rows-landed {
		t.Errorf("failed = %d after %d of %d rows landed, want %d", failed, landed, rows, rows-landed)
	}
	got := log.String()
	for _, want := range []string{"applied=4", "lost=6"} {
		if !strings.Contains(got, want) {
			t.Errorf("batch failure log does not carry %q:\n%s", want, got)
		}
	}
}

// heldSink stores every batch it is handed, but holds the first write until
// release is closed: the recorder's writer stalled behind the audit database's
// write lock, as it is while the audit queue and the denial path hold it.
type heldSink struct {
	batchSink
	entered     chan struct{}
	enteredOnce sync.Once
	release     chan struct{}
}

func newHeldSink() *heldSink {
	return &heldSink{entered: make(chan struct{}), release: make(chan struct{})}
}

func (s *heldSink) RecordDiscovery(ctx context.Context, rows ...audit.DiscoveryRow) (int, error) {
	s.enteredOnce.Do(func() { close(s.entered) })
	<-s.release
	return s.batchSink.RecordDiscovery(ctx, rows...)
}

// holdWriter records one row and returns once the writer is holding it inside
// the sink, so the queue behind it is empty and nothing drains it.
func holdWriter(t *testing.T, rec *DiscoveryRecorder, sink *heldSink) {
	t.Helper()
	rec.Record(discoveryRow(-1))
	select {
	case <-sink.entered:
	case <-time.After(5 * time.Second):
		t.Fatal("the writer never reached the sink")
	}
}

// lockedBuffer is a log destination the test can read while the recorder is
// still writing to it from another goroutine.
type lockedBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *lockedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *lockedBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

// A burst larger than the queue, arriving while the writer is stalled, waits
// for room instead of losing rows (#535). Discarding them is what left a
// profile learned from one client's build refusing the packages whose rows
// never reached the database.
func TestDiscoveryFullQueueWaitsForTheWriter(t *testing.T) {
	const overflow = 200
	sink := newHeldSink()
	rec, stop := runRecorder(t, sink, discardLogger())
	holdWriter(t, rec, sink)

	done := make(chan struct{})
	go func() {
		defer close(done)
		for i := range discoveryQueueSize + overflow {
			rec.Record(discoveryRow(i))
		}
	}()

	deadline := time.Now().Add(5 * time.Second)
	for len(rec.ch) < discoveryQueueSize {
		if time.Now().After(deadline) {
			close(sink.release)
			t.Fatalf("queue holds %d rows, never filled to %d", len(rec.ch), discoveryQueueSize)
		}
		time.Sleep(time.Millisecond)
	}
	select {
	case <-done:
		t.Error("every Record returned with the queue full and the writer held: the overflow was not waiting for room")
	case <-time.After(100 * time.Millisecond):
	}
	close(sink.release)
	select {
	case <-done:
	case <-time.After(auditWriteTimeout):
		t.Fatal("Record still blocked after the writer was released")
	}
	stop()

	want := 1 + discoveryQueueSize + overflow
	if _, total := sink.sizes(); total != want {
		t.Errorf("sink stored %d observations, want %d", total, want)
	}
	if dropped := rec.dropped.Load(); dropped != 0 {
		t.Errorf("dropped = %d with the writer released inside the wait", dropped)
	}
}

// A row still unqueued when the wait runs out is lost, and the loss is logged
// by the Record call that lost it, not held for a later summary.
func TestDiscoveryLossPastTheBudgetIsLoggedAtOnce(t *testing.T) {
	const lost = 3
	var log lockedBuffer
	sink := newHeldSink()
	rec, stop := runRecorder(t, sink, slog.New(slog.NewTextHandler(&log, nil)))
	rec.wait = 20 * time.Millisecond
	holdWriter(t, rec, sink)

	for i := range discoveryQueueSize {
		rec.Record(discoveryRow(i))
	}
	began := time.Now()
	for i := range lost {
		rec.Record(discoveryRow(discoveryQueueSize + i))
	}
	if waited := time.Since(began); waited < lost*rec.wait {
		t.Errorf("%d rows lost after %s, short of %d waits of %s", lost, waited, lost, rec.wait)
	}

	deadline := time.Now().Add(time.Second)
	for strings.Count(log.String(), "discovery row lost") < lost && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	got := log.String()
	if n := strings.Count(got, "discovery row lost"); n != lost {
		t.Errorf("logged %d loss lines with the writer still held, want %d:\n%s", n, lost, got)
	}
	if n := strings.Count(got, "level=ERROR msg=\"discovery row lost"); n != lost {
		t.Errorf("%d loss lines at Error, want %d:\n%s", n, lost, got)
	}
	if n := strings.Count(got, "lost=1"); n != lost {
		t.Errorf("%d loss lines name the lost count, want %d:\n%s", n, lost, got)
	}
	if dropped := rec.dropped.Load(); dropped != lost {
		t.Errorf("dropped = %d, want %d", dropped, lost)
	}

	close(sink.release)
	stop()
	if _, total := sink.sizes(); total != 1+discoveryQueueSize {
		t.Errorf("sink stored %d observations, want the %d that were queued", total, 1+discoveryQueueSize)
	}
}

func TestUsageDocumentsDiscoveryQueueLoss(t *testing.T) {
	raw, err := os.ReadFile("../../docs/usage.md")
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name    string
		heading string
		next    string
	}{
		{"discover_mode", "\n#### `discover_mode`\n", "\n#### "},
		{"write_path", "\n### Write path\n", "\n### "},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, section, ok := strings.Cut(string(raw), tc.heading)
			if !ok {
				t.Fatalf("docs/usage.md has no %s section", tc.name)
			}
			section, _, _ = strings.Cut(section, tc.next)
			for _, want := range []string{
				"full queue", "waits", "10 seconds",
				"discovery row lost: queue still full after the audit write budget",
				"discovery batch write failed, observations lost",
			} {
				if !strings.Contains(section, want) {
					t.Errorf("docs/usage.md %s lacks %q", tc.name, want)
				}
			}
		})
	}
}
