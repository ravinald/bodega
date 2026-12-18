package server

import (
	"context"
	"errors"
	"log/slog"
	"sync"
	"time"

	"github.com/ravinald/bodega/internal/audit"
)

// auditQueueSize is how many rows wait for the writer before an enqueuing
// request has to wait for room. A parallel npm ci issues a few hundred
// requests a second, each writing a cache row and a serve_fetch row; this
// holds several seconds of that while one slow commit finishes.
const auditQueueSize = 4096

// auditBatchSize caps the rows one transaction carries.
const auditBatchSize = 256

// auditSlowBatch is the write duration past which a batch is logged. A batch
// of a few hundred rows commits in milliseconds, so a second means something
// else held the write connection.
const auditSlowBatch = time.Second

// auditSlowBatchMsg is the Warn line a slow batch logs. docs/usage.md names
// it, because it is the line an operator greps for after a stall.
const auditSlowBatchMsg = "audit batch write slow, something else held the audit db's write connection"

// auditQueue writes the audit rows a served response produces, the cache_hit,
// cache_miss and serve_fetch rows and a fill's cache origin, through one
// goroutine, so the response is not held open while SQLite commits.
//
// Unlike the discovery queue it never drops a row on a full queue. Discovery
// is statistical; these rows answer which artifacts came from upstream and who
// was handed them, and have no second source. A request finding the queue
// full waits for room inside the audit write budget it had before the queue
// existed, so only a database wedged for that whole budget loses a row, which
// is the loss the synchronous write had too.
//
// A row is attributed when it is enqueued: the principal is read off the
// request's context then, because nothing about the request is reachable from
// the writer.
type auditQueue struct {
	db     *audit.DB
	logger *slog.Logger
	ch     chan queuedAudit
	batch  int
	slow   time.Duration
	// wait bounds how long an enqueue waits for room in a full queue.
	wait  time.Duration
	start sync.Once

	// aptReleaseFile names the file a mirrored suite's last recorded Release
	// digests under a SHA256 in one directory, for a by-hash fetch's row.
	// Nil names none.
	aptReleaseFile func(archive, codename, dir, sum string) string

	// Test hooks, nil in production. onFull runs as an enqueue finds the
	// queue full and starts waiting for room, onFlush as a flush is queued,
	// and onWrite in the writer before it writes a batch of n rows.
	onFull  func()
	onFlush func()
	onWrite func(n int)

	// recordBatch is db.RecordBatch, and budget is auditWriteTimeout, except
	// in a test that has to drive a sink failing past the budget.
	recordBatch func(context.Context, []audit.Event) (int, error)
	budget      time.Duration
}

// queuedAudit is one row, a cache origin when origin is non-nil, or a flush
// marker when done is non-nil.
type queuedAudit struct {
	ev     audit.Event
	origin *audit.CacheOriginRow
	// fail reports a row that will not be stored, in the caller's words.
	fail func(error)
	// written runs once an origin is stored or reported lost.
	written func()
	done    chan struct{}
}

func newAuditQueue(db *audit.DB, logger *slog.Logger, capacity int) *auditQueue {
	q := &auditQueue{
		db:     db,
		logger: logger,
		ch:     make(chan queuedAudit, capacity),
		batch:  auditBatchSize,
		slow:   auditSlowBatch,
		wait:   auditWriteTimeout,
		budget: auditWriteTimeout,
	}
	q.recordBatch = db.RecordBatch
	db.SetPending(q.flush)
	return q
}

// record attributes ev against the request context ctx and queues it. The
// wait for room ignores ctx's cancellation, for the reason auditContext does: a
// client that hangs up is still a client the row has to name. fail is called
// with the reason when the row is not stored, from this goroutine on a timeout
// and from the writer's on a refused write.
func (q *auditQueue) record(ctx context.Context, ev audit.Event, fail func(error)) {
	ev, ok := q.db.Attribute(ctx, ev)
	if !ok {
		return
	}
	wctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), q.wait)
	defer cancel()
	if err := q.put(wctx, queuedAudit{ev: ev, fail: fail}); err != nil {
		fail(err)
	}
}

// recordOrigin queues row for the cache_origins table, so a fill does not hold
// its response for a commit behind every other writer. written runs once the
// row is stored or reported lost, including when the queue has no room for it
// within the wait; fail is called first in the second case.
func (q *auditQueue) recordOrigin(row audit.CacheOriginRow, fail func(error), written func()) {
	ctx, cancel := context.WithTimeout(context.Background(), q.wait)
	defer cancel()
	if err := q.put(ctx, queuedAudit{origin: &row, fail: fail, written: written}); err != nil {
		fail(err)
		written()
	}
}

// flush returns once every row queued before the call has been written or
// reported lost, or when ctx ends first.
func (q *auditQueue) flush(ctx context.Context) error {
	done := make(chan struct{})
	if q.onFlush != nil {
		q.onFlush()
	}
	if err := q.put(ctx, queuedAudit{done: done}); err != nil {
		return err
	}
	select {
	case <-done:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (q *auditQueue) put(ctx context.Context, it queuedAudit) error {
	q.start.Do(func() { go q.run() })
	select {
	case q.ch <- it:
		return nil
	default:
	}
	if q.onFull != nil {
		q.onFull()
	}
	select {
	case q.ch <- it:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// run drains the queue for the life of the process. It takes whatever has
// accumulated while the previous batch was writing, up to the batch size, so
// batches grow with the load and an idle server writes each row as it comes.
func (q *auditQueue) run() {
	batch := make([]queuedAudit, 0, q.batch)
	for it := range q.ch {
		depth := len(q.ch) + 1
		batch = append(batch[:0], it)
	collect:
		for len(batch) < q.batch {
			select {
			case it := <-q.ch:
				batch = append(batch, it)
			default:
				break collect
			}
		}
		q.write(batch, depth)
	}
}

// write stores batch's rows, then releases its flush markers. A failed attempt
// is retried until auditWriteTimeout, measured from the first attempt, runs
// out: SQLite's busy wait for an outside writer is shorter than that budget,
// and the request that queued the row already has its answer, so nothing else
// will retry it. Each attempt resends only the rows the sink has not yet
// acknowledged, and a batch that exhausts the budget reports only those: the
// SQLite sink acknowledges a whole transaction or nothing, while the others
// commit a row at a time and would otherwise store a row twice, or report one
// lost that is in the trail.
func (q *auditQueue) write(batch []queuedAudit, depth int) {
	rows := make([]queuedAudit, 0, len(batch))
	evs := make([]audit.Event, 0, len(batch))
	var origins []queuedAudit
	for _, it := range batch {
		switch {
		case it.origin != nil:
			origins = append(origins, it)
		case it.done == nil:
			rows = append(rows, it)
			evs = append(evs, it.ev)
		}
	}
	if len(evs) > 0 {
		if q.onWrite != nil {
			q.onWrite(len(evs))
		}
		began := time.Now()
		stored, err := q.writeWithRetry(evs)
		if took := time.Since(began); took > q.slow {
			q.logger.Warn(auditSlowBatchMsg,
				"batch", len(evs), "duration", formatDuration(took), "queue_depth", depth)
		}
		if err != nil {
			for _, it := range rows[stored:] {
				if it.fail != nil {
					it.fail(err)
				}
			}
		}
	}
	q.writeOrigins(origins)
	for _, it := range batch {
		if it.done != nil {
			close(it.done)
		}
	}
}

// writeOrigins stores a batch's cache origins in one transaction, given the
// one attempt and the budget the request path gave each of them before they
// were queued, then runs each one's written.
func (q *auditQueue) writeOrigins(origins []queuedAudit) {
	if len(origins) == 0 {
		return
	}
	rows := make([]audit.CacheOriginRow, len(origins))
	for i, it := range origins {
		rows[i] = *it.origin
	}
	ctx, cancel := context.WithTimeout(context.Background(), q.budget)
	err := q.db.StoreCacheOrigins(ctx, rows)
	cancel()
	for _, it := range origins {
		if err != nil {
			it.fail(err)
		}
		it.written()
	}
}

// auditRetryMax caps the pause between attempts on a refused batch.
const auditRetryMax = 500 * time.Millisecond

// writeWithRetry returns how many of evs, counted from the front, are stored.
// It is len(evs) with a nil error, or fewer with the last write error joined
// with the budget's DeadlineExceeded once the budget is spent.
func (q *auditQueue) writeWithRetry(evs []audit.Event) (int, error) {
	ctx, cancel := context.WithTimeout(context.Background(), q.budget)
	defer cancel()
	pause := 10 * time.Millisecond
	stored := 0
	for {
		n, err := q.recordBatch(ctx, evs[stored:])
		stored += n
		if err == nil {
			return stored, nil
		}
		if ctx.Err() != nil {
			return stored, errors.Join(ctx.Err(), err)
		}
		t := time.NewTimer(pause)
		select {
		case <-t.C:
		case <-ctx.Done():
			t.Stop()
			return stored, errors.Join(ctx.Err(), err)
		}
		pause = min(2*pause, auditRetryMax)
	}
}
