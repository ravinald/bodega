package server

import (
	"context"
	"fmt"
	"net"
	"regexp"
	"strings"
	"sync"
	"testing"

	"github.com/jackc/pgx/v5/pgproto3"
	"github.com/ravinald/bodega/internal/audit"
)

// reviewB203PG speaks the simple PostgreSQL protocol to exercise the shipped
// pgx sink. It acknowledges writes and refuses b203-b once with a retryable
// serialization error. Each connection tracks its transaction separately.
type reviewB203PG struct {
	ln      net.Listener
	mu      sync.Mutex
	rows    map[string]int
	refused bool
	conns   []net.Conn
	wg      sync.WaitGroup
}

func newReviewB203PG(t *testing.T) *reviewB203PG {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	p := &reviewB203PG{ln: ln, rows: make(map[string]int)}
	p.wg.Add(1)
	go func() {
		defer p.wg.Done()
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			p.mu.Lock()
			p.conns = append(p.conns, c)
			p.mu.Unlock()
			p.wg.Add(1)
			go func() { defer p.wg.Done(); defer c.Close(); p.serve(c) }()
		}
	}()
	t.Cleanup(func() {
		_ = ln.Close()
		p.mu.Lock()
		for _, c := range p.conns {
			_ = c.Close()
		}
		p.mu.Unlock()
		p.wg.Wait()
	})
	return p
}

func (p *reviewB203PG) serve(c net.Conn) {
	b := pgproto3.NewBackend(c, c)
	if _, err := b.ReceiveStartupMessage(); err != nil {
		return
	}
	b.Send(&pgproto3.AuthenticationOk{})
	b.Send(&pgproto3.ParameterStatus{Name: "server_version", Value: "17.0"})
	b.Send(&pgproto3.ParameterStatus{Name: "client_encoding", Value: "UTF8"})
	b.Send(&pgproto3.ParameterStatus{Name: "standard_conforming_strings", Value: "on"})
	b.Send(&pgproto3.ReadyForQuery{TxStatus: 'I'})
	if err := b.Flush(); err != nil {
		return
	}
	names := regexp.MustCompile(`'b203-[abc]'`)
	var staged []string
	inTx := false
	for {
		m, err := b.Receive()
		if err != nil {
			return
		}
		q, ok := m.(*pgproto3.Query)
		if !ok {
			return
		}
		sql := strings.TrimSpace(q.String)
		upper := strings.ToUpper(sql)
		vals := []string(nil)
		tag := "SELECT 1"
		refused := false
		switch {
		case strings.Contains(upper, "CURRENT_DATABASE()"):
			vals = []string{"bodega"}
		case strings.Contains(upper, "CURRENT_SCHEMA()"):
			vals = []string{"public"}
		case strings.Contains(upper, "INFORMATION_SCHEMA.TABLES"):
			vals = []string{"1"}
		case strings.Contains(upper, "SELECT VERSION, DIRTY"):
			vals = []string{"4", "false"}
		case strings.HasPrefix(upper, "BEGIN"):
			inTx = true
			staged = nil
			tag = "BEGIN"
		case strings.HasPrefix(upper, "ROLLBACK"):
			inTx = false
			staged = nil
			tag = "ROLLBACK"
		case strings.HasPrefix(upper, "COMMIT"):
			p.mu.Lock()
			for _, name := range staged {
				p.rows[name]++
			}
			p.mu.Unlock()
			inTx = false
			staged = nil
			tag = "COMMIT"
		case strings.HasPrefix(upper, "INSERT INTO EVENTS"):
			found := names.FindAllString(sql, -1)
			p.mu.Lock()
			if !p.refused && strings.Contains(sql, "'b203-b'") {
				p.refused = true
				refused = true
			} else {
				for _, name := range found {
					name = strings.Trim(name, "'")
					if inTx {
						staged = append(staged, name)
					} else {
						p.rows[name]++
					}
				}
			}
			p.mu.Unlock()
			tag = fmt.Sprintf("INSERT 0 %d", len(found))
		}
		if refused {
			b.Send(&pgproto3.ErrorResponse{Severity: "ERROR", Code: "40001", Message: "injected transient serialization failure"})
		} else {
			if vals != nil {
				fields := make([]pgproto3.FieldDescription, len(vals))
				row := make([][]byte, len(vals))
				for i, v := range vals {
					fields[i] = pgproto3.FieldDescription{Name: []byte(fmt.Sprintf("c%d", i)), DataTypeOID: 25, DataTypeSize: -1, TypeModifier: -1}
					row[i] = []byte(v)
				}
				b.Send(&pgproto3.RowDescription{Fields: fields})
				b.Send(&pgproto3.DataRow{Values: row})
			}
			b.Send(&pgproto3.CommandComplete{CommandTag: []byte(tag)})
		}
		status := byte('I')
		if inTx {
			status = 'T'
			if refused {
				status = 'E'
			}
		}
		b.Send(&pgproto3.ReadyForQuery{TxStatus: status})
		if err := b.Flush(); err != nil {
			return
		}
	}
}

func TestReviewB203PostgresRetryDoesNotReplayCommittedRows(t *testing.T) {
	p := newReviewB203PG(t)
	dsn := "postgres://bodega@" + p.ln.Addr().String() + "/bodega?sslmode=disable&default_query_exec_mode=simple_protocol"
	s := newSinkServer(t, audit.SinkPostgres, dsn)
	if s.auditErr != nil {
		t.Fatal(s.auditErr)
	}
	q := s.auditQueue
	q.batch = 3
	started, gate := make(chan struct{}), make(chan struct{})
	var hold, release sync.Once
	open := func() { release.Do(func() { close(gate) }) }
	t.Cleanup(open)
	q.onWrite = func(int) { hold.Do(func() { close(started); <-gate }) }
	lost := func(err error) { t.Errorf("row reported lost: %v", err) }
	q.record(context.Background(), audit.Event{EventType: audit.EventCache, PkgName: "warmup"}, lost)
	<-started
	for _, name := range []string{"b203-a", "b203-b", "b203-c"} {
		q.record(context.Background(), audit.Event{EventType: audit.EventCache, Status: audit.CacheHit, PkgName: name}, lost)
	}
	open()
	if err := q.flush(context.Background()); err != nil {
		t.Fatal(err)
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if !p.refused {
		t.Fatal("the transient failure was not exercised")
	}
	for _, name := range []string{"b203-a", "b203-b", "b203-c"} {
		if got := p.rows[name]; got != 1 {
			t.Errorf("stored %s %d times, want 1 after a successful retry", name, got)
		}
	}
}
