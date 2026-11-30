package server

import (
	"context"
	"errors"
	"io"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/ravinald/bodega/internal/audit"
)

type reviewB203BlockedSyslog struct {
	listener  net.Listener
	conn      net.Conn
	closeOnce sync.Once
}

func (p *reviewB203BlockedSyslog) close() {
	p.closeOnce.Do(func() {
		_ = p.listener.Close()
		_ = p.conn.Close()
	})
}

func TestReviewB203BlockedSyslogHonorsWriteBudget(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	accepted := make(chan net.Conn, 1)
	go func() {
		c, err := ln.Accept()
		if err == nil {
			_ = c.(*net.TCPConn).SetReadBuffer(1024)
			accepted <- c
		}
	}()
	s := newSinkServer(t, audit.SinkSyslog, "tcp://"+ln.Addr().String())
	if s.auditErr != nil {
		_ = ln.Close()
		t.Fatal(s.auditErr)
	}
	p := &reviewB203BlockedSyslog{listener: ln, conn: <-accepted}
	t.Cleanup(p.close)
	q := s.auditQueue
	gate, started := make(chan struct{}), make(chan struct{})
	var hold sync.Once
	q.onWrite = func(int) { hold.Do(func() { close(started); <-gate }) }
	lost := make(chan error, 4097)
	onLost := func(err error) { lost <- err }
	q.record(context.Background(), audit.Event{EventType: audit.EventServeFetch, PkgName: "warmup"}, onLost)
	<-started
	for range 4096 {
		q.record(context.Background(), audit.Event{
			EventType: audit.EventServeFetch, Status: "success", PkgType: "npm",
			PkgName: "json5", PkgVersion: "2.2.3", ClientIP: "127.0.0.1",
			Identity: "build-host", UserAgent: "npm/10.8.2 node/v22.0.0 darwin arm64",
			ObjectKey: "npm/json5/2.2.3/json5-2.2.3.tgz",
		}, onLost)
	}
	close(gate)
	drained := make(chan error, 1)
	go func() { drained <- q.flush(context.Background()) }()
	select {
	case err := <-lost:
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Errorf("lost row error = %v, want the exhausted audit write budget", err)
		}
	case err := <-drained:
		if err != nil {
			t.Fatal(err)
		}
		t.Skip("the local TCP send buffer held the complete fixture; no blocked write was exercised")
	case <-time.After(auditWriteTimeout + 2*time.Second):
		t.Errorf("audit drain still blocked after %s with no write-timeout failure; queue_depth=%d", auditWriteTimeout+2*time.Second, len(q.ch))
	}
	// Recover the collector so cleanup does not leave an in-flight sink write.
	// The 1 KB buffer that forced the block is smaller than FreeBSD's loopback
	// MSS, which leaves the sender on its persist timer and the backlog
	// draining far slower than the wait below allows.
	_ = p.conn.(*net.TCPConn).SetReadBuffer(1 << 20)
	readDone := make(chan struct{})
	go func() { _, _ = io.Copy(io.Discard, p.conn); close(readDone) }()
	select {
	case err := <-drained:
		if err != nil {
			t.Error(err)
		}
	case <-time.After(5 * time.Second):
		t.Error("drain did not finish after the collector resumed reading")
	}
	p.close()
	<-readDone
}
