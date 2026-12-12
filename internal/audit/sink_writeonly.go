package audit

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/syslog"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

// syslogTag is the program name every line carries, so a SIEM rule can select
// bodega's audit stream without matching on message content.
const syslogTag = "bodega"

// syslogFacility routes the stream. LOCAL0 rather than AUTHPRIV: the trail is
// mostly package fetches and cache decisions, and an operator who wants it in
// the auth log can route local0 there, while the reverse — pulling fetch noise
// back out of authpriv — needs a content filter.
const syslogFacility = syslog.LOG_INFO | syslog.LOG_LOCAL0

// wireRecord is what a write-only sink emits: one JSON object per event, with
// a kind discriminator so a collector can tell an event from a discovery
// observation without inspecting which fields are present.
//
// The field names are the SQL column names the queryable sinks use, not Go
// field names. A query written against the postgres sink and a SIEM rule
// written against the syslog stream then name the same things, which is the
// only sense in which "every sink writes the same event shape" is checkable.
type wireRecord struct {
	Kind         string            `json:"kind"` // "event", "discovery", "admission" or "admission_pin"
	Timestamp    string            `json:"timestamp"`
	Event        *wireEvent        `json:"event,omitempty"`
	Discovery    *wireDiscovery    `json:"discovery,omitempty"`
	Admission    *wireAdmission    `json:"admission,omitempty"`
	AdmissionPin *wireAdmissionPin `json:"admission_pin,omitempty"`
}

// wireAdmission carries the columns of the admissions table. checks is the
// array itself rather than the column's JSON text, so a collector reads one
// document instead of parsing a string inside it.
type wireAdmission struct {
	PkgType      string           `json:"pkg_type"`
	PkgName      string           `json:"pkg_name"`
	PkgVersion   string           `json:"pkg_version"`
	ObjectKey    string           `json:"object_key"`
	Decision     string           `json:"decision"`
	Checks       []AdmissionCheck `json:"checks"`
	PolicyDigest string           `json:"policy_digest"`
	Actor        string           `json:"actor"`
	Identity     string           `json:"identity"`
	DecidedAt    string           `json:"decided_at"`
}

// wireAdmissionPin is the UPDATE a queryable sink applies to an admission
// row, emitted as its own record because a stream cannot be updated. The
// consumer joins it to the newest admission for the same version.
type wireAdmissionPin struct {
	PkgType    string `json:"pkg_type"`
	PkgName    string `json:"pkg_name"`
	PkgVersion string `json:"pkg_version"`
	ObjectKey  string `json:"object_key"`
}

type wireEvent struct {
	EventType  string `json:"event_type"`
	PkgType    string `json:"pkg_type"`
	PkgName    string `json:"pkg_name"`
	PkgVersion string `json:"pkg_version"`
	ClientIP   string `json:"client_ip"`
	UserAgent  string `json:"user_agent"`
	Status     string `json:"status"`
	DurationMs int64  `json:"duration_ms"`
	Details    string `json:"details"`
	Actor      string `json:"actor"`
	Identity   string `json:"identity"`
	ObjectKey  string `json:"object_key,omitempty"`
	Digest     string `json:"digest,omitempty"`
	Bytes      *int64 `json:"bytes,omitempty"`
	ServedFrom string `json:"served_from,omitempty"`
}

type wireDiscovery struct {
	RegistryType string `json:"registry_type"`
	Host         string `json:"host"`
	PatternHint  string `json:"pattern_hint"`
	PkgName      string `json:"pkg_name"`
	PkgVersion   string `json:"pkg_version"`
	Decision     string `json:"decision"`
	UpstreamURL  string `json:"upstream_url"`
	LastClient   string `json:"last_client"`
	LastIdentity string `json:"last_identity"`
}

// encodeEvent renders one event as a single line with no interior newline.
// json.Marshal escapes control characters, so a user agent carrying a newline
// cannot forge a second record — the same property internal/logging pins for
// the log handler.
func encodeEvent(ev Event) ([]byte, error) {
	return json.Marshal(wireRecord{
		Kind:      "event",
		Timestamp: time.Now().UTC().Format(time.RFC3339Nano),
		Event: &wireEvent{
			EventType:  string(ev.EventType),
			PkgType:    ev.PkgType,
			PkgName:    ev.PkgName,
			PkgVersion: ev.PkgVersion,
			ClientIP:   ev.ClientIP,
			UserAgent:  ev.UserAgent,
			Status:     ev.Status,
			DurationMs: ev.DurationMs,
			Details:    ev.Details,
			Actor:      ev.Actor,
			Identity:   ev.Identity,
			ObjectKey:  ev.ObjectKey,
			Digest:     ev.Digest,
			Bytes:      ev.Bytes,
			ServedFrom: ev.ServedFrom,
		},
	})
}

// encodeAdmission renders one decision, with the same escaping guarantee
// encodeEvent gives.
func encodeAdmission(a Admission) ([]byte, error) {
	checks := a.Checks
	if checks == nil {
		checks = []AdmissionCheck{}
	}
	return json.Marshal(wireRecord{
		Kind:      "admission",
		Timestamp: time.Now().UTC().Format(time.RFC3339Nano),
		Admission: &wireAdmission{
			PkgType:      a.PkgType,
			PkgName:      a.PkgName,
			PkgVersion:   a.PkgVersion,
			ObjectKey:    a.ObjectKey,
			Decision:     a.Decision,
			Checks:       checks,
			PolicyDigest: a.PolicyDigest,
			Actor:        a.Actor,
			Identity:     a.Identity,
			DecidedAt:    a.DecidedAt.UTC().Format(time.RFC3339Nano),
		},
	})
}

func encodeAdmissionPin(p AdmissionPin) ([]byte, error) {
	return json.Marshal(wireRecord{
		Kind:      "admission_pin",
		Timestamp: time.Now().UTC().Format(time.RFC3339Nano),
		AdmissionPin: &wireAdmissionPin{
			PkgType:    p.PkgType,
			PkgName:    p.PkgName,
			PkgVersion: p.PkgVersion,
			ObjectKey:  p.ObjectKey,
		},
	})
}

// encodeDiscovery renders one observation. A write-only sink cannot
// deduplicate — that is what the upsert key does in a table — so it emits one
// record per request and leaves the rollup to whatever consumes the stream.
func encodeDiscovery(r DiscoveryRow) ([]byte, error) {
	// The queryable sinks refuse a decision outside the set with a CHECK. A
	// write-only sink has no constraint to lean on, so it checks here: a sink
	// swap that widened what the discovery stream can carry would put values
	// in a SIEM that `bodega discover promote` will never recognize.
	if !ValidDecision(r.Decision) {
		return nil, fmt.Errorf("discovery decision %q is outside the set (%s)", r.Decision, strings.Join(Decisions(), ", "))
	}
	return json.Marshal(wireRecord{
		Kind:      "discovery",
		Timestamp: time.Now().UTC().Format(time.RFC3339Nano),
		Discovery: &wireDiscovery{
			RegistryType: r.RegistryType,
			Host:         r.Host,
			PatternHint:  r.PatternHint,
			PkgName:      r.PkgName,
			PkgVersion:   r.PkgVersion,
			Decision:     r.Decision,
			UpstreamURL:  r.UpstreamURL,
			LastClient:   r.LastClient,
			LastIdentity: r.LastIdentity,
		},
	})
}

// encodeDiscoveryBatch renders every row before any of them is written, so a
// row a sink cannot encode fails the whole call rather than leaving half a
// batch in the stream and a collector to notice the seam.
func encodeDiscoveryBatch(rows []DiscoveryRow) ([][]byte, error) {
	lines := make([][]byte, 0, len(rows))
	for _, r := range rows {
		line, err := encodeDiscovery(r)
		if err != nil {
			return nil, err
		}
		lines = append(lines, line)
	}
	return lines, nil
}

// ---- syslog -----------------------------------------------------------------

// syslogSink hands each event to a syslog daemon and keeps nothing. It exists
// for the operator who already runs a SIEM and wants bodega's trail in it
// rather than in a second store they have to back up separately.
type syslogSink struct {
	w *syslogWriter
}

// newSyslogSink dials the daemon. An empty dsn uses the local socket the
// platform's syslog library finds; otherwise dsn is scheme://address, e.g.
// "tcp://logs.internal:514", "udp://logs.internal:514" or
// "unix:///var/run/syslog".
//
// The dial happens here so an unreachable daemon is a startup failure rather
// than a per-request one: an audit sink that fails open silently is the defect
// this design exists to prevent.
func newSyslogSink(dsn string) (EventSink, error) {
	if dsn == "" {
		w := newSyslogWriter("", "")
		if err := w.dialLocked(context.Background()); err != nil {
			return nil, fmt.Errorf("connect audit sink %q (local daemon): %w", SinkSyslog, err)
		}
		return &syslogSink{w: w}, nil
	}
	network, addr, err := parseSyslogDSN(dsn)
	if err != nil {
		return nil, err
	}
	w := newSyslogWriter(network, addr)
	if err := w.dialLocked(context.Background()); err != nil {
		return nil, fmt.Errorf("connect audit sink %q at %s://%s: %w", SinkSyslog, network, addr, err)
	}
	return &syslogSink{w: w}, nil
}

// syslogWriter is log/syslog.Writer's connect, retry and wire format, ported
// so that every blocking step answers to the caller's context. The standard
// writer takes no context: its mutex wait, its redial and its socket write
// have no deadline, so a TCP collector that stops reading holds the audit
// queue's only consumer forever, and wrapping the call in a select would
// leave that send running behind a timeout that reported the row lost.
//
// The bytes on the wire match log/syslog's for the same message; the
// conformance test compares the two.
type syslogWriter struct {
	network, raddr string // network "" is the local daemon, found the way log/syslog finds it
	tag            string
	hostname       string
	pid            int

	// sem serializes whole sends, the way log/syslog's mutex does, as a
	// one-slot channel so that a waiter can give up when its context ends.
	sem chan struct{}

	// owesNewline is set when a timed-out send left part of a line on a
	// stream. Only the holder of sem reads or writes it.
	owesNewline bool

	// mu guards conn and closed. It is held only to read or swap them, never
	// across I/O, so Close can tear a blocked send's connection down.
	mu     sync.Mutex
	conn   net.Conn
	local  bool
	closed bool
}

func newSyslogWriter(network, raddr string) *syslogWriter {
	hostname, _ := os.Hostname()
	return &syslogWriter{
		network: network, raddr: raddr, tag: syslogTag, hostname: hostname,
		pid: os.Getpid(), sem: make(chan struct{}, 1),
	}
}

var errSyslogClosed = errors.New("syslog audit sink is closed")

// dialLocked replaces the connection. The caller holds sem, or is the
// constructor and nothing else can reach w yet.
func (w *syslogWriter) dialLocked(ctx context.Context) error {
	w.dropConn()
	var d net.Dialer
	var c net.Conn
	var err error
	local := true
	if w.network == "" {
		c, err = dialLocalSyslog(ctx, &d)
		if w.hostname == "" {
			w.hostname = "localhost"
		}
	} else {
		c, err = d.DialContext(ctx, w.network, w.raddr)
		local = w.network == "unixgram" || w.network == "unix"
		if err == nil && w.hostname == "" {
			w.hostname = c.LocalAddr().String()
		}
	}
	if err != nil {
		return err
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.closed {
		_ = c.Close()
		return errSyslogClosed
	}
	w.conn, w.local = c, local
	return nil
}

// dialLocalSyslog tries the sockets log/syslog's unixSyslog tries, in its
// order.
func dialLocalSyslog(ctx context.Context, d *net.Dialer) (net.Conn, error) {
	for _, network := range []string{"unixgram", "unix"} {
		for _, path := range []string{"/dev/log", "/var/run/syslog", "/var/run/log"} {
			if err := ctx.Err(); err != nil {
				return nil, err
			}
			if c, err := d.DialContext(ctx, network, path); err == nil {
				return c, nil
			}
		}
	}
	return nil, errors.New("unix syslog delivery error")
}

func (w *syslogWriter) dropConn() {
	w.owesNewline = false
	w.mu.Lock()
	c := w.conn
	w.conn = nil
	w.mu.Unlock()
	if c != nil {
		_ = c.Close()
	}
}

// info sends msg at syslogFacility, retrying once on a fresh connection as
// log/syslog does. It returns when ctx ends, whichever step it is in, and a
// send it abandons closes its connection rather than leaving a write behind
// it or half a line at the head of the next one.
func (w *syslogWriter) info(ctx context.Context, msg string) error {
	select {
	case w.sem <- struct{}{}:
	case <-ctx.Done():
		return ctx.Err()
	}
	defer func() { <-w.sem }()

	err := w.send(ctx, msg)
	if err == nil || errors.Is(err, errSyslogClosed) || errors.Is(err, context.DeadlineExceeded) || ctx.Err() != nil {
		return err
	}
	if err := w.dialLocked(ctx); err != nil {
		return err
	}
	return w.send(ctx, msg)
}

func (w *syslogWriter) send(ctx context.Context, msg string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	w.mu.Lock()
	c, local, closed := w.conn, w.local, w.closed
	w.mu.Unlock()
	if closed {
		return errSyslogClosed
	}
	if c == nil {
		return errors.New("syslog audit sink has no connection")
	}
	nl := ""
	if !strings.HasSuffix(msg, "\n") {
		nl = "\n"
	}
	var line string
	if local {
		line = fmt.Sprintf("<%d>%s %s[%d]: %s%s", syslogFacility, time.Now().Format(time.Stamp), w.tag, w.pid, msg, nl)
	} else {
		line = fmt.Sprintf("<%d>%s %s %s[%d]: %s%s", syslogFacility, time.Now().Format(time.RFC3339), w.hostname, w.tag, w.pid, msg, nl)
	}
	if w.owesNewline {
		line = "\n" + line
	}

	deadline, _ := ctx.Deadline()
	if err := c.SetWriteDeadline(deadline); err != nil {
		w.dropConn()
		return err
	}
	// A context canceled without a deadline interrupts the write the same
	// way. Waiting for the callback once it has started keeps it from moving
	// the deadline of the next send.
	interrupted := make(chan struct{})
	stop := context.AfterFunc(ctx, func() {
		_ = c.SetWriteDeadline(time.Unix(1, 0))
		close(interrupted)
	})
	n, err := io.WriteString(c, line)
	if !stop() {
		<-interrupted
	}
	if n > 0 {
		w.owesNewline = n < len(line)
	}
	if err == nil {
		return nil
	}
	if errors.Is(err, os.ErrDeadlineExceeded) {
		// The connection is still sound, only slow. Keeping it means the
		// next batch reaches the same collector once it reads again rather
		// than a fresh socket queued behind it; a line cut off here is
		// terminated by the next send so it cannot swallow the one after.
		if ctxErr := ctx.Err(); ctxErr != nil {
			return errors.Join(ctxErr, err)
		}
		return errors.Join(context.DeadlineExceeded, err)
	}
	w.dropConn()
	return err
}

func (w *syslogWriter) Close() error {
	w.mu.Lock()
	c := w.conn
	w.conn, w.closed = nil, true
	w.mu.Unlock()
	if c == nil {
		return nil
	}
	return c.Close()
}

// parseSyslogDSN splits scheme://address. The scheme is the network name
// net.Dial takes, restricted to the three a syslog daemon actually listens on,
// so a typo is refused at startup rather than producing a dial to a network
// that will never answer.
func parseSyslogDSN(dsn string) (network, addr string, err error) {
	u, parseErr := url.Parse(dsn)
	if parseErr != nil || u.Scheme == "" {
		return "", "", fmt.Errorf("invalid audit_sink_dsn %q for %q: want scheme://address, e.g. \"tcp://logs.internal:514\" or \"unix:///var/run/syslog\" (empty means the local daemon)", dsn, SinkSyslog)
	}
	switch u.Scheme {
	case "tcp", "udp":
		if u.Host == "" {
			return "", "", fmt.Errorf("invalid audit_sink_dsn %q for %q: %s:// needs host:port", dsn, SinkSyslog, u.Scheme)
		}
		return u.Scheme, u.Host, nil
	case "unix", "unixgram":
		if u.Path == "" {
			return "", "", fmt.Errorf("invalid audit_sink_dsn %q for %q: %s:// needs a socket path", dsn, SinkSyslog, u.Scheme)
		}
		return u.Scheme, u.Path, nil
	}
	return "", "", fmt.Errorf("invalid audit_sink_dsn %q for %q: unknown network %q (want tcp, udp, unix or unixgram)", dsn, SinkSyslog, u.Scheme)
}

func (s *syslogSink) Name() string { return SinkSyslog }

func (s *syslogSink) Close() error { return s.w.Close() }

func (s *syslogSink) Record(ctx context.Context, ev Event) error {
	line, err := encodeEvent(ev)
	if err != nil {
		return fmt.Errorf("encode audit event for %q: %w", SinkSyslog, err)
	}
	return s.w.info(ctx, string(line))
}

// RecordDiscovery emits one line per observation, since a write-only sink has
// no upsert key to collapse on. The writer is line-oriented, so a batch is a
// loop and a failure part-way through returns where it stopped: the caller
// counts only the lines that did not go out.
func (s *syslogSink) RecordDiscovery(ctx context.Context, rows ...DiscoveryRow) (int, error) {
	lines, err := encodeDiscoveryBatch(rows)
	if err != nil {
		return 0, fmt.Errorf("encode discovery row for %q: %w", SinkSyslog, err)
	}
	for i, line := range lines {
		if err := s.w.info(ctx, string(line)); err != nil {
			return i, err
		}
	}
	return len(rows), nil
}

func (s *syslogSink) RecordAdmission(ctx context.Context, a Admission) error {
	line, err := encodeAdmission(a)
	if err != nil {
		return fmt.Errorf("encode admission for %q: %w", SinkSyslog, err)
	}
	return s.w.info(ctx, string(line))
}

func (s *syslogSink) PinAdmission(ctx context.Context, p AdmissionPin) error {
	line, err := encodeAdmissionPin(p)
	if err != nil {
		return fmt.Errorf("encode admission pin for %q: %w", SinkSyslog, err)
	}
	return s.w.info(ctx, string(line))
}

// ---- jsonl ------------------------------------------------------------------

// jsonlSink appends one JSON object per line to a file another collector
// tails. No daemon, no schema migration, and the file is readable with the
// tools already on the host.
//
// Writes are not fsynced: an audit sink that waits for the disk on every
// `apt update` is slower than the SQLite store it replaced, which defeats the
// reason for choosing it. A crash can lose the tail of the file.
type jsonlSink struct {
	mu   sync.Mutex
	f    *os.File
	path string
}

func newJSONLSink(path string) (EventSink, error) {
	if path == "" {
		return nil, fmt.Errorf("audit_sink %q needs audit_sink_dsn: the file to append to, e.g. \"/var/log/bodega/audit.jsonl\"", SinkJSONL)
	}
	if !filepath.IsAbs(path) {
		return nil, fmt.Errorf("audit_sink_dsn %q for %q must be an absolute path: bodega serve runs from a working directory the unit file chooses, so a relative path names a different file per invocation", path, SinkJSONL)
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
		return nil, fmt.Errorf("create audit sink %q directory %s: %w", SinkJSONL, filepath.Dir(path), err)
	}
	// 0o640: the trail names client addresses and package requests, which is
	// enough to profile a fleet. Group-readable so a log shipper in the right
	// group can tail it without running as bodega.
	f, err := os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o640)
	if err != nil {
		return nil, fmt.Errorf("open audit sink %q at %s: %w", SinkJSONL, path, err)
	}
	return &jsonlSink{f: f, path: path}, nil
}

func (s *jsonlSink) Name() string { return SinkJSONL }

func (s *jsonlSink) Close() error { return s.f.Close() }

func (s *jsonlSink) write(lines ...[]byte) error {
	var buf []byte
	for _, line := range lines {
		buf = append(buf, line...)
		buf = append(buf, '\n')
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, err := s.f.Write(buf); err != nil {
		return fmt.Errorf("write audit sink %q at %s: %w", SinkJSONL, s.path, err)
	}
	return nil
}

func (s *jsonlSink) Record(_ context.Context, ev Event) error {
	line, err := encodeEvent(ev)
	if err != nil {
		return fmt.Errorf("encode audit event for %q: %w", SinkJSONL, err)
	}
	return s.write(line)
}

// RecordDiscovery appends one line per observation, since a write-only sink has
// no upsert key to collapse on, and does it in one write: a batch split into N
// writes is N syscalls and N places another process appending to the same file
// can interleave a line of its own.
func (s *jsonlSink) RecordDiscovery(_ context.Context, rows ...DiscoveryRow) (int, error) {
	lines, err := encodeDiscoveryBatch(rows)
	if err != nil {
		return 0, fmt.Errorf("encode discovery row for %q: %w", SinkJSONL, err)
	}
	if len(lines) == 0 {
		return 0, nil
	}
	if err := s.write(lines...); err != nil {
		return 0, err
	}
	return len(rows), nil
}

func (s *jsonlSink) RecordAdmission(_ context.Context, a Admission) error {
	line, err := encodeAdmission(a)
	if err != nil {
		return fmt.Errorf("encode admission for %q: %w", SinkJSONL, err)
	}
	return s.write(line)
}

func (s *jsonlSink) PinAdmission(_ context.Context, p AdmissionPin) error {
	line, err := encodeAdmissionPin(p)
	if err != nil {
		return fmt.Errorf("encode admission pin for %q: %w", SinkJSONL, err)
	}
	return s.write(line)
}

// ValidateSyslogDSN reports whether dsn is an address newSyslogSink can dial.
// internal/config calls it so a typo is refused at config load, where the
// operator is looking at the file, rather than at `serve` startup.
func ValidateSyslogDSN(dsn string) error {
	_, _, err := parseSyslogDSN(dsn)
	return err
}
