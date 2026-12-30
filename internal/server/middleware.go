package server

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"regexp"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/ravinald/bodega/internal/audit"
	"github.com/ravinald/bodega/internal/inventory"
	"github.com/ravinald/bodega/internal/logging"
	"github.com/ravinald/bodega/internal/manifest"
)

// contextKey is an unexported type for context keys in this package.
type contextKey int

const (
	clientIPKey contextKey = iota
	clientIPForwardedKey
	trustedNetsKey
	trustedNetsConfiguredKey
	identityKey
	clientAuditKey
)

// ClientIP returns the resolved client IP from the request context, falling
// back to r.RemoteAddr if not set by RealIPMiddleware.
func ClientIP(r *http.Request) string {
	if ip, ok := r.Context().Value(clientIPKey).(string); ok {
		return ip
	}
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}

// NetsFunc supplies a CIDR set. It is called once per request rather than once
// per chain build, so a list changed on a running server takes effect without
// the handler chain being rebuilt. A nil NetsFunc yields no set at all.
type NetsFunc func() []*net.IPNet

// StaticNets wraps a fixed set for a caller with nothing to reload.
func StaticNets(nets []*net.IPNet) NetsFunc {
	return func() []*net.IPNet { return nets }
}

// nets calls f, tolerating a nil f.
func (f NetsFunc) nets() []*net.IPNet {
	if f == nil {
		return nil
	}
	return f()
}

// RealIPMiddleware extracts the real client IP from reverse proxy headers
// (X-Real-IP, X-Forwarded-For) and stores it in the request context.
// Only trusts forwarded headers when the direct peer is in the trusted set.
// A nil set, from a nil NetsFunc or one returning nil, means RFC 1918 +
// loopback. A non-nil empty set means trust nobody, and the two must not be
// collapsed: the second is an operator's answer, the first is the absence of
// one.
func RealIPMiddleware(trusted NetsFunc) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			trustedNets := trusted.nets()
			configured := trustedNets != nil
			if trustedNets == nil {
				trustedNets = defaultTrustedNets()
			}
			ip, forwarded := resolveClientIP(r, trustedNets)
			ctx := context.WithValue(r.Context(), clientIPKey, ip)
			// Carried because an identity binding may name a host by address,
			// and an address a peer asserted in a header is a weaker claim
			// than the one the TCP connection made. See cidrAddressTrusted.
			ctx = context.WithValue(ctx, clientIPForwardedKey, forwarded)
			// Carried so every later reader of a forwarded header answers to
			// the same trusted set this middleware resolved against. Without
			// it requestScheme falls back to the built-in default and an
			// operator who narrowed trusted_proxies still has X-Forwarded-Proto
			// believed from a peer they excluded.
			ctx = context.WithValue(ctx, trustedNetsKey, trustedNets)
			// The provenance gate reads this rather than the ACL set, so a
			// reload landing between the two middlewares cannot join this
			// request's header decision to a configuration that arrived after
			// it. See cidrAddressTrusted.
			ctx = context.WithValue(ctx, trustedNetsConfiguredKey, configured)
			next.ServeHTTP(w, r.WithContext(ctx))
		})
	}
}

// trustedNetsFor returns the trusted set RealIPMiddleware resolved for this
// request. It falls back to the built-in default only when the middleware
// never ran, which is the case in tests that exercise a handler directly.
func trustedNetsFor(r *http.Request) []*net.IPNet {
	if nets, ok := r.Context().Value(trustedNetsKey).([]*net.IPNet); ok {
		return nets
	}
	return defaultTrustedNets()
}

// resolveClientIP returns the address the request should be attributed to and
// whether it came out of a forwarded header rather than off the connection.
// The second return is the provenance the CIDR half of the identity table
// gates on: the peer address is whatever completed a TCP handshake, while a
// header is whatever the peer chose to write.
func resolveClientIP(r *http.Request, trusted []*net.IPNet) (string, bool) {
	peerHost, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr, false
	}

	peerIP := net.ParseIP(peerHost)
	if peerIP == nil || !isTrusted(peerIP, trusted) {
		return peerHost, false
	}

	// Trust X-Real-IP first (set by nginx).
	if realIP := r.Header.Get("X-Real-IP"); realIP != "" {
		return realIP, true
	}

	// Fall back to X-Forwarded-For (last entry before our trusted proxy).
	if xff := r.Header.Get("X-Forwarded-For"); xff != "" {
		parts := strings.Split(xff, ",")
		// Walk from right to find the first non-trusted IP.
		for i := len(parts) - 1; i >= 0; i-- {
			ip := strings.TrimSpace(parts[i])
			parsed := net.ParseIP(ip)
			if parsed == nil || !isTrusted(parsed, trusted) {
				return ip, true
			}
		}
		// All IPs are trusted; return the leftmost.
		return strings.TrimSpace(parts[0]), true
	}

	return peerHost, false
}

// clientIPForwarded reports whether ClientIP is reading an address a header
// asserted. False when RealIPMiddleware never ran, which is the case in tests
// that drive a handler directly: there ClientIP falls back to RemoteAddr, and
// the connection is exactly what that address is.
func clientIPForwarded(r *http.Request) bool {
	forwarded, _ := r.Context().Value(clientIPForwardedKey).(bool)
	return forwarded
}

// trustedNetsConfigured reports whether the set RealIPMiddleware believed this
// request's header against was the operator's answer to trusted_proxies rather
// than the built-in default. False when the middleware never ran.
func trustedNetsConfigured(r *http.Request) bool {
	configured, _ := r.Context().Value(trustedNetsConfiguredKey).(bool)
	return configured
}

func isTrusted(ip net.IP, nets []*net.IPNet) bool {
	for _, n := range nets {
		if n.Contains(ip) {
			return true
		}
	}
	return false
}

func defaultTrustedNets() []*net.IPNet {
	cidrs := []string{
		"127.0.0.0/8",
		"10.0.0.0/8",
		"172.16.0.0/12",
		"192.168.0.0/16",
		"::1/128",
		"fc00::/7",
	}
	var nets []*net.IPNet
	for _, c := range cidrs {
		_, n, err := net.ParseCIDR(c)
		if err == nil {
			nets = append(nets, n)
		}
	}
	return nets
}

// ParseDenyList parses a list of CIDR strings into []*net.IPNet.
// Bare addresses without a prefix length are treated as /32 (IPv4) or /128 (IPv6).
func ParseDenyList(entries []string) ([]*net.IPNet, error) {
	var nets []*net.IPNet
	for _, entry := range entries {
		entry = strings.TrimSpace(entry)
		if entry == "" {
			continue
		}
		// If there's no slash, append the appropriate prefix length.
		if !strings.Contains(entry, "/") {
			ip := net.ParseIP(entry)
			if ip == nil {
				return nil, fmt.Errorf("invalid CIDR entry: %q", entry)
			}
			if ip.To4() != nil {
				entry += "/32"
			} else {
				entry += "/128"
			}
		}
		_, cidr, err := net.ParseCIDR(entry)
		if err != nil {
			return nil, fmt.Errorf("invalid CIDR entry: %q: %w", entry, err)
		}
		nets = append(nets, cidr)
	}
	return nets, nil
}

// DenyListMiddleware rejects requests from clients whose IP falls within any
// of the provided CIDR ranges, returning 403 Forbidden. It relies on
// RealIPMiddleware having already resolved the client IP into the request
// context. An empty set makes the middleware a pass-through, re-evaluated per
// request rather than at chain build time so a first entry added to an empty
// list is honored.
//
// auditDB may be nil; refusals are then logged nowhere but the journal.
func DenyListMiddleware(denyNets NetsFunc, auditDB *audit.DB) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			nets := denyNets.nets()
			if len(nets) == 0 {
				next.ServeHTTP(w, r)
				return
			}
			clientIP := ClientIP(r)
			ip := net.ParseIP(clientIP)
			if ip != nil {
				for _, cidr := range nets {
					if cidr.Contains(ip) {
						recordDenial(auditDB, r, audit.DenialDenyList, nil)
						if isClientPath(r.URL.Path) || isOCIRoute(r.URL.Path) {
							w.Header().Set("Cache-Control", "no-store")
							http.Error(w, strings.TrimRight(deniedClientText(clientIP, cidr), "\n"), http.StatusForbidden)
							return
						}
						http.Error(w, "Forbidden", http.StatusForbidden)
						return
					}
				}
			}
			next.ServeHTTP(w, r)
		})
	}
}

// deniedClientText is the deny list's 403 body on a /client/ or /v2/ path. A
// host configuring itself from the setup script, or a container runtime
// pulling an image, has nobody watching the journal, and a bare Forbidden
// there reads the same as a missing identity binding, whose repair would not
// help.
func deniedClientText(ip string, cidr *net.IPNet) string {
	return fmt.Sprintf("this host (%s) is on this server's deny list (%s), which refuses it before any identity is resolved.\n"+
		"  Remove the entry if the refusal is wrong:  bodega acl deny remove %s\n"+
		"  Then bind the host if it has no identity:  bodega identity bind cidr %s <name>\n",
		ip, cidr, cidr, hostPrefix(ip))
}

// adminCIDRDenial is the detail an admin_only row carries: the address rule
// refused the caller, not its scopes, so an operator reading the trail widens
// the range rather than re-checking the user's groups.
var adminCIDRDenial = map[string]string{"rule": "admin_permit_cidr"}

// recordDenial writes one audit row for a request the server refused, so the
// only queryable record of who was turned away does not live in a journal that
// rotates. reason is one of the audit.Denial* constants and lands in the
// status column; extra carries gate-specific context.
//
// It records no credential. A caller identifies a token by its id or by a
// prefix of its peppered hash, never by the token itself, and no header is
// copied into the row.
//
// A nil db is a no-op: the server keeps serving when the audit DB could not be
// opened, and a denial must not become the thing that panics it.

func recordDenial(db *audit.DB, r *http.Request, reason string, extra map[string]string) {
	pkgType, pkgName := parseAPIPackagePath(r.URL.Path)
	recordDenialFor(db, r, pkgType, pkgName, "", reason, extra)
}

// recordDenialFor is recordDenial for a handler that already knows which
// package it refused. The package routes carry no /api/v1/packages/ prefix, so
// parseAPIPackagePath would leave the subject columns empty on exactly the
// refusals an operator would filter by package to find.
func recordDenialFor(db *audit.DB, r *http.Request, pkgType, pkgName, pkgVersion, reason string, extra map[string]string) {
	// Before the ShouldRecord check: a denial this server's audit_events
	// leaves out is still one the /client/ row must not stand in for.
	if n := clientAuditOf(r); n != nil {
		n.recorded = true
	}
	// ShouldRecord before the bound, not just inside Record: a server whose
	// audit_events leaves out "denied" would otherwise serialize every 403 on
	// denialWriteSlots to reach a write that returns immediately.
	if db == nil || !db.ShouldRecord(audit.EventDenied) {
		return
	}
	details := map[string]string{
		"method": r.Method,
		"path":   truncateField(r.URL.Path, maxDetailField),
	}
	for k, v := range extra {
		details[k] = truncateField(v, maxDetailField)
	}
	blob, err := json.Marshal(details)
	if err != nil {
		blob = []byte("{}")
	}
	ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), denialWriteBudget)
	defer cancel()
	lost := func(err error) {
		attrs := []any{"event_type", audit.EventDenied, "status", reason}
		if pkgType != "" {
			attrs = append(attrs, "pkg_type", pkgType)
		}
		if pkgName != "" {
			attrs = append(attrs, "pkg_name", pkgName)
		}
		attrs = append(attrs, "client_ip", ClientIP(r), "error", err)
		auditLoggerOf(r).Error("audit write failed, denial not recorded", attrs...)
	}
	select {
	case denialWriteSlots <- struct{}{}:
		defer func() { <-denialWriteSlots }()
	case <-ctx.Done():
		lost(fmt.Errorf("waiting for the denial write slot: %w", ctx.Err()))
		return
	}
	err = db.Record(ctx, audit.Event{
		EventType:  audit.EventDenied,
		PkgType:    pkgType,
		PkgName:    pkgName,
		PkgVersion: pkgVersion,
		ClientIP:   ClientIP(r),
		Identity:   Identity(r),
		UserAgent:  truncateField(r.UserAgent(), maxDetailField),
		Status:     reason,
		Details:    string(blob),
	})
	if err != nil {
		lost(err)
	}
}

// denialWriteBudget is how long recordDenialFor spends waiting for the slot
// and writing the row together. A variable so a test can run out of it
// without waiting auditWriteTimeout.
var denialWriteBudget = auditWriteTimeout

type auditLoggerKey struct{}

// withAuditLogger puts logger in the request context for the audit writes
// that run deep inside handlers taking no logger of their own, such as
// recordDenialFor. It sits outside DenyListMiddleware, the outermost caller.
func withAuditLogger(logger *slog.Logger) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), auditLoggerKey{}, logger)))
		})
	}
}

// auditLoggerOf returns the logger withAuditLogger stored, or slog.Default for
// a request that reached a recorder without passing through it, so a lost row
// is reported somewhere rather than nowhere.
func auditLoggerOf(r *http.Request) *slog.Logger {
	if l, ok := r.Context().Value(auditLoggerKey{}).(*slog.Logger); ok && l != nil {
		return l
	}
	return slog.Default()
}

// refuseVersionConstraint writes the row for, and answers, a request refused
// by an entry's version_constraint. Every route that calls it answers 403
// because the version exists upstream and policy declines to serve it, which
// is a refusal in the same sense the middleware gates are — and, unlike them,
// one an operator will read as a broken client until the row names the
// constraint. ordered is versionAllowed's second return: false says the
// versions could not be compared at all, which the body and the row's reason
// tell apart from a version outside the range.
func (s *Server) refuseVersionConstraint(w http.ResponseWriter, r *http.Request, pkgType, pkgName, entryVersion, reqVersion, constraint string, ordered bool) {
	var f *refusal
	if ordered {
		f = constraintRefusal(pkgType, pkgName, reqVersion, constraint)
	} else {
		f = unorderableConstraintRefusal(pkgType, pkgName, entryVersion, reqVersion, constraint)
	}
	details := map[string]string{
		"constraint":    constraint,
		"entry_version": entryVersion,
		"incident":      f.incident,
	}
	if !ordered {
		details["reason"] = f.reason
	}
	recordDenialFor(s.auditDB, r, pkgType, pkgName, reqVersion, audit.DenialVersionConstraint, details)
	f.write(w, r)
}

// denialWriteSlots caps how many denial rows are being written at once. A
// refusal is the only database write an anonymous caller controls, and it is
// synchronous, so 64 concurrent 403s were 64 goroutines contending for SQLite's
// single write lock: 6100 refusals/s fell to 800/s and the slowest 403 took
// 1.6s. One slot removes the contention and restores the serial rate, and
// because Go queues blocked channel senders in FIFO order, a caller waits only
// on the callers ahead of it rather than on the whole flood, so 64 concurrent
// refusals settle in ~10ms.
//
// One slot per process, not per Server: the bound exists because SQLite admits
// one writer per file, and a process serves one audit database.
//
// Waiting for a slot is not a way to lose a row. A refusal is the record of who
// was turned away and has no second source, so a caller blocks rather than
// skipping the write. The wait spends the denialWriteBudget the write already
// had, which keeps a wedged database from pinning goroutines and leaves the
// only discard the one that existed before this bound: exhausting that budget.
// That discard, and a write that fails, are logged at Error.
// A flood reaches it later than it used to, because the queue drains at the
// serial rate instead of the contended one.
var denialWriteSlots = make(chan struct{}, 1)

// auditWriteTimeout bounds a detached audit write, its wait for SQLite's lock
// included: the driver stops waiting when the context ends. Short enough that a
// wedged database cannot pin goroutines indefinitely.
const auditWriteTimeout = 10 * time.Second

// auditContext returns a context that carries the request's values but not its
// cancellation, bounded by auditWriteTimeout.
//
// net/http cancels r.Context() the moment the client closes the connection, and
// ExecContext refuses an insert on a cancelled context. A scanner that fires a
// request and hangs up without reading the response is ordinary behavior, so
// writing a refusal on the request context loses the row precisely for the
// callers the row exists to name. Server.recordLifecycle detaches for the same
// reason.
func auditContext(r *http.Request) (context.Context, context.CancelFunc) {
	return context.WithTimeout(context.WithoutCancel(r.Context()), auditWriteTimeout)
}

// ownReadKey marks a request bodega issues on its own behalf while answering
// another one, such as the info/<gem> read the rubygems versions filter makes
// to checksum a filtered info file.
type ownReadKey struct{}

// withOwnRead marks ctx as bodega's own read. The audit and discovery
// recorders on the proxy path write nothing for it: every row they write names
// the requesting client and identity, and this client never asked for the
// object, so a row would tell whoever reconstructs a host's activity that it
// reached for something it did not. The gates still decide: a read the
// allow-list refuses fails, it is only not recorded as the host's refusal.
func withOwnRead(ctx context.Context) context.Context {
	return context.WithValue(ctx, ownReadKey{}, true)
}

func isOwnRead(r *http.Request) bool {
	own, _ := r.Context().Value(ownReadKey{}).(bool)
	return own
}

// hashPrefix is the leading bytes of a peppered token hash, enough to tell two
// rejected credentials apart in the audit trail and far too little to attack
// the hash with.
func hashPrefix(hash string) string {
	const n = 12
	if len(hash) <= n {
		return hash
	}
	return hash[:n]
}

// maxDetailField caps every client-controlled string copied into an audit row.
// A denial is written before any handler has validated the request, so path,
// User-Agent and package name here are whatever the caller sent: unbounded,
// they let an unauthenticated stranger choose how much disk each 403 costs.
const maxDetailField = 256

func truncateField(s string, max int) string {
	if len(s) <= max {
		return s
	}
	return s[:max] + "…"
}

// parseAPIPackagePath pulls the type and name out of /api/v1/packages/{type}
// and /api/v1/packages/{type}/{name}. The mutation gate runs before the mux,
// so r.PathValue is empty there and a denial would otherwise carry no subject.
func parseAPIPackagePath(path string) (pkgType, pkgName string) {
	rest, ok := strings.CutPrefix(path, "/api/v1/packages/")
	if !ok {
		return "", ""
	}
	parts := strings.Split(rest, "/")
	pkgType = truncateField(parts[0], maxDetailField)
	if len(parts) > 1 {
		pkgName = truncateField(parts[1], maxDetailField)
	}
	return pkgType, pkgName
}

// maxBodyCapture is the maximum number of bytes captured from request/response
// bodies at Trace level.
const maxBodyCapture = 64 * 1024

// RequestLogger returns middleware that logs HTTP requests using the provided
// slog.Logger. The amount of detail depends on the logger's configured level:
//
//   - Info:  method, path, status, duration, bytes, client IP
//   - Debug: + request headers, response headers
//   - Trace: + request body, response body (capped at 64KB, skips binary)
func RequestLogger(logger *slog.Logger) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			// Skip health checks.
			if r.URL.Path == "/healthz" {
				next.ServeHTTP(w, r)
				return
			}

			start := time.Now()

			// Capture request body at Trace level. The auth routes are left
			// out whole: their bodies are credentials, and redactBody reads
			// only a body that declares itself JSON, which curl and a
			// hand-written client often do not.
			traceBodies := logger.Enabled(r.Context(), logging.LevelTrace) && !strings.HasPrefix(r.URL.Path, authPathPrefix)
			var reqBody []byte
			if traceBodies && r.Body != nil && !isBinaryContentType(r.Header.Get("Content-Type")) {
				reqBody, _ = io.ReadAll(io.LimitReader(r.Body, maxBodyCapture))
				r.Body = io.NopCloser(io.MultiReader(
					strings.NewReader(string(reqBody)),
					r.Body,
				))
			}

			rec := &responseRecorder{ResponseWriter: w, statusCode: http.StatusOK}

			// Capture response body at Trace level.
			if traceBodies {
				rec.captureBody = true
			}

			next.ServeHTTP(rec, r)

			duration := time.Since(start)
			clientIP := ClientIP(r)

			// Info level: basic request details.
			if !logger.Enabled(r.Context(), slog.LevelInfo) {
				return
			}
			attrs := []slog.Attr{
				slog.String("method", r.Method),
				slog.String("path", r.URL.Path),
				slog.Int("status", rec.statusCode),
				slog.String("duration", formatDuration(duration)),
				slog.Int("bytes", rec.size),
				slog.String("client", clientIP),
			}

			// Debug level: add headers.
			if logger.Enabled(r.Context(), slog.LevelDebug) {
				attrs = append(attrs,
					slog.String("req_headers", formatHeaders(r.Header)),
					slog.String("resp_headers", formatHeaders(rec.Header())),
				)
			}

			// Trace level: add bodies.
			if logger.Enabled(r.Context(), logging.LevelTrace) {
				if len(reqBody) > 0 {
					attrs = append(attrs, slog.String("req_body", redactBody(r.Header.Get("Content-Type"), reqBody)))
				}
				if rec.captureBody && len(rec.body) > 0 && !isBinaryContentType(rec.Header().Get("Content-Type")) {
					attrs = append(attrs, slog.String("resp_body", redactBody(rec.Header().Get("Content-Type"), rec.body)))
				}
			}

			logger.LogAttrs(r.Context(), slog.LevelInfo, "http request", attrs...)
		})
	}
}

// responseRecorder wraps http.ResponseWriter to capture the status code,
// response size, and optionally the response body.
type responseRecorder struct {
	http.ResponseWriter
	statusCode  int
	size        int
	captureBody bool
	body        []byte
}

func (r *responseRecorder) WriteHeader(code int) {
	r.statusCode = code
	r.ResponseWriter.WriteHeader(code)
}

func (r *responseRecorder) Write(b []byte) (int, error) {
	n, err := r.ResponseWriter.Write(b)
	r.size += n
	if r.captureBody && len(r.body) < maxBodyCapture {
		remaining := maxBodyCapture - len(r.body)
		if n < remaining {
			remaining = n
		}
		r.body = append(r.body, b[:remaining]...)
	}
	return n, err
}

// Unwrap lets http.ResponseController reach the connection underneath. The
// git smart-HTTP route sets its own write deadline through one, and without
// this the call fails and the route falls back to the server-wide bound.
func (r *responseRecorder) Unwrap() http.ResponseWriter { return r.ResponseWriter }

// observeHijack records the status a refusal wrote on the raw connection, so
// the request log and the fetch audit see the 403 rather than the 200 this
// recorder starts from.
func (r *responseRecorder) observeHijack(status int) { r.statusCode = status }

// Flush implements http.Flusher for streaming responses.
func (r *responseRecorder) Flush() {
	if f, ok := r.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}

// redactedHeaders names the headers whose value is a credential. The name
// survives, so a debug log still answers "did this client send one"; the value
// never reaches the file, because these are the exact secrets bodega hands out.
//
// Read-path identity is what makes this a leak rather than a curiosity. Before
// it, the only Authorization headers arriving were operator mutations; now
// every package GET can carry a token and `bodega doctor --write-credentials`
// puts one on eight client hosts. A token holding write or admin in a log the
// journal group can read is a write credential (docs/threat-model.md).
// recordDenial states the same position for audit rows: no header is copied
// into one.
//
// Lowercase keys, matched after folding: http.Header canonicalizes what it
// parses, but formatHeaders is also handed response headers, which a handler
// may have set through the map directly.
var redactedHeaders = map[string]bool{
	"authorization":       true,
	"proxy-authorization": true,
	"cookie":              true,
	"set-cookie":          true,
}

// redactedValue replaces a credential rather than shortening it. A prefix or a
// hash would still be reversible against a token whose alphabet and length are
// published, which defeats the point of not writing it down.
const redactedValue = "[redacted]"

func formatHeaders(h http.Header) string {
	var sb strings.Builder
	for k, vs := range h {
		redact := redactedHeaders[strings.ToLower(k)]
		for _, v := range vs {
			if sb.Len() > 0 {
				sb.WriteString("; ")
			}
			sb.WriteString(k)
			sb.WriteString(": ")
			if redact {
				sb.WriteString(redactedValue)
				continue
			}
			sb.WriteString(v)
		}
	}
	return sb.String()
}

func formatDuration(d time.Duration) string {
	if d < time.Millisecond {
		return fmt.Sprintf("%.0fµs", float64(d.Microseconds()))
	}
	if d < time.Second {
		return fmt.Sprintf("%.1fms", float64(d.Microseconds())/1000)
	}
	return fmt.Sprintf("%.2fs", d.Seconds())
}

// AuditMiddleware records package fetch events to the audit database through
// q, so a keep-alive connection takes its next request without waiting for the
// row to commit. It only records events for package-serving routes (not
// /healthz or /api/v1/*). q may be nil, in which case the middleware is a
// no-op.
func AuditMiddleware(q *auditQueue) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		if q == nil {
			return next
		}
		db := q.db
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			path := r.URL.Path

			// Skip non-package routes. npm's bulk advisory POST records its
			// own npm_audit event; as a fetch it would count an advisory
			// query as an index read in package-serving stats.
			if path == "/healthz" || strings.HasPrefix(path, "/api/") || isNpmAuditBulk(r) {
				next.ServeHTTP(w, r)
				return
			}

			start := time.Now()
			rec := &responseRecorder{ResponseWriter: w, statusCode: http.StatusOK}
			served := &servedObject{}
			r = r.WithContext(context.WithValue(r.Context(), servedObjectCtxKey{}, served))
			next.ServeHTTP(rec, r)
			duration := time.Since(start)

			// Only audit successful package fetches.
			if rec.statusCode < 200 || rec.statusCode >= 400 {
				return
			}

			pkgType, pkgName, pkgVersion := parsePackagePath(path)
			if pkgType == "" {
				return
			}
			if pkgType == manifest.TypeOCI {
				// containerd names the registry in a query parameter, which
				// the path alone cannot see.
				pkgName, pkgVersion = parseOCIPackagePath(path, r.URL.Query().Get("ns"))
			}
			var details string
			if pkgType == manifest.TypeApt {
				pkgName, pkgVersion, details = aptFetchRow(path, q.aptReleaseFile)
			}

			// What reached the client's connection, headers excluded: a
			// client that hangs up mid-body is recorded with what it got.
			written := int64(rec.size)

			// 404s on package routes are deliberately not recorded: the
			// guard above has already discarded them, and apt probes several
			// optional index paths on every update, so recording them would
			// bury the fetches under noise no operator asked about.
			q.record(r.Context(), audit.Event{
				EventType:  audit.EventServeFetch,
				PkgType:    pkgType,
				PkgName:    pkgName,
				PkgVersion: pkgVersion,
				ClientIP:   ClientIP(r),
				Identity:   Identity(r),
				UserAgent:  r.UserAgent(),
				Status:     "success",
				DurationMs: duration.Milliseconds(),
				Details:    details,
				ObjectKey:  served.key,
				Digest:     servedDigest(r.Context(), db, served),
				Bytes:      &written,
				ServedFrom: served.from,
			}, func(err error) {
				q.logger.Error("audit write failed, serve_fetch not recorded — still serving",
					"event_type", audit.EventServeFetch, "key", served.key, "path", path, "error", err)
			})
		})
	}
}

// servedObject is what an artifact serve path tells AuditMiddleware about the
// bytes it handed over. The middleware writes the row but runs outside the
// handler that resolved the object, so it puts an empty slot in the request
// context and the handler fills it. A slot nobody filled is a response that
// served no stored artifact, and the row carries no key.
type servedObject struct {
	key    string
	digest string
	// index is set by a route serving metadata through a path that otherwise
	// records a key: apt's by-hash index files are immutable and cached like
	// a .deb, and are still an index.
	index bool
	// from is audit.ServedCacheHit or audit.ServedCacheMiss when the proxy
	// cache answered or filled this request, and "" for a catalog object.
	from string
}

type servedObjectCtxKey struct{}

// noteServed records the stored object this request served. digest is the
// one the caller holds a record of, or "" to have the middleware read the
// checksums row for key. A no-op outside AuditMiddleware.
func noteServed(r *http.Request, key, digest string) {
	if so, ok := r.Context().Value(servedObjectCtxKey{}).(*servedObject); ok && !so.index {
		so.key, so.digest = key, digest
	}
}

// noteCacheOutcome records whether the proxy cache answered this request
// (audit.CacheHit) or fetched it from upstream (audit.CacheMiss), for the
// serve_fetch row's served_from. It is set wherever the cache row for the
// same outcome is written, whether or not that row is recorded. A no-op
// outside AuditMiddleware.
func noteCacheOutcome(r *http.Request, status string) {
	if status != audit.CacheHit && status != audit.CacheMiss {
		return
	}
	if so, ok := r.Context().Value(servedObjectCtxKey{}).(*servedObject); ok {
		so.from = status
	}
}

// markIndexResponse declares that this request serves an index, so no
// noteServed further down attaches a key to it.
func markIndexResponse(r *http.Request) {
	if so, ok := r.Context().Value(servedObjectCtxKey{}).(*servedObject); ok {
		so.index = true
	}
}

// servedDigest is the digest the row carries: the handler's when it supplied
// one, otherwise the sha256 the checksums table recorded for the key. It never
// reads the object; a key nothing recorded a sha256 for gets "".
func servedDigest(ctx context.Context, db *audit.DB, so *servedObject) string {
	if so.key == "" {
		return ""
	}
	if d := normalizeSHA256(so.digest); d != "" {
		return d
	}
	cs, err := db.GetChecksum(ctx, so.key)
	if err != nil || cs == nil || !strings.EqualFold(cs.Algorithm, "sha256") {
		return ""
	}
	return normalizeSHA256(cs.Value)
}

// normalizeSHA256 returns d as lowercase hex, or "" when it is not a sha256
// hex digest: a blanked checksums row, or a value under another encoding,
// must not reach a column a host's report is compared against.
func normalizeSHA256(d string) string {
	d = strings.ToLower(d)
	if len(d) != 64 {
		return ""
	}
	for _, c := range d {
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return ""
		}
	}
	return d
}

// aptFetchRow is the name, version and details an apt serve_fetch row
// records for path. A pool file names its package and version. A by-hash
// path names the file the suite's last recorded Release digests under that
// SHA256, as {suite}/{path} without its compression suffix, and
// {suite}/{directory}/by-hash when releaseFile names none: the digest alone
// says nothing a reader can act on, and a name guessed from the directory
// would claim an index the bytes may not be. Any other path is its own name.
// details keeps the request, because the name alone no longer says which
// URL the client asked for.
func aptFetchRow(path string, releaseFile func(archive, codename, dir, sum string) string) (name, version, details string) {
	rest := strings.TrimPrefix(path, "/apt/")
	name = rest
	d := aptFetchDetails{RequestPath: path}
	archive, sub := "", rest
	if !strings.HasPrefix(rest, "dists/") && !strings.HasPrefix(rest, "pool/") {
		archive, sub, _ = strings.Cut(rest, "/")
	}
	if n, v := manifest.AptDebIdentity(rest[strings.LastIndexByte(rest, '/')+1:]); n != "" {
		name, version = n, v
	} else if codename, under, ok := strings.Cut(strings.TrimPrefix(sub, "dists/"), "/"); ok && strings.HasPrefix(sub, "dists/") && aptByHash(under) {
		d.ByHash = true
		name = aptByHashName(archive, codename, under, releaseFile)
	}
	b, _ := json.Marshal(d)
	return name, version, string(b)
}

// aptFetchDetails is the details blob of an apt serve_fetch row.
type aptFetchDetails struct {
	RequestPath string `json:"request_path"`
	ByHash      bool   `json:"by_hash,omitempty"`
}

// aptCompressionSuffixes are the extensions an archive publishes one index
// under; the row names the index, whichever form apt chose.
var aptCompressionSuffixes = []string{".gz", ".xz", ".bz2", ".lzma", ".lz4", ".zst"}

// aptByHashName names the by-hash entry under (a path below dists/{codename}/)
// by the file codename's last recorded Release digests under its SHA256, when
// that file sits in the directory the request named.
func aptByHashName(archive, codename, under string, releaseFile func(archive, codename, dir, sum string) string) string {
	dir := ""
	if i := strings.Index(under, "/by-hash"); i >= 0 {
		dir = under[:i]
	}
	unresolved := codename + "/by-hash"
	if dir != "" {
		unresolved = codename + "/" + dir + "/by-hash"
	}
	hashed := strings.TrimPrefix(under[len(dir):], "/")
	parts := strings.Split(hashed, "/")
	if releaseFile == nil || len(parts) != 3 || parts[1] != "SHA256" {
		return unresolved
	}
	rel := releaseFile(archive, codename, dir, parts[2])
	if rel == "" {
		return unresolved
	}
	for _, ext := range aptCompressionSuffixes {
		if trimmed, ok := strings.CutSuffix(rel, ext); ok {
			rel = trimmed
			break
		}
	}
	return codename + "/" + rel
}

// parsePackagePath extracts package type, name, and version from a request path.
// helmChartPath is parsePackagePath for a chart archive's filename, by the same
// two lines handleHelmChart runs, so the serve_fetch event names the chart and
// version the request path resolved. A rule of its own here recorded
// "cert-manager-1.14.0" at "rc.1" for a request the handler served as
// cert-manager 1.14.0-rc.1.
func helmChartPath(filename string) (pkgType, pkgName, pkgVersion string) {
	base, isChart := strings.CutSuffix(filename, ".tgz")
	if !isChart {
		return "helm", filename, ""
	}
	_, name, version := manifest.ParseKey(manifest.HelmChartKey(base, ""))
	return "helm", name, version
}

func parsePackagePath(path string) (pkgType, pkgName, pkgVersion string) {
	switch {
	case strings.HasPrefix(path, "/apt/"):
		name, version, _ := aptFetchRow(path, nil)
		return manifest.TypeApt, name, version
	case strings.HasPrefix(path, "/pypi/wheels/"):
		filename := strings.TrimPrefix(path, "/pypi/wheels/")
		parts := strings.SplitN(filename, "-", 3)
		if len(parts) >= 2 {
			return "pypi", parts[0], parts[1]
		}
		return "pypi", filename, ""
	case strings.HasPrefix(path, "/pypi/simple/"):
		name := strings.Trim(strings.TrimPrefix(path, "/pypi/simple/"), "/")
		return "pypi", name, ""
	case strings.HasPrefix(path, "/git/"):
		parts := strings.SplitN(strings.TrimPrefix(path, "/git/"), "/", 2)
		return "git", parts[0], ""
	case strings.HasPrefix(path, "/binaries/"):
		parts := strings.SplitN(strings.TrimPrefix(path, "/binaries/"), "/", 3)
		if len(parts) >= 2 {
			return "binary", parts[0], parts[1]
		}
		return "binary", strings.TrimPrefix(path, "/binaries/"), ""
	case strings.HasPrefix(path, "/go/"):
		full := strings.TrimPrefix(path, "/go/")
		if idx := strings.Index(full, "/@v/"); idx >= 0 {
			module := full[:idx]
			file := full[idx+4:]
			// Extract version from filename (e.g., "v1.30.0.zip" → "v1.30.0")
			if dot := strings.LastIndex(file, "."); dot > 0 && file != "list" {
				return "gomod", module, file[:dot]
			}
			return "gomod", module, ""
		}
		return "gomod", full, ""
	case strings.HasPrefix(path, "/helm/charts/"):
		return helmChartPath(strings.TrimPrefix(path, "/helm/charts/"))
	case strings.HasPrefix(path, "/helm/"):
		// /helm/{repo}/charts/{file} is a helm_upstreams repository's chart.
		if repo, file, ok := strings.Cut(strings.TrimPrefix(path, "/helm/"), "/charts/"); ok && repo != "" && !strings.Contains(repo, "/") {
			return helmChartPath(file)
		}
		return "helm", "index", ""
	case strings.HasPrefix(path, "/npm/"):
		full := strings.TrimPrefix(path, "/npm/")
		if idx := strings.Index(full, "/-/"); idx >= 0 {
			// Anchored on the package name, the way handleNpm derives the
			// version it stores under. Splitting at the last "-" instead read
			// "cli-1.0.0-rc.1.tgz" as version "rc.1", so the audit event named
			// a version the object key does not carry.
			pkgName := full[:idx]
			return "npm", pkgName, npmVersionFromTarball(pkgName, full[idx+3:])
		}
		return "npm", full, ""
	case strings.HasPrefix(path, "/cargo/"):
		full := strings.TrimPrefix(path, "/cargo/")
		// Crate download: <crate>/<version>/download
		if strings.HasSuffix(full, "/download") {
			parts := strings.SplitN(strings.TrimSuffix(full, "/download"), "/", 2)
			if len(parts) == 2 {
				return "cargo", parts[0], parts[1]
			}
		}
		// Sparse index lookup: trailing path segment is the crate name.
		parts := strings.Split(full, "/")
		return "cargo", parts[len(parts)-1], ""
	case strings.HasPrefix(path, "/rubygems/"):
		full := strings.TrimPrefix(path, "/rubygems/")
		switch {
		case strings.HasPrefix(full, "gems/"):
			if n, v := manifest.RubygemsGemIdentity(strings.TrimPrefix(full, "gems/")); n != "" {
				return "rubygems", n, v
			}
		case strings.HasPrefix(full, "info/"):
			return "rubygems", strings.TrimPrefix(full, "info/"), ""
		}
		return "rubygems", "", ""
	case strings.HasPrefix(path, "/composer/"):
		full := strings.TrimPrefix(path, "/composer/")
		switch {
		case strings.HasPrefix(full, "dist/"):
			// <vendor>/<package>/<version>/<reference>.<type>, decoded, so a
			// branch version's "/" is back in it: the version is everything
			// between the package and the last segment.
			if parts := strings.SplitN(strings.TrimPrefix(full, "dist/"), "/", 3); len(parts) == 3 {
				if i := strings.LastIndex(parts[2], "/"); i > 0 {
					return manifest.TypeComposer, parts[0] + "/" + parts[1], parts[2][:i]
				}
			}
		case strings.HasPrefix(full, "p2/"):
			name := strings.TrimSuffix(strings.TrimSuffix(strings.TrimPrefix(full, "p2/"), ".json"), "~dev")
			return manifest.TypeComposer, name, ""
		}
		return manifest.TypeComposer, "", ""
	case strings.HasPrefix(path, "/v2/"):
		name, version := parseOCIPackagePath(path, "")
		return manifest.TypeOCI, name, version
	case strings.HasPrefix(path, "/rpm/"):
		// A package path's filename names the package and its
		// version-release; the epoch is only in primary, and the row's object
		// key carries it. Metadata paths name no package.
		if strings.HasSuffix(path, ".rpm") {
			if n, v := manifest.RpmFileIdentity(path[strings.LastIndexByte(path, '/')+1:]); n != "" {
				return manifest.TypeRpm, n, v
			}
		}
		return manifest.TypeRpm, "", ""
	case strings.HasPrefix(path, "/maven/"):
		// A path the layout rejects still names the type, so a read token
		// scoped to another type is refused before the handler 404s it.
		if mp, ok := manifest.ParseMavenPath(strings.TrimPrefix(path, "/maven/")); ok {
			return manifest.TypeMaven, mp.Name(), mp.Version
		}
		return manifest.TypeMaven, "", ""
	case strings.HasPrefix(path, "/freebsd-profile/"):
		// The profile's filtered view of the same tree, one segment deeper.
		if _, rest, ok := strings.Cut(strings.TrimPrefix(path, "/freebsd-profile/"), "/"); ok {
			return parsePackagePath("/freebsd/" + rest)
		}
		return "freebsd", "", ""
	case strings.HasPrefix(path, "/freebsd/"):
		// <abi>/<repo>/<rest>, the same split the handler makes. The entry is
		// a repository, so the repository is the name and the ABI is the
		// version; the repopath below them names a package this server never
		// parses and has no manifest entry for.
		parts := strings.SplitN(strings.TrimPrefix(path, "/freebsd/"), "/", 3)
		if len(parts) >= 2 {
			return "freebsd", parts[1], parts[0]
		}
		return "freebsd", "", ""
	case strings.HasPrefix(path, "/distfiles/"):
		// The name handleDistfiles admits, with the @<environment> segment
		// the client measured dropped, as the manifest entry names it.
		name := strings.TrimPrefix(path, "/distfiles/")
		if rest, ok := strings.CutPrefix(name, "@"); ok && name != clientCheckPath {
			_, name, _ = strings.Cut(rest, "/")
		}
		return manifest.TypeDistfiles, name, ""
	}
	return "", "", ""
}

// LocalhostOnly returns true if every entry in nets is a loopback range. It is
// the test that decides whether the mutation API requires a Bearer token, so
// `bodega acl` answers it the same way the middleware does rather than
// re-deriving it.
func LocalhostOnly(nets []*net.IPNet) bool {
	for _, n := range nets {
		if !n.IP.IsLoopback() {
			return false
		}
	}
	return true
}

// MutationAuthMiddleware restricts POST, DELETE and PATCH requests to clients
// in the admin allow-list. When that list extends beyond localhost, a valid
// Bearer token is required, verified via SHA-256(token + pepper) against the
// hashes stored in the audit DB.
//
// Both the allow-list and the localhost-only test are evaluated per request:
// widening the list is exactly what turns the token requirement on, so a set
// captured at chain build time would leave a widened server still admitting
// unauthenticated mutations until it restarted.
//
// GET/HEAD/OPTIONS requests need no credential: the read path is open by
// design, not because a client could not authenticate. Every one of the eight
// can (see credentialFrom), and IdentityMiddleware reads what they send to
// attribute the request. The exceptions are the admin reads, which
// Server.requireAdmin gates with the same AdminPermits predicate this uses.
//
// The token routes (superadminPrefixes) are the exception to every tokenless
// path here: the open read path, the admin reads a host in admin_permit_cidr
// reaches with no credential, and the localhost-only posture's tokenless
// mutations. They mint, list and revoke the tokens that cast override votes,
// so each request to one needs a presented, unexpired token holding
// superadmin, in both postures, after the admin_permit_cidr check.
//
// A token that is presented is held to its scopes on every route, read or
// mutation, in both the localhost-only and the token-required posture:
// routeScope names what the route needs, and a token without it is refused
// with a 403 naming the missing scope. A credential matching no token on a
// read is no token at all, exactly as before scopes existed. A request whose
// token an OIDC exchange minted carries its principal into the context, so
// every audit row it writes names the subject and issuer.
//
// pushRoute names the routes inventory push sources registered, and the
// re-vet webhook. Those, beside git's upload-pack, skip the admin gate: hosts
// and threat feeds outside admin_permit_cidr post to them, and each handler
// authenticates its caller itself. A nil pushRoute exempts nothing.
func MutationAuthMiddleware(admin NetsFunc, auditDB *audit.DB, pepper string, logger *slog.Logger, pushRoute func(*http.Request) bool) func(http.Handler) http.Handler {
	return mutationAuth(admin, &tokenCache{db: auditDB, logger: logger}, auditDB, pepper, logger, pushRoute)
}

func mutationAuth(admin NetsFunc, tokens *tokenCache, auditDB *audit.DB, pepper string, logger *slog.Logger, pushRoute func(*http.Request) bool) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if typ := publishTypeOf(r); typ != "" {
				if r, ok := requirePublish(w, r, admin, tokens, auditDB, pepper, logger, typ); ok {
					next.ServeHTTP(w, r)
				}
				return
			}
			if isOCIPush(r) {
				if r, ok := requirePublish(w, r, admin, tokens, auditDB, pepper, logger, manifest.TypeOCI); ok {
					next.ServeHTTP(w, r)
				}
				return
			}
			if isPackageWrite(r) {
				next.ServeHTTP(w, r)
				return
			}
			if r.Method != http.MethodPost && r.Method != http.MethodDelete && r.Method != http.MethodPatch || isGitUploadPack(r) || isNpmAuditBulk(r) || isOCIRoute(r.URL.Path) {
				if isSuperadminRoute(r.URL.Path) {
					if !AdminPermits(admin.nets(), net.ParseIP(ClientIP(r))) {
						logger.Warn("admin endpoint blocked: IP not in admin_permit_cidr",
							"client_ip", ClientIP(r), "method", r.Method, "path", r.URL.Path)
						recordDenial(auditDB, r, audit.DenialAdminOnly, adminCIDRDenial)
						http.Error(w, "Forbidden: "+ClientIP(r)+" is outside admin_permit_cidr, which the token routes require whatever the credential; on the bodega host, bodega acl admin add {cidr} admits it", http.StatusForbidden)
						return
					}
					if r, ok := requireSuperadmin(w, r, tokens, auditDB, pepper, logger); ok {
						next.ServeHTTP(w, r)
					}
					return
				}
				if tok, ok := sessionTokenOf(r); ok {
					r = withToken(r, tok)
					if !authorizeScope(w, r, auditDB, logger, tok) {
						return
					}
				} else if cred, _ := credentialFrom(r); cred != "" {
					if tok := tokens.match(cred, pepper, time.Now()); tok != nil {
						r = withToken(r, *tok)
						if !authorizeScope(w, r, auditDB, logger, *tok) {
							return
						}
					}
				}
				next.ServeHTTP(w, r)
				return
			}
			if pushRoute != nil && pushRoute(r) {
				next.ServeHTTP(w, r)
				return
			}

			// Check IP against admin_permit_cidr.
			clientIP := net.ParseIP(ClientIP(r))
			if clientIP == nil {
				logger.Warn("mutation blocked: unparseable client IP", "remote", r.RemoteAddr)
				recordDenial(auditDB, r, audit.DenialUnparseableIP, nil)
				http.Error(w, "Forbidden", http.StatusForbidden)
				return
			}
			adminNets := admin.nets()
			if !AdminPermits(adminNets, clientIP) {
				logger.Warn("mutation blocked: IP not in admin_permit_cidr",
					"client_ip", clientIP.String(), "method", r.Method, "path", r.URL.Path)
				recordDenial(auditDB, r, audit.DenialIPNotPermitted, nil)
				http.Error(w, "Forbidden", http.StatusForbidden)
				return
			}

			if isSuperadminRoute(r.URL.Path) {
				if r, ok := requireSuperadmin(w, r, tokens, auditDB, pepper, logger); ok {
					next.ServeHTTP(w, r)
				}
				return
			}

			// If the allow-list goes beyond localhost, require a valid Bearer token.
			if LocalhostOnly(adminNets) {
				// No token is required here, but one may still be presented,
				// and a token must not pass where its scopes would be refused
				// on a widened server.
				if tok, ok := sessionTokenOf(r); ok {
					r = withToken(r, tok)
					if !authorizeScope(w, r, auditDB, logger, tok) {
						return
					}
				} else if auth, ok := bearerOf(r); ok {
					if tok := tokens.match(auth, pepper, time.Now()); tok != nil {
						r = withToken(r, *tok)
						if !authorizeScope(w, r, auditDB, logger, *tok) {
							return
						}
					}
				}
			} else {
				if len(tokens.all()) == 0 {
					logger.Warn("mutation blocked: no tokens configured for remote access",
						"client_ip", clientIP.String())
					recordDenial(auditDB, r, audit.DenialNoTokens, nil)
					http.Error(w, "Unauthorized — no tokens configured", http.StatusUnauthorized)
					return
				}

				matched, ok := sessionTokenPtr(r)
				if !ok {
					auth, ok := bearerOf(r)
					if !ok {
						logger.Warn("mutation blocked: no bearer credential",
							"client_ip", clientIP.String(), "method", r.Method, "path", r.URL.Path)
						recordDenial(auditDB, r, audit.DenialTokenMissing, nil)
						http.Error(w, "Unauthorized", http.StatusUnauthorized)
						return
					}

					matched = tokens.lookup(auth, pepper)
					if matched == nil {
						logger.Warn("mutation blocked: invalid token",
							"client_ip", clientIP.String(), "method", r.Method, "path", r.URL.Path)
						// A prefix of the peppered hash, never the credential: it
						// correlates a repeat caller across rows and is not
						// replayable without the pepper.
						recordDenial(auditDB, r, audit.DenialTokenInvalid,
							map[string]string{"hash_prefix": hashPrefix(audit.HashToken(auth, pepper))})
						http.Error(w, "Unauthorized", http.StatusUnauthorized)
						return
					}

					if matched.ExpiresAt != nil && matched.ExpiresAt.Before(time.Now()) {
						logger.Warn("mutation blocked: token expired",
							"token_id", matched.ID, "client_ip", clientIP.String())
						recordDenial(auditDB, r, audit.DenialTokenExpired,
							map[string]string{
								"token_id":   matched.ID,
								"expired_at": matched.ExpiresAt.UTC().Format(time.RFC3339),
							})
						http.Error(w, "Unauthorized — token expired", http.StatusUnauthorized)
						return
					}
				}

				r = withToken(r, *matched)
				if !authorizeScope(w, r, auditDB, logger, *matched) {
					return
				}

				// Update last_used asynchronously.
				if auditDB != nil {
					go func(id string) {
						_ = auditDB.UpdateTokenLastUsed(context.Background(), id)
					}(matched.ID)
				}
			}

			next.ServeHTTP(w, r)
		})
	}
}

// requireSuperadmin authenticates a request to a superadminPrefixes route,
// writing the 401 or 403 and its denial row when the request presents no
// token, one that matches nothing, an expired one, or one without
// superadmin. It returns the request carrying the token on success.
func requireSuperadmin(w http.ResponseWriter, r *http.Request, tokens *tokenCache, auditDB *audit.DB, pepper string, logger *slog.Logger) (*http.Request, bool) {
	if tok, ok := sessionTokenOf(r); ok {
		r = withToken(r, tok)
		return r, authorizeScope(w, r, auditDB, logger, tok)
	}
	auth, ok := bearerOf(r)
	if !ok {
		logger.Warn("token route blocked: no bearer credential",
			"client_ip", ClientIP(r), "method", r.Method, "path", r.URL.Path)
		recordDenial(auditDB, r, audit.DenialTokenMissing, map[string]string{"route": "tokens"})
		http.Error(w, fmt.Sprintf("Unauthorized: %s %s needs a token holding %s, sent as Authorization: Bearer <token>; "+
			"on the bodega host, bodega token list|generate|revoke needs none", r.Method, r.URL.Path, audit.ScopeSuperadmin),
			http.StatusUnauthorized)
		return r, false
	}
	matched := tokens.lookup(auth, pepper)
	if matched == nil {
		logger.Warn("token route blocked: invalid token",
			"client_ip", ClientIP(r), "method", r.Method, "path", r.URL.Path)
		recordDenial(auditDB, r, audit.DenialTokenInvalid,
			map[string]string{"hash_prefix": hashPrefix(audit.HashToken(auth, pepper))})
		http.Error(w, "Unauthorized: the bearer token matches no token on this server", http.StatusUnauthorized)
		return r, false
	}
	if matched.ExpiresAt != nil && matched.ExpiresAt.Before(time.Now()) {
		logger.Warn("token route blocked: token expired",
			"token_id", matched.ID, "client_ip", ClientIP(r))
		recordDenial(auditDB, r, audit.DenialTokenExpired,
			map[string]string{
				"token_id":   matched.ID,
				"expired_at": matched.ExpiresAt.UTC().Format(time.RFC3339),
			})
		http.Error(w, "Unauthorized — token expired", http.StatusUnauthorized)
		return r, false
	}
	r = withToken(r, *matched)
	if !authorizeScope(w, r, auditDB, logger, *matched) {
		return r, false
	}
	if auditDB != nil {
		go func(id string) {
			_ = auditDB.UpdateTokenLastUsed(context.Background(), id)
		}(matched.ID)
	}
	return r, true
}

// tokenCache holds the token hashes the gate compares against, reloaded on a
// TTL so a request costs no query, and at once when this process wrote the
// token table: a token an exchange minted is in use by the next request its
// CI job makes, and making that job wait out the TTL would read as a token
// that does not work.
type tokenCache struct {
	db     *audit.DB
	logger *slog.Logger

	mu     sync.Mutex
	hashes []audit.TokenHash
	at     time.Time
	gen    uint64
}

const tokenCacheTTL = 30 * time.Second

func (c *tokenCache) all() []audit.TokenHash {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.db == nil {
		return nil
	}
	gen := c.db.TokenGeneration()
	if time.Since(c.at) < tokenCacheTTL && c.hashes != nil && gen == c.gen {
		return c.hashes
	}
	hashes, err := c.db.GetTokenHashes(context.Background())
	if err != nil {
		c.logger.Error("failed to load token hashes", "error", err)
		return c.hashes // stale cache on error
	}
	c.hashes, c.at, c.gen = hashes, time.Now(), gen
	return hashes
}

// lookup returns the token cred hashes to, expired or not, or nil.
func (c *tokenCache) lookup(cred, pepper string) *audit.TokenHash {
	return findHash(c.all(), audit.HashToken(cred, pepper))
}

// match is lookup for a token still in force: an expired token is no token.
func (c *tokenCache) match(cred, pepper string, now time.Time) *audit.TokenHash {
	h := c.lookup(cred, pepper)
	if h == nil || (h.ExpiresAt != nil && h.ExpiresAt.Before(now)) {
		return nil
	}
	return h
}

func findHash(hashes []audit.TokenHash, incoming string) *audit.TokenHash {
	for i := range hashes {
		if subtle.ConstantTimeCompare([]byte(incoming), []byte(hashes[i].Hash)) == 1 {
			h := hashes[i]
			return &h
		}
	}
	return nil
}

// bearerOf returns the request's Bearer credential, read the way the
// token-required branch reads it.
func bearerOf(r *http.Request) (string, bool) {
	h := r.Header.Get("Authorization")
	auth := strings.TrimPrefix(h, "Bearer ")
	if auth == "" || auth == h {
		return "", false
	}
	return auth, true
}

// adminPrefixes are the routes the admin scope reaches: policies, the audit
// trail, the resolved configuration, the per-host inventory, traffic and
// profile views, the installed count of each advisory, and anything under the override and queue paths that is neither a
// vote nor a list. Every route here, and every superadmin and approve route,
// is also behind admin_permit_cidr.
//
// Requesting an override is a write: the second person approving is the act
// the approve scope separates from the first.
var adminPrefixes = []string{
	"/api/v1/policies", "/api/v1/audit", "/api/v1/config",
	"/api/v1/inventory", "/api/v1/profiles/", "/api/v1/overrides/", "/api/v1/queue",
	"/api/v1/stats/hosts", "/api/v1/advisories/installed",
}

// superadminPrefixes are token minting, listing and revocation. Whoever can
// mint a token can mint a second voter, so this sits apart from admin and
// approve. For the same reason these routes are the exception to every
// tokenless path mutationAuth allows: a caller presenting no token must not
// reach the routes that mint, list and revoke voters, in either posture.
var superadminPrefixes = []string{"/api/v1/tokens"}

func isSuperadminRoute(p string) bool {
	return slices.ContainsFunc(superadminPrefixes, func(pre string) bool { return strings.HasPrefix(p, pre) })
}

// approveVerbs are the votes under each prefix, <prefix><id>/<verb>.
// Approving a queue row writes an allow-list rule or edits a profile, so it
// grants an exception the way an override vote does.
var approveVerbs = map[string][]string{
	"/api/v1/overrides/": {"approve", "reject"},
	"/api/v1/queue/":     {"approve", "dismiss"},
}

// reviewLists are reads that admin or approve reaches: an approver needs the
// pending rows to vote on, and an operator the record of what was granted.
// Each names every requester, so neither is a plain read.
var reviewLists = []string{"/api/v1/overrides", "/api/v1/queue"}

// routeScope names the scopes a request may present, any one of which
// suffices, and the package type it is for, "" when the route is not tied to
// one type. No scope is a route no token scope governs: the health probe and
// the token exchange itself.
//
// Bulk import is write with no type here, because its body can name several;
// handleBulkImport holds each entry to the token's types.
func routeScope(r *http.Request) (scopes []string, pkgType string) {
	p := r.URL.Path
	if p == "/healthz" || strings.HasPrefix(p, authPathPrefix) || isWebShell(r) {
		return nil, ""
	}
	if typ := publishTypeOf(r); typ != "" {
		return []string{audit.ScopeWrite}, typ
	}
	isRead := r.Method != http.MethodPost && r.Method != http.MethodDelete && r.Method != http.MethodPatch || isGitUploadPack(r) || isNpmAuditBulk(r) || isOCIRoute(p)
	if isSuperadminRoute(p) {
		return []string{audit.ScopeSuperadmin}, ""
	}
	if isApproveVote(p) {
		return []string{audit.ScopeApprove}, ""
	}
	if isRead && slices.Contains(reviewLists, p) {
		return []string{audit.ScopeAdmin, audit.ScopeApprove}, ""
	}
	for _, pre := range adminPrefixes {
		if strings.HasPrefix(p, pre) {
			return []string{audit.ScopeAdmin}, ""
		}
	}
	if isRead && isMavenDeployRead(r) {
		return []string{audit.ScopeRead, audit.ScopeWrite}, manifest.TypeMaven
	}
	if isRead && isNpmPublishRead(r) {
		return []string{audit.ScopeRead, audit.ScopeWrite}, manifest.TypeNpm
	}
	if isOCIPush(r) {
		return []string{audit.ScopeWrite}, manifest.TypeOCI
	}
	if isOCIRoute(p) && r.Method != http.MethodGet && r.Method != http.MethodHead {
		// Every other write under /v2/ is answered 405 whatever the token,
		// and a 403 first would send the client for a token that changes
		// nothing.
		return nil, ""
	}
	if ociLocalRead(r) {
		return []string{audit.ScopeRead, audit.ScopeWrite}, manifest.TypeOCI
	}
	if isRead {
		return []string{audit.ScopeRead}, scopeTypeOf(p)
	}
	t, _ := parseAPIPackagePath(p)
	if t == "import" {
		t = ""
	}
	return []string{audit.ScopeWrite}, t
}

// isWebShell reports whether r reads the web page or its favicon. /stats is
// the same page under a path its script opens the stats view for. All are
// the same embedded bytes for every caller, anonymous included, and carry no
// package or host data; the page fetches that through the API, where scope
// applies. Holding them to read would leave a signed-in admin-only token with
// no page and so no sign-out control.
func isWebShell(r *http.Request) bool {
	return (r.Method == http.MethodGet || r.Method == http.MethodHead) &&
		(r.URL.Path == "/" || r.URL.Path == "/favicon.ico" || r.URL.Path == "/stats")
}

func isApproveVote(p string) bool {
	for pre, verbs := range approveVerbs {
		rest, ok := strings.CutPrefix(p, pre)
		if !ok {
			continue
		}
		id, verb, ok := strings.Cut(rest, "/")
		return ok && id != "" && slices.Contains(verbs, verb)
	}
	return false
}

// isMavenDeployRead reports a GET or HEAD of a maven-metadata.xml or one of
// its checksums. `mvn deploy` and Gradle's maven-publish read the artifact's
// current metadata before writing their merged copy, so a token that can
// deploy has to be able to read it, and write:maven reaches it as read:maven
// does. Only the metadata: a write token still cannot download an artifact.
func isMavenDeployRead(r *http.Request) bool {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		return false
	}
	p, ok := strings.CutPrefix(r.URL.Path, "/maven/")
	if !ok {
		return false
	}
	mp, ok := manifest.ParseMavenPath(p)
	return ok && mp.Metadata && mp.Companion != "asc"
}

// isNpmPublishRead reports a GET or HEAD of an npm packument. When the
// registry refuses a publish with 409, npm reads the name's packument before
// it reports, and a 403 on that read is what the user sees: "forbidden by
// your security policy" in place of the conflict. So write:npm reaches the
// packument as read:npm does. Only the packument: a write token still cannot
// download a tarball, and npm's own "-/" endpoints stay read-only.
func isNpmPublishRead(r *http.Request) bool {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		return false
	}
	name, ok := strings.CutPrefix(r.URL.Path, "/npm/")
	return ok && name != "" && !strings.HasPrefix(name, "-/") && !strings.Contains(name, "/-/")
}

// scopeTypeOf is the package type a read path serves, or "".
func scopeTypeOf(p string) string {
	if t, _ := parseAPIPackagePath(p); t != "" {
		return t
	}
	if strings.HasPrefix(p, "/distfiles/") {
		return manifest.TypeDistfiles
	}
	t, _, _ := parsePackagePath(p)
	return t
}

// authorizeScope answers whether tok's scopes reach this route, writing the
// 403 and the audit row when they do not.
func authorizeScope(w http.ResponseWriter, r *http.Request, auditDB *audit.DB, logger *slog.Logger, tok audit.TokenHash) bool {
	need, typ := routeScope(r)
	if len(need) == 0 {
		return true
	}
	scopes, err := audit.ParseScopes(tok.Scope)
	if err == nil && slices.ContainsFunc(need, func(n string) bool { return scopes.Allows(n, typ) }) {
		return true
	}
	// Write reaches a few package reads only so a publishing client can finish
	// its own exchange; the scope a reader is missing there is still read, and
	// naming write as well would send them for the wrong token.
	if slices.Contains(need, audit.ScopeRead) {
		need = []string{audit.ScopeRead}
	}
	missing := make([]string, len(need))
	for i, n := range need {
		missing[i] = missingScope(n, typ)
	}
	refuseScope(w, r, auditDB, logger, tok, strings.Join(missing, " or "))
	return false
}

func missingScope(need, typ string) string {
	if typ == "" {
		return need
	}
	return need + ":" + typ
}

// refuseScope answers a token presented on a route its scopes do not reach,
// naming the scope it lacks and the scopes it holds, so the operator knows
// which credential to mint.
func refuseScope(w http.ResponseWriter, r *http.Request, auditDB *audit.DB, logger *slog.Logger, tok audit.TokenHash, missing string) {
	logger.Warn("request blocked: token scope does not reach this route",
		"token_id", tok.ID, "scope", tok.Scope, "missing", missing, "method", r.Method, "path", r.URL.Path)
	recordDenial(auditDB, r, audit.DenialTokenScope,
		map[string]string{"token_id": tok.ID, "scope": tok.Scope, "missing_scope": missing})
	msg := fmt.Sprintf("Forbidden: token %s lacks scope %q, which %s %s needs; it holds %q",
		tok.ID, missing, r.Method, r.URL.Path, tok.Scope)
	if tok.Scope == audit.ScopeInventory {
		msg += fmt.Sprintf(", which reaches only reads and the inventory push routes under %s", inventory.RoutePrefix)
	}
	http.Error(w, msg, http.StatusForbidden)
}

// withToken carries the authenticated token's scopes into the request
// context for a handler that checks per item (bulk import), and an exchanged
// token's subject and issuer, where audit.DB.Record and RecordAdmission read
// them.
func withToken(r *http.Request, tok audit.TokenHash) *http.Request {
	ctx := r.Context()
	if sc, err := audit.ParseScopes(tok.Scope); err == nil {
		ctx = context.WithValue(ctx, tokenScopesKey{}, sc)
	}
	if p, ok := tok.Principal(); ok {
		ctx = audit.WithPrincipal(ctx, p)
	}
	ctx = context.WithValue(ctx, tokenIDKey{}, tok.ID)
	return r.WithContext(ctx)
}

type tokenIDKey struct{}

// tokenIDOf returns the id of the token, presented or behind a session, that
// authenticated r, and "" when none did.
func tokenIDOf(r *http.Request) string {
	id, _ := r.Context().Value(tokenIDKey{}).(string)
	return id
}

// principalMiddleware attaches the principal of an exchanged token to the
// request before anything that writes an audit row on its own: the /client/
// boundary and the gate's refusals that precede its token check. Without it
// those rows are anonymous for a request whose token names a workflow or a
// person. It attaches the principal alone; scopes are the gate's to grant.
//
// It also keeps the matched token, for overrideCaller to hold to the route's
// scope: an exchanged token has no identity binding to look it up through.
//
// It runs inside DenyListMiddleware, so a deny-listed peer costs no hash, and
// it shares the gate's cache, so a token is loaded once per refresh.
func principalMiddleware(tokens *tokenCache, pepper string) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			tok, _ := sessionTokenPtr(r)
			if tok == nil {
				if cred, _ := credentialFrom(r); cred != "" {
					tok = tokens.match(cred, pepper, time.Now())
				}
			}
			if tok != nil {
				if p, ok := tok.Principal(); ok {
					ctx := audit.WithPrincipal(r.Context(), p)
					r = r.WithContext(context.WithValue(ctx, principalTokenKey{}, *tok))
				}
			}
			next.ServeHTTP(w, r)
		})
	}
}

type principalTokenKey struct{}

// principalTokenOf returns the exchanged token principalMiddleware matched
// on r, and false when r carried none.
func principalTokenOf(r *http.Request) (audit.TokenHash, bool) {
	tok, ok := r.Context().Value(principalTokenKey{}).(audit.TokenHash)
	return tok, ok
}

type tokenScopesKey struct{}

// tokenScopesOf returns the scopes of the token that authenticated r, and
// false when no token did.
func tokenScopesOf(r *http.Request) (audit.Scopes, bool) {
	sc, ok := r.Context().Value(tokenScopesKey{}).(audit.Scopes)
	return sc, ok
}

// SecurityHeadersMiddleware adds standard security headers to every response.
//
// HSTS follows externalScheme rather than r.TLS. A deployment behind a
// terminating proxy has r.TLS nil on every request while every client speaks
// https, so gating on the listener sent the header nowhere it was needed and
// left the documented https deployment with no HSTS at all. publicScheme may
// be nil for a caller with no configuration in hand.
func SecurityHeadersMiddleware(publicScheme func() string) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			h := w.Header()
			h.Set("X-Content-Type-Options", "nosniff")
			h.Set("X-Frame-Options", "DENY")
			h.Set("Referrer-Policy", "strict-origin-when-cross-origin")
			h.Set("Content-Security-Policy",
				"default-src 'self'; style-src 'self' 'unsafe-inline'; script-src 'self' 'unsafe-inline'")
			configured := ""
			if publicScheme != nil {
				configured = publicScheme()
			}
			if externalScheme(r, configured) == "https" {
				h.Set("Strict-Transport-Security", "max-age=63072000; includeSubDomains")
			}
			next.ServeHTTP(w, r)
		})
	}
}

func isBinaryContentType(ct string) bool {
	if ct == "" {
		return false
	}
	ct = strings.ToLower(ct)
	return strings.HasPrefix(ct, "application/octet-stream") ||
		strings.HasPrefix(ct, "application/zip") ||
		strings.HasPrefix(ct, "application/gzip") ||
		strings.HasPrefix(ct, "application/x-") ||
		strings.HasPrefix(ct, "image/") ||
		strings.HasPrefix(ct, "audio/") ||
		strings.HasPrefix(ct, "video/") ||
		strings.Contains(ct, "debian")
}

// requestScheme reports the scheme the client used, which is not always the
// one this listener answered on. Behind a TLS-terminating proxy r.TLS is nil
// on every request, so reading it alone prints http:// for a deployment that
// is https everywhere a client can see.
//
// X-Forwarded-Proto is honored only from a trusted peer, on the same rule
// resolveClientIP applies to X-Real-IP: a header any client can set decides
// nothing by itself. An untrusted peer gets the listener's own answer.
func requestScheme(r *http.Request) string {
	if r.TLS != nil {
		return "https"
	}
	if p, ok := forwardedProto(r); ok && p == "https" {
		return "https"
	}
	return "http"
}

// forwardedProto returns the first X-Forwarded-Proto value, lowercased, when
// a trusted peer sent one. ok is false for an absent header or an untrusted
// peer, whose claim decides nothing.
func forwardedProto(r *http.Request) (proto string, ok bool) {
	proto = r.Header.Get("X-Forwarded-Proto")
	if proto == "" || !peerIsTrusted(r, trustedNetsFor(r)) {
		return "", false
	}
	if i := strings.Index(proto, ","); i >= 0 {
		proto = proto[:i]
	}
	return strings.ToLower(strings.TrimSpace(proto)), true
}

// externalScheme reports the scheme clients use to reach this server.
//
// public_url outranks the request: only the operator knows the name a proxy
// publishes, and a request answers for the listener it arrived on. With none
// set the request answers for itself, which honors X-Forwarded-Proto from a
// trusted peer and nothing from anyone else.
func externalScheme(r *http.Request, configured string) string {
	if configured != "" {
		return configured
	}
	return requestScheme(r)
}

// peerIsTrusted reports whether the direct peer is one of nets, ignoring every
// forwarded header. It answers "may this connection speak for another".
func peerIsTrusted(r *http.Request, nets []*net.IPNet) bool {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
	}
	ip := net.ParseIP(host)
	return ip != nil && isTrusted(ip, nets)
}

// isGitUploadPack reports whether a request is the read half of a git clone.
//
// The verb is the only thing this middleware can see, and git smart-HTTP puts
// a read behind a POST: pack negotiation does not fit in a URL. Gating it as a
// mutation would mean every `git clone` needs an admin token, which is not what
// a read-only mirror is for.
//
// git-receive-pack is deliberately not exempt. A push arrives as a POST and
// meets the admin gate here, ahead of the handler's own refusal and the
// http.receivepack=false in every mirror.
func isGitUploadPack(r *http.Request) bool {
	return r.Method == http.MethodPost &&
		strings.HasPrefix(r.URL.Path, "/git/") &&
		strings.HasSuffix(r.URL.Path, "/git-upload-pack")
}

// redactedBodyKeys are the JSON keys whose values are credentials. Matched
// case-insensitively at any depth.
//
// Keyed rather than routed on purpose. POST /api/v1/tokens returns the
// plaintext token in its body because that is the one moment it can be read
// (handleCreateToken), and a route list would have to be extended by whoever
// later adds a route returning a signing key or a session — which is the
// remembering that put the token in the journal in the first place. The key
// travels with the value.
var redactedBodyKeys = map[string]bool{
	"token":         true,
	"id_token":      true,
	"access_token":  true,
	"refresh_token": true,
	"secret":        true,
	"password":      true,
	"private_key":   true,
	"signing_key":   true,
	"session":       true,
}

// redactBody renders a captured body for the trace log with credential values
// replaced.
//
// A well-formed JSON body is decoded and walked, which is exact. One that does
// not decode is scrubbed textually against the same key set rather than
// withheld: maxBodyCapture truncates at 64KB and a handler may answer with a
// JSON content type over something that is not JSON, and both are cases trace
// level exists to show. Withholding them would leave the operator debugging a
// malformed request with nothing to look at. The textual pass matches the key,
// which on a truncated document is still present ahead of the value it names.
//
// Non-JSON bodies pass through, which is what every body did before this.
func redactBody(contentType string, body []byte) string {
	if !isJSONContentType(contentType) {
		return string(body)
	}
	var v any
	if err := json.Unmarshal(body, &v); err == nil {
		if out, mErr := json.Marshal(redactJSONValue(v)); mErr == nil {
			return string(out)
		}
	}
	return string(credentialKeyPattern.ReplaceAll(body, []byte(`"${1}":"`+redactedValue+`"`)))
}

// credentialKeyPattern matches a JSON credential key and whatever follows it up
// to the end of its string value, tolerating a value the capture cut short. It
// is the fallback for a body json.Unmarshal refused; the decoded walk is what
// runs when there is a document to walk.
var credentialKeyPattern = regexp.MustCompile(`(?i)"(` + redactedKeyAlternation() + `)"\s*:\s*"(?:[^"\\]|\\.)*"?`)

// redactedKeyAlternation renders redactedBodyKeys as a regexp alternation,
// longest first so a prefix key cannot shadow a longer one.
func redactedKeyAlternation() string {
	keys := make([]string, 0, len(redactedBodyKeys))
	for k := range redactedBodyKeys {
		keys = append(keys, regexp.QuoteMeta(k))
	}
	sort.Slice(keys, func(i, j int) bool {
		if len(keys[i]) != len(keys[j]) {
			return len(keys[i]) > len(keys[j])
		}
		return keys[i] < keys[j]
	})
	return strings.Join(keys, "|")
}

// redactJSONValue walks a decoded JSON document replacing the values of
// redactedBodyKeys. Nested objects and arrays are walked, because a credential
// nested under a wrapper is the same credential.
func redactJSONValue(v any) any {
	switch t := v.(type) {
	case map[string]any:
		out := make(map[string]any, len(t))
		for k, val := range t {
			if redactedBodyKeys[strings.ToLower(k)] {
				out[k] = redactedValue
				continue
			}
			out[k] = redactJSONValue(val)
		}
		return out
	case []any:
		out := make([]any, len(t))
		for i, val := range t {
			out[i] = redactJSONValue(val)
		}
		return out
	}
	return v
}

// isJSONContentType reports whether a Content-Type names a JSON body, covering
// the +json structured-suffix forms an API may answer with.
func isJSONContentType(ct string) bool {
	if i := strings.IndexByte(ct, ';'); i >= 0 {
		ct = ct[:i]
	}
	ct = strings.ToLower(strings.TrimSpace(ct))
	return ct == "application/json" || ct == "text/json" || strings.HasSuffix(ct, "+json")
}
