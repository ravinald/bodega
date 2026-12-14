package server

import (
	"context"
	"errors"
	"net/http"
	"sync"
	"time"

	"github.com/ravinald/bodega/internal/audit"
	"github.com/ravinald/bodega/internal/stats"
	"github.com/ravinald/bodega/internal/storage"
)

const (
	// statsCacheTTL is how long one window's report is reused. A dashboard
	// left open polls it, and each answer is a scan of the window's rows.
	statsCacheTTL = 60 * time.Second

	// storageUsageEvery is how often the server walks its backends. A walk is
	// a listing per type prefix per backend, which on an object store is
	// billed and on a large tree takes minutes, so no request ever starts one.
	storageUsageEvery = 15 * time.Minute
)

// statsState holds what GET /api/v1/stats serves from: the last storage
// measurement and a short-lived report per window.
type statsState struct {
	mu      sync.Mutex
	usage   *storage.UsageReport
	reports map[string]cachedStats
}

type cachedStats struct {
	rep stats.Report
	at  time.Time
}

func (st *statsState) storage() *storage.UsageReport {
	st.mu.Lock()
	defer st.mu.Unlock()
	return st.usage
}

// RefreshStorageUsage measures what every backend holds per package type and
// keeps it for the stats routes. Start runs it on storageUsageEvery; it is
// exported so a caller holding a Server without Start (a test) can take the
// measurement the timer would.
func (s *Server) RefreshStorageUsage(ctx context.Context) {
	start := time.Now()
	u := stats.MeasureStorage(ctx, s.stores)
	if u == nil {
		return
	}
	s.stats.mu.Lock()
	s.stats.usage = u
	s.stats.reports = nil
	s.stats.mu.Unlock()
	for _, um := range u.Unmeasured {
		s.logger.Warn("storage usage not measured for a backend; its types read unknown on /stats", "backend", um.Backend, "reason", um.Reason)
	}
	s.logger.Info("storage usage measured", "elapsed", time.Since(start).Round(time.Millisecond))
}

// storageUsageLoop measures at start and then every storageUsageEvery until
// ctx ends.
func (s *Server) storageUsageLoop(ctx context.Context) {
	s.RefreshStorageUsage(ctx)
	t := time.NewTicker(storageUsageEvery)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			s.RefreshStorageUsage(ctx)
		}
	}
}

// handleAPIStats answers what this server served over a window and what its
// storage holds. It names no host, so it sits under read; the per-host view
// is handleAPIStatsHosts, under admin.
func (s *Server) handleAPIStats(w http.ResponseWriter, r *http.Request) {
	win, err := stats.Window(r.URL.Query().Get("window"))
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	now := win.Until
	s.stats.mu.Lock()
	if c, ok := s.stats.reports[win.Name]; ok && now.Sub(c.at) < statsCacheTTL && !now.Before(c.at) {
		s.stats.mu.Unlock()
		writeJSON(w, http.StatusOK, c.rep)
		return
	}
	s.stats.mu.Unlock()

	rep, err := stats.Build(r.Context(), s.auditDB, win, s.stats.storage())
	switch {
	case errors.Is(err, stats.ErrNoAuditDB):
		writeJSON(w, http.StatusServiceUnavailable, rep)
		return
	case audit.IsUnqueryable(err):
		// 501, as GET /api/v1/audit answers: the sink keeps no table, and
		// zeros in its place would read as a server that served nothing.
		writeJSON(w, http.StatusNotImplemented, rep)
		return
	case err != nil:
		s.logger.Error("stats query failed", "error", err)
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "internal error"})
		return
	}
	s.stats.mu.Lock()
	if s.stats.reports == nil {
		s.stats.reports = map[string]cachedStats{}
	}
	s.stats.reports[win.Name] = cachedStats{rep: rep, at: now}
	s.stats.mu.Unlock()
	writeJSON(w, http.StatusOK, rep)
}

// handleAPIStatsHosts answers which hosts pulled what over a window. It names
// hosts and addresses, so it is an admin read behind admin_permit_cidr.
func (s *Server) handleAPIStatsHosts(w http.ResponseWriter, r *http.Request) {
	if !s.requireAdmin(w, r) {
		return
	}
	if s.auditDB == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "audit database not configured"})
		return
	}
	if !s.auditDB.EventsQueryable() {
		writeJSON(w, http.StatusNotImplemented, map[string]string{
			"error": (&audit.UnqueryableSinkError{Sink: s.auditDB.SinkName(), Op: "the per-host traffic this endpoint returns"}).Error(),
			"sink":  s.auditDB.SinkName(),
		})
		return
	}
	q := r.URL.Query()
	win, err := stats.Window(q.Get("window"))
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	f := audit.HostFilter{Identity: q.Get("identity"), ClientIP: q.Get("client"), PkgType: q.Get("pkg_type"), PkgName: q.Get("name")}
	if f.PkgName != "" && f.PkgType == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "name filters a package, so it needs pkg_type as well"})
		return
	}
	rep, err := stats.Hosts(r.Context(), s.auditDB, win, f)
	if err != nil {
		s.logger.Error("stats hosts query failed", "error", err)
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "internal error"})
		return
	}
	writeJSON(w, http.StatusOK, rep)
}
