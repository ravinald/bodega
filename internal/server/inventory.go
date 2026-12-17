package server

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/ravinald/bodega/internal/audit"
	"github.com/ravinald/bodega/internal/clientconf"
	"github.com/ravinald/bodega/internal/config"
	"github.com/ravinald/bodega/internal/inventory"
	"github.com/ravinald/bodega/internal/inventory/osquery"
	"github.com/ravinald/bodega/internal/inventory/reconcile"
	"github.com/ravinald/bodega/internal/manifest"

	// Inventory source types. One import per type is its registration.
	_ "github.com/ravinald/bodega/internal/inventory/cyclonedx"
)

// setupInventory builds the inventory frame from inventory_sources. Load has
// already validated the section; this runs it again because a Config built in
// code never passed through Load, and an error is held for Start to refuse on.
func (s *Server) setupInventory() {
	instances, err := inventory.Configure(s.cfg.InventorySources)
	if err != nil {
		s.inventoryErr = err
		return
	}
	s.inventory = inventory.NewFrame(instances, s.auditDB, inventoryCredentials{s}, s.logger)
	s.inventory.OnRefusal = func(r *http.Request, reason string, details map[string]string) {
		recordDenial(s.auditDB, r, reason, details)
	}
	s.inventory.OnServed = func(r *http.Request, identity string, details map[string]string) {
		recordInventoryServed(s.auditDB, r, identity, details)
	}
	s.reconciler = s.newReconciler(instances)
	s.inventory.OnReport = s.reconciler.Ingested
	s.inventory.HashSecret = func(secret string) (string, error) {
		if s.pepper == "" {
			return "", errors.New("this server loaded no pepper, so it cannot check a secret minted against one")
		}
		return audit.HashToken(secret, s.pepper), nil
	}
	for _, inst := range instances {
		if src, ok := inst.Source.(*osquery.Source); ok {
			src.SetScanDirs(s.osqueryDirsForIdentity)
		}
		s.logger.Info("inventory source configured", "instance", inst.Name,
			"type", inst.Source.Type(), "mode", inst.Source.Mode(), "enabled", inst.Enabled)
	}
}

// recordInventoryServed writes the serve_fetch row for an inventory route
// that answered a client: osqueryd's config fetch. AuditMiddleware leaves
// every /api/ path out, because the rest of the API is operators and tools
// rather than hosts, so the one route a host polls records its own row, under
// the source's instance as the name, rather than the exclusion being lifted.
func recordInventoryServed(db *audit.DB, r *http.Request, identity string, details map[string]string) {
	if db == nil || !db.ShouldRecord(audit.EventServeFetch) {
		return
	}
	extra := map[string]string{"method": r.Method, "path": truncateField(r.URL.Path, maxDetailField)}
	for k, v := range details {
		extra[k] = truncateField(v, maxDetailField)
	}
	blob, err := json.Marshal(extra)
	if err != nil {
		blob = []byte("{}")
	}
	ctx, cancel := auditContext(r)
	defer cancel()
	_ = db.Record(ctx, audit.Event{
		EventType: audit.EventServeFetch,
		PkgType:   clientconf.SystemOsquery,
		PkgName:   details["instance"],
		ClientIP:  ClientIP(r),
		Identity:  identity,
		UserAgent: truncateField(r.UserAgent(), maxDetailField),
		Status:    "success",
		Details:   string(blob),
	})
}

// freeBSDPlanTags are the pkg repository names planFreeBSD writes for any
// ABI. A component's report carries no ABI, so a host is held to every
// repository this server would configure on some FreeBSD host, not only the
// one matching its own release.
func (s *Server) freeBSDPlanTags(context.Context) ([]string, error) {
	repos := s.freeBSDStatusFor(nil).Repos
	out := make([]string, 0, len(repos))
	for _, r := range repos {
		out = append(out, r.Tag)
	}
	return out, nil
}

// newReconciler reads the same store and instances the frame was built with,
// so a report is classified against the catalog this server serves.
func (s *Server) newReconciler(instances []*inventory.Instance) *reconcile.Reconciler {
	rc := &reconcile.Reconciler{DB: s.auditDB, Instances: instances, Logger: s.logger, PublicURL: s.cfg.ResolvePublicURL("")}
	if s.store != nil {
		rc.Catalog = s.store
		rc.FreeBSDRepos = s.freeBSDPlanTags
	}
	return rc
}

// inventoryHealth is the status block's inventory counts, nil when no
// source is configured or the store cannot answer. A failure is logged and
// leaves the server healthy: the counts describe the hosts, not whether
// bodega can serve them.
func (s *Server) inventoryHealth(ctx context.Context) *reconcile.Health {
	if s.auditDB == nil || s.reconciler == nil || len(s.reconciler.Instances) == 0 {
		return nil
	}
	h, err := s.reconciler.Health(ctx)
	if err != nil {
		s.logger.Error("could not count inventory hosts for the status", "error", err)
		return nil
	}
	return &h
}

// inventoryReadable gates the inventory reads: requireAdmin, then a store to
// read from.
func (s *Server) inventoryReadable(w http.ResponseWriter, r *http.Request) bool {
	if !s.requireAdmin(w, r) {
		return false
	}
	if s.auditDB == nil || s.reconciler == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "audit database not configured"})
		return false
	}
	return true
}

// recordInventoryRead writes the row for every inventory read past the admin
// gate, answered or not: which hosts run what is the record a person who reads
// it would rather not leave, and asking after a host that is gone says as much
// about the reader as a hit does. So the reader is named, and status is the
// HTTP status the read answered, which keeps a 404 from reading as data
// handed over. audit.DB.Record puts an exchanged token's subject and issuer on
// the row; the token id goes in details for a token or a session, and the
// subject asked about is the host identity or the package.
func recordInventoryRead(db *audit.DB, r *http.Request, status int, subject map[string]string) {
	if db == nil {
		return
	}
	details := map[string]string{"route": r.Pattern, "path": truncateField(r.URL.Path, maxDetailField),
		"http_status": strconv.Itoa(status)}
	if id := tokenIDOf(r); id != "" {
		details["token_id"] = id
	}
	if as, ok := sessionOf(r); ok {
		details["session_method"] = as.Method
	}
	ev := audit.Event{EventType: audit.EventInventory, PkgType: "inventory", Status: audit.InventoryRead,
		ClientIP: ClientIP(r), Identity: Identity(r), UserAgent: truncateField(r.UserAgent(), maxDetailField)}
	for k, v := range subject {
		if v == "" {
			continue
		}
		details[k] = truncateField(v, maxDetailField)
		switch k {
		case "identity", "package":
			ev.PkgName = truncateField(v, maxDetailField)
		case "version":
			ev.PkgVersion = truncateField(v, maxDetailField)
		}
	}
	blob, err := json.Marshal(details)
	if err != nil {
		blob = []byte("{}")
	}
	ev.Details = string(blob)
	ctx, cancel := auditContext(r)
	defer cancel()
	_ = db.Record(ctx, ev)
}

// handleAPIInventoryHosts answers GET /api/v1/inventory: every host the
// mapping knows, as `bodega inventory hosts --json` prints them.
func (s *Server) handleAPIInventoryHosts(w http.ResponseWriter, r *http.Request) {
	if !s.inventoryReadable(w, r) {
		return
	}
	subject := map[string]string{"identity": "*"}
	hosts, err := s.reconciler.Hosts(r.Context())
	if err != nil {
		s.logger.Error("could not list inventory hosts", "error", err)
		recordInventoryRead(s.auditDB, r, http.StatusInternalServerError, subject)
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "could not list the inventory hosts"})
		return
	}
	recordInventoryRead(s.auditDB, r, http.StatusOK, subject)
	writeJSON(w, http.StatusOK, hosts)
}

// handleAPIInventory answers GET /api/v1/inventory/{identity}: the host's
// current installed set, classified, as `bodega inventory report --json`
// prints it.
func (s *Server) handleAPIInventory(w http.ResponseWriter, r *http.Request) {
	if !s.inventoryReadable(w, r) {
		return
	}
	identity := r.PathValue("identity")
	subject := map[string]string{"identity": identity}
	rep, err := s.reconciler.Host(r.Context(), identity)
	if errors.Is(err, reconcile.ErrUnknownIdentity) {
		recordInventoryRead(s.auditDB, r, http.StatusNotFound, subject)
		writeJSON(w, http.StatusNotFound, map[string]string{"error": err.Error()})
		return
	}
	if err != nil {
		s.logger.Error("could not assemble a host's inventory", "identity", identity, "error", err)
		recordInventoryRead(s.auditDB, r, http.StatusInternalServerError, subject)
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "could not read the host's inventory"})
		return
	}
	recordInventoryRead(s.auditDB, r, http.StatusOK, subject)
	writeJSON(w, http.StatusOK, rep)
}

// handleAPIInventoryByPackage answers GET
// /api/v1/inventory/by-package/{type}/{name}[?version=]: the hosts whose
// latest report holds the package, as `bodega inventory by-package --json`
// prints them.
func (s *Server) handleAPIInventoryByPackage(w http.ResponseWriter, r *http.Request) {
	if !s.inventoryReadable(w, r) {
		return
	}
	t, name, version := r.PathValue("type"), r.PathValue("name"), r.URL.Query().Get("version")
	subject := map[string]string{"package": t + "/" + name, "version": version}
	if !manifest.IsKnownType(t) {
		recordInventoryRead(s.auditDB, r, http.StatusNotFound, subject)
		writeJSON(w, http.StatusNotFound, map[string]string{"error": fmt.Sprintf("unknown type %q", t)})
		return
	}
	hosts, err := s.reconciler.HostsRunning(r.Context(), t, name, version)
	if err != nil {
		s.logger.Error("could not list the hosts running a package", "type", t, "name", name, "error", err)
		recordInventoryRead(s.auditDB, r, http.StatusInternalServerError, subject)
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "could not read the inventory"})
		return
	}
	recordInventoryRead(s.auditDB, r, http.StatusOK, subject)
	writeJSON(w, http.StatusOK, hosts)
}

// isInventoryPush is one of the exemptions MutationAuthMiddleware asks about.
func (s *Server) isInventoryPush(r *http.Request) bool {
	if s.inventory == nil {
		return false
	}
	_, _, ok := s.inventory.PushRoute(r)
	return ok
}

func (s *Server) handleInventoryPush(w http.ResponseWriter, r *http.Request) {
	if s.inventory == nil {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "no inventory sources are configured"})
		return
	}
	s.inventory.ServeHTTP(w, r)
}

// inventoryCredentials checks a push request's credential against the same
// token table and pepper the mutation gate uses, and reads the token's
// identity binding from the live identity set.
type inventoryCredentials struct{ s *Server }

func (c inventoryCredentials) Token(r *http.Request) (inventory.Token, error) {
	s := c.s
	cred, _ := credentialFrom(r)
	if cred == "" {
		return inventory.Token{}, &inventory.AuthError{Status: http.StatusUnauthorized,
			Reason: audit.DenialTokenMissing, Message: "an inventory push needs a Bearer token"}
	}
	if s.auditDB == nil || s.pepper == "" {
		return inventory.Token{}, &inventory.AuthError{Status: http.StatusServiceUnavailable,
			Reason: audit.DenialNoTokens, Message: "token verification is unavailable on this server"}
	}
	hashes, err := s.auditDB.GetTokenHashes(r.Context())
	if err != nil {
		return inventory.Token{}, err
	}
	incoming := audit.HashToken(cred, s.pepper)
	for _, h := range hashes {
		if subtle.ConstantTimeCompare([]byte(incoming), []byte(h.Hash)) != 1 {
			continue
		}
		if h.ExpiresAt != nil && h.ExpiresAt.Before(time.Now()) {
			return inventory.Token{}, &inventory.AuthError{Status: http.StatusUnauthorized,
				Reason: audit.DenialTokenExpired, Message: "token expired"}
		}
		//nolint:gosec // G118: last_used is written after the response, so it must not die with the request.
		go func(id string) { _ = s.auditDB.UpdateTokenLastUsed(context.Background(), id) }(h.ID)
		return inventory.Token{ID: h.ID, Scope: h.Scope, Identity: s.identityNow().byToken[h.ID]}, nil
	}
	return inventory.Token{}, &inventory.AuthError{Status: http.StatusUnauthorized,
		Reason: audit.DenialTokenInvalid, Message: "token not recognized"}
}

// osqueryDirsForIdentity is the language trees a host scans, by the profile
// bound to its identity: what its plan's osquery section declares and what
// the config endpoint schedules, from one lookup.
func (s *Server) osqueryDirsForIdentity(identity string) config.OsqueryDirs {
	return s.cfg.OsqueryScanDirs.For(s.profileNow().profileFor(identity).Name())
}

// osqueryPlan is the plan's osquery section: one entry per enabled osquery
// instance, with the trees this host's profile declares.
func (s *Server) osqueryPlan(h *clientHost) []clientconf.OsqueryPlan {
	if s.inventory == nil {
		return nil
	}
	dirs := s.cfg.OsqueryScanDirs.For(h.profile.Name())
	var out []clientconf.OsqueryPlan
	for _, inst := range s.inventory.Instances() {
		src, ok := inst.Source.(*osquery.Source)
		if !ok || !inst.Enabled {
			continue
		}
		out = append(out, clientconf.OsqueryPlan{
			Instance:   inst.Name,
			Mode:       src.OsqueryMode(),
			Endpoint:   h.base + inventory.RoutePrefix + inst.Name,
			Interval:   int64(src.Interval() / time.Second),
			PythonDirs: osquery.CleanDirs(dirs.Python),
			NPMDirs:    osquery.CleanDirs(dirs.NPM),
			Origins:    src.Origins(),
		})
	}
	return out
}

// planOsquery renders the osquery flag list for the one server-mode source a
// host enrolls with. A shipper-mode source configures no osqueryd: something
// else owns that host's osquery config.
func (s *Server) planOsquery(h *clientHost, one func(clientconf.File) []planFile) []planFile {
	skip := func(reason string) []planFile {
		return []planFile{{system: clientconf.SystemOsquery, action: planSkip, reason: reason}}
	}
	var servers []clientconf.OsqueryPlan
	var names []string
	for _, p := range s.osqueryPlan(h) {
		if p.Mode == osquery.ModeServer {
			servers = append(servers, p)
			names = append(names, p.Instance)
		}
	}
	switch {
	case len(servers) == 0:
		return skip("this server runs no osquery source in server mode, so there is nothing for osqueryd to enroll with")
	case len(servers) > 1:
		return skip(fmt.Sprintf("this server runs %d osquery sources in server mode (%s), and osqueryd takes its config from one; disable the others or configure this host by hand",
			len(servers), strings.Join(names, ", ")))
	case !strings.HasPrefix(h.base, "https://"):
		return skip(fmt.Sprintf("osqueryd speaks only https to its server, and this server is reached at %s; set public_url to the https address bodega or the proxy in front of it answers on", h.base))
	}
	if clientconf.OsqueryFlagsPaths[h.q.OS] == "" {
		return skip("osqueryd's flags are configured on Linux and FreeBSD, not " + h.q.OS)
	}
	for _, f := range clientconf.ForType(clientconf.SystemOsquery, clientconf.Inputs{Base: h.base, Osquery: &servers[0]}) {
		if f.Path(h.q.OS) != "" {
			return one(f)
		}
	}
	return skip("public_url " + h.base + " names no host for osqueryd's --tls_hostname")
}
