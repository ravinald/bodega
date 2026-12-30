package server

import (
	"encoding/json"
	"net/http"
	"slices"
	"strconv"
	"strings"

	"github.com/ravinald/bodega/internal/inventory/reconcile"
	"github.com/ravinald/bodega/internal/manifest"
	"github.com/ravinald/bodega/internal/policy"
)

// fleetAdvisory is one OSV advisory as the catalog sees it: how bad the
// distribution says it is, and how many captures recorded a version that
// lists it. Captures counts the hosts in each version's _origin, the hosts a
// capture or import was taken from, not the hosts that report it installed;
// that count names the fleet's exposure, so it is an admin read of its own,
// handleAPIAdvisoriesInstalled. Hosts is the same number under the name it
// shipped with, kept for clients that read it.
type fleetAdvisory struct {
	ID       string   `json:"id"`
	Priority string   `json:"priority,omitempty"`
	CVSS     string   `json:"cvss,omitempty"`
	Captures int      `json:"captures"`
	Hosts    int      `json:"hosts"`
	Versions int      `json:"versions"`
	Packages []string `json:"packages"`
}

type fleetAdvisories struct {
	FlaggedVersions int             `json:"flagged_versions"`
	Captures        int             `json:"captures"`
	Hosts           int             `json:"hosts"`
	Total           int             `json:"total"`
	Advisories      []fleetAdvisory `json:"advisories"`
}

// advisoryPriorityRank orders the distribution priorities Ubuntu and Debian
// publish; an advisory with none ranks below all of them.
var advisoryPriorityRank = map[string]int{"critical": 5, "high": 4, "medium": 3, "low": 2, "negligible": 1, "unimportant": 1}

const fleetAdvisoryPackages = 5

// handleAPIAdvisories ranks the advisories the OSV gate stamped across the
// catalog: worst distribution priority first, then most captures. It is computed
// here so a browser never downloads every version's severity record to sort a
// list of fifteen, which at a few hundred hosts would be most of the catalog.
func (s *Server) handleAPIAdvisories(w http.ResponseWriter, r *http.Request) {
	limit := 50
	if v, err := strconv.Atoi(r.URL.Query().Get("limit")); err == nil && v > 0 {
		limit = v
	}
	type acc struct {
		fleetAdvisory
		hosts map[string]bool
	}
	byID := map[string]*acc{}
	allHosts := map[string]bool{}
	flagged := 0
	for _, typ := range manifest.AllTypes {
		for _, pm := range loadPublicPackages(r.Context(), s.store, typ, []byte(s.pepper)) {
			for _, ve := range pm.Versions {
				hosts := splitList(ve.Metadata["_origin"])
				for _, h := range hosts {
					allHosts[h] = true
				}
				ids := splitList(ve.Metadata[policy.OSVMetaVulns])
				if len(ids) == 0 || ve.Hidden {
					continue
				}
				flagged++
				var sev map[string][]policy.OSVSeverity
				_ = json.Unmarshal([]byte(ve.Metadata[policy.OSVMetaSeverity]), &sev)
				for _, id := range ids {
					a := byID[id]
					if a == nil {
						a = &acc{fleetAdvisory: fleetAdvisory{ID: id, Packages: []string{}}, hosts: map[string]bool{}}
						byID[id] = a
					}
					a.Versions++
					for _, h := range hosts {
						a.hosts[h] = true
					}
					if len(a.Packages) < fleetAdvisoryPackages && !slices.Contains(a.Packages, pm.Name) {
						a.Packages = append(a.Packages, pm.Name)
					}
					for _, s := range sev[id] {
						switch {
						case s.Type == "Ubuntu" || s.Type == "Debian":
							if advisoryPriorityRank[strings.ToLower(s.Score)] > advisoryPriorityRank[strings.ToLower(a.Priority)] {
								a.Priority = s.Score
							}
						case strings.HasPrefix(s.Type, "CVSS_V") && a.CVSS == "":
							a.CVSS = s.Score
						}
					}
				}
			}
		}
	}
	out := fleetAdvisories{FlaggedVersions: flagged, Captures: len(allHosts), Hosts: len(allHosts), Total: len(byID), Advisories: []fleetAdvisory{}}
	for _, a := range byID {
		a.Captures, a.Hosts = len(a.hosts), len(a.hosts)
		out.Advisories = append(out.Advisories, a.fleetAdvisory)
	}
	slices.SortFunc(out.Advisories, func(x, y fleetAdvisory) int {
		if d := advisoryPriorityRank[strings.ToLower(y.Priority)] - advisoryPriorityRank[strings.ToLower(x.Priority)]; d != 0 {
			return d
		}
		if d := y.Captures - x.Captures; d != 0 {
			return d
		}
		if d := y.Versions - x.Versions; d != 0 {
			return d
		}
		return strings.Compare(y.ID, x.ID)
	})
	if len(out.Advisories) > limit {
		out.Advisories = out.Advisories[:limit]
	}
	writeJSON(w, http.StatusOK, out)
}

// installedAdvisory is one advisory's count of mapped hosts whose latest
// inventory report holds a version the advisory flags.
type installedAdvisory struct {
	ID        string `json:"id"`
	Installed int    `json:"installed"`
}

type installedAdvisories struct {
	// Hosts is the mapped hosts holding any flagged version, each once.
	Hosts      int                 `json:"hosts"`
	Advisories []installedAdvisory `json:"advisories"`
}

// handleAPIAdvisoriesInstalled answers GET /api/v1/advisories/installed: for
// every advisory /api/v1/advisories ranks, the mapped hosts whose latest
// report holds a flagged version, matched as by-package matches. Which
// vulnerable versions the fleet runs, and on how many hosts, is an inventory
// read, so it is admin-only and audited like one, and lives on a route of its
// own rather than behind a query parameter on the public list, whose access
// rule would then turn on the parameter.
func (s *Server) handleAPIAdvisoriesInstalled(w http.ResponseWriter, r *http.Request) {
	if !s.inventoryReadable(w, r) {
		return
	}
	subject := map[string]string{"identity": "*"}
	idsByKey := map[string][]string{}
	byID := map[string]map[string]bool{}
	for _, typ := range manifest.AllTypes {
		for _, pm := range loadPublicPackages(r.Context(), s.store, typ, []byte(s.pepper)) {
			for _, ve := range pm.Versions {
				ids := splitList(ve.Metadata[policy.OSVMetaVulns])
				if len(ids) == 0 || ve.Hidden {
					continue
				}
				k := reconcile.Key(typ, pm.Name, ve.Version)
				idsByKey[k] = append(idsByKey[k], ids...)
				for _, id := range ids {
					if byID[id] == nil {
						byID[id] = map[string]bool{}
					}
				}
			}
		}
	}
	want := make(map[string]bool, len(idsByKey))
	for k := range idsByKey {
		want[k] = true
	}
	holding, err := s.reconciler.HostsHolding(r.Context(), want)
	if err != nil {
		s.logger.Error("could not count the hosts running flagged versions", "error", err)
		recordInventoryRead(s.auditDB, r, http.StatusInternalServerError, subject)
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "could not read the inventory"})
		return
	}
	all := map[string]bool{}
	for k, hosts := range holding {
		for h := range hosts {
			all[h] = true
			for _, id := range idsByKey[k] {
				byID[id][h] = true
			}
		}
	}
	out := installedAdvisories{Hosts: len(all), Advisories: make([]installedAdvisory, 0, len(byID))}
	for id, hosts := range byID {
		out.Advisories = append(out.Advisories, installedAdvisory{ID: id, Installed: len(hosts)})
	}
	slices.SortFunc(out.Advisories, func(x, y installedAdvisory) int {
		if d := y.Installed - x.Installed; d != 0 {
			return d
		}
		return strings.Compare(x.ID, y.ID)
	})
	recordInventoryRead(s.auditDB, r, http.StatusOK, subject)
	writeJSON(w, http.StatusOK, out)
}

func splitList(s string) []string {
	var out []string
	for _, p := range strings.Split(s, ",") {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}
