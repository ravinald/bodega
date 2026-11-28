package server

import (
	"encoding/json"
	"net/http"
	"slices"
	"strconv"
	"strings"

	"github.com/ravinald/bodega/internal/manifest"
	"github.com/ravinald/bodega/internal/policy"
)

// fleetAdvisory is one OSV advisory as the catalog sees it: how bad the
// distribution says it is, and how much of the fleet runs a version that
// lists it.
type fleetAdvisory struct {
	ID       string   `json:"id"`
	Priority string   `json:"priority,omitempty"`
	CVSS     string   `json:"cvss,omitempty"`
	Hosts    int      `json:"hosts"`
	Versions int      `json:"versions"`
	Packages []string `json:"packages"`
}

type fleetAdvisories struct {
	FlaggedVersions int             `json:"flagged_versions"`
	Hosts           int             `json:"hosts"`
	Total           int             `json:"total"`
	Advisories      []fleetAdvisory `json:"advisories"`
}

// advisoryPriorityRank orders the distribution priorities Ubuntu and Debian
// publish; an advisory with none ranks below all of them.
var advisoryPriorityRank = map[string]int{"critical": 5, "high": 4, "medium": 3, "low": 2, "negligible": 1, "unimportant": 1}

const fleetAdvisoryPackages = 5

// handleAPIAdvisories ranks the advisories the OSV gate stamped across the
// catalog: worst distribution priority first, then most hosts. It is computed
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
	out := fleetAdvisories{FlaggedVersions: flagged, Hosts: len(allHosts), Total: len(byID), Advisories: []fleetAdvisory{}}
	for _, a := range byID {
		a.Hosts = len(a.hosts)
		out.Advisories = append(out.Advisories, a.fleetAdvisory)
	}
	slices.SortFunc(out.Advisories, func(x, y fleetAdvisory) int {
		if d := advisoryPriorityRank[strings.ToLower(y.Priority)] - advisoryPriorityRank[strings.ToLower(x.Priority)]; d != 0 {
			return d
		}
		if d := y.Hosts - x.Hosts; d != 0 {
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

func splitList(s string) []string {
	var out []string
	for _, p := range strings.Split(s, ",") {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}
