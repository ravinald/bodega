package policy

import (
	"encoding/json"
	"fmt"
	"math"
	"strings"
)

// The severity bands an OSV advisory floor is written in, lowest first. They
// are CVSS's qualitative ratings: low below 4.0, medium below 7.0, high below
// 9.0, critical from 9.0.
const (
	SeverityLow      = "low"
	SeverityMedium   = "medium"
	SeverityHigh     = "high"
	SeverityCritical = "critical"
)

// SeverityBands lists the floors `policy osv set --min-severity` accepts.
var SeverityBands = []string{SeverityLow, SeverityMedium, SeverityHigh, SeverityCritical}

// ParseSeverity checks a floor an operator typed. Empty is no floor.
func ParseSeverity(s string) (string, error) {
	s = strings.ToLower(strings.TrimSpace(s))
	if s == "" || severityRank(s) > 0 {
		return s, nil
	}
	return "", fmt.Errorf("severity must be one of %s, got %q", strings.Join(SeverityBands, "|"), s)
}

func severityRank(band string) int {
	switch band {
	case SeverityLow:
		return 1
	case SeverityMedium:
		return 2
	case SeverityHigh:
		return 3
	case SeverityCritical:
		return 4
	}
	return 0
}

// recordSeverity is the band one advisory falls in, and where that came from:
// the highest CVSS v3 base score the record publishes, else the rating its
// database_specific block gives (GitHub writes LOW, MODERATE, HIGH or
// CRITICAL there). Empty means the record says nothing this can read, which
// the floor treats as at the floor: a missing score never weakens a block.
//
// CVSS v4 vectors are not scored here. Their base score comes from a lookup
// table over macro vectors rather than a formula, and every GitHub advisory
// that carries one also carries the rating, so a v4-only record falls through
// to that.
func recordSeverity(v osvVuln) (band, source string) {
	best := -1.0
	for _, s := range v.Severity {
		if s.Type != "CVSS_V3" {
			continue
		}
		if score, ok := cvss3BaseScore(s.Score); ok && score > best {
			best = score
		}
	}
	if best >= 0 {
		return cvssBand(best), fmt.Sprintf("CVSS %.1f", best)
	}
	switch strings.ToUpper(v.Rating) {
	case "LOW":
		return SeverityLow, "rated LOW"
	case "MODERATE", "MEDIUM":
		return SeverityMedium, "rated " + strings.ToUpper(v.Rating)
	case "HIGH":
		return SeverityHigh, "rated HIGH"
	case "CRITICAL":
		return SeverityCritical, "rated CRITICAL"
	}
	return "", ""
}

func cvssBand(score float64) string {
	switch {
	case score >= 9.0:
		return SeverityCritical
	case score >= 7.0:
		return SeverityHigh
	case score >= 4.0:
		return SeverityMedium
	}
	return SeverityLow
}

// belowFloor reports whether an advisory rates under floor. An unrated record
// is never below it.
func belowFloor(v osvVuln, floor string) bool {
	if floor == "" {
		return false
	}
	band, _ := recordSeverity(v)
	return band != "" && severityRank(band) < severityRank(floor)
}

// cvss3BaseScore computes the base score of a CVSS v3.0 or v3.1 vector, per
// the v3.1 specification section 7.1. A vector missing a base metric, or
// carrying a value the specification does not define, is not scored.
func cvss3BaseScore(vector string) (float64, bool) {
	parts := strings.Split(vector, "/")
	if len(parts) == 0 || (parts[0] != "CVSS:3.1" && parts[0] != "CVSS:3.0") {
		return 0, false
	}
	m := map[string]string{}
	for _, p := range parts[1:] {
		k, v, ok := strings.Cut(p, ":")
		if !ok {
			return 0, false
		}
		m[k] = v
	}
	weights := map[string]map[string]float64{
		"AV": {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2},
		"AC": {"L": 0.77, "H": 0.44},
		"UI": {"N": 0.85, "R": 0.62},
		"C":  {"H": 0.56, "L": 0.22, "N": 0},
		"I":  {"H": 0.56, "L": 0.22, "N": 0},
		"A":  {"H": 0.56, "L": 0.22, "N": 0},
	}
	w := map[string]float64{}
	for metric, values := range weights {
		x, ok := values[m[metric]]
		if !ok {
			return 0, false
		}
		w[metric] = x
	}
	changed := false
	switch m["S"] {
	case "U":
	case "C":
		changed = true
	default:
		return 0, false
	}
	pr := map[string]float64{"N": 0.85, "L": 0.62, "H": 0.27}
	if changed {
		pr = map[string]float64{"N": 0.85, "L": 0.68, "H": 0.5}
	}
	privileges, ok := pr[m["PR"]]
	if !ok {
		return 0, false
	}

	iss := 1 - (1-w["C"])*(1-w["I"])*(1-w["A"])
	impact := 6.42 * iss
	if changed {
		impact = 7.52*(iss-0.029) - 3.25*math.Pow(iss-0.02, 15)
	}
	if impact <= 0 {
		return 0, true
	}
	exploitability := 8.22 * w["AV"] * w["AC"] * privileges * w["UI"]
	if changed {
		return cvssRoundup(math.Min(1.08*(impact+exploitability), 10)), true
	}
	return cvssRoundup(math.Min(impact+exploitability, 10)), true
}

// cvssRoundup is the specification's Roundup: the smallest number to one
// decimal place at or above x, computed on integers so floating-point error
// cannot push 4.0 up to 4.1.
func cvssRoundup(x float64) float64 {
	n := int64(math.Round(x * 100000))
	if n%10000 == 0 {
		return float64(n) / 100000
	}
	return float64(n/10000+1) / 10
}

// osvRating reads database_specific.severity, which GitHub writes as a
// string. Another database may put any shape under that key, and a sync must
// not fail on it, so anything but a string reads as no rating.
func osvRating(raw json.RawMessage) string {
	var s string
	if len(raw) == 0 || json.Unmarshal(raw, &s) != nil {
		return ""
	}
	return s
}
