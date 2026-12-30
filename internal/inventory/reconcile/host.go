package reconcile

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/ravinald/bodega/internal/audit"
	"github.com/ravinald/bodega/internal/inventory"
	"github.com/ravinald/bodega/internal/manifest"
	"github.com/ravinald/bodega/internal/policy"
)

// SourceState is one source instance's standing on one host.
type SourceState struct {
	Instance   string     `json:"instance"`
	Type       string     `json:"type,omitempty"`
	Mode       string     `json:"mode,omitempty"`
	Enabled    bool       `json:"enabled"`
	Interval   string     `json:"interval,omitempty"`
	ReportID   int64      `json:"report_id,omitempty"`
	LastReport *time.Time `json:"last_report"`
	LastPoll   *time.Time `json:"last_poll,omitempty"`
	Stale      bool       `json:"stale"`
	// Awaiting is set for a host mapped to the instance that has not
	// reported yet and was mapped (an osquery node enrolled) less than twice
	// the interval ago: it is new, not broken, and not stale yet.
	Awaiting bool   `json:"awaiting_first_report,omitempty"`
	Reason   string `json:"reason,omitempty"`
}

// Component is one installed component in a host's current set: the union of
// the latest report from each source instance mapped to the host.
type Component struct {
	Ecosystem string   `json:"ecosystem"`
	Name      string   `json:"name"`
	Version   string   `json:"version,omitempty"`
	Paths     []string `json:"paths,omitempty"`
	Sources   []string `json:"sources"`
	Class     string   `json:"class"`
	Reason    string   `json:"reason"`
	// Advisories are the OSV ids the catalog records today against the
	// version this component names.
	Advisories []string `json:"advisories,omitempty"`
}

// HostReport is a host's current installed set, classified. Alert is set when
// a component is refused, unknown or unclassified, or two sources disagree,
// which is when `bodega inventory report` exits 1. An unclassified component
// has not been shown to be anything but unknown, so it alerts too.
type HostReport struct {
	Identity      string                     `json:"identity"`
	GeneratedAt   time.Time                  `json:"generated_at"`
	Alert         bool                       `json:"alert"`
	Counts        map[string]int             `json:"counts"`
	Sources       []SourceState              `json:"sources"`
	Components    []Component                `json:"components"`
	Disagreements []audit.SourceDisagreement `json:"disagreements"`
}

// ErrUnknownIdentity is returned for an identity no host mapping names.
var ErrUnknownIdentity = errors.New("no inventory source maps this identity")

// Host assembles identity's current state from the recorded classifications
// of the latest report from each mapped source instance. A report's classes
// are the ones recorded when it arrived; its advisories are read from the
// catalog now, because an advisory published since applies to what the host
// still runs.
func (r *Reconciler) Host(ctx context.Context, identity string) (*HostReport, error) {
	hosts, err := r.DB.ListInventoryHosts(ctx)
	if err != nil {
		return nil, err
	}
	mapped := map[string]time.Time{}
	for _, h := range hosts {
		if h.Identity == identity {
			mapped[h.Source] = earliest(mapped[h.Source], h.FirstSeen)
		}
	}
	if len(mapped) == 0 {
		return nil, fmt.Errorf("%w: %q; `bodega inventory hosts` lists the identities that are", ErrUnknownIdentity, identity)
	}
	return r.host(ctx, identity, mapped)
}

// earliest is the earlier of two times, a zero one counting as absent.
func earliest(a, b time.Time) time.Time {
	if a.IsZero() || (!b.IsZero() && b.Before(a)) {
		return b
	}
	return a
}

// host assembles identity's state from mapped, each source instance mapped
// to it with when it was first mapped there.
func (r *Reconciler) host(ctx context.Context, identity string, mapped map[string]time.Time) (*HostReport, error) {
	now := r.now()
	latest, err := r.DB.LatestInventoryReports(ctx, identity)
	if err != nil {
		return nil, err
	}
	ids := make([]int64, len(latest))
	for i, rep := range latest {
		ids[i] = rep.ID
	}
	classes, err := r.DB.InventoryClassifications(ctx, ids)
	if err != nil {
		return nil, err
	}

	out := &HostReport{Identity: identity, GeneratedAt: now, Counts: map[string]int{}}
	bySource := map[string]audit.InventoryReport{}
	for _, rep := range latest {
		bySource[rep.Source] = rep
	}
	for _, src := range sortedKeys(boolKeys(mapped)) {
		st, err := r.sourceState(ctx, src, bySource[src], mapped[src], now)
		if err != nil {
			return nil, err
		}
		if st.Stale {
			out.Counts[ClassStale]++
		}
		out.Sources = append(out.Sources, st)
	}

	out.Components = union(latest, classes)
	if err := r.attachAdvisories(ctx, out.Components); err != nil {
		return nil, err
	}
	for _, c := range out.Components {
		out.Counts[c.Class]++
	}
	out.Disagreements = currentDisagreements(latest, classes)
	out.Alert = out.Counts[ClassRefused]+out.Counts[ClassForeignOrigin]+out.Counts[ClassUnknown]+out.Counts[ClassUnclassified] > 0 || len(out.Disagreements) > 0
	return out, nil
}

// attachAdvisories sets each component's Advisories from the catalog version
// classification matches it to: the name canonicalized for its type and the
// version compared with any apt or rpm epoch dropped, so dpkg's "2:9.1" finds
// the pool entry cataloged as "9.1". Every view of a host report reads this
// field rather than matching against the catalog itself, so a reader the
// catalog refuses (an admin-only session) still sees the same flags.
func (r *Reconciler) attachAdvisories(ctx context.Context, comps []Component) error {
	if r.Catalog == nil {
		return nil
	}
	listed := map[string]map[string]bool{}
	pkgs := map[string]*manifest.PackageManifest{}
	for i := range comps {
		c := &comps[i]
		if !manifest.IsKnownType(c.Ecosystem) || c.Version == "" {
			continue
		}
		names, ok := listed[c.Ecosystem]
		if !ok {
			names = map[string]bool{}
			for _, n := range r.Catalog.ListPackages(c.Ecosystem) {
				names[n] = true
			}
			listed[c.Ecosystem] = names
		}
		cn := canonical(c.Ecosystem, c.Name)
		if !names[manifest.SafeName(cn)] {
			continue
		}
		k := nameKey(c.Ecosystem, cn)
		pm, ok := pkgs[k]
		if !ok {
			var err error
			if pm, err = r.Catalog.GetPackage(ctx, c.Ecosystem, cn); err != nil {
				return fmt.Errorf("read catalog entry %s/%s: %w", c.Ecosystem, cn, err)
			}
			pkgs[k] = pm
		}
		if ve := versionEntry(pm, c.Ecosystem, c.Version); ve != nil {
			for _, id := range strings.Split(ve.Metadata[policy.OSVMetaVulns], ",") {
				if id = strings.TrimSpace(id); id != "" {
					c.Advisories = append(c.Advisories, id)
				}
			}
		}
	}
	return nil
}

// sourceState applies the staleness rule: no report within twice the
// instance's interval. For a pull source a report exists only where a poll
// succeeded and returned the host, so its last report is its last successful
// poll covering the host.
//
// A push host that never reported is awaiting its first report, not stale,
// until twice the interval has passed since mappedAt: an osquery node's
// enrollment, or the bind. It still names no report and is no alert.
func (r *Reconciler) sourceState(ctx context.Context, src string, rep audit.InventoryReport, mappedAt, now time.Time) (SourceState, error) {
	st := SourceState{Instance: src, ReportID: rep.ID}
	if !rep.ReceivedAt.IsZero() {
		t := rep.ReceivedAt
		st.LastReport = &t
	}
	inst := r.instance(src)
	st.Stale, st.Awaiting, st.Reason = staleness(inst, rep.ReceivedAt, mappedAt, now)
	if inst == nil {
		return st, nil
	}
	st.Type, st.Mode, st.Enabled = inst.Source.Type(), string(inst.Source.Mode()), inst.Enabled
	st.Interval = inst.Interval.String()
	if inst.Source.Mode() == inventory.ModePull {
		stats, err := r.DB.InventorySourceStats(ctx, src)
		if err != nil {
			return st, err
		}
		if !stats.LastSuccess.IsZero() {
			t := stats.LastSuccess
			st.LastPoll = &t
		}
	}
	return st, nil
}

// staleness is the rule sourceState applies to one source on one host, given
// when its newest report arrived (zero for never) and when the host was first
// mapped to the instance (zero when unknown). inst is nil for an instance the
// mapping names and the configuration does not. A push host that has not
// reported yet is awaiting its first report, not stale, until twice the
// interval has passed since it was mapped: an osquery node's enrollment, or
// the bind.
func staleness(inst *inventory.Instance, last, mappedAt, now time.Time) (stale, awaiting bool, reason string) {
	switch {
	case inst == nil:
		return true, false, "instance is mapped to this host but not configured in inventory_sources"
	case last.IsZero() && inst.Source.Mode() == inventory.ModePull:
		return true, false, "no successful poll has returned this host"
	case last.IsZero() && !mappedAt.IsZero() && now.Sub(mappedAt) <= 2*inst.Interval:
		return false, true, fmt.Sprintf("enrolled, awaiting first report (mapped %s ago)", now.Sub(mappedAt).Round(time.Minute))
	case last.IsZero():
		return true, false, "this host has never reported through this instance"
	case now.Sub(last) > 2*inst.Interval:
		return true, false, fmt.Sprintf("last report %s ago, beyond twice the %s interval", now.Sub(last).Round(time.Minute), inst.Interval)
	}
	return false, false, ""
}

// Health is the fleet's reporting state as counts, naming no host, so a
// monitor can read it without a credential that could name one. Mapped
// counts the identities the host mapping knows. NeverReported counts those
// with no report from any source mapped to them, and Stale those that have
// reported but have a source stale by sourceState's rule; the two never
// overlap. Unbound counts the external ids reporting with no mapping.
// OldestReportAgeSeconds is the age of the stalest newest report across every
// mapped host and source, zero when none has reported.
type Health struct {
	Mapped                 int   `json:"mapped"`
	Stale                  int   `json:"stale"`
	NeverReported          int   `json:"never_reported"`
	Unbound                int64 `json:"unbound"`
	OldestReportAgeSeconds int64 `json:"oldest_report_age_seconds"`
}

// Health counts the mapped hosts by reporting state. It reads when each
// host last reported and nothing of what it reported, so it costs two
// queries however large the reports are.
func (r *Reconciler) Health(ctx context.Context) (Health, error) {
	var h Health
	last, err := r.DB.InventoryLastReports(ctx)
	if err != nil {
		return h, err
	}
	if h.Unbound, err = r.DB.CountUnboundInventoryHosts(ctx); err != nil {
		return h, err
	}
	now := r.now()
	type state struct{ reported, stale bool }
	hosts := map[string]*state{}
	for _, l := range last {
		st := hosts[l.Identity]
		if st == nil {
			st = &state{}
			hosts[l.Identity] = st
		}
		if stale, _, _ := staleness(r.instance(l.Source), l.ReceivedAt, l.MappedAt, now); stale {
			st.stale = true
		}
		if !l.ReceivedAt.IsZero() {
			st.reported = true
			if age := int64(now.Sub(l.ReceivedAt) / time.Second); age > h.OldestReportAgeSeconds {
				h.OldestReportAgeSeconds = age
			}
		}
	}
	h.Mapped = len(hosts)
	for _, st := range hosts {
		switch {
		case !st.reported:
			h.NeverReported++
		case st.stale:
			h.Stale++
		}
	}
	return h, nil
}

// union merges the latest reports into one component list. A component two
// sources report is one entry naming both, with the worse recorded class.
func union(latest []audit.InventoryReport, classes map[int64]audit.InventoryClassification) []Component {
	merged := map[string]*Component{}
	var order []string
	for _, rep := range latest {
		cls, classified := classes[rep.ID]
		recorded := map[string]audit.ClassifiedComponent{}
		for _, cc := range cls.Components {
			k := Key(cc.Ecosystem, cc.Name, cc.Version)
			if prev, ok := recorded[k]; !ok || rank(cc.Class) < rank(prev.Class) {
				recorded[k] = cc
			}
		}
		for _, c := range rep.Components {
			k := Key(c.Ecosystem, c.Name, c.Version)
			class, reason := ClassUnclassified, fmt.Sprintf("report %d from %s has no recorded classification", rep.ID, rep.Source)
			if cc, ok := recorded[k]; ok && classified {
				class, reason = cc.Class, cc.Reason
			}
			m := merged[k]
			if m == nil {
				m = &Component{Ecosystem: c.Ecosystem, Name: c.Name, Version: c.Version, Class: class, Reason: reason}
				merged[k] = m
				order = append(order, k)
			} else if betterRecord(class, m.Class) {
				m.Class, m.Reason = class, reason
			}
			if c.Path != "" && !contains(m.Paths, c.Path) {
				m.Paths = append(m.Paths, c.Path)
			}
			if !contains(m.Sources, rep.Source) {
				m.Sources = append(m.Sources, rep.Source)
			}
		}
	}
	out := make([]Component, 0, len(order))
	for _, k := range order {
		out = append(out, *merged[k])
	}
	sort.SliceStable(out, func(i, j int) bool {
		if ri, rj := rank(out[i].Class), rank(out[j].Class); ri != rj {
			return ri < rj
		}
		if out[i].Ecosystem != out[j].Ecosystem {
			return out[i].Ecosystem < out[j].Ecosystem
		}
		if out[i].Name != out[j].Name {
			return out[i].Name < out[j].Name
		}
		return out[i].Version < out[j].Version
	})
	return out
}

// betterRecord reports whether class should replace current on a merged
// component: a recorded class always beats unclassified, and between two
// recorded classes the worse one wins.
func betterRecord(class, current string) bool {
	switch {
	case class == ClassUnclassified:
		return false
	case current == ClassUnclassified:
		return true
	}
	return rank(class) < rank(current)
}

// currentDisagreements returns the findings that still stand between the
// latest reports. Each ingest records only the pairs that include its own
// source, so a host's findings are spread over every latest report; a finding
// stands while both reports it names are still their sources' latest, and is
// retired once either source reports again, because that report recorded the
// pair afresh. Two reports ingested together can both compare against each
// other, so findings are de-duplicated.
func currentDisagreements(latest []audit.InventoryReport, classes map[int64]audit.InventoryClassification) []audit.SourceDisagreement {
	latestID := map[string]int64{}
	for _, rep := range latest {
		latestID[rep.Source] = rep.ID
	}
	out := []audit.SourceDisagreement{}
	seen := map[string]bool{}
	for _, rep := range latest {
		for _, d := range classes[rep.ID].Disagreements {
			if latestID[d.ReportedBy] != d.ReportedIn || latestID[d.AbsentFrom] != d.AbsentIn {
				continue
			}
			k := Key(d.Ecosystem, d.Name, d.Version) + "\x00" + d.ReportedBy + "\x00" + d.AbsentFrom
			if seen[k] {
				continue
			}
			seen[k] = true
			out = append(out, d)
		}
	}
	sort.SliceStable(out, func(i, j int) bool {
		a, b := out[i], out[j]
		if a.ReportedBy != b.ReportedBy {
			return a.ReportedBy < b.ReportedBy
		}
		if a.AbsentFrom != b.AbsentFrom {
			return a.AbsentFrom < b.AbsentFrom
		}
		return Key(a.Ecosystem, a.Name, a.Version) < Key(b.Ecosystem, b.Name, b.Version)
	})
	return out
}

// HostSummary is one identity's line in `bodega inventory hosts`.
type HostSummary struct {
	Identity string         `json:"identity"`
	Alert    bool           `json:"alert"`
	Counts   map[string]int `json:"counts"`
	Sources  []SourceState  `json:"sources"`
}

// Hosts summarizes every identity the host mapping knows, including mapped
// hosts that never reported, sorted by identity.
func (r *Reconciler) Hosts(ctx context.Context) ([]HostSummary, error) {
	hosts, err := r.DB.ListInventoryHosts(ctx)
	if err != nil {
		return nil, err
	}
	byIdentity := map[string]map[string]time.Time{}
	for _, h := range hosts {
		if byIdentity[h.Identity] == nil {
			byIdentity[h.Identity] = map[string]time.Time{}
		}
		byIdentity[h.Identity][h.Source] = earliest(byIdentity[h.Identity][h.Source], h.FirstSeen)
	}
	out := make([]HostSummary, 0, len(byIdentity))
	for _, id := range sortedKeys(boolKeys(byIdentity)) {
		rep, err := r.host(ctx, id, byIdentity[id])
		if err != nil {
			return nil, fmt.Errorf("%s: %w", id, err)
		}
		out = append(out, HostSummary{Identity: id, Alert: rep.Alert, Counts: rep.Counts, Sources: rep.Sources})
	}
	return out, nil
}

func boolKeys[V any](m map[string]V) map[string]bool {
	out := make(map[string]bool, len(m))
	for k := range m {
		out[k] = true
	}
	return out
}

// PackageHost is one source's latest report on one host holding a component:
// a line of `bodega inventory by-package`.
type PackageHost struct {
	Identity   string    `json:"identity"`
	Ecosystem  string    `json:"ecosystem"`
	Name       string    `json:"name"`
	Version    string    `json:"version,omitempty"`
	Source     string    `json:"source"`
	ReportID   int64     `json:"report_id"`
	ReportedAt time.Time `json:"reported_at"`
}

// HostsRunning lists every mapped host whose latest report from some source
// holds eco/name, at version when version is not empty, one entry per host
// and source, sorted by identity, source and version. Names and versions
// compare the way classification compares them, so a pypi name in another
// spelling or an apt version without its epoch still matches.
func (r *Reconciler) HostsRunning(ctx context.Context, eco, name, version string) ([]PackageHost, error) {
	hosts, err := r.DB.ListInventoryHosts(ctx)
	if err != nil {
		return nil, err
	}
	identities := map[string]bool{}
	for _, h := range hosts {
		identities[h.Identity] = true
	}
	want := nameKey(eco, name)
	out := []PackageHost{}
	for _, id := range sortedKeys(identities) {
		latest, err := r.DB.LatestInventoryReports(ctx, id)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", id, err)
		}
		for _, rep := range latest {
			seen := map[string]bool{}
			for _, c := range rep.Components {
				if nameKey(c.Ecosystem, c.Name) != want || (version != "" && normVersion(eco, c.Version) != normVersion(eco, version)) {
					continue
				}
				if seen[c.Version] {
					continue
				}
				seen[c.Version] = true
				out = append(out, PackageHost{Identity: id, Ecosystem: c.Ecosystem, Name: c.Name, Version: c.Version,
					Source: rep.Source, ReportID: rep.ID, ReportedAt: rep.ReceivedAt})
			}
		}
	}
	sort.SliceStable(out, func(i, j int) bool {
		a, b := out[i], out[j]
		if a.Identity != b.Identity {
			return a.Identity < b.Identity
		}
		if a.Source != b.Source {
			return a.Source < b.Source
		}
		return a.Version < b.Version
	})
	return out, nil
}

// HostsHolding answers, for each key in want (built with Key), the mapped
// hosts whose latest report from some source holds it, matched as
// HostsRunning matches. It reads each host's latest reports once whatever the
// number of keys, so a caller asking after every flagged version in the
// catalog costs one pass over the fleet, not one per version. A key no host
// holds is absent from the answer.
func (r *Reconciler) HostsHolding(ctx context.Context, want map[string]bool) (map[string]map[string]bool, error) {
	hosts, err := r.DB.ListInventoryHosts(ctx)
	if err != nil {
		return nil, err
	}
	identities := map[string]bool{}
	for _, h := range hosts {
		identities[h.Identity] = true
	}
	out := map[string]map[string]bool{}
	for _, id := range sortedKeys(identities) {
		latest, err := r.DB.LatestInventoryReports(ctx, id)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", id, err)
		}
		for _, rep := range latest {
			for _, c := range rep.Components {
				k := Key(c.Ecosystem, c.Name, c.Version)
				if !want[k] {
					continue
				}
				if out[k] == nil {
					out[k] = map[string]bool{}
				}
				out[k][id] = true
			}
		}
	}
	return out, nil
}
