package storage

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"time"
)

// Usage is the object count and bytes a backend holds under one prefix.
type Usage struct {
	Objects int64
	Bytes   int64
}

// UsageReader is the optional half of ObjectStore that can say how much it
// holds without reading any object. A backend without it is reported as
// unmeasured, never as empty: a zero would read as a store holding nothing.
type UsageReader interface {
	Usage(ctx context.Context, prefix string) (Usage, error)
}

// errUsageUnsupported is a wrapper's answer when the store it wraps cannot
// measure itself.
var errUsageUnsupported = errors.New("backend cannot report its usage")

// Usage asks the wrapped store, under the wrapper's prefix.
func (p *prefixed) Usage(ctx context.Context, prefix string) (Usage, error) {
	k, err := p.key(prefix)
	if err != nil {
		return Usage{}, err
	}
	ur, ok := p.inner.(UsageReader)
	if !ok {
		return Usage{}, errUsageUnsupported
	}
	return ur.Usage(ctx, k)
}

// TypeUsage is what the storage holds for one package type, across every
// distinct backend. Objects and Bytes are nil when any backend could not be
// measured, because a partial sum would read as the whole.
type TypeUsage struct {
	Type    string `json:"type"`
	Objects *int64 `json:"objects"`
	Bytes   *int64 `json:"bytes"`
}

// UnmeasuredBackend names a backend UsageByType could not count, and why.
type UnmeasuredBackend struct {
	Backend string `json:"backend"`
	Reason  string `json:"reason"`
}

// UsageReport is UsageByType's answer. ComputedAt is set by the caller, who
// owns the clock.
type UsageReport struct {
	ComputedAt time.Time           `json:"computed_at"`
	ByType     []TypeUsage         `json:"by_type"`
	Total      TypeUsage           `json:"total"`
	Unmeasured []UnmeasuredBackend `json:"unmeasured,omitempty"`
}

// UsageByType sums, per package type, what every distinct backend r resolves
// to holds under that type's prefixes. prefixes is manifest.StoragePrefixesByType,
// passed in because this package does not import the manifest.
//
// It walks every listed prefix on every backend, which on an object store is a
// listing per prefix, so callers on a request path hold a computed report
// rather than calling this.
func UsageByType(ctx context.Context, r Resolver, prefixes map[string][]string) UsageReport {
	types := make([]string, 0, len(prefixes))
	for t := range prefixes {
		types = append(types, t)
	}
	sort.Strings(types)

	var rep UsageReport
	unknown := map[string]bool{}
	sums := map[string]*Usage{}
	for _, ns := range dedupByLabel(r.All()) {
		ur, ok := ns.Store.(UsageReader)
		if !ok {
			rep.Unmeasured = append(rep.Unmeasured, UnmeasuredBackend{Backend: ns.Name, Reason: errUsageUnsupported.Error()})
			for _, t := range types {
				unknown[t] = true
			}
			continue
		}
		for _, t := range types {
			for _, prefix := range prefixes[t] {
				u, err := ur.Usage(ctx, prefix)
				if err != nil {
					rep.Unmeasured = append(rep.Unmeasured, UnmeasuredBackend{Backend: ns.Name, Reason: fmt.Sprintf("%s: %v", prefix, err)})
					unknown[t] = true
					continue
				}
				s := sums[t]
				if s == nil {
					s = &Usage{}
					sums[t] = s
				}
				s.Objects += u.Objects
				s.Bytes += u.Bytes
			}
		}
	}

	var total Usage
	totalKnown := true
	for _, t := range types {
		tu := TypeUsage{Type: t}
		if unknown[t] {
			totalKnown = false
		} else {
			s := sums[t]
			if s == nil {
				s = &Usage{}
			}
			tu.Objects, tu.Bytes = &s.Objects, &s.Bytes
			total.Objects += s.Objects
			total.Bytes += s.Bytes
		}
		rep.ByType = append(rep.ByType, tu)
	}
	if totalKnown {
		rep.Total.Objects, rep.Total.Bytes = &total.Objects, &total.Bytes
	}
	return rep
}
