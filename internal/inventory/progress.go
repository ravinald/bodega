package inventory

import (
	"fmt"
	"io"
	"sync"
	"time"

	"golang.org/x/term"
)

// progressInterval caps how often TermProgress redraws. Probes finish far
// faster than a person reads, and a redraw per probe spends more time in the
// terminal than in the walk on a local backend.
const progressInterval = 100 * time.Millisecond

// TermProgress shows a status walk's progress as one line rewritten in place.
// It writes only when its writer is a terminal: piped or redirected output
// stays byte for byte what it was without it, so a script reading stderr
// sees no carriage returns or escape sequences.
type TermProgress struct {
	mu    sync.Mutex
	w     io.Writer
	last  time.Time
	shown bool
}

// NewTermProgress returns a Progress for w. Anything that is not a terminal
// gets one that writes nothing.
func NewTermProgress(w io.Writer) *TermProgress {
	f, ok := w.(interface{ Fd() uintptr })
	if !ok || !term.IsTerminal(int(f.Fd())) {
		return &TermProgress{}
	}
	return &TermProgress{w: w}
}

// Report redraws the line, at most once per progressInterval except for a
// phase's first and last count, so the final figure is always what is left
// on screen.
func (p *TermProgress) Report(phase string, done, total int) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.w == nil {
		return
	}
	now := time.Now()
	if done != 0 && done != total && now.Sub(p.last) < progressInterval {
		return
	}
	p.last = now
	p.shown = true
	_, _ = fmt.Fprintf(p.w, "\r\x1b[K%s %d/%d", phase, done, total)
}

// Clear erases the line, so the table printed next starts on a clean one.
func (p *TermProgress) Clear() {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.w == nil || !p.shown {
		return
	}
	p.shown = false
	_, _ = fmt.Fprint(p.w, "\r\x1b[K")
}
