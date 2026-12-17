package inventory

import (
	"bytes"
	"testing"
)

// TestTermProgressRewritesOneLine pins the terminal form: each report
// overwrites the line in place, the last count of a phase is always drawn, and
// Clear leaves an empty line for the table.
func TestTermProgressRewritesOneLine(t *testing.T) {
	var buf bytes.Buffer
	p := &TermProgress{w: &buf}
	p.Report(PhaseManifests, 0, 3)
	p.Report(PhaseManifests, 1, 3)
	p.Report(PhaseManifests, 3, 3)
	p.Clear()
	want := "\r\x1b[Kreading manifests 0/3" + "\r\x1b[Kreading manifests 3/3" + "\r\x1b[K"
	if buf.String() != want {
		t.Fatalf("wrote %q, want %q", buf.String(), want)
	}
}
