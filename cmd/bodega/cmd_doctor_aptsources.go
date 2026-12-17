package main

import (
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/ravinald/bodega/internal/aptsources"
	"github.com/ravinald/bodega/internal/clientconf"
	"github.com/ravinald/bodega/internal/host"
	"github.com/ravinald/bodega/internal/manifest"
)

// aptSourcesHost is the apt sources --configure apt takes out of apt's path
// once bodega.sources serves the host: every source naming a public archive,
// so apt cannot fetch around bodega. A struct so a test can point it at a
// fixture root and a scratch record.
type aptSourcesHost struct {
	goos string
	// root prefixes every sources file read and edited.
	root string
	// record holds the edits --configure apt --apply made, which is the
	// whole of what --restore-apt-sources undoes.
	record string
}

var aptSources = &aptSourcesHost{
	goos:   runtime.GOOS,
	root:   "/",
	record: "/etc/bodega/doctor-apt-sources.json",
}

func (h *aptSourcesHost) ledger() stepRecord {
	return stepRecord{
		path: h.record, lookup: h.step, newestFirst: true,
		quietFlag: "--configure apt --apply", restoreFlag: "--restore-apt-sources", what: "apt source edits",
	}
}

// step resolves a recorded name, which carries the whole edit, so the
// restore needs nothing but the record.
func (h *aptSourcesHost) step(name string) (quietStep, bool) {
	if w, err := parseUpgraderWrite(name); err == nil {
		return quietStep{
			row:    "release-upgrade " + w.Path,
			edit:   func() error { return w.apply(h.root) },
			revert: func() error { return w.revert(h.root) },
		}, true
	}
	e, err := host.ParseAptEdit(name)
	if err != nil {
		return quietStep{}, false
	}
	return quietStep{
		row:    e.String(),
		edit:   func() error { return e.Apply(h.root) },
		revert: func() error { return e.Revert(h.root) },
	}, true
}

// bodegaAptSources returns the target of the plan's bodega.sources or
// bodega.list, or "" when the plan writes none, and every apt file the plan
// writes.
func bodegaAptSources(changes []clientconf.Change) (string, []clientconf.Change) {
	var main string
	var written []clientconf.Change
	for _, c := range changes {
		if c.Record.System != manifest.TypeApt {
			continue
		}
		written = append(written, c)
		if strings.HasSuffix(c.Record.Path, clientconf.AptSourcesPath) || strings.HasSuffix(c.Record.Path, clientconf.AptSourcesListPath) {
			main = c.Target
		}
	}
	return main, written
}

// aptTarget is one index apt fetches for a source. apt warns that a target
// two enabled sources both name is "configured multiple times".
type aptTarget struct{ typ, uri, suite, component string }

func (t aptTarget) String() string {
	return strings.TrimSpace(strings.Join([]string{t.typ, t.uri, t.suite, t.component}, " "))
}

// aptTargets expands an entry into every target it names. apt appends a
// slash to a URI that lacks one, so both spellings are one URI.
func aptTargets(e clientconf.AptSourceEntry) []aptTarget {
	comps := e.Components
	if len(comps) == 0 {
		comps = []string{""}
	}
	var out []aptTarget
	for _, typ := range e.Types {
		for _, uri := range e.URIs {
			uri = strings.TrimRight(uri, "/") + "/"
			for _, suite := range e.Suites {
				for _, c := range comps {
					out = append(out, aptTarget{typ, uri, suite, c})
				}
			}
		}
	}
	return out
}

// writtenAptTargets maps every target a sources file the plan writes names
// to that file, as the host will see it.
func (h *aptSourcesHost) writtenAptTargets(written []clientconf.Change) (map[aptTarget]string, error) {
	out := map[aptTarget]string{}
	for _, c := range written {
		var entries []clientconf.AptSourceEntry
		var err error
		switch filepath.Ext(c.Target) {
		case ".sources":
			entries, err = clientconf.AptStanzaEntries(string(c.New))
		case ".list":
			entries, err = clientconf.AptListEntries(string(c.New))
		default:
			continue
		}
		if err != nil {
			return nil, fmt.Errorf("apt: the plan's %s: %w", c.Target, err)
		}
		shown := "/" + strings.TrimLeft(strings.TrimPrefix(c.Target, strings.TrimRight(h.root, "/")), "/")
		for _, e := range entries {
			for _, t := range aptTargets(e) {
				if _, seen := out[t]; !seen {
					out[t] = shown
				}
			}
		}
	}
	return out, nil
}

// plan names the edits that disable every public-archive source on this
// host, and every source naming bodega whose targets the plan's own files
// already name, and prints each source it disables or leaves in place.
// written are the apt files the plan writes and removed the ones it removes,
// neither of them edited here; baseURL is the bodega the host reads from.
func (h *aptSourcesHost) plan(written []clientconf.Change, removed []string, baseURL string) ([]string, error) {
	if h.goos != "linux" {
		return nil, nil
	}
	sources, err := host.AptSources(h.root)
	if err != nil {
		return nil, fmt.Errorf("apt: %w; nothing was written. Run doctor as root, or correct the source, then re-run", err)
	}
	if _, err := h.ledger().load(); err != nil {
		return nil, err
	}
	writes, err := h.writtenAptTargets(written)
	if err != nil {
		return nil, err
	}
	skip := slices.Clone(removed)
	for _, c := range written {
		skip = append(skip, c.Target)
	}
	bodegaHost := ""
	if u, err := url.Parse(baseURL); err == nil {
		bodegaHost = strings.ToLower(u.Hostname())
	}
	namesBodega := func(uris []string) bool {
		return slices.ContainsFunc(uris, func(uri string) bool {
			u, err := url.Parse(uri)
			return err == nil && bodegaHost != "" && strings.EqualFold(u.Hostname(), bodegaHost)
		})
	}
	// loaded is read only when a source names bodega, so a host whose other
	// sources apt cannot read is planned as it was before bodega sources
	// were compared.
	var loaded map[string]clientconf.AptSourceEntry
	var loadErr error
	entryOf := func(s host.AptSource) (clientconf.AptSourceEntry, error) {
		if loaded == nil && loadErr == nil {
			entries, err := clientconf.LoadAptSources(h.root)
			loadErr = err
			loaded = map[string]clientconf.AptSourceEntry{}
			for _, e := range entries {
				loaded[fmt.Sprintf("%s:%d", e.File, e.Line)] = e
			}
		}
		if loadErr != nil {
			return clientconf.AptSourceEntry{}, loadErr
		}
		e, ok := loaded[fmt.Sprintf("%s:%d", filepath.Join(h.root, s.File), s.Line)]
		if !ok {
			return e, errors.New("apt does not read it")
		}
		return e, nil
	}

	var steps []string
	var order []string
	byFile := map[string][]host.AptSource{}
	for _, s := range sources {
		if slices.Contains(skip, filepath.Join(h.root, s.File)) {
			continue
		}
		if _, seen := byFile[s.File]; !seen {
			order = append(order, s.File)
		}
		byFile[s.File] = append(byFile[s.File], s)
	}
	keep := func(s host.AptSource, why string) {
		fmt.Printf("keep       %-10s %s:%d  %s %s; left in place\n", manifest.TypeApt, s.File, s.Line, clientconf.RedactLocations(strings.Join(s.URIs, " ")), why)
	}
	type off struct {
		s   host.AptSource
		why string
	}
	for _, file := range order {
		var disable []off
		for _, s := range byFile[file] {
			switch {
			case s.Public != "":
				disable = append(disable, off{s, "names " + s.Public})
			case !namesBodega(s.URIs):
				keep(s, "names neither a public archive nor bodega")
			default:
				e, err := entryOf(s)
				if err != nil {
					keep(s, "names bodega, and its targets could not be compared with the plan's: "+err.Error())
					continue
				}
				var dups, missing []string
				for _, t := range aptTargets(e) {
					if f, ok := writes[t]; !ok {
						missing = append(missing, t.String())
					} else if !slices.Contains(dups, f) {
						dups = append(dups, f)
					}
				}
				if len(missing) > 0 || len(dups) == 0 {
					keep(s, "names bodega for "+clientconf.RedactLocations(strings.Join(missing, ", "))+", which no file the plan writes configures")
					continue
				}
				disable = append(disable, off{s, "duplicates " + strings.Join(dups, ", ")})
			}
		}
		if len(disable) == 0 {
			continue
		}
		lines := make([]int, len(disable))
		for i, d := range disable {
			s := d.s
			lines[i] = s.Line
			how := "comments the line out"
			switch {
			case s.Deb822 && s.SetsEnabled:
				how = "sets Enabled: no"
			case s.Deb822:
				how = "adds Enabled: no"
			}
			fmt.Printf("disable    %-10s %s:%d  %s %s; %s\n", manifest.TypeApt, s.File, s.Line, clientconf.RedactLocations(strings.Join(s.URIs, " ")), d.why, how)
		}
		e, err := host.DisableAptSources(h.root, file, disable[0].s.Deb822, lines)
		if err != nil {
			return nil, fmt.Errorf("apt: %w", err)
		}
		steps = append(steps, e.Name())
	}
	if len(steps) > 0 {
		fmt.Printf("           (undo: bodega doctor --restore-apt-sources)\n")
	}
	return steps, nil
}

// aptUpdateAgainst is apt-get update reading only the sources file given,
// so it proves bodega serves this host before anything else is disabled.
// Error-Mode=any makes a failed fetch an error; without it apt-get update
// exits 0 on an index it could not download. List-Cleanup=0 keeps the lists
// of the sources it was told not to read.
func aptUpdateAgainst(sources string) []string {
	return []string{"apt-get", "update",
		"-o", "Dir::Etc::SourceList=" + sources,
		"-o", "Dir::Etc::SourceParts=-",
		"-o", "APT::Get::List-Cleanup=0",
		"-o", "APT::Update::Error-Mode=any"}
}

// aptServedRoots asks the server where it serves each apt suite: the URI of
// the block /api/v1/status renders for it. A codename in an apt_archives
// archive is served under /apt/{archive}/ and nowhere else, which only the
// server's config knows.
//
// One codename can be served in several archives (a vendor's noble beside
// Ubuntu's), so a block in a named archive is also listed as
// {archive}/{suite}, which is how rootFinding recognizes a source reading
// that archive. The bare suite names the default archive's block when there
// is one, and otherwise the first.
func aptServedRoots(client *Client) (map[string]string, error) {
	var status struct {
		Apt struct {
			Sources []aptsources.Sources `json:"sources"`
		} `json:"apt"`
	}
	if err := getJSON(client, "/api/v1/status", &status); err != nil {
		return nil, err
	}
	out := map[string]string{}
	for _, src := range status.Apt.Sources {
		if src.Suite == "" || src.URI == "" {
			continue
		}
		if _, set := out[src.Suite]; !set || src.Archive == "" {
			out[src.Suite] = src.URI
		}
		if src.Archive != "" {
			out[src.Archive+"/"+src.Suite] = src.URI
		}
	}
	return out, nil
}

// aptRootPath is the path of an apt URI under bodega's apt tree, relative to
// basePath (the path of the server's public URL, which a reverse proxy may
// set) and without a trailing slash: /apt, or /apt/{archive}. ok is false
// for any path outside {basePath}/apt, compared by whole path segments so
// /bodega-old/apt is not under /bodega.
func aptRootPath(basePath, uri string) (string, bool) {
	u, err := url.Parse(uri)
	if err != nil {
		return "", false
	}
	p := strings.TrimRight(u.Path, "/")
	rest, found := strings.CutPrefix(p, strings.TrimRight(basePath, "/"))
	if !found {
		return "", false
	}
	return rest, rest == "/apt" || strings.HasPrefix(rest, "/apt/")
}

// aptURIUnder reports whether apt connects to bodega at b for uri, by host
// and port, under {b.Path}/apt, and the root aptRootPath names there.
func aptURIUnder(b *url.URL, uri string) (string, bool) {
	defaultPort := map[string]int{"https": 443, "http": 80}
	wantPort := defaultPort[b.Scheme]
	if p, err := strconv.Atoi(b.Port()); err == nil {
		wantPort = p
	}
	access, hostname, port := clientconf.AptURIHost(uri)
	if port == 0 {
		port = defaultPort[access]
	}
	root, ok := aptRootPath(b.Path, uri)
	return root, ok && strings.EqualFold(hostname, b.Hostname()) && port == wantPort
}

// rootFinding folds into the apt-sources row whether each source naming
// bodega reads its suites from the root bodega serves them under. A codename
// moved into an apt_archives archive answers 404 at /apt/dists/, so a host
// whose sources predate the move stops receiving that suite at the next
// "apt-get update". Any root under {base}/apt/, base path included, counts
// as bodega's; only a root that differs from the one served is reported.
//
// served is asked only when a source names bodega, so a host that reads
// nothing from bodega makes no request. A failure to ask leaves the row
// unable to say, which an OK row reports as a skip and a WARN row adds to
// what it already says. A certificate that did not verify is the exception:
// the trust check measures that against the stores apt reads and remedies it
// with --ca-file, which a token cannot, and it judges only OK and WARN rows,
// so the row keeps its status and only notes what went unchecked.
func (h *aptSourcesHost) rootFinding(f host.Finding, base string, served func() (map[string]string, error)) host.Finding {
	if h.goos != "linux" || f.Check != "apt-sources" || (f.Status != host.StatusOK && f.Status != host.StatusWarn) {
		return f
	}
	b, err := url.Parse(base)
	if err != nil || b.Host == "" {
		return f
	}
	entries, err := clientconf.LoadAptSources(h.root)
	if err != nil {
		return f
	}
	type bodegaSource struct {
		entry clientconf.AptSourceEntry
		uri   string
		root  string
	}
	var ours []bodegaSource
	for _, e := range entries {
		for _, uri := range e.URIs {
			if root, ok := aptURIUnder(b, uri); ok {
				ours = append(ours, bodegaSource{entry: e, uri: uri, root: root})
			}
		}
	}
	if len(ours) == 0 {
		return f
	}
	roots, err := served()
	if err != nil {
		unchecked := "whether each apt source naming bodega reads its suites from the root bodega serves them under is unchecked: " + err.Error()
		remedy := "pass --token with a read-scope token (or bind this host's address with bodega identity bind cidr), and --url naming the server, then re-run doctor"
		var cert *tls.CertificateVerificationError
		switch {
		case errors.As(err, &cert):
			f.Detail = strings.TrimPrefix(f.Detail+"; "+unchecked, "; ")
		case f.Status == host.StatusOK:
			f.Status = host.StatusSkip
			f.Detail = strings.TrimPrefix(f.Detail+"; "+unchecked, "; ")
			f.Remediation = remedy
		default:
			f.Detail = f.Detail + "; " + unchecked
			f.Remediation = strings.TrimPrefix(f.Remediation+"; "+remedy, "; ")
		}
		return f
	}
	isServed := func(suite string) bool { _, ok := roots[suite]; return ok }
	var moved, fixes []string
	for _, o := range ours {
		for _, suite := range o.entry.Suites {
			if archive, ok := strings.CutPrefix(o.root, "/apt/"); ok {
				if here, served := roots[archive+"/"+suite]; served {
					if hereRoot, ok := aptRootPath(b.Path, here); ok && hereRoot == o.root {
						continue
					}
				}
			}
			want, ok := roots[suite]
			if !ok {
				continue
			}
			if wantRoot, ok := aptRootPath(b.Path, want); ok && wantRoot == o.root {
				continue
			}
			file := strings.TrimPrefix(o.entry.File, strings.TrimRight(h.root, "/"))
			moved = append(moved, fmt.Sprintf("%s entry %d reads %s from %s, which bodega serves at %s and answers 404 for there", file, o.entry.Entry, suite, o.uri, want))
			// A vendor archive's own file is rewritten by naming the archive;
			// --suite there would make the vendor codename the host's main
			// stanza. bodega's own file is rewritten whole from its base,
			// since the plan refuses a pocket named on its own.
			codename := suite
			if b, ok := clientconf.AptPocketBase(suite, isServed); ok {
				codename = b
			}
			selects := "--suite " + codename
			if file == clientconf.AptArchiveSourcesPath(o.entry.Suites[0]) {
				selects = "--suite <this host's codename> --archive " + o.entry.Suites[0]
			}
			fix := fmt.Sprintf("bodega doctor --configure apt %s --apply --url %s", selects, strings.TrimRight(base, "/"))
			if !slices.Contains(fixes, fix) {
				fixes = append(fixes, fix)
			}
		}
	}
	if len(moved) == 0 {
		return f
	}
	detail := "apt sources name a root bodega no longer serves their suite under: " + strings.Join(moved, "; ")
	remedy := "rewrite bodega's sources from the server's plan: " + strings.Join(fixes, "; ")
	if f.Status == host.StatusWarn {
		f.Detail, f.Remediation = f.Detail+"; "+detail, f.Remediation+"; "+remedy
	} else {
		f.Status, f.Detail, f.Remediation = host.StatusWarn, detail, remedy
	}
	return f
}

// aptServedRootsAt is rootFinding's served for the server at base, bounded
// so a server that does not answer cannot hold the report.
func aptServedRootsAt(base, token string, allowPlaintext bool) func() (map[string]string, error) {
	return func() (map[string]string, error) {
		client, err := doctorClient(base, token, allowPlaintext, nil)
		if err != nil {
			return nil, err
		}
		client.HTTP.Timeout = 10 * time.Second
		return aptServedRoots(client)
	}
}

// upgraderWrite is one of the plan's Ubuntu release-upgrade files as the
// apt record keeps it: what the file held before the plan wrote it (Before
// nil for a file that did not exist) and what the plan wrote. The plan's
// backup sits beside the file under a timestamp, which a restore cannot
// name, so the record carries the bytes itself; both files are a few lines.
//
// The same record carries the swap of bodega's own sources file between its
// two formats (aptSwap): Removed for the file the plan no longer writes, with
// Backup naming its copy, and a write for the one that replaced it.
type upgraderWrite struct {
	Path    string  `json:"upgrader_path"`
	Before  *string `json:"before"`
	After   string  `json:"after"`
	Removed bool    `json:"removed,omitempty"`
	Backup  string  `json:"backup,omitempty"`
}

// upgraderPaths are the release-upgrade files the plan writes.
var upgraderPaths = []string{clientconf.UbuntuMetaReleasePath, clientconf.UbuntuUpgraderConfigPath}

// recordedWritePaths are the files an upgraderWrite may name, so a record
// edited by hand cannot point a restore at any other file: these, and a
// vendor archive's sources file (recordedArchivePath).
var recordedWritePaths = append(slices.Clone(upgraderPaths), clientconf.AptSourcesPath, clientconf.AptSourcesListPath)

// recordedArchivePath reports whether path is a vendor archive's sources
// file, the name aptRetiredArchives removes.
func recordedArchivePath(path string) bool {
	ok, err := filepath.Match(clientconf.AptArchiveSourcesPath("*"), path)
	return ok && err == nil
}

func (w upgraderWrite) name() string {
	b, err := json.Marshal(w)
	if err != nil {
		panic(err) // strings always marshal
	}
	return string(b)
}

func parseUpgraderWrite(s string) (upgraderWrite, error) {
	var w upgraderWrite
	d := json.NewDecoder(strings.NewReader(s))
	d.DisallowUnknownFields()
	if err := d.Decode(&w); err != nil {
		return upgraderWrite{}, err
	}
	if !slices.Contains(recordedWritePaths, w.Path) && !(w.Removed && recordedArchivePath(w.Path)) {
		return upgraderWrite{}, fmt.Errorf("%q names %s, which is not a release-upgrade file doctor writes", s, w.Path)
	}
	if w.Backup != "" && filepath.Dir(w.Backup) != filepath.Dir(w.Path) {
		return upgraderWrite{}, fmt.Errorf("%q names a backup outside %s", s, filepath.Dir(w.Path))
	}
	return w, nil
}

// upgraderWrites records each release-upgrade file the plan changed, and
// bodega's own sources file, so a restore that re-enables a source the plan
// disabled as a duplicate of that file does not leave both in apt's path. A
// sources file a swap replaces is left to the swap, which records it beside
// the removal. root is what the targets sit under, / on a host.
func upgraderWrites(changes []clientconf.Change, swaps []*aptSwap, root string) []string {
	var out []string
	for _, c := range changes {
		if c.Unchanged() || c.Record.System != manifest.TypeApt {
			continue
		}
		rel, err := filepath.Rel(root, c.Target)
		if err != nil || !slices.Contains(recordedWritePaths, "/"+rel) {
			continue
		}
		if slices.ContainsFunc(swaps, func(s *aptSwap) bool { return s.keep != "" && s.write.Target == c.Target }) {
			continue
		}
		w := upgraderWrite{Path: "/" + rel, After: string(c.New)}
		if c.Existed {
			old := string(c.Old)
			w.Before = &old
		}
		out = append(out, w.name())
	}
	return out
}

// apply confirms the plan's write is in place; the plan wrote the file
// itself, with its backup, before this records it.
func (w upgraderWrite) apply(root string) error {
	path := filepath.Join(root, w.Path)
	got, err := os.ReadFile(path)
	if w.Removed {
		if !errors.Is(err, fs.ErrNotExist) {
			return fmt.Errorf("%s is still in place, so its removal was not recorded; re-run doctor", path)
		}
		return nil
	}
	if err != nil {
		return fmt.Errorf("read %s: %w", path, err)
	}
	if string(got) != w.After {
		return fmt.Errorf("%s does not hold what the plan wrote, so it was not recorded; re-run doctor", path)
	}
	return nil
}

// revert puts back what the file held before the plan, or removes a file
// the plan created, provided the file still holds what the plan wrote.
func (w upgraderWrite) revert(root string) error {
	path := filepath.Join(root, w.Path)
	got, err := os.ReadFile(path)
	if w.Removed {
		return w.unremove(root, path, err)
	}
	switch {
	case errors.Is(err, fs.ErrNotExist) && w.Before == nil:
		return nil
	case err != nil:
		return fmt.Errorf("read %s: %w", path, err)
	case string(got) != w.After:
		return fmt.Errorf("%s changed since doctor wrote it, so it was not restored. Restore it by hand (doctor's backup sits beside it), then remove its entry from the record", path)
	case w.Before == nil:
		return os.Remove(path)
	}
	return os.WriteFile(path, []byte(*w.Before), 0o644)
}

// unremove puts back a file the swap removed, provided nothing has taken its
// place since, and then drops the backup the removal made, which holds the
// same bytes.
func (w upgraderWrite) unremove(root, path string, statErr error) error {
	switch {
	case statErr == nil:
		return fmt.Errorf("%s exists again since doctor removed it, so it was not restored. Compare it with doctor's backup beside it, then remove its entry from the record", path)
	case !errors.Is(statErr, fs.ErrNotExist):
		return fmt.Errorf("read %s: %w", path, statErr)
	case w.Before == nil:
		return nil
	}
	if err := os.WriteFile(path, []byte(*w.Before), 0o644); err != nil {
		return err
	}
	if w.Backup == "" {
		return nil
	}
	backup := filepath.Join(root, w.Backup)
	if got, err := os.ReadFile(backup); err == nil && string(got) == *w.Before {
		return os.Remove(backup)
	}
	return nil
}

// aptSwap is a file of bodega's the plan's write replaces, removed in the
// apply that writes it. One is bodega's own sources file in the other format:
// bodega.list on an Ubuntu release whose upgrader reads no deb822 file,
// bodega.sources everywhere else, both naming the same suites. The other is a
// vendor archive's file for another release, once the plan writes that
// archive's file for the release the host runs (aptRetiredArchives).
type aptSwap struct {
	// write is the plan's change to keep; remove is the path, rooted like
	// keep, and target the file, of the one it replaces. keep is "" when the
	// write is not recorded with the removal.
	write  clientconf.Change
	keep   string
	remove string
	target string
	before []byte
}

// plannedAptSwap finds every file of bodega's the plan's apt writes replace:
// the other format's file beside the bodega sources file, and the vendor
// archive files aptRetiredArchives names for the host's codename. suite is
// --suite, which names that codename when the plan carries no distribution
// file to read it from.
func plannedAptSwap(changes []clientconf.Change, suite string) ([]*aptSwap, error) {
	codename := planCodename(changes, suite)
	var out []*aptSwap
	for _, c := range changes {
		if c.Record.System != manifest.TypeApt {
			continue
		}
		retired, err := aptRetiredArchives(c, codename)
		if err != nil {
			return nil, err
		}
		out = append(out, retired...)
		keep, other := clientconf.AptSourcesPath, clientconf.AptSourcesListPath
		if strings.HasSuffix(c.Record.Path, clientconf.AptSourcesListPath) {
			keep, other = other, keep
		} else if !strings.HasSuffix(c.Record.Path, clientconf.AptSourcesPath) {
			continue
		}
		target := strings.TrimSuffix(c.Target, keep) + other
		before, err := os.ReadFile(target)
		switch {
		case errors.Is(err, fs.ErrNotExist):
			continue
		case err != nil:
			return nil, fmt.Errorf("apt: read %s: %w; nothing was written. Run doctor as root, then re-run", target, err)
		}
		out = append(out, &aptSwap{write: c, keep: keep, remove: other, target: target, before: before})
	}
	return out, nil
}

// planCodename is the codename the plan configures the host for: the first
// suite of its distribution file, which the server chose when --suite named
// none, and otherwise the codename --suite names.
func planCodename(changes []clientconf.Change, suite string) string {
	for _, c := range changes {
		switch {
		case c.Record.System != manifest.TypeApt:
		case strings.HasSuffix(c.Record.Path, clientconf.AptSourcesPath):
			if entries, err := clientconf.AptStanzaEntries(string(c.New)); err == nil && len(entries) > 0 && len(entries[0].Suites) > 0 {
				return entries[0].Suites[0]
			}
		case strings.HasSuffix(c.Record.Path, clientconf.AptSourcesListPath):
			if f := strings.Fields(string(c.New)); len(f) > 2 {
				return f[2]
			}
		}
	}
	return suite[strings.LastIndex(suite, "/")+1:]
}

// releaseForm is the form of a release codename, which every name in
// releaseDistribution has and a pocket or another archive's stem does not.
var releaseForm = regexp.MustCompile(`^[a-z]+$`)

// releaseDistribution maps each Ubuntu and Debian release codename, as
// distro-info-data's ubuntu.csv and debian.csv list them, to its distribution.
// A suite's form cannot say it is a release: a vendor's "stable" or "nightly"
// is as all-letter as "jammy", and often sits at the same URI. A release this
// table lacks is kept and printed rather than guessed at.
var releaseDistribution = func() map[string]string {
	m := map[string]string{}
	for dist, names := range map[string]string{
		"ubuntu": "warty hoary breezy dapper edgy feisty gutsy hardy intrepid jaunty karmic lucid maverick natty oneiric precise quantal raring saucy trusty utopic vivid wily xenial yakkety zesty artful bionic cosmic disco eoan focal groovy hirsute impish jammy kinetic lunar mantic noble oracular plucky questing resolute",
		"debian": "buzz rex bo hamm slink potato woody sarge etch lenny squeeze wheezy jessie stretch buster bullseye bookworm trixie forky duke",
	} {
		for _, name := range strings.Fields(names) {
			m[name] = dist
		}
	}
	return m
}()

// sameDistributionRelease reports whether other is another release of the
// distribution suite is a release of.
func sameDistributionRelease(suite, other string) bool {
	dist, ok := releaseDistribution[suite]
	return ok && other != suite && releaseDistribution[other] == dist
}

// aptRetiredArchives finds the files c, the plan's file for a vendor archive's
// suite on the release the host runs, replaces: the same archive's files
// doctor wrote for another release. A host runs one release, so after a
// release upgrade the archive's suite for the old one is the source c
// replaces, and leaving it in place keeps apt fetching it.
//
// The file name is bodega-{key}.sources with the key's slash written as an
// underscore, and the key is either {archive}/{codename} or a bare codename
// the server assigns to an archive. An archive name may itself hold an
// underscore, so the name cannot be split back into archive and codename:
// the stem is the planned one with its codename swapped for another release
// codename, and the URIs decide whether the file is the same archive's. A
// file is retired only when every stanza in it reads that other codename from
// the URIs c reads: an archive at another root, a suite that is not a
// release, or a stanza the host added stays.
func aptRetiredArchives(c clientconf.Change, suite string) ([]*aptSwap, error) {
	dir, name := filepath.Split(c.Target)
	stem, ok := strings.CutPrefix(strings.TrimSuffix(name, ".sources"), "bodega-")
	if !ok || filepath.Ext(name) != ".sources" || !strings.HasSuffix(c.Record.Path, "/"+name) {
		return nil, nil
	}
	var prefix string
	switch {
	case stem == suite:
	case strings.HasSuffix(stem, "_"+suite):
		prefix = strings.TrimSuffix(stem, suite)
	default:
		return nil, nil
	}
	planned, err := clientconf.AptStanzaEntries(string(c.New))
	if err != nil || len(planned) == 0 || !slices.Equal(planned[0].Suites, []string{suite}) {
		return nil, nil
	}
	uris := planned[0].URIs
	owner := strings.TrimSuffix(prefix, "_")
	if owner == "" {
		owner = strings.Join(uris, " ")
	}
	siblings, err := filepath.Glob(filepath.Join(dir, "bodega-"+prefix+"*.sources"))
	if err != nil {
		return nil, err
	}
	var out []*aptSwap
	for _, target := range siblings {
		other := strings.TrimSuffix(strings.TrimPrefix(filepath.Base(target), "bodega-"+prefix), ".sources")
		if other == suite || !releaseForm.MatchString(other) {
			continue
		}
		before, err := os.ReadFile(target)
		if err != nil {
			return nil, fmt.Errorf("apt: read %s: %w; nothing was written. Run doctor as root, then re-run", target, err)
		}
		entries, err := clientconf.AptStanzaEntries(string(before))
		sameRoot := func(e clientconf.AptSourceEntry) bool { return slices.Equal(e.URIs, uris) }
		if prefix == "" && (err != nil || !slices.ContainsFunc(entries, sameRoot)) {
			continue
		}
		if err != nil || len(entries) == 0 || slices.ContainsFunc(entries, func(e clientconf.AptSourceEntry) bool {
			return !sameRoot(e) || !slices.Equal(e.Suites, []string{other})
		}) {
			fmt.Printf("keep       %-10s %s  holds more than %s's %s suite; remove it by hand once %s serves this host\n",
				manifest.TypeApt, target, owner, other, filepath.Base(c.Target))
			continue
		}
		if !sameDistributionRelease(suite, other) {
			if releaseDistribution[other] == "" {
				fmt.Printf("keep       %-10s %s  %s is not a release codename doctor knows; remove it by hand if it is %s's old release\n",
					manifest.TypeApt, target, other, owner)
			}
			continue
		}
		key := other
		if prefix != "" {
			key = owner + "/" + other
		}
		out = append(out, &aptSwap{write: c, remove: clientconf.AptArchiveSourcesPath(key), target: target, before: before})
	}
	return out, nil
}

// apply backs up and removes the replaced file, then records the removal and
// the write that replaced it, so --restore-apt-sources returns both. The
// plan has written the new file by now.
func (s *aptSwap) apply(suffix string) error {
	backup, err := clientconf.Backup(s.target, suffix)
	if err != nil {
		return fmt.Errorf("back up %s, so it was not removed: %w", s.target, err)
	}
	fmt.Printf("backed up  %s -> %s\n", s.target, backup)
	if err := os.Remove(s.target); err != nil {
		return fmt.Errorf("remove %s: %w; %s replaces it, so remove it by hand", s.target, err, s.write.Target)
	}
	fmt.Printf("removed    %s\n", s.target)
	before := string(s.before)
	steps := []string{}
	if s.keep != "" && !s.write.Unchanged() {
		w := upgraderWrite{Path: s.keep, After: string(s.write.New)}
		if s.write.Existed {
			old := string(s.write.Old)
			w.Before = &old
		}
		steps = append(steps, w.name())
	}
	steps = append(steps, upgraderWrite{Path: s.remove, Before: &before, Removed: true, Backup: filepath.Join(filepath.Dir(s.remove), filepath.Base(backup))}.name())
	l := aptSources.ledger()
	if err := l.quiet(steps); err != nil {
		return err
	}
	fmt.Printf("recorded   %s (undo: bodega doctor %s)\n", l.path, l.restoreFlag)
	return nil
}
