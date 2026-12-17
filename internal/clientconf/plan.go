package clientconf

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"time"

	"github.com/ravinald/bodega/internal/manifest"
	"github.com/ravinald/bodega/internal/plannedfs"
)

// Plan actions. install is a file to write; refuse is a system the host's
// profile excludes; skip is a system with nothing to install on this host,
// for a reason that is not the profile's: the wrong operating system, nothing
// configured on the server, or a choice only the operator can make.
const (
	PlanInstall = "install"
	PlanRefuse  = "refuse"
	PlanSkip    = "skip"
)

// PlanRecord is one line of a client plan: one file for one system, or the
// reason a system has none. An install record's reason, when it has one, is
// a note the operator reads before applying it. The host's identity rides on every record rather
// than on a header line, so a loop reading plan.txt needs one case, not two.
type PlanRecord struct {
	Identity string `json:"identity"`
	Profile  string `json:"profile"`
	Match    string `json:"match"`
	System   string `json:"system"`
	Action   string `json:"action"`
	Path     string `json:"path"`
	URL      string `json:"url"`
	SHA256   string `json:"sha256"`
	Reason   string `json:"reason"`
}

// Fields is the record in plan.txt's column order.
func (p PlanRecord) Fields() []string {
	return []string{p.Identity, p.Profile, p.Match, p.System, p.Action, p.Path, p.URL, p.SHA256, p.Reason}
}

// Plan is GET /client/plan. The records are plan.txt's lines, field for
// field, so a tool can switch encodings without reinterpreting anything.
// Osquery describes every enabled osquery source; the osquery system's record
// is the flags file for the one server-mode source a host enrolls with.
type Plan struct {
	Records []PlanRecord  `json:"records"`
	Osquery []OsqueryPlan `json:"osquery,omitempty"`
}

// OsqueryPlan is one enabled osquery inventory source as a host sees it:
// where to reach it and what its schedule scans. Endpoint is the base the
// source's routes sit under (enroll, config and log in server mode, results
// in shipper mode). Interval is in seconds, osquery's unit. PythonDirs and
// NPMDirs are the trees python_packages and npm_packages read on this host,
// from its profile's osquery_scan_dirs entry. Origins is the instance's
// origins key: its schedule reads bodega's osquery extension, which the host
// then has to load.
type OsqueryPlan struct {
	Instance   string   `json:"instance"`
	Mode       string   `json:"mode"`
	Endpoint   string   `json:"endpoint"`
	Interval   int64    `json:"interval"`
	PythonDirs []string `json:"python_dirs"`
	NPMDirs    []string `json:"npm_dirs"`
	Origins    bool     `json:"origins,omitempty"`
}

// Systems names each system the plan lists, once, in plan order.
func (p Plan) Systems() []string {
	var out []string
	for _, r := range p.Records {
		if !slices.Contains(out, r.System) {
			out = append(out, r.System)
		}
	}
	return out
}

// Select narrows the plan to systems, every record when systems is empty. A
// name the plan does not list is an error naming the ones it does, and so is
// a named system the plan refuses or skips: the operator asked for it, and a
// run that quietly configures the rest reads as one that configured it.
//
// The osquery system is left out of an empty selection and refused by name:
// its flags name a secret nothing wrote, they merge into a file rather than
// replacing it, and only setup.sh does both and restarts osqueryd.
func (p Plan) Select(systems []string) ([]PlanRecord, error) {
	if slices.Contains(systems, SystemOsquery) {
		return nil, fmt.Errorf("the osquery system merges flags into osqueryd's, writes an enroll secret and restarts osqueryd, and this command writes whole files only.\n" +
			"  Run the served setup script instead: BODEGA_OSQUERY_SECRET=<secret> sh setup.sh --url <base> --systems osquery --apply")
	}
	if len(systems) == 0 {
		var out []PlanRecord
		for _, r := range p.Records {
			if r.System != SystemOsquery {
				out = append(out, r)
			}
		}
		return out, nil
	}
	listed := p.Systems()
	for _, s := range systems {
		if !slices.Contains(listed, s) {
			return nil, fmt.Errorf("the plan lists no system named %q. It lists: %s", s, strings.Join(listed, ", "))
		}
	}
	var out, blocked []PlanRecord
	for _, r := range p.Records {
		if !slices.Contains(systems, r.System) {
			continue
		}
		if r.Action != PlanInstall {
			blocked = append(blocked, r)
			continue
		}
		out = append(out, r)
	}
	if len(blocked) > 0 {
		var installs []string
		for _, r := range p.Records {
			if r.Action == PlanInstall && r.System != SystemOsquery && !slices.Contains(installs, r.System) {
				installs = append(installs, r.System)
			}
		}
		return nil, &BlockedError{Records: blocked, Installs: installs}
	}
	return out, nil
}

// BlockedError is Select refusing because a named system's record does not
// install. Records holds exactly those records, so a caller adding advice to
// the refusal can tell which record it answers rather than scanning the plan.
type BlockedError struct {
	Records []PlanRecord
	// Installs names the systems the plan does install, so the refusal says
	// what this host can configure instead.
	Installs []string
}

func (e *BlockedError) Error() string {
	lines := make([]string, len(e.Records))
	for i, r := range e.Records {
		lines[i] = fmt.Sprintf("  %s (%s): %s", r.System, r.Action, r.Reason)
	}
	msg := "the plan installs nothing for a system you named, so nothing was written:\n" + strings.Join(lines, "\n")
	if len(e.Installs) > 0 {
		msg += "\n  It installs: " + strings.Join(e.Installs, ", ")
	}
	return msg
}

// aptSuiteChoiceLead opens the reason an apt skip carries when the server
// serves several suites and the request named none. The client reads the
// suite list back out of it, so the server and the client format and parse
// it here rather than each keeping its own copy of the wording.
const aptSuiteChoiceLead = "this server serves %d apt suites ("

// AptSuiteChoiceReason is the skip reason for a request that named no suite
// on a server serving several.
func AptSuiteChoiceReason(suites []string) string {
	return fmt.Sprintf(aptSuiteChoiceLead+"%s), each with the pockets it mirrors, so which one this host reads is its own fact: name it with %s",
		len(suites), strings.Join(suites, ", "), AptSuiteRemedy("<suite>"))
}

// aptPocketSuffixes are the pockets a mirrored Ubuntu base carries, in the
// order Ubuntu's own sources file names them.
var aptPocketSuffixes = []string{"-updates", "-backports", "-security"}

// AptPocketBase names the base suite is a pocket of, where has reports the
// base served. The plan configures a pocket only together with its base, so
// the server choosing stanzas and doctor naming the --suite that rewrites one
// have to agree on which suite that is. A suffix whose base has no entry is
// not a pocket: a vendor codename can end in "-security" too.
func AptPocketBase(suite string, has func(string) bool) (string, bool) {
	for _, suffix := range aptPocketSuffixes {
		if base, ok := strings.CutSuffix(suite, suffix); ok && base != "" && has(base) {
			return base, true
		}
	}
	return "", false
}

// AptPockets lists the pockets of base that has reports served, in the order
// Ubuntu's own sources file names them.
func AptPockets(base string, has func(string) bool) []string {
	var out []string
	for _, suffix := range aptPocketSuffixes {
		if has(base + suffix) {
			out = append(out, base+suffix)
		}
	}
	return out
}

// AptSuiteRemedy names how each entry point states the apt suite, since one
// plan reaches doctor, the setup script and direct requests alike, and each
// takes the suite under a different name.
func AptSuiteRemedy(suite string) string {
	return fmt.Sprintf("--suite %[1]s for bodega doctor, --codename %[1]s for the setup script, or codename=%[1]s on a direct /client/plan request", suite)
}

// AptSuiteChoices returns the suites an AptSuiteChoiceReason lists, and false
// for any other reason.
func AptSuiteChoices(reason string) ([]string, bool) {
	var n int
	if _, err := fmt.Sscanf(reason, aptSuiteChoiceLead, &n); err != nil {
		return nil, false
	}
	_, rest, ok := strings.Cut(reason, "(")
	list, _, closed := strings.Cut(rest, ")")
	if !ok || !closed {
		return nil, false
	}
	suites := strings.Split(list, ", ")
	if len(suites) != n {
		return nil, false
	}
	return suites, true
}

// Change is one install record fetched, checked and read against the host.
type Change struct {
	Record PlanRecord
	// Target is Record.Path with a leading ~/ resolved against the home
	// directory the change was built for.
	Target  string
	Old     []byte
	Existed bool
	// New is what Apply writes: the fetched file, which matched the plan's
	// digest, plus any credential KeepCredential carried over from Old, or
	// for Maven's settings.xml, Composer's config.json, Docker's daemon.json
	// and containerd's config.toml, Old with the fetched file's settings
	// merged in.
	New []byte
	// planned is the fetched file as the plan rendered it, which a merge
	// other than the one New came from starts over from.
	planned []byte
}

// Unchanged reports whether the host already holds what Apply would write.
func (c Change) Unchanged() bool {
	return c.Existed && string(c.Old) == string(c.New)
}

// NewChange checks content against the record's digest and reads what the
// host holds at its path. A digest mismatch is refused here, before anything
// is compared or written, and the error names both digests.
func NewChange(rec PlanRecord, content []byte, home string) (Change, error) {
	sum := sha256.Sum256(content)
	if got := hex.EncodeToString(sum[:]); got != rec.SHA256 {
		return Change{}, fmt.Errorf("%s: %s does not match the plan, so nothing on this host was changed.\n"+
			"  plan says:  %s\n"+
			"  file is:    %s\n"+
			"  The file changed between the plan and the fetch, or something between this host and the server rewrote it.\n"+
			"  Re-run to rule out the first. If it repeats, fetch %s from another host and compare before trusting this path",
			rec.System, rec.URL, rec.SHA256, got, rec.URL)
	}
	target, err := TargetPath(rec.Path, home)
	if err != nil {
		return Change{}, fmt.Errorf("%s: %w", rec.System, err)
	}
	c := Change{Record: rec, Target: target, New: content, planned: content}
	info, err := plannedfs.Stat(target)
	switch {
	case errors.Is(err, os.ErrNotExist):
		return c, nil
	case err != nil:
		return Change{}, fmt.Errorf("read %s: %w", target, err)
	case !info.Mode().IsRegular():
		return Change{}, fmt.Errorf("%s exists and is not a regular file; move it aside, then re-run. Nothing was written", target)
	}
	if c.Old, err = plannedfs.ReadFile(target); err != nil {
		return Change{}, fmt.Errorf("read %s: %w", target, err)
	}
	c.Existed = true
	c.New = KeepCredential(rec.System, c.Old, content)
	if rec.System == manifest.TypeMaven && rec.Path == MavenSettingsPath {
		c.New = MergeMavenSettings(c.Old, content)
	}
	if rec.System == manifest.TypeApt && strings.HasSuffix(rec.Path, UbuntuMetaReleasePath) {
		c.New = MergeMetaRelease(c.Old, content)
	}
	if rec.System == manifest.TypeComposer {
		if c.New, err = MergeComposerConfig(c.Old, content); err != nil {
			return Change{}, fmt.Errorf("%s: cannot merge bodega's repository into %s: %w", rec.System, target, err)
		}
	}
	if rec.System == manifest.TypeOCI {
		switch {
		case IsDockerDaemonPath(rec.Path):
			c.New, err = MergeDockerDaemon(c.Old, content)
		case strings.HasSuffix(rec.Path, "/containerd/config.toml"):
			if c.New, err = MergeContainerdConfig(c.Old, content); err == nil {
				err = ContainerdEditEffective("", target, c.New)
			}
		}
		if err != nil {
			return Change{}, fmt.Errorf("%s: cannot merge bodega's settings into %s: %w", rec.System, target, err)
		}
	}
	return c, nil
}

// TargetPath resolves a plan path for this host. The plan writes a per-user
// file as ~/..., because only the host knows whose home it is, and npm's
// global npmrc as NpmGlobalConfigPath, because only the host knows where npm
// is installed.
func TargetPath(path, home string) (string, error) {
	return targetPath(path, home, HostNpm())
}

func targetPath(path, home string, npm NpmHost) (string, error) {
	switch {
	case path == NpmGlobalConfigPath:
		return NpmGlobalConfig(npm)
	case strings.HasPrefix(path, "~/"):
		if home == "" {
			return "", fmt.Errorf("the plan puts this file in %s and no home directory is known", path)
		}
		return filepath.Join(home, path[2:]), nil
	case filepath.IsAbs(path):
		return path, nil
	}
	return "", fmt.Errorf("the plan names %q, which is not an absolute path; refusing to write it", path)
}

// Diff is the unified diff from what the host holds to what Apply would
// write, as diff(1) -u prints it: the setup script shells out to the same
// tool, so both paths show an operator one format. Both sides pass through
// Redact and RedactLocations first, so a secret in either file, a token in an
// index URL's query included, never reaches the output. Only the diffed
// copies are redacted; Apply writes the file as planned.
func (c Change) Diff() (string, error) {
	dir, err := os.MkdirTemp("", "bodega-plan-*")
	if err != nil {
		return "", err
	}
	defer func() { _ = os.RemoveAll(dir) }()
	oldPath, newPath := filepath.Join(dir, "old"), filepath.Join(dir, "new")
	if err := os.WriteFile(oldPath, []byte(Redact(RedactLocations(string(c.Old)))), 0o600); err != nil {
		return "", err
	}
	if err := os.WriteFile(newPath, []byte(Redact(RedactLocations(string(c.New)))), 0o600); err != nil {
		return "", err
	}
	if !c.Existed {
		oldPath = os.DevNull
	}
	out, err := exec.Command("diff", "-u", "-L", c.Target, "-L", c.Target+" (bodega)", oldPath, newPath).Output()
	var exit *exec.ExitError
	if errors.As(err, &exit) && exit.ExitCode() == 1 {
		return string(out), nil
	}
	if err != nil {
		return "", fmt.Errorf("diff %s: %w", c.Target, err)
	}
	return string(out), nil
}

// BackupSuffix is what a replaced file's copy is named with, beside it.
func BackupSuffix(t time.Time) string {
	return ".bodega-" + t.UTC().Format("20060102T150405Z")
}

// Backup copies path beside itself under suffix, as Apply backs up a file it
// replaces, and returns the copy's path.
func Backup(path, suffix string) (string, error) {
	return backupFile(path, path+suffix)
}

// Applied is one file Apply wrote, and its backup when it replaced one.
type Applied struct {
	Target string
	Backup string
}

// Apply writes every change that differs from the host, backing up each file
// it replaces beside the original with suffix.
//
// Every target is checked writable before the first write, so a run lacking
// root for /etc stops before it has changed ~ and left /etc behind. The
// changes are then written last to first, because a plan lists a system's own
// file before the companion it depends on (the keyring a Signed-By: line
// names, the check make.conf includes): writing the dependency first means a
// failure leaves the old configuration working rather than pointing at a
// file that is not there.
func Apply(changes []Change, suffix string) ([]Applied, error) {
	var todo []Change
	for _, c := range changes {
		if !c.Unchanged() {
			todo = append(todo, c)
		}
	}
	for _, c := range todo {
		if err := writable(c.Target); err != nil {
			return nil, fmt.Errorf("cannot write %s: %w. Nothing was written. Re-run as the account that owns it, or as root for paths under /etc and /usr/local/etc", c.Target, err)
		}
	}
	var done []Applied
	for i := len(todo) - 1; i >= 0; i-- {
		c := todo[i]
		a := Applied{Target: c.Target}
		if err := os.MkdirAll(filepath.Dir(c.Target), 0o755); err != nil {
			return done, fmt.Errorf("create %s: %w", filepath.Dir(c.Target), err)
		}
		if c.Existed {
			backup, err := backupFile(c.Target, c.Target+suffix)
			if err != nil {
				return done, fmt.Errorf("back up %s, so it was not written: %w", c.Target, err)
			}
			a.Backup = backup
		}
		// In place rather than renamed over: the file keeps its owner and
		// mode, which a rename would replace with this process's.
		if err := os.WriteFile(c.Target, c.New, 0o644); err != nil {
			return done, fmt.Errorf("write %s: %w; restore it from %s", c.Target, err, a.Backup)
		}
		done = append(done, a)
	}
	return done, nil
}

// wOK is W_OK from <unistd.h>, the same value on every unix bodega builds for.
const wOK = 0x2

// writable asks whether this process could write path, creating its parent
// directories if they are missing.
func writable(path string) error {
	if _, err := plannedfs.Stat(path); err == nil {
		if err := syscall.Access(path, wOK); err != nil {
			return err
		}
	}
	dir := filepath.Dir(path)
	for {
		if _, err := plannedfs.Stat(dir); err == nil {
			break
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			break
		}
		dir = parent
	}
	return syscall.Access(dir, wOK)
}

// backupFile copies src to base, or to base.1, base.2 and so on when a run
// in the same second already took that name. An existing backup is never
// replaced: the first one a host gets may be the only copy of the operator's
// own file.
func backupFile(src, base string) (string, error) {
	dst := base
	for i := 1; ; i++ {
		err := copyFile(src, dst)
		if !errors.Is(err, fs.ErrExist) || i > 100 {
			return dst, err
		}
		dst = fmt.Sprintf("%s.%d", base, i)
	}
}

// copyFile copies src to dst with src's mode, refusing to overwrite dst.
func copyFile(src, dst string) error {
	info, err := plannedfs.Stat(src)
	if err != nil {
		return err
	}
	data, err := plannedfs.ReadFile(src)
	if err != nil {
		return err
	}
	f, err := os.OpenFile(dst, os.O_WRONLY|os.O_CREATE|os.O_EXCL, info.Mode().Perm())
	if err != nil {
		return err
	}
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		return err
	}
	return f.Close()
}
