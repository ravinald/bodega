package main

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/spf13/cobra"

	"github.com/ravinald/bodega/internal/aptsign"
	"github.com/ravinald/bodega/internal/audit"
	"github.com/ravinald/bodega/internal/clientconf"
	"github.com/ravinald/bodega/internal/config"
	"github.com/ravinald/bodega/internal/host"
	"github.com/ravinald/bodega/internal/manifest"
	"github.com/ravinald/bodega/internal/plannedfs"
	"github.com/ravinald/bodega/internal/policy"
	"github.com/ravinald/bodega/internal/provenance"
)

// doctorExit ends a report with its CI-gating code, distinct from cobra's 1.
// A variable so a test can read a report that has findings.
var doctorExit = os.Exit

// newDoctorCmd reports host-level configuration that would silently bypass
// bodega's supply-chain controls, and the server's own policy posture where
// this machine holds an install. The checks are read-only: doctor changes
// nothing it inspects and never creates the audit database it reports on.
// What a doctor run can leave behind is not a check's doing — main() writes a
// default config file, and the log directory it names, before any command runs.
// Exit code is 0 when all checks are clean (OK or N/A), 2 when at least one
// check produced a finding (WARN or FAIL), and 3 when at least one check could
// not run (SKIPPED), whether or not it also found something. 3 outranks 2
// because the two answer different questions: 2 is a measured host with gaps,
// and 3 is a host doctor did not finish measuring.
//
// The threat model and rationale for each check is documented in
// docs/threat-model.md.
func newDoctorCmd(gf *globalFlags) *cobra.Command {
	var writeCreds, writeAptSources, writePkgRepo, apply, allowPlaintext, quietPro, restorePro, quietOS, restoreOS, restoreApt bool
	var token, tokenFile, baseURL, pkgABI, aptSuite, composerLock, caFile string
	var configure, ntpServers, aptArchives []string
	var pkgRelease int
	c := &cobra.Command{
		Use:   "doctor",
		Short: "Inspect the local host and this install's policy posture for gaps in bodega's controls",
		Long: `doctor scans the machine running this command for distribution channels
and package-manager configurations that would silently fetch software from
outside bodega's allow-list. Common findings:

  - snapd or flatpak installed (opaque, auto-refreshing bundles)
  - Homebrew with auto-update enabled
  - pip / cargo / npm / apt configured to talk to public registries directly
  - gem sources or Bundler's mirror still naming rubygems.org
  - Maven or Gradle with no bodega mirror or init script
  - Composer's global config naming no bodega repository, or leaving
    packagist.org enabled; with --composer-lock <path>, a composer.lock
    whose dist.url entries fetch from anywhere but bodega
  - GOPROXY unset or falling through to proxy.golang.org
  - on FreeBSD, a pkg repository still enabled at pkg.FreeBSD.org, or a
    make.conf that does not send distfiles through bodega

Where this machine holds a bodega install, doctor also reports the server's
own posture: an install with no allow-list rule and no publish-age or OSV
gate admits every upstream fetch, and one whose gates are all set to ignore
is configured but enforcing nothing. Those checks read the audit database
and report N/A on a client host that has none, and SKIPPED where this account
cannot read the config or the store: an unprivileged run against the root-owned
paths the service unit prescribes measures no posture at all, and says so.

Reports only: the posture checks open the audit database read-only, so a
doctor run neither creates one nor migrates the one it finds. One caveat for
a CI runner. Every bodega command bootstraps a config file on first run,
doctor included, so a host with neither /etc/bodega/config.json nor
~/.config/bodega/config.json gains the second one (the first, as root), and
the log directory that config names, before the checks execute.

Exit code is 0 when clean, 2 when one or more findings are present, and 3
when one or more checks could not run, so this command can gate CI pipelines
for build hosts that are supposed to route everything through bodega. A gate
written as "non-zero fails" needs no change; one that reads 2 specifically
now separates a host with gaps from a report with holes in it.

--write-credentials is the one thing doctor does that is not a report. It
takes a token and writes it into the file each of the eight clients reads
its credential from, so a host can be attributed on the read path without
eight hand edits. Five files serve the eight: pip, go, git and curl/wget all
read ~/.netrc. A second run rewrites bodega's own entry rather than stacking
another beside it, and nothing else in those files is touched. ~/.netrc gets
no marker comment: Python's netrc module refuses a comment that follows a
blank line, and refuses the whole file for it, so a marker there would cost
pip every credential in the file. The machine <host> stanza is the anchor.

  bodega token generate web-01 --scope read --output web-01.token
  bodega doctor --write-credentials --token-file web-01.token --url https://bodega.internal

The token names the host through bodega identity bind token <id> <name>. The
write changes what an audit row says, never what the host may fetch. Mint it
with --scope read, so the credential on the host reaches nothing else.

--configure is the other write. It applies the plan GET /client/plan returns
for this host, the same plan the served setup script applies: which files
each named system installs, where, and their SHA-256. Every file is fetched
and checked against that digest before anything is compared, and a mismatch
stops the run with nothing written. Without --apply it prints a unified diff
per file and writes nothing; with --apply it backs up each file it replaces
beside the original, suffixed .bodega-<UTC timestamp>, then writes.

  bodega doctor --configure apt,pypi --url https://bodega.internal
  bodega doctor --configure apt,pypi --url https://bodega.internal --apply

A system the plan does not list is an error naming the ones it does, and so
is a named system the plan refuses or skips, with the server's reason and
the systems the plan installs. On macOS the plan carries the per-user files
(npm, pypi, cargo, rubygems, gomod, helm, maven, composer, git) and Docker
Desktop's ~/.docker/daemon.json (oci), and never apt, rpm, freebsd,
distfiles or osquery.

--configure osquery runs alone and installs bodega's osquery extension, for
a host whose server-mode osquery source sets origins: it links this binary,
which must be owned by root, at /usr/local/lib/bodega/bodega.ext and lists
that path in the autoload file osqueryd reads: the one its flagfile's
--extensions_autoload names, kept as it is, else the package default, which
it then names there. osqueryd's other flags, its enroll secret and its
restart stay with the served setup script (--systems osquery).

  sudo bodega doctor --configure osquery --url https://bodega.internal --apply

--write-apt-sources and --write-pkg-repo are --configure apt --apply and
--configure freebsd --apply. They combine with each other and with
--configure.

--ca-file, with --configure, installs a private CA where each named system's
client reads one, for a bodega whose certificate no public CA issued: the
system trust store for apt, gomod and helm, the client's own setting for npm
(cafile), pip (cert) and git (http.<url>.sslCAInfo), and under oci Docker
Engine's certs.d/<host>/ca.crt and the ca of each containerd hosts.toml.
Every other system is refused under --ca-file before anything is written,
and so is oci on a host whose plan configures podman, buildah or CRI-O:
private-CA installation for those is not supported. The file is refused the
same way when it holds no CA certificate, a certificate that is not a CA, or
anything else. Every file the plan edits keeps its other settings under
--ca-file. Pass the flag on every --configure run: a run without it replaces
.npmrc and pip.conf whole. pip names the pypi system. After --apply, a
client still reading a store without the CA (PIP_CERT, a setting in a file
the run could not edit) is named in the error the run exits with.

  sudo bodega doctor --configure apt,pip,oci --ca-file /root/internal-ca.pem --apply --url https://bodega.internal

The report checks the same stores: a row whose client is configured for
bodega warns when the store that client reads, as this host configures it,
does not verify the certificate bodega serves.

--token is optional: a host bound with "bodega identity bind cidr" is
identified by its address and needs none. A host bodega cannot identify is
refused with the command that would admit it.

--suite names the apt codename this host reads. An instance that mirrors
serves a codename per upstream beside the one it generates, and with no
profile to choose between them the server names none: which one a host reads
is the operator's decision. A host whose profile scopes apt is refused a
codename other than the profile's.

  bodega doctor --write-apt-sources --suite noble --url https://bodega.internal

--archive adds a vendor archive this server mirrors (Grafana's, Docker's,
PGDG) to the apt system: the vendor's key at
/etc/apt/keyrings/bodega-<codename>.asc and a stanza at
/etc/apt/sources.list.d/bodega-<codename>.sources whose Signed-By: names it.
The server serves the key only once it matches the fingerprint the operator
configured. Repeat it for several. A vendor whose suite is the
distribution's codename is mirrored under its own archive and named
{archive}/{codename}: --archive tailscale/noble writes
bodega-tailscale_noble.sources, reading noble from /apt/tailscale/ with
its own key, beside the host's Ubuntu noble. With noble mirrored in two
archives a bare noble names neither: --suite /noble is the default
archive's, served at /apt/dists/noble/.

  bodega doctor --configure apt --suite noble --archive stable --url https://bodega.internal
  bodega doctor --configure apt --suite /noble --archive tailscale/noble --url https://bodega.internal

--abi is the pkg ABI the freebsd system is configured for, "pkg config abi"
on a FreeBSD host by default. The tags the pkg override disables follow the
major release the ABI carries; --release says otherwise for a host whose
release is not the one the repository is named for.

--quiet-ubuntu-pro, with --configure apt, adds two steps to the plan on a
host carrying ubuntu-pro-client's apt hook and not attached to Ubuntu Pro:
pro config set apt_news=false and systemctl mask esm-cache.service. The hook
reaches esm.ubuntu.com on every update whatever the apt sources say. Each
step is printed with its undo before anything changes, and the ones that ran
are recorded in /etc/bodega/doctor-ubuntu-pro.json. --restore-ubuntu-pro
undoes those and only those.

  sudo bodega doctor --configure apt --quiet-ubuntu-pro --apply --url https://bodega.internal
  sudo bodega doctor --restore-ubuntu-pro

--configure apt also takes the distro's own sources out of apt's path, so
apt cannot fetch from a public archive beside bodega: Enabled: no in each
deb822 stanza naming one (directly or through a mirror+file list), and each
such one-line entry commented out. A source naming neither a public archive
nor bodega is listed and left in place. --apply makes the edits only after
apt-get update against bodega.sources alone succeeds, and records them in
/etc/bodega/doctor-apt-sources.json. --restore-apt-sources undoes those and
only those. On Ubuntu, against a server mirroring a -updates pocket, the plan
also points URI and URI_LTS in /etc/update-manager/meta-release at the
server and writes /etc/update-manager/release-upgrades.d/bodega.cfg, so
do-release-upgrade runs through bodega; both are recorded in the same file and
--restore-apt-sources undoes them too.

  sudo bodega doctor --restore-apt-sources

On Linux, doctor also names the OS services that call out whatever bodega
serves: chrony taking time over NTS (chrony-nts), motd-news (motd-news) and
snapd's refresh check (snapd-refresh). --ntp-server names an internal time
source the chrony-nts row accepts, beside the bodega server itself.
--quiet-os-callers, with --configure, turns motd-news off and holds snap
refreshes, each step printed with its undo, and records the ones that ran in
/etc/bodega/doctor-os-callers.json. chrony is reported only: the time source
is the operator's to choose. --restore-os-callers undoes the recorded steps.

  sudo bodega doctor --configure apt --quiet-os-callers --apply --url https://bodega.internal
  sudo bodega doctor --restore-os-callers

See docs/threat-model.md for the rationale behind each check.`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			var err error
			if token, err = resolveDoctorToken(token, tokenFile, cmd.InOrStdin()); err != nil {
				return err
			}
			// pip is the client and pypi the plan's name for it; both select
			// the one system.
			var systems []string
			for _, name := range configure {
				if name == "pip" {
					name = manifest.TypePypi
				}
				if !slices.Contains(systems, name) {
					systems = append(systems, name)
				}
			}
			if writeAptSources && !slices.Contains(systems, manifest.TypeApt) {
				systems = append(systems, manifest.TypeApt)
			}
			if writePkgRepo && !slices.Contains(systems, manifest.TypeFreeBSD) {
				systems = append(systems, manifest.TypeFreeBSD)
			}
			configuring := len(systems) > 0 || cmd.Flags().Changed("configure")
			if composerLock != "" && (writeCreds || configuring || restorePro || restoreOS || restoreApt) {
				return fmt.Errorf("--composer-lock adds a row to doctor's report and writes nothing; run it without --configure, --write-credentials or a --restore flag")
			}
			if restorePro && (writeCreds || configuring || restoreOS || restoreApt) {
				return fmt.Errorf("run one write at a time: --restore-ubuntu-pro undoes what --quiet-ubuntu-pro ran, and nothing else")
			}
			if restorePro {
				return ubuntuPro.ledger().restore()
			}
			if restoreOS && (writeCreds || configuring || restoreApt) {
				return fmt.Errorf("run one write at a time: --restore-os-callers undoes what --quiet-os-callers ran, and nothing else")
			}
			if restoreOS {
				return osCallers.ledger().restore()
			}
			if restoreApt && (writeCreds || configuring) {
				return fmt.Errorf("run one write at a time: --restore-apt-sources undoes the edits --configure apt --apply made to the distro's sources and the release upgrader's files, and nothing else")
			}
			if restoreApt {
				return aptSources.ledger().restore()
			}
			if writeCreds && configuring {
				return fmt.Errorf("run one write at a time: --write-credentials places the token every client reads, " +
					"--configure (and --write-apt-sources, --write-pkg-repo) applies the plan this server holds for the host")
			}
			if writeCreds {
				return writeClientCredentials(gf, token, baseURL)
			}
			if !configuring {
				for _, f := range []string{"apply", "suite", "archive", "abi", "release", "quiet-ubuntu-pro", "quiet-os-callers", "ca-file"} {
					if cmd.Flags().Changed(f) {
						return fmt.Errorf("--%s applies to --configure, and that flag is not set.\n"+
							"  Add it:  bodega doctor --configure <system,...> --%s", f, f)
					}
				}
			}
			if quietPro && len(systems) > 0 && !slices.Contains(systems, manifest.TypeApt) {
				return fmt.Errorf("--quiet-ubuntu-pro quiets apt's second path out, so it runs with apt.\n" +
					"  Add it:  bodega doctor --configure apt --quiet-ubuntu-pro")
			}
			if len(aptArchives) > 0 && len(systems) > 0 && !slices.Contains(systems, manifest.TypeApt) {
				return fmt.Errorf("--archive adds a vendor archive to the apt system, and apt is not among the systems named.\n" +
					"  Add it:  bodega doctor --configure apt --archive <codename>")
			}
			doctorPostQuantum = outboundPostQuantum(gf)
			if configuring {
				return redactedErr(configureFromPlan(gf, planRequest{
					token: token, baseURL: baseURL, systems: systems,
					suite: aptSuite, archives: aptArchives, abi: pkgABI, release: pkgRelease, quietPro: quietPro, quietOS: quietOS,
					apply: apply || writeAptSources || writePkgRepo, allowPlaintext: allowPlaintext, caFile: caFile,
				}))
			}
			var lockFinding *host.Finding
			if composerLock != "" {
				f, err := checkComposerLock(composerLock, doctorBaseURL(gf, baseURL))
				if err != nil {
					return err
				}
				lockFinding = &f
			}
			findings := make([]host.Finding, 0, len(host.AllChecks())+len(postureChecks))
			for _, fn := range host.AllChecks() {
				findings = append(findings, fn())
			}
			if f, ok := host.CheckRubygems(); ok {
				findings = append(findings, f)
			}
			if f, ok := host.CheckMaven(); ok {
				findings = append(findings, f)
			}
			if f, ok := host.CheckComposer(); ok {
				findings = append(findings, f)
			}
			if lockFinding != nil {
				findings = append(findings, *lockFinding)
			}
			base := doctorBaseURL(gf, baseURL)
			registries, registriesUnread := doctorOCIRegistries(base, token, allowPlaintext)
			findings = append(findings, host.OCIHost{LookPath: doctorLookPath, Root: doctorOCIRoot, PackageRoot: doctorPackageRoot, Home: os.Getenv("HOME"), RegistriesConf: os.Getenv("CONTAINERS_REGISTRIES_CONF"), Registries: registries, RegistriesUnread: registriesUnread}.Check(base)...)
			if f, ok := (host.RpmHost{LookPath: doctorLookPath, MainConf: doctorDnfConf, Dirs: doctorYumReposDirs}).Check(base); ok {
				findings = append(findings, f)
			}
			if f, ok := ubuntuPro.finding(); ok {
				findings = append(findings, f)
			}
			if f, ok := aptSandbox.finding(base); ok {
				findings = append(findings, f)
			}
			findings = append(findings, osCallers.findings(internalTimeSources(gf, baseURL, ntpServers))...)
			findings = append(findings, serverPostureFindings(backgroundCtx(), gf)...)
			probe := doctorTrustProbe()
			findings = append(findings, probe.Rows(base)...)
			findings = probe.Apply(findings, base)
			// After Apply: a row rootFinding skips is one Apply no longer
			// judges, and a status lookup that failed says nothing about
			// whether apt trusts bodega's certificate.
			for i := range findings {
				findings[i] = aptSources.rootFinding(findings[i], base, aptServedRootsAt(base, token, allowPlaintext))
			}
			findings = append(findings, retiredConfigKeys(gf), pepperPosture(), aptKeyPosture(gf), upstreamKeyExchangeFinding(doctorPostQuantum))
			if f, ok := host.KeyExchange(base, nil); ok {
				findings = append(findings, f)
			}
			for i := range findings {
				findings[i].Detail = clientconf.RedactLocations(findings[i].Detail)
				findings[i].Remediation = clientconf.RedactLocations(findings[i].Remediation)
			}

			w := tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
			fmt.Fprintln(w, "CHECK\tSTATUS\tDETAIL")
			actionable, skipped := 0, 0
			for _, f := range findings {
				fmt.Fprintf(w, "%s\t%s\t%s\n", f.Check, f.Status, f.Detail)
				switch {
				case f.IsFinding():
					actionable++
				case f.IsSkipped():
					skipped++
				}
			}
			_ = w.Flush()

			if actionable > 0 {
				printRemediation("Remediation:", findings, host.Finding.IsFinding)
			}
			if skipped > 0 {
				printRemediation("Could not run:", findings, host.Finding.IsSkipped)
			}
			if code := doctorSummary(os.Stdout, actionable, skipped); code != 0 {
				doctorExit(code)
			}
			return nil
		},
	}
	c.Flags().BoolVar(&writeCreds, "write-credentials", false,
		"Write a read-path credential into each client's own configuration file")
	c.Flags().StringSliceVar(&configure, "configure", nil,
		"Apply this server's plan for the named systems (comma-separated); prints a diff and writes nothing without --apply")
	c.Flags().BoolVar(&apply, "apply", false,
		"With --configure: back up each file that differs, then write it")
	c.Flags().BoolVar(&writeAptSources, "write-apt-sources", false,
		"Alias for --configure apt --apply")
	c.Flags().BoolVar(&writePkgRepo, "write-pkg-repo", false,
		"Alias for --configure freebsd --apply")
	c.Flags().BoolVar(&quietPro, "quiet-ubuntu-pro", false,
		"With --configure apt: also set Ubuntu Pro's apt_news false and mask esm-cache.service on an unattached host")
	c.Flags().BoolVar(&restorePro, "restore-ubuntu-pro", false,
		"Undo the Ubuntu Pro steps --quiet-ubuntu-pro recorded, and nothing else")
	c.Flags().BoolVar(&quietOS, "quiet-os-callers", false,
		"With --configure: also turn motd-news off and hold snap refreshes on a Linux host")
	c.Flags().BoolVar(&restoreOS, "restore-os-callers", false,
		"Undo the steps --quiet-os-callers recorded, and nothing else")
	c.Flags().BoolVar(&restoreApt, "restore-apt-sources", false,
		"Undo the edits --configure apt --apply made to the distro's apt sources, and nothing else")
	c.Flags().StringVar(&caFile, "ca-file", "",
		"With --configure: also install the CA certificates in this PEM file into the trust store each named system's client reads")
	c.Flags().StringVar(&composerLock, "composer-lock", "",
		"Also report whether the dist.url entries of this composer.lock are at bodega's /composer/ route")
	c.Flags().StringSliceVar(&ntpServers, "ntp-server", nil,
		"An internal time source the chrony-nts row accepts beside the bodega server (comma-separated or repeated)")
	c.Flags().StringVar(&aptSuite, "suite", "",
		"The apt codename to configure, for an instance serving several and no profile to choose between them")
	c.Flags().StringSliceVar(&aptArchives, "archive", nil,
		"A vendor apt archive this server mirrors to configure with its key, by codename or {archive}/{codename} (repeatable)")
	c.Flags().StringVar(&pkgABI, "abi", "",
		"The pkg ABI to configure for; defaults to what `pkg config abi` reports on this host")
	c.Flags().IntVar(&pkgRelease, "release", 0,
		"FreeBSD major release whose repository tags the override disables; defaults to the one the ABI names")
	c.Flags().StringVar(&token, "token", "",
		"The token to write (bodega token generate <label>), or - to read one line from stdin. "+
			"A literal value is visible in shell history and to other users through ps; prefer --token-file or -")
	c.Flags().StringVar(&tokenFile, "token-file", "",
		"Read the token from this file, readable by its owner alone (bodega token generate <label> --output <file>)")
	c.Flags().StringVar(&baseURL, "url", "",
		"Base URL clients reach this bodega at; defaults to public_url from the config file")
	c.Flags().BoolVar(&allowPlaintext, "allow-plaintext", false,
		"Permit --url over http; refused by default because a bearer token would travel in the clear")
	return c
}

// resolveDoctorToken returns the token doctor writes. --token - reads one line
// from stdin and --token-file reads a file, so the secret stays out of shell
// history and the process list that a literal --token value lands in.
func resolveDoctorToken(token, tokenFile string, stdin io.Reader) (string, error) {
	switch {
	case tokenFile != "" && token != "":
		return "", fmt.Errorf("--token and --token-file both name the token; give one")
	case tokenFile != "":
		f, err := os.Open(tokenFile)
		if err != nil {
			return "", fmt.Errorf("--token-file: %w", err)
		}
		defer f.Close()
		fi, err := f.Stat()
		if err != nil {
			return "", fmt.Errorf("--token-file: %w", err)
		}
		if perm := fi.Mode().Perm(); perm&0o044 != 0 {
			return "", fmt.Errorf("--token-file %s is mode %04o, readable by group or other; chmod 600 %s and rotate the token if others could read it", tokenFile, perm, tokenFile)
		}
		return readTokenLine(f, "--token-file "+tokenFile)
	case token == "-":
		return readTokenLine(stdin, "--token - (stdin)")
	}
	return token, nil
}

func readTokenLine(r io.Reader, from string) (string, error) {
	line, err := bufio.NewReader(r).ReadString('\n')
	if err != nil && !errors.Is(err, io.EOF) {
		return "", fmt.Errorf("%s: %w", from, err)
	}
	line = strings.TrimRight(line, "\r\n \t")
	if line == "" {
		return "", fmt.Errorf("%s: no token on the first line", from)
	}
	return line, nil
}

// redactedErr is the boundary every --configure error crosses on its way to
// the terminal: a refusal can quote a client's location from any reader or
// planner, and a credential in it is removed here even when the producer
// forgot. errors.Is and errors.As still see the original.
func redactedErr(err error) error {
	if err == nil {
		return nil
	}
	return redactedError{err}
}

type redactedError struct{ err error }

func (e redactedError) Error() string { return clientconf.RedactLocations(e.err.Error()) }
func (e redactedError) Unwrap() error { return e.err }

// printRemediation prints one block of next steps, one line per row the
// predicate keeps. Findings and skipped checks get separate blocks because
// they ask for different things: a finding is a host to change, a skipped
// check is a run to repeat with what it needed.
func printRemediation(heading string, findings []host.Finding, keep func(host.Finding) bool) {
	// Grouped by the step rather than by the check: the posture rows share one
	// reason and one remedy, so a line each would repeat "re-run as root" four
	// times and bury the row that is genuinely its own.
	var order []string
	checks := map[string][]string{}
	// A row with no remedy is listed under its detail instead of dropped: a
	// skipped check missing from "Could not run:" reads as one that ran.
	for _, f := range findings {
		if !keep(f) {
			continue
		}
		remedy := f.Remediation
		if remedy == "" {
			remedy = f.Detail
		}
		if _, seen := checks[remedy]; !seen {
			order = append(order, remedy)
		}
		checks[remedy] = append(checks[remedy], f.Check)
	}
	if len(order) == 0 {
		return
	}
	fmt.Println()
	fmt.Println(heading)
	for _, remedy := range order {
		fmt.Printf("  [%s] %s\n", strings.Join(checks[remedy], ", "), remedy)
	}
}

// doctorSummary writes the closing lines and returns the exit code.
//
// A skipped check outranks a finding, and gets a code of its own. Exit 2 is
// what a CI gate reads as "doctor measured this host and it has gaps", and a
// run that could not read the config measured nothing: answering with 2 would
// make "fix these three and we are clean" a false statement, because the
// checks that never ran can hold any number of gaps. 3 is additive for a gate
// written as "non-zero fails", and separable for one that distinguishes.
func doctorSummary(w io.Writer, actionable, skipped int) int {
	fmt.Fprintln(w)
	switch {
	case skipped > 0 && actionable > 0:
		fmt.Fprintf(w, "%d finding(s) on what was measured, and %d check(s) that could not run and measured nothing.\n", actionable, skipped)
	case skipped > 0:
		fmt.Fprintf(w, "No finding on what was measured, and %d check(s) that could not run and measured nothing.\n", skipped)
	case actionable > 0:
		fmt.Fprintf(w, "%d finding(s) — host is not fully aligned with bodega's threat model.\n", actionable)
	default:
		fmt.Fprintln(w, "OK: host configuration aligns with bodega's threat model.")
		return 0
	}
	if skipped > 0 {
		fmt.Fprintln(w, "The host cannot be called aligned with bodega's threat model on a partial read.")
	}
	fmt.Fprintln(w, "See docs/threat-model.md for context.")
	if skipped > 0 {
		return 3
	}
	return 2
}

// writeClientCredentials lands one token in every file the eight clients read
// their credential from, and prints what it did per client.
//
// It reports rather than aborting on the first failure: /etc/apt/auth.conf.d
// needs root and the other seven do not, so a run as a normal user should
// configure seven clients and name the one it could not.
func writeClientCredentials(gf *globalFlags, token, baseURL string) error {
	if token == "" {
		return fmt.Errorf("--write-credentials needs a token to write: --token-file <file> or --token - (stdin).\n" +
			"  Mint one:  bodega token generate <label> --output <file>\n" +
			"  Name the host it belongs to:  bodega identity bind token <id> <name>")
	}
	if baseURL == "" {
		cfg, err := loadConfig(gf)
		if err != nil {
			return fmt.Errorf("load config: %w", err)
		}
		baseURL = cfg.PublicURL
	}
	if baseURL == "" {
		return fmt.Errorf("--write-credentials needs the base URL clients reach this bodega at.\n" +
			"  Pass --url https://bodega.internal, or set public_url in the config file")
	}
	base, err := url.Parse(baseURL)
	if err != nil || base.Host == "" {
		return fmt.Errorf("%q is not a URL with a host: pass --url https://bodega.internal", baseURL)
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return fmt.Errorf("resolve home directory: %w", err)
	}

	printCredentialPrecondition()

	w := tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
	fmt.Fprintln(w, "CLIENT\tSTATUS\tFILE\tNOTE")
	failed := 0
	for _, t := range host.CredentialTargets(home) {
		status, note := "written", t.Note
		changed, err := host.WriteCredential(t, base, token)
		switch {
		case err != nil:
			status, note = "FAILED", err.Error()
			failed++
		case !changed:
			// Four clients share ~/.netrc, so three of them find the entry
			// the first already wrote. Unchanged is the answer, not a failure.
			status = "current"
		}
		fmt.Fprintf(w, "%s\t%s\t%s\t%s\n", t.Client, status, t.Path, note)
	}
	_ = w.Flush()

	if failed > 0 {
		fmt.Printf("\n%d of %d clients could not be written. /etc/apt/auth.conf.d needs root; the rest do not.\n",
			failed, len(host.CredentialTargets(home)))
		os.Exit(2) //nolint:revive // same CI-gating exit code the checks use
	}
	fmt.Println()
	fmt.Println("Credential written. bodega attributes a request carrying it to whatever")
	fmt.Println("bodega identity bind token <id> <name> named, and serves it either way.")
	return nil
}

// printCredentialPrecondition states what the token being written can do
// beyond the read path, before the write rather than after it.
//
// The mutation gate checks the same tokens the read path attributes with, and
// this command runs on the client host, where the token's scopes cannot be
// read. So it names the scope to mint rather than checking the one it holds:
// a read token on a client host authorizes nothing but fetches.
func printCredentialPrecondition() {
	fmt.Println("Before writing: this token is also checked on every write and admin route.")
	fmt.Println("Write a token minted with --scope read: it is refused with 403 anywhere but")
	fmt.Println("the read path, wherever this host sits. A token holding write or admin")
	fmt.Println("authorizes those from this host if its address is inside admin_permit_cidr.")
	fmt.Println("  bodega token generate <host> --scope read")
	fmt.Println()
}

// planRequest is what `doctor --configure` asks the server for.
type planRequest struct {
	token, baseURL string
	systems        []string
	suite, abi     string
	archives       []string
	release        int
	apply          bool
	allowPlaintext bool
	quietPro       bool
	quietOS        bool
	caFile         string
}

// readCAFile reads and checks --ca-file before the run reaches the server, so
// a file doctor will not install stops it with nothing fetched or written.
func readCAFile(path string) (clientconf.CA, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return clientconf.CA{}, fmt.Errorf("--ca-file: %w. Nothing was written", err)
	}
	ca, err := clientconf.ParseCA(data)
	if err != nil {
		return clientconf.CA{}, fmt.Errorf("--ca-file %s is refused, and nothing was written: %w", path, err)
	}
	return ca, nil
}

// planBase is the URL the plan's files name bodega by: the server's
// public_url, read off a record's file URL, which is what a client's trust
// has to cover. It need not be the --url this command reached the server at.
func planBase(records []clientconf.PlanRecord, fallback string) string {
	for _, r := range records {
		if base, _, ok := strings.Cut(r.URL, "/client/"); ok {
			return base
		}
	}
	return fallback
}

// doctorPlanGOOS is the operating system --configure asks the plan for, so a
// test can fetch another platform's plan from this host.
var doctorPlanGOOS = runtime.GOOS

// configureFromPlan applies the plan GET /client/plan returns for this host,
// through internal/clientconf, the same way the served setup script does:
// every file fetched and checked against the plan's digest first, then a
// diff per file, then under apply a backup and a write.
//
// The codename goes to the server only when --suite names one. The script
// states VERSION_CODENAME because it has nothing else to go on; this command
// has always let the server choose when it could, and a host on an instance
// that generates one suite under its own name would lose that choice.
func configureFromPlan(gf *globalFlags, req planRequest) error {
	var ca *clientconf.CA
	if req.caFile != "" {
		parsed, err := readCAFile(req.caFile)
		if err != nil {
			return err
		}
		ca = &parsed
		// Ahead of the plan: a system named here that no CA is installed
		// for stops the run with nothing fetched or written.
		for _, sys := range req.systems {
			if err := clientconf.CAUnsupported(clientconf.PlanRecord{System: sys}); err != nil {
				return fmt.Errorf("--ca-file: %w. Nothing was written", err)
			}
		}
	}
	if req.baseURL == "" {
		cfg, err := loadConfig(gf)
		if err != nil {
			return fmt.Errorf("load config: %w", err)
		}
		req.baseURL = cfg.PublicURL
	}
	if req.baseURL == "" {
		return fmt.Errorf("--configure needs the base URL clients reach this bodega at.\n" +
			"  Pass --url https://bodega.internal, or set public_url in the config file")
	}
	// This run fetches the plan from the server a --ca-file CA is for, on a
	// host that by definition does not trust it yet.
	var extraRoots []*x509.Certificate
	if ca != nil {
		extraRoots = ca.Certs
	}
	client, err := doctorClient(req.baseURL, req.token, req.allowPlaintext, extraRoots)
	if err != nil {
		return err
	}
	q := url.Values{"os": {doctorPlanGOOS}}
	if req.abi == "" && doctorPlanGOOS == clientconf.OSFreeBSD {
		abi, err := localPkgABI()
		if err != nil && slices.Contains(req.systems, manifest.TypeFreeBSD) {
			return err
		}
		req.abi = abi
	}
	if req.abi != "" {
		q.Set("abi", req.abi)
	}
	if req.suite != "" {
		q.Set("codename", req.suite)
	}
	if req.release > 0 {
		q.Set("release", strconv.Itoa(req.release))
	}
	if len(req.archives) > 0 {
		q.Set("archives", strings.Join(req.archives, ","))
	}
	if os.Geteuid() == 0 {
		q.Set("root", "1")
	}
	if data, err := os.ReadFile(doctorOSRelease); err == nil {
		id, ver := clientconf.OSReleaseIDs(data)
		if clientconf.OSReleaseValueValid(id) && clientconf.OSReleaseValueValid(ver) {
			q.Set("os_id", id)
			q.Set("os_version_id", ver)
			if id == "ubuntu" {
				if mid, err := os.ReadFile(doctorMachineID); err == nil {
					if hostID := clientconf.HostID(mid); hostID != "" {
						q.Set("host_id", hostID)
					}
				}
			}
		}
	}
	var plan clientconf.Plan
	if err := getJSON(client, "/client/plan?"+q.Encode(), &plan); err != nil {
		return err
	}
	if slices.Contains(req.systems, clientconf.SystemOsquery) {
		if len(req.systems) > 1 || req.quietPro || req.quietOS {
			return fmt.Errorf("--configure osquery installs bodega's osquery extension and runs alone; configure the other systems in a second run")
		}
		return configureOsqueryExtension(os.Stdout, plan, req.apply)
	}
	records, err := plan.Select(req.systems)
	if err != nil {
		if hint := suiteHint(err, req); hint != "" {
			return fmt.Errorf("%w\n%s", err, hint)
		}
		return err
	}
	records = dockerStoreRecords(records)
	if records, err = keepPresentRuntimes(records, slices.Contains(req.systems, manifest.TypeOCI)); err != nil {
		return err
	}
	if records, err = keepDnfHost(records, slices.Contains(req.systems, manifest.TypeRpm)); err != nil {
		return err
	}
	records = keepNpmHost(records, len(req.systems) == 0)
	if len(plan.Records) > 0 {
		r := plan.Records[0]
		profile := "no profile"
		if r.Profile != "" {
			profile = "profile " + r.Profile
		}
		fmt.Printf("Plan for %s (%s, matched by %s) from %s\n\n", r.Identity, profile, r.Match, clientconf.RedactLocations(client.BaseURL))
	}
	for _, rec := range records {
		if rec.Reason != "" {
			fmt.Printf("note       %-10s %s\n", rec.System, clientconf.RedactLocations(rec.Reason))
		}
	}
	home, _ := os.UserHomeDir()
	referrers := runtimeReferrers()
	var changes []clientconf.Change
	for _, rec := range records {
		body, err := getPlanFile(client, rec.URL, req.allowPlaintext)
		if err != nil {
			return fmt.Errorf("%s: %w", rec.System, err)
		}
		if referrers[clientconf.OCIRuntimeOf(rec.Path)] == clientconf.ReferrersParsed {
			rec, body = clientconf.GrantReferrers(rec, body)
		}
		if rec.System == manifest.TypeComposer {
			if dir := clientconf.HostComposerHome(home); dir != "" {
				rec.Path = filepath.Join(dir, "config.json")
			}
		}
		c, err := clientconf.NewChange(rec, body, home)
		if err != nil {
			return err
		}
		changes = append(changes, c)
	}
	if err := clientconf.DockerHostsShadowed(changes); err != nil {
		return err
	}
	var caStep []string
	var caOSStore []string
	caOwed := owedTrustChecks(records)
	if ca != nil {
		osRelease, _ := os.ReadFile(doctorOSRelease)
		h := clientconf.CAHost{
			Base: planBase(records, client.BaseURL), Home: home, Root: doctorOCIRoot, GOOS: doctorCAGOOS, OSRelease: osRelease,
			Getenv: os.Getenv, LookupEnv: os.LookupEnv,
		}
		in, err := clientconf.AddCA(changes, *ca, h)
		if err != nil {
			return fmt.Errorf("--ca-file: %w. Nothing was written", err)
		}
		changes, caStep, caOSStore = in.Changes, in.Step, in.System
		if err := plannedCA(changes, caOwed, caOSStore, h.Base); err != nil {
			return fmt.Errorf("--ca-file: %w", err)
		}
	}
	changed := 0
	for _, c := range changes {
		if c.Unchanged() {
			fmt.Printf("unchanged  %-10s %s\n", c.Record.System, c.Target)
			continue
		}
		d, err := c.Diff()
		if err != nil {
			return err
		}
		fmt.Printf("\n%s", d)
		changed++
	}
	dnfStep, err := rpmDisableStep(changes)
	if err != nil {
		return err
	}
	if dnfStep != nil {
		fmt.Printf("\nrun        %-10s %s\n", manifest.TypeRpm, strings.Join(dnfStep, " "))
		fmt.Println("           (turns off the vendor repositories bodega.repo replaces)")
	}
	if caStep != nil {
		fmt.Printf("\nrun        %-10s %s\n", clientconf.SystemCA, strings.Join(caStep, " "))
		fmt.Println("           (rebuilds the system trust store with the CA above in it)")
	}
	swaps, err := plannedAptSwap(changes, req.suite)
	if err != nil {
		return err
	}
	for _, swap := range swaps {
		fmt.Printf("\nremove     %-10s %s  %s replaces it\n", manifest.TypeApt, swap.target, filepath.Base(swap.write.Target))
	}
	bodegaSources, aptWritten := bodegaAptSources(changes)
	var aptPlan []string
	if bodegaSources != "" {
		removed := make([]string, len(swaps))
		for i, swap := range swaps {
			removed[i] = swap.target
		}
		if aptPlan, err = aptSources.plan(aptWritten, removed, client.BaseURL); err != nil {
			return err
		}
	}
	var proPlan, osPlan []string
	if req.quietPro {
		steps, why, err := ubuntuPro.quietSteps()
		if err != nil {
			return err
		}
		ubuntuPro.ledger().printPlan(steps, why, "ubuntu-pro")
		proPlan = steps
	}
	if req.quietOS {
		steps, why, err := osCallers.quietSteps()
		if err != nil {
			return err
		}
		osCallers.ledger().printPlan(steps, why, "os-callers")
		osPlan = steps
	}
	switch {
	case changed == 0 && len(proPlan) == 0 && len(osPlan) == 0 && len(aptPlan) == 0 && dnfStep == nil && caStep == nil && len(swaps) == 0:
		fmt.Println("\nNothing to change: every file already matches the plan.")
		if ca != nil && req.apply {
			return unreadCA(caOwed, caOSStore, planBase(records, client.BaseURL))
		}
		return nil
	case !req.apply && len(proPlan)+len(osPlan)+len(aptPlan) > 0 || !req.apply && dnfStep != nil || !req.apply && caStep != nil || !req.apply && len(swaps) > 0:
		var runs []string
		for _, swap := range swaps {
			runs = append(runs, "removal of "+filepath.Base(swap.target))
		}
		if caStep != nil {
			runs = append(runs, "the trust store step")
		}
		if dnfStep != nil {
			runs = append(runs, "the dnf step")
		}
		if len(aptPlan) > 0 {
			runs = append(runs, fmt.Sprintf("%d apt source edit(s)", len(aptPlan)))
		}
		if len(proPlan) > 0 {
			runs = append(runs, fmt.Sprintf("%d Ubuntu Pro step(s)", len(proPlan)))
		}
		if len(osPlan) > 0 {
			runs = append(runs, fmt.Sprintf("%d OS caller step(s)", len(osPlan)))
		}
		fmt.Printf("\nDry run: nothing was written. Re-run with --apply to back up and write the %d file(s) and run the %s above.\n",
			changed, strings.Join(runs, " and "))
		return nil
	case !req.apply:
		fmt.Printf("\nDry run: nothing was written. Re-run with --apply to back up and write the %d file(s) above.\n", changed)
		return nil
	}
	if changed > 0 {
		applied, err := clientconf.Apply(changes, clientconf.BackupSuffix(time.Now()))
		for _, a := range applied {
			if a.Backup != "" {
				fmt.Printf("backed up  %s -> %s\n", a.Target, a.Backup)
			}
			fmt.Printf("wrote      %s\n", a.Target)
		}
		if err != nil {
			return err
		}
		if steps := upgraderWrites(changes, swaps, aptSources.root); len(steps) > 0 {
			l := aptSources.ledger()
			if err := l.quiet(steps); err != nil {
				return err
			}
			fmt.Printf("recorded   %s (undo: bodega doctor %s)\n", l.path, l.restoreFlag)
		}
	}
	for _, swap := range swaps {
		if err := swap.apply(clientconf.BackupSuffix(time.Now())); err != nil {
			return err
		}
	}
	// Ahead of every step that fetches from bodega: apt-get update against a
	// certificate the store does not yet trust fails on the certificate.
	if caStep != nil {
		if err := doctorRun(caStep[0], caStep[1:]...); err != nil {
			return fmt.Errorf("%s failed: %w.\n"+
				"  The CA is written and the system trust store was not rebuilt, so clients reading it still refuse bodega's certificate.\n"+
				"  It needs root. Re-run this command as root: it finds the store still without the CA and runs the step again", strings.Join(caStep, " "), err)
		}
		fmt.Printf("ran        %s\n", strings.Join(caStep, " "))
	}
	// Judged here, while the trust store is fresh, and returned once the
	// remaining steps have run: they do not depend on it.
	var unread error
	if ca != nil {
		unread = unreadCA(caOwed, caOSStore, planBase(records, client.BaseURL))
	}
	for _, q := range []struct {
		ledger stepRecord
		steps  []string
	}{{ubuntuPro.ledger(), proPlan}, {osCallers.ledger(), osPlan}} {
		if len(q.steps) == 0 {
			continue
		}
		if err := q.ledger.quiet(q.steps); err != nil {
			return err
		}
		fmt.Printf("recorded   %s (undo: bodega doctor %s)\n", q.ledger.path, q.ledger.restoreFlag)
	}
	if len(aptPlan) > 0 {
		if err := disableDistroAptSources(bodegaSources, aptPlan); err != nil {
			return err
		}
	}
	if dnfStep != nil {
		if err := doctorRun(dnfStep[0], dnfStep[1:]...); err != nil {
			return fmt.Errorf("%s failed: %w.\n"+
				"  bodega.repo is written and the vendor repositories it replaces are still enabled, so dnf can still fetch around bodega.\n"+
				"  config-manager comes from dnf-plugins-core and needs root: sudo dnf install dnf-plugins-core, then re-run", strings.Join(dnfStep, " "), err)
		}
		fmt.Printf("ran        %s\n", strings.Join(dnfStep, " "))
	}
	aptHinted := false
	if len(aptPlan) > 0 {
		aptHinted = true
		fmt.Println("\nApply it:  apt-get update")
	}
	for _, c := range changes {
		switch {
		case c.Unchanged():
		case c.Record.System == manifest.TypeApt && (strings.HasSuffix(c.Target, ".sources") || strings.HasSuffix(c.Target, ".list")) && !aptHinted:
			aptHinted = true
			fmt.Println("\nApply it:  apt-get update")
		case c.Record.System == manifest.TypeRpm && strings.HasSuffix(c.Record.Path, clientconf.RpmRepoPath):
			fmt.Println("\nApply it:  dnf makecache")
		case c.Record.System == manifest.TypeFreeBSD:
			fmt.Println("\nApply it:  pkg update")
			fmt.Println("Confirm the upstream repository is off:  pkg -vv | grep -A2 -E '^  (FreeBSD|bodega)'")
		}
	}
	printRuntimeRestarts(changes)
	return unread
}

// disableDistroAptSources runs the apt source edits once apt-get update
// against bodega.sources alone has succeeded, so a host whose bodega does not
// answer keeps the sources it has rather than being left with none that work.
func disableDistroAptSources(bodegaSources string, steps []string) error {
	update := aptUpdateAgainst(bodegaSources)
	if err := doctorRun(update[0], update[1:]...); err != nil {
		return fmt.Errorf("%s failed: %w.\n"+
			"  bodega.sources is written and nothing in the distro's sources was disabled, so apt still reads them beside bodega.\n"+
			"  Fix what apt printed above (the URL in %s, its Signed-By key, the suite), confirm it with the same command, then re-run",
			shellJoin(update), err, bodegaSources)
	}
	fmt.Printf("ran        %s\n", shellJoin(update))
	l := aptSources.ledger()
	if err := l.quiet(steps); err != nil {
		return err
	}
	fmt.Printf("recorded   %s (undo: bodega doctor %s)\n", l.path, l.restoreFlag)
	return nil
}

// doctorLookPath is how doctor asks whether a container runtime is installed,
// doctorOCIRoot the directory its /etc files are read under, and
// doctorPackageRoot the one the dpkg database is read under, so a test can
// stand in for each.
//
// doctorDockerdVersion is on no report path: doctor runs no client to learn
// where it connects. It names the one function here that would run dockerd,
// so a test can install it and show the report still runs nothing.
var (
	doctorLookPath       = exec.LookPath
	doctorOCIRoot        = ""
	doctorPackageRoot    = ""
	doctorDockerdVersion = host.RunDockerdVersion
)

// doctorCAGOOS is the operating system whose trust stores --ca-file installs
// into and the report reads, so a test can plan each family's install from
// one host. The install and the report share it: which files a client loads
// depends on the platform, and the two have to agree on them.
var doctorCAGOOS = runtime.GOOS

// doctorTrustProbe is how the report reads the certificate bodega serves and
// the trust stores on this host, so a test can stand in for both.
var doctorTrustProbe = func() host.TrustProbe {
	home, _ := os.UserHomeDir()
	return host.TrustProbe{
		Root: doctorOCIRoot, Home: home, GOOS: doctorCAGOOS, Getenv: os.Getenv, LookupEnv: os.LookupEnv, ConfigDir: doctorConfigDir,
		Node: doctorNode, Pip: doctorPip, ClassicalKeyExchange: !doctorPostQuantum,
	}
}

// doctorPostQuantum is upstream_tls_post_quantum for this doctor run, which
// its CA transport and certificate probe follow. The tls-key-exchange row
// does not: it measures what a default client of bodega gets.
var doctorPostQuantum = true

// outboundPostQuantum is upstream_tls_post_quantum from the config file, true
// where none reads: the key is a server's, and a client host has no file.
func outboundPostQuantum(gf *globalFlags) bool {
	cfg, err := loadConfig(gf)
	return err != nil || cfg.UpstreamPostQuantum()
}

// upstreamKeyExchangeFinding reports upstream_tls_post_quantum, a finding
// when it turns the post-quantum key exchange off for this host's outbound
// connections.
func upstreamKeyExchangeFinding(postQuantum bool) host.Finding {
	f := host.Finding{Check: "upstream-key-exchange", Status: host.StatusOK,
		Detail: "outbound TLS offers the post-quantum X25519MLKEM768 key exchange"}
	if postQuantum {
		return f
	}
	f.Status = host.StatusWarn
	f.Detail = "upstream_tls_post_quantum is false: outbound key exchange is classical (X25519, then P-256), " +
		"so upstream traffic recorded now can be decrypted once a quantum computer breaks X25519"
	f.Remediation = "Remove upstream_tls_post_quantum from the config file unless a TLS-inspecting proxy or firewall " +
		"between this host and its upstreams drops the larger post-quantum ClientHello"
	return f
}

// doctorClient is the client every doctor request to a bodega server goes
// through, so upstream_tls_post_quantum reaches each of their handshakes and
// not only the ones a --ca-file run makes.
func doctorClient(base, token string, allowPlaintext bool, extraRoots []*x509.Certificate) (*Client, error) {
	client, err := NewClient(base, token, allowPlaintext)
	if err != nil {
		return nil, err
	}
	client.HTTP.Transport = caTransport(extraRoots, doctorPostQuantum)
	return client, nil
}

// caTransport is net/http's default transport trusting certs beside the
// system store, offering the key-exchange groups upstream_tls_post_quantum
// set to postQuantum names. With no certs RootCAs stays nil, so verification
// is the platform's own, as it is for net/http's default transport.
func caTransport(certs []*x509.Certificate, postQuantum bool) *http.Transport {
	var pool *x509.CertPool
	if len(certs) > 0 {
		var err error
		pool, err = x509.SystemCertPool()
		if err != nil || pool == nil {
			pool = x509.NewCertPool()
		}
		for _, cert := range certs {
			pool.AddCert(cert)
		}
	}
	tr := http.DefaultTransport.(*http.Transport).Clone()
	tr.TLSClientConfig = &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12, CurvePreferences: config.UpstreamCurvePreferences(postQuantum)}
	return tr
}

// doctorConfigDir is the per-user configuration directory of the platform
// doctorCAGOOS names, which is where that platform's go keeps its env file.
// It is os.UserConfigDir except where a test plans another platform's
// install from this one.
func doctorConfigDir() (string, error) {
	if doctorCAGOOS == runtime.GOOS {
		return os.UserConfigDir()
	}
	home, err := os.UserHomeDir()
	switch {
	case err != nil:
		return "", err
	case doctorCAGOOS == clientconf.OSDarwin:
		return filepath.Join(home, "Library", "Application Support"), nil
	case os.Getenv("XDG_CONFIG_HOME") != "":
		return os.Getenv("XDG_CONFIG_HOME"), nil
	}
	return filepath.Join(home, ".config"), nil
}

// doctorNode and doctorPip answer for what the host's Node and pip verify
// against by default, which doctor does not run either to learn, so a test
// can stand in for each.
var (
	doctorNode = host.AskNode
	doctorPip  = host.AskPip
)

// owedTrustChecks lists the trust checks the plan's records owe a verdict
// on after a CA install: every check of each system the plan writes for,
// and for OCI only the runtimes it writes a file for, so a runtime this host
// does not run owes nothing and one it does cannot pass on another's verdict.
func owedTrustChecks(records []clientconf.PlanRecord) []string {
	checks := host.TrustSystems()
	var owed []string
	for _, check := range slices.Sorted(maps.Keys(checks)) {
		if slices.ContainsFunc(records, func(rec clientconf.PlanRecord) bool {
			if rec.System != checks[check] {
				return false
			}
			return rec.System != manifest.TypeOCI || check == "oci-"+clientconf.OCIRuntimeOf(rec.Path)
		}) {
			owed = append(owed, check)
		}
	}
	return owed
}

// unreadCA is the error for each owed check whose client, after this run
// installed the CA, was not shown to verify bodega's certificate. Every
// check owes a verdict, and only a verified one passes:
//
//   - a client still reading a store without the CA (an environment variable
//     or a setting in a file the plan does not edit, outranking what the plan
//     wrote);
//   - a client whose trust could not be determined, which is not a pass;
//   - a client that reads nothing pointing it at bodega (a registry the
//     environment names elsewhere, configuration loaded from where this
//     command does not look), which the install therefore did not reach.
//
// A run that leaves any of them exits non-zero, because for that client no
// install was established. A system with no trust check of its own owes
// nothing here.
//
// osStore names the systems whose anchors the plan put in the operating
// system's trust store. This process loaded that store before the rebuild,
// so those systems are verified against the store's files as the rebuild
// left them and never against the loaded copy. Either way the served
// chain is verified in full for the plan's hostname: an install says which
// roots exist, never that the certificate bodega serves is valid under them.
// For every other system the plan left that store alone, so the client is
// judged against what it reads today: the store as it stands and the files
// the plan wrote for it.
func unreadCA(owed, osStore []string, base string) error {
	parts, err := judgeCA(owed, osStore, base, func() ([]*x509.Certificate, error) {
		return clientconf.SystemRoots(doctorCAHost())
	})
	if err != nil {
		return fmt.Errorf("the CA is written, and whether the clients it was installed for verify bodega's certificate could not be checked: %w. Re-run once bodega answers", err)
	}
	if len(parts) == 0 {
		return nil
	}
	return fmt.Errorf("the CA is written, and %s", strings.Join(parts, "\nAlso, "))
}

// plannedCA judges the plan before anything is written: the same verdicts
// unreadCA reads after the install, over the host's files as changes would
// leave them and the system store as the rebuild would leave it, an anchor
// the plan replaces taking its old certificates out with it. A
// client the install would leave refusing, unchecked or unverified is
// refused here instead, so a refusal never follows a write.
func plannedCA(changes []clientconf.Change, owed, osStore []string, base string) error {
	files := map[string][]byte{}
	for _, c := range changes {
		if !c.Unchanged() {
			files[c.Target] = c.New
		}
	}
	var parts []string
	err := plannedfs.With(files, func() error {
		var err error
		parts, err = judgeCA(owed, osStore, base, func() ([]*x509.Certificate, error) {
			return clientconf.ProposedSystemRoots(doctorCAHost(), changes)
		})
		return err
	})
	if err != nil {
		return fmt.Errorf("whether the clients this plan installs the CA for would verify bodega's certificate could not be checked: %w. Nothing was written. Re-run once bodega answers", err)
	}
	if len(parts) == 0 {
		return nil
	}
	return fmt.Errorf("with this plan applied, %s\nNothing was written", strings.Join(parts, "\nAlso, "))
}

// judgeCA is each owed check's verdict, as the lines of the error they make,
// none when every client verifies bodega. rebuilt is the system store as a
// client started now reads it once the rebuild for osStore has run.
//
// When the plan rebuilds the system store, every owed client is judged
// against rebuilt, not only the ones the rebuild was for: Docker and
// containerd read the system store beside their own certs.d file, and a
// rebuild that replaces a managed anchor takes a root away from them too.
// This process loaded the system store before the write and Go never
// reloads it, so its pool would still hold that root.
func judgeCA(owed, osStore []string, base string, rebuilt func() ([]*x509.Certificate, error)) ([]string, error) {
	probe := doctorTrustProbe()
	if len(osStore) > 0 {
		probe.System = func(chain []*x509.Certificate, name string) error {
			roots, err := rebuilt()
			if err != nil {
				return fmt.Errorf("the system trust store's files could not be read: %w", err)
			}
			if len(roots) == 0 {
				return errors.New("the system trust store's files hold no certificate")
			}
			return host.VerifyServed(chain, name, roots)
		}
	}
	verdicts, err := probe.Judge(owed, base)
	if err != nil {
		return nil, err
	}
	slices.SortFunc(verdicts, func(a, b host.TrustVerdict) int { return strings.Compare(a.Check, b.Check) })
	var refused, unchecked, absent []string
	for _, v := range verdicts {
		// One system with several clients names the client, not the system.
		name := v.System
		if v.System == manifest.TypeOCI {
			name = v.Check
		}
		switch v.State {
		case host.TrustFailed:
			refused = append(refused, fmt.Sprintf("  %s: %s", name, clientconf.RedactLocations(v.Detail)))
		case host.TrustUnchecked:
			unchecked = append(unchecked, fmt.Sprintf("  %s: %s", name, clientconf.RedactLocations(v.Detail)))
		case host.TrustAbsent:
			absent = append(absent, fmt.Sprintf("  %s: nothing this command finds its client reading points it at %s", name, base))
		}
	}
	var parts []string
	if len(refused) > 0 {
		parts = append(parts, fmt.Sprintf("%d client(s) still read a store without it, so they still refuse bodega's certificate:\n%s\n"+
			"  Unset the variable or correct the setting that names that store, then re-run: this command edits the configuration files a client reads, not its environment",
			len(refused), strings.Join(refused, "\n")))
	}
	if len(unchecked) > 0 {
		parts = append(parts, fmt.Sprintf("%d client(s) could not be checked, which is not a pass:\n%s\n"+
			"  Remove what keeps this command from reading that client's trust, then re-run",
			len(unchecked), strings.Join(unchecked, "\n")))
	}
	if len(absent) > 0 {
		parts = append(parts, fmt.Sprintf("%d client(s) are unverified, so whether each loads what was written is not established:\n%s\n"+
			"  Unset the variable or correct the setting that sends the client elsewhere (a registry or index the environment names, a configuration file read in place of the one written), then re-run",
			len(absent), strings.Join(absent, "\n")))
	}
	return parts, nil
}

// doctorRebuiltRoots reads the system trust store from the files its rebuild
// command writes, nil on a host whose store doctor does not install into.
var doctorRebuiltRoots = func() []*x509.Certificate {
	roots, _ := clientconf.SystemRoots(doctorCAHost())
	return roots
}

// doctorCAHost is the host whose system trust store doctor installs into.
func doctorCAHost() clientconf.CAHost {
	osRelease, _ := os.ReadFile(doctorOSRelease)
	return clientconf.CAHost{Root: doctorOCIRoot, GOOS: doctorCAGOOS, OSRelease: osRelease}
}

// doctorDnfConf and doctorYumReposDirs are where doctor reads dnf's
// configuration, and doctorRun how it runs the dnf step, so a test can stand
// in for each.
var (
	doctorDnfConf      = clientconf.DnfMainConf
	doctorYumReposDirs = clientconf.YumReposDirs
	doctorRun          = func(name string, args ...string) error {
		cmd := exec.Command(name, args...)
		cmd.Stdout, cmd.Stderr = os.Stdout, os.Stderr
		return cmd.Run()
	}
)

// keepDnfHost drops the rpm records on a host with no dnf, as
// keepPresentRuntimes drops a runtime the host does not run. named says the
// operator asked for rpm by name, where that is an error instead.
func keepDnfHost(records []clientconf.PlanRecord, named bool) ([]clientconf.PlanRecord, error) {
	if _, err := doctorLookPath("dnf"); err == nil {
		return records, nil
	}
	var out []clientconf.PlanRecord
	saw := false
	for _, r := range records {
		if r.System == manifest.TypeRpm && r.Action == clientconf.PlanInstall {
			saw = true
			continue
		}
		out = append(out, r)
	}
	switch {
	case saw && named:
		return nil, fmt.Errorf("the rpm system configures dnf, and dnf is not on PATH here, so nothing was written.\n" +
			"  Run it on a RHEL-family host (Rocky, AlmaLinux, RHEL 9 or 10)")
	case saw:
		fmt.Printf("skip       %-10s no dnf on PATH\n", manifest.TypeRpm)
	}
	return out, nil
}

// keepNpmHost drops npm's records from a run naming no systems on a host
// with no npm, when npm's file is the global npmrc only that npm could name.
// A run naming npm keeps them, and TargetPath refuses it.
func keepNpmHost(records []clientconf.PlanRecord, unnamed bool) []clientconf.PlanRecord {
	global := slices.ContainsFunc(records, func(r clientconf.PlanRecord) bool {
		return r.System == manifest.TypeNpm && r.Path == clientconf.NpmGlobalConfigPath
	})
	if !unnamed || !global || !clientconf.NpmAbsent(clientconf.HostNpm()) {
		return records
	}
	fmt.Printf("skip       %-10s npm is not installed on this host; once it is, --configure npm configures it\n", manifest.TypeNpm)
	return slices.DeleteFunc(records, func(r clientconf.PlanRecord) bool { return r.System == manifest.TypeNpm })
}

// rpmDisableStep is the dnf config-manager command that turns off the vendor
// repositories bodega.repo carries a section for, or nil when none of them is
// enabled on this host. It is read from the file the plan writes rather than
// the plan's notes, so a repository rpm_upstreams leaves out is never
// disabled with nothing in its place.
func rpmDisableStep(changes []clientconf.Change) ([]string, error) {
	var repoFile *clientconf.Change
	for i, c := range changes {
		if c.Record.System == manifest.TypeRpm && strings.HasSuffix(c.Record.Path, clientconf.RpmRepoPath) {
			repoFile = &changes[i]
		}
	}
	if repoFile == nil {
		return nil, nil
	}
	data, err := os.ReadFile(doctorOSRelease)
	if err != nil {
		return nil, fmt.Errorf("rpm: read %s to name the vendor repositories to disable: %w", doctorOSRelease, err)
	}
	d, ok := clientconf.RpmDistroFor(clientconf.OSReleaseIDs(data))
	if !ok {
		id, ver := clientconf.OSReleaseIDs(data)
		return nil, fmt.Errorf("rpm: the plan configures dnf, and %s reads ID=%s VERSION_ID=%s, which this bodega's rpm client table does not name; upgrade bodega on this host", doctorOSRelease, id, ver)
	}
	conf, err := clientconf.ReadDnfConfig(doctorDnfConf, doctorYumReposDirs)
	if err != nil {
		return nil, fmt.Errorf("rpm: %w", err)
	}
	if dir := filepath.Dir(repoFile.Target); !conf.ReadsDir(dir) {
		dirs := strings.Join(conf.ReposDirs, ",")
		if dirs == "" {
			dirs = "nothing"
		}
		return nil, fmt.Errorf("rpm: %s sets reposdir to %s, so dnf would never read %s and nothing was written.\n"+
			"  Add %s to reposdir in %s, then re-run", doctorDnfConf, dirs, repoFile.Target, dir, doctorDnfConf)
	}
	for _, s := range conf.Skipped {
		fmt.Printf("skip       %-10s dnf skips %s as malformed (%v), so nothing in it is disabled; repair or remove it, then re-run\n",
			manifest.TypeRpm, s.File, s.Err)
	}
	ids := clientconf.RpmDisableIDs(d, clientconf.RpmHostUpstreams(repoFile.New), conf.Repos, clientconf.RpmBasearch(runtime.GOARCH))
	if len(ids) == 0 {
		return nil, nil
	}
	return append([]string{"dnf", "config-manager", "--set-disabled"}, ids...), nil
}

// dockerStoreRecords adds Docker's hosts.toml records where dockerd is on
// PATH and keeps its images in the containerd image store, judged under the
// root the plan's daemon.json is written beneath. A daemon.json dockerd
// refuses adds nothing: the merge into it refuses the run on its own.
func dockerStoreRecords(records []clientconf.PlanRecord) []clientconf.PlanRecord {
	if !runtimePresent(clientconf.RuntimeDocker) {
		return records
	}
	home, _ := os.UserHomeDir()
	for _, r := range records {
		if r.System != manifest.TypeOCI || !strings.HasSuffix(r.Path, clientconf.DockerDaemonPath) {
			continue
		}
		target, err := clientconf.TargetPath(r.Path, home)
		if err != nil {
			return records
		}
		if containerd, err := clientconf.DockerContainerdStore(strings.TrimSuffix(target, clientconf.DockerDaemonPath)); err == nil && containerd {
			return clientconf.DockerHostsRecords(records)
		}
		return records
	}
	return records
}

// runtimeReferrers is, for dockerd and containerd on PATH, whether the
// package database records a release whose hosts.toml parser accepts the
// referrers capability. Either one absent or unread is ReferrersUnknown, and
// its hosts.toml keeps the capability list every release loads.
func runtimeReferrers() map[string]clientconf.ReferrersSupport {
	out := map[string]clientconf.ReferrersSupport{}
	for _, rt := range []string{clientconf.RuntimeDocker, clientconf.RuntimeContainerd} {
		if bin, err := doctorLookPath(clientconf.RuntimeBinaries[rt][0]); err == nil {
			out[rt], _ = clientconf.RuntimeReferrers(doctorPackageRoot, rt, bin)
		}
	}
	return out
}

// recordBinaries names the commands whose presence on PATH says this host
// runs the runtime that reads the file at p. Docker Desktop's engine runs in
// a VM on macOS and the docker CLI is all the Mac has, so the CLI stands for
// it there.
func recordBinaries(p string) []string {
	if p == clientconf.DockerDesktopDaemonPath {
		return []string{"docker"}
	}
	return clientconf.RuntimeBinaries[clientconf.OCIRuntimeOf(p)]
}

// runtimePresent reports whether any of rt's commands is on PATH.
func runtimePresent(rt string) bool {
	return anyOnPath(clientconf.RuntimeBinaries[rt])
}

// anyOnPath reports whether any of bins is on PATH.
func anyOnPath(bins []string) bool {
	for _, bin := range bins {
		if _, err := doctorLookPath(bin); err == nil {
			return true
		}
	}
	return false
}

// keepPresentRuntimes drops each oci record whose runtime this host does not
// run. The server cannot see which runtimes a host has, so its plan carries
// every one, and writing daemon.json on a host with no dockerd configures
// nothing but leaves a file to puzzle over. named says the operator asked for
// oci by name, where finding no runtime at all is an error rather than a
// quiet skip.
func keepPresentRuntimes(records []clientconf.PlanRecord, named bool) ([]clientconf.PlanRecord, error) {
	var out []clientconf.PlanRecord
	sawOCI := false
	var bins []string
	for _, r := range records {
		if r.System != manifest.TypeOCI || r.Action != clientconf.PlanInstall {
			out = append(out, r)
			continue
		}
		sawOCI = true
		for _, b := range recordBinaries(r.Path) {
			if !slices.Contains(bins, b) {
				bins = append(bins, b)
			}
		}
		if anyOnPath(recordBinaries(r.Path)) {
			out = append(out, r)
		}
	}
	for _, r := range out {
		if r.System == manifest.TypeOCI {
			return out, nil
		}
	}
	if sawOCI && named {
		return nil, fmt.Errorf("the oci system configures a container runtime, and none is on PATH here (looked for %s), so nothing was written.\n"+
			"  Install the runtime first; doctor looks for it on this process's PATH, so run it with the PATH the runtime's service uses", strings.Join(bins, ", "))
	}
	if sawOCI {
		fmt.Printf("skip       %-10s no container runtime on PATH\n", manifest.TypeOCI)
	}
	return out, nil
}

// printRuntimeRestarts names the restart each container runtime needs to
// read what was written, once per runtime, and runs none: restarting dockerd
// stops every container it runs, which is the operator's to schedule.
// podman and buildah read registries.conf on their next run.
func printRuntimeRestarts(changes []clientconf.Change) {
	done := map[string]bool{}
	for _, c := range changes {
		rt := ""
		if c.Record.System == manifest.TypeOCI && !c.Unchanged() {
			rt = clientconf.OCIRuntimeOf(c.Record.Path)
		}
		if rt == "" || done[rt] {
			continue
		}
		done[rt] = true
		switch rt {
		case clientconf.RuntimeDocker:
			if c.Record.Path == clientconf.DockerDesktopDaemonPath {
				fmt.Println("\nRestart Docker Desktop to read it (running containers stop):  docker desktop restart, or Quit Docker Desktop and open it again")
				break
			}
			fmt.Println("\nRestart dockerd to read it (running containers stop unless live-restore is set):  systemctl restart docker")
		case clientconf.RuntimeContainerd:
			fmt.Println("\nRestart containerd to read config_path:  systemctl restart containerd")
		case clientconf.RuntimePodman:
			if _, err := doctorLookPath("crio"); err == nil {
				fmt.Println("\nRestart CRI-O to read it:  systemctl restart crio")
			}
		}
	}
}

// doctorOCIRegistries is the registries bodega at base serves this host,
// one per containerd hosts.toml record of its plan: the server renders one
// for each oci_upstreams key, so the record paths name its registry set. A
// client's own config is not the server's, so nothing local stands in for
// it; the string says why the set could not be read. The plan's oci paths
// are Linux paths, which is where dockerd and containerd read them. Asked
// only where dockerd or containerd is on PATH, the rows that read the set.
func doctorOCIRegistries(base, token string, allowPlaintext bool) ([]string, string) {
	if !runtimePresent(clientconf.RuntimeDocker) && !runtimePresent(clientconf.RuntimeContainerd) {
		return nil, ""
	}
	if base == "" {
		return nil, "doctor knows no bodega URL; pass --url"
	}
	// The reason lands inside a one-line report row, and the client's
	// errors carry a second line of advice.
	oneLine := func(err error) string { return strings.ReplaceAll(err.Error(), "\n", "; ") }
	client, err := doctorClient(base, token, allowPlaintext, nil)
	if err != nil {
		return nil, oneLine(err)
	}
	client.HTTP.Timeout = 10 * time.Second
	var plan clientconf.Plan
	if err := getJSON(client, "/client/plan?"+url.Values{"os": {clientconf.OSLinux}}.Encode(), &plan); err != nil {
		return nil, oneLine(err)
	}
	var regs []string
	for _, r := range plan.Records {
		if r.System != manifest.TypeOCI || r.Action != clientconf.PlanInstall {
			continue
		}
		if _, rest, ok := strings.Cut(r.Path, clientconf.ContainerdCertsDir+"/"); ok {
			if reg, ok := strings.CutSuffix(rest, "/hosts.toml"); ok && !strings.Contains(reg, "/") && !slices.Contains(regs, reg) {
				regs = append(regs, reg)
			}
		}
	}
	slices.Sort(regs)
	return regs, ""
}

// doctorBaseURL is the bodega URL doctor's report compares a client's
// mirror against: --url, else public_url, else "" when neither is set.
func doctorBaseURL(gf *globalFlags, baseURL string) string {
	if baseURL != "" {
		return baseURL
	}
	if cfg, err := loadConfig(gf); err == nil {
		return cfg.PublicURL
	}
	return ""
}

// doctorOSRelease is where suiteHint reads this host's codename.
var doctorOSRelease = osReleasePath

// doctorMachineID is where an Ubuntu host's host_id comes from.
var doctorMachineID = clientconf.MachineIDPath

// suiteHint suggests --suite when the refusal Select returned holds the apt
// skip for a server that would not choose among its suites, and this host's
// own codename is one of them. Any other refusal gets nothing, since --suite
// fixes none of them. It is only a suggestion: the host's release is the
// likely answer, not a certain one, and a host deliberately reading another
// suite would be rewritten without notice.
//
// Once a vendor archive mirrors the same codename, the server lists the
// default archive's suite as /{codename}, since a bare one is ambiguous and
// refused, so the hint names whichever spelling the list carries. A codename
// listed only under a vendor archive gets no hint: the host's own release is
// the distribution's suite, not a vendor's.
func suiteHint(selectErr error, req planRequest) string {
	var blocked *clientconf.BlockedError
	if req.suite != "" || !errors.As(selectErr, &blocked) {
		return ""
	}
	local := osReleaseCodename(doctorOSRelease)
	if local == "" {
		return ""
	}
	for _, r := range blocked.Records {
		if r.System != manifest.TypeApt || r.Action != clientconf.PlanSkip {
			continue
		}
		suites, ok := clientconf.AptSuiteChoices(r.Reason)
		if !ok {
			continue
		}
		for _, suite := range []string{local, "/" + local} {
			if slices.Contains(suites, suite) {
				return fmt.Sprintf("  This host's VERSION_CODENAME in %s is %s, which this server serves. To read it, re-run with --suite %s",
					doctorOSRelease, local, suite)
			}
		}
	}
	return ""
}

// getPlanFile fetches one URL a plan names. The URL carries the server's
// public_url, which need not be the --url this command was given, so the
// plain-http rule is applied to it again rather than inherited.
func getPlanFile(c *Client, raw string, allowPlaintext bool) ([]byte, error) {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return nil, fmt.Errorf("the plan names %q, which is not a URL with a host; refusing to fetch it", raw)
	}
	switch {
	case u.Scheme == "https":
	case u.Scheme == "http" && allowPlaintext:
	case u.Scheme == "http":
		return nil, fmt.Errorf("the plan names %s, which is plain http, and --allow-plaintext is not set.\n"+
			"  Set public_url on the server to https, or pass --allow-plaintext on a link you trust", raw)
	default:
		return nil, fmt.Errorf("the plan names %s, which is not an http or https URL; refusing to fetch it", raw)
	}
	req, err := http.NewRequest(http.MethodGet, raw, nil)
	if err != nil {
		return nil, err
	}
	if c.Token != "" {
		req.Header.Set("Authorization", "Bearer "+c.Token)
	}
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return nil, fmt.Errorf("GET %s: %w", raw, err)
	}
	defer func() { _ = resp.Body.Close() }()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", raw, err)
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("GET %s: %s\n%s", raw, resp.Status, serverError(body))
	}
	return body, nil
}

// localPkgABI asks pkg what ABI this host is, which is the only authority on
// it: the ABI string carries the release and the architecture as pkg spells
// them, and a value composed from runtime.GOARCH is wrong on every host where
// those two spellings differ.
func localPkgABI() (string, error) {
	out, err := exec.Command("pkg", "config", "abi").Output()
	if err != nil {
		return "", fmt.Errorf("--configure freebsd needs the ABI to configure for, and `pkg config abi` did not answer on this host (%v).\n"+
			"  Pass it:  --abi FreeBSD:14:amd64", err)
	}
	abi := strings.TrimSpace(string(out))
	if abi == "" {
		return "", fmt.Errorf("`pkg config abi` returned nothing on this host.\n" +
			"  Pass it:  --abi FreeBSD:14:amd64")
	}
	return abi, nil
}

// getJSON reads one JSON document off the read API, treating any non-200 as
// the failure it is: a caller here is asking a question with one right answer.
func getJSON(c *Client, path string, out any) error {
	body, err := getBody(c, path)
	if err != nil {
		return err
	}
	if err := json.Unmarshal(body, out); err != nil {
		return fmt.Errorf("parse %s: %w", path, err)
	}
	return nil
}

func getBody(c *Client, path string) ([]byte, error) {
	resp, err := c.Get(path)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", path, err)
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("GET %s: %s\n%s", path, resp.Status, serverError(body))
	}
	return body, nil
}

// retiredKeyReaders names the config keys nothing reads any more, and what to
// do about each. Save preserves a key it did not parse, so a retired key
// survives every write and goes on looking like a setting in force — which is
// B11's reason for reporting tls_autocert at the server, and the same reason
// this row exists for an operator who never starts one.
var retiredKeyReaders = []struct {
	key    string
	reason string
}{
	{"tls_autocert", "bodega has no ACME client; set tls_cert and tls_key, or terminate TLS in front and set allow_plaintext"},
	{"tls_domain", "bodega has no ACME client; set tls_cert and tls_key, or terminate TLS in front and set allow_plaintext"},
	{"custom_paths", "the per-type roots are always honored, so this gated nothing; delete the key and keep or clear the roots themselves"},
}

// retiredConfigKeys reports keys the file still carries that nothing reads. A
// key held at its zero value says nothing was asked for and is not reported:
// "custom_paths": false and an absent custom_paths describe the same install.
func retiredConfigKeys(gf *globalFlags) host.Finding {
	f := host.Finding{Check: "retired-config-keys", Status: host.StatusOK}

	cfg, err := loadConfig(gf)
	if err != nil {
		f.Status = host.StatusSkip
		f.Detail = "could not read the config file: " + err.Error()
		f.Remediation = skipRemedy(config.ConfigPath(), err)
		return f
	}

	var found []string
	for _, k := range retiredKeyReaders {
		raw, ok := cfg.RawFileValue(k.key)
		if !ok || isZeroJSON(raw) {
			continue
		}
		found = append(found, k.key+" ("+k.reason+")")
	}
	if len(found) == 0 {
		f.Detail = "the config file carries no key that nothing reads"
		return f
	}
	f.Status = host.StatusWarn
	f.Detail = "retired keys still in " + config.ConfigPath() + ": " + strings.Join(found, "; ")
	f.Remediation = "delete them; they are preserved on every save and read by nothing"
	return f
}

// pepperPosture reports a pepper the account the server runs as cannot read.
//
// doctor normally runs as root, which reads every file on the box, so the
// question is not whether this process can open it. The account comes from the
// systemd unit's User= (or BODEGA_SERVICE_USER), and the test is that
// account's uid and group memberships against the pepper's mode and every
// directory above it.
func pepperPosture() host.Finding {
	st, resErr := audit.ResolvePepper(audit.DefaultPepperPaths)
	id, err := audit.ResolveServiceIdentity()
	return pepperFinding(st, resErr, id, err)
}

func pepperFinding(st audit.PepperState, resErr error, id audit.ServiceIdentity, idErr error) host.Finding {
	f := host.Finding{Check: "pepper", Status: host.StatusOK}
	if st.Path == "" {
		f.Status = host.StatusNA
		f.Detail = "no pepper on this host; the first `bodega token generate` writes one"
		return f
	}
	// A path that will not open for this process is reported ahead of the
	// account checks below, which would answer a permission question about a
	// file whose problem is not permission. Absent this branch a symlink cycle
	// read as "no pepper on this host" while the server refused every token.
	var unreadable *audit.PepperUnreadableError
	if errors.As(resErr, &unreadable) && !errors.Is(resErr, fs.ErrPermission) {
		f.Status = host.StatusFail
		f.Detail = fmt.Sprintf("%s is the pepper in force and cannot be read: %v; every token minted on this "+
			"host is answered with \"invalid token\", which names the credential rather than this file",
			st.Path, unreadable.Err)
		f.Remediation = "repair or remove " + st.Path + ", then mint again with `sudo bodega token generate`"
		return f
	}
	switch {
	case errors.Is(idErr, audit.ErrNoServiceAccount):
		f.Status = host.StatusNA
		f.Detail = st.Path + " is in force, and this host names no service account (no systemd unit with " +
			"User=, no " + audit.ServiceUserEnv + "): whoever writes the pepper is whoever reads it"
		return f
	case idErr != nil:
		f.Status = host.StatusFail
		f.Detail = "cannot tell which account serves " + st.Path + ": " + idErr.Error()
		f.Remediation = "create the account the unit names, or set " + audit.ServiceUserEnv
		return f
	}

	ok, blocker, err := id.CanRead(st.Path)
	switch {
	case ok:
		f.Detail = fmt.Sprintf("%s is readable by %q, the account %s runs the server as", st.Path, id.Name, id.Source)
		return f
	case err != nil:
		f.Status = host.StatusWarn
		f.Detail = "could not inspect " + blocker + ": " + err.Error()
		f.Remediation = "check the pepper exists and this account can stat it"
		return f
	}

	f.Status = host.StatusFail
	f.Detail = fmt.Sprintf("%s refuses %q, the account %s runs the server as: every token minted on this host "+
		"is answered with \"invalid token\", which names the credential rather than this file",
		blocker, id.Name, id.Source)
	f.Remediation = audit.PepperRemedy("sudo ", blocker, id.Group)
	return f
}

// aptKeyDelivery is what systemd hands the server for the APT signing key:
// whether LoadCredential= still names it once every drop-in is applied, and
// which drop-in emptied the list when one did.
type aptKeyDelivery struct {
	delivered bool
	clearedBy string
}

// systemctlShow answers `systemctl show bodega.service` for the properties
// named, one per key. A variable so a test can stand in for systemd.
var systemctlShow = func(props ...string) (map[string]string, error) {
	args := []string{"systemctl", "show", "bodega.service"}
	for _, p := range props {
		args = append(args, "-p", p)
	}
	out, err := runLocalTool(args)
	if err != nil {
		return nil, err
	}
	vals := map[string]string{}
	for _, line := range strings.Split(out, "\n") {
		if k, v, ok := strings.Cut(line, "="); ok {
			vals[k] = v
		}
	}
	return vals, nil
}

// readAptKeyDelivery asks systemd rather than parsing the unit: an empty
// LoadCredential= in any drop-in resets the list, and the drop-in that does it
// can be a type-wide one no bodega file names. LXC and Incus write
// /run/systemd/system/service.d/zzz-lxc-service.conf into every container, and
// its empty LoadCredential= sorts after anything a unit carries. No systemd
// (FreeBSD, a container without it) delivers nothing.
func readAptKeyDelivery() aptKeyDelivery {
	vals, err := systemctlShow("LoadCredential", "DropInPaths")
	if err != nil {
		return aptKeyDelivery{}
	}
	var d aptKeyDelivery
	for _, cred := range strings.Fields(vals["LoadCredential"]) {
		if id, _, _ := strings.Cut(cred, ":"); id == aptsign.KeyFileName {
			d.delivered = true
		}
	}
	if !d.delivered {
		d.clearedBy = lastCredentialReset(strings.Fields(vals["DropInPaths"]))
	}
	return d
}

// lastCredentialReset names the last drop-in, in the order systemd applies
// them, whose [Service] section carries an empty LoadCredential=.
func lastCredentialReset(dropIns []string) string {
	found := ""
	for _, path := range dropIns {
		data, err := os.ReadFile(path) //nolint:gosec // a path systemd itself reported
		if err != nil {
			continue
		}
		section := ""
		for _, line := range strings.Split(string(data), "\n") {
			line = strings.TrimSpace(line)
			if strings.HasPrefix(line, "[") {
				section = line
				continue
			}
			if section == "[Service]" && strings.ReplaceAll(line, " ", "") == "LoadCredential=" {
				found = path
			}
		}
	}
	return found
}

// aptKeyPosture reports an APT signing key the server cannot load. bodega
// does not refuse to start without one: it serves every generated suite with
// no InRelease or Release.gpg and logs an ERROR, and apt clients then refuse
// the suite. This row is the one place that says so before a client does.
func aptKeyPosture(gf *globalFlags) host.Finding {
	storage := ""
	if cfg, err := loadConfig(gf); err == nil {
		storage = cfg.StoragePath
	}
	path := ""
	for _, p := range aptsign.WritablePaths(storage) {
		if _, err := os.Lstat(p); err == nil {
			path = p
			break
		}
	}
	id, err := audit.ResolveServiceIdentity()
	return aptKeyFinding(path, aptsign.WritablePaths(storage), readAptKeyDelivery(), id, err)
}

func aptKeyFinding(path string, searched []string, d aptKeyDelivery, id audit.ServiceIdentity, idErr error) host.Finding {
	f := host.Finding{Check: "apt-signing-key", Status: host.StatusOK}
	switch {
	case errors.Is(idErr, audit.ErrNoServiceAccount):
		f.Status = host.StatusNA
		f.Detail = "this host names no bodega service account (no systemd unit with User=, no " + audit.ServiceUserEnv + ")"
		return f
	case idErr != nil:
		f.Status = host.StatusFail
		f.Detail = "cannot tell which account serves the APT signing key: " + idErr.Error()
		f.Remediation = "create the account the unit names, or set " + audit.ServiceUserEnv
		return f
	case d.delivered:
		f.Detail = "systemd delivers " + aptsign.KeyFileName + " to the server through LoadCredential="
		return f
	}

	cleared := ""
	if d.clearedBy != "" {
		cleared = ", because " + d.clearedBy + " empties LoadCredential= (an LXC or Incus container writes it)"
	}
	if path == "" {
		f.Status = host.StatusWarn
		f.Detail = "no APT signing key in " + strings.Join(searched, " or ") + cleared +
			": generated suites are served with no InRelease or Release.gpg, and apt refuses them"
		f.Remediation = "sudo bodega apt key generate, then sudo systemctl reload bodega"
		return f
	}

	unusable := func(why string) host.Finding {
		f.Status = host.StatusFail
		f.Detail = fmt.Sprintf("%s, and no LoadCredential= delivers the key%s: the server serves its generated "+
			"suites unsigned and logs \"apt signing key present but unusable\"", why, cleared)
		f.Remediation = fmt.Sprintf("sudo chown %s:%s %s && sudo chmod 0600 %s, then sudo systemctl reload bodega "+
			"(outside the credential directory bodega loads a key only its owner can read)", id.Name, id.Group, path, path)
		return f
	}
	fi, err := os.Stat(path)
	if err != nil {
		f.Status = host.StatusWarn
		f.Detail = "could not inspect " + path + ": " + err.Error()
		f.Remediation = "check the key exists and this account can stat it"
		return f
	}
	if fi.Mode().Perm()&0o077 != 0 {
		return unusable(fmt.Sprintf("%s is mode %#o and the server refuses a key readable beyond its owner", path, fi.Mode().Perm()))
	}
	ok, blocker, err := id.CanRead(path)
	switch {
	case err != nil:
		f.Status = host.StatusWarn
		f.Detail = "could not inspect " + blocker + ": " + err.Error()
		f.Remediation = "check the key exists and this account can stat it"
		return f
	case !ok:
		return unusable(fmt.Sprintf("%s refuses %q, the account %s runs the server as", blocker, id.Name, id.Source))
	}
	f.Detail = fmt.Sprintf("%s is read directly by %q, the account %s runs the server as%s", path, id.Name, id.Source, cleared)
	return f
}

// isZeroJSON reports whether a raw value is the zero of its own shape, which
// is how a key that was written and never meant reads.
func isZeroJSON(raw json.RawMessage) bool {
	switch v := strings.TrimSpace(string(raw)); v {
	case "", "false", "0", `""`, "null", "[]", "{}":
		return true
	}
	return false
}

// postureChecks names the server-posture rows in the order doctor prints them.
// The set is fixed so the table has the same shape on a host with an install
// and one without, which is what lets a pipeline diff the output.
var postureChecks = []string{"policy-coverage", "policy-ignored", "policy-ecosystem", "policy-mode", "override-single-operator", "notify-webhook", "token-scope"}

// postureStore is the read surface the posture checks need. An interface so
// they can be driven against a store built by hand, without a config file or
// a serving instance in the way.
type postureStore interface {
	ListPolicies(ctx context.Context) ([]audit.PolicyInfo, error)
	ListAgePolicies(ctx context.Context) ([]audit.AgePolicy, error)
	ListOSVPolicies(ctx context.Context) ([]audit.OSVPolicy, error)
	ListProvenancePolicies(ctx context.Context) ([]audit.ProvenancePolicy, error)
	ListAdmissionModes(ctx context.Context) ([]audit.AdmissionMode, error)
	ListTokens(ctx context.Context) ([]audit.TokenInfo, error)
	ListIdentityBindings(ctx context.Context) ([]audit.IdentityBinding, error)
}

// serverPostureFindings resolves this machine's install and reports on it,
// or marks every posture check N/A with the reason there is nothing to read.
func serverPostureFindings(ctx context.Context, gf *globalFlags) []host.Finding {
	cfg, err := loadConfig(gf)
	if err != nil {
		return postureSkipped("config unreadable: "+err.Error(), skipRemedy(config.ConfigPath(), err))
	}
	path := auditDBPath(cfg)
	if path == "" {
		return postureUnavailable("no audit database configured (audit_db and log_dir are both empty)")
	}
	// Stat before open: opening creates the file and seeds a fresh install's
	// default policy, and a report is not an installation.
	if _, err := os.Stat(path); err != nil {
		// Absent is a measurement: this is a client host and there is no
		// posture to read. Anything else is a path this process could not
		// resolve, and "no bodega install" would be a claim about a server
		// nobody looked at.
		if !errors.Is(err, fs.ErrNotExist) {
			return postureSkipped("could not stat the audit store at "+path+": "+err.Error(), skipRemedy(path, err))
		}
		return postureUnavailable("no bodega install on this host (" + path + " does not exist)")
	}
	// Read-only for the same reason. The read-write opener migrates whatever
	// it finds, so a doctor run against an install that predates migration 012
	// would claim the seed marker on an operator who only asked what their
	// posture was.
	db, err := audit.OpenReadOnly(path)
	if err != nil {
		return postureSkipped("could not read audit store at "+path+": "+err.Error(), skipRemedy(path, err))
	}
	defer db.Close()
	return serverPosture(ctx, db, cfg)
}

// postureUnavailable marks the posture rows N/A: this host holds nothing to
// measure, which is the answer rather than the absence of one.
func postureUnavailable(detail string) []host.Finding {
	return postureRows(host.StatusNA, detail, "")
}

// postureSkipped marks the posture rows as never run. The remediation travels
// with them because the reader's next step is a privilege, not a policy.
func postureSkipped(detail, remediation string) []host.Finding {
	return postureRows(host.StatusSkip, detail, remediation)
}

func postureRows(status host.Status, detail, remediation string) []host.Finding {
	out := make([]host.Finding, 0, len(postureChecks))
	for _, name := range postureChecks {
		out = append(out, host.Finding{Check: name, Status: status, Detail: detail, Remediation: remediation})
	}
	return out
}

// skipRemedy names what a check needs before it can run again. doctor reads
// and changes nothing, so a path it cannot open is answered by the privilege
// that opens it: /etc/bodega/config.json and /var/lib/bodega are root-owned on
// the host the service unit prescribes, and the unprivileged run that meets
// them has no host defect to fix.
func skipRemedy(path string, err error) string {
	if errors.Is(err, fs.ErrPermission) {
		return "re-run as root (`sudo bodega doctor`); " + path + " is readable only by the account that owns it"
	}
	return "make " + path + " readable by this account, then re-run `bodega doctor`"
}

// serverPosture reports what this install actually enforces. The three checks
// are the three ways an install ends up enforcing nothing: never configured,
// configured and then silenced, and configured against an ecosystem the gate
// cannot evaluate.
func serverPosture(ctx context.Context, store postureStore, cfg *config.Config) []host.Finding {
	rules, err := store.ListPolicies(ctx)
	if err != nil {
		return postureSkipped("read allow-list: "+err.Error(), "repair the audit store, then re-run `bodega doctor`")
	}
	ages, err := store.ListAgePolicies(ctx)
	if err != nil {
		return postureSkipped("read age policy: "+err.Error(), "repair the audit store, then re-run `bodega doctor`")
	}
	osvs, err := store.ListOSVPolicies(ctx)
	if err != nil {
		return postureSkipped("read osv policy: "+err.Error(), "repair the audit store, then re-run `bodega doctor`")
	}
	provs, err := store.ListProvenancePolicies(ctx)
	// doctor opens the store read-only and so never migrates it: a store
	// that predates the table cannot hold a row, which is the same posture
	// as an empty one.
	if err != nil && !strings.Contains(err.Error(), "no such table") {
		return postureSkipped("read upstream provenance policy: "+err.Error(), "repair the audit store, then re-run `bodega doctor`")
	}
	modes, err := store.ListAdmissionModes(ctx)
	if err != nil && !strings.Contains(err.Error(), "no such table") {
		return postureSkipped("read admission modes: "+err.Error(), "repair the audit store, then re-run `bodega doctor`")
	}
	findings := []host.Finding{
		policyCoverage(rules, ages, osvs, provs),
		policyIgnored(ages, osvs, provs),
		policyEcosystem(ages, osvs),
		policyMode(rules, modes, cfg != nil && cfg.ProxyCacheEnabled),
		overrideSingleOperator(cfg),
		notifyWebhook(cfg),
	}
	tokens, err := store.ListTokens(ctx)
	if err != nil {
		return append(findings, host.Finding{Check: "token-scope", Status: host.StatusSkip,
			Detail: "read tokens: " + err.Error(), Remediation: "repair the audit store, then re-run `bodega doctor`"})
	}
	binds, err := store.ListIdentityBindings(ctx)
	if err != nil && !strings.Contains(err.Error(), "no such table") {
		return append(findings, host.Finding{Check: "token-scope", Status: host.StatusSkip,
			Detail: "read identity bindings: " + err.Error(), Remediation: "repair the audit store, then re-run `bodega doctor`"})
	}
	now := time.Now()
	return append(append(findings, tokenScope(tokens, now)...), approveReach(tokens, binds, cfg, now))
}

// overrideSingleOperator warns while override_single_operator lets one
// operator release a check's refusals alone. It is meant for an install one
// person runs, and outlives the day a second person can approve.
func overrideSingleOperator(cfg *config.Config) host.Finding {
	f := host.Finding{Check: "override-single-operator", Status: host.StatusOK,
		Detail: "override_single_operator is off: every override needs override_quorum identities"}
	if cfg == nil || len(cfg.OverrideSingleOperator) == 0 {
		return f
	}
	f.Status = host.StatusWarn
	f.Detail = fmt.Sprintf("override_single_operator lists %s: one operator can release a version refused by it from the queue alone",
		strings.Join(cfg.OverrideSingleOperator, ", "))
	f.Remediation = "remove override_single_operator from config.json once a second person holds approve"
	return f
}

// notifyWebhook warns when the notify block posts to a URL that is not
// https: every delivery carries the requesting identity and client address,
// and its signature proves who sent it but hides nothing.
func notifyWebhook(cfg *config.Config) host.Finding {
	f := host.Finding{Check: "notify-webhook", Status: host.StatusOK, Detail: "notify is off: no webhook is configured"}
	if cfg == nil || cfg.Notify == nil {
		return f
	}
	u, err := url.Parse(cfg.Notify.WebhookURL)
	if err == nil && u.Scheme == "https" {
		f.Detail = "notify posts to https://" + u.Host
		return f
	}
	f.Status = host.StatusWarn
	f.Detail = "notify.webhook_url is not https: each delivery's identity, client address and package cross the network readable"
	f.Remediation = "point notify.webhook_url at an https URL"
	return f
}

// tokenScope warns once for each unexpired token that is broader than one
// holder should be. Read, write and admin with no type restriction is what
// every pre-scope token migrated to. Superadmin with approve is what
// migration 037 gave every admin token, and it is the pairing the override
// quorum cannot survive: the holder can mint a token for a second identity
// and then vote alongside it. A store doctor opened read-only may predate
// the migrations and still say "full", which the parser reads as all five.
func tokenScope(tokens []audit.TokenInfo, now time.Time) []host.Finding {
	var out []host.Finding
	for _, t := range tokens {
		if t.ExpiresAt != nil && t.ExpiresAt.Before(now) {
			continue
		}
		sc, err := audit.ParseScopes(t.Scope)
		if err != nil {
			continue
		}
		var why []string
		if sc.HoldsAll() {
			why = append(why, "read, write and admin on every package type")
		}
		if sc.Has(audit.ScopeSuperadmin) && sc.Has(audit.ScopeApprove) {
			why = append(why, "superadmin with approve, so its holder can mint a token for a second identity and approve alongside it")
		}
		if len(why) == 0 {
			continue
		}
		f := host.Finding{
			Check:  "token-scope",
			Status: host.StatusWarn,
			Detail: fmt.Sprintf("token %s (%s) holds %s", t.ID, t.Label, strings.Join(why, "; and ")),
			Remediation: fmt.Sprintf("mint a token scoped to what %s does (bodega token generate %s --scope ...), giving approve and superadmin to different people, move its holder to it, then bodega token revoke %s",
				t.Label, t.Label, t.ID),
		}
		if t.Subject != "" {
			f.Remediation = fmt.Sprintf("narrow the oidc_providers rule for %s that granted %s; the token itself expires on its own, or bodega token revoke %s ends it now",
				t.Issuer, t.Scope, t.ID)
		}
		out = append(out, f)
	}
	if len(out) == 0 {
		out = append(out, host.Finding{Check: "token-scope", Status: host.StatusOK,
			Detail: "no token holds read, write and admin unrestricted, or superadmin with approve"})
	}
	return out
}

// approveReach warns when overrides can never be approved over the API:
// fewer than override_quorum identities can reach approve. An OIDC rule
// granting approve reaches every member of an identity-provider group,
// which doctor cannot count, so one such rule is enough. A static token
// counts only once bound to an identity, since the override routes refuse
// an unbound one, and two tokens bound to one identity are one voter. The
// local CLI is not counted: it is whoever holds root on the host. With no
// live token and no rule holding write, nobody can request an override over
// the API, so there is nothing for the count to fall short of.
func approveReach(tokens []audit.TokenInfo, binds []audit.IdentityBinding, cfg *config.Config, now time.Time) host.Finding {
	f := host.Finding{Check: "token-scope", Status: host.StatusOK}
	quorum := cfg.ResolveOverrideQuorum()
	var adminRules []string
	approveRule := ""
	requesters := false
	if cfg != nil {
		for _, p := range cfg.OIDCProviders {
			for i, r := range p.Rules {
				sc, err := audit.ParseScopes(r.Scopes)
				if err != nil {
					continue
				}
				requesters = requesters || sc.Has(audit.ScopeWrite)
				if sc.Has(audit.ScopeApprove) {
					if approveRule == "" {
						approveRule = fmt.Sprintf("oidc_providers %s rule %d grants approve to every identity it matches", p.DisplayName(), i)
					}
					continue
				}
				if sc.Has(audit.ScopeAdmin) {
					adminRules = append(adminRules, fmt.Sprintf("%s rule %d (%s)", p.DisplayName(), i, r.Scopes))
				}
			}
		}
	}
	lostApprove := ""
	if len(adminRules) > 0 {
		lostApprove = "; these OIDC rules grant admin, which included approve and superadmin before migration 037 and does not now: " +
			strings.Join(adminRules, ", ")
	}
	if approveRule != "" {
		f.Detail = approveRule + lostApprove
		return f
	}
	bound := map[string]string{}
	for _, b := range binds {
		if b.Kind == audit.BindToken {
			bound[b.Key] = b.Identity
		}
	}
	voters := map[string]bool{}
	unbound := 0
	for _, t := range tokens {
		if t.ExpiresAt != nil && t.ExpiresAt.Before(now) {
			continue
		}
		sc, err := audit.ParseScopes(t.Scope)
		if err != nil {
			continue
		}
		requesters = requesters || sc.Has(audit.ScopeWrite)
		if !sc.Has(audit.ScopeApprove) {
			continue
		}
		switch {
		case bound[t.ID] != "":
			voters[bound[t.ID]] = true
		case t.Subject != "":
			voters[audit.Principal{Subject: t.Subject, Issuer: t.Issuer}.Identity()] = true
		default:
			unbound++
		}
	}
	if len(voters) >= quorum {
		f.Detail = fmt.Sprintf("%d identities hold approve, override_quorum is %d", len(voters), quorum) + lostApprove
		return f
	}
	if !requesters {
		f.Detail = "no live token and no OIDC rule holds write, so no override can be requested over the API" + lostApprove
		return f
	}
	f.Status = host.StatusWarn
	f.Detail = fmt.Sprintf("%d identities hold approve and no OIDC rule grants it, but override_quorum is %d: no override requested over the API can be approved",
		len(voters), quorum)
	if unbound > 0 {
		f.Detail += fmt.Sprintf("; %d approve token(s) are bound to no identity, which the override routes refuse", unbound)
	}
	f.Detail += lostApprove
	f.Remediation = "add approve to an oidc_providers rule for the approver group (\"scopes\": \"read,approve\"), " +
		"or bodega token generate <label> --scope approve and bodega identity bind token <id> <identity> for each approver"
	return f
}

// policyMode names the ecosystems in open admission mode because they have no
// allow-list rules and nobody set a mode: admission by criteria that nobody
// chose. It is OK rather than WARN, since open is how every ecosystem without
// rules has always behaved and turning it into a finding would change the
// exit status of every install that runs doctor in CI. The row is where an
// operator learns which open ecosystems were decided and which were not.
func policyMode(rules []audit.PolicyInfo, modes []audit.AdmissionMode, proxyCache bool) host.Finding {
	f := host.Finding{Check: "policy-mode", Status: host.StatusOK}
	hasRules := map[string]bool{}
	for _, r := range rules {
		hasRules[r.RegistryType] = true
	}
	set := map[string]string{}
	for _, m := range modes {
		set[m.Ecosystem] = m.Mode
	}
	var byDefault, chosen []string
	for _, eco := range manifest.AllTypes {
		switch {
		case set[eco] == audit.ModeOpen:
			chosen = append(chosen, eco)
		case set[eco] == "" && !hasRules[eco]:
			byDefault = append(byDefault, eco)
		}
	}
	// A set pypi mode proxies distributions no entry names, which it did not
	// before #463, so an install that set one earlier starts fetching on
	// upgrade. The row says so for as long as it holds. Only with
	// proxy_cache_enabled on: off, the server fetches no uncataloged name.
	pypi := ""
	switch {
	case !proxyCache:
	case set[manifest.TypePypi] == audit.ModeOpen:
		pypi = "; pypi is set open, so a distribution no manifest entry names is fetched from pypi_upstream"
	case set[manifest.TypePypi] == audit.ModeListed && hasRules[manifest.TypePypi]:
		pypi = "; pypi is set listed, so a distribution no manifest entry names is fetched from pypi_upstream when an allow-list rule names it"
	}
	if len(byDefault) == 0 {
		f.Detail = "every open ecosystem was set open with `bodega policy mode set`"
		if len(chosen) == 0 {
			f.Detail = "no ecosystem is in open admission mode"
		}
		f.Detail += pypi
		return f
	}
	f.Detail = "open because it has no allow-list rules, not because a mode was set: " + strings.Join(byDefault, ", ")
	if len(chosen) > 0 {
		f.Detail += "; set open: " + strings.Join(chosen, ", ")
	}
	f.Detail += pypi
	f.Remediation = "bodega policy mode set " + byDefault[0] + " open to record the choice, or listed to admit only allow-listed names"
	return f
}

// gateRow is a policy table flattened to what the posture checks read. Both
// tables answer the same two questions and neither check should care which
// one it is looking at.
type gateRow struct{ ecosystem, action string }

func ageRows(ages []audit.AgePolicy) []gateRow {
	out := make([]gateRow, 0, len(ages))
	for _, p := range ages {
		out = append(out, gateRow{p.Ecosystem, p.Action})
	}
	return out
}

func osvRows(osvs []audit.OSVPolicy) []gateRow {
	out := make([]gateRow, 0, len(osvs))
	for _, p := range osvs {
		out = append(out, gateRow{p.Ecosystem, p.Action})
	}
	return out
}

// enforcing keeps the rows that can change an admission decision. A row for an
// ecosystem outside covered is read by nothing, and counting it as enforcement
// is how an install with one dead row masks the fact that every live gate is
// off. That row has its own check, policy-ecosystem.
func enforcing(rows []gateRow, covered []string) []gateRow {
	out := make([]gateRow, 0, len(rows))
	for _, r := range rows {
		if slices.Contains(covered, r.ecosystem) {
			out = append(out, r)
		}
	}
	return out
}

// policyCoverage is the zero-policy install: a caching proxy with an audit
// trail. Every upstream fetch is admitted, and nothing in the request path
// would have refused the compromised release the audit trail then records.
// It reads every gate admit.checkVersions runs, age, OSV and upstream
// provenance: an install carrying one of them refuses fetches, so reporting
// it as wide open is a false statement the operator can disprove from their
// own logs. A provenance row counts only at block, because the check runs at
// warn on every ecosystem with no row at all, and warn refuses nothing.
func policyCoverage(rules []audit.PolicyInfo, ages []audit.AgePolicy, osvs []audit.OSVPolicy, provs []audit.ProvenancePolicy) host.Finding {
	f := host.Finding{Check: "policy-coverage", Status: host.StatusOK}
	aged := enforcing(ageRows(ages), policy.AgeEcosystems())
	scanned := enforcing(osvRows(osvs), policy.OSVEcosystems())
	gates := slices.Concat(aged, scanned)
	provenanceBlocks := 0
	for _, p := range provs {
		if p.Action == policy.ActionBlock {
			provenanceBlocks++
		}
	}
	if len(rules) > 0 || len(gates) > 0 || provenanceBlocks > 0 {
		f.Detail = fmt.Sprintf("%d allow-list rule(s), %d ecosystem(s) with a publish-age gate, %d with an OSV gate, %d with an upstream provenance block",
			len(rules), len(aged), len(scanned), provenanceBlocks)
		// This check asks whether anybody ever configured a policy; whether it
		// runs is policy-ignored's question. Counting a silenced row as a gate
		// is the right answer to the first question and a false statement on
		// its own, so the count that matters at 03:00 goes on the same line.
		if inForce := len(gates) - ignoredCount(gates); inForce < len(gates) {
			f.Detail += fmt.Sprintf(" (%d in force; see policy-ignored)", inForce)
		}
		return f
	}
	f.Status = host.StatusWarn
	f.Detail = "no allow-list rule, no publish-age or OSV gate and no upstream provenance block: every upstream fetch is admitted"
	f.Remediation = "bodega policy add npm <package> to constrain what may be fetched; " +
		"bodega policy age set npm 7d warn for a publish-age cooldown"
	return f
}

func ignoredCount(rows []gateRow) int {
	n := 0
	for _, r := range rows {
		if r.action == policy.ActionIgnore {
			n++
		}
	}
	return n
}

// policyIgnored is the install that had a gate and lost it. Silencing one
// ecosystem during an incident is routine; leaving every ecosystem on ignore
// is a gate that reports as configured and has never run since.
func policyIgnored(ages []audit.AgePolicy, osvs []audit.OSVPolicy, provs []audit.ProvenancePolicy) host.Finding {
	f := host.Finding{Check: "policy-ignored", Status: host.StatusOK}
	var silenced, fixes []string
	if ecos := silencedEcosystems(ageRows(ages), policy.AgeEcosystems()); len(ecos) > 0 {
		silenced = append(silenced, "age ("+strings.Join(ecos, ", ")+")")
		fixes = append(fixes, "bodega policy age set "+ecos[0]+" 7d warn")
	}
	if ecos := silencedEcosystems(osvRows(osvs), policy.OSVEcosystems()); len(ecos) > 0 {
		silenced = append(silenced, "osv ("+strings.Join(ecos, ", ")+")")
		fixes = append(fixes, "bodega policy osv set "+ecos[0]+" warn")
	}
	if ecos := provenanceSilenced(provs); len(ecos) > 0 {
		silenced = append(silenced, "upstream provenance ("+strings.Join(ecos, ", ")+")")
		fixes = append(fixes, "bodega policy provenance set "+ecos[0]+" warn")
	}
	if len(silenced) == 0 {
		f.Detail = "no gate is set to ignore on every ecosystem it covers"
		return f
	}
	f.Status = host.StatusWarn
	f.Detail = strings.Join(silenced, ", ") + " set to ignore on every ecosystem: configured, enforcing nothing"
	f.Remediation = "restore an action on the silenced gate: " + strings.Join(fixes, "; ")
	return f
}

// silencedEcosystems names the rows a gate can read when every one of them is
// on ignore, and nothing when any of them still enforces or when the gate has
// no readable row at all.
func silencedEcosystems(rows []gateRow, covered []string) []string {
	live := enforcing(rows, covered)
	ecos := make([]string, 0, len(live))
	for _, r := range live {
		if r.action != policy.ActionIgnore {
			return nil
		}
		ecos = append(ecos, r.ecosystem)
	}
	return ecos
}

// provenanceSilenced names the ecosystems the upstream provenance check
// verifies anything for when every one of them is on ignore. Unlike age and
// OSV, an ecosystem with no row is not off: it runs at warn, so the check is
// silenced only once each covered ecosystem has an ignore row.
func provenanceSilenced(provs []audit.ProvenancePolicy) []string {
	ignored := map[string]bool{}
	for _, p := range provs {
		if p.Action == policy.ActionIgnore {
			ignored[p.Ecosystem] = true
		}
	}
	for _, eco := range provenance.Covered {
		if !ignored[eco] {
			return nil
		}
	}
	return slices.Clone(provenance.Covered)
}

// policyEcosystem is the row the gate cannot read. `policy set` refuses one
// now, but a row written before that refusal survives and both `policy list`
// and this install's own inventory report it as an active gate.
func policyEcosystem(ages []audit.AgePolicy, osvs []audit.OSVPolicy) host.Finding {
	f := host.Finding{Check: "policy-ecosystem", Status: host.StatusOK}
	var stale, fixes []string
	for _, p := range ages {
		if !slices.Contains(policy.AgeEcosystems(), p.Ecosystem) {
			stale = append(stale, "age "+p.Ecosystem)
			fixes = append(fixes, "bodega policy age remove "+p.Ecosystem)
		}
	}
	for _, p := range osvs {
		if !slices.Contains(policy.OSVEcosystems(), p.Ecosystem) {
			stale = append(stale, "osv "+p.Ecosystem)
			fixes = append(fixes, "bodega policy osv remove "+p.Ecosystem)
		}
	}
	if len(stale) == 0 {
		f.Detail = "every stored policy row names an ecosystem its gate can evaluate"
		return f
	}
	f.Status = host.StatusWarn
	f.Detail = "stored policy rows no gate can evaluate: " + strings.Join(stale, ", ") + "; listed as active, never enforced"
	f.Remediation = strings.Join(fixes, "; ")
	return f
}
