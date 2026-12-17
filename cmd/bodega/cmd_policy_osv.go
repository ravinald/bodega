package main

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"slices"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/spf13/cobra"

	"github.com/ravinald/bodega/internal/admit"
	"github.com/ravinald/bodega/internal/audit"
	"github.com/ravinald/bodega/internal/config"
	"github.com/ravinald/bodega/internal/manifest"
	"github.com/ravinald/bodega/internal/policy"
)

// requireEcosystem refuses a policy row for an ecosystem the named gate cannot
// evaluate. The two gates fail differently on an uncovered ecosystem, so the
// caller supplies what actually happens: OSV short-circuits to pass and the
// operator believes a gate is on that has never run, while age warns on every
// version. consequence names which.
func requireEcosystem(eco string, covered []string, gate, consequence string) error {
	if slices.Contains(covered, eco) {
		return nil
	}
	return fmt.Errorf("the %s does not cover ecosystem %q: %s; set one of %s instead",
		gate, eco, consequence, strings.Join(covered, ", "))
}

func newPolicyOSVCmd(gf *globalFlags) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "osv",
		Short: "OSV vulnerability gate per ecosystem",
		Long: `Match every imported (ecosystem, name, version) against the local
OSV database and flag or block based on the per-ecosystem policy. OSV
coverage maps npm, pypi, gomod, cargo and apt. Any other ecosystem has no
OSV identifier, so set refuses it rather than writing a row the gate never
reads.

apt is keyed on the release rather than on one identifier. Ubuntu and
Debian backport a security fix into the revision without moving the
upstream version, so the records that settle a version live in the export
for the suite that version is published to, and the query carries the full
version string and the source package name.

sync is the only subcommand that reaches the network. Admission answers
from the directory sync wrote (osv_db_dir), and queries api.osv.dev only
when osv_api_fallback is on and the local copy cannot answer.

Admission checks a version once, on the day it was imported. rescan is
what turns that into an answer about today.

Malware records (OSV ids beginning MAL-, and records whose
database_specific marks the package malicious) answer to a separate
action, set under 'malware'. It blocks by default with no configuration;
set only governs the other advisories.

  bodega policy osv sync
  bodega policy osv set npm block
  bodega policy osv set npm block --min-severity critical
  bodega policy osv set apt block
  bodega policy osv list
  bodega policy osv rescan --type npm
  bodega policy osv remove npm`,
	}
	cmd.AddCommand(newPolicyOSVSetCmd(gf), newPolicyOSVListCmd(gf),
		newPolicyOSVRemoveCmd(gf), newPolicyOSVSyncCmd(gf),
		newPolicyOSVMalwareCmd(gf),
		// The policy subtree is quiet, and rescan is the one verb under it
		// that rewrites manifests. Without this the server keeps serving the
		// pre-rescan stamp for the life of the process, because
		// manifest.Store answers from its cache after the first read.
		signalsReload(newPolicyOSVRescanCmd(gf)))
	return cmd
}

func newPolicyOSVSetCmd(gf *globalFlags) *cobra.Command {
	var minSeverity string
	cmd := &cobra.Command{
		Use:   "set <ecosystem> <action>",
		Short: "Set the OSV policy action for an ecosystem",
		Long: `Set the action for OSV advisories in one ecosystem: warn, block or ignore.

--min-severity limits the action to advisories rated at or above a band
(low, medium, high, critical). One rated below it is recorded as warn, so
the report still names it. Severity is the highest CVSS v3 base score on
the record, else its database_specific rating; a record with neither counts
as at the floor, so a missing score never weakens a block. Malware records
keep their own action.

  bodega policy osv set npm block --min-severity critical`,
		Args: cobra.ExactArgs(2),
		RunE: func(cmd *cobra.Command, args []string) error {
			eco, action := args[0], strings.ToLower(args[1])
			floor, err := policy.ParseSeverity(minSeverity)
			if err != nil {
				return fmt.Errorf("--min-severity: %w", err)
			}
			if err := requireEcosystem(eco, policy.OSVEcosystems(), "OSV gate",
				"the row would be stored and never read, leaving the gate silently off"); err != nil {
				return err
			}
			if action != "warn" && action != "block" && action != "ignore" {
				return fmt.Errorf("action must be warn|block|ignore, got %q", action)
			}
			if floor != "" && action != "block" {
				return fmt.Errorf("--min-severity applies only to block: under %s every advisory already gets %s", action, action)
			}
			cfg, err := loadConfig(gf)
			if err != nil {
				return err
			}
			if err := ensureMutable(cfg); err != nil {
				return err
			}
			adb := openAuditDB(gf)
			if adb == nil {
				return fmt.Errorf("audit DB unavailable")
			}
			defer adb.Close()
			if err := adb.SetOSVPolicy(context.Background(), audit.OSVPolicy{
				Ecosystem: eco, Action: action, MinSeverity: floor,
			}); err != nil {
				return err
			}
			if floor != "" {
				fmt.Printf("Set %s OSV policy: %s at %s and above, warn below\n", eco, action, floor)
				return nil
			}
			fmt.Printf("Set %s OSV policy: %s\n", eco, action)
			return nil
		},
	}
	cmd.Flags().StringVar(&minSeverity, "min-severity", "", "Block only advisories at or above this severity: low|medium|high|critical")
	return cmd
}

func newPolicyOSVMalwareCmd(gf *globalFlags) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "malware",
		Short: "The action for OSV records of known-malicious packages",
		Long: `A malware record says a package was published to do harm, not that a
version has a flaw. OSV carries them under MAL- ids from OpenSSF's
malicious-packages feed, and some other databases mark them in
database_specific. They are evaluated apart from every other advisory,
under an action that is block for every OSV-covered ecosystem until set
otherwise, whether or not 'bodega policy osv set' was ever run.

Only malware someone has already reported to that feed is caught.

Setting ignore requires --reason, and every change writes an audit event
naming who made it.

  bodega policy osv malware list
  bodega policy osv malware set npm warn
  bodega policy osv malware set pypi ignore --reason "internal mirror vetted by sec-team"`,
	}
	cmd.AddCommand(newPolicyOSVMalwareSetCmd(gf), newPolicyOSVMalwareListCmd(gf))
	return cmd
}

func newPolicyOSVMalwareSetCmd(gf *globalFlags) *cobra.Command {
	var reason string
	cmd := &cobra.Command{
		Use:   "set <ecosystem> block|warn|ignore",
		Short: "Set the malware action for an ecosystem",
		Args:  cobra.ExactArgs(2),
		RunE: func(cmd *cobra.Command, args []string) error {
			eco, action := args[0], strings.ToLower(args[1])
			if err := requireEcosystem(eco, policy.OSVEcosystems(), "OSV gate",
				"the row would be stored and never read"); err != nil {
				return err
			}
			if action != policy.ActionWarn && action != policy.ActionBlock && action != policy.ActionIgnore {
				return fmt.Errorf("action must be block|warn|ignore, got %q", action)
			}
			reason = strings.TrimSpace(reason)
			if action == policy.ActionIgnore && reason == "" {
				return fmt.Errorf("ignore serves known malware for %s without a word in the log; pass --reason saying why", eco)
			}
			cfg, err := loadConfig(gf)
			if err != nil {
				return err
			}
			if err := ensureMutable(cfg); err != nil {
				return err
			}
			adb := openAuditDB(gf)
			if adb == nil {
				return fmt.Errorf("audit DB unavailable")
			}
			defer adb.Close()
			ctx := cmd.Context()
			actor := audit.CurrentActor()
			if err := adb.SetOSVMalwarePolicy(ctx, audit.OSVMalwarePolicy{
				Ecosystem: eco, Action: action, Reason: reason, Actor: actor,
			}); err != nil {
				return err
			}
			details, _ := json.Marshal(map[string]string{
				"gate": "osv_malware", "action": action, "reason": reason,
			})
			if err := adb.Record(ctx, audit.Event{
				EventType: audit.EventPolicy,
				PkgType:   eco,
				Actor:     actor,
				Status:    "success",
				Details:   string(details),
			}); err != nil {
				return fmt.Errorf("set %s malware action to %s, but the audit event was not written: %w", eco, action, err)
			}
			fmt.Printf("Set %s OSV malware action: %s\n", eco, action)
			return nil
		},
	}
	cmd.Flags().StringVar(&reason, "reason", "", "Why; required for ignore and recorded with the change")
	return cmd
}

func newPolicyOSVMalwareListCmd(gf *globalFlags) *cobra.Command {
	return &cobra.Command{
		Use:   "list",
		Short: "List the malware action for every OSV-covered ecosystem",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			adb := openAuditDB(gf)
			if adb == nil {
				return fmt.Errorf("audit DB unavailable")
			}
			defer adb.Close()
			rows, err := adb.ListOSVMalwarePolicies(cmd.Context())
			if err != nil {
				return err
			}
			set := make(map[string]audit.OSVMalwarePolicy, len(rows))
			for _, p := range rows {
				set[p.Ecosystem] = p
			}
			// Every covered ecosystem gets a row, because the unset ones are
			// the ones blocking: listing only stored rows would print an
			// empty table over a gate that is on everywhere.
			w := tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
			fmt.Fprintln(w, "ECOSYSTEM\tACTION\tSET BY\tUPDATED\tREASON")
			for _, eco := range policy.OSVEcosystems() {
				p, ok := set[eco]
				if !ok {
					fmt.Fprintf(w, "%s\tblock (default)\t-\t-\t-\n", eco)
					continue
				}
				fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\n", eco, p.Action, dash(p.Actor),
					p.UpdatedAt.Format("2006-01-02"), dash(p.Reason))
			}
			return w.Flush()
		},
	}
}

func dash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}

func newPolicyOSVListCmd(gf *globalFlags) *cobra.Command {
	return &cobra.Command{
		Use:   "list",
		Short: "List OSV policies and the local database's per-ecosystem sync time",
		RunE: func(cmd *cobra.Command, args []string) error {
			cfg, err := loadConfig(gf)
			if err != nil {
				return err
			}
			db := policy.NewOSVDatabase(cfg.ResolveOSVDBDir())
			db.ExportBase = osvExportBase
			adb := openAuditDB(gf)
			if adb == nil {
				return fmt.Errorf("audit DB unavailable")
			}
			defer adb.Close()
			rows, err := adb.ListOSVPolicies(context.Background())
			if err != nil {
				return err
			}
			if len(rows) == 0 {
				fmt.Printf("No OSV policies configured; malware records still block unless 'bodega policy osv malware list' says otherwise.\nLocal OSV database: %s (api.osv.dev fallback: %s)\n",
					db.Dir(), onOff(cfg.OSVAPIFallback))
				return nil
			}
			// The apt row spans one index per release, and the releases are
			// the set sync resolves, not the served suites: a captured-only
			// release is one the gate reads and nothing serves. Resolving it
			// here from apt_suites reports apt synced while rescan answers
			// "no local OSV database" for that release.
			aptSuites := cfg.ServedAptSuites()
			if slices.ContainsFunc(rows, func(p audit.OSVPolicy) bool { return p.Ecosystem == manifest.TypeApt }) {
				var notes []string
				aptSuites, notes = aptOSVSuites(cmd.Context(), gf, cfg)
				for _, n := range notes {
					fmt.Fprintf(os.Stderr, "warning: %s\n", n)
				}
			}

			w := tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
			fmt.Fprintln(w, "ECOSYSTEM\tACTION\tMIN SEVERITY\tUPDATED\tDB SYNCED\tDB AGE")
			stored := make([]string, 0, len(rows))
			untrimmed := map[string][]string{}
			missing := map[string][]string{}
			covered := policy.OSVEcosystems()
			for _, p := range rows {
				st := osvDBState(db, cfg, p.Ecosystem, aptSuites)
				fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\t%s\n",
					p.Ecosystem, renderAction(p.Action, p.Ecosystem, covered), dash(p.MinSeverity),
					p.UpdatedAt.Format("2006-01-02"), st.synced, st.age)
				stored = append(stored, p.Ecosystem)
				untrimmed[p.Ecosystem] = st.untrimmed
				missing[p.Ecosystem] = st.missing
			}
			if err := w.Flush(); err != nil {
				return err
			}
			reportMissing(stored, missing)
			reportUntrimmed(stored, untrimmed)
			fmt.Printf("\nLocal OSV database: %s (api.osv.dev fallback: %s)\n",
				db.Dir(), onOff(cfg.OSVAPIFallback))
			reportUncovered("OSV gate", stored, covered, "bodega policy osv remove")
			return nil
		},
	}
}

func newPolicyOSVRemoveCmd(gf *globalFlags) *cobra.Command {
	return &cobra.Command{
		Use:   "remove <ecosystem>",
		Short: "Remove the OSV policy for an ecosystem",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			cfg, err := loadConfig(gf)
			if err != nil {
				return err
			}
			if err := ensureMutable(cfg); err != nil {
				return err
			}
			adb := openAuditDB(gf)
			if adb == nil {
				return fmt.Errorf("audit DB unavailable")
			}
			defer adb.Close()
			deleted, err := adb.DeleteOSVPolicy(context.Background(), args[0])
			if err != nil {
				return err
			}
			if !deleted {
				return fmt.Errorf("no OSV policy for %q", args[0])
			}
			fmt.Printf("Removed OSV policy for %s\n", args[0])
			return nil
		},
	}
}

// osvExportBase is the bucket sync fetches from. A variable so this command's
// own tests can drive it against a stand-in export: OSV's real bucket is the
// only other answer, and a test that reaches it proves nothing about the exit
// code it was written for.
var osvExportBase = policy.DefaultOSVExportBase

// aptOSVSuites is the apt release set both sync and list resolve from: the
// suites this bodega serves, the codenames it mirrors, and the releases its own
// manifests record. One
// function because the two commands have to agree: a release sync fetches for
// and list omits is a gate whose health report contradicts the gate.
//
// Those are two different fields on purpose. apt_suites names the dists/<suite>/
// trees a .deb is published to; the gate answers an entry from the release that
// entry itself records, which on a mirror install is no served suite at all.
// Resolving the fetch from the served set alone leaves the one export the gate
// reads the one export nothing downloads, and the warn it then emits on every
// entry forever names a sync that cannot fix it.
//
// Both entry fields are read, because the lookup reads both: capture_suite when
// the capture recorded one, the publishing suites when it did not.
//
// The apt_upstreams codenames are in the set because the server's pool gate
// answers a mirrored .deb from the release its codename belongs to. A pocket
// such as resolute-security folds onto resolute when the export is resolved.
//
// A store or a package that will not load degrades to what did load and comes
// back in notes rather than as an error. The no-argument sync is what a cron
// runs, and this read happens before any fetch: returning here over one
// unparsable apt manifest leaves npm, pypi, gomod and cargo unsynced too.
func aptOSVSuites(ctx context.Context, gf *globalFlags, cfg *config.Config) (suites, notes []string) {
	served := append(slices.Clone(cfg.ServedAptSuites()), cfg.MirroredAptCodenames()...)
	out := make([]string, 0, len(served)+4)
	seen := map[string]bool{}
	add := func(s string) {
		if s == "" || seen[s] {
			return
		}
		seen[s] = true
		out = append(out, s)
	}
	for _, s := range served {
		add(s)
	}
	store, err := loadStore(gf)
	if err != nil {
		return out, []string{fmt.Sprintf("apt: manifests unreadable (%v); resolved from apt_suites alone", err)}
	}
	for _, name := range store.ListPackages(manifest.TypeApt) {
		pm, err := store.GetPackage(ctx, manifest.TypeApt, name)
		if err != nil {
			notes = append(notes, fmt.Sprintf("apt: manifest apt/%s will not load (%v); a release only it records is not in the set", name, err))
			continue
		}
		// An index entry whose manifest file is gone names no release to
		// fetch for. 'bodega repair' and rescan both report it.
		if pm == nil {
			continue
		}
		for _, ve := range pm.Versions {
			add(ve.CaptureSuite)
			for _, s := range ve.Suites {
				add(s)
			}
		}
	}
	return out, notes
}

func newPolicyOSVSyncCmd(gf *globalFlags) *cobra.Command {
	return &cobra.Command{
		Use:   "sync [ecosystem...]",
		Short: "Fetch or refresh the local OSV database",
		Long: `Download OSV's per-ecosystem export into osv_db_dir, one archive
per ecosystem, and record when each was fetched. With no arguments every
covered ecosystem is synced.

apt expands to one index per release, because OSV keys Ubuntu and Debian
advisories on the release. The set is the suites this server serves, the
codenames it mirrors from apt_upstreams (a pocket such as noble-security
folds onto noble), and the releases its own manifests record, so a capture
from a release nobody publishes is fetched for too. Those releases are distilled out of one
archive each: OSV stopped rebuilding its per-release archives in October
2024 and keeps the aggregate current. A suite OSV publishes no records for
is named on stderr and fetched for nothing; entries published to it warn at
admission rather than reporting clean. A set where nothing resolves is a
skip in the no-argument form, so an install whose suites are local names
and whose catalog holds no apt still exits 0 once the other ecosystems have
written; naming apt on the command line fails, because that request fetched
nothing.

rpm expands to one export per vendor whose repositories rpm_upstreams
names: Rocky Linux, AlmaLinux or Red Hat, by each repository's
osv_ecosystem or its base URL's host. A repository belonging to none, EPEL
among them, adds nothing, and its packages record the check not run.

freebsd is not an OSV export. It is fetched from FreeBSD's VuXML feed,
the document pkg audit reads, at freebsd_vuxml_url (default
https://vuxml.freebsd.org/freebsd/vuln.xml.xz), and distilled into the
same directory under the ecosystem FreeBSD.

This is the only OSV subcommand that reaches the network. On an
air-gapped host, run it where the network is, copy the directory over,
and point osv_db_dir at the copy.`,
		RunE: func(cmd *cobra.Command, args []string) error {
			cfg, err := loadConfig(gf)
			if err != nil {
				return err
			}
			ecosystems := policy.OSVEcosystems()
			named := len(args) > 0
			if named {
				for _, eco := range args {
					if err := requireEcosystem(eco, policy.OSVEcosystems(), "OSV gate",
						"there is no export to fetch for it"); err != nil {
						return err
					}
				}
				ecosystems = args
			}
			db := policy.NewOSVDatabase(cfg.ResolveOSVDBDir())
			db.ExportBase = osvExportBase
			if cfg.FreeBSDVuXMLURL != "" {
				db.VuXMLURL = cfg.FreeBSDVuXMLURL
			}

			// Read only when apt is in the set: a manifest store that will
			// not load has nothing to say about npm, and making 'sync npm'
			// wait on one is the wrong answer.
			var osvEcos, skipped, failed []string
			aptSuites := cfg.ServedAptSuites()
			if slices.Contains(ecosystems, manifest.TypeApt) {
				var notes []string
				aptSuites, notes = aptOSVSuites(cmd.Context(), gf, cfg)
				skipped = append(skipped, notes...)
			}

			// apt is one export per release: OSV keys Ubuntu and
			// Debian advisories on the release, because the revision that
			// carries a backported fix is a fact about one release. Resolve
			// every ecosystem first, then hand the whole list over at once:
			// several releases come out of one archive, and a fetch per
			// release would download it once each.
			owner := map[string]string{}
			for _, eco := range ecosystems {
				exports, unmapped := osvExports(cfg, eco, aptSuites)
				for _, suite := range unmapped {
					skipped = append(skipped, fmt.Sprintf("%s: OSV publishes no Ubuntu or Debian export for suite %q", eco, suite))
				}
				if len(exports) == 0 {
					// Only apt and rpm can resolve to nothing, and a set
					// that does is a skip rather than a failure: the language
					// ecosystems synced, and an operator whose apt_suites are
					// house names and whose catalog holds no apt would
					// otherwise get exit 1 out of the no-argument form
					// forever. Naming the type on the command line still
					// fails, because that request fetched nothing.
					switch {
					case named:
						failed = append(failed, fmt.Sprintf("%s: no OSV export to fetch", eco))
					case eco == manifest.TypeRpm:
						skipped = append(skipped, fmt.Sprintf("%s: no repository in rpm_upstreams belongs to an OSV ecosystem", eco))
					case len(unmapped) == 0:
						skipped = append(skipped, fmt.Sprintf("%s: no suite to fetch an OSV export for", eco))
					}
					continue
				}
				for _, osvEco := range exports {
					osvEcos = append(osvEcos, osvEco)
					owner[osvEco] = eco
				}
			}

			w := tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
			fmt.Fprintln(w, "ECOSYSTEM\tOSV\tRECORDS\tPACKAGES\tSIZE\tFETCHED")
			wrote := 0
			for _, res := range db.SyncGroup(cmd.Context(), osvEcos) {
				eco := owner[res.Ecosystem]
				if res.Err != nil {
					failed = append(failed, fmt.Sprintf("%s: %v", eco, res.Err))
					fmt.Fprintf(w, "%s\t%s\t-\t-\t-\tFAILED\n", eco, res.Ecosystem)
					continue
				}
				fmt.Fprintf(w, "%s\t%s\t%d\t%d\t%s\t%s\n", eco, res.Ecosystem,
					res.Meta.Records, res.Meta.Packages, humanSize(res.Meta.Bytes),
					res.Meta.FetchedAt.Format(time.RFC3339))
				wrote++
			}
			if err := w.Flush(); err != nil {
				return err
			}
			if wrote > 0 {
				fmt.Printf("\nWrote %s\n", db.Dir())
			}
			// Named, never silent: a suite nothing was fetched for is a suite
			// whose entries the gate will warn on, and the operator has to
			// learn that here rather than from every import.
			for _, s := range skipped {
				fmt.Fprintf(os.Stderr, "skipped %s\n", s)
			}
			if len(failed) > 0 {
				return fmt.Errorf("sync failed for %d ecosystem(s): %s", len(failed), strings.Join(failed, "; "))
			}
			return nil
		},
	}
}

// osvState is one list row's database columns, plus the exports behind them
// that need a line under the table.
type osvState struct {
	synced, age string
	untrimmed   []string
	// missing is every export the row resolves to that has no index. Any one
	// of them makes the row read "never", and the row alone cannot say which.
	missing []string
}

// osvDBState renders one ecosystem's sync time and age for the list table. An
// ecosystem that was never synced reads "never" rather than a blank column:
// the gate warns on it, and the operator has to see which one.
//
// apt spans one export per served suite, and the row reports the oldest of
// them. A gate that stopped syncing jammy in March is a gate that stopped, and
// averaging it against a fresh noble would hide exactly that.
// osvDBState is one row's sync time and age, plus the ecosystems under it
// whose archive predates the version-list trim. The untrimmed set stays out of
// the DB SYNCED column on purpose: such an archive is stale in size, not in
// content, and a column reading "never" or an age warning would tell an
// operator their advisories are old when they are current.
func osvDBState(db *policy.OSVDatabase, cfg *config.Config, ecosystem string, aptSuites []string) osvState {
	if !slices.Contains(policy.OSVEcosystems(), ecosystem) {
		// A stored row for a type the gate cannot query. "never" would read as
		// a sync nobody has run yet, and there is no sync that would fix it;
		// reportUncovered names the row under the table.
		return osvState{synced: "n/a", age: "-"}
	}
	osvEcos, _ := osvExports(cfg, ecosystem, aptSuites)
	if len(osvEcos) == 0 {
		return osvState{synced: "never", age: "-"}
	}
	var oldest time.Time
	var st osvState
	for _, osvEco := range osvEcos {
		meta, err := db.Meta(osvEco)
		if err != nil {
			st.missing = append(st.missing, osvEco)
			continue
		}
		if !meta.Trimmed {
			st.untrimmed = append(st.untrimmed, osvEco)
		}
		if oldest.IsZero() || meta.FetchedAt.Before(oldest) {
			oldest = meta.FetchedAt
		}
	}
	if len(st.missing) > 0 {
		return osvState{synced: "never", age: "-", missing: st.missing}
	}
	st.synced, st.age = oldest.Format(time.RFC3339), policy.ShortDuration(time.Since(oldest))
	return st
}

// osvExports is policy.OSVExportsFor with rpm's exports read from
// rpm_upstreams: one per vendor whose repositories this server serves.
func osvExports(cfg *config.Config, ecosystem string, aptSuites []string) (exports, unmapped []string) {
	if ecosystem == manifest.TypeRpm {
		return cfg.RpmOSVEcosystemsServed(), nil
	}
	return policy.OSVExportsFor(ecosystem, aptSuites)
}

// reportMissing names, per row, the exports the gate has no index for. For apt
// that is one release, and the release is what the operator needs: a mirrored
// codename whose release is missing is served unchecked, so "never" on the
// apt row alone does not say which hosts are exposed.
func reportMissing(order []string, byRow map[string][]string) {
	for _, row := range order {
		if ecos := byRow[row]; len(ecos) > 0 {
			fmt.Printf("\nNo synced OSV export for %s: %s. The gate cannot answer from it; run 'bodega policy osv sync %s'.\n",
				row, strings.Join(ecos, ", "), row)
		}
	}
}

// reportUntrimmed names the archives written before the trim, per row, with
// the command that replaces them. What a re-sync reclaims is a property of the
// advisories rather than of the archive, so the notice says what the trim does
// instead of promising a figure: it is most of a distro release's resident
// cost and nothing at all on npm, whose advisories enumerate no versions.
func reportUntrimmed(order []string, byRow map[string][]string) {
	for _, row := range order {
		ecos := byRow[row]
		if len(ecos) == 0 {
			continue
		}
		fmt.Printf("\nSynced before the version-list trim: %s.\n"+
			"Each holds every version its advisories enumerate, where a re-sync keeps only the\n"+
			"ones those advisories' own ranges do not place. On the Ubuntu and Debian releases\n"+
			"that is most of what the index costs in memory; on an ecosystem whose advisories\n"+
			"enumerate nothing it is no difference at all. The advisories are current; re-sync\n"+
			"with 'bodega policy osv sync %s'.\n",
			strings.Join(ecos, ", "), row)
	}
}

func onOff(b bool) string {
	if b {
		return "on"
	}
	return "off"
}

func newPolicyOSVRescanCmd(gf *globalFlags) *cobra.Command {
	var typeFlag, nameFlag string
	cmd := &cobra.Command{
		Use:   "rescan [--type TYPE] [--name NAME]",
		Short: "Re-check stored versions against the local OSV database",
		Long: `Walk the manifests, re-run the OSV lookup for every stored version in
an OSV-covered ecosystem, and re-stamp what the local database says
today. Admission checked each version once, on the day it was imported;
advisories published against versions already in the field are the normal
case, so that answer ages out.

rescan records advisories and decides nothing about them. It never
blocks, freezes or deletes, and it hides a version for one reason only:
a malware record no earlier stamp on that version named, in an ecosystem
whose malware action is block. The hide is audited under the actor
osv-malware. A frozen version is not hidden; it is reported as an ERROR
and the run exits non-zero, because it is still being served. Under warn
the version is listed and left alone; under ignore, nothing is said about
it beyond the stamp.

Versions the database cannot answer for keep the stamp they had. A
version checked before the check date existed reads as unchecked rather
than gaining an invented date.

  bodega policy osv rescan
  bodega policy osv rescan --type npm
  bodega policy osv rescan --type pypi --name django`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			cfg, err := loadConfig(gf)
			if err != nil {
				return err
			}
			if err := ensureMutable(cfg); err != nil {
				return err
			}
			// A freebsd manifest entry is a repository at an ABI, and VuXML
			// names packages, which the gate checks as each is fetched; no
			// stored version is one rescan could look up.
			types := slices.DeleteFunc(policy.OSVEcosystems(), func(t string) bool { return t == manifest.TypeFreeBSD })
			if typeFlag != "" {
				if err := requireEcosystem(typeFlag, policy.OSVEcosystems(), "OSV gate",
					"there are no OSV records to re-check it against"); err != nil {
					return err
				}
				if typeFlag == manifest.TypeFreeBSD {
					return fmt.Errorf("rescan has no freebsd version to re-check: a freebsd manifest entry is a repository at an ABI, and each package in it is checked against VuXML as it is fetched")
				}
				types = []string{typeFlag}
			}
			store, err := loadStore(gf)
			if err != nil {
				return fmt.Errorf("load manifests: %w", err)
			}
			adb := openAuditDB(gf)
			if adb != nil {
				defer adb.Close()
			}
			ck := admit.OSVChecker(cfg, adb)

			// The index keys packages by manifest.SafeName, which collapses
			// "/" to "--". Comparing the operator's spelling against that
			// walks nothing for every scoped npm package and every gomod
			// module path.
			wantName := ""
			if nameFlag != "" {
				wantName = manifest.SafeName(nameFlag)
			}

			ctx := cmd.Context()
			malwareAction := map[string]string{}
			for _, t := range types {
				action, err := ck.MalwareAction(ctx, t)
				if err != nil {
					fmt.Fprintf(os.Stderr, "warning: %s malware action unreadable (%v); applying block\n", t, err)
				}
				malwareAction[t] = action
			}
			var hidden []malwareHide
			var frozenMalware []string
			var sum policy.OSVRescanSummary
			w := tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
			rows := 0
			row := func(typ, pkg, version, state, detail string) {
				if rows == 0 {
					fmt.Fprintln(w, "TYPE\tPACKAGE\tVERSION\tSTATE\tDETAIL")
				}
				rows++
				fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\n", typ, pkg, version, state, detail)
			}
			// A manifest that will not load or will not save is one package
			// the run could not answer for, not grounds to discard the report
			// for every other package. The walk finishes and the summary says
			// what it missed.
			fail := func(typ, pkg, reason string) {
				sum.Add(policy.OSVRescanChange{Reason: reason})
				row(typ, pkg, "-", "unanswered", reason)
			}
			matched, failures, saved := 0, 0, 0
			for _, t := range types {
				for _, name := range store.ListPackages(t) {
					if wantName != "" && name != wantName {
						continue
					}
					matched++
					pm, err := store.GetPackage(ctx, t, name)
					if err != nil {
						failures++
						fail(t, name, fmt.Sprintf("load %s/%s: %v", t, name, err))
						continue
					}
					// An index entry whose manifest file is gone is a package
					// the run could not answer for, not one with nothing to
					// say. 'bodega repair' counts the same state as an issue;
					// skipping it silently here reports a fleet nobody looked
					// at as a fleet with no findings.
					if pm == nil {
						failures++
						fail(t, name, fmt.Sprintf("%s/%s is in the index with no manifest file", t, name))
						continue
					}
					changed := false
					var pkgHides []malwareHide
					for i := range pm.Versions {
						ve := &pm.Versions[i]
						ch := ck.Rescan(ctx, pm, ve)
						sum.Add(ch)
						if ch.Answered {
							changed = true
						}
						state, detail := rescanRow(ch)
						if len(ch.NewMalware) > 0 && malwareAction[t] != policy.ActionIgnore {
							state = "malware (new)"
							if malwareAction[t] == policy.ActionBlock {
								switch {
								case ve.Frozen:
									state = "ERROR: frozen malware"
									frozenMalware = append(frozenMalware, fmt.Sprintf("%s/%s@%s is frozen and matches newly published malware record(s) %s; it is still served",
										t, pm.Name, ve.Version, strings.Join(ch.NewMalware, ", ")))
								case !ve.Hidden:
									ve.Hidden = true
									changed = true
									state = "hidden (malware)"
									pkgHides = append(pkgHides, malwareHide{typ: t, name: pm.Name, version: ve.Version, ids: ch.NewMalware})
								}
							}
						}
						if state == "" {
							continue
						}
						row(t, pm.Name, ve.Version, state, detail)
					}
					// One write per package, and only when something was
					// answered: a walk that learned nothing must not rewrite
					// every manifest in the store.
					if changed {
						if err := store.SavePackage(ctx, pm); err != nil {
							failures++
							fail(t, name, fmt.Sprintf("save %s/%s: %v", t, name, err))
							continue
						}
						saved++
						hidden = append(hidden, pkgHides...)
					}
				}
			}
			if err := w.Flush(); err != nil {
				return err
			}
			sum.Report(os.Stderr)
			reportMalwareHides(ctx, adb, hidden)
			for _, line := range frozenMalware {
				fmt.Fprintf(os.Stderr, "ERROR: %s; unfreeze and hide it with 'bodega pkg freeze' and 'bodega pkg hide'\n", line)
			}
			if saved == 0 {
				suppressReload(cmd)
			}
			if wantName != "" && matched == 0 {
				as := ""
				if wantName != nameFlag {
					as = fmt.Sprintf(" (index key %q)", wantName)
				}
				return fmt.Errorf("no package named %q%s in %s: nothing was re-checked",
					nameFlag, as, strings.Join(types, ", "))
			}
			// Name the population, not a cause. A walk answers for nothing
			// when the mirror is missing, when the store failed, and when
			// every entry carries a range no point lookup settles; the
			// reasons printed above tell those apart, and asserting one of
			// them here sends the operator to the wrong subsystem. A
			// version-less entry has nothing to look up, so a store of only
			// those is a clean run with nothing checked, not a blind one.
			if sum.Answered == 0 && sum.Walked > sum.NoVersion && failures == 0 {
				return fmt.Errorf("nothing was re-checked: none of %d version(s) could be answered for; the reasons are above", sum.Walked-sum.NoVersion)
			}
			if len(frozenMalware) > 0 {
				if saved > 0 {
					signalReloadNow(cmd, gf)
				}
				return fmt.Errorf("%d frozen version(s) match newly published malware records and are still served", len(frozenMalware))
			}
			if failures > 0 {
				// The post-run hook fires only after a nil return, and a walk
				// that re-stamped eight packages before failing on the ninth
				// still changed what the server should be serving.
				if saved > 0 {
					signalReloadNow(cmd, gf)
				}
				return fmt.Errorf("%d package(s) could not be read or written; their stamps are unchanged", failures)
			}
			return nil
		},
	}
	cmd.Flags().StringVar(&typeFlag, "type", "", "Restrict the walk to one registry type")
	cmd.Flags().StringVar(&nameFlag, "name", "", "Restrict the walk to one package name")
	return cmd
}

// rescanRow renders the one line a version earns in the report, or "" for a
// version that stayed clean. A clean version is in the summary count and
// nowhere else: the table is the list an operator has to read, and padding it
// with every version that did not change is how the two flagged rows get
// missed.
func rescanRow(ch policy.OSVRescanChange) (state, detail string) {
	switch {
	case !ch.Answered:
		// Ids first: an operator scanning the column for advisory names has
		// to find one here too, or a matched record hides behind the prose
		// explaining why nothing was written.
		return "unanswered", withReason(strings.Join(ch.Vulns, ", "), ch.Reason)
	case ch.Flagged:
		return "flagged (new)", withReason(strings.Join(ch.Vulns, ", "), ch.Reason)
	case len(ch.Vulns) > 0:
		return "flagged", withReason(strings.Join(ch.Vulns, ", "), ch.Reason)
	case ch.Cleared:
		return "cleared", withReason("no OSV records match it today", ch.Reason)
	default:
		return "", ""
	}
}

// withReason appends what qualified an answer to the answer itself. The row is
// the only per-version surface an operator reads, so a caveat that reaches the
// stderr reason counts and not the row leaves one line claiming a complete
// verdict the run never had.
func withReason(detail, reason string) string {
	switch {
	case reason == "":
		return detail
	case detail == "":
		return reason
	default:
		return detail + "; " + reason
	}
}

// malwareHide is one version a rescan hid because a malware record newly
// matched it.
type malwareHide struct {
	typ, name, version string
	ids                []string
}

// malwareHideActor is the actor a rescan's hide is recorded under. It names
// the rule rather than the operator who ran the command, so a search for
// every version bodega hid on its own is one filter.
const malwareHideActor = "osv-malware"

// reportMalwareHides writes the audit event for each hide that reached disk
// and says on stderr what was hidden. A hide whose event cannot be written
// stands: the manifest is the control, and the warning names the version so
// the record can be reconstructed.
func reportMalwareHides(ctx context.Context, adb *audit.DB, hides []malwareHide) {
	if len(hides) == 0 {
		return
	}
	fmt.Fprintf(os.Stderr, "Hid %d version(s) matching newly published malware records (actor %s).\n",
		len(hides), malwareHideActor)
	for _, h := range hides {
		fmt.Fprintf(os.Stderr, "  %s/%s@%s: %s\n", h.typ, h.name, h.version, strings.Join(h.ids, ", "))
		if adb == nil {
			continue
		}
		details, _ := json.Marshal(map[string]any{"malware": h.ids, "hidden": true})
		if err := adb.Record(ctx, audit.Event{
			EventType:  audit.EventHide,
			PkgType:    h.typ,
			PkgName:    h.name,
			PkgVersion: h.version,
			Actor:      malwareHideActor,
			Status:     "success",
			Details:    string(details),
		}); err != nil {
			fmt.Fprintf(os.Stderr, "warning: hid %s/%s@%s but the audit event was not written: %v\n",
				h.typ, h.name, h.version, err)
		}
	}
}
