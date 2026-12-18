package main

import (
	"errors"
	"fmt"
	"io"
	"strings"

	"github.com/spf13/cobra"

	"github.com/ravinald/bodega/internal/audit"
	"github.com/ravinald/bodega/internal/stats"
	"github.com/ravinald/bodega/internal/storage"
)

// statsRecentFetches is how many of one host's fetches `bodega stats --host`
// lists before naming the command that lists the rest.
const statsRecentFetches = 20

func newStatsCmd(gf *globalFlags) *cobra.Command {
	var (
		window, host, client, pkg, kind string
		asJSON                          bool
	)
	cmd := &cobra.Command{
		Use:   "stats",
		Short: "Show what bodega served: pulls, bytes, cache hits and the hosts behind them",
		Long: `stats reports what this install served over a window and what its storage
holds, from the same functions GET /api/v1/stats and GET /api/v1/stats/hosts
answer with: --json prints the document the route returns.

  bodega stats                           # totals, per type, and every host, last 24h
  bodega stats --window 7d               # the same over 7 days
  bodega stats --host web-01             # one host's per-type pulls and its last 20 fetches
  bodega stats --host web-01 --kind index  # its last 20 index reads instead of package fetches
  bodega stats --client 10.0.0.5         # the same for an address no identity binding names
  bodega stats --pkg apt/hello           # the hosts that pulled a package
  bodega stats --json                    # GET /api/v1/stats, byte for byte

Storage is measured on each run, a listing of every type prefix on every
backend. Under a write-only audit_sink the traffic half is unavailable and
only the storage table prints.`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			set := 0
			for _, v := range []string{host, client, pkg} {
				if v != "" {
					set++
				}
			}
			if set > 1 {
				return errors.New("--host, --client and --pkg each select one view; give one of them")
			}
			if cmd.Flags().Changed("kind") && host == "" && client == "" {
				return errors.New("--kind picks which of one host's fetches to list; give it with --host or --client")
			}
			fetchKind, err := statsFetchKind(kind)
			if err != nil {
				return err
			}
			win, err := stats.Window(window)
			if err != nil {
				return err
			}
			var f audit.HostFilter
			switch {
			case host != "":
				f.Identity = host
			case client != "":
				f.ClientIP = client
			case pkg != "":
				if f.PkgType, f.PkgName, err = stats.ParsePackage(pkg); err != nil {
					return err
				}
			}

			cfg, err := loadConfig(gf)
			if err != nil {
				return err
			}
			db, err := openAuditDBErr(gf)
			if err != nil {
				return err
			}
			if db != nil {
				defer db.Close()
			}
			ctx := backgroundCtx()
			out := cmd.OutOrStdout()

			if set > 0 {
				return printHostStats(cmd, db, win, f, fetchKind, asJSON)
			}

			var usage *storage.UsageReport
			if stores, err := storage.NewResolver(ctx, cfg); err == nil {
				usage = stats.MeasureStorage(ctx, stores)
			} else {
				fmt.Fprintf(cmd.ErrOrStderr(), "note: storage not measured: %v\n", err)
			}
			rep, err := stats.Build(ctx, db, win, usage)
			unqueryable := audit.IsUnqueryable(err) || errors.Is(err, stats.ErrNoAuditDB)
			if err != nil && !unqueryable {
				return fmt.Errorf("read serve statistics: %w", err)
			}
			if asJSON {
				b, err := stats.Encode(rep)
				if err != nil {
					return err
				}
				_, err = out.Write(b)
				return err
			}
			if unqueryable {
				if db != nil {
					fmt.Fprint(cmd.ErrOrStderr(), unqueryableSinkNote(db.SinkName(), "traffic counts"))
				} else {
					fmt.Fprintln(cmd.ErrOrStderr(), "note: no audit_db is configured, so traffic counts are unavailable")
				}
				printStorageTable(out, usage)
				return nil
			}
			printStatsReport(out, rep)
			hosts, err := stats.Hosts(ctx, db, win, audit.HostFilter{})
			if err != nil {
				return fmt.Errorf("read serve statistics by host: %w", err)
			}
			printHostsTable(out, "Hosts", hosts.Hosts)
			return nil
		},
	}
	cmd.Flags().StringVar(&window, "window", "24h", "Window to report: "+strings.Join(audit.StatsWindowNames(), ", "))
	cmd.Flags().StringVar(&host, "host", "", "One identity: its per-type pulls and its last fetches")
	cmd.Flags().StringVar(&client, "client", "", "One client address: its per-type pulls and its last fetches")
	cmd.Flags().StringVar(&pkg, "pkg", "", "One package as {type}/{name}: the hosts that pulled it")
	cmd.Flags().StringVar(&kind, "kind", audit.FetchKindPackage, "With --host or --client, which fetches to list: package, index or all")
	cmd.Flags().BoolVar(&asJSON, "json", false, "Print the API's JSON document instead of tables")
	return cmd
}

// unqueryableSinkNote is what a report prints in place of counts a write-only
// sink cannot answer. Zeros there would read as "nothing happened" rather than
// "ask somewhere else".
func unqueryableSinkNote(sink, what string) string {
	return fmt.Sprintf("note: audit_sink %q keeps no table, so %s are unavailable\n", sink, what)
}

// statsFetchKind turns --kind into a Filter.Kind. "all" is the empty kind,
// which --kind cannot otherwise spell because its default is package.
func statsFetchKind(kind string) (string, error) {
	if kind == "all" {
		return "", nil
	}
	if err := audit.ValidateFetchKind(kind); err != nil || kind == "" {
		return "", fmt.Errorf("--kind %q: use package, index or all", kind)
	}
	return kind, nil
}

// fetchKindNoun names the fetches a list of one kind holds.
func fetchKindNoun(kind string) string {
	if kind == "" {
		return "fetches"
	}
	return kind + " fetches"
}

func printHostStats(cmd *cobra.Command, db *audit.DB, win audit.StatsWindow, f audit.HostFilter, kind string, asJSON bool) error {
	ctx := backgroundCtx()
	out := cmd.OutOrStdout()
	rep, err := stats.Hosts(ctx, db, win, f)
	switch {
	case audit.IsUnqueryable(err):
		fmt.Fprint(cmd.ErrOrStderr(), unqueryableSinkNote(db.SinkName(), "per-host traffic counts"))
		return nil
	case errors.Is(err, stats.ErrNoAuditDB):
		return errors.New("no audit_db is configured, so there is no traffic to report")
	case err != nil:
		return fmt.Errorf("read serve statistics by host: %w", err)
	}
	if asJSON {
		b, err := stats.Encode(rep)
		if err != nil {
			return err
		}
		_, err = out.Write(b)
		return err
	}
	if f.PkgName != "" {
		printHostsTable(out, fmt.Sprintf("Hosts that pulled %s/%s, %s", f.PkgType, f.PkgName, win.Name), rep.Hosts)
		return nil
	}

	who, flag := f.Identity, "--identity"
	if f.ClientIP != "" {
		who, flag = f.ClientIP, "--client"
	}
	var pulls, bytes int64
	byType := map[string]*audit.HostTypeCounts{}
	var order []string
	for _, h := range rep.Hosts {
		pulls += h.Pulls
		bytes += h.Bytes
		for _, t := range h.ByType {
			if byType[t.Type] == nil {
				byType[t.Type] = &audit.HostTypeCounts{Type: t.Type}
				order = append(order, t.Type)
			}
			byType[t.Type].Pulls += t.Pulls
			byType[t.Type].Bytes += t.Bytes
		}
	}
	fmt.Fprintf(out, "%s, %s: %d pulls, %s served\n\n", who, win.Name, pulls, stats.HumanBytes(bytes))
	fmt.Fprintf(out, "%-12s %8s %12s\n", "TYPE", "PULLS", "BYTES")
	for _, t := range order {
		fmt.Fprintf(out, "%-12s %8d %12s\n", t, byType[t].Pulls, stats.HumanBytes(byType[t].Bytes))
	}
	if len(order) == 0 {
		fmt.Fprintln(out, "(nothing pulled in this window)")
	}

	events, err := db.Query(ctx, audit.Filter{EventType: audit.EventServeFetch, Identity: f.Identity, ClientIP: f.ClientIP, Kind: kind, Limit: statsRecentFetches})
	if err != nil {
		return fmt.Errorf("read recent fetches: %w", err)
	}
	fmt.Fprintf(out, "\nLast %d %s:\n", statsRecentFetches, fetchKindNoun(kind))
	fmt.Fprintf(out, "%-20s %-8s %-8s %-48s %12s %s\n", "TIMESTAMP", "KIND", "TYPE", "NAME", "BYTES", "FROM")
	for _, ev := range events {
		b := "unrecorded"
		if ev.Bytes != nil {
			b = stats.HumanBytes(*ev.Bytes)
		}
		from := ev.ServedFrom
		if from == "" && ev.ObjectKey != "" {
			from = "catalog"
		} else if from == "" {
			from = "index"
		}
		fmt.Fprintf(out, "%-20s %-8s %-8s %-48s %12s %s\n", ev.Timestamp.Format("2006-01-02 15:04:05"), ev.Kind, ev.PkgType, truncate(ev.PkgName, 48), b, from)
	}
	if len(events) == 0 {
		fmt.Fprintf(out, "(no %s recorded)\n", fetchKindNoun(kind))
	}
	rest := ""
	if kind != "" {
		rest = " --kind " + kind
	}
	fmt.Fprintf(out, "\nThe rest: bodega audit events --type serve_fetch %s %s%s --limit 1000\n", flag, who, rest)
	return nil
}

func printStatsReport(out io.Writer, rep stats.Report) {
	t := rep.Totals
	fmt.Fprintf(out, "Served, %s (since %s)\n\n", rep.Window, rep.Since.Format("2006-01-02 15:04 MST"))
	fmt.Fprintf(out, "  Pulls:            %d (%d index reads)\n", t.Pulls, t.IndexReads)
	fmt.Fprintf(out, "  Bytes served:     %s (%s from cache)\n", stats.HumanBytes(t.BytesServed), stats.HumanBytes(t.BytesFromCache))
	if t.BytesUnrecorded > 0 {
		fmt.Fprintf(out, "                    %d fetches recorded before bodega measured bytes are not in either\n", t.BytesUnrecorded)
	}
	fmt.Fprintf(out, "  Cache hit ratio:  %s (%d hits, %d misses)\n", stats.HitRatio(*t), t.CacheHits, t.CacheMisses)
	fmt.Fprintf(out, "  Refusals:         %d\n", t.Refusals)
	fmt.Fprintf(out, "  Active hosts:     %d (%d unbound)\n\n", t.Identities+t.UnboundClients, t.UnboundClients)

	fmt.Fprintf(out, "%-12s %8s %8s %8s %9s %12s %14s\n", "TYPE", "PULLS", "HITS", "MISSES", "REFUSALS", "SERVED", "HELD")
	for _, tc := range rep.ByType {
		typ, held := tc.Type, ""
		if typ == "" {
			typ = "(no type)"
		} else {
			held = stats.StorageBytes(rep.Storage, tc.Type)
		}
		fmt.Fprintf(out, "%-12s %8d %8d %8d %9d %12s %14s\n", typ, tc.Pulls, tc.CacheHits, tc.CacheMisses, tc.Refusals, stats.HumanBytes(tc.BytesServed), held)
	}
	for _, typ := range stats.HeldWithoutTraffic(rep.ByType, rep.Storage) {
		fmt.Fprintf(out, "%-12s %8d %8d %8d %9d %12s %14s\n", typ, 0, 0, 0, 0, stats.HumanBytes(0), stats.StorageBytes(rep.Storage, typ))
	}
	if rep.Storage != nil {
		fmt.Fprintf(out, "\nStorage measured %s.\n", rep.Storage.ComputedAt.Format("2006-01-02 15:04 MST"))
	}
}

func printStorageTable(out io.Writer, u *storage.UsageReport) {
	if u == nil {
		fmt.Fprintln(out, "Storage: not measured.")
		return
	}
	fmt.Fprintf(out, "%-12s %10s %14s\n", "TYPE", "OBJECTS", "HELD")
	for _, tu := range u.ByType {
		objects := "unknown"
		if tu.Objects != nil {
			if *tu.Objects == 0 {
				continue
			}
			objects = fmt.Sprint(*tu.Objects)
		}
		fmt.Fprintf(out, "%-12s %10s %14s\n", tu.Type, objects, stats.StorageBytes(u, tu.Type))
	}
	for _, um := range u.Unmeasured {
		fmt.Fprintf(out, "unmeasured: %s: %s\n", um.Backend, um.Reason)
	}
}

func printHostsTable(out io.Writer, title string, hosts []audit.HostStats) {
	fmt.Fprintf(out, "\n%s (%d)\n", title, len(hosts))
	if len(hosts) == 0 {
		fmt.Fprintln(out, "(none)")
		return
	}
	fmt.Fprintf(out, "%-32s %8s %12s %-24s %s\n", "HOST", "PULLS", "BYTES", "TYPES", "LAST SEEN")
	for _, h := range hosts {
		name := h.Identity
		if name == "" {
			name = h.ClientIP + " (unbound)"
		}
		types := make([]string, 0, len(h.ByType))
		for _, t := range h.ByType {
			types = append(types, t.Type)
		}
		fmt.Fprintf(out, "%-32s %8d %12s %-24s %s\n", truncate(name, 32), h.Pulls, stats.HumanBytes(h.Bytes), truncate(strings.Join(types, ","), 24), h.LastSeen.Local().Format("2006-01-02 15:04"))
	}
}
