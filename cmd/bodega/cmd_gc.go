package main

import (
	"encoding/json"
	"fmt"
	"os"
	"time"

	"github.com/spf13/cobra"

	"github.com/ravinald/bodega/internal/server"
	"github.com/ravinald/bodega/internal/storage"
)

func newGCCmd(gf *globalFlags) *cobra.Command {
	parent := &cobra.Command{
		Use:   "gc",
		Short: "Reclaim storage nothing references (oci)",
	}
	parent.AddCommand(newGCOCICmd(gf))
	return parent
}

func newGCOCICmd(gf *globalFlags) *cobra.Command {
	var (
		apply  bool
		grace  time.Duration
		asJSON bool
	)
	c := &cobra.Command{
		Use:   "oci",
		Short: "Remove OCI manifests and blobs nothing references",
		Long: `gc oci reports, and with --apply removes, the OCI objects nothing reaches.

A manifest is live when a tag names it, when an oci entry's ref pins it, when
a live index lists it, or when it is a referrer (a signature, an attestation,
an SBOM) of a live manifest. Every other manifest older than --grace is
removed with its tag and referrer records. Then every blob no remaining
manifest names and older than --grace is removed. Blobs are shared by every
registry, so the manifests bodega cached from upstreams count as well as the
ones pushed under oci_local_registry. Upload sessions idle past oci_upload_ttl
are removed too.

Nothing written after the run started is removed by it. With --apply the run
holds the server's OCI writes off while it removes, through a lock file in
spool_dir, so run it on the server's host as the server's user; pushes and
cache fills wait for the removal and then complete. Each run writes one gc
audit row with its counts.`,
		Example: `  bodega gc oci
  bodega gc oci --apply
  bodega gc oci --apply --grace 72h --json`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if grace < 0 {
				return fmt.Errorf("--grace %s is negative; give a duration such as 24h", grace)
			}
			cfg, err := loadConfig(gf)
			if err != nil {
				return err
			}
			store, err := loadStore(gf)
			if err != nil {
				return fmt.Errorf("load manifests: %w", err)
			}
			ctx := cmd.Context()
			stores, err := storage.NewResolver(ctx, cfg)
			if err != nil {
				return fmt.Errorf("connect to storage: %w", err)
			}
			db := openAuditDB(gf)
			if db != nil {
				defer func() { _ = db.Close() }()
			}
			rep, err := server.CollectOCI(ctx, server.OCIGCOptions{
				Stores: stores, Packages: store,
				UploadDir: server.OCIUploadDir(cfg.ResolveSpoolDir()), UploadTTL: cfg.ResolveOCIUploadTTL(),
				LockDir: cfg.ResolveSpoolDir(),
				Grace:   grace, Apply: apply, AuditDB: db,
			})
			if err != nil {
				return err
			}
			if asJSON {
				enc := json.NewEncoder(os.Stdout)
				enc.SetIndent("", "  ")
				return enc.Encode(rep)
			}
			verb := "would remove"
			if apply {
				verb = "removed"
			}
			for _, it := range rep.Items {
				fmt.Printf("%-8s %s %s (%d bytes)\n", it.Kind, it.Key, it.Backend, it.Bytes)
			}
			fmt.Printf("%s %d manifest(s) (%d bytes), %d blob(s) (%d bytes), %d upload session(s) (%d bytes); kept %d manifest(s), %d blob(s)\n",
				verb, rep.Manifests, rep.ManifestBytes, rep.Blobs, rep.BlobBytes, rep.Uploads, rep.UploadBytes, rep.ManifestsKept, rep.BlobsKept)
			if !apply && rep.Manifests+rep.Blobs+rep.Uploads > 0 {
				fmt.Println("nothing was removed; run again with --apply to remove these")
			}
			return nil
		},
	}
	c.Flags().BoolVar(&apply, "apply", false, "remove what the report lists; without it nothing is deleted")
	c.Flags().DurationVar(&grace, "grace", 24*time.Hour, "keep anything written more recently than this")
	c.Flags().BoolVar(&asJSON, "json", false, "print the report as JSON")
	return c
}
