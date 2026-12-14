package main

import (
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ravinald/bodega/internal/config"
	"github.com/ravinald/bodega/internal/manifest"
)

// TestDeleteFrozenNamesARealCommand: the refusal tells the operator how to
// unfreeze the entry, so the command it names has to exist. It named
// `bodega freeze`, which is not a command; freeze lives under `pkg`.
func TestDeleteFrozenNamesARealCommand(t *testing.T) {
	manifestDir := t.TempDir()
	store := manifest.NewLocalStore(manifestDir)
	if err := store.AddVersion(t.Context(), manifest.TypeBinary, "example-tool", manifest.VersionEntry{
		Version: "2.1.0",
		URL:     "https://example.com/example-tool.zip",
		Frozen:  true,
	}); err != nil {
		t.Fatalf("AddVersion: %v", err)
	}

	cfgFile := filepath.Join(t.TempDir(), "config.json")
	blob, err := json.Marshal(map[string]any{
		"storage_backend": "local",
		"storage_path":    t.TempDir(),
		"manifest_dir":    manifestDir,
		"build_root":      t.TempDir(),
		"log_dir":         t.TempDir(),
	})
	if err != nil {
		t.Fatalf("marshal config: %v", err)
	}
	if err := os.WriteFile(cfgFile, blob, 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}
	t.Setenv(config.EnvConfigFile, cfgFile)

	root := newRootCmd()
	root.SetArgs([]string{"pkg", "delete", "binary", "example-tool"})
	root.SetOut(io.Discard)
	root.SetErr(io.Discard)
	err = root.Execute()
	if err == nil {
		t.Fatal("delete of a frozen entry succeeded")
	}
	if want := "'bodega pkg freeze binary example-tool'"; !strings.Contains(err.Error(), want) {
		t.Errorf("refusal %q does not name %s", err, want)
	}
	if cmd, rest, ferr := newRootCmd().Find([]string{"pkg", "freeze", "binary", "example-tool"}); ferr != nil || cmd.Name() != "freeze" || len(rest) != 2 {
		t.Errorf("`bodega pkg freeze` does not resolve to the freeze command: %v %v %v", cmd, rest, ferr)
	}
}
