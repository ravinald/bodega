package main

import (
	"context"
	"os"
	"regexp"
	"strings"
	"testing"

	"github.com/ravinald/bodega/internal/audit"
)

// A token minted on the CLI records the invoking user as its creator, which
// the override quorum reads to discount a vote cast on it by that user's
// request. approve and superadmin are accepted by name.
func TestTokenGenerateRecordsCreator(t *testing.T) {
	dbPath, _ := osquerySecretEnv(t)
	t.Setenv("SUDO_USER", "alice")

	gen := newTokenGenerateCmd(&globalFlags{})
	if err := gen.Flags().Set("scope", "read,approve,superadmin"); err != nil {
		t.Fatal(err)
	}
	var runErr error
	out := captureStdout(t, func() { runErr = gen.RunE(gen, []string{"oncall"}) })
	if runErr != nil {
		t.Fatalf("generate: %v\n%s", runErr, out)
	}
	id := regexp.MustCompile(`ID:\s+([0-9a-f]{32})`).FindStringSubmatch(out)
	if id == nil {
		t.Fatalf("generate printed no id:\n%s", out)
	}

	adb, err := audit.Open(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer adb.Close()
	tokens, err := adb.ListTokens(context.Background())
	if err != nil || len(tokens) != 1 {
		t.Fatalf("tokens = %+v, %v; want the one minted", tokens, err)
	}
	if got := tokens[0]; got.ID != id[1] || got.CreatedBy != "alice" || got.Scope != "read,approve,superadmin" {
		t.Errorf("stored token = %+v, want id %s created by alice with scope read,approve,superadmin", got, id[1])
	}
}

// A token holding admin, approve or superadmin but not read cannot load the
// web page, and the mint says so; a token holding read, or an inventory token,
// gets no such line.
func TestTokenGenerateWarnsWithoutRead(t *testing.T) {
	cases := []struct {
		scope string
		warn  bool
	}{
		{"admin", true},
		{"approve,superadmin", true},
		{"read,admin", false},
		{"read:npm,admin", false},
		{"write", false},
		{"inventory", false},
	}
	for _, c := range cases {
		t.Run(c.scope, func(t *testing.T) {
			osquerySecretEnv(t)
			gen := newTokenGenerateCmd(&globalFlags{})
			if err := gen.Flags().Set("scope", c.scope); err != nil {
				t.Fatal(err)
			}
			var runErr error
			out := captureStdout(t, func() { runErr = gen.RunE(gen, []string{"ops"}) })
			if runErr != nil {
				t.Fatalf("generate: %v\n%s", runErr, out)
			}
			warned := strings.Contains(out, "cannot read packages or load the web page")
			if warned != c.warn {
				t.Fatalf("scope %s: warned = %v, want %v:\n%s", c.scope, warned, c.warn, out)
			}
			if !c.warn {
				return
			}
			scopeLine := strings.Index(out, "Scope:")
			note := strings.Index(out, "cannot read packages")
			if scopeLine < 0 || note < scopeLine || strings.Count(out[scopeLine:note], "\n") != 1 {
				t.Errorf("the note is not the line after Scope:\n%s", out)
			}
			if c.scope == "admin" && !strings.Contains(out, "--scope read,admin") {
				t.Errorf("admin-only mint does not name --scope read,admin:\n%s", out)
			}
		})
	}
}

// The --scope help says no scope includes another, and that admin alone does
// not read packages.
func TestTokenGenerateHelpSaysScopesDoNotNest(t *testing.T) {
	osquerySecretEnv(t)
	long := strings.Join(strings.Fields(newTokenGenerateCmd(&globalFlags{}).Long), " ")
	if !strings.Contains(long, "No scope includes another, so admin alone does not read packages") {
		t.Errorf("--scope help does not say admin alone does not read packages:\n%s", long)
	}
}

// docs/usage.md's token section says admin does not include read.
func TestUsageDocSaysAdminDoesNotIncludeRead(t *testing.T) {
	usage := readDoc(t, "usage.md")
	start := strings.Index(usage, "### `bodega token generate")
	end := strings.Index(usage, "### `bodega token list`")
	if start < 0 || end < start {
		t.Fatal("docs/usage.md has no bodega token generate section")
	}
	if !strings.Contains(usage[start:end], "`admin` does not include `read`") {
		t.Error("docs/usage.md's token generate section does not say admin does not include read")
	}
}

func TestTokenMintWarningNamesReadAdmin(t *testing.T) {
	for _, verb := range []string{"generate", "create"} {
		for _, scope := range []string{"admin", "approve", "superadmin", "approve,superadmin", "write:npm,admin"} {
			t.Run(verb+"/"+scope, func(t *testing.T) {
				osquerySecretEnv(t)
				cmd := newTokenCmd(&globalFlags{})
				cmd.SetArgs([]string{verb, "ops", "--scope", scope})
				var runErr error
				output := captureStdout(t, func() { runErr = cmd.Execute() })
				if runErr != nil {
					t.Fatalf("mint: %v", runErr)
				}
				_, tail, found := strings.Cut(output, "Scope:")
				lines := strings.SplitN(tail, "\n", 3)
				if !found || len(lines) < 2 {
					t.Fatal("mint output has no line after Scope")
				}
				if !strings.Contains(lines[1], "--scope read,admin") {
					t.Errorf("line after Scope = %q; want --scope read,admin", lines[1])
				}
			})
		}
	}
}

// token pepper creates the pepper a first mint would, mints nothing, and
// leaves it alone on a second run, so an install can back it up before any
// credential exists.
func TestTokenPepperCreatesWithoutMinting(t *testing.T) {
	dbPath, _ := osquerySecretEnv(t)
	path := audit.DefaultPepperPaths[0]
	run := func() string {
		c := newTokenPepperCmd()
		var runErr error
		out := captureStdout(t, func() { runErr = c.RunE(c, nil) })
		if runErr != nil {
			t.Fatalf("token pepper: %v\n%s", runErr, out)
		}
		return out
	}
	if out := run(); !strings.Contains(out, "created "+path) {
		t.Fatalf("first run did not create %s:\n%s", path, out)
	}
	first, err := os.ReadFile(path)
	if err != nil || len(strings.TrimSpace(string(first))) != 64 {
		t.Fatalf("pepper %s = %q, %v; want 64 hex characters", path, first, err)
	}
	if out := run(); !strings.Contains(out, "unchanged") {
		t.Errorf("second run should leave the pepper alone:\n%s", out)
	}
	if again, _ := os.ReadFile(path); string(again) != string(first) {
		t.Errorf("second run rewrote the pepper")
	}
	adb, err := audit.Open(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer adb.Close()
	if tokens, err := adb.ListTokens(context.Background()); err != nil || len(tokens) != 0 {
		t.Errorf("tokens = %+v, %v; want none minted", tokens, err)
	}
}
