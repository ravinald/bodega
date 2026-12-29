package main

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/ravinald/bodega/internal/admit"
	"github.com/ravinald/bodega/internal/audit"
	"github.com/ravinald/bodega/internal/config"
	"github.com/ravinald/bodega/internal/manifest"
	"github.com/spf13/cobra"
)

// bodega queue lists open rows newest first, filters by check, approves under
// the operator's name, refuses known malware naming the check, and dismisses.
func TestQueueCommands(t *testing.T) {
	adbPath := admissionInstall(t, true)
	adb, err := audit.Open(adbPath)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	t0 := time.Now().Add(-time.Hour)
	for i, f := range []audit.QueueRefusal{
		{PkgType: manifest.TypeNpm, PkgName: "evil", PkgVersion: "1.0.0", Check: admit.QueueMalware, ClientIP: "10.0.0.9"},
		{PkgType: manifest.TypeNpm, PkgName: "leftpad", PkgVersion: "1.2.0", Check: admit.QueueAllowList, Pattern: "leftpad",
			Identity: "web01", ClientIP: "10.0.0.1"},
	} {
		if err := adb.RecordRefusal(t.Context(), f, t0.Add(time.Duration(i)*time.Minute)); err != nil {
			t.Fatal(err)
		}
	}
	_ = adb.Close()
	t.Setenv("SUDO_USER", "alice")

	queue := func(args ...string) (string, error) {
		var runErr error
		out := captureStdout(t, func() {
			cmd := newQueueCmd(&globalFlags{})
			cmd.SetArgs(args)
			cmd.SilenceUsage, cmd.SilenceErrors = true, true
			runErr = cmd.Execute()
		})
		return out, runErr
	}
	out, err := queue("list")
	if err != nil {
		t.Fatalf("list: %v", err)
	}
	lines := strings.Split(strings.TrimSpace(out), "\n")
	if len(lines) != 3 || !strings.Contains(lines[1], "npm/leftpad@1.2.0") || !strings.Contains(lines[1], "web01@10.0.0.1") {
		t.Fatalf("list =\n%s", out)
	}
	out, err = queue("list", "--check", "malware", "--json")
	var rows []audit.QueueRow
	if err != nil || json.Unmarshal([]byte(out), &rows) != nil || len(rows) != 1 || rows[0].PkgName != "evil" {
		t.Fatalf("list --check malware = %v %s", err, out)
	}
	if _, err := queue("list", "--check", "nope"); err == nil {
		t.Error("an unknown check was accepted")
	}
	evil, leftpad := "1", "2"

	if _, err := queue("approve", evil, "--reason", "please"); !errors.Is(err, admit.ErrQueueUnwaivable) || !strings.Contains(err.Error(), "malware") {
		t.Errorf("approving malware = %v", err)
	}
	if _, err := queue("approve", leftpad); err == nil {
		t.Error("approve without --reason ran")
	}
	out, err = queue("approve", leftpad, "--reason", "INC-1")
	if err != nil || !strings.Contains(out, `added allow-list rule npm package "leftpad"`) {
		t.Fatalf("approve = %v %s", err, out)
	}
	if out, err = queue("dismiss", evil, "--reason", "malicious"); err != nil || !strings.HasPrefix(out, "Dismissed 1") {
		t.Fatalf("dismiss = %v %s", err, out)
	}
	if _, err := queue("dismiss", "77", "--reason", "x"); err == nil || !strings.Contains(err.Error(), "no queue row 77") {
		t.Errorf("dismissing an unknown id = %v", err)
	}
	if out, _ := queue("list"); !strings.Contains(out, "Nothing in the queue.") {
		t.Errorf("list after resolving both =\n%s", out)
	}
	out, _ = queue("list", "--all", "--json")
	if json.Unmarshal([]byte(out), &rows) != nil || len(rows) != 2 || rows[0].ResolvedBy != "alice" {
		t.Errorf("list --all = %s", out)
	}
}

// An override's expiry runs from its request, so the --expires help on both
// commands that make one says so: one that reads "once approved" promises an
// operator days the second approval has already spent.
func TestOverrideExpiresHelpCountsFromRequest(t *testing.T) {
	// Building the commands reads no config; the override keeps the scan
	// that cannot tell so from reading /etc/bodega/config.json.
	t.Setenv(config.EnvConfigFile, filepath.Join(t.TempDir(), "config.json"))
	for name, cmd := range map[string]*cobra.Command{
		"override request": newOverrideRequestCmd(&globalFlags{}),
		"queue approve":    newQueueApproveCmd(&globalFlags{}),
	} {
		f := cmd.Flags().Lookup("expires")
		if f == nil {
			t.Fatalf("bodega %s has no --expires flag", name)
		}
		if !strings.Contains(f.Usage, "from the request") || strings.Contains(f.Usage, "once approved") {
			t.Errorf("bodega %s --expires usage = %q, want it counted from the request", name, f.Usage)
		}
	}
}

// With override_single_operator listing age, bodega queue approve on an age
// row says the version is released, by whom and until when, and asks for no
// second approver; override list shows the release as "single operator"
// beside a two-person request's count, and the releaser's reject ends it.
func TestQueueApproveSingleOperatorOutput(t *testing.T) {
	adbPath := admissionInstall(t, false)
	cfgPath := os.Getenv(config.EnvConfigFile)
	raw, err := os.ReadFile(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	var body map[string]any
	if err := json.Unmarshal(raw, &body); err != nil {
		t.Fatal(err)
	}
	body["override_single_operator"] = []string{"age"}
	raw, _ = json.Marshal(body)
	if err := os.WriteFile(cfgPath, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	adb, err := audit.Open(adbPath)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	t0 := time.Now().Add(-time.Hour)
	for i, check := range []string{admit.QueueAge, admit.QueueOSV} {
		if err := adb.RecordRefusal(t.Context(), audit.QueueRefusal{PkgType: manifest.TypeNpm, PkgName: "minimist",
			PkgVersion: "1.2." + strconv.Itoa(i), Check: check}, t0.Add(time.Duration(i)*time.Minute)); err != nil {
			t.Fatal(err)
		}
	}
	_ = adb.Close()
	t.Setenv("SUDO_USER", "alice")

	run := func(cmd *cobra.Command, args ...string) string {
		t.Helper()
		var runErr error
		out := captureStdout(t, func() {
			cmd.SetArgs(args)
			cmd.SilenceUsage, cmd.SilenceErrors = true, true
			runErr = cmd.Execute()
		})
		if runErr != nil {
			t.Fatalf("%v: %v", args, runErr)
		}
		return out
	}
	out := run(newQueueCmd(&globalFlags{}), "approve", "1", "--reason", "INC-9", "--expires", "2d")
	if !strings.Contains(out, "released npm/minimist@1.2.0 past age") || !strings.Contains(out, "by alice alone") ||
		!strings.Contains(out, "until ") || strings.Contains(out, "bodega override approve") || strings.Contains(out, "identit") {
		t.Errorf("queue approve on an age row =\n%s", out)
	}
	out = run(newQueueCmd(&globalFlags{}), "approve", "2", "--reason", "INC-9")
	if !strings.Contains(out, "bodega override approve") {
		t.Errorf("queue approve on an osv row =\n%s", out)
	}

	out = run(newOverrideCmd(&globalFlags{}), "list")
	var release string
	for _, line := range strings.Split(out, "\n") {
		switch {
		case strings.Contains(line, "@1.2.0"):
			release = strings.Fields(line)[0]
			if !strings.Contains(line, "single operator") || strings.Contains(line, "1/2") {
				t.Errorf("release row = %q, want APPROVALS single operator", line)
			}
		case strings.Contains(line, "@1.2.1"):
			if !strings.Contains(line, "1/2") || strings.Contains(line, "single operator") {
				t.Errorf("osv row = %q, want APPROVALS 1/2", line)
			}
		}
	}
	if release == "" {
		t.Fatalf("override list =\n%s", out)
	}
	if out = run(newOverrideCmd(&globalFlags{}), "reject", release); !strings.Contains(out, "rejected") {
		t.Errorf("reject by the releaser =\n%s", out)
	}
}
