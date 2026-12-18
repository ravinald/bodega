package main

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/ravinald/bodega/internal/audit"
	"github.com/ravinald/bodega/internal/config"
)

func runAuditServed(t *testing.T, args ...string) (string, error) {
	t.Helper()
	var err error
	out := captureStdout(t, func() {
		cmd := newAuditServedCmd(&globalFlags{})
		cmd.SetArgs(args)
		cmd.SilenceUsage, cmd.SilenceErrors = true, true
		err = cmd.Execute()
	})
	return out, err
}

func TestAuditServedPrintsOneIdentitysSet(t *testing.T) {
	dir := t.TempDir()
	adbPath := filepath.Join(dir, "audit.db")
	body := fmt.Sprintf(`{"storage_backend":"local","storage_path":%q,"manifest_dir":%q,"audit_db":%q,"log_dir":%q,"allow_plaintext":true,"apt_codename":"noble"}`,
		filepath.Join(dir, "storage"), filepath.Join(dir, "manifests"), adbPath, dir)
	cfgPath := filepath.Join(dir, "config.json")
	if err := os.WriteFile(cfgPath, []byte(body), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}
	t.Setenv(config.EnvConfigFile, cfgPath)

	adb, err := audit.Open(adbPath)
	if err != nil {
		t.Fatalf("open audit db: %v", err)
	}
	digest := strings.Repeat("ab", 32)
	for _, ev := range []audit.Event{
		{EventType: audit.EventServeFetch, PkgType: "npm", PkgName: "widget", PkgVersion: "1.0.0",
			Identity: "build-07", ObjectKey: "packages/npm/widget/widget-1.0.0.tgz", Digest: digest},
		{EventType: audit.EventServeFetch, PkgType: "npm", PkgName: "other", PkgVersion: "2.0.0",
			Identity: "build-08", ObjectKey: "packages/npm/other/other-2.0.0.tgz", Digest: digest},
	} {
		if err := adb.Record(t.Context(), ev); err != nil {
			t.Fatalf("record: %v", err)
		}
	}
	_ = adb.Close()

	out, err := runAuditServed(t, "--identity", "build-07", "--since", "7d", "--json")
	if err != nil {
		t.Fatalf("audit served --json: %v", err)
	}
	var rows []audit.ServedArtifact
	if err := json.Unmarshal([]byte(out), &rows); err != nil {
		t.Fatalf("parse %q: %v", out, err)
	}
	want := []audit.ServedArtifact{{PkgType: "npm", PkgName: "widget", PkgVersion: "1.0.0", Digest: digest}}
	if !reflect.DeepEqual(rows, want) {
		t.Errorf("rows = %+v, want %+v", rows, want)
	}

	out, err = runAuditServed(t, "--identity", "build-07")
	if err != nil {
		t.Fatalf("audit served: %v", err)
	}
	if !strings.Contains(out, "widget") || !strings.Contains(out, digest) || strings.Contains(out, "other") {
		t.Errorf("table = %q, want build-07's widget row and digest alone", out)
	}

	if _, err := runAuditServed(t); err == nil || !strings.Contains(err.Error(), "--identity") {
		t.Errorf("no --identity: err = %v, want one naming the flag", err)
	}
	if _, err := runAuditServed(t, "--identity", "build-07", "--since", "soon"); err == nil {
		t.Error("--since soon was accepted")
	}
}

// `audit events` prints the version a serve_fetch row recorded beside its
// name, so an apt pool fetch reads as the package and version it delivered.
func TestAuditEventsPrintsAptFetchNameAndVersion(t *testing.T) {
	dir := t.TempDir()
	adbPath := filepath.Join(dir, "audit.db")
	body := fmt.Sprintf(`{"storage_backend":"local","storage_path":%q,"manifest_dir":%q,"audit_db":%q,"log_dir":%q,"allow_plaintext":true,"apt_codename":"noble"}`,
		filepath.Join(dir, "storage"), filepath.Join(dir, "manifests"), adbPath, dir)
	cfgPath := filepath.Join(dir, "config.json")
	if err := os.WriteFile(cfgPath, []byte(body), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}
	t.Setenv(config.EnvConfigFile, cfgPath)

	adb, err := audit.Open(adbPath)
	if err != nil {
		t.Fatalf("open audit db: %v", err)
	}
	if err := adb.Record(t.Context(), audit.Event{EventType: audit.EventServeFetch, PkgType: "apt", PkgName: "xxd", PkgVersion: "9.1.0016-1ubuntu7.22",
		Details: `{"request_path":"/apt/pool/main/v/vim/xxd_9.1.0016-1ubuntu7.22_amd64.deb"}`}); err != nil {
		t.Fatalf("record: %v", err)
	}
	_ = adb.Close()

	var runErr error
	out := captureStdout(t, func() {
		cmd := newAuditEventsCmd(&globalFlags{})
		cmd.SetArgs([]string{"--type", "serve_fetch"})
		cmd.SilenceUsage, cmd.SilenceErrors = true, true
		runErr = cmd.Execute()
	})
	if runErr != nil {
		t.Fatalf("audit events: %v", runErr)
	}
	var row string
	for _, line := range strings.Split(out, "\n") {
		if strings.Contains(line, "serve_fetch") {
			row = line
		}
	}
	if f := strings.Fields(row); len(f) < 7 || f[5] != "xxd" || f[6] != "9.1.0016-1ubuntu7.22" {
		t.Errorf("row = %q, want NAME xxd then VERSION 9.1.0016-1ubuntu7.22\n%s", row, out)
	}
	if !strings.Contains(out, "VERSION") {
		t.Errorf("header has no VERSION column:\n%s", out)
	}
}

// kindInstall points the CLI at an audit store holding one host's package
// fetch, the index reads an apt update after it wrote, and an event that is
// no fetch at all.
func kindInstall(t *testing.T) {
	t.Helper()
	dir := t.TempDir()
	adbPath := filepath.Join(dir, "audit.db")
	body := fmt.Sprintf(`{"storage_backend":"local","storage_path":%q,"manifest_dir":%q,"audit_db":%q,"log_dir":%q,"allow_plaintext":true,"apt_codename":"noble"}`,
		filepath.Join(dir, "storage"), filepath.Join(dir, "manifests"), adbPath, dir)
	cfgPath := filepath.Join(dir, "config.json")
	if err := os.WriteFile(cfgPath, []byte(body), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}
	t.Setenv(config.EnvConfigFile, cfgPath)
	adb, err := audit.Open(adbPath)
	if err != nil {
		t.Fatalf("open audit db: %v", err)
	}
	for _, e := range []audit.Event{
		{EventType: audit.EventServeFetch, PkgType: "apt", PkgName: "hello", ObjectKey: "packages/apt/pool/main/h/hello/hello_2.10_amd64.deb", Identity: "web-01"},
		{EventType: audit.EventServeFetch, PkgType: "apt", PkgName: "dists/noble/InRelease", Identity: "web-01"},
		{EventType: audit.EventServeFetch, PkgType: "apt", PkgName: "dists/noble/main/i18n/Translation-en", Identity: "web-01"},
		{EventType: audit.EventCreate, PkgType: "apt", PkgName: "made-here"},
	} {
		if err := adb.Record(t.Context(), e); err != nil {
			t.Fatalf("record: %v", err)
		}
	}
	_ = adb.Close()
}

func runAuditEvents(t *testing.T, args ...string) (string, error) {
	t.Helper()
	var runErr error
	out := captureStdout(t, func() {
		cmd := newAuditEventsCmd(&globalFlags{})
		cmd.SetArgs(args)
		cmd.SilenceUsage, cmd.SilenceErrors = true, true
		runErr = cmd.Execute()
	})
	return out, runErr
}

// `audit events --kind` keeps one kind of serve_fetch row in the query, and
// every serve_fetch row names its kind in the KIND column (#522).
func TestAuditEventsKind(t *testing.T) {
	kindInstall(t)
	all, err := runAuditEvents(t)
	if err != nil {
		t.Fatalf("audit events: %v", err)
	}
	if !strings.Contains(all, " KIND ") || !strings.Contains(all, "made-here") || !strings.Contains(all, "4 event(s)") {
		t.Errorf("audit events with no --kind is not every row with a KIND column:\n%s", all)
	}
	for _, line := range strings.Split(all, "\n") {
		f := strings.Fields(line)
		if len(f) < 4 || f[2] != "serve_fetch" {
			continue
		}
		want := "index"
		if strings.Contains(line, " hello ") {
			want = "package"
		}
		if f[3] != want {
			t.Errorf("KIND of %q = %q, want %q", line, f[3], want)
		}
	}

	pkg, err := runAuditEvents(t, "--kind", "package", "--limit", "1")
	if err != nil || !strings.Contains(pkg, " hello ") || !strings.Contains(pkg, "1 event(s)") {
		t.Errorf("--kind package --limit 1 = %v, want the one package row:\n%s", err, pkg)
	}
	idx, err := runAuditEvents(t, "--kind", "index")
	if err != nil || !strings.Contains(idx, "2 event(s)") || strings.Contains(idx, " hello ") || strings.Contains(idx, "made-here") {
		t.Errorf("--kind index = %v, want the two index reads only:\n%s", err, idx)
	}
	if _, err := runAuditEvents(t, "--kind", "packages"); err == nil || !strings.Contains(err.Error(), `"package"`) || !strings.Contains(err.Error(), `"index"`) {
		t.Errorf("--kind packages = %v, want a refusal naming package and index", err)
	}
}

// `bodega stats --host` lists package fetches by default, so the index reads
// an apt update writes after an install do not push the package out of the
// last 20; --kind index and --kind all list the others (#522).
func TestStatsHostFetchKind(t *testing.T) {
	kindInstall(t)
	def, err := runRoot(t, "stats", "--host", "web-01")
	if err != nil {
		t.Fatalf("stats --host: %v\n%s", err, def)
	}
	for _, want := range []string{"Last 20 package fetches:", " KIND ", "package  apt", "--identity web-01 --kind package --limit 1000"} {
		if !strings.Contains(def, want) {
			t.Errorf("stats --host lacks %q:\n%s", want, def)
		}
	}
	if strings.Contains(def, "InRelease") {
		t.Errorf("default list holds an index read:\n%s", def)
	}
	idx, err := runRoot(t, "stats", "--host", "web-01", "--kind", "index")
	if err != nil || !strings.Contains(idx, "Last 20 index fetches:") || !strings.Contains(idx, "index    apt") || strings.Contains(idx, "package  apt") {
		t.Errorf("stats --host --kind index = %v:\n%s", err, idx)
	}
	all, err := runRoot(t, "stats", "--host", "web-01", "--kind", "all")
	if err != nil || !strings.Contains(all, "Last 20 fetches:") || !strings.Contains(all, "InRelease") || !strings.Contains(all, "package  apt") {
		t.Errorf("stats --host --kind all = %v:\n%s", err, all)
	}
	none, err := runRoot(t, "stats", "--client", "10.9.9.9", "--kind", "index")
	if err != nil || !strings.Contains(none, "(no index fetches recorded)") {
		t.Errorf("stats --client with no index reads = %v:\n%s", err, none)
	}
	if _, err := runRoot(t, "stats", "--host", "web-01", "--kind", "packages"); err == nil {
		t.Error("--kind packages was accepted")
	}
	if _, err := runRoot(t, "stats", "--kind", "index"); err == nil {
		t.Error("--kind without --host or --client was accepted")
	}
}
