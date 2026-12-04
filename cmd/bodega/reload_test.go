package main

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/spf13/cobra"

	"github.com/ravinald/bodega/internal/aptsign"
	"github.com/ravinald/bodega/internal/audit"
	"github.com/ravinald/bodega/internal/config"
	"github.com/ravinald/bodega/internal/manifest"
	"github.com/ravinald/bodega/internal/policy"
	"github.com/ravinald/bodega/internal/server"
	"github.com/ravinald/bodega/internal/storage"
)

// TestEveryRunnableCommandIsClassified is what stops the sixth verb from
// repeating the fifth's mistake. hide, freeze, refresh and remove each shipped
// without the notifyServer call their neighbours had, and nothing failed:
// a missing call site looks exactly like a verb that does not need one.
// Here it looks like a build failure instead.
func TestEveryRunnableCommandIsClassified(t *testing.T) {
	loadFrom(t, "{}")
	var missing []string
	var walk func(*cobra.Command)
	walk = func(cmd *cobra.Command) {
		switch cmd.Name() {
		case "help", "completion": // cobra's own, added at Execute
			return
		}
		// The command it is handed, not only that command's children. Walking
		// the children alone skipped the root, and the root is runnable:
		// --break-glass-update-md5 writes through manifest.ForceUpdateMD5.
		if cmd.Runnable() {
			if _, ok := reloadIntent(cmd); !ok {
				missing = append(missing, cmd.CommandPath())
			}
		}
		for _, child := range cmd.Commands() {
			walk(child)
		}
	}
	walk(newRootCmd())

	if len(missing) > 0 {
		t.Errorf("commands with no reload classification:\n  %s\n"+
			"wrap each in signalsReload() or noReloadSignal() where it is registered",
			strings.Join(missing, "\n  "))
	}
}

// TestRootIsClassifiedAndDoesNotDescend pins both halves of the root's
// classification. It has to have one, because --break-glass-update-md5 runs
// from the root's own RunE. It must not lend it downward, or the next verb
// registered without one inherits "quiet" and the guard above passes on it.
func TestRootIsClassifiedAndDoesNotDescend(t *testing.T) {
	loadFrom(t, "{}")
	root := newRootCmd()
	if intent, ok := reloadIntent(root); !ok || intent != reloadQuiet {
		t.Errorf("root = %q (found=%v), want %q", intent, ok, reloadQuiet)
	}

	orphan := &cobra.Command{Use: "orphan", Run: func(*cobra.Command, []string) {}}
	root.AddCommand(orphan)
	if intent, ok := reloadIntent(orphan); ok {
		t.Errorf("an unclassified verb inherited %q from the root, so the guard would pass on it", intent)
	}
}

// TestWithdrawalVerbsSignal names the four that did not. Only hide is driven
// end to end below; this is what says the other three sit on the same path.
func TestWithdrawalVerbsSignal(t *testing.T) {
	loadFrom(t, "{}")
	want := map[string]string{
		"pkg hide":    reloadSignal,
		"pkg freeze":  reloadSignal,
		"pkg refresh": reloadSignal,
		"pkg remove":  reloadSignal,
	}
	root := newRootCmd()
	for path, intent := range want {
		cmd, _, err := root.Find(strings.Fields(path))
		if err != nil {
			t.Errorf("find %q: %v", path, err)
			continue
		}
		if got, ok := reloadIntent(cmd); !ok || got != intent {
			t.Errorf("%s = %q (found=%v), want %q", path, got, ok, intent)
		}
	}
}

// TestIdentityWriteVerbsSignal pins the identity split: the group is quiet,
// so a write verb registered without signalsReload inherits quiet and the
// guard above passes on it, which is how a bind came to wait out the 30s
// binding cache.
func TestIdentityWriteVerbsSignal(t *testing.T) {
	loadFrom(t, "{}")
	want := map[string]string{
		"identity bind":   reloadSignal,
		"identity unbind": reloadSignal,
		"identity list":   reloadQuiet,
	}
	root := newRootCmd()
	for path, intent := range want {
		cmd, _, err := root.Find(strings.Fields(path))
		if err != nil {
			t.Errorf("find %q: %v", path, err)
			continue
		}
		if got, ok := reloadIntent(cmd); !ok || got != intent {
			t.Errorf("%s = %q (found=%v), want %q", path, got, ok, intent)
		}
	}
}

// TestManifestWritingVerbsSignal pins the verbs whose classification the guard
// above cannot check. TestEveryRunnableCommandIsClassified asserts only that
// some intent resolves, and "quiet" inherited from a group resolves fine: that
// is how 'policy osv rescan' shipped rewriting manifests under the policy
// subtree's quiet, leaving a running server serving the pre-rescan stamp for
// the life of the process.
func TestManifestWritingVerbsSignal(t *testing.T) {
	loadFrom(t, "{}")
	root := newRootCmd()
	for _, path := range []string{"policy osv rescan", "discover promote", "discover promote-all"} {
		cmd, _, err := root.Find(strings.Fields(path))
		if err != nil {
			t.Errorf("find %q: %v", path, err)
			continue
		}
		if got, ok := reloadIntent(cmd); !ok || got != reloadSignal {
			t.Errorf("%s writes manifests, so it must signal the server: got %q (found=%v), want %q",
				path, got, ok, reloadSignal)
		}
	}
}

// TestReloadIntentInheritsAndOverrides pins the two edges the classification
// rests on: a group answers for its subtree, and a run that changed nothing
// can take its own verb back out of the signal path.
func TestReloadIntentInheritsAndOverrides(t *testing.T) {
	group := noReloadSignal(&cobra.Command{Use: "group"})
	leaf := &cobra.Command{Use: "leaf", Run: func(*cobra.Command, []string) {}}
	group.AddCommand(leaf)

	if intent, ok := reloadIntent(leaf); !ok || intent != reloadQuiet {
		t.Errorf("leaf inherited %q (found=%v), want %q", intent, ok, reloadQuiet)
	}

	signalsReload(leaf)
	if intent, _ := reloadIntent(leaf); intent != reloadSignal {
		t.Errorf("leaf override = %q, want %q", intent, reloadSignal)
	}

	suppressReload(leaf)
	if intent, _ := reloadIntent(leaf); intent != reloadQuiet {
		t.Errorf("suppressed leaf = %q, want %q", intent, reloadQuiet)
	}
}

// TestHideWithdrawsFromServedPackages drives the whole withdrawal path: the
// CLI writes the manifest, the post-run hook signals, the server reloads and
// the entry leaves the served index.
//
// It is deliberately not a test of notifyServer. That function was always
// correct; what was missing was anything calling it from hide, and a test of
// the function alone passes against a tree where the server keeps publishing
// a package the operator was told is hidden.
func TestHideWithdrawsFromServedPackages(t *testing.T) {
	dir := t.TempDir()
	manifestDir := filepath.Join(dir, "manifests")
	storagePath := filepath.Join(dir, "storage")
	logDir := filepath.Join(dir, "log")

	// New() reads a signing key and a pepper from host-wide paths, so without
	// this the test writes into the config directory of whoever runs it.
	keyPath, pepperPaths := aptsign.SystemKeyPath, audit.DefaultPepperPaths
	aptsign.SystemKeyPath = filepath.Join(dir, "etc", aptsign.KeyFileName)
	audit.DefaultPepperPaths = []string{filepath.Join(dir, "etc", "pepper")}
	t.Cleanup(func() {
		aptsign.SystemKeyPath, audit.DefaultPepperPaths = keyPath, pepperPaths
	})

	seedAptEntry(t, manifestDir, storagePath)

	port := freePort(t)
	writeTestConfig(t, dir, manifestDir, storagePath, logDir, port)

	cfg, err := config.Load("", "", "", "", false, false)
	if err != nil {
		t.Fatalf("load config: %v", err)
	}

	// The server holds its own store, as it does in production: the CLI's
	// copy is a separate process there and a separate object here.
	srvStore := manifest.NewLocalStore(cfg.ManifestDir)
	if err := srvStore.LoadIndex(t.Context()); err != nil {
		t.Fatalf("server LoadIndex: %v", err)
	}
	stores, err := storage.NewResolver(t.Context(), cfg)
	if err != nil {
		t.Fatalf("storage resolver: %v", err)
	}

	// The signal lands on this process, because the PID file the server
	// writes carries this process's PID. Registering here as well closes the
	// window before Start installs its own handler, in which the default
	// disposition would kill the test binary.
	hup := make(chan os.Signal, 1)
	signal.Notify(hup, syscall.SIGHUP)
	t.Cleanup(func() { signal.Stop(hup) })

	srv := server.New(cfg, srvStore, stores, fmt.Sprintf("127.0.0.1:%d", port), nil)
	srv.SetQuiet(true)
	ctx, cancel := context.WithCancel(context.Background())
	serveErr := make(chan error, 1)
	// Waiting for Start to return keeps this server's SIGHUP handler from
	// reading the host-path globals while a later cleanup restores them.
	// Cleanups run LIFO, so this one precedes the restore registered above.
	t.Cleanup(func() {
		cancel()
		if err := <-serveErr; err != nil {
			t.Logf("Start returned %v after cancellation", err)
		}
	})
	go func() { defer close(serveErr); serveErr <- srv.Start(ctx) }()

	packagesURL := fmt.Sprintf("http://127.0.0.1:%d/apt/dists/noble/main/binary-amd64/Packages", port)
	if !eventually(t, func() bool { return strings.Contains(httpGet(t, packagesURL), "Package: hello") }) {
		select {
		case err := <-serveErr:
			t.Fatalf("server exited: %v", err)
		default:
		}
		t.Fatalf("hello never appeared in the served index:\n%s", httpGet(t, packagesURL))
	}

	root := newRootCmd()
	root.SetArgs([]string{"pkg", "hide", "apt", "hello"})
	root.SetOut(io.Discard)
	root.SetErr(io.Discard)
	if err := root.Execute(); err != nil {
		t.Fatalf("pkg hide: %v", err)
	}

	// The reload runs on the server's own goroutine, so the withdrawal is
	// prompt rather than synchronous.
	if !eventually(t, func() bool { return !strings.Contains(httpGet(t, packagesURL), "Package: hello") }) {
		t.Errorf("hidden package is still published:\n%s", httpGet(t, packagesURL))
	}
}

// seedAptEntry writes one apt entry and the pool object it names. The index
// is generated from the two together: a manifest entry whose pool key nobody
// wrote is dropped from the index and would pass this test for free.
func seedAptEntry(t *testing.T, manifestDir, storagePath string) {
	t.Helper()
	store := manifest.NewLocalStore(manifestDir)
	if err := store.AddVersion(t.Context(), manifest.TypeApt, "hello", manifest.VersionEntry{
		Version:      "1.0.0",
		SourceName:   "hello",
		ArtifactSize: 4,
		Description:  "greeting",
		Metadata: map[string]string{
			"Architecture": "amd64",
			"_pool_path":   "pool/main/h/hello/hello_1.0.0_amd64.deb",
		},
	}); err != nil {
		t.Fatalf("AddVersion: %v", err)
	}
	if err := store.SaveIndex(t.Context()); err != nil {
		t.Fatalf("SaveIndex: %v", err)
	}

	deb := filepath.Join(storagePath, "packages", "apt", "pool", "main", "h", "hello", "hello_1.0.0_amd64.deb")
	if err := os.MkdirAll(filepath.Dir(deb), 0o755); err != nil {
		t.Fatalf("create pool dir: %v", err)
	}
	if err := os.WriteFile(deb, []byte("\x00deb"), 0o600); err != nil {
		t.Fatalf("write pool object: %v", err)
	}
}

// The spool directory is named rather than left to default under build_root,
// which resolves to /opt/bodega for a config that sets no root: serve refuses
// to start when it cannot create it, and an unprivileged test user cannot.
func writeTestConfig(t *testing.T, dir, manifestDir, storagePath, logDir string, port int) {
	t.Helper()
	body := fmt.Sprintf(`{
  "storage_backend": "local",
  "storage_path": %q,
  "manifest_dir": %q,
  "log_dir": %q,
  "listen_addr": "127.0.0.1:%d",
  "allow_plaintext": true,
  "apt_codename": "noble",
  "spool_dir": %q,
  "osv_db_dir": %q
}`, storagePath, manifestDir, logDir, port, filepath.Join(dir, "spool"), filepath.Join(dir, "osv"))
	path := filepath.Join(dir, "config.json")
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}
	t.Setenv(config.EnvConfigFile, path)
}

// freePort returns a port nothing is listening on. The server needs a real
// listener for the signal path to mean anything, and reports the port it
// bound only to its log.
func freePort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("probe listener: %v", err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	if err := ln.Close(); err != nil {
		t.Fatalf("close probe listener: %v", err)
	}
	return port
}

func httpGet(t *testing.T, url string) string {
	t.Helper()
	resp, err := http.Get(url) //nolint:gosec,noctx // test-owned loopback URL
	if err != nil {
		return ""
	}
	defer func() { _ = resp.Body.Close() }()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return ""
	}
	return string(body)
}

// eventually polls cond until it holds or the budget runs out.
func eventually(t *testing.T, cond func() bool) bool {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		if cond() {
			return true
		}
		time.Sleep(20 * time.Millisecond)
	}
	return false
}

// TestRescanReachesTheServedAPI is requirement 5's second half, and the half a
// classification test cannot reach. manifest.Store answers from its cache once
// it has served a package, so a rescan that re-stamps a version on disk leaves
// a running server calling that version clean for the life of the process. The
// GET before the rescan is what puts the pre-rescan answer in that cache.
func TestRescanReachesTheServedAPI(t *testing.T) {
	dir := t.TempDir()
	manifestDir := filepath.Join(dir, "manifests")
	storagePath := filepath.Join(dir, "storage")
	logDir := filepath.Join(dir, "log")

	keyPath, pepperPaths := aptsign.SystemKeyPath, audit.DefaultPepperPaths
	aptsign.SystemKeyPath = filepath.Join(dir, "etc", aptsign.KeyFileName)
	audit.DefaultPepperPaths = []string{filepath.Join(dir, "etc", "pepper")}
	t.Cleanup(func() {
		aptsign.SystemKeyPath, audit.DefaultPepperPaths = keyPath, pepperPaths
	})

	store := manifest.NewLocalStore(manifestDir)
	if err := store.AddVersion(t.Context(), manifest.TypeNpm, "minimist", manifest.VersionEntry{
		Version:  "1.2.5",
		Metadata: map[string]string{policy.OSVMetaCheckedAt: "2026-01-01T00:00:00Z"},
	}); err != nil {
		t.Fatalf("AddVersion: %v", err)
	}
	if err := store.SaveIndex(t.Context()); err != nil {
		t.Fatalf("SaveIndex: %v", err)
	}

	port := freePort(t)
	writeTestConfig(t, dir, manifestDir, storagePath, logDir, port)
	syncNpmOSVDB(t, filepath.Join(dir, "osv"))

	cfg, err := config.Load("", "", "", "", false, false)
	if err != nil {
		t.Fatalf("load config: %v", err)
	}
	srvStore := manifest.NewLocalStore(cfg.ManifestDir)
	if err := srvStore.LoadIndex(t.Context()); err != nil {
		t.Fatalf("server LoadIndex: %v", err)
	}
	stores, err := storage.NewResolver(t.Context(), cfg)
	if err != nil {
		t.Fatalf("storage resolver: %v", err)
	}

	hup := make(chan os.Signal, 1)
	signal.Notify(hup, syscall.SIGHUP)
	t.Cleanup(func() { signal.Stop(hup) })

	srv := server.New(cfg, srvStore, stores, fmt.Sprintf("127.0.0.1:%d", port), nil)
	srv.SetQuiet(true)
	ctx, cancel := context.WithCancel(context.Background())
	serveErr := make(chan error, 1)
	// Waiting for Start to return keeps this server's SIGHUP handler from
	// reading the host-path globals while a later cleanup restores them.
	// Cleanups run LIFO, so this one precedes the restore registered above.
	t.Cleanup(func() {
		cancel()
		if err := <-serveErr; err != nil {
			t.Logf("Start returned %v after cancellation", err)
		}
	})
	go func() { defer close(serveErr); serveErr <- srv.Start(ctx) }()

	versionURL := fmt.Sprintf("http://127.0.0.1:%d/api/v1/packages/npm/minimist/1.2.5", port)
	if !eventually(t, func() bool { return strings.Contains(httpGet(t, versionURL), "2026-01-01") }) {
		select {
		case err := <-serveErr:
			t.Fatalf("server exited: %v", err)
		default:
		}
		t.Fatalf("the version never served its pre-rescan stamp:\n%s", httpGet(t, versionURL))
	}

	root := newRootCmd()
	root.SetArgs([]string{"policy", "osv", "rescan", "--type", "npm"})
	root.SetOut(io.Discard)
	root.SetErr(io.Discard)
	if err := root.Execute(); err != nil {
		t.Fatalf("policy osv rescan: %v", err)
	}

	if !eventually(t, func() bool { return strings.Contains(httpGet(t, versionURL), "GHSA-served") }) {
		t.Errorf("the API is still serving the pre-rescan stamp:\n%s", httpGet(t, versionURL))
	}
}

// syncNpmOSVDB writes an OSV database holding one npm advisory that covers
// 1.2.5, through the same Sync path an operator runs, so the test asserts on
// the archive format the checker reads rather than a hand-built copy of it.
func syncNpmOSVDB(t *testing.T, dir string) {
	t.Helper()
	rec := map[string]any{
		"id":       "GHSA-served",
		"modified": "2026-09-01T00:00:00Z",
		"affected": []any{map[string]any{
			"package": map[string]any{"ecosystem": "npm", "name": "minimist"},
			"ranges": []any{map[string]any{
				"type":   "SEMVER",
				"events": []any{map[string]any{"introduced": "1.2.4"}, map[string]any{"fixed": "1.2.9"}},
			}},
		}},
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		var buf bytes.Buffer
		zw := zip.NewWriter(&buf)
		f, err := zw.Create("GHSA-served.json")
		if err != nil {
			t.Errorf("zip create: %v", err)
			return
		}
		if err := json.NewEncoder(f).Encode(rec); err != nil {
			t.Errorf("zip write: %v", err)
			return
		}
		if err := zw.Close(); err != nil {
			t.Errorf("zip close: %v", err)
			return
		}
		_, _ = w.Write(buf.Bytes())
	}))
	t.Cleanup(srv.Close)

	db := policy.NewOSVDatabase(dir)
	db.ExportBase = srv.URL
	if _, err := db.Sync(t.Context(), "npm"); err != nil {
		t.Fatalf("sync npm: %v", err)
	}
}

const reloadStartupTreeEnv = "BODEGA_TEST_RELOAD_STARTUP_TREE"

// TestUnitReloadDuringStartupNeitherKillsNorRestarts runs the unit's own
// ExecReload against a serve that is still inside New, and asserts the same
// process goes on to serve and acts on the reload.
//
// The child is held by its apt signing key: $CREDENTIALS_DIRECTORY holds a
// FIFO where LoadCredential= would put the file, so New blocks reading it,
// immediately before the first apt build, until the parent writes the key.
// Before serve registered SIGHUP first thing, a signal there took Go's default
// action and the process died. Under the shipped unit that is no restart
// either: Restart=on-failure counts SIGHUP as a clean exit, so the server
// stays down.
func TestUnitReloadDuringStartupNeitherKillsNorRestarts(t *testing.T) {
	execReload := unitExecReload(t)

	tree := t.TempDir()
	creds := filepath.Join(tree, "creds")
	for _, d := range []string{"etc", "var", "log"} {
		if err := os.MkdirAll(filepath.Join(tree, d), 0o700); err != nil {
			t.Fatalf("mkdir %s: %v", d, err)
		}
	}
	if err := os.MkdirAll(creds, 0o700); err != nil {
		t.Fatalf("mkdir %s: %v", creds, err)
	}
	cfg := fmt.Sprintf(`{"config_version":1,"manifest_dir":%q,"storage_path":%q,"log_dir":%q,"audit_db":%q,"allow_plaintext":true,"log_level":2}`,
		filepath.Join(tree, "var", "manifests"), filepath.Join(tree, "var"),
		filepath.Join(tree, "log"), filepath.Join(tree, "log", "audit.db"))
	if err := os.WriteFile(filepath.Join(tree, "etc", "config.json"), []byte(cfg+"\n"), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}
	keyFIFO := filepath.Join(creds, aptsign.KeyFileName)
	if err := syscall.Mkfifo(keyFIFO, 0o600); err != nil {
		t.Fatalf("mkfifo %s: %v", keyFIFO, err)
	}
	key := testSigningKey(t)

	addr := freeAddr(t)
	child := exec.Command(os.Args[0], "-test.run=TestServeHeldAtStartupHelper", "-test.timeout=120s")
	child.Env = append(os.Environ(), reloadStartupTreeEnv+"="+tree,
		serveAddrEnv+"="+addr, aptsign.CredentialsEnv+"="+creds, "HOME="+tree)
	var log syncLog
	child.Stdout, child.Stderr = &log, &log
	if err := child.Start(); err != nil {
		t.Fatalf("start serve: %v", err)
	}
	// Closed rather than sent on, so every select below and the cleanup all
	// see the exit.
	exited := make(chan struct{})
	var waitErr error
	go func() { waitErr = child.Wait(); close(exited) }()
	t.Cleanup(func() {
		_ = child.Process.Kill()
		<-exited
		if t.Failed() {
			t.Logf("serve:\n%s", log.String())
		}
	})

	// Opening the write end returns only once the child has opened the read
	// end, which is the moment it is parked inside New.
	opened := make(chan *os.File, 1)
	go func() {
		f, err := os.OpenFile(keyFIFO, os.O_WRONLY, 0)
		if err != nil {
			t.Errorf("open %s for write: %v", keyFIFO, err)
			close(opened)
			return
		}
		opened <- f
	}()
	var w *os.File
	select {
	case w = <-opened:
	case <-exited:
		t.Fatalf("serve exited before reading its signing key: %v", waitErr)
	case <-time.After(30 * time.Second):
		t.Fatal("serve never opened its signing key")
	}
	if w == nil {
		t.FailNow()
	}

	argv := strings.Fields(strings.ReplaceAll(execReload, "$MAINPID", strconv.Itoa(child.Process.Pid)))
	if out, err := exec.Command(argv[0], argv[1:]...).CombinedOutput(); err != nil {
		t.Fatalf("ExecReload %q: %v\n%s", execReload, err, out)
	}
	select {
	case <-exited:
		t.Fatalf("ExecReload during startup killed serve: %v", waitErr)
	case <-time.After(time.Second):
	}

	if _, err := w.Write(key); err != nil {
		t.Fatalf("write signing key: %v", err)
	}
	_ = w.Close()

	deadline := time.Now().Add(30 * time.Second)
	for {
		if resp, err := http.Get("http://" + addr + "/healthz"); err == nil {
			_ = resp.Body.Close()
			break
		}
		select {
		case <-exited:
			t.Fatalf("serve exited after the startup reload: %v", waitErr)
		default:
		}
		if time.Now().After(deadline) {
			t.Fatal("serve never answered /healthz")
		}
		time.Sleep(100 * time.Millisecond)
	}
	// The admission half, which runs on the signal's own goroutine. The
	// rebuild half re-reads the key from the FIFO, which now has no writer.
	for !strings.Contains(log.String(), "reload requested") {
		if time.Now().After(deadline) {
			t.Fatal("the reload sent during startup was never acted on")
		}
		time.Sleep(50 * time.Millisecond)
	}
	select {
	case <-exited:
		t.Fatalf("serve exited: %v", waitErr)
	default:
	}
}

func TestServeHeldAtStartupHelper(t *testing.T) {
	tree := os.Getenv(reloadStartupTreeEnv)
	if tree == "" {
		t.Skip("child half of TestUnitReloadDuringStartupNeitherKillsNorRestarts")
	}
	audit.DefaultPepperPaths = pepperPaths(tree)
	t.Setenv("BODEGA_CONFIG_FILE", filepath.Join(tree, "etc", "config.json"))
	cmd := newServeCmd(&globalFlags{})
	cmd.SetArgs([]string{"--addr", os.Getenv(serveAddrEnv), "--allow-plaintext", "--quiet"})
	if err := cmd.Execute(); err != nil {
		t.Fatalf("serve: %v", err)
	}
}

// unitExecReload is the ExecReload= line of the unit bodega ships, read from
// the file rather than copied, so a change there reaches this test.
func unitExecReload(t *testing.T) string {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("..", "..", "docs", "bodega.service"))
	if err != nil {
		t.Fatalf("read docs/bodega.service: %v", err)
	}
	for _, line := range strings.Split(string(data), "\n") {
		if v, ok := strings.CutPrefix(strings.TrimSpace(line), "ExecReload="); ok {
			return v
		}
	}
	t.Fatal("docs/bodega.service has no ExecReload= line")
	return ""
}

func testSigningKey(t *testing.T) []byte {
	t.Helper()
	kr, err := aptsign.Generate("bodega reload test", "test@example.invalid", aptsign.KeyEd25519)
	if err != nil {
		t.Fatalf("generate signing key: %v", err)
	}
	path := filepath.Join(t.TempDir(), aptsign.KeyFileName)
	if err := kr.WritePrivate(path); err != nil {
		t.Fatalf("write signing key: %v", err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read signing key: %v", err)
	}
	return data
}

// syncLog is the child's combined output, written by exec's copier goroutine
// and read by the test.
type syncLog struct {
	mu  sync.Mutex
	buf strings.Builder
}

func (l *syncLog) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.buf.Write(p)
}

func (l *syncLog) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.buf.String()
}

// reloadTestServer is a running server over its own store, as in
// TestHideWithdrawsFromServedPackages, for tests that drive a CLI write and
// watch the server act on the signal. hup receives every SIGHUP this process
// gets, which is every one a CLI command sends, because the PID file the
// server writes carries this process's PID.
type reloadTestServer struct {
	cfg   *config.Config
	port  int
	store *manifest.Store
	hup   chan os.Signal
}

func startReloadTestServer(t *testing.T, seed func(manifestDir string)) *reloadTestServer {
	t.Helper()
	dir := t.TempDir()
	manifestDir := filepath.Join(dir, "manifests")
	storagePath := filepath.Join(dir, "storage")
	logDir := filepath.Join(dir, "log")

	keyPath, pepperPaths := aptsign.SystemKeyPath, audit.DefaultPepperPaths
	aptsign.SystemKeyPath = filepath.Join(dir, "etc", aptsign.KeyFileName)
	audit.DefaultPepperPaths = []string{filepath.Join(dir, "etc", "pepper")}
	t.Cleanup(func() {
		aptsign.SystemKeyPath, audit.DefaultPepperPaths = keyPath, pepperPaths
	})

	if seed != nil {
		seed(manifestDir)
	}

	port := freePort(t)
	writeTestConfig(t, dir, manifestDir, storagePath, logDir, port)
	cfg, err := config.Load("", "", "", "", false, false)
	if err != nil {
		t.Fatalf("load config: %v", err)
	}
	srvStore := manifest.NewLocalStore(cfg.ManifestDir)
	if err := srvStore.LoadIndex(t.Context()); err != nil {
		t.Fatalf("server LoadIndex: %v", err)
	}
	stores, err := storage.NewResolver(t.Context(), cfg)
	if err != nil {
		t.Fatalf("storage resolver: %v", err)
	}

	hup := make(chan os.Signal, 8)
	signal.Notify(hup, syscall.SIGHUP)
	t.Cleanup(func() { signal.Stop(hup) })

	srv := server.New(cfg, srvStore, stores, fmt.Sprintf("127.0.0.1:%d", port), nil)
	srv.SetQuiet(true)
	ctx, cancel := context.WithCancel(context.Background())
	serveErr := make(chan error, 1)
	t.Cleanup(func() {
		cancel()
		if err := <-serveErr; err != nil {
			t.Logf("Start returned %v after cancellation", err)
		}
	})
	go func() { defer close(serveErr); serveErr <- srv.Start(ctx) }()

	healthz := fmt.Sprintf("http://127.0.0.1:%d/healthz", port)
	if !eventually(t, func() bool { return httpStatus(healthz) == http.StatusOK }) {
		select {
		case err := <-serveErr:
			t.Fatalf("server exited: %v", err)
		default:
		}
		t.Fatal("server never answered /healthz")
	}
	return &reloadTestServer{cfg: cfg, port: port, store: srvStore, hup: hup}
}

func (r *reloadTestServer) url(path string) string {
	return fmt.Sprintf("http://127.0.0.1:%d%s", r.port, path)
}

func mustRunRoot(t *testing.T, args ...string) {
	t.Helper()
	if out, err := runRoot(t, args...); err != nil {
		t.Fatalf("bodega %s: %v\n%s", strings.Join(args, " "), err, out)
	}
}

func httpStatus(url string) int {
	resp, err := http.Get(url) //nolint:gosec,noctx // test-owned loopback URL
	if err != nil {
		return 0
	}
	_ = resp.Body.Close()
	return resp.StatusCode
}

// TestIdentityBindIsServedFromTheNextRequest is the bind half of #373. The
// bound is eventually's 10s, under the 30s the binding cache holds a set, and
// nothing but the command sends a signal, so the only way the answer changes
// in time is the command's own SIGHUP.
func TestIdentityBindIsServedFromTheNextRequest(t *testing.T) {
	srv := startReloadTestServer(t, nil)
	plan := srv.url("/client/plan")

	if got := httpStatus(plan); got != http.StatusForbidden {
		t.Fatalf("/client/plan before any binding = %d, want 403", got)
	}

	mustRunRoot(t, "identity", "bind", "cidr", "127.0.0.1/32", "reload-test")
	if !eventually(t, func() bool { return httpStatus(plan) != http.StatusForbidden }) {
		t.Fatal("/client/plan still answers 403 after identity bind: the server is answering from its cached binding set")
	}

	drainSignals(srv.hup)
	mustRunRoot(t, "identity", "bind", "cidr", "127.0.0.1/32", "reload-test")
	expectNoSignal(t, srv.hup, "an identity bind that found the binding present")

	mustRunRoot(t, "identity", "unbind", "cidr", "127.0.0.1/32")
	if !eventually(t, func() bool { return httpStatus(plan) == http.StatusForbidden }) {
		t.Fatalf("/client/plan = %d after identity unbind, want 403 back", httpStatus(plan))
	}

	drainSignals(srv.hup)
	mustRunRoot(t, "identity", "unbind", "cidr", "127.0.0.1/32")
	expectNoSignal(t, srv.hup, "an identity unbind that removed nothing")
}

// TestDiscoverPromoteManifestReachesTheServer is the manifest half of #373.
// The GetPackage before the promote puts the old manifest in the server's
// cache, which is what a pypi route reads through, so the new version
// arrives only if the promote signals.
func TestDiscoverPromoteManifestReachesTheServer(t *testing.T) {
	const dist = "django-cors-headers"
	srv := startReloadTestServer(t, func(manifestDir string) {
		store := manifest.NewLocalStore(manifestDir)
		if err := store.AddVersion(t.Context(), manifest.TypePypi, dist, manifest.VersionEntry{Version: "4.5.0"}); err != nil {
			t.Fatalf("AddVersion: %v", err)
		}
		if err := store.SaveIndex(t.Context()); err != nil {
			t.Fatalf("SaveIndex: %v", err)
		}
	})

	if pm, err := srv.store.GetPackage(t.Context(), manifest.TypePypi, dist); err != nil || pm == nil {
		t.Fatalf("server GetPackage before promote = %v, %v", pm, err)
	}

	db, err := audit.Open(srv.cfg.AuditDB)
	if err != nil {
		t.Fatalf("open audit db: %v", err)
	}
	row := pypiIndexMiss()
	row.PkgVersion = "4.6.0"
	if _, err := db.RecordDiscovery(t.Context(), row); err != nil {
		t.Fatalf("seed discovery row: %v", err)
	}
	_ = db.Close()

	hasVersion := func() bool {
		pm, err := srv.store.GetPackage(t.Context(), manifest.TypePypi, dist)
		if err != nil || pm == nil {
			return false
		}
		for _, v := range pm.Versions {
			if v.Version == "4.6.0" {
				return true
			}
		}
		return false
	}

	mustRunRoot(t, "discover", "promote", "pypi", dist, "--as", "manifest")
	if !eventually(t, hasVersion) {
		t.Fatal("the server's store never returned the promoted version: the promote did not signal")
	}

	drainSignals(srv.hup)
	mustRunRoot(t, "discover", "promote", "pypi", dist, "--as", "manifest")
	expectNoSignal(t, srv.hup, "a promote that added nothing")
}

// expectNoSignal waits a second for a SIGHUP that should not come. A command
// sends its signal before it returns, so a second covers delivery.
func expectNoSignal(t *testing.T, hup chan os.Signal, what string) {
	t.Helper()
	select {
	case <-hup:
		t.Errorf("%s sent SIGHUP", what)
	case <-time.After(time.Second):
	}
}

func drainSignals(ch chan os.Signal) {
	for {
		select {
		case <-ch:
		default:
			return
		}
	}
}

func TestB205FirstRequestAfterBind(t *testing.T) {
	srv := startReloadTestServer(t, nil)
	plan := srv.url("/client/plan?os=linux")
	if got := httpStatus(plan); got != http.StatusForbidden {
		t.Fatalf("before bind: status %d, want 403", got)
	}
	stale := 0
	for i := 0; i < 20; i++ {
		mustRunRoot(t, "identity", "bind", "cidr", "127.0.0.1/32", "reload-test")
		if got := httpStatus(plan); got == http.StatusForbidden {
			stale++
		}
		if !eventually(t, func() bool { return httpStatus(plan) == http.StatusOK }) {
			t.Fatal("bind never became visible")
		}
		mustRunRoot(t, "identity", "unbind", "cidr", "127.0.0.1/32")
		if !eventually(t, func() bool { return httpStatus(plan) == http.StatusForbidden }) {
			t.Fatal("unbind never became visible")
		}
	}
	if stale > 0 {
		t.Fatalf("first request after successful bind returned 403 in %d/20 attempts", stale)
	}
}
