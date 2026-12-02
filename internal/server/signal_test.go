package server

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/ravinald/bodega/internal/audit"
	"github.com/ravinald/bodega/internal/config"
)

func writePIDFile(t *testing.T, pid int) (dir, path string) {
	t.Helper()
	dir = t.TempDir()
	path = filepath.Join(dir, "bodega.pid")
	if err := os.WriteFile(path, []byte(strconv.Itoa(pid)+"\n"), 0o600); err != nil {
		t.Fatalf("write PID file: %v", err)
	}
	return dir, path
}

func TestNotifyReloadRemovesPIDFileOfExitedProcess(t *testing.T) {
	child := exec.Command("true")
	if err := child.Run(); err != nil {
		t.Fatalf("run true: %v", err)
	}
	dir, path := writePIDFile(t, child.Process.Pid)

	if err := NotifyReload(dir); err != nil {
		t.Fatalf("NotifyReload over an exited process = %v, want nil", err)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Errorf("PID file of an exited process is still there (stat err %v)", err)
	}
}

// pid 1 exists on every host and refuses a signal from anyone but root, which
// is the operator who is neither root nor the service user.
func TestNotifyReloadKeepsPIDFileWhenSignalRefused(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root may signal pid 1, and SIGHUP to init is not a test fixture")
	}
	dir, path := writePIDFile(t, 1)

	err := NotifyReload(dir)
	if err == nil {
		t.Fatal("NotifyReload to a process that refused the signal returned nil")
	}
	for _, want := range []string{"1", path} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error %q does not name %q", err, want)
		}
	}
	if _, statErr := os.Stat(path); statErr != nil {
		t.Errorf("PID file of a live server was removed: %v", statErr)
	}

	warn := ReloadWarning(err)
	for _, want := range []string{"written", "has not read it", "sudo systemctl reload bodega", path} {
		if !strings.Contains(warn, want) {
			t.Errorf("warning %q does not say %q", warn, want)
		}
	}
}

func TestNotifyReloadWithNoPIDFile(t *testing.T) {
	if err := NotifyReload(t.TempDir()); err != nil {
		t.Errorf("NotifyReload with no PID file = %v, want nil", err)
	}
}

// signalSelf points a PID file at this process, which catches SIGHUP for the
// test's duration instead of dying of it.
func signalSelf(t *testing.T) (dir string) {
	t.Helper()
	hup := make(chan os.Signal, 8)
	signal.Notify(hup, syscall.SIGHUP)
	t.Cleanup(func() { signal.Stop(hup) })
	dir, _ = writePIDFile(t, os.Getpid())
	return dir
}

func TestNotifyReloadWaitsForAnAcknowledgmentAfterItsSignal(t *testing.T) {
	dir := signalSelf(t)
	ack := filepath.Join(dir, reloadAckFileName)
	if err := writeReloadAck(ack, time.Now().Add(-time.Hour), nil); err != nil {
		t.Fatal(err)
	}
	const delay = 200 * time.Millisecond
	go func() {
		time.Sleep(delay)
		_ = writeReloadAck(ack, time.Now(), nil)
	}()
	start := time.Now()
	if err := NotifyReload(dir); err != nil {
		t.Fatalf("NotifyReload = %v, want nil once the server acknowledged", err)
	}
	if took := time.Since(start); took < delay {
		t.Errorf("NotifyReload returned after %s, before the acknowledgment at %s", took, delay)
	}
}

func TestNotifyReloadReportsAServerThatNeverConfirms(t *testing.T) {
	dir := signalSelf(t)
	ack := filepath.Join(dir, reloadAckFileName)
	if err := writeReloadAck(ack, time.Now().Add(-time.Hour), nil); err != nil {
		t.Fatal(err)
	}
	saved := reloadAckTimeout
	reloadAckTimeout = 100 * time.Millisecond
	t.Cleanup(func() { reloadAckTimeout = saved })

	err := NotifyReload(dir)
	if err == nil {
		t.Fatal("NotifyReload = nil over a server that never acknowledged")
	}
	for _, want := range []string{strconv.Itoa(os.Getpid()), ack} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error %q does not name %q", err, want)
		}
	}
}

// An acknowledgment another process wrote is a previous server's, so the one
// running now has confirmed nothing. That is a warning, returned at once:
// waiting on it would only time out.
func TestNotifyReloadWarnsOnAnotherServersAcknowledgment(t *testing.T) {
	dir := signalSelf(t)
	ack := filepath.Join(dir, reloadAckFileName)
	if err := os.WriteFile(ack, []byte(fmt.Sprintf("%d %d ok\n", os.Getpid()+1, time.Now().Add(-time.Hour).UnixNano())), 0o644); err != nil {
		t.Fatal(err)
	}
	saved := reloadAckTimeout
	reloadAckTimeout = time.Minute
	t.Cleanup(func() { reloadAckTimeout = saved })

	done := make(chan error, 1)
	go func() { done <- NotifyReload(dir) }()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("NotifyReload = nil over an acknowledgment another process wrote")
		}
		for _, want := range []string{strconv.Itoa(os.Getpid() + 1), ack} {
			if !strings.Contains(err.Error(), want) {
				t.Errorf("error %q does not name %q", err, want)
			}
		}
	case <-time.After(5 * time.Second):
		t.Fatal("NotifyReload waited on an acknowledgment another process wrote")
	}
}

// A refresh whose reads failed acknowledges promptly, and the command warns
// with what failed instead of vouching for state the server never read.
func TestNotifyReloadReportsAFailedRefresh(t *testing.T) {
	dir := signalSelf(t)
	ack := filepath.Join(dir, reloadAckFileName)
	if err := writeReloadAck(ack, time.Now().Add(-time.Hour), nil); err != nil {
		t.Fatal(err)
	}
	saved := reloadAckTimeout
	reloadAckTimeout = time.Minute
	t.Cleanup(func() { reloadAckTimeout = saved })
	go func() {
		time.Sleep(50 * time.Millisecond)
		_ = writeReloadAck(ack, time.Now(), errors.New("read identity bindings:\nsql: database is closed"))
	}()

	done := make(chan error, 1)
	go func() { done <- NotifyReload(dir) }()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("NotifyReload = nil over a refresh that failed its reads")
		}
		for _, want := range []string{"read identity bindings: sql: database is closed", ack} {
			if !strings.Contains(err.Error(), want) {
				t.Errorf("error %q does not carry %q", err, want)
			}
		}
		if !strings.Contains(ReloadWarning(err), ReloadCommand) {
			t.Errorf("warning omits %q: %s", ReloadCommand, ReloadWarning(err))
		}
	case <-time.After(5 * time.Second):
		t.Fatal("NotifyReload waited out its timeout on a failed acknowledgment")
	}
}

func TestB205ReloadDoesNotConfirmFailedIdentityRead(t *testing.T) {
	s := newGuardServer(t, &config.Config{AllowPlaintext: true, LogDir: t.TempDir()}, reservePort(t))
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- s.Start(ctx) }()
	t.Cleanup(func() { cancel(); <-done })
	waitFor(t, func() bool { return probePlain(s.addr) })
	req := httptest.NewRequest(http.MethodGet, "/client/plan?os=linux", nil)
	req.RemoteAddr = "127.0.0.1:40000"
	if got := s.identityMatchFor(req).Identity; got != "" {
		t.Fatalf("before write: identity %q", got)
	}
	writer, err := audit.Open(s.cfg.AuditDB)
	if err != nil {
		t.Fatal(err)
	}
	defer writer.Close()
	if _, err := writer.AddIdentityBinding(ctx, audit.IdentityBinding{Kind: audit.BindCIDR, Key: "127.0.0.1/32", Identity: "reload-test"}); err != nil {
		t.Fatal(err)
	}
	// A failed server-side read must not certify the separately committed write.
	if err := s.auditDB.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := s.auditDB.ListIdentityBindings(ctx); err == nil {
		t.Fatal("fault injection did not make the server read fail")
	}
	saved := reloadAckTimeout
	reloadAckTimeout = 100 * time.Millisecond
	t.Cleanup(func() { reloadAckTimeout = saved })
	err = NotifyReload(s.cfg.LogDir)
	if got := s.identityMatchFor(req).Identity; got != "" {
		t.Fatalf("read failure unexpectedly installed identity %q", got)
	}
	if err == nil {
		t.Fatal("NotifyReload returned nil and acknowledged success although the binding read failed and the next request still has no identity")
	}
}

func TestB205UnconfirmedServerRequiresReloadWarning(t *testing.T) {
	for _, mode := range []string{"missing", "different-pid"} {
		t.Run(mode, func(t *testing.T) {
			dir := signalSelf(t)
			ack := filepath.Join(dir, reloadAckFileName)
			if mode == "different-pid" {
				if err := os.WriteFile(ack, []byte("1 1\n"), 0600); err != nil {
					t.Fatal(err)
				}
			}
			err := NotifyReload(dir)
			if err == nil {
				t.Fatalf("NotifyReload returned nil with %s acknowledgment; successful signal delivery does not establish that the server installed the write", mode)
			}
			if !strings.Contains(ReloadWarning(err), ReloadCommand) {
				t.Fatalf("missing recovery command: %v", err)
			}
		})
	}
}
