package server

import (
	"fmt"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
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
	if err := writeReloadAck(ack, time.Now().Add(-time.Hour)); err != nil {
		t.Fatal(err)
	}
	const delay = 200 * time.Millisecond
	go func() {
		time.Sleep(delay)
		_ = writeReloadAck(ack, time.Now())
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
	if err := writeReloadAck(ack, time.Now().Add(-time.Hour)); err != nil {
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

// An acknowledgment another process wrote is a previous server's, and the one
// running now does not confirm: waiting on it would time out on every write.
func TestNotifyReloadIgnoresAnotherServersAcknowledgment(t *testing.T) {
	dir := signalSelf(t)
	ack := filepath.Join(dir, reloadAckFileName)
	if err := os.WriteFile(ack, []byte(fmt.Sprintf("%d %d\n", os.Getpid()+1, time.Now().Add(-time.Hour).UnixNano())), 0o644); err != nil {
		t.Fatal(err)
	}
	saved := reloadAckTimeout
	reloadAckTimeout = time.Minute
	t.Cleanup(func() { reloadAckTimeout = saved })

	done := make(chan error, 1)
	go func() { done <- NotifyReload(dir) }()
	select {
	case err := <-done:
		if err != nil {
			t.Errorf("NotifyReload = %v, want nil", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("NotifyReload waited on an acknowledgment another process wrote")
	}
}
