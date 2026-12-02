package server

import (
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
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
