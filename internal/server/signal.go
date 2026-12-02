package server

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"
)

const (
	pidFileName       = "bodega.pid"
	reloadAckFileName = "bodega.reloaded"
)

// reloadAckTimeout bounds how long NotifyReload waits for the server to
// confirm it read the change. Admission state is a handful of table reads, so
// a server that has not answered in this long is stuck, and the command says
// so rather than hanging.
var reloadAckTimeout = 5 * time.Second

// ReloadCommand is what an operator runs to make a running server read a
// change a CLI command wrote but could not signal.
const ReloadCommand = "sudo systemctl reload bodega"

// NotifyReload reads the PID file from logDir and sends SIGHUP to the
// running bodega server process, causing it to reload manifests.
// Returns nil if the PID file doesn't exist, or names a process that has
// exited, which it then removes.
//
// A server that acknowledges reloads (see serveReloads) is waited on until it
// has installed admission state read after the signal, so a binding, profile
// or access-list write is served from the next request once this returns nil.
// No acknowledgment file, or one a different process wrote, means a server
// that does not confirm, and the call returns once the signal is sent. A
// server that confirms nothing within reloadAckTimeout is an error.
//
// A process that exists and refuses the signal is an error, and its PID file
// stays. The usual cause is an operator who is neither root nor the service
// user: reading that as a stale file printed a success line over a server
// that never reloaded, and deleting the file made every later command decide
// no server was running.
func NotifyReload(logDir string) error {
	pidPath := filepath.Join(logDir, pidFileName)
	data, err := os.ReadFile(pidPath)
	if err != nil {
		if os.IsNotExist(err) {
			return nil // no server running
		}
		return fmt.Errorf("read PID file: %w", err)
	}

	pid, err := strconv.Atoi(strings.TrimSpace(string(data)))
	if err != nil {
		return fmt.Errorf("parse PID file: %w", err)
	}

	proc, err := os.FindProcess(pid)
	if err != nil {
		_ = os.Remove(pidPath)
		return nil
	}

	ackPath := filepath.Join(logDir, reloadAckFileName)
	sent := time.Now()
	if err := proc.Signal(syscall.SIGHUP); err != nil {
		if errors.Is(err, os.ErrProcessDone) || errors.Is(err, syscall.ESRCH) {
			_ = os.Remove(pidPath)
			return nil
		}
		return fmt.Errorf("server pid %d (from %s) refused SIGHUP: %w", pid, pidPath, err)
	}

	deadline := sent.Add(reloadAckTimeout)
	for {
		ackPID, at, err := readReloadAck(ackPath)
		switch {
		case os.IsNotExist(err):
			return nil
		case err != nil:
			return fmt.Errorf("server pid %d took SIGHUP, but its reload acknowledgment %s is unreadable: %w", pid, ackPath, err)
		case ackPID != pid:
			return nil
		case !at.Before(sent):
			return nil
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("server pid %d took SIGHUP but did not confirm reading the change within %s (acknowledgment file %s)",
				pid, reloadAckTimeout, ackPath)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// writeReloadAck records, for the server running as this process, the time
// its latest admission refresh began. It renames into place so a reader never
// sees half a line.
func writeReloadAck(path string, started time.Time) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), reloadAckFileName+".*")
	if err != nil {
		return err
	}
	defer func() { _ = os.Remove(tmp.Name()) }()
	if _, err := fmt.Fprintf(tmp, "%d %d\n", os.Getpid(), started.UnixNano()); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Chmod(0o644); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}

func readReloadAck(path string) (int, time.Time, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return 0, time.Time{}, err
	}
	var pid int
	var nanos int64
	if _, err := fmt.Sscanf(string(data), "%d %d", &pid, &nanos); err != nil {
		return 0, time.Time{}, fmt.Errorf("parse: %w", err)
	}
	return pid, time.Unix(0, nanos), nil
}

// ReloadWarning is the line a command prints when NotifyReload fails after
// its write succeeded: the write stands, so it is a warning and not an exit
// status, but the operator has to know the server is still answering from
// before it.
func ReloadWarning(err error) string {
	return fmt.Sprintf("warning: the change is written, but the running server has not read it: %v\n"+
		"  To make it read the change: %s\n", err, ReloadCommand)
}

// CleanStalePID removes the PID file if the recorded process is not running.
func CleanStalePID(logDir string) {
	pidPath := filepath.Join(logDir, pidFileName)
	data, err := os.ReadFile(pidPath)
	if err != nil {
		return
	}
	pid, err := strconv.Atoi(strings.TrimSpace(string(data)))
	if err != nil {
		_ = os.Remove(pidPath)
		return
	}
	proc, err := os.FindProcess(pid)
	if err != nil {
		_ = os.Remove(pidPath)
		return
	}
	// Signal 0 checks if process exists without actually sending a signal.
	if err := proc.Signal(syscall.Signal(0)); err != nil {
		_ = os.Remove(pidPath)
	}
}
