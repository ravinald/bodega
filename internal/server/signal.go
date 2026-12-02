package server

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
)

// ReloadCommand is what an operator runs to make a running server read a
// change a CLI command wrote but could not signal.
const ReloadCommand = "sudo systemctl reload bodega"

// NotifyReload reads the PID file from logDir and sends SIGHUP to the
// running bodega server process, causing it to reload manifests.
// Returns nil if the PID file doesn't exist, or names a process that has
// exited, which it then removes.
//
// A process that exists and refuses the signal is an error, and its PID file
// stays. The usual cause is an operator who is neither root nor the service
// user: reading that as a stale file printed a success line over a server
// that never reloaded, and deleting the file made every later command decide
// no server was running.
func NotifyReload(logDir string) error {
	pidPath := filepath.Join(logDir, "bodega.pid")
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

	if err := proc.Signal(syscall.SIGHUP); err != nil {
		if errors.Is(err, os.ErrProcessDone) || errors.Is(err, syscall.ESRCH) {
			_ = os.Remove(pidPath)
			return nil
		}
		return fmt.Errorf("server pid %d (from %s) refused SIGHUP: %w", pid, pidPath, err)
	}

	return nil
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
	pidPath := filepath.Join(logDir, "bodega.pid")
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
