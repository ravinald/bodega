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
// The server is waited on until it acknowledges (see serveReloads) having
// read and installed admission state after the signal, so a binding, profile
// or access-list write is served from the next request once this returns nil.
// Anything short of that confirmation is an error, because a delivered signal
// says nothing about what the server read: a refresh whose reads failed and
// kept the previous state, no acknowledgment file (a server built before
// acknowledgments, or one that could not write the file), an acknowledgment
// another process wrote, or none within reloadAckTimeout. The first three
// return at once rather than waiting out the timeout.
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
		ack, err := readReloadAck(ackPath)
		switch {
		case os.IsNotExist(err):
			return fmt.Errorf("server pid %d took SIGHUP but has no reload acknowledgment at %s, so nothing confirms it read the change",
				pid, ackPath)
		case err != nil:
			return fmt.Errorf("server pid %d took SIGHUP, but its reload acknowledgment %s is unreadable: %w", pid, ackPath, err)
		case ack.pid != pid:
			return fmt.Errorf("server pid %d took SIGHUP, but the reload acknowledgment %s belongs to pid %d, so nothing confirms it read the change",
				pid, ackPath, ack.pid)
		case !ack.at.Before(sent) && ack.ok:
			return nil
		case !ack.at.Before(sent):
			return fmt.Errorf("server pid %d took SIGHUP but could not read all of its admission state and kept what it held before (%s): %s",
				pid, ackPath, ack.failure)
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("server pid %d took SIGHUP but did not confirm reading the change within %s (acknowledgment file %s)",
				pid, reloadAckTimeout, ackPath)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// reloadAck is one line of the acknowledgment file: which server wrote it,
// when the admission refresh it describes began, and whether every read in
// that refresh succeeded.
type reloadAck struct {
	pid     int
	at      time.Time
	ok      bool
	failure string
}

// writeReloadAck records, for the server running as this process, the time
// its latest admission refresh began and the reads that failed in it, if any.
// It renames into place so a reader never sees half a line.
func writeReloadAck(path string, started time.Time, failed error) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), reloadAckFileName+".*")
	if err != nil {
		return err
	}
	defer func() { _ = os.Remove(tmp.Name()) }()
	status := "ok"
	if failed != nil {
		status = "failed " + strings.Join(strings.Fields(failed.Error()), " ")
	}
	if _, err := fmt.Fprintf(tmp, "%d %d %s\n", os.Getpid(), started.UnixNano(), status); err != nil {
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

// readReloadAck parses the acknowledgment file. A line with no status is
// read as unconfirmed rather than rejected, so it reports the server's pid.
func readReloadAck(path string) (reloadAck, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return reloadAck{}, err
	}
	fields := strings.Fields(string(data))
	if len(fields) < 2 {
		return reloadAck{}, fmt.Errorf("parse: %q is not \"pid time status\"", strings.TrimSpace(string(data)))
	}
	pid, err := strconv.Atoi(fields[0])
	if err != nil {
		return reloadAck{}, fmt.Errorf("parse pid: %w", err)
	}
	nanos, err := strconv.ParseInt(fields[1], 10, 64)
	if err != nil {
		return reloadAck{}, fmt.Errorf("parse time: %w", err)
	}
	ack := reloadAck{pid: pid, at: time.Unix(0, nanos), failure: "the server recorded no result"}
	switch {
	case len(fields) == 3 && fields[2] == "ok":
		ack.ok, ack.failure = true, ""
	case len(fields) > 3 && fields[2] == "failed":
		ack.failure = strings.Join(fields[3:], " ")
	}
	return ack, nil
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
