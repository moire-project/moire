//go:build linux

package cwtch

import (
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"testing"
	"time"
)

func startStandIn(t *testing.T, argument string) *exec.Cmd {
	t.Helper()
	// "; true" keeps bash from exec-ing sleep, so the argument stays visible
	// in this process's command line, like Tor's "-f <dir>/torrc".
	command := exec.Command("bash", "-c", "sleep 30; true", argument)
	if err := command.Start(); err != nil {
		t.Skipf("cannot start stand-in process: %v", err)
	}
	t.Cleanup(func() { _ = command.Process.Kill(); _, _ = command.Process.Wait() })
	return command
}

func TestReapOrphanTorTerminatesOnlyThisDirectorysTor(t *testing.T) {
	torDirectory := t.TempDir()
	orphan := startStandIn(t, filepath.Join(torDirectory, "torrc"))
	unrelated := startStandIn(t, filepath.Join(t.TempDir(), "torrc"))

	pidFile := filepath.Join(torDirectory, torPIDFile)
	if err := os.WriteFile(pidFile, []byte(strconv.Itoa(orphan.Process.Pid)+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	exited := make(chan struct{})
	go func() { _, _ = orphan.Process.Wait(); close(exited) }()
	reapOrphanTor(torDirectory)
	select {
	case <-exited:
	case <-time.After(10 * time.Second):
		t.Fatal("orphaned Tor stand-in was not terminated")
	}
	if _, err := os.Stat(pidFile); !os.IsNotExist(err) {
		t.Fatal("stale PID file was not removed")
	}

	// A PID file pointing at a process that does not use this directory
	// (e.g. a recycled PID) never leads to a signal.
	if err := os.WriteFile(pidFile, []byte(strconv.Itoa(unrelated.Process.Pid)), 0600); err != nil {
		t.Fatal(err)
	}
	reapOrphanTor(torDirectory)
	if !processUsesDirectory(unrelated.Process.Pid, filepath.Dir(unrelated.Args[3])) {
		t.Fatal("an unrelated process was terminated")
	}
	if err := os.WriteFile(pidFile, []byte("garbage"), 0600); err != nil {
		t.Fatal(err)
	}
	reapOrphanTor(torDirectory)
}
