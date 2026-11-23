package cwtch

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

// torPIDFile is written by Tor (torrc "PidFile") inside the isolated Tor
// directory of one MOIRÉ data directory.
const torPIDFile = "tor.pid"

// reapOrphanTor terminates a Tor process left behind for torDirectory by a
// bridge that crashed or was killed, or by a start attempt that failed after
// Tor was launched. The caller holds the data directory's instance lock, so
// no live MOIRÉ bridge can own that Tor. A process is only signalled if its
// command line references torDirectory, so a recycled PID is never touched.
func reapOrphanTor(torDirectory string) {
	path := filepath.Join(torDirectory, torPIDFile)
	raw, err := os.ReadFile(path)
	if err != nil {
		return
	}
	pid, err := strconv.Atoi(strings.TrimSpace(string(raw)))
	if err != nil || pid <= 1 || pid == os.Getpid() {
		_ = os.Remove(path)
		return
	}
	if processUsesDirectory(pid, torDirectory) {
		terminateProcess(pid)
		deadline := time.Now().Add(5 * time.Second)
		for processUsesDirectory(pid, torDirectory) && time.Now().Before(deadline) {
			time.Sleep(50 * time.Millisecond)
		}
		if processUsesDirectory(pid, torDirectory) {
			killProcess(pid)
		}
	}
	_ = os.Remove(path)
}
