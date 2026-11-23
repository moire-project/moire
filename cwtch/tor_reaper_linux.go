//go:build linux

package cwtch

import (
	"bytes"
	"os"
	"strconv"
	"syscall"
)

func processUsesDirectory(pid int, directory string) bool {
	cmdline, err := os.ReadFile("/proc/" + strconv.Itoa(pid) + "/cmdline")
	if err != nil || len(cmdline) == 0 {
		return false
	}
	if status, err := os.ReadFile("/proc/" + strconv.Itoa(pid) + "/stat"); err == nil {
		// A zombie still has a cmdline but is already dead.
		if fields := bytes.Fields(status[bytes.LastIndexByte(status, ')')+1:]); len(fields) > 0 && string(fields[0]) == "Z" {
			return false
		}
	}
	for _, argument := range bytes.Split(cmdline, []byte{0}) {
		if bytes.Contains(argument, []byte(directory)) {
			return true
		}
	}
	return false
}

func terminateProcess(pid int) { _ = syscall.Kill(pid, syscall.SIGTERM) }

func killProcess(pid int) { _ = syscall.Kill(pid, syscall.SIGKILL) }
