//go:build !linux

package cwtch

// Without /proc there is no reliable way to confirm that a PID still belongs
// to this data directory's Tor, so nothing is signalled. Tor's
// __OwningControllerProcess (set by Cwtch) still stops it when the bridge
// exits normally.
func processUsesDirectory(int, string) bool { return false }

func terminateProcess(int) {}

func killProcess(int) {}
