package cwtch

import (
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

func TestInstanceLockRejectsSecondInstanceOnSameDataDirectory(t *testing.T) {
	root := t.TempDir()
	first, err := acquireInstanceLock(root)
	if err != nil {
		t.Fatalf("first lock: %v", err)
	}
	if _, err := acquireInstanceLock(root); !errors.Is(err, errDataDirectoryInUse) {
		t.Fatalf("second lock on the same directory = %v, want errDataDirectoryInUse", err)
	}

	other, err := acquireInstanceLock(t.TempDir())
	if err != nil {
		t.Fatalf("lock on a separate MOIRE_DATA_DIR: %v", err)
	}
	other.Release()

	first.Release()
	first.Release() // idempotent
	again, err := acquireInstanceLock(root)
	if err != nil {
		t.Fatalf("lock after release: %v", err)
	}
	again.Release()
}

func TestIsolatedTorDirectoryMustStayInsideDataDirectory(t *testing.T) {
	root := t.TempDir()
	inside := filepath.Join(root, "tor")
	got, err := isolatedTorDirectory(root, inside)
	if err != nil || got != inside {
		t.Fatalf("isolatedTorDirectory(inside) = %q, %v", got, err)
	}
	for _, outside := range []string{
		root,
		filepath.Dir(root),
		filepath.Join(root, "..", "elsewhere"),
		t.TempDir(),
	} {
		if _, err := isolatedTorDirectory(root, outside); err == nil {
			t.Fatalf("Tor directory %q outside %q was accepted", outside, root)
		}
	}
}

func TestIsolatedTorrcUsesReservedPortsAndPrivateDataDirectory(t *testing.T) {
	torDirectory := filepath.Join(t.TempDir(), "tor dir")
	if err := os.MkdirAll(torDirectory, 0700); err != nil {
		t.Fatal(err)
	}
	controlPort, socksPort, err := reserveLoopbackPorts()
	if err != nil {
		t.Fatal(err)
	}
	if controlPort == socksPort {
		t.Fatal("control and SOCKS ports must differ")
	}
	if err := writeIsolatedTorrc(torDirectory, controlPort, socksPort, "secret", "127.0.0.1:9050"); err != nil {
		t.Fatal(err)
	}
	contents, err := os.ReadFile(filepath.Join(torDirectory, "torrc"))
	if err != nil {
		t.Fatal(err)
	}
	torrc := string(contents)
	for _, want := range []string{
		"SocksPort " + strconv.Itoa(socksPort),
		"ControlPort " + strconv.Itoa(controlPort),
		"DataDirectory " + strconv.Quote(torDirectory),
		"Socks5Proxy 127.0.0.1:9050",
	} {
		if !strings.Contains(torrc, want) {
			t.Fatalf("torrc is missing %q:\n%s", want, torrc)
		}
	}
	if strings.Contains(torrc, "SocksPort 9050") || strings.Contains(torrc, "ControlPort 9051") {
		t.Fatalf("torrc uses default system Tor ports:\n%s", torrc)
	}
}

func TestIsolatedTorrcWritesPidFile(t *testing.T) {
	torDirectory := t.TempDir()
	if err := writeIsolatedTorrc(torDirectory, 10001, 10002, "secret", ""); err != nil {
		t.Fatal(err)
	}
	contents, err := os.ReadFile(filepath.Join(torDirectory, "torrc"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(contents), "PidFile "+strconv.Quote(filepath.Join(torDirectory, torPIDFile))) {
		t.Fatalf("torrc has no PidFile:\n%s", contents)
	}
}
