package cwtch

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
)

const instanceLockName = ".moire-instance.lock"

// errDataDirectoryInUse reports that another MOIRÉ bridge already owns the
// data directory. Two bridges sharing one directory would share one Tor
// DataDirectory and SQLCipher store, which surfaces as Tor refusing to start or
// as "connection reset by peer" on the loser's control/SOCKS connections.
var errDataDirectoryInUse = errors.New("MOIRÉ data directory is already in use by another instance")

// instanceLock is an advisory, process-lifetime lock on a MOIRÉ data
// directory. The OS releases it automatically if the process dies, so a
// crashed instance never leaves a stale lock behind.
type instanceLock struct {
	file *os.File
}

func acquireInstanceLock(root string) (*instanceLock, error) {
	if err := os.MkdirAll(root, 0700); err != nil {
		return nil, fmt.Errorf("create MOIRÉ data directory: %w", err)
	}
	path := filepath.Join(root, instanceLockName)
	file, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE, 0600)
	if err != nil {
		return nil, fmt.Errorf("open MOIRÉ instance lock: %w", err)
	}
	if err := lockFile(file); err != nil {
		_ = file.Close()
		if errors.Is(err, errDataDirectoryInUse) {
			return nil, fmt.Errorf("%w (%s); set MOIRE_DATA_DIR to a separate directory for each instance", errDataDirectoryInUse, root)
		}
		return nil, fmt.Errorf("lock MOIRÉ data directory: %w", err)
	}
	return &instanceLock{file: file}, nil
}

func (lock *instanceLock) Release() {
	if lock == nil || lock.file == nil {
		return
	}
	_ = unlockFile(lock.file)
	_ = lock.file.Close()
	lock.file = nil
}
