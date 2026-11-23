package privacy

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// DefaultDataDirectoryName is the data directory created beside the bridge
// executable when MOIRE_DATA_DIR is not set. It must not be "data": the
// Flutter Linux bundle already ships its engine assets (flutter_assets,
// icudtl.dat) in <bundle>/data, and Nuke Mode erases the whole data directory.
const DefaultDataDirectoryName = "moire-data"

// legacyDataDirectoryName is where MOIRÉ 2.x stored data (shared with the
// Flutter assets). MigrateLegacyDataDirectory moves MOIRÉ's entries out of it.
const legacyDataDirectoryName = "data"

// dataDirectoryMarker identifies a directory created and owned by MOIRÉ.
// Destructive operations (Nuke Mode) refuse any directory without it.
const dataDirectoryMarker = ".moire-data"

const dataDirectoryMarkerContent = "MOIRE data directory v1\n"

// moireEntries are the only names MOIRÉ, Cwtch and Tor create in a data
// directory. A directory containing anything else is not adopted.
var moireEntries = map[string]bool{
	"profiles":             true,
	"databases":            true,
	"tor":                  true,
	"SALT":                 true,
	"ui.globals":           true,
	"panic-password.json":  true,
	accessGuardFile:        true,
	"tor-socks5-proxy":     true,
	"cover-traffic":        true,
	".moire-instance.lock": true,
	dataDirectoryMarker:    true,
}

type Paths struct {
	Root      string
	Profiles  string
	Databases string
	Tor       string
}

func PathsBesideExecutable(executablePath string) (Paths, error) {
	if executablePath == "" {
		return Paths{}, fmt.Errorf("executable path is required")
	}

	absolutePath, err := filepath.Abs(executablePath)
	if err != nil {
		return Paths{}, fmt.Errorf("resolve executable path: %w", err)
	}
	executableDirectory := filepath.Dir(absolutePath)
	root := filepath.Join(executableDirectory, DefaultDataDirectoryName)
	if dataDirectory := os.Getenv("MOIRE_DATA_DIR"); dataDirectory != "" {
		if !filepath.IsAbs(dataDirectory) {
			dataDirectory = filepath.Join(executableDirectory, dataDirectory)
		}
		root, err = filepath.Abs(dataDirectory)
		if err != nil {
			return Paths{}, fmt.Errorf("resolve MOIRE_DATA_DIR: %w", err)
		}
	}

	return Paths{
		Root:      root,
		Profiles:  filepath.Join(root, "profiles"),
		Databases: filepath.Join(root, "databases"),
		Tor:       filepath.Join(root, "tor"),
	}, nil
}

func EnsurePortablePaths(executablePath string) (Paths, error) {
	paths, err := PathsBesideExecutable(executablePath)
	if err != nil {
		return Paths{}, err
	}
	if err := PrepareDataDirectory(paths.Root); err != nil {
		return Paths{}, err
	}
	for _, directory := range []string{paths.Profiles, paths.Databases, paths.Tor} {
		if err := os.MkdirAll(directory, 0700); err != nil {
			return Paths{}, fmt.Errorf("create portable data directory %q: %w", directory, err)
		}
	}
	return paths, nil
}

// PrepareDataDirectory creates root if needed and marks it as a MOIRÉ data
// directory. An existing directory is adopted only if it is empty or holds
// nothing but MOIRÉ/Cwtch/Tor entries, so pointing MOIRE_DATA_DIR at, say, a
// documents folder can never make Nuke Mode erase it.
func PrepareDataDirectory(root string) error {
	if err := validateDataDirectoryLocation(root); err != nil {
		return err
	}
	if err := os.MkdirAll(root, 0700); err != nil {
		return fmt.Errorf("create MOIRÉ data directory: %w", err)
	}
	info, err := os.Lstat(root)
	if err != nil {
		return fmt.Errorf("inspect MOIRÉ data directory: %w", err)
	}
	if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("MOIRÉ data directory %q is not a plain directory", root)
	}
	if hasDataDirectoryMarker(root) {
		return nil
	}
	entries, err := os.ReadDir(root)
	if err != nil {
		return fmt.Errorf("read MOIRÉ data directory: %w", err)
	}
	for _, entry := range entries {
		if !isMoireEntry(entry.Name()) {
			return fmt.Errorf("refusing to use %q as the MOIRÉ data directory: it contains %q, which MOIRÉ did not create; set MOIRE_DATA_DIR to an empty, dedicated directory", root, entry.Name())
		}
	}
	marker := filepath.Join(root, dataDirectoryMarker)
	if err := os.WriteFile(marker, []byte(dataDirectoryMarkerContent), 0600); err != nil {
		return fmt.Errorf("mark MOIRÉ data directory: %w", err)
	}
	return nil
}

// MigrateLegacyDataDirectory moves MOIRÉ 2.x data out of <executable dir>/data
// (shared with the Flutter engine assets) into the dedicated default
// directory. It only runs when MOIRE_DATA_DIR is unset and the new directory
// holds no profiles yet; Flutter's own files are left untouched.
func MigrateLegacyDataDirectory(executablePath string) error {
	if os.Getenv("MOIRE_DATA_DIR") != "" || executablePath == "" {
		return nil
	}
	absolutePath, err := filepath.Abs(executablePath)
	if err != nil {
		return fmt.Errorf("resolve executable path: %w", err)
	}
	executableDirectory := filepath.Dir(absolutePath)
	legacy := filepath.Join(executableDirectory, legacyDataDirectoryName)
	target := filepath.Join(executableDirectory, DefaultDataDirectoryName)
	if _, err := os.Stat(filepath.Join(legacy, "profiles")); err != nil {
		return nil // nothing to migrate
	}
	if _, err := os.Stat(filepath.Join(target, "profiles")); err == nil {
		return nil // already migrated
	}
	if err := os.MkdirAll(target, 0700); err != nil {
		return fmt.Errorf("create MOIRÉ data directory: %w", err)
	}
	for name := range moireEntries {
		if name == dataDirectoryMarker {
			continue
		}
		from := filepath.Join(legacy, name)
		if _, err := os.Lstat(from); err != nil {
			continue
		}
		if name == ".moire-instance.lock" {
			_ = os.Remove(from)
			continue
		}
		to := filepath.Join(target, name)
		if _, err := os.Lstat(to); err == nil {
			return fmt.Errorf("cannot migrate %q: %q already exists", from, to)
		}
		if err := os.Rename(from, to); err != nil {
			return fmt.Errorf("migrate %q to %q: %w", from, to, err)
		}
	}
	return PrepareDataDirectory(target)
}

func hasDataDirectoryMarker(root string) bool {
	info, err := os.Lstat(filepath.Join(root, dataDirectoryMarker))
	return err == nil && info.Mode().IsRegular()
}

func isMoireEntry(name string) bool {
	return moireEntries[name] || strings.HasPrefix(name, ".panic-password-")
}

// validateDataDirectoryLocation rejects locations that must never be used
// as (and therefore never be erased as) a MOIRÉ data directory.
func validateDataDirectoryLocation(dataDirectory string) error {
	if dataDirectory == "" {
		return fmt.Errorf("data directory is required")
	}
	absolute, err := filepath.Abs(dataDirectory)
	if err != nil {
		return fmt.Errorf("resolve data directory: %w", err)
	}
	if absolute == filepath.VolumeName(absolute)+string(filepath.Separator) {
		return fmt.Errorf("refusing to use the filesystem root as the data directory")
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return fmt.Errorf("resolve user home directory: %w", err)
	}
	home, err = filepath.Abs(home)
	if err != nil {
		return fmt.Errorf("resolve user home directory: %w", err)
	}
	relative, err := filepath.Rel(absolute, home)
	if err == nil && (relative == "." || (relative != ".." && !strings.HasPrefix(relative, ".."+string(filepath.Separator)))) {
		return fmt.Errorf("refusing to use the user home directory or one of its parents as the data directory")
	}
	return nil
}

var errNotDataDirectory = errors.New("refusing destructive operation outside a MOIRÉ data directory")
