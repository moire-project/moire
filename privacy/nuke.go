package privacy

import (
	"bytes"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
)

const (
	panicPasswordFile       = "panic-password.json"
	panicPasswordIterations = 600_000
	panicPasswordSaltSize   = 16
	panicPasswordHashSize   = 32
)

type panicPasswordRecord struct {
	Version    int    `json:"version"`
	Iterations int    `json:"iterations"`
	Salt       string `json:"salt"`
	Hash       string `json:"hash"`
}

func SetPanicPassword(dataDirectory, password string) error {
	if len(password) < 12 {
		return fmt.Errorf("panic password must contain at least 12 bytes")
	}
	if err := validateDataDirectory(dataDirectory); err != nil {
		return err
	}
	var salt [panicPasswordSaltSize]byte
	if _, err := rand.Read(salt[:]); err != nil {
		return fmt.Errorf("generate panic-password salt: %w", err)
	}
	hash, err := pbkdf2.Key(sha256.New, password, salt[:], panicPasswordIterations, panicPasswordHashSize)
	if err != nil {
		return fmt.Errorf("derive panic-password verifier: %w", err)
	}
	defer clear(hash)
	record := panicPasswordRecord{
		Version:    1,
		Iterations: panicPasswordIterations,
		Salt:       base64.StdEncoding.EncodeToString(salt[:]),
		Hash:       base64.StdEncoding.EncodeToString(hash),
	}
	encoded, err := json.Marshal(record)
	if err != nil {
		return fmt.Errorf("encode panic-password verifier: %w", err)
	}
	file, err := os.CreateTemp(dataDirectory, ".panic-password-*")
	if err != nil {
		return fmt.Errorf("create panic-password verifier: %w", err)
	}
	tempPath := file.Name()
	defer os.Remove(tempPath)
	if err := file.Chmod(0600); err != nil {
		_ = file.Close()
		return fmt.Errorf("secure panic-password verifier: %w", err)
	}
	if _, err := file.Write(encoded); err != nil {
		_ = file.Close()
		return fmt.Errorf("write panic-password verifier: %w", err)
	}
	if err := file.Sync(); err != nil {
		_ = file.Close()
		return fmt.Errorf("sync panic-password verifier: %w", err)
	}
	if err := file.Close(); err != nil {
		return fmt.Errorf("close panic-password verifier: %w", err)
	}
	if err := os.Rename(tempPath, filepath.Join(dataDirectory, panicPasswordFile)); err != nil {
		return fmt.Errorf("install panic-password verifier: %w", err)
	}
	return nil
}

func MatchesPanicPassword(dataDirectory, password string) (bool, error) {
	if password == "" {
		return false, nil
	}
	if err := validateDataDirectory(dataDirectory); err != nil {
		return false, err
	}
	encoded, err := os.ReadFile(filepath.Join(dataDirectory, panicPasswordFile))
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("read panic-password verifier: %w", err)
	}
	var record panicPasswordRecord
	decoder := json.NewDecoder(bytes.NewReader(encoded))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&record); err != nil {
		return false, fmt.Errorf("decode panic-password verifier: %w", err)
	}
	var trailing any
	if err := decoder.Decode(&trailing); err != io.EOF {
		return false, fmt.Errorf("decode panic-password verifier: trailing data")
	}
	if record.Version != 1 || record.Iterations != panicPasswordIterations {
		return false, fmt.Errorf("unsupported panic-password verifier")
	}
	salt, err := base64.StdEncoding.DecodeString(record.Salt)
	if err != nil || len(salt) != panicPasswordSaltSize {
		return false, fmt.Errorf("invalid panic-password salt")
	}
	expected, err := base64.StdEncoding.DecodeString(record.Hash)
	if err != nil || len(expected) != panicPasswordHashSize {
		return false, fmt.Errorf("invalid panic-password verifier")
	}
	actual, err := pbkdf2.Key(sha256.New, password, salt, record.Iterations, panicPasswordHashSize)
	if err != nil {
		return false, fmt.Errorf("derive panic-password check: %w", err)
	}
	defer clear(actual)
	return subtle.ConstantTimeCompare(actual, expected) == 1, nil
}

func NukeDataDirectory(dataDirectory string) error {
	if err := validateDataDirectory(dataDirectory); err != nil {
		return err
	}
	info, err := os.Lstat(dataDirectory)
	if err != nil {
		return fmt.Errorf("inspect data directory: %w", err)
	}
	if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("refusing to nuke a non-directory data path")
	}
	absolute, err := filepath.Abs(dataDirectory)
	if err != nil {
		return fmt.Errorf("resolve data directory: %w", err)
	}
	resolved, err := filepath.EvalSymlinks(absolute)
	if err != nil {
		return fmt.Errorf("resolve data directory symlinks: %w", err)
	}
	if filepath.Clean(resolved) != filepath.Clean(absolute) {
		return fmt.Errorf("refusing destructive operation through a symbolic-link path")
	}
	if err := eraseDirectoryContents(absolute); err != nil {
		return fmt.Errorf("erase data directory contents: %w", err)
	}
	return nil
}

func validateDataDirectory(dataDirectory string) error {
	if dataDirectory == "" {
		return fmt.Errorf("data directory is required")
	}
	absolute, err := filepath.Abs(dataDirectory)
	if err != nil {
		return fmt.Errorf("resolve data directory: %w", err)
	}
	base := filepath.Base(absolute)
	if base != "data" && !(len(base) > len("data-") && strings.HasPrefix(base, "data-")) {
		return fmt.Errorf("refusing destructive operation outside a dedicated data directory")
	}
	if absolute == string(filepath.Separator) {
		return fmt.Errorf("refusing destructive operation on the filesystem root")
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return fmt.Errorf("resolve user home directory: %w", err)
	}
	home, err = filepath.Abs(home)
	if err != nil {
		return fmt.Errorf("resolve user home directory: %w", err)
	}
	if absolute == home {
		return fmt.Errorf("refusing destructive operation on the user home directory")
	}
	if relative, err := filepath.Rel(absolute, home); err == nil {
		if relative == "." {
			return fmt.Errorf("refusing destructive operation on the user home directory")
		}
		if relative != ".." && !strings.HasPrefix(relative, ".."+string(filepath.Separator)) {
			return fmt.Errorf("refusing destructive operation on a parent of the user home directory")
		}
	}
	return nil
}

func eraseDirectoryContents(directory string) error {
	entries, err := os.ReadDir(directory)
	if err != nil {
		return fmt.Errorf("read directory %q: %w", directory, err)
	}
	for _, entry := range entries {
		path := filepath.Join(directory, entry.Name())
		info, err := os.Lstat(path)
		if err != nil {
			return fmt.Errorf("inspect %q: %w", path, err)
		}
		if info.Mode()&os.ModeSymlink != 0 {
			if err := os.Remove(path); err != nil {
				return fmt.Errorf("remove symbolic link %q: %w", path, err)
			}
			continue
		}
		if info.IsDir() {
			if err := eraseDirectoryContents(path); err != nil {
				return err
			}
			if err := os.Remove(path); err != nil {
				return fmt.Errorf("remove directory %q: %w", path, err)
			}
			continue
		}
		if info.Mode().IsRegular() {
			if err := overwriteFile(path, info.Size()); err != nil {
				return err
			}
		}
		if err := os.Remove(path); err != nil {
			return fmt.Errorf("remove data file %q: %w", path, err)
		}
	}
	return nil
}

func overwriteFile(path string, size int64) (returnErr error) {
	file, err := os.OpenFile(path, os.O_WRONLY, 0)
	if err != nil {
		return fmt.Errorf("open data file %q for overwrite: %w", path, err)
	}
	defer func() {
		if err := file.Close(); err != nil && returnErr == nil {
			returnErr = fmt.Errorf("close overwritten data file %q: %w", path, err)
		}
	}()
	info, err := file.Stat()
	if err != nil {
		return fmt.Errorf("inspect open data file %q: %w", path, err)
	}
	if !info.Mode().IsRegular() {
		return fmt.Errorf("refusing to overwrite non-regular file %q", path)
	}
	buffer := make([]byte, 32*1024)
	defer clear(buffer)
	for offset := int64(0); offset < size; {
		count := int64(len(buffer))
		if count > size-offset {
			count = size - offset
		}
		chunk := buffer[:count]
		if _, err := rand.Read(chunk); err != nil {
			return fmt.Errorf("generate overwrite bytes for %q: %w", path, err)
		}
		written, err := file.WriteAt(chunk, offset)
		if err != nil {
			return fmt.Errorf("overwrite data file %q: %w", path, err)
		}
		if int64(written) != count {
			return fmt.Errorf("overwrite data file %q: short write", path)
		}
		offset += count
	}
	if err := file.Sync(); err != nil {
		return fmt.Errorf("sync overwritten data file %q: %w", path, err)
	}
	if err := file.Truncate(0); err != nil {
		return fmt.Errorf("truncate overwritten data file %q: %w", path, err)
	}
	return nil
}

// EraseProfileDirectory overwrites and removes one Cwtch profile directory,
// <dataDirectory>/profiles/<name>. It is used to burn a single per-contact
// sub-profile without touching any other profile. The name must be a single
// path element and the directory must not be (or sit behind) a symbolic link.
func EraseProfileDirectory(dataDirectory, name string) error {
	if dataDirectory == "" || name == "" || name == "." || name == ".." ||
		filepath.Base(name) != name || strings.ContainsAny(name, `/\`) {
		return fmt.Errorf("refusing to erase invalid profile directory %q", name)
	}
	profiles, err := filepath.Abs(filepath.Join(dataDirectory, "profiles"))
	if err != nil {
		return fmt.Errorf("resolve profiles directory: %w", err)
	}
	resolvedProfiles, err := filepath.EvalSymlinks(profiles)
	if err != nil {
		return fmt.Errorf("resolve profiles directory: %w", err)
	}
	if filepath.Clean(resolvedProfiles) != filepath.Clean(profiles) {
		return fmt.Errorf("refusing destructive operation through a symbolic-link path")
	}
	target := filepath.Join(profiles, name)
	info, err := os.Lstat(target)
	if err != nil {
		return fmt.Errorf("inspect profile directory: %w", err)
	}
	if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("refusing to erase a non-directory profile path")
	}
	if err := eraseDirectoryContents(target); err != nil {
		return fmt.Errorf("erase profile directory: %w", err)
	}
	if err := os.Remove(target); err != nil {
		return fmt.Errorf("remove profile directory: %w", err)
	}
	return nil
}
