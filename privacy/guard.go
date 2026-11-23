package privacy

// The access guard holds the duress (decoy) password verifier and the decoy
// profile settings. It exists in every data directory, configured or not:
// when no duress password is set, every field is random. Without the duress
// password a configured guard is indistinguishable from an unconfigured one,
// so its presence on disk reveals nothing.
//
// Layout (JSON): a random salt, a PBKDF2-SHA256 verifier and an AES-256-GCM
// sealed block of fixed size. PBKDF2 yields 64 bytes: the first 32 are the
// verifier, the last 32 the key of the sealed decoy settings.

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"unicode/utf8"
)

const (
	accessGuardFile       = "access.guard"
	accessGuardVersion    = 1
	accessGuardSaltSize   = 16
	accessGuardHashSize   = 32
	accessGuardPlainSize  = 512
	accessGuardNonceSize  = 12
	accessGuardSealedSize = accessGuardNonceSize + accessGuardPlainSize + 16
	accessGuardAAD        = "moire-access-guard-v1"

	// MaxDecoyContacts bounds the harmless contacts of a decoy profile.
	MaxDecoyContacts = 2
	// MaxDecoyNameLength bounds decoy names (bytes).
	MaxDecoyNameLength = 48
)

// DecoySettings describes the decoy profile opened by the duress password.
type DecoySettings struct {
	ProfileName string   `json:"n"`
	Contacts    []string `json:"c"`
}

// DefaultDecoySettings is used when the user configures no decoy details.
func DefaultDecoySettings() DecoySettings {
	return DecoySettings{ProfileName: "Personal", Contacts: []string{"Mom", "Alex"}}
}

// Normalize trims the settings, fills defaults and enforces limits.
func (settings DecoySettings) Normalize() (DecoySettings, error) {
	defaults := DefaultDecoySettings()
	name := strings.TrimSpace(settings.ProfileName)
	if name == "" {
		name = defaults.ProfileName
	}
	if len(name) > MaxDecoyNameLength || !utf8.ValidString(name) {
		return DecoySettings{}, fmt.Errorf("decoy profile name must be at most %d bytes", MaxDecoyNameLength)
	}
	contacts := make([]string, 0, MaxDecoyContacts)
	for _, contact := range settings.Contacts {
		contact = strings.TrimSpace(contact)
		if contact == "" {
			continue
		}
		if len(contact) > MaxDecoyNameLength || !utf8.ValidString(contact) {
			return DecoySettings{}, fmt.Errorf("decoy contact names must be at most %d bytes", MaxDecoyNameLength)
		}
		contacts = append(contacts, contact)
	}
	if len(contacts) > MaxDecoyContacts {
		return DecoySettings{}, fmt.Errorf("a decoy profile has at most %d contacts", MaxDecoyContacts)
	}
	if len(contacts) == 0 {
		contacts = defaults.Contacts
	}
	return DecoySettings{ProfileName: name, Contacts: contacts}, nil
}

type accessGuardRecord struct {
	Version    int    `json:"version"`
	Iterations int    `json:"iterations"`
	Salt       string `json:"salt"`
	Verifier   string `json:"verifier"`
	Sealed     string `json:"sealed"`
}

// EnsureAccessGuard creates a random (unconfigured) guard if none exists.
func EnsureAccessGuard(dataDirectory string) error {
	if err := validateDataDirectory(dataDirectory); err != nil {
		return err
	}
	_, err := os.Lstat(filepath.Join(dataDirectory, accessGuardFile))
	if err == nil {
		return nil
	}
	if !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("inspect access guard: %w", err)
	}
	return ResetAccessGuard(dataDirectory)
}

// ResetAccessGuard replaces the guard with random content (no duress
// password configured).
func ResetAccessGuard(dataDirectory string) error {
	if err := validateDataDirectory(dataDirectory); err != nil {
		return err
	}
	var salt [accessGuardSaltSize]byte
	var verifier [accessGuardHashSize]byte
	var sealed [accessGuardSealedSize]byte
	for _, buffer := range [][]byte{salt[:], verifier[:], sealed[:]} {
		if _, err := rand.Read(buffer); err != nil {
			return fmt.Errorf("generate access guard: %w", err)
		}
	}
	return writeAccessGuard(dataDirectory, accessGuardRecord{
		Version:    accessGuardVersion,
		Iterations: panicPasswordIterations,
		Salt:       base64.StdEncoding.EncodeToString(salt[:]),
		Verifier:   base64.StdEncoding.EncodeToString(verifier[:]),
		Sealed:     base64.StdEncoding.EncodeToString(sealed[:]),
	})
}

// SetDuressPassword configures the duress password and the decoy settings.
func SetDuressPassword(dataDirectory, password string, settings DecoySettings) error {
	if len(password) < 12 {
		return fmt.Errorf("duress password must contain at least 12 bytes")
	}
	if err := validateDataDirectory(dataDirectory); err != nil {
		return err
	}
	settings, err := settings.Normalize()
	if err != nil {
		return err
	}
	plain := make([]byte, accessGuardPlainSize)
	defer clear(plain)
	encoded, err := json.Marshal(settings)
	if err != nil {
		return fmt.Errorf("encode decoy settings: %w", err)
	}
	defer clear(encoded)
	if len(encoded)+2 > len(plain) {
		return fmt.Errorf("decoy settings are too long")
	}
	binary.BigEndian.PutUint16(plain[:2], uint16(len(encoded)))
	copy(plain[2:], encoded)
	if _, err := rand.Read(plain[2+len(encoded):]); err != nil {
		return fmt.Errorf("generate decoy padding: %w", err)
	}

	var salt [accessGuardSaltSize]byte
	if _, err := rand.Read(salt[:]); err != nil {
		return fmt.Errorf("generate duress salt: %w", err)
	}
	derived, err := pbkdf2.Key(sha256.New, password, salt[:], panicPasswordIterations, 2*accessGuardHashSize)
	if err != nil {
		return fmt.Errorf("derive duress verifier: %w", err)
	}
	defer clear(derived)
	aead, err := guardAEAD(derived[accessGuardHashSize:])
	if err != nil {
		return err
	}
	sealed := make([]byte, accessGuardNonceSize, accessGuardSealedSize)
	if _, err := rand.Read(sealed); err != nil {
		return fmt.Errorf("generate duress nonce: %w", err)
	}
	sealed = aead.Seal(sealed, sealed[:accessGuardNonceSize], plain, []byte(accessGuardAAD))
	return writeAccessGuard(dataDirectory, accessGuardRecord{
		Version:    accessGuardVersion,
		Iterations: panicPasswordIterations,
		Salt:       base64.StdEncoding.EncodeToString(salt[:]),
		Verifier:   base64.StdEncoding.EncodeToString(derived[:accessGuardHashSize]),
		Sealed:     base64.StdEncoding.EncodeToString(sealed),
	})
}

// MatchDuressPassword checks password against the guard. It always performs
// the full key derivation, whether or not a duress password is configured,
// so unlocking takes the same time either way. On a match it returns the
// decoy settings.
func MatchDuressPassword(dataDirectory, password string) (DecoySettings, bool, error) {
	if err := validateDataDirectory(dataDirectory); err != nil {
		return DecoySettings{}, false, err
	}
	record, err := readAccessGuard(dataDirectory)
	if errors.Is(err, os.ErrNotExist) {
		return DecoySettings{}, false, nil
	}
	if err != nil {
		return DecoySettings{}, false, err
	}
	salt, err := base64.StdEncoding.DecodeString(record.Salt)
	if err != nil || len(salt) != accessGuardSaltSize {
		return DecoySettings{}, false, fmt.Errorf("invalid access guard")
	}
	verifier, err := base64.StdEncoding.DecodeString(record.Verifier)
	if err != nil || len(verifier) != accessGuardHashSize {
		return DecoySettings{}, false, fmt.Errorf("invalid access guard")
	}
	sealed, err := base64.StdEncoding.DecodeString(record.Sealed)
	if err != nil || len(sealed) != accessGuardSealedSize {
		return DecoySettings{}, false, fmt.Errorf("invalid access guard")
	}
	derived, err := pbkdf2.Key(sha256.New, password, salt, record.Iterations, 2*accessGuardHashSize)
	if err != nil {
		return DecoySettings{}, false, fmt.Errorf("derive duress check: %w", err)
	}
	defer clear(derived)
	if password == "" || subtle.ConstantTimeCompare(derived[:accessGuardHashSize], verifier) != 1 {
		return DecoySettings{}, false, nil
	}
	aead, err := guardAEAD(derived[accessGuardHashSize:])
	if err != nil {
		return DecoySettings{}, false, err
	}
	plain, err := aead.Open(nil, sealed[:accessGuardNonceSize], sealed[accessGuardNonceSize:], []byte(accessGuardAAD))
	if err != nil {
		return DecoySettings{}, false, fmt.Errorf("open decoy settings: %w", err)
	}
	defer clear(plain)
	length := int(binary.BigEndian.Uint16(plain[:2]))
	if length > len(plain)-2 {
		return DecoySettings{}, false, fmt.Errorf("invalid decoy settings")
	}
	var settings DecoySettings
	if err := json.Unmarshal(plain[2:2+length], &settings); err != nil {
		return DecoySettings{}, false, fmt.Errorf("decode decoy settings: %w", err)
	}
	settings, err = settings.Normalize()
	if err != nil {
		return DecoySettings{}, false, err
	}
	return settings, true, nil
}

func guardAEAD(key []byte) (cipher.AEAD, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("initialize access guard cipher: %w", err)
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("initialize access guard cipher: %w", err)
	}
	return aead, nil
}

func readAccessGuard(dataDirectory string) (accessGuardRecord, error) {
	encoded, err := os.ReadFile(filepath.Join(dataDirectory, accessGuardFile))
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return accessGuardRecord{}, err
		}
		return accessGuardRecord{}, fmt.Errorf("read access guard: %w", err)
	}
	var record accessGuardRecord
	decoder := json.NewDecoder(bytes.NewReader(encoded))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&record); err != nil {
		return accessGuardRecord{}, fmt.Errorf("decode access guard: %w", err)
	}
	var trailing any
	if err := decoder.Decode(&trailing); err != io.EOF {
		return accessGuardRecord{}, fmt.Errorf("decode access guard: trailing data")
	}
	if record.Version != accessGuardVersion || record.Iterations != panicPasswordIterations {
		return accessGuardRecord{}, fmt.Errorf("unsupported access guard")
	}
	return record, nil
}

func writeAccessGuard(dataDirectory string, record accessGuardRecord) error {
	encoded, err := json.Marshal(record)
	if err != nil {
		return fmt.Errorf("encode access guard: %w", err)
	}
	return writePrivateFileAtomic(dataDirectory, accessGuardFile, encoded)
}

// writePrivateFileAtomic writes name inside directory with mode 0600 through a
// synced temporary file and a rename.
func writePrivateFileAtomic(directory, name string, data []byte) error {
	file, err := os.CreateTemp(directory, "."+name+"-*")
	if err != nil {
		return fmt.Errorf("create %s: %w", name, err)
	}
	tempPath := file.Name()
	defer os.Remove(tempPath)
	if err := file.Chmod(0600); err != nil {
		_ = file.Close()
		return fmt.Errorf("secure %s: %w", name, err)
	}
	if _, err := file.Write(data); err != nil {
		_ = file.Close()
		return fmt.Errorf("write %s: %w", name, err)
	}
	if err := file.Sync(); err != nil {
		_ = file.Close()
		return fmt.Errorf("sync %s: %w", name, err)
	}
	if err := file.Close(); err != nil {
		return fmt.Errorf("close %s: %w", name, err)
	}
	if err := os.Rename(tempPath, filepath.Join(directory, name)); err != nil {
		return fmt.Errorf("install %s: %w", name, err)
	}
	return nil
}

// duressPreserved are the data-directory entries kept by a duress wipe: the
// ownership marker, the instance lock held by the running bridge, Tor's own
// state (no MOIRÉ secrets: onion keys never touch it) and the UI settings.
// Everything else (profiles, keys, history, verifiers) is destroyed.
var duressPreserved = map[string]bool{
	dataDirectoryMarker:    true,
	".moire-instance.lock": true,
	"tor":                  true,
	"tor-socks5-proxy":     true,
	"cover-traffic":        true,
}

// EraseForDuress overwrites and deletes every profile, key, history and
// verifier in the data directory, keeping only the entries a fresh MOIRÉ
// installation would also have (marker, lock, Tor state, UI settings).
func EraseForDuress(dataDirectory string) error {
	if err := validateDataDirectory(dataDirectory); err != nil {
		return err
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
	entries, err := os.ReadDir(absolute)
	if err != nil {
		return fmt.Errorf("read data directory: %w", err)
	}
	var firstErr error
	for _, entry := range entries {
		if duressPreserved[entry.Name()] {
			continue
		}
		path := filepath.Join(absolute, entry.Name())
		if err := eraseEntry(path); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
}

func eraseEntry(path string) error {
	info, err := os.Lstat(path)
	if err != nil {
		return fmt.Errorf("inspect %q: %w", path, err)
	}
	switch {
	case info.Mode()&os.ModeSymlink != 0:
	case info.IsDir():
		if err := eraseDirectoryContents(path); err != nil {
			return err
		}
	case info.Mode().IsRegular():
		if err := overwriteFile(path, info.Size()); err != nil {
			return err
		}
	}
	if err := os.Remove(path); err != nil {
		return fmt.Errorf("remove %q: %w", path, err)
	}
	return nil
}
