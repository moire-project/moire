package cwtch

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"cwtch.im/cwtch/model/attr"
	"cwtch.im/cwtch/peer"
	"moire/internal/moireproto"
)

const (
	// sessionFileName holds a sub-profile's Key Mesh state, encrypted, inside
	// that sub-profile's own directory (so Burn Identity and Nuke Mode erase
	// it with everything else).
	sessionFileName = "moire-mesh.session"
	// sessionKeyAttribute (SQLCipher-encrypted profile attribute) holds the
	// random AES-256 key of the session file. It is written once.
	sessionKeyAttribute = "moire_mesh_session_key_v1"
	sessionFileMagic    = "MMS1"
	sessionKeySize      = 32
	sessionSaveAttempts = 3
)

// sessionStore persists the Key Mesh state of one sub-profile.
//
// The state changes on every message, chaff packet and control packet. It
// used to be written as a Cwtch profile attribute, but Cwtch discards storage
// errors on that path (SetScopedZonedAttribute only logs them), so a failed
// write under concurrent load surfaced as an opaque "persist Key Mesh session"
// and the cause was lost; every write also published the whole state,
// including key material, as an event on Cwtch's event bus. Instead the state
// is encrypted with AES-256-GCM and replaced atomically in its own file, with
// real errors and a short retry. Callers serialize access (core.meshMu).
type sessionStore struct {
	profile   peer.CwtchPeer
	onion     string
	directory string // sub-profile directory; "" falls back to the attribute
}

func (store sessionStore) path() string {
	return filepath.Join(store.directory, sessionFileName)
}

// load returns the stored session, or ErrSessionNotReady if none exists.
// A session still stored in the legacy profile attribute is migrated.
func (store sessionStore) load() (*moireproto.Session, error) {
	if store.directory != "" {
		sealed, err := os.ReadFile(store.path())
		switch {
		case err == nil:
			return store.open(sealed)
		case !errors.Is(err, os.ErrNotExist):
			return nil, fmt.Errorf("read Key Mesh session: %w", err)
		}
	}
	encoded, ok := store.profile.GetScopedZonedAttribute(attr.LocalScope, attr.ProfileZone, sessionAttribute)
	if !ok || encoded == "" {
		return nil, moireproto.ErrSessionNotReady
	}
	raw, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil {
		return nil, fmt.Errorf("decode Key Mesh session: %w", err)
	}
	session, err := moireproto.UnmarshalSession(raw)
	clear(raw)
	if err != nil {
		return nil, err
	}
	if store.directory != "" {
		if err := store.save(session); err != nil {
			return nil, fmt.Errorf("migrate Key Mesh session: %w", err)
		}
		store.profile.SetScopedZonedAttribute(attr.LocalScope, attr.ProfileZone, sessionAttribute, "")
	}
	return session, nil
}

// save persists session. On failure the returned error names the cause.
func (store sessionStore) save(session *moireproto.Session) error {
	raw, err := session.Marshal()
	if err != nil {
		return err
	}
	defer clear(raw)
	if store.directory == "" {
		return store.saveAttribute(raw)
	}
	sealed, err := store.seal(raw)
	if err != nil {
		return err
	}
	for attempt := 1; ; attempt++ {
		err = writeFileAtomic(store.directory, sessionFileName, sealed)
		if err == nil || attempt == sessionSaveAttempts {
			break
		}
		time.Sleep(time.Duration(attempt) * 25 * time.Millisecond)
	}
	if err != nil {
		return fmt.Errorf("persist Key Mesh session: %w", err)
	}
	return nil
}

func (store sessionStore) saveAttribute(raw []byte) error {
	encoded := base64.StdEncoding.EncodeToString(raw)
	store.profile.SetScopedZonedAttribute(attr.LocalScope, attr.ProfileZone, sessionAttribute, encoded)
	if stored, ok := store.profile.GetScopedZonedAttribute(attr.LocalScope, attr.ProfileZone, sessionAttribute); !ok || stored != encoded {
		return fmt.Errorf("persist Key Mesh session: Cwtch storage rejected the write (see the bridge log)")
	}
	return nil
}

// key returns the session-file key, creating and storing it on first use.
func (store sessionStore) key() ([]byte, error) {
	if encoded, ok := store.profile.GetScopedZonedAttribute(attr.LocalScope, attr.ProfileZone, sessionKeyAttribute); ok && encoded != "" {
		key, err := base64.StdEncoding.DecodeString(encoded)
		if err != nil || len(key) != sessionKeySize {
			return nil, fmt.Errorf("Key Mesh session key is corrupt")
		}
		return key, nil
	}
	key := make([]byte, sessionKeySize)
	if _, err := rand.Read(key); err != nil {
		return nil, fmt.Errorf("generate Key Mesh session key: %w", err)
	}
	encoded := base64.StdEncoding.EncodeToString(key)
	for attempt := 1; attempt <= sessionSaveAttempts; attempt++ {
		store.profile.SetScopedZonedAttribute(attr.LocalScope, attr.ProfileZone, sessionKeyAttribute, encoded)
		if stored, ok := store.profile.GetScopedZonedAttribute(attr.LocalScope, attr.ProfileZone, sessionKeyAttribute); ok && stored == encoded {
			return key, nil
		}
		time.Sleep(time.Duration(attempt) * 25 * time.Millisecond)
	}
	clear(key)
	return nil, fmt.Errorf("store Key Mesh session key: Cwtch storage rejected the write (see the bridge log)")
}

func (store sessionStore) aead() (cipher.AEAD, error) {
	key, err := store.key()
	if err != nil {
		return nil, err
	}
	defer clear(key)
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

func (store sessionStore) associatedData() []byte {
	return []byte(sessionFileMagic + "|" + store.onion)
}

func (store sessionStore) seal(raw []byte) ([]byte, error) {
	aead, err := store.aead()
	if err != nil {
		return nil, err
	}
	sealed := make([]byte, len(sessionFileMagic)+aead.NonceSize(), len(sessionFileMagic)+aead.NonceSize()+len(raw)+aead.Overhead())
	copy(sealed, sessionFileMagic)
	nonce := sealed[len(sessionFileMagic):]
	if _, err := rand.Read(nonce); err != nil {
		return nil, fmt.Errorf("generate Key Mesh session nonce: %w", err)
	}
	return aead.Seal(sealed, nonce, raw, store.associatedData()), nil
}

func (store sessionStore) open(sealed []byte) (*moireproto.Session, error) {
	aead, err := store.aead()
	if err != nil {
		return nil, err
	}
	header := len(sessionFileMagic) + aead.NonceSize()
	if len(sealed) < header+aead.Overhead() || string(sealed[:len(sessionFileMagic)]) != sessionFileMagic {
		return nil, fmt.Errorf("Key Mesh session file is corrupt")
	}
	raw, err := aead.Open(nil, sealed[len(sessionFileMagic):header], sealed[header:], store.associatedData())
	if err != nil {
		return nil, fmt.Errorf("Key Mesh session file failed authentication")
	}
	defer clear(raw)
	return moireproto.UnmarshalSession(raw)
}

// writeFileAtomic replaces directory/name with data: a reader (or a crash)
// sees either the old or the new content, never a partial file.
func writeFileAtomic(directory, name string, data []byte) (returnErr error) {
	file, err := os.CreateTemp(directory, "."+name+".tmp-*")
	if err != nil {
		return err
	}
	temporary := file.Name()
	defer func() {
		if returnErr != nil {
			_ = os.Remove(temporary)
		}
	}()
	if err := file.Chmod(0600); err != nil {
		_ = file.Close()
		return err
	}
	if _, err := file.Write(data); err != nil {
		_ = file.Close()
		return err
	}
	if err := file.Sync(); err != nil {
		_ = file.Close()
		return err
	}
	if err := file.Close(); err != nil {
		return err
	}
	if err := os.Rename(temporary, filepath.Join(directory, name)); err != nil {
		return err
	}
	// Make the rename durable; not supported on every platform.
	if handle, err := os.Open(directory); err == nil {
		_ = handle.Sync()
		_ = handle.Close()
	}
	return nil
}
