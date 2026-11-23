package tor

import (
	"crypto/sha3"
	"encoding/base32"
	"encoding/base64"
	"errors"
	"strings"

	"filippo.io/edwards25519"
)

// ServiceIDFromExpandedKey returns the v3 onion service ID (56 base32
// characters, without ".onion") of a Tor "ED25519-V3" key blob: the base64
// of the 64-byte expanded secret key whose first half is the clamped scalar.
func ServiceIDFromExpandedKey(blob string) (string, error) {
	key, err := base64.StdEncoding.DecodeString(blob)
	if err != nil || len(key) != 64 {
		return "", errors.New("not an ED25519-V3 expanded key")
	}
	defer clear(key)
	scalar, err := edwards25519.NewScalar().SetBytesWithClamping(key[:32])
	if err != nil {
		return "", err
	}
	public := new(edwards25519.Point).ScalarBaseMult(scalar).Bytes()
	return OnionServiceID(public), nil
}

// OnionServiceID encodes an ed25519 public key as a v3 onion service ID
// (rend-spec-v3: base32(PUBKEY | CHECKSUM | VERSION)).
func OnionServiceID(public []byte) string {
	const version = 0x03
	hasher := sha3.New256()
	hasher.Write([]byte(".onion checksum"))
	hasher.Write(public)
	hasher.Write([]byte{version})
	checksum := hasher.Sum(nil)[:2]
	address := append(append(append([]byte(nil), public...), checksum...), version)
	return strings.ToLower(base32.StdEncoding.EncodeToString(address))
}
