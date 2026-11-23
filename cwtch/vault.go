package cwtch

import (
	"encoding/json"
	"errors"
	"fmt"
	"sync"
	"time"

	"cwtch.im/cwtch/model/attr"
	"moire/internal/moireproto"
)

// Attributes stored in Cwtch profiles (SQLCipher-encrypted at rest).
const (
	// vaultAttribute (root profile) holds the contact/sub-profile index.
	vaultAttribute = "moire_vault_v1"
	// subProfileOfAttribute (sub-profile) names the root profile that owns it.
	subProfileOfAttribute = "moire_sub_profile_of"
	// sessionAttribute (sub-profile) holds the Key Mesh ratchet state.
	sessionAttribute = "moire_mesh_session_v1"
	// peerKeyAttributeV2 (sub-profile) pins the contact's hybrid identity key.
	peerKeyAttributeV2 = "moire_peer_key_v2"
)

const (
	roleInviter = "inviter" // issued the invitation; responder in the Key Mesh
	roleInvitee = "invitee" // accepted the invitation; initiator in the Key Mesh

	stateInvited    = "invited"    // invitation issued, nobody has used it yet
	stateConnecting = "connecting" // invitation accepted, waiting for the inviter
	stateActive     = "active"     // handshake done, Key Mesh session exists
)

var (
	errInvitationUsed  = errors.New("this invitation has already been used by another contact")
	errInvitationToken = errors.New("the invitation token does not match")
	errUnknownContact  = errors.New("unknown MOIRÉ contact")
)

// vaultContact is one contact and the Cwtch sub-profile (with its own v3
// onion address) that exists only to talk to that contact.
type vaultContact struct {
	ID             int    `json:"id"`
	Label          string `json:"label,omitempty"`
	SubProfile     string `json:"sub"`
	Directory      string `json:"dir,omitempty"`
	Role           string `json:"role"`
	State          string `json:"state"`
	Peer           string `json:"peer,omitempty"`
	ConversationID int    `json:"conv,omitempty"`
	// Token is the one-time invitation secret. It is kept only until the Key
	// Mesh session has been bootstrapped from it, then wiped.
	Token     []byte `json:"token,omitempty"`
	Confirmed bool   `json:"confirmed,omitempty"`
	Created   int64  `json:"created"`
}

// vault is the per-root-profile index of contacts. All methods are safe for
// concurrent use.
type vault struct {
	mu       sync.Mutex
	Version  int             `json:"v"`
	NextID   int             `json:"next_id"`
	Contacts []*vaultContact `json:"contacts"`
}

func newVault() *vault { return &vault{Version: 1, NextID: 1} }

func decodeVault(encoded string) (*vault, error) {
	if encoded == "" {
		return newVault(), nil
	}
	v := &vault{}
	if err := json.Unmarshal([]byte(encoded), v); err != nil {
		return nil, fmt.Errorf("decode MOIRÉ contact vault: %w", err)
	}
	if v.Version != 1 || v.NextID < 1 {
		return nil, fmt.Errorf("decode MOIRÉ contact vault: unsupported version")
	}
	return v, nil
}

func (v *vault) encode() (string, error) {
	v.mu.Lock()
	defer v.mu.Unlock()
	encoded, err := json.Marshal(v)
	if err != nil {
		return "", fmt.Errorf("encode MOIRÉ contact vault: %w", err)
	}
	return string(encoded), nil
}

func (v *vault) add(contact vaultContact) *vaultContact {
	v.mu.Lock()
	defer v.mu.Unlock()
	contact.ID = v.NextID
	v.NextID++
	if contact.Created == 0 {
		contact.Created = time.Now().Unix()
	}
	stored := contact
	v.Contacts = append(v.Contacts, &stored)
	return &stored
}

func (v *vault) remove(id int) *vaultContact {
	v.mu.Lock()
	defer v.mu.Unlock()
	for index, contact := range v.Contacts {
		if contact.ID == id {
			v.Contacts = append(v.Contacts[:index:index], v.Contacts[index+1:]...)
			clear(contact.Token)
			return contact
		}
	}
	return nil
}

func (v *vault) byID(id int) *vaultContact {
	v.mu.Lock()
	defer v.mu.Unlock()
	for _, contact := range v.Contacts {
		if contact.ID == id {
			return contact
		}
	}
	return nil
}

func (v *vault) bySubProfile(onion string) *vaultContact {
	v.mu.Lock()
	defer v.mu.Unlock()
	for _, contact := range v.Contacts {
		if contact.SubProfile == onion {
			return contact
		}
	}
	return nil
}

func (v *vault) byPeer(onion string) *vaultContact {
	v.mu.Lock()
	defer v.mu.Unlock()
	for _, contact := range v.Contacts {
		if contact.Peer == onion {
			return contact
		}
	}
	return nil
}

func (v *vault) list() []vaultContact {
	v.mu.Lock()
	defer v.mu.Unlock()
	contacts := make([]vaultContact, 0, len(v.Contacts))
	for _, contact := range v.Contacts {
		copied := *contact
		copied.Token = append([]byte(nil), contact.Token...)
		contacts = append(contacts, copied)
	}
	return contacts
}

// claim consumes the invitation behind subProfile for remote. It succeeds
// exactly once per invitation; afterwards only the same remote is accepted
// again (a re-sent hello), reported as claimed=false.
func (v *vault) claim(subProfile, remote string, token []byte) (contact *vaultContact, claimed bool, err error) {
	v.mu.Lock()
	defer v.mu.Unlock()
	for _, candidate := range v.Contacts {
		if candidate.SubProfile != subProfile {
			continue
		}
		if candidate.Role != roleInviter {
			return nil, false, errUnknownContact
		}
		if candidate.State != stateInvited {
			if candidate.Peer == remote {
				return candidate, false, nil
			}
			return nil, false, errInvitationUsed
		}
		if !moireproto.TokensEqual(candidate.Token, token) {
			return nil, false, errInvitationToken
		}
		candidate.State = stateActive
		candidate.Peer = remote
		return candidate, true, nil
	}
	return nil, false, errUnknownContact
}

// update runs fn on the contact with the vault lock held.
func (v *vault) update(id int, fn func(*vaultContact)) bool {
	v.mu.Lock()
	defer v.mu.Unlock()
	for _, contact := range v.Contacts {
		if contact.ID == id {
			fn(contact)
			return true
		}
	}
	return false
}

type attributeStore interface {
	GetScopedZonedAttribute(attr.Scope, attr.Zone, string) (string, bool)
	SetScopedZonedAttribute(attr.Scope, attr.Zone, string, string)
}

func loadVault(profile attributeStore) (*vault, error) {
	encoded, _ := profile.GetScopedZonedAttribute(attr.LocalScope, attr.ProfileZone, vaultAttribute)
	return decodeVault(encoded)
}

func saveVault(profile attributeStore, v *vault) error {
	encoded, err := v.encode()
	if err != nil {
		return err
	}
	profile.SetScopedZonedAttribute(attr.LocalScope, attr.ProfileZone, vaultAttribute, encoded)
	stored, ok := profile.GetScopedZonedAttribute(attr.LocalScope, attr.ProfileZone, vaultAttribute)
	if !ok || stored != encoded {
		return fmt.Errorf("persist MOIRÉ contact vault")
	}
	return nil
}
