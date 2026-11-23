package cwtch

import (
	"context"
	"fmt"
	"net"
	"strconv"
	"strings"
)

// ProfileInfo describes the open root profile. The root profile has no public
// address: every contact gets its own sub-profile onion address instead.
type ProfileInfo struct {
	ID      string `json:"id"`
	Address string `json:"address,omitempty"`
	Name    string `json:"name"`
}

// Contact is one entry of the unified contact list. ConversationID is the
// stable MOIRÉ contact ID (not a Cwtch conversation ID).
type Contact struct {
	ConversationID int    `json:"conversation_id"`
	Label          string `json:"label,omitempty"`
	Address        string `json:"address,omitempty"`
	OwnAddress     string `json:"own_address,omitempty"`
	Role           string `json:"role,omitempty"`
	Status         string `json:"status"`
	Accepted       bool   `json:"accepted"`
	Ready          bool   `json:"ready"`
	Online         bool   `json:"online"`
	State          string `json:"state"`
	SafetyNumber   string `json:"safety_number,omitempty"`
	Invitation     string `json:"invitation,omitempty"`
}

type Message struct {
	ID        int    `json:"id"`
	Body      string `json:"body"`
	Author    string `json:"author"`
	Outgoing  bool   `json:"outgoing"`
	Timestamp string `json:"timestamp"`
	ExpiresAt int64  `json:"expires_at,omitempty"`
	// Pending marks a message still waiting in the outbox (Tor or the
	// contact is unreachable, or it waits for the next cover round).
	Pending bool `json:"pending,omitempty"`
}

type Event struct {
	Type           string `json:"event"`
	ConversationID int    `json:"conversation_id,omitempty"`
	Peer           string `json:"peer,omitempty"`
	State          string `json:"state,omitempty"`
	Error          string `json:"error,omitempty"`
	CoverEnabled   bool   `json:"cover_enabled,omitempty"`
	ChaffSent      int64  `json:"chaff_sent,omitempty"`
	ChaffFiltered  int64  `json:"chaff_filtered,omitempty"`
}

type MessagingCore interface {
	OpenProfile(context.Context, string) (ProfileInfo, error)
	ListContacts(context.Context) ([]Contact, error)
	CreateInvitation(context.Context, string) (string, int, error)
	AcceptInvitation(context.Context, string, string) (int, error)
	BurnIdentity(context.Context, int) error
	ListMessages(context.Context, int) ([]Message, error)
	SendMessage(context.Context, int, string) error
	Events() <-chan Event
}

type coverTrafficCore interface {
	SetCoverTraffic(context.Context, bool) error
}

type ephemeralMessagingCore interface {
	SendEphemeralMessage(context.Context, int, string, int64) error
}

func (engine *Engine) SendEphemeralMessage(
	ctx context.Context,
	conversationID int,
	body string,
	expiresInSeconds int64,
) error {
	engine.mu.Lock()
	defer engine.mu.Unlock()

	if err := engine.ensureStarted(ctx); err != nil {
		return err
	}
	core, ok := engine.core.(ephemeralMessagingCore)
	if !ok {
		return fmt.Errorf("Cwtch core does not support expiring messages")
	}
	if err := core.SendEphemeralMessage(ctx, conversationID, body, expiresInSeconds); err != nil {
		return fmt.Errorf("send expiring Cwtch message: %w", err)
	}
	return nil
}

func (engine *Engine) SetCoverTraffic(ctx context.Context, enabled bool) error {
	engine.mu.Lock()
	defer engine.mu.Unlock()

	if err := engine.ensureStarted(ctx); err != nil {
		return err
	}
	core, ok := engine.core.(coverTrafficCore)
	if !ok {
		return fmt.Errorf("Cwtch core does not support cover traffic")
	}
	if err := core.SetCoverTraffic(ctx, enabled); err != nil {
		return fmt.Errorf("set MOIRÉ cover traffic: %w", err)
	}
	return nil
}

func (engine *Engine) OpenProfile(ctx context.Context, profileID string) (ProfileInfo, error) {
	engine.mu.Lock()
	defer engine.mu.Unlock()

	core, err := engine.messagingCore(ctx)
	if err != nil {
		return ProfileInfo{}, err
	}
	profile, err := core.OpenProfile(ctx, profileID)
	if err != nil {
		return ProfileInfo{}, fmt.Errorf("open Cwtch profile: %w", err)
	}
	return profile, nil
}

func (engine *Engine) ListContacts(ctx context.Context) ([]Contact, error) {
	engine.mu.Lock()
	defer engine.mu.Unlock()

	core, err := engine.messagingCore(ctx)
	if err != nil {
		return nil, err
	}
	contacts, err := core.ListContacts(ctx)
	if err != nil {
		return nil, fmt.Errorf("list Cwtch contacts: %w", err)
	}
	return contacts, nil
}

func (engine *Engine) CreateInvitation(ctx context.Context, label string) (string, int, error) {
	engine.mu.Lock()
	defer engine.mu.Unlock()

	core, err := engine.messagingCore(ctx)
	if err != nil {
		return "", 0, err
	}
	invitation, contactID, err := core.CreateInvitation(ctx, label)
	if err != nil {
		return "", 0, fmt.Errorf("create MOIRÉ invitation: %w", err)
	}
	return invitation, contactID, nil
}

func (engine *Engine) AcceptInvitation(ctx context.Context, invitation, label string) (int, error) {
	engine.mu.Lock()
	defer engine.mu.Unlock()

	core, err := engine.messagingCore(ctx)
	if err != nil {
		return 0, err
	}
	contactID, err := core.AcceptInvitation(ctx, invitation, label)
	if err != nil {
		return 0, fmt.Errorf("accept MOIRÉ invitation: %w", err)
	}
	return contactID, nil
}

func (engine *Engine) BurnIdentity(ctx context.Context, contactID int) error {
	engine.mu.Lock()
	defer engine.mu.Unlock()

	core, err := engine.messagingCore(ctx)
	if err != nil {
		return err
	}
	if err := core.BurnIdentity(ctx, contactID); err != nil {
		return fmt.Errorf("burn contact identity: %w", err)
	}
	return nil
}

func (engine *Engine) ListMessages(ctx context.Context, conversationID int) ([]Message, error) {
	engine.mu.Lock()
	defer engine.mu.Unlock()

	core, err := engine.messagingCore(ctx)
	if err != nil {
		return nil, err
	}
	messages, err := core.ListMessages(ctx, conversationID)
	if err != nil {
		return nil, fmt.Errorf("read encrypted Cwtch message history: %w", err)
	}
	return messages, nil
}

func (engine *Engine) SendMessage(ctx context.Context, conversationID int, body string) error {
	engine.mu.Lock()
	defer engine.mu.Unlock()

	core, err := engine.messagingCore(ctx)
	if err != nil {
		return err
	}
	if err := core.SendMessage(ctx, conversationID, body); err != nil {
		return fmt.Errorf("send Cwtch message: %w", err)
	}
	return nil
}

func (engine *Engine) Events() <-chan Event {
	core, ok := engine.core.(MessagingCore)
	if !ok {
		return nil
	}
	return core.Events()
}

func (engine *Engine) messagingCore(ctx context.Context) (MessagingCore, error) {
	if err := engine.ensureStarted(ctx); err != nil {
		return nil, err
	}
	core, ok := engine.core.(MessagingCore)
	if !ok {
		return nil, fmt.Errorf("Cwtch core does not support messaging")
	}
	return core, nil
}

func validateTorSocks5Proxy(proxy string) (string, error) {
	proxy = strings.TrimSpace(proxy)
	if proxy == "" {
		return "", nil
	}

	host, portText, err := net.SplitHostPort(proxy)
	if err != nil || host == "" {
		return "", fmt.Errorf("Tor SOCKS5 proxy must be a host:port address")
	}
	for _, character := range host {
		isASCIIAlphaNumeric := character >= 'a' && character <= 'z' ||
			character >= 'A' && character <= 'Z' ||
			character >= '0' && character <= '9'
		if !isASCIIAlphaNumeric && !strings.ContainsRune(".-:", character) {
			return "", fmt.Errorf("Tor SOCKS5 proxy host contains an invalid character")
		}
	}
	port, err := strconv.Atoi(portText)
	if err != nil || port < 1 || port > 65535 {
		return "", fmt.Errorf("Tor SOCKS5 proxy port must be between 1 and 65535")
	}
	return net.JoinHostPort(host, strconv.Itoa(port)), nil
}
