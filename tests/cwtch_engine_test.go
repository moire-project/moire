package tests

import (
	"context"
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"moire/cwtch"
)

type testCore struct {
	config         cwtch.CoreConfig
	started        bool
	createdName    string
	createdPass    string
	loadedPassword string
	profiles       []string
	profile        cwtch.ProfileInfo
	contacts       []cwtch.Contact
	messages       []cwtch.Message
	invitation     string
	burnedID       int
	sentMessage    string
	events         chan cwtch.Event
}

func (core *testCore) Start(_ context.Context, config cwtch.CoreConfig) error {
	core.config = config
	core.started = true
	return nil
}

func (core *testCore) CreateProfile(_ context.Context, name, password string) (string, error) {
	core.createdName = name
	core.createdPass = password
	return "profile-id", nil
}

func (core *testCore) LoadProfiles(_ context.Context, password string) ([]string, error) {
	core.loadedPassword = password
	return core.profiles, nil
}

func (core *testCore) ListProfiles(context.Context) ([]string, error) {
	return core.profiles, nil
}

func (core *testCore) Stop(context.Context) error {
	core.started = false
	return nil
}

func (core *testCore) OpenProfile(context.Context, string) (cwtch.ProfileInfo, error) {
	return core.profile, nil
}

func (core *testCore) ListContacts(context.Context) ([]cwtch.Contact, error) {
	return core.contacts, nil
}

func (core *testCore) CreateInvitation(context.Context, string) (string, int, error) {
	return "moire-invite-v1:code", 41, nil
}

func (core *testCore) AcceptInvitation(_ context.Context, invitation, _ string) (int, error) {
	core.invitation = invitation
	return 42, nil
}

func (core *testCore) BurnIdentity(_ context.Context, contactID int) error {
	core.burnedID = contactID
	return nil
}

func (core *testCore) ListMessages(context.Context, int) ([]cwtch.Message, error) {
	return core.messages, nil
}

func (core *testCore) SendMessage(_ context.Context, _ int, message string) error {
	core.sentMessage = message
	return nil
}

func (core *testCore) Events() <-chan cwtch.Event {
	return core.events
}

func TestCwtchEngineStartsPortableCoreAndDelegatesProfileOperations(t *testing.T) {
	root := t.TempDir()
	core := &testCore{
		profiles: []string{"profile-id"},
		profile:  cwtch.ProfileInfo{ID: "profile-id", Address: "alice.onion"},
		contacts: []cwtch.Contact{{ConversationID: 1, Address: "bob.onion", Accepted: true, Online: true}},
		messages: []cwtch.Message{{ID: 1, Body: "hello", Author: "alice.onion"}},
		events:   make(chan cwtch.Event),
	}
	engine, err := cwtch.NewEngine(filepath.Join(root, "moire-bridge.exe"), core)
	if err != nil {
		t.Fatal(err)
	}
	if err := engine.StartWithTorProxy(context.Background(), "tor.exe", "127.0.0.1:9050"); err != nil {
		t.Fatal(err)
	}
	if core.config.DataDirectory != filepath.Join(root, "moire-data") {
		t.Fatalf("data directory = %q", core.config.DataDirectory)
	}
	if core.config.TorExecutable != "tor.exe" {
		t.Fatalf("Tor executable = %q", core.config.TorExecutable)
	}
	if core.config.TorSocks5Proxy != "127.0.0.1:9050" {
		t.Fatalf("Tor SOCKS5 proxy = %q", core.config.TorSocks5Proxy)
	}
	wantDirectories := []string{
		filepath.Join(root, "moire-data", "profiles"),
		filepath.Join(root, "moire-data", "databases"),
		filepath.Join(root, "moire-data", "tor"),
	}
	for index, directory := range []string{
		core.config.ProfilesDirectory,
		core.config.DatabasesDirectory,
		core.config.TorDirectory,
	} {
		if directory != wantDirectories[index] {
			t.Fatalf("portable directory = %q, want %q", directory, wantDirectories[index])
		}
		info, err := os.Stat(directory)
		if err != nil {
			t.Fatalf("stat portable directory %q: %v", directory, err)
		}
		if !info.IsDir() {
			t.Fatalf("portable path %q is not a directory", directory)
		}
	}

	profileID, err := engine.CreateProfile(context.Background(), "Alice", "private")
	if err != nil {
		t.Fatal(err)
	}
	if profileID != "profile-id" || core.createdName != "Alice" || core.createdPass != "private" {
		t.Fatal("profile creation was not delegated to the configured core")
	}
	profiles, err := engine.LoadProfiles(context.Background(), "private")
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(profiles, core.profiles) || core.loadedPassword != "private" {
		t.Fatalf("loaded profiles = %v, want %v", profiles, core.profiles)
	}
	profiles, err = engine.ListProfiles(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(profiles, core.profiles) {
		t.Fatalf("listed profiles = %v, want %v", profiles, core.profiles)
	}
	profile, err := engine.OpenProfile(context.Background(), "profile-id")
	if err != nil || profile.Address != "alice.onion" {
		t.Fatalf("opened profile = %#v, error = %v", profile, err)
	}
	contacts, err := engine.ListContacts(context.Background())
	if err != nil || !reflect.DeepEqual(contacts, core.contacts) {
		t.Fatalf("contacts = %v, error = %v", contacts, err)
	}
	code, invitedID, err := engine.CreateInvitation(context.Background(), "Bob")
	if err != nil || code != "moire-invite-v1:code" || invitedID != 41 {
		t.Fatalf("created invitation = %q %d, error = %v", code, invitedID, err)
	}
	conversationID, err := engine.AcceptInvitation(context.Background(), "moire-invite-v1:x", "Carol")
	if err != nil || conversationID != 42 || core.invitation != "moire-invite-v1:x" {
		t.Fatalf("accepted invitation = %d, error = %v", conversationID, err)
	}
	if err := engine.BurnIdentity(context.Background(), 7); err != nil || core.burnedID != 7 {
		t.Fatalf("burned contact = %d, error = %v", core.burnedID, err)
	}
	messages, err := engine.ListMessages(context.Background(), 1)
	if err != nil || !reflect.DeepEqual(messages, core.messages) {
		t.Fatalf("messages = %v, error = %v", messages, err)
	}
	if err := engine.SendMessage(context.Background(), 1, "hello"); err != nil || core.sentMessage != "hello" {
		t.Fatalf("sent message = %q, error = %v", core.sentMessage, err)
	}
	if engine.Events() != core.events {
		t.Fatal("engine did not expose the Cwtch event stream")
	}
	if err := engine.Stop(context.Background()); err != nil {
		t.Fatal(err)
	}
}

func TestCwtchEngineRejectsInvalidTorSocks5Proxy(t *testing.T) {
	core := &testCore{}
	engine, err := cwtch.NewEngine(filepath.Join(t.TempDir(), "moire-bridge"), core)
	if err != nil {
		t.Fatal(err)
	}
	err = engine.StartWithTorProxy(context.Background(), "tor", "127.0.0.1:9050\nClientOnly 0")
	if err == nil {
		t.Fatal("expected invalid SOCKS5 proxy to be rejected")
	}
	if core.started {
		t.Fatal("core started with an invalid SOCKS5 proxy")
	}
}

func TestCwtchEngineSystemTorModeNeedsNoTorExecutable(t *testing.T) {
	root := t.TempDir()
	core := &testCore{events: make(chan cwtch.Event)}
	engine, err := cwtch.NewEngine(filepath.Join(root, "moire-bridge"), core)
	if err != nil {
		t.Fatal(err)
	}
	if err := engine.StartWithOptions(context.Background(), cwtch.TorOptions{
		Executable: "should-be-ignored", Socks5Proxy: "127.0.0.1:9050", System: true, ControlAddresses: []string{"127.0.0.1:951"},
	}); err != nil {
		t.Fatal(err)
	}
	if !core.config.SystemTor || len(core.config.TorControlAddresses) != 1 || core.config.TorControlAddresses[0] != "127.0.0.1:951" {
		t.Fatalf("config = %+v", core.config)
	}
	if core.config.TorExecutable != "" || core.config.TorSocks5Proxy != "" {
		t.Fatalf("system Tor mode passed a Tor executable or proxy: %+v", core.config)
	}
	if _, err := os.Stat(filepath.Join(root, "moire-data", "access.guard")); err != nil {
		t.Fatalf("access guard was not created: %v", err)
	}
}
