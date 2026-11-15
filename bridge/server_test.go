package bridge

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"io"
	"strings"
	"testing"

	"moire/cwtch"
)

type fakeBackend struct {
	createdName     string
	createdPassword string
	passwordLoaded  string
	profiles        []string
	err             error
}

func (backend *fakeBackend) CreateProfile(_ context.Context, name, password string) (string, error) {
	backend.createdName = name
	backend.createdPassword = password
	if backend.err != nil {
		return "", backend.err
	}
	return "profile-id", nil
}

func (backend *fakeBackend) LoadProfiles(_ context.Context, password string) ([]string, error) {
	backend.passwordLoaded = password
	if backend.err != nil {
		return nil, backend.err
	}
	return backend.profiles, nil
}

func (backend *fakeBackend) ListProfiles(context.Context) ([]string, error) {
	if backend.err != nil {
		return nil, backend.err
	}
	return backend.profiles, nil
}

type fakeMessagingBackend struct {
	fakeBackend
	profile      cwtch.ProfileInfo
	contacts     []cwtch.Contact
	messages     []cwtch.Message
	addedAddress string
	approvedID   int
	sentMessage  string
	expiresIn    int64
	coverTraffic bool
	events       chan cwtch.Event
}

type fakePanicBackend struct {
	fakeBackend
	panicPassword string
	nuked         bool
}

func (backend *fakePanicBackend) SetPanicPassword(_ context.Context, password string) error {
	backend.panicPassword = password
	return nil
}

func (backend *fakePanicBackend) MatchesPanicPassword(_ context.Context, password string) (bool, error) {
	return password == backend.panicPassword && password != "", nil
}

func (backend *fakePanicBackend) NukeData(context.Context) error {
	backend.nuked = true
	return nil
}

func (backend *fakeMessagingBackend) OpenProfile(_ context.Context, profileID string) (cwtch.ProfileInfo, error) {
	backend.profile.ID = profileID
	return backend.profile, nil
}

func (backend *fakeMessagingBackend) ListContacts(context.Context) ([]cwtch.Contact, error) {
	return backend.contacts, nil
}

func (backend *fakeMessagingBackend) AddContact(_ context.Context, address string) (int, error) {
	backend.addedAddress = address
	return 42, nil
}

func (backend *fakeMessagingBackend) ApproveContact(_ context.Context, conversationID int) error {
	backend.approvedID = conversationID
	return nil
}

func (backend *fakeMessagingBackend) ListMessages(context.Context, int) ([]cwtch.Message, error) {
	return backend.messages, nil
}

func (backend *fakeMessagingBackend) SendMessage(_ context.Context, _ int, message string) error {
	backend.sentMessage = message
	return nil
}

func (backend *fakeMessagingBackend) SendEphemeralMessage(_ context.Context, _ int, message string, expiresIn int64) error {
	backend.sentMessage = message
	backend.expiresIn = expiresIn
	return nil
}

func (backend *fakeMessagingBackend) Events() <-chan cwtch.Event {
	return backend.events
}

func (backend *fakeMessagingBackend) SetCoverTraffic(_ context.Context, enabled bool) error {
	backend.coverTraffic = enabled
	return nil
}

func TestServerCreatesAndLoadsProfilesOverJSONLines(t *testing.T) {
	backend := &fakeBackend{profiles: []string{"profile-id"}}
	server, err := NewServer(backend)
	if err != nil {
		t.Fatal(err)
	}

	input := strings.Join([]string{
		`{"id":"1","operation":"create_profile","name":"Alice","password":"correct horse"}`,
		`{"id":"2","operation":"load_profiles","password":"correct horse"}`,
		"",
	}, "\n")
	var output bytes.Buffer
	if err := server.Serve(context.Background(), strings.NewReader(input), &output); err != nil {
		t.Fatal(err)
	}

	lines := strings.Split(strings.TrimSpace(output.String()), "\n")
	if len(lines) != 2 {
		t.Fatalf("response lines = %d, want 2", len(lines))
	}
	if !strings.Contains(lines[0], `"profile_id":"profile-id"`) || !strings.Contains(lines[1], `"profiles":["profile-id"]`) {
		t.Fatalf("unexpected bridge responses: %s", output.String())
	}
	if backend.createdName != "Alice" || backend.createdPassword != "correct horse" || backend.passwordLoaded != "correct horse" {
		t.Fatal("bridge did not forward profile fields to the backend")
	}
	if strings.Contains(output.String(), "correct horse") {
		t.Fatal("bridge response exposed the profile password")
	}
}

func TestServerReturnsBackendAndValidationErrors(t *testing.T) {
	backend := &fakeBackend{err: errors.New("profile operation failed")}
	server, err := NewServer(backend)
	if err != nil {
		t.Fatal(err)
	}
	input := strings.Join([]string{
		`{"id":"1","operation":"create_profile","name":"Alice","password":"secret"}`,
		`{"id":"2","operation":"create_profile","name":" ","password":"secret"}`,
		`{"id":"3","operation":"unknown"}`,
		"",
	}, "\n")
	var output bytes.Buffer
	if err := server.Serve(context.Background(), strings.NewReader(input), &output); err != nil {
		t.Fatal(err)
	}
	for _, expected := range []string{"profile operation failed", "profile name and password are required", `unsupported bridge operation \"unknown\"`} {
		if !strings.Contains(output.String(), expected) {
			t.Fatalf("bridge response did not contain %q: %s", expected, output.String())
		}
	}
}

func TestServerEncodesEmptyProfileListAsArray(t *testing.T) {
	server, err := NewServer(&fakeBackend{})
	if err != nil {
		t.Fatal(err)
	}
	var output bytes.Buffer
	if err := server.Serve(context.Background(), strings.NewReader(
		"{\"id\":\"1\",\"operation\":\"list_profiles\"}\n",
	), &output); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(output.String(), `"profiles":[]`) {
		t.Fatalf("empty profiles were not encoded as a JSON array: %s", output.String())
	}
}

func TestServerRequiresExplicitConfirmationForPanicModeNuke(t *testing.T) {
	backend := &fakePanicBackend{}
	server, err := NewServer(backend)
	if err != nil {
		t.Fatal(err)
	}
	input := strings.Join([]string{
		`{"id":"1","operation":"set_panic_password","password":"panic-secret"}`,
		`{"id":"2","operation":"load_profiles","password":"panic-secret"}`,
		`{"id":"3","operation":"nuke_all"}`,
		`{"id":"4","operation":"nuke_all","confirm_nuke":true}`,
		"",
	}, "\n")
	var output bytes.Buffer
	if err := server.Serve(context.Background(), strings.NewReader(input), &output); err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(output.String()), "\n")
	if len(lines) != 4 {
		t.Fatalf("response lines = %d, want 4", len(lines))
	}
	if !strings.Contains(lines[1], `"nuke_required":true`) {
		t.Fatalf("panic password did not request confirmation: %s", lines[1])
	}
	if !strings.Contains(lines[2], "explicit confirmation") || !backend.nuked {
		t.Fatalf("unconfirmed/confirmed nuke handling unexpected: %s", output.String())
	}
	if backend.passwordLoaded != "" {
		t.Fatal("panic password was passed to Cwtch profile loading")
	}
}

func TestServerRoutesMessagingRequests(t *testing.T) {
	backend := &fakeMessagingBackend{
		profile:  cwtch.ProfileInfo{Address: "alice.onion"},
		contacts: []cwtch.Contact{{ConversationID: 1, Address: "bob.onion", Accepted: true}},
		messages: []cwtch.Message{{ID: 3, Body: "hello"}},
		events:   make(chan cwtch.Event, 1),
	}
	server, err := NewServer(backend)
	if err != nil {
		t.Fatal(err)
	}
	input := strings.Join([]string{
		`{"id":"1","operation":"open_profile","profile_id":"alice-id"}`,
		`{"id":"2","operation":"list_contacts"}`,
		`{"id":"3","operation":"add_contact","address":"bob.onion"}`,
		`{"id":"4","operation":"approve_contact","conversation_id":1}`,
		`{"id":"5","operation":"list_messages","conversation_id":1}`,
		`{"id":"6","operation":"send_message","conversation_id":1,"message":"hello"}`,
		`{"id":"7","operation":"send_message","conversation_id":1,"message":"temporary","expires_in_seconds":30}`,
		`{"id":"8","operation":"set_cover_traffic","cover_traffic":true}`,
		"",
	}, "\n")
	var output bytes.Buffer
	if err := server.Serve(context.Background(), strings.NewReader(input), &output); err != nil {
		t.Fatal(err)
	}
	for _, expected := range []string{
		`"address":"alice.onion"`,
		`"address":"bob.onion"`,
		`"conversation_id":42`,
		`"messages":[{"id":3,"body":"hello","author":"","timestamp":""}]`,
	} {
		if !strings.Contains(output.String(), expected) {
			t.Fatalf("messaging response did not contain %q: %s", expected, output.String())
		}
	}
	if backend.addedAddress != "bob.onion" || backend.approvedID != 1 || backend.sentMessage != "temporary" || backend.expiresIn != 30 {
		t.Fatal("bridge did not forward contact and message operations")
	}
	if !backend.coverTraffic {
		t.Fatal("bridge did not enable cover traffic")
	}
}

func TestServerEncodesEmptyMessagingListsAsArrays(t *testing.T) {
	backend := &fakeMessagingBackend{events: make(chan cwtch.Event)}
	server, err := NewServer(backend)
	if err != nil {
		t.Fatal(err)
	}
	input := strings.Join([]string{
		`{"id":"1","operation":"list_contacts"}`,
		`{"id":"2","operation":"list_messages","conversation_id":1}`,
		"",
	}, "\n")
	var output bytes.Buffer
	if err := server.Serve(context.Background(), strings.NewReader(input), &output); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(output.String(), `"contacts":[]`) {
		t.Fatalf("empty contacts were not encoded as an array: %s", output.String())
	}
	if !strings.Contains(output.String(), `"messages":[]`) {
		t.Fatalf("empty messages were not encoded as an array: %s", output.String())
	}
}

func TestServerStreamsCwtchEventsAlongsideResponses(t *testing.T) {
	backend := &fakeMessagingBackend{events: make(chan cwtch.Event, 1)}
	server, err := NewServer(backend)
	if err != nil {
		t.Fatal(err)
	}
	inputReader, inputWriter := io.Pipe()
	outputReader, outputWriter := io.Pipe()
	done := make(chan error, 1)
	go func() {
		done <- server.Serve(context.Background(), inputReader, outputWriter)
	}()
	defer inputReader.Close()
	defer outputReader.Close()
	defer inputWriter.Close()

	if _, err := io.WriteString(inputWriter, "{\"id\":\"1\",\"operation\":\"list_profiles\"}\n"); err != nil {
		t.Fatal(err)
	}
	output := bufio.NewReader(outputReader)
	response, err := output.ReadString('\n')
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(response, `"id":"1"`) {
		t.Fatalf("unexpected bridge response: %s", response)
	}
	backend.events <- cwtch.Event{Type: "peer_state", Peer: "bob.onion", State: "Synced"}
	notification, err := output.ReadString('\n')
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(notification, `"event":"peer_state"`) || !strings.Contains(notification, `"peer":"bob.onion"`) {
		t.Fatalf("unexpected Cwtch event: %s", notification)
	}
	if err := inputWriter.Close(); err != nil {
		t.Fatal(err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}
