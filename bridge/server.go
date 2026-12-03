package bridge

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"strings"

	"moire/cwtch"
	"moire/privacy"
)

const maxRequestSize = 1 << 20

type Backend interface {
	CreateProfile(context.Context, string, string) (string, error)
	LoadProfiles(context.Context, string) ([]string, error)
	ListProfiles(context.Context) ([]string, error)
}

type Request struct {
	ID             string `json:"id"`
	Operation      string `json:"operation"`
	Name           string `json:"name,omitempty"`
	Password       string `json:"password,omitempty"`
	ProfileID      string `json:"profile_id,omitempty"`
	Address        string `json:"address,omitempty"`
	ConversationID int    `json:"conversation_id,omitempty"`
	Message        string `json:"message,omitempty"`
	ExpiresIn      int64  `json:"expires_in_seconds,omitempty"`
	CoverTraffic   *bool  `json:"cover_traffic,omitempty"`
	ConfirmNuke    bool   `json:"confirm_nuke,omitempty"`
	Invitation     string `json:"invitation,omitempty"`
	Label          string `json:"label,omitempty"`
	// DecoyContacts names the harmless contacts of the duress decoy profile.
	DecoyContacts []string `json:"decoy_contacts,omitempty"`
	// Path is the file to send (send_file) or the folder to save into
	// (save_file). File bytes never travel over the bridge.
	Path       string `json:"path,omitempty"`
	TransferID string `json:"transfer_id,omitempty"`
}

type Response struct {
	ID             string               `json:"id"`
	OK             bool                 `json:"ok"`
	Error          string               `json:"error,omitempty"`
	ProfileID      string               `json:"profile_id,omitempty"`
	Profiles       []string             `json:"profiles"`
	Profile        *cwtch.ProfileInfo   `json:"profile,omitempty"`
	Contacts       []cwtch.Contact      `json:"contacts"`
	Messages       []cwtch.Message      `json:"messages"`
	ConversationID int                  `json:"conversation_id,omitempty"`
	CoverEnabled   bool                 `json:"cover_enabled,omitempty"`
	ChaffSent      int64                `json:"chaff_sent,omitempty"`
	ChaffFiltered  int64                `json:"chaff_filtered,omitempty"`
	NukeRequired   bool                 `json:"nuke_required,omitempty"`
	Invitation     string               `json:"invitation,omitempty"`
	Files          []cwtch.FileTransfer `json:"files"`
	File           *cwtch.FileTransfer  `json:"file,omitempty"`
	SavedPath      string               `json:"saved_path,omitempty"`
}

type Server struct {
	backend Backend
}

type messagingBackend interface {
	OpenProfile(context.Context, string) (cwtch.ProfileInfo, error)
	ListContacts(context.Context) ([]cwtch.Contact, error)
	CreateInvitation(context.Context, string) (string, int, error)
	AcceptInvitation(context.Context, string, string) (int, error)
	BurnIdentity(context.Context, int) error
	ListMessages(context.Context, int) ([]cwtch.Message, error)
	SendMessage(context.Context, int, string) error
	Events() <-chan cwtch.Event
}

type coverTrafficBackend interface {
	SetCoverTraffic(context.Context, bool) error
}

type expiringMessageBackend interface {
	SendEphemeralMessage(context.Context, int, string, int64) error
}

type duressBackend interface {
	SetDuressPassword(context.Context, string, privacy.DecoySettings) error
	TriggerDuressIfMatches(context.Context, string) ([]string, bool, error)
}

type fileBackend interface {
	SendFile(context.Context, int, string) (cwtch.FileTransfer, error)
	ListFiles(context.Context, int) ([]cwtch.FileTransfer, error)
	SaveFile(context.Context, string, string) (string, error)
	DiscardFile(context.Context, string) error
}

type panicPasswordBackend interface {
	SetPanicPassword(context.Context, string) error
	MatchesPanicPassword(context.Context, string) (bool, error)
	NukeData(context.Context) error
}

type scanResult struct {
	line []byte
	err  error
	done bool
}

func NewServer(backend Backend) (*Server, error) {
	if backend == nil {
		return nil, fmt.Errorf("bridge backend is required")
	}
	return &Server{backend: backend}, nil
}

func (server *Server) Serve(ctx context.Context, input io.Reader, output io.Writer) error {
	if ctx == nil || input == nil || output == nil {
		return fmt.Errorf("bridge context, input, and output are required")
	}
	writer := bufio.NewWriter(output)
	scanContext, cancelScan := context.WithCancel(ctx)
	defer cancelScan()
	requests := make(chan scanResult)
	go scanRequests(scanContext, input, requests)

	var events <-chan cwtch.Event
	if backend, ok := server.backend.(interface{ Events() <-chan cwtch.Event }); ok {
		events = backend.Events()
	}
	for requests != nil || events != nil {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case result, ok := <-requests:
			if !ok {
				requests = nil
				continue
			}
			if result.done {
				if result.err != nil {
					return fmt.Errorf("read bridge request: %w", result.err)
				}
				return nil
			}
			request, err := decodeRequest(result.line)
			if err != nil {
				if writeErr := writeResponse(writer, Response{Error: err.Error()}); writeErr != nil {
					return writeErr
				}
				continue
			}
			response := server.handle(ctx, request)
			if err := writeResponse(writer, response); err != nil {
				return err
			}
		case item, ok := <-events:
			if !ok {
				events = nil
				continue
			}
			if err := writeEvent(writer, item); err != nil {
				return err
			}
		}
	}
	return nil
}

func scanRequests(ctx context.Context, input io.Reader, requests chan<- scanResult) {
	defer close(requests)

	scanner := bufio.NewScanner(input)
	scanner.Buffer(make([]byte, 4096), maxRequestSize)
	for scanner.Scan() {
		line := append([]byte(nil), scanner.Bytes()...)
		select {
		case requests <- scanResult{line: line}:
		case <-ctx.Done():
			return
		}
	}
	result := scanResult{done: true, err: scanner.Err()}
	select {
	case requests <- result:
	case <-ctx.Done():
	}
}

func (server *Server) handle(ctx context.Context, request Request) Response {
	response := Response{ID: request.ID}
	if request.ID == "" {
		response.Error = "request ID is required"
		return response
	}

	switch request.Operation {
	case "create_profile":
		if strings.TrimSpace(request.Name) == "" || request.Password == "" {
			response.Error = "profile name and password are required"
			return response
		}
		profileID, err := server.backend.CreateProfile(ctx, request.Name, request.Password)
		if err != nil {
			response.Error = err.Error()
			return response
		}
		response.OK = true
		response.ProfileID = profileID
	case "load_profiles":
		if request.Password == "" {
			response.Error = "profile password is required"
			return response
		}
		// The duress password answers exactly like a normal unlock: the
		// response carries the (decoy) profiles and nothing else.
		if backend, ok := server.backend.(duressBackend); ok {
			profiles, triggered, err := backend.TriggerDuressIfMatches(ctx, request.Password)
			if err != nil {
				response.Error = err.Error()
				return response
			}
			if triggered {
				response.OK = true
				response.Profiles = nonNilProfiles(profiles)
				return response
			}
		}
		if backend, ok := server.backend.(panicPasswordBackend); ok {
			matches, err := backend.MatchesPanicPassword(ctx, request.Password)
			if err != nil {
				response.Error = err.Error()
				return response
			}
			if matches {
				response.OK = true
				response.NukeRequired = true
				return response
			}
		}
		profiles, err := server.backend.LoadProfiles(ctx, request.Password)
		if err != nil {
			response.Error = err.Error()
			return response
		}
		response.OK = true
		response.Profiles = nonNilProfiles(profiles)
	case "set_panic_password":
		backend, ok := server.backend.(panicPasswordBackend)
		if !ok {
			response.Error = "panic mode backend is unavailable"
			return response
		}
		if request.Password == "" {
			response.Error = "panic password is required"
			return response
		}
		if err := backend.SetPanicPassword(ctx, request.Password); err != nil {
			response.Error = err.Error()
			return response
		}
		response.OK = true
	case "set_duress_password":
		backend, ok := server.backend.(duressBackend)
		if !ok {
			response.Error = "duress mode backend is unavailable"
			return response
		}
		if request.Password == "" {
			response.Error = "duress password is required"
			return response
		}
		decoy := privacy.DecoySettings{ProfileName: request.Name, Contacts: request.DecoyContacts}
		if err := backend.SetDuressPassword(ctx, request.Password, decoy); err != nil {
			response.Error = err.Error()
			return response
		}
		response.OK = true
	case "nuke_all":
		backend, ok := server.backend.(panicPasswordBackend)
		if !ok {
			response.Error = "panic mode backend is unavailable"
			return response
		}
		if !request.ConfirmNuke {
			response.Error = "explicit confirmation is required to destroy profile data"
			return response
		}
		if err := backend.NukeData(ctx); err != nil {
			response.Error = err.Error()
			return response
		}
		response.OK = true
	case "list_profiles":
		profiles, err := server.backend.ListProfiles(ctx)
		if err != nil {
			response.Error = err.Error()
			return response
		}
		response.OK = true
		response.Profiles = nonNilProfiles(profiles)
	case "open_profile":
		backend, ok := server.backend.(messagingBackend)
		if !ok {
			response.Error = "messaging backend is unavailable"
			return response
		}
		profile, err := backend.OpenProfile(ctx, request.ProfileID)
		if err != nil {
			response.Error = err.Error()
			return response
		}
		response.OK = true
		response.Profile = &profile
	case "list_contacts":
		backend, ok := server.backend.(messagingBackend)
		if !ok {
			response.Error = "messaging backend is unavailable"
			return response
		}
		contacts, err := backend.ListContacts(ctx)
		if err != nil {
			response.Error = err.Error()
			return response
		}
		response.OK = true
		response.Contacts = nonNilContacts(contacts)
	case "create_invitation":
		backend, ok := server.backend.(messagingBackend)
		if !ok {
			response.Error = "messaging backend is unavailable"
			return response
		}
		invitation, contactID, err := backend.CreateInvitation(ctx, request.Label)
		if err != nil {
			response.Error = err.Error()
			return response
		}
		response.OK = true
		response.Invitation = invitation
		response.ConversationID = contactID
	case "accept_invitation":
		backend, ok := server.backend.(messagingBackend)
		if !ok {
			response.Error = "messaging backend is unavailable"
			return response
		}
		if strings.TrimSpace(request.Invitation) == "" {
			response.Error = "invitation code is required"
			return response
		}
		contactID, err := backend.AcceptInvitation(ctx, request.Invitation, request.Label)
		if err != nil {
			response.Error = err.Error()
			return response
		}
		response.OK = true
		response.ConversationID = contactID
	case "burn_identity":
		backend, ok := server.backend.(messagingBackend)
		if !ok {
			response.Error = "messaging backend is unavailable"
			return response
		}
		if request.ConversationID <= 0 {
			response.Error = "contact ID is required"
			return response
		}
		if err := backend.BurnIdentity(ctx, request.ConversationID); err != nil {
			response.Error = err.Error()
			return response
		}
		response.OK = true
	case "list_messages":
		backend, ok := server.backend.(messagingBackend)
		if !ok {
			response.Error = "messaging backend is unavailable"
			return response
		}
		messages, err := backend.ListMessages(ctx, request.ConversationID)
		if err != nil {
			response.Error = err.Error()
			return response
		}
		response.OK = true
		response.Messages = nonNilMessages(messages)
	case "send_message":
		backend, ok := server.backend.(messagingBackend)
		if !ok {
			response.Error = "messaging backend is unavailable"
			return response
		}
		if request.ExpiresIn != 0 && request.ExpiresIn != 30 && request.ExpiresIn != 300 {
			response.Error = "message expiry must be 0, 30, or 300 seconds"
			return response
		}
		if request.ExpiresIn != 0 {
			expiring, ok := server.backend.(expiringMessageBackend)
			if !ok {
				response.Error = "expiring messages are unavailable"
				return response
			}
			if err := expiring.SendEphemeralMessage(ctx, request.ConversationID, request.Message, request.ExpiresIn); err != nil {
				response.Error = err.Error()
				return response
			}
			response.OK = true
			return response
		}
		if err := backend.SendMessage(ctx, request.ConversationID, request.Message); err != nil {
			response.Error = err.Error()
			return response
		}
		response.OK = true
	case "set_cover_traffic":
		backend, ok := server.backend.(coverTrafficBackend)
		if !ok {
			response.Error = "cover traffic backend is unavailable"
			return response
		}
		if request.CoverTraffic == nil {
			response.Error = "cover_traffic setting is required"
			return response
		}
		if err := backend.SetCoverTraffic(ctx, *request.CoverTraffic); err != nil {
			response.Error = err.Error()
			return response
		}
		response.OK = true
	case "send_file", "list_files", "save_file", "discard_file":
		return server.handleFile(ctx, request, response)
	default:
		response.Error = fmt.Sprintf("unsupported bridge operation %q", request.Operation)
	}
	return response
}

// handleFile serves the encrypted file transfer operations. The UI names
// files and folders by path; the file content stays in the Go process.
func (server *Server) handleFile(ctx context.Context, request Request, response Response) Response {
	backend, ok := server.backend.(fileBackend)
	if !ok {
		response.Error = "file transfer backend is unavailable"
		return response
	}
	switch request.Operation {
	case "send_file":
		if request.ConversationID <= 0 || strings.TrimSpace(request.Path) == "" {
			response.Error = "contact ID and file path are required"
			return response
		}
		transfer, err := backend.SendFile(ctx, request.ConversationID, request.Path)
		if err != nil {
			response.Error = err.Error()
			return response
		}
		response.File = &transfer
	case "list_files":
		files, err := backend.ListFiles(ctx, request.ConversationID)
		if err != nil {
			response.Error = err.Error()
			return response
		}
		if files == nil {
			files = []cwtch.FileTransfer{}
		}
		response.Files = files
	case "save_file":
		if request.TransferID == "" || strings.TrimSpace(request.Path) == "" {
			response.Error = "file transfer ID and destination folder are required"
			return response
		}
		path, err := backend.SaveFile(ctx, request.TransferID, request.Path)
		if err != nil {
			response.Error = err.Error()
			return response
		}
		response.SavedPath = path
	case "discard_file":
		if request.TransferID == "" {
			response.Error = "file transfer ID is required"
			return response
		}
		if err := backend.DiscardFile(ctx, request.TransferID); err != nil {
			response.Error = err.Error()
			return response
		}
	}
	response.OK = true
	return response
}

// UserFacing removes the name of the underlying transport library from text
// shown to the user: MOIRÉ presents a single product name.
func UserFacing(text string) string {
	if text == "" {
		return text
	}
	text = strings.ReplaceAll(text, "official Cwtch core", "MOIRÉ core")
	text = strings.ReplaceAll(text, "Cwtch", "MOIRÉ")
	return text
}

func writeEvent(writer *bufio.Writer, item cwtch.Event) error {
	item.Error = UserFacing(item.Error)
	if err := json.NewEncoder(writer).Encode(item); err != nil {
		return fmt.Errorf("encode bridge event: %w", err)
	}
	if err := writer.Flush(); err != nil {
		return fmt.Errorf("write bridge event: %w", err)
	}
	return nil
}

func nonNilProfiles(profiles []string) []string {
	if profiles == nil {
		return []string{}
	}
	return profiles
}

func nonNilContacts(contacts []cwtch.Contact) []cwtch.Contact {
	if contacts == nil {
		return []cwtch.Contact{}
	}
	return contacts
}

func nonNilMessages(messages []cwtch.Message) []cwtch.Message {
	if messages == nil {
		return []cwtch.Message{}
	}
	return messages
}

func decodeRequest(line []byte) (Request, error) {
	var request Request
	decoder := json.NewDecoder(bytes.NewReader(line))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&request); err != nil {
		return Request{}, fmt.Errorf("invalid bridge request: %w", err)
	}
	var trailing any
	if err := decoder.Decode(&trailing); err != io.EOF {
		if err == nil {
			return Request{}, fmt.Errorf("invalid bridge request: multiple JSON values")
		}
		return Request{}, fmt.Errorf("invalid bridge request: %w", err)
	}
	return request, nil
}

func writeResponse(writer *bufio.Writer, response Response) error {
	response.Error = UserFacing(response.Error)
	if err := json.NewEncoder(writer).Encode(response); err != nil {
		return fmt.Errorf("encode bridge response: %w", err)
	}
	if err := writer.Flush(); err != nil {
		return fmt.Errorf("write bridge response: %w", err)
	}
	return nil
}
