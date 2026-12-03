package bridge

import (
	"bytes"
	"context"
	"encoding/json"
	"strings"
	"testing"

	"moire/cwtch"
)

type fakeFileBackend struct {
	fakeMessagingBackend
	sentContact int
	sentPath    string
	savedID     string
	savedDir    string
	discarded   string
}

func (backend *fakeFileBackend) SendFile(_ context.Context, contactID int, path string) (cwtch.FileTransfer, error) {
	backend.sentContact, backend.sentPath = contactID, path
	return cwtch.FileTransfer{ID: "t1", ConversationID: contactID, Name: "a.pdf", Outgoing: true, Status: "queued"}, nil
}

func (backend *fakeFileBackend) ListFiles(_ context.Context, contactID int) ([]cwtch.FileTransfer, error) {
	if contactID == 9 {
		return nil, nil
	}
	return []cwtch.FileTransfer{{ID: "t2", ConversationID: contactID, Name: "b.zip", Status: "ready", Chunks: 3, Done: 3}}, nil
}

func (backend *fakeFileBackend) SaveFile(_ context.Context, id, directory string) (string, error) {
	backend.savedID, backend.savedDir = id, directory
	return directory + "/b.zip", nil
}

func (backend *fakeFileBackend) DiscardFile(_ context.Context, id string) error {
	backend.discarded = id
	return nil
}

func TestServerRoutesFileTransferRequests(t *testing.T) {
	backend := &fakeFileBackend{fakeMessagingBackend: fakeMessagingBackend{events: make(chan cwtch.Event)}}
	server, err := NewServer(backend)
	if err != nil {
		t.Fatal(err)
	}
	input := strings.Join([]string{
		`{"id":"1","operation":"send_file","conversation_id":2,"path":"/home/amnesia/a.pdf"}`,
		`{"id":"2","operation":"list_files","conversation_id":2}`,
		`{"id":"3","operation":"save_file","transfer_id":"t2","path":"/home/amnesia/Persistent"}`,
		`{"id":"4","operation":"discard_file","transfer_id":"t3"}`,
		`{"id":"5","operation":"send_file","conversation_id":2}`,
		`{"id":"6","operation":"save_file","transfer_id":"t2"}`,
		`{"id":"7","operation":"discard_file"}`,
		`{"id":"8","operation":"list_files","conversation_id":9}`,
		"",
	}, "\n")
	var output bytes.Buffer
	if err := server.Serve(context.Background(), strings.NewReader(input), &output); err != nil {
		t.Fatal(err)
	}
	responses := map[string]map[string]any{}
	for _, line := range strings.Split(strings.TrimSpace(output.String()), "\n") {
		var response map[string]any
		if err := json.Unmarshal([]byte(line), &response); err != nil {
			t.Fatal(err)
		}
		responses[response["id"].(string)] = response
	}
	for _, id := range []string{"1", "2", "3", "4", "8"} {
		if responses[id]["ok"] != true {
			t.Fatalf("request %s failed: %v", id, responses[id])
		}
	}
	for _, id := range []string{"5", "6", "7"} {
		if responses[id]["ok"] == true || responses[id]["error"] == "" {
			t.Fatalf("invalid request %s accepted: %v", id, responses[id])
		}
	}
	if file := responses["1"]["file"].(map[string]any); file["id"] != "t1" || file["outgoing"] != true {
		t.Fatalf("send_file response: %v", responses["1"])
	}
	if files := responses["2"]["files"].([]any); len(files) != 1 || files[0].(map[string]any)["status"] != "ready" {
		t.Fatalf("list_files response: %v", responses["2"])
	}
	if files, ok := responses["8"]["files"].([]any); !ok || len(files) != 0 {
		t.Fatalf("empty list_files must be an array: %v", responses["8"])
	}
	if responses["3"]["saved_path"] != "/home/amnesia/Persistent/b.zip" {
		t.Fatalf("save_file response: %v", responses["3"])
	}
	if backend.sentContact != 2 || backend.sentPath != "/home/amnesia/a.pdf" ||
		backend.savedID != "t2" || backend.savedDir != "/home/amnesia/Persistent" || backend.discarded != "t3" {
		t.Fatalf("file requests not forwarded: %+v", backend)
	}
}

func TestServerReportsMissingFileBackend(t *testing.T) {
	server, _ := NewServer(&fakeBackend{})
	var output bytes.Buffer
	input := `{"id":"1","operation":"list_files"}` + "\n"
	if err := server.Serve(context.Background(), strings.NewReader(input), &output); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(output.String(), "file transfer backend is unavailable") {
		t.Fatalf("output: %s", output.String())
	}
}
