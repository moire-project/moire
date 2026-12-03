//go:build linux

package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"moire/bridge"
	"moire/cwtch"
)

type fakeBackend struct{ loads int }

func (backend *fakeBackend) CreateProfile(context.Context, string, string) (string, error) {
	return "p", nil
}
func (backend *fakeBackend) LoadProfiles(context.Context, string) ([]string, error) {
	backend.loads++
	return []string{"root"}, nil
}
func (backend *fakeBackend) ListProfiles(context.Context) ([]string, error) {
	return []string{"root"}, nil
}

func request(t *testing.T, conn net.Conn, reader *bufio.Reader, line string) map[string]any {
	t.Helper()
	if _, err := conn.Write([]byte(line + "\n")); err != nil {
		t.Fatal(err)
	}
	_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	raw, err := reader.ReadBytes('\n')
	if err != nil {
		t.Fatal(err)
	}
	var response map[string]any
	if err := json.Unmarshal(raw, &response); err != nil {
		t.Fatal(err)
	}
	return response
}

func TestControlSocketServesControllersOneAfterAnother(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, defaultSocketName)
	// A stale socket from a previous run is replaced.
	stale, err := net.Listen("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	stale.(*net.UnixListener).SetUnlinkOnClose(false)
	stale.Close()

	listener, err := listenControlSocket(path)
	if err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(path)
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("socket mode = %v, %v; want 0600", info.Mode().Perm(), err)
	}
	backend := &fakeBackend{}
	server, _ := bridge.NewServer(backend)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- serveControllers(ctx, server, listener) }()

	// Two controllers in a row: the node keeps serving after a disconnect.
	for round := 0; round < 2; round++ {
		conn, err := net.Dial("unix", path)
		if err != nil {
			t.Fatal(err)
		}
		reader := bufio.NewReader(conn)
		response := request(t, conn, reader, `{"id":"1","operation":"list_profiles"}`)
		if response["ok"] != true {
			t.Fatalf("round %d: %v", round, response)
		}
		response = request(t, conn, reader, `{"id":"2","operation":"load_profiles","password":"x"}`)
		if response["ok"] != true || backend.loads != round+1 {
			t.Fatalf("round %d: %v (loads %d)", round, response, backend.loads)
		}
		conn.Close()
	}
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("node did not stop")
	}
	if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("control socket left behind")
	}
}

func TestListenRefusesToReplaceARegularFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "not-a-socket")
	if err := os.WriteFile(path, []byte("keep me"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := listenControlSocket(path); err == nil {
		t.Fatal("a regular file was replaced by the socket")
	}
	if data, _ := os.ReadFile(path); string(data) != "keep me" {
		t.Fatal("file was modified")
	}
}

func TestReadCredential(t *testing.T) {
	if _, ok, err := readCredential("", credentialName); ok || err != nil {
		t.Fatal("no credentials directory must mean no credential")
	}
	dir := t.TempDir()
	if _, ok, err := readCredential(dir, credentialName); ok || err != nil {
		t.Fatal("a missing credential must mean no credential")
	}
	if err := os.WriteFile(filepath.Join(dir, credentialName), []byte("secret pass\n"), 0o400); err != nil {
		t.Fatal(err)
	}
	password, ok, err := readCredential(dir, credentialName)
	if err != nil || !ok || string(password) != "secret pass" {
		t.Fatalf("credential = %q %v %v", password, ok, err)
	}
	if err := os.WriteFile(filepath.Join(dir, "empty"), []byte("\n"), 0o400); err != nil {
		t.Fatal(err)
	}
	if _, _, err := readCredential(dir, "empty"); err == nil {
		t.Fatal("an empty credential was accepted")
	}
}

type fakeUnlocker struct {
	roots  []string
	opened string
}

func (f *fakeUnlocker) LoadProfiles(context.Context, string) ([]string, error) { return f.roots, nil }
func (f *fakeUnlocker) OpenProfile(_ context.Context, id string) (cwtch.ProfileInfo, error) {
	f.opened = id
	return cwtch.ProfileInfo{ID: id}, nil
}

func TestUnattendedUnlockOpensTheOnlyProfile(t *testing.T) {
	single := &fakeUnlocker{roots: []string{"root"}}
	if err := unlockSingleProfile(context.Background(), single, []byte("pw")); err != nil || single.opened != "root" {
		t.Fatalf("single profile: %v opened %q", err, single.opened)
	}
	for _, roots := range [][]string{nil, {"a", "b"}} {
		ambiguous := &fakeUnlocker{roots: roots}
		if err := unlockSingleProfile(context.Background(), ambiguous, []byte("pw")); err == nil || ambiguous.opened != "" {
			t.Fatalf("roots %v: opened %q, %v", roots, ambiguous.opened, err)
		}
	}
}

func TestControlSocketPath(t *testing.T) {
	t.Setenv("MOIRE_NODE_SOCKET", "")
	t.Setenv("RUNTIME_DIRECTORY", "/run/moire-node:/run/other")
	if path, err := controlSocketPath(); err != nil || path != "/run/moire-node/control.sock" {
		t.Fatalf("path = %q %v", path, err)
	}
	t.Setenv("MOIRE_NODE_SOCKET", "/tmp/x.sock")
	if path, _ := controlSocketPath(); path != "/tmp/x.sock" {
		t.Fatalf("override = %q", path)
	}
	t.Setenv("MOIRE_NODE_SOCKET", "")
	t.Setenv("RUNTIME_DIRECTORY", "")
	if _, err := controlSocketPath(); err == nil || !strings.Contains(err.Error(), "RuntimeDirectory") {
		t.Fatalf("no socket configured: %v", err)
	}
}
