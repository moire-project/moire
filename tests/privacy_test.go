package tests

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"

	"moire/cwtch"
	"moire/privacy"
)

func TestPortablePathsStayBesideExecutable(t *testing.T) {
	t.Setenv("MOIRE_DATA_DIR", "")
	root, err := os.MkdirTemp(".", ".moire-portable-test-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := os.RemoveAll(root); err != nil {
			t.Errorf("remove test directory: %v", err)
		}
	})

	executable := filepath.Join(root, "moire.exe")
	paths, err := privacy.EnsurePortablePaths(executable)
	if err != nil {
		t.Fatal(err)
	}
	wantRoot, err := filepath.Abs(filepath.Join(root, "data"))
	if err != nil {
		t.Fatal(err)
	}
	if paths.Root != wantRoot {
		t.Fatalf("portable root = %q, want %q", paths.Root, wantRoot)
	}
	for _, directory := range []string{paths.Root, paths.Profiles, paths.Databases, paths.Tor} {
		info, err := os.Stat(directory)
		if err != nil {
			t.Fatalf("stat portable directory %q: %v", directory, err)
		}
		if !info.IsDir() {
			t.Fatalf("portable path %q is not a directory", directory)
		}
	}
}

func TestPortablePathsAllowExecutableRelativeDataDirectory(t *testing.T) {
	root, err := os.MkdirTemp(".", ".moire-data-dir-test-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := os.RemoveAll(root); err != nil {
			t.Errorf("remove test directory: %v", err)
		}
	})
	t.Setenv("MOIRE_DATA_DIR", "./data-test2")

	executable := filepath.Join(root, "moire")
	paths, err := privacy.PathsBesideExecutable(executable)
	if err != nil {
		t.Fatal(err)
	}
	wantRoot, err := filepath.Abs(filepath.Join(root, "data-test2"))
	if err != nil {
		t.Fatal(err)
	}
	if paths.Root != wantRoot {
		t.Fatalf("configured data root = %q, want %q", paths.Root, wantRoot)
	}
}

func TestExistingTorModeRequiresLoopbackSOCKS5(t *testing.T) {
	if _, err := privacy.StartTor(nil, privacy.TorConfig{
		Mode:         privacy.TorExisting,
		SOCKSAddress: "127.0.0.1:9050",
	}); err == nil {
		t.Fatal("Tor startup accepted a nil context")
	}

	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()

	go func() {
		connection, err := listener.Accept()
		if err != nil {
			return
		}
		defer connection.Close()
		methods := make([]byte, 3)
		if _, err := io.ReadFull(connection, methods); err != nil {
			return
		}
		_, _ = connection.Write([]byte{5, 0})
	}()

	session, err := privacy.StartTor(context.Background(), privacy.TorConfig{
		Mode:         privacy.TorExisting,
		SOCKSAddress: listener.Addr().String(),
	})
	if err != nil {
		t.Fatal(err)
	}
	if session.SOCKSAddress() != listener.Addr().String() {
		t.Fatalf("SOCKS address = %q, want %q", session.SOCKSAddress(), listener.Addr())
	}
	session.Close()

	if _, err := privacy.StartTor(context.Background(), privacy.TorConfig{
		Mode:         privacy.TorExisting,
		SOCKSAddress: "192.0.2.1:9050",
	}); err == nil {
		t.Fatal("remote SOCKS proxy was accepted")
	}
	if _, err := privacy.StartTor(context.Background(), privacy.TorConfig{
		Mode:         privacy.TorExisting,
		SOCKSAddress: "localhost:9050",
	}); err == nil {
		t.Fatal("hostname SOCKS proxy was accepted")
	}
}

func TestTorRejectsUnavailableProxyWithoutDirectFallback(t *testing.T) {
	directListener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer directListener.Close()

	directHits := make(chan struct{}, 1)
	directServer := &http.Server{Handler: http.HandlerFunc(func(writer http.ResponseWriter, _ *http.Request) {
		directHits <- struct{}{}
		writer.WriteHeader(http.StatusNoContent)
	})}
	go func() {
		_ = directServer.Serve(directListener)
	}()
	defer directServer.Close()

	unavailable, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	proxyAddress := unavailable.Addr().String()
	if err := unavailable.Close(); err != nil {
		t.Fatal(err)
	}

	client, err := privacy.NewSOCKSHTTPClient(proxyAddress, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer client.CloseIdleConnections()

	_, err = client.Get("http://" + directListener.Addr().String())
	if err == nil {
		t.Fatal("request unexpectedly succeeded with an unavailable Tor proxy")
	}
	select {
	case <-directHits:
		t.Fatal("request escaped directly instead of failing closed")
	default:
	}
}

func TestSOCKSTransportSendsHostnamesToProxy(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()

	type proxyResult struct {
		host string
		err  error
	}
	result := make(chan proxyResult, 1)
	go func() {
		connection, err := listener.Accept()
		if err != nil {
			result <- proxyResult{err: err}
			return
		}
		defer connection.Close()

		greeting := make([]byte, 3)
		if _, err := io.ReadFull(connection, greeting); err != nil {
			result <- proxyResult{err: err}
			return
		}
		if _, err := connection.Write([]byte{5, 0}); err != nil {
			result <- proxyResult{err: err}
			return
		}

		header := make([]byte, 4)
		if _, err := io.ReadFull(connection, header); err != nil {
			result <- proxyResult{err: err}
			return
		}
		if header[3] != 3 {
			result <- proxyResult{err: fmt.Errorf("SOCKS address type = %d, want domain", header[3])}
			return
		}
		length := make([]byte, 1)
		if _, err := io.ReadFull(connection, length); err != nil {
			result <- proxyResult{err: err}
			return
		}
		host := make([]byte, int(length[0]))
		if _, err := io.ReadFull(connection, host); err != nil {
			result <- proxyResult{err: err}
			return
		}
		port := make([]byte, 2)
		if _, err := io.ReadFull(connection, port); err != nil {
			result <- proxyResult{err: err}
			return
		}
		result <- proxyResult{host: string(host)}
		_, _ = connection.Write([]byte{5, 4, 0, 1, 0, 0, 0, 0, 0, 0})
	}()

	client, err := privacy.NewSOCKSHTTPClient(listener.Addr().String(), time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer client.CloseIdleConnections()

	if _, err := client.Get("http://peer.example.onion"); err == nil {
		t.Fatal("request unexpectedly succeeded after the SOCKS proxy refused it")
	}
	select {
	case observed := <-result:
		if observed.err != nil {
			t.Fatal(observed.err)
		}
		if observed.host != "peer.example.onion" {
			t.Fatalf("SOCKS hostname = %q, want peer.example.onion", observed.host)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("SOCKS proxy did not receive the destination hostname")
	}
}

func TestCwtchEngineRequiresCoreAndTorBeforeWritingData(t *testing.T) {
	root, err := os.MkdirTemp(".", ".moire-engine-test-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := os.RemoveAll(root); err != nil {
			t.Errorf("remove test directory: %v", err)
		}
	})

	executable := filepath.Join(root, "moire.exe")
	engine, err := cwtch.NewEngine(executable, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := engine.Start(context.Background(), "tor.exe"); err != cwtch.ErrCoreUnavailable {
		t.Fatalf("Start error = %v, want %v", err, cwtch.ErrCoreUnavailable)
	}
	if _, err := os.Stat(engine.Paths().Root); !os.IsNotExist(err) {
		t.Fatalf("engine wrote data before a real Cwtch core was configured: %v", err)
	}
	if _, err := engine.ProfileDirectory("../escape"); err == nil {
		t.Fatal("profile traversal ID was accepted")
	}
}
