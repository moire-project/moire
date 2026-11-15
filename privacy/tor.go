package privacy

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"
)

type TorMode string

const (
	TorManaged  TorMode = "managed"
	TorExisting TorMode = "existing"
)

type TorConfig struct {
	Mode           TorMode
	SOCKSAddress   string
	TorExecutable  string
	DataDirectory  string
	StartupTimeout time.Duration
}

type TorSession struct {
	socksAddress string
	cancel       context.CancelFunc
	done         <-chan error
	closeOnce    sync.Once
}

func StartTor(ctx context.Context, config TorConfig) (*TorSession, error) {
	if ctx == nil {
		return nil, fmt.Errorf("Tor startup context is required")
	}
	address, err := validateSOCKSAddress(config.SOCKSAddress)
	if err != nil {
		return nil, err
	}

	switch config.Mode {
	case TorExisting:
		if err := probeSOCKS(ctx, address); err != nil {
			return nil, fmt.Errorf("configured Tor SOCKS listener is unavailable: %w", err)
		}
		return &TorSession{socksAddress: address}, nil
	case TorManaged:
		return startManagedTor(ctx, config, address)
	default:
		return nil, fmt.Errorf("unsupported Tor mode %q", config.Mode)
	}
}

func (session *TorSession) SOCKSAddress() string {
	if session == nil {
		return ""
	}
	return session.socksAddress
}

func (session *TorSession) Close() {
	if session == nil {
		return
	}

	session.closeOnce.Do(func() {
		if session.cancel == nil {
			return
		}
		session.cancel()
		if session.done != nil {
			<-session.done
		}
	})
}

func startManagedTor(ctx context.Context, config TorConfig, address string) (*TorSession, error) {
	if config.TorExecutable == "" {
		return nil, fmt.Errorf("Tor executable path is required for managed mode")
	}
	if config.DataDirectory == "" {
		return nil, fmt.Errorf("portable Tor data directory is required for managed mode")
	}

	dataDirectory, err := filepath.Abs(config.DataDirectory)
	if err != nil {
		return nil, fmt.Errorf("resolve Tor data directory: %w", err)
	}
	if err := os.MkdirAll(dataDirectory, 0700); err != nil {
		return nil, fmt.Errorf("create Tor data directory %q: %w", dataDirectory, err)
	}
	if _, err := exec.LookPath(config.TorExecutable); err != nil {
		return nil, fmt.Errorf("find Tor executable: %w", err)
	}

	torrcPath := filepath.Join(dataDirectory, "torrc")
	torrc := strings.Join([]string{
		"DataDirectory " + strconv.Quote(dataDirectory),
		"SocksPort " + address,
		"ClientOnly 1",
		"ControlPort 0",
		"ORPort 0",
		"DirPort 0",
		"AvoidDiskWrites 1",
		"Log notice stdout",
		"",
	}, "\n")
	if err := os.WriteFile(torrcPath, []byte(torrc), 0600); err != nil {
		return nil, fmt.Errorf("write portable Tor configuration: %w", err)
	}

	processCtx, cancel := context.WithCancel(ctx)
	command := exec.CommandContext(processCtx, config.TorExecutable, "-f", torrcPath)
	command.Stdout = io.Discard
	command.Stderr = io.Discard
	if err := command.Start(); err != nil {
		cancel()
		return nil, fmt.Errorf("start Tor process: %w", err)
	}

	done := make(chan error, 1)
	go func() {
		done <- command.Wait()
		close(done)
	}()

	timeout := config.StartupTimeout
	if timeout <= 0 {
		timeout = 45 * time.Second
	}
	deadline := time.NewTimer(timeout)
	defer deadline.Stop()
	ticker := time.NewTicker(100 * time.Millisecond)
	defer ticker.Stop()

	for {
		if err := probeSOCKS(ctx, address); err == nil {
			return &TorSession{socksAddress: address, cancel: cancel, done: done}, nil
		}

		select {
		case err := <-done:
			cancel()
			if err == nil {
				return nil, fmt.Errorf("Tor process exited before its SOCKS listener became ready")
			}
			return nil, fmt.Errorf("Tor process exited before its SOCKS listener became ready: %w", err)
		case <-ctx.Done():
			cancel()
			<-done
			return nil, fmt.Errorf("wait for Tor SOCKS listener: %w", ctx.Err())
		case <-deadline.C:
			cancel()
			<-done
			return nil, fmt.Errorf("Tor SOCKS listener %s did not become ready within %s", address, timeout)
		case <-ticker.C:
		}
	}
}

func validateSOCKSAddress(address string) (string, error) {
	if address == "" {
		return "", fmt.Errorf("Tor SOCKS address is required")
	}
	host, portText, err := net.SplitHostPort(address)
	if err != nil {
		return "", fmt.Errorf("invalid Tor SOCKS address %q: %w", address, err)
	}
	port, err := strconv.Atoi(portText)
	if err != nil || port < 1 || port > 65535 {
		return "", fmt.Errorf("invalid Tor SOCKS port %q", portText)
	}
	ip := net.ParseIP(host)
	if ip == nil || !ip.IsLoopback() {
		return "", fmt.Errorf("Tor SOCKS address must be a loopback IP literal; refusing proxy host %q", host)
	}
	return net.JoinHostPort(host, strconv.Itoa(port)), nil
}

func probeSOCKS(ctx context.Context, address string) error {
	dialer := net.Dialer{Timeout: 2 * time.Second}
	connection, err := dialer.DialContext(ctx, "tcp", address)
	if err != nil {
		return err
	}
	defer connection.Close()

	if err := connection.SetDeadline(time.Now().Add(2 * time.Second)); err != nil {
		return err
	}
	if _, err := connection.Write([]byte{5, 1, 0}); err != nil {
		return err
	}
	response := make([]byte, 2)
	if _, err := io.ReadFull(connection, response); err != nil {
		return err
	}
	if response[0] != 5 || response[1] != 0 {
		return fmt.Errorf("SOCKS listener rejected unauthenticated SOCKS5")
	}
	return nil
}

func NewSOCKSHTTPClient(address string, timeout time.Duration) (*http.Client, error) {
	validatedAddress, err := validateSOCKSAddress(address)
	if err != nil {
		return nil, err
	}
	transport := &http.Transport{
		Proxy: nil,
		DialContext: func(ctx context.Context, network, destination string) (net.Conn, error) {
			return dialSOCKS(ctx, validatedAddress, network, destination)
		},
	}
	return &http.Client{Transport: transport, Timeout: timeout}, nil
}

func dialSOCKS(ctx context.Context, proxyAddress, network, destination string) (net.Conn, error) {
	if network != "tcp" && network != "tcp4" && network != "tcp6" {
		return nil, fmt.Errorf("unsupported network %q for Tor SOCKS transport", network)
	}
	host, portText, err := net.SplitHostPort(destination)
	if err != nil {
		return nil, fmt.Errorf("invalid destination %q: %w", destination, err)
	}
	port, err := strconv.Atoi(portText)
	if err != nil || port < 1 || port > 65535 {
		return nil, fmt.Errorf("invalid destination port %q", portText)
	}

	connection, err := (&net.Dialer{}).DialContext(ctx, "tcp", proxyAddress)
	if err != nil {
		return nil, fmt.Errorf("connect to configured Tor SOCKS listener: %w", err)
	}
	fail := func(err error) (net.Conn, error) {
		_ = connection.Close()
		return nil, err
	}
	stopClose := context.AfterFunc(ctx, func() { _ = connection.Close() })
	defer stopClose()

	if err := connection.SetDeadline(time.Now().Add(15 * time.Second)); err != nil {
		return fail(err)
	}
	if _, err := connection.Write([]byte{5, 1, 0}); err != nil {
		return fail(fmt.Errorf("negotiate Tor SOCKS5 connection: %w", err))
	}
	method := make([]byte, 2)
	if _, err := io.ReadFull(connection, method); err != nil {
		return fail(fmt.Errorf("read Tor SOCKS5 method response: %w", err))
	}
	if method[0] != 5 || method[1] != 0 {
		return fail(fmt.Errorf("Tor SOCKS listener rejected unauthenticated SOCKS5"))
	}

	request := []byte{5, 1, 0}
	ip := net.ParseIP(host)
	switch {
	case ip == nil:
		if len(host) == 0 || len(host) > 255 {
			return fail(fmt.Errorf("invalid SOCKS destination hostname"))
		}
		request = append(request, 3, byte(len(host)))
		request = append(request, host...)
	case ip.To4() != nil:
		request = append(request, 1)
		request = append(request, ip.To4()...)
	default:
		request = append(request, 4)
		request = append(request, ip.To16()...)
	}
	request = append(request, byte(port>>8), byte(port))
	if _, err := connection.Write(request); err != nil {
		return fail(fmt.Errorf("request Tor SOCKS connection: %w", err))
	}

	header := make([]byte, 4)
	if _, err := io.ReadFull(connection, header); err != nil {
		return fail(fmt.Errorf("read Tor SOCKS connection response: %w", err))
	}
	if header[0] != 5 || header[1] != 0 {
		return fail(fmt.Errorf("Tor SOCKS connection failed with status %d", header[1]))
	}
	switch header[3] {
	case 1:
		_, err = io.CopyN(io.Discard, connection, 4+2)
	case 3:
		var length [1]byte
		if _, err = io.ReadFull(connection, length[:]); err == nil {
			_, err = io.CopyN(io.Discard, connection, int64(length[0])+2)
		}
	case 4:
		_, err = io.CopyN(io.Discard, connection, 16+2)
	default:
		err = fmt.Errorf("Tor SOCKS listener returned an invalid address type")
	}
	if err != nil {
		return fail(fmt.Errorf("read Tor SOCKS bound address: %w", err))
	}
	if err := connection.SetDeadline(time.Time{}); err != nil {
		return fail(err)
	}
	return connection, nil
}
