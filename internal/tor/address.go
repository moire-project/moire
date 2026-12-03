// Package tor holds MOIRÉ's system-Tor plumbing that is independent of
// Cwtch: where the Tor control port is, and a control-port relay that keeps
// Cwtch working behind Tails' onion-grater filter.
package tor

import (
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"strings"
)

const (
	// TailsControlPort is where onion-grater listens on Tails 7.x
	// (/usr/local/lib/onion-grater: DEFAULT_LISTEN_PORT = 951). Tails' real
	// Tor control port (127.0.0.1:9052) is closed to the desktop user by the
	// firewall.
	TailsControlPort = 951
	// LegacyControlPort is the conventional Tor control port (Whonix, a
	// plain system Tor, and onion-grater on older Tails releases).
	LegacyControlPort = 9051
	// DefaultSOCKSAddress is Tails' SOCKS port for applications. It is used
	// when onion-grater refuses GETINFO net/listeners/socks.
	DefaultSOCKSAddress = "127.0.0.1:9050"

	// EnvControlAddress overrides the control port address (host:port, IP
	// literal only, so that no DNS lookup can ever happen).
	EnvControlAddress = "MOIRE_TOR_CONTROL_ADDR"
	// EnvControlPort is the older port-only override (127.0.0.1:<port>).
	EnvControlPort = "MOIRE_TOR_CONTROL_PORT"
)

// DefaultControlAddresses are tried in order when nothing is configured:
// Tails' onion-grater first, then the conventional control port.
func DefaultControlAddresses() []string {
	return []string{
		net.JoinHostPort("127.0.0.1", strconv.Itoa(TailsControlPort)),
		net.JoinHostPort("127.0.0.1", strconv.Itoa(LegacyControlPort)),
	}
}

// ControlAddresses returns the control-port addresses to try, in order.
// MOIRE_TOR_CONTROL_ADDR wins (one host:port, or several separated by commas,
// tried in that order, e.g. "127.0.0.1:9051,127.0.0.1:951"), then
// MOIRE_TOR_CONTROL_PORT; an explicit setting is used alone (no implicit
// fallback). getenv is os.Getenv in production.
func ControlAddresses(getenv func(string) string) ([]string, error) {
	if value := strings.TrimSpace(getenv(EnvControlAddress)); value != "" {
		var addresses []string
		seen := map[string]bool{}
		for _, part := range strings.Split(value, ",") {
			if strings.TrimSpace(part) == "" {
				continue
			}
			address, err := ParseControlAddress(part)
			if err != nil {
				return nil, fmt.Errorf("invalid %s: %w", EnvControlAddress, err)
			}
			if !seen[address] {
				seen[address] = true
				addresses = append(addresses, address)
			}
		}
		if len(addresses) == 0 {
			return nil, fmt.Errorf("invalid %s %q", EnvControlAddress, value)
		}
		return addresses, nil
	}
	if value := strings.TrimSpace(getenv(EnvControlPort)); value != "" {
		port, err := strconv.Atoi(value)
		if err != nil || port <= 0 || port > 65535 {
			return nil, fmt.Errorf("invalid %s %q", EnvControlPort, value)
		}
		return []string{net.JoinHostPort("127.0.0.1", strconv.Itoa(port))}, nil
	}
	return DefaultControlAddresses(), nil
}

// ParseControlAddress validates host:port. The host must be an IP literal:
// resolving a name could send a DNS query outside Tor.
func ParseControlAddress(value string) (string, error) {
	host, portText, err := net.SplitHostPort(strings.TrimSpace(value))
	if err != nil {
		return "", fmt.Errorf("%q is not host:port: %w", value, err)
	}
	ip, err := netip.ParseAddr(host)
	if err != nil || ip.Zone() != "" {
		return "", fmt.Errorf("%q: the host must be an IP address, not a name", value)
	}
	port, err := strconv.Atoi(portText)
	if err != nil || port <= 0 || port > 65535 {
		return "", fmt.Errorf("%q: invalid port", value)
	}
	return net.JoinHostPort(ip.String(), strconv.Itoa(port)), nil
}
