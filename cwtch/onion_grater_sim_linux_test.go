//go:build linux

package cwtch

// Strict simulator of Tails 7.17.1's onion-grater (/usr/local/lib/onion-grater)
// on 127.0.0.1:951, loaded with the exact profile that
// packaging/tails/setup-tails-onion-grater.sh installs. It reproduces the
// parts of onion-grater that decide what MOIRÉ may do:
//
//   - a filter applies when BOTH `apparmor-profiles` (for an unconfined
//     client: /proc/PID/exe) and `users` match the process that owns the
//     client socket, found through /proc/net/tcp and /proc/PID/fd (psutil);
//     otherwise the session gets an empty filter;
//   - a command is allowed when re.match(pattern + "$", args) matches one of
//     its rules (emulated here as ^(?:pattern$)), else "510 Command filtered";
//   - PROTOCOLINFO answers METHODS=NULL, AUTHENTICATE always succeeds,
//     SETEVENTS is filtered unless the event is allowed;
//   - `response` rules rewrite the matching reply lines.
//
// The test binary itself is the client, so it plays moire-bridge: the
// profile is rendered for this executable. Binding port 951 needs a new user
// and network namespace; the test re-executes itself there.

import (
	"bufio"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base32"
	"encoding/base64"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"
	"gopkg.in/yaml.v3"
)

const onionGraterSimChild = "MOIRE_ONION_GRATER_SIM_CHILD"

func TestTailsOnionGraterSimulatorOn951(t *testing.T) {
	if os.Getenv(onionGraterSimChild) == "1" {
		runOnionGraterSimulation(t)
		return
	}
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(exe, "-test.run=^TestTailsOnionGraterSimulatorOn951$", "-test.v", "-test.count=1")
	cmd.Env = append(os.Environ(), onionGraterSimChild+"=1")
	cmd.SysProcAttr = &syscall.SysProcAttr{
		Cloneflags:  syscall.CLONE_NEWUSER | syscall.CLONE_NEWNET,
		UidMappings: []syscall.SysProcIDMap{{ContainerID: os.Getuid(), HostID: os.Getuid(), Size: 1}},
		GidMappings: []syscall.SysProcIDMap{{ContainerID: os.Getgid(), HostID: os.Getgid(), Size: 1}},
		AmbientCaps: []uintptr{unix.CAP_NET_BIND_SERVICE, unix.CAP_NET_ADMIN},
	}
	output, err := cmd.CombinedOutput()
	if err != nil && !strings.Contains(string(output), "=== RUN") {
		t.Skipf("unprivileged user namespaces are unavailable, cannot bind port 951: %v %s", err, output)
	}
	if err == nil && strings.Contains(string(output), "--- SKIP: TestTailsOnionGraterSimulatorOn951") {
		t.Skipf("onion-grater simulation unavailable in this environment:\n%s", output)
	}
	t.Logf("simulation in a private network namespace:\n%s", output)
	if err != nil || !strings.Contains(string(output), "--- PASS: TestTailsOnionGraterSimulatorOn951") {
		t.Fatalf("onion-grater simulation failed: %v", err)
	}
}

// --- onion-grater filter model -------------------------------------------

type ogRule struct {
	pattern  *regexp.Regexp
	response []ogRewrite
}

type ogRewrite struct {
	pattern     *regexp.Regexp
	replacement string
}

type ogFilter struct {
	profiles []string
	users    []string
	commands map[string][]ogRule
}

// pythonMatch emulates re.match(pattern + "$", s).
func pythonMatch(pattern string) *regexp.Regexp {
	return regexp.MustCompile(`^(?:` + pattern + `$)`)
}

func parseOnionGraterProfile(t *testing.T, data []byte) []ogFilter {
	t.Helper()
	var raw []map[string]any
	if err := yaml.Unmarshal(data, &raw); err != nil {
		t.Fatalf("profile is not valid YAML: %v\n%s", err, data)
	}
	strs := func(v any) []string {
		var out []string
		list, _ := v.([]any)
		for _, item := range list {
			out = append(out, fmt.Sprint(item))
		}
		return out
	}
	var filters []ogFilter
	for _, entry := range raw {
		filter := ogFilter{profiles: strs(entry["apparmor-profiles"]), users: strs(entry["users"]), commands: map[string][]ogRule{}}
		commands, _ := entry["commands"].(map[string]any)
		for command, rules := range commands {
			list, _ := rules.([]any)
			for _, rule := range list {
				switch value := rule.(type) {
				case string:
					filter.commands[strings.ToUpper(command)] = append(filter.commands[strings.ToUpper(command)], ogRule{pattern: pythonMatch(value)})
				case map[string]any:
					parsed := ogRule{pattern: pythonMatch(fmt.Sprint(value["pattern"]))}
					responses, _ := value["response"].([]any)
					for _, response := range responses {
						r := response.(map[string]any)
						parsed.response = append(parsed.response, ogRewrite{
							pattern:     pythonMatch(fmt.Sprint(r["pattern"])),
							replacement: fmt.Sprint(r["replacement"]),
						})
					}
					filter.commands[strings.ToUpper(command)] = append(filter.commands[strings.ToUpper(command)], parsed)
				}
			}
		}
		filters = append(filters, filter)
	}
	return filters
}

func (filter ogFilter) matches(exe, username string) bool {
	in := func(list []string, value string) bool {
		for _, candidate := range list {
			if candidate == value || candidate == "*" {
				return true
			}
		}
		return false
	}
	return in(filter.profiles, exe) && in(filter.users, username)
}

// --- client identification (psutil.net_connections + Process.exe) -------

func procNetTCPAddress(address *net.TCPAddr) string {
	ip := address.IP.To4()
	return fmt.Sprintf("%02X%02X%02X%02X:%04X", ip[3], ip[2], ip[1], ip[0], address.Port)
}

func pidOwningLocalAddress(address *net.TCPAddr) (int, error) {
	content, err := os.ReadFile("/proc/net/tcp")
	if err != nil {
		return 0, err
	}
	want := procNetTCPAddress(address)
	inode := ""
	for _, line := range strings.Split(string(content), "\n")[1:] {
		fields := strings.Fields(line)
		if len(fields) > 9 && fields[1] == want {
			inode = fields[9]
		}
	}
	if inode == "" {
		return 0, fmt.Errorf("no socket for %s", want)
	}
	target := "socket:[" + inode + "]"
	procs, _ := filepath.Glob("/proc/[0-9]*")
	for _, proc := range procs {
		fds, _ := filepath.Glob(proc + "/fd/*")
		for _, fd := range fds {
			if link, err := os.Readlink(fd); err == nil && link == target {
				return strconv.Atoi(filepath.Base(proc))
			}
		}
	}
	return 0, fmt.Errorf("no process owns socket %s", inode)
}

func processIdentity(pid int) (exe, username string, err error) {
	exe, err = os.Readlink(fmt.Sprintf("/proc/%d/exe", pid))
	if err != nil {
		return "", "", err
	}
	status, err := os.ReadFile(fmt.Sprintf("/proc/%d/status", pid))
	if err != nil {
		return "", "", err
	}
	for _, line := range strings.Split(string(status), "\n") {
		if fields := strings.Fields(line); len(fields) > 1 && fields[0] == "Uid:" {
			if account, err := user.LookupId(fields[1]); err == nil {
				return exe, account.Username, nil
			}
			return exe, fields[1], nil
		}
	}
	return exe, "", errors.New("no Uid in status")
}

// --- the simulated onion-grater + Tor ------------------------------------

type onionGraterSim struct {
	t        *testing.T
	listener net.Listener
	mu       sync.Mutex
	filters  []ogFilter
	log      []string
	onions   map[string]bool
}

func (sim *onionGraterSim) setFilters(filters []ogFilter) {
	sim.mu.Lock()
	defer sim.mu.Unlock()
	sim.filters = filters
}

func (sim *onionGraterSim) reset() {
	sim.mu.Lock()
	defer sim.mu.Unlock()
	sim.log = nil
}

func (sim *onionGraterSim) record(entry string) {
	sim.mu.Lock()
	defer sim.mu.Unlock()
	sim.log = append(sim.log, entry)
}

func (sim *onionGraterSim) entries(prefix string) []string {
	sim.mu.Lock()
	defer sim.mu.Unlock()
	var out []string
	for _, entry := range sim.log {
		if strings.HasPrefix(entry, prefix) {
			out = append(out, entry)
		}
	}
	return out
}

func (sim *onionGraterSim) serve() {
	for {
		conn, err := sim.listener.Accept()
		if err != nil {
			return
		}
		go sim.handle(conn)
	}
}

// torReply is what Tails 7.17.1's Tor (0.4.9.16) answers to an allowed
// command.
func (sim *onionGraterSim) torReply(command, args string) string {
	switch command + " " + args {
	case "GETINFO version":
		return "250-version=0.4.9.16\r\n250 OK\r\n"
	case "GETINFO status/circuit-established":
		return "250-status/circuit-established=1\r\n250 OK\r\n"
	case "GETINFO status/bootstrap-phase":
		return "250-status/bootstrap-phase=NOTICE BOOTSTRAP PROGRESS=100 TAG=done SUMMARY=\"Done\"\r\n250 OK\r\n"
	case "GETINFO network-liveness":
		return "250-network-liveness=up\r\n250 OK\r\n"
	case "GETINFO net/listeners/socks":
		// Tails' torrc: every SocksPort it opens.
		return "250-net/listeners/socks=\"127.0.0.1:9050\" \"127.0.0.1:9062\" \"127.0.0.1:9063\" \"10.200.1.1:9050\" \"unix:/run/tor/socks\"\r\n250 OK\r\n"
	case "GETCONF DisableNetwork":
		return "250 DisableNetwork=0\r\n"
	}
	switch command {
	case "ADD_ONION":
		blob := strings.TrimPrefix(strings.Fields(args)[0], "ED25519-V3:")
		key, err := base64.StdEncoding.DecodeString(blob)
		if err != nil || len(key) != 64 {
			return "512 Failed to decode ED25519-V3 key\r\n"
		}
		id := make([]byte, 35)
		_, _ = rand.Read(id)
		serviceID := strings.ToLower(base32.StdEncoding.EncodeToString(id))[:56]
		sim.mu.Lock()
		sim.onions[serviceID] = true
		sim.mu.Unlock()
		return "250-ServiceID=" + serviceID + "\r\n250 OK\r\n"
	case "DEL_ONION":
		sim.mu.Lock()
		defer sim.mu.Unlock()
		if !sim.onions[args] {
			return "552 Unknown Onion Service id\r\n"
		}
		delete(sim.onions, args)
		return "250 OK\r\n"
	}
	return "510 Unrecognized command\r\n"
}

func (sim *onionGraterSim) handle(conn net.Conn) {
	defer conn.Close()
	pid, err := pidOwningLocalAddress(conn.RemoteAddr().(*net.TCPAddr))
	if err != nil {
		sim.t.Errorf("onion-grater could not identify the client: %v", err)
		return
	}
	exe, username, err := processIdentity(pid)
	if err != nil {
		sim.t.Errorf("onion-grater could not read the client: %v", err)
		return
	}
	sim.mu.Lock()
	var matched []ogFilter
	for _, filter := range sim.filters {
		if filter.matches(exe, username) {
			matched = append(matched, filter)
		}
	}
	sim.mu.Unlock()
	if len(matched) > 1 {
		sim.t.Errorf("multiple filters matched %s", exe)
		return
	}
	allowed := map[string][]ogRule{}
	name := "None"
	if len(matched) == 1 {
		allowed, name = matched[0].commands, "moire"
	}
	sim.record(fmt.Sprintf("connect %s (pid: %d, user: %s, filter: %s)", exe, pid, username, name))
	reader := bufio.NewReader(conn)
	for {
		line, err := reader.ReadString('\n')
		if err != nil {
			return
		}
		match := regexp.MustCompile(`^(\S+)(\s*)([^\r\n]*)\r?\n$`).FindStringSubmatch(line)
		if strings.TrimSpace(line) == "" || match == nil {
			continue
		}
		command, args := strings.ToUpper(match[1]), match[3]
		reply := ""
		switch command {
		case "PROTOCOLINFO":
			reply = "250-PROTOCOLINFO 1\r\n250-AUTH METHODS=NULL\r\n250-VERSION Tor=\"0.4.9.16\"\r\n250 OK\r\n"
		case "AUTHENTICATE":
			reply = "250 OK\r\n"
		case "QUIT":
			_, _ = conn.Write([]byte("250 closing connection\r\n"))
			return
		case "SETEVENTS":
			reply = "510 Command filtered\r\n" // the profile allows no events
		default:
			var rule *ogRule
			for i := range allowed[command] {
				if allowed[command][i].pattern.MatchString(args) {
					rule = &allowed[command][i]
					break
				}
			}
			if rule == nil {
				sim.record("filtered " + command + " " + args)
				reply = "510 Command filtered\r\n"
				break
			}
			sim.record("allowed " + command + " " + args)
			reply = sim.torReply(command, args)
			if len(rule.response) > 0 {
				lines := strings.Split(strings.TrimSpace(reply), "\r\n")
				for i, l := range lines {
					for _, rewrite := range rule.response {
						if rewrite.pattern.MatchString(l) {
							lines[i] = rewrite.replacement
							break
						}
					}
				}
				reply = strings.Join(lines, "\r\n") + "\r\n"
			}
		}
		if _, err := conn.Write([]byte(reply)); err != nil {
			return
		}
	}
}

func bringLoopbackUp(t *testing.T) {
	t.Helper()
	fd, err := unix.Socket(unix.AF_INET, unix.SOCK_DGRAM, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(fd)
	ifr, err := unix.NewIfreq("lo")
	if err != nil {
		t.Fatal(err)
	}
	if err := unix.IoctlIfreq(fd, unix.SIOCGIFFLAGS, ifr); err != nil {
		t.Fatal(err)
	}
	ifr.SetUint16(ifr.Uint16() | unix.IFF_UP)
	if err := unix.IoctlIfreq(fd, unix.SIOCSIFFLAGS, ifr); err != nil {
		if errors.Is(err, unix.EPERM) || errors.Is(err, unix.EACCES) {
			// The namespace was created but grants no CAP_NET_ADMIN, e.g.
			// Ubuntu 24.04's AppArmor restriction on unprivileged user
			// namespaces (GitHub-hosted runners): the simulation cannot run.
			t.Skipf("user namespace without network administration (bring lo up: %v)", err)
		}
		t.Fatalf("bring lo up: %v", err)
	}
}

// renderProfile runs the packaged helper with --print for executable exe
// and user name.
func renderProfile(t *testing.T, exe, name string) []byte {
	t.Helper()
	script, err := filepath.Abs(filepath.Join("..", "packaging", "tails", TailsOnionGraterScript))
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("bash", script, "--print")
	cmd.Env = append(os.Environ(), "MOIRE_BRIDGE_PATH="+exe, "SUDO_USER="+name)
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("render profile: %v", err)
	}
	return out
}

func rawControl(t *testing.T, address string) (func(string) string, func()) {
	t.Helper()
	conn, err := net.Dial("tcp", address)
	if err != nil {
		t.Fatal(err)
	}
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
	reader := bufio.NewReader(conn)
	send := func(command string) string {
		if _, err := conn.Write([]byte(command + "\r\n")); err != nil {
			t.Fatal(err)
		}
		var out strings.Builder
		for {
			line, err := reader.ReadString('\n')
			if err != nil {
				t.Fatalf("%s: %v", command, err)
			}
			out.WriteString(line)
			if len(line) >= 4 && line[3] == ' ' {
				return out.String()
			}
		}
	}
	return send, func() { _ = conn.Close() }
}

func runOnionGraterSimulation(t *testing.T) {
	bringLoopbackUp(t)
	listener, err := net.Listen("tcp", "127.0.0.1:951")
	if err != nil {
		t.Fatalf("bind onion-grater's port 951: %v", err)
	}
	defer listener.Close()
	sim := &onionGraterSim{t: t, listener: listener, onions: map[string]bool{}}
	go sim.serve()

	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	exe, _ = filepath.EvalSymlinks(exe)
	me, err := user.Current()
	if err != nil {
		t.Fatal(err)
	}
	profile := renderProfile(t, exe, me.Username)
	moire := parseOnionGraterProfile(t, profile)
	if len(moire) != 1 || !moire[0].matches(exe, me.Username) {
		t.Fatalf("rendered profile does not name this executable and user:\n%s", profile)
	}
	// Tails' own profiles stay installed: they must not match MOIRÉ.
	others := parseOnionGraterProfile(t, []byte(`---
- apparmor-profiles: ['/usr/bin/onionshare', '/usr/bin/onionshare-cli']
  users: ['amnesia']
  commands:
    GETINFO: ['version', 'onions/current']
    DEL_ONION: ['.+']
- hosts: ['10.200.1.6']
  commands:
    GETINFO: ['version', 'circuit-status']
`))
	sim.setFilters(append(append([]ogFilter(nil), others...), moire...))
	newRoot := func() (string, string) {
		root := newDataDir(t)
		torDirectory := filepath.Join(root, "tor")
		if err := os.MkdirAll(torDirectory, 0700); err != nil {
			t.Fatal(err)
		}
		return root, torDirectory
	}

	t.Run("legacy exe-paths profile never matches: the 510 seen on Tails", func(t *testing.T) {
		legacy := parseOnionGraterProfile(t, []byte(fmt.Sprintf(`---
- exe-paths: ['%s']
  users: ['%s']
  commands:
    GETINFO: ['status/bootstrap-phase', 'network-liveness', 'net/listeners/socks']
`, exe, me.Username)))
		sim.setFilters(append(append([]ogFilter(nil), others...), legacy...))
		defer sim.setFilters(append(append([]ogFilter(nil), others...), moire...))
		_, err := probeSystemTor(context.Background(), nil, nil)
		if err == nil {
			t.Fatal("probe accepted defaults without addresses")
		}
		_, err = probeSystemTor(context.Background(), []string{"127.0.0.1:951"}, nil)
		if !errors.Is(err, errSystemTorPermission) || !strings.Contains(err.Error(), "510 Command filtered") {
			t.Fatalf("err = %v, want 510 Command filtered", err)
		}
	})

	t.Run("strict filter: everything outside moire.yml gets 510", func(t *testing.T) {
		send, done := rawControl(t, "127.0.0.1:951")
		defer done()
		send("PROTOCOLINFO 1")
		send("AUTHENTICATE")
		forbidden := []string{
			"SIGNAL NEWNYM", "SIGNAL SHUTDOWN", "GETINFO address", "GETINFO circuit-status",
			"GETINFO onions/current", "GETINFO net/listeners/control", "GETINFO process/pid",
			"GETCONF SocksPort", "GETCONF ControlPort", "SETCONF DisableNetwork=1", "RESETCONF SocksPort",
			"SETEVENTS CIRC STREAM", "SETEVENTS HS_DESC",
			"ADD_ONION NEW:ED25519-V3 Port=9878,127.0.0.1:15000",
			"ADD_ONION ED25519-V3:AAAA Flags=Detach Port=9878,127.0.0.1:15000",
			"ADD_ONION ED25519-V3:AAAA Flags=DiscardPK,Detach Port=80,127.0.0.1:15000",
			"ADD_ONION ED25519-V3:AAAA Flags=DiscardPK,Detach Port=9878,127.0.0.1:15378",
			"ADD_ONION ED25519-V3:AAAA Flags=DiscardPK,Detach Port=9878,10.0.0.1:15000",
			"ADD_ONION ED25519-V3:AAAA Flags=DiscardPK,Detach Port=9878,127.0.0.1:15000 ClientAuth=x",
			"DEL_ONION ../../etc", "DEL_ONION " + strings.Repeat("a", 55), "DEL_ONION " + strings.Repeat("a", 57),
			"GETINFO version extra", "GETINFO net/listeners/socks net/listeners/control",
			"MAPADDRESS 1.2.3.4=example.com", "EXTENDCIRCUIT 0", "DROPGUARDS", "TAKEOWNERSHIP", "LOADCONF",
		}
		for _, command := range forbidden {
			if got := send(command); got != "510 Command filtered\r\n" {
				t.Errorf("%s -> %q, want 510 Command filtered", command, got)
			}
		}
		allowed := map[string]string{
			"GETINFO version":                    "250-version=0.4.9.16",
			"GETINFO status/circuit-established": "250-status/circuit-established=1",
			"GETINFO status/bootstrap-phase":     "PROGRESS=100",
			"GETINFO network-liveness":           "network-liveness=up",
			"GETCONF DisableNetwork":             "DisableNetwork=0",
			// The response rule leaves only Tails' application SOCKS port.
			"GETINFO net/listeners/socks": "250-net/listeners/socks=\"127.0.0.1:9050\"\r\n250 OK",
		}
		for command, want := range allowed {
			if got := send(command); !strings.Contains(got, want) || strings.Contains(got, "9062") {
				t.Errorf("%s -> %q, want %q", command, got, want)
			}
		}
	})

	t.Run("Cwtch attaches on default port 951 and manages its onion through the filter", func(t *testing.T) {
		sim.reset()
		root, torDirectory := newRoot()
		acn, err := startSystemTor(context.Background(), root, torDirectory, nil)
		if err != nil {
			t.Fatalf("attach through onion-grater on 951: %v", err)
		}
		relay := acn.(relayedACN).relay
		if relay.LastUpstream() != "127.0.0.1:951" {
			t.Fatalf("upstream = %q, want 127.0.0.1:951", relay.LastUpstream())
		}
		if progress, _ := acn.GetBootstrapStatus(); progress != 100 {
			t.Fatalf("bootstrap progress = %d", progress)
		}
		_, key, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		service, err := acn.Listen(key, 9878)
		if err != nil {
			t.Fatalf("ADD_ONION refused through moire.yml: %v\n%v", err, sim.entries("filtered"))
		}
		service.Close()
		deadline := time.Now().Add(5 * time.Second)
		for len(sim.entries("allowed DEL_ONION")) == 0 && time.Now().Before(deadline) {
			time.Sleep(50 * time.Millisecond)
		}
		acn.Close()
		if added := sim.entries("allowed ADD_ONION"); len(added) == 0 {
			t.Fatal("no ADD_ONION reached Tor")
		}
		if deleted := sim.entries("allowed DEL_ONION"); len(deleted) == 0 {
			t.Fatal("closing the onion service sent no DEL_ONION through onion-grater")
		}
		// Cwtch's whole session needs nothing outside moire.yml.
		if filtered := sim.entries("filtered"); len(filtered) != 0 {
			t.Fatalf("onion-grater filtered commands Cwtch sent: %v", filtered)
		}
		if relay.SOCKSFallbacks() != 0 {
			t.Fatal("SOCKS fallback used although moire.yml allows the query")
		}
		for _, entry := range sim.entries("connect") {
			if !strings.Contains(entry, "filter: moire") || !strings.Contains(entry, exe) {
				t.Fatalf("onion-grater session without the moire filter: %s", entry)
			}
		}
	})

	t.Run("filtered SOCKS query does not stop start-up", func(t *testing.T) {
		withoutSOCKS := parseOnionGraterProfile(t, profile)
		var kept []ogRule
		for _, rule := range withoutSOCKS[0].commands["GETINFO"] {
			if !rule.pattern.MatchString("net/listeners/socks") {
				kept = append(kept, rule)
			}
		}
		withoutSOCKS[0].commands["GETINFO"] = kept
		sim.setFilters(append(append([]ogFilter(nil), others...), withoutSOCKS...))
		defer sim.setFilters(append(append([]ogFilter(nil), others...), moire...))
		root, torDirectory := newRoot()
		acn, err := startSystemTor(context.Background(), root, torDirectory, nil)
		if err != nil {
			t.Fatalf("start-up stopped by a filtered SOCKS query: %v", err)
		}
		defer acn.Close()
		if acn.(relayedACN).relay.SOCKSFallbacks() == 0 {
			t.Fatal("the relay did not answer the filtered SOCKS query with 127.0.0.1:9050")
		}
	})

	t.Run("a different executable or user gets the empty filter", func(t *testing.T) {
		for _, variant := range [][2]string{{"/home/amnesia/Persistent/other/moire-bridge", me.Username}, {exe, "someone-else"}} {
			sim.setFilters(append(append([]ogFilter(nil), others...), parseOnionGraterProfile(t, renderProfile(t, mustExecutable(t, variant[0]), variant[1]))...))
			_, err := probeSystemTor(context.Background(), []string{"127.0.0.1:951"}, nil)
			if !errors.Is(err, errSystemTorPermission) {
				t.Fatalf("%v: err = %v, want a permission error", variant, err)
			}
		}
		sim.setFilters(append(append([]ogFilter(nil), others...), moire...))
	})
}

// mustExecutable returns path if it is this executable, else creates an
// executable file at a temporary copy of path's shape for the helper (which
// refuses missing files).
func mustExecutable(t *testing.T, path string) string {
	t.Helper()
	if _, err := os.Stat(path); err == nil {
		return path
	}
	fake := filepath.Join(t.TempDir(), "other", "moire-bridge")
	if err := os.MkdirAll(filepath.Dir(fake), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(fake, []byte("#!/bin/sh\n"), 0700); err != nil {
		t.Fatal(err)
	}
	return fake
}
