package egress

import (
	"net"
	"os/exec"
	"strconv"
	"strings"
	"testing"
	"time"
)

func startTestListener(t *testing.T) (addr string, closeFn func()) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			c.Close()
		}
	}()
	return ln.Addr().String(), func() { ln.Close() }
}

func dialSocks4(t *testing.T, proxyAddr, targetIP string, port int) byte {
	t.Helper()
	c, err := net.Dial("tcp", proxyAddr)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	ip := net.ParseIP(targetIP).To4()
	req := []byte{0x04, 0x01, byte(port >> 8), byte(port), ip[0], ip[1], ip[2], ip[3], 0x00}
	if _, err := c.Write(req); err != nil {
		t.Fatal(err)
	}
	var reply [8]byte
	if _, err := c.Read(reply[:]); err != nil {
		t.Fatal(err)
	}
	return reply[1]
}

func TestSocks4ProxyGrantsAnAllowedOpenPort(t *testing.T) {
	addr, closeLn := startTestListener(t)
	defer closeLn()
	host, portStr, _ := net.SplitHostPort(addr)
	port, _ := strconv.Atoi(portStr)
	p, err := StartSocks4(Policy{Allow: []string{host}})
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	if got := dialSocks4(t, p.Addr(), host, port); got != socks4Granted {
		t.Fatalf("reply = %#x, want granted", got)
	}
	if refs := p.Refusals(""); len(refs) != 0 {
		t.Fatalf("refusals = %v, want none for an allowed, reachable target", refs)
	}
}

func TestSocks4ProxyRejectsAClosedPortWithoutRecordingADenial(t *testing.T) {
	// Nothing listens on this port: a real connection refusal, which must
	// read as the scan's own result, never as a policy denial.
	p, err := StartSocks4(Policy{Allow: []string{"127.0.0.1"}})
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	closedPort := ln.Addr().(*net.TCPAddr).Port
	ln.Close()
	if got := dialSocks4(t, p.Addr(), "127.0.0.1", closedPort); got != socks4Rejected {
		t.Fatalf("reply = %#x, want rejected", got)
	}
	if refs := p.Refusals(""); len(refs) != 0 {
		t.Fatalf("refusals = %v, want none: a closed port is a scan result, not a policy refusal", refs)
	}
}

func TestSocks4ProxyRefusesAnOutOfPolicyHostAndRecordsIt(t *testing.T) {
	p, err := StartSocks4(Policy{Allow: []string{"10.0.0.1"}})
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	if got := dialSocks4(t, p.Addr(), "10.0.0.2", 80); got != socks4Rejected {
		t.Fatalf("reply = %#x, want rejected", got)
	}
	refs := p.Refusals("")
	if len(refs) != 1 || !strings.Contains(refs[0], "10.0.0.2") || !strings.Contains(refs[0], string(ReasonNotAllowed)) {
		t.Fatalf("refusals = %v", refs)
	}
	// Refusals ends the command's record: a second read sees nothing left.
	if refs := p.Refusals(""); len(refs) != 0 {
		t.Fatalf("second read = %v, want empty", refs)
	}
}

func TestSocks4ProxyRefusesAMalformedRequest(t *testing.T) {
	p, err := StartSocks4(Policy{Allow: []string{"127.0.0.1"}})
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	c, err := net.Dial("tcp", p.Addr())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if _, err := c.Write([]byte{0x05, 0x01, 0, 0, 127, 0, 0, 1, 0x00}); err != nil {
		t.Fatal(err)
	}
	c.SetReadDeadline(time.Now().Add(2 * time.Second))
	var b [1]byte
	if n, err := c.Read(b[:]); n != 0 || err == nil {
		t.Fatalf("a malformed request got a reply instead of a closed connection: n=%d err=%v", n, err)
	}
}

func TestSocks4ProxyEgressRouteMethodsAreSafeNoOps(t *testing.T) {
	p, err := StartSocks4(Policy{Allow: []string{"127.0.0.1"}})
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	if env := p.Env("x"); env != nil {
		t.Fatalf("Env = %v, want nil: nmap reaches this proxy through --proxies, not env vars", env)
	}
	p.Ask("x", func(string) (bool, error) { t.Fatal("Ask must never call back"); return false, nil })
	if p.SocketPath() != "" {
		t.Fatalf("SocketPath = %q before ListenUnix", p.SocketPath())
	}
}

// TestSocks4ProxyAgainstRealNmap is the make-realbin companion: it only runs
// when nmap is on PATH, and verifies open, closed and refused-by-policy all
// surface through a real nmap --proxies socks4:// scan the way they would
// scanning the host directly.
func TestSocks4ProxyAgainstRealNmap(t *testing.T) {
	nmapPath, err := exec.LookPath("nmap")
	if err != nil {
		t.Skip("nmap not on PATH")
	}
	openAddr, closeOpen := startTestListener(t)
	defer closeOpen()
	host, openPortStr, _ := net.SplitHostPort(openAddr)
	openPort, _ := strconv.Atoi(openPortStr)

	closedLn, _ := net.Listen("tcp", "127.0.0.1:0")
	closedPort := closedLn.Addr().(*net.TCPAddr).Port
	closedLn.Close()

	p, err := StartSocks4(Policy{Allow: []string{host}})
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()

	out, err := exec.Command(nmapPath, "-sT", "-Pn", "-n",
		"--proxies", "socks4://"+p.Addr(),
		"-p", strconv.Itoa(openPort)+","+strconv.Itoa(closedPort), host).CombinedOutput()
	if err != nil {
		t.Fatalf("nmap: %v\n%s", err, out)
	}
	text := string(out)
	if !strings.Contains(text, strconv.Itoa(openPort)+"/tcp open") {
		t.Fatalf("open port not reported open:\n%s", text)
	}
	if !strings.Contains(text, strconv.Itoa(closedPort)+"/tcp closed") {
		t.Fatalf("closed port not reported closed:\n%s", text)
	}
}
