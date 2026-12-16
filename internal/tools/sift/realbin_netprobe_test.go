//go:build realbin

package sift

import (
	"context"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"reasonix/internal/base/testenv"
)

func realProbe(t *testing.T) *netProbeTool {
	t.Helper()
	pt := newNetProbeTool(scannerHost{root: workspace(t), eng: testAuthority}, NetProbeEndpoint{RateLimit: 100, Scope: func() []string { return []string{"127.0.0.1", "example.com"} }})
	pt.resolve = func(context.Context, string) ([]net.IP, error) { return loopback, nil }
	return pt
}

// opensslServer starts a real OpenSSL TLS server on loopback & returns its port.
func opensslServer(t *testing.T, extra ...string) int {
	t.Helper()
	dir := testenv.TempDir(t)
	key, crt := filepath.Join(dir, "k.pem"), filepath.Join(dir, "c.pem")
	gen := exec.Command("openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", key, "-out", crt, "-subj", "/CN=localhost", "-days", "1", "-addext", "subjectAltName=DNS:localhost,IP:127.0.0.1")
	if out, err := gen.CombinedOutput(); err != nil {
		t.Fatalf("openssl req: %v\n%s", err, out)
	}
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := l.Addr().(*net.TCPAddr).Port
	l.Close()
	ctx, cancel := context.WithCancel(context.Background())
	srv := exec.CommandContext(ctx, "openssl", append([]string{"s_server", "-accept", strconv.Itoa(port), "-cert", crt, "-key", key, "-www", "-quiet"}, extra...)...)
	if err := srv.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cancel(); _ = srv.Wait() })
	for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline); time.Sleep(50 * time.Millisecond) {
		if c, err := net.Dial("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(port))); err == nil {
			c.Close()
			return port
		}
	}
	t.Fatal("openssl s_server did not start")
	return 0
}

func TestRealBinNetProbeTLSAgainstOpenSSL(t *testing.T) {
	needBin(t, "openssl")
	out, err := runProbe(t, realProbe(t), `{"check":"tls","target":"127.0.0.1","port":`+strconv.Itoa(opensslServer(t))+`}`)
	if err != nil {
		t.Fatal(err)
	}
	t.Log("\n" + out)
	wantAll(t, out, "TLS 1.2: accepted", "TLS 1.3: accepted", "TLS_AES_128_GCM_SHA256", "ECDHE_RSA", "Chain: NOT trusted", "ALPN")
	wantNone(t, out, "TLS 1.0: accepted", "(broken)")
	wantAll(t, out, "[medium] TLS 1.2 accepts suites with no forward secrecy (5)")
	tls12, err := runProbe(t, realProbe(t), `{"check":"tls","target":"127.0.0.1","port":`+strconv.Itoa(opensslServer(t, "-tls1_2"))+`}`)
	if err != nil {
		t.Fatal(err)
	}
	wantAll(t, tls12, "TLS 1.2: accepted", "TLS 1.3: not accepted", "[low] TLS 1.3 is not offered")
}

// SIFT_REALBIN_DNS names a domain to look up through this host's own resolver.
func TestRealBinNetProbeDNSThroughTheSystemResolver(t *testing.T) {
	domain := os.Getenv("SIFT_REALBIN_DNS")
	if domain == "" {
		t.Skip("set SIFT_REALBIN_DNS=<domain> to query the system resolver")
	}
	out, err := runProbe(t, realProbe(t), `{"check":"dns","target":"`+domain+`"}`)
	if err != nil {
		t.Fatal(err)
	}
	t.Log("\n" + out)
	wantAll(t, out, "SOA: primary", "NS (", "DNSSEC:")
}

// SIFT_REALBIN_DNS_RESOLVER names a recursive resolver (an IP) to query for SIFT_REALBIN_DNS.
func TestRealBinNetProbeDNSThroughARecursiveResolver(t *testing.T) {
	domain, resolver := os.Getenv("SIFT_REALBIN_DNS"), os.Getenv("SIFT_REALBIN_DNS_RESOLVER")
	if domain == "" || resolver == "" {
		t.Skip("set SIFT_REALBIN_DNS=<domain> & SIFT_REALBIN_DNS_RESOLVER=<ip> to query a public resolver")
	}
	pt := realProbe(t)
	pt.ep.Resolver = func() string { return resolver }
	pt.ep.Scope = func() []string { return []string{domain} }
	out, err := runProbe(t, pt, `{"check":"dns","target":"`+domain+`"}`)
	t.Log("\n" + out)
	if err != nil {
		t.Fatal(err)
	}
	wantAll(t, out, "via resolver "+resolver)
	if strings.Contains(out, "answered SERVFAIL") {
		wantNone(t, out, "no DNSKEY", "NS (0)", "not signed")
		return
	}
	wantAll(t, out, "SOA: primary", "DNSSEC:")
}
