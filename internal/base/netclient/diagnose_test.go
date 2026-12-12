package netclient

import (
	"context"
	"net"
	"net/http/httptest"
	"strings"
	"testing"
)

// The steps exist to name the layer that broke, so the walk stops at the first
// failure: every later step fails for the same reason, and three red rows hide
// which one is the cause. A closed port on loopback is the one unreachable
// target that does not depend on what the machine's DNS does — a resolver with
// fake-ip answers even for .invalid.
func TestDiagnoseStopsAtTheFirstFailure(t *testing.T) {
	srv := httptest.NewServer(nil)
	closed := srv.URL
	srv.Close()

	probes := Diagnose(context.Background(), ProxySpec{Mode: ModeOff}, closed)
	if len(probes) == 0 {
		t.Fatal("no probes returned")
	}
	last := probes[len(probes)-1]
	if last.Step != "connect" || last.OK {
		t.Fatalf("expected to stop on a failed connect step, got %+v", probes)
	}
	if last.Advice == "" {
		t.Error("a failed connect step gave the user nothing to do next")
	}
	for _, p := range probes[:len(probes)-1] {
		if !p.OK {
			t.Errorf("step %s failed before the one being diagnosed: %s", p.Step, p.Detail)
		}
	}
}

// A reachable endpoint has to walk all the way through, or the diagnosis would
// report a problem where there is none.
func TestDiagnoseWalksAReachableEndpoint(t *testing.T) {
	srv := httptest.NewServer(nil)
	defer srv.Close()

	probes := Diagnose(context.Background(), ProxySpec{Mode: ModeOff}, srv.URL)
	steps := make([]string, 0, len(probes))
	for _, p := range probes {
		if !p.OK {
			t.Fatalf("step %s failed against a live server: %s", p.Step, p.Detail)
		}
		steps = append(steps, p.Step)
	}
	// Plain http has nothing to say about TLS, and inventing a step would be a
	// green row that tested nothing.
	if got := strings.Join(steps, ","); got != "proxy,dns,connect" {
		t.Errorf("steps = %s, want proxy,dns,connect", got)
	}
}

// A proxy line ends up in screenshots and bug reports far more often than it
// gets typed.
func TestRedactProxyURLKeepsTheHostReadable(t *testing.T) {
	got := RedactProxyURL("http://alice:hunter2@proxy.corp:8080")
	if strings.Contains(got, "hunter2") {
		t.Fatalf("password survived redaction: %s", got)
	}
	for _, want := range []string{"alice", "proxy.corp:8080"} {
		if !strings.Contains(got, want) {
			t.Errorf("redaction dropped %q, leaving %s unrecognisable", want, got)
		}
	}
	if plain := "socks5://127.0.0.1:7890"; RedactProxyURL(plain) != plain {
		t.Errorf("a proxy with no credentials was rewritten: %s", RedactProxyURL(plain))
	}
}

// An interception proxy re-signs traffic with a root the system does not trust;
// the row has to call that a certificate problem, not a dead network.
func TestDiagnoseNamesAnUntrustedCertificate(t *testing.T) {
	srv := httptest.NewTLSServer(nil)
	defer srv.Close()

	probes := Diagnose(context.Background(), ProxySpec{Mode: ModeOff}, srv.URL)
	last := probes[len(probes)-1]
	if last.Step != "tls" || last.OK || last.AdviceCode != "net.tls.untrusted" {
		t.Fatalf("last probe = %+v, want a failed tls step advising net.tls.untrusted", last)
	}
}

// An https address answered by something that is not TLS is a wrong address or
// protocol, a different next step from an untrusted certificate.
func TestDiagnoseNamesANonTLSEndpointAsNotHTTPS(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			_, _ = conn.Write([]byte("SSH-2.0-OpenSSH_9.6\r\n"))
			_ = conn.Close()
		}
	}()

	probes := Diagnose(context.Background(), ProxySpec{Mode: ModeOff}, "https://"+ln.Addr().String())
	last := probes[len(probes)-1]
	if last.Step != "tls" || last.OK || last.AdviceCode != "net.tls.not_https" {
		t.Fatalf("last probe = %+v, want a failed tls step advising net.tls.not_https", last)
	}
}

// A plain HTTP server on an https address is the commonest wrong-scheme case,
// and net/http reports it only as text, so the probe has to read it itself.
func TestDiagnoseNamesAPlainHTTPServerAsNotHTTPS(t *testing.T) {
	srv := httptest.NewServer(nil)
	defer srv.Close()

	probes := Diagnose(context.Background(), ProxySpec{Mode: ModeOff}, "https://"+srv.Listener.Addr().String())
	last := probes[len(probes)-1]
	if last.Step != "tls" || last.OK || last.AdviceCode != "net.tls.not_https" {
		t.Fatalf("last probe = %+v, want a failed tls step advising net.tls.not_https", last)
	}
}

// With a proxy configured, what must answer is the proxy: a dead proxy is
// reported as one, at the proxy's own address, never as the endpoint's.
func TestDiagnoseConnectsToTheProxyRatherThanTheEndpoint(t *testing.T) {
	closed := closedLoopbackPort(t)
	probes := Diagnose(context.Background(), ProxySpec{Mode: ModeCustom, URL: "http://" + closed}, "http://api.example.com/v1")
	if len(probes) == 0 || probes[0].Step != "proxy" || probes[0].Code != "net.proxy.via" {
		t.Fatalf("first probe = %+v, want the proxy named", probes)
	}
	last := probes[len(probes)-1]
	if last.Step != "connect" || last.OK || last.AdviceCode != "net.connect.proxy_down" {
		t.Fatalf("last probe = %+v, want a failed connect advising net.connect.proxy_down", last)
	}
	host, port, _ := net.SplitHostPort(closed)
	if last.Params["host"] != host || last.Params["port"] != port {
		t.Errorf("connect probe params = %v, want the proxy %s", last.Params, closed)
	}
}

func TestSchemePortDefaultsPerScheme(t *testing.T) {
	for scheme, want := range map[string]string{"https": "443", "HTTP": "80", "socks5": "1080", "socks5h": "1080", "": "80"} {
		if got := schemePort(scheme); got != want {
			t.Errorf("schemePort(%q) = %s, want %s", scheme, got, want)
		}
	}
}

func TestClipKeepsACountOfWhatItDrops(t *testing.T) {
	if got := strings.Join(clip([]string{"a", "b", "c", "d"}, 2), ","); got != "a,b,+2" {
		t.Fatalf("clip = %s, want a,b,+2", got)
	}
	if got := strings.Join(clip([]string{"a"}, 2), ","); got != "a" {
		t.Fatalf("clip = %s, want a", got)
	}
}

func closedLoopbackPort(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	_ = ln.Close()
	return addr
}
