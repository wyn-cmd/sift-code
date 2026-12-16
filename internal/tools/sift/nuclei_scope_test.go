package sift

import (
	"context"
	"errors"
	"net"
	"testing"
)

func TestParseScanTarget(t *testing.T) {
	for _, c := range []struct{ in, host, scanArg string }{
		{"https://Staging.Example.com/login", "staging.example.com", "https://staging.example.com/login"},
		{"http://10.20.0.5:8080", "10.20.0.5", "http://10.20.0.5:8080"},
		{"staging.example.com", "staging.example.com", "staging.example.com"},
		{"10.20.0.5:22", "10.20.0.5", "10.20.0.5:22"},
		{"[2001:db8::5]:443", "2001:db8::5", "[2001:db8::5]:443"},
	} {
		got, err := parseScanTarget(c.in)
		if err != nil || got.host != c.host || got.arg != c.scanArg {
			t.Errorf("parseScanTarget(%q) = %+v, %v; want host %q arg %q", c.in, got, err, c.host, c.scanArg)
		}
	}
	for _, bad := range []string{"", "ftp://x.example", "https://user:pw@x.example", "-u evil", "a b", "10.0.0.0/24", "https://", "x.example,y.example"} {
		if _, err := parseScanTarget(bad); !errors.Is(err, ErrNucleiRejected) {
			t.Errorf("parseScanTarget(%q) = %v, want ErrNucleiRejected", bad, err)
		}
	}
}

func TestScopeCoversByNameAddressAndRange(t *testing.T) {
	scope := []string{"10.20.0.0/24", "*.staging.example.com", "app.example.com", "192.0.2.7"}
	for _, c := range []struct {
		host  string
		addrs []string
		want  bool
	}{
		{"10.20.0.5", []string{"10.20.0.5"}, true},
		{"10.20.1.5", []string{"10.20.1.5"}, false},
		{"web.staging.example.com", []string{"203.0.113.9"}, true},
		{"staging.example.com", []string{"203.0.113.9"}, false},
		{"app.example.com", []string{"203.0.113.10"}, true},
		{"internal.example.com", []string{"10.20.0.9"}, true},
		{"split.example.com", []string{"10.20.0.9", "198.51.100.1"}, false},
		{"192.0.2.7", []string{"192.0.2.7"}, true},
	} {
		ips := make([]net.IP, len(c.addrs))
		for i, a := range c.addrs {
			ips[i] = net.ParseIP(a)
		}
		if got := scopeCovers(scope, c.host, ips); got != c.want {
			t.Errorf("scopeCovers(%s %v) = %v, want %v", c.host, c.addrs, got, c.want)
		}
	}
	if scopeCovers([]string{"*."}, "x.example.com", []net.IP{net.ParseIP("203.0.113.1")}) {
		t.Error("a bare wildcard covered every host")
	}
	if scopeCovers(nil, "10.20.0.5", []net.IP{net.ParseIP("10.20.0.5")}) {
		t.Error("an empty scope covered a target")
	}
}

func TestResolveScanTargetRefusesAddressesNoScanShouldReach(t *testing.T) {
	for _, host := range []string{"0.0.0.0", "224.0.0.1", "ff02::1"} {
		if _, err := resolveScanTarget(context.Background(), host); !errors.Is(err, ErrNucleiRejected) {
			t.Errorf("resolveScanTarget(%s) = %v, want ErrNucleiRejected", host, err)
		}
	}
	// Loopback, link-local and metadata targets are reachable only through
	// explicit user scope or approval; resolution itself no longer refuses them.
	for _, host := range []string{"127.0.0.1", "::1", "169.254.169.254", "10.20.0.5"} {
		if ips, err := resolveScanTarget(context.Background(), host); err != nil || len(ips) != 1 {
			t.Fatalf("resolveScanTarget(%s) = %v, %v", host, ips, err)
		}
	}
}

func TestNormalizeScopeEntry(t *testing.T) {
	for in, want := range map[string]string{"10.20.0.7/24": "10.20.0.0/24", "*.Staging.Example.com": "*.staging.example.com", "App.example.com": "app.example.com", "2001:DB8::1": "2001:db8::1", "127.0.0.1": "127.0.0.1", "169.254.169.254": "169.254.169.254", "fe80::/10": "fe80::/10"} {
		if got, err := NormalizeScopeEntry(in); err != nil || got != want {
			t.Errorf("NormalizeScopeEntry(%q) = %q, %v; want %q", in, got, err, want)
		}
	}
	for _, bad := range []string{"", "0.0.0.0/0", "::/0", "*", "*.", "intranet", "a b.example.com", "https://x.example.com", "x.example.com:80"} {
		if _, err := NormalizeScopeEntry(bad); !errors.Is(err, ErrNucleiRejected) {
			t.Errorf("NormalizeScopeEntry(%q) = %v, want ErrNucleiRejected", bad, err)
		}
	}
}
