package sift

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"strings"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"reasonix/internal/contract/tool"
)

func extProbe(t *testing.T, scope ...string) *netProbeTool {
	t.Helper()
	pt := newNetProbeTool(scannerHost{root: workspace(t), eng: testAuthority}, NetProbeEndpoint{
		RateLimit: 100, Scope: func() []string { return scope },
	})
	pt.resolve = func(context.Context, string) ([]net.IP, error) { return loopback, nil }
	pt.now = func() time.Time { return time.Date(2026, 12, 16, 9, 0, 0, 0, time.UTC) }
	return pt
}

func TestNetProbeHostBinariesNeedHostNetworkOptIn(t *testing.T) {
	pt := extProbe(t, "host.example")
	var called int
	pt.runBin = func(context.Context, bool, string, []string, time.Duration) (scannerResult, error) {
		called++
		return scannerResult{stdout: []byte("ok")}, nil
	}
	for _, check := range []string{"icmp", "traceroute", "mtr"} {
		_, err := runProbe(t, pt, `{"check":"`+check+`","target":"host.example"}`)
		if !errors.Is(err, ErrNetProbeHostNetworkRequired) || !strings.Contains(err.Error(), "netprobe network on") {
			t.Fatalf("%s without opt-in: err = %v", check, err)
		}
	}
	if called != 0 {
		t.Fatalf("a refused check ran %d binaries", called)
	}

	optIn := true
	pt.ep.HostNetwork = func() bool { return optIn }
	var calls [][]string
	pt.runBin = func(_ context.Context, network bool, bin string, args []string, _ time.Duration) (scannerResult, error) {
		calls = append(calls, append([]string{bin}, args...))
		if !network {
			t.Errorf("%s ran without network", bin)
		}
		return scannerResult{stdout: []byte(bin + " output")}, nil
	}
	for _, c := range []struct {
		check string
		bin   string
		want  string
	}{
		{"icmp", "ping", "host.example (127.0.0.1)"},
		{"traceroute", "traceroute", "host.example (127.0.0.1)"},
		{"mtr", "mtr", "host.example (127.0.0.1)"},
	} {
		out, err := runProbe(t, pt, `{"check":"`+c.check+`","target":"host.example","count":2}`)
		if err != nil {
			t.Fatalf("%s: %v", c.check, err)
		}
		if !strings.Contains(out, c.want) || !strings.Contains(out, c.bin+" output") {
			t.Fatalf("%s output = %q", c.check, out)
		}
	}
	if len(calls) != 3 {
		t.Fatalf("calls = %v", calls)
	}
	for i, bin := range []string{"ping", "traceroute", "mtr"} {
		if calls[i][0] != bin {
			t.Fatalf("call %d = %v, want %s", i, calls[i], bin)
		}
		if !strings.Contains(strings.Join(calls[i], " "), "127.0.0.1") {
			t.Fatalf("%s did not pin the resolved address: %v", bin, calls[i])
		}
	}
}

func TestNetProbeHostBinaryCanProbeAScopedPrivateLANAddress(t *testing.T) {
	pt := newNetProbeTool(scannerHost{root: workspace(t), eng: testAuthority}, NetProbeEndpoint{
		RateLimit: 100, Scope: func() []string { return []string{"192.168.1.0/24"} }, HostNetwork: func() bool { return true },
	})
	var gotIP string
	pt.runBin = func(_ context.Context, _ bool, bin string, args []string, _ time.Duration) (scannerResult, error) {
		if bin == "ping" && len(args) > 0 {
			gotIP = args[len(args)-1]
		}
		return scannerResult{stdout: []byte("PING ok")}, nil
	}
	if out, err := pt.Execute(context.Background(), json.RawMessage(`{"check":"icmp","target":"192.168.1.20","count":1}`)); err != nil || !strings.Contains(out, "192.168.1.20") {
		t.Fatalf("private LAN probe: err=%v out=%s", err, out)
	}
	if gotIP != "192.168.1.20" {
		t.Fatalf("ping target = %q, want the scoped LAN address", gotIP)
	}
}

func TestNetProbeRPKIAndBGPNeedFreshAckAndReachRIPEStat(t *testing.T) {
	pt := extProbe(t, "1.1.1.0/24")
	var urls []string
	pt.httpGet = func(_ context.Context, rawURL string) ([]byte, error) {
		urls = append(urls, rawURL)
		if strings.Contains(rawURL, "rpki-validation") {
			return []byte(`{"status":"ok","data":{"status":"valid","validator":"riswhois","validating_roas":[{"origin":"13335","prefix":"1.1.1.0/24","validity":"valid","max_length":24}]}}`), nil
		}
		return []byte(`{"status":"ok","data":{"resource":"1.1.1.0/24","announced":true,"asns":[{"asn":13335,"holder":"CLOUDFLARENET"}],"related_prefixes":[]}}`), nil
	}
	// fresh acknowledgement is required even when the prefix is in scope
	if _, err := runProbe(t, pt, `{"check":"rpki","target":"1.1.1.0/24","asn":"13335"}`); !errors.Is(err, ErrNetProbeApprovalRequired) {
		t.Fatalf("rpki without approver = %v, want approval required", err)
	}
	answer := &scanAnswer{allow: true}
	out, err := pt.Execute(tool.WithActiveScanApprover(context.Background(), answer), json.RawMessage(`{"check":"rpki","target":"1.1.1.0/24","asn":"AS13335"}`))
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"rpki_check 1.1.1.0/24 origin AS13335", ": valid", "origin AS13335 prefix 1.1.1.0/24 max_length 24", "sent to stat.ripe.net"} {
		if !strings.Contains(out, want) {
			t.Errorf("rpki output lacks %q:\n%s", want, out)
		}
	}
	if len(answer.asked) != 1 || answer.asked[0].Profile != "rpki-lookup AS13335" || !strings.Contains(answer.asked[0].Action, "RIPE Stat") {
		t.Fatalf("rpki approval = %+v", answer.asked)
	}
	if len(urls) != 1 || !strings.Contains(urls[0], "resource=AS13335") || !strings.Contains(urls[0], "prefix=1.1.1.0%2F24") {
		t.Fatalf("rpki URL = %v", urls)
	}

	answer = &scanAnswer{allow: true}
	out, err = pt.Execute(tool.WithActiveScanApprover(context.Background(), answer), json.RawMessage(`{"check":"bgp","target":"1.1.1.0/24"}`))
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"bgp_check 1.1.1.0/24", "announced=true", "AS13335 CLOUDFLARENET", "sent to stat.ripe.net"} {
		if !strings.Contains(out, want) {
			t.Errorf("bgp output lacks %q:\n%s", want, out)
		}
	}
	if len(answer.asked) != 1 || answer.asked[0].Profile != "bgp-prefix-lookup" {
		t.Fatalf("bgp approval = %+v", answer.asked)
	}
	for _, bad := range []string{`{"check":"rpki","target":"1.1.1.0/24"}`, `{"check":"rpki","target":"1.1.1.0/24","asn":"nope"}`, `{"check":"bgp","target":"0.0.0.0/0"}`, `{"check":"bgp","target":"not-a-prefix"}`} {
		if _, err := runProbe(t, pt, bad); !errors.Is(err, ErrScanRejected) {
			t.Errorf("%s: err = %v, want ErrScanRejected", bad, err)
		}
	}
}

func TestNetProbeAXFRNeedsFreshApprovalAndTriesNameServers(t *testing.T) {
	f := &fakeDNS{answers: map[string][]dnsmessage.Resource{
		"example.test/2": {dnsRR("example.test", &dnsmessage.NSResource{NS: dnsmessage.MustNewName("ns1.example.test.")})},
	}}
	pt := dnsTool(t, f)
	pt.resolve = func(context.Context, string) ([]net.IP, error) { return []net.IP{net.ParseIP("192.0.2.53")}, nil }
	pt.runBin = func(_ context.Context, network bool, bin string, args []string, _ time.Duration) (scannerResult, error) {
		if bin != "dig" || !network || !strings.Contains(strings.Join(args, " "), "example.test AXFR") {
			t.Fatalf("unexpected call %s %v network=%v", bin, args, network)
		}
		return scannerResult{stdout: []byte("example.test. 300 IN SOA ns1.example.test. host.example.test. 1 2 3 4 5\n;; XFR size: 1 records\n")}, nil
	}
	if _, err := runProbe(t, pt, `{"check":"axfr","target":"example.test"}`); !errors.Is(err, ErrNetProbeApprovalRequired) {
		t.Fatalf("axfr without approver = %v, want approval required even when in scope", err)
	}
	answer := &scanAnswer{allow: true}
	out, err := pt.Execute(tool.WithActiveScanApprover(context.Background(), answer), json.RawMessage(`{"check":"axfr","target":"example.test"}`))
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"axfr example.test", "ns1.example.test (192.0.2.53): zone transfer accepted", "XFR size: 1 records"} {
		if !strings.Contains(out, want) {
			t.Errorf("axfr output lacks %q:\n%s", want, out)
		}
	}
	if len(answer.asked) != 1 || answer.asked[0].Profile != "dns-zone-transfer" || !strings.Contains(answer.asked[0].Action, "AXFR") {
		t.Fatalf("axfr approval = %+v", answer.asked)
	}

	pt.runBin = func(context.Context, bool, string, []string, time.Duration) (scannerResult, error) {
		return scannerResult{stdout: []byte("; Transfer failed.\n"), exitCode: 9}, nil
	}
	out, err = pt.Execute(tool.WithActiveScanApprover(context.Background(), &scanAnswer{allow: true}), json.RawMessage(`{"check":"axfr","target":"example.test"}`))
	if err != nil || !strings.Contains(out, "refused or unsupported") {
		t.Fatalf("refused axfr: err=%v out=%s", err, out)
	}
}

func TestNetProbeDNSSECCheckUsesDelvAndReadsItsVerdict(t *testing.T) {
	f := &fakeDNS{answers: map[string][]dnsmessage.Resource{"example.test/6": {soaRR()}}}
	addr := f.serve(t)
	pt := probeTool(t, "example.test")
	pt.sysDNS = func() (string, error) { return addr, nil }
	var sawArgs []string
	pt.runBin = func(_ context.Context, network bool, bin string, args []string, _ time.Duration) (scannerResult, error) {
		if bin != "delv" || !network {
			t.Fatalf("unexpected call %s network=%v", bin, network)
		}
		sawArgs = append([]string(nil), args...)
		return scannerResult{stdout: []byte("; fully validated\nexample.test. 300 IN A 192.0.2.1\n")}, nil
	}
	out, err := runProbe(t, pt, `{"check":"dnssec","target":"example.test"}`)
	if err != nil || !strings.Contains(out, "secure") || !strings.Contains(out, "fully validated") {
		t.Fatalf("dnssec secure: err=%v out=%s", err, out)
	}
	host, port, _ := net.SplitHostPort(addr)
	if len(sawArgs) < 4 || sawArgs[0] != "@"+host || sawArgs[1] != "-p" || sawArgs[2] != port || sawArgs[3] != "example.test" || sawArgs[5] != "+root" {
		t.Fatalf("delv args = %v", sawArgs)
	}
	pt.runBin = func(context.Context, bool, string, []string, time.Duration) (scannerResult, error) {
		return scannerResult{stdout: []byte("; validation failed: broken trust chain\n"), exitCode: 2}, nil
	}
	out, err = runProbe(t, pt, `{"check":"dnssec","target":"example.test"}`)
	if err != nil || !strings.Contains(out, "bogus") || !strings.Contains(out, "[high] DNSSEC validation failed") {
		t.Fatalf("dnssec bogus: err=%v out=%s", err, out)
	}
}
