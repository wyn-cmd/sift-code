//go:build realbin

package sift

import (
	"os"
	"strings"
	"testing"

	"reasonix/internal/contract/tool"
)

func realExtProbe(t *testing.T, scope ...string) *netProbeTool {
	t.Helper()
	pt := newNetProbeTool(scannerHost{root: workspace(t), eng: testAuthority}, NetProbeEndpoint{
		RateLimit: 100, Scope: func() []string { return scope }, HostNetwork: func() bool { return true },
	})
	return pt
}

// SIFT_REALBIN_NETPROBE_TARGET names one host the operator owns or may probe.
func TestRealBinNetProbeExtChecksAgainstTarget(t *testing.T) {
	target := strings.TrimSpace(os.Getenv("SIFT_REALBIN_NETPROBE_TARGET"))
	if target == "" {
		t.Skip("set SIFT_REALBIN_NETPROBE_TARGET=<host> to probe a live target")
	}
	pt := realExtProbe(t, target)
	tests := []struct {
		name string
		args string
		want []string
	}{
		{"tls", `{"check":"tls","target":"` + target + `","port":443}`, []string{"tls_check "}},
		{"dns", `{"check":"dns","target":"` + target + `"}`, []string{"dns_check "}},
		{"dnssec", `{"check":"dnssec","target":"` + target + `"}`, []string{"dnssec_check "}},
		{"icmp", `{"check":"icmp","target":"` + target + `","count":2}`, []string{"icmp_ping "}},
		{"traceroute", `{"check":"traceroute","target":"` + target + `"}`, []string{"traceroute "}},
		{"mtr", `{"check":"mtr","target":"` + target + `","count":2}`, []string{"mtr_report "}},
		{"axfr", `{"check":"axfr","target":"` + target + `"}`, []string{"axfr "}},
	}
	for _, c := range tests {
		t.Run(c.name, func(t *testing.T) {
			out, err := pt.Execute(tool.WithActiveScanApprover(t.Context(), &scanAnswer{allow: true}), []byte(c.args))
			if c.name == "icmp" || c.name == "traceroute" || c.name == "mtr" || c.name == "tls" {
				if err != nil {
					t.Skipf("%s failed on this host/network: %v", c.name, err)
				}
			}
			if err != nil {
				t.Fatalf("err = %v", err)
			}
			for _, want := range c.want {
				if !strings.Contains(out, want) {
					t.Fatalf("output lacks %q:\n%s", want, out)
				}
			}
			t.Log("\n" + out)
		})
	}
}

func TestRealBinNetProbeRPKIAndBGPAgainstRIPEStat(t *testing.T) {
	if os.Getenv("SIFT_REALBIN_NETPROBE_RPKI") == "" {
		t.Skip("set SIFT_REALBIN_NETPROBE_RPKI=1 to query RIPE Stat")
	}
	pt := realExtProbe(t, "1.1.1.0/24")
	for _, c := range []string{
		`{"check":"rpki","target":"1.1.1.0/24","asn":"AS13335"}`,
		`{"check":"bgp","target":"1.1.1.0/24"}`,
	} {
		out, err := pt.Execute(tool.WithActiveScanApprover(t.Context(), &scanAnswer{allow: true}), []byte(c))
		if err != nil {
			t.Fatalf("%s: %v", c, err)
		}
		t.Log("\n" + out)
	}
}
