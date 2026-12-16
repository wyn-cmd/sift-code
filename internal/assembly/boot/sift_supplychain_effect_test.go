package boot

import (
	"bytes"
	"testing"
)

// osv_scan & checkov_scan are read-only triage tools: they reach the provider
// request for the compositions that select them & for no other session.
func TestSupplyChainScannersReachProviderOnlyForTriageAndOperator(t *testing.T) {
	cases := []struct {
		selection string
		want      bool
	}{
		{"", false},
		{"builtin:sec-triage", true},
		{"builtin:operator", true},
		{"builtin:net-diag", false},
		{"builtin:sec-active", false},
		{"builtin:web-pentest", false},
		{"builtin:net-change", false},
	}
	for _, c := range cases {
		sent := providerRequestFor(t, c.selection)
		for _, name := range []string{"osv_scan", "checkov_scan", "iam_policy_check", "evtx_hunt", "suricata_pcap", "zeek_pcap"} {
			if has := bytes.Contains(sent, []byte(`"name":"`+name+`"`)); has != c.want {
				t.Errorf("selection %q: %s in provider request = %t, want %t", c.selection, name, has, c.want)
			}
		}
	}
}
