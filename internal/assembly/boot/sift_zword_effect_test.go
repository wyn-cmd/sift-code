package boot

import (
	"bytes"
	"testing"
)

// zword_inspect is headless read-only RE: like ghidra_inspect, it is deferred
// behind use_capability and indexed in the system prompt only for sec-triage
// and operator, never for active scanning, network diagnostics, or default.
func TestZwordInspectReachesProviderOnlyForItsCompositions(t *testing.T) {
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
		if has := bytes.Contains(sent, []byte(`zword_inspect`)); has != c.want {
			t.Errorf("selection %q: zword_inspect in provider request = %t, want %t", c.selection, has, c.want)
		}
	}
}
