package boot

import (
	"bytes"
	"testing"
)

// ghidra_inspect is headless read-only RE: it belongs to triage & operator,
// not to active scanning, network diagnostics, or the default session.
func TestGhidraInspectReachesProviderOnlyForItsCompositions(t *testing.T) {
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
		if has := bytes.Contains(sent, []byte(`"name":"ghidra_inspect"`)); has != c.want {
			t.Errorf("selection %q: ghidra_inspect in provider request = %t, want %t", c.selection, has, c.want)
		}
	}
}
