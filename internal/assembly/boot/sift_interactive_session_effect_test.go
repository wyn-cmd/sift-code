package boot

import (
	"bytes"
	"testing"
)

// interactive_session is a PTY runner, not an active scanner: it belongs to the
// triage, active & operator modes, never the default or web-only modes.
func TestInteractiveSessionReachesProviderOnlyForItsCompositions(t *testing.T) {
	cases := []struct {
		selection string
		want      bool
	}{
		{"", false},
		{"builtin:sec-triage", true},
		{"builtin:sec-active", true},
		{"builtin:operator", true},
		{"builtin:net-diag", false},
		{"builtin:web-pentest", false},
		{"builtin:net-change", false},
	}
	for _, c := range cases {
		sent := providerRequestFor(t, c.selection)
		if has := bytes.Contains(sent, []byte(`"name":"interactive_session"`)); has != c.want {
			t.Errorf("selection %q: interactive_session in provider request = %t, want %t", c.selection, has, c.want)
		}
	}
}
