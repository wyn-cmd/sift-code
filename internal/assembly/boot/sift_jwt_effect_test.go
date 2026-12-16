package boot

import (
	"bytes"
	"testing"
)

// jwt_inspect is offline & read-only: it reaches the provider only for the
// compositions that select it, never the default or a network-only mode.
func TestJWTInspectReachesProviderOnlyForItsCompositions(t *testing.T) {
	cases := []struct {
		selection string
		want      bool
	}{
		{"", false},
		{"builtin:sec-triage", true},
		{"builtin:web-pentest", true},
		{"builtin:operator", true},
		{"builtin:net-diag", false},
		{"builtin:sec-active", false},
		{"builtin:net-change", false},
	}
	for _, c := range cases {
		sent := providerRequestFor(t, c.selection)
		if has := bytes.Contains(sent, []byte(`"name":"jwt_inspect"`)); has != c.want {
			t.Errorf("selection %q: jwt_inspect in provider request = %t, want %t", c.selection, has, c.want)
		}
	}
}
