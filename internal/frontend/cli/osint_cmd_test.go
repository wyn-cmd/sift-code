package cli

import (
	"strings"
	"testing"

	"reasonix/internal/contract/config"
)

func TestRenderOsintStatus(t *testing.T) {
	out := renderOsintStatus(config.OsintConfig{
		Scope:     []string{"example.com"},
		RateLimit: 15,
	}, func(k string) string {
		if k == "SIFT_SHODAN_API_KEY" {
			return "dummy"
		}
		return ""
	})
	for _, want := range []string{"[example.com]", "15 req/s", "SIFT_SHODAN_API_KEY=set", "SIFT_CENSYS_API_KEY=unset"} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in:\n%s", want, out)
		}
	}
}
