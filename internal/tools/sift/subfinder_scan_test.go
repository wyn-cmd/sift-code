package sift

import (
	"slices"
	"strings"
	"testing"

	"reasonix/internal/safety/egress"
)

func TestBuildSubfinderArgs(t *testing.T) {
	args := buildSubfinderArgs("example.com", subfinderArgs{Sources: "crtsh,hackertarget", AllSources: true}, 12)
	for _, want := range []string{"-d", "example.com", "-silent", "-json", "-rl", "12", "-all", "-sources", "crtsh,hackertarget"} {
		if !slices.Contains(args, want) {
			t.Errorf("missing %q in %v", want, args)
		}
	}
}

func TestParseSubfinderJSONL(t *testing.T) {
	raw := []byte(`{"host":"api.example.com","source":"crtsh"}
{"host":"API.EXAMPLE.COM","source":"hackertarget"}
{"host":"auth.example.com","sources":["crtsh","rapiddns"]}
{"host":"evil.other.org","source":"crtsh"}
`)
	out := parseSubfinderJSONL("example.com", raw, 50)
	for _, want := range []string{"2 unique subdomains", "api.example.com", "auth.example.com", "crtsh=2"} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in:\n%s", want, out)
		}
	}
	if strings.Contains(out, "evil.other.org") {
		t.Errorf("out-of-domain host leaked:\n%s", out)
	}
}

func TestSubfinderPassiveAllowlist(t *testing.T) {
	p := egress.Policy{Allow: subfinderPassiveAllowlist}
	for _, allow := range []string{"crt.sh", "api.shodan.io", "api.github.com", "web.archive.org"} {
		if r := p.Decide(allow); r != "" {
			t.Errorf("expected %q allowed, got %q", allow, r)
		}
	}
	for _, deny := range []string{"169.254.169.254", "127.0.0.1", "evil.example.com", "internal.corp"} {
		if r := p.Decide(deny); r == "" {
			t.Errorf("expected %q denied", deny)
		}
	}
}
