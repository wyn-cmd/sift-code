package cli

import (
	"bytes"
	"slices"
	"strings"
	"testing"

	"reasonix/internal/base/testenv"
	"reasonix/internal/contract/config"
)

func runNetprobe(t *testing.T, args ...string) (int, string, string) {
	t.Helper()
	var out, errb bytes.Buffer
	code := netprobeCommand(args, &out, &errb)
	return code, out.String(), errb.String()
}

func TestNetprobeScopeAndResolverCommands(t *testing.T) {
	t.Setenv("REASONIX_HOME", testenv.TempDir(t))
	if code, out, _ := runNetprobe(t, "scope", "list"); code != 0 || !strings.Contains(out, "net_probe scan scope is empty") {
		t.Fatalf("empty scope: %d %q", code, out)
	}
	if code, _, e := runNetprobe(t, "scope", "add", "Example.COM", "10.1.0.0/24"); code != 0 {
		t.Fatalf("scope add: %d %s", code, e)
	}
	if got := config.LoadForEdit(config.UserConfigPath()).Sift.NetProbe.Scope; !slices.Equal(got, []string{"example.com", "10.1.0.0/24"}) {
		t.Fatalf("saved scope = %v", got)
	}
	if code, _, _ := runNetprobe(t, "scope", "add", "0.0.0.0/0"); code == 0 {
		t.Error("a scope covering every address was accepted")
	}
	if code, _, _ := runNetprobe(t, "scope", "remove", "example.com"); code != 0 {
		t.Error("scope remove failed")
	}

	if code, out, e := runNetprobe(t, "resolver", "9.9.9.9"); code != 0 || !strings.Contains(out, "9.9.9.9:53") {
		t.Fatalf("resolver set: %d %q %s", code, out, e)
	}
	if got := config.LoadForEdit(config.UserConfigPath()).Sift.NetProbe.Resolver; got != "9.9.9.9:53" {
		t.Fatalf("saved resolver = %q", got)
	}
	_, status, _ := runNetprobe(t, "status")
	for _, want := range []string{"scope: 10.1.0.0/24", "rate limit: 10 probes/s", "dns resolver: 9.9.9.9:53"} {
		if !strings.Contains(status, want) {
			t.Errorf("status lacks %q:\n%s", want, status)
		}
	}
	for _, bad := range []string{"dns.example", "999.1.1.1", "9.9.9.9:0", "9.9.9.9:notaport"} {
		if code, _, _ := runNetprobe(t, "resolver", bad); code != 2 {
			t.Errorf("resolver %q was accepted (exit %d)", bad, code)
		}
	}
	if got := config.LoadForEdit(config.UserConfigPath()).Sift.NetProbe.Resolver; got != "9.9.9.9:53" {
		t.Errorf("a refused resolver changed the saved one to %q", got)
	}
	if code, _, _ := runNetprobe(t, "resolver", "clear"); code != 0 || config.LoadForEdit(config.UserConfigPath()).Sift.NetProbe.Resolver != "" {
		t.Error("resolver clear did not empty it")
	}
	if code, out, e := runNetprobe(t, "network", "on"); code != 0 || !strings.Contains(out, "host network") || !config.LoadForEdit(config.UserConfigPath()).Sift.NetProbe.HostNetwork {
		t.Fatalf("network on: %d %q %s", code, out, e)
	}
	if _, status, _ := runNetprobe(t, "status"); !strings.Contains(status, "host network: allowed") {
		t.Fatalf("status after network on: %s", status)
	}
	if code, out, e := runNetprobe(t, "network", "off"); code != 0 || config.LoadForEdit(config.UserConfigPath()).Sift.NetProbe.HostNetwork {
		t.Fatalf("network off: %d %q %s", code, out, e)
	}
	for _, args := range [][]string{{}, {"bogus"}, {"resolver"}, {"scope", "add"}, {"network"}, {"network", "maybe"}} {
		if code, _, _ := runNetprobe(t, args...); code != 2 {
			t.Errorf("%v exit %d, want 2", args, code)
		}
	}
}
