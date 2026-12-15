package cli

import (
	"bytes"
	"strings"
	"testing"

	"reasonix/internal/base/testenv"
	"reasonix/internal/contract/config"
)

func TestNmapNetworkSwitchRoundTrip(t *testing.T) {
	t.Setenv("REASONIX_HOME", testenv.TempDir(t))
	var out, errb bytes.Buffer
	if got := config.LoadForEdit(config.UserConfigPath()).Sift.Nmap.HostNetwork; got {
		t.Fatal("host network is on by default")
	}
	if code := nmapCommand([]string{"network", "on"}, &out, &errb); code != 0 {
		t.Fatalf("on = %d: %s", code, errb.String())
	}
	if !config.LoadForEdit(config.UserConfigPath()).Sift.Nmap.HostNetwork {
		t.Fatal("network on did not save")
	}
	if status := renderNmapStatus("/usr/bin/nmap", "/usr/share/nmap", config.LoadForEdit(config.UserConfigPath()).Sift.Nmap); !strings.Contains(status, "host network: allowed") {
		t.Errorf("status:\n%s", status)
	}
	if code := nmapCommand([]string{"network", "off"}, &out, &errb); code != 0 || config.LoadForEdit(config.UserConfigPath()).Sift.Nmap.HostNetwork {
		t.Fatalf("off = %d, still on", code)
	}
	if status := renderNmapStatus("/usr/bin/nmap", "", config.NmapConfig{}); !strings.Contains(status, "host network: not allowed") {
		t.Errorf("status:\n%s", status)
	}
	for _, args := range [][]string{{"network"}, {"network", "maybe"}, {"network", "on", "off"}} {
		if code := nmapCommand(args, &out, &errb); code != 2 {
			t.Errorf("%v = %d, want 2", args, code)
		}
	}
}
