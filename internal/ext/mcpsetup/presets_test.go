package mcpsetup

import (
	"errors"
	"slices"
	"strings"
	"testing"

	"reasonix/internal/contract/config"
)

func TestNetBoxPresetIsPinnedReadOnlyAndKeepsTheTokenOutOfConfig(t *testing.T) {
	p, err := LookupPreset("netbox")
	if err != nil {
		t.Fatal(err)
	}
	e := p.Entry
	if !e.ReadOnly || e.Load != config.MCPLoadAlways || e.Command != "uvx" || !slices.Equal(e.Args, []string{"netbox-mcp-server@1.5.1"}) {
		t.Fatalf("netbox entry = %+v", e)
	}
	for k, v := range e.Env {
		if !strings.HasPrefix(v, "${") {
			t.Errorf("env %s holds a literal %q; presets reference the environment only", k, v)
		}
	}
	if got := NameFromArgv(e.Command, e.Args); got != "netbox-mcp-server" {
		t.Errorf("pinned argv no longer reads as the package: %q", got)
	}
	p.Entry.Env["NETBOX_URL"] = "mutated"
	if again, _ := LookupPreset("netbox"); again.Entry.Env["NETBOX_URL"] != "${NETBOX_URL}" {
		t.Error("LookupPreset handed out the shared declaration")
	}
}

func TestPresetMissingEnvAndUnknownNames(t *testing.T) {
	p, _ := LookupPreset("netbox")
	env := map[string]string{"NETBOX_URL": "https://netbox.example", "NETBOX_TOKEN": ""}
	lookup := func(k string) (string, bool) { v, ok := env[k]; return v, ok }
	if got := p.MissingEnv(lookup); !slices.Equal(got, []string{"NETBOX_TOKEN"}) {
		t.Errorf("missing = %v", got)
	}
	if _, err := LookupPreset("suzieq"); !errors.Is(err, ErrUnknownPreset) {
		t.Errorf("unknown preset: %v", err)
	}
}
