package mcpsetup

import (
	"errors"
	"fmt"
	"maps"
	"slices"

	"reasonix/internal/contract/config"
)

var (
	// ErrUnknownPreset means no preset is declared under the requested name.
	ErrUnknownPreset = errors.New("unknown MCP preset")
	// ErrPresetEnvMissing means a variable the preset needs to start is unset.
	ErrPresetEnvMissing = errors.New("MCP preset needs environment variables")
)

// Preset is a declared, pinned MCP server with the entry it installs and the environment variables required to start.
type Preset struct {
	Name        string
	Summary     string
	Entry       config.PluginEntry
	RequiredEnv []string
}

// presets pin a version so an upstream release cannot change what runs, declare read_only so only tools the server annotates readOnlyHint register, and load always because net-diag selects its tools and has no use_capability to reach a deferred server.
var presets = map[string]Preset{
	"netbox": {
		Name:    "netbox",
		Summary: "NetBox Labs netbox-mcp-server 1.5.1 (read-only IPAM, DCIM, circuits, changelogs); use a read-only NetBox API token",
		Entry: config.PluginEntry{
			Name:    "netbox",
			Command: "uvx",
			Args:    []string{"netbox-mcp-server@1.5.1"},
			Env: map[string]string{
				"NETBOX_URL":   "${NETBOX_URL}",
				"NETBOX_TOKEN": "${NETBOX_TOKEN}",
				"VERIFY_SSL":   "${NETBOX_VERIFY_SSL:-true}",
			},
			ReadOnly: true,
			Load:     config.MCPLoadAlways,
		},
		RequiredEnv: []string{"NETBOX_URL", "NETBOX_TOKEN"},
	},
}

// PresetNames lists the declared presets, sorted.
func PresetNames() []string { return slices.Sorted(maps.Keys(presets)) }

// LookupPreset returns a copy of the named preset, safe for the caller to edit.
func LookupPreset(name string) (Preset, error) {
	p, ok := presets[name]
	if !ok {
		return Preset{}, fmt.Errorf("%w %q (known: %v)", ErrUnknownPreset, name, PresetNames())
	}
	p.Entry.Args = slices.Clone(p.Entry.Args)
	p.Entry.Env = maps.Clone(p.Entry.Env)
	p.RequiredEnv = slices.Clone(p.RequiredEnv)
	return p, nil
}

// MissingEnv names the required variables lookup reports unset or empty.
func (p Preset) MissingEnv(lookup func(string) (string, bool)) []string {
	var missing []string
	for _, k := range p.RequiredEnv {
		if v, ok := lookup(k); !ok || v == "" {
			missing = append(missing, k)
		}
	}
	return missing
}
