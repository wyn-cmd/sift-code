package sift

import (
	"context"
	"encoding/json"
	"fmt"
	"regexp"
	"slices"
	"strings"
)

// nornirGetters are the NAPALM getters nornir_get may call. get_users is left
// out because it returns password hashes.
var nornirGetters = []string{
	"get_facts", "get_interfaces", "get_interfaces_ip", "get_interfaces_counters", "get_bgp_neighbors",
	"get_bgp_neighbors_detail", "get_lldp_neighbors", "get_lldp_neighbors_detail", "get_arp_table",
	"get_ipv6_neighbors_table", "get_mac_address_table", "get_environment", "get_ntp_servers", "get_ntp_stats",
	"get_snmp_information", "get_vlans", "get_optics", "get_network_instances", "get_config",
}

// nornirShow admits a "show" command with only output filters after a pipe;
// redirects (| redirect, | tee, | save, >) could write to the device.
var (
	nornirShow       = regexp.MustCompile(`^show\s+[^|>]+$`)
	nornirShowFilter = regexp.MustCompile(`^(include|exclude|begin|section|count|json|match|except|find|no-more|i|e|b|s|display (json|xml|set))(\s|$)`)
)

type nornirGetTool struct{ n nornirHost }

func newNornirGetTool(n nornirHost) *nornirGetTool { return &nornirGetTool{n: n} }

func (t *nornirGetTool) Name() string { return "nornir_get" }
func (t *nornirGetTool) Description() string {
	return "Read live state from network devices in a workspace Nornir inventory through NAPALM getters or show commands. Devices must be inside the user's Nornir scope. Read-only: it never changes a device."
}
func (t *nornirGetTool) ReadOnly() bool { return true }
func (t *nornirGetTool) Schema() json.RawMessage {
	schema := map[string]any{
		"type":     "object",
		"required": []string{"hosts"},
		"properties": map[string]any{
			"inventory_dir": map[string]any{"type": "string", "description": "Workspace folder with hosts.yaml (and optional groups.yaml, defaults.yaml); default inventory"},
			"hosts":         map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "Inventory host names, 1 to 20"},
			"getters":       map[string]any{"type": "array", "items": map[string]any{"type": "string", "enum": nornirGetters}},
			"commands":      map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "show commands; output filters after | are allowed, redirects are not"},
			"max_bytes":     map[string]any{"type": "integer", "description": "Output cap, default 24000"},
		},
	}
	b, _ := json.Marshal(schema)
	return json.RawMessage(b)
}

type nornirGetArgs struct {
	InventoryDir string   `json:"inventory_dir"`
	Hosts        []string `json:"hosts"`
	Getters      []string `json:"getters"`
	Commands     []string `json:"commands"`
	MaxBytes     int      `json:"max_bytes"`
}

func (t *nornirGetTool) Execute(ctx context.Context, raw json.RawMessage) (string, error) {
	var a nornirGetArgs
	if err := json.Unmarshal(raw, &a); err != nil {
		return "", fmt.Errorf("nornir_get: %w: %w", ErrNornirRejected, err)
	}
	if err := checkNornirReads(a.Getters, a.Commands); err != nil {
		return "", fmt.Errorf("nornir_get: %w", err)
	}
	creds, err := t.n.credentials()
	if err != nil {
		return "", fmt.Errorf("nornir_get: %w", err)
	}
	devs, err := t.n.devices(ctx, a.InventoryDir, a.Hosts)
	if err != nil {
		return "", fmt.Errorf("nornir_get: %w", err)
	}
	var out struct {
		Hosts map[string]nornirHostResult `json:"hosts"`
	}
	req := map[string]any{"action": "get", "devices": devs, "getters": a.Getters, "commands": a.Commands}
	if err := t.n.call(ctx, req, true, creds, nil, &out); err != nil {
		return "", fmt.Errorf("nornir_get: %w", err)
	}
	var b strings.Builder
	for _, d := range devs {
		r := out.Hosts[d.Name]
		fmt.Fprintf(&b, "## %s (%s, %s)\n", d.Name, d.Address, d.Platform)
		if r.Failed {
			fmt.Fprintf(&b, "failed: %s\n\n", r.Error)
			continue
		}
		b.Write(r.Result)
		b.WriteString("\n\n")
	}
	return capBytes(scrubCredentials(b.String(), creds), clampCount(a.MaxBytes, 24000, scannerMaxRender*4)), nil
}

func checkNornirReads(getters, commands []string) error {
	if len(getters)+len(commands) == 0 {
		return fmt.Errorf("%w: name at least one getter or show command", ErrNornirRejected)
	}
	for _, g := range getters {
		if !slices.Contains(nornirGetters, g) {
			return fmt.Errorf("%w: getter %q is not allowed", ErrNornirRejected, g)
		}
	}
	for _, c := range commands {
		if !isShowCommand(c) {
			return fmt.Errorf("%w: %q is not a show command with output filters only", ErrNornirRejected, c)
		}
	}
	return nil
}

func isShowCommand(c string) bool {
	parts := strings.Split(strings.TrimSpace(c), "|")
	if strings.ContainsAny(c, "\n\r;>") || !nornirShow.MatchString(strings.TrimSpace(parts[0])) {
		return false
	}
	for _, p := range parts[1:] {
		if !nornirShowFilter.MatchString(strings.TrimSpace(p)) {
			return false
		}
	}
	return true
}

func capBytes(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + fmt.Sprintf("\n… output cut at %d bytes of %d; narrow the getters or hosts", n, len(s))
}
